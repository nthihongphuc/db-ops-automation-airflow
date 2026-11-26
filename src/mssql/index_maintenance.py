"""SQL Server index fragmentation planner with safe identifier quoting and lock guardrails."""

from __future__ import annotations

from dataclasses import dataclass

from src.config import MssqlIndexMaintenanceThresholds
from src.models import Engine, MaintenanceAction, MaintenanceActionType, Severity

MSSQL_MAX_IDENTIFIER_LEN = 128
VALID_ABORT_AFTER_WAIT = frozenset({"NONE", "SELF", "BLOCKERS"})


@dataclass(frozen=True)
class IndexFragmentationCandidate:
    """Single row from sys.dm_db_index_physical_stats joined to sys.indexes."""

    database_name: str
    schema_name: str
    table_name: str
    index_name: str | None
    avg_fragmentation_pct: float
    page_count: int
    index_type: str = "NONCLUSTERED"
    partition_number: int = 1
    is_partitioned: bool = False
    allow_page_locks: bool = True
    supports_online: bool = True
    index_id: int = 2
    is_disabled: bool = False


def quote_mssql_ident(identifier: str) -> str:
    """Safely bracket a SQL Server identifier, escaping closing brackets (QUOTENAME equivalent)."""
    if not isinstance(identifier, str) or not identifier or not identifier.strip():
        raise ValueError("SQL Server identifier must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in identifier):
        raise ValueError("SQL Server identifier must not contain control characters or null bytes")
    if len(identifier) > MSSQL_MAX_IDENTIFIER_LEN:
        raise ValueError(
            f"SQL Server identifier exceeds maximum length of {MSSQL_MAX_IDENTIFIER_LEN} characters"
        )
    escaped = identifier.replace("]", "]]")
    return f"[{escaped}]"


def _partition_clause(candidate: IndexFragmentationCandidate) -> str:
    if not candidate.is_partitioned:
        return ""
    if candidate.partition_number < 1:
        raise ValueError(f"partition_number must be >= 1 for partitioned indexes (got {candidate.partition_number})")
    return f" PARTITION = {candidate.partition_number}"


def _build_reorg_statement(
    candidate: IndexFragmentationCandidate,
    lock_timeout_ms: int,
) -> str:
    assert candidate.index_name is not None
    idx = quote_mssql_ident(candidate.index_name)
    tbl = f"{quote_mssql_ident(candidate.schema_name)}.{quote_mssql_ident(candidate.table_name)}"
    partition_clause = _partition_clause(candidate)
    return (
        f"SET LOCK_TIMEOUT {lock_timeout_ms};\n"
        f"ALTER INDEX {idx} ON {tbl} REORGANIZE{partition_clause};"
    )


def _build_rebuild_statement(
    candidate: IndexFragmentationCandidate,
    *,
    online: bool,
    maxdop: int,
    lock_timeout_ms: int,
    sort_in_tempdb: bool,
    wait_at_low_priority: bool = True,
    max_duration_minutes: int = 1,
    abort_after_wait: str = "SELF",
) -> str:
    assert candidate.index_name is not None
    idx = quote_mssql_ident(candidate.index_name)
    tbl = f"{quote_mssql_ident(candidate.schema_name)}.{quote_mssql_ident(candidate.table_name)}"
    use_online = online and candidate.supports_online

    if use_online and wait_at_low_priority:
        abort_mode = abort_after_wait.upper()
        online_option = (
            "ONLINE = ON "
            f"(WAIT_AT_LOW_PRIORITY (MAX_DURATION = {max_duration_minutes} MINUTES, "
            f"ABORT_AFTER_WAIT = {abort_mode}))"
        )
    elif use_online:
        online_option = "ONLINE = ON"
    else:
        online_option = "ONLINE = OFF"

    options: list[str] = [
        online_option,
        f"MAXDOP = {maxdop}",
    ]
    if sort_in_tempdb:
        options.append("SORT_IN_TEMPDB = ON")

    partition_clause = _partition_clause(candidate)
    return (
        f"SET LOCK_TIMEOUT {lock_timeout_ms};\n"
        f"ALTER INDEX {idx} ON {tbl} REBUILD{partition_clause} WITH ({', '.join(options)});"
    )


def plan_index_maintenance(
    instance: str,
    candidates: list[IndexFragmentationCandidate],
    thresholds: MssqlIndexMaintenanceThresholds,
    *,
    online: bool | None = None,
    maxdop: int | None = None,
    lock_timeout_ms: int | None = None,
    sort_in_tempdb: bool | None = None,
    wait_at_low_priority: bool | None = None,
    max_duration_minutes: int | None = None,
    abort_after_wait: str | None = None,
    dry_run: bool = True,
) -> list[MaintenanceAction]:
    """Classify each index candidate into NOOP, REORGANIZE, or REBUILD with safe T-SQL."""
    eff_online = thresholds.default_online if online is None else online
    eff_maxdop = thresholds.default_maxdop if maxdop is None else maxdop
    eff_lock_timeout = thresholds.default_lock_timeout_ms if lock_timeout_ms is None else lock_timeout_ms
    eff_sort_tempdb = thresholds.default_sort_in_tempdb if sort_in_tempdb is None else sort_in_tempdb
    eff_wait_low_prio = (
        thresholds.default_wait_at_low_priority if wait_at_low_priority is None else wait_at_low_priority
    )
    eff_max_duration_min = (
        thresholds.default_max_duration_minutes if max_duration_minutes is None else max_duration_minutes
    )
    eff_abort_after_wait = (
        thresholds.default_abort_after_wait if abort_after_wait is None else abort_after_wait
    ).upper()

    if eff_maxdop < 0:
        raise ValueError("maxdop must be >= 0")
    if eff_lock_timeout <= 0:
        raise ValueError("lock_timeout_ms must be > 0")
    if eff_max_duration_min < 1:
        raise ValueError("max_duration_minutes must be >= 1")
    if eff_abort_after_wait not in VALID_ABORT_AFTER_WAIT:
        raise ValueError(
            f"abort_after_wait must be one of {sorted(VALID_ABORT_AFTER_WAIT)} (got {eff_abort_after_wait!r})"
        )

    actions: list[MaintenanceAction] = []

    for c in candidates:
        # Validate table/db identifiers upfront to prevent control-character or syntax injection.
        quote_mssql_ident(c.database_name)
        quote_mssql_ident(c.schema_name)
        quote_mssql_ident(c.table_name)

        base_meta = {
            "avg_fragmentation_pct": round(c.avg_fragmentation_pct, 2),
            "page_count": c.page_count,
            "index_id": c.index_id,
            "index_type": c.index_type,
            "partition_number": c.partition_number,
            "allow_page_locks": c.allow_page_locks,
            "is_disabled": c.is_disabled,
        }

        # Guard 1: Exclude HEAPs (index_id = 0) and unnamed index entries
        is_heap_or_unnamed = (
            c.index_id <= 0
            or c.index_type.strip().upper() == "HEAP"
            or c.index_name is None
            or not c.index_name.strip()
        )
        if is_heap_or_unnamed:
            actions.append(
                MaintenanceAction(
                    engine=Engine.MSSQL,
                    instance=instance,
                    database=c.database_name,
                    schema_name=c.schema_name,
                    object_name=c.table_name,
                    index_name=None,
                    action_type=MaintenanceActionType.NOOP,
                    sql_statement="",
                    reason=(
                        "Skipped: HEAP or unnamed index (index_id=0) does not support ALTER INDEX; "
                        "evaluate adding a clustered index or running ALTER TABLE ... REBUILD offline."
                    ),
                    dry_run=dry_run,
                    severity=Severity.INFO,
                    metadata={**base_meta, "skipped_reason": "heap_or_unnamed"},
                )
            )
            continue

        assert c.index_name is not None
        quote_mssql_ident(c.index_name)

        # Guard 2: Exclude disabled indexes (REBUILD would unexpectedly re-enable them)
        if c.is_disabled:
            actions.append(
                MaintenanceAction(
                    engine=Engine.MSSQL,
                    instance=instance,
                    database=c.database_name,
                    schema_name=c.schema_name,
                    object_name=c.table_name,
                    index_name=c.index_name,
                    action_type=MaintenanceActionType.NOOP,
                    sql_statement="",
                    reason=(
                        "Skipped: index is disabled (is_disabled = 1); "
                        "ALTER INDEX REBUILD is suppressed to avoid unexpectedly re-enabling a disabled index."
                    ),
                    dry_run=dry_run,
                    severity=Severity.INFO,
                    metadata={**base_meta, "skipped_reason": "disabled_index"},
                )
            )
            continue

        if c.page_count < thresholds.min_page_count:
            actions.append(
                MaintenanceAction(
                    engine=Engine.MSSQL,
                    instance=instance,
                    database=c.database_name,
                    schema_name=c.schema_name,
                    object_name=c.table_name,
                    index_name=c.index_name,
                    action_type=MaintenanceActionType.NOOP,
                    sql_statement="",
                    reason=(
                        f"Skipped: page_count={c.page_count} is below min_page_count="
                        f"{thresholds.min_page_count}"
                    ),
                    dry_run=dry_run,
                    severity=Severity.OK,
                    metadata=base_meta,
                )
            )
            continue

        if c.avg_fragmentation_pct < thresholds.reorg_min_fragmentation_pct:
            actions.append(
                MaintenanceAction(
                    engine=Engine.MSSQL,
                    instance=instance,
                    database=c.database_name,
                    schema_name=c.schema_name,
                    object_name=c.table_name,
                    index_name=c.index_name,
                    action_type=MaintenanceActionType.NOOP,
                    sql_statement="",
                    reason=(
                        f"Skipped: fragmentation={c.avg_fragmentation_pct:.1f}% is below "
                        f"reorg threshold ({thresholds.reorg_min_fragmentation_pct:.1f}%)"
                    ),
                    dry_run=dry_run,
                    severity=Severity.OK,
                    metadata=base_meta,
                )
            )
            continue

        # Between REORG and REBUILD thresholds
        if c.avg_fragmentation_pct < thresholds.rebuild_min_fragmentation_pct:
            if c.allow_page_locks:
                sql = _build_reorg_statement(c, lock_timeout_ms=eff_lock_timeout)
                actions.append(
                    MaintenanceAction(
                        engine=Engine.MSSQL,
                        instance=instance,
                        database=c.database_name,
                        schema_name=c.schema_name,
                        object_name=c.table_name,
                        index_name=c.index_name,
                        action_type=MaintenanceActionType.REORGANIZE,
                        sql_statement=sql,
                        reason=(
                            f"Fragmentation {c.avg_fragmentation_pct:.1f}% across {c.page_count} pages "
                            f"falls in REORGANIZE band [{thresholds.reorg_min_fragmentation_pct:.0f}%, "
                            f"{thresholds.rebuild_min_fragmentation_pct:.0f}%)"
                        ),
                        dry_run=dry_run,
                        severity=Severity.INFO,
                        metadata=base_meta,
                    )
                )
            else:
                # SQL Server refuses ALTER INDEX REORGANIZE when ALLOW_PAGE_LOCKS = OFF
                sql = _build_rebuild_statement(
                    c,
                    online=eff_online,
                    maxdop=eff_maxdop,
                    lock_timeout_ms=eff_lock_timeout,
                    sort_in_tempdb=eff_sort_tempdb,
                    wait_at_low_priority=eff_wait_low_prio,
                    max_duration_minutes=eff_max_duration_min,
                    abort_after_wait=eff_abort_after_wait,
                )
                use_online = eff_online and c.supports_online
                actions.append(
                    MaintenanceAction(
                        engine=Engine.MSSQL,
                        instance=instance,
                        database=c.database_name,
                        schema_name=c.schema_name,
                        object_name=c.table_name,
                        index_name=c.index_name,
                        action_type=MaintenanceActionType.REBUILD,
                        sql_statement=sql,
                        reason=(
                            f"Promoted to REBUILD: fragmentation {c.avg_fragmentation_pct:.1f}% "
                            "and index has ALLOW_PAGE_LOCKS = OFF (REORGANIZE unsupported)"
                        ),
                        dry_run=dry_run,
                        severity=Severity.WARNING,
                        metadata={
                            **base_meta,
                            "promoted_from_reorg": True,
                            "online_effective": use_online,
                            "wait_at_low_priority_effective": use_online and eff_wait_low_prio,
                        },
                    )
                )
            continue

        # >= REBUILD threshold
        sql = _build_rebuild_statement(
            c,
            online=eff_online,
            maxdop=eff_maxdop,
            lock_timeout_ms=eff_lock_timeout,
            sort_in_tempdb=eff_sort_tempdb,
            wait_at_low_priority=eff_wait_low_prio,
            max_duration_minutes=eff_max_duration_min,
            abort_after_wait=eff_abort_after_wait,
        )
        use_online = eff_online and c.supports_online
        actions.append(
            MaintenanceAction(
                engine=Engine.MSSQL,
                instance=instance,
                database=c.database_name,
                schema_name=c.schema_name,
                object_name=c.table_name,
                index_name=c.index_name,
                action_type=MaintenanceActionType.REBUILD,
                sql_statement=sql,
                reason=(
                    f"Fragmentation {c.avg_fragmentation_pct:.1f}% across {c.page_count} pages "
                    f"meets/exceeds REBUILD threshold ({thresholds.rebuild_min_fragmentation_pct:.0f}%)"
                ),
                dry_run=dry_run,
                severity=Severity.WARNING,
                metadata={
                    **base_meta,
                    "online_effective": use_online,
                    "wait_at_low_priority_effective": use_online and eff_wait_low_prio,
                },
            )
        )

    return actions


def render_maintenance_script(actions: list[MaintenanceAction]) -> str:
    """Render executable or dry-run annotated T-SQL script from planned actions."""
    executable = [a for a in actions if a.action_type != MaintenanceActionType.NOOP]
    if not executable:
        return "-- No index maintenance actions required."

    lines: list[str] = [
        "-- Automated SQL Server Index Maintenance Plan",
        f"-- Mode: {'DRY-RUN (review only)' if executable[0].dry_run else 'EXECUTE'}",
        f"-- Total actionable indexes: {len(executable)}",
        "",
    ]
    for action in executable:
        lines.append(f"-- [{action.action_type.value}] {action.database}.{action.schema_name}.{action.object_name}.{action.index_name}")
        lines.append(f"-- Reason: {action.reason}")
        if action.dry_run:
            for stmt_line in action.sql_statement.splitlines():
                lines.append(f"-- DRY_RUN: {stmt_line}")
        else:
            lines.append(f"USE {quote_mssql_ident(action.database)};")
            lines.append(action.sql_statement)
            lines.append("GO")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
