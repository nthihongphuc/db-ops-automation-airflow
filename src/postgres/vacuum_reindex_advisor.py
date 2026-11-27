"""PostgreSQL VACUUM (ANALYZE), invalid-index remediation, and REINDEX CONCURRENTLY advisor."""

from __future__ import annotations

from dataclasses import dataclass

from src.config import PostgresThresholds
from src.models import Engine, MaintenanceAction, MaintenanceActionType, Severity


@dataclass(frozen=True)
class PostgresTableBloatCandidate:
    """Row from pg_stat_user_tables for dead-tuple & autovacuum staleness review."""

    database_name: str
    schema_name: str
    table_name: str
    n_live_tup: int
    n_dead_tup: int
    total_size_mb: float
    hours_since_vacuum: float | None = None
    relkind: str = "r"

    @property
    def dead_tuple_ratio_pct(self) -> float:
        total = self.n_live_tup + self.n_dead_tup
        if total <= 0:
            return 0.0
        return round(100.0 * self.n_dead_tup / total, 2)


@dataclass(frozen=True)
class PostgresIndexCandidate:
    """Row from pg_index + pg_class + bloat estimator for leaf index review."""

    database_name: str
    schema_name: str
    table_name: str
    index_name: str
    index_size_mb: float
    is_valid: bool = True
    index_method: str = "btree"
    estimated_bloat_pct: float = 0.0
    is_primary: bool = False
    relkind: str = "i"
    is_constraint_backed: bool = False
    index_def: str = ""


def quote_pg_ident(identifier: str) -> str:
    """Safely double-quote a PostgreSQL identifier, escaping embedded double quotes."""
    if not isinstance(identifier, str) or not identifier or not identifier.strip():
        raise ValueError("PostgreSQL identifier must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in identifier):
        raise ValueError("PostgreSQL identifier must not contain control characters or null bytes")
    escaped = identifier.replace('"', '""')
    return f'"{escaped}"'


def advise_postgres_maintenance(
    instance: str,
    tables: list[PostgresTableBloatCandidate],
    indexes: list[PostgresIndexCandidate],
    thresholds: PostgresThresholds,
    *,
    dry_run: bool = True,
) -> list[MaintenanceAction]:
    """Generate safe VACUUM (ANALYZE), invalid-index drop advisories, and REINDEX CONCURRENTLY plans."""
    actions: list[MaintenanceAction] = []
    vac_cfg = thresholds.vacuum_advisor
    reidx_cfg = thresholds.reindex_advisor

    # 1. Table dead-tuple bloat & stale autovacuum (leaf ordinary tables relkind='r' only)
    for tbl in tables:
        if tbl.relkind != "r":
            # Exclude partitioned parent tables ('p') and non-heap relations in favor of leaf partitions
            continue

        ratio = tbl.dead_tuple_ratio_pct
        qualified_table = f"{quote_pg_ident(tbl.schema_name)}.{quote_pg_ident(tbl.table_name)}"
        is_large_enough = (
            tbl.n_live_tup >= vac_cfg.min_live_tuples
            or tbl.n_dead_tup >= vac_cfg.min_dead_tuples_for_vacuum
        )
        ratio_exceeded = ratio >= vac_cfg.dead_tuple_ratio_warning_pct
        stale_vacuum = (
            tbl.hours_since_vacuum is not None
            and tbl.hours_since_vacuum >= vac_cfg.stale_autovacuum_warning_hours
            and tbl.n_dead_tup >= vac_cfg.min_dead_tuples_for_vacuum
        )

        if is_large_enough and (ratio_exceeded or stale_vacuum):
            severity = (
                Severity.CRITICAL
                if ratio >= vac_cfg.dead_tuple_ratio_critical_pct
                else Severity.WARNING
            )
            reasons: list[str] = []
            if ratio_exceeded:
                reasons.append(f"dead_tuple_ratio={ratio:.1f}% ({tbl.n_dead_tup:,} dead tuples)")
            if stale_vacuum and tbl.hours_since_vacuum is not None:
                reasons.append(f"last vacuum {tbl.hours_since_vacuum:.1f}h ago")

            actions.append(
                MaintenanceAction(
                    engine=Engine.POSTGRES,
                    instance=instance,
                    database=tbl.database_name,
                    schema_name=tbl.schema_name,
                    object_name=tbl.table_name,
                    action_type=MaintenanceActionType.VACUUM_ANALYZE,
                    sql_statement=f"VACUUM (ANALYZE) {qualified_table};",
                    reason="; ".join(reasons),
                    dry_run=dry_run,
                    severity=severity,
                    metadata={
                        "dead_tuple_ratio_pct": ratio,
                        "n_live_tup": tbl.n_live_tup,
                        "n_dead_tup": tbl.n_dead_tup,
                        "total_size_mb": tbl.total_size_mb,
                        "relkind": tbl.relkind,
                    },
                )
            )

    # 2. Invalid leaf indexes & bloated valid leaf indexes (relkind='i' only)
    for idx in indexes:
        if idx.relkind != "i":
            # Exclude partitioned parent indexes ('I'): REINDEX INDEX CONCURRENTLY cannot target them
            continue

        qualified_idx = f"{quote_pg_ident(idx.schema_name)}.{quote_pg_ident(idx.index_name)}"
        # Validate table identifier too so unsafe names never reach rendered comments
        quote_pg_ident(idx.table_name)

        if not idx.is_valid:
            # CRITICAL PG GUARDRAIL: REINDEX INDEX CONCURRENTLY fails on invalid indexes left
            # behind by a failed CREATE INDEX CONCURRENTLY (and on leftover *_ccnew indexes).
            constraint_backed = idx.is_primary or idx.is_constraint_backed
            if constraint_backed:
                sql_stmt = (
                    f"-- MANUAL REVIEW REQUIRED: invalid constraint-backed index {qualified_idx}; "
                    "inspect pg_constraint and pg_get_indexdef(), then recreate via CREATE UNIQUE INDEX CONCURRENTLY "
                    "and ALTER TABLE ... ADD CONSTRAINT ... USING INDEX."
                )
                reason = (
                    "Index is marked INVALID in pg_index and backs a PRIMARY/UNIQUE constraint; "
                    "do NOT run REINDEX INDEX CONCURRENTLY or bare DROP INDEX CONCURRENTLY—remediate via "
                    "manual constraint swap."
                )
            else:
                sql_stmt = f"DROP INDEX CONCURRENTLY {qualified_idx};"
                reason = (
                    "Index is marked INVALID in pg_index (likely from an interrupted CREATE/REINDEX CONCURRENTLY); "
                    "REINDEX INDEX CONCURRENTLY fails on invalid indexes—capture pg_get_indexdef(), "
                    "run DROP INDEX CONCURRENTLY, and recreate with CREATE INDEX CONCURRENTLY if still needed."
                )

            actions.append(
                MaintenanceAction(
                    engine=Engine.POSTGRES,
                    instance=instance,
                    database=idx.database_name,
                    schema_name=idx.schema_name,
                    object_name=idx.table_name,
                    index_name=idx.index_name,
                    action_type=MaintenanceActionType.DROP_INVALID_INDEX,
                    sql_statement=sql_stmt,
                    reason=reason,
                    dry_run=dry_run,
                    severity=Severity.CRITICAL,
                    metadata={
                        "is_valid": False,
                        "is_constraint_backed": constraint_backed,
                        "requires_manual_recreate_check": True,
                        "index_size_mb": idx.index_size_mb,
                        "index_method": idx.index_method,
                        "relkind": idx.relkind,
                        "index_def": idx.index_def,
                    },
                )
            )
            continue

        if (
            idx.index_size_mb >= reidx_cfg.min_index_size_mb
            and idx.estimated_bloat_pct >= reidx_cfg.bloat_ratio_warning_pct
        ):
            sev = (
                Severity.CRITICAL
                if idx.estimated_bloat_pct >= reidx_cfg.bloat_ratio_critical_pct
                else Severity.WARNING
            )
            actions.append(
                MaintenanceAction(
                    engine=Engine.POSTGRES,
                    instance=instance,
                    database=idx.database_name,
                    schema_name=idx.schema_name,
                    object_name=idx.table_name,
                    index_name=idx.index_name,
                    action_type=MaintenanceActionType.REINDEX_CONCURRENTLY,
                    sql_statement=f"REINDEX INDEX CONCURRENTLY {qualified_idx};",
                    reason=(
                        f"Valid leaf index size {idx.index_size_mb:.1f} MB with estimated bloat "
                        f"{idx.estimated_bloat_pct:.1f}% (>= {reidx_cfg.bloat_ratio_warning_pct:.0f}%)"
                    ),
                    dry_run=dry_run,
                    severity=sev,
                    metadata={
                        "is_valid": True,
                        "estimated_bloat_pct": idx.estimated_bloat_pct,
                        "index_size_mb": idx.index_size_mb,
                        "index_method": idx.index_method,
                        "relkind": idx.relkind,
                    },
                )
            )

    return actions


def render_pg_maintenance_script(actions: list[MaintenanceAction]) -> str:
    """Render advisory or executable PostgreSQL maintenance script (must run outside tx blocks)."""
    if not actions:
        return "-- No PostgreSQL VACUUM or REINDEX actions recommended."

    lines: list[str] = [
        "-- Automated PostgreSQL Vacuum & Reindex Advisor Script",
        "-- NOTE: Execute with autocommit enabled (VACUUM, DROP INDEX CONCURRENTLY, and REINDEX CONCURRENTLY cannot run inside a transaction block).",
        f"-- Mode: {'DRY-RUN (advisory)' if actions[0].dry_run else 'EXECUTE'}",
        f"-- Total recommendations: {len(actions)}",
        "",
    ]
    for action in actions:
        target = (
            f"{action.schema_name}.{action.index_name}"
            if action.index_name
            else f"{action.schema_name}.{action.object_name}"
        )
        lines.append(f"-- [{action.severity.value}] [{action.action_type.value}] {action.database}: {target}")
        lines.append(f"-- Reason: {action.reason}")
        if action.dry_run:
            if action.sql_statement.lstrip().startswith("--"):
                lines.append(action.sql_statement)
            else:
                lines.append(f"-- DRY_RUN: {action.sql_statement}")
        else:
            lines.append(action.sql_statement)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# Backwards-compatible alias for CLI and external callers
plan_postgres_maintenance = advise_postgres_maintenance

