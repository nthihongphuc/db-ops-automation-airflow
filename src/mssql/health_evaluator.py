"""SQL Server instance health evaluator (decoupled from Airflow & DB drivers)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.config import MssqlThresholds
from src.models import Engine, Finding, HealthReport, Severity


@dataclass(frozen=True)
class BlockingChainMetric:
    session_id: int
    blocking_session_id: int
    wait_duration_sec: float
    database_name: str
    wait_type: str = "LCK_M_IX"
    blocker_login_name: str = ""
    head_blocker_session_id: int | None = None
    chain_depth: int = 1


@dataclass(frozen=True)
class DatabaseFileSpaceMetric:
    database_name: str
    logical_name: str
    file_type: str  # "ROWS" or "LOG"
    allocated_mb: float
    used_mb: float
    used_pct: float


@dataclass(frozen=True)
class BackupSlaMetric:
    database_name: str
    recovery_model: str  # "FULL", "BULK_LOGGED", "SIMPLE"
    hours_since_full_backup: float | None
    hours_since_log_backup: float | None = None
    database_state: str = "ONLINE"


@dataclass(frozen=True)
class WaitStatMetric:
    wait_type: str
    wait_time_sec: float
    wait_pct: float


@dataclass(frozen=True)
class MssqlHealthSnapshot:
    """Normalized point-in-time metric snapshot collected from SQL Server DMVs."""

    instance: str
    tempdb_free_pct: float
    tempdb_total_mb: float = 0.0
    tempdb_free_mb: float = 0.0
    pending_memory_grants: int = 0
    blocking_chains: list[BlockingChainMetric] = field(default_factory=list)
    file_spaces: list[DatabaseFileSpaceMetric] = field(default_factory=list)
    backup_slas: list[BackupSlaMetric] = field(default_factory=list)
    top_waits: list[WaitStatMetric] = field(default_factory=list)


def _evaluate_upper(value: float, warn: float, crit: float) -> Severity:
    if value >= crit:
        return Severity.CRITICAL
    if value >= warn:
        return Severity.WARNING
    return Severity.OK


def _evaluate_lower(value: float, warn: float, crit: float) -> Severity:
    if value <= crit:
        return Severity.CRITICAL
    if value <= warn:
        return Severity.WARNING
    return Severity.OK


def _resolve_blocking_chains(chains: list[BlockingChainMetric]) -> list[BlockingChainMetric]:
    """Filter out self-blocking/invalid rows and resolve multi-level head blockers safely."""
    valid = [
        b
        for b in chains
        if b.blocking_session_id > 0 and b.blocking_session_id != b.session_id
    ]
    if not valid:
        return []

    blocker_by_spid = {b.session_id: b.blocking_session_id for b in valid}
    resolved: list[BlockingChainMetric] = []
    for b in valid:
        if b.head_blocker_session_id is not None and b.head_blocker_session_id > 0:
            resolved.append(b)
            continue

        current_blocker = b.blocking_session_id
        depth = 1
        visited = {b.session_id, current_blocker}
        while current_blocker in blocker_by_spid and depth < 32:
            next_blocker = blocker_by_spid[current_blocker]
            if next_blocker in visited:
                break
            visited.add(next_blocker)
            current_blocker = next_blocker
            depth += 1

        resolved.append(
            BlockingChainMetric(
                session_id=b.session_id,
                blocking_session_id=b.blocking_session_id,
                wait_duration_sec=b.wait_duration_sec,
                database_name=b.database_name,
                wait_type=b.wait_type,
                blocker_login_name=b.blocker_login_name,
                head_blocker_session_id=current_blocker,
                chain_depth=depth,
            )
        )
    return resolved


def evaluate_mssql_health(
    snapshot: MssqlHealthSnapshot,
    thresholds: MssqlThresholds,
) -> HealthReport:
    """Evaluate a SQL Server metric snapshot against configured DBA thresholds."""
    findings: list[Finding] = []
    inst = snapshot.instance

    # 1. Blocking chains (self-blocking excluded, multi-level head blockers resolved)
    active_chains = _resolve_blocking_chains(snapshot.blocking_chains)
    if active_chains:
        longest = max(active_chains, key=lambda b: b.wait_duration_sec)
        head_spid = longest.head_blocker_session_id or longest.blocking_session_id
        dur_sev = _evaluate_upper(
            longest.wait_duration_sec,
            thresholds.blocking.warning_duration_sec,
            thresholds.blocking.critical_duration_sec,
        )
        if dur_sev >= Severity.WARNING:
            chain_detail = (
                f" (head blocker SPID {head_spid}, depth={longest.chain_depth})"
                if head_spid != longest.blocking_session_id
                else ""
            )
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=inst,
                    category="blocking",
                    metric_name="max_blocking_duration_sec",
                    severity=dur_sev,
                    summary=(
                        f"Session {longest.session_id} blocked by SPID {longest.blocking_session_id}"
                        f"{chain_detail} for {longest.wait_duration_sec:.1f}s "
                        f"on [{longest.database_name}] ({longest.wait_type})"
                    ),
                    observed_value=round(longest.wait_duration_sec, 2),
                    threshold_value=(
                        thresholds.blocking.critical_duration_sec
                        if dur_sev == Severity.CRITICAL
                        else thresholds.blocking.warning_duration_sec
                    ),
                    object_name=longest.database_name,
                    remediation=(
                        f"Inspect head blocker SPID {head_spid} via sys.dm_exec_requests / "
                        "sys.dm_tran_session_transactions; verify open transactions and missing indexes."
                    ),
                    metadata={
                        "blocked_session_id": longest.session_id,
                        "immediate_blocker_spid": longest.blocking_session_id,
                        "head_blocker_spid": head_spid,
                        "chain_depth": longest.chain_depth,
                        "wait_type": longest.wait_type,
                        "blocker_login": longest.blocker_login_name,
                    },
                )
            )

        blocked_count = len(active_chains)
        cnt_sev = _evaluate_upper(
            blocked_count,
            thresholds.blocking.warning_blocked_sessions,
            thresholds.blocking.critical_blocked_sessions,
        )
        if cnt_sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=inst,
                    category="blocking",
                    metric_name="blocked_session_count",
                    severity=cnt_sev,
                    summary=f"{blocked_count} sessions currently blocked on {inst}",
                    observed_value=blocked_count,
                    threshold_value=(
                        thresholds.blocking.critical_blocked_sessions
                        if cnt_sev == Severity.CRITICAL
                        else thresholds.blocking.warning_blocked_sessions
                    ),
                    remediation="Identify common head blocker SPID and review lock escalation or uncommitted transactions.",
                )
            )

    # 2. TempDB free space %
    tempdb_sev = _evaluate_lower(
        snapshot.tempdb_free_pct,
        thresholds.tempdb.warning_free_pct,
        thresholds.tempdb.critical_free_pct,
    )
    if tempdb_sev >= Severity.WARNING:
        findings.append(
            Finding(
                engine=Engine.MSSQL,
                instance=inst,
                category="tempdb",
                metric_name="tempdb_free_pct",
                severity=tempdb_sev,
                summary=(
                    f"TempDB free space critically low at {snapshot.tempdb_free_pct:.1f}% "
                    f"({snapshot.tempdb_free_mb:.0f} MB free / {snapshot.tempdb_total_mb:.0f} MB total)"
                ),
                observed_value=round(snapshot.tempdb_free_pct, 2),
                threshold_value=(
                    thresholds.tempdb.critical_free_pct
                    if tempdb_sev == Severity.CRITICAL
                    else thresholds.tempdb.warning_free_pct
                ),
                object_name="tempdb",
                remediation=(
                    "Check sys.dm_db_session_space_usage and version store usage for spills, "
                    "large temp tables, or long-running snapshot transactions."
                ),
            )
        )

    # 3. Database data & log file space usage
    for file_metric in snapshot.file_spaces:
        is_log = file_metric.file_type.upper() == "LOG"
        warn_pct = thresholds.storage.log_warning_used_pct if is_log else thresholds.storage.warning_used_pct
        crit_pct = thresholds.storage.log_critical_used_pct if is_log else thresholds.storage.critical_used_pct
        space_sev = _evaluate_upper(file_metric.used_pct, warn_pct, crit_pct)
        if space_sev >= Severity.WARNING:
            metric_key = "log_file_used_pct" if is_log else "data_file_used_pct"
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=inst,
                    category="storage",
                    metric_name=metric_key,
                    severity=space_sev,
                    summary=(
                        f"{file_metric.file_type} file '{file_metric.logical_name}' in [{file_metric.database_name}] "
                        f"is {file_metric.used_pct:.1f}% full ({file_metric.used_mb:.0f}/{file_metric.allocated_mb:.0f} MB)"
                    ),
                    observed_value=round(file_metric.used_pct, 2),
                    threshold_value=crit_pct if space_sev == Severity.CRITICAL else warn_pct,
                    object_name=f"{file_metric.database_name}.{file_metric.logical_name}",
                    remediation=(
                        "Inspect log_reuse_wait_desc in sys.databases and verify log backup cadence."
                        if is_log
                        else "Pre-grow data file during maintenance window or archive historical partitions."
                    ),
                )
            )

    # 4. Full & Transaction Log backup SLA compliance (ONLINE non-tempdb databases only)
    eligible_backup_slas = [
        sla
        for sla in snapshot.backup_slas
        if sla.database_name.strip().lower() != "tempdb"
        and sla.database_state.strip().upper() == "ONLINE"
    ]
    for sla in eligible_backup_slas:
        if sla.hours_since_full_backup is None:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=inst,
                    category="backup_sla",
                    metric_name="full_backup_age_hours",
                    severity=Severity.CRITICAL,
                    summary=f"Database [{sla.database_name}] has NO recorded full backup in msdb",
                    observed_value=None,
                    threshold_value=thresholds.backup_sla.full_backup_critical_hours,
                    object_name=sla.database_name,
                    remediation="Trigger an immediate FULL backup and verify scheduled backup job status.",
                )
            )
        else:
            full_sev = _evaluate_upper(
                sla.hours_since_full_backup,
                thresholds.backup_sla.full_backup_warning_hours,
                thresholds.backup_sla.full_backup_critical_hours,
            )
            if full_sev >= Severity.WARNING:
                findings.append(
                    Finding(
                        engine=Engine.MSSQL,
                        instance=inst,
                        category="backup_sla",
                        metric_name="full_backup_age_hours",
                        severity=full_sev,
                        summary=(
                            f"Database [{sla.database_name}] last FULL backup was "
                            f"{sla.hours_since_full_backup:.1f}h ago"
                        ),
                        observed_value=round(sla.hours_since_full_backup, 2),
                        threshold_value=(
                            thresholds.backup_sla.full_backup_critical_hours
                            if full_sev == Severity.CRITICAL
                            else thresholds.backup_sla.full_backup_warning_hours
                        ),
                        object_name=sla.database_name,
                        remediation="Inspect SQL Agent / backup orchestrator logs and re-run FULL backup.",
                    )
                )

        if sla.recovery_model.upper() in {"FULL", "BULK_LOGGED"}:
            if sla.hours_since_log_backup is None:
                findings.append(
                    Finding(
                        engine=Engine.MSSQL,
                        instance=inst,
                        category="backup_sla",
                        metric_name="log_backup_age_hours",
                        severity=Severity.CRITICAL,
                        summary=(
                            f"Database [{sla.database_name}] ({sla.recovery_model}) has NO recorded "
                            "transaction log backup"
                        ),
                        observed_value=None,
                        threshold_value=thresholds.backup_sla.log_backup_critical_hours,
                        object_name=sla.database_name,
                        remediation="Configure and run scheduled transaction log backups to prevent log growth and protect RPO.",
                    )
                )
            else:
                log_sev = _evaluate_upper(
                    sla.hours_since_log_backup,
                    thresholds.backup_sla.log_backup_warning_hours,
                    thresholds.backup_sla.log_backup_critical_hours,
                )
                if log_sev >= Severity.WARNING:
                    findings.append(
                        Finding(
                            engine=Engine.MSSQL,
                            instance=inst,
                            category="backup_sla",
                            metric_name="log_backup_age_hours",
                            severity=log_sev,
                            summary=(
                                f"Database [{sla.database_name}] last LOG backup was "
                                f"{sla.hours_since_log_backup:.2f}h ago"
                            ),
                            observed_value=round(sla.hours_since_log_backup, 2),
                            threshold_value=(
                                thresholds.backup_sla.log_backup_critical_hours
                                if log_sev == Severity.CRITICAL
                                else thresholds.backup_sla.log_backup_warning_hours
                            ),
                            object_name=sla.database_name,
                            remediation="Verify log backup job health and storage target availability.",
                        )
                    )

    # 5. Pending memory grants
    mg_sev = _evaluate_upper(
        snapshot.pending_memory_grants,
        thresholds.memory_grants.pending_grants_warning,
        thresholds.memory_grants.pending_grants_critical,
    )
    if mg_sev >= Severity.WARNING:
        findings.append(
            Finding(
                engine=Engine.MSSQL,
                instance=inst,
                category="memory_grants",
                metric_name="pending_memory_grants",
                severity=mg_sev,
                summary=(
                    f"{snapshot.pending_memory_grants} queries queued waiting for memory grants "
                    "(RESOURCE_SEMAPHORE pressure)"
                ),
                observed_value=snapshot.pending_memory_grants,
                threshold_value=(
                    thresholds.memory_grants.pending_grants_critical
                    if mg_sev == Severity.CRITICAL
                    else thresholds.memory_grants.pending_grants_warning
                ),
                remediation=(
                    "Run sql/mssql/memory_grant_analysis.sql to identify oversized grants, "
                    "stale statistics, or hash/sort spills; consider Resource Governor workload limits."
                ),
            )
        )

    # 6. Flag high-impact wait types if dominant
    for wait in snapshot.top_waits:
        if wait.wait_type == "RESOURCE_SEMAPHORE" and wait.wait_pct >= 10.0:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=inst,
                    category="wait_stats",
                    metric_name="dominant_resource_semaphore_wait_pct",
                    severity=Severity.WARNING,
                    summary=(
                        f"RESOURCE_SEMAPHORE accounts for {wait.wait_pct:.1f}% of non-benign waits "
                        f"({wait.wait_time_sec:.1f}s)"
                    ),
                    observed_value=round(wait.wait_pct, 2),
                    threshold_value=10.0,
                    object_name=wait.wait_type,
                    remediation="Review memory grant report and check for underestimated/overestimated sort & hash operators.",
                )
            )

    metrics_summary: dict[str, Any] = {
        "tempdb_free_pct": round(snapshot.tempdb_free_pct, 2),
        "blocked_sessions": len(active_chains),
        "max_blocking_duration_sec": (
            round(max(b.wait_duration_sec for b in active_chains), 2)
            if active_chains
            else 0.0
        ),
        "max_blocking_chain_depth": (
            max(b.chain_depth for b in active_chains) if active_chains else 0
        ),
        "pending_memory_grants": snapshot.pending_memory_grants,
        "databases_checked": len(eligible_backup_slas),
        "top_wait": snapshot.top_waits[0].wait_type if snapshot.top_waits else "NONE",
    }

    return HealthReport(
        engine=Engine.MSSQL,
        instance=inst,
        findings=findings,
        metrics_summary=metrics_summary,
    )
