"""SQL Server memory grant & RESOURCE_SEMAPHORE analyzer and Markdown report builder."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.config import MssqlMemoryGrantThresholds
from src.models import Engine, Finding, HealthReport, Severity


@dataclass(frozen=True)
class ResourceSemaphoreSnapshot:
    """Snapshot of a single row from sys.dm_exec_query_resource_semaphores."""

    resource_semaphore_id: int
    pool_id: int
    target_memory_mb: float
    available_memory_mb: float
    granted_memory_mb: float
    used_memory_mb: float
    grantee_count: int
    waiter_count: int
    timeout_error_count: int = 0
    forced_grant_count: int = 0

    @property
    def available_memory_pct(self) -> float:
        if self.target_memory_mb is None or self.target_memory_mb <= 0:
            return 0.0
        avail = self.available_memory_mb if self.available_memory_mb is not None else 0.0
        return round(100.0 * avail / self.target_memory_mb, 2)


@dataclass(frozen=True)
class MemoryGrantEntry:
    """Snapshot of a single row from sys.dm_exec_query_memory_grants."""

    session_id: int
    database_name: str
    login_name: str
    requested_memory_mb: float | None
    granted_memory_mb: float | None = None
    used_memory_mb: float | None = None
    max_used_memory_mb: float | None = None
    ideal_memory_mb: float | None = None
    dop: int = 1
    wait_order: int | None = None
    wait_time_sec: float | None = 0.0
    sql_preview: str = ""
    grant_time: str | None = None

    @property
    def is_pending(self) -> bool:
        """True when grant_time/granted_memory_kb is NULL or queued with zero granted memory."""
        if self.granted_memory_mb is None:
            return True
        return self.granted_memory_mb <= 0 and (self.wait_order is not None or self.grant_time is None)

    @property
    def used_to_granted_ratio(self) -> float | None:
        if self.granted_memory_mb is None or self.granted_memory_mb <= 0:
            return None
        used = self.used_memory_mb if self.used_memory_mb is not None else 0.0
        max_used = self.max_used_memory_mb if self.max_used_memory_mb is not None else 0.0
        peak_used = max(used, max_used)
        return round(peak_used / self.granted_memory_mb, 4)


@dataclass
class MemoryGrantAnalysisResult:
    """Structured result containing HealthReport plus categorized offending grants."""

    report: HealthReport
    semaphores: list[ResourceSemaphoreSnapshot] = field(default_factory=list)
    pending_grants: list[MemoryGrantEntry] = field(default_factory=list)
    oversized_grants: list[MemoryGrantEntry] = field(default_factory=list)
    underutilized_grants: list[MemoryGrantEntry] = field(default_factory=list)


def evaluate_memory_grants(
    instance: str,
    semaphores: list[ResourceSemaphoreSnapshot],
    grants: list[MemoryGrantEntry],
    thresholds: MssqlMemoryGrantThresholds,
) -> MemoryGrantAnalysisResult:
    """Analyze SQL Server resource semaphores and active/queued query memory grants."""
    findings: list[Finding] = []
    pending_grants: list[MemoryGrantEntry] = []
    oversized_grants: list[MemoryGrantEntry] = []
    underutilized_grants: list[MemoryGrantEntry] = []

    # 1. Semaphore health checks
    total_waiters = 0
    for sem in semaphores:
        total_waiters += sem.waiter_count
        sem_label = f"pool_{sem.pool_id}_sem_{sem.resource_semaphore_id}"

        if sem.waiter_count >= thresholds.pending_grants_critical:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="semaphore_waiter_count",
                    severity=Severity.CRITICAL,
                    summary=(
                        f"RESOURCE_SEMAPHORE starvation on {sem_label}: {sem.waiter_count} waiting queries "
                        f"({sem.available_memory_mb:.0f} MB available / {sem.target_memory_mb:.0f} MB target)"
                    ),
                    observed_value=sem.waiter_count,
                    threshold_value=thresholds.pending_grants_critical,
                    object_name=sem_label,
                    remediation=(
                        "Identify top memory-holding SPIDs, inspect bad cardinality estimates, "
                        "and cap concurrent heavy reporting queries via Resource Governor."
                    ),
                )
            )
        elif sem.waiter_count >= thresholds.pending_grants_warning:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="semaphore_waiter_count",
                    severity=Severity.WARNING,
                    summary=(
                        f"RESOURCE_SEMAPHORE queueing on {sem_label}: {sem.waiter_count} waiting query(ies)"
                    ),
                    observed_value=sem.waiter_count,
                    threshold_value=thresholds.pending_grants_warning,
                    object_name=sem_label,
                    remediation="Monitor queued grants and tune large sort/hash operators.",
                )
            )

        if sem.timeout_error_count > 0 or sem.forced_grant_count > 0:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="semaphore_timeouts_or_forced_grants",
                    severity=Severity.CRITICAL,
                    summary=(
                        f"{sem_label} recorded {sem.timeout_error_count} timeout error(s) "
                        f"and {sem.forced_grant_count} forced grant(s)"
                    ),
                    observed_value={
                        "timeout_error_count": sem.timeout_error_count,
                        "forced_grant_count": sem.forced_grant_count,
                    },
                    threshold_value=0,
                    object_name=sem_label,
                    remediation="Investigate Error 8645 memory grant timeouts and add memory or reduce max grant percent.",
                )
            )

        avail_pct = sem.available_memory_pct
        if sem.target_memory_mb > 0 and avail_pct <= thresholds.semaphore_available_critical_pct:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="semaphore_available_memory_pct",
                    severity=Severity.CRITICAL,
                    summary=f"{sem_label} available workspace memory depleted to {avail_pct:.1f}%",
                    observed_value=avail_pct,
                    threshold_value=thresholds.semaphore_available_critical_pct,
                    object_name=sem_label,
                    remediation="Check active granted_memory_mb hogs and verify max server memory setting.",
                )
            )
        elif sem.target_memory_mb > 0 and avail_pct <= thresholds.semaphore_available_warning_pct:
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="semaphore_available_memory_pct",
                    severity=Severity.WARNING,
                    summary=f"{sem_label} available workspace memory low at {avail_pct:.1f}%",
                    observed_value=avail_pct,
                    threshold_value=thresholds.semaphore_available_warning_pct,
                    object_name=sem_label,
                    remediation="Track concurrent analytical queries and review Query Store memory grant feedback.",
                )
            )

    # 2. Individual query grant analysis
    for grant in grants:
        if grant.is_pending:
            pending_grants.append(grant)
            continue

        granted_mb = grant.granted_memory_mb or 0.0
        peak_used_mb = max(grant.used_memory_mb or 0.0, grant.max_used_memory_mb or 0.0)

        # Oversized grants
        if granted_mb >= thresholds.oversized_grant_critical_mb:
            oversized_grants.append(grant)
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="oversized_memory_grant_mb",
                    severity=Severity.CRITICAL,
                    summary=(
                        f"SPID {grant.session_id} ([{grant.database_name}]) holds critical oversized grant: "
                        f"{granted_mb:.0f} MB (DOP={grant.dop})"
                    ),
                    observed_value=round(granted_mb, 2),
                    threshold_value=thresholds.oversized_grant_critical_mb,
                    object_name=f"spid_{grant.session_id}",
                    remediation=(
                        "Inspect execution plan for excessive row estimates, wide NVARCHAR(MAX) sort keys, "
                        "or missing covering indexes; consider MAX_GRANT_PERCENT hint."
                    ),
                    metadata={"login": grant.login_name, "sql_preview": grant.sql_preview[:120]},
                )
            )
        elif granted_mb >= thresholds.oversized_grant_warning_mb:
            oversized_grants.append(grant)
            findings.append(
                Finding(
                    engine=Engine.MSSQL,
                    instance=instance,
                    category="memory_grants",
                    metric_name="oversized_memory_grant_mb",
                    severity=Severity.WARNING,
                    summary=(
                        f"SPID {grant.session_id} ([{grant.database_name}]) holds large memory grant: "
                        f"{granted_mb:.0f} MB (DOP={grant.dop})"
                    ),
                    observed_value=round(granted_mb, 2),
                    threshold_value=thresholds.oversized_grant_warning_mb,
                    object_name=f"spid_{grant.session_id}",
                    remediation="Review query plan sort/hash operators and update statistics on involved tables.",
                    metadata={"login": grant.login_name, "sql_preview": grant.sql_preview[:120]},
                )
            )

        # Grant waste: low used-to-granted ratio on substantial grants
        ratio = grant.used_to_granted_ratio
        if ratio is not None and granted_mb >= thresholds.min_grant_for_waste_check_mb:
            if ratio <= thresholds.low_used_ratio_critical:
                underutilized_grants.append(grant)
                findings.append(
                    Finding(
                        engine=Engine.MSSQL,
                        instance=instance,
                        category="memory_grants",
                        metric_name="low_used_to_granted_ratio",
                        severity=Severity.CRITICAL,
                        summary=(
                            f"SPID {grant.session_id} severely over-granted: used "
                            f"{peak_used_mb:.0f} MB of "
                            f"{granted_mb:.0f} MB ({ratio * 100:.1f}% utilized)"
                        ),
                        observed_value=ratio,
                        threshold_value=thresholds.low_used_ratio_critical,
                        object_name=f"spid_{grant.session_id}",
                        remediation=(
                            "Update statistics WITH FULLSCAN, inspect parameter sniffing / wide VARCHAR columns, "
                            "and verify SQL Server Memory Grant Feedback is enabled."
                        ),
                        metadata={"database": grant.database_name, "sql_preview": grant.sql_preview[:120]},
                    )
                )
            elif ratio <= thresholds.low_used_ratio_warning:
                underutilized_grants.append(grant)
                findings.append(
                    Finding(
                        engine=Engine.MSSQL,
                        instance=instance,
                        category="memory_grants",
                        metric_name="low_used_to_granted_ratio",
                        severity=Severity.WARNING,
                        summary=(
                            f"SPID {grant.session_id} over-estimated memory grant: used "
                            f"{peak_used_mb:.0f} MB of "
                            f"{granted_mb:.0f} MB ({ratio * 100:.1f}% utilized)"
                        ),
                        observed_value=ratio,
                        threshold_value=thresholds.low_used_ratio_warning,
                        object_name=f"spid_{grant.session_id}",
                        remediation="Check cardinality estimates and column data types in ORDER BY / GROUP BY.",
                        metadata={"database": grant.database_name, "sql_preview": grant.sql_preview[:120]},
                    )
                )

    summary: dict[str, Any] = {
        "semaphore_count": len(semaphores),
        "total_waiters": total_waiters,
        "active_grants": len(grants) - len(pending_grants),
        "pending_grants": len(pending_grants),
        "oversized_grants": len(oversized_grants),
        "underutilized_grants": len(underutilized_grants),
        "total_granted_mb": round(sum((g.granted_memory_mb or 0.0) for g in grants), 2),
    }

    report = HealthReport(
        engine=Engine.MSSQL,
        instance=instance,
        findings=findings,
        metrics_summary=summary,
    )
    return MemoryGrantAnalysisResult(
        report=report,
        semaphores=semaphores,
        pending_grants=pending_grants,
        oversized_grants=oversized_grants,
        underutilized_grants=underutilized_grants,
    )


def render_memory_grant_report(result: MemoryGrantAnalysisResult) -> str:
    """Render a clean, DBA-ready Markdown summary of SQL Server memory grant pressure."""
    rep = result.report
    lines: list[str] = [
        f"## SQL Server Memory Grant Report — `{rep.instance}`",
        f"- **Status**: `{rep.overall_severity.value}`",
        f"- **Active Grants**: {rep.metrics_summary.get('active_grants', 0)} "
        f"(Total Granted: {rep.metrics_summary.get('total_granted_mb', 0):.1f} MB)",
        f"- **Pending / Waiting Queries**: {rep.metrics_summary.get('pending_grants', 0)} "
        f"(Semaphore Waiters: {rep.metrics_summary.get('total_waiters', 0)})",
        f"- **Oversized Grants**: {rep.metrics_summary.get('oversized_grants', 0)} | "
        f"**Low-Utilization Grants**: {rep.metrics_summary.get('underutilized_grants', 0)}",
        "",
    ]

    if result.semaphores:
        lines.append("### Resource Semaphores")
        lines.append("| Pool | Sem ID | Target MB | Granted MB | Available MB (%) | Grantees | Waiters |")
        lines.append("|---:|---:|---:|---:|---:|---:|---:|")
        for s in result.semaphores:
            lines.append(
                f"| {s.pool_id} | {s.resource_semaphore_id} | {s.target_memory_mb:.1f} | "
                f"{s.granted_memory_mb:.1f} | {s.available_memory_mb:.1f} ({s.available_memory_pct:.1f}%) | "
                f"{s.grantee_count} | {s.waiter_count} |"
            )
        lines.append("")

    if rep.findings:
        lines.append("### Findings & Recommended Actions")
        for f in rep.findings:
            lines.append(f"- **[{f.severity.value}]** {f.summary}")
            lines.append(f"  - *Remediation*: {f.remediation}")
    else:
        lines.append("### Findings")
        lines.append("- No memory grant contention, oversized allocations, or grant waste detected.")

    return "\n".join(lines)
