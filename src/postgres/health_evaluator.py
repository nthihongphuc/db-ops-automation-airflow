"""PostgreSQL instance health evaluator (decoupled from Airflow & DB drivers)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.config import PostgresThresholds
from src.models import Engine, Finding, HealthReport, Severity

MAX_XID_AGE = 2_147_483_647


@dataclass(frozen=True)
class PostgresDatabaseCacheMetric:
    database_name: str
    cache_hit_ratio_pct: float | None = None
    blks_hit: int = 0
    blks_read: int = 0
    deadlocks: int = 0

    @property
    def effective_cache_hit_ratio_pct(self) -> float | None:
        """Return explicit hit ratio, derive from block counters, or None on zero-read DBs."""
        if self.cache_hit_ratio_pct is not None:
            return round(self.cache_hit_ratio_pct, 2)
        total = self.blks_hit + self.blks_read
        if total <= 0:
            return None
        return round(100.0 * self.blks_hit / total, 2)


@dataclass(frozen=True)
class PostgresSessionMetric:
    pid: int
    database_name: str
    username: str
    state: str  # "active", "idle in transaction", "idle in transaction (aborted)"
    duration_sec: float
    query_preview: str = ""
    application_name: str = ""


@dataclass(frozen=True)
class PostgresReplicationMetric:
    replica_name: str
    state: str
    sync_state: str
    replay_lag_mb: float | None = None
    replay_lag_sec: int | None = None


@dataclass(frozen=True)
class PostgresXidMetric:
    database_name: str
    xid_age: int

    @property
    def wraparound_pct(self) -> float:
        return round(100.0 * max(0, self.xid_age) / MAX_XID_AGE, 2)


@dataclass(frozen=True)
class PostgresHealthSnapshot:
    """Normalized point-in-time metric snapshot collected from PostgreSQL system catalogs."""

    instance: str
    total_connections: int
    max_connections: int
    superuser_reserved_connections: int = 3
    database_caches: list[PostgresDatabaseCacheMetric] = field(default_factory=list)
    sessions: list[PostgresSessionMetric] = field(default_factory=list)
    replicas: list[PostgresReplicationMetric] = field(default_factory=list)
    xid_ages: list[PostgresXidMetric] = field(default_factory=list)

    @property
    def available_connections(self) -> int:
        if self.max_connections <= 0:
            return 0
        reserved = max(0, self.superuser_reserved_connections)
        non_superuser = self.max_connections - reserved
        return non_superuser if non_superuser > 0 else self.max_connections

    @property
    def connection_used_pct(self) -> float:
        available = self.available_connections
        if available <= 0:
            return 0.0
        return round(100.0 * max(0, self.total_connections) / available, 2)


def _eval_upper(value: float, warn: float, crit: float) -> Severity:
    if value >= crit:
        return Severity.CRITICAL
    if value >= warn:
        return Severity.WARNING
    return Severity.OK


def _eval_lower(value: float, warn: float, crit: float) -> Severity:
    if value <= crit:
        return Severity.CRITICAL
    if value <= warn:
        return Severity.WARNING
    return Severity.OK


def evaluate_postgres_health(
    snapshot: PostgresHealthSnapshot,
    thresholds: PostgresThresholds,
) -> HealthReport:
    """Evaluate a PostgreSQL instance snapshot against configured DBA thresholds."""
    findings: list[Finding] = []
    inst = snapshot.instance

    # 1. Buffer cache hit ratio per database (skip zero-read databases with NULL hit ratio)
    observed_cache_ratios: list[float] = []
    for db_cache in snapshot.database_caches:
        hit_ratio = db_cache.effective_cache_hit_ratio_pct
        if hit_ratio is None:
            continue
        observed_cache_ratios.append(hit_ratio)
        sev = _eval_lower(
            hit_ratio,
            thresholds.cache_hit_ratio.warning_min_pct,
            thresholds.cache_hit_ratio.critical_min_pct,
        )
        if sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.POSTGRES,
                    instance=inst,
                    category="cache",
                    metric_name="cache_hit_ratio_pct",
                    severity=sev,
                    summary=(
                        f"Database '{db_cache.database_name}' buffer cache hit ratio dropped to "
                        f"{hit_ratio:.2f}%"
                    ),
                    observed_value=round(hit_ratio, 2),
                    threshold_value=(
                        thresholds.cache_hit_ratio.critical_min_pct
                        if sev == Severity.CRITICAL
                        else thresholds.cache_hit_ratio.warning_min_pct
                    ),
                    object_name=db_cache.database_name,
                    remediation=(
                        "Inspect pg_stat_statements for sequential scans on large tables, "
                        "check missing indexes, and evaluate shared_buffers sizing."
                    ),
                )
            )

    # 2. Connection saturation
    conn_pct = snapshot.connection_used_pct
    conn_sev = _eval_upper(
        conn_pct,
        thresholds.connections.warning_used_pct,
        thresholds.connections.critical_used_pct,
    )
    if snapshot.available_connections > 0 and conn_sev >= Severity.WARNING:
        findings.append(
            Finding(
                engine=Engine.POSTGRES,
                instance=inst,
                category="connections",
                metric_name="connection_used_pct",
                severity=conn_sev,
                summary=(
                    f"Connection usage at {conn_pct:.1f}% "
                    f"({snapshot.total_connections}/{snapshot.available_connections} "
                    "non-superuser slots)"
                ),
                observed_value=conn_pct,
                threshold_value=(
                    thresholds.connections.critical_used_pct
                    if conn_sev == Severity.CRITICAL
                    else thresholds.connections.warning_used_pct
                ),
                remediation=(
                    "Inspect pg_stat_activity by application_name/state, tune PgBouncer transaction pooling, "
                    "and enforce idle_in_transaction_session_timeout."
                ),
            )
        )

    # 3. Idle-in-transaction & long-running active queries
    idle_in_tx = [s for s in snapshot.sessions if s.state.startswith("idle in transaction")]
    if idle_in_tx:
        worst_idle = max(idle_in_tx, key=lambda s: s.duration_sec)
        idle_sev = _eval_upper(
            worst_idle.duration_sec,
            thresholds.idle_in_transaction.warning_duration_sec,
            thresholds.idle_in_transaction.critical_duration_sec,
        )
        if idle_sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.POSTGRES,
                    instance=inst,
                    category="transactions",
                    metric_name="idle_in_transaction_duration_sec",
                    severity=idle_sev,
                    summary=(
                        f"PID {worst_idle.pid} ({worst_idle.username}@{worst_idle.database_name}) "
                        f"has been '{worst_idle.state}' for {worst_idle.duration_sec:.1f}s "
                        f"({len(idle_in_tx)} idle-in-tx session(s) total)"
                    ),
                    observed_value=round(worst_idle.duration_sec, 2),
                    threshold_value=(
                        thresholds.idle_in_transaction.critical_duration_sec
                        if idle_sev == Severity.CRITICAL
                        else thresholds.idle_in_transaction.warning_duration_sec
                    ),
                    object_name=f"{worst_idle.database_name}:pid_{worst_idle.pid}",
                    remediation=(
                        "Idle-in-transaction sessions block autovacuum tuple cleanup and hold locks. "
                        "Terminate offending PID via pg_terminate_backend() after app-team check and set "
                        "idle_in_transaction_session_timeout."
                    ),
                    metadata={
                        "pid": worst_idle.pid,
                        "application_name": worst_idle.application_name,
                        "idle_in_tx_count": len(idle_in_tx),
                    },
                )
            )

    active_queries = [s for s in snapshot.sessions if s.state == "active"]
    if active_queries:
        longest_active = max(active_queries, key=lambda s: s.duration_sec)
        q_sev = _eval_upper(
            longest_active.duration_sec,
            thresholds.long_running_query.warning_duration_sec,
            thresholds.long_running_query.critical_duration_sec,
        )
        if q_sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.POSTGRES,
                    instance=inst,
                    category="queries",
                    metric_name="long_running_query_sec",
                    severity=q_sev,
                    summary=(
                        f"Long-running active query on PID {longest_active.pid} "
                        f"({longest_active.database_name}) running for {longest_active.duration_sec:.1f}s"
                    ),
                    observed_value=round(longest_active.duration_sec, 2),
                    threshold_value=(
                        thresholds.long_running_query.critical_duration_sec
                        if q_sev == Severity.CRITICAL
                        else thresholds.long_running_query.warning_duration_sec
                    ),
                    object_name=f"{longest_active.database_name}:pid_{longest_active.pid}",
                    remediation=(
                        "Inspect EXPLAIN (ANALYZE, BUFFERS) and pg_locks; consider pg_cancel_backend() "
                        "and enforce statement_timeout for interactive roles."
                    ),
                    metadata={
                        "pid": longest_active.pid,
                        "query_preview": longest_active.query_preview[:140],
                    },
                )
            )

    # 4. Streaming replication lag (safely skip NULL LSN / startup rows)
    observed_lags: list[float] = []
    for replica in snapshot.replicas:
        if replica.replay_lag_mb is None:
            continue
        observed_lags.append(replica.replay_lag_mb)
        lag_sev = _eval_upper(
            replica.replay_lag_mb,
            thresholds.replication_lag.warning_mb,
            thresholds.replication_lag.critical_mb,
        )
        if lag_sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.POSTGRES,
                    instance=inst,
                    category="replication",
                    metric_name="replication_lag_mb",
                    severity=lag_sev,
                    summary=(
                        f"Replica '{replica.replica_name}' ({replica.sync_state}) lagging by "
                        f"{replica.replay_lag_mb:.1f} MB"
                    ),
                    observed_value=round(replica.replay_lag_mb, 2),
                    threshold_value=(
                        thresholds.replication_lag.critical_mb
                        if lag_sev == Severity.CRITICAL
                        else thresholds.replication_lag.warning_mb
                    ),
                    object_name=replica.replica_name,
                    remediation=(
                        "Check network throughput, replica disk I/O, and hot_standby_feedback / "
                        "long read queries on the standby causing replay conflicts."
                    ),
                    metadata={"state": replica.state, "replay_lag_sec": replica.replay_lag_sec},
                )
            )

    # 5. XID wraparound age %
    for xid in snapshot.xid_ages:
        pct = xid.wraparound_pct
        xid_sev = _eval_upper(
            pct,
            thresholds.xid_wraparound.warning_age_pct,
            thresholds.xid_wraparound.critical_age_pct,
        )
        if xid_sev >= Severity.WARNING:
            findings.append(
                Finding(
                    engine=Engine.POSTGRES,
                    instance=inst,
                    category="xid_wraparound",
                    metric_name="xid_wraparound_age_pct",
                    severity=xid_sev,
                    summary=(
                        f"Database '{xid.database_name}' XID age at {pct:.1f}% of wraparound limit "
                        f"({xid.xid_age:,} / {MAX_XID_AGE:,})"
                    ),
                    observed_value=pct,
                    threshold_value=(
                        thresholds.xid_wraparound.critical_age_pct
                        if xid_sev == Severity.CRITICAL
                        else thresholds.xid_wraparound.warning_age_pct
                    ),
                    object_name=xid.database_name,
                    remediation=(
                        "Identify oldest relfrozenxid tables, clear prepared transactions / stale replication slots, "
                        "and run targeted VACUUM FREEZE during low traffic."
                    ),
                    metadata={"xid_age": xid.xid_age},
                )
            )

    min_cache = round(min(observed_cache_ratios), 2) if observed_cache_ratios else None
    max_lag = round(max(observed_lags), 2) if observed_lags else 0.0
    max_xid_pct = (
        round(max(x.wraparound_pct for x in snapshot.xid_ages), 2)
        if snapshot.xid_ages
        else 0.0
    )

    metrics_summary: dict[str, Any] = {
        "connection_used_pct": conn_pct,
        "total_connections": snapshot.total_connections,
        "min_cache_hit_ratio_pct": min_cache,
        "idle_in_tx_count": len(idle_in_tx),
        "max_replication_lag_mb": max_lag,
        "max_xid_wraparound_pct": max_xid_pct,
    }

    return HealthReport(
        engine=Engine.POSTGRES,
        instance=inst,
        findings=findings,
        metrics_summary=metrics_summary,
    )
