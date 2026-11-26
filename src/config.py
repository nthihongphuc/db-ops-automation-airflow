"""Typed YAML threshold loader and validator for SQL Server and PostgreSQL."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.models import Severity

DEFAULT_THRESHOLDS_PATH = Path(__file__).resolve().parent.parent / "config" / "thresholds.yaml"


class ConfigValidationError(ValueError):
    """Raised when threshold configuration violates operational invariants."""


@dataclass(frozen=True)
class MssqlBlockingThresholds:
    warning_duration_sec: float
    critical_duration_sec: float
    warning_blocked_sessions: int
    critical_blocked_sessions: int


@dataclass(frozen=True)
class MssqlTempdbThresholds:
    warning_free_pct: float
    critical_free_pct: float


@dataclass(frozen=True)
class MssqlStorageThresholds:
    warning_used_pct: float
    critical_used_pct: float
    log_warning_used_pct: float
    log_critical_used_pct: float


@dataclass(frozen=True)
class MssqlBackupSlaThresholds:
    full_backup_warning_hours: float
    full_backup_critical_hours: float
    log_backup_warning_hours: float
    log_backup_critical_hours: float


@dataclass(frozen=True)
class MssqlMemoryGrantThresholds:
    pending_grants_warning: int
    pending_grants_critical: int
    semaphore_available_warning_pct: float
    semaphore_available_critical_pct: float
    oversized_grant_warning_mb: float
    oversized_grant_critical_mb: float
    min_grant_for_waste_check_mb: float
    low_used_ratio_warning: float
    low_used_ratio_critical: float


@dataclass(frozen=True)
class MssqlIndexMaintenanceThresholds:
    min_page_count: int
    reorg_min_fragmentation_pct: float
    rebuild_min_fragmentation_pct: float
    default_maxdop: int
    default_lock_timeout_ms: int
    default_online: bool
    default_sort_in_tempdb: bool
    default_wait_at_low_priority: bool = True
    default_max_duration_minutes: int = 1
    default_abort_after_wait: str = "SELF"


@dataclass(frozen=True)
class MssqlThresholds:
    blocking: MssqlBlockingThresholds
    tempdb: MssqlTempdbThresholds
    storage: MssqlStorageThresholds
    backup_sla: MssqlBackupSlaThresholds
    memory_grants: MssqlMemoryGrantThresholds
    index_maintenance: MssqlIndexMaintenanceThresholds


@dataclass(frozen=True)
class PostgresCacheHitThresholds:
    warning_min_pct: float
    critical_min_pct: float


@dataclass(frozen=True)
class PostgresConnectionsThresholds:
    warning_used_pct: float
    critical_used_pct: float


@dataclass(frozen=True)
class PostgresDurationThresholds:
    warning_duration_sec: float
    critical_duration_sec: float


@dataclass(frozen=True)
class PostgresReplicationLagThresholds:
    warning_mb: float
    critical_mb: float


@dataclass(frozen=True)
class PostgresXidWraparoundThresholds:
    warning_age_pct: float
    critical_age_pct: float


@dataclass(frozen=True)
class PostgresVacuumAdvisorThresholds:
    min_live_tuples: int
    dead_tuple_ratio_warning_pct: float
    dead_tuple_ratio_critical_pct: float
    stale_autovacuum_warning_hours: float
    min_dead_tuples_for_vacuum: int


@dataclass(frozen=True)
class PostgresReindexAdvisorThresholds:
    min_index_size_mb: float
    bloat_ratio_warning_pct: float
    bloat_ratio_critical_pct: float


@dataclass(frozen=True)
class PostgresThresholds:
    cache_hit_ratio: PostgresCacheHitThresholds
    connections: PostgresConnectionsThresholds
    idle_in_transaction: PostgresDurationThresholds
    long_running_query: PostgresDurationThresholds
    replication_lag: PostgresReplicationLagThresholds
    xid_wraparound: PostgresXidWraparoundThresholds
    vacuum_advisor: PostgresVacuumAdvisorThresholds
    reindex_advisor: PostgresReindexAdvisorThresholds


@dataclass(frozen=True)
class AlertingConfig:
    min_severity: Severity
    dedup_ttl_seconds: int
    environment: str
    runbook_base_url: str


@dataclass(frozen=True)
class ThresholdsConfig:
    mssql: MssqlThresholds
    postgres: PostgresThresholds
    alerting: AlertingConfig


def _validate_upper_bound(name: str, warn: float, crit: float) -> None:
    if warn < 0 or crit < 0:
        raise ConfigValidationError(f"{name}: thresholds must be non-negative (got warn={warn}, crit={crit})")
    if warn > crit:
        raise ConfigValidationError(
            f"{name}: warning threshold ({warn}) must be <= critical threshold ({crit})"
        )


def _validate_lower_bound(name: str, warn: float, crit: float) -> None:
    if warn < 0 or crit < 0:
        raise ConfigValidationError(f"{name}: thresholds must be non-negative (got warn={warn}, crit={crit})")
    if warn < crit:
        raise ConfigValidationError(
            f"{name}: warning threshold ({warn}) must be >= critical threshold ({crit})"
        )


def _require_section(data: dict[str, Any], key: str) -> dict[str, Any]:
    val = data.get(key)
    if not isinstance(val, dict):
        raise ConfigValidationError(f"Missing or invalid configuration section: '{key}'")
    return val


def parse_thresholds(raw: dict[str, Any]) -> ThresholdsConfig:
    """Parse and validate an in-memory dictionary of threshold settings."""
    mssql_raw = _require_section(raw, "mssql")
    pg_raw = _require_section(raw, "postgres")
    alert_raw = _require_section(raw, "alerting")

    blocking = MssqlBlockingThresholds(**_require_section(mssql_raw, "blocking"))
    tempdb = MssqlTempdbThresholds(**_require_section(mssql_raw, "tempdb"))
    storage = MssqlStorageThresholds(**_require_section(mssql_raw, "storage"))
    backup_sla = MssqlBackupSlaThresholds(**_require_section(mssql_raw, "backup_sla"))
    memory_grants = MssqlMemoryGrantThresholds(**_require_section(mssql_raw, "memory_grants"))
    index_maint = MssqlIndexMaintenanceThresholds(**_require_section(mssql_raw, "index_maintenance"))

    _validate_upper_bound("mssql.blocking.duration", blocking.warning_duration_sec, blocking.critical_duration_sec)
    _validate_upper_bound(
        "mssql.blocking.sessions", blocking.warning_blocked_sessions, blocking.critical_blocked_sessions
    )
    _validate_lower_bound("mssql.tempdb.free_pct", tempdb.warning_free_pct, tempdb.critical_free_pct)
    _validate_upper_bound("mssql.storage.used_pct", storage.warning_used_pct, storage.critical_used_pct)
    _validate_upper_bound("mssql.storage.log_used_pct", storage.log_warning_used_pct, storage.log_critical_used_pct)
    _validate_upper_bound(
        "mssql.backup_sla.full_hours", backup_sla.full_backup_warning_hours, backup_sla.full_backup_critical_hours
    )
    _validate_upper_bound(
        "mssql.backup_sla.log_hours", backup_sla.log_backup_warning_hours, backup_sla.log_backup_critical_hours
    )
    _validate_upper_bound(
        "mssql.memory_grants.pending", memory_grants.pending_grants_warning, memory_grants.pending_grants_critical
    )
    _validate_lower_bound(
        "mssql.memory_grants.semaphore_available_pct",
        memory_grants.semaphore_available_warning_pct,
        memory_grants.semaphore_available_critical_pct,
    )
    _validate_upper_bound(
        "mssql.memory_grants.oversized_mb",
        memory_grants.oversized_grant_warning_mb,
        memory_grants.oversized_grant_critical_mb,
    )
    _validate_lower_bound(
        "mssql.memory_grants.low_used_ratio",
        memory_grants.low_used_ratio_warning,
        memory_grants.low_used_ratio_critical,
    )
    if index_maint.min_page_count <= 0:
        raise ConfigValidationError("mssql.index_maintenance.min_page_count must be > 0")
    if not (0.0 < index_maint.reorg_min_fragmentation_pct < index_maint.rebuild_min_fragmentation_pct <= 100.0):
        raise ConfigValidationError(
            "mssql.index_maintenance: require 0 < reorg_min_fragmentation_pct < rebuild_min_fragmentation_pct <= 100"
        )
    if index_maint.default_maxdop < 0:
        raise ConfigValidationError("mssql.index_maintenance.default_maxdop must be >= 0")
    if index_maint.default_lock_timeout_ms <= 0:
        raise ConfigValidationError("mssql.index_maintenance.default_lock_timeout_ms must be > 0")
    if index_maint.default_max_duration_minutes < 1:
        raise ConfigValidationError("mssql.index_maintenance.default_max_duration_minutes must be >= 1")
    if index_maint.default_abort_after_wait.upper() not in {"NONE", "SELF", "BLOCKERS"}:
        raise ConfigValidationError(
            "mssql.index_maintenance.default_abort_after_wait must be one of NONE, SELF, BLOCKERS"
        )

    cache_hit = PostgresCacheHitThresholds(**_require_section(pg_raw, "cache_hit_ratio"))
    connections = PostgresConnectionsThresholds(**_require_section(pg_raw, "connections"))
    idle_in_tx = PostgresDurationThresholds(**_require_section(pg_raw, "idle_in_transaction"))
    long_query = PostgresDurationThresholds(**_require_section(pg_raw, "long_running_query"))
    repl_lag = PostgresReplicationLagThresholds(**_require_section(pg_raw, "replication_lag"))
    xid_wrap = PostgresXidWraparoundThresholds(**_require_section(pg_raw, "xid_wraparound"))
    vac_adv = PostgresVacuumAdvisorThresholds(**_require_section(pg_raw, "vacuum_advisor"))
    reidx_adv = PostgresReindexAdvisorThresholds(**_require_section(pg_raw, "reindex_advisor"))

    _validate_lower_bound("postgres.cache_hit_ratio", cache_hit.warning_min_pct, cache_hit.critical_min_pct)
    _validate_upper_bound("postgres.connections", connections.warning_used_pct, connections.critical_used_pct)
    _validate_upper_bound(
        "postgres.idle_in_transaction", idle_in_tx.warning_duration_sec, idle_in_tx.critical_duration_sec
    )
    _validate_upper_bound(
        "postgres.long_running_query", long_query.warning_duration_sec, long_query.critical_duration_sec
    )
    _validate_upper_bound("postgres.replication_lag", repl_lag.warning_mb, repl_lag.critical_mb)
    _validate_upper_bound("postgres.xid_wraparound", xid_wrap.warning_age_pct, xid_wrap.critical_age_pct)
    _validate_upper_bound(
        "postgres.vacuum_advisor.dead_tuple_ratio",
        vac_adv.dead_tuple_ratio_warning_pct,
        vac_adv.dead_tuple_ratio_critical_pct,
    )
    _validate_upper_bound(
        "postgres.reindex_advisor.bloat_ratio",
        reidx_adv.bloat_ratio_warning_pct,
        reidx_adv.bloat_ratio_critical_pct,
    )

    try:
        min_sev = Severity(str(alert_raw["min_severity"]).upper())
    except (KeyError, ValueError) as exc:
        raise ConfigValidationError(f"Invalid alerting.min_severity: {alert_raw.get('min_severity')}") from exc

    dedup_ttl = int(alert_raw.get("dedup_ttl_seconds", 1800))
    if dedup_ttl < 0:
        raise ConfigValidationError("alerting.dedup_ttl_seconds must be >= 0")

    return ThresholdsConfig(
        mssql=MssqlThresholds(
            blocking=blocking,
            tempdb=tempdb,
            storage=storage,
            backup_sla=backup_sla,
            memory_grants=memory_grants,
            index_maintenance=index_maint,
        ),
        postgres=PostgresThresholds(
            cache_hit_ratio=cache_hit,
            connections=connections,
            idle_in_transaction=idle_in_tx,
            long_running_query=long_query,
            replication_lag=repl_lag,
            xid_wraparound=xid_wrap,
            vacuum_advisor=vac_adv,
            reindex_advisor=reidx_adv,
        ),
        alerting=AlertingConfig(
            min_severity=min_sev,
            dedup_ttl_seconds=dedup_ttl,
            environment=str(alert_raw.get("environment", "production")),
            runbook_base_url=str(alert_raw.get("runbook_base_url", "")),
        ),
    )


def load_thresholds(path: str | Path | None = None) -> ThresholdsConfig:
    """Load and validate thresholds YAML from explicit path, env var, or default config."""
    resolved = Path(path or os.getenv("DBOPS_THRESHOLDS_PATH") or DEFAULT_THRESHOLDS_PATH)
    if not resolved.exists():
        raise FileNotFoundError(f"Thresholds configuration file not found: {resolved}")
    with resolved.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if not isinstance(raw, dict):
        raise ConfigValidationError(f"Thresholds YAML root must be a mapping: {resolved}")
    return parse_thresholds(raw)
