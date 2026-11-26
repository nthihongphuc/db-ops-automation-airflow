"""Unit tests for PostgreSQL health evaluator."""

from __future__ import annotations

from src.config import ThresholdsConfig
from src.models import Severity
from src.postgres.health_evaluator import (
    MAX_XID_AGE,
    PostgresDatabaseCacheMetric,
    PostgresHealthSnapshot,
    PostgresReplicationMetric,
    PostgresSessionMetric,
    PostgresXidMetric,
    evaluate_postgres_health,
)


def test_healthy_postgres_instance_returns_ok(thresholds: ThresholdsConfig) -> None:
    snapshot = PostgresHealthSnapshot(
        instance="pg-target-01",
        total_connections=42,
        max_connections=200,
        superuser_reserved_connections=3,
        database_caches=[
            PostgresDatabaseCacheMetric("retail_demo", cache_hit_ratio_pct=99.64, blks_hit=996400, blks_read=3600),
        ],
        sessions=[
            PostgresSessionMetric(1204, "retail_demo", "app_user", "active", 0.8, "SELECT id FROM orders WHERE id = $1"),
        ],
        replicas=[
            PostgresReplicationMetric("pg-standby-01", "streaming", "async", replay_lag_mb=4.2, replay_lag_sec=1),
        ],
        xid_ages=[
            PostgresXidMetric("retail_demo", xid_age=180_000_000),  # ~8.4%
        ],
    )

    report = evaluate_postgres_health(snapshot, thresholds.postgres)

    assert report.overall_severity == Severity.OK
    assert report.has_alerts is False
    assert report.findings == []
    assert report.metrics_summary["min_cache_hit_ratio_pct"] == 99.64
    assert report.metrics_summary["max_replication_lag_mb"] == 4.2


def test_degraded_postgres_instance_triggers_warnings(thresholds: ThresholdsConfig) -> None:
    snapshot = PostgresHealthSnapshot(
        instance="pg-target-01",
        total_connections=160,  # 160 / 197 = 81.2% -> WARNING
        max_connections=200,
        superuser_reserved_connections=3,
        database_caches=[
            PostgresDatabaseCacheMetric("retail_demo", cache_hit_ratio_pct=96.8),
        ],
        sessions=[
            PostgresSessionMetric(3001, "retail_demo", "checkout_svc", "idle in transaction", 95.0, "BEGIN; UPDATE carts..."),
            PostgresSessionMetric(3002, "retail_demo", "analytics_ro", "active", 210.0, "SELECT * FROM shipments..."),
        ],
        replicas=[
            PostgresReplicationMetric("pg-standby-01", "streaming", "async", replay_lag_mb=95.0, replay_lag_sec=18),
        ],
        xid_ages=[
            PostgresXidMetric("retail_demo", xid_age=int(MAX_XID_AGE * 0.56)),  # 56% -> WARNING
        ],
    )

    report = evaluate_postgres_health(snapshot, thresholds.postgres)

    assert report.overall_severity == Severity.WARNING
    severities = {f.metric_name: f.severity for f in report.findings}
    assert severities["cache_hit_ratio_pct"] == Severity.WARNING
    assert severities["connection_used_pct"] == Severity.WARNING
    assert severities["idle_in_transaction_duration_sec"] == Severity.WARNING
    assert severities["long_running_query_sec"] == Severity.WARNING
    assert severities["replication_lag_mb"] == Severity.WARNING
    assert severities["xid_wraparound_age_pct"] == Severity.WARNING


def test_critical_postgres_instance_wraparound_saturation_and_lag(thresholds: ThresholdsConfig) -> None:
    snapshot = PostgresHealthSnapshot(
        instance="pg-target-02",
        total_connections=190,  # 190 / 197 = 96.4% -> CRITICAL
        max_connections=200,
        superuser_reserved_connections=3,
        database_caches=[
            PostgresDatabaseCacheMetric("hotel_booking", cache_hit_ratio_pct=91.2),
        ],
        sessions=[
            PostgresSessionMetric(4100, "hotel_booking", "batch_job", "idle in transaction (aborted)", 480.0),
            PostgresSessionMetric(4101, "hotel_booking", "bi_export", "active", 920.0),
        ],
        replicas=[
            PostgresReplicationMetric("pg-dr-01", "streaming", "async", replay_lag_mb=512.0, replay_lag_sec=140),
        ],
        xid_ages=[
            PostgresXidMetric("hotel_booking", xid_age=int(MAX_XID_AGE * 0.81)),  # 81% -> CRITICAL
        ],
    )

    report = evaluate_postgres_health(snapshot, thresholds.postgres)

    assert report.overall_severity == Severity.CRITICAL
    crit_metrics = {f.metric_name for f in report.findings if f.severity == Severity.CRITICAL}
    assert crit_metrics == {
        "cache_hit_ratio_pct",
        "connection_used_pct",
        "idle_in_transaction_duration_sec",
        "long_running_query_sec",
        "replication_lag_mb",
        "xid_wraparound_age_pct",
    }


def test_postgres_health_zero_reads_null_lsn_and_connection_bounds(thresholds: ThresholdsConfig) -> None:
    # Zero-read database (NULL cache hit), 0.0% real cache hit, NULL replica LSN, and max_connections edge case
    snapshot = PostgresHealthSnapshot(
        instance="pg-standby-01",
        total_connections=2,
        max_connections=3,
        superuser_reserved_connections=3,  # non-superuser slots == 0 -> falls back safely to max_connections (3)
        database_caches=[
            PostgresDatabaseCacheMetric("brand_new_db", cache_hit_ratio_pct=None, blks_hit=0, blks_read=0),
            PostgresDatabaseCacheMetric("cold_cache_db", cache_hit_ratio_pct=0.0, blks_hit=0, blks_read=5000),
        ],
        replicas=[
            PostgresReplicationMetric("pg-cascade-02", state="startup", sync_state="async", replay_lag_mb=None),
        ],
    )

    assert snapshot.available_connections == 3
    assert snapshot.connection_used_pct == 66.67

    report = evaluate_postgres_health(snapshot, thresholds.postgres)
    assert report.metrics_summary["min_cache_hit_ratio_pct"] == 0.0
    assert report.metrics_summary["max_replication_lag_mb"] == 0.0

    # Only cold_cache_db (0.0%) alerts; brand_new_db (zero reads) and NULL replay_lag_mb do NOT crash or false-alert
    assert len(report.findings) == 1
    assert report.findings[0].object_name == "cold_cache_db"
    assert report.findings[0].severity == Severity.CRITICAL

    # max_connections=0 must never ZeroDivisionError
    zero_max = PostgresHealthSnapshot(instance="pg-zero", total_connections=0, max_connections=0)
    assert zero_max.available_connections == 0
    assert zero_max.connection_used_pct == 0.0
    assert evaluate_postgres_health(zero_max, thresholds.postgres).overall_severity == Severity.OK
