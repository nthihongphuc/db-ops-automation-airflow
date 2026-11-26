"""Unit tests for SQL Server health evaluator and threshold config validation."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from src.config import ConfigValidationError, DEFAULT_THRESHOLDS_PATH, ThresholdsConfig, parse_thresholds
from src.models import Severity
from src.mssql.health_evaluator import (
    BackupSlaMetric,
    BlockingChainMetric,
    DatabaseFileSpaceMetric,
    MssqlHealthSnapshot,
    WaitStatMetric,
    evaluate_mssql_health,
)


def test_healthy_mssql_instance_returns_ok(thresholds: ThresholdsConfig) -> None:
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-01",
        tempdb_free_pct=68.5,
        tempdb_total_mb=16384.0,
        tempdb_free_mb=11223.0,
        pending_memory_grants=0,
        blocking_chains=[],
        file_spaces=[
            DatabaseFileSpaceMetric("ecommerce_oltp", "ecommerce_oltp_data", "ROWS", 51200, 28160, 55.0),
            DatabaseFileSpaceMetric("ecommerce_oltp", "ecommerce_oltp_log", "LOG", 8192, 1638, 20.0),
        ],
        backup_slas=[
            BackupSlaMetric("ecommerce_oltp", "FULL", hours_since_full_backup=12.0, hours_since_log_backup=0.25),
            BackupSlaMetric("reporting_stage", "SIMPLE", hours_since_full_backup=18.0, hours_since_log_backup=None),
        ],
        top_waits=[WaitStatMetric("CXPACKET", 45.2, 22.0)],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)

    assert report.overall_severity == Severity.OK
    assert report.has_alerts is False
    assert report.findings == []
    assert report.metrics_summary["tempdb_free_pct"] == 68.5
    assert report.metrics_summary["blocked_sessions"] == 0


def test_degraded_mssql_instance_triggers_warnings(thresholds: ThresholdsConfig) -> None:
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-01",
        tempdb_free_pct=16.0,
        tempdb_total_mb=16384.0,
        tempdb_free_mb=2621.0,
        pending_memory_grants=2,
        blocking_chains=[
            BlockingChainMetric(54, 51, 45.0, "ecommerce_oltp", "LCK_M_X", "app_orders"),
            BlockingChainMetric(62, 51, 32.0, "ecommerce_oltp", "LCK_M_S", "app_orders"),
            BlockingChainMetric(78, 51, 15.0, "ecommerce_oltp", "LCK_M_S", "app_orders"),
        ],
        file_spaces=[
            DatabaseFileSpaceMetric("ecommerce_oltp", "ecommerce_oltp_log", "LOG", 8192, 6553, 80.0),
        ],
        backup_slas=[
            BackupSlaMetric("ecommerce_oltp", "FULL", hours_since_full_backup=30.0, hours_since_log_backup=2.0),
        ],
        top_waits=[WaitStatMetric("RESOURCE_SEMAPHORE", 210.5, 18.4)],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)

    assert report.overall_severity == Severity.WARNING
    assert report.has_alerts is True
    metrics = {f.metric_name: f.severity for f in report.findings}
    assert metrics["max_blocking_duration_sec"] == Severity.WARNING
    assert metrics["blocked_session_count"] == Severity.WARNING
    assert metrics["tempdb_free_pct"] == Severity.WARNING
    assert metrics["log_file_used_pct"] == Severity.WARNING
    assert metrics["full_backup_age_hours"] == Severity.WARNING
    assert metrics["log_backup_age_hours"] == Severity.WARNING
    assert metrics["pending_memory_grants"] == Severity.WARNING
    assert metrics["dominant_resource_semaphore_wait_pct"] == Severity.WARNING


def test_critical_mssql_instance_missing_backups_and_severe_blocking(thresholds: ThresholdsConfig) -> None:
    chains = [
        BlockingChainMetric(100 + i, 55, 185.0 if i == 0 else 60.0, "hotel_booking", "LCK_M_U", "etl_svc")
        for i in range(11)
    ]
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-02",
        tempdb_free_pct=6.5,
        tempdb_total_mb=32768.0,
        tempdb_free_mb=2129.0,
        pending_memory_grants=8,
        blocking_chains=chains,
        file_spaces=[
            DatabaseFileSpaceMetric("hotel_booking", "hotel_data", "ROWS", 102400, 96256, 94.0),
        ],
        backup_slas=[
            BackupSlaMetric("hotel_booking", "FULL", hours_since_full_backup=None, hours_since_log_backup=None),
        ],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)

    assert report.overall_severity == Severity.CRITICAL
    critical_metrics = {f.metric_name for f in report.findings if f.severity == Severity.CRITICAL}
    assert {
        "max_blocking_duration_sec",
        "blocked_session_count",
        "tempdb_free_pct",
        "data_file_used_pct",
        "full_backup_age_hours",
        "log_backup_age_hours",
        "pending_memory_grants",
    }.issubset(critical_metrics)


def test_config_validation_rejects_inverted_thresholds() -> None:
    raw = yaml.safe_load(Path(DEFAULT_THRESHOLDS_PATH).read_text(encoding="utf-8"))
    broken = copy.deepcopy(raw)
    broken["mssql"]["blocking"]["warning_duration_sec"] = 300
    broken["mssql"]["blocking"]["critical_duration_sec"] = 60

    with pytest.raises(ConfigValidationError, match="warning threshold"):
        parse_thresholds(broken)

    broken_tempdb = copy.deepcopy(raw)
    broken_tempdb["mssql"]["tempdb"]["warning_free_pct"] = 5.0
    broken_tempdb["mssql"]["tempdb"]["critical_free_pct"] = 20.0

    with pytest.raises(ConfigValidationError, match="mssql.tempdb.free_pct"):
        parse_thresholds(broken_tempdb)

    broken_abort = copy.deepcopy(raw)
    broken_abort["mssql"]["index_maintenance"]["default_abort_after_wait"] = "INVALID_MODE"
    with pytest.raises(ConfigValidationError, match="default_abort_after_wait"):
        parse_thresholds(broken_abort)


def test_backup_sla_exempts_tempdb_non_online_and_simple_recovery_log_backups(
    thresholds: ThresholdsConfig,
) -> None:
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-01",
        tempdb_free_pct=70.0,
        backup_slas=[
            # tempdb must NEVER alert even with no backups
            BackupSlaMetric("tempdb", "SIMPLE", hours_since_full_backup=None, hours_since_log_backup=None),
            # Non-ONLINE databases (OFFLINE / RESTORING) must NEVER alert
            BackupSlaMetric(
                "archive_2022",
                "FULL",
                hours_since_full_backup=None,
                hours_since_log_backup=None,
                database_state="OFFLINE",
            ),
            BackupSlaMetric(
                "dr_mirror_db",
                "FULL",
                hours_since_full_backup=None,
                hours_since_log_backup=None,
                database_state="RESTORING",
            ),
            # SIMPLE recovery DB with fresh FULL backup must NEVER alert on missing/stale log backup
            BackupSlaMetric(
                "staging_etl",
                "SIMPLE",
                hours_since_full_backup=8.0,
                hours_since_log_backup=None,
                database_state="ONLINE",
            ),
            BackupSlaMetric(
                "scratch_analytics",
                "SIMPLE",
                hours_since_full_backup=10.0,
                hours_since_log_backup=999.0,
                database_state="ONLINE",
            ),
            # BULK_LOGGED recovery DB MUST still enforce log backup SLA
            BackupSlaMetric(
                "warehouse_load",
                "BULK_LOGGED",
                hours_since_full_backup=6.0,
                hours_since_log_backup=None,
                database_state="ONLINE",
            ),
        ],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)

    assert report.metrics_summary["databases_checked"] == 3
    assert len(report.findings) == 1
    assert report.findings[0].object_name == "warehouse_load"
    assert report.findings[0].metric_name == "log_backup_age_hours"
    assert report.findings[0].severity == Severity.CRITICAL


def test_blocking_excludes_self_blocking_and_resolves_multilevel_head_blocker(
    thresholds: ThresholdsConfig,
) -> None:
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-01",
        tempdb_free_pct=65.0,
        blocking_chains=[
            # Self-blocking parallel worker (session_id == blocking_session_id) -> MUST be ignored
            BlockingChainMetric(88, 88, 999.0, "ecommerce_oltp", "CXPACKET", "report_user"),
            # Invalid blocking_session_id=0 -> MUST be ignored
            BlockingChainMetric(89, 0, 500.0, "ecommerce_oltp", "LCK_M_S", ""),
            # Multi-level chain: SPID 51 (head) -> SPID 60 -> SPID 75
            BlockingChainMetric(60, 51, 40.0, "ecommerce_oltp", "LCK_M_U", "app_writer"),
            BlockingChainMetric(75, 60, 150.0, "ecommerce_oltp", "LCK_M_X", "app_writer"),
        ],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)

    assert report.metrics_summary["blocked_sessions"] == 2
    assert report.metrics_summary["max_blocking_duration_sec"] == 150.0
    assert report.metrics_summary["max_blocking_chain_depth"] == 2

    dur_findings = [f for f in report.findings if f.metric_name == "max_blocking_duration_sec"]
    assert len(dur_findings) == 1
    finding = dur_findings[0]
    assert finding.severity == Severity.CRITICAL
    assert finding.metadata["blocked_session_id"] == 75
    assert finding.metadata["immediate_blocker_spid"] == 60
    assert finding.metadata["head_blocker_spid"] == 51
    assert finding.metadata["chain_depth"] == 2
    assert "head blocker SPID 51" in finding.summary
    assert "head blocker SPID 51" in finding.remediation


def test_blocking_cycle_protection_does_not_infinite_loop(thresholds: ThresholdsConfig) -> None:
    snapshot = MssqlHealthSnapshot(
        instance="sql-src-01",
        tempdb_free_pct=65.0,
        blocking_chains=[
            BlockingChainMetric(80, 81, 45.0, "ecommerce_oltp", "LCK_M_X"),
            BlockingChainMetric(81, 80, 42.0, "ecommerce_oltp", "LCK_M_X"),
        ],
    )

    report = evaluate_mssql_health(snapshot, thresholds.mssql)
    assert report.metrics_summary["blocked_sessions"] == 2
    assert report.overall_severity == Severity.WARNING
