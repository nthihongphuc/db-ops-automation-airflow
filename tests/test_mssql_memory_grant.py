"""Unit tests for SQL Server memory grant & RESOURCE_SEMAPHORE analysis."""

from __future__ import annotations

from src.config import ThresholdsConfig
from src.models import Severity
from src.mssql.memory_grant_report import (
    MemoryGrantEntry,
    ResourceSemaphoreSnapshot,
    evaluate_memory_grants,
    render_memory_grant_report,
)


def test_healthy_memory_grants_produce_clean_report(thresholds: ThresholdsConfig) -> None:
    semaphores = [
        ResourceSemaphoreSnapshot(
            resource_semaphore_id=0,
            pool_id=2,
            target_memory_mb=24576.0,
            available_memory_mb=21500.0,
            granted_memory_mb=3076.0,
            used_memory_mb=2400.0,
            grantee_count=4,
            waiter_count=0,
        )
    ]
    grants = [
        MemoryGrantEntry(
            session_id=71,
            database_name="ecommerce_oltp",
            login_name="app_checkout",
            requested_memory_mb=128.0,
            granted_memory_mb=128.0,
            used_memory_mb=95.0,
            max_used_memory_mb=110.0,
            ideal_memory_mb=128.0,
            dop=2,
            sql_preview="SELECT order_id, total_amount FROM dbo.orders WHERE customer_id = @p1 ORDER BY created_at DESC",
        )
    ]

    result = evaluate_memory_grants("sql-src-01", semaphores, grants, thresholds.mssql.memory_grants)

    assert result.report.overall_severity == Severity.OK
    assert result.pending_grants == []
    assert result.oversized_grants == []
    assert result.underutilized_grants == []

    md = render_memory_grant_report(result)
    assert "No memory grant contention" in md
    assert "sql-src-01" in md


def test_resource_semaphore_pressure_and_oversized_wasted_grants(thresholds: ThresholdsConfig) -> None:
    semaphores = [
        ResourceSemaphoreSnapshot(
            resource_semaphore_id=0,
            pool_id=2,
            target_memory_mb=16384.0,
            available_memory_mb=1024.0,  # 6.25% -> CRITICAL
            granted_memory_mb=15360.0,
            used_memory_mb=2100.0,
            grantee_count=5,
            waiter_count=6,  # >= 5 -> CRITICAL
            timeout_error_count=1,
            forced_grant_count=2,
        )
    ]
    grants = [
        # Oversized AND severely over-estimated (used 180 MB of 4608 MB = 3.9%)
        MemoryGrantEntry(
            session_id=88,
            database_name="ecommerce_oltp",
            login_name="bi_reader",
            requested_memory_mb=4608.0,
            granted_memory_mb=4608.0,
            used_memory_mb=150.0,
            max_used_memory_mb=180.0,
            ideal_memory_mb=4608.0,
            dop=8,
            sql_preview="SELECT * FROM dbo.order_events ORDER BY payload_json",
        ),
        # Warning-level waste (used 120 MB of 600 MB = 20%)
        MemoryGrantEntry(
            session_id=94,
            database_name="ecommerce_oltp",
            login_name="report_svc",
            requested_memory_mb=600.0,
            granted_memory_mb=600.0,
            used_memory_mb=120.0,
            max_used_memory_mb=120.0,
            ideal_memory_mb=600.0,
            dop=4,
        ),
        # Pending query waiting in queue
        MemoryGrantEntry(
            session_id=105,
            database_name="ecommerce_oltp",
            login_name="app_checkout",
            requested_memory_mb=512.0,
            granted_memory_mb=0.0,
            used_memory_mb=0.0,
            max_used_memory_mb=0.0,
            ideal_memory_mb=512.0,
            wait_order=1,
            wait_time_sec=14.5,
        ),
    ]

    result = evaluate_memory_grants("sql-src-01", semaphores, grants, thresholds.mssql.memory_grants)

    assert result.report.overall_severity == Severity.CRITICAL
    assert len(result.pending_grants) == 1
    assert len(result.oversized_grants) == 1
    assert len(result.underutilized_grants) == 2

    metric_severities = {(f.metric_name, f.object_name): f.severity for f in result.report.findings}
    assert metric_severities[("semaphore_waiter_count", "pool_2_sem_0")] == Severity.CRITICAL
    assert metric_severities[("semaphore_timeouts_or_forced_grants", "pool_2_sem_0")] == Severity.CRITICAL
    assert metric_severities[("semaphore_available_memory_pct", "pool_2_sem_0")] == Severity.CRITICAL
    assert metric_severities[("oversized_memory_grant_mb", "spid_88")] == Severity.CRITICAL
    assert metric_severities[("low_used_to_granted_ratio", "spid_88")] == Severity.CRITICAL
    assert metric_severities[("low_used_to_granted_ratio", "spid_94")] == Severity.WARNING

    md = render_memory_grant_report(result)
    assert "RESOURCE_SEMAPHORE starvation" in md
    assert "| Pool | Sem ID |" in md
    assert "SPID 88" in md


def test_pending_memory_grant_with_null_fields_avoids_type_error_and_zero_div(
    thresholds: ThresholdsConfig,
) -> None:
    semaphores = [
        ResourceSemaphoreSnapshot(
            resource_semaphore_id=1,
            pool_id=2,
            target_memory_mb=0.0,  # Small-query semaphore can report 0 target when idle
            available_memory_mb=0.0,
            granted_memory_mb=0.0,
            used_memory_mb=0.0,
            grantee_count=0,
            waiter_count=1,
        )
    ]
    pending_null_grant = MemoryGrantEntry(
        session_id=142,
        database_name="ecommerce_oltp",
        login_name="checkout_api",
        requested_memory_mb=1024.0,
        granted_memory_mb=None,
        used_memory_mb=None,
        max_used_memory_mb=None,
        ideal_memory_mb=None,
        wait_order=None,
        wait_time_sec=None,
        grant_time=None,
    )
    active_zero_used = MemoryGrantEntry(
        session_id=143,
        database_name="ecommerce_oltp",
        login_name="report_svc",
        requested_memory_mb=512.0,
        granted_memory_mb=512.0,
        used_memory_mb=None,
        max_used_memory_mb=None,
        ideal_memory_mb=512.0,
        grant_time="2026-03-15T10:00:00",
    )

    assert pending_null_grant.is_pending is True
    assert pending_null_grant.used_to_granted_ratio is None
    assert active_zero_used.is_pending is False
    assert active_zero_used.used_to_granted_ratio == 0.0

    result = evaluate_memory_grants(
        "sql-src-01",
        semaphores,
        [pending_null_grant, active_zero_used],
        thresholds.mssql.memory_grants,
    )

    assert len(result.pending_grants) == 1
    assert result.pending_grants[0].session_id == 142
    assert result.report.metrics_summary["active_grants"] == 1
    assert result.report.metrics_summary["pending_grants"] == 1
    assert result.report.metrics_summary["total_granted_mb"] == 512.0
    assert semaphores[0].available_memory_pct == 0.0
    md = render_memory_grant_report(result)
    assert "Pending / Waiting Queries**: 1" in md
