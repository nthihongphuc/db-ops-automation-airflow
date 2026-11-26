"""Airflow DAG: SQL Server Memory Grant & RESOURCE_SEMAPHORE Contention Report."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from airflow.decorators import dag, task
from airflow.models.param import Param
from airflow.providers.microsoft.mssql.hooks.mssql import MsSqlHook

from src.alerting.notifier import AlertChannel, AlertDispatcher
from src.config import load_thresholds
from src.mssql.memory_grant_report import (
    MemoryGrantEntry,
    ResourceSemaphoreSnapshot,
    evaluate_memory_grants,
    render_memory_grant_report,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQL_MEMORY_GRANT_PATH = PROJECT_ROOT / "sql" / "mssql" / "memory_grant_analysis.sql"

DEFAULT_ARGS = {
    "owner": "dbre-team",
    "depends_on_past": False,
    "retries": 1,
    "retry_delay": timedelta(minutes=1),
    "execution_timeout": timedelta(minutes=3),
}


@dag(
    dag_id="mssql_memory_grant_report",
    description="Monitors SQL Server query memory grants and RESOURCE_SEMAPHORE contention",
    schedule="*/15 * * * *",
    start_date=datetime(2026, 1, 1),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["dba", "mssql", "memory-grants", "performance"],
    params={
        "mssql_conn_id": Param("mssql_oltp_prod", type="string"),
        "instance_label": Param("sql-src-01", type="string"),
        "dry_run_alerts": Param(True, type="boolean"),
    },
)
def mssql_memory_grant_report_dag() -> None:
    @task
    def fetch_memory_grant_snapshot(**context: Any) -> dict[str, Any]:
        params = context["params"]
        hook = MsSqlHook(mssql_conn_id=params["mssql_conn_id"])
        sql_script = SQL_MEMORY_GRANT_PATH.read_text(encoding="utf-8")

        sets: list[list[dict[str, Any]]] = []
        conn = hook.get_conn()
        try:
            with conn.cursor() as cursor:
                cursor.execute(sql_script)
                while True:
                    if cursor.description:
                        cols = [c[0] for c in cursor.description]
                        sets.append([dict(zip(cols, row)) for row in cursor.fetchall()])
                    if not cursor.nextset():
                        break
        finally:
            conn.close()

        return {
            "instance": params["instance_label"],
            "semaphores": sets[0] if len(sets) > 0 else [],
            "grants": sets[1] if len(sets) > 1 else [],
        }

    @task
    def analyze_and_report(payload: dict[str, Any], **context: Any) -> dict[str, Any]:
        cfg = load_thresholds()
        semaphores = [
            ResourceSemaphoreSnapshot(
                resource_semaphore_id=int(s["resource_semaphore_id"]),
                pool_id=int(s["pool_id"]),
                target_memory_mb=float(s["target_memory_mb"] or 0.0),
                available_memory_mb=float(s["available_memory_mb"] or 0.0),
                granted_memory_mb=float(s["granted_memory_mb"] or 0.0),
                used_memory_mb=float(s["used_memory_mb"] or 0.0),
                grantee_count=int(s["grantee_count"] or 0),
                waiter_count=int(s["waiter_count"] or 0),
                timeout_error_count=int(s["timeout_error_count"] or 0),
                forced_grant_count=int(s["forced_grant_count"] or 0),
            )
            for s in payload.get("semaphores", [])
        ]
        grants = [
            MemoryGrantEntry(
                session_id=int(g["session_id"]),
                database_name=str(g.get("database_name") or "unknown"),
                login_name=str(g.get("login_name") or ""),
                requested_memory_mb=(
                    float(g["requested_memory_mb"])
                    if g.get("requested_memory_mb") is not None
                    else None
                ),
                granted_memory_mb=(
                    float(g["granted_memory_mb"])
                    if g.get("granted_memory_mb") is not None
                    else None
                ),
                used_memory_mb=(
                    float(g["used_memory_mb"])
                    if g.get("used_memory_mb") is not None
                    else None
                ),
                max_used_memory_mb=(
                    float(g["max_used_memory_mb"])
                    if g.get("max_used_memory_mb") is not None
                    else None
                ),
                ideal_memory_mb=(
                    float(g["ideal_memory_mb"])
                    if g.get("ideal_memory_mb") is not None
                    else None
                ),
                dop=int(g["dop"]) if g.get("dop") is not None else 1,
                wait_order=int(g["wait_order"]) if g.get("wait_order") is not None else None,
                wait_time_sec=(
                    float(g["wait_time_sec"])
                    if g.get("wait_time_sec") is not None
                    else 0.0
                ),
                sql_preview=str(g.get("sql_preview") or ""),
                grant_time=str(g["grant_time"]) if g.get("grant_time") is not None else None,
            )
            for g in payload.get("grants", [])
        ]

        analysis = evaluate_memory_grants(
            instance=payload["instance"],
            semaphores=semaphores,
            grants=grants,
            thresholds=cfg.mssql.memory_grants,
        )
        markdown_report = render_memory_grant_report(analysis)
        logger.info("\n%s", markdown_report)

        dry_run = bool(context["params"]["dry_run_alerts"]) or os.getenv("ALERT_DRY_RUN", "true").lower() == "true"
        dispatcher = AlertDispatcher(
            min_severity=cfg.alerting.min_severity,
            environment=cfg.alerting.environment,
            runbook_base_url=cfg.alerting.runbook_base_url,
            dry_run=dry_run,
        )
        dispatch_result = dispatcher.dispatch(
            analysis.report,
            channel=AlertChannel.WEBHOOK,
            endpoint_url=os.getenv("ALERT_GENERIC_WEBHOOK_URL", ""),
        )
        return {
            "instance": analysis.report.instance,
            "severity": analysis.report.overall_severity.value,
            "findings": len(analysis.report.findings),
            "alert_sent": dispatch_result.sent,
        }

    analyze_and_report(fetch_memory_grant_snapshot())


mssql_memory_grant_report_dag()
