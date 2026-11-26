"""Airflow DAG: SQL Server Proactive Instance Health Monitoring (every 5 minutes)."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from airflow.decorators import dag, task
from airflow.models.param import Param
from airflow.providers.microsoft.mssql.hooks.mssql import MsSqlHook

from src.alerting.notifier import AlertChannel, AlertDispatcher, format_markdown_alert
from src.config import load_thresholds
from src.mssql.health_evaluator import (
    BackupSlaMetric,
    BlockingChainMetric,
    DatabaseFileSpaceMetric,
    MssqlHealthSnapshot,
    WaitStatMetric,
    evaluate_mssql_health,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQL_HEALTH_PATH = PROJECT_ROOT / "sql" / "mssql" / "instance_health_check.sql"

DEFAULT_ARGS = {
    "owner": "dbre-team",
    "depends_on_past": False,
    "retries": 1,
    "retry_delay": timedelta(minutes=1),
    "execution_timeout": timedelta(minutes=3),
}


def _split_result_sets(cursor: Any) -> list[list[dict[str, Any]]]:
    """Read all multi-result sets returned by a single SQL Server diagnostic batch."""
    result_sets: list[list[dict[str, Any]]] = []
    while True:
        if cursor.description:
            cols = [col[0] for col in cursor.description]
            rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
            result_sets.append(rows)
        if not cursor.nextset():
            break
    return result_sets


@dag(
    dag_id="mssql_instance_health_check",
    description="Proactive SQL Server wait stats, blocking chain, TempDB, storage, and backup SLA check",
    schedule="*/5 * * * *",
    start_date=datetime(2026, 1, 1),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["dba", "mssql", "health-monitoring"],
    params={
        "mssql_conn_id": Param("mssql_oltp_prod", type="string"),
        "instance_label": Param("sql-src-01", type="string"),
        "dry_run_alerts": Param(True, type="boolean"),
    },
)
def mssql_health_check_dag() -> None:
    @task
    def collect_mssql_metrics(**context: Any) -> dict[str, Any]:
        params = context["params"]
        hook = MsSqlHook(mssql_conn_id=params["mssql_conn_id"])
        sql_script = SQL_HEALTH_PATH.read_text(encoding="utf-8")

        conn = hook.get_conn()
        try:
            with conn.cursor() as cursor:
                cursor.execute(sql_script)
                sets = _split_result_sets(cursor)
        finally:
            conn.close()

        waits = sets[0] if len(sets) > 0 else []
        blocking = sets[1] if len(sets) > 1 else []
        tempdb_rows = sets[2] if len(sets) > 2 else []
        file_rows = sets[3] if len(sets) > 3 else []
        backup_rows = sets[4] if len(sets) > 4 else []

        tempdb = tempdb_rows[0] if tempdb_rows else {}
        return {
            "instance": params["instance_label"],
            "tempdb_free_pct": (
                float(tempdb["tempdb_free_pct"])
                if tempdb.get("tempdb_free_pct") is not None
                else 100.0
            ),
            "tempdb_total_mb": (
                float(tempdb["tempdb_total_mb"])
                if tempdb.get("tempdb_total_mb") is not None
                else 0.0
            ),
            "tempdb_free_mb": (
                float(tempdb["tempdb_free_mb"])
                if tempdb.get("tempdb_free_mb") is not None
                else 0.0
            ),
            "top_waits": waits,
            "blocking_chains": blocking,
            "file_spaces": file_rows,
            "backup_slas": backup_rows,
        }

    @task
    def evaluate_and_notify(raw_metrics: dict[str, Any], **context: Any) -> dict[str, Any]:
        cfg = load_thresholds()
        snapshot = MssqlHealthSnapshot(
            instance=raw_metrics["instance"],
            tempdb_free_pct=raw_metrics["tempdb_free_pct"],
            tempdb_total_mb=raw_metrics["tempdb_total_mb"],
            tempdb_free_mb=raw_metrics["tempdb_free_mb"],
            blocking_chains=[
                BlockingChainMetric(
                    session_id=int(r["session_id"]),
                    blocking_session_id=int(r["blocking_session_id"]),
                    wait_duration_sec=float(r["wait_duration_sec"] or 0.0),
                    database_name=str(r.get("database_name") or "unknown"),
                    wait_type=str(r.get("wait_type") or "LCK"),
                    blocker_login_name=str(r.get("blocker_login_name") or ""),
                    head_blocker_session_id=(
                        int(r["head_blocker_session_id"])
                        if r.get("head_blocker_session_id") is not None
                        else None
                    ),
                    chain_depth=int(r["chain_depth"]) if r.get("chain_depth") is not None else 1,
                )
                for r in raw_metrics.get("blocking_chains", [])
            ],
            file_spaces=[
                DatabaseFileSpaceMetric(
                    database_name=str(r["database_name"]),
                    logical_name=str(r["logical_name"]),
                    file_type=str(r["file_type"]),
                    allocated_mb=float(r["allocated_mb"] or 0.0),
                    used_mb=float(r["used_mb"] or 0.0),
                    used_pct=(
                        float(r["allocated_used_pct"])
                        if r.get("allocated_used_pct") is not None
                        else 0.0
                    ),
                )
                for r in raw_metrics.get("file_spaces", [])
            ],
            backup_slas=[
                BackupSlaMetric(
                    database_name=str(r["database_name"]),
                    recovery_model=str(r["recovery_model"]),
                    hours_since_full_backup=(
                        float(r["hours_since_full_backup"])
                        if r.get("hours_since_full_backup") is not None
                        else None
                    ),
                    hours_since_log_backup=(
                        float(r["hours_since_log_backup"])
                        if r.get("hours_since_log_backup") is not None
                        else None
                    ),
                    database_state=str(r.get("database_state") or "ONLINE"),
                )
                for r in raw_metrics.get("backup_slas", [])
            ],
            top_waits=[
                WaitStatMetric(
                    wait_type=str(r["wait_type"]),
                    wait_time_sec=float(r["wait_time_sec"]),
                    wait_pct=float(r["wait_pct"]),
                )
                for r in raw_metrics.get("top_waits", [])
            ],
        )

        report = evaluate_mssql_health(snapshot, cfg.mssql)
        eligible = report.filter_by_min_severity(cfg.alerting.min_severity)

        if eligible:
            logger.warning(
                "\n%s",
                format_markdown_alert(
                    report,
                    eligible,
                    environment=cfg.alerting.environment,
                    runbook_base_url=cfg.alerting.runbook_base_url,
                ),
            )

        dry_run = bool(context["params"]["dry_run_alerts"]) or os.getenv("ALERT_DRY_RUN", "true").lower() == "true"
        dispatcher = AlertDispatcher(
            min_severity=cfg.alerting.min_severity,
            environment=cfg.alerting.environment,
            runbook_base_url=cfg.alerting.runbook_base_url,
            dry_run=dry_run,
        )
        webhook_url = os.getenv("ALERT_SLACK_WEBHOOK_URL", "")
        result = dispatcher.dispatch(report, channel=AlertChannel.SLACK, endpoint_url=webhook_url)

        return {
            "instance": report.instance,
            "overall_severity": report.overall_severity.value,
            "findings_count": len(report.findings),
            "alert_sent": result.sent,
            "dry_run": result.dry_run,
        }

    metrics = collect_mssql_metrics()
    evaluate_and_notify(metrics)


mssql_health_check_dag()
