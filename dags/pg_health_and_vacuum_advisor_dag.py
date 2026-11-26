"""Airflow DAG: PostgreSQL Instance Health Check & VACUUM/REINDEX CONCURRENTLY Advisor."""

from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from airflow.decorators import dag, task
from airflow.models.param import Param
from airflow.providers.postgres.hooks.postgres import PostgresHook

from src.alerting.notifier import AlertChannel, AlertDispatcher, format_markdown_alert
from src.config import load_thresholds
from src.postgres.health_evaluator import (
    PostgresDatabaseCacheMetric,
    PostgresHealthSnapshot,
    PostgresReplicationMetric,
    PostgresSessionMetric,
    PostgresXidMetric,
    evaluate_postgres_health,
)
from src.postgres.vacuum_reindex_advisor import (
    PostgresIndexCandidate,
    PostgresTableBloatCandidate,
    advise_postgres_maintenance,
    render_pg_maintenance_script,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQL_PG_HEALTH_PATH = PROJECT_ROOT / "sql" / "postgres" / "instance_health_check.sql"
SQL_PG_ADVISOR_PATH = PROJECT_ROOT / "sql" / "postgres" / "vacuum_reindex_advisor.sql"

DEFAULT_ARGS = {
    "owner": "dbre-team",
    "depends_on_past": False,
    "retries": 1,
    "retry_delay": timedelta(minutes=1),
    "execution_timeout": timedelta(minutes=5),
}


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split multi-query PostgreSQL diagnostic file into individual SQL statements."""
    without_block_comments = re.sub(r"/\*.*?\*/", "", sql_text, flags=re.DOTALL)
    statements: list[str] = []
    for chunk in without_block_comments.split(";"):
        cleaned = "\n".join(
            line for line in chunk.splitlines() if not line.strip().startswith("--")
        ).strip()
        if cleaned:
            statements.append(cleaned)
    return statements


def _run_pg_queries(hook: PostgresHook, sql_path: Path) -> list[list[dict[str, Any]]]:
    statements = _split_sql_statements(sql_path.read_text(encoding="utf-8"))
    results: list[list[dict[str, Any]]] = []
    conn = hook.get_conn()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SET statement_timeout = '5000ms'")
            for stmt in statements:
                cursor.execute(stmt)
                if cursor.description:
                    cols = [c[0] for c in cursor.description]
                    results.append([dict(zip(cols, row)) for row in cursor.fetchall()])
    finally:
        conn.close()
    return results


@dag(
    dag_id="pg_health_and_vacuum_advisor",
    description="Monitors PostgreSQL health (cache, connections, lag, XID age) and advises VACUUM/REINDEX",
    schedule="*/10 * * * *",
    start_date=datetime(2026, 1, 1),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["dba", "postgres", "health-monitoring", "vacuum"],
    params={
        "postgres_conn_id": Param("pg_oltp_prod", type="string"),
        "instance_label": Param("pg-target-01", type="string"),
        "dry_run_alerts": Param(True, type="boolean"),
    },
)
def pg_health_and_vacuum_advisor_dag() -> None:
    @task
    def collect_pg_health(**context: Any) -> dict[str, Any]:
        params = context["params"]
        hook = PostgresHook(postgres_conn_id=params["postgres_conn_id"])
        sets = _run_pg_queries(hook, SQL_PG_HEALTH_PATH)

        conn_stats = sets[1][0] if len(sets) > 1 and sets[1] else {}
        return {
            "instance": params["instance_label"],
            "caches": sets[0] if len(sets) > 0 else [],
            "connections": conn_stats,
            "sessions": sets[2] if len(sets) > 2 else [],
            "replicas": sets[3] if len(sets) > 3 else [],
            "xid_ages": sets[4] if len(sets) > 4 else [],
        }

    @task
    def evaluate_pg_health_task(raw: dict[str, Any], **context: Any) -> dict[str, Any]:
        cfg = load_thresholds()
        conn_info = raw.get("connections", {})

        snapshot = PostgresHealthSnapshot(
            instance=raw["instance"],
            total_connections=int(conn_info.get("total_connections", 0)),
            max_connections=int(conn_info.get("max_connections", 100)),
            superuser_reserved_connections=int(conn_info.get("superuser_reserved", 3)),
            database_caches=[
                PostgresDatabaseCacheMetric(
                    database_name=str(c["database_name"]),
                    cache_hit_ratio_pct=(
                        float(c["cache_hit_ratio_pct"])
                        if c.get("cache_hit_ratio_pct") is not None
                        else None
                    ),
                    blks_hit=int(c["blks_hit"]) if c.get("blks_hit") is not None else 0,
                    blks_read=int(c["blks_read"]) if c.get("blks_read") is not None else 0,
                    deadlocks=int(c["deadlocks"]) if c.get("deadlocks") is not None else 0,
                )
                for c in raw.get("caches", [])
            ],
            sessions=[
                PostgresSessionMetric(
                    pid=int(s["pid"]),
                    database_name=str(s.get("database_name") or "unknown"),
                    username=str(s.get("username") or ""),
                    state=str(s.get("state") or ""),
                    duration_sec=(
                        float(s["query_duration_sec"])
                        if str(s.get("state") or "") == "active" and s.get("query_duration_sec") is not None
                        else float(s["xact_duration_sec"])
                        if s.get("xact_duration_sec") is not None
                        else float(s["state_duration_sec"])
                        if s.get("state_duration_sec") is not None
                        else 0.0
                    ),
                    query_preview=str(s.get("query_preview") or ""),
                    application_name=str(s.get("application_name") or ""),
                )
                for s in raw.get("sessions", [])
            ],
            replicas=[
                PostgresReplicationMetric(
                    replica_name=str(r.get("replica_name") or "standby"),
                    state=str(r.get("state") or "streaming"),
                    sync_state=str(r.get("sync_state") or "async"),
                    replay_lag_mb=(
                        float(r["replay_lag_mb"])
                        if r.get("replay_lag_mb") is not None
                        else None
                    ),
                    replay_lag_sec=int(r["replay_lag_sec"]) if r.get("replay_lag_sec") is not None else None,
                )
                for r in raw.get("replicas", [])
            ],
            xid_ages=[
                PostgresXidMetric(
                    database_name=str(x["database_name"]),
                    xid_age=int(x["xid_age"]),
                )
                for x in raw.get("xid_ages", [])
            ],
        )

        report = evaluate_postgres_health(snapshot, cfg.postgres)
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
        telegram_token = os.getenv("ALERT_TELEGRAM_BOT_TOKEN", "")
        telegram_chat = os.getenv("ALERT_TELEGRAM_CHAT_ID") or ("dry-run-chat" if dry_run else "")
        dispatch_result = dispatcher.dispatch(
            report,
            channel=AlertChannel.TELEGRAM,
            endpoint_url=f"https://api.telegram.org/bot{telegram_token}/sendMessage",
            telegram_chat_id=telegram_chat,
        )

        return {
            "instance": report.instance,
            "overall_severity": report.overall_severity.value,
            "findings_count": len(report.findings),
            "alert_sent": dispatch_result.sent,
        }

    @task
    def run_vacuum_reindex_advisor(**context: Any) -> dict[str, Any]:
        params = context["params"]
        cfg = load_thresholds()
        hook = PostgresHook(postgres_conn_id=params["postgres_conn_id"])
        sets = _run_pg_queries(hook, SQL_PG_ADVISOR_PATH)

        table_rows = sets[0] if len(sets) > 0 else []
        index_rows = sets[1] if len(sets) > 1 else []

        tables = [
            PostgresTableBloatCandidate(
                database_name=str(t["database_name"]),
                schema_name=str(t["schema_name"]),
                table_name=str(t["table_name"]),
                n_live_tup=int(t["n_live_tup"] or 0),
                n_dead_tup=int(t["n_dead_tup"] or 0),
                total_size_mb=float(t["total_size_mb"] or 0.0),
                hours_since_vacuum=(
                    float(t["hours_since_vacuum"]) if t.get("hours_since_vacuum") is not None else None
                ),
                relkind=str(t.get("table_relkind") or "r"),
            )
            for t in table_rows
        ]
        indexes = [
            PostgresIndexCandidate(
                database_name=str(i["database_name"]),
                schema_name=str(i["schema_name"]),
                table_name=str(i["table_name"]),
                index_name=str(i["index_name"]),
                index_size_mb=float(i["index_size_mb"] or 0.0),
                is_valid=bool(i.get("is_valid", True)),
                index_method=str(i.get("index_method") or "btree"),
                is_primary=bool(i.get("is_primary", False)),
                relkind=str(i.get("index_relkind") or "i"),
                is_constraint_backed=bool(i.get("is_constraint_backed", False)),
                index_def=str(i.get("index_def") or ""),
            )
            for i in index_rows
        ]

        actions = advise_postgres_maintenance(
            instance=params["instance_label"],
            tables=tables,
            indexes=indexes,
            thresholds=cfg.postgres,
            dry_run=True,
        )
        script = render_pg_maintenance_script(actions)
        logger.info("PostgreSQL Vacuum & Reindex Recommendations:\n%s", script)
        return {
            "instance": params["instance_label"],
            "recommended_actions": len(actions),
        }

    health_raw = collect_pg_health()
    evaluate_pg_health_task(health_raw)
    run_vacuum_reindex_advisor()


pg_health_and_vacuum_advisor_dag()
