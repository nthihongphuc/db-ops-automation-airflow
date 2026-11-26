"""Airflow DAG: SQL Server Automated Index Maintenance (Weekly Window, Dry-Run Safe)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from airflow.decorators import dag, task
from airflow.models.param import Param
from airflow.providers.microsoft.mssql.hooks.mssql import MsSqlHook

from src.config import load_thresholds
from src.models import MaintenanceActionType
from src.mssql.index_maintenance import (
    IndexFragmentationCandidate,
    plan_index_maintenance,
    quote_mssql_ident,
    render_maintenance_script,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQL_INDEX_SCAN_PATH = PROJECT_ROOT / "sql" / "mssql" / "index_fragmentation_scan.sql"

DEFAULT_ARGS = {
    "owner": "dbre-team",
    "depends_on_past": False,
    "retries": 0,  # Never blindly retry DDL index rebuilds without review
    "execution_timeout": timedelta(hours=2),
}


@dag(
    dag_id="mssql_index_maintenance",
    description="Scans index fragmentation and runs REORGANIZE / ONLINE REBUILD with lock-timeout guardrails",
    schedule="0 2 * * 0",  # Sundays 02:00 UTC maintenance window
    start_date=datetime(2026, 1, 1),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["dba", "mssql", "maintenance", "indexes"],
    params={
        "mssql_conn_id": Param("mssql_oltp_prod", type="string"),
        "instance_label": Param("sql-src-01", type="string"),
        "dry_run": Param(True, type="boolean"),
        "online_rebuild": Param(True, type="boolean"),
        "wait_at_low_priority": Param(True, type="boolean"),
        "max_duration_minutes": Param(1, type="integer", minimum=1, maximum=30),
        "abort_after_wait": Param("SELF", type="string", enum=["NONE", "SELF", "BLOCKERS"]),
        "maxdop": Param(2, type="integer", minimum=1, maximum=8),
        "lock_timeout_ms": Param(5000, type="integer", minimum=1000, maximum=60000),
    },
)
def mssql_index_maintenance_dag() -> None:
    @task
    def scan_fragmented_indexes(**context: Any) -> list[dict[str, Any]]:
        params = context["params"]
        hook = MsSqlHook(mssql_conn_id=params["mssql_conn_id"])
        sql_script = SQL_INDEX_SCAN_PATH.read_text(encoding="utf-8")

        conn = hook.get_conn()
        try:
            with conn.cursor() as cursor:
                cursor.execute(sql_script)
                if not cursor.description:
                    return []
                cols = [c[0] for c in cursor.description]
                return [dict(zip(cols, row)) for row in cursor.fetchall()]
        finally:
            conn.close()

    @task
    def plan_and_execute_maintenance(rows: list[dict[str, Any]], **context: Any) -> dict[str, Any]:
        params = context["params"]
        cfg = load_thresholds()
        dry_run = bool(params["dry_run"])

        candidates = [
            IndexFragmentationCandidate(
                database_name=str(r["database_name"]),
                schema_name=str(r["schema_name"]),
                table_name=str(r["table_name"]),
                index_name=str(r["index_name"]) if r.get("index_name") is not None else None,
                avg_fragmentation_pct=float(r["avg_fragmentation_pct"]),
                page_count=int(r["page_count"]),
                index_type=str(r.get("index_type") or "NONCLUSTERED"),
                partition_number=int(r.get("partition_number") or 1),
                is_partitioned=bool(r.get("is_partitioned", False)),
                allow_page_locks=bool(r.get("allow_page_locks", True)),
                index_id=int(r["index_id"]) if r.get("index_id") is not None else 2,
                is_disabled=bool(r.get("is_disabled", False)),
            )
            for r in rows
        ]

        actions = plan_index_maintenance(
            instance=params["instance_label"],
            candidates=candidates,
            thresholds=cfg.mssql.index_maintenance,
            online=bool(params["online_rebuild"]),
            maxdop=int(params["maxdop"]),
            lock_timeout_ms=int(params["lock_timeout_ms"]),
            wait_at_low_priority=bool(params["wait_at_low_priority"]),
            max_duration_minutes=int(params["max_duration_minutes"]),
            abort_after_wait=str(params["abort_after_wait"]),
            dry_run=dry_run,
        )

        script = render_maintenance_script(actions)
        logger.info("Generated Index Maintenance Plan:\n%s", script)

        actionable = [a for a in actions if a.action_type != MaintenanceActionType.NOOP]
        executed_count = 0

        if not dry_run and actionable:
            hook = MsSqlHook(mssql_conn_id=params["mssql_conn_id"])
            conn = hook.get_conn()
            conn.autocommit = True
            try:
                with conn.cursor() as cursor:
                    for action in actionable:
                        logger.info("Executing %s on %s.%s", action.action_type.value, action.object_name, action.index_name)
                        cursor.execute(f"USE {quote_mssql_ident(action.database)};\n{action.sql_statement}")
                        executed_count += 1
            finally:
                conn.close()

        return {
            "instance": params["instance_label"],
            "dry_run": dry_run,
            "scanned": len(candidates),
            "reorganize_count": sum(1 for a in actionable if a.action_type == MaintenanceActionType.REORGANIZE),
            "rebuild_count": sum(1 for a in actionable if a.action_type == MaintenanceActionType.REBUILD),
            "executed": executed_count,
        }

    plan_and_execute_maintenance(scan_fragmented_indexes())


mssql_index_maintenance_dag()
