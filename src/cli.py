"""Standalone DBA Incident-Triage CLI for PostgreSQL and SQL Server operations.

Invokes the decoupled evaluators and maintenance planners directly from terminal
or cron without booting an Apache Airflow cluster.

Subcommands:
    - pg-health          Evaluate PostgreSQL health metrics (demo or live read-only)
    - pg-vacuum-advisor  Plan safe PostgreSQL VACUUM / REINDEX / invalid-index remediation
    - mssql-index-plan   Plan guarded SQL Server index REORGANIZE / REBUILD T-SQL
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import unquote, urlparse

from src.alerting.notifier import build_webhook_payload, format_markdown_alert
from src.config import ConfigValidationError, ThresholdsConfig, load_thresholds
from src.models import HealthReport, MaintenanceAction, MaintenanceActionType, Severity
from src.mssql.index_maintenance import (
    IndexFragmentationCandidate,
    plan_index_maintenance,
    render_maintenance_script,
)
from src.postgres.health_evaluator import (
    MAX_XID_AGE,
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
    plan_postgres_maintenance,
    render_pg_maintenance_script,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQL_PG_HEALTH_PATH = PROJECT_ROOT / "sql" / "postgres" / "instance_health_check.sql"
SQL_PG_ADVISOR_PATH = PROJECT_ROOT / "sql" / "postgres" / "vacuum_reindex_advisor.sql"
DEFAULT_STATEMENT_TIMEOUT_MS = 5000


class LiveQueryError(RuntimeError):
    """Raised when live database connectivity or read-only query execution fails."""


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def split_sql_statements(sql_text: str) -> list[str]:
    """Split a multi-statement PostgreSQL diagnostic SQL file into clean statements."""
    without_block_comments = re.sub(r"/\*.*?\*/", "", sql_text, flags=re.DOTALL)
    statements: list[str] = []
    for chunk in without_block_comments.split(";"):
        lines = [line for line in chunk.splitlines() if not line.strip().startswith("--")]
        cleaned = "\n".join(lines).strip()
        if cleaned:
            statements.append(cleaned)
    return statements


def _parse_kv_dsn(dsn: str) -> dict[str, str]:
    """Parse a libpq key=value connection string into a lowercase key mapping."""
    parsed: dict[str, str] = {}
    try:
        tokens = shlex.split(dsn)
    except ValueError:
        return parsed
    for token in tokens:
        if "=" in token:
            key, val = token.split("=", 1)
            parsed[key.strip().lower()] = val.strip()
    return parsed


def safe_instance_label_from_dsn(dsn: str, fallback: str = "pg-live") -> str:
    """Derive a credential-free host:port/database display label from a PostgreSQL DSN."""
    text = dsn.strip()
    if not text:
        return fallback

    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
        port = parsed.port
        dbname = unquote(parsed.path.lstrip("/")) if parsed.path else ""
        if host:
            host_part = f"{host}:{port}" if port else host
            return f"{host_part}/{dbname}" if dbname else host_part
        return dbname or fallback

    kv = _parse_kv_dsn(text)
    host = kv.get("host") or kv.get("hostaddr") or ""
    port = kv.get("port") or ""
    dbname = kv.get("dbname") or ""
    if host:
        host_part = f"{host}:{port}" if port else host
        return f"{host_part}/{dbname}" if dbname else host_part
    return dbname or fallback


def _run_with_dbapi_connection(
    conn: Any,
    statements: Sequence[str],
    statement_timeout_ms: int,
) -> list[list[dict[str, Any]]]:
    """Execute read-only SQL statements inside an explicit read-only transaction."""
    results: list[list[dict[str, Any]]] = []
    try:
        if hasattr(conn, "autocommit"):
            conn.autocommit = False
        with conn.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute(f"SET LOCAL statement_timeout = '{int(statement_timeout_ms)}ms'")
            for stmt in statements:
                cursor.execute(stmt)
                if cursor.description:
                    cols = [col[0] for col in cursor.description]
                    results.append([dict(zip(cols, row)) for row in cursor.fetchall()])
        return results
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def _build_psql_env(dsn: str) -> tuple[list[str], dict[str, str]]:
    """Build psql command args and env vars while keeping passwords out of process argv."""
    env = os.environ.copy()
    text = dsn.strip()

    if "://" in text:
        parsed = urlparse(text)
        if parsed.hostname:
            env["PGHOST"] = parsed.hostname
        if parsed.port:
            env["PGPORT"] = str(parsed.port)
        if parsed.path and parsed.path.lstrip("/"):
            env["PGDATABASE"] = unquote(parsed.path.lstrip("/"))
        if parsed.username:
            env["PGUSER"] = unquote(parsed.username)
        if parsed.password is not None:
            env["PGPASSWORD"] = unquote(parsed.password)
        return [], env

    kv = _parse_kv_dsn(text)
    if kv:
        env_pairs = (
            ("host", "PGHOST"),
            ("hostaddr", "PGHOSTADDR"),
            ("port", "PGPORT"),
            ("dbname", "PGDATABASE"),
            ("user", "PGUSER"),
            ("password", "PGPASSWORD"),
            ("sslmode", "PGSSLMODE"),
        )
        for k, env_name in env_pairs:
            if k in kv:
                env[env_name] = kv[k]
        return [], env

    return ["-d", text], env


def _run_with_psql_subprocess(
    psql_bin: str,
    dsn: str,
    statements: Sequence[str],
    statement_timeout_ms: int,
) -> list[list[dict[str, Any]]]:
    """Fallback read-only executor using local psql CLI emitting JSON arrays per query."""
    sql_parts = [
        "BEGIN;",
        "SET TRANSACTION READ ONLY;",
        f"SET LOCAL statement_timeout = '{int(statement_timeout_ms)}ms';",
    ]
    for stmt in statements:
        sql_parts.append(
            "SELECT COALESCE(json_agg(row_to_json(_dbops_q)), '[]'::json) FROM (\n"
            f"{stmt}\n"
            ") AS _dbops_q;"
        )
    sql_parts.append("ROLLBACK;")
    batch_sql = "\n".join(sql_parts) + "\n"

    extra_args, env = _build_psql_env(dsn)
    cmd = [psql_bin, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-q", *extra_args]
    timeout_sec = max(10.0, (statement_timeout_ms / 1000.0) * max(len(statements), 1) + 5.0)
    proc = subprocess.run(
        cmd,
        input=batch_sql,
        text=True,
        capture_output=True,
        check=False,
        env=env,
        timeout=timeout_sec,
    )
    if proc.returncode != 0:
        err_msg = (proc.stderr or "").strip() or f"psql exited with status {proc.returncode}"
        raise LiveQueryError(f"psql read-only query execution failed: {err_msg}")

    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != len(statements):
        raise LiveQueryError(
            f"Expected {len(statements)} result sets from psql, received {len(lines)}"
        )

    results: list[list[dict[str, Any]]] = []
    for line in lines:
        parsed = json.loads(line)
        if not isinstance(parsed, list):
            raise LiveQueryError("Unexpected non-list JSON payload returned from psql")
        results.append(parsed)
    return results


def execute_pg_readonly_queries(
    dsn: str,
    sql_path: Path,
    *,
    statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
) -> list[list[dict[str, Any]]]:
    """Execute a read-only PostgreSQL SQL file using psycopg, psycopg2, or psql fallback."""
    if statement_timeout_ms <= 0:
        raise ValueError("statement_timeout_ms must be > 0")
    if not sql_path.is_file():
        raise FileNotFoundError(f"SQL diagnostic template not found: {sql_path}")

    statements = split_sql_statements(sql_path.read_text(encoding="utf-8"))
    if not statements:
        raise LiveQueryError(f"No SQL statements found in template: {sql_path}")

    # Adapter 1: psycopg (v3)
    try:
        psycopg_mod = importlib.import_module("psycopg")
    except ImportError:
        psycopg_mod = None

    if psycopg_mod is not None:
        try:
            conn = psycopg_mod.connect(dsn, autocommit=False)
            return _run_with_dbapi_connection(conn, statements, statement_timeout_ms)
        except Exception as exc:
            raise LiveQueryError(
                f"PostgreSQL read-only query failed via psycopg ({type(exc).__name__}): {exc}"
            ) from exc

    # Adapter 2: psycopg2
    try:
        psycopg2_mod = importlib.import_module("psycopg2")
    except ImportError:
        psycopg2_mod = None

    if psycopg2_mod is not None:
        try:
            conn = psycopg2_mod.connect(dsn)
            return _run_with_dbapi_connection(conn, statements, statement_timeout_ms)
        except Exception as exc:
            raise LiveQueryError(
                f"PostgreSQL read-only query failed via psycopg2 ({type(exc).__name__}): {exc}"
            ) from exc

    # Adapter 3: psql subprocess fallback
    psql_bin = shutil.which("psql")
    if psql_bin:
        return _run_with_psql_subprocess(psql_bin, dsn, statements, statement_timeout_ms)

    raise LiveQueryError(
        "No PostgreSQL client adapter available. Install 'psycopg2-binary' or 'psycopg', "
        "or ensure 'psql' is available on PATH."
    )


def _to_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    return int(value)


def _to_float(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    return float(value)


def build_pg_health_snapshot_from_results(
    instance: str,
    sets: Sequence[Sequence[dict[str, Any]]],
) -> PostgresHealthSnapshot:
    """Convert the 5 result sets of sql/postgres/instance_health_check.sql into a snapshot."""
    cache_rows = sets[0] if len(sets) > 0 else []
    conn_rows = sets[1] if len(sets) > 1 else []
    session_rows = sets[2] if len(sets) > 2 else []
    replica_rows = sets[3] if len(sets) > 3 else []
    xid_rows = sets[4] if len(sets) > 4 else []

    conn_info = conn_rows[0] if conn_rows else {}

    return PostgresHealthSnapshot(
        instance=instance,
        total_connections=_to_int(conn_info.get("total_connections"), 0),
        max_connections=_to_int(conn_info.get("max_connections"), 100),
        superuser_reserved_connections=_to_int(conn_info.get("superuser_reserved"), 3),
        database_caches=[
            PostgresDatabaseCacheMetric(
                database_name=str(row["database_name"]),
                cache_hit_ratio_pct=(
                    float(row["cache_hit_ratio_pct"])
                    if row.get("cache_hit_ratio_pct") is not None
                    else None
                ),
                blks_hit=_to_int(row.get("blks_hit"), 0),
                blks_read=_to_int(row.get("blks_read"), 0),
                deadlocks=_to_int(row.get("deadlocks"), 0),
            )
            for row in cache_rows
        ],
        sessions=[
            PostgresSessionMetric(
                pid=_to_int(row["pid"]),
                database_name=str(row.get("database_name") or "unknown"),
                username=str(row.get("username") or ""),
                state=str(row.get("state") or ""),
                duration_sec=(
                    float(row["query_duration_sec"])
                    if str(row.get("state") or "") == "active"
                    and row.get("query_duration_sec") is not None
                    else float(row["xact_duration_sec"])
                    if row.get("xact_duration_sec") is not None
                    else float(row["state_duration_sec"])
                    if row.get("state_duration_sec") is not None
                    else 0.0
                ),
                query_preview=str(row.get("query_preview") or ""),
                application_name=str(row.get("application_name") or ""),
            )
            for row in session_rows
        ],
        replicas=[
            PostgresReplicationMetric(
                replica_name=str(row.get("replica_name") or "standby"),
                state=str(row.get("state") or "streaming"),
                sync_state=str(row.get("sync_state") or "async"),
                replay_lag_mb=(
                    float(row["replay_lag_mb"])
                    if row.get("replay_lag_mb") is not None
                    else None
                ),
                replay_lag_sec=(
                    int(row["replay_lag_sec"])
                    if row.get("replay_lag_sec") is not None
                    else None
                ),
            )
            for row in replica_rows
        ],
        xid_ages=[
            PostgresXidMetric(
                database_name=str(row["database_name"]),
                xid_age=_to_int(row.get("xid_age"), 0),
            )
            for row in xid_rows
        ],
    )


def build_pg_advisor_inputs_from_results(
    sets: Sequence[Sequence[dict[str, Any]]],
) -> tuple[list[PostgresTableBloatCandidate], list[PostgresIndexCandidate]]:
    """Convert the 2 result sets of sql/postgres/vacuum_reindex_advisor.sql into models."""
    table_rows = sets[0] if len(sets) > 0 else []
    index_rows = sets[1] if len(sets) > 1 else []

    tables = [
        PostgresTableBloatCandidate(
            database_name=str(row["database_name"]),
            schema_name=str(row["schema_name"]),
            table_name=str(row["table_name"]),
            n_live_tup=_to_int(row.get("n_live_tup"), 0),
            n_dead_tup=_to_int(row.get("n_dead_tup"), 0),
            total_size_mb=_to_float(row.get("total_size_mb"), 0.0),
            hours_since_vacuum=(
                float(row["hours_since_vacuum"])
                if row.get("hours_since_vacuum") is not None
                else None
            ),
            relkind=str(row.get("table_relkind") or "r"),
        )
        for row in table_rows
    ]
    indexes = [
        PostgresIndexCandidate(
            database_name=str(row["database_name"]),
            schema_name=str(row["schema_name"]),
            table_name=str(row["table_name"]),
            index_name=str(row["index_name"]),
            index_size_mb=_to_float(row.get("index_size_mb"), 0.0),
            is_valid=bool(row.get("is_valid", True)),
            index_method=str(row.get("index_method") or "btree"),
            estimated_bloat_pct=_to_float(row.get("estimated_bloat_pct"), 0.0),
            is_primary=bool(row.get("is_primary", False)),
            relkind=str(row.get("index_relkind") or "i"),
            is_constraint_backed=bool(row.get("is_constraint_backed", False)),
            index_def=str(row.get("index_def") or ""),
        )
        for row in index_rows
    ]
    return tables, indexes


# ---------------------------------------------------------------------------
# Realistic Offline Demo Snapshots (--mode demo)
# ---------------------------------------------------------------------------


def build_demo_pg_health_snapshot(
    *,
    scenario: str = "degraded",
    instance: str = "pg-demo-01",
) -> PostgresHealthSnapshot:
    """Return a realistic offline PostgreSQL metric snapshot for demo & CI runs."""
    if scenario == "healthy":
        return PostgresHealthSnapshot(
            instance=instance,
            total_connections=42,
            max_connections=200,
            superuser_reserved_connections=3,
            database_caches=[
                PostgresDatabaseCacheMetric(
                    "retail_demo",
                    cache_hit_ratio_pct=99.68,
                    blks_hit=9_968_000,
                    blks_read=32_000,
                    deadlocks=0,
                ),
            ],
            sessions=[
                PostgresSessionMetric(
                    pid=2104,
                    database_name="retail_demo",
                    username="checkout_app",
                    state="active",
                    duration_sec=0.4,
                    query_preview="SELECT id, status FROM orders WHERE id = $1",
                    application_name="checkout-api",
                ),
            ],
            replicas=[
                PostgresReplicationMetric(
                    replica_name="pg-standby-01",
                    state="streaming",
                    sync_state="async",
                    replay_lag_mb=2.4,
                    replay_lag_sec=0,
                ),
            ],
            xid_ages=[
                PostgresXidMetric("retail_demo", xid_age=180_000_000),  # ~8.4%
            ],
        )

    if scenario == "warning":
        return PostgresHealthSnapshot(
            instance=instance,
            total_connections=158,  # 158 / 197 = 80.2% -> WARNING
            max_connections=200,
            superuser_reserved_connections=3,
            database_caches=[
                PostgresDatabaseCacheMetric(
                    "retail_demo",
                    cache_hit_ratio_pct=96.9,
                    blks_hit=969_000,
                    blks_read=31_000,
                    deadlocks=1,
                ),
            ],
            sessions=[
                PostgresSessionMetric(
                    pid=3108,
                    database_name="retail_demo",
                    username="reporting_ro",
                    state="active",
                    duration_sec=185.0,
                    query_preview="SELECT customer_id, SUM(amount_cents) FROM ledger GROUP BY 1",
                    application_name="bi-worker",
                ),
            ],
            replicas=[
                PostgresReplicationMetric(
                    replica_name="pg-standby-01",
                    state="streaming",
                    sync_state="async",
                    replay_lag_mb=88.5,
                    replay_lag_sec=14,
                ),
            ],
            xid_ages=[
                PostgresXidMetric("retail_demo", xid_age=int(MAX_XID_AGE * 0.54)),  # 54% -> WARNING
            ],
        )

    # Default: "degraded" (realistic incident with both WARNING & CRITICAL findings)
    return PostgresHealthSnapshot(
        instance=instance,
        total_connections=184,  # 184 / 197 = 93.4% -> CRITICAL
        max_connections=200,
        superuser_reserved_connections=3,
        database_caches=[
            PostgresDatabaseCacheMetric(
                "retail_demo",
                cache_hit_ratio_pct=96.4,
                blks_hit=964_000,
                blks_read=36_000,
                deadlocks=2,
            ),
            PostgresDatabaseCacheMetric(
                "analytics_staging",
                cache_hit_ratio_pct=99.72,
                blks_hit=997_200,
                blks_read=2_800,
                deadlocks=0,
            ),
        ],
        sessions=[
            PostgresSessionMetric(
                pid=4210,
                database_name="retail_demo",
                username="checkout_svc",
                state="idle in transaction",
                duration_sec=342.5,
                query_preview="BEGIN; UPDATE inventory_reservations SET qty = qty - 1 WHERE sku = $1",
                application_name="checkout-worker",
            ),
            PostgresSessionMetric(
                pid=4219,
                database_name="retail_demo",
                username="analytics_ro",
                state="active",
                duration_sec=215.0,
                query_preview="SELECT date_trunc('hour', created_at), COUNT(*) FROM order_events GROUP BY 1",
                application_name="metabase",
            ),
        ],
        replicas=[
            PostgresReplicationMetric(
                replica_name="pg-standby-01",
                state="streaming",
                sync_state="async",
                replay_lag_mb=92.5,
                replay_lag_sec=19,
            ),
        ],
        xid_ages=[
            PostgresXidMetric("retail_demo", xid_age=int(MAX_XID_AGE * 0.54)),  # 54% -> WARNING
        ],
    )


def build_demo_pg_advisor_inputs(
    *,
    scenario: str = "degraded",
) -> tuple[list[PostgresTableBloatCandidate], list[PostgresIndexCandidate]]:
    """Return realistic offline PostgreSQL table bloat & index candidates."""
    if scenario == "healthy":
        return (
            [
                PostgresTableBloatCandidate(
                    database_name="retail_demo",
                    schema_name="public",
                    table_name="products",
                    n_live_tup=50_000,
                    n_dead_tup=250,
                    total_size_mb=42.0,
                    hours_since_vacuum=3.5,
                    relkind="r",
                ),
            ],
            [
                PostgresIndexCandidate(
                    database_name="retail_demo",
                    schema_name="public",
                    table_name="products",
                    index_name="idx_products_sku",
                    index_size_mb=64.0,
                    is_valid=True,
                    estimated_bloat_pct=8.0,
                    relkind="i",
                ),
            ],
        )

    tables = [
        # Healthy table -> skipped
        PostgresTableBloatCandidate(
            database_name="retail_demo",
            schema_name="public",
            table_name="products",
            n_live_tup=50_000,
            n_dead_tup=320,
            total_size_mb=42.0,
            hours_since_vacuum=4.0,
            relkind="r",
        ),
        # High dead-tuple ratio (~31.3%) -> CRITICAL VACUUM (ANALYZE)
        PostgresTableBloatCandidate(
            database_name="retail_demo",
            schema_name="ops_demo",
            table_name="orders_ledger",
            n_live_tup=180_000,
            n_dead_tup=82_000,
            total_size_mb=640.0,
            hours_since_vacuum=18.5,
            relkind="r",
        ),
        # Stale autovacuum (96h) -> WARNING VACUUM (ANALYZE)
        PostgresTableBloatCandidate(
            database_name="retail_demo",
            schema_name="public",
            table_name="session_tokens",
            n_live_tup=220_000,
            n_dead_tup=9_500,
            total_size_mb=148.0,
            hours_since_vacuum=96.0,
            relkind="r",
        ),
        # Partitioned parent (relkind='p') -> safely ignored by advisor
        PostgresTableBloatCandidate(
            database_name="retail_demo",
            schema_name="sales",
            table_name="events_parent",
            n_live_tup=100_000,
            n_dead_tup=50_000,
            total_size_mb=500.0,
            hours_since_vacuum=12.0,
            relkind="p",
        ),
    ]
    indexes = [
        # Invalid non-constraint index -> CRITICAL DROP INDEX CONCURRENTLY
        PostgresIndexCandidate(
            database_name="retail_demo",
            schema_name="ops_demo",
            table_name="orders_ledger",
            index_name="idx_orders_ledger_dup",
            index_size_mb=24.5,
            is_valid=False,
            index_method="btree",
            relkind="i",
            is_constraint_backed=False,
            index_def="CREATE UNIQUE INDEX idx_orders_ledger_dup ON ops_demo.orders_ledger USING btree (external_ref)",
        ),
        # Bloated large valid leaf index -> WARNING REINDEX INDEX CONCURRENTLY
        PostgresIndexCandidate(
            database_name="retail_demo",
            schema_name="sales",
            table_name="orders",
            index_name="idx_orders_customer_status",
            index_size_mb=420.0,
            is_valid=True,
            index_method="btree",
            estimated_bloat_pct=41.5,
            relkind="i",
        ),
        # Partitioned parent index (relkind='I') -> safely ignored by advisor
        PostgresIndexCandidate(
            database_name="retail_demo",
            schema_name="sales",
            table_name="events_parent",
            index_name="idx_events_parent_ts",
            index_size_mb=620.0,
            is_valid=True,
            index_method="btree",
            estimated_bloat_pct=60.0,
            relkind="I",
        ),
    ]
    return tables, indexes


def build_demo_mssql_index_candidates() -> list[IndexFragmentationCandidate]:
    """Return realistic SQL Server index fragmentation candidates covering all guardrails."""
    return [
        # >= 30% -> REBUILD WITH (ONLINE = ON (WAIT_AT_LOW_PRIORITY ...), MAXDOP = 2, SORT_IN_TEMPDB = ON)
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="sales",
            table_name="order_items",
            index_name="IX_order_items_product",
            avg_fragmentation_pct=54.8,
            page_count=120_000,
            index_type="NONCLUSTERED",
            partition_number=3,
            is_partitioned=True,
            allow_page_locks=True,
            supports_online=True,
            index_id=3,
        ),
        # 10..30% with ALLOW_PAGE_LOCKS = ON -> REORGANIZE
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="orders",
            index_name="IX_orders_created_at",
            avg_fragmentation_pct=18.7,
            page_count=25_000,
            index_type="NONCLUSTERED",
            allow_page_locks=True,
            supports_online=True,
            index_id=2,
        ),
        # 10..30% with ALLOW_PAGE_LOCKS = OFF -> promoted to guarded REBUILD
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="inventory_ledger",
            index_name="IX_inventory_sku",
            avg_fragmentation_pct=22.4,
            page_count=15_000,
            index_type="NONCLUSTERED",
            allow_page_locks=False,
            supports_online=True,
            index_id=2,
        ),
        # HEAP (index_id = 0) -> NOOP (skipped safely)
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="staging_imports",
            index_name=None,
            avg_fragmentation_pct=84.2,
            page_count=48_000,
            index_type="HEAP",
            index_id=0,
        ),
        # Disabled index (is_disabled = 1) -> NOOP (suppressed so REBUILD won't re-enable)
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="orders",
            index_name="IX_orders_legacy_disabled",
            avg_fragmentation_pct=91.5,
            page_count=72_000,
            index_type="NONCLUSTERED",
            index_id=5,
            is_disabled=True,
        ),
        # Below min_page_count (1000) -> NOOP
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="lookup_codes",
            index_name="PK_lookup_codes",
            avg_fragmentation_pct=62.0,
            page_count=240,
            index_type="CLUSTERED",
            index_id=1,
        ),
        # Below reorg threshold (10%) -> NOOP
        IndexFragmentationCandidate(
            database_name="ecommerce_oltp",
            schema_name="dbo",
            table_name="customers",
            index_name="IX_customers_email",
            avg_fragmentation_pct=3.8,
            page_count=9_400,
            index_type="NONCLUSTERED",
            index_id=2,
        ),
    ]


# ---------------------------------------------------------------------------
# Report Formatters (Markdown & JSON)
# ---------------------------------------------------------------------------


def _serialize_action(action: MaintenanceAction) -> dict[str, Any]:
    return {
        "engine": action.engine.value,
        "instance": action.instance,
        "database": action.database,
        "schema_name": action.schema_name,
        "object_name": action.object_name,
        "index_name": action.index_name,
        "action_type": action.action_type.value,
        "severity": action.severity.value,
        "dry_run": action.dry_run,
        "sql_statement": action.sql_statement,
        "reason": action.reason,
        "metadata": action.metadata,
    }


def format_pg_health_markdown(
    report: HealthReport,
    cfg: ThresholdsConfig,
    *,
    mode: str,
) -> str:
    """Format PostgreSQL health triage output as Markdown with metrics table."""
    alert_md = format_markdown_alert(
        report,
        report.findings,
        environment=cfg.alerting.environment,
        runbook_base_url=cfg.alerting.runbook_base_url,
    )
    summary = report.metrics_summary
    cache_val = (
        f"{summary['min_cache_hit_ratio_pct']:.2f}%"
        if summary.get("min_cache_hit_ratio_pct") is not None
        else "N/A (no block reads)"
    )
    lines = [
        alert_md,
        "",
        f"#### Snapshot Telemetry (`mode={mode}`, `status={report.overall_severity.value}`)",
        "| Metric | Observed |",
        "|---|---:|",
        f"| Connection Usage | {summary.get('connection_used_pct', 0.0):.2f}% ({summary.get('total_connections', 0)} active clients) |",
        f"| Min Buffer Cache Hit Ratio | {cache_val} |",
        f"| Idle-in-Transaction Sessions | {summary.get('idle_in_tx_count', 0)} |",
        f"| Max Streaming Replication Lag | {summary.get('max_replication_lag_mb', 0.0):.2f} MB |",
        f"| Max XID Wraparound Age | {summary.get('max_xid_wraparound_pct', 0.0):.2f}% |",
    ]
    return "\n".join(lines)


def format_pg_health_json(
    report: HealthReport,
    cfg: ThresholdsConfig,
    *,
    mode: str,
) -> str:
    """Format PostgreSQL health triage output as structured JSON."""
    payload = build_webhook_payload(
        report,
        report.findings,
        environment=cfg.alerting.environment,
    )
    payload["mode"] = mode
    payload["has_alerts"] = report.has_alerts
    payload["counts_by_severity"] = report.counts_by_severity
    return json.dumps(payload, indent=2, default=_json_default)


def format_pg_vacuum_markdown(
    instance: str,
    actions: list[MaintenanceAction],
    *,
    mode: str,
    scanned_tables: int,
    scanned_indexes: int,
) -> str:
    """Format PostgreSQL VACUUM / REINDEX advisor recommendations as Markdown."""
    counts = Counter(a.action_type.value for a in actions)
    script = render_pg_maintenance_script(actions)
    lines = [
        f"### PostgreSQL Vacuum & Reindex Advisor - `{instance}` (`mode={mode}`)",
        f"- **Scanned Candidates**: {scanned_tables} table(s), {scanned_indexes} index(es)",
        f"- **Recommended Actions**: {len(actions)} "
        f"(VACUUM_ANALYZE={counts.get(MaintenanceActionType.VACUUM_ANALYZE.value, 0)}, "
        f"REINDEX_CONCURRENTLY={counts.get(MaintenanceActionType.REINDEX_CONCURRENTLY.value, 0)}, "
        f"DROP_INVALID_INDEX={counts.get(MaintenanceActionType.DROP_INVALID_INDEX.value, 0)})",
        "",
    ]
    if not actions:
        lines.append("No maintenance actions recommended — dead tuples and indexes are within healthy thresholds.")
    else:
        lines.extend(
            [
                "| Severity | Action | Target | Reason | Remediation SQL |",
                "|---|---|---|---|---|",
            ]
        )
        for act in actions:
            target = (
                f"{act.schema_name}.{act.index_name}"
                if act.index_name
                else f"{act.schema_name}.{act.object_name}"
            )
            reason_cell = act.reason.replace("|", "\\|")
            sql_cell = act.sql_statement.replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| `{act.severity.value}` | `{act.action_type.value}` | `{target}` | {reason_cell} | `{sql_cell}` |"
            )
        lines.extend(["", "#### Ready-to-Review SQL Script", "```sql", script.rstrip("\n"), "```"])
    return "\n".join(lines)


def format_pg_vacuum_json(
    instance: str,
    actions: list[MaintenanceAction],
    *,
    mode: str,
    dry_run: bool,
    scanned_tables: int,
    scanned_indexes: int,
) -> str:
    """Format PostgreSQL VACUUM / REINDEX advisor recommendations as JSON."""
    by_type = dict(Counter(a.action_type.value for a in actions))
    by_sev = dict(Counter(a.severity.value for a in actions))
    payload = {
        "engine": "postgres",
        "instance": instance,
        "mode": mode,
        "dry_run": dry_run,
        "scanned_tables_count": scanned_tables,
        "scanned_indexes_count": scanned_indexes,
        "action_count": len(actions),
        "counts_by_action_type": by_type,
        "counts_by_severity": by_sev,
        "actions": [_serialize_action(a) for a in actions],
        "script": render_pg_maintenance_script(actions),
    }
    return json.dumps(payload, indent=2, default=_json_default)


def format_mssql_index_plan_markdown(
    instance: str,
    actions: list[MaintenanceAction],
    cfg: ThresholdsConfig,
    *,
    mode: str,
) -> str:
    """Format SQL Server index maintenance plan as Markdown with guarded T-SQL."""
    idx_cfg = cfg.mssql.index_maintenance
    counts = Counter(a.action_type.value for a in actions)
    actionable = [a for a in actions if a.action_type != MaintenanceActionType.NOOP]
    script = render_maintenance_script(actions)

    lines = [
        f"### SQL Server Index Maintenance Plan - `{instance}` (`mode={mode}`)",
        f"- **Candidates Evaluated**: {len(actions)} "
        f"(REBUILD={counts.get(MaintenanceActionType.REBUILD.value, 0)}, "
        f"REORGANIZE={counts.get(MaintenanceActionType.REORGANIZE.value, 0)}, "
        f"NOOP={counts.get(MaintenanceActionType.NOOP.value, 0)})",
        f"- **Guardrails**: `LOCK_TIMEOUT={idx_cfg.default_lock_timeout_ms}ms`, "
        f"`MAXDOP={idx_cfg.default_maxdop}`, `ONLINE={'ON' if idx_cfg.default_online else 'OFF'}`, "
        f"`WAIT_AT_LOW_PRIORITY={'ON' if idx_cfg.default_wait_at_low_priority else 'OFF'} "
        f"(MAX_DURATION={idx_cfg.default_max_duration_minutes}m, ABORT_AFTER_WAIT={idx_cfg.default_abort_after_wait})`, "
        f"`SORT_IN_TEMPDB={'ON' if idx_cfg.default_sort_in_tempdb else 'OFF'}`",
        "",
        "| Action | Target | Frag % | Pages | Guardrail / Reason |",
        "|---|---|---:|---:|---|",
    ]
    for act in actions:
        target = (
            f"{act.database}.{act.schema_name}.{act.object_name}.{act.index_name}"
            if act.index_name
            else f"{act.database}.{act.schema_name}.{act.object_name} (HEAP)"
        )
        frag = act.metadata.get("avg_fragmentation_pct", 0.0)
        pages = act.metadata.get("page_count", 0)
        reason_cell = act.reason.replace("|", "\\|")
        lines.append(
            f"| `{act.action_type.value}` | `{target}` | {frag:.1f}% | {pages:,} | {reason_cell} |"
        )

    lines.extend(
        [
            "",
            f"#### Guarded T-SQL Plan ({len(actionable)} actionable index(es))",
            "```sql",
            script.rstrip("\n"),
            "```",
        ]
    )
    return "\n".join(lines)


def format_mssql_index_plan_json(
    instance: str,
    actions: list[MaintenanceAction],
    *,
    mode: str,
    dry_run: bool,
) -> str:
    """Format SQL Server index maintenance plan as structured JSON."""
    by_type = dict(Counter(a.action_type.value for a in actions))
    actionable_count = sum(1 for a in actions if a.action_type != MaintenanceActionType.NOOP)
    payload = {
        "engine": "mssql",
        "instance": instance,
        "mode": mode,
        "dry_run": dry_run,
        "candidate_count": len(actions),
        "actionable_count": actionable_count,
        "counts_by_action_type": by_type,
        "actions": [_serialize_action(a) for a in actions],
        "script": render_maintenance_script(actions),
    }
    return json.dumps(payload, indent=2, default=_json_default)


# ---------------------------------------------------------------------------
# Command Handlers & Argument Parser
# ---------------------------------------------------------------------------


def _resolve_live_dsn(dsn_env: str) -> str:
    raw = os.getenv(dsn_env, "").strip()
    if not raw:
        raise LiveQueryError(
            f"Environment variable '{dsn_env}' is not set or empty. "
            f"Export {dsn_env}='postgresql://<user>:<password>@127.0.0.1:5432/<dbname>' "
            "or run with '--mode demo' for offline triage."
        )
    return raw


def _handle_pg_health(args: argparse.Namespace, cfg: ThresholdsConfig) -> int:
    if args.mode == "demo":
        instance = args.instance or "pg-demo-01"
        snapshot = build_demo_pg_health_snapshot(scenario=args.scenario, instance=instance)
    else:
        dsn = _resolve_live_dsn(args.dsn_env)
        instance = args.instance or safe_instance_label_from_dsn(dsn, fallback="pg-live")
        sets = execute_pg_readonly_queries(
            dsn,
            SQL_PG_HEALTH_PATH,
            statement_timeout_ms=args.statement_timeout_ms,
        )
        snapshot = build_pg_health_snapshot_from_results(instance, sets)

    report = evaluate_postgres_health(snapshot, cfg.postgres)
    if args.format == "json":
        print(format_pg_health_json(report, cfg, mode=args.mode))
    else:
        print(format_pg_health_markdown(report, cfg, mode=args.mode))

    if args.strict and report.overall_severity == Severity.CRITICAL:
        return 1
    return 0


def _handle_pg_vacuum_advisor(args: argparse.Namespace, cfg: ThresholdsConfig) -> int:
    if args.mode == "demo":
        instance = args.instance or "pg-demo-01"
        tables, indexes = build_demo_pg_advisor_inputs(scenario=args.scenario)
    else:
        dsn = _resolve_live_dsn(args.dsn_env)
        instance = args.instance or safe_instance_label_from_dsn(dsn, fallback="pg-live")
        sets = execute_pg_readonly_queries(
            dsn,
            SQL_PG_ADVISOR_PATH,
            statement_timeout_ms=args.statement_timeout_ms,
        )
        tables, indexes = build_pg_advisor_inputs_from_results(sets)

    dry_run = not args.uncomment_sql
    actions = plan_postgres_maintenance(
        instance=instance,
        tables=tables,
        indexes=indexes,
        thresholds=cfg.postgres,
        dry_run=dry_run,
    )

    if args.format == "json":
        print(
            format_pg_vacuum_json(
                instance,
                actions,
                mode=args.mode,
                dry_run=dry_run,
                scanned_tables=len(tables),
                scanned_indexes=len(indexes),
            )
        )
    else:
        print(
            format_pg_vacuum_markdown(
                instance,
                actions,
                mode=args.mode,
                scanned_tables=len(tables),
                scanned_indexes=len(indexes),
            )
        )

    if args.strict and any(a.severity == Severity.CRITICAL for a in actions):
        return 1
    return 0


def _handle_mssql_index_plan(args: argparse.Namespace, cfg: ThresholdsConfig) -> int:
    instance = args.instance or "sql-demo-01"
    candidates = build_demo_mssql_index_candidates()
    dry_run = not args.uncomment_sql
    actions = plan_index_maintenance(
        instance=instance,
        candidates=candidates,
        thresholds=cfg.mssql.index_maintenance,
        dry_run=dry_run,
    )

    if args.format == "json":
        print(format_mssql_index_plan_json(instance, actions, mode=args.mode, dry_run=dry_run))
    else:
        print(format_mssql_index_plan_markdown(instance, actions, cfg, mode=args.mode))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the standalone DBA Incident-Triage CLI parser."""
    parser = argparse.ArgumentParser(
        prog="python -m src.cli",
        description=(
            "Standalone Multi-DBMS Incident-Triage & Maintenance Advisor CLI "
            "(PostgreSQL & SQL Server) — runs offline in demo mode or read-only live."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. pg-health
    pg_health = subparsers.add_parser(
        "pg-health",
        help="Evaluate PostgreSQL health metrics (cache, connections, txns, lag, XID age).",
    )
    pg_health.add_argument(
        "--mode",
        choices=("demo", "live"),
        default="demo",
        help="Execution mode: offline synthetic demo or read-only live PostgreSQL query (default: demo).",
    )
    pg_health.add_argument(
        "--scenario",
        choices=("degraded", "warning", "healthy"),
        default="degraded",
        help="Synthetic snapshot scenario used when --mode demo (default: degraded).",
    )
    pg_health.add_argument(
        "--dsn-env",
        default="PG_OPS_DSN",
        help="Environment variable containing PostgreSQL connection DSN for --mode live (default: PG_OPS_DSN).",
    )
    pg_health.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to thresholds YAML (default: config/thresholds.yaml).",
    )
    pg_health.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    pg_health.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 when overall severity is CRITICAL.",
    )
    pg_health.add_argument(
        "--instance",
        default=None,
        help="Optional instance display label override.",
    )
    pg_health.add_argument(
        "--statement-timeout-ms",
        type=int,
        default=DEFAULT_STATEMENT_TIMEOUT_MS,
        help=f"Read-only statement_timeout in milliseconds for --mode live (default: {DEFAULT_STATEMENT_TIMEOUT_MS}).",
    )

    # 2. pg-vacuum-advisor
    pg_vac = subparsers.add_parser(
        "pg-vacuum-advisor",
        help="Recommend safe PostgreSQL VACUUM (ANALYZE), DROP INDEX CONCURRENTLY, and REINDEX CONCURRENTLY actions.",
    )
    pg_vac.add_argument(
        "--mode",
        choices=("demo", "live"),
        default="demo",
        help="Execution mode: offline synthetic demo or read-only live PostgreSQL scan (default: demo).",
    )
    pg_vac.add_argument(
        "--scenario",
        choices=("degraded", "healthy"),
        default="degraded",
        help="Synthetic candidate scenario used when --mode demo (default: degraded).",
    )
    pg_vac.add_argument(
        "--dsn-env",
        default="PG_OPS_DSN",
        help="Environment variable containing PostgreSQL connection DSN for --mode live (default: PG_OPS_DSN).",
    )
    pg_vac.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to thresholds YAML (default: config/thresholds.yaml).",
    )
    pg_vac.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    pg_vac.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any CRITICAL maintenance recommendation is emitted.",
    )
    pg_vac.add_argument(
        "--uncomment-sql",
        action="store_true",
        help="Render SQL script without '-- DRY_RUN:' prefix (still read-only; never executes DDL).",
    )
    pg_vac.add_argument(
        "--instance",
        default=None,
        help="Optional instance display label override.",
    )
    pg_vac.add_argument(
        "--statement-timeout-ms",
        type=int,
        default=DEFAULT_STATEMENT_TIMEOUT_MS,
        help=f"Read-only statement_timeout in milliseconds for --mode live (default: {DEFAULT_STATEMENT_TIMEOUT_MS}).",
    )

    # 3. mssql-index-plan
    mssql_idx = subparsers.add_parser(
        "mssql-index-plan",
        help="Generate guarded SQL Server index maintenance T-SQL (WAIT_AT_LOW_PRIORITY, SORT_IN_TEMPDB, LOCK_TIMEOUT).",
    )
    mssql_idx.add_argument(
        "--mode",
        choices=("demo",),
        default="demo",
        help="Execution mode: offline synthetic demo metrics (default: demo).",
    )
    mssql_idx.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to thresholds YAML (default: config/thresholds.yaml).",
    )
    mssql_idx.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    mssql_idx.add_argument(
        "--uncomment-sql",
        action="store_true",
        help="Render executable T-SQL without '-- DRY_RUN:' comments (still offline planning only).",
    )
    mssql_idx.add_argument(
        "--instance",
        default=None,
        help="Optional instance display label override.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint. Returns 0 on success, 1 on --strict CRITICAL, 2 on config/live error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        cfg = load_thresholds(args.config)
    except (FileNotFoundError, ConfigValidationError, OSError) as exc:
        print(f"ERROR: Failed to load thresholds configuration: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "pg-health":
            return _handle_pg_health(args, cfg)
        if args.command == "pg-vacuum-advisor":
            return _handle_pg_vacuum_advisor(args, cfg)
        if args.command == "mssql-index-plan":
            return _handle_mssql_index_plan(args, cfg)
    except (LiveQueryError, FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
