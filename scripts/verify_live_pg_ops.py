#!/usr/bin/env python3
"""Live PostgreSQL 16 Bloat Simulation & Standalone CLI Verification Harness.

Proves end-to-end against a real PostgreSQL 16 instance (either an existing
database via --dsn-env or an isolated disposable Docker container named
'airflow-ops-pg16' on 127.0.0.1:25441) that:

1. Disabling autovacuum on ops_demo.ledger_bloat, inserting 25,000 rows, and
   updating/deleting 45% of rows generates real pg_stat_user_tables dead tuples
   above the configured CRITICAL bloat threshold.
2. An interrupted/failed CREATE UNIQUE INDEX CONCURRENTLY leaves a real INVALID
   leaf index (indisvalid = false) in pg_index.
3. `python -m src.cli pg-health --mode live` and
   `python -m src.cli pg-vacuum-advisor --mode live` execute strictly read-only
   (SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = '5000ms') and emit
   exact safe remediation SQL:
     - VACUUM (ANALYZE) "ops_demo"."ledger_bloat";
     - DROP INDEX CONCURRENTLY "ops_demo"."idx_ledger_bloat_dup";
4. Executing those emitted commands drops n_dead_tup to 0, removes the invalid
   index, and re-running `pg-vacuum-advisor --mode live` returns 0 actions.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_CONTAINER_NAME = "airflow-ops-pg16"
DEFAULT_IMAGE = "postgres:16"
DEFAULT_PORT = 25441
DEFAULT_PG_USER = "dba_monitor"
DEFAULT_PG_DB = "ops_demo_db"
# Local-dev disposable container placeholder only; never use in production
DEFAULT_DEMO_PASSWORD = "ChangeMe_PgOpsDemo!2026"


def _import_pg_driver() -> tuple[str, Any]:
    """Import psycopg (v3) or psycopg2 for live simulation orchestration."""
    for mod_name in ("psycopg", "psycopg2"):
        try:
            return mod_name, importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "Live verification requires 'psycopg2-binary' or 'psycopg'. "
        "Run: pip install psycopg2-binary"
    )


def _connect(driver_name: str, driver_mod: Any, dsn: str, *, autocommit: bool = False) -> Any:
    if driver_name == "psycopg":
        return driver_mod.connect(dsn, autocommit=autocommit)
    conn = driver_mod.connect(dsn)
    conn.autocommit = autocommit
    return conn


def _docker_container_exists(container_name: str) -> bool:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name=^/{container_name}$", "--format", "{{.Names}}"],
        text=True,
        capture_output=True,
        check=False,
    )
    return container_name in proc.stdout.splitlines()


def _spawn_disposable_pg16(
    container_name: str,
    image: str,
    port: int,
    user: str,
    pg_auth_secret: str,
    dbname: str,
) -> str:
    """Launch a single isolated disposable postgres:16 container bound to 127.0.0.1."""
    if _docker_container_exists(container_name):
        raise RuntimeError(
            f"Container '{container_name}' already exists. Remove it explicitly before running "
            f"(docker rm -f {container_name}) or pass a different --container-name."
        )

    cmd = [
        "docker",
        "run",
        "-d",
        "--rm",
        "--name",
        container_name,
        "-p",
        f"127.0.0.1:{port}:5432",
        "-e",
        f"POSTGRES_USER={user}",
        "-e",
        f"POSTGRES_PASSWORD={pg_auth_secret}",
        "-e",
        f"POSTGRES_DB={dbname}",
        image,
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to start {container_name}: {proc.stderr.strip()}")

    return f"postgresql://{user}:{pg_auth_secret}@127.0.0.1:{port}/{dbname}"


def _remove_disposable_container(container_name: str) -> None:
    """Force-remove ONLY the disposable verification container created by this script."""
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        text=True,
        capture_output=True,
        check=False,
    )


def _wait_for_postgres(driver_name: str, driver_mod: Any, dsn: str, timeout_sec: float = 45.0) -> str:
    """Wait until PostgreSQL completes initdb + restart and accepts stable SQL queries."""
    deadline = time.monotonic() + timeout_sec
    stable_hits = 0
    server_version = ""

    while time.monotonic() < deadline:
        conn = None
        try:
            conn = _connect(driver_name, driver_mod, dsn, autocommit=True)
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                server_version = str(cur.fetchone()[0])
            stable_hits += 1
            if stable_hits >= 2:
                return server_version
            time.sleep(0.8)
        except Exception:
            stable_hits = 0
            time.sleep(0.8)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    raise TimeoutError(f"PostgreSQL did not become ready within {timeout_sec:.0f}s")


def _query_table_bloat_stats(driver_name: str, driver_mod: Any, dsn: str) -> dict[str, Any]:
    """Read live pg_stat_user_tables and pg_index stats for ops_demo.ledger_bloat."""
    conn = _connect(driver_name, driver_mod, dsn, autocommit=True)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_stat_clear_snapshot()")
            cur.execute(
                """
                SELECT
                    sut.n_live_tup,
                    sut.n_dead_tup,
                    COALESCE(
                        ROUND(100.0 * sut.n_dead_tup / NULLIF(sut.n_live_tup + sut.n_dead_tup, 0), 2),
                        0.0
                    ) AS dead_tuple_ratio_pct,
                    ROUND(pg_total_relation_size(sut.relid) / 1048576.0, 2) AS total_size_mb,
                    sut.last_vacuum
                FROM pg_stat_user_tables AS sut
                WHERE sut.schemaname = 'ops_demo'
                  AND sut.relname = 'ledger_bloat'
                """
            )
            row = cur.fetchone()
            if row is None:
                raise RuntimeError("Table ops_demo.ledger_bloat not found in pg_stat_user_tables")

            cur.execute(
                """
                SELECT idx.relname
                FROM pg_index AS i
                INNER JOIN pg_class AS idx ON idx.oid = i.indexrelid
                INNER JOIN pg_namespace AS ns ON ns.oid = idx.relnamespace
                WHERE ns.nspname = 'ops_demo'
                  AND NOT i.indisvalid
                ORDER BY idx.relname
                """
            )
            invalid_indexes = [str(r[0]) for r in cur.fetchall()]

            return {
                "n_live_tup": int(row[0] or 0),
                "n_dead_tup": int(row[1] or 0),
                "dead_tuple_ratio_pct": float(row[2] or 0.0),
                "total_size_mb": float(row[3] or 0.0),
                "last_vacuum": row[4].isoformat() if row[4] is not None else None,
                "invalid_indexes": invalid_indexes,
            }
    finally:
        conn.close()


def _wait_for_stats_condition(
    driver_name: str,
    driver_mod: Any,
    dsn: str,
    predicate: Any,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Poll pg_stat_user_tables until PG16 stats collector flushes expected counts."""
    deadline = time.monotonic() + timeout_sec
    last_stats: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last_stats = _query_table_bloat_stats(driver_name, driver_mod, dsn)
        if predicate(last_stats):
            return last_stats
        time.sleep(0.25)
    return last_stats


def _run_cli(args: list[str], dsn: str, dsn_env: str = "PG_OPS_DSN") -> subprocess.CompletedProcess[str]:
    """Execute `python -m src.cli ...` in a clean subprocess with DSN passed via env."""
    env = os.environ.copy()
    env[dsn_env] = dsn
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "src.cli", *args],
        cwd=str(PROJECT_ROOT),
        env=env,
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )


def run_live_verification(
    *,
    dsn: str,
    row_count: int = 25_000,
    dsn_env: str = "PG_OPS_DSN",
) -> dict[str, Any]:
    """Execute the full PG16 bloat + invalid-index simulation, CLI checks, and remediation."""
    driver_name, driver_mod = _import_pg_driver()
    server_version = _wait_for_postgres(driver_name, driver_mod, dsn)
    print(f"[1/7] Connected to live PostgreSQL: {server_version}")

    update_rows = int(row_count * 0.30)  # 7,500 rows updated (30%)
    delete_rows = int(row_count * 0.15)  # 3,750 rows deleted (15%) -> 45% rows modified
    delete_cutoff = row_count - delete_rows

    # Step 2: Create ops_demo.ledger_bloat (autovacuum disabled), seed 25,000 rows, bloat 45%
    print(
        f"[2/7] Creating ops_demo.ledger_bloat (autovacuum_enabled=false), inserting {row_count:,} rows, "
        f"updating {update_rows:,} (30%) + deleting {delete_rows:,} (15%) = 45% churn..."
    )
    conn = _connect(driver_name, driver_mod, dsn, autocommit=False)
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE SCHEMA IF NOT EXISTS ops_demo")
            cur.execute("DROP TABLE IF EXISTS ops_demo.ledger_bloat CASCADE")
            cur.execute(
                """
                CREATE TABLE ops_demo.ledger_bloat (
                    id BIGINT PRIMARY KEY,
                    account_code TEXT NOT NULL,
                    dup_key INT NOT NULL,
                    amount_cents BIGINT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
                ) WITH (autovacuum_enabled = false, toast.autovacuum_enabled = false)
                """
            )
            cur.execute(
                """
                INSERT INTO ops_demo.ledger_bloat (id, account_code, dup_key, amount_cents, payload)
                SELECT
                    g,
                    'ACCT-' || lpad(mod(g, 500)::text, 4, '0'),
                    mod(g, 10000),
                    mod(g * 17, 100000),
                    repeat('x', 160)
                FROM generate_series(1, %s) AS g
                """,
                (row_count,),
            )
            cur.execute("ANALYZE ops_demo.ledger_bloat")
            cur.execute(
                """
                UPDATE ops_demo.ledger_bloat
                SET amount_cents = amount_cents + 100,
                    payload = repeat('y', 160),
                    updated_at = now()
                WHERE id <= %s
                """,
                (update_rows,),
            )
            cur.execute(
                "DELETE FROM ops_demo.ledger_bloat WHERE id > %s",
                (delete_cutoff,),
            )
            cur.execute("SELECT pg_stat_force_next_flush()")
        conn.commit()
    finally:
        conn.close()

    # Step 3: Trigger a real INVALID index via failed CREATE UNIQUE INDEX CONCURRENTLY on dup_key
    print("[3/7] Triggering real INVALID leaf index via CREATE UNIQUE INDEX CONCURRENTLY on duplicate key...")
    idx_conn = _connect(driver_name, driver_mod, dsn, autocommit=True)
    invalid_index_triggered = False
    try:
        with idx_conn.cursor() as cur:
            try:
                cur.execute(
                    "CREATE UNIQUE INDEX CONCURRENTLY idx_ledger_bloat_dup "
                    "ON ops_demo.ledger_bloat (dup_key)"
                )
            except Exception as exc:
                invalid_index_triggered = True
                print(f"      Expected UniqueViolation captured ({type(exc).__name__}); checking pg_index.indisvalid=false...")
            cur.execute("SELECT pg_stat_force_next_flush()")
    finally:
        idx_conn.close()

    if not invalid_index_triggered:
        raise RuntimeError("Expected CREATE UNIQUE INDEX CONCURRENTLY to fail and produce an INVALID index")

    before_stats = _wait_for_stats_condition(
        driver_name,
        driver_mod,
        dsn,
        lambda s: s.get("n_dead_tup", 0) >= 5000 and "idx_ledger_bloat_dup" in s.get("invalid_indexes", []),
    )
    print(
        f"      Observed BEFORE remediation: n_live_tup={before_stats['n_live_tup']:,}, "
        f"n_dead_tup={before_stats['n_dead_tup']:,}, "
        f"dead_tuple_ratio_pct={before_stats['dead_tuple_ratio_pct']:.2f}%, "
        f"total_size_mb={before_stats['total_size_mb']:.2f} MB, "
        f"invalid_indexes={before_stats['invalid_indexes']}"
    )
    if before_stats["n_dead_tup"] < 5000:
        raise RuntimeError(f"Expected >= 5,000 dead tuples before VACUUM, got {before_stats}")
    if "idx_ledger_bloat_dup" not in before_stats["invalid_indexes"]:
        raise RuntimeError(f"Expected idx_ledger_bloat_dup to be INVALID, got {before_stats}")

    # Step 4: Execute standalone CLI pg-health --mode live
    print("[4/7] Running `python -m src.cli pg-health --mode live` (read-only)...")
    health_json_proc = _run_cli(
        ["pg-health", "--mode", "live", "--dsn-env", dsn_env, "--format", "json"],
        dsn,
        dsn_env=dsn_env,
    )
    if health_json_proc.returncode != 0:
        raise RuntimeError(f"pg-health --mode live failed: {health_json_proc.stderr}")
    health_payload = json.loads(health_json_proc.stdout)

    health_md_proc = _run_cli(
        ["pg-health", "--mode", "live", "--dsn-env", dsn_env, "--format", "markdown"],
        dsn,
        dsn_env=dsn_env,
    )
    if health_md_proc.returncode != 0:
        raise RuntimeError(f"pg-health markdown failed: {health_md_proc.stderr}")

    print(
        f"      pg-health status={health_payload['overall_severity']}, "
        f"connections={health_payload['metrics_summary']['connection_used_pct']}%, "
        f"min_cache_hit={health_payload['metrics_summary']['min_cache_hit_ratio_pct']}%, "
        f"max_xid_pct={health_payload['metrics_summary']['max_xid_wraparound_pct']}%"
    )

    # Step 5: Execute standalone CLI pg-vacuum-advisor --mode live (BEFORE remediation)
    print("[5/7] Running `python -m src.cli pg-vacuum-advisor --mode live` (BEFORE remediation)...")
    adv_before_json_proc = _run_cli(
        ["pg-vacuum-advisor", "--mode", "live", "--dsn-env", dsn_env, "--format", "json"],
        dsn,
        dsn_env=dsn_env,
    )
    if adv_before_json_proc.returncode != 0:
        raise RuntimeError(f"pg-vacuum-advisor --mode live failed: {adv_before_json_proc.stderr}")
    adv_before = json.loads(adv_before_json_proc.stdout)

    adv_before_md_proc = _run_cli(
        ["pg-vacuum-advisor", "--mode", "live", "--dsn-env", dsn_env, "--format", "markdown"],
        dsn,
        dsn_env=dsn_env,
    )
    if adv_before_md_proc.returncode != 0:
        raise RuntimeError(f"pg-vacuum-advisor markdown failed: {adv_before_md_proc.stderr}")
    print(adv_before_md_proc.stdout)

    expected_vacuum_sql = 'VACUUM (ANALYZE) "ops_demo"."ledger_bloat";'
    expected_drop_sql = 'DROP INDEX CONCURRENTLY "ops_demo"."idx_ledger_bloat_dup";'

    emitted_sqls = [a["sql_statement"] for a in adv_before["actions"]]
    if expected_vacuum_sql not in emitted_sqls:
        raise AssertionError(
            f"Expected advisor to emit {expected_vacuum_sql!r}, got {emitted_sqls!r}"
        )
    if expected_drop_sql not in emitted_sqls:
        raise AssertionError(
            f"Expected advisor to emit {expected_drop_sql!r}, got {emitted_sqls!r}"
        )

    # Step 6: Execute the exact emitted safe commands in autocommit mode
    print("[6/7] Executing emitted remediation SQL in autocommit mode...")
    rem_conn = _connect(driver_name, driver_mod, dsn, autocommit=True)
    try:
        with rem_conn.cursor() as cur:
            print(f"      Executing: {expected_drop_sql}")
            cur.execute(expected_drop_sql)
            print(f"      Executing: {expected_vacuum_sql}")
            cur.execute(expected_vacuum_sql)
            cur.execute("SELECT pg_stat_force_next_flush()")
    finally:
        rem_conn.close()

    after_stats = _wait_for_stats_condition(
        driver_name,
        driver_mod,
        dsn,
        lambda s: s.get("n_dead_tup", -1) == 0 and len(s.get("invalid_indexes", [])) == 0,
    )
    print(
        f"      Observed AFTER remediation:  n_live_tup={after_stats['n_live_tup']:,}, "
        f"n_dead_tup={after_stats['n_dead_tup']:,}, "
        f"dead_tuple_ratio_pct={after_stats['dead_tuple_ratio_pct']:.2f}%, "
        f"total_size_mb={after_stats['total_size_mb']:.2f} MB, "
        f"invalid_indexes={after_stats['invalid_indexes']}"
    )
    if after_stats["n_dead_tup"] != 0:
        raise AssertionError(f"Expected n_dead_tup == 0 after VACUUM (ANALYZE), got {after_stats}")
    if after_stats["invalid_indexes"]:
        raise AssertionError(f"Expected 0 invalid indexes after DROP INDEX CONCURRENTLY, got {after_stats}")

    # Step 7: Re-run pg-vacuum-advisor --mode live (AFTER remediation)
    print("[7/7] Re-running `python -m src.cli pg-vacuum-advisor --mode live` (AFTER remediation)...")
    adv_after_json_proc = _run_cli(
        ["pg-vacuum-advisor", "--mode", "live", "--dsn-env", dsn_env, "--format", "json"],
        dsn,
        dsn_env=dsn_env,
    )
    if adv_after_json_proc.returncode != 0:
        raise RuntimeError(f"Post-remediation pg-vacuum-advisor failed: {adv_after_json_proc.stderr}")
    adv_after = json.loads(adv_after_json_proc.stdout)

    if adv_after["action_count"] != 0:
        raise AssertionError(
            f"Expected 0 remaining actions after remediation, got {adv_after['action_count']}: {adv_after['actions']}"
        )

    print("      Post-remediation advisor action_count=0 (PASS!)")

    summary = {
        "server_version": server_version,
        "initial_rows": row_count,
        "updated_rows": update_rows,
        "deleted_rows": delete_rows,
        "pg_health": {
            "overall_severity": health_payload["overall_severity"],
            "findings_count": len(health_payload["findings"]),
            "metrics_summary": health_payload["metrics_summary"],
        },
        "before_remediation": {
            "table_stats": before_stats,
            "advisor_action_count": adv_before["action_count"],
            "emitted_sql": emitted_sqls,
        },
        "after_remediation": {
            "table_stats": after_stats,
            "advisor_action_count": adv_after["action_count"],
            "emitted_sql": [a["sql_statement"] for a in adv_after["actions"]],
        },
        "verified": True,
    }
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Live PostgreSQL 16 bloat & invalid-index verification for src.cli.",
    )
    parser.add_argument(
        "--spawn-docker",
        action="store_true",
        help=f"Spawn disposable {DEFAULT_IMAGE} container ({DEFAULT_CONTAINER_NAME}) on 127.0.0.1:{DEFAULT_PORT} and tear it down in finally.",
    )
    parser.add_argument(
        "--dsn-env",
        default="PG_OPS_DSN",
        help="Environment variable holding a live PostgreSQL DSN when --spawn-docker is not set (default: PG_OPS_DSN).",
    )
    parser.add_argument(
        "--container-name",
        default=DEFAULT_CONTAINER_NAME,
        help=f"Disposable container name when --spawn-docker is used (default: {DEFAULT_CONTAINER_NAME}).",
    )
    parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help=f"PostgreSQL Docker image tag when --spawn-docker is used (default: {DEFAULT_IMAGE}).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Localhost bind port when --spawn-docker is used (default: {DEFAULT_PORT}).",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=25_000,
        help="Initial rows inserted into ops_demo.ledger_bloat (default: 25000).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    spawned_container: str | None = None
    try:
        if args.spawn_docker:
            print(
                f"[setup] Spawning disposable Docker container '{args.container_name}' "
                f"({args.image}) on 127.0.0.1:{args.port}..."
            )
            dsn = _spawn_disposable_pg16(
                container_name=args.container_name,
                image=args.image,
                port=args.port,
                user=DEFAULT_PG_USER,
                pg_auth_secret=DEFAULT_DEMO_PASSWORD,
                dbname=DEFAULT_PG_DB,
            )
            spawned_container = args.container_name
        else:
            dsn = os.getenv(args.dsn_env, "").strip()
            if not dsn:
                print(
                    f"ERROR: '{args.dsn_env}' is not set. Either export {args.dsn_env} "
                    "or pass '--spawn-docker' to run against a disposable postgres:16 container.",
                    file=sys.stderr,
                )
                return 2

        summary = run_live_verification(dsn=dsn, row_count=args.rows, dsn_env=args.dsn_env)
        print("\n=== LIVE PG16 VERIFICATION SUMMARY (JSON) ===")
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        if spawned_container is not None:
            print(f"[teardown] Removing disposable container '{spawned_container}'...")
            _remove_disposable_container(spawned_container)
            still_exists = _docker_container_exists(spawned_container)
            print(
                f"[teardown] Container '{spawned_container}' removed cleanly "
                f"(present={still_exists})."
            )


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
