"""Unit tests for the standalone DBA Incident-Triage CLI (src/cli.py)."""

from __future__ import annotations

import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from src import cli
from src.config import load_thresholds
from src.models import MaintenanceActionType, Severity
from src.postgres.health_evaluator import evaluate_postgres_health

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_pg_health_demo_markdown_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_md = cli.main(["pg-health", "--mode", "demo", "--format", "markdown"])
    out_md = capsys.readouterr().out
    assert rc_md == 0
    assert "[CRITICAL] POSTGRES Health Alert" in out_md
    assert "Snapshot Telemetry (`mode=demo`, `status=CRITICAL`)" in out_md
    assert "Connection Usage" in out_md

    rc_json = cli.main(["pg-health", "--mode", "demo", "--format", "json"])
    out_json = capsys.readouterr().out
    assert rc_json == 0
    payload = json.loads(out_json)
    assert payload["engine"] == "postgres"
    assert payload["mode"] == "demo"
    assert payload["overall_severity"] == "CRITICAL"
    assert payload["has_alerts"] is True
    assert payload["counts_by_severity"]["CRITICAL"] == 2
    assert len(payload["findings"]) == 6

    rc_healthy = cli.main(["pg-health", "--mode", "demo", "--scenario", "healthy", "--format", "json"])
    healthy_payload = json.loads(capsys.readouterr().out)
    assert rc_healthy == 0
    assert healthy_payload["overall_severity"] == "OK"
    assert healthy_payload["has_alerts"] is False
    assert healthy_payload["findings"] == []


def test_pg_health_strict_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    # Healthy -> exit 0
    assert cli.main(["pg-health", "--mode", "demo", "--scenario", "healthy", "--strict"]) == 0
    capsys.readouterr()

    # WARNING-only -> exit 0 (--strict fails on CRITICAL)
    assert cli.main(["pg-health", "--mode", "demo", "--scenario", "warning", "--strict"]) == 0
    capsys.readouterr()

    # Degraded with CRITICAL findings -> exit 1
    assert cli.main(["pg-health", "--mode", "demo", "--scenario", "degraded", "--strict"]) == 1
    out = capsys.readouterr().out
    assert "[CRITICAL]" in out


def test_pg_vacuum_advisor_demo_markdown_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_md = cli.main(["pg-vacuum-advisor", "--mode", "demo", "--format", "markdown"])
    out_md = capsys.readouterr().out
    assert rc_md == 0
    assert 'VACUUM (ANALYZE) "ops_demo"."orders_ledger";' in out_md
    assert 'DROP INDEX CONCURRENTLY "ops_demo"."idx_orders_ledger_dup";' in out_md
    assert 'REINDEX INDEX CONCURRENTLY "sales"."idx_orders_customer_status";' in out_md
    # Partitioned parents must be excluded
    assert "events_parent" not in out_md
    assert "idx_events_parent_ts" not in out_md

    rc_json = cli.main(["pg-vacuum-advisor", "--mode", "demo", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert payload["engine"] == "postgres"
    assert payload["mode"] == "demo"
    assert payload["dry_run"] is True
    assert payload["action_count"] == 4
    assert payload["counts_by_action_type"][MaintenanceActionType.VACUUM_ANALYZE.value] == 2
    assert payload["counts_by_action_type"][MaintenanceActionType.DROP_INVALID_INDEX.value] == 1
    assert payload["counts_by_action_type"][MaintenanceActionType.REINDEX_CONCURRENTLY.value] == 1

    # Strict mode: healthy -> 0, degraded -> 1
    assert cli.main(["pg-vacuum-advisor", "--mode", "demo", "--scenario", "healthy", "--strict", "--format", "json"]) == 0
    healthy = json.loads(capsys.readouterr().out)
    assert healthy["action_count"] == 0

    assert cli.main(["pg-vacuum-advisor", "--mode", "demo", "--scenario", "degraded", "--strict"]) == 1
    capsys.readouterr()

    # --uncomment-sql renders clean commands without -- DRY_RUN prefix
    assert cli.main(["pg-vacuum-advisor", "--mode", "demo", "--uncomment-sql", "--format", "json"]) == 0
    uncommented = json.loads(capsys.readouterr().out)
    assert uncommented["dry_run"] is False
    assert "-- DRY_RUN:" not in uncommented["script"]
    assert 'VACUUM (ANALYZE) "ops_demo"."orders_ledger";' in uncommented["script"]


def test_mssql_index_plan_demo_markdown_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_md = cli.main(["mssql-index-plan", "--mode", "demo", "--format", "markdown"])
    out_md = capsys.readouterr().out
    assert rc_md == 0
    assert "WAIT_AT_LOW_PRIORITY" in out_md
    assert "SORT_IN_TEMPDB = ON" in out_md
    assert "SET LOCK_TIMEOUT 5000;" in out_md
    assert "ALLOW_PAGE_LOCKS = OFF" in out_md
    assert "HEAP" in out_md
    assert "is_disabled = 1" in out_md

    rc_json = cli.main(["mssql-index-plan", "--mode", "demo", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert payload["engine"] == "mssql"
    assert payload["mode"] == "demo"
    assert payload["candidate_count"] == 7
    assert payload["actionable_count"] == 3
    assert payload["counts_by_action_type"] == {"REBUILD": 2, "REORGANIZE": 1, "NOOP": 4}

    by_key = {(a["object_name"], a["index_name"]): a for a in payload["actions"]}
    assert by_key[("staging_imports", None)]["action_type"] == "NOOP"
    assert by_key[("staging_imports", None)]["sql_statement"] == ""
    assert by_key[("staging_imports", None)]["metadata"]["skipped_reason"] == "heap_or_unnamed"

    assert by_key[("orders", "IX_orders_legacy_disabled")]["action_type"] == "NOOP"
    assert by_key[("orders", "IX_orders_legacy_disabled")]["sql_statement"] == ""
    assert by_key[("orders", "IX_orders_legacy_disabled")]["metadata"]["skipped_reason"] == "disabled_index"

    promoted = by_key[("inventory_ledger", "IX_inventory_sku")]
    assert promoted["action_type"] == "REBUILD"
    assert promoted["metadata"]["promoted_from_reorg"] is True
    assert "WAIT_AT_LOW_PRIORITY" in promoted["sql_statement"]
    assert "SORT_IN_TEMPDB = ON" in promoted["sql_statement"]
    assert "SET LOCK_TIMEOUT 5000;" in promoted["sql_statement"]


@pytest.mark.parametrize("subcmd", ["pg-health", "pg-vacuum-advisor"])
def test_live_mode_missing_dsn_env_graceful_error(
    subcmd: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env_name = "MISSING_PG_OPS_DSN_FOR_TEST"
    monkeypatch.delenv(env_name, raising=False)

    rc = cli.main([subcmd, "--mode", "live", "--dsn-env", env_name])
    captured = capsys.readouterr()

    assert rc == 2
    assert captured.out == ""
    assert env_name in captured.err
    assert "--mode demo" in captured.err


def test_missing_config_path_returns_error_code_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["pg-health", "--mode", "demo", "--config", "config/does_not_exist.yaml"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "ERROR:" in captured.err


def test_safe_instance_label_never_leaks_credentials() -> None:
    uri_dsn = "postgresql://dba_monitor:ChangeMe_SecretPlaceholder@pg-primary-01:5432/retail_demo"
    uri_label = cli.safe_instance_label_from_dsn(uri_dsn)
    assert uri_label == "pg-primary-01:5432/retail_demo"
    assert "ChangeMe_SecretPlaceholder" not in uri_label
    assert "dba_monitor" not in uri_label

    kv_dsn = "host=pg-standby-02 port=5433 dbname=billing user=ops_ro password=ChangeMe_OtherPlaceholder"
    kv_label = cli.safe_instance_label_from_dsn(kv_dsn)
    assert kv_label == "pg-standby-02:5433/billing"
    assert "ChangeMe_OtherPlaceholder" not in kv_label
    assert "ops_ro" not in kv_label

    assert cli.safe_instance_label_from_dsn("") == "pg-live"


def test_split_sql_statements_parses_postgres_templates() -> None:
    health_stmts = cli.split_sql_statements(cli.SQL_PG_HEALTH_PATH.read_text(encoding="utf-8"))
    advisor_stmts = cli.split_sql_statements(cli.SQL_PG_ADVISOR_PATH.read_text(encoding="utf-8"))

    assert len(health_stmts) == 5
    assert len(advisor_stmts) == 2
    assert all(stmt.lstrip().upper().startswith(("SELECT", "WITH")) for stmt in health_stmts)
    assert all(stmt.lstrip().upper().startswith(("SELECT", "WITH")) for stmt in advisor_stmts)


def test_readonly_dbapi_runner_enforces_read_only_timeout_and_rollback() -> None:
    executed: list[str] = []

    class FakeCursor:
        description: list[tuple[str]] | None = None

        def __enter__(self) -> FakeCursor:
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            return None

        def execute(self, sql: str) -> None:
            executed.append(sql)
            if sql.startswith("SELECT"):
                self.description = [("val",)]
            else:
                self.description = None

        def fetchall(self) -> list[tuple[Any, ...]]:
            return [(42,)]

    class FakeConn:
        def __init__(self) -> None:
            self.autocommit = True
            self.rolled_back = False
            self.closed = False

        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def rollback(self) -> None:
            self.rolled_back = True

        def close(self) -> None:
            self.closed = True

    conn = FakeConn()
    rows = cli._run_with_dbapi_connection(conn, ["SELECT 42 AS val"], statement_timeout_ms=5000)

    assert conn.autocommit is False
    assert conn.rolled_back is True
    assert conn.closed is True
    assert executed[0] == "SET TRANSACTION READ ONLY"
    assert executed[1] == "SET LOCAL statement_timeout = '5000ms'"
    assert executed[2] == "SELECT 42 AS val"
    assert rows == [[{"val": 42}]]


def test_row_mappers_handle_decimal_and_nulls_cleanly() -> None:
    cfg = load_thresholds()
    health_sets = [
        [
            {
                "database_name": "ops_demo_db",
                "blks_hit": 9950,
                "blks_read": 50,
                "cache_hit_ratio_pct": Decimal("99.50"),
                "deadlocks": 0,
            }
        ],
        [
            {
                "total_connections": 5,
                "max_connections": 100,
                "superuser_reserved": 3,
                "connection_used_pct": Decimal("5.15"),
            }
        ],
        [],
        [],
        [{"database_name": "ops_demo_db", "xid_age": 1200}],
    ]
    snapshot = cli.build_pg_health_snapshot_from_results("pg-live-test", health_sets)
    report = evaluate_postgres_health(snapshot, cfg.postgres)
    assert report.overall_severity == Severity.OK
    parsed_json = json.loads(cli.format_pg_health_json(report, cfg, mode="live"))
    assert parsed_json["metrics_summary"]["min_cache_hit_ratio_pct"] == 99.5

    advisor_sets = [
        [
            {
                "database_name": "ops_demo_db",
                "schema_name": "ops_demo",
                "table_name": "ledger_bloat",
                "table_relkind": "r",
                "n_live_tup": 21250,
                "n_dead_tup": 11250,
                "total_size_mb": Decimal("8.22"),
                "hours_since_vacuum": None,
            }
        ],
        [
            {
                "database_name": "ops_demo_db",
                "schema_name": "ops_demo",
                "table_name": "ledger_bloat",
                "index_name": "idx_ledger_bloat_dup",
                "index_relkind": "i",
                "index_method": "btree",
                "is_valid": False,
                "is_primary": False,
                "is_constraint_backed": False,
                "index_size_mb": Decimal("0.56"),
                "index_def": "CREATE UNIQUE INDEX idx_ledger_bloat_dup ON ops_demo.ledger_bloat USING btree (dup_key)",
            }
        ],
    ]
    tables, indexes = cli.build_pg_advisor_inputs_from_results(advisor_sets)
    assert tables[0].dead_tuple_ratio_pct == 34.62
    assert indexes[0].is_valid is False


def test_cli_subprocess_module_invocation() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "src.cli", "pg-health", "--mode", "demo", "--format", "json"],
        cwd=str(PROJECT_ROOT),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["engine"] == "postgres"
    assert payload["overall_severity"] == "CRITICAL"


def test_repository_text_files_use_pure_lf_line_endings() -> None:
    checked_suffixes = {".py", ".sql", ".yml", ".yaml", ".md", ".sh", ".conf", ".ini", ".toml"}
    ignored_dirs = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv"}

    crlf_files: list[str] = []
    for path in PROJECT_ROOT.rglob("*"):
        if any(part in ignored_dirs for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in checked_suffixes and path.name != ".env.example":
            continue
        if b"\r" in path.read_bytes():
            crlf_files.append(path.relative_to(PROJECT_ROOT).as_posix())

    assert crlf_files == [], f"Files contain CR (\\r) line endings: {crlf_files}"
