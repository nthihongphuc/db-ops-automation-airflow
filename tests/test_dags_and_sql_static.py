"""Static AST audits for Airflow DAG parse-time safety and SQL dialect guardrails."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DAGS_DIR = PROJECT_ROOT / "dags"
SQL_DIR = PROJECT_ROOT / "sql"

DAG_FILES = sorted(p for p in DAGS_DIR.glob("*_dag.py"))
FORBIDDEN_TOP_LEVEL_CALLS = {
    "MsSqlHook",
    "PostgresHook",
    "get_conn",
    "connect",
    "execute",
    "post",
    "get",
    "request",
    "urlopen",
}


def _collect_top_level_calls(tree: ast.Module) -> list[str]:
    """Return all function/method call names executed at module import time (outside defs/classes)."""
    calls: list[str] = []

    def _walk_top_level(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Inspect decorators (evaluated at import time), NOT function bodies
            for dec in node.decorator_list:
                _walk_top_level(dec)
            return
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                calls.append(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.append(node.func.attr)
        for child in ast.iter_child_nodes(node):
            _walk_top_level(child)

    for stmt in tree.body:
        _walk_top_level(stmt)
    return calls


@pytest.mark.parametrize("dag_path", DAG_FILES, ids=lambda p: p.name)
def test_airflow_dags_enforce_guardrails_and_parse_time_safety(dag_path: Path) -> None:
    source = dag_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(dag_path))

    # 1. Zero DB or network calls at module top-level
    top_calls = set(_collect_top_level_calls(tree))
    leaked = top_calls & FORBIDDEN_TOP_LEVEL_CALLS
    assert not leaked, f"{dag_path.name} executes DB/network call(s) at import time: {leaked}"

    # 2. DEFAULT_ARGS contains execution_timeout and retries
    default_args_keys: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "DEFAULT_ARGS" and isinstance(stmt.value, ast.Dict):
                    for key in stmt.value.keys:
                        if isinstance(key, ast.Constant) and isinstance(key.value, str):
                            default_args_keys.add(key.value)
    assert "execution_timeout" in default_args_keys, f"{dag_path.name} missing execution_timeout in DEFAULT_ARGS"
    assert "retries" in default_args_keys, f"{dag_path.name} missing retries in DEFAULT_ARGS"

    # 3. @dag(...) decorator specifies catchup=False, max_active_runs=1, non-empty tags
    dag_decorators: list[ast.Call] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef):
            for dec in stmt.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and dec.func.id == "dag":
                    dag_decorators.append(dec)

    assert len(dag_decorators) == 1, f"{dag_path.name} should define exactly one @dag(...) entrypoint"
    kw = {k.arg: k.value for k in dag_decorators[0].keywords if k.arg is not None}

    assert isinstance(kw.get("catchup"), ast.Constant) and kw["catchup"].value is False
    assert isinstance(kw.get("max_active_runs"), ast.Constant) and kw["max_active_runs"].value == 1
    assert isinstance(kw.get("tags"), ast.List) and len(kw["tags"].elts) >= 2


def test_sql_scripts_parse_cleanly_with_sqlglot_and_preserve_dbre_guardrails() -> None:
    sqlglot = pytest.importorskip("sqlglot")
    from sqlglot import exp

    targets = [
        (SQL_DIR / "mssql" / "index_fragmentation_scan.sql", "tsql"),
        (SQL_DIR / "mssql" / "instance_health_check.sql", "tsql"),
        (SQL_DIR / "mssql" / "memory_grant_analysis.sql", "tsql"),
        (SQL_DIR / "postgres" / "instance_health_check.sql", "postgres"),
        (SQL_DIR / "postgres" / "vacuum_reindex_advisor.sql", "postgres"),
    ]

    for path, dialect in targets:
        sql_text = path.read_text(encoding="utf-8")
        statements = [s for s in sqlglot.parse(sql_text, read=dialect) if s is not None]
        assert statements, f"{path.name} parsed to zero statements"
        for stmt in statements:
            assert not isinstance(stmt, exp.Command), f"{path.name} fell back to unparsed Command node: {stmt}"

    # Specific DBA production invariants inside the SQL templates
    mssql_idx = (SQL_DIR / "mssql" / "index_fragmentation_scan.sql").read_text(encoding="utf-8")
    assert "ips.index_id > 0" in mssql_idx
    assert "i.is_disabled = 0" in mssql_idx
    assert "i.name IS NOT NULL" in mssql_idx
    assert "i.type IN (1, 2)" in mssql_idx

    mssql_health = (SQL_DIR / "mssql" / "instance_health_check.sql").read_text(encoding="utf-8")
    assert "r.blocking_session_id <> r.session_id" in mssql_health
    assert "head_blocker_session_id" in mssql_health
    assert "d.name <> N'tempdb'" in mssql_health
    assert "d.state_desc = N'ONLINE'" in mssql_health
    assert "d.source_database_id IS NULL" in mssql_health
    assert "d.recovery_model_desc IN (N'FULL', N'BULK_LOGGED')" in mssql_health
    assert "GETUTCDATE()" not in mssql_health  # backupset.backup_finish_date uses local GETDATE()

    mssql_mg = (SQL_DIR / "mssql" / "memory_grant_analysis.sql").read_text(encoding="utf-8")
    assert "mg.grant_time IS NULL" in mssql_mg
    assert "NULLIF(mg.granted_memory_kb, 0)" in mssql_mg

    pg_health = (SQL_DIR / "postgres" / "instance_health_check.sql").read_text(encoding="utf-8")
    assert "INNER JOIN pg_database" in pg_health
    assert "NOT d.datistemplate" in pg_health
    assert "NULLIF(sd.blks_hit + sd.blks_read, 0)" in pg_health
    assert "pg_backend_pid()" in pg_health
    assert "pg_is_in_recovery()" in pg_health

    pg_advisor = (SQL_DIR / "postgres" / "vacuum_reindex_advisor.sql").read_text(encoding="utf-8")
    assert "c.relkind = 'r'" in pg_advisor
    assert "idx.relkind = 'i'" in pg_advisor
    assert "NULLIF(sut.n_live_tup + sut.n_dead_tup, 0)" in pg_advisor
