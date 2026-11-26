"""Unit tests for PostgreSQL VACUUM (ANALYZE) & REINDEX CONCURRENTLY advisor."""

from __future__ import annotations

import pytest

from src.config import ThresholdsConfig
from src.models import MaintenanceActionType, Severity
from src.postgres.vacuum_reindex_advisor import (
    PostgresIndexCandidate,
    PostgresTableBloatCandidate,
    advise_postgres_maintenance,
    quote_pg_ident,
    render_pg_maintenance_script,
)


def test_quote_pg_ident_escapes_double_quotes_and_rejects_invalid() -> None:
    assert quote_pg_ident("orders") == '"orders"'
    assert quote_pg_ident('weird"tbl') == '"weird""tbl"'

    for bad_ident in ("", "   ", "bad\x00ident", "line\nbreak", "cr\rinject", "tab\tinject", "esc\x1bseq"):
        with pytest.raises(ValueError):
            quote_pg_ident(bad_ident)


def test_vacuum_and_reindex_advisor_recommendations(thresholds: ThresholdsConfig) -> None:
    tables = [
        # Healthy table -> skipped
        PostgresTableBloatCandidate("retail_demo", "public", "products", n_live_tup=50000, n_dead_tup=400, total_size_mb=40.0, hours_since_vacuum=6.0),
        # High dead tuple ratio (25%) -> CRITICAL VACUUM (ANALYZE)
        PostgresTableBloatCandidate("retail_demo", "sales", "order_events", n_live_tup=300000, n_dead_tup=100000, total_size_mb=820.0, hours_since_vacuum=12.0),
        # Moderate dead tuples but stale autovacuum (96h) -> WARNING VACUUM (ANALYZE)
        PostgresTableBloatCandidate("retail_demo", "public", "session_tokens", n_live_tup=200000, n_dead_tup=8000, total_size_mb=150.0, hours_since_vacuum=96.0),
    ]
    indexes = [
        # Healthy B-tree index -> skipped
        PostgresIndexCandidate("retail_demo", "public", "products", "idx_products_sku", index_size_mb=120.0, is_valid=True, estimated_bloat_pct=12.0),
        # Invalid leaf index (from failed CREATE INDEX CONCURRENTLY) -> CRITICAL DROP_INVALID_INDEX (NOT REINDEX!)
        PostgresIndexCandidate("retail_demo", "sales", "order_events", "idx_order_events_created_at", index_size_mb=22.0, is_valid=False),
        # Bloated large valid leaf B-tree index -> WARNING REINDEX INDEX CONCURRENTLY
        PostgresIndexCandidate("retail_demo", "sales", "orders", "idx_orders_customer_status", index_size_mb=480.0, is_valid=True, estimated_bloat_pct=38.5),
    ]

    actions = advise_postgres_maintenance(
        instance="pg-target-01",
        tables=tables,
        indexes=indexes,
        thresholds=thresholds.postgres,
        dry_run=True,
    )

    assert len(actions) == 4
    vac_actions = [a for a in actions if a.action_type == MaintenanceActionType.VACUUM_ANALYZE]
    drop_invalid_actions = [a for a in actions if a.action_type == MaintenanceActionType.DROP_INVALID_INDEX]
    reidx_actions = [a for a in actions if a.action_type == MaintenanceActionType.REINDEX_CONCURRENTLY]
    assert len(vac_actions) == 2
    assert len(drop_invalid_actions) == 1
    assert len(reidx_actions) == 1

    by_obj = {a.object_name: a for a in vac_actions}
    assert by_obj["order_events"].severity == Severity.CRITICAL
    assert by_obj["order_events"].sql_statement == 'VACUUM (ANALYZE) "sales"."order_events";'
    assert by_obj["session_tokens"].severity == Severity.WARNING
    assert by_obj["session_tokens"].sql_statement == 'VACUUM (ANALYZE) "public"."session_tokens";'

    invalid_act = drop_invalid_actions[0]
    assert invalid_act.index_name == "idx_order_events_created_at"
    assert invalid_act.severity == Severity.CRITICAL
    assert invalid_act.sql_statement == 'DROP INDEX CONCURRENTLY "sales"."idx_order_events_created_at";'
    assert "REINDEX INDEX CONCURRENTLY" not in invalid_act.sql_statement
    assert invalid_act.metadata["is_valid"] is False
    assert invalid_act.metadata["requires_manual_recreate_check"] is True

    valid_reidx = reidx_actions[0]
    assert valid_reidx.index_name == "idx_orders_customer_status"
    assert valid_reidx.severity == Severity.WARNING
    assert valid_reidx.sql_statement == 'REINDEX INDEX CONCURRENTLY "sales"."idx_orders_customer_status";'

    script = render_pg_maintenance_script(actions)
    assert "autocommit enabled" in script
    assert '-- DRY_RUN: VACUUM (ANALYZE) "sales"."order_events";' in script
    assert '-- DRY_RUN: DROP INDEX CONCURRENTLY "sales"."idx_order_events_created_at";' in script
    assert '-- DRY_RUN: REINDEX INDEX CONCURRENTLY "sales"."idx_orders_customer_status";' in script


def test_partitioned_parents_excluded_and_constraint_backed_invalid_index_handled(
    thresholds: ThresholdsConfig,
) -> None:
    tables = [
        # Partitioned parent table (relkind='p') -> MUST be skipped
        PostgresTableBloatCandidate(
            "retail_demo", "sales", "events_parent", n_live_tup=100000, n_dead_tup=50000, total_size_mb=500.0, relkind="p"
        ),
        # Zero-tuple table -> dead_tuple_ratio_pct == 0.0 without ZeroDivisionError
        PostgresTableBloatCandidate(
            "retail_demo", "sales", "empty_table", n_live_tup=0, n_dead_tup=0, total_size_mb=0.0, relkind="r"
        ),
    ]
    indexes = [
        # Partitioned parent index (relkind='I') -> MUST be skipped (REINDEX CONCURRENTLY fails on 'I')
        PostgresIndexCandidate(
            "retail_demo", "sales", "events_parent", "idx_events_parent_ts", index_size_mb=800.0, is_valid=True, estimated_bloat_pct=65.0, relkind="I"
        ),
        # Partitioned parent invalid index (relkind='I') -> skipped in favor of leaf indexes
        PostgresIndexCandidate(
            "retail_demo", "sales", "events_parent", "idx_events_parent_bad", index_size_mb=0.0, is_valid=False, relkind="I"
        ),
        # Constraint-backed invalid leaf index -> manual review advisory, not bare DROP INDEX
        PostgresIndexCandidate(
            "retail_demo", "sales", "orders_2026_01", "uq_orders_2026_01_ext_id", index_size_mb=40.0, is_valid=False, is_constraint_backed=True, relkind="i"
        ),
    ]

    assert tables[1].dead_tuple_ratio_pct == 0.0

    actions = advise_postgres_maintenance("pg-target-01", tables, indexes, thresholds.postgres, dry_run=True)
    assert len(actions) == 1
    act = actions[0]
    assert act.action_type == MaintenanceActionType.DROP_INVALID_INDEX
    assert act.index_name == "uq_orders_2026_01_ext_id"
    assert act.metadata["is_constraint_backed"] is True
    assert "MANUAL REVIEW REQUIRED" in act.sql_statement
    assert "REINDEX INDEX CONCURRENTLY" not in act.sql_statement


def test_healthy_tables_and_indexes_return_empty_plan(thresholds: ThresholdsConfig) -> None:
    tables = [
        PostgresTableBloatCandidate("retail_demo", "public", "currencies", n_live_tup=180, n_dead_tup=10, total_size_mb=0.1, hours_since_vacuum=2.0),
    ]
    indexes = [
        PostgresIndexCandidate("retail_demo", "public", "currencies", "pk_currencies", index_size_mb=0.05, is_valid=True, estimated_bloat_pct=5.0),
    ]

    actions = advise_postgres_maintenance("pg-target-01", tables, indexes, thresholds.postgres)
    assert actions == []
    assert render_pg_maintenance_script(actions) == "-- No PostgreSQL VACUUM or REINDEX actions recommended."
