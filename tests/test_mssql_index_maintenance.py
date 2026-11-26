"""Unit tests for SQL Server index maintenance planner and identifier quoting."""

from __future__ import annotations

import pytest

from src.config import ThresholdsConfig
from src.models import MaintenanceActionType
from src.mssql.index_maintenance import (
    IndexFragmentationCandidate,
    plan_index_maintenance,
    quote_mssql_ident,
    render_maintenance_script,
)


def test_quote_mssql_ident_escapes_closing_brackets_and_rejects_invalid() -> None:
    assert quote_mssql_ident("orders") == "[orders]"
    assert quote_mssql_ident("idx]drop;table") == "[idx]]drop;table]"

    for bad_ident in ("", "   ", "bad\x00name", "line\nbreak", "cr\rinject", "tab\tinject", "esc\x1bseq", "a" * 129):
        with pytest.raises(ValueError):
            quote_mssql_ident(bad_ident)


def test_plan_index_maintenance_classifies_noop_reorg_and_rebuild(thresholds: ThresholdsConfig) -> None:
    candidates = [
        # Too small (< 1000 pages) -> NOOP
        IndexFragmentationCandidate("ecommerce_oltp", "dbo", "lookup_codes", "PK_lookup_codes", 65.0, 250),
        # Low fragmentation (< 10%) -> NOOP
        IndexFragmentationCandidate("ecommerce_oltp", "dbo", "customers", "IX_customers_email", 4.2, 8500),
        # 10%..30% with allow_page_locks=True -> REORGANIZE
        IndexFragmentationCandidate("ecommerce_oltp", "dbo", "orders", "IX_orders_created_at", 18.7, 25000),
        # 10%..30% with allow_page_locks=False -> promoted to REBUILD
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "dbo",
            "inventory_ledger",
            "IX_inventory_sku",
            22.4,
            15000,
            allow_page_locks=False,
        ),
        # >= 30% -> REBUILD WITH (ONLINE = ON, MAXDOP = 2, SORT_IN_TEMPDB = ON)
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "sales",
            "order_items",
            "IX_order_items_product",
            54.8,
            120000,
            partition_number=3,
            is_partitioned=True,
        ),
    ]

    actions = plan_index_maintenance(
        instance="sql-src-01",
        candidates=candidates,
        thresholds=thresholds.mssql.index_maintenance,
        online=True,
        maxdop=2,
        lock_timeout_ms=5000,
        dry_run=True,
    )

    by_idx = {a.index_name: a for a in actions}
    assert by_idx["PK_lookup_codes"].action_type == MaintenanceActionType.NOOP
    assert by_idx["IX_customers_email"].action_type == MaintenanceActionType.NOOP

    reorg = by_idx["IX_orders_created_at"]
    assert reorg.action_type == MaintenanceActionType.REORGANIZE
    assert "SET LOCK_TIMEOUT 5000;" in reorg.sql_statement
    assert "ALTER INDEX [IX_orders_created_at] ON [dbo].[orders] REORGANIZE;" in reorg.sql_statement
    assert "SORT_IN_TEMPDB" not in reorg.sql_statement
    assert "WAIT_AT_LOW_PRIORITY" not in reorg.sql_statement

    promoted = by_idx["IX_inventory_sku"]
    assert promoted.action_type == MaintenanceActionType.REBUILD
    assert promoted.metadata["promoted_from_reorg"] is True
    assert promoted.metadata["wait_at_low_priority_effective"] is True
    assert (
        "ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 1 MINUTES, ABORT_AFTER_WAIT = SELF)), "
        "MAXDOP = 2, SORT_IN_TEMPDB = ON"
    ) in promoted.sql_statement

    rebuild = by_idx["IX_order_items_product"]
    assert rebuild.action_type == MaintenanceActionType.REBUILD
    assert "PARTITION = 3" in rebuild.sql_statement
    assert "ALTER INDEX [IX_order_items_product] ON [sales].[order_items] REBUILD PARTITION = 3" in rebuild.sql_statement
    assert "WAIT_AT_LOW_PRIORITY (MAX_DURATION = 1 MINUTES, ABORT_AFTER_WAIT = SELF)" in rebuild.sql_statement
    assert "SORT_IN_TEMPDB = ON" in rebuild.sql_statement

    dry_script = render_maintenance_script(actions)
    assert "-- Mode: DRY-RUN" in dry_script
    assert "-- DRY_RUN: ALTER INDEX [IX_orders_created_at]" in dry_script


def test_offline_rebuild_and_execute_script_rendering(thresholds: ThresholdsConfig) -> None:
    candidates = [
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "dbo",
            "audit_events",
            "IX_audit_payload",
            72.0,
            40000,
            supports_online=False,
        )
    ]

    actions = plan_index_maintenance(
        instance="sql-src-01",
        candidates=candidates,
        thresholds=thresholds.mssql.index_maintenance,
        online=True,
        maxdop=4,
        lock_timeout_ms=10000,
        sort_in_tempdb=False,
        dry_run=False,
    )

    assert actions[0].action_type == MaintenanceActionType.REBUILD
    assert "SET LOCK_TIMEOUT 10000;" in actions[0].sql_statement
    assert "WITH (ONLINE = OFF, MAXDOP = 4);" in actions[0].sql_statement
    assert "WAIT_AT_LOW_PRIORITY" not in actions[0].sql_statement
    assert "SORT_IN_TEMPDB" not in actions[0].sql_statement
    assert actions[0].metadata["wait_at_low_priority_effective"] is False

    exec_script = render_maintenance_script(actions)
    assert "-- Mode: EXECUTE" in exec_script
    assert "USE [ecommerce_oltp];" in exec_script
    assert "-- DRY_RUN:" not in exec_script


def test_heaps_and_disabled_indexes_are_skipped_without_ddl(thresholds: ThresholdsConfig) -> None:
    candidates = [
        # HEAP with index_id=0 and None index_name
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "dbo",
            "staging_imports",
            None,
            88.5,
            50000,
            index_type="HEAP",
            index_id=0,
        ),
        # HEAP/unnamed with empty string index_name
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "dbo",
            "raw_clicks",
            "   ",
            65.0,
            25000,
            index_type="NONCLUSTERED",
            index_id=2,
        ),
        # Disabled index (is_disabled=True) must NOT be rebuilt (would re-enable it!)
        IndexFragmentationCandidate(
            "ecommerce_oltp",
            "dbo",
            "orders",
            "IX_orders_legacy_disabled",
            91.0,
            80000,
            index_type="NONCLUSTERED",
            index_id=4,
            is_disabled=True,
        ),
    ]

    actions = plan_index_maintenance(
        instance="sql-src-01",
        candidates=candidates,
        thresholds=thresholds.mssql.index_maintenance,
        dry_run=False,
    )

    assert len(actions) == 3
    for action in actions:
        assert action.action_type == MaintenanceActionType.NOOP
        assert action.sql_statement == ""
        assert "ALTER INDEX" not in action.sql_statement

    assert actions[0].metadata["skipped_reason"] == "heap_or_unnamed"
    assert actions[0].index_name is None
    assert actions[1].metadata["skipped_reason"] == "heap_or_unnamed"
    assert actions[2].metadata["skipped_reason"] == "disabled_index"
    assert render_maintenance_script(actions) == "-- No index maintenance actions required."


def test_wait_at_low_priority_options_and_validation(thresholds: ThresholdsConfig) -> None:
    candidate = IndexFragmentationCandidate(
        "ecommerce_oltp", "dbo", "orders", "IX_orders_status", 45.0, 20000
    )

    # Custom WAIT_AT_LOW_PRIORITY settings
    actions_custom = plan_index_maintenance(
        "sql-src-01",
        [candidate],
        thresholds.mssql.index_maintenance,
        online=True,
        wait_at_low_priority=True,
        max_duration_minutes=5,
        abort_after_wait="BLOCKERS",
    )
    assert (
        "ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 5 MINUTES, ABORT_AFTER_WAIT = BLOCKERS))"
        in actions_custom[0].sql_statement
    )

    # Disabled WAIT_AT_LOW_PRIORITY -> plain ONLINE = ON
    actions_plain = plan_index_maintenance(
        "sql-src-01",
        [candidate],
        thresholds.mssql.index_maintenance,
        online=True,
        wait_at_low_priority=False,
    )
    assert "WITH (ONLINE = ON, MAXDOP = 2, SORT_IN_TEMPDB = ON);" in actions_plain[0].sql_statement
    assert "WAIT_AT_LOW_PRIORITY" not in actions_plain[0].sql_statement

    # Invalid abort_after_wait rejected
    with pytest.raises(ValueError, match="abort_after_wait"):
        plan_index_maintenance(
            "sql-src-01",
            [candidate],
            thresholds.mssql.index_maintenance,
            abort_after_wait="KILL_ALL",
        )

    # Injection/control char in schema/table/db rejected upfront
    bad_candidate = IndexFragmentationCandidate(
        "ecommerce_oltp", "dbo", "orders\nDROP DATABASE master;--", "IX_bad", 45.0, 20000
    )
    with pytest.raises(ValueError, match="control characters"):
        plan_index_maintenance("sql-src-01", [bad_candidate], thresholds.mssql.index_maintenance)
