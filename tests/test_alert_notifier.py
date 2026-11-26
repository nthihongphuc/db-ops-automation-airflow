"""Unit tests for alert formatting, severity filtering, deduplication, and webhook dispatch."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from src.alerting.notifier import (
    TELEGRAM_MAX_MESSAGE_LEN,
    AlertChannel,
    AlertDeduplicator,
    AlertDispatcher,
    build_slack_payload,
    build_telegram_payload,
    build_webhook_payload,
    escape_slack_mrkdwn,
    escape_telegram_markdown_v2,
    format_markdown_alert,
)
from src.models import Engine, Finding, HealthReport, Severity


def _sample_report() -> HealthReport:
    return HealthReport(
        engine=Engine.MSSQL,
        instance="sql-src-01",
        collected_at=datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc),
        findings=[
            Finding(
                engine=Engine.MSSQL,
                instance="sql-src-01",
                category="tempdb",
                metric_name="tempdb_free_pct",
                severity=Severity.CRITICAL,
                summary="TempDB free space critically low at 7.5%",
                observed_value=7.5,
                threshold_value=10.0,
                object_name="tempdb",
                remediation="Inspect version store and spill-heavy sessions.",
            ),
            Finding(
                engine=Engine.MSSQL,
                instance="sql-src-01",
                category="maintenance",
                metric_name="index_reorg_candidate",
                severity=Severity.INFO,
                summary="Index IX_orders_created_at eligible for REORGANIZE",
                observed_value=16.0,
                threshold_value=10.0,
                object_name="dbo.orders",
                remediation="Scheduled for weekly maintenance window.",
            ),
        ],
        metrics_summary={"tempdb_free_pct": 7.5},
    )


def test_severity_filtering_and_payload_builders() -> None:
    report = _sample_report()
    alerts = report.filter_by_min_severity(Severity.WARNING)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL

    md = format_markdown_alert(
        report,
        alerts,
        environment="production",
        runbook_base_url="https://runbooks.example.internal/dba",
    )
    assert "[CRITICAL] MSSQL Health Alert" in md
    assert "tempdb_free_pct" in md
    assert "https://runbooks.example.internal/dba/mssql" in md

    slack = build_slack_payload(report, alerts, environment="production")
    assert slack["attachments"][0]["color"] == "#D32F2F"
    assert len(slack["attachments"][0]["fields"]) == 1

    tg = build_telegram_payload(report, alerts, chat_id="-100999888")
    assert tg["chat_id"] == "-100999888"
    assert "TempDB free space critically low" in tg["text"]

    hook = build_webhook_payload(report, alerts, environment="staging")
    assert hook["engine"] == "mssql"
    assert hook["environment"] == "staging"
    assert hook["overall_severity"] == "CRITICAL"
    assert len(hook["findings"]) == 1
    assert hook["findings"][0]["dedup_key"] == alerts[0].dedup_key


def test_deduplicator_suppresses_within_ttl_and_re_emits_after_expiry() -> None:
    current_time = [1000.0]
    dedup = AlertDeduplicator(ttl_seconds=600, clock=lambda: current_time[0])
    findings = _sample_report().filter_by_min_severity(Severity.WARNING)

    first, suppressed_1 = dedup.filter_new(findings)
    assert len(first) == 1
    assert suppressed_1 == 0

    # Within TTL (300s later) -> suppressed
    current_time[0] += 300.0
    second, suppressed_2 = dedup.filter_new(findings)
    assert second == []
    assert suppressed_2 == 1

    # Past TTL (601s from first emit) -> re-emitted
    current_time[0] += 301.0
    third, suppressed_3 = dedup.filter_new(findings)
    assert len(third) == 1
    assert suppressed_3 == 0


def test_dispatcher_dry_run_and_live_http_post() -> None:
    report = _sample_report()

    # Dry-run prepares payload without calling HTTP
    called: list[dict[str, Any]] = []

    class _FakeResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

    def _fake_post(url: str, json: dict[str, Any], timeout: float) -> _FakeResponse:
        called.append({"url": url, "json": json, "timeout": timeout})
        return _FakeResponse()

    dry_dispatcher = AlertDispatcher(
        min_severity=Severity.WARNING,
        dry_run=True,
        http_post=_fake_post,
    )
    dry_res = dry_dispatcher.dispatch(
        report,
        channel=AlertChannel.SLACK,
        endpoint_url="https://hooks.slack.com/services/T0/B0/DEMO",
    )
    assert dry_res.sent is False
    assert dry_res.dry_run is True
    assert dry_res.finding_count == 1
    assert called == []

    # Live mode sends once, then deduplicates second immediate dispatch
    live_dispatcher = AlertDispatcher(
        min_severity=Severity.WARNING,
        dry_run=False,
        http_post=_fake_post,
    )
    res_1 = live_dispatcher.dispatch(
        report,
        channel=AlertChannel.WEBHOOK,
        endpoint_url="https://alerts.example.internal/v1/db-ops",
    )
    assert res_1.sent is True
    assert res_1.status_code == 200
    assert len(called) == 1

    res_2 = live_dispatcher.dispatch(
        report,
        channel=AlertChannel.WEBHOOK,
        endpoint_url="https://alerts.example.internal/v1/db-ops",
    )
    assert res_2.sent is False
    assert res_2.suppressed_count == 1
    assert len(called) == 1


def test_telegram_dispatch_requires_chat_id() -> None:
    dispatcher = AlertDispatcher(dry_run=True)
    with pytest.raises(ValueError, match="telegram_chat_id"):
        dispatcher.dispatch(
            _sample_report(),
            channel=AlertChannel.TELEGRAM,
            endpoint_url="https://api.telegram.org/botDEMO/sendMessage",
            telegram_chat_id="",
        )


def test_empty_findings_handled_cleanly_across_all_formatters_and_dispatcher() -> None:
    empty_report = HealthReport(
        engine=Engine.POSTGRES,
        instance="pg-target-01",
        collected_at=datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc),
        findings=[],
    )

    md = format_markdown_alert(empty_report, [])
    assert "[OK]" in md
    assert "No active findings." in md

    slack = build_slack_payload(empty_report, [])
    assert slack["attachments"][0]["color"] == "#388E3C"
    assert slack["attachments"][0]["fields"] == []

    tg = build_telegram_payload(empty_report, [], chat_id="-100123")
    assert tg["parse_mode"] == "MarkdownV2"
    assert "No active findings\\." in tg["text"]

    hook = build_webhook_payload(empty_report, [])
    assert hook["overall_severity"] == "OK"
    assert hook["findings"] == []

    dispatcher = AlertDispatcher(min_severity=Severity.WARNING, dry_run=False)
    res = dispatcher.dispatch(empty_report, channel=AlertChannel.SLACK, endpoint_url="")
    assert res.sent is False
    assert res.finding_count == 0
    assert res.suppressed_count == 0


def test_special_markdown_slack_and_telegram_characters_and_truncation() -> None:
    tricky_finding = Finding(
        engine=Engine.POSTGRES,
        instance="pg_prod-01.eu",
        category="queries",
        metric_name="long_running_query",
        severity=Severity.WARNING,
        summary="Query `SELECT * FROM t WHERE a < 10 & b > 0` [pid_123] (app*test)!\nSecond line",
        observed_value="150.5_sec",
        threshold_value="120.0",
        object_name="retail_demo:pid_123",
        remediation="Run pg_cancel_backend(123); check <!channel> & _locks_ + #stats",
    )
    report = HealthReport(
        engine=Engine.POSTGRES,
        instance="pg_prod-01.eu",
        collected_at=datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc),
        findings=[tricky_finding],
    )

    # Slack escaping protects against <, >, & injection
    assert escape_slack_mrkdwn("a < b & c > d") == "a &lt; b &amp; c &gt; d"
    slack = build_slack_payload(report, [tricky_finding])
    val = slack["attachments"][0]["fields"][0]["value"]
    assert "&lt;!channel&gt;" in val
    assert "&amp;" in val
    assert "\nSecond line" not in val  # Single-line sanitized summary

    # Telegram MarkdownV2 escaping protects all reserved chars
    escaped = escape_telegram_markdown_v2(r"_*[]()~`>#+-=|{}.!\test")
    assert r"\_" in escaped
    assert r"\!" in escaped
    assert r"\." in escaped
    assert r"\\" in escaped

    tg = build_telegram_payload(report, [tricky_finding], chat_id="-100123")
    assert tg["parse_mode"] == "MarkdownV2"
    assert r"\!channel" in tg["text"]
    assert r"\[pid\_123\]" in tg["text"]

    # Truncation keeps Telegram payload <= 4096 chars and never ends with a dangling backslash
    many_findings = [
        Finding(
            engine=Engine.POSTGRES,
            instance="pg-target-01",
            category="queries",
            metric_name=f"metric_{i}",
            severity=Severity.WARNING,
            summary="Long description with dots... and underscores_here " * 6,
            observed_value=i,
            threshold_value=1,
            object_name=f"obj_{i}",
            remediation="Inspect query plan & check indexes.",
        )
        for i in range(40)
    ]
    tg_big = build_telegram_payload(report, many_findings, chat_id="-100123")
    assert len(tg_big["text"]) <= TELEGRAM_MAX_MESSAGE_LEN
    trailing_bs = len(tg_big["text"]) - len(tg_big["text"].rstrip("\\"))
    assert trailing_bs % 2 == 0


def test_deterministic_dedup_key_and_severity_escalation() -> None:
    f1 = Finding(
        engine=Engine.MSSQL,
        instance="SQL-SRC-01 ",
        category="Backup_SLA",
        metric_name="full_backup_age_hours",
        severity=Severity.WARNING,
        summary="30h ago",
        observed_value=30.0,
        threshold_value=26.0,
        object_name="ecommerce_oltp",
        remediation="Run backup",
    )
    f2 = Finding(
        engine=Engine.MSSQL,
        instance=" sql-src-01",
        category="backup_sla",
        metric_name="full_backup_age_hours",
        severity=Severity.CRITICAL,
        summary="55h ago",
        observed_value=55.0,
        threshold_value=50.0,
        object_name="ECOMMERCE_OLTP",
        remediation="Run backup immediately",
    )
    # Same normalized fingerprint regardless of case, whitespace, observed_value, or severity
    assert f1.dedup_key == f2.dedup_key
    assert len(f1.dedup_key) == 16

    # Delimiter collision resistance: "a|b" + "c" != "a" + "b|c"
    c1 = Finding(Engine.MSSQL, "inst", "a|b", "c", Severity.WARNING, "s", 1, 1, "r", object_name="x")
    c2 = Finding(Engine.MSSQL, "inst", "a", "b|c", Severity.WARNING, "s", 1, 1, "r", object_name="x")
    assert c1.dedup_key != c2.dedup_key

    # Severity escalation (WARNING -> CRITICAL) bypasses TTL suppression immediately
    dedup = AlertDeduplicator(ttl_seconds=1800, clock=lambda: 5000.0)
    emit_1, sup_1 = dedup.filter_new([f1])
    assert len(emit_1) == 1 and sup_1 == 0
    emit_2, sup_2 = dedup.filter_new([f1])
    assert emit_2 == [] and sup_2 == 1
    emit_3, sup_3 = dedup.filter_new([f2])
    assert len(emit_3) == 1 and sup_3 == 0
