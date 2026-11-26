"""Concise DBA incident alert formatter, TTL deduplicator, and Slack/Telegram/Webhook router."""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

import requests

from src.models import Finding, HealthReport, Severity

logger = logging.getLogger(__name__)

TELEGRAM_MAX_MESSAGE_LEN = 4096
_TELEGRAM_MD_V2_RE = re.compile(r"([\\_*\[\]()~`>#+\-=|{}.!])")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_single_line(value: Any) -> str:
    """Collapse newlines/tabs and strip control chars for clean single-line alert fields."""
    text = str(value)
    text = _CONTROL_CHARS_RE.sub("", text)
    return re.sub(r"[\r\n\t]+", " ", text).strip()


def _escape_markdown_code(value: Any) -> str:
    """Escape backticks inside Markdown inline code spans."""
    return _sanitize_single_line(value).replace("`", "'")


def escape_slack_mrkdwn(value: Any) -> str:
    """Escape Slack mrkdwn control characters (&, <, >) to prevent broken links/mentions."""
    text = _sanitize_single_line(value)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def escape_telegram_markdown_v2(value: Any) -> str:
    """Escape all reserved Telegram Bot API MarkdownV2 characters."""
    text = _sanitize_single_line(value)
    return _TELEGRAM_MD_V2_RE.sub(r"\\\1", text)


def _escape_telegram_code(value: Any) -> str:
    """Escape backslash and backtick inside Telegram MarkdownV2 inline code spans."""
    text = _sanitize_single_line(value)
    return text.replace("\\", "\\\\").replace("`", "\\`")


def _truncate_telegram_lines(lines: list[str], max_len: int = TELEGRAM_MAX_MESSAGE_LEN) -> str:
    """Join MarkdownV2 lines within Telegram's 4096-char limit without breaking escape entities."""
    ellipsis = r"\.\.\."
    kept: list[str] = []
    current_len = 0
    for line in lines:
        sep = 1 if kept else 0
        if current_len + sep + len(line) <= max_len:
            kept.append(line)
            current_len += sep + len(line)
        else:
            # Ensure we have space for a clean escaped ellipsis line without cutting an entity
            while kept and current_len + 1 + len(ellipsis) > max_len:
                removed = kept.pop()
                current_len -= len(removed) + (1 if kept else 0)
            if kept:
                kept.append(ellipsis)
            else:
                # Single giant line fallback: strip unescaped formatting and escape cleanly
                plain = escape_telegram_markdown_v2(line.replace("\\", ""))
                budget = max_len - len(ellipsis)
                cut = plain[:budget]
                # Never end on an odd number of trailing backslashes
                trailing_bs = len(cut) - len(cut.rstrip("\\"))
                if trailing_bs % 2 == 1:
                    cut = cut[:-1]
                kept.append(cut + ellipsis)
            break
    return "\n".join(kept)


class AlertChannel(str, Enum):
    SLACK = "slack"
    TELEGRAM = "telegram"
    WEBHOOK = "webhook"


@dataclass(frozen=True)
class DispatchResult:
    channel: AlertChannel
    sent: bool
    dry_run: bool
    finding_count: int
    suppressed_count: int
    status_code: int | None = None
    payload: dict[str, Any] = field(default_factory=dict)


class AlertDeduplicator:
    """In-memory TTL deduplicator preventing alert fatigue across frequent Airflow polling runs."""

    def __init__(self, ttl_seconds: int = 1800, clock: Callable[[], float] | None = None) -> None:
        self.ttl_seconds = ttl_seconds
        self._clock = clock or time.monotonic
        self._last_sent: dict[str, float] = {}

    def filter_new(self, findings: list[Finding]) -> tuple[list[Finding], int]:
        """Return (findings_to_emit, suppressed_count) and record emitted fingerprints."""
        if self.ttl_seconds <= 0:
            return list(findings), 0

        now = self._clock()
        emit: list[Finding] = []
        suppressed = 0
        for finding in findings:
            key = f"{finding.dedup_key}:{finding.severity.value}"
            last_ts = self._last_sent.get(key)
            if last_ts is not None and (now - last_ts) < self.ttl_seconds:
                suppressed += 1
                continue
            self._last_sent[key] = now
            emit.append(finding)
        return emit, suppressed


def _severity_badge(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "[CRITICAL]",
        Severity.WARNING: "[WARNING]",
        Severity.INFO: "[INFO]",
        Severity.OK: "[OK]",
    }[severity]


def _slack_color(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "#D32F2F",
        Severity.WARNING: "#F57C00",
        Severity.INFO: "#1976D2",
        Severity.OK: "#388E3C",
    }[severity]


def format_markdown_alert(
    report: HealthReport,
    findings: list[Finding],
    *,
    environment: str = "production",
    runbook_base_url: str = "",
) -> str:
    """Format a concise, actionable Markdown incident message for DBA on-call triage."""
    top_sev = max((f.severity for f in findings), key=lambda s: s.rank) if findings else Severity.OK
    env_clean = _sanitize_single_line(environment)
    inst_code = _escape_markdown_code(report.instance)
    lines: list[str] = [
        f"### {_severity_badge(top_sev)} {report.engine.value.upper()} Health Alert — `{inst_code}` ({env_clean})",
        f"- **Collected (UTC)**: `{report.collected_at.strftime('%Y-%m-%d %H:%M:%S UTC')}`",
        f"- **Findings**: {len(findings)} alert(s)",
        "",
    ]
    if not findings:
        lines.append("- No active findings.")
    else:
        for f in findings:
            cat_metric = f"{_escape_markdown_code(f.category)}/{_escape_markdown_code(f.metric_name)}"
            lines.append(f"- **[{f.severity.value}] `{cat_metric}`**: {_sanitize_single_line(f.summary)}")
            lines.append(
                f"  - Observed: `{_escape_markdown_code(f.observed_value)}` | "
                f"Threshold: `{_escape_markdown_code(f.threshold_value)}` | Key: `{f.dedup_key}`"
            )
            lines.append(f"  - Action: {_sanitize_single_line(f.remediation)}")
    if runbook_base_url:
        lines.append("")
        lines.append(f"Runbook: {_sanitize_single_line(runbook_base_url).rstrip('/')}/{report.engine.value}")
    return "\n".join(lines)


def build_slack_payload(
    report: HealthReport,
    findings: list[Finding],
    *,
    environment: str = "production",
    runbook_base_url: str = "",
) -> dict[str, Any]:
    """Build a Slack Incoming Webhook payload with color-coded severity attachment."""
    top_sev = max((f.severity for f in findings), key=lambda s: s.rank) if findings else Severity.OK
    header_text = (
        f"{_severity_badge(top_sev)} {report.engine.value.upper()} | "
        f"{escape_slack_mrkdwn(report.instance)} ({escape_slack_mrkdwn(environment)})"
    )
    fields = [
        {
            "title": f"[{f.severity.value}] {escape_slack_mrkdwn(f.category)}.{escape_slack_mrkdwn(f.metric_name)}",
            "value": (
                f"{escape_slack_mrkdwn(f.summary)}\n"
                f"_Action_: {escape_slack_mrkdwn(f.remediation)}"
            ),
            "short": False,
        }
        for f in findings
    ]
    footer = f"db-ops-automation | findings={len(findings)}"
    if runbook_base_url:
        footer = f"{footer} | {escape_slack_mrkdwn(runbook_base_url.rstrip('/'))}/{report.engine.value}"

    return {
        "text": header_text,
        "attachments": [
            {
                "color": _slack_color(top_sev),
                "fields": fields,
                "footer": footer,
                "ts": int(report.collected_at.timestamp()),
            }
        ],
    }


def build_telegram_payload(
    report: HealthReport,
    findings: list[Finding],
    *,
    chat_id: str,
    environment: str = "production",
    runbook_base_url: str = "",
) -> dict[str, Any]:
    """Build a Telegram sendMessage Bot API payload with strict MarkdownV2 escaping."""
    top_sev = max((f.severity for f in findings), key=lambda s: s.rank) if findings else Severity.OK
    badge = escape_telegram_markdown_v2(_severity_badge(top_sev))
    engine = escape_telegram_markdown_v2(report.engine.value.upper())
    inst = _escape_telegram_code(report.instance)
    env = escape_telegram_markdown_v2(environment)
    ts = _escape_telegram_code(report.collected_at.strftime("%Y-%m-%d %H:%M:%S UTC"))

    lines: list[str] = [
        f"*{badge} {engine} Health Alert* — `{inst}` \\({env}\\)",
        f"• *Collected \\(UTC\\)*: `{ts}`",
        f"• *Findings*: {len(findings)} alert\\(s\\)",
    ]

    if not findings:
        lines.append("• No active findings\\.")
    else:
        for f in findings:
            sev_txt = escape_telegram_markdown_v2(f"[{f.severity.value}]")
            cat_metric = _escape_telegram_code(f"{f.category}/{f.metric_name}")
            summary = escape_telegram_markdown_v2(f.summary)
            obs = _escape_telegram_code(f.observed_value)
            thr = _escape_telegram_code(f.threshold_value)
            action = escape_telegram_markdown_v2(f.remediation)
            lines.append(f"• *{sev_txt}* `{cat_metric}`: {summary}")
            lines.append(f"  Observed: `{obs}` \\| Threshold: `{thr}` \\| Key: `{f.dedup_key}`")
            lines.append(f"  Action: {action}")

    if runbook_base_url:
        url = escape_telegram_markdown_v2(f"{runbook_base_url.rstrip('/')}/{report.engine.value}")
        lines.append(f"Runbook: {url}")

    return {
        "chat_id": chat_id,
        "text": _truncate_telegram_lines(lines, TELEGRAM_MAX_MESSAGE_LEN),
        "parse_mode": "MarkdownV2",
        "disable_web_page_preview": True,
    }


def build_webhook_payload(
    report: HealthReport,
    findings: list[Finding],
    *,
    environment: str = "production",
) -> dict[str, Any]:
    """Build a structured JSON payload for generic incident/PagerDuty/Opsgenie webhooks."""
    top_sev = max((f.severity for f in findings), key=lambda s: s.rank) if findings else Severity.OK
    return {
        "source": "db-ops-automation-airflow",
        "environment": environment,
        "engine": report.engine.value,
        "instance": report.instance,
        "overall_severity": top_sev.value,
        "collected_at": report.collected_at.isoformat(),
        "metrics_summary": report.metrics_summary,
        "findings": [
            {
                "dedup_key": f.dedup_key,
                "category": f.category,
                "metric_name": f.metric_name,
                "severity": f.severity.value,
                "object_name": f.object_name,
                "summary": f.summary,
                "observed_value": f.observed_value,
                "threshold_value": f.threshold_value,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }


class AlertDispatcher:
    """Routes filtered and deduplicated HealthReport alerts to configured channels."""

    def __init__(
        self,
        *,
        min_severity: Severity = Severity.WARNING,
        deduplicator: AlertDeduplicator | None = None,
        environment: str = "production",
        runbook_base_url: str = "",
        dry_run: bool = True,
        http_post: Callable[..., Any] | None = None,
        timeout_sec: float = 10.0,
    ) -> None:
        self.min_severity = min_severity
        self.deduplicator = deduplicator or AlertDeduplicator(ttl_seconds=1800)
        self.environment = environment
        self.runbook_base_url = runbook_base_url
        self.dry_run = dry_run
        self._http_post = http_post or requests.post
        self.timeout_sec = timeout_sec

    def dispatch(
        self,
        report: HealthReport,
        *,
        channel: AlertChannel,
        endpoint_url: str,
        telegram_chat_id: str = "",
    ) -> DispatchResult:
        """Filter by severity, deduplicate, format payload, and optionally POST to channel."""
        eligible = report.filter_by_min_severity(self.min_severity)
        if not eligible:
            return DispatchResult(
                channel=channel,
                sent=False,
                dry_run=self.dry_run,
                finding_count=0,
                suppressed_count=0,
            )

        to_emit, suppressed = self.deduplicator.filter_new(eligible)
        if not to_emit:
            return DispatchResult(
                channel=channel,
                sent=False,
                dry_run=self.dry_run,
                finding_count=0,
                suppressed_count=suppressed,
            )

        if channel == AlertChannel.SLACK:
            payload = build_slack_payload(
                report,
                to_emit,
                environment=self.environment,
                runbook_base_url=self.runbook_base_url,
            )
        elif channel == AlertChannel.TELEGRAM:
            if not telegram_chat_id:
                raise ValueError("telegram_chat_id is required when channel=AlertChannel.TELEGRAM")
            payload = build_telegram_payload(
                report,
                to_emit,
                chat_id=telegram_chat_id,
                environment=self.environment,
                runbook_base_url=self.runbook_base_url,
            )
        else:
            payload = build_webhook_payload(report, to_emit, environment=self.environment)

        if self.dry_run:
            logger.info("[DRY-RUN] %s alert payload prepared for %s (%d findings)", channel.value, report.instance, len(to_emit))
            return DispatchResult(
                channel=channel,
                sent=False,
                dry_run=True,
                finding_count=len(to_emit),
                suppressed_count=suppressed,
                payload=payload,
            )

        if not endpoint_url or not endpoint_url.strip():
            raise ValueError(f"endpoint_url is required for live dispatch to channel={channel.value}")

        response = self._http_post(endpoint_url, json=payload, timeout=self.timeout_sec)
        response.raise_for_status()
        return DispatchResult(
            channel=channel,
            sent=True,
            dry_run=False,
            finding_count=len(to_emit),
            suppressed_count=suppressed,
            status_code=getattr(response, "status_code", 200),
            payload=payload,
        )
