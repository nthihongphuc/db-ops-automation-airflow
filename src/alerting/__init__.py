"""DBA incident alert formatting, deduplication, and multi-channel webhook routing."""

from src.alerting.notifier import (
    AlertChannel,
    AlertDeduplicator,
    AlertDispatcher,
    DispatchResult,
    build_slack_payload,
    build_telegram_payload,
    build_webhook_payload,
    format_markdown_alert,
)

__all__ = [
    "AlertChannel",
    "AlertDeduplicator",
    "AlertDispatcher",
    "DispatchResult",
    "build_slack_payload",
    "build_telegram_payload",
    "build_webhook_payload",
    "format_markdown_alert",
]
