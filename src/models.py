"""Core domain models for multi-DBMS health monitoring and maintenance planning."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Engine(str, Enum):
    """Supported database engines."""

    MSSQL = "mssql"
    POSTGRES = "postgres"


class Severity(str, Enum):
    """Alert and finding severity levels in ascending order of urgency."""

    OK = "OK"
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        order = {
            Severity.OK: 0,
            Severity.INFO: 1,
            Severity.WARNING: 2,
            Severity.CRITICAL: 3,
        }
        return order[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


class MaintenanceActionType(str, Enum):
    """Supported automated or advisory maintenance operations."""

    NOOP = "NOOP"
    REORGANIZE = "REORGANIZE"
    REBUILD = "REBUILD"
    VACUUM_ANALYZE = "VACUUM_ANALYZE"
    REINDEX_CONCURRENTLY = "REINDEX_CONCURRENTLY"
    DROP_INVALID_INDEX = "DROP_INVALID_INDEX"


@dataclass(frozen=True)
class Finding:
    """Single evaluated health or operational diagnostic finding."""

    engine: Engine
    instance: str
    category: str
    metric_name: str
    severity: Severity
    summary: str
    observed_value: Any
    threshold_value: Any
    remediation: str
    object_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def dedup_key(self) -> str:
        """Deterministic, collision-resistant deduplication fingerprint for alert suppression."""
        parts = [
            self.engine.value.strip().lower(),
            self.instance.strip().lower(),
            self.category.strip().lower(),
            self.metric_name.strip().lower(),
            self.object_name.strip().lower(),
        ]
        canonical = json.dumps(parts, ensure_ascii=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class HealthReport:
    """Aggregated health evaluation report for a single database instance."""

    engine: Engine
    instance: str
    findings: list[Finding] = field(default_factory=list)
    metrics_summary: dict[str, Any] = field(default_factory=dict)
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def overall_severity(self) -> Severity:
        if not self.findings:
            return Severity.OK
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def has_alerts(self) -> bool:
        return self.overall_severity >= Severity.WARNING

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def filter_by_min_severity(self, min_severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= min_severity]


@dataclass(frozen=True)
class MaintenanceAction:
    """Planned or recommended database maintenance operation."""

    engine: Engine
    instance: str
    database: str
    schema_name: str
    object_name: str
    action_type: MaintenanceActionType
    sql_statement: str
    reason: str
    index_name: str | None = None
    dry_run: bool = True
    severity: Severity = Severity.INFO
    metadata: dict[str, Any] = field(default_factory=dict)
