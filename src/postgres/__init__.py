"""PostgreSQL health evaluator and safe VACUUM / REINDEX CONCURRENTLY advisor."""

from src.postgres.health_evaluator import (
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
    advise_postgres_maintenance,
    plan_postgres_maintenance,
    quote_pg_ident,
    render_pg_maintenance_script,
)

__all__ = [
    "PostgresDatabaseCacheMetric",
    "PostgresHealthSnapshot",
    "PostgresIndexCandidate",
    "PostgresReplicationMetric",
    "PostgresSessionMetric",
    "PostgresTableBloatCandidate",
    "PostgresXidMetric",
    "advise_postgres_maintenance",
    "evaluate_postgres_health",
    "plan_postgres_maintenance",
    "quote_pg_ident",
    "render_pg_maintenance_script",
]
