/* ============================================================================
 * PostgreSQL Instance Health Check Diagnostic Suite (Read-Only)
 * Target: PostgreSQL 13+
 * Purpose:
 *   1. Buffer cache hit ratio per database (pg_stat_database)
 *   2. Connection saturation & active/idle-in-transaction session counts
 *   3. Long-running active queries & idle-in-transaction offenders
 *   4. Streaming replication lag in MB and replay delay (pg_stat_replication)
 *   5. Transaction ID (XID) wraparound age percentage (pg_database)
 * ============================================================================ */

-- 1. Database Buffer Cache Hit Ratio & Transaction Rollback Stats
SELECT
    sd.datname AS database_name,
    sd.blks_hit,
    sd.blks_read,
    ROUND(
        100.0 * sd.blks_hit / NULLIF(sd.blks_hit + sd.blks_read, 0),
        2
    ) AS cache_hit_ratio_pct,
    sd.xact_commit,
    sd.xact_rollback,
    sd.deadlocks,
    sd.temp_files,
    ROUND(sd.temp_bytes / 1048576.0, 2) AS temp_mb
FROM pg_stat_database AS sd
INNER JOIN pg_database AS d
    ON sd.datid = d.oid
WHERE sd.datname IS NOT NULL
  AND NOT d.datistemplate
  AND d.datallowconn
ORDER BY cache_hit_ratio_pct ASC NULLS LAST;

-- 2. Connection Saturation Overview (excludes current monitoring backend)
WITH Settings AS (
    SELECT
        current_setting('max_connections')::INT AS max_connections,
        current_setting('superuser_reserved_connections')::INT AS superuser_reserved
)
SELECT
    COUNT(a.pid) AS total_connections,
    COUNT(a.pid) FILTER (WHERE a.state = 'active') AS active_connections,
    COUNT(a.pid) FILTER (WHERE a.state = 'idle') AS idle_connections,
    COUNT(a.pid) FILTER (WHERE a.state = 'idle in transaction') AS idle_in_tx_connections,
    COUNT(a.pid) FILTER (WHERE a.state = 'idle in transaction (aborted)') AS idle_in_tx_aborted,
    s.max_connections,
    s.superuser_reserved,
    ROUND(
        100.0 * COUNT(a.pid) / NULLIF(GREATEST(s.max_connections - s.superuser_reserved, 0), 0),
        2
    ) AS connection_used_pct
FROM Settings AS s
LEFT JOIN pg_stat_activity AS a
    ON a.backend_type = 'client backend'
   AND a.pid <> pg_backend_pid()
GROUP BY s.max_connections, s.superuser_reserved;

-- 3. Long-Running Active Queries & Idle-in-Transaction Sessions
SELECT
    pid,
    datname AS database_name,
    usename AS username,
    application_name,
    client_addr,
    state,
    wait_event_type,
    wait_event,
    ROUND(EXTRACT(EPOCH FROM (clock_timestamp() - xact_start))::NUMERIC, 2) AS xact_duration_sec,
    ROUND(EXTRACT(EPOCH FROM (clock_timestamp() - query_start))::NUMERIC, 2) AS query_duration_sec,
    ROUND(EXTRACT(EPOCH FROM (clock_timestamp() - state_change))::NUMERIC, 2) AS state_duration_sec,
    LEFT(REGEXP_REPLACE(query, '\s+', ' ', 'g'), 250) AS query_preview
FROM pg_stat_activity
WHERE backend_type = 'client backend'
  AND pid <> pg_backend_pid()
  AND state IN ('active', 'idle in transaction', 'idle in transaction (aborted)')
ORDER BY xact_duration_sec DESC NULLS LAST
LIMIT 25;

-- 4. Streaming Replication Lag (Recovery-Safe for Primaries and Cascading Standbys)
WITH WalPosition AS (
    SELECT
        pg_is_in_recovery() AS in_recovery,
        CASE
            WHEN pg_is_in_recovery() THEN pg_last_wal_receive_lsn()
            ELSE pg_current_wal_lsn()
        END AS reference_lsn
)
SELECT
    r.pid,
    r.usename AS replication_user,
    r.application_name AS replica_name,
    r.client_addr AS replica_addr,
    r.state,
    r.sync_state,
    wp.in_recovery,
    CASE
        WHEN wp.reference_lsn IS NOT NULL AND r.sent_lsn IS NOT NULL
            THEN ROUND(GREATEST(pg_wal_lsn_diff(wp.reference_lsn, r.sent_lsn), 0) / 1048576.0, 2)
        ELSE NULL
    END AS send_lag_mb,
    CASE
        WHEN wp.reference_lsn IS NOT NULL AND r.replay_lsn IS NOT NULL
            THEN ROUND(GREATEST(pg_wal_lsn_diff(wp.reference_lsn, r.replay_lsn), 0) / 1048576.0, 2)
        ELSE NULL
    END AS replay_lag_mb,
    EXTRACT(EPOCH FROM r.replay_lag)::INT AS replay_lag_sec
FROM pg_stat_replication AS r
CROSS JOIN WalPosition AS wp
ORDER BY replay_lag_mb DESC NULLS LAST;

-- 5. Transaction ID (XID) Wraparound Risk Assessment
SELECT
    datname AS database_name,
    age(datfrozenxid) AS xid_age,
    ROUND(
        100.0 * age(datfrozenxid) / 2147483647.0,
        2
    ) AS xid_wraparound_pct,
    current_setting('autovacuum_freeze_max_age')::BIGINT AS autovacuum_freeze_max_age
FROM pg_database
WHERE datallowconn
ORDER BY age(datfrozenxid) DESC;
