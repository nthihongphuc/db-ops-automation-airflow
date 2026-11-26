/* ============================================================================
 * PostgreSQL Vacuum & Reindex Maintenance Advisor Scan (Read-Only)
 * Target: PostgreSQL 13+
 * Purpose:
 *   1. Identify tables with high dead tuple ratios or stale autovacuum runs.
 *   2. Identify invalid indexes (e.g., from interrupted CREATE/REINDEX CONCURRENTLY)
 *      and large B-tree index candidates for concurrent reindexing review.
 * ============================================================================ */

-- 1. Dead Tuple Bloat & Stale Autovacuum Candidates (Leaf Heap Tables Only)
SELECT
    current_database() AS database_name,
    sut.schemaname AS schema_name,
    sut.relname AS table_name,
    c.relkind AS table_relkind,
    sut.n_live_tup,
    sut.n_dead_tup,
    ROUND(
        100.0 * sut.n_dead_tup / NULLIF(sut.n_live_tup + sut.n_dead_tup, 0),
        2
    ) AS dead_tuple_ratio_pct,
    ROUND(pg_total_relation_size(sut.relid) / 1048576.0, 2) AS total_size_mb,
    sut.last_vacuum,
    sut.last_autovacuum,
    sut.last_analyze,
    sut.last_autoanalyze,
    CASE
        WHEN sut.last_vacuum IS NOT NULL OR sut.last_autovacuum IS NOT NULL THEN
            ROUND(
                EXTRACT(
                    EPOCH FROM (
                        clock_timestamp() - GREATEST(
                            COALESCE(sut.last_vacuum, '-infinity'::TIMESTAMPTZ),
                            COALESCE(sut.last_autovacuum, '-infinity'::TIMESTAMPTZ)
                        )
                    )
                ) / 3600.0,
                2
            )
        ELSE NULL
    END AS hours_since_vacuum
FROM pg_stat_user_tables AS sut
INNER JOIN pg_class AS c
    ON c.oid = sut.relid
WHERE c.relkind = 'r'                         -- Exclude partitioned parent tables ('p')
  AND sut.n_dead_tup > 0
ORDER BY dead_tuple_ratio_pct DESC NULLS LAST, sut.n_dead_tup DESC;

-- 2. Invalid Leaf Indexes & Large Leaf Index Maintenance Candidates
-- Note: Excludes partitioned parent tables ('p') and partitioned indexes ('I') because
-- REINDEX INDEX CONCURRENTLY operates on leaf indexes ('i') only.
SELECT
    current_database() AS database_name,
    ns.nspname AS schema_name,
    tbl.relname AS table_name,
    idx.relname AS index_name,
    idx.relkind AS index_relkind,
    tbl.relkind AS table_relkind,
    am.amname AS index_method,
    i.indisvalid AS is_valid,
    i.indisready AS is_ready,
    i.indisprimary AS is_primary,
    i.indisunique AS is_unique,
    EXISTS (
        SELECT 1
        FROM pg_constraint AS con
        WHERE con.conindid = idx.oid
    ) AS is_constraint_backed,
    COALESCE(sui.idx_scan, 0) AS idx_scan,
    ROUND(pg_relation_size(idx.oid) / 1048576.0, 2) AS index_size_mb,
    ROUND(pg_relation_size(tbl.oid) / 1048576.0, 2) AS table_size_mb,
    pg_get_indexdef(idx.oid) AS index_def
FROM pg_index AS i
INNER JOIN pg_class AS idx
    ON i.indexrelid = idx.oid
INNER JOIN pg_class AS tbl
    ON i.indrelid = tbl.oid
INNER JOIN pg_namespace AS ns
    ON idx.relnamespace = ns.oid
INNER JOIN pg_am AS am
    ON idx.relam = am.oid
LEFT JOIN pg_stat_user_indexes AS sui
    ON idx.oid = sui.indexrelid
WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND ns.nspname NOT LIKE 'pg_temp_%'
  AND ns.nspname NOT LIKE 'pg_toast_temp_%'
  AND idx.relkind = 'i'                       -- Leaf indexes only (excludes partitioned indexes 'I')
  AND tbl.relkind IN ('r', 'm')               -- Leaf tables & matviews only (excludes partitioned parents 'p')
  AND (
      NOT i.indisvalid
      OR pg_relation_size(idx.oid) >= 50 * 1048576
  )
ORDER BY i.indisvalid ASC, pg_relation_size(idx.oid) DESC;
