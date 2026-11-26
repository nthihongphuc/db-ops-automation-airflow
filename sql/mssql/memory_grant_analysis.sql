/* ============================================================================
 * SQL Server Memory Grant & Resource Semaphore Analysis (Read-Only)
 * Target: SQL Server 2016+
 * Purpose:
 *   1. Inspect query memory resource semaphores for RESOURCE_SEMAPHORE pressure,
 *      pending waiters, forced grants, and timeout errors.
 *   2. Identify active and queued query memory grants, oversized allocations,
 *      and severe over-estimation (low used-to-granted ratios).
 * ============================================================================ */

SET NOCOUNT ON;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 3000;

/* ----------------------------------------------------------------------------
 * Result Set 1: Query Resource Semaphore State
 * ---------------------------------------------------------------------------- */
SELECT
    rs.resource_semaphore_id,
    rs.pool_id,
    CAST(rs.target_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS target_memory_mb,
    CAST(rs.max_target_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS max_target_memory_mb,
    CAST(rs.total_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS total_memory_mb,
    CAST(rs.available_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS available_memory_mb,
    CAST(rs.granted_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS granted_memory_mb,
    CAST(rs.used_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS used_memory_mb,
    CAST(
        100.0 * rs.available_memory_kb / NULLIF(rs.target_memory_kb, 0)
        AS DECIMAL(6, 2)
    ) AS available_memory_pct,
    rs.grantee_count,
    rs.waiter_count,
    rs.timeout_error_count,
    rs.forced_grant_count
FROM sys.dm_exec_query_resource_semaphores AS rs
ORDER BY rs.pool_id, rs.resource_semaphore_id;

/* ----------------------------------------------------------------------------
 * Result Set 2: Active & Pending Query Memory Grants
 * ---------------------------------------------------------------------------- */
SELECT
    mg.session_id,
    mg.request_id,
    mg.resource_semaphore_id,
    mg.queue_id,
    mg.wait_order,
    mg.is_next_candidate,
    mg.dop,
    DB_NAME(r.database_id) AS database_name,
    s.login_name,
    s.program_name,
    r.status AS request_status,
    r.wait_type,
    mg.request_time,
    mg.grant_time,
    CASE
        WHEN mg.grant_time IS NULL THEN CAST(1 AS BIT)
        ELSE CAST(0 AS BIT)
    END AS is_pending,
    CASE
        WHEN mg.request_time IS NOT NULL
            THEN DATEDIFF(SECOND, mg.request_time, COALESCE(mg.grant_time, GETDATE()))
        ELSE 0
    END AS wait_time_sec,
    CAST(COALESCE(mg.requested_memory_kb, 0) / 1024.0 AS DECIMAL(18, 2)) AS requested_memory_mb,
    CAST(mg.granted_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS granted_memory_mb,
    CAST(COALESCE(mg.required_memory_kb, 0) / 1024.0 AS DECIMAL(18, 2)) AS required_memory_mb,
    CAST(mg.used_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS used_memory_mb,
    CAST(mg.max_used_memory_kb / 1024.0 AS DECIMAL(18, 2)) AS max_used_memory_mb,
    CAST(COALESCE(mg.ideal_memory_kb, 0) / 1024.0 AS DECIMAL(18, 2)) AS ideal_memory_mb,
    CAST(
        CASE
            WHEN mg.grant_time IS NOT NULL AND COALESCE(mg.granted_memory_kb, 0) > 0
                THEN COALESCE(mg.max_used_memory_kb, mg.used_memory_kb, 0) * 1.0 / NULLIF(mg.granted_memory_kb, 0)
            ELSE NULL
        END AS DECIMAL(6, 4)
    ) AS used_to_granted_ratio,
    LEFT(LTRIM(RTRIM(st.text)), 300) AS sql_preview
FROM sys.dm_exec_query_memory_grants AS mg
INNER JOIN sys.dm_exec_sessions AS s
    ON mg.session_id = s.session_id
LEFT JOIN sys.dm_exec_requests AS r
    ON mg.session_id = r.session_id
   AND mg.request_id = r.request_id
OUTER APPLY sys.dm_exec_sql_text(mg.sql_handle) AS st
WHERE mg.session_id <> @@SPID
ORDER BY
    CASE WHEN mg.grant_time IS NULL THEN 0 ELSE 1 END,
    COALESCE(mg.requested_memory_kb, 0) DESC;
