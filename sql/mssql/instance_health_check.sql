/* ============================================================================
 * SQL Server Instance Health Check Diagnostic Suite (Read-Only)
 * Target: SQL Server 2016+ / Managed Instance
 * Purpose:
 *   1. Top non-benign wait statistics (cumulative since last reset/restart)
 *   2. Active blocking chains & head blocker identification
 *   3. TempDB space utilization & data/log file space usage
 *   4. Full and Transaction Log backup SLA compliance
 *
 * Operational Guardrails:
 *   - Read-only DMV/catalog queries only
 *   - LOW deadlock priority and short lock timeout to never impact OLTP
 * ============================================================================ */

SET NOCOUNT ON;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 3000;

/* ----------------------------------------------------------------------------
 * Result Set 1: Top 10 Non-Benign Wait Statistics
 * ---------------------------------------------------------------------------- */
WITH FilteredWaits AS (
    SELECT
        ws.wait_type,
        ws.waiting_tasks_count,
        ws.wait_time_ms,
        ws.signal_wait_time_ms,
        ws.wait_time_ms - ws.signal_wait_time_ms AS resource_wait_time_ms,
        100.0 * ws.wait_time_ms / NULLIF(SUM(ws.wait_time_ms) OVER (), 0) AS wait_pct
    FROM sys.dm_os_wait_stats AS ws
    WHERE ws.wait_time_ms > 0
      AND ws.wait_type NOT IN (
          N'BROKER_EVENTHANDLER', N'BROKER_RECEIVE_WAITFOR', N'BROKER_TASK_STOP',
          N'BROKER_TO_FLUSH', N'BROKER_TRANSMITTER', N'CHECKPOINT_QUEUE',
          N'CHKPT', N'CLR_AUTO_EVENT', N'CLR_MANUAL_EVENT', N'CLR_SEMAPHORE',
          N'DIRTY_PAGE_POLL', N'DISPATCHER_QUEUE_SEMAPHORE', N'EXECSYNC',
          N'FSAGENT', N'FT_IFTS_SCHEDULER_IDLE_WAIT', N'FT_IFTSHC_MUTEX',
          N'HADR_FILESTREAM_IOMGR_IOCOMPLETION', N'HADR_WORK_QUEUE',
          N'LAZYWRITER_SLEEP', N'LOGMGR_QUEUE', N'MEMORY_ALLOCATION_EXT',
          N'ONDEMAND_TASK_QUEUE', N'PARALLEL_REDO_DRAIN_WORKER',
          N'PARALLEL_REDO_LOG_CACHE', N'PARALLEL_REDO_TRAN_LIST',
          N'PARALLEL_REDO_WORKER_WAIT_WORK', N'PREEMPTIVE_XE_GETTARGETSTATE',
          N'PWAIT_ALL_COMPONENTS_INITIALIZED', N'PWAIT_DIRECTLOGCONSUMER_GETNEXT',
          N'QDS_PERSIST_TASK_MAIN_LOOP_SLEEP', N'QDS_ASYNC_QUEUE',
          N'QDS_CLEANUP_STALE_QUERIES_TASK_MAIN_LOOP_SLEEP',
          N'REQUEST_FOR_DEADLOCK_SEARCH', N'RESOURCE_QUEUE', N'SERVER_IDLE_CHECK',
          N'SLEEP_BPOOL_FLUSH', N'SLEEP_DBSTARTUP', N'SLEEP_DCOMSTARTUP',
          N'SLEEP_MASTERDBREADY', N'SLEEP_MASTERMDREADY', N'SLEEP_MASTERUPGRADED',
          N'SLEEP_MSDBSTARTUP', N'SLEEP_SYSTEMTASK', N'SLEEP_TASK',
          N'SLEEP_TEMPDBSTARTUP', N'SNI_HTTP_ACCEPT', N'SOS_WORK_DISPATCHER',
          N'SP_SERVER_DIAGNOSTICS_SLEEP', N'SQLTRACE_BUFFER_FLUSH',
          N'SQLTRACE_INCREMENTAL_FLUSH_SLEEP', N'SQLTRACE_WAIT_ENTRIES',
          N'VDI_CLIENT_OTHER', N'WAIT_FOR_RESULTS', N'WAITFOR',
          N'WAITFOR_TASKSHUTDOWN', N'WAIT_XTP_RECOVERY', N'WAIT_XTP_HOST_WAIT',
          N'WAIT_XTP_OFFLINE_CKPT_NEW_LOG', N'WAIT_XTP_CKPT_CLOSE',
          N'XE_DISPATCHER_JOIN', N'XE_DISPATCHER_WAIT', N'XE_TIMER_EVENT'
      )
)
SELECT TOP (10)
    wait_type,
    waiting_tasks_count,
    CAST(wait_time_ms / 1000.0 AS DECIMAL(18, 2)) AS wait_time_sec,
    CAST(resource_wait_time_ms / 1000.0 AS DECIMAL(18, 2)) AS resource_wait_sec,
    CAST(signal_wait_time_ms / 1000.0 AS DECIMAL(18, 2)) AS signal_wait_sec,
    CAST(wait_pct AS DECIMAL(6, 2)) AS wait_pct
FROM FilteredWaits
ORDER BY wait_time_ms DESC;

/* ----------------------------------------------------------------------------
 * Result Set 2: Active Blocking Chains (Multi-Level Head Blocker Resolution)
 * ---------------------------------------------------------------------------- */
WITH BlockedRequests AS (
    SELECT
        r.session_id,
        r.blocking_session_id,
        r.wait_type,
        r.wait_time / 1000.0 AS wait_duration_sec,
        r.wait_resource,
        DB_NAME(r.database_id) AS database_name,
        s.login_name,
        s.host_name,
        s.program_name,
        r.sql_handle
    FROM sys.dm_exec_requests AS r
    INNER JOIN sys.dm_exec_sessions AS s
        ON r.session_id = s.session_id
    WHERE r.blocking_session_id > 0
      AND r.blocking_session_id <> r.session_id  -- Exclude self-blocking (e.g., intra-query parallelism)
      AND r.session_id <> @@SPID
),
BlockingTraversal AS (
    SELECT
        br.session_id AS origin_session_id,
        br.blocking_session_id AS current_blocker_id,
        1 AS chain_depth,
        CAST(
            '/' + CAST(br.session_id AS VARCHAR(20)) + '/' + CAST(br.blocking_session_id AS VARCHAR(20)) + '/'
            AS VARCHAR(1000)
        ) AS visited_path
    FROM BlockedRequests AS br
    UNION ALL
    SELECT
        bt.origin_session_id,
        up.blocking_session_id AS current_blocker_id,
        bt.chain_depth + 1 AS chain_depth,
        CAST(
            bt.visited_path + CAST(up.blocking_session_id AS VARCHAR(20)) + '/'
            AS VARCHAR(1000)
        ) AS visited_path
    FROM BlockingTraversal AS bt
    INNER JOIN BlockedRequests AS up
        ON up.session_id = bt.current_blocker_id
    WHERE bt.chain_depth < 32
      AND CHARINDEX('/' + CAST(up.blocking_session_id AS VARCHAR(20)) + '/', bt.visited_path) = 0
),
HeadBlockers AS (
    SELECT
        bt.origin_session_id,
        bt.current_blocker_id AS head_blocker_session_id,
        bt.chain_depth,
        ROW_NUMBER() OVER (
            PARTITION BY bt.origin_session_id
            ORDER BY bt.chain_depth DESC
        ) AS rn
    FROM BlockingTraversal AS bt
)
SELECT
    br.session_id,
    br.blocking_session_id,
    hb_map.head_blocker_session_id,
    hb_map.chain_depth,
    br.database_name,
    br.wait_type,
    CAST(br.wait_duration_sec AS DECIMAL(12, 2)) AS wait_duration_sec,
    br.wait_resource,
    br.login_name,
    br.host_name,
    br.program_name,
    LEFT(LTRIM(RTRIM(st.text)), 250) AS blocked_sql_preview,
    hb.login_name AS blocker_login_name,
    hb.status AS blocker_status,
    hb.open_transaction_count AS blocker_open_tran_count
FROM BlockedRequests AS br
INNER JOIN HeadBlockers AS hb_map
    ON br.session_id = hb_map.origin_session_id
   AND hb_map.rn = 1
LEFT JOIN sys.dm_exec_sessions AS hb
    ON hb_map.head_blocker_session_id = hb.session_id
OUTER APPLY sys.dm_exec_sql_text(br.sql_handle) AS st
ORDER BY br.wait_duration_sec DESC
OPTION (MAXRECURSION 32);

/* ----------------------------------------------------------------------------
 * Result Set 3: TempDB Free Space & Version Store Snapshot
 * ---------------------------------------------------------------------------- */
SELECT
    CAST(SUM(total_page_count) * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS tempdb_total_mb,
    CAST(SUM(unallocated_extent_page_count) * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS tempdb_free_mb,
    CAST(
        100.0 * SUM(unallocated_extent_page_count) / NULLIF(SUM(total_page_count), 0)
        AS DECIMAL(6, 2)
    ) AS tempdb_free_pct,
    CAST(SUM(user_object_reserved_page_count) * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS user_objects_mb,
    CAST(SUM(internal_object_reserved_page_count) * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS internal_objects_mb,
    CAST(SUM(version_store_reserved_page_count) * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS version_store_mb
FROM tempdb.sys.dm_db_file_space_usage;

/* ----------------------------------------------------------------------------
 * Result Set 4: Database Data & Log Space Overview (Current Database Context)
 * Note: Run per target database or iterate via Airflow connection context.
 * ---------------------------------------------------------------------------- */
SELECT
    DB_NAME() AS database_name,
    df.type_desc AS file_type,
    df.name AS logical_name,
    CAST(df.size * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS allocated_mb,
    CAST(FILEPROPERTY(df.name, 'SpaceUsed') * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS used_mb,
    CAST(
        CASE
            WHEN df.max_size > 0 THEN df.max_size * 8.0 / 1024.0
            ELSE NULL
        END AS DECIMAL(18, 2)
    ) AS max_size_mb,
    CAST(
        100.0 * FILEPROPERTY(df.name, 'SpaceUsed') / NULLIF(df.size, 0)
        AS DECIMAL(6, 2)
    ) AS allocated_used_pct
FROM sys.database_files AS df
ORDER BY df.type_desc, df.name;

/* ----------------------------------------------------------------------------
 * Result Set 5: Full & Transaction Log Backup SLA Compliance
 * Note: msdb.dbo.backupset.backup_finish_date uses instance local clock (GETDATE).
 * ---------------------------------------------------------------------------- */
WITH BackupHistory AS (
    SELECT
        bs.database_name,
        MAX(CASE WHEN bs.type = 'D' THEN bs.backup_finish_date END) AS last_full_backup,
        MAX(CASE WHEN bs.type = 'I' THEN bs.backup_finish_date END) AS last_diff_backup,
        MAX(CASE WHEN bs.type = 'L' THEN bs.backup_finish_date END) AS last_log_backup
    FROM msdb.dbo.backupset AS bs
    WHERE bs.is_copy_only = 0
      AND bs.backup_finish_date IS NOT NULL
    GROUP BY bs.database_name
)
SELECT
    d.name AS database_name,
    d.recovery_model_desc AS recovery_model,
    d.state_desc AS database_state,
    bh.last_full_backup,
    CASE
        WHEN bh.last_full_backup IS NOT NULL
            THEN CAST(DATEDIFF(MINUTE, bh.last_full_backup, GETDATE()) / 60.0 AS DECIMAL(10, 2))
        ELSE NULL
    END AS hours_since_full_backup,
    bh.last_diff_backup,
    bh.last_log_backup,
    CASE
        WHEN d.recovery_model_desc IN (N'FULL', N'BULK_LOGGED') AND bh.last_log_backup IS NOT NULL
            THEN CAST(DATEDIFF(MINUTE, bh.last_log_backup, GETDATE()) / 60.0 AS DECIMAL(10, 2))
        ELSE NULL
    END AS hours_since_log_backup
FROM sys.databases AS d
LEFT JOIN BackupHistory AS bh
    ON d.name = bh.database_name
WHERE d.name <> N'tempdb'
  AND d.state_desc = N'ONLINE'
  AND d.is_in_standby = 0
  AND d.source_database_id IS NULL  -- Exclude read-only database snapshots
ORDER BY hours_since_full_backup DESC;
