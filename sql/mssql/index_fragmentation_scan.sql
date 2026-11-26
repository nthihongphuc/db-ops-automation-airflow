/* ============================================================================
 * SQL Server Index Fragmentation Scan (Read-Only)
 * Target: SQL Server 2016+
 * Parameters (bind via pyodbc/Airflow hook or declare for ad-hoc execution):
 *   @MinPageCount        INT   (default: 1000 pages ~= 8 MB)
 *   @MinFragmentationPct FLOAT (default: 10.0)
 *   @ScanMode            NVARCHAR(20) ('LIMITED' recommended for OLTP safety)
 * ============================================================================ */

SET NOCOUNT ON;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 5000;

DECLARE @MinPageCount        INT          = 1000;
DECLARE @MinFragmentationPct FLOAT        = 10.0;
DECLARE @ScanMode            NVARCHAR(20) = N'LIMITED';

WITH PartitionCount AS (
    SELECT
        p.object_id,
        p.index_id,
        COUNT(*) AS total_partitions
    FROM sys.partitions AS p
    GROUP BY p.object_id, p.index_id
)
SELECT
    DB_NAME() AS database_name,
    sc.name AS schema_name,
    t.name AS table_name,
    i.name AS index_name,
    i.index_id,
    i.type_desc AS index_type,
    ips.partition_number,
    CASE WHEN pc.total_partitions > 1 THEN CAST(1 AS BIT) ELSE CAST(0 AS BIT) END AS is_partitioned,
    CAST(ips.avg_fragmentation_in_percent AS DECIMAL(6, 2)) AS avg_fragmentation_pct,
    ips.page_count,
    CAST(ips.page_count * 8.0 / 1024.0 AS DECIMAL(18, 2)) AS index_size_mb,
    i.allow_page_locks,
    i.fill_factor,
    i.is_disabled
FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, @ScanMode) AS ips
INNER JOIN sys.tables AS t
    ON ips.object_id = t.object_id
INNER JOIN sys.schemas AS sc
    ON t.schema_id = sc.schema_id
INNER JOIN sys.indexes AS i
    ON ips.object_id = i.object_id
   AND ips.index_id = i.index_id
INNER JOIN PartitionCount AS pc
    ON ips.object_id = pc.object_id
   AND ips.index_id = pc.index_id
WHERE ips.index_id > 0                        -- Exclude heaps (index_id = 0)
  AND i.type IN (1, 2)                        -- Rowstore B-tree indexes only (CLUSTERED, NONCLUSTERED)
  AND i.name IS NOT NULL                      -- Defensive guard against unnamed/heap entries
  AND ips.alloc_unit_type_desc = N'IN_ROW_DATA'
  AND i.is_disabled = 0                       -- Exclude disabled indexes
  AND i.is_hypothetical = 0                   -- Exclude hypothetical DTA indexes
  AND t.is_ms_shipped = 0
  AND t.is_memory_optimized = 0               -- In-Memory OLTP tables do not support ALTER INDEX REORGANIZE/REBUILD
  AND ips.page_count >= @MinPageCount
  AND ips.avg_fragmentation_in_percent >= @MinFragmentationPct
ORDER BY ips.avg_fragmentation_in_percent DESC, ips.page_count DESC;
