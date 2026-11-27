# Multi-DBMS Proactive Operations, Health Monitoring & Maintenance Platform (SQL Server & PostgreSQL + Apache Airflow)

[![CI](https://github.com/nthihongphuc/db-ops-automation-airflow/actions/workflows/ci.yml/badge.svg)](https://github.com/nthihongphuc/db-ops-automation-airflow/actions/workflows/ci.yml)
![SQL Server 2022](https://img.shields.io/badge/SQL%20Server-2022-CC2927?style=flat-square&logo=microsoftsqlserver&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Apache Airflow](https://img.shields.io/badge/Apache%20Airflow-2.x-017CEE?style=flat-square&logo=apacheairflow&logoColor=white)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](./LICENSE)

[Architecture](#architecture) • [Diagnostic Catalog](#diagnostic-checks--maintenance-catalog) • [Quickstart](#quickstart) • [Verification](#sample-outputs) • [License](#license)

A clean-architecture Database Reliability Engineering (DBRE) automation platform for **Microsoft SQL Server** and **PostgreSQL**, orchestrated by **Apache Airflow**.

Rather than embedding SQL strings and business rules directly inside Airflow DAG files, all diagnostic SQL templates, threshold evaluation rules, maintenance planners, and alert formatters live in a pure, typed Python library (`src/`) with **100% unit-test coverage via `pytest`**. Airflow DAGs (`dags/`) act as thin, idempotent orchestration wrappers around `src/` and `sql/`.

---

## Architecture

```mermaid
flowchart LR
    subgraph Orchestration["Apache Airflow Orchestration"]
        SCH["Airflow Scheduler"]
        D1["mssql_health_check_dag"]
        D2["mssql_memory_grant_report_dag"]
        D3["mssql_index_maintenance_dag"]
        D4["pg_health_and_vacuum_advisor_dag"]
        SCH --> D1 & D2 & D3 & D4
    end

    subgraph Databases["Target OLTP Instances"]
        SQL["SQL Server (sql-src-01)"]
        PG["PostgreSQL (pg-target-01)"]
    end

    subgraph Core["Decoupled Python Core (src/)"]
        MS_EV["MSSQL Evaluators & Planners\n(Health, Memory Grants, Indexes)"]
        PG_EV["PostgreSQL Evaluators & Advisor\n(Health, VACUUM, REINDEX)"]
        THR["YAML Threshold Engine\n(config/thresholds.yaml)"]
        ALT["Alert Router & TTL Deduplicator\n(src/alerting/notifier.py)"]
    end

    subgraph Channels["Incident Channels"]
        SLK["Slack Webhook"]
        TG["Telegram Bot"]
        WH["Generic Incident Webhook"]
    end

    D1 & D2 & D3 -->|Read-Only DMVs & Guarded DDL| SQL
    D4 -->|Read-Only Catalogs| PG
    SQL --> MS_EV
    PG --> PG_EV
    THR --> MS_EV & PG_EV
    MS_EV & PG_EV --> ALT
    ALT --> SLK & TG & WH
```

---

## Diagnostic Checks & Maintenance Catalog

### SQL Server (`sql/mssql/` + `src/mssql/`)

| Module | DMV / Catalog Sources | Checks & Operational Actions |
|---|---|---|
| **Instance Health Check** | `sys.dm_os_wait_stats`, `sys.dm_exec_requests`, `tempdb.sys.dm_db_file_space_usage`, `sys.database_files`, `msdb.dbo.backupset` | Non-benign wait filtering, self-block-excluded recursive multi-level head blocker resolution, TempDB free % monitoring, data/log space saturation, Full & Transaction Log backup SLA compliance (exempts `tempdb`, non-ONLINE DBs, snapshots, and `SIMPLE` recovery log checks) |
| **Memory Grant Analysis** | `sys.dm_exec_query_resource_semaphores`, `sys.dm_exec_query_memory_grants`, `sys.dm_exec_sql_text` | Detects `RESOURCE_SEMAPHORE` queueing/timeouts/forced grants, NULL-safe pending memory grants (`grant_time IS NULL`), oversized memory allocations, and severe over-estimation (low `used_to_granted_ratio`) |
| **Index Maintenance Planner** | `sys.dm_db_index_physical_stats` (`LIMITED` mode), `sys.indexes`, `sys.partitions` | Excludes heaps (`index_id = 0`) and disabled indexes (`is_disabled = 1`); classifies into `NOOP`, `REORGANIZE` (10–30%), or `REBUILD WITH (ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 1 MINUTES, ABORT_AFTER_WAIT = SELF)), MAXDOP = 2, SORT_IN_TEMPDB = ON)` (>=30%). Promotes `REORGANIZE` to `REBUILD` when `ALLOW_PAGE_LOCKS = OFF`. Enforces `SET LOCK_TIMEOUT` and `QUOTENAME`-style bracket escaping with control-character rejection |

### PostgreSQL (`sql/postgres/` + `src/postgres/`)

| Module | System Catalog / Stat Views | Checks & Operational Actions |
|---|---|---|
| **Instance Health Check** | `pg_stat_database` + `pg_database`, `pg_stat_activity`, `pg_stat_replication`, `pg_database` | NULL-safe buffer cache hit ratio %, connection pool saturation (excluding `pg_backend_pid()` and `superuser_reserved_connections`), `idle in transaction` & long-running active query detection, recovery-safe streaming replication WAL lag (MB) handling `pg_is_in_recovery()` & NULL LSNs, and XID wraparound age % (`age(datfrozenxid)`) |
| **Vacuum & Reindex Advisor** | `pg_stat_user_tables`, `pg_index`, `pg_class`, `pg_constraint`, `pg_stat_user_indexes` | Targets leaf relations only (`relkind = 'r'`, `'i'`, excluding partitioned parents `'p'`/`'I'`). Identifies dead-tuple bloat and stale autovacuum runs -> generates `VACUUM (ANALYZE) "schema"."table";`. Surfaces invalid indexes (`NOT indisvalid`) with distinct `DROP INDEX CONCURRENTLY` / constraint-swap remediation (never blindly emitting `REINDEX INDEX CONCURRENTLY` on an invalid index) and valid bloated leaf indexes -> `REINDEX INDEX CONCURRENTLY "schema"."index";` |

---

## Repository Structure

```text
db-ops-automation-airflow/
├── config/
│   └── thresholds.yaml                  # Validated WARNING/CRITICAL thresholds & guardrails
├── dags/
│   ├── mssql_health_check_dag.py        # 5-min SQL Server health check DAG
│   ├── mssql_memory_grant_report_dag.py # 15-min memory grant contention report DAG
│   ├── mssql_index_maintenance_dag.py   # Weekly dry-run-safe index maintenance DAG
│   └── pg_health_and_vacuum_advisor_dag.py # 10-min PostgreSQL health + vacuum/reindex advisor
├── sql/
│   ├── mssql/
│   │   ├── instance_health_check.sql
│   │   ├── memory_grant_analysis.sql
│   │   └── index_fragmentation_scan.sql
│   └── postgres/
│       ├── instance_health_check.sql
│       └── vacuum_reindex_advisor.sql
├── src/
│   ├── config.py                        # Typed YAML loader with threshold invariant validation
│   ├── models.py                        # Finding, Severity, HealthReport, MaintenanceAction
│   ├── mssql/                           # Pure Python SQL Server evaluators & planners
│   ├── postgres/                        # Pure Python PostgreSQL evaluators & advisors
│   └── alerting/
│       └── notifier.py                  # Markdown/Slack/Telegram/Webhook router + TTL dedup
├── tests/                               # Synthetic unit test suite (healthy/degraded/critical)
├── docker-compose.yml                   # Local Postgres 16 + SQL Server 2022 + optional Airflow
├── pyproject.toml
├── requirements.txt
└── .env.example
```

---

## Quickstart

### 1. Run the Unit Test Suite (No Database Required)

```bash
python -m pip install -r requirements.txt
python -m pytest -v
```

### 2. Spin Up the Local Demo Stack (PostgreSQL + SQL Server)

```bash
cp .env.example .env
# Start PostgreSQL 16 (pg-target-01) and SQL Server 2022 (sql-src-01)
docker compose up -d

# Optional: also launch Apache Airflow Standalone UI on http://localhost:8080
docker compose --profile airflow up -d
```

Configure Airflow Connections (`mssql_oltp_prod`, `pg_oltp_prod`) via the Airflow UI or CLI and leave `dry_run=true` enabled until review is complete.

---

## Sample Outputs

### Sample Health Alert Output (Markdown / Slack / Telegram)

```markdown
### [CRITICAL] MSSQL Health Alert — `sql-src-01` (production)
- **Collected (UTC)**: `2026-03-15 10:30:00 UTC`
- **Findings**: 2 alert(s)

- **[CRITICAL] `tempdb/tempdb_free_pct`**: TempDB free space critically low at 7.5% (1228 MB free / 16384 MB total)
  - Observed: `7.5` | Threshold: `10.0` | Key: `a4f92d7c0b118e3a`
  - Action: Check sys.dm_db_session_space_usage and version store usage for spills, large temp tables, or long-running snapshot transactions.
- **[WARNING] `blocking/max_blocking_duration_sec`**: Session 54 blocked by SPID 51 for 45.0s on [ecommerce_oltp] (LCK_M_X)
  - Observed: `45.0` | Threshold: `30` | Key: `91d8e304c2ba77f1`
  - Action: Inspect head blocker SPID 51 via sys.dm_exec_requests / sys.dm_tran_session_transactions; verify open transactions and missing indexes.

Runbook: https://runbooks.example.internal/dba/mssql
```

### Sample Memory Grant Contention Report

```markdown
## SQL Server Memory Grant Report — `sql-src-01`
- **Status**: `CRITICAL`
- **Active Grants**: 2 (Total Granted: 5208.0 MB)
- **Pending / Waiting Queries**: 1 (Semaphore Waiters: 6)
- **Oversized Grants**: 1 | **Low-Utilization Grants**: 2

### Resource Semaphores
| Pool | Sem ID | Target MB | Granted MB | Available MB (%) | Grantees | Waiters |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 0 | 16384.0 | 15360.0 | 1024.0 (6.2%) | 5 | 6 |

### Findings & Recommended Actions
- **[CRITICAL]** RESOURCE_SEMAPHORE starvation on pool_2_sem_0: 6 waiting queries (1024 MB available / 16384 MB target)
  - *Remediation*: Identify top memory-holding SPIDs, inspect bad cardinality estimates, and cap concurrent heavy reporting queries via Resource Governor.
- **[CRITICAL]** SPID 88 ([ecommerce_oltp]) severely over-granted: used 180 MB of 4608 MB (3.9% utilized)
  - *Remediation*: Update statistics WITH FULLSCAN, inspect parameter sniffing / wide VARCHAR columns, and verify SQL Server Memory Grant Feedback is enabled.
```

---

## Key Operational & DBRE Design Decisions

1. **Zero-Impact Monitoring Guardrails**: Every SQL Server diagnostic script executes with `SET DEADLOCK_PRIORITY LOW;` and `SET LOCK_TIMEOUT 3000;` so monitoring never wins a deadlock against OLTP traffic or queues behind schema locks.
2. **Dry-Run First Maintenance**: Both `mssql_index_maintenance_dag` and `pg_health_and_vacuum_advisor_dag` default to `dry_run=True`, outputting reviewable SQL scripts before any live DDL runs.
3. **Engine-Specific Safety Rules**:
   - SQL Server index maintenance excludes heaps (`index_id = 0`), disabled indexes (`is_disabled = 1`), and small indexes (`< 1000` pages), handles `ALLOW_PAGE_LOCKS = OFF` (where `REORGANIZE` fails in SQL Server), adds `WAIT_AT_LOW_PRIORITY (MAX_DURATION = 1 MINUTES, ABORT_AFTER_WAIT = SELF)` to `ONLINE = ON` rebuilds to prevent `Sch-M` lock convoys, and safely brackets identifiers (`[idx]]name]`) while rejecting control characters.
   - PostgreSQL advisor operates on leaf relations (`relkind = 'r'`, `'i'`) only, emits `DROP INDEX CONCURRENTLY` (or manual constraint swap advisory) for invalid indexes rather than invalidly running `REINDEX INDEX CONCURRENTLY`, emits `REINDEX INDEX CONCURRENTLY` for bloated valid leaf indexes, and reminds operators that `VACUUM` / `DROP INDEX CONCURRENTLY` / `REINDEX CONCURRENTLY` require autocommit mode outside transaction blocks.
4. **Alert Noise Control**: Deterministic SHA-256 finding fingerprints combined with a configurable TTL deduplicator suppress repeated alerts for ongoing incidents across 5-minute Airflow schedules while immediately re-alerting if severity escalates (`WARNING` -> `CRITICAL`).
5. **Strict Threshold Validation**: `src/config.py` validates threshold ordering at startup (e.g., rejecting inverted warning/critical bounds) so misconfigured YAML fails fast in CI rather than silently blinding production alerting.

---

## License

Licensed under the [MIT License](./LICENSE).

