#!/usr/bin/env python3
"""
PostgreSQL Metadata Collector
==============================
Collects diagnostic data from PostgreSQL system catalogs and outputs JSON.

WHAT IT DOES:
  18 SELECT queries that read ONLY system catalogs
  (pg_catalog, pg_stat_*, information_schema).
  User data is NEVER read or modified. No network calls.

SECURITY:
  - Connects in READ-ONLY mode (readonly=True)
  - statement_timeout + lock_timeout to prevent long queries / lock waits
  - Searches only pg_catalog and public schemas
  - Every query is visible in this file — review it yourself
  - Password: --password-file > PGPASSWORD > ~/.pgpass (standard libpq)
  - --anonymize hashes sensitive object names (and host/dbname/error
    texts/CHECK expressions) with an in-memory salt that is NOT written
    to the JSON output; standard 5-char SQLSTATE codes stay verbatim

OUTPUT:
  audit_data_YYYYMMDD_HHMMSS.json (chmod 600) — compatible with PG Audit Analyzer

USAGE:
  python3 pg_collector.py --host 192.168.1.1 --dbname mydb --user postgres
  PGHOST=db.internal PGPASSWORD=secret python3 pg_collector.py --dbname mydb
  python3 pg_collector.py --dbname mydb --anonymize

  All parameters are optional; host/port/user/dbname fall back to PGHOST,
  PGPORT, PGUSER, PGDATABASE and finally to localhost:5432/postgres/postgres.

CHANGELOG:
  1.3.1 — table_stats: index page counts aggregated once over pg_index
          (GROUP BY indrelid) instead of a correlated LATERAL per table
          row — same numbers, one pass on large schemas.
  1.3.0 — bigint-safe size math in table_stats (no int4 overflow on
          tables whose heap+TOAST+indexes exceed ~16 TB); errors[] now
          carries the standard 5-char SQLSTATE next to the hashed text;
          new section 18 collects CHECK constraints.
          Consumer notes: results land in a NEW top-level key
          "check_constraints" (not merged into "constraints" — rows
          carry check_definition and no foreign_* columns); CHECK
          constraints without a column list (e.g. CHECK (false)) and
          domain checks are skipped (see section 18 comment).
  1.2.1 — set_config() instead of SET (psycopg3 compat); indexes in
          total_size_estimate; host/dbname/error hashing; deprecated
          column aliases for old analyzers.

Compatibility: PostgreSQL 12–17, psycopg2 or psycopg (v3).
License: MIT
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import uuid
from datetime import datetime, timezone
from decimal import Decimal

# --- Driver compatibility: psycopg2 preferred, psycopg (v3) fallback ---
try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    _DRIVER = "psycopg2"
except ImportError:  # pragma: no cover
    import psycopg  # type: ignore
    from psycopg.rows import dict_row  # type: ignore
    _DRIVER = "psycopg"

VERSION = "1.3.1"

# ---------------------------------------------------------------------------
# Embedded SQL queries
# ---------------------------------------------------------------------------
_PROBE_SQL = r"""
SET search_path = pg_catalog, public;

-- For reference when running manually (the wrapper gets version separately)
SELECT version() AS full_version, current_setting('server_version_num') AS version_num;


-- ====================================================================
-- 01. Global context: uptime, last statistics reset
-- ====================================================================
-- @section: global_context
-- @single_row
SELECT
    stats_reset,
    EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time())) / 3600 AS uptime_hours,
    EXTRACT(EPOCH FROM (now() - COALESCE(stats_reset, now()))) / 3600 AS stats_reset_hours
FROM pg_stat_database
WHERE datname = current_database();


-- ====================================================================
-- 02. Database statistics
--     checksum_failures exists since PG 12 — safe for the 12–17 range.
-- ====================================================================
-- @section: database_stats
-- @single_row
SELECT
    datname,
    blks_hit,
    blks_read,
    CASE
        WHEN (blks_hit + blks_read) > 0
        THEN ROUND((blks_hit::numeric / (blks_hit + blks_read)::numeric) * 100, 2)
        ELSE 0
    END AS cache_hit_ratio,
    tup_returned,
    tup_fetched,
    tup_inserted,
    tup_updated,
    tup_deleted,
    COALESCE(temp_files, 0) AS temp_files,
    COALESCE(temp_bytes, 0) AS temp_bytes,
    COALESCE(deadlocks, 0) AS deadlocks,
    COALESCE(checksum_failures, 0) AS checksum_failures
FROM pg_stat_database
WHERE datname = current_database();


-- ====================================================================
-- 03. Database size
-- ====================================================================
-- @section: database_size
-- @single_row
SELECT
    pg_database_size(current_database()) AS size_bytes,
    pg_size_pretty(pg_database_size(current_database())) AS size_pretty;


-- ====================================================================
-- 04. Table statistics
--     Sizes estimated cheaply from pg_class.relpages (O(1) catalog read,
--     no per-file stat()). Reports every table, including small hot
--     dictionaries that would be lost with a "top-100 by size" truncation.
--
--     1.2.1: total_size_estimate now includes indexes via LATERAL;
--            heap_size and total_relation_size kept as deprecated
--            aliases for backward compatibility with older analyzers.
--     1.2.1: block_size is read from current_setting instead of 8192.
--     1.3.0: page counts cast to bigint BEFORE summing — tables whose
--            heap+TOAST+indexes exceed ~16 TB cannot overflow int4.
--     1.3.1: index page counts aggregated once (GROUP BY indrelid)
--            instead of a correlated LATERAL per table row — one pass
--            over pg_index on large schemas, identical results.
-- ====================================================================
-- @section: table_stats
SELECT
    s.schemaname,
    s.relname,
    s.seq_scan,
    s.seq_tup_read,
    s.idx_scan,
    s.idx_tup_fetch,
    s.n_live_tup,
    s.n_dead_tup,
    s.last_analyze,
    s.last_autoanalyze,
    s.last_autovacuum,
    (COALESCE(c.relpages, 0)::bigint * bs.block_size) AS heap_size_estimate,
    (
        COALESCE(c.relpages, 0)::bigint +
        COALESCE(tc.relpages, 0)::bigint +
        COALESCE(ix.index_pages, 0)::bigint
    ) * bs.block_size AS total_size_estimate,
    -- Deprecated aliases (kept for backward compatibility with old analyzers)
    (COALESCE(c.relpages, 0)::bigint * bs.block_size) AS heap_size,
    (
        COALESCE(c.relpages, 0)::bigint +
        COALESCE(tc.relpages, 0)::bigint +
        COALESCE(ix.index_pages, 0)::bigint
    ) * bs.block_size AS total_relation_size
FROM pg_stat_user_tables s
LEFT JOIN pg_class c ON c.oid = s.relid
LEFT JOIN pg_class tc ON tc.oid = c.reltoastrelid
-- 1.3.1: grouped once over pg_index (was: correlated LATERAL per row);
-- tables without indexes get NULL here, COALESCE in the select list
-- turns that into 0.
LEFT JOIN (
    SELECT i.indrelid, SUM(ic.relpages)::bigint AS index_pages
    FROM pg_index i
    JOIN pg_class ic ON ic.oid = i.indexrelid
    GROUP BY i.indrelid
) ix ON ix.indrelid = s.relid
CROSS JOIN (
    SELECT current_setting('block_size')::bigint AS block_size
) bs;


-- ====================================================================
-- 05. Index statistics
--     1.2.1: index_size kept as deprecated alias.
-- ====================================================================
-- @section: index_stats
SELECT
    s.schemaname,
    s.relname AS tablename,
    s.indexrelname,
    s.idx_scan,
    (COALESCE(c.relpages, 0)::bigint * bs.block_size) AS index_size_estimate,
    (COALESCE(c.relpages, 0)::bigint * bs.block_size) AS index_size,
    pg_get_indexdef(s.indexrelid) AS index_definition
FROM pg_stat_user_indexes s
LEFT JOIN pg_class c ON c.oid = s.indexrelid
CROSS JOIN (
    SELECT current_setting('block_size')::bigint AS block_size
) bs;


-- ====================================================================
-- 06. Constraints: PRIMARY KEY
-- ====================================================================
-- @section: constraints_pk
-- @merge_into: constraints
SELECT
    ns.nspname AS table_schema,
    cls.relname AS table_name,
    attr.attname AS column_name,
    con.conname AS constraint_name,
    'PRIMARY KEY' AS constraint_type,
    ord.ordinality AS key_position
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class cls ON con.conrelid = cls.oid
JOIN pg_catalog.pg_namespace ns ON cls.relnamespace = ns.oid
JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS ord(attnum, ordinality) ON TRUE
JOIN pg_catalog.pg_attribute attr
    ON attr.attrelid = con.conrelid AND attr.attnum = ord.attnum
WHERE con.contype = 'p'
  AND ns.nspname NOT IN ('pg_catalog', 'information_schema');


-- ====================================================================
-- 07. Constraints: FOREIGN KEY
--     Pairwise unnest(con.conkey, con.confkey) WITH ORDINALITY maps
--     source and target columns one-to-one (N rows, not N²).
--     Supported since PG 9.4 — works on 12–17.
-- ====================================================================
-- @section: constraints_fk
-- @merge_into: constraints
SELECT
    ns.nspname AS table_schema,
    cls.relname AS table_name,
    attr.attname AS column_name,
    fns.nspname AS foreign_table_schema,
    fcls.relname AS foreign_table_name,
    fattr.attname AS foreign_column_name,
    con.conname AS constraint_name,
    'FOREIGN KEY' AS constraint_type,
    ord.ordinality AS key_position
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class cls ON con.conrelid = cls.oid
JOIN pg_catalog.pg_namespace ns ON cls.relnamespace = ns.oid
JOIN pg_catalog.pg_class fcls ON con.confrelid = fcls.oid
JOIN pg_catalog.pg_namespace fns ON fcls.relnamespace = fns.oid
JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY
     AS ord(src_attnum, dst_attnum, ordinality) ON TRUE
JOIN pg_catalog.pg_attribute attr
    ON attr.attrelid = con.conrelid AND attr.attnum = ord.src_attnum
JOIN pg_catalog.pg_attribute fattr
    ON fattr.attrelid = con.confrelid AND fattr.attnum = ord.dst_attnum
WHERE con.contype = 'f'
  AND ns.nspname NOT IN ('pg_catalog', 'information_schema');


-- ====================================================================
-- 08. Constraints: UNIQUE
-- ====================================================================
-- @section: constraints_unique
-- @merge_into: constraints
SELECT
    ns.nspname AS table_schema,
    cls.relname AS table_name,
    attr.attname AS column_name,
    con.conname AS constraint_name,
    'UNIQUE' AS constraint_type,
    ord.ordinality AS key_position
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class cls ON con.conrelid = cls.oid
JOIN pg_catalog.pg_namespace ns ON cls.relnamespace = ns.oid
JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS ord(attnum, ordinality) ON TRUE
JOIN pg_catalog.pg_attribute attr
    ON attr.attrelid = con.conrelid AND attr.attnum = ord.attnum
WHERE con.contype = 'u'
  AND ns.nspname NOT IN ('pg_catalog', 'information_schema');


-- ====================================================================
-- 09. Long-running transactions and idle in transaction.
--     Thresholds are named parameters injected by the wrapper.
-- ====================================================================
-- @section: activity
SELECT
    pid,
    application_name,
    state,
    query_start,
    state_change,
    wait_event_type,
    wait_event,
    EXTRACT(EPOCH FROM (now() - query_start)) / 3600 AS duration_hours,
    EXTRACT(EPOCH FROM (now() - state_change)) / 60 AS state_duration_minutes
FROM pg_stat_activity
WHERE ((state = 'active' AND query_start IS NOT NULL
        AND EXTRACT(EPOCH FROM (now() - query_start)) / 3600 > %(long_tx_hours)s)
   OR (state = 'idle in transaction' AND state_change IS NOT NULL
        AND EXTRACT(EPOCH FROM (now() - state_change)) / 60 > %(idle_tx_minutes)s))
  AND pid <> pg_backend_pid();


-- ====================================================================
-- 10. Dead tuple ratio per table (top 50).
--     Explicitly dead-tuple ratio, not physical bloat.
-- ====================================================================
-- @section: dead_tuple_ratio
SELECT
    schemaname,
    relname AS tablename,
    n_live_tup,
    n_dead_tup,
    CASE WHEN n_live_tup + n_dead_tup > 0
         THEN (n_dead_tup::float / (n_live_tup + n_dead_tup)::float) * 100
         ELSE 0
    END AS dead_tuple_percent
FROM pg_stat_user_tables
WHERE n_live_tup > 0
  AND n_dead_tup > 0
ORDER BY dead_tuple_percent DESC
LIMIT 50;


-- ====================================================================
-- 11. Dead-tuple estimate in MB for top-20 tables.
--     1.2.1: bloat_percent/bloat_mb kept as deprecated aliases for
--            backward compatibility with older analyzers.
--     Note: the inner ORDER BY n_dead_tup DESC selects the top-20 by
--     ABSOLUTE dead tuples (a good proxy), not by estimated MB.
-- ====================================================================
-- @section: bloat_check
SELECT
    schemaname,
    tablename,
    ROUND(CAST(dead_tuple_percent AS numeric), 2) AS dead_tuple_percent,
    ROUND(CAST(dead_tuple_mb AS numeric), 2) AS dead_tuple_mb,
    ROUND(CAST(dead_tuple_percent AS numeric), 2) AS bloat_percent,
    ROUND(CAST(dead_tuple_mb AS numeric), 2) AS bloat_mb
FROM (
    SELECT
        schemaname,
        tablename,
        dead_tuple_percent,
        dead_tuple_fraction * total_bytes / 1024.0 / 1024.0 AS dead_tuple_mb
    FROM (
        SELECT
            s.schemaname,
            s.relname AS tablename,
            CASE WHEN s.n_live_tup + s.n_dead_tup > 0
                 THEN (s.n_dead_tup::float / (s.n_live_tup + s.n_dead_tup)::float) * 100
                 ELSE 0
            END AS dead_tuple_percent,
            CASE WHEN s.n_live_tup + s.n_dead_tup > 0
                 THEN (s.n_dead_tup::float / (s.n_live_tup + s.n_dead_tup)::float)
                 ELSE 0
            END AS dead_tuple_fraction,
            pg_total_relation_size(s.relid) AS total_bytes
        FROM pg_stat_user_tables s
        WHERE s.n_live_tup > 0
          AND s.n_dead_tup > 0
          AND (s.n_live_tup + s.n_dead_tup) > 1000
          AND (s.n_dead_tup::float / (s.n_live_tup + s.n_dead_tup)::float) > 0.10
        ORDER BY s.n_dead_tup DESC
        LIMIT 20
    ) ranked
) sized
ORDER BY dead_tuple_mb DESC;


-- ====================================================================
-- 12. Table column structure (regular + partitioned parents)
-- ====================================================================
-- @section: table_columns
SELECT
    n.nspname AS table_schema,
    c.relname AS table_name,
    a.attname AS column_name,
    pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
    a.attnotnull AS is_not_null,
    a.attnum AS ordinal_position,
    c.relkind,
    c.relispartition
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON a.attrelid = c.oid
JOIN pg_catalog.pg_namespace n ON c.relnamespace = n.oid
WHERE a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
ORDER BY n.nspname, c.relname, a.attnum;


-- ====================================================================
-- 13. Per-table autovacuum settings (regular + partitioned parents)
-- ====================================================================
-- @section: autovacuum_settings
SELECT
    n.nspname AS schemaname,
    c.relname,
    c.relkind,
    c.relispartition,
    c.reloptions AS table_options,
    current_setting('autovacuum_vacuum_scale_factor') AS global_vacuum_scale_factor,
    current_setting('autovacuum_analyze_scale_factor') AS global_analyze_scale_factor,
    current_setting('autovacuum') AS autovacuum_enabled_global
FROM pg_class c
JOIN pg_namespace n ON c.relnamespace = n.oid
WHERE c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');


-- ====================================================================
-- 14. Key server settings
--     idle_session_timeout exists only on PG 14+; filtered by name,
--     so older versions simply return fewer rows.
-- ====================================================================
-- @section: server_settings
SELECT
    name, setting, unit, short_desc
FROM pg_settings
WHERE name IN (
    'work_mem',
    'log_min_duration_statement',
    'idle_session_timeout',
    'idle_in_transaction_session_timeout',
    'shared_buffers',
    'effective_cache_size',
    'max_connections',
    'random_page_cost',
    'effective_io_concurrency',
    'autovacuum_max_workers',
    'autovacuum_naptime'
);


-- ====================================================================
-- 15. Idle connections summary
-- ====================================================================
-- @section: idle_connections
SELECT
    state,
    COUNT(*) AS count,
    MAX(EXTRACT(EPOCH FROM (now() - state_change)) / 60) AS max_idle_minutes
FROM pg_stat_activity
WHERE pid <> pg_backend_pid()
  AND state IN ('idle', 'idle in transaction')
GROUP BY state;


-- ====================================================================
-- 16. Sequence exhaustion risk.
--     1.2.1: last_value IS NULL (sequence never called, or caller
--            lacks privilege) is intentionally excluded by last_value > 0.
-- ====================================================================
-- @section: sequences
SELECT
    s.schemaname,
    s.sequencename,
    s.last_value,
    s.max_value,
    CASE WHEN s.max_value > 0
         THEN ROUND((s.last_value::numeric / s.max_value::numeric) * 100, 2)
         ELSE 0
    END AS usage_percent,
    s.data_type
FROM pg_sequences s
WHERE s.schemaname NOT IN ('pg_catalog', 'information_schema')
  AND s.last_value > 0
  AND has_sequence_privilege(
        format('%I.%I', s.schemaname, s.sequencename), 'SELECT'
      );


-- ====================================================================
-- 17. Loaded shared libraries (pg_stat_statements check)
-- ====================================================================
-- @section: shared_preload_libraries
-- @single_row
SELECT current_setting('shared_preload_libraries') AS shared_preload_libraries;


-- ====================================================================
-- 18. CHECK constraints (columns + expression).
--     One row per (constraint, column); check_definition repeats on
--     every row of the same constraint (dedupe on constraint_name).
--     Under --anonymize the whole definition is hashed: it embeds
--     real column and constant names. Constraints without a column
--     list (e.g. CHECK (false)) and domain checks (conrelid = 0) are
--     skipped by the join.
-- ====================================================================
-- @section: check_constraints
SELECT
    ns.nspname AS table_schema,
    cls.relname AS table_name,
    attr.attname AS column_name,
    con.conname AS constraint_name,
    'CHECK' AS constraint_type,
    ord.ordinality AS key_position,
    pg_get_constraintdef(con.oid) AS check_definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class cls ON con.conrelid = cls.oid
JOIN pg_catalog.pg_namespace ns ON cls.relnamespace = ns.oid
JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS ord(attnum, ordinality) ON TRUE
JOIN pg_catalog.pg_attribute attr
    ON attr.attrelid = con.conrelid AND attr.attnum = ord.attnum
WHERE con.contype = 'c'
  AND ns.nspname NOT IN ('pg_catalog', 'information_schema');
"""


# ---------------------------------------------------------------------------
# Type normalization
# ---------------------------------------------------------------------------
def _norm(obj):
    if isinstance(obj, Decimal):
        return float(obj)
    if isinstance(obj, dict):
        return {k: _norm(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_norm(i) for i in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj


# ---------------------------------------------------------------------------
# SQL parser — extracts sections by @section / @single_row / @merge_into
# ---------------------------------------------------------------------------
def parse_sql(sql: str) -> tuple[list[dict], str]:
    sha = hashlib.sha256(sql.encode("utf-8")).hexdigest()

    sections: list[dict] = []
    cur: dict | None = None

    for line in sql.split("\n"):
        m = re.match(r"^\s*--\s*@section:\s*(\w+)", line)
        if m:
            if cur:
                sections.append(cur)
            cur = {"key": m.group(1), "single_row": False, "merge_into": None, "sql": ""}
            continue

        if cur is None:
            continue

        if re.match(r"^\s*--\s*@single_row", line):
            cur["single_row"] = True
        elif (mm := re.match(r"^\s*--\s*@merge_into:\s*(\w+)", line)):
            cur["merge_into"] = mm.group(1)
        elif not line.strip().startswith("--"):
            cur["sql"] += line + "\n"

    if cur:
        sections.append(cur)

    return sections, sha


# ---------------------------------------------------------------------------
# Anonymization
# ---------------------------------------------------------------------------
_ANON_KEYS = {
    "schemaname", "relname", "tablename", "indexrelname",
    "column_name", "table_name", "table_schema",
    "foreign_table_schema", "foreign_table_name", "foreign_column_name",
    "constraint_name", "sequencename", "application_name",
    "database", "host", "error", "check_definition",
    # NB: "sqlstate" is intentionally NOT hashed — a 5-char standard
    # code contains no object names and is kept for diagnosis.
}

_ANON_PRESERVE_SCHEMAS = {"public", "pg_catalog", "information_schema", "pg_toast"}
_ANON_SCHEMA_KEYS = {"schemaname", "table_schema", "foreign_table_schema"}


def _make_hasher(salt: bytes):
    cache: dict[str, str] = {}

    def h(value):
        if value is None:
            return value
        s = str(value)
        if s in cache:
            return cache[s]
        digest = hashlib.sha256(salt + s.encode("utf-8")).hexdigest()[:12]
        cache[s] = digest
        return digest

    return h


def _anonymize_rows(rows: list[dict], hasher, schema_hasher) -> list[dict]:
    out = []
    for row in rows:
        new = {}
        for k, v in row.items():
            if k in _ANON_SCHEMA_KEYS and isinstance(v, str):
                if v in _ANON_PRESERVE_SCHEMAS:
                    new[k] = v
                else:
                    new[k] = schema_hasher(v)
            elif k in _ANON_KEYS and isinstance(v, str):
                new[k] = hasher(v)
            else:
                new[k] = v
        out.append(new)
    return out


def _anonymize_data(data: dict, salt: bytes) -> dict:
    """Return a new dict with sensitive names replaced by stable hashes.

    1.2.1: host/database in the JSON header and error strings in
    errors[] are hashed too; 1.3.0: CHECK definitions as well. The
    standard 5-char SQLSTATE next to each error is kept verbatim.
    Schema names in _ANON_PRESERVE_SCHEMAS stay verbatim so the
    analyzer can still recognise standard schemas.
    """
    hasher = _make_hasher(salt)
    schema_hasher = _make_hasher(salt + b"|schema")

    result = {}
    for k, v in data.items():
        if k in ("host", "database") and isinstance(v, str):
            result[k] = hasher(v)
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            result[k] = _anonymize_rows(v, hasher, schema_hasher)
        elif isinstance(v, dict):
            result[k] = _anonymize_rows([v], hasher, schema_hasher)[0]
        else:
            result[k] = v
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int) -> int:
    """1.2.1: tolerate non-numeric env values instead of raising."""
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"Warning: ignoring non-numeric {name}={raw!r}", file=sys.stderr)
        return default


def parse_args() -> argparse.Namespace:
    env_host = os.environ.get("PGHOST", "localhost")
    env_port = _env_int("PGPORT", 5432)
    env_user = os.environ.get("PGUSER", "postgres")
    env_dbname = os.environ.get("PGDATABASE", "postgres")

    p = argparse.ArgumentParser(
        description=f"pg_collector v{VERSION} — PostgreSQL metadata collector for audit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "All queries are embedded in this file and read ONLY system catalogs.\n"
            "No user data is accessed or modified.\n\n"
            "Defaults are taken from PGHOST/PGPORT/PGUSER/PGDATABASE when set,\n"
            "otherwise localhost:5432/postgres/postgres.\n\n"
            "Password sources (in priority order):\n"
            "  1) --password-file\n"
            "  2) PGPASSWORD environment variable\n"
            "  3) ~/.pgpass (standard libpq behaviour)\n\n"
            "Anonymization (--anonymize) hashes table/column/index/constraint\n"
            "names, the database name, the host, error strings and CHECK\n"
            "expressions with a per-run random salt. The salt is NOT written\n"
            "to the JSON output, so it cannot be reused to reverse the hashes.\n"
            "Standard 5-char SQLSTATE codes stay verbatim for diagnosis. The\n"
            "schemas public/pg_catalog/information_schema/pg_toast are kept\n"
            "verbatim so analysis rules still recognise standard schemas.\n\n"
            "Example:\n"
            "  python3 pg_collector.py --host 192.168.1.1 --dbname mydb\n"
            "  PGPASSWORD=secret python3 pg_collector.py --dbname mydb\n"
            "  python3 pg_collector.py --dbname mydb --anonymize"
        ),
    )
    p.add_argument("--host", default=env_host)
    p.add_argument("--port", type=int, default=env_port)
    p.add_argument("--dbname", default=env_dbname)
    p.add_argument("--user", default=env_user)
    p.add_argument("--password-file",
                   help="Read password from file. If omitted, PGPASSWORD / ~/.pgpass are used.")
    p.add_argument("--sslmode", default="prefer",
                   choices=["disable", "allow", "prefer", "require", "verify-ca", "verify-full"])
    p.add_argument("--output", default="audit_data.json")
    p.add_argument("--timeout", type=int, default=15000,
                   help="statement_timeout in ms (default: 15000)")
    p.add_argument("--lock-timeout", type=int, default=500,
                   help="lock_timeout in ms (default: 500)")
    p.add_argument("--long-tx-hours", type=float, default=1.0,
                   help="Threshold for long-running transactions in hours (default: 1.0)")
    p.add_argument("--idle-tx-minutes", type=float, default=10.0,
                   help="Threshold for idle-in-transaction in minutes (default: 10.0)")
    p.add_argument("--anonymize", action="store_true",
                   help="Hash object names (table/column/index/constraint) with a random in-memory salt.")
    return p.parse_args()


# ---------------------------------------------------------------------------
# Generate timestamped filename
# ---------------------------------------------------------------------------
def get_timestamped_filename(base_output: str) -> str:
    dirname = os.path.dirname(base_output) or "."
    basename = os.path.basename(base_output)
    name, ext = os.path.splitext(basename)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(dirname, f"{name}_{timestamp}{ext}")


# ---------------------------------------------------------------------------
# Connection helpers (psycopg2 / psycopg v3 compatible)
# ---------------------------------------------------------------------------
def _connect(args, password):
    kw = dict(
        host=args.host, port=args.port, dbname=args.dbname,
        user=args.user, password=password, sslmode=args.sslmode,
        connect_timeout=5,
    )
    if _DRIVER == "psycopg2":
        return psycopg2.connect(**kw)
    return psycopg.connect(**kw)  # type: ignore[name-defined]


def _cursor(conn):
    if _DRIVER == "psycopg2":
        return conn.cursor(cursor_factory=RealDictCursor)
    return conn.cursor(row_factory=dict_row)  # type: ignore[name-defined]


def _execute_with_params(cur, sql: str, params):
    cur.execute(sql, params or None)


# 1.2.1: psycopg3 refuses bind parameters in utility commands (SET ... = %s).
# set_config() is a regular function, so binding works on both drivers.
def _set_config(cur, name: str, value) -> None:
    cur.execute("SELECT set_config(%s, %s, false)", (name, str(value)))


# 1.3.0: standard 5-char SQLSTATE, if the driver exposes one.
# psycopg2 calls it pgcode, psycopg v3 — sqlstate.
def _sqlstate(e) -> str | None:
    for attr in ("pgcode", "sqlstate"):
        code = getattr(e, attr, None)
        if code:
            return str(code)
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    args = parse_args()

    sections, sql_sha = parse_sql(_PROBE_SQL)

    password = None
    if args.password_file:
        with open(args.password_file) as f:
            password = f.read().strip()

    try:
        conn = _connect(args, password)
    except Exception as e:  # noqa: BLE001
        print(f"Connection failed: {e}", file=sys.stderr)
        sys.exit(1)

    cur = None
    try:
        if _DRIVER == "psycopg2":
            conn.set_session(readonly=True, autocommit=True)
        else:  # psycopg v3
            conn.read_only = True
            conn.autocommit = True

        cur = _cursor(conn)

        # 1.2.1: use set_config() instead of SET ... = %s (psycopg3 compat).
        _set_config(cur, "search_path", "pg_catalog, public")
        _set_config(cur, "statement_timeout", args.timeout)
        _set_config(cur, "lock_timeout", args.lock_timeout)

        _execute_with_params(cur, "SHOW server_version_num;", None)
        row = cur.fetchone()
        vnum = int(row["server_version_num"])
        pg_version = f"{vnum // 10000}.{(vnum % 10000) // 100}"

        data: dict = {
            "session_id": str(uuid.uuid4()),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "collector_version": f"pg_collector-{VERSION}",
            "driver": _DRIVER,
            "database": args.dbname,
            "host": args.host,
            "pg_version": pg_version,
            "anonymized": bool(args.anonymize),
            "thresholds": {
                "long_running_tx_hours": args.long_tx_hours,
                "idle_in_transaction_minutes": args.idle_tx_minutes,
            },
            "collector_sha256": sql_sha,
        }

        section_params = {
            "activity": {
                "long_tx_hours": args.long_tx_hours,
                "idle_tx_minutes": args.idle_tx_minutes,
            },
        }

        for sec in sections:
            sql = sec["sql"].strip()
            if not sql:
                continue

            params = section_params.get(sec["key"])
            try:
                _execute_with_params(cur, sql, params)
                rows = [dict(r) for r in cur.fetchall()]
                rows = _norm(rows)

                if sec["merge_into"]:
                    data.setdefault(sec["merge_into"], []).extend(rows)
                elif sec["single_row"]:
                    data[sec["key"]] = rows[0] if rows else {}
                else:
                    data[sec["key"]] = rows

            except Exception as e:  # noqa: BLE001
                state = _sqlstate(e)
                prefix = f"[{state}] " if state else ""
                print(f"Warning: {sec['key']}: {prefix}{e}", file=sys.stderr)
                data.setdefault("errors", []).append(
                    {"key": sec["key"], "error": str(e), "sqlstate": state}
                )
    finally:
        if cur is not None:
            try:
                cur.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass

    # 1.2.1: salt never written to JSON and never printed.
    if args.anonymize:
        salt = os.urandom(16)
        print("Anonymization enabled: hashing object names and metadata.", file=sys.stderr)
        data = _anonymize_data(data, salt)

    output_file = get_timestamped_filename(args.output)
    os.makedirs(os.path.dirname(os.path.abspath(output_file)) or ".", exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    try:
        os.chmod(output_file, stat.S_IRUSR | stat.S_IWUSR)  # 0600
    except OSError:
        pass

    print(f"Done: {output_file}  ({len(sections)} sections)")


if __name__ == "__main__":
    main()