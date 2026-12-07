#!/bin/sh
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# Least-privilege ClickHouse roles for TUM-OpenSIEM, run once by the image's /docker-entrypoint-initdb.d on a fresh
# data volume (re-run by hand for an existing one; every statement is idempotent).
#   tum_ingestor   INSERT/SELECT on the SIEM database only (for the ingestion path).
#   tum_hunter_ro  read-only hunting: readonly=1, 15 s per query, 5M rows read, 2 GiB, 2 concurrent queries, and a
#                  per-minute quota, so a runaway or hostile hunt cannot starve ingestion or replication.
# A user is created only when its password variable is set. Re-running it is safe and brings an existing volume up
# to date: passwords and profiles follow the current variables. CLICKHOUSE_HOST (default localhost) lets a one-shot
# container run it against the server, so it is applied on every start, not only on a fresh volume.
set -eu

DB="${CLICKHOUSE_DB:-tum_siem}"
q() { clickhouse client --host "${CLICKHOUSE_HOST:-localhost}" --user "${CLICKHOUSE_USER:-default}" --password "${CLICKHOUSE_PASSWORD:-}" --multiquery --query "$1"; }
# A password goes into a single-quoted SQL literal: refuse the two characters that could end or escape it.
lit() {
  case "$1" in
    *\'*|*\\*) echo "10-tum-roles.sh: passwords must not contain a single quote or a backslash" >&2; exit 1 ;;
  esac
  printf "'%s'" "$1"
}

# max_threads and os_thread_priority keep a hunt off the cores and disk the SIEM ingests with on a shared host: at most
# two threads per query, at the lowest OS scheduling priority (nice 19), so sealed ingest keeps its latency (EI-VS Rule 5).
# use_skip_indexes_if_final lets FINAL hunts use the payload n-gram index (duplicates are identical ledger replays,
# so skipping a granule never hides a newer row). It must be here: readonly=1 rejects a per-query SETTINGS change.
HUNTER_SETTINGS="readonly = 1,
     max_threads = 2,
     os_thread_priority = 19,
     max_execution_time = 15,
     max_rows_to_read = 5000000,
     max_memory_usage = 2147483648,
     max_concurrent_queries_for_user = 2,
     do_not_merge_across_partitions_select_final = 1,
     use_skip_indexes_if_final = 1"
q "CREATE SETTINGS PROFILE IF NOT EXISTS tum_hunter_ro_profile SETTINGS ${HUNTER_SETTINGS};"
q "ALTER SETTINGS PROFILE tum_hunter_ro_profile SETTINGS ${HUNTER_SETTINGS};"   # an existing volume gets the current list
q "CREATE QUOTA IF NOT EXISTS tum_hunter_ro_quota FOR INTERVAL 1 minute MAX queries = 120, read_rows = 100000000;"

if [ -n "${CLICKHOUSE_HUNTER_PASSWORD:-}" ]; then
  q "CREATE USER IF NOT EXISTS tum_hunter_ro IDENTIFIED WITH sha256_password BY $(lit "$CLICKHOUSE_HUNTER_PASSWORD") SETTINGS PROFILE 'tum_hunter_ro_profile';"
  q "ALTER USER tum_hunter_ro IDENTIFIED WITH sha256_password BY $(lit "$CLICKHOUSE_HUNTER_PASSWORD") SETTINGS PROFILE 'tum_hunter_ro_profile';"   # a changed password applies
  q "GRANT SELECT ON ${DB}.* TO tum_hunter_ro;"
  q "ALTER QUOTA tum_hunter_ro_quota TO tum_hunter_ro;"
fi

if [ -n "${CLICKHOUSE_INGESTOR_PASSWORD:-}" ]; then
  q "CREATE USER IF NOT EXISTS tum_ingestor IDENTIFIED WITH sha256_password BY $(lit "$CLICKHOUSE_INGESTOR_PASSWORD");"
  q "ALTER USER tum_ingestor IDENTIFIED WITH sha256_password BY $(lit "$CLICKHOUSE_INGESTOR_PASSWORD");"
  q "GRANT INSERT, SELECT ON ${DB}.* TO tum_ingestor;"
fi
