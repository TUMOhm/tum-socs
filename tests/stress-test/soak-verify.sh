#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# ID-level replication check for the root docker-compose stack: compares every sealed ledger log_id with the
# log_ids stored in ClickHouse. Run after the load has drained.
# Usage: CLICKHOUSE_PASSWORD=... soak-verify.sh [workdir]
# pipefail: a failed docker exec must stop the comparison, not yield empty lists that "match".
set -euo pipefail
: "${CLICKHOUSE_PASSWORD:?set CLICKHOUSE_PASSWORD}"
W="${1:-$(mktemp -d)}"; mkdir -p "$W"
docker exec tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl' \
  | { grep -o '"LogId":"[^"]*"' || [[ $? -eq 1 ]]; } | cut -d'"' -f4 | sort > "$W/ledger_ids.txt"
docker exec tum-clickhouse-sink clickhouse-client --user "${CLICKHOUSE_USER:-tum_admin}" --password "$CLICKHOUSE_PASSWORD" \
  -q "SELECT log_id FROM tum_siem.tum_security_logs" | sort > "$W/clickhouse_ids.txt"
echo "ledger_entries=$(wc -l < "$W/ledger_ids.txt") ledger_distinct=$(sort -u "$W/ledger_ids.txt" | wc -l)"
echo "clickhouse_rows=$(wc -l < "$W/clickhouse_ids.txt") clickhouse_distinct=$(sort -u "$W/clickhouse_ids.txt" | wc -l)"
echo "in_ledger_not_clickhouse=$(comm -23 <(sort -u "$W/ledger_ids.txt") <(sort -u "$W/clickhouse_ids.txt") | wc -l)"
echo "in_clickhouse_not_ledger=$(comm -13 <(sort -u "$W/ledger_ids.txt") <(sort -u "$W/clickhouse_ids.txt") | wc -l)"
