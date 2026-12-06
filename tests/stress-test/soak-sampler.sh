#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# Samples the root docker-compose stack once a minute while a soak load runs.
# Usage: CLICKHOUSE_PASSWORD=... soak-sampler.sh <duration-seconds> <csv-out>
# query_ms is end-to-end through `docker exec` (includes its ~0.5 s start-up), not ClickHouse server time.
# probe_ok=0 marks a failed probe; its query_ms is left empty so outages do not pose as latency samples.
set -u
DURATION="$1"; OUT="$2"
: "${CLICKHOUSE_PASSWORD:?set CLICKHOUSE_PASSWORD}"
CH_USER="${CLICKHOUSE_USER:-tum_admin}"
ch() { docker exec tum-clickhouse-sink clickhouse-client --user "$CH_USER" --password "$CLICKHOUSE_PASSWORD" -q "$1" 2>/dev/null; }

echo "utc,elapsed_s,ch_rows,ch_bytes_on_disk,ch_active_parts,worm_bytes,appliance_health,appliance_mem,appliance_cpu,ch_mem,ch_cpu,query_ms,probe_ok" > "$OUT" || { echo "cannot write $OUT" >&2; exit 1; }
start=$(date +%s)
while :; do
  # One clock reading for both coordinates: slow probes below must not skew utc against elapsed_s.
  now=$(date +%s); el=$((now - start)); utc=$(date -u -d "@$now" +%FT%TZ)
  rows=$(ch "SELECT count() FROM tum_siem.tum_security_logs")
  disk=$(ch "SELECT sum(bytes_on_disk) FROM system.parts WHERE database='tum_siem' AND active")
  parts=$(ch "SELECT count() FROM system.parts WHERE database='tum_siem' AND active")
  worm=$(docker exec tum-siem-appliance sh -c 'du -sb /app/tum_logs 2>/dev/null | cut -f1')
  health=$(docker inspect tum-siem-appliance --format '{{.State.Health.Status}}')
  stats=$(docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' tum-siem-appliance tum-clickhouse-sink)
  amem=$(echo "$stats" | awk '/tum-siem-appliance/{print $2}'); acpu=$(echo "$stats" | awk '/tum-siem-appliance/{print $NF}')
  cmem=$(echo "$stats" | awk '/tum-clickhouse-sink/{print $2}'); ccpu=$(echo "$stats" | awk '/tum-clickhouse-sink/{print $NF}')
  q0=$(date +%s%3N)
  if ch "SELECT count() FROM tum_siem.tum_security_logs WHERE client_ip = '203.0.113.77'" >/dev/null; then
    q1=$(date +%s%3N); qms=$((q1 - q0)); ok=1
  else
    qms=""; ok=0
  fi
  echo "$utc,$el,$rows,$disk,$parts,$worm,$health,$amem,$acpu,$cmem,$ccpu,$qms,$ok" >> "$OUT" \
    || { echo "cannot append to $OUT" >&2; exit 1; }
  [[ "$el" -ge "$((10#$DURATION))" ]] && break
  sleep 60
done
echo "sampler done"
