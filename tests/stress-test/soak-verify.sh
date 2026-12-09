#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# Fail-closed ID, content-hash, WORM SHA-256 chain, and sequence-number verification for the root docker-compose stack.
# Usage: CLICKHOUSE_PASSWORD=... [EXPECTED_SENT=...] [REQUIRE_SEQ=1] soak-verify.sh [workdir]
set -euo pipefail
: "${CLICKHOUSE_PASSWORD:?set CLICKHOUSE_PASSWORD}"
W="${1:-$(mktemp -d)}"; mkdir -p "$W"
export LC_ALL=C

# 1. Extract LogId|TamperProofHash pairs from the sealed WORM ledger and verify PreviousEntryHash chain continuity per file.
docker exec tum-siem-appliance sh -c '
  chain_breaks=0
  for f in /app/tum_logs/tumlog_*.jsonl; do
    [ -f "$f" ] || continue
    awk '\''
      BEGIN { prev=""; line_no=0 }
      {
        line_no++
        id=""; hash=""; prev_h=""
        if (match($0, /"LogId":"[^"]*"/)) {
          id = substr($0, RSTART+9, RLENGTH-10)
        }
        if (match($0, /"TamperProofHash":"[^"]*"/)) {
          hash = substr($0, RSTART+19, RLENGTH-20)
        }
        if (match($0, /"PreviousEntryHash":"[^"]*"/)) {
          prev_h = substr($0, RSTART+21, RLENGTH-22)
        }
        if (id == "" || hash == "") {
          printf "CHAIN_ERR file=%s line=%d reason=missing_id_or_hash\n", FILENAME, line_no > "/dev/stderr"
          breaks++
        }
        if (line_no > 1 && prev != "" && prev_h != "" && prev_h != prev) {
          printf "CHAIN_ERR file=%s line=%d expected_prev=%s actual_prev=%s\n", FILENAME, line_no, prev, prev_h > "/dev/stderr"
          breaks++
        }
        if (hash != "") prev = hash
      }
      END { exit (breaks > 0 ? 1 : 0) }
    '\'' "$f" || chain_breaks=$((chain_breaks+1))
  done
  echo "worm_chain_file_errors=$chain_breaks" >&2
  [ "$chain_breaks" -eq 0 ]
' 2> "$W/chain_check.err" || { cat "$W/chain_check.err" >&2; exit 1; }

docker exec tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl' \
  | awk '{
      id=""; hash=""; seq=""
      if (match($0, /"LogId":"[^"]*"/)) id = substr($0, RSTART+9, RLENGTH-10)
      if (match($0, /"TamperProofHash":"[^"]*"/)) hash = substr($0, RSTART+19, RLENGTH-20)
      if (id != "") printf "%s|%s\n", id, hash
    }' | sort > "$W/ledger_pairs.txt"

cut -d'|' -f1 "$W/ledger_pairs.txt" > "$W/ledger_ids.txt"

# 2. Extract log_id|tamper_proof_hash from ClickHouse ReplacingMergeTree FINAL without passing password on CLI args.
docker exec -e CLICKHOUSE_PWD="$CLICKHOUSE_PASSWORD" -e CLICKHOUSE_USR="${CLICKHOUSE_USER:-tum_admin}" tum-clickhouse-sink sh -c '
  dir=$(mktemp -d /tmp/ch_verify_XXXXXX)
  trap "rm -rf \"$dir\"" EXIT
  chmod 700 "$dir"
  cfg="$dir/client.xml"
  printf "<clickhouse><user>%s</user><password>%s</password></clickhouse>\n" "$CLICKHOUSE_USR" "$CLICKHOUSE_PWD" > "$cfg"
  chmod 600 "$cfg"
  clickhouse-client --config-file "$cfg" -q "SELECT concat(log_id, '\''|'\'', tamper_proof_hash) FROM tum_siem.tum_security_logs FINAL"
' | sort > "$W/clickhouse_pairs.txt"

cut -d'|' -f1 "$W/clickhouse_pairs.txt" > "$W/clickhouse_ids.txt"

ledger_entries=$(wc -l < "$W/ledger_ids.txt" | tr -d ' ')
ledger_distinct=$(sort -u "$W/ledger_ids.txt" | wc -l | tr -d ' ')
clickhouse_rows=$(wc -l < "$W/clickhouse_ids.txt" | tr -d ' ')
clickhouse_distinct=$(sort -u "$W/clickhouse_ids.txt" | wc -l | tr -d ' ')
in_ledger_not_clickhouse=$(comm -23 <(sort -u "$W/ledger_ids.txt") <(sort -u "$W/clickhouse_ids.txt") | wc -l | tr -d ' ')
in_clickhouse_not_ledger=$(comm -13 <(sort -u "$W/ledger_ids.txt") <(sort -u "$W/clickhouse_ids.txt") | wc -l | tr -d ' ')
hash_mismatches=$(comm -3 <(sort -u "$W/ledger_pairs.txt") <(sort -u "$W/clickhouse_pairs.txt") | wc -l | tr -d ' ')

echo "ledger_entries=$ledger_entries ledger_distinct=$ledger_distinct"
echo "clickhouse_rows=$clickhouse_rows clickhouse_distinct=$clickhouse_distinct"
echo "in_ledger_not_clickhouse=$in_ledger_not_clickhouse"
echo "in_clickhouse_not_ledger=$in_clickhouse_not_ledger"
echo "hash_mismatches=$hash_mismatches"

# 3. Optional / auto-detected per-datagram sequence number gap & duplicate check (at most 1 seq per ledger entry).
docker exec tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl' \
  | awk '{
      if (match($0, /seq=[0-9]+/)) {
        s = substr($0, RSTART+4, RLENGTH-4)
        print s
      }
    }' | sort -n > "$W/seq_numbers.txt"
seq_count=$(wc -l < "$W/seq_numbers.txt" | tr -d ' ')
seq_gaps=0
seq_dupes=0
if [ "$seq_count" -gt 0 ] || [ "${REQUIRE_SEQ:-0}" = "1" ]; then
  if [ "$seq_count" -eq 0 ]; then
    echo "ERROR: REQUIRE_SEQ=1 set but no seq=<N> entries found in ledger." >&2
    exit 1
  fi
  read -r seq_dupes seq_gaps < <(awk '
    NR == 1 { prev = $1; next }
    {
      if ($1 == prev) dupes++
      else if ($1 > prev + 1) gaps += ($1 - prev - 1)
      prev = $1
    }
    END { printf "%d %d\n", dupes+0, gaps+0 }
  ' "$W/seq_numbers.txt")
  echo "seq_count=$seq_count seq_dupes=$seq_dupes seq_gaps=$seq_gaps"
fi

# 4. Fail closed on any anomaly, empty store, mismatch, or under-count.
fail=0
if [ "$ledger_entries" -eq 0 ] || [ "$clickhouse_rows" -eq 0 ]; then
  echo "FAIL: Empty ledger or ClickHouse store (ledger=$ledger_entries, clickhouse=$clickhouse_rows)." >&2
  fail=1
fi
if [ "$ledger_entries" -ne "$ledger_distinct" ] || [ "$clickhouse_rows" -ne "$clickhouse_distinct" ]; then
  echo "FAIL: Duplicate IDs detected." >&2
  fail=1
fi
if [ "$in_ledger_not_clickhouse" -ne 0 ] || [ "$in_clickhouse_not_ledger" -ne 0 ]; then
  echo "FAIL: ID mismatch between ledger and ClickHouse." >&2
  fail=1
fi
if [ "$hash_mismatches" -ne 0 ]; then
  echo "FAIL: Content/TamperProofHash mismatch between ledger and ClickHouse ($hash_mismatches)." >&2
  fail=1
fi
if [ -n "${EXPECTED_SENT:-}" ]; then
  if [ "$ledger_distinct" -lt "$EXPECTED_SENT" ] || [ "$clickhouse_distinct" -lt "$EXPECTED_SENT" ]; then
    echo "FAIL: Stored count below EXPECTED_SENT ($EXPECTED_SENT)." >&2
    fail=1
  fi
fi
if [ "$seq_dupes" -ne 0 ] || [ "$seq_gaps" -ne 0 ]; then
  echo "FAIL: Sequence number anomalies (seq_dupes=$seq_dupes, seq_gaps=$seq_gaps)." >&2
  fail=1
fi

exit "$fail"
