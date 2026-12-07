#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Runs one purple exercise in the ephemeral lab and always tears it down.
# Exit code 0 only when: the compose file passes the isolation check, every synthetic event is ingested and
# queryable, the lab ledger holds them, and no lab container, volume or network is left afterwards.
set -euo pipefail
cd "$(dirname "$0")"

python3 check-isolation.py docker-compose.yml

# Pin the file and project so the run uses exactly the checked file: no override file, COMPOSE_FILE or .env can add to it.
unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES
dc() { docker compose --project-name tum-purple-lab --file docker-compose.yml --env-file /dev/null "$@"; }

# Lab-only secrets, generated per run and never written to disk.
rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
export LAB_CLICKHOUSE_PASSWORD="$(rand 32)"
export LAB_LEDGER_HMAC_KEY="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
export LAB_AUTH_SECRET="$(rand 64)"
export LAB_RECEIPT_HMAC_KEY="$(rand 64)"
export LAB_ADMIN_PASSWORD="Lab-$(rand 24)-9a"
export PURPLE_EXERCISE_ID="purple-$(date -u +%Y%m%dT%H%M%SZ)-$(rand 6 | tr 'A-Z' 'a-z')"

teardown() {
  rc=$?
  dc down --volumes --remove-orphans >/dev/null 2>&1 || true
  left="$(docker ps -aq --filter label=com.docker.compose.project=tum-purple-lab)$(docker volume ls -q --filter label=com.docker.compose.project=tum-purple-lab)$(docker network ls -q --filter label=com.docker.compose.project=tum-purple-lab)"
  if [[ -n "$left" ]]; then
    echo "TEARDOWN FAILED: lab resources remain" >&2
    exit 1
  fi
  echo "Teardown complete: no lab containers, volumes or networks remain."
  exit "$rc"   # keep the exercise result
}
trap teardown EXIT

echo "Exercise $PURPLE_EXERCISE_ID"
dc up --build --detach --wait clickhouse siem nginx ot-honeypot
dc run --rm exercise node exercise.mjs attack
# What the targets logged is replayed through the SIEM's decoders, as a passive collector would forward it.
dc logs --no-log-prefix nginx ot-honeypot | dc run --rm -T exercise node exercise.mjs replay

# The synthetic events must be in the lab's own (tmpfs) ledger.
count="$(dc exec -T siem sh -c 'cat /app/tum_logs/*.jsonl' | grep -c -- "\[SYNTHETIC\] exercise=$PURPLE_EXERCISE_ID" || true)"
if [[ "${count:-0}" -lt 1 ]]; then
  echo "Lab ledger holds no records for $PURPLE_EXERCISE_ID" >&2
  exit 1
fi
echo "Lab ledger records for this exercise: $count"
