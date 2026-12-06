#!/usr/bin/env bash
# ==============================================================================
# TUM-OpenSIEM Appliance Startup Script (Linux / macOS)
# Architecture: All-in-One SIEM + ClickHouse Columnar Sink
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$REPO_ROOT"

echo "=========================================================="
echo " TUM-OpenSIEM Enterprise Appliance Launcher"
echo "=========================================================="

if command -v docker >/dev/null 2>&1; then
    if [[ -z "${CLICKHOUSE_PASSWORD:-}" ]] && [[ ! -f "$REPO_ROOT/.env" ]]; then
        echo "[ERROR] CLICKHOUSE_PASSWORD is not set and $REPO_ROOT/.env does not exist." >&2
        exit 1
    fi

    echo "[INFO] Docker detected. Starting services from $REPO_ROOT/docker-compose.yml..."
    docker compose up -d

    echo "=========================================================="
    echo " [SUCCESS] TUM-OpenSIEM Appliance Stack is Running!"
    echo "=========================================================="
    echo " - Web HUD / REST API   : http://localhost:5200"
    echo " - Syslog Ingestion     : udp://localhost:514 / tcp://localhost:514 (container :5514)"
    echo " - ClickHouse HTTP Query: http://localhost:8123"
    echo " - ClickHouse Native    : tcp://localhost:9000"
else
    echo "[ERROR] Docker engine is not detected on this host PATH." >&2
    echo "Offline archive (if built): $SCRIPT_DIR/tum-opensiem-appliance-offline.tar.gz"
    exit 1
fi
