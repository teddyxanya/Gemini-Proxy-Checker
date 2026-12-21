#!/usr/bin/env bash
set -euo pipefail

WORKDIR="/opt/gemini-proxy-checker"
cd "${WORKDIR}"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

log "=========================================================="
log "Starting EU Node Latency Checker & e0f.cx Sync Run"
log "=========================================================="

if [ -f ".env" ]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
else
    log "ERROR: .env file not found in ${WORKDIR}!"
    exit 1
fi

# 1. Sync e0f.cx unified subscription (AmneziaWG + extra protocols + SPB Relay)
if [ -f "${WORKDIR}/sync_subscription.py" ]; then
    log "Syncing e0f.cx unified subscription..."
    PYTHONUNBUFFERED=1 "${WORKDIR}/venv/bin/python3" -u "${WORKDIR}/sync_subscription.py" || log "Warning: subscription sync failed, continuing..."
    log "Subscription sync completed."
fi

# 2. Run EU Node Latency Checker (updates /root/xray/config.json & checker_state.json)
log "Running EU node latency checker..."
PYTHONUNBUFFERED=1 "${WORKDIR}/venv/bin/python3" -u "${WORKDIR}/checker.py"
log "EU node latency checker finished."

log "=========================================================="
log "EU Node Latency Checker & e0f.cx Sync Completed"
log "=========================================================="
echo ""
