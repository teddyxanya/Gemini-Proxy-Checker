#!/usr/bin/env bash
set -euo pipefail

WORKDIR="/opt/gemini-proxy-checker"
STATE_FILE="${WORKDIR}/checker_state.json"
cd "${WORKDIR}"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

if [ ! -f "${STATE_FILE}" ]; then
    log "State file not found. Skipping quick check."
    exit 0
fi

WORK_NODES=$(python3 -c "import json; d = json.load(open('${STATE_FILE}')); print(','.join(d.get('nodes') or d.get('web', [])))" 2>/dev/null || echo "")

if [ -z "${WORK_NODES}" ]; then
    log "No active EU nodes in state. Skipping quick check."
    exit 0
fi

log "Running QUICK EU latency check for active nodes: ${WORK_NODES}"

export QUICK_CHECK=1
export QUICK_NODES="${WORK_NODES}"

if [ -f ".env" ]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

PYTHONUNBUFFERED=1 "${WORKDIR}/venv/bin/python3" -u "${WORKDIR}/checker.py"
EXIT_CODE=$?

if [ ${EXIT_CODE} -eq 0 ]; then
    log "Quick check OK. All active EU nodes healthy."
else
    log "Quick check FAILED (some EU nodes dropped). Triggering FULL check via run.sh..."
    bash "${WORKDIR}/run.sh"
fi
