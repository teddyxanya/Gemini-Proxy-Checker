#!/usr/bin/env bash
set -euo pipefail

# Idempotent bootstrap script for a fresh Ubuntu/Debian RU VPS
# Usage: sudo bash deploy/bootstrap-vps.sh

WORKDIR="/opt/gemini-proxy-checker"
REPO_URL="https://github.com/teddyxanya/Gemini-Proxy-Checker.git"

echo "[1/6] Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl git nginx python3 python3-venv python3-pip jq ca-certificates

echo "[2/6] Installing Xray-core (if missing)..."
if ! command -v xray >/dev/null 2>&1; then
    bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
fi

echo "[3/6] Preparing repository in ${WORKDIR}..."
if [ ! -d "${WORKDIR}/.git" ]; then
    git clone "${REPO_URL}" "${WORKDIR}"
else
    git -C "${WORKDIR}" pull --rebase origin main || true
fi

echo "[4/6] Setting up Python venv..."
if [ ! -d "${WORKDIR}/venv" ]; then
    python3 -m venv "${WORKDIR}/venv"
fi
"${WORKDIR}/venv/bin/pip" install --quiet --upgrade pip
"${WORKDIR}/venv/bin/pip" install --quiet requests pyyaml python-dotenv

echo "[5/6] Installing systemd unit for e0f-sub.service..."
if [ ! -f /etc/systemd/system/e0f-sub.service ]; then
    cp "${WORKDIR}/deploy/e0f-sub.service.template" /etc/systemd/system/e0f-sub.service
    systemctl daemon-reload
fi

echo "[6/6] Ensuring Xray & Hysteria2 relay config placeholders exist..."
if [ ! -f /usr/local/etc/xray/config.json ]; then
    mkdir -p /usr/local/etc/xray
    cp "${WORKDIR}/deploy/xray-relay.config.template.json" /usr/local/etc/xray/config.json
    echo "NOTE: Replace <UUID>, <PRIVATE_KEY>, <SHORT_ID>, <TROJAN_PASSWORD>, <SS_PASSWORD> in /usr/local/etc/xray/config.json"
fi
if [ ! -f /etc/systemd/system/hysteria2-relay.service ]; then
    cp "${WORKDIR}/deploy/hysteria2-relay.service.template" /etc/systemd/system/hysteria2-relay.service
    systemctl daemon-reload
fi
if [ ! -f /etc/hysteria/config.yaml ]; then
    mkdir -p /etc/hysteria
    cp "${WORKDIR}/deploy/hysteria2-relay.config.template.yaml" /etc/hysteria/config.yaml
    echo "NOTE: Replace <HY2_PASSWORD>, <HY2_OBFS_PASSWORD> and generate TLS cert/key in /etc/hysteria/"
fi

echo "================================================================"
echo "Bootstrap complete! Next steps (see deploy/MIGRATION.md):"
echo "  1. Restore .env, profiles.json, and /usr/local/etc/xray/config.json"
echo "  2. Validate Xray: xray run -test -config /usr/local/etc/xray/config.json"
echo "  3. Enable services: systemctl enable --now xray.service e0f-sub.service"
echo "  4. Add cron entries from README.md (run.sh & quick_check.sh)"
echo "================================================================"
