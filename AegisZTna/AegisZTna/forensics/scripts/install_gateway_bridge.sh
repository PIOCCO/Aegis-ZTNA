#!/usr/bin/env bash
# Zero-touch installer for the READ-ONLY ZTNA Log Bridge sidecar on the AegisZTNA Gateway VM.
#
# GUARANTEES:
#   - Does NOT modify /usr/local/bin/aegisztna-gateway
#   - Does NOT modify /etc/systemd/system/aegisztna-gateway.service
#   - Does NOT restart or interrupt the running ZTNA gateway
#   - Runs as an unprivileged user (aegisbridge) with read-only journal access
#
# Usage (run on the ZTNA Gateway VM as root/sudo):
#   sudo API_URL="http://<FORENSIC_PRIVATE_IP>:8000" \
#        ZTNA_INGEST_KEY="<ZTNA_INGEST_KEY>" \
#        bash install_gateway_bridge.sh
set -euo pipefail

: "${API_URL:?Set API_URL (e.g. http://10.10.3.4:8000)}"
: "${ZTNA_INGEST_KEY:?Set ZTNA_INGEST_KEY from /etc/aegis-forensics/forensics.env on the Forensic VM}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORENSICS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[1/4] Creating unprivileged user 'aegisbridge' (systemd-journal read-only)..."
id -u aegisbridge >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin aegisbridge
usermod -aG systemd-journal aegisbridge

install -d -o aegisbridge -g aegisbridge -m 0750 /opt/aegis-forensics-agent/scripts
install -d -o aegisbridge -g aegisbridge -m 0700 /etc/aegis-forensics-agent

echo "[2/4] Copying passive log bridge script..."
install -o aegisbridge -g aegisbridge -m 0644 \
  "$FORENSICS_DIR/scripts/ztna_log_bridge.py" \
  /opt/aegis-forensics-agent/scripts/ztna_log_bridge.py

if [ ! -d /opt/aegis-forensics-agent/.venv ]; then
  sudo -u aegisbridge python3 -m venv /opt/aegis-forensics-agent/.venv
fi
sudo -u aegisbridge /opt/aegis-forensics-agent/.venv/bin/pip install --upgrade pip -q
sudo -u aegisbridge /opt/aegis-forensics-agent/.venv/bin/pip install requests python-dotenv -q

echo "[3/4] Writing bridge environment config..."
cat <<EOF > /etc/aegis-forensics-agent/bridge.env
API_URL=${API_URL}
ZTNA_INGEST_KEY=${ZTNA_INGEST_KEY}
ZTNA_SOURCE_ID=$(hostname)
EOF
chown aegisbridge:aegisbridge /etc/aegis-forensics-agent/bridge.env
chmod 0600 /etc/aegis-forensics-agent/bridge.env

echo "[4/4] Installing and starting aegis-ztna-log-bridge.service (ZTNA binary untouched)..."
install -m 0644 \
  "$FORENSICS_DIR/deploy/systemd/aegis-ztna-log-bridge.service" \
  /etc/systemd/system/aegis-ztna-log-bridge.service

systemctl daemon-reload
systemctl enable --now aegis-ztna-log-bridge.service
systemctl status --no-pager aegis-ztna-log-bridge.service || true
echo "Done! Verify events arrive in the Forensic Dashboard."
