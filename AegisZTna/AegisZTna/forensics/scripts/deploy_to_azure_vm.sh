#!/usr/bin/env bash
# Deploy the AEGIS Forensics FastAPI app to the provisioned Azure Forensic VM.
# Usage: ./scripts/deploy_to_azure_vm.sh <FORENSIC_VM_IP> [SSH_USER] [SSH_KEY_PATH]
set -euo pipefail

VM_IP="${1:?Usage: $0 <FORENSIC_VM_IP> [SSH_USER] [SSH_KEY_PATH]}"
SSH_USER="${2:-azureuser}"
SSH_KEY="${3:-}"

SSH_OPTS=(-o StrictHostKeyChecking=accept-new)
if [ -n "$SSH_KEY" ]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORENSICS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[1/4] Packaging forensics application (excluding .venv, .env, .db, terraform)..."
TMP_TAR="$(mktemp /tmp/aegis-forensics-XXXXXX.tar.gz)"
trap 'rm -f "$TMP_TAR"' EXIT
tar -czf "$TMP_TAR" -C "$FORENSICS_DIR" app scripts requirements.txt

echo "[2/4] Uploading package to ${SSH_USER}@${VM_IP}..."
scp "${SSH_OPTS[@]}" "$TMP_TAR" "${SSH_USER}@${VM_IP}:/tmp/aegis-forensics.tar.gz"

echo "[3/4] Installing dependencies and starting aegis-forensics-api.service..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
sudo tar -xzf /tmp/aegis-forensics.tar.gz -C /opt/aegis-forensics
rm -f /tmp/aegis-forensics.tar.gz
sudo chown -R aegisforensic:aegisforensic /opt/aegis-forensics

if [ ! -d /opt/aegis-forensics/.venv ]; then
  sudo -u aegisforensic python3 -m venv /opt/aegis-forensics/.venv
fi
sudo -u aegisforensic /opt/aegis-forensics/.venv/bin/pip install --upgrade pip -q
sudo -u aegisforensic /opt/aegis-forensics/.venv/bin/pip install -r /opt/aegis-forensics/requirements.txt -q

sudo systemctl enable --now aegis-forensics-api.service
sudo systemctl restart aegis-forensics-api.service
sudo systemctl start aegis-forensics-retry.timer || true
sleep 2
REMOTE

echo "[4/4] Checking /health on Azure Forensic VM..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${VM_IP}" 'curl -fsS http://127.0.0.1:8000/health && echo ""'
echo "Deployment complete! Retrieve your keys on the VM with:"
echo "  ssh ${SSH_USER}@${VM_IP} 'sudo cat /etc/aegis-forensics/forensics.env'"
