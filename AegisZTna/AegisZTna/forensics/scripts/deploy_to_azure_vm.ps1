<#
.SYNOPSIS
    Deploy the AEGIS Forensics FastAPI app from Windows PowerShell to the Azure Forensic VM.
.EXAMPLE
    .\scripts\deploy_to_azure_vm.ps1 -VmIp 20.10.20.30 -SshUser azureuser -SshKey "$HOME\.ssh\id_ed25519"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$VmIp,
    [string]$SshUser = "azureuser",
    [string]$SshKey = ""
)

$ErrorActionPreference = "Stop"
$ForensicsDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Archive = Join-Path $env:TEMP "aegis-forensics-deploy.tar.gz"

$SshArgs = @("-o", "StrictHostKeyChecking=accept-new")
if ($SshKey -ne "") {
    $SshArgs += @("-i", $SshKey)
}

Write-Host "[1/4] Packaging forensics application..."
if (Test-Path $Archive) { Remove-Item $Archive -Force }
tar -czf $Archive -C $ForensicsDir app scripts requirements.txt

try {
    Write-Host "[2/4] Uploading package to ${SshUser}@${VmIp}..."
    & scp @SshArgs $Archive "${SshUser}@${VmIp}:/tmp/aegis-forensics.tar.gz"
    if ($LASTEXITCODE -ne 0) { throw "scp upload failed" }

    Write-Host "[3/4] Installing venv dependencies and starting aegis-forensics-api.service..."
    $RemoteCmd = @'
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
curl -fsS http://127.0.0.1:8000/health && echo ""
'@
    # Ensure Unix LF line endings for bash
    $RemoteCmdUnix = $RemoteCmd -replace "`r`n", "`n"
    $RemoteCmdUnix | & ssh @SshArgs "${SshUser}@${VmIp}" "bash -s"
    if ($LASTEXITCODE -ne 0) { throw "remote installation failed" }

    Write-Host "[4/4] Deployment complete!" -ForegroundColor Green
    Write-Host "Dashboard: https://${VmIp}"
    Write-Host "To view generated keys (never share them): ssh ${SshUser}@${VmIp} 'sudo cat /etc/aegis-forensics/forensics.env'"
}
finally {
    if (Test-Path $Archive) { Remove-Item $Archive -Force }
}
