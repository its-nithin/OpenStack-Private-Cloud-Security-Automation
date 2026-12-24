# Starts the lab, holds it open, and waits until OpenStack answers.
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = '1'

if (Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue) {
    Write-Warning 'Docker Desktop is running. It shares ports with the lab, so quit it if something clashes.'
}
if (-not (Test-Path 'E:\WSL\openstack-lab\ext4.vhdx')) {
    throw 'The lab disk is missing. Is the external drive (E:) connected?'
}

# WSL shuts an idle distro down even while services run in it, so keep one process open.
wsl.exe -d openstack-lab -u root -- pgrep -f '[l]ab-keepalive' | Out-Null
if ($LASTEXITCODE -ne 0) {
    Start-Process wsl.exe -WindowStyle Hidden -ArgumentList `
        '-d openstack-lab -u root -- bash -c "exec -a lab-keepalive sleep infinity"'
}

Write-Host 'Waiting for OpenStack (this can take a few minutes)...'
$deadline = (Get-Date).AddMinutes(8)
while ((Get-Date) -lt $deadline) {
    wsl.exe -d openstack-lab -u lab --cd /home/lab -- bash -c `
        'OS_CLOUD=kolla-admin timeout 20 ~/client-venv/bin/openstack server list --all-projects >/dev/null 2>&1'
    if ($LASTEXITCODE -eq 0) { Write-Host 'The lab is up.'; exit 0 }
    Start-Sleep -Seconds 5
}
throw 'OpenStack did not answer within 8 minutes. See lab/README.md, "When something is wrong".'
