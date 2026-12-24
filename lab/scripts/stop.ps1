# Stops OpenStack cleanly, then the distro. Closing it abruptly can damage the database.
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = '1'

Write-Host 'Stopping OpenStack...'
wsl.exe -d openstack-lab -u root -- systemctl daemon-reload
wsl.exe -d openstack-lab -u root -- systemctl stop 'kolla-*.service'
if ($LASTEXITCODE -ne 0) { throw 'The services did not stop cleanly. The distro was left running.' }

# Neutron starts a metadata container per network on demand, outside systemd.
wsl.exe -d openstack-lab -u root -- bash -c 'docker ps -q | xargs -r docker stop -t 10' | Out-Null

$left = wsl.exe -d openstack-lab -u root -- docker ps -q
if ($left) { throw 'Some containers are still running. The distro was left running.' }

wsl.exe -d openstack-lab -u root -- sync
wsl.exe --terminate openstack-lab | Out-Null
Write-Host 'The lab is stopped. Use "Safely Remove Hardware" before unplugging the drive.'
