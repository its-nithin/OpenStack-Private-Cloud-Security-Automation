#!/usr/bin/env bash
# Prepares the dedicated Ubuntu 24.04 distro. Run as root inside it.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
config="$here/../config"

. /etc/os-release
if [[ "$VERSION_ID" != "24.04" || "${WSL_DISTRO_NAME:-openstack-lab}" != "openstack-lab" ]]; then
  echo "Refusing to run: expected the openstack-lab distro on Ubuntu 24.04." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq git python3-dev python3-venv libffi-dev gcc libssl-dev \
  libdbus-glib-1-dev iptables iproute2 iputils-ping netcat-openbsd curl

if ! id lab >/dev/null 2>&1; then
  useradd -m -s /bin/bash lab
fi
echo 'lab ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/lab
chmod 0440 /etc/sudoers.d/lab

# A fixed hostname and hosts file: Kolla requires the hostname to resolve to mgmt0.
cat > /etc/wsl.conf <<'EOF'
[boot]
systemd=true

[user]
default=lab

[network]
hostname=openstack-lab
generateHosts=false

[interop]
appendWindowsPath=false
EOF
cat > /etc/hosts <<'EOF'
127.0.0.1 localhost
10.20.0.10 openstack-lab
EOF

# Test VM image for the smoke test.
image=cirros-0.6.3-x86_64-disk.img
mkdir -p /opt/lab-images
if [[ ! -f "/opt/lab-images/$image" ]]; then
  curl -sfL -o "/tmp/$image" "https://download.cirros-cloud.net/0.6.3/$image"
  sum="$(curl -sfL https://download.cirros-cloud.net/0.6.3/MD5SUMS | awk -v f="$image" '$2 == f || $2 == "*" f {print $1}')"
  echo "$sum  /tmp/$image" | md5sum -c -
  mv "/tmp/$image" /opt/lab-images/
fi

install -m 0755 "$config/lab-net.sh" /usr/local/sbin/lab-net.sh
install -m 0644 "$config/lab-net.service" /etc/systemd/system/lab-net.service
systemctl enable lab-net.service

echo "Host setup done. Restart the distro before deploying."
