#!/usr/bin/env bash
# Creates everything the platform and the simulations use, all inside one lab project.
# Run as the "lab" user, after 30-smoke-test.sh. Safe to re-run.
#
#   secauto      platform user: member of the lab project, manager of the lab domain only
#   webapp-svc   workload user whose credential the stolen-credential attack uses
#   victim       VM the attacks target (10.30.0.101)
#   peer         VM the lateral movement attack reaches for
set -euo pipefail

export PATH="$HOME/client-venv/bin:$PATH"
export OS_CLOUD=kolla-admin
project=secauto-lab
domain=secauto-lab
conf="$HOME/.config/secauto"
auth_url=http://10.20.0.250:5000/v3

exists() { "$@" >/dev/null 2>&1; }

umask 077
mkdir -p "$conf"
exists openstack domain show "$domain" || openstack domain create "$domain" >/dev/null
project_id="$(openstack project show "$project" -f value -c id)"

if [[ ! -f "$conf/clouds.yaml" ]]; then
  platform_pw="$(openssl rand -hex 24)"
  webapp_pw="$(openssl rand -hex 24)"
  for user in "secauto:$platform_pw" "webapp-svc:$webapp_pw"; do
    name="${user%%:*}"
    exists openstack user show --domain "$domain" "$name" ||
      openstack user create --domain "$domain" --password "${user#*:}" "$name" >/dev/null
    openstack user set --domain "$domain" --password "${user#*:}" "$name"
    openstack role add --user-domain "$domain" --user "$name" --project "$project_id" member
  done
  openstack role add --user-domain "$domain" --user secauto --domain "$domain" manager

  webapp_auth=(--os-auth-url "$auth_url" --os-username webapp-svc
    --os-password "$webapp_pw" --os-user-domain-name "$domain"
    --os-project-id "$project_id" --os-identity-api-version 3)
  env -u OS_CLOUD openstack "${webapp_auth[@]}" application credential delete webapp 2>/dev/null || true
  read -r app_id app_secret < <(env -u OS_CLOUD openstack "${webapp_auth[@]}" \
    application credential create webapp -f json |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d["ID"], d.get("secret") or d["Secret"])')

  cat > "$conf/clouds.yaml" <<EOF
clouds:
  secauto:
    region_name: RegionOne
    auth:
      auth_url: $auth_url
      username: secauto
      password: $platform_pw
      user_domain_name: $domain
      project_id: $project_id
  secauto-identity:
    region_name: RegionOne
    auth:
      auth_url: $auth_url
      username: secauto
      password: $platform_pw
      user_domain_name: $domain
      domain_name: $domain
  webapp:
    region_name: RegionOne
    auth_type: v3applicationcredential
    auth:
      auth_url: $auth_url
      application_credential_id: $app_id
      application_credential_secret: $app_secret
EOF
fi

# One incident creates one group with up to about 40 rules.
openstack quota set --secgroups 50 --secgroup-rules 1000 "$project_id"

export OS_PROJECT_NAME="$project"
ensure_group() { # ensure_group <name> <remote cidr for ssh>...
  local name="$1"; shift
  exists openstack security group show "$name" && return
  openstack security group create "$name" >/dev/null
  for cidr in "$@"; do
    openstack security group rule create "$name" --protocol tcp --dst-port 22 --remote-ip "$cidr" >/dev/null
  done
}
ensure_group victim-base 10.30.0.1/32
ensure_group peer-base 10.30.0.1/32 192.168.50.0/24

ensure_vm() { # ensure_vm <name> <group>
  exists openstack port show "$1-port" ||
    openstack port create "$1-port" --network lab-net --security-group "$2" >/dev/null
  exists openstack server show "$1" ||
    openstack server create "$1" --image cirros --flavor lab.tiny --key-name secauto-lab \
      --port "$1-port" --wait >/dev/null
}
ensure_vm victim victim-base
ensure_vm peer peer-base
exists openstack floating ip show 10.30.0.101 ||
  openstack floating ip create external --floating-ip-address 10.30.0.101 --port victim-port >/dev/null

openstack server list -c Name -c Status -c Networks
