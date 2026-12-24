#!/usr/bin/env bash
# Deploys OpenStack 2026.1 with Kolla-Ansible. Run as the "lab" user.
#
#   20-deploy.sh                 run every stage in order
#   20-deploy.sh prechecks       run one stage
#
# Stages: install bootstrap prechecks pull deploy post
# Extra:  reconfigure (KOLLA_TAGS=neutron,loadbalancer limits it to those services)
# Safe to re-run: generated passwords are kept.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
kolla="$HOME/kolla-venv"
client="$HOME/client-venv"
inventory="$HOME/all-in-one"

[[ "$(id -un)" == "lab" ]] || { echo "Run as the lab user." >&2; exit 1; }

install_kolla() {
  [[ -d "$kolla" ]] || python3 -m venv "$kolla"
  # docker and dbus-python: with a local connection, Kolla's modules run in this venv.
  "$kolla/bin/pip" install -q 'kolla-ansible==22.*' docker dbus-python
}

install_client() {
  [[ -d "$client" ]] || python3 -m venv "$client"
  "$client/bin/pip" install -q python-openstackclient \
    -c https://releases.openstack.org/constraints/upper/2026.1
}

stage_install() {
  # Separate environments, so they can install side by side.
  install_kolla & local kolla_pid=$!
  install_client & local client_pid=$!
  wait "$kolla_pid"
  wait "$client_pid"

  sudo mkdir -p /etc/kolla
  sudo chown "$USER:$USER" /etc/kolla
  if [[ ! -f /etc/kolla/passwords.yml ]]; then
    install -m 0600 "$kolla/share/kolla-ansible/etc_examples/kolla/passwords.yml" \
      /etc/kolla/passwords.yml
    "$kolla/bin/kolla-genpwd"
  fi
  cp "$kolla/share/kolla-ansible/ansible/inventory/all-in-one" "$inventory"
  run install-deps
}

# Always deploy the settings that are in the repo.
run() {
  cp "$here/../config/globals.yml" /etc/kolla/globals.yml
  mkdir -p /etc/kolla/config
  cp -r "$here"/../config/{nova,neutron,{keystone,neutron,nova,glance,placement}.conf} /etc/kolla/config/
  # shellcheck disable=SC1091
  source "$kolla/bin/activate"
  kolla-ansible "$@"
}

stage_bootstrap() { run bootstrap-servers -i "$inventory"; }
# Kolla's public images are for testing only. That is fine for a lab, never for production.
stage_prechecks() { run prechecks -i "$inventory" --use-test-images; }
stage_pull()      { run pull -i "$inventory"; }
stage_deploy()    { run deploy -i "$inventory"; }
# Apply configuration changes to a running lab.
stage_reconfigure() { run reconfigure -i "$inventory" ${KOLLA_TAGS:+--tags "$KOLLA_TAGS"}; }
stage_post() {
  run post-deploy -i "$inventory"
  mkdir -p "$HOME/.config/openstack"
  sudo install -m 0600 -o "$USER" -g "$USER" /etc/kolla/clouds.yaml \
    "$HOME/.config/openstack/clouds.yaml"
}

stages=("$@")
[[ ${#stages[@]} -gt 0 ]] || stages=(install bootstrap prechecks pull deploy post)
for stage in "${stages[@]}"; do
  echo "== $stage"
  "stage_$stage"
done
