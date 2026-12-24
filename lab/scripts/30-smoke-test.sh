#!/usr/bin/env bash
# Proves the lab can do what the platform needs: boot a VM, reach it, cut its traffic by
# swapping security groups, and restore it. Run as the "lab" user. Safe to re-run.
set -euo pipefail

export PATH="$HOME/client-venv/bin:$PATH"
export OS_CLOUD=kolla-admin
project=secauto-lab
key="$HOME/.ssh/secauto_lab"
fip=10.30.0.100
held=/tmp/smoke-held

say()  { echo "[$(date +%T)] $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
exists() { "$@" >/dev/null 2>&1; }
ssh_vm() {
  ssh -n -i "$key" -o BatchMode=yes -o ConnectTimeout=4 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "cirros@$fip" "$@"
}
can_connect() { ssh_vm true 2>/dev/null; }
wait_for() { # wait_for <seconds> <command...>
  local end=$((SECONDS + $1)); shift
  until "$@"; do (( SECONDS < end )) || return 1; sleep 1; done
}

say "Shared resources"
exists openstack image show cirros ||
  openstack image create cirros --public --disk-format qcow2 --container-format bare \
    --file /opt/lab-images/cirros-0.6.3-x86_64-disk.img >/dev/null
exists openstack flavor show lab.tiny ||
  openstack flavor create lab.tiny --ram 256 --disk 1 --vcpus 1 >/dev/null
exists openstack network show external ||
  openstack network create external --external --provider-network-type flat \
    --provider-physical-network physnet1 >/dev/null
exists openstack subnet show external-v4 ||
  openstack subnet create external-v4 --network external --no-dhcp \
    --subnet-range 10.30.0.0/24 --gateway 10.30.0.1 \
    --allocation-pool start=10.30.0.100,end=10.30.0.200 >/dev/null

say "Lab project"
exists openstack project show "$project" || openstack project create "$project" >/dev/null
openstack role add --user admin --project "$project" admin
export OS_PROJECT_NAME="$project"

[[ -f "$key" ]] || ssh-keygen -q -t ed25519 -N '' -f "$key"
exists openstack keypair show secauto-lab ||
  openstack keypair create secauto-lab --public-key "$key.pub" >/dev/null
exists openstack network show lab-net || openstack network create lab-net >/dev/null
exists openstack subnet show lab-net-v4 ||
  openstack subnet create lab-net-v4 --network lab-net --subnet-range 192.168.50.0/24 \
    --dns-nameserver 1.1.1.1 >/dev/null
if ! exists openstack router show lab-router; then
  openstack router create lab-router --external-gateway external >/dev/null
  openstack router add subnet lab-router lab-net-v4
fi

if ! exists openstack security group show lab-ssh; then
  openstack security group create lab-ssh >/dev/null
  openstack security group rule create lab-ssh --protocol tcp --dst-port 22 \
    --remote-ip 10.30.0.1/32 >/dev/null
fi
if ! exists openstack security group show lab-quarantine; then
  openstack security group create lab-quarantine >/dev/null
fi
# A new group starts with allow-all egress rules. Quarantine must have none.
for rule in $(openstack security group rule list lab-quarantine -f value -c ID); do
  openstack security group rule delete "$rule"
done

exists openstack port show lab-vm-port ||
  openstack port create lab-vm-port --network lab-net --security-group lab-ssh >/dev/null
openstack port set lab-vm-port --no-security-group --security-group lab-ssh
exists openstack server show lab-vm ||
  openstack server create lab-vm --image cirros --flavor lab.tiny --key-name secauto-lab \
    --port lab-vm-port >/dev/null
exists openstack floating ip show "$fip" ||
  openstack floating ip create external --floating-ip-address "$fip" \
    --port lab-vm-port >/dev/null

say "Waiting for the VM"
status() { openstack server show lab-vm -f value -c status; }
for _ in $(seq 60); do
  state="$(status)"
  [[ "$state" == ACTIVE ]] && break
  [[ "$state" == ERROR ]] &&
    { openstack server show lab-vm -f value -c fault >&2; fail "VM went to ERROR"; }
  sleep 2
done
[[ "$state" == ACTIVE ]] || fail "VM is $state"
wait_for 120 can_connect || fail "no SSH to $fip"
say "PASS: VM boots and SSH works on $fip"

# Hold a connection open that prints a counter every second.
rm -f "$held"
ssh_vm 'i=0; while true; do i=$((i+1)); echo $i; sleep 1; done' > "$held" 2>/dev/null &
holder=$!
restore() {
  openstack port set lab-vm-port --no-security-group --security-group lab-ssh || true
  kill "$holder" 2>/dev/null || true
}
trap restore EXIT
flowing() { [[ "$(wc -l < "$held")" -ge 3 ]]; }
wait_for 15 flowing || fail "the held connection carries no traffic"

say "Swapping the port to the empty quarantine group"
openstack port set lab-vm-port --no-security-group --security-group lab-quarantine
blocked() { ! can_connect; }
wait_for 20 blocked || fail "new connections still work in quarantine"
say "PASS: new connections are blocked"

before="$(wc -l < "$held")"
sleep 6
after="$(wc -l < "$held")"
[[ "$before" == "$after" ]] || fail "the open connection still passes traffic ($before -> $after)"
say "PASS: the already open connection is cut"

say "Restoring the original group"
openstack port set lab-vm-port --no-security-group --security-group lab-ssh
wait_for 30 can_connect || fail "access did not come back"
say "PASS: access is restored"
