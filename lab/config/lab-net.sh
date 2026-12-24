#!/usr/bin/env bash
# Creates the lab's fixed network interfaces. Safe to run repeatedly.
#
#   mgmt0     10.20.0.10/24   OpenStack APIs (VIP 10.20.0.250)
#   ext-ovs   no address      handed to OVN as the external interface
#   ext-host  10.30.0.1/24    other end of ext-ovs: gateway for floating IPs
set -euo pipefail

# WSL mounts / as private; Kolla's containers need shared propagation (/run/netns etc).
mount --make-rshared /

modprobe dummy
modprobe openvswitch

if ! ip link show mgmt0 >/dev/null 2>&1; then
  ip link add mgmt0 type dummy
fi
ip addr replace 10.20.0.10/24 dev mgmt0
# keepalived only claims the VIP on an interface with multicast, which dummy turns off.
ip link set mgmt0 multicast on arp on up

if ! ip link show ext-host >/dev/null 2>&1; then
  ip link add ext-host type veth peer name ext-ovs
fi
ip addr replace 10.30.0.1/24 dev ext-host
# Simulated outside hosts: .66 is the attacker, .67 answers the platform's own probes.
ip addr replace 10.30.0.66/32 dev ext-host
ip addr replace 10.30.0.67/32 dev ext-host
ip link set ext-host up
ip link set ext-ovs up

sysctl -qw net.ipv4.ip_forward=1

add_rule() { iptables "$@" 2>/dev/null; }
add_rule -t nat -C POSTROUTING -s 10.30.0.0/24 ! -d 10.30.0.0/24 -o eth0 -j MASQUERADE ||
  iptables -t nat -A POSTROUTING -s 10.30.0.0/24 ! -d 10.30.0.0/24 -o eth0 -j MASQUERADE
add_rule -C FORWARD -i ext-host -o eth0 -j ACCEPT ||
  iptables -I FORWARD -i ext-host -o eth0 -j ACCEPT
add_rule -C FORWARD -i eth0 -o ext-host -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT ||
  iptables -I FORWARD -i eth0 -o ext-host -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Neutron trusts X-Forwarded-For, and only HAProxy strips forged ones. Refuse outside clients
# that try to skip HAProxy, or they could choose the address the audit log records.
add_rule -C INPUT -d 10.20.0.10 -p tcp --dport 9696 ! -s 10.20.0.0/24 -j REJECT ||
  iptables -I INPUT -d 10.20.0.10 -p tcp --dport 9696 ! -s 10.20.0.0/24 -j REJECT
