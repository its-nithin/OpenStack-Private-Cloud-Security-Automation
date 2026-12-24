# OpenStack Lab Implementation Plan

> **For agentic workers:** use superpowers:executing-plans, running inline. Steps use checkbox syntax.

**Goal:** A repeatable single-node OpenStack on this PC that boots a reachable VM whose traffic can be cut and restored through security groups.

**Architecture:** Kolla-Ansible runs OpenStack as containers inside a separate Ubuntu 24.04 WSL distro. Fixed virtual interfaces give the APIs and floating IPs stable addresses, because WSL changes `eth0`'s address on restart.

**Tech stack:** WSL 2, Ubuntu 24.04, Kolla-Ansible 22.x (OpenStack 2026.1), OVN, KVM, CirrOS.

**Spec:** `docs/superpowers/specs/2026-12-23-openstack-security-automation-design.md` (stage 1)

## Global constraints

- Distro `openstack-lab`, stored in `E:\WSL\openstack-lab`. The existing `Ubuntu` distro stays the default and is not modified.
- API network `10.20.0.0/24` (host `.10`, VIP `.250`). Floating IPs `10.30.0.0/24` (gateway `.1`).
- Docker Desktop may run alongside the lab (tested), but they share ports: WSL distros share one network.
- `.wslconfig` is not changed: it affects every distro.
- Credentials stay in `/etc/kolla` and `~/.config/openstack` inside the distro, never in this repo.

## Review focus

- Lab restarted after a reboot: APIs, VM and floating IP come back.
- Distro idles out mid-run: `start.ps1` holds it open.
- Security group replaced while a connection is open: the open connection is cut too.
- Deploy script run twice: passwords are kept and the lab still works.
- Smoke test run twice: no duplicate networks or VMs.

### Task 1: Distro and host setup
**Files:** `lab/config/lab-net.sh`, `lab/config/lab-net.service`, `lab/scripts/10-host-setup.sh`
- [x] Install with `wsl --install Ubuntu-24.04 --name openstack-lab --location E:\WSL\openstack-lab --no-launch`
- [x] Run `10-host-setup.sh` as root, then terminate and restart the distro
- [x] Verify: `lab-net` active; `mgmt0` has `10.20.0.10`; `ext-ovs` is up with no address; `/` is shared; `Ubuntu` is still the default

### Task 2: Deploy OpenStack
**Files:** `lab/config/globals.yml`, `lab/scripts/20-deploy.sh`
- [x] Run each stage separately, with logs: install, bootstrap, prechecks, pull, deploy, post-deploy
- [x] Verify: `openstack service list`, `compute service list` and `network agent list` all show healthy services

### Task 3: Smoke test
**Files:** `lab/scripts/30-smoke-test.sh`
- [x] Create project, networks, router, security groups, key, flavor and a CirrOS VM, reusing any that exist
- [x] Verify: SSH works over the floating IP
- [x] Verify: swapping the port to an empty security group blocks a new connection and an already open one; swapping back restores access

### Task 4: Start, stop and runbook
**Files:** `lab/scripts/start.ps1`, `lab/scripts/stop.ps1`, `lab/README.md`
- [x] `stop.ps1` stops the containers cleanly before terminating the distro
- [x] Verify: after stop then start, the APIs, VM and floating IP work again

## If it fails
- VM will not launch: read the libvirt logs, then try `nova_compute_virt_type: "qemu"`.
- VIP will not come up on `mgmt0`: use the documented single-node setup without HAProxy.
- Ping works but TCP does not: turn off TX checksum offload on `ext-host`.
- OVN or container mounts still fail: stop patching WSL and move to a full Linux VM.
