# OpenStack lab

A real single-node OpenStack (2026.1) running in its own Ubuntu 24.04 WSL distro called
`openstack-lab`. Its disk is `E:\WSL\openstack-lab\ext4.vhdx`.

> **E: is an external USB drive.** Always run `stop.ps1` before unplugging it, shutting down or
> restarting Windows, or running `wsl --shutdown`.
> To move the lab to C: later: stop it, then run
> `wsl --manage openstack-lab --move C:\WSL\openstack-lab`
> and update the path in `start.ps1`.

## Every day

```powershell
powershell -ExecutionPolicy Bypass -File lab\scripts\start.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File lab\scripts\stop.ps1
```

Docker Desktop can stay open: the lab was deployed and tested with it running. They do share
ports, so quit it if a container you publish clashes with the lab.

## Use it

Open a shell in the lab:

```powershell
wsl -d openstack-lab
```

Then, inside it:

```bash
source ~/client-venv/bin/activate
export OS_CLOUD=kolla-admin
openstack server list --all-projects
```

In VS Code, install the **WSL** extension and choose *Connect to WSL using Distro* >
`openstack-lab`. Code that talks to OpenStack must run inside the lab, because Windows has no
route to these addresses. For the same reason, Horizon will not open in a Windows browser.

| What | Address |
|---|---|
| OpenStack APIs and Horizon | `10.20.0.250` |
| Floating IPs | `10.30.0.100` to `10.30.0.200` |
| Test VM | `10.30.0.100` |

Credentials are in `~/.config/openstack/clouds.yaml` and `/etc/kolla/passwords.yml` inside the
lab. Never copy them into this repo.

## Check that it works

Open the lab shell from the project folder, then:

```bash
bash lab/scripts/30-smoke-test.sh
```

It boots a VM, connects by SSH, swaps the VM's security group for an empty one, checks that both
new and already open connections are cut, then restores access.

## Rebuild from scratch

`wsl --unregister openstack-lab` **permanently deletes the lab**. Then, from the project folder:

```powershell
wsl --install Ubuntu-24.04 --name openstack-lab --location E:\WSL\openstack-lab --no-launch
```

```powershell
wsl -d openstack-lab -u root -- bash lab/scripts/10-host-setup.sh
```

```powershell
wsl --terminate openstack-lab
```

```powershell
wsl -d openstack-lab -u lab -- bash lab/scripts/20-deploy.sh
```

```powershell
wsl -d openstack-lab -u lab -- bash lab/scripts/40-platform-setup.sh
```

```powershell
wsl -d openstack-lab -u lab -- bash lab/scripts/50-lab-tenant.sh
```

`40` installs uv, OPA and the platform. `50` creates the project it works in: the VMs `victim` and
`peer`, and logins that can manage only that project.

## When something is wrong

| Look at | Command inside the lab |
|---|---|
| Containers that are not healthy | `sudo docker ps -a \| grep -E "unhealthy\|Exited"` |
| A service's logs | `sudo ls /var/lib/docker/volumes/kolla_logs/_data/` |
| Network setup | `systemctl status lab-net` |
| Database did not recover after a crash | `kolla-ansible mariadb-recovery -i ~/all-in-one` (after `source ~/kolla-venv/bin/activate`) |

Changed `lab/config/globals.yml`? Apply it with `20-deploy.sh deploy`. For one service's settings,
`KOLLA_TAGS=neutron bash lab/scripts/20-deploy.sh reconfigure` is faster.

## Changes from a standard Kolla deployment

| Change | Why |
|---|---|
| Neutron writes an audit log of every change | It is the evidence for the stolen-credential scenario |
| HAProxy removes `X-Forwarded-For` from incoming requests | A caller could otherwise forge the address in the audit log |
| Neutron's direct port accepts only the management network | The same forgery worked by going around HAProxy |
| Services check tokens on every request (`token_cache_time = -1`) | With the default cache, a disabled user's token still worked more than 20 seconds later |
| Keystone does not cache users (`[identity] caching = false`) | Disabling a user while they were sending requests could leave "enabled" in the cache. In a stress test, a revoked credential could still log in after 10 of 39 attempts; without the cache, 0 of 38 |

The last two cost speed. On a real cloud, weigh that against how reliably access has to be revoked.

This lab is for testing only. Kolla's public images are not meant for production.
