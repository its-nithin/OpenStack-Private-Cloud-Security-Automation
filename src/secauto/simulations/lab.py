"""The simulations' hold on the lab: setting the scene, planting activity, and cleaning up."""

from __future__ import annotations

import base64
import shlex

import yaml

from secauto import ssh
from secauto.cloud import Cloud
from secauto.models import Rule, new_id
from secauto.settings import Settings

GROUP_PREFIX = "secauto-sim-"
BASE_GROUP = "victim-base"
FOLDER = "/home/cirros/.sim"


class NotAllowed(Exception):
    pass


def wait_for_quiet(operator: str, tries: int = 240, table: str = "/proc/net/tcp") -> str:
    """A command that waits for the VM's connections to end, and says "quiet" if they do.

    The kernel goes on sending a killed program's last data for a while, which would look like new
    activity in the next run. The operator's own connections do not count.
    """
    address = "".join(f"{int(part):02X}" for part in reversed(operator.split(".")))
    busy = f'NR > 1 && $4 != "0A" && $4 != "06" && $3 !~ /^{address}:/ {{ found = 1 }} END {{ exit !found }}'
    return (
        f"i=0; while awk '{busy}' {table}; do i=$((i + 1)); [ $i -ge {tries} ] && exit; "
        "sleep 0.5; done; echo quiet"
    )


class Lab:
    def __init__(self, settings: Settings, cloud: Cloud, vm: str):
        if vm not in settings.simulation.vms:
            raise NotAllowed(f"{vm} is not on the list of VMs that simulations may attack")
        self.settings = settings
        self.cloud = cloud
        self.vm = vm
        self.address = settings.vms[vm]
        self.attacker = settings.simulation.attacker_address
        self.credential = next(c for c in settings.detection.credentials if c.vm == vm)

    # --- Scene ------------------------------------------------------------------------------

    def reset(self) -> None:
        """Put the VM, its rules and the workload user back to a known, healthy state."""
        user = self.cloud.find_user(self.credential.user)
        if not user.enabled:
            self.cloud.set_user_enabled(user.id, True)
        (base,) = self.cloud.find_groups(BASE_GROUP)
        for port in self.cloud.vm(self.vm).ports:
            if port.group_ids != (base,):
                self.cloud.set_port_groups(port.id, [base])
        for group in self.cloud.find_groups(GROUP_PREFIX):
            self.cloud.delete_group(group)
        credential = yaml.safe_dump({"clouds": {"webapp": self._webapp_cloud()}}).encode()
        path = shlex.quote(self.credential.path)
        self.run(
            f"for p in {FOLDER}/*.pid; do [ -f $p ] && sudo kill -9 -- -$(cat $p); done 2>/dev/null; "
            f"rm -rf {FOLDER} /tmp/sim-*; mkdir -p {FOLDER}; "
            # Give up on a cut connection within seconds. The default is many minutes.
            "sudo sysctl -qw net.ipv4.tcp_retries2=5; "
            # Record every read, not just the first one a day.
            "sudo mount -o remount,strictatime /; "
            f"echo {base64.b64encode(credential).decode()} | base64 -d > {path}; chmod 600 {path}"
        )
        if "quiet" not in self.run(wait_for_quiet(self.settings.management.address)):
            raise TimeoutError("connections from the last run did not end")

    def _webapp_cloud(self) -> dict:
        clouds = yaml.safe_load(self.settings.openstack.clouds_file.read_text())
        return clouds["clouds"]["webapp"]

    def allow_in(self, low: int, high: int | None = None, source: str = "0.0.0.0/0") -> str:
        """Attach a rule to the VM, usually one that should not be there."""
        group = self.cloud.create_group(
            f"{GROUP_PREFIX}{new_id()}",
            [
                Rule(
                    id="",
                    group_id="",
                    direction="ingress",
                    ethertype="IPv4",
                    protocol="tcp",
                    port_min=low,
                    port_max=high or low,
                    remote_ip_prefix=source,
                )
            ],
        )
        for port in self.cloud.vm(self.vm).ports:
            self.cloud.set_port_groups(port.id, [*port.group_ids, group])
        return group

    def peer_address(self) -> str:
        return self.cloud.vm(self.settings.probes.internal_vm).ports[0].addresses[0]

    # --- Activity inside the VM -------------------------------------------------------------

    def run(self, command: str) -> str:
        return ssh.run(self.settings.management, self.address, command, timeout=130)

    def plant(self, name: str, script: str) -> None:
        """Start a background script in the VM, standing in for an intruder's foothold."""
        encoded = base64.b64encode(f"#!/bin/sh\n{script}\n".encode()).decode()
        path = f"{FOLDER}/{name}"
        self.run(
            f"echo {encoded} | base64 -d > {path}; chmod +x {path}; "
            f"setsid sh -c 'echo $$ > {path}.pid; exec {path}' </dev/null >/dev/null 2>&1 &"
        )
