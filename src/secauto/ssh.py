"""SSH access to VMs over the management address."""

from __future__ import annotations

import paramiko

from secauto.settings import Management


def connect(management: Management, address: str, timeout: float = 5) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    # Trust a VM's key the first time, then insist on the same one.
    management.known_hosts.touch(mode=0o600)
    client.load_host_keys(str(management.known_hosts))
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507
    try:
        client.connect(
            address,
            username=management.user,
            key_filename=str(management.key),
            look_for_keys=False,
            allow_agent=False,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
        )
    except BaseException:
        client.close()
        raise
    return client


def run(management: Management, address: str, command: str, timeout: float = 10) -> str:
    client = connect(management, address)
    try:
        _, stdout, _ = client.exec_command(command, timeout=timeout)
        return stdout.read().decode(errors="replace")
    finally:
        client.close()
