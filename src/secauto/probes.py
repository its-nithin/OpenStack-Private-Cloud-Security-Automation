"""Checks made with real traffic, because an API saying "done" does not prove anything changed.

The exception is a revoked user: the platform does not hold their token, so it can only ask Keystone
whether they are disabled. The simulations check that a real token stops working.
"""

from __future__ import annotations

import errno
import secrets
import socket
import threading
import time

from secauto import ssh
from secauto.cloud import Cloud
from secauto.responder import Plan
from secauto.settings import Settings


def tcp_state(source: str, address: str, port: int, timeout: float = 2) -> str:
    """open, closed (something answered "no") or blocked (silence)."""
    try:
        with socket.create_connection((address, port), timeout=timeout, source_address=(source, 0)):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except TimeoutError:
        return "blocked"
    except OSError as error:
        if error.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "blocked"
        raise


class Probes:
    def __init__(self, settings: Settings, cloud: Cloud):
        self._settings = settings
        self._cloud = cloud

    def management(self, vm: str) -> bool:
        """Can an operator still open a new session and run a command?"""
        deadline = time.monotonic() + 15
        token = secrets.token_hex(8)
        while time.monotonic() < deadline:
            try:
                output = ssh.run(self._settings.management, self._settings.vms[vm], f"echo {token}")
                if output.strip() == token:
                    return True
            except Exception:
                time.sleep(0.5)
        return False

    def contained(self, plan: Plan) -> bool | None:
        """Did the response take effect? None means there was no way to tell."""
        address = self._settings.vms[plan.vm]
        outside = self._settings.probes.outside_address
        match plan.action:
            case "quarantine_vm":
                return tcp_state(outside, address, 22) == "blocked" and self._outbound_blocked(plan.vm)
            case "restrict_outbound":
                return self._outbound_blocked(plan.vm)
            case "restrict_lateral":
                return self._internal_blocked(plan.vm)
            case "revoke_access":
                return not self._cloud.user(plan.original["user"]["id"]).enabled
            case "remove_rule":
                ports = self._removed_ports(plan)
                return all(tcp_state(outside, address, p) == "blocked" for p in ports) if ports else None
        return None

    def _removed_ports(self, plan: Plan) -> list[int]:
        rules = plan.original["rules"]
        return [
            p
            for p in self._settings.detection.admin_ports
            if any(r["port_min"] is None or r["port_min"] <= p <= r["port_max"] for r in rules)
        ]

    def _outbound_blocked(self, vm: str) -> bool:
        """Ask the VM to connect out, and watch for it at the receiving end."""
        reached = threading.Event()
        with socket.create_server((self._settings.probes.outside_address, 0)) as server:
            server.settimeout(5)

            def wait():
                try:
                    server.accept()[0].close()
                    reached.set()
                except OSError:
                    pass

            listener = threading.Thread(target=wait, daemon=True)
            listener.start()
            host, port = server.getsockname()
            output = ssh.run(
                self._settings.management,
                self._settings.vms[vm],
                f"nc -w 2 {host} {port} </dev/null >/dev/null 2>&1; echo tried",
            )
            reached.wait(0.5)
        # Without "tried" the VM never made the attempt, so silence would prove nothing.
        return "tried" in output and not reached.is_set()

    def _internal_blocked(self, vm: str) -> bool:
        peer = self._cloud.vm(self._settings.probes.internal_vm).ports[0].addresses[0]
        output = ssh.run(
            self._settings.management,
            self._settings.vms[vm],
            f"nc -w 2 {peer} 22 </dev/null 2>/dev/null | head -c 4; echo tried",
        )
        return "tried" in output and "SSH" not in output
