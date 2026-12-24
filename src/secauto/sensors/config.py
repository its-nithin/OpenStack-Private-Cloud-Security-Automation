"""Configuration evidence: Neutron's audit log. Security group rules are polled in run.py."""

from __future__ import annotations

import ipaddress
import json
import os

from secauto.models import ApiChange

_MARKER = " INFO oslo.messaging.notification.audit.http.response ["


def command(audit_log: str) -> list[str]:
    return ["sudo", "-n", "tail", "-n", "0", f"--pid={os.getpid()}", "-F", audit_log]


def parse_audit(line: str, at: float) -> ApiChange | None:
    """One finished API change, or None. Each request also logs an unfinished event first."""
    if _MARKER not in line:
        return None
    try:
        event = json.loads(line[line.index("] {") + 2 :])["payload"]
        initiator = event["initiator"]
        return ApiChange(
            at=at,
            user_id=initiator["id"],
            user_name=initiator["name"],
            address=str(ipaddress.ip_address(initiator["host"]["address"])),
            path=event["requestPath"],
            success=event["outcome"] == "success",
        )
    except (ValueError, KeyError, TypeError):
        return None
