"""Network evidence, captured on the hypervisor where the VM cannot tamper with it."""

from __future__ import annotations

import json
from pathlib import Path

from secauto.models import ArpRequest, Event, Packet

SNIFFER = Path(__file__).with_name("sniffer.py")


def command(port_ids) -> list[str]:
    # The tap device is named after the start of the Neutron port ID.
    return ["sudo", "-n", "/usr/bin/python3", "-I", str(SNIFFER), *(f"tap{p[:11]}" for p in port_ids)]


def parse_line(line: str, vm: str, at: float) -> list[Event]:
    data = json.loads(line)
    if data["kind"] == "arp":
        return [ArpRequest(at=at, vm=vm, target=data["target"])]
    if data["kind"] == "tcp":
        return [
            Packet(
                at=at,
                vm=vm,
                src=data["src"],
                dst=data["dst"],
                sport=data["sport"],
                dport=data["dport"],
                syn=data["syn"],
                size=data["size"],
                payload=data["text"],
                inbound=data["inbound"],
            )
        ]
    return []
