"""Detectors turn events into findings. Each one looks for a single kind of behaviour."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from collections.abc import Iterable
from typing import Protocol

from secauto.models import (
    ApiChange,
    ArpRequest,
    CredentialAge,
    Event,
    Evidence,
    Finding,
    Packet,
    ProcessCpu,
    Rule,
    RulesSeen,
    Socket,
    SshAuth,
    TempFile,
)

SSH = 22


class Detector(Protocol):
    def feed(self, event: Event) -> list[Finding]: ...


class Networks:
    """A set of addresses and ranges."""

    def __init__(self, ranges: Iterable[str]):
        self._ranges = [ipaddress.ip_network(r) for r in ranges]

    def __contains__(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in r for r in self._ranges)


class Recent:
    """Values seen per group within a time window."""

    def __init__(self, window: float):
        self._window = window
        self._seen: dict[object, deque[tuple[float, object]]] = defaultdict(deque)

    def add(self, group: object, at: float, value: object) -> list:
        items = self._seen[group]
        items.append((at, value))
        return self.get(group, at)

    def get(self, group: object, at: float) -> list:
        items = self._seen[group]
        while items and items[0][0] < at - self._window:
            items.popleft()
        return [value for _, value in items]

    def clear(self, group: object) -> None:
        self._seen.pop(group, None)


class LoginAfterFailures:
    """A login that works after many failures from the same address: a guessed password."""

    def __init__(self, min_failures: int, window: float = 120):
        self._min = min_failures
        self._failures = Recent(window)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, SshAuth):
            return []
        group = (event.vm, event.source)
        if not event.success:
            self._failures.add(group, event.at, event.user)
            return []
        failures = len(self._failures.get(group, event.at))
        self._failures.clear(group)
        if failures < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.HOST,
                kind="ssh_login_after_failures",
                resource=event.vm,
                at=event.at,
                key=event.source,
                detail={"source": event.source, "failures": failures, "user": event.user},
            )
        ]


class ConnectionBurst:
    """Many new SSH connections from one address."""

    def __init__(self, min_connections: int, window: float = 60, trusted: Iterable[str] = ()):
        self._min = min_connections
        self._recent = Recent(window)
        self._trusted = Networks(trusted)

    def feed(self, event: Event) -> list[Finding]:
        if not (isinstance(event, Packet) and event.inbound and event.syn and event.dport == SSH):
            return []
        if event.src in self._trusted:
            return []
        count = len(self._recent.add((event.vm, event.src), event.at, 1))
        if count < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.NETWORK,
                kind="ssh_connection_burst",
                resource=event.vm,
                at=event.at,
                key=event.src,
                detail={"connections": count},
            )
        ]


def _open_to_world(rule: Rule) -> bool:
    if rule.direction != "ingress" or rule.remote_group_id:
        return False
    if rule.remote_ip_prefix is None:
        return True
    # A handful of huge ranges is as open as /0.
    return ipaddress.ip_network(rule.remote_ip_prefix, strict=False).prefixlen <= 7


def _covers(rule: Rule, port: int) -> bool:
    if rule.protocol not in (None, "tcp", "6"):
        return False
    return rule.port_min is None or rule.port_min <= port <= (rule.port_max or rule.port_min)


class SshOpenToWorld:
    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, RulesSeen):
            return []
        rules = [r.id for r in event.rules if _open_to_world(r) and _covers(r, SSH)]
        if not rules:
            return []
        return [
            Finding(
                evidence=Evidence.CONFIG,
                kind="ssh_open_to_world",
                resource=event.vm,
                at=event.at,
                detail={"ssh_rule_ids": rules},
            )
        ]


class AdminPortOpen:
    def __init__(self, ports: Iterable[int]):
        self._ports = sorted(ports)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, RulesSeen):
            return []
        findings = []
        for port in self._ports:
            rules = [r.id for r in event.rules if _open_to_world(r) and _covers(r, port)]
            if rules:
                findings.append(
                    Finding(
                        evidence=Evidence.CONFIG,
                        kind="admin_port_open_to_world",
                        resource=event.vm,
                        at=event.at,
                        key=str(port),
                        detail={"port": port, "rule_ids": rules},
                    )
                )
        return findings


class AdminPortConnection:
    def __init__(self, ports: Iterable[int], trusted: Iterable[str] = (), internal: Iterable[str] = ()):
        self._ports = set(ports)
        self._known = Networks([*trusted, *internal])

    def feed(self, event: Event) -> list[Finding]:
        if not (isinstance(event, Packet) and event.inbound and event.syn):
            return []
        if event.dport not in self._ports or event.src in self._known:
            return []
        return [
            Finding(
                evidence=Evidence.NETWORK,
                kind="admin_port_connection",
                resource=event.vm,
                at=event.at,
                key=str(event.dport),
                detail={"source": event.src},
            )
        ]


class SustainedCpu:
    """One process holding most of a core. Rates use the VM's own uptime, so clocks need not agree."""

    def __init__(self, min_share: float, seconds: float, ticks_per_second: int = 100):
        self._min_share = min_share
        self._seconds = seconds
        self._hz = ticks_per_second
        self._history: dict[tuple[str, int], deque[tuple[float, int]]] = defaultdict(deque)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, ProcessCpu):
            return []
        history = self._history[event.vm, event.pid]
        if history and (event.ticks < history[-1][1] or event.uptime < history[-1][0]):
            history.clear()  # the process number was reused, or the VM restarted
        history.append((event.uptime, event.ticks))
        while len(history) > 1 and history[1][0] <= event.uptime - self._seconds:
            history.popleft()
        elapsed = event.uptime - history[0][0]
        if elapsed < self._seconds:
            return []
        share = (event.ticks - history[0][1]) / self._hz / elapsed
        if share < self._min_share:
            return []
        return [
            Finding(
                evidence=Evidence.HOST,
                kind="sustained_cpu",
                resource=event.vm,
                at=event.at,
                detail={"process": event.name, "pid": event.pid, "share": round(share, 2)},
            )
        ]


class MiningProtocol:
    """Stratum, the protocol miners use to talk to a pool, on any port."""

    _STRATUM = re.compile(r'"method"\s*:\s*"mining\.(subscribe|authorize|submit)"')
    _MONERO = re.compile(r'"method"\s*:\s*"login".*"algo"', re.DOTALL)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, Packet) or event.inbound:
            return []
        if not (self._STRATUM.search(event.payload) or self._MONERO.search(event.payload)):
            return []
        return [
            Finding(
                evidence=Evidence.NETWORK,
                kind="mining_protocol",
                resource=event.vm,
                at=event.at,
                detail={"pool": f"{event.dst}:{event.dport}"},
            )
        ]


class InternalFanout:
    """The VM itself has connections in progress to many internal hosts or ports."""

    def __init__(self, internal: Iterable[str], min_targets: int, window: float = 30):
        self._internal = Networks(internal)
        self._min = min_targets
        self._recent = Recent(window)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, Socket) or event.remote not in self._internal:
            return []
        targets = set(self._recent.add(event.vm, event.at, (event.remote, event.port)))
        if len(targets) < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.HOST,
                kind="internal_fanout",
                resource=event.vm,
                at=event.at,
                detail={"host_targets": len(targets)},
            )
        ]


class InternalScan:
    """The wire shows the VM reaching for many internal hosts or ports.

    Looking up a host that does not exist only produces an ARP request, so those count too.
    """

    def __init__(
        self, internal: Iterable[str], min_targets: int, window: float = 30, ignore: Iterable[str] = ()
    ):
        self._internal = Networks(internal)
        self._ignore = set(ignore)
        self._min = min_targets
        self._hosts = Recent(window)
        self._ports = Recent(window)

    def feed(self, event: Event) -> list[Finding]:
        if isinstance(event, ArpRequest):
            host, port = event.target, None
        elif isinstance(event, Packet) and event.syn and not event.inbound:
            host, port = event.dst, event.dport
        else:
            return []
        if host not in self._internal or host in self._ignore:
            return []
        hosts = set(self._hosts.add(event.vm, event.at, host))
        ports = self._ports.get(event.vm, event.at)
        if port is not None:
            ports = self._ports.add(event.vm, event.at, (host, port))
        targets = max(len(hosts), len(set(ports)))
        if targets < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.NETWORK,
                kind="internal_scan",
                resource=event.vm,
                at=event.at,
                detail={"network_targets": targets},
            )
        ]


class DataStaged:
    """A large file appearing in a temporary folder, as data is gathered before being sent out."""

    def __init__(self, min_bytes: int):
        self._min = min_bytes

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, TempFile) or event.size < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.HOST,
                kind="data_staged",
                resource=event.vm,
                at=event.at,
                detail={"path": event.path, "bytes": event.size},
            )
        ]


class LargeTransfer:
    """A lot of data leaving for one outside address, in one piece or many."""

    def __init__(
        self, min_bytes: int, window: float = 60, internal: Iterable[str] = (), approved: Iterable[str] = ()
    ):
        self._min = min_bytes
        self._normal = Networks([*internal, *approved])
        self._recent = Recent(window)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, Packet) or event.inbound or not event.size or event.dst in self._normal:
            return []
        sent = sum(self._recent.add((event.vm, event.dst), event.at, event.size))
        if sent < self._min:
            return []
        return [
            Finding(
                evidence=Evidence.NETWORK,
                kind="large_outbound_transfer",
                resource=event.vm,
                at=event.at,
                detail={"destination": event.dst, "bytes_sent": sent},
            )
        ]


class CredentialRead:
    """A watched credential file was opened after monitoring began."""

    def __init__(self, owners: dict[str, str]):
        self._owners = owners
        self._first: dict[tuple[str, str], int] = {}

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, CredentialAge) or event.path not in self._owners:
            return []
        first = self._first.setdefault((event.vm, event.path), event.accessed)
        if event.accessed <= first:
            return []
        return [
            Finding(
                evidence=Evidence.HOST,
                kind="credential_file_read",
                resource=event.vm,
                at=event.at,
                key=self._owners[event.path],
                detail={"path": event.path},
            )
        ]


class ApiChangeFromUnknownSource:
    """A workload's credential changed something from an address the workload does not use."""

    def __init__(self, user_vms: dict[str, str], expected: Iterable[str]):
        self._user_vms = user_vms
        self._expected = Networks(expected)

    def feed(self, event: Event) -> list[Finding]:
        if not isinstance(event, ApiChange) or not event.success:
            return []
        if event.user_id not in self._user_vms or event.address in self._expected:
            return []
        return [
            Finding(
                evidence=Evidence.CONFIG,
                kind="api_change_unknown_source",
                at=event.at,
                resource=self._user_vms[event.user_id],
                key=event.user_id,
                detail={
                    "user_id": event.user_id,
                    "user_name": event.user_name,
                    "address": event.address,
                    "path": event.path,
                },
            )
        ]
