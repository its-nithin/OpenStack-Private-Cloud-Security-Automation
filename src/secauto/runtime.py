"""Puts the pieces together for a real lab: live sensors, and an engine built from settings."""

from __future__ import annotations

import logging
import queue
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

from secauto import detectors as d
from secauto import ssh
from secauto.approvals import Approvals
from secauto.cloud import Cloud
from secauto.correlator import Correlator
from secauto.engine import Engine
from secauto.journal import Journal
from secauto.models import Event, RulesSeen
from secauto.policy import PolicyEngine
from secauto.probes import Probes
from secauto.responder import Responder
from secauto.sensors import config as config_sensor
from secauto.sensors import network as network_sensor
from secauto.sensors.host import HostParser, remote_script
from secauto.settings import Settings
from secauto.storage import Records

log = logging.getLogger(__name__)
RULE_POLL_SECONDS = 1.0


def make_cloud(settings: Settings) -> Cloud:
    openstack = settings.openstack
    return Cloud(openstack.clouds_file, openstack.cloud, openstack.identity_cloud)


class Sensors:
    """Every sensor feeds one queue. One that stops is reported and restarted."""

    def __init__(self, settings: Settings):
        self.events: queue.Queue[Event] = queue.Queue()
        self._settings = settings
        self._stop = threading.Event()
        self._closers: list[Callable[[], None]] = []
        self._ready: list[threading.Event] = []

    def start(self, timeout: float = 60) -> None:
        self._watch("audit log", self._audit)
        for vm in self._settings.vms:
            self._watch(f"host sensor for {vm}", self._host, vm)
            self._watch(f"network sensor for {vm}", self._network, vm)
            self._watch(f"rule sensor for {vm}", self._rules, vm)
        deadline = time.monotonic() + timeout
        for ready in self._ready:
            if not ready.wait(max(0, deadline - time.monotonic())):
                self.close()
                raise TimeoutError("not every sensor started")

    def close(self) -> None:
        self._stop.set()
        for close in self._closers:
            try:
                close()
            except OSError:
                log.debug("a sensor was already closed")

    def _watch(self, name: str, body: Callable, *args) -> None:
        ready = threading.Event()
        self._ready.append(ready)

        def loop():
            while not self._stop.is_set():
                try:
                    body(ready, *args)
                    problem = "it stopped"
                except Exception as error:
                    problem = f"{type(error).__name__}: {error}"
                if not self._stop.wait(1):
                    log.warning("%s is down (%s), restarting", name, problem)

        threading.Thread(target=loop, name=name, daemon=True).start()

    def _host(self, ready: threading.Event, vm: str) -> None:
        detection = self._settings.detection
        paths = [c.path for c in detection.credentials if c.vm == vm]
        client = ssh.connect(self._settings.management, self._settings.vms[vm])
        self._closers.append(client.close)
        try:
            client.get_transport().set_keepalive(5)
            # Keep stdin: paramiko closes it when it is dropped, and that ends the session.
            _stdin, output, _ = client.exec_command(
                remote_script(detection.staged_bytes, paths), get_pty=True
            )
            parser = HostParser(vm)
            for line in output:
                ready.set()
                for event in parser.parse(line.rstrip("\r\n"), time.time()):
                    self.events.put(event)
        finally:
            client.close()

    def _network(self, ready: threading.Event, vm: str) -> None:
        ports = [p.id for p in make_cloud(self._settings).vm(vm).ports]
        for line in self._process(network_sensor.command(ports)):
            ready.set()
            for event in network_sensor.parse_line(line, vm, time.time()):
                self.events.put(event)

    def _audit(self, ready: threading.Event) -> None:
        command = config_sensor.command(self._settings.openstack.audit_log)
        for line in self._process(command, started=ready):
            if event := config_sensor.parse_audit(line, time.time()):
                self.events.put(event)

    def _rules(self, ready: threading.Event, vm: str) -> None:
        cloud = make_cloud(self._settings)
        while not self._stop.is_set():
            groups = sorted({g for p in cloud.vm(vm).ports for g in p.group_ids})
            self.events.put(RulesSeen(at=time.time(), vm=vm, rules=tuple(cloud.rules(groups))))
            ready.set()
            self._stop.wait(RULE_POLL_SECONDS)

    def _process(self, command: list[str], started: threading.Event | None = None):
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, errors="replace"
        )
        self._closers.append(process.stdin.close)
        if started:
            started.set()
        yield from process.stdout


def make_detectors(settings: Settings, cloud: Cloud) -> list[d.Detector]:
    s, internal = settings.detection, settings.networks.internal
    users = {c.path: cloud.find_user(c.user).id for c in s.credentials}
    return [
        d.LoginAfterFailures(s.login_failures, s.window),
        d.ConnectionBurst(s.ssh_connections, trusted=s.trusted_addresses),
        d.SshOpenToWorld(),
        d.SustainedCpu(s.cpu_share, s.cpu_seconds),
        d.MiningProtocol(),
        d.InternalFanout(internal, s.internal_targets_host),
        d.InternalScan(internal, s.internal_targets_network, ignore=settings.networks.infrastructure),
        d.DataStaged(s.staged_bytes),
        d.LargeTransfer(s.transfer_bytes, internal=internal, approved=s.approved_destinations),
        d.CredentialRead(users),
        d.ApiChangeFromUnknownSource(
            {users[c.path]: c.vm for c in s.credentials}, [a for c in s.credentials for a in c.addresses]
        ),
        d.AdminPortOpen(s.admin_ports),
        d.AdminPortConnection(s.admin_ports, trusted=s.trusted_addresses, internal=internal),
    ]


def make_approvals(settings: Settings) -> Approvals:
    return Approvals(settings.state_dir / "approvals", settings.policy.approval_ttl)


def make_responder(settings: Settings, cloud: Cloud, management_cidr: str | None = None) -> Responder:
    cidr = management_cidr or f"{settings.management.address}/32"
    return Responder(
        cloud,
        Journal(settings.state_dir / "journal"),
        Probes(settings, cloud).management,
        cidr,
        settings.networks.internal,
    )


def make_engine(
    settings: Settings, cloud: Cloud, policies: Path, management_cidr: str | None = None, **callbacks
) -> Engine:
    policy = settings.policy
    context = {
        "allowed_projects": [cloud.project_id(n) for n in policy.allowed_projects],
        "protected": policy.protected.model_dump(),
    }
    return Engine(
        make_detectors(settings, cloud),
        Correlator(settings.detection.window),
        PolicyEngine(policies, context),
        make_approvals(settings),
        Records(settings.state_dir / "incidents"),
        make_responder(settings, cloud, management_cidr),
        Probes(settings, cloud).contained,
        **callbacks,
    )
