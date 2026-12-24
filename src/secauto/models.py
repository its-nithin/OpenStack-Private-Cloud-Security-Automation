"""The data that flows through the pipeline: events, findings, incidents, decisions."""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --- Events: what a sensor saw. `at` is always the lab host's clock. -------------------------


class SshAuth(Model):
    at: float
    vm: str
    source: str
    user: str | None
    success: bool


class ProcessCpu(Model):
    at: float
    vm: str
    uptime: float
    pid: int
    ticks: int
    name: str


class Socket(Model):
    at: float
    vm: str
    remote: str
    port: int
    state: str


class TempFile(Model):
    at: float
    vm: str
    size: int
    path: str


class CredentialAge(Model):
    at: float
    vm: str
    accessed: int
    path: str


class Packet(Model):
    at: float
    vm: str
    src: str
    dst: str
    sport: int
    dport: int
    syn: bool
    size: int
    payload: str
    inbound: bool


class ArpRequest(Model):
    at: float
    vm: str
    target: str


class Rule(Model):
    """A security group rule, holding everything needed to recreate it."""

    id: str
    group_id: str
    direction: str
    ethertype: str
    protocol: str | None = None
    port_min: int | None = None
    port_max: int | None = None
    remote_ip_prefix: str | None = None
    remote_group_id: str | None = None


class RulesSeen(Model):
    at: float
    vm: str
    rules: tuple[Rule, ...]


class ApiChange(Model):
    at: float
    user_id: str
    user_name: str
    address: str
    path: str
    success: bool


Event = SshAuth | ProcessCpu | Socket | TempFile | CredentialAge | Packet | ArpRequest | RulesSeen | ApiChange


# --- Findings and incidents ------------------------------------------------------------------


class Evidence(StrEnum):
    HOST = "host"
    NETWORK = "network"
    CONFIG = "config"


class Finding(Model):
    evidence: Evidence
    kind: str
    resource: str
    at: float
    key: str | None = None
    """What must match between findings, such as an address. None matches anything."""
    detail: dict[str, Any] = Field(default_factory=dict)


def new_id() -> str:
    return uuid.uuid4().hex[:12]


class Incident(Model):
    id: str = Field(default_factory=new_id)
    scenario: str
    resource: str
    key: str | None
    at: float
    findings: tuple[Finding, ...]

    def detail(self, name: str) -> Any:
        """The first value any finding recorded under this name."""
        return next((f.detail[name] for f in self.findings if name in f.detail), None)


class Decision(Model):
    allow: bool
    action: str | None = None
    requires_approval: bool = True
    reasons: tuple[str, ...] = ()
