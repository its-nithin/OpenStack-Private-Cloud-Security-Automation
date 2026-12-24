"""Settings from a YAML file. Unknown names are errors, so a typo cannot disable a safeguard."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, model_validator

ExpandedPath = Annotated[Path, AfterValidator(lambda p: p.expanduser())]


class Section(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class OpenStack(Section):
    clouds_file: ExpandedPath
    cloud: str
    identity_cloud: str
    audit_log: str


class Management(Section):
    address: str
    user: str
    key: ExpandedPath
    known_hosts: ExpandedPath


class NetworkRanges(Section):
    internal: list[str]
    infrastructure: list[str]


class Protected(Section):
    vms: list[str]
    users: list[str]
    groups: list[str]


class Policy(Section):
    allowed_projects: list[str]
    protected: Protected
    approval_ttl: float


class Credential(Section):
    path: str
    vm: str
    user: str
    addresses: list[str]


class Detection(Section):
    window: float
    trusted_addresses: list[str]
    approved_destinations: list[str]
    admin_ports: list[int]
    login_failures: int
    ssh_connections: int
    cpu_share: float
    cpu_seconds: float
    internal_targets_host: int
    internal_targets_network: int
    staged_bytes: int
    transfer_bytes: int
    credentials: list[Credential]


class Probes(Section):
    outside_address: str
    internal_vm: str


class Simulation(Section):
    vms: list[str]
    attacker_address: str


class Settings(Section):
    openstack: OpenStack
    state_dir: ExpandedPath
    vms: dict[str, str]
    management: Management
    networks: NetworkRanges
    policy: Policy
    detection: Detection
    probes: Probes
    simulation: Simulation

    @classmethod
    def load(cls, path: Path) -> Settings:
        return cls.model_validate(yaml.safe_load(path.read_text()))

    @model_validator(mode="after")
    def _simulations_stay_in_the_lab(self) -> Settings:
        if overlap := set(self.simulation.vms) & set(self.policy.protected.vms):
            raise ValueError(f"simulations may not target protected VMs: {sorted(overlap)}")
        if unknown := set(self.simulation.vms) - set(self.vms):
            raise ValueError(f"simulations may only target watched VMs: {sorted(unknown)}")
        return self
