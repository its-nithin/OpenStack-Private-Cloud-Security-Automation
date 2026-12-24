"""The only module that talks to OpenStack."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import openstack

from secauto.models import Model, Rule


class Port(Model):
    id: str
    group_ids: tuple[str, ...]
    addresses: tuple[str, ...]
    port_security: bool


class Vm(Model):
    id: str
    name: str
    project_id: str
    ports: tuple[Port, ...]


class User(Model):
    id: str
    name: str
    enabled: bool


class Cloud:
    def __init__(self, clouds_file: Path, cloud: str, identity_cloud: str):
        config = openstack.config.OpenStackConfig(config_files=[str(clouds_file)])
        self._network = openstack.connection.Connection(config=config.get_one(cloud))
        # A separate login, scoped to the lab domain, that can only manage that domain's users.
        self._identity = openstack.connection.Connection(config=config.get_one(identity_cloud))

    def project_id(self, name: str) -> str:
        """The ID of a project by name. This login can only see its own."""
        session = self._network.session
        token = session.auth.get_access(session)
        if token.project_name != name:
            raise ValueError(f"this login is for project {token.project_name}, not {name}")
        return token.project_id

    def vm(self, name: str) -> Vm:
        server = self._network.compute.find_server(name, ignore_missing=False)
        server = self._network.compute.get_server(server.id)
        ports = tuple(
            Port(
                id=p.id,
                group_ids=tuple(sorted(p.security_group_ids)),
                addresses=tuple(ip["ip_address"] for ip in p.fixed_ips),
                port_security=bool(p.is_port_security_enabled),
            )
            for p in sorted(self._network.network.ports(device_id=server.id), key=lambda p: p.id)
        )
        return Vm(id=server.id, name=server.name, project_id=server.project_id, ports=ports)

    def rules(self, group_ids: Iterable[str]) -> list[Rule]:
        return [
            _rule(r)
            for g in group_ids
            for r in self._network.network.security_group_rules(security_group_id=g)
        ]

    def create_group(self, name: str, rules: Iterable[Rule]) -> str:
        group = self._network.network.create_security_group(
            name=name, description="Created by secauto for one incident"
        )
        # Neutron adds allow-all egress rules to every new group.
        for default in self._network.network.security_group_rules(security_group_id=group.id):
            self._network.network.delete_security_group_rule(default.id)
        wanted = [_body(r.model_copy(update={"group_id": group.id})) for r in rules]
        if wanted:
            self._network.network.create_security_group_rules(wanted)
        actual = self.rules([group.id])
        if len(actual) != len(wanted):
            raise RuntimeError(f"group {name} has {len(actual)} rules, expected {len(wanted)}")
        return group.id

    def delete_group(self, group_id: str) -> None:
        self._network.network.delete_security_group(group_id)

    def group_name(self, group_id: str) -> str:
        return self._network.network.get_security_group(group_id).name

    def find_groups(self, prefix: str) -> list[str]:
        return [g.id for g in self._network.network.security_groups() if g.name.startswith(prefix)]

    def set_port_groups(self, port_id: str, group_ids: Iterable[str]) -> None:
        self._network.network.update_port(port_id, security_group_ids=list(group_ids))

    def create_rule(self, rule: Rule) -> None:
        self._network.network.create_security_group_rule(**_body(rule))

    def delete_rule(self, rule_id: str) -> None:
        self._network.network.delete_security_group_rule(rule_id, ignore_missing=False)

    def ports_using(self, group_id: str) -> int:
        return sum(group_id in p.security_group_ids for p in self._network.network.ports())

    def user(self, user_id: str) -> User:
        user = self._identity.identity.get_user(user_id)
        return User(id=user.id, name=user.name, enabled=user.is_enabled)

    def find_user(self, name: str) -> User:
        return self.user(self._identity.identity.find_user(name, ignore_missing=False).id)

    def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        self._identity.identity.update_user(user_id, is_enabled=enabled)


def _rule(rule) -> Rule:
    return Rule(
        id=rule.id,
        group_id=rule.security_group_id,
        direction=rule.direction,
        ethertype=rule.ether_type,
        protocol=rule.protocol,
        port_min=rule.port_range_min,
        port_max=rule.port_range_max,
        remote_ip_prefix=rule.remote_ip_prefix,
        remote_group_id=rule.remote_group_id,
    )


def _body(rule: Rule) -> dict:
    body = {
        "security_group_id": rule.group_id,
        "direction": rule.direction,
        "ether_type": rule.ethertype,
        "protocol": rule.protocol,
        "port_range_min": rule.port_min,
        "port_range_max": rule.port_max,
        "remote_ip_prefix": rule.remote_ip_prefix,
        "remote_group_id": rule.remote_group_id,
    }
    return {name: value for name, value in body.items() if value is not None}
