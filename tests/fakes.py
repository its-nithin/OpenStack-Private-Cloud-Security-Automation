"""An in-memory OpenStack with the behaviour that matters: groups only allow, defaults are open."""

from __future__ import annotations

import itertools

from secauto.cloud import Port, User, Vm
from secauto.models import Rule


class FakeCloud:
    def __init__(self):
        self._ids = itertools.count(1)
        self.groups: dict[str, dict[str, Rule]] = {}
        self.group_names: dict[str, str] = {}
        self.ports: dict[str, Port] = {}
        self.vms: dict[str, Vm] = {}
        self.users: dict[str, User] = {"u1": User(id="u1", name="webapp-svc", enabled=True)}
        self.fail_on: str | None = None
        self.calls: list[str] = []

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if self.fail_on == name:
            raise RuntimeError(f"{name} failed")

    def add_vm(self, name: str, *group_sets: list[str], port_security=True) -> Vm:
        ports = []
        for groups in group_sets:
            port = Port(
                id=f"p{next(self._ids)}",
                group_ids=tuple(groups),
                addresses=("192.168.50.9",),
                port_security=port_security,
            )
            self.ports[port.id] = port
            ports.append(port.id)
        self.vms[name] = Vm(id=f"id-{name}", name=name, project_id="lab", ports=())
        self._vm_ports = getattr(self, "_vm_ports", {}) | {name: ports}
        return self.vm(name)

    def add_group(self, name: str, *rules: Rule) -> str:
        self.group_names[name] = name
        self.groups[name] = {r.id: r for r in rules}
        return name

    # The Cloud interface.

    def vm(self, name: str) -> Vm:
        ports = tuple(self.ports[p] for p in self._vm_ports[name])
        return self.vms[name].model_copy(update={"ports": ports})

    def rules(self, group_ids) -> list[Rule]:
        return [r for g in group_ids for r in self.groups.get(g, {}).values()]

    def create_group(self, name: str, rules) -> str:
        self._call("create_group")
        group = f"g{next(self._ids)}"
        self.group_names[group] = name
        self.groups[group] = {}
        for rule in rules:
            self.create_rule(rule.model_copy(update={"group_id": group}))
        return group

    def delete_group(self, group_id: str) -> None:
        self._call("delete_group")
        if any(group_id in p.group_ids for p in self.ports.values()):
            raise RuntimeError("group in use")
        self.groups.pop(group_id, None)

    def group_name(self, group_id: str) -> str:
        return self.group_names[group_id]

    def find_groups(self, prefix: str) -> list[str]:
        return [g for g, n in self.group_names.items() if n.startswith(prefix) and g in self.groups]

    def set_port_groups(self, port_id: str, group_ids) -> None:
        self._call(f"set_port_groups:{port_id}")
        self.ports[port_id] = self.ports[port_id].model_copy(update={"group_ids": tuple(group_ids)})

    def create_rule(self, rule: Rule) -> None:
        self._call("create_rule")
        new = rule.model_copy(update={"id": f"r{next(self._ids)}"})
        self.groups[rule.group_id][new.id] = new

    def delete_rule(self, rule_id: str) -> None:
        self._call("delete_rule")
        for rules in self.groups.values():
            rules.pop(rule_id, None)

    def ports_using(self, group_id: str) -> int:
        return sum(group_id in p.group_ids for p in self.ports.values())

    def user(self, user_id: str) -> User:
        return self.users[user_id]

    def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        self._call("set_user_enabled")
        self.users[user_id] = self.users[user_id].model_copy(update={"enabled": enabled})
