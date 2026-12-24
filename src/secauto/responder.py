"""Applies a response, checks that management access survived, and undoes it if not."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from collections.abc import Callable, Iterable
from typing import Any

from secauto.cloud import Cloud
from secauto.journal import Journal
from secauto.models import Incident, Model, Rule, new_id

log = logging.getLogger(__name__)
GROUP_PREFIX = "secauto-incident-"
NETWORK_ACTIONS = ("quarantine_vm", "restrict_lateral", "restrict_outbound")


class ResponseError(Exception):
    pass


class PlanChanged(ResponseError):
    pass


class Plan(Model):
    action: str
    incident_id: str
    vm: str
    original: dict[str, Any]

    @property
    def digest(self) -> str:
        """Identifies the action, its target and the state it will replace."""
        content = {"action": self.action, "vm": self.vm, "original": self.original}
        return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


class Result(Model):
    change_id: str
    action: str
    status: str
    """applied, rolled_back or rollback_failed"""
    reason: str = ""


class Responder:
    def __init__(
        self,
        cloud: Cloud,
        journal: Journal,
        management_probe: Callable[[str], bool],
        management_cidr: str,
        internal: Iterable[str],
    ):
        self._cloud = cloud
        self._journal = journal
        self._probe = management_probe
        self._management_cidr = management_cidr
        self._internal = [ipaddress.ip_network(n) for n in internal]

    # --- Planning ---------------------------------------------------------------------------

    def target(self, incident: Incident) -> dict[str, Any]:
        """The facts about what would be changed, for the policy to judge."""
        vm = self._cloud.vm(incident.resource)
        group_ids = sorted({g for p in vm.ports for g in p.group_ids})
        group_names = sorted(self._cloud.group_name(g) for g in group_ids)
        user_id = incident.detail("user_id")
        rules = self._named_rules(group_ids, incident)
        return {
            "project_id": vm.project_id,
            "vm_id": vm.id,
            "vm_name": vm.name,
            "group_ids": group_ids,
            "group_names": group_names,
            "user_id": user_id,
            "user_name": self._cloud.user(user_id).name if user_id else None,
            "shared_rule": any(self._cloud.ports_using(g) > 1 for g in {r.group_id for r in rules}),
        }

    def plan(self, incident: Incident, action: str) -> Plan:
        if action in NETWORK_ACTIONS:
            original = {"ports": self._ports(incident.resource)}
        elif action == "revoke_access":
            user_id = incident.detail("user_id")
            if not user_id:
                raise ResponseError("the incident does not name a user")
            original = {"user": self._cloud.user(user_id).model_dump()}
        elif action == "remove_rule":
            vm = self._cloud.vm(incident.resource)
            rules = self._named_rules({g for p in vm.ports for g in p.group_ids}, incident)
            if not rules:
                raise ResponseError("the incident names no rule that is still on this VM")
            original = {"rules": [r.model_dump() for r in sorted(rules, key=lambda r: r.id)]}
        else:
            raise ResponseError(f"unknown action: {action}")
        return Plan(action=action, incident_id=incident.id, vm=incident.resource, original=original)

    def _ports(self, vm_name: str) -> list[dict[str, Any]]:
        ports = self._cloud.vm(vm_name).ports
        if not ports:
            raise ResponseError(f"{vm_name} has no ports")
        if not all(p.port_security for p in ports):
            raise ResponseError(f"{vm_name} has a port without port security, so rules cannot contain it")
        return [{"id": p.id, "group_ids": sorted(p.group_ids)} for p in ports]

    def _named_rules(self, group_ids: Iterable[str], incident: Incident) -> list[Rule]:
        wanted = set(incident.detail("rule_ids") or ())
        return [r for r in self._cloud.rules(group_ids) if r.id in wanted] if wanted else []

    # --- Changing ---------------------------------------------------------------------------

    def execute(self, plan: Plan) -> Result:
        with self._journal.lock():
            return self._execute(plan)

    def _execute(self, plan: Plan) -> Result:
        if self._current(plan) != plan.original:
            raise PlanChanged("the resource changed after the plan was made")
        change_id = new_id()
        self._journal.start(
            change_id, action=plan.action, vm=plan.vm, incident_id=plan.incident_id, original=plan.original
        )
        try:
            self._apply(change_id, plan)
            if not self._management_works(plan.vm):
                raise ResponseError("management access was lost")
        except Exception as error:
            log.warning("undoing %s on %s: %s", plan.action, plan.vm, error)
            return self._undo(change_id, str(error))
        self._journal.update(change_id, status="applied")
        return Result(change_id=change_id, action=plan.action, status="applied")

    def rollback(self, change_id: str) -> Result:
        with self._journal.lock():
            record = self._journal.get(change_id)
            if record is None:
                raise ResponseError("no such change")
            if record["status"] == "rolled_back":
                raise ResponseError(f"change {change_id} was already rolled back")
            # Undoing an older change first would lift the newer containment with it.
            if newer := [r for r in self._newer(record) if r["status"] != "rolled_back"]:
                raise ResponseError(f"roll back the newer change {newer[-1]['id']} first")
            return self._undo(change_id, "requested")

    def recover(self) -> list[Result]:
        """Undo changes that were never confirmed, left by a crash or a failed rollback."""
        with self._journal.lock():
            results = []
            for record in reversed(self._journal.all()):
                if record["status"] not in ("started", "rollback_failed"):
                    continue
                if any(r["status"] == "applied" for r in self._newer(record)):
                    log.warning("change %s waits for a newer one on %s", record["id"], record["vm"])
                    continue
                reason = "the platform stopped before this change was confirmed"
                results.append(self._undo(record["id"], reason))
            return results

    def _newer(self, record: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            r
            for r in self._journal.all()
            if r["vm"] == record["vm"] and r["created_at"] > record["created_at"]
        ]

    def contains(self, incident_id: str) -> bool:
        """Is a confirmed change for this incident in place?"""
        return any(r["incident_id"] == incident_id and r["status"] == "applied" for r in self._journal.all())

    def stop(self) -> None:
        """Wait for a change in progress, then allow no more until this process ends."""
        self._stopped = self._journal.lock()
        self._stopped.__enter__()

    def status(self, change_id: str) -> str | None:
        record = self._journal.get(change_id)
        return record["status"] if record else None

    def _current(self, plan: Plan) -> dict[str, Any]:
        if plan.action in NETWORK_ACTIONS:
            return {"ports": self._ports(plan.vm)}
        if plan.action == "revoke_access":
            return {"user": self._cloud.user(plan.original["user"]["id"]).model_dump()}
        wanted = {r["id"]: r["group_id"] for r in plan.original["rules"]}
        rules = [r for r in self._cloud.rules(set(wanted.values())) if r.id in wanted]
        return {"rules": [r.model_dump() for r in sorted(rules, key=lambda r: r.id)]}

    def _apply(self, change_id: str, plan: Plan) -> None:
        if plan.action == "revoke_access":
            self._cloud.set_user_enabled(plan.original["user"]["id"], False)
        elif plan.action == "remove_rule":
            for rule in plan.original["rules"]:
                self._cloud.delete_rule(rule["id"])
        else:
            self._swap_groups(change_id, plan)

    def _swap_groups(self, change_id: str, plan: Plan) -> None:
        # Ports with different rules get different groups, so none gains access from another.
        replacements: dict[tuple[str, ...], str] = {}
        for port in plan.original["ports"]:
            before = () if plan.action == "quarantine_vm" else tuple(port["group_ids"])
            if before not in replacements:
                name = f"{GROUP_PREFIX}{change_id}-{len(replacements)}"
                rules = self._replacement_rules(plan.action, self._cloud.rules(before))
                replacements[before] = self._cloud.create_group(name, rules)
        for port in plan.original["ports"]:
            before = () if plan.action == "quarantine_vm" else tuple(port["group_ids"])
            self._cloud.set_port_groups(port["id"], [replacements[before]])

    def _replacement_rules(self, action: str, original: list[Rule]) -> list[Rule]:
        rules = [
            Rule(
                id="",
                group_id="",
                direction="ingress",
                ethertype="IPv4",
                protocol="tcp",
                port_min=22,
                port_max=22,
                remote_ip_prefix=self._management_cidr,
            )
        ]
        rules += [r for r in original if r.direction == "ingress"]
        if action == "restrict_lateral":
            rules += [part for r in original if r.direction == "egress" for part in self._outside(r)]
        unique = {r.model_copy(update={"id": "", "group_id": ""}): None for r in rules}
        return list(unique)

    def _outside(self, rule: Rule) -> list[Rule]:
        """The part of an outbound rule that does not reach internal networks."""
        if rule.ethertype != "IPv4" or rule.remote_group_id:
            return []
        networks = [ipaddress.ip_network(rule.remote_ip_prefix or "0.0.0.0/0", strict=False)]
        for internal in self._internal:
            remaining = []
            for network in networks:
                if not network.overlaps(internal):
                    remaining.append(network)
                elif internal.subnet_of(network) and internal != network:
                    remaining.extend(network.address_exclude(internal))
            networks = remaining
        return [rule.model_copy(update={"remote_ip_prefix": str(n)}) for n in sorted(networks)]

    def _management_works(self, vm: str) -> bool:
        try:
            return bool(self._probe(vm))
        except Exception:
            log.exception("the management probe crashed")
            return False

    # --- Undoing ----------------------------------------------------------------------------

    def _undo(self, change_id: str, reason: str) -> Result:
        record = self._journal.get(change_id)
        original = record["original"]
        try:
            if "ports" in original:
                current = {p.id: sorted(p.group_ids) for p in self._cloud.vm(record["vm"]).ports}
                existing = set(self._cloud.find_groups(""))
                for port in original["ports"]:
                    # Groups only ever allow traffic, so going without a deleted one is safe. Going
                    # without any would lock operators out.
                    groups = [g for g in port["group_ids"] if g in existing]
                    if not groups:
                        raise ResponseError(f"every original group of port {port['id']} was deleted")
                    if missing := sorted(set(port["group_ids"]) - existing):
                        reason += f"; not restored because it was deleted: {', '.join(missing)}"
                    if port["id"] in current and current[port["id"]] != groups:
                        self._cloud.set_port_groups(port["id"], groups)
                for group in self._cloud.find_groups(f"{GROUP_PREFIX}{change_id}-"):
                    self._cloud.delete_group(group)
            if "user" in original and original["user"]["enabled"]:
                self._cloud.set_user_enabled(original["user"]["id"], True)
            if "rules" in original:
                existing = set(self._cloud.find_groups(""))
                rules = [Rule(**r) for r in original["rules"]]
                if missing := sorted({r.group_id for r in rules} - existing):
                    reason += f"; not restored because the group was deleted: {', '.join(missing)}"
                self._restore_rules([r for r in rules if r.group_id in existing])
        except Exception as error:
            log.exception("could not undo change %s", change_id)
            status, reason = "rollback_failed", f"{reason}; then the rollback failed: {error}"
        else:
            status = "rolled_back"
        self._journal.update(change_id, status=status, reason=reason)
        return Result(change_id=change_id, action=record["action"], status=status, reason=reason)

    def _restore_rules(self, rules: list[Rule]) -> None:
        # A recreated rule gets a new ID, so compare what rules do.
        present = {r.model_copy(update={"id": ""}) for r in self._cloud.rules({r.group_id for r in rules})}
        for rule in rules:
            if rule.model_copy(update={"id": ""}) not in present:
                self._cloud.create_rule(rule)
