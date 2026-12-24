"""Runs events through detection and incidents through response, and records when each step ended."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable

from pydantic import Field

from secauto.approvals import ApprovalError, Approvals
from secauto.correlator import Correlator
from secauto.detectors import Detector
from secauto.models import Decision, Event, Finding, Incident, Model
from secauto.policy import PolicyEngine
from secauto.responder import Plan, PlanChanged, Responder
from secauto.storage import Records

log = logging.getLogger(__name__)
MAX_PLANS = 3


class Response(Model):
    incident: Incident
    status: str
    """contained, not_confirmed, rolled_back, rollback_failed, refused, denied, expired or failed"""
    reason: str = ""
    decision: Decision | None = None
    approved_by: str | None = None
    change_id: str | None = None
    times: dict[str, float] = Field(default_factory=dict)


class Engine:
    def __init__(
        self,
        detectors: Iterable[Detector],
        correlator: Correlator,
        policy: PolicyEngine,
        approvals: Approvals,
        incidents: Records,
        responder: Responder,
        contained: Callable[[Plan], bool | None],
        on_finding: Callable[[Finding], None] | None = None,
        on_request: Callable[[str, Incident, Plan], None] | None = None,
        poll: float = 0.25,
    ):
        self.responder = responder
        self._detectors = list(detectors)
        self._correlator = correlator
        self._policy = policy
        self._approvals = approvals
        self._incidents = incidents
        self._contained = contained
        self._on_finding = on_finding
        self._on_request = on_request
        self._poll = poll
        self._changes: dict[str, Incident] = {}

    def feed(self, event: Event) -> list[Incident]:
        incidents = []
        for detector in self._detectors:
            for finding in detector.feed(event):
                if self._on_finding:
                    self._on_finding(finding)
                incidents += self._correlator.add(finding)
        return incidents

    def respond(self, incident: Incident, resumed: bool = False) -> Response:
        """Deal with an incident. One `resumed` after a restart always needs a person's approval."""
        response = {"incident": incident, "times": {"detected": time.time()}}
        self._remember(incident, "open")
        try:
            result = Response(**response, **self._respond(incident, response["times"], resumed))
        except Exception as error:
            log.exception("the response to %s failed", incident.scenario)
            result = Response(**response, status="failed", reason=str(error))
        self._remember(incident, result.status)
        return result

    def unfinished(self) -> list[Incident]:
        """Incidents that were still being dealt with when the platform stopped. Call at startup."""
        for request in self._approvals.pending():
            self._approvals.deny(request["id"], "the platform restarted")
        incidents = []
        for record in self._incidents.all():
            if record["status"] != "open":
                continue
            incident = Incident.model_validate(record["incident"])
            if self.responder.contains(incident.id):
                self._remember(incident, "contained")
            else:
                incidents.append(incident)
        return incidents

    def _remember(self, incident: Incident, status: str) -> None:
        self._incidents.save(
            incident.id,
            {"status": status, "created_at": incident.at, "incident": incident.model_dump(mode="json")},
        )

    def _respond(self, incident: Incident, times: dict[str, float], resumed: bool) -> dict:
        decision = self._policy.decide(incident, self.responder.target(incident))
        if resumed:
            decision = decision.model_copy(update={"requires_approval": True})
        times["decided"] = time.time()
        if not decision.allow:
            return {"status": "refused", "decision": decision, "reason": "; ".join(decision.reasons)}

        for _ in range(MAX_PLANS):
            plan = self.responder.plan(incident, decision.action)
            approved_by = None
            if decision.requires_approval:
                request = self._approvals.request(
                    plan.digest, f"{plan.action} on {plan.vm} ({incident.scenario})"
                )
                if self._on_request:
                    self._on_request(request, incident, plan)
                while (state := self._approvals.state(request)) == "pending":
                    time.sleep(self._poll)
                if state != "approved":
                    return {"status": state, "decision": decision, "reason": f"approval {state}"}
                try:
                    approved_by = self._approvals.consume(request, plan.digest)
                except ApprovalError as error:
                    return {"status": "expired", "decision": decision, "reason": str(error)}
            times["approved"] = time.time()
            try:
                result = self.responder.execute(plan)
                break
            except PlanChanged:
                log.warning("%s changed while waiting for approval; asking again", plan.vm)
        else:
            return {"status": "failed", "decision": decision, "reason": "the resource kept changing"}

        times["applied"] = time.time()
        fields = {"decision": decision, "approved_by": approved_by, "change_id": result.change_id}
        if result.status != "applied":
            return fields | {"status": result.status, "reason": result.reason}
        self._changes[result.change_id] = incident
        proof = self._contained(plan)
        times["verified"] = time.time()
        if proof:
            return fields | {"status": "contained"}
        return fields | {"status": "not_confirmed", "reason": "the containment probe did not confirm it"}

    def close_released(self) -> None:
        """Watch a resource again once someone has rolled its change back."""
        for change_id, incident in list(self._changes.items()):
            if self.responder.status(change_id) == "rolled_back":
                self._correlator.close(incident.scenario, incident.resource)
                del self._changes[change_id]
