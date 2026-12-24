import json
import shutil
import stat
from pathlib import Path

import pytest

from secauto.models import Evidence, Finding, Incident
from secauto.policy import PolicyEngine

POLICIES = Path(__file__).parents[1] / "policies"
CONTEXT = {"allowed_projects": ["lab"], "protected": {"vms": [], "users": [], "groups": []}}
TARGET = {
    "project_id": "lab",
    "vm_id": "1",
    "vm_name": "victim",
    "user_id": None,
    "group_ids": [],
    "group_names": [],
    "shared_rule": False,
}
INCIDENT = Incident(
    scenario="ssh_bruteforce",
    resource="victim",
    key=None,
    at=0,
    findings=(
        Finding(evidence=Evidence.HOST, kind="a", resource="victim", at=0),
        Finding(evidence=Evidence.NETWORK, kind="b", resource="victim", at=0),
    ),
)
needs_opa = pytest.mark.skipif(not shutil.which("opa"), reason="opa is not installed")


def script(tmp_path, body):
    path = tmp_path / "opa"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


@needs_opa
def test_real_policy_allows_quarantine_with_approval():
    decision = PolicyEngine(POLICIES, CONTEXT).decide(INCIDENT, TARGET)
    assert (decision.allow, decision.action, decision.requires_approval) == (True, "quarantine_vm", True)


@pytest.mark.parametrize(
    "body",
    [
        "exit 1",
        "echo not json",
        "echo '{}'",
        """echo '{"result":[{"expressions":[{"value":"yes"}]}]}'""",
        """echo '{"result":[{"expressions":[{"value":{"allow":"true","action":"quarantine_vm"}}]}]}'""",
        "sleep 5",
    ],
)
def test_any_policy_failure_refuses(tmp_path, body):
    engine = PolicyEngine(POLICIES, CONTEXT, opa=script(tmp_path, body), timeout=0.5)
    decision = engine.decide(INCIDENT, TARGET)
    assert not decision.allow and decision.requires_approval
    assert "policy engine" in decision.reasons[0]


def test_missing_policy_engine_refuses():
    assert not PolicyEngine(POLICIES, CONTEXT, opa="/no/such/opa").decide(INCIDENT, TARGET).allow


def test_policy_sees_the_evidence_types_and_target(tmp_path):
    seen = tmp_path / "input.json"
    PolicyEngine(POLICIES, CONTEXT, opa=script(tmp_path, f"cat > {seen}; exit 1")).decide(INCIDENT, TARGET)
    sent = json.loads(seen.read_text())
    assert sent["incident"]["evidence"] == ["host", "network"]
    assert sent["target"] == TARGET and sent["context"] == CONTEXT
