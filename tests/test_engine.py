import threading
import time

import pytest
from fakes import FakeCloud

from secauto.approvals import ApprovalError, Approvals
from secauto.correlator import Correlator
from secauto.engine import Engine
from secauto.journal import Journal
from secauto.models import Decision, Evidence, Finding, Rule
from secauto.responder import Responder
from secauto.storage import Records

FINDINGS = [
    Finding(evidence=Evidence.HOST, kind="sustained_cpu", resource="victim", at=1),
    Finding(evidence=Evidence.NETWORK, kind="mining_protocol", resource="victim", at=2),
]


class Detector:
    """Passes findings straight through, so tests can feed them as events."""

    def feed(self, event):
        return [event]


class Policy:
    def __init__(self, **decision):
        self.decision = Decision(
            **{"allow": True, "action": "quarantine_vm", "requires_approval": True} | decision
        )

    def decide(self, incident, target):
        return self.decision


class Setup:
    def __init__(self, tmp_path):
        self.cloud = FakeCloud()
        self.cloud.add_group("open", Rule(id="r", group_id="open", direction="ingress", ethertype="IPv4"))
        self.cloud.add_group("other")
        self.cloud.add_vm("victim", ["open"])
        self.approvals = Approvals(tmp_path / "approvals", ttl=5)
        self.journal = Journal(tmp_path / "journal")
        self.incidents = Records(tmp_path / "incidents")
        self.management = True

    def engine(self, policy=None, contained=lambda plan: True, on_request=None):
        responder = Responder(self.cloud, self.journal, lambda vm: self.management, "10.30.0.1/32", [])
        return Engine(
            [Detector()],
            Correlator(),
            policy or Policy(),
            self.approvals,
            self.incidents,
            responder,
            contained,
            on_request=on_request,
            poll=0.01,
        )

    @property
    def groups(self):
        return self.cloud.vm("victim").ports[0].group_ids


@pytest.fixture
def setup(tmp_path):
    return Setup(tmp_path)


def incident(engine):
    (found,) = [i for f in FINDINGS for i in engine.feed(f)]
    return found


def test_an_approved_response_is_contained(setup):
    engine = setup.engine(on_request=lambda r, i, p: setup.approvals.approve(r, "alice"))
    response = engine.respond(incident(engine))
    assert (response.status, response.approved_by) == ("contained", "alice")
    assert setup.groups != ("open",)
    times = response.times
    assert times["detected"] <= times["decided"] <= times["approved"] <= times["applied"] <= times["verified"]


def test_nothing_changes_while_waiting_for_approval(setup):
    asked = threading.Event()
    engine = setup.engine(on_request=lambda *_: asked.set())
    found, responses = incident(engine), []
    thread = threading.Thread(target=lambda: responses.append(engine.respond(found)))
    thread.start()
    assert asked.wait(2)
    time.sleep(0.05)
    assert setup.groups == ("open",) and not responses
    setup.approvals.approve(setup.approvals.pending()[0]["id"], "alice")
    thread.join(2)
    assert responses[0].status == "contained"


@pytest.mark.parametrize(
    "policy, status",
    [
        (Policy(allow=False, reasons=("VM victim is protected",)), "refused"),
    ],
)
def test_refused_responses_change_nothing(setup, policy, status):
    engine = setup.engine(policy)
    response = engine.respond(incident(engine))
    assert (response.status, response.reason) == (status, "VM victim is protected")
    assert setup.groups == ("open",) and setup.approvals.pending() == []


def test_denied_and_expired_approvals_change_nothing(setup, tmp_path):
    engine = setup.engine(on_request=lambda r, i, p: setup.approvals.deny(r, "bob"))
    assert engine.respond(incident(engine)).status == "denied"
    setup.approvals = Approvals(tmp_path / "short", ttl=0.05)
    engine = setup.engine()
    assert engine.respond(incident(engine)).status == "expired"
    assert setup.groups == ("open",)


def test_actions_that_need_no_approval_run_at_once(setup):
    engine = setup.engine(Policy(requires_approval=False))
    response = engine.respond(incident(engine))
    assert (response.status, response.approved_by) == ("contained", None)


def test_a_change_after_approval_asks_again(setup):
    requests = []

    def on_request(request, incident, plan):
        requests.append(request)
        if len(requests) == 1:
            setup.cloud.set_port_groups(setup.cloud.vm("victim").ports[0].id, ["other"])
        setup.approvals.approve(request, "alice")

    engine = setup.engine(on_request=on_request)
    assert engine.respond(incident(engine)).status == "contained"
    assert len(requests) == 2


def test_lost_management_access_is_reported_as_rolled_back(setup):
    setup.management = False
    engine = setup.engine(Policy(requires_approval=False))
    response = engine.respond(incident(engine))
    assert response.status == "rolled_back" and setup.groups == ("open",)


@pytest.mark.parametrize("answer", [False, None])
def test_containment_is_not_claimed_without_proof(setup, answer):
    engine = setup.engine(Policy(requires_approval=False), contained=lambda plan: answer)
    assert engine.respond(incident(engine)).status == "not_confirmed"


def test_unexpected_errors_are_reported_not_raised(setup):
    engine = setup.engine(Policy(requires_approval=False, action="nonsense"))
    response = engine.respond(incident(engine))
    assert response.status == "failed" and "unknown action" in response.reason


def test_after_a_manual_rollback_a_new_attack_is_seen(setup):
    engine = setup.engine(Policy(requires_approval=False))
    response = engine.respond(incident(engine))
    assert [i for f in FINDINGS for i in engine.feed(f)] == []
    engine.responder.rollback(response.change_id)
    engine.close_released()
    assert len([i for f in FINDINGS for i in engine.feed(f)]) == 1


class Killed(BaseException):
    """Stands in for the process dying: nothing after it runs."""


def killed(*_):
    raise Killed


def test_an_attack_is_not_forgotten_when_the_platform_dies_waiting_for_approval(setup):
    engine = setup.engine(on_request=killed)
    found = incident(engine)
    with pytest.raises(Killed):
        engine.respond(found)
    assert setup.engine().unfinished() == [found]


def test_an_attack_is_not_forgotten_when_the_platform_dies_during_a_change(setup):
    engine = setup.engine(Policy(requires_approval=False))
    found = incident(engine)
    engine.responder._probe = killed
    with pytest.raises(Killed):
        engine.respond(found)
    restarted = setup.engine(on_request=lambda r, i, p: setup.approvals.approve(r, "alice"))
    assert [r.status for r in restarted.responder.recover()] == ["rolled_back"]
    assert setup.groups == ("open",)
    (again,) = restarted.unfinished()
    assert restarted.respond(again, resumed=True).status == "contained"
    assert restarted.unfinished() == []


@pytest.mark.parametrize("policy", [Policy(requires_approval=False), Policy(allow=False)])
def test_a_finished_response_is_not_repeated(setup, policy):
    engine = setup.engine(policy)
    engine.respond(incident(engine))
    assert setup.engine().unfinished() == []


def test_a_resumed_response_always_needs_a_person(setup):
    """Its evidence is from before the restart, so even an automatic response must wait."""
    asked = []

    def on_request(request, incident, plan):
        asked.append(request)
        setup.approvals.deny(request, "bob")

    engine = setup.engine(Policy(requires_approval=False), on_request=on_request)
    assert engine.respond(incident(engine), resumed=True).status == "denied"
    assert asked and setup.groups == ("open",)


def test_requests_from_before_a_restart_are_cancelled(setup):
    engine = setup.engine(on_request=killed)
    with pytest.raises(Killed):
        engine.respond(incident(engine))
    (old,) = setup.approvals.pending()
    setup.engine().unfinished()
    assert setup.approvals.pending() == []
    with pytest.raises(ApprovalError, match="denied"):
        setup.approvals.approve(old["id"], "alice")


def test_stopping_waits_for_a_change_in_progress_and_allows_no_more(setup):
    engine = setup.engine(Policy(requires_approval=False))
    changing, finish = threading.Event(), threading.Event()

    def probe(vm):
        changing.set()
        finish.wait(2)
        return True

    engine.responder._probe = probe
    found = incident(engine)
    worker = threading.Thread(target=engine.respond, args=(found,), daemon=True)
    worker.start()
    assert changing.wait(2)
    threading.Timer(0.1, finish.set).start()
    engine.responder.stop()
    assert setup.journal.all()[0]["status"] == "applied"


def test_an_attack_that_was_already_contained_is_not_raised_again(setup):
    engine = setup.engine(Policy(requires_approval=False), contained=killed)
    with pytest.raises(Killed):
        engine.respond(incident(engine))
    restarted = setup.engine()
    assert restarted.responder.recover() == []
    assert restarted.unfinished() == []
    assert setup.groups != ("open",)
