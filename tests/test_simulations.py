import json
import queue
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from secauto.correlator import SCENARIOS
from secauto.engine import Response
from secauto.models import ArpRequest, Evidence, Finding, Incident
from secauto.settings import Settings
from secauto.simulations.attacks import ATTACKS, CONTROLS, Simulation, StolenCredentialOpensSsh
from secauto.simulations.evaluate import Evaluator, Run, summarize
from secauto.simulations.lab import Lab, NotAllowed, wait_for_quiet
from secauto.simulations.monitor import Monitor
from secauto.simulations.report import markdown, save

SETTINGS = Settings.load(Path(__file__).parents[1] / "config" / "lab.yaml")


def test_two_attacks_and_one_control_for_every_scenario():
    names = sorted(s.name for s in SCENARIOS)
    assert sorted(a.scenario for a in ATTACKS) == sorted(names * 2)
    assert sorted(c.scenario for c in CONTROLS) == names
    assert len({s.name for s in [*ATTACKS, *CONTROLS]}) == 18


@pytest.mark.parametrize("vm", ["lab-vm", "peer", "production-db"])
def test_attacks_refuse_targets_that_are_not_listed(vm):
    with pytest.raises(NotAllowed):
        Lab(SETTINGS, cloud=None, vm=vm)


def test_blocked_at_is_the_start_of_the_first_failure_after_the_last_success():
    monitor = Monitor()
    monitor.failure(1)  # failures before the attack ever worked do not count
    monitor.success(2)
    monitor.failure(3)
    monitor.success(4)
    assert monitor.blocked_at(now=100) is None
    monitor.failure(5)
    monitor.failure(6)
    assert monitor.blocked_at(now=100) == 5


def test_silence_counts_as_blocked_only_after_several_missed_beats():
    monitor = Monitor(beat=0.2)
    monitor.success(10)
    assert monitor.blocked_at(now=10.5) is None
    assert monitor.blocked_at(now=12) == pytest.approx(10.2)


def test_an_attack_that_never_worked_was_never_blocked():
    assert Monitor(beat=0.2).blocked_at(now=100) is None


def run(name="a", detect=1.0, contain=3.0, wait=1.0, **extra):
    return Run(
        name=name,
        scenario="s",
        attack=True,
        passed=contain is not None,
        status="contained",
        detect_seconds=detect,
        decide_seconds=0.1,
        approval_wait_seconds=wait,
        contain_seconds=contain,
        **extra,
    )


def test_summary_reports_median_range_and_misses():
    (row,) = summarize([run(detect=1), run(detect=2), run(detect=9), run(detect=None, contain=None)])
    assert (row.runs, row.passed) == (4, 3)
    assert row.detect == (2, 1, 9)


def test_response_time_excludes_waiting_for_a_person():
    assert run(detect=1.0, contain=5.0, wait=3.0).respond_seconds == pytest.approx(1.0)


def test_a_stopped_listener_frees_its_port_at_once():
    lab = SimpleNamespace(attacker="127.0.0.1")
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    for _ in range(3):
        simulation = Simulation(lab)
        simulation.listen(port, lambda data: None)
        with socket.create_connection(("127.0.0.1", port)):
            time.sleep(0.05)
            simulation.stop()


def evaluator_with(make_engine):
    evaluator = Evaluator.__new__(Evaluator)
    evaluator._lab = SimpleNamespace(reset=lambda: None)
    evaluator._say = lambda text: None
    evaluator._settle = lambda: None
    evaluator._make_engine = make_engine
    return evaluator


@pytest.mark.parametrize("finding, status", [("network:internal_scan", "error"), ("config:x", "missed")])
def test_activity_left_from_an_earlier_run_spoils_the_next(finding, status):
    """Only configuration, which is part of the scene, may be noticed before the attack starts."""

    class Quiet(Simulation):
        name, scenario = "quiet", "ssh_bruteforce"

        def begin(self):
            pass

    noticed = {}

    def make_engine(findings):
        noticed["findings"] = findings

    def warm_up(engine, seconds):
        noticed["findings"][finding] = None
        return []

    evaluator = evaluator_with(make_engine)
    evaluator._warm_up = warm_up
    evaluator._pump = lambda *args, **kwargs: []
    run, _ = evaluator.run(Quiet)
    assert run.status == status


def test_a_crash_is_a_failed_run_not_the_end_of_the_evaluation():
    class Broken(Simulation):
        name, scenario = "broken", "ssh_bruteforce"

        def prepare(self):
            raise OSError("no such thing")

    run, _ = evaluator_with(lambda findings: None).run(Broken)
    assert (run.passed, run.status, run.problem) == (False, "error", "OSError: no such thing")


def test_the_report_shows_detection_decision_and_containment():
    runs = [run()]
    text = markdown(summarize(runs), runs)
    assert "simulated approver" in text and "{" not in text
    assert "| Detected after | Decided in |" in text
    assert "| 1.0 (1.0 to 1.0) | 0.1 (0.1 to 0.1) |" in text


def attack_result(blocked, attack_problem="", status="contained"):
    """Run `_attack` with a scripted engine: detected at 10, approved at 12."""
    findings = (
        Finding(evidence=Evidence.CONFIG, kind="open", resource="victim", at=9),
        Finding(evidence=Evidence.NETWORK, kind="visit", resource="victim", at=10),
    )
    incident = Incident(scenario="ssh_bruteforce", resource="victim", key=None, at=10, findings=findings)
    times = {"detected": 10.0, "decided": 10.5, "approved": 12.0, "applied": 14.0, "verified": 15.0}
    response = Response(incident=incident, status=status, approved_by="x", times=times)
    evaluator = evaluator_with(None)
    evaluator._pump = lambda *args, **kwargs: [incident]
    evaluator._wait_blocked = lambda attack: blocked
    attack = SimpleNamespace(name="a", scenario="ssh_bruteforce", problem=attack_problem)
    return evaluator._attack(SimpleNamespace(respond=lambda i: response), attack, 9.5, {})[0]


def test_a_contained_attack_passes_and_keeps_all_its_evidence():
    result = attack_result(blocked=12.5)
    assert result.passed
    assert result.findings == ("config:open", "network:visit")


def test_an_attack_that_died_before_the_response_does_not_count():
    result = attack_result(blocked=10.2)
    assert not result.passed and "before" in result.problem


def test_an_attack_that_could_not_do_its_job_does_not_count():
    result = attack_result(blocked=12.5, attack_problem="the change was refused")
    assert not result.passed and result.problem == "the change was refused"


def test_unexpected_errors_inside_an_attack_are_kept():
    class Wrong(Simulation):
        name = "wrong"

        def begin(self):
            raise RuntimeError("an outsider got in")

    attack = Wrong(None)
    attack._run()
    assert attack.problem == "RuntimeError: an outsider got in"


def test_a_failed_reset_is_a_failed_run():
    class Quiet(Simulation):
        name, scenario = "quiet", "ssh_bruteforce"

    def reset():
        raise OSError("the lab is gone")

    evaluator = evaluator_with(lambda findings: None)
    evaluator._lab = SimpleNamespace(reset=reset)
    evaluator._warm_up = lambda *args: []
    evaluator._pump = lambda *args, **kwargs: []
    result, _ = evaluator.run(Quiet)
    assert (result.passed, result.status) == (False, "error") and "the lab is gone" in result.problem


def test_results_are_saved_after_every_run(tmp_path):
    output = tmp_path / "new" / "folder" / "report.md"
    save(output, [run()])
    save(output, [run(), run(detect=2.0)])
    assert len(json.loads(output.with_suffix(".json").read_text())) == 2
    assert "| a | 2/2 |" in output.read_text()


def stolen_credential(logins, rounds=4):
    """The attacker's loop. The first token dies after one use, and later ones keep working."""
    lab = SimpleNamespace(
        run=lambda command: "clouds: {webapp: {auth: {}}}", credential=SimpleNamespace(path="x")
    )
    attack = StolenCredentialOpensSsh(lab)
    attack.change = lambda token: None
    turns, used = iter([False] * rounds + [True]), []
    attack._stop = SimpleNamespace(wait=lambda seconds: next(turns), is_set=lambda: False)

    def login(auth):
        answer = logins.pop(0) if logins else None
        if answer is None:
            raise PermissionError("login refused")
        return answer

    def neutron(token, method, path):
        used.append(token)
        return (401 if token == "first" and len(used) > 1 else 200), {}

    attack._token, attack._neutron = login, neutron
    attack.begin()
    return attack.monitor


def test_a_thief_whose_token_dies_logs_in_again():
    assert stolen_credential(logins=["first", "second"]).blocked_at(now=time.time()) is None


def test_a_thief_is_blocked_once_token_and_login_both_fail():
    assert stolen_credential(logins=["first"]).blocked_at(now=time.time()) is not None


def test_a_refused_login_is_an_error_not_an_empty_token():
    attack = StolenCredentialOpensSsh(SimpleNamespace())
    attack._request = lambda *args: (401, {})
    auth = {"auth_url": "http://x:5000", "application_credential_id": "", "application_credential_secret": ""}
    with pytest.raises(PermissionError):
        attack._token(auth)


def test_settling_waits_until_the_vm_stops_looking_for_hosts(monkeypatch):
    monkeypatch.setattr("secauto.simulations.evaluate.SETTLE_SECONDS", 0.2)
    events = queue.Queue()
    evaluator = Evaluator.__new__(Evaluator)
    evaluator._sensors = SimpleNamespace(events=events)

    def retries():
        for _ in range(4):
            events.put(ArpRequest(at=0, vm="victim", target="192.168.50.9"))
            time.sleep(0.1)

    began = time.monotonic()
    threading.Thread(target=retries).start()
    evaluator._settle()
    assert 0.45 < time.monotonic() - began < 1
    assert events.empty()


@pytest.mark.parametrize(
    "remote, state, busy",
    [
        ("42001E0A:0D05", "04", True),  # a killed miner's last data, still being sent again
        ("42001E0A:0D05", "01", True),
        ("8E32A8C0:0016", "02", True),
        ("01001E0A:CD38", "01", False),  # the operator, and the host sensor
        ("00000000:0000", "0A", False),  # listening
        ("42001E0A:0D05", "06", False),  # finished, just being remembered
    ],
)
def test_a_reset_vm_has_no_connections_left_but_the_operators(tmp_path, remote, state, busy):
    table = tmp_path / "tcp"
    table.write_text(f"  sl  local_address rem_address   st\n   0: A732A8C0:0016 {remote} {state} 0:0\n")
    command = wait_for_quiet("10.30.0.1", tries=1, table=str(table))
    done = subprocess.run(["sh", "-c", command], capture_output=True, text=True)
    assert (done.stdout.strip() == "quiet") is not busy
