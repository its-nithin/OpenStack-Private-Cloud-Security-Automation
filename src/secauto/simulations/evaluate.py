"""Runs simulations against the live lab and measures how the platform does."""

from __future__ import annotations

import contextlib
import logging
import queue
import statistics
import threading
import time
from collections.abc import Callable
from pathlib import Path

from secauto.engine import Response
from secauto.models import ArpRequest, Model
from secauto.runtime import Sensors, make_approvals, make_engine, make_responder
from secauto.settings import Settings
from secauto.simulations.attacks import Simulation
from secauto.simulations.lab import Lab

log = logging.getLogger(__name__)
SETTLE_SECONDS = 2.0
WARM_UP_SECONDS = 2.0
DETECT_TIMEOUT = 60.0
CONTROL_SECONDS = 25.0
CLOCK_SLACK_SECONDS = 1.0  # a steady stream's end is only known to within a few beats
SIMULATED_APPROVER = "simulated approver"

Range = tuple[float, float, float]


class Run(Model):
    name: str
    scenario: str
    attack: bool
    passed: bool
    status: str
    problem: str = ""
    findings: tuple[str, ...] = ()
    detect_seconds: float | None = None
    decide_seconds: float | None = None
    approval_wait_seconds: float | None = None
    contain_seconds: float | None = None
    """From the attack's first action until the attacker was first blocked."""

    @property
    def respond_seconds(self) -> float | None:
        """From detection until the attacker was blocked, without the wait for a person."""
        if self.contain_seconds is None or self.detect_seconds is None:
            return None
        return self.contain_seconds - self.detect_seconds - (self.approval_wait_seconds or 0)


class Summary(Model):
    name: str
    scenario: str
    attack: bool
    runs: int
    passed: int
    detect: Range | None
    decide: Range | None
    respond: Range | None
    contain: Range | None


class Evaluator:
    def __init__(
        self,
        settings: Settings,
        cloud,
        policies: Path,
        vm: str,
        approver_delay: float | None = 1.0,
        management_cidr: str | None = None,
        say: Callable[[str], None] = lambda _: None,
    ):
        self._settings = settings
        self._cloud = cloud
        self._policies = policies
        self._lab = Lab(settings, cloud, vm)
        self._approver_delay = approver_delay
        self._management_cidr = management_cidr
        self._say = say
        self._sensors = Sensors(settings)

    def __enter__(self) -> Evaluator:
        self._lab.reset()
        self._sensors.start()
        return self

    def __exit__(self, *_) -> None:
        self._sensors.close()
        self._lab.reset()

    def run(self, simulation: type[Simulation]) -> tuple[Run, Response | None]:
        attack = simulation(self._lab)
        run, response = self._run(attack)
        attack.stop()
        try:
            self._lab.reset()
        except Exception as error:
            log.exception("could not reset the lab after %s", attack.name)
            problem = f"could not reset the lab: {type(error).__name__}: {error}"
            run = run.model_copy(update={"passed": False, "status": "error", "problem": problem})
        return run, response

    def _run(self, attack: Simulation) -> tuple[Run, Response | None]:
        findings: dict[str, None] = {}
        try:
            self._settle()
            engine = self._make_engine(findings)
            attack.prepare()
            if early := self._warm_up(engine, WARM_UP_SECONDS):
                raise RuntimeError(f"{early[0].scenario} was reported before anything happened")
            if stale := [f for f in findings if not f.startswith("config:")]:
                raise RuntimeError(f"activity was left over from an earlier run: {', '.join(stale)}")
            findings.clear()
            self._say(f"{attack.name}: started")
            began = attack.start()
            if attack.attack:
                return self._attack(engine, attack, began, findings)
            return self._control(engine, attack, findings), None
        except Exception as error:
            log.exception("%s could not be completed", attack.name)
            problem = f"{type(error).__name__}: {error}"
            self._say(f"  result    error: {problem}")
            return Run(
                name=attack.name,
                scenario=attack.scenario,
                attack=attack.attack,
                passed=False,
                status="error",
                problem=problem,
                findings=tuple(findings),
            ), None

    def _make_engine(self, findings: dict[str, None]):
        return make_engine(
            self._settings,
            self._cloud,
            self._policies,
            self._management_cidr,
            on_finding=lambda f: self._note(findings, f),
            on_request=self._approve,
        )

    def _note(self, findings, finding) -> None:
        name = f"{finding.evidence}:{finding.kind}"
        if name not in findings:
            findings[name] = None
            self._say(f"  finding   {name} {finding.detail}")

    def _approve(self, request: str, incident, plan) -> None:
        self._say(f"  approval  needed for {plan.action} on {plan.vm}: secauto approve {request}")
        if self._approver_delay is not None:
            approvals = make_approvals(self._settings)
            threading.Timer(self._approver_delay, approvals.approve, (request, SIMULATED_APPROVER)).start()

    def _settle(self) -> None:
        """Discard what the sensors still report of the last run, until the VM falls quiet.

        After a scan is killed, the VM's kernel goes on looking for the hosts for a few seconds.
        """
        now = time.monotonic()
        quiet_at, give_up_at = now + SETTLE_SECONDS, now + 10 * SETTLE_SECONDS
        while (now := time.monotonic()) < min(quiet_at, give_up_at):
            with contextlib.suppress(queue.Empty):
                if isinstance(self._sensors.events.get(timeout=quiet_at - now), ArpRequest):
                    quiet_at = time.monotonic() + SETTLE_SECONDS

    def _warm_up(self, engine, seconds: float) -> list:
        """Let the platform see the scene before the attack starts."""
        return self._pump(engine, until=time.monotonic() + seconds)

    def _pump(self, engine, until: float, stop=lambda: False) -> list:
        incidents = []
        while time.monotonic() < until and not stop():
            try:
                incidents += engine.feed(self._sensors.events.get(timeout=0.1))
            except queue.Empty:
                continue
            if incidents:
                break
        return incidents

    def _control(self, engine, control: Simulation, findings) -> Run:
        incidents = self._pump(engine, until=time.monotonic() + CONTROL_SECONDS)
        problem = ""
        if incidents:
            problem = f"false alarm: {incidents[0].scenario}"
        elif control.problem:
            problem = control.problem
        elif not control.monitor.successes:
            problem = "the harmless activity never happened, so this proves nothing"
        self._say(f"  result    {problem or 'no incident, as expected'}")
        return Run(
            name=control.name,
            scenario=control.scenario,
            attack=False,
            passed=not problem,
            status="quiet" if not incidents else "incident",
            problem=problem,
            findings=tuple(findings),
        )

    def _attack(self, engine, attack: Simulation, began: float, findings) -> tuple[Run, Response | None]:
        common = {"name": attack.name, "scenario": attack.scenario, "attack": True}
        incidents = self._pump(engine, until=time.monotonic() + DETECT_TIMEOUT)
        if not incidents:
            self._say("  result    not detected")
            return Run(
                **common, passed=False, status="missed", problem="not detected", findings=tuple(findings)
            ), None
        incident = incidents[0]
        self._say(f"  incident  {incident.scenario} after {time.time() - began:.1f}s")

        response = engine.respond(incident)
        blocked = self._wait_blocked(attack) if response.status == "contained" else None
        times = response.times
        problem = response.reason
        if incident.scenario != attack.scenario:
            problem = f"detected as {incident.scenario}"
        elif attack.problem:
            problem = attack.problem
        elif response.status == "contained" and blocked is None:
            problem = "the attack still works"
        elif blocked and blocked < times["approved"] - CLOCK_SLACK_SECONDS:
            problem = "the attack stopped before the response, so the platform did not stop it"
        if response.change_id and response.status != "rolled_back":
            undone = make_responder(self._settings, self._cloud).rollback(response.change_id)
            if undone.status != "rolled_back":
                problem = problem or undone.reason
        approved = times.get("approved")
        run = Run(
            **common,
            passed=response.status == "contained" and not problem,
            status=response.status,
            problem=problem,
            findings=tuple(dict.fromkeys(f"{f.evidence}:{f.kind}" for f in incident.findings)),
            detect_seconds=times["detected"] - began,
            decide_seconds=times["decided"] - times["detected"] if "decided" in times else None,
            approval_wait_seconds=approved - times["decided"] if approved and response.approved_by else 0.0,
            contain_seconds=blocked - began if blocked else None,
        )
        self._say(
            f"  result    {response.status}"
            + (
                f": {problem}"
                if problem
                else f", attacker blocked after {run.contain_seconds:.1f}s, then rolled back"
            )
        )
        return run, response

    @staticmethod
    def _wait_blocked(attack: Simulation, timeout: float = 10) -> float | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if attack.monitor.blocked_at(time.time()):
                time.sleep(1.5)  # make sure it stays that way
                return attack.monitor.blocked_at(time.time())
            time.sleep(0.1)
        return None


def summarize(runs: list[Run]) -> list[Summary]:
    names = dict.fromkeys(r.name for r in runs)
    return [_summary([r for r in runs if r.name == name]) for name in names]


def _summary(runs: list[Run]) -> Summary:
    good = [r for r in runs if r.passed and r.attack]
    return Summary(
        name=runs[0].name,
        scenario=runs[0].scenario,
        attack=runs[0].attack,
        runs=len(runs),
        passed=sum(r.passed for r in runs),
        detect=_range([r.detect_seconds for r in good]),
        decide=_range([r.decide_seconds for r in good]),
        respond=_range([r.respond_seconds for r in good]),
        contain=_range([r.contain_seconds for r in good]),
    )


def _range(values: list[float | None]) -> Range | None:
    known = [v for v in values if v is not None]
    return (statistics.median(known), min(known), max(known)) if known else None
