"""Command line: secauto <command>."""

from __future__ import annotations

import argparse
import getpass
import logging
import queue
import sys
import threading
import time
from pathlib import Path

from secauto.approvals import ApprovalError
from secauto.journal import Journal
from secauto.responder import ResponseError
from secauto.runtime import Sensors, make_approvals, make_cloud, make_engine, make_responder
from secauto.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secauto", description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config" / "lab.yaml")
    parser.add_argument("--policies", type=Path, default=ROOT / "policies")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("watch", help="detect and respond until stopped")
    commands.add_parser("pending", help="list responses waiting for approval")
    for name in ("approve", "deny"):
        commands.add_parser(name, help=f"{name} a response").add_argument("request")
    commands.add_parser("changes", help="list changes the platform made")
    commands.add_parser("rollback", help="undo a change").add_argument("change")
    simulate = commands.add_parser("simulate", help="run one attack or control on the lab")
    simulate.add_argument("name", help="a simulation, or 'list'")
    simulate.add_argument(
        "--wait-for-person",
        action="store_true",
        help="wait for 'secauto approve' instead of approving automatically",
    )
    simulate.add_argument(
        "--break-management",
        action="store_true",
        help="give the quarantine a wrong management address, to show the rollback",
    )
    attack = commands.add_parser("attack", help="run one attack for 'secauto watch' to deal with")
    attack.add_argument("name")
    evaluate = commands.add_parser("evaluate", help="run every attack and control, and report timings")
    evaluate.add_argument("--repeat", type=int, default=3)
    evaluate.add_argument("--output", type=Path, help="write a Markdown report here, and JSON next to it")
    arguments = parser.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    settings = Settings.load(arguments.config)
    try:
        return globals()[f"_{arguments.command}"](settings, arguments)
    except (ApprovalError, ResponseError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def _say(text: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)


def _watch(settings: Settings, arguments) -> int:
    cloud = make_cloud(settings)
    engine = make_engine(
        settings,
        cloud,
        arguments.policies,
        on_request=lambda r, i, p: _say(
            f"APPROVAL NEEDED: {p.action} on {p.vm} ({i.scenario}): secauto approve {r}"
        ),
    )
    for result in engine.responder.recover():
        _say(f"unfinished change {result.change_id}: {result.status}")

    def respond(incident, resumed=False):
        response = engine.respond(incident, resumed)
        _say(f"{incident.scenario} on {incident.resource}: {response.status} {response.reason}")

    def start(*incident):
        # A daemon thread, so that waiting for an approval does not hold up Ctrl+C.
        threading.Thread(target=respond, args=incident, daemon=True).start()

    for incident in engine.unfinished():
        _say(f"INCIDENT from before the restart: {incident.scenario} on {incident.resource}")
        start(incident, True)
    sensors = Sensors(settings)
    sensors.start()
    _say(f"watching {', '.join(settings.vms)}")

    check = 0.0
    try:
        while True:
            if time.monotonic() > check:
                engine.close_released()
                check = time.monotonic() + 5
            try:
                event = sensors.events.get(timeout=1)
            except queue.Empty:
                continue
            for incident in engine.feed(event):
                _say(f"INCIDENT: {incident.scenario} on {incident.resource}")
                start(incident)
    finally:
        engine.responder.stop()
        sensors.close()


def _pending(settings: Settings, _arguments) -> int:
    for request in make_approvals(settings).pending():
        print(f"{request['id']}  {request['summary']}  ({request['expires_at'] - time.time():.0f}s left)")
    return 0


def _approve(settings: Settings, arguments) -> int:
    make_approvals(settings).approve(arguments.request, getpass.getuser())
    return 0


def _deny(settings: Settings, arguments) -> int:
    make_approvals(settings).deny(arguments.request, getpass.getuser())
    return 0


def _changes(settings: Settings, _arguments) -> int:
    for change in Journal(settings.state_dir / "journal").all():
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(change["created_at"]))
        print(f"{change['id']}  {when}  {change['action']} on {change['vm']}: {change['status']}")
    return 0


def _rollback(settings: Settings, arguments) -> int:
    result = make_responder(settings, make_cloud(settings)).rollback(arguments.change)
    print(f"{result.status}: {result.reason}")
    return 0 if result.status == "rolled_back" else 1


def _simulate(settings: Settings, arguments) -> int:
    from secauto.simulations.attacks import ATTACKS, CONTROLS
    from secauto.simulations.evaluate import Evaluator

    known = {s.name: s for s in [*ATTACKS, *CONTROLS]}
    if arguments.name not in known:
        print("\n".join(known))
        return 0 if arguments.name == "list" else 1
    with Evaluator(
        settings,
        make_cloud(settings),
        arguments.policies,
        settings.simulation.vms[0],
        approver_delay=None if arguments.wait_for_person else 1.0,
        management_cidr="192.0.2.1/32" if arguments.break_management else None,
        say=_say,
    ) as evaluator:
        run, _ = evaluator.run(known[arguments.name])
    print(run.model_dump_json(indent=2))
    return 0 if run.passed or (arguments.break_management and run.status == "rolled_back") else 1


def _attack(settings: Settings, arguments) -> int:
    from secauto.simulations.attacks import ATTACKS
    from secauto.simulations.lab import Lab

    known = {a.name: a for a in ATTACKS}
    if arguments.name not in known:
        print("\n".join(known))
        return 1
    lab = Lab(settings, make_cloud(settings), settings.simulation.vms[0])
    lab.reset()
    attack = known[arguments.name](lab)
    attack.prepare()
    began = attack.start()
    _say(f"{attack.name}: started")
    working = False
    try:
        while time.time() - began < settings.policy.approval_ttl:
            if attack.monitor.successes and not working:
                working = True
                _say("the attack is working")
            if blocked := attack.monitor.blocked_at(time.time()):
                _say(f"the attack was blocked after {blocked - began:.1f}s")
                return 0
            time.sleep(0.2)
        _say("the attack was not blocked")
        return 1
    finally:
        attack.stop()


def _evaluate(settings: Settings, arguments) -> int:
    from secauto.simulations.attacks import ATTACKS, CONTROLS
    from secauto.simulations.evaluate import Evaluator, summarize
    from secauto.simulations.report import markdown, save

    runs = []
    cloud = make_cloud(settings)
    with Evaluator(settings, cloud, arguments.policies, settings.simulation.vms[0], say=_say) as evaluator:
        for _ in range(arguments.repeat):
            for simulation in [*ATTACKS, *CONTROLS]:
                runs.append(evaluator.run(simulation)[0])
                if arguments.output:
                    save(arguments.output, runs)
    print(markdown(summarize(runs), runs))
    return 0 if all(r.passed for r in runs) else 1
