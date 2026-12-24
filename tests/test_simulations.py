from pathlib import Path

import pytest

from secauto.correlator import SCENARIOS
from secauto.settings import Settings
from secauto.simulations.attacks import ATTACKS, CONTROLS
from secauto.simulations.evaluate import Run, summarize
from secauto.simulations.lab import Lab, NotAllowed
from secauto.simulations.monitor import Monitor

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
