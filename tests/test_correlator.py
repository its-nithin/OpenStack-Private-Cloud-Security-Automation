import pytest

from secauto.correlator import SCENARIOS, Correlator
from secauto.models import Evidence, Finding

ATTACKER = "10.30.0.66"


def finding(evidence, kind, at=0.0, key=None, resource="victim"):
    return Finding(evidence=evidence, kind=kind, at=at, key=key, resource=resource)


def ssh(at=0.0, host_key=ATTACKER, net_key=ATTACKER):
    return [
        finding(Evidence.CONFIG, "ssh_open_to_world", at),
        finding(Evidence.NETWORK, "ssh_connection_burst", at + 1, net_key),
        finding(Evidence.HOST, "ssh_login_after_failures", at + 2, host_key),
    ]


def add(correlator, findings):
    return [i for f in findings for i in correlator.add(f)]


def test_all_three_ssh_findings_make_one_incident():
    (incident,) = add(Correlator(), ssh())
    assert (incident.scenario, incident.resource, incident.key) == ("ssh_bruteforce", "victim", ATTACKER)
    assert {f.kind for f in incident.findings} == {
        "ssh_open_to_world",
        "ssh_connection_burst",
        "ssh_login_after_failures",
    }


@pytest.mark.parametrize("missing", [0, 1, 2])
def test_any_missing_finding_means_no_incident(missing):
    findings = ssh()
    del findings[missing]
    assert add(Correlator(), findings) == []


def test_findings_about_different_addresses_do_not_combine():
    assert add(Correlator(), ssh(net_key="10.9.9.9")) == []


def test_findings_about_different_vms_do_not_combine():
    findings = ssh()
    findings[0] = findings[0].model_copy(update={"resource": "peer"})
    assert add(Correlator(), findings) == []


def test_findings_far_apart_in_time_do_not_combine():
    findings = ssh()
    findings[2] = findings[2].model_copy(update={"at": 900.0})
    assert add(Correlator(window=120), findings) == []


def test_a_continuing_attack_does_not_open_a_second_incident():
    correlator = Correlator()
    assert len(add(correlator, ssh() + ssh(5) + ssh(20))) == 1


def test_a_new_attack_after_closing_opens_a_new_incident():
    correlator = Correlator()
    add(correlator, ssh())
    correlator.close("ssh_bruteforce", "victim")
    assert add(correlator, ssh(5)[1:2]) == []  # evidence from before the close is gone
    assert len(add(correlator, ssh(10))) == 1


def test_every_scenario_needs_evidence_from_outside_the_vm():
    assert len(SCENARIOS) == 6
    for scenario in SCENARIOS:
        types = {evidence for evidence, _ in scenario.needs}
        assert len(types) >= 2 and types != {Evidence.HOST}
