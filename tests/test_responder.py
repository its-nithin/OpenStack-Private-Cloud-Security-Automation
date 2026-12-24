import pytest
from fakes import FakeCloud

from secauto.journal import Journal
from secauto.models import Evidence, Finding, Incident, Rule
from secauto.responder import PlanChanged, Responder, ResponseError

MGMT = "10.30.0.1/32"


def rule(id, group="open", low=22, prefix="0.0.0.0/0", direction="ingress", protocol="tcp"):
    return Rule(
        id=id,
        group_id=group,
        direction=direction,
        ethertype="IPv4",
        protocol=protocol,
        port_min=low,
        port_max=low,
        remote_ip_prefix=prefix,
    )


@pytest.fixture
def cloud():
    cloud = FakeCloud()
    cloud.add_group(
        "open",
        rule("r-ssh"),
        rule("r-admin", low=8080),
        Rule(id="r-out", group_id="open", direction="egress", ethertype="IPv4"),
    )
    cloud.add_group("extra", rule("r-web", "extra", low=80))
    cloud.add_vm("victim", ["open"], ["open", "extra"])
    return cloud


@pytest.fixture
def make(cloud, tmp_path):
    def build(probe=lambda vm: True):
        return Responder(
            cloud,
            Journal(tmp_path / "journal"),
            management_probe=probe,
            management_cidr=MGMT,
            internal=["192.168.50.0/24"],
        )

    return build


def incident(**detail):
    return Incident(
        scenario="s",
        resource="victim",
        key=None,
        at=0,
        findings=(Finding(evidence=Evidence.CONFIG, kind="k", resource="victim", at=0, detail=detail),),
    )


def groups(cloud):
    return [tuple(sorted(p.group_ids)) for p in cloud.vm("victim").ports]


def shape(rules):
    return {(r.direction, r.protocol, r.port_min, r.remote_ip_prefix) for r in rules}


ORIGINAL = [("open",), ("extra", "open")]


def test_quarantine_replaces_the_groups_on_every_port(cloud, make):
    responder = make()
    result = responder.execute(responder.plan(incident(), "quarantine_vm"))
    assert result.status == "applied"
    (first,), (second,) = groups(cloud)
    assert first == second
    assert shape(cloud.rules([first])) == {("ingress", "tcp", 22, MGMT)}


def test_restrict_outbound_keeps_inbound_and_allows_nothing_out(cloud, make):
    responder = make()
    responder.execute(responder.plan(incident(), "restrict_outbound"))
    applied = cloud.rules(groups(cloud)[1])
    assert {r.port_min for r in applied} == {22, 80, 8080}
    assert all(r.direction == "ingress" for r in applied)


def test_restrict_lateral_allows_out_everywhere_except_internal(cloud, make):
    import ipaddress as ip

    responder = make()
    responder.execute(responder.plan(incident(), "restrict_lateral"))
    out = [
        ip.ip_network(r.remote_ip_prefix) for r in cloud.rules(groups(cloud)[0]) if r.direction == "egress"
    ]
    assert not any(ip.ip_address("192.168.50.142") in n for n in out)
    assert any(ip.ip_address("192.168.51.1") in n for n in out)
    assert any(ip.ip_address("8.8.8.8") in n for n in out)


def test_restrict_lateral_never_allows_more_than_before(cloud, make):
    cloud.groups["open"]["r-out"] = rule("r-out", low=443, prefix="203.0.113.0/24", direction="egress")
    responder = make()
    responder.execute(responder.plan(incident(), "restrict_lateral"))
    out = [r for r in cloud.rules(groups(cloud)[0]) if r.direction == "egress"]
    assert [(r.remote_ip_prefix, r.port_min) for r in out] == [("203.0.113.0/24", 443)]


def test_ports_do_not_gain_each_others_access(cloud, make):
    responder = make()
    responder.execute(responder.plan(incident(), "restrict_outbound"))
    first, second = groups(cloud)
    assert {r.port_min for r in cloud.rules(first)} == {22, 8080}
    assert {r.port_min for r in cloud.rules(second)} == {22, 80, 8080}


def test_groups_with_remote_group_rules_keep_them(cloud, make):
    cloud.groups["extra"]["r-peer"] = Rule(
        id="r-peer", group_id="extra", direction="ingress", ethertype="IPv4", remote_group_id="extra"
    )
    responder = make()
    responder.execute(responder.plan(incident(), "restrict_outbound"))
    assert "extra" in {r.remote_group_id for r in cloud.rules(groups(cloud)[1])}


def test_lost_management_access_restores_everything(cloud, make):
    responder = make(probe=lambda vm: False)
    result = responder.execute(responder.plan(incident(), "quarantine_vm"))
    assert result.status == "rolled_back"
    assert "management" in result.reason
    assert groups(cloud) == ORIGINAL
    assert set(cloud.groups) == {"open", "extra"}  # the incident's group is gone


def test_a_crashing_probe_counts_as_lost_access(cloud, make):
    def probe(vm):
        raise OSError("boom")

    responder = make(probe)
    assert responder.execute(responder.plan(incident(), "quarantine_vm")).status == "rolled_back"
    assert groups(cloud) == ORIGINAL


def test_failure_on_the_second_port_restores_the_first(cloud, make):
    responder = make()
    plan = responder.plan(incident(), "quarantine_vm")
    cloud.fail_on = f"set_port_groups:{cloud.vm('victim').ports[1].id}"
    # The failure also hits the restore of that port, which never changed. The first must be back.
    result = responder.execute(plan)
    assert groups(cloud) == ORIGINAL
    assert result.status in {"rolled_back", "rollback_failed"}


def test_state_is_on_disk_before_the_first_change(cloud, make, tmp_path):
    responder = make()
    plan = responder.plan(incident(), "quarantine_vm")
    cloud.fail_on = "create_group"
    responder.execute(plan)
    (record,) = Journal(tmp_path / "journal").all()
    assert [p["group_ids"] for p in record["original"]["ports"]] == [["open"], ["extra", "open"]]


def test_a_crash_midway_is_repaired_at_the_next_start(cloud, make, tmp_path):
    responder = make()

    class Crash(BaseException):
        pass

    def probe(vm):
        raise Crash

    crashing = make(probe)
    with pytest.raises(Crash):
        crashing.execute(crashing.plan(incident(), "quarantine_vm"))
    assert groups(cloud) != ORIGINAL
    assert [r.status for r in responder.recover()] == ["rolled_back"]
    assert groups(cloud) == ORIGINAL
    assert responder.recover() == []


def test_verified_changes_are_left_alone_by_recovery(cloud, make):
    responder = make()
    responder.execute(responder.plan(incident(), "quarantine_vm"))
    assert responder.recover() == []
    assert groups(cloud) != ORIGINAL


def test_manual_rollback_releases_the_vm(cloud, make):
    responder = make()
    result = responder.execute(responder.plan(incident(), "quarantine_vm"))
    assert responder.rollback(result.change_id).status == "rolled_back"
    assert groups(cloud) == ORIGINAL
    with pytest.raises(ResponseError, match="already"):
        responder.rollback(result.change_id)


def test_a_port_without_port_security_is_refused(cloud, make):
    cloud.add_vm("victim", [], port_security=False)
    with pytest.raises(ResponseError, match="port security"):
        make().plan(incident(), "quarantine_vm")


def test_state_changed_since_approval_is_refused(cloud, make):
    responder = make()
    plan = responder.plan(incident(), "quarantine_vm")
    cloud.set_port_groups(cloud.vm("victim").ports[0].id, ["extra"])
    with pytest.raises(PlanChanged):
        responder.execute(plan)


def test_the_digest_covers_action_target_and_state(cloud, make):
    responder = make()
    quarantine = responder.plan(incident(), "quarantine_vm")
    assert quarantine.digest == responder.plan(incident(), "quarantine_vm").digest
    assert quarantine.digest != responder.plan(incident(), "restrict_outbound").digest
    cloud.set_port_groups(cloud.vm("victim").ports[0].id, ["extra"])
    assert quarantine.digest != responder.plan(incident(), "quarantine_vm").digest


def test_remove_rule_deletes_only_the_named_rule_and_restores_it(cloud, make):
    responder = make()
    result = responder.execute(responder.plan(incident(rule_ids=["r-admin"]), "remove_rule"))
    assert {r.port_min for r in cloud.rules(["open"])} == {22, None}
    responder.rollback(result.change_id)
    assert shape(cloud.rules(["open"])) >= {("ingress", "tcp", 8080, "0.0.0.0/0")}


def test_remove_rule_rollback_does_not_duplicate_rules_still_present(cloud, make):
    responder = make(probe=lambda vm: False)
    cloud.fail_on = "delete_rule"
    responder.execute(responder.plan(incident(rule_ids=["r-admin"]), "remove_rule"))
    assert sum(r.port_min == 8080 for r in cloud.rules(["open"])) == 1


def test_remove_rule_reports_a_shared_group(cloud, make):
    responder = make()
    target = responder.target(incident(rule_ids=["r-admin"]))
    assert target["shared_rule"] is True  # both ports use "open"
    cloud.set_port_groups(cloud.vm("victim").ports[1].id, ["extra"])
    assert responder.target(incident(rule_ids=["r-admin"]))["shared_rule"] is False


def test_revoke_access_disables_and_restores_the_user(cloud, make):
    responder = make()
    result = responder.execute(responder.plan(incident(user_id="u1"), "revoke_access"))
    assert cloud.user("u1").enabled is False
    responder.rollback(result.change_id)
    assert cloud.user("u1").enabled is True


def test_rollback_does_not_enable_a_user_who_was_already_disabled(cloud, make):
    cloud.set_user_enabled("u1", False)
    responder = make()
    result = responder.execute(responder.plan(incident(user_id="u1"), "revoke_access"))
    responder.rollback(result.change_id)
    assert cloud.user("u1").enabled is False


@pytest.mark.parametrize("action", ["revoke_access", "remove_rule"])
def test_missing_target_details_are_refused(make, action):
    with pytest.raises(ResponseError):
        make().plan(incident(), action)


def test_unknown_action_is_refused(make):
    with pytest.raises(ResponseError, match="unknown action"):
        make().plan(incident(), "format_disk")


def test_the_policy_sees_group_names_as_well_as_ids(cloud, make):
    cloud.group_names["extra"] = "peer-base"
    assert make().target(incident())["group_names"] == ["open", "peer-base"]


def test_changes_on_one_vm_are_undone_newest_first(cloud, make):
    responder = make()
    first = responder.execute(responder.plan(incident(), "restrict_outbound"))
    second = responder.execute(responder.plan(incident(), "quarantine_vm"))
    with pytest.raises(ResponseError, match=second.change_id):
        responder.rollback(first.change_id)
    assert shape(cloud.rules(groups(cloud)[0])) == {("ingress", "tcp", 22, MGMT)}
    responder.rollback(second.change_id)
    responder.rollback(first.change_id)
    assert groups(cloud) == ORIGINAL


def test_recovery_also_works_newest_first(cloud, make, tmp_path):
    responder = make()
    journal = Journal(tmp_path / "journal")
    for action in ("restrict_outbound", "quarantine_vm"):
        change = responder.execute(responder.plan(incident(), action)).change_id
        journal.update(change, status="started")
    assert [r.action for r in responder.recover()] == ["quarantine_vm", "restrict_outbound"]
    assert groups(cloud) == ORIGINAL


def test_two_changes_never_overlap(cloud, make):
    import threading

    inside, overlap = [], []

    def probe(vm):
        inside.append(1)
        overlap.append(len(inside) > 1)
        threading.Event().wait(0.05)
        inside.pop()
        return True

    def respond():
        responder = make(probe)  # separate instances, as in separate processes
        try:
            responder.execute(responder.plan(incident(), "quarantine_vm"))
        except PlanChanged:
            overlap.append(False)

    threads = [threading.Thread(target=respond) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(overlap) == 4 and not any(overlap)


def test_rollback_restores_the_groups_that_still_exist(cloud, make):
    responder = make()
    change = responder.execute(responder.plan(incident(), "quarantine_vm")).change_id
    del cloud.groups["extra"]  # someone deleted it while the VM was quarantined
    result = responder.rollback(change)
    assert (result.status, groups(cloud)) == ("rolled_back", [("open",), ("open",)])
    assert "extra" in result.reason


def test_rollback_never_leaves_a_port_without_any_group(cloud, make):
    responder = make()
    change = responder.execute(responder.plan(incident(), "quarantine_vm")).change_id
    quarantined = groups(cloud)
    cloud.groups.clear()
    cloud.groups.update({g: {} for g in quarantined[0]})
    assert responder.rollback(change).status == "rollback_failed"
    assert groups(cloud) == quarantined


def test_recovery_does_not_lift_a_newer_confirmed_change(cloud, make, tmp_path):
    responder = make()
    old = responder.execute(responder.plan(incident(), "restrict_outbound")).change_id
    responder.execute(responder.plan(incident(), "quarantine_vm"))
    Journal(tmp_path / "journal").update(old, status="rollback_failed")
    quarantined = groups(cloud)
    assert responder.recover() == []
    assert groups(cloud) == quarantined


def test_rollback_does_not_need_a_rules_group_that_was_deleted(cloud, make):
    responder = make()
    change = responder.execute(responder.plan(incident(rule_ids=["r-admin"]), "remove_rule")).change_id
    del cloud.groups["open"]  # the rule went with it, so there is nothing to put back
    result = responder.rollback(change)
    assert result.status == "rolled_back" and "open" in result.reason
