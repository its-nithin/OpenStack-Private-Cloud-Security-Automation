import pytest

from secauto import detectors as d
from secauto.models import (
    ApiChange,
    ArpRequest,
    CredentialAge,
    Evidence,
    Packet,
    ProcessCpu,
    Rule,
    RulesSeen,
    Socket,
    SshAuth,
    TempFile,
)

ATTACKER, MGMT, VM, PEER = "10.30.0.66", "10.30.0.1", "192.168.50.167", "192.168.50.142"
INTERNAL = ["192.168.50.0/24"]


def feed(detector, events):
    return [f for e in events for f in detector.feed(e)]


def auth(at, ok, source=ATTACKER):
    return SshAuth(at=at, vm="victim", source=source, user="cirros", success=ok)


def packet(at=0.0, src=ATTACKER, dst=VM, dport=22, syn=True, size=0, payload="", inbound=True):
    return Packet(
        at=at,
        vm="victim",
        src=src,
        dst=dst,
        sport=40000,
        dport=dport,
        syn=syn,
        size=size,
        payload=payload,
        inbound=inbound,
    )


# --- SSH brute force -------------------------------------------------------------------


def test_login_after_repeated_failures():
    (finding,) = feed(d.LoginAfterFailures(5), [auth(i, False) for i in range(5)] + [auth(6, True)])
    assert (finding.evidence, finding.kind) == (Evidence.HOST, "ssh_login_after_failures")
    assert (finding.resource, finding.key, finding.at) == ("victim", ATTACKER, 6)


def test_a_few_typos_then_login_is_normal():
    assert feed(d.LoginAfterFailures(5), [auth(i, False) for i in range(4)] + [auth(5, True)]) == []


def test_failures_from_one_address_do_not_count_against_another():
    events = [auth(i, False) for i in range(9)] + [auth(10, True, source=MGMT)]
    assert feed(d.LoginAfterFailures(5), events) == []


def test_old_failures_expire():
    events = [auth(i, False) for i in range(5)] + [auth(500, True)]
    assert feed(d.LoginAfterFailures(5, window=120), events) == []


def test_connection_burst_counts_new_inbound_connections_only():
    burst = d.ConnectionBurst(6)
    assert feed(burst, [packet(i, syn=False) for i in range(20)]) == []
    assert feed(burst, [packet(i, dport=80) for i in range(20)]) == []
    (finding,) = feed(burst, [packet(i) for i in range(6)])
    assert (finding.kind, finding.key) == ("ssh_connection_burst", ATTACKER)


def test_the_platforms_own_addresses_never_make_a_burst():
    assert feed(d.ConnectionBurst(6, trusted=[MGMT]), [packet(i, src=MGMT) for i in range(50)]) == []


# --- Security group rules ----------------------------------------------------------------


def rule(prefix="0.0.0.0/0", low=22, high=22, protocol="tcp", group=None, direction="ingress"):
    return Rule(
        id="r1",
        group_id="g1",
        direction=direction,
        ethertype="IPv4",
        protocol=protocol,
        port_min=low,
        port_max=high,
        remote_ip_prefix=prefix,
        remote_group_id=group,
    )


def seen(*rules):
    return RulesSeen(at=1.0, vm="victim", rules=rules)


@pytest.mark.parametrize(
    "open_rule",
    [
        rule(),
        rule(prefix=None),
        rule(prefix="::/0"),
        rule(prefix="0.0.0.0/1"),  # half the internet, used to dodge a /0 check
        rule(low=None, high=None),
        rule(low=1, high=65535),
        rule(low=None, high=None, protocol=None),
    ],
)
def test_ssh_open_to_everyone(open_rule):
    (finding,) = feed(d.SshOpenToWorld(), [seen(open_rule)])
    assert (finding.evidence, finding.kind, finding.key) == (Evidence.CONFIG, "ssh_open_to_world", None)


@pytest.mark.parametrize(
    "closed_rule",
    [
        rule(prefix="10.30.0.1/32"),
        rule(prefix=None, group="g2"),
        rule(low=80, high=80),
        rule(protocol="udp"),
        rule(direction="egress"),
    ],
)
def test_ssh_not_open_to_everyone(closed_rule):
    assert feed(d.SshOpenToWorld(), [seen(closed_rule)]) == []


def test_admin_port_open_names_the_port_and_rule():
    (finding,) = feed(d.AdminPortOpen([8080, 3306]), [seen(rule(low=8000, high=9000))])
    assert (finding.kind, finding.key) == ("admin_port_open_to_world", "8080")
    assert finding.detail["rule_ids"] == ["r1"]


def test_admin_port_connection_from_outside():
    detector = d.AdminPortConnection([8080], trusted=[MGMT], internal=INTERNAL)
    assert feed(detector, [packet(dport=8080, src=MGMT), packet(dport=8080, src=PEER)]) == []
    (finding,) = feed(detector, [packet(dport=8080)])
    assert (finding.kind, finding.key) == ("admin_port_connection", "8080")


# --- Cryptominer --------------------------------------------------------------------------


def cpu(uptime, ticks, pid=9):
    return ProcessCpu(at=uptime, vm="victim", uptime=uptime, pid=pid, ticks=ticks, name="x")


def test_sustained_cpu():
    (finding,) = feed(d.SustainedCpu(0.8, 5), [cpu(t, t * 95) for t in range(6)])
    assert finding.kind == "sustained_cpu"


def test_a_short_cpu_spike_is_normal():
    assert feed(d.SustainedCpu(0.8, 5), [cpu(0, 0), cpu(2, 190), cpu(6, 195)]) == []


@pytest.mark.parametrize(
    "payload",
    [
        '{"id":1,"method":"mining.subscribe","params":[]}',
        '{"id": 1, "method" : "mining.authorize"}',
        '{"method":"login","params":{"login":"x","pass":"x","algo":["rx/0"]}}',
    ],
)
@pytest.mark.parametrize("port", [3333, 443])
def test_mining_protocol_on_any_port(payload, port):
    (finding,) = feed(
        d.MiningProtocol(),
        [packet(src=VM, dst=ATTACKER, dport=port, syn=False, payload=payload, inbound=False)],
    )
    assert (finding.kind, finding.key) == ("mining_protocol", None)


def test_ordinary_json_is_not_mining():
    ordinary = packet(src=VM, dst=ATTACKER, dport=443, payload='{"method":"login","user":"x"}', inbound=False)
    assert feed(d.MiningProtocol(), [ordinary]) == []


# --- Lateral movement ---------------------------------------------------------------------


def sock(at, remote, port, state="SYN_SENT"):
    return Socket(at=at, vm="victim", remote=remote, port=port, state=state)


def test_many_unanswered_internal_connections():
    (finding,) = feed(d.InternalFanout(INTERNAL, 5), [sock(i, f"192.168.50.{i + 10}", 22) for i in range(5)])
    assert finding.kind == "internal_fanout"
    (finding,) = feed(d.InternalFanout(INTERNAL, 5), [sock(i, PEER, 20 + i) for i in range(5)])
    assert finding.kind == "internal_fanout"


def test_repeating_one_internal_connection_is_normal():
    assert feed(d.InternalFanout(INTERNAL, 5), [sock(i, PEER, 22) for i in range(50)]) == []


def test_outside_connections_are_not_lateral_movement():
    assert feed(d.InternalFanout(INTERNAL, 5), [sock(i, f"8.8.8.{i}", 22) for i in range(9)]) == []


def test_internal_scan_counts_hosts_that_do_not_exist():
    arps = [ArpRequest(at=i, vm="victim", target=f"192.168.50.{i + 10}") for i in range(8)]
    (finding,) = feed(d.InternalScan(INTERNAL, 8), arps)
    assert (finding.evidence, finding.kind) == (Evidence.NETWORK, "internal_scan")


def test_internal_scan_counts_ports_on_one_host():
    probes = [packet(i, src=VM, dst=PEER, dport=20 + i, inbound=False) for i in range(8)]
    (finding,) = feed(d.InternalScan(INTERNAL, 8), probes)
    assert finding.kind == "internal_scan"


def test_arp_and_syn_for_one_host_count_once():
    events = [ArpRequest(at=i, vm="victim", target=PEER) for i in range(20)]
    events += [packet(i, src=VM, dst=PEER, inbound=False) for i in range(20)]
    assert feed(d.InternalScan(INTERNAL, 3), events) == []


# --- Data exfiltration --------------------------------------------------------------------


def test_large_temp_file_reported_once():
    file = TempFile(at=1, vm="victim", size=5_000_000, path="/tmp/a.bin")
    (finding,) = feed(d.DataStaged(2_000_000), [file, file.model_copy(update={"size": 100})])
    assert finding.kind == "data_staged"


def test_large_transfer_adds_up_small_chunks():
    chunks = [
        packet(i, src=VM, dst=ATTACKER, dport=443, syn=False, size=1_000_000, inbound=False) for i in range(5)
    ]
    (finding,) = feed(d.LargeTransfer(5_000_000, internal=INTERNAL), chunks)
    assert finding.kind == "large_outbound_transfer"
    assert finding.detail["destination"] == ATTACKER


def test_transfer_to_an_approved_address_is_normal():
    big = packet(src=VM, dst=MGMT, dport=443, syn=False, size=50_000_000, inbound=False)
    assert feed(d.LargeTransfer(5_000_000, internal=INTERNAL, approved=[MGMT]), [big]) == []


def test_transfers_inside_the_network_or_inbound_do_not_count():
    inside = packet(src=VM, dst=PEER, size=50_000_000, syn=False, inbound=False)
    inbound = packet(size=50_000_000, syn=False)
    assert feed(d.LargeTransfer(5_000_000, internal=INTERNAL), [inside, inbound]) == []


# --- Stolen credential --------------------------------------------------------------------


def test_credential_read_is_a_change_from_the_first_look():
    detector = d.CredentialRead({"/home/cirros/clouds.yaml": "u1"})
    age = CredentialAge(at=1, vm="victim", accessed=100, path="/home/cirros/clouds.yaml")
    assert feed(detector, [age, age]) == []
    (finding,) = feed(detector, [age.model_copy(update={"accessed": 101})])
    assert (finding.kind, finding.key) == ("credential_file_read", "u1")


def change(user="u1", address=ATTACKER, success=True):
    return ApiChange(
        at=1,
        user_id=user,
        user_name="webapp-svc",
        address=address,
        path="/v2.0/security-group-rules",
        success=success,
    )


def test_api_change_from_an_unknown_address():
    detector = d.ApiChangeFromUnknownSource({"u1": "victim"}, expected=["10.30.0.101"])
    assert feed(detector, [change(address="10.30.0.101"), change(user="u2"), change(success=False)]) == []
    (finding,) = feed(detector, [change()])
    assert (finding.kind, finding.key, finding.resource) == ("api_change_unknown_source", "u1", "victim")
