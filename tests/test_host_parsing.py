"""Host lines come from a VM that may be compromised, so parsing must resist chosen text."""

from pathlib import Path

from secauto.models import CredentialAge, ProcessCpu, Socket, SshAuth, TempFile
from secauto.sensors.host import HostParser

FIXTURE = Path(__file__).parent / "fixtures" / "dropbear.log"


def parse(*lines):
    parser = HostParser("victim")
    return [e for line in lines for e in parser.parse(line, at=100.0)]


def test_real_dropbear_log_gives_every_login_with_its_source():
    events = parse(*[f"L {line}" for line in FIXTURE.read_text().splitlines()])
    assert [(e.source, e.user, e.success) for e in events] == [
        ("10.30.0.1", "cirros", False),
        ("10.30.0.1", "cirros", False),
        ("10.30.0.1", None, False),  # logged without an address, linked by process number
        ("10.30.0.1", "root", False),
        ("10.30.0.1", "cirros", True),
        ("10.30.0.1", "cirros", True),
    ]


def test_openssh_lines():
    events = parse(
        "L Dec 24 06:01:29 vm sshd[1]: Failed password for root from 10.30.0.66 port 5 ssh2",
        "L Dec 24 06:01:29 vm sshd[1]: Failed password for invalid user bob from 10.30.0.66 port 5 ssh2",
        "L Dec 24 06:01:29 vm sshd[1]: Accepted password for cirros from 10.30.0.66 port 5 ssh2",
    )
    assert [(e.source, e.user, e.success) for e in events] == [
        ("10.30.0.66", "root", False),
        ("10.30.0.66", "bob", False),
        ("10.30.0.66", "cirros", True),
    ]


def test_a_username_cannot_forge_the_source_address():
    events = parse(
        "L Dec 24 06:01:29 vm sshd[1]: Failed password for invalid user "
        "x from 1.1.1.1 port 1 ssh2 from 10.30.0.66 port 5 ssh2",
        "L Dec 24 06:01:29 vm dropbear[9]: Bad password attempt for 'x' from 1.1.1.1:1' from 10.30.0.66:5",
    )
    assert [e.source for e in events] == ["10.30.0.66", "10.30.0.66"]


def test_text_logged_by_other_programs_is_not_a_login():
    assert parse("L Dec 24 06:01:29 vm web[7]: Accepted password for a from 1.1.1.1 port 1 ssh2") == []


def test_sockets_processes_files_and_credentials():
    events = parse(
        "S A732A8C0:C001 8E32A8C0:0016 02",
        "P 100.50 451 1250 kworker/0:1",
        "F 5242880 /tmp/.cache one.bin",
        "C 1798091647 /home/cirros/clouds.yaml",
    )
    assert events == [
        Socket(at=100.0, vm="victim", remote="192.168.50.142", port=22, state="SYN_SENT"),
        ProcessCpu(at=100.0, vm="victim", uptime=100.5, pid=451, ticks=1250, name="kworker/0:1"),
        TempFile(at=100.0, vm="victim", size=5242880, path="/tmp/.cache one.bin"),
        CredentialAge(at=100.0, vm="victim", accessed=1798091647, path="/home/cirros/clouds.yaml"),
    ]


def test_inbound_sockets_are_not_outbound_connections():
    # Local port 22 with a high remote port is someone connected to the VM.
    assert parse("S A732A8C0:0016 01001E0A:83C2 01") == []


def test_garbage_is_ignored():
    assert parse("", "S zz", "P x", "F -1 /tmp/x", "C now /x", "??", "L \x00\xff", "S A:B C:D 02") == []


def test_auth_event_type():
    (event,) = parse("L Dec 24 06:01:29 vm dropbear[1]: Bad password attempt for 'a' from 1.2.3.4:9")
    assert event == SshAuth(at=100.0, vm="victim", source="1.2.3.4", user="a", success=False)
