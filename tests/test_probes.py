import socket
import subprocess

from secauto.probes import tcp_state
from secauto.sensors.host import remote_script


def test_tcp_state_tells_open_from_closed():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert tcp_state("127.0.0.1", "127.0.0.1", port) == "open"
    assert tcp_state("127.0.0.1", "127.0.0.1", port) == "closed"


def test_remote_script_is_valid_shell_and_quotes_paths():
    script = remote_script(2_000_000, ["/home/a b/$(reboot)"])
    assert "'/home/a b/$(reboot)'" in script and "@" not in script
    assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0


def test_remote_script_ends_when_nobody_reads_it():
    process = subprocess.Popen(
        ["sh", "-c", remote_script(2_000_000, [])],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    group = process.pid
    try:
        assert process.stdout.readline()
        process.stdout.close()
        process.wait(timeout=5)
        left = subprocess.run(["pgrep", "-g", str(group)], capture_output=True, text=True).stdout
        assert left == ""
    finally:
        subprocess.run(["sudo", "-n", "pkill", "-g", str(group)])
