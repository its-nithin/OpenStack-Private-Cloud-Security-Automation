"""Host evidence, streamed from the VM over one SSH session.

The VM may be compromised, so its output is untrusted: lines are matched strictly, anything
unexpected is dropped, and a host finding alone never triggers a response.
"""

from __future__ import annotations

import ipaddress
import re
import shlex

from secauto.models import CredentialAge, Event, ProcessCpu, Socket, SshAuth, TempFile

_SYSLOG = re.compile(r"^\w{3} +\d+ [\d:]{8} \S+ (?:\S+ )?(dropbear|sshd(?:-session)?)\[(\d+)\]: (.*)$")
_ADDR = r"([0-9a-fA-F.:]+)"

# Usernames are chosen by the attacker and may contain a fake " from 1.2.3.4". Each pattern is
# anchored at the end and its username part is greedy, so only the server's own address matches.
_DROPBEAR = [
    (re.compile(rf"^Bad password attempt for '(.*)' from {_ADDR}:\d+$"), False),
    (re.compile(rf"^Password auth succeeded for '(.*)' from {_ADDR}:\d+$"), True),
    (re.compile(rf"^Pubkey auth succeeded for '(.*)' with key .* from {_ADDR}:\d+$"), True),
]
_OPENSSH = [
    (re.compile(rf"^Failed \S+ for (?:invalid user )?(.*) from {_ADDR} port \d+(?: ssh2.*)?$"), False),
    (re.compile(rf"^Accepted \S+ for (.*) from {_ADDR} port \d+(?: ssh2.*)?$"), True),
]
_DROPBEAR_CHILD = re.compile(rf"^Child connection from {_ADDR}:\d+$")
_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT"}
_FIRST_EPHEMERAL_PORT = 32768


class HostParser:
    """Turns the remote script's lines into events. The first letter says what the line is."""

    def __init__(self, vm: str):
        self.vm = vm
        self._sources: dict[str, str] = {}

    def parse(self, line: str, at: float) -> list[Event]:
        kind, _, rest = line.partition(" ")
        handler = {
            "L": self._log,
            "S": self._socket,
            "P": self._process,
            "F": self._file,
            "C": self._credential,
        }.get(kind)
        if handler is None:
            return []
        try:
            event = handler(rest, at)
        except (ValueError, IndexError):
            return []
        return [event] if event else []

    def _log(self, text: str, at: float) -> SshAuth | None:
        match = _SYSLOG.match(text)
        if not match:
            return None
        program, pid, message = match.groups()
        if program != "dropbear":
            return self._auth(message, _OPENSSH, at)
        if child := _DROPBEAR_CHILD.match(message):
            self._sources[pid] = _address(child[1])
            return None
        if message == "Login attempt for nonexistent user" and pid in self._sources:
            return SshAuth(at=at, vm=self.vm, source=self._sources[pid], user=None, success=False)
        return self._auth(message, _DROPBEAR, at)

    def _auth(self, message: str, patterns, at: float) -> SshAuth | None:
        for pattern, success in patterns:
            if match := pattern.match(message):
                user, source = match.groups()
                return SshAuth(at=at, vm=self.vm, source=_address(source), user=user, success=success)
        return None

    def _socket(self, text: str, at: float) -> Socket | None:
        local, remote, state = text.split()
        if state not in _STATES or int(local.split(":")[1], 16) < _FIRST_EPHEMERAL_PORT:
            return None
        address, port = remote.split(":")
        # /proc/net/tcp stores addresses in reverse byte order.
        ip = str(ipaddress.IPv4Address(bytes.fromhex(address)[::-1]))
        return Socket(at=at, vm=self.vm, remote=ip, port=int(port, 16), state=_STATES[state])

    def _process(self, text: str, at: float) -> ProcessCpu:
        uptime, pid, ticks, name = text.split(" ", 3)
        return ProcessCpu(at=at, vm=self.vm, uptime=float(uptime), pid=int(pid), ticks=int(ticks), name=name)

    def _file(self, text: str, at: float) -> TempFile | None:
        size, path = text.split(" ", 1)
        return TempFile(at=at, vm=self.vm, size=int(size), path=path) if int(size) >= 0 else None

    def _credential(self, text: str, at: float) -> CredentialAge:
        accessed, path = text.split(" ", 1)
        return CredentialAge(at=at, vm=self.vm, accessed=int(accessed), path=path)


def _address(text: str) -> str:
    return str(ipaddress.ip_address(text))


_SCRIPT = r"""
# Ends the whole group, including the root-owned tail.
trap 'trap - EXIT; sudo kill 0 2>/dev/null; kill 0' EXIT
trap exit HUP PIPE
log=/var/log/messages; [ -f /var/log/auth.log ] && log=/var/log/auth.log
sudo tail -n 0 -F "$log" 2>/dev/null | awk '{ print "L " $0; fflush() }' &
while echo H; do  # fails, and so ends the script, once nobody is listening
  read -r up _ < /proc/uptime
  cat /proc/[0-9]*/stat 2>/dev/null | awk -v up="$up" '{
    pid = $1; open = index($0, "("); close_ = match($0, /\)[^)]*$/)
    name = substr($0, open + 1, close_ - open - 1)
    split(substr($0, close_ + 2), f, " ")
    if (f[12] + f[13] >= 20) print "P", up, pid, f[12] + f[13], name }'
  awk 'NR > 1 { print "S", $2, $3, $4 }' /proc/net/tcp
  find /tmp /var/tmp /dev/shm -type f -size +@KILOBYTES@k -exec stat -c 'F %s %n' {} + 2>/dev/null
  @CREDENTIALS@
  sleep 0.5
done
"""


def remote_script(min_file_bytes: int, credentials: list[str]) -> str:
    """The script that streams a VM's activity. It only reads, and leaves nothing behind."""
    paths = " ".join(shlex.quote(p) for p in credentials)
    # stat reads a file's times without opening it, so watching a credential does not touch it.
    stat = f"stat -c 'C %X %n' {paths} 2>/dev/null" if paths else ":"
    return _SCRIPT.replace("@KILOBYTES@", str(max(1, min_file_bytes // 1024))).replace("@CREDENTIALS@", stat)
