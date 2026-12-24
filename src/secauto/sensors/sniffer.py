"""Watches a VM's tap device from the hypervisor and prints what it sees as JSON lines.

Runs as root under the system Python, so it uses only the standard library and does as little as
possible: no files, no arguments beyond device names, no decisions.

    sudo python3 sniffer.py tap1234 [tap5678 ...]
"""

import contextlib
import json
import select
import socket
import struct
import sys
import time

ETH_P_ALL = 3
PACKET_OUTGOING = 4
IPV4, ARP = 0x0800, 0x0806
SYN, ACK = 0x02, 0x10
CAPTURE_BYTES = 2048
TEXT_BYTES = 4096
FLUSH_SECONDS = 0.25


class Flows:
    """Adds up packets per connection, so a bulk transfer is one line instead of thousands."""

    def __init__(self):
        self._tcp = {}
        self._arp = set()

    def add(self, frame, inbound):
        if len(frame) < 14:
            return
        (ethertype,) = struct.unpack_from("!H", frame, 12)
        if ethertype == IPV4:
            self._add_tcp(frame[14:], inbound)
        elif ethertype == ARP and not inbound and len(frame) >= 42:
            (operation,) = struct.unpack_from("!H", frame, 20)
            if operation == 1:
                self._arp.add(socket.inet_ntoa(frame[38:42]))

    def _add_tcp(self, packet, inbound):
        if len(packet) < 20 or packet[9] != socket.IPPROTO_TCP:
            return
        header = (packet[0] & 0x0F) * 4
        if header < 20 or len(packet) < header + 20:
            return
        (total,) = struct.unpack_from("!H", packet, 2)
        sport, dport = struct.unpack_from("!HH", packet, header)
        start = header + (packet[header + 12] >> 4) * 4
        flags = packet[header + 13]
        syn = bool(flags & SYN) and not flags & ACK
        size = max(0, total - start)  # the header knows the real size even if capture was cut
        if not (flags & SYN or size):
            return
        key = (socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20]), sport, dport, inbound)
        flow = self._tcp.setdefault(key, {"syn": False, "size": 0, "text": b""})
        flow["syn"] |= syn
        flow["size"] += size
        if len(flow["text"]) < TEXT_BYTES:
            flow["text"] += packet[start : start + size]

    def drain(self):
        lines = [
            {
                "kind": "tcp",
                "src": k[0],
                "dst": k[1],
                "sport": k[2],
                "dport": k[3],
                "inbound": k[4],
                "syn": f["syn"],
                "size": f["size"],
                "text": f["text"][:TEXT_BYTES].decode("latin-1"),
            }
            for k, f in self._tcp.items()
        ]
        lines += [{"kind": "arp", "target": target} for target in sorted(self._arp)]
        self._tcp, self._arp = {}, set()
        return lines


def main(devices):
    sockets = []
    for device in devices:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        s.bind((device, 0))
        sockets.append(s)
    print(json.dumps({"kind": "ready"}), flush=True)
    flows, flush_at = Flows(), time.monotonic() + FLUSH_SECONDS
    while True:
        ready, _, _ = select.select([*sockets, sys.stdin], [], [], max(0, flush_at - time.monotonic()))
        if sys.stdin in ready:
            return  # the platform closed its end; it cannot signal a root process
        for s in ready:
            frame, address = s.recvfrom(CAPTURE_BYTES)
            # What the host sends out of the tap is what the VM receives.
            flows.add(frame, inbound=address[2] == PACKET_OUTGOING)
        if time.monotonic() >= flush_at:
            for line in flows.drain():
                print(json.dumps(line))
            sys.stdout.flush()
            flush_at = time.monotonic() + FLUSH_SECONDS


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt, BrokenPipeError):
        main(sys.argv[1:])
