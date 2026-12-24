import json
import struct

import pytest

from secauto.models import ArpRequest, Packet
from secauto.sensors import sniffer
from secauto.sensors.network import parse_line

VM, OUTSIDE = "192.168.50.167", "10.30.0.66"


def ip(address):
    return bytes(int(x) for x in address.split("."))


def tcp_frame(src, dst, sport, dport, flags, payload=b"", claimed_length=None):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0) + payload
    length = claimed_length or 20 + len(tcp)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length, 0, 0, 64, 6, 0, ip(src), ip(dst))
    return b"\0" * 12 + b"\x08\x00" + header + tcp


def arp_frame(target, operation=1):
    return (
        b"\xff" * 12
        + b"\x08\x06"
        + struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
        + b"\0" * 6
        + ip(VM)
        + b"\0" * 6
        + ip(target)
    )


def collect(frames):
    flows = sniffer.Flows()
    for frame, inbound in frames:
        flows.add(frame, inbound)
    return [e for line in flows.drain() for e in parse_line(json.dumps(line), "victim", at=5.0)]


def test_new_connection():
    (event,) = collect([(tcp_frame(OUTSIDE, VM, 4000, 22, sniffer.SYN), True)])
    assert event == Packet(
        at=5.0,
        vm="victim",
        src=OUTSIDE,
        dst=VM,
        sport=4000,
        dport=22,
        syn=True,
        size=0,
        payload="",
        inbound=True,
    )


def test_a_reply_is_not_a_new_connection():
    (event,) = collect([(tcp_frame(VM, OUTSIDE, 22, 4000, sniffer.SYN | sniffer.ACK), False)])
    assert event.syn is False


def test_each_retry_of_a_connection_counts():
    syn = (tcp_frame(OUTSIDE, VM, 4000, 22, sniffer.SYN), True)
    other = (tcp_frame(OUTSIDE, VM, 4001, 22, sniffer.SYN), True)
    assert len(collect([syn, other])) == 2


def test_bytes_and_text_of_one_flow_are_added_up():
    first = tcp_frame(VM, OUTSIDE, 5000, 3333, sniffer.ACK, b'{"method":"mining.')
    second = tcp_frame(VM, OUTSIDE, 5000, 3333, sniffer.ACK, b'subscribe"}')
    (event,) = collect([(first, False), (second, False)])
    assert event.payload == '{"method":"mining.subscribe"}'
    assert event.size == len(event.payload)


def test_size_comes_from_the_header_because_capture_is_cut_short():
    frame = tcp_frame(VM, OUTSIDE, 5000, 443, sniffer.ACK, b"x" * 100, claimed_length=40_040)
    (event,) = collect([(frame, False)])
    assert event.size == 40_000


def test_empty_acknowledgements_are_dropped():
    assert collect([(tcp_frame(VM, OUTSIDE, 5000, 443, sniffer.ACK), False)]) == []


def test_arp_requests_from_the_vm_only():
    events = collect(
        [
            (arp_frame("192.168.50.9"), False),
            (arp_frame("192.168.50.8"), True),
            (arp_frame("192.168.50.7", operation=2), False),
        ]
    )
    assert events == [ArpRequest(at=5.0, vm="victim", target="192.168.50.9")]


@pytest.mark.parametrize(
    "frame",
    [b"", b"\0" * 14, tcp_frame(VM, OUTSIDE, 1, 2, 2)[:30], b"\0" * 12 + b"\x08\x00" + b"\x4f" + b"\0" * 25],
)
def test_broken_frames_are_ignored(frame):
    assert collect([(frame, True)]) == []
