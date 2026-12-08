"""Build synthetic Ethernet frames and write .pcap files.

Used by the test suite and by scripts/make_demo_pcap.py. Checksums are computed so
the captures open cleanly in Wireshark.
"""
import socket
import struct

from .decode import ACK, PSH, RST, SYN


def _mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ether(src_mac, dst_mac, etype, payload):
    return _mac(dst_mac) + _mac(src_mac) + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, payload, ttl=64, ident=0):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _pseudo(src, dst, proto, length):
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    c = _csum(_pseudo(src, dst, 6, len(hdr) + len(payload)) + hdr + payload)
    return ipv4(src, dst, 6, hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload)


def udp(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    c = _csum(_pseudo(src, dst, 17, len(hdr) + len(payload)) + hdr + payload) or 0xFFFF
    return ipv4(src, dst, 17, hdr[:6] + struct.pack("!H", c) + payload)


def icmp_echo(src, dst, ident=1, seq=1):
    body = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"abcdefghijklmnop"
    body = body[:2] + struct.pack("!H", _csum(body)) + body[4:]
    return ipv4(src, dst, 1, body)


def dns_query(qname, qtype=1, txid=0x1234):
    q = b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\0"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def arp(op, sender_mac, sender_ip, target_mac, target_ip):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, _mac(sender_mac),
                       socket.inet_aton(sender_ip), _mac(target_mac), socket.inet_aton(target_ip))


class Capture:
    """Collects (timestamp, frame) pairs and writes them as a classic Ethernet pcap."""

    def __init__(self):
        self.frames = []

    def add(self, ts, frame):
        self.frames.append((ts, frame))

    def ip(self, ts, src_mac, dst_mac, ip_packet):
        self.add(ts, ether(src_mac, dst_mac, 0x0800, ip_packet))

    def arp(self, ts, op, sender_mac, sender_ip, target_ip, dst_mac="ff:ff:ff:ff:ff:ff"):
        target_mac = "00:00:00:00:00:00" if op == 1 else dst_mac
        self.add(ts, ether(sender_mac, dst_mac, 0x0806, arp(op, sender_mac, sender_ip, target_mac, target_ip)))

    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in sorted(self.frames, key=lambda x: x[0]):
                if ts < 0:
                    raise ValueError("pcap timestamps cannot be negative")
                sec, usec = divmod(int(round(ts * 1e6)), 1_000_000)
                f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)


__all__ = ["Capture", "tcp", "udp", "icmp_echo", "dns_query", "SYN", "ACK", "PSH", "RST"]
