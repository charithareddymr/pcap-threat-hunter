"""Decode Ethernet, ARP, IPv4, TCP, UDP, ICMP and DNS into a flat Packet record."""
import socket
import struct
from dataclasses import dataclass

from .pcap import LINKTYPE_ETHERNET, LINKTYPE_IPV4, LINKTYPE_LINUX_SLL, LINKTYPE_RAW

# TCP flag bits
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class Packet:
    ts: float
    length: int
    src_mac: str = ""
    dst_mac: str = ""
    arp_op: int = 0            # 1 request, 2 reply
    arp_sender_mac: str = ""
    arp_sender_ip: str = ""
    arp_target_ip: str = ""
    src: str = ""
    dst: str = ""
    proto: str = ""            # "tcp", "udp", "icmp", "arp" or "ip"
    sport: int = 0
    dport: int = 0
    flags: int = 0
    icmp_type: int = -1
    payload: bytes = b""
    dns_qname: str = ""
    dns_qtype: int = 0
    dns_is_response: bool = False

    @property
    def is_syn(self):
        return self.proto == "tcp" and self.flags & SYN and not self.flags & ACK

    @property
    def is_synack(self):
        return self.proto == "tcp" and self.flags & SYN and self.flags & ACK


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def decode(ts, linktype, frame):
    """Return a Packet, or None if the frame is not something we analyse."""
    p = Packet(ts=ts, length=len(frame))
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        p.dst_mac, p.src_mac = mac(frame[0:6]), mac(frame[6:12])
        etype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:  # VLAN tags
            etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
        body = frame[off:]
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        etype = struct.unpack("!H", frame[14:16])[0]
        body = frame[16:]
    elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
        etype, body = 0x0800, frame
    else:
        return None

    if etype == 0x0806:
        return _arp(p, body)
    if etype == 0x0800:
        return _ipv4(p, body)
    return None


def _arp(p, b):
    if len(b) < 28:
        return None
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", b[:8])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return None
    p.proto, p.arp_op = "arp", op
    p.arp_sender_mac = mac(b[8:14])
    p.arp_sender_ip = socket.inet_ntoa(b[14:18])
    p.arp_target_ip = socket.inet_ntoa(b[24:28])
    return p


def _ipv4(p, b):
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl = (b[0] & 0x0F) * 4
    total = struct.unpack("!H", b[2:4])[0] or len(b)
    frag = struct.unpack("!H", b[6:8])[0] & 0x1FFF
    proto = b[9]
    p.src, p.dst = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    seg = b[ihl:total]
    p.proto = "ip"
    if frag:  # non-first fragment: no transport header
        return p
    if proto == 6 and len(seg) >= 20:
        p.proto = "tcp"
        p.sport, p.dport = struct.unpack("!HH", seg[:4])
        p.flags = seg[13]
        p.payload = seg[(seg[12] >> 4) * 4:]
    elif proto == 17 and len(seg) >= 8:
        p.proto = "udp"
        p.sport, p.dport = struct.unpack("!HH", seg[:4])
        p.payload = seg[8:]
        if 53 in (p.sport, p.dport) or 5353 in (p.sport, p.dport):
            _dns(p, p.payload)
    elif proto == 1 and len(seg) >= 4:
        p.proto = "icmp"
        p.icmp_type = seg[0]
    return p


def _dns(p, b):
    """Parse the first question of a DNS message (enough for tunneling detection)."""
    if len(b) < 12:
        return
    flags, qdcount = struct.unpack("!HH", b[2:6])
    if qdcount < 1:
        return
    labels, off = [], 12
    while off < len(b):
        n = b[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0:  # compression pointer; questions are not normally compressed
            return
        labels.append(b[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
        if len(labels) > 127:
            return
    if off + 2 > len(b):
        return
    p.dns_qname = ".".join(labels).lower()
    p.dns_qtype = struct.unpack("!H", b[off:off + 2])[0]
    p.dns_is_response = bool(flags & 0x8000)
