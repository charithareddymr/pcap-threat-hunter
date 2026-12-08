"""Read classic libpcap (.pcap) and pcapng files using only the standard library."""
import struct

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228


class PcapError(Exception):
    pass


def read_packets(path):
    """Yield (timestamp_seconds, linktype, frame_bytes) for every packet in the file."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 4:
        raise PcapError("file is too short to be a capture")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
    else:
        yield from _read_pcap(data)


def _read_pcap(data):
    magic_le = struct.unpack("<I", data[:4])[0]
    table = {
        0xA1B2C3D4: ("<", 1e-6), 0xA1B23C4D: ("<", 1e-9),
        0xD4C3B2A1: (">", 1e-6), 0x4D3CB2A1: (">", 1e-9),
    }
    if magic_le not in table:
        raise PcapError("not a pcap or pcapng file")
    endian, scale = table[magic_le]
    if len(data) < 24:
        raise PcapError("truncated pcap header")
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        if len(frame) < incl:
            break  # truncated final packet
        yield sec + frac * scale, linktype, frame


def _read_pcapng(data):
    off = 0
    endian = "<"
    interfaces = []  # list of (linktype, ts_scale)
    while off + 12 <= len(data):
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":  # Section Header Block
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        btype, blen = struct.unpack(endian + "II", data[off:off + 8])
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, _if_tsresol(body[8:], endian)))
        elif btype == 6:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, cap_len, _orig = struct.unpack(endian + "IIIII", body[:20])
            if if_id < len(interfaces):
                linktype, scale = interfaces[if_id]
                yield ((ts_hi << 32) | ts_lo) * scale, linktype, body[20:20 + cap_len]
        elif btype == 3 and interfaces:  # Simple Packet Block (no timestamp)
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield 0.0, interfaces[0][0], body[4:4 + orig]
        off += blen


def _if_tsresol(options, endian):
    """Return seconds per timestamp unit from an IDB's if_tsresol option (default microseconds)."""
    off = 0
    while off + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[off:off + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[off + 4]
            return 2 ** -(v & 0x7F) if v & 0x80 else 10 ** -v
        off += 4 + ((length + 3) & ~3)
    return 1e-6
