"""The reader must handle classic pcap (both byte orders, nanosecond) and pcapng."""
import struct

import pytest

from hunter import cli
from hunter.pcap import PcapError, read_packets
from hunter.synth import SYN, ether, tcp

FRAME = ether("00:00:00:00:00:0a", "00:00:00:00:00:0b", 0x0800, tcp("10.0.0.1", "10.0.0.2", 1234, 80, SYN))


def _block(btype, body):
    pad = (-len(body)) % 4
    total = 12 + len(body) + pad
    return struct.pack("<II", btype, total) + body + b"\0" * pad + struct.pack("<I", total)


def test_pcapng(tmp_path):
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(1, struct.pack("<HHI", 1, 0, 65535))
    ts = 1_700_000_000_500_000  # microseconds
    epb = _block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(FRAME), len(FRAME)) + FRAME)
    path = tmp_path / "t.pcapng"
    path.write_bytes(shb + idb + epb)
    pkts = cli.load(path)
    assert len(pkts) == 1
    assert pkts[0].dport == 80 and pkts[0].is_syn
    assert abs(pkts[0].ts - 1_700_000_000.5) < 1e-6


@pytest.mark.parametrize("endian,magic,scale", [("<", 0xA1B2C3D4, 1e6), (">", 0xA1B2C3D4, 1e6),
                                                ("<", 0xA1B23C4D, 1e9)])
def test_classic_pcap_variants(tmp_path, endian, magic, scale):
    hdr = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    rec = struct.pack(endian + "IIII", 100, int(0.25 * scale), len(FRAME), len(FRAME)) + FRAME
    path = tmp_path / "t.pcap"
    path.write_bytes(hdr + rec)
    (ts, linktype, frame), = list(read_packets(path))
    assert linktype == 1 and frame == FRAME and abs(ts - 100.25) < 1e-6


def test_not_a_capture(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"hello world, not a pcap")
    with pytest.raises(PcapError):
        list(read_packets(path))
