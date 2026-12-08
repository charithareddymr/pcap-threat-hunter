"""Each detector must fire on its attack and stay quiet on look-alike benign traffic."""
import random
import struct

import pytest

from hunter import cli, detectors
from hunter.synth import ACK, PSH, RST, SYN, Capture, dns_query, icmp_echo, tcp, udp

A, B = "00:00:00:00:00:0a", "00:00:00:00:00:0b"


def run(cap, tmp_path, name="t.pcap"):
    path = tmp_path / name
    cap.write(path)
    return detectors.run_all(cli.load(path))


def kinds(findings):
    return [f.detector for f in findings]


def handshake(cap, ts, c, s, sport, dport, data=b""):
    cap.ip(ts, A, B, tcp(c, s, sport, dport, SYN))
    cap.ip(ts + 0.01, B, A, tcp(s, c, dport, sport, SYN | ACK))
    cap.ip(ts + 0.02, A, B, tcp(c, s, sport, dport, ACK))
    if data:
        cap.ip(ts + 0.03, A, B, tcp(c, s, sport, dport, PSH | ACK, data))


# ------------------------------------------------------------------ port scan

def test_port_scan_detected_with_open_ports(tmp_path):
    cap = Capture()
    for i, port in enumerate(range(1, 41)):
        cap.ip(i * 0.01, A, B, tcp("10.0.0.9", "10.0.0.1", 4444, port, SYN))
        flags = SYN | ACK if port in (22, 25) else RST | ACK
        cap.ip(i * 0.01 + 0.001, B, A, tcp("10.0.0.1", "10.0.0.9", port, 4444, flags))
    f = [x for x in run(cap, tmp_path) if x.detector == "port_scan"]
    assert len(f) == 1
    assert f[0].evidence["ports_probed"] == 40
    assert f[0].evidence["open_ports"] == [22, 25]
    assert f[0].techniques == ["T1046"]


def test_few_ports_is_not_a_scan(tmp_path):
    cap = Capture()
    for port in (80, 443, 8080):
        handshake(cap, port, "10.0.0.9", "10.0.0.1", 5000 + port, port)
    assert "port_scan" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ host sweep

def test_ping_sweep_detected(tmp_path):
    cap = Capture()
    for h in range(1, 30):
        cap.ip(h * 0.1, A, B, icmp_echo("10.0.0.9", f"10.0.1.{h}"))
    f = [x for x in run(cap, tmp_path) if x.detector == "host_sweep"]
    assert f and f[0].evidence["hosts"] == 29


def test_half_open_tcp_sweep_detected(tmp_path):
    cap = Capture()
    for h in range(1, 25):
        cap.ip(h * 0.05, A, B, tcp("10.0.0.9", f"10.0.1.{h}", 6000 + h, 445, SYN))
    f = [x for x in run(cap, tmp_path) if x.detector == "host_sweep"]
    assert f and f[0].evidence["method"] == "tcp/445"


def test_browsing_many_https_sites_is_not_a_sweep(tmp_path):
    cap = Capture()
    for h in range(1, 40):
        handshake(cap, h, "10.0.0.31", f"198.51.100.{h}", 50000 + h, 443)
    assert "host_sweep" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ SYN flood

def test_syn_flood_detected_with_spoofed_sources(tmp_path):
    rnd = random.Random(1)
    cap = Capture()
    for k in range(400):
        src = f"192.0.2.{rnd.randint(1, 254)}"
        cap.ip(k * 0.002, A, B, tcp(src, "10.0.0.10", rnd.randint(1024, 65535), 80, SYN))
    f = [x for x in run(cap, tmp_path) if x.detector == "syn_flood"]
    assert f and f[0].evidence["handshake_completion"] == 0.0
    assert f[0].evidence["peak_rate_per_s"] >= 400


def test_busy_but_healthy_server_is_not_a_flood(tmp_path):
    cap = Capture()
    for k in range(300):
        handshake(cap, k * 0.005, f"10.0.2.{k % 200 + 1}", "10.0.0.10", 1024 + k, 80)
    assert "syn_flood" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ ARP spoofing

def test_arp_spoofing_detected(tmp_path):
    cap = Capture()
    cap.arp(0, 2, "00:11:22:33:44:01", "10.0.0.1", "10.0.0.23", B)
    for k in range(5):
        cap.arp(10 + k, 2, "de:ad:be:ef:00:66", "10.0.0.1", "10.0.0.23", B)
    f = [x for x in run(cap, tmp_path) if x.detector == "arp_spoofing"]
    assert len(f) == 1
    assert f[0].evidence["original_mac"] == "00:11:22:33:44:01"
    assert f[0].evidence["new_mac"] == "de:ad:be:ef:00:66"


def test_stable_arp_is_clean(tmp_path):
    cap = Capture()
    for k in range(10):
        cap.arp(k, 2, "00:11:22:33:44:01", "10.0.0.1", "10.0.0.23", B)
        cap.arp(k + 0.5, 1, "00:11:22:33:44:23", "10.0.0.23", "10.0.0.1")
    assert "arp_spoofing" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ DNS tunneling

def test_dns_tunneling_detected(tmp_path):
    rnd = random.Random(2)
    cap = Capture()
    for k in range(40):
        chunk = bytes(rnd.getrandbits(8) for _ in range(24)).hex()
        cap.ip(k, A, B, udp("10.0.0.23", "10.0.0.2", 40000 + k, 53, dns_query(f"{chunk}.t.evil.example", 16)))
    f = [x for x in run(cap, tmp_path) if x.detector == "dns_tunneling"]
    assert f and f[0].evidence["domain"] == "evil.example"
    assert f[0].evidence["txt_or_null_share"] == 1.0


def test_normal_dns_is_clean(tmp_path):
    names = ["www", "mail", "docs", "api", "cdn", "static", "login", "news", "blog", "shop"]
    cap = Capture()
    for k in range(200):
        q = f"{names[k % 10]}.{['google.com', 'github.com', 'python.org'][k % 3]}"
        cap.ip(k, A, B, udp("10.0.0.31", "10.0.0.2", 40000 + k, 53, dns_query(q)))
    assert "dns_tunneling" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ beaconing

def test_beaconing_detected(tmp_path):
    rnd = random.Random(3)
    cap = Capture()
    for k in range(10):
        handshake(cap, 10 + k * 30 + rnd.uniform(-0.5, 0.5), "10.0.0.23", "203.0.113.50", 52000 + k, 8443)
    f = [x for x in run(cap, tmp_path) if x.detector == "beaconing"]
    assert f and 29 < f[0].evidence["mean_interval_s"] < 31


def test_irregular_connections_are_not_beaconing(tmp_path):
    rnd = random.Random(4)
    cap = Capture()
    t = 0.0
    for k in range(12):
        t += rnd.uniform(5, 300)
        handshake(cap, t, "10.0.0.31", "198.51.100.7", 52000 + k, 443)
    assert "beaconing" not in kinds(run(cap, tmp_path))


# ------------------------------------------------------------------ cleartext credentials

def test_ftp_and_basic_auth_credentials_masked(tmp_path):
    cap = Capture()
    handshake(cap, 0, "10.0.0.31", "10.0.0.5", 51000, 21, b"USER alice\r\n")
    cap.ip(1, A, B, tcp("10.0.0.31", "10.0.0.5", 51000, 21, PSH | ACK, b"PASS hunter2\r\n"))
    handshake(cap, 2, "10.0.0.31", "10.0.0.10", 51001, 80,
              b"GET / HTTP/1.1\r\nAuthorization: Basic Ym9iOnMzY3JldA==\r\n\r\n")
    f = [x for x in run(cap, tmp_path) if x.detector == "cleartext_credentials"]
    text = " ".join(x.summary for x in f)
    assert "alice" in text and "bob" in text
    assert "hunter2" not in text and "s3cret" not in text  # passwords are masked
    assert sum(1 for x in f if x.severity == "high") == 2


def test_https_traffic_is_not_inspected(tmp_path):
    cap = Capture()
    handshake(cap, 0, "10.0.0.31", "10.0.0.10", 51001, 443, b"PASS not-really-cleartext\r\n")
    assert "cleartext_credentials" not in kinds(run(cap, tmp_path))


def test_imap_login_detected(tmp_path):
    cap = Capture()
    handshake(cap, 0, "10.0.0.31", "10.0.0.8", 51002, 143, b'a001 LOGIN "carol" "Spring!2026"\r\n')
    f = [x for x in run(cap, tmp_path) if x.detector == "cleartext_credentials"]
    assert len(f) == 1 and f[0].evidence["username"] == "carol"
    assert f[0].evidence["password"] == "S*******"
