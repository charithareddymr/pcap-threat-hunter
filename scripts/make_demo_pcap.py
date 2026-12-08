"""Generate samples/office-lan-incident.pcap: a small office LAN with benign traffic and
seven attacks mixed in. Run from the repository root:  python scripts/make_demo_pcap.py
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hunter.synth import ACK, PSH, RST, SYN, Capture, dns_query, icmp_echo, tcp, udp  # noqa: E402

random.seed(7)
T0 = 1767225600.0  # 2026-01-01 00:00:00 UTC

GW_IP, GW_MAC = "10.0.0.1", "00:11:22:33:44:01"
RESOLVER = "10.0.0.2"
ATTACKER_IP, ATTACKER_MAC = "10.0.0.66", "de:ad:be:ef:00:66"
VICTIM_IP, VICTIM_MAC = "10.0.0.23", "00:11:22:33:44:23"
SERVER_IP, SERVER_MAC = "10.0.0.20", "00:11:22:33:44:20"
FTP_IP, FTP_MAC = "10.0.0.5", "00:11:22:33:44:05"
USER_IP, USER_MAC = "10.0.0.31", "00:11:22:33:44:31"
WEB_IP, WEB_MAC = "10.0.0.10", "00:11:22:33:44:10"
C2_IP = "203.0.113.50"

cap = Capture()


def handshake(ts, cmac, smac, c, s, sport, dport, data=b""):
    cap.ip(ts, cmac, smac, tcp(c, s, sport, dport, SYN))
    cap.ip(ts + 0.01, smac, cmac, tcp(s, c, dport, sport, SYN | ACK))
    cap.ip(ts + 0.02, cmac, smac, tcp(c, s, sport, dport, ACK))
    if data:
        cap.ip(ts + 0.03, cmac, smac, tcp(c, s, sport, dport, PSH | ACK, data))


# Benign: normal browsing and DNS lookups from several office hosts
sites = ["www.wikipedia.org", "mail.google.com", "github.com", "docs.python.org", "news.ycombinator.com"]
for i in range(60):
    host = f"10.0.0.{random.choice([31, 32, 33, 34, 23])}"
    hmac = f"00:11:22:33:44:{int(host.split('.')[-1]):02x}"
    t = T0 + random.uniform(0, 900)
    cap.ip(t, hmac, GW_MAC, udp(host, RESOLVER, 40000 + i, 53, dns_query(random.choice(sites))))
    handshake(t + 0.05, hmac, GW_MAC, host, f"198.51.100.{random.randint(2, 250)}", 50000 + i, 443)

# Normal ARP: gateway announces itself
for k in range(5):
    cap.arp(T0 + 30 + k * 120, 2, GW_MAC, GW_IP, "10.0.0.31", USER_MAC)

# 1. Ping sweep of the subnet by the attacker
for h in range(1, 41):
    cap.ip(T0 + 120 + h * 0.05, ATTACKER_MAC, GW_MAC, icmp_echo(ATTACKER_IP, f"10.0.0.{h}", seq=h))

# 2. SYN port scan of the file server; 22, 80 and 445 are open
ports = random.sample(range(1, 1025), 150) + [22, 80, 445]
for n, port in enumerate(dict.fromkeys(ports)):
    t = T0 + 140 + n * 0.02
    cap.ip(t, ATTACKER_MAC, SERVER_MAC, tcp(ATTACKER_IP, SERVER_IP, 61000, port, SYN))
    flags = SYN | ACK if port in (22, 80, 445) else RST | ACK
    cap.ip(t + 0.001, SERVER_MAC, ATTACKER_MAC, tcp(SERVER_IP, ATTACKER_IP, port, 61000, flags))

# 3. ARP spoofing: attacker claims the gateway's IP
for k in range(12):
    cap.arp(T0 + 200 + k * 2, 2, ATTACKER_MAC, GW_IP, VICTIM_IP, VICTIM_MAC)

# 4. Cleartext FTP login and HTTP Basic auth
handshake(T0 + 260, USER_MAC, FTP_MAC, USER_IP, FTP_IP, 51515, 21)
cap.ip(T0 + 260.1, USER_MAC, FTP_MAC, tcp(USER_IP, FTP_IP, 51515, 21, PSH | ACK, b"USER backup_admin\r\n"))
cap.ip(T0 + 260.2, USER_MAC, FTP_MAC, tcp(USER_IP, FTP_IP, 51515, 21, PSH | ACK, b"PASS Winter2026!\r\n"))
handshake(T0 + 300, USER_MAC, WEB_MAC, USER_IP, WEB_IP, 51600, 80,
          b"GET /admin HTTP/1.1\r\nHost: intranet\r\nAuthorization: Basic aXRhZG1pbjpQQHNzdzByZA==\r\n\r\n")

# 5. C2 beaconing from the infected workstation every ~60s
for k in range(15):
    handshake(T0 + 100 + k * 60 + random.uniform(-1.5, 1.5), VICTIM_MAC, GW_MAC,
              VICTIM_IP, C2_IP, 52000 + k, 443)

# 6. DNS tunneling: data hex-encoded into query names
secret = bytes(random.getrandbits(8) for _ in range(1200)).hex()
for k in range(0, len(secret), 48):
    chunk = secret[k:k + 48]
    cap.ip(T0 + 400 + k / 48 * 0.8, VICTIM_MAC, GW_MAC,
           udp(VICTIM_IP, RESOLVER, 53000 + k // 48, 53, dns_query(f"{chunk}.{k // 48}.x.exfil-demo.net", qtype=16)))

# 7. SYN flood against the web server from spoofed addresses
for k in range(600):
    src = f"192.0.2.{random.randint(1, 254)}" if k % 2 else f"198.18.{random.randint(0, 255)}.{random.randint(1, 254)}"
    cap.ip(T0 + 600 + k * 0.004, GW_MAC, WEB_MAC, tcp(src, WEB_IP, random.randint(1024, 65535), 80, SYN))

out = Path(__file__).resolve().parents[1] / "samples" / "office-lan-incident.pcap"
cap.write(out)
print(f"wrote {out} ({len(cap.frames)} frames)")
