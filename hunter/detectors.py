"""Detection logic. Each detector takes the decoded packets and returns Findings."""
import base64
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import mean, pstdev

from .decode import ACK, RST, SYN

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    detector: str
    severity: str
    techniques: list
    summary: str
    src: str = ""
    dst: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    evidence: dict = field(default_factory=dict)


@dataclass
class Thresholds:
    scan_ports: int = 15          # distinct ports probed on one host
    sweep_hosts: int = 10         # distinct hosts probed by one source
    flood_syns: int = 200         # SYNs to one service
    flood_rate: float = 50.0      # SYNs per second
    flood_completion: float = 0.1 # max share of handshakes completed
    dns_unique_subdomains: int = 20
    dns_entropy: float = 3.5
    dns_sub_length: int = 30
    beacon_min_events: int = 6
    beacon_max_cv: float = 0.15   # stdev / mean of the intervals
    beacon_min_interval: float = 1.0


# ---------------------------------------------------------------- discovery

def port_scan(pkts, t):
    """One source sending SYNs to many ports on one host (vertical scan)."""
    probes = defaultdict(set)
    times = defaultdict(list)
    answered = defaultdict(lambda: {"open": set(), "closed": set()})
    for p in pkts:
        if p.is_syn:
            probes[(p.src, p.dst)].add(p.dport)
            times[(p.src, p.dst)].append(p.ts)
        elif p.proto == "tcp" and (p.src and p.dst):
            key = (p.dst, p.src)  # reply direction
            if p.is_synack:
                answered[key]["open"].add(p.sport)
            elif p.flags & RST:
                answered[key]["closed"].add(p.sport)
    out = []
    for (src, dst), ports in probes.items():
        if len(ports) < t.scan_ports:
            continue
        ts = times[(src, dst)]
        open_ports = sorted(answered[(src, dst)]["open"] & ports)
        out.append(Finding(
            "port_scan", "high" if len(ports) >= 100 else "medium", ["T1046"],
            f"{src} probed {len(ports)} TCP ports on {dst} in {max(ts) - min(ts):.1f}s"
            + (f"; open: {_list(open_ports)}" if open_ports else ""),
            src, dst, min(ts), max(ts),
            {"ports_probed": len(ports), "open_ports": open_ports,
             "closed_ports": len(answered[(src, dst)]["closed"] & ports),
             "sample_ports": sorted(ports)[:20]}))
    return out


def host_sweep(pkts, t):
    """One source probing many hosts: ICMP echo, or half-open TCP probes to one port.

    Only TCP probes that never completed a handshake count, so a browser opening
    HTTPS connections to many sites is not mistaken for a sweep.
    """
    icmp = defaultdict(set)
    syn = defaultdict(set)
    times = defaultdict(list)
    completed = set()  # (client, server, server_port) that sent a final ACK
    for p in pkts:
        if p.proto == "icmp" and p.icmp_type == 8:
            icmp[p.src].add(p.dst)
            times[(p.src, "icmp")].append(p.ts)
        elif p.is_syn:
            syn[(p.src, p.dport)].add(p.dst)
            times[(p.src, p.dport)].append(p.ts)
        elif p.proto == "tcp" and p.flags & ACK and not p.flags & (SYN | RST):
            completed.add((p.src, p.dst, p.dport))
    out = []
    for src, hosts in icmp.items():
        if len(hosts) >= t.sweep_hosts:
            ts = times[(src, "icmp")]
            out.append(Finding("host_sweep", "medium", ["T1018"],
                               f"{src} sent ICMP echo requests to {len(hosts)} hosts (ping sweep)",
                               src, "", min(ts), max(ts),
                               {"method": "icmp", "hosts": len(hosts), "sample_hosts": _ipsort(hosts)[:10]}))
    for (src, port), hosts in syn.items():
        half_open = {h for h in hosts if (src, h, port) not in completed}
        if len(half_open) >= t.sweep_hosts:
            ts = times[(src, port)]
            out.append(Finding("host_sweep", "medium", ["T1046", "T1018"],
                               f"{src} sent half-open probes to TCP port {port} on {len(half_open)} hosts",
                               src, "", min(ts), max(ts),
                               {"method": f"tcp/{port}", "hosts": len(half_open),
                                "sample_hosts": _ipsort(half_open)[:10]}))
    return out


# -------------------------------------------------------------- denial of service

def syn_flood(pkts, t):
    """Many SYNs to one service at a high rate, with few completed handshakes."""
    syns = defaultdict(list)
    srcs = defaultdict(set)
    handshakes = defaultdict(set)    # (dst, dport) -> set of client (src, sport) that SYNed
    completed = defaultdict(set)
    for p in pkts:
        if p.is_syn:
            syns[(p.dst, p.dport)].append(p.ts)
            srcs[(p.dst, p.dport)].add(p.src)
            handshakes[(p.dst, p.dport)].add((p.src, p.sport))
        elif p.proto == "tcp" and p.flags & ACK and not p.flags & SYN:
            if (p.src, p.sport) in handshakes.get((p.dst, p.dport), ()):
                completed[(p.dst, p.dport)].add((p.src, p.sport))
    out = []
    for (dst, port), ts in syns.items():
        rate = _peak_rate(sorted(ts))
        done = len(completed[(dst, port)]) / max(len(handshakes[(dst, port)]), 1)
        if len(ts) >= t.flood_syns and rate >= t.flood_rate and done <= t.flood_completion:
            n_src = len(srcs[(dst, port)])
            out.append(Finding(
                "syn_flood", "high", ["T1499.001"],
                f"{len(ts)} SYNs to {dst}:{port}, peaking at {rate:.0f}/s, from {n_src} source IPs; "
                f"{done:.0%} of handshakes completed" + (" (likely spoofed sources)" if n_src > 50 else ""),
                "", dst, min(ts), max(ts),
                {"syns": len(ts), "peak_rate_per_s": round(rate, 1), "unique_sources": n_src,
                 "handshake_completion": round(done, 3)}))
    return out


def _peak_rate(ts, window=1.0):
    """Highest number of events in any `window`-second span, per second."""
    best, lo = 0, 0
    for hi in range(len(ts)):
        while ts[hi] - ts[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best / window


# ------------------------------------------------------------ adversary in the middle

def arp_spoofing(pkts, t):
    """An IP address claimed by more than one MAC address in ARP traffic."""
    claims = defaultdict(lambda: defaultdict(list))   # ip -> mac -> [ts]
    for p in pkts:
        if p.proto == "arp" and p.arp_sender_ip != "0.0.0.0":
            claims[p.arp_sender_ip][p.arp_sender_mac].append(p.ts)
    out = []
    for ip, macs in claims.items():
        if len(macs) < 2:
            continue
        # The MAC seen first is treated as the legitimate owner.
        ordered = sorted(macs.items(), key=lambda kv: min(kv[1]))
        first_mac = ordered[0][0]
        for spoof_mac, ts in ordered[1:]:
            others = sorted({i for i, m in claims.items() if spoof_mac in m and i != ip})
            out.append(Finding(
                "arp_spoofing", "high", ["T1557.002"],
                f"{ip} was claimed by {spoof_mac} after {first_mac}; "
                f"{len(ts)} ARP packets from the new MAC",
                spoof_mac, ip, min(ts), max(ts),
                {"ip": ip, "original_mac": first_mac, "new_mac": spoof_mac,
                 "arp_packets": len(ts), "other_ips_claimed_by_new_mac": others}))
    return out


# ------------------------------------------------------------------ C2 and exfiltration

def _entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _base_domain(qname):
    parts = qname.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else qname


def dns_tunneling(pkts, t):
    """Many long, random-looking, unique subdomains under one domain."""
    subs = defaultdict(set)
    clients = defaultdict(set)
    qtypes = defaultdict(Counter)
    times = defaultdict(list)
    for p in pkts:
        if p.dns_qname and not p.dns_is_response:
            base = _base_domain(p.dns_qname)
            sub = p.dns_qname[: -len(base)].rstrip(".")
            if sub:
                subs[base].add(sub)
            clients[base].add(p.src)
            qtypes[base][p.dns_qtype] += 1
            times[base].append(p.ts)
    out = []
    for base, names in subs.items():
        if len(names) < t.dns_unique_subdomains:
            continue
        avg_len = mean(len(n) for n in names)
        avg_ent = mean(_entropy(n.replace(".", "")) for n in names)
        if avg_ent < t.dns_entropy and avg_len < t.dns_sub_length:
            continue
        txt_share = (qtypes[base][16] + qtypes[base][10]) / sum(qtypes[base].values())
        bytes_out = sum(len(n.replace(".", "")) for n in names)
        out.append(Finding(
            "dns_tunneling", "high", ["T1071.004", "T1048"],
            f"{len(names)} unique subdomains of {base} (avg {avg_len:.0f} chars, "
            f"entropy {avg_ent:.2f} bits/char); {bytes_out:,} characters of data in query names",
            ", ".join(sorted(clients[base])), base, min(times[base]), max(times[base]),
            {"domain": base, "unique_subdomains": len(names), "avg_subdomain_length": round(avg_len, 1),
             "avg_entropy": round(avg_ent, 2), "txt_or_null_share": round(txt_share, 2),
             "encoded_characters": bytes_out, "sample": sorted(names)[:3]}))
    return out


def beaconing(pkts, t):
    """Connections from one host to the same destination at near-constant intervals."""
    starts = defaultdict(list)
    for p in pkts:
        if p.is_syn:
            starts[(p.src, p.dst, p.dport, "tcp")].append(p.ts)
        elif p.proto == "udp" and p.dport not in (53, 5353, 123, 67, 68) and p.payload:
            starts[(p.src, p.dst, p.dport, "udp")].append(p.ts)
    out = []
    for (src, dst, port, proto), ts in starts.items():
        ts = sorted(ts)
        if proto == "udp":  # one event per burst: collapse packets <0.5s apart
            ts = [x for i, x in enumerate(ts) if i == 0 or x - ts[i - 1] > 0.5]
        if len(ts) < t.beacon_min_events:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        avg = mean(gaps)
        if avg < t.beacon_min_interval:
            continue
        cv = pstdev(gaps) / avg
        if cv <= t.beacon_max_cv:
            out.append(Finding(
                "beaconing", "high" if cv <= 0.05 else "medium", ["T1071"],
                f"{src} connected to {dst}:{port}/{proto} {len(ts)} times every "
                f"{avg:.1f}s (jitter {cv:.0%})",
                src, dst, ts[0], ts[-1],
                {"events": len(ts), "mean_interval_s": round(avg, 2),
                 "jitter_cv": round(cv, 3), "port": port, "protocol": proto}))
    return out


# ------------------------------------------------------------------ cleartext credentials

_HTTP_BASIC = re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)
_FORM_PASS = re.compile(rb"(?:^|&)(?:pass|password|passwd|pwd)=([^&\s]+)", re.I)
_LINE_CMD = re.compile(rb"^(USER|PASS)\s+(\S+)", re.I | re.M)
_IMAP_LOGIN = re.compile(rb"^\S+\s+LOGIN\s+\"?([^\s\"]+)\"?\s+\"?([^\s\"]+)", re.I | re.M)
CLEARTEXT_PORTS = {21: "FTP", 110: "POP3", 143: "IMAP", 80: "HTTP", 8080: "HTTP"}


def mask(secret):
    return secret[:1] + "*" * 7 if secret else ""


def cleartext_credentials(pkts, t):
    """Usernames and passwords sent without encryption (FTP, POP3, IMAP, HTTP)."""
    out = []
    seen = set()
    for p in pkts:
        if p.proto != "tcp" or not p.payload or p.dport not in CLEARTEXT_PORTS:
            continue
        service = CLEARTEXT_PORTS[p.dport]
        found = []
        m = _HTTP_BASIC.search(p.payload)
        if m:
            try:
                user, _, pw = base64.b64decode(m.group(1)).decode("utf-8", "replace").partition(":")
                found.append(("HTTP Basic auth", user, pw))
            except ValueError:
                pass
        if p.payload[:5].upper() == b"POST ":
            body = p.payload.split(b"\r\n\r\n", 1)[-1]
            fm = _FORM_PASS.search(body)
            if fm:
                found.append(("HTTP form login", "", fm.group(1).decode("utf-8", "replace")))
        for user, pw in _IMAP_LOGIN.findall(p.payload):
            found.append(("IMAP login", user.decode("utf-8", "replace"), pw.decode("utf-8", "replace")))
        for cmd, val in _LINE_CMD.findall(p.payload):
            cmd = cmd.upper().decode()
            val = val.decode("utf-8", "replace")
            if cmd == "PASS":
                found.append((f"{service} password", "", val))
            else:
                found.append((f"{service} username", val, ""))
        for kind, user, pw in found:
            key = (p.src, p.dst, kind, user, pw)
            if key in seen:
                continue
            seen.add(key)
            what = ", ".join(x for x in (f"user '{user}'" if user else "",
                                          f"password {mask(pw)}" if pw else "") if x)
            out.append(Finding(
                "cleartext_credentials", "high" if pw else "medium", ["T1040"],
                f"{kind} sent in cleartext from {p.src} to {p.dst}:{p.dport}: {what}",
                p.src, p.dst, p.ts, p.ts,
                {"service": service, "kind": kind, "username": user, "password": mask(pw)}))
    return out


ALL = [port_scan, host_sweep, syn_flood, arp_spoofing, dns_tunneling, beaconing, cleartext_credentials]


def run_all(pkts, thresholds=None, only=None):
    t = thresholds or Thresholds()
    findings = []
    for det in ALL:
        if only and det.__name__ not in only:
            continue
        findings.extend(det(pkts, t))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return findings


def _list(xs, n=10):
    xs = list(xs)
    return ", ".join(map(str, xs[:n])) + (f" (+{len(xs) - n} more)" if len(xs) > n else "")


def _ipsort(ips):
    def key(ip):
        try:
            return tuple(int(x) for x in ip.split("."))
        except ValueError:
            return (999,)
    return sorted(ips, key=key)
