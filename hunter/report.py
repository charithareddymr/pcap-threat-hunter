"""Render findings as a terminal summary, JSON, Markdown or an ATT&CK Navigator layer."""
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .attack import TECHNIQUES, name

COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
RESET = "\033[0m"


def _time(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S") if ts else "-"


def stats_line(stats):
    return (f"{stats['packets']:,} packets, {stats['hosts']} IPv4 hosts, "
            f"{stats['duration_s']:.0f}s of traffic")


def text(findings, stats, color=True):
    lines = [f"pcap-threat-hunter {__version__}: {stats_line(stats)}", ""]
    if not findings:
        lines.append("No findings.")
    for f in findings:
        sev = f.severity.upper().ljust(6)
        if color:
            sev = COLORS[f.severity] + sev + RESET
        lines.append(f"[{sev}] {_time(f.first_seen)}  {f.detector:<22} {f.summary}")
        lines.append(" " * 19 + "ATT&CK: " + ", ".join(f"{t} {name(t)}" for t in f.techniques))
    counts = Counter(f.severity for f in findings)
    lines += ["", f"{len(findings)} findings: " +
              ", ".join(f"{counts[s]} {s}" for s in ("high", "medium", "low") if counts[s])]
    return "\n".join(lines)


def to_json(findings, stats):
    return json.dumps({"tool": "pcap-threat-hunter", "version": __version__, "stats": stats,
                       "findings": [asdict(f) for f in findings]}, indent=2)


def markdown(findings, stats, source):
    out = [f"# Network threat hunt: `{source}`", "",
           f"**Capture:** {stats_line(stats)}  ", f"**Findings:** {len(findings)}", "",
           "| Severity | Time (UTC) | Detector | Finding | ATT&CK |", "|---|---|---|---|---|"]
    for f in findings:
        out.append(f"| {f.severity} | {_time(f.first_seen)} | {f.detector} | "
                   f"{f.summary.replace('|', '/')} | {', '.join(f.techniques)} |")
    techs = sorted({t for f in findings for t in f.techniques})
    if techs:
        out += ["", "## ATT&CK techniques observed", ""]
        out += [f"- **{t}** {name(t)} ({TECHNIQUES[t][1]})" for t in techs]
    out += ["", "## Recommended actions", ""]
    out += [f"- {a}" for a in recommendations(findings)] or ["- None."]
    return "\n".join(out) + "\n"


RECS = {
    "port_scan": "Block or isolate the scanning host and confirm whether the scan was authorized; close or firewall any open ports that do not need to be exposed.",
    "host_sweep": "Treat the sweeping host as a possible foothold doing reconnaissance; restrict ICMP and east-west traffic between workstation subnets.",
    "syn_flood": "Enable SYN cookies and per-source rate limits on the target, and ask the upstream provider or DDoS service to filter the flood.",
    "arp_spoofing": "Enable Dynamic ARP Inspection and DHCP snooping on the switch, pin a static ARP entry for the gateway, and investigate the host that owns the spoofing MAC.",
    "dns_tunneling": "Block the tunneling domain at the DNS resolver, force all clients through internal resolvers, and image the client host for malware.",
    "beaconing": "Block the beacon destination at the egress firewall and investigate the source host for a command-and-control implant.",
    "cleartext_credentials": "Reset the exposed credentials, then replace the cleartext protocol with an encrypted one (SFTP/FTPS, HTTPS, IMAPS/POP3S).",
}


def recommendations(findings):
    seen = []
    for f in findings:
        if f.detector not in seen:
            seen.append(f.detector)
    return [RECS[d] for d in seen if d in RECS]


def navigator_layer(findings, source):
    """ATT&CK Navigator layer (v4.5 format) scoring each technique by number of findings."""
    hits = Counter(t for f in findings for t in f.techniques)
    return json.dumps({
        "name": f"pcap-threat-hunter: {source}",
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": "Techniques observed in a packet capture by pcap-threat-hunter",
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": max(hits.values(), default=1)},
        "techniques": [{"techniqueID": t, "tactic": TECHNIQUES[t][1], "score": n,
                        "comment": "; ".join(f.summary for f in findings if t in f.techniques)[:500]}
                       for t, n in sorted(hits.items())],
    }, indent=2)
