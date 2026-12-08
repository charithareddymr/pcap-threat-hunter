# pcap-threat-hunter

A network threat-hunting tool that reads Wireshark captures (`.pcap` and `.pcapng`)
and finds attacks in them: port scans, ping sweeps, SYN floods, ARP spoofing, DNS
tunneling, command-and-control beaconing and passwords sent in cleartext. Each
finding is mapped to MITRE ATT&CK and comes with a recommended response.

It is written in pure Python with **no dependencies**. The packet parsing (Ethernet,
VLAN, ARP, IPv4, TCP, UDP, ICMP, DNS and the pcap/pcapng file formats) is
implemented from scratch rather than with Scapy, so every detection is easy to read.

```mermaid
flowchart LR
    P[.pcap / .pcapng] --> R[File reader<br/>pcap + pcapng]
    R --> D[Decoder<br/>Ethernet · ARP · IPv4<br/>TCP · UDP · ICMP · DNS]
    D --> X{7 detectors}
    X --> T[Terminal summary]
    X --> J[JSON findings]
    X --> M[Markdown incident report]
    X --> N[ATT&CK Navigator layer]
```

## Quick start

```bash
git clone https://github.com/charithareddymr/pcap-threat-hunter
cd pcap-threat-hunter
python scripts/make_demo_pcap.py        # builds samples/office-lan-incident.pcap
python -m hunter samples/office-lan-incident.pcap \
    --markdown report.md --navigator layer.json --json findings.json
```

Python 3.10+ only; nothing to install. The exit code is `1` when any high-severity
finding is present, so the tool can gate a pipeline or a scheduled job.

## Detections

| Detector | What it looks for | ATT&CK |
|---|---|---|
| `port_scan` | One source sending SYNs to many ports on one host; reports which ports answered SYN-ACK (open) | T1046 Network Service Discovery |
| `host_sweep` | ICMP echo to many hosts, or **half-open** TCP probes to one port on many hosts | T1018, T1046 |
| `syn_flood` | Peak SYN rate to one service (1-second sliding window) with almost no completed handshakes; flags likely spoofed sources | T1499.001 OS Exhaustion Flood |
| `arp_spoofing` | One IP address claimed by a second MAC address (for example the gateway being impersonated) | T1557.002 ARP Cache Poisoning |
| `dns_tunneling` | Many unique, long, high-entropy subdomains under one domain; reports how much data was encoded and the TXT/NULL query share | T1071.004, T1048 |
| `beaconing` | Repeated connections to the same destination at near-constant intervals (low coefficient of variation) | T1071 Application Layer Protocol |
| `cleartext_credentials` | FTP/POP3 `USER`/`PASS`, IMAP `LOGIN`, HTTP Basic auth and HTTP form passwords sent without TLS. **Passwords are masked** in all output | T1040 Network Sniffing |

Thresholds live in `hunter/detectors.py` (`Thresholds`); the most common ones can be
changed on the command line (`--scan-ports`, `--sweep-hosts`). Run a subset with
`--only port_scan arp_spoofing`.

## Demo: an office LAN incident

`scripts/make_demo_pcap.py` builds a 1,303-packet capture (seeded, so it is identical on every run) of a small office network:
normal browsing and DNS from five workstations, with seven attacks mixed in. All
addresses are private or documentation ranges.

```
$ python -m hunter samples/office-lan-incident.pcap
pcap-threat-hunter 1.0.0: 1,303 packets, 571 IPv4 hosts, 940s of traffic

[HIGH  ] 00:01:40  beaconing              10.0.0.23 connected to 203.0.113.50:443/tcp 15 times every 60.0s (jitter 2%)
[HIGH  ] 00:02:20  port_scan              10.0.0.66 probed 151 TCP ports on 10.0.0.20 in 3.0s; open: 22, 80, 445
[HIGH  ] 00:03:20  arp_spoofing           10.0.0.1 was claimed by de:ad:be:ef:00:66 after 00:11:22:33:44:01; 12 ARP packets from the new MAC
[HIGH  ] 00:04:20  cleartext_credentials  FTP password sent in cleartext from 10.0.0.31 to 10.0.0.5:21: password W*******
[HIGH  ] 00:05:00  syn_flood              601 SYNs to 10.0.0.10:80, peaking at 251/s, from 476 source IPs; 0% of handshakes completed (likely spoofed sources)
[HIGH  ] 00:05:00  cleartext_credentials  HTTP Basic auth sent in cleartext from 10.0.0.31 to 10.0.0.10:80: user 'itadmin', password P*******
[HIGH  ] 00:06:40  dns_tunneling          50 unique subdomains of exfil-demo.net (avg 53 chars, entropy 3.82 bits/char); 2,540 characters of data in query names
[MEDIUM] 00:02:00  host_sweep             10.0.0.66 sent ICMP echo requests to 40 hosts (ping sweep)
[MEDIUM] 00:04:20  cleartext_credentials  FTP username sent in cleartext from 10.0.0.31 to 10.0.0.5:21: user 'backup_admin'

9 findings: 7 high, 2 medium
```

(ATT&CK lines trimmed.) All seven planted attacks are found and none of the 60
benign browsing sessions are flagged. The full outputs are in [`samples/`](samples):
[the Markdown incident report](samples/office-lan-incident-report.md), the
[JSON findings](samples/office-lan-incident.json) and an
[ATT&CK Navigator layer](samples/office-lan-incident-layer.json) you can load at
<https://mitre-attack.github.io/attack-navigator/> (Open Existing Layer → Upload from local).

After generating it, open `samples/office-lan-incident.pcap` in Wireshark to see the same attacks by hand,
for example with the display filters `arp.duplicate-address-detected`,
`tcp.flags.syn==1 && tcp.flags.ack==0` and `dns.qry.name contains "exfil"`.

## Tuning against false positives

The first version of two detectors was wrong on the demo capture, and the fixes are
the interesting part of the project:

- **Browsing looked like a sweep.** A workstation opening HTTPS connections to 15
  different sites matched "one source, many hosts, same port". Real sweeps are
  mostly half-open (a SYN scanner never sends the final ACK), so the detector now
  counts only probes that never completed a handshake. Test:
  `test_browsing_many_https_sites_is_not_a_sweep`.
- **The SYN flood was missed.** Averaging SYNs over the whole capture diluted a
  2-second burst of 600 SYNs to about 2 per second, because a legitimate connection
  to the same server five minutes earlier stretched the time span. The detector now
  measures the **peak** rate in a 1-second sliding window.

Every detector has a test for the attack and a test for benign look-alike traffic
(normal DNS, stable ARP, a busy but healthy web server, irregular connections, HTTPS).

## Tests

```bash
pip install pytest
python -m pytest -q        # 22 tests
```

The suite covers each detector, classic pcap in both byte orders and nanosecond
resolution, pcapng, and an end-to-end run of the demo. The decoder was also fuzzed
with 60,000 corrupted and truncated frames without an exception. CI runs the tests
on Python 3.10 to 3.13.

## Repository layout

```
hunter/
  pcap.py        pcap and pcapng reader
  decode.py      Ethernet/VLAN/ARP/IPv4/TCP/UDP/ICMP/DNS decoder
  detectors.py   the seven detectors and their thresholds
  attack.py      ATT&CK technique names and tactics
  report.py      terminal, JSON, Markdown and Navigator output
  synth.py       builds synthetic frames and writes pcaps (tests and demo)
  cli.py         command-line interface
scripts/make_demo_pcap.py
samples/         reports from the demo capture (the .pcap is generated)
tests/
```

## Limitations

- IPv4 only, and no TCP stream reassembly: a credential split across two segments is missed.
- Encrypted traffic is not inspected; beaconing is found from timing, not content.
- Fixed thresholds suit a small network. A large network needs per-environment
  baselines, and allow-lists for known scanners, monitoring systems and CDNs.
- Beaconing with heavy random jitter (above about 15%) is not detected.

## License

MIT
