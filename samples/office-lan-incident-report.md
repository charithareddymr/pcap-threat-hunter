# Network threat hunt: `office-lan-incident.pcap`

**Capture:** 1,303 packets, 571 IPv4 hosts, 940s of traffic  
**Findings:** 9

| Severity | Time (UTC) | Detector | Finding | ATT&CK |
|---|---|---|---|---|
| high | 00:01:40 | beaconing | 10.0.0.23 connected to 203.0.113.50:443/tcp 15 times every 60.0s (jitter 2%) | T1071 |
| high | 00:02:20 | port_scan | 10.0.0.66 probed 151 TCP ports on 10.0.0.20 in 3.0s; open: 22, 80, 445 | T1046 |
| high | 00:03:20 | arp_spoofing | 10.0.0.1 was claimed by de:ad:be:ef:00:66 after 00:11:22:33:44:01; 12 ARP packets from the new MAC | T1557.002 |
| high | 00:04:20 | cleartext_credentials | FTP password sent in cleartext from 10.0.0.31 to 10.0.0.5:21: password W******* | T1040 |
| high | 00:05:00 | syn_flood | 601 SYNs to 10.0.0.10:80, peaking at 251/s, from 476 source IPs; 0% of handshakes completed (likely spoofed sources) | T1499.001 |
| high | 00:05:00 | cleartext_credentials | HTTP Basic auth sent in cleartext from 10.0.0.31 to 10.0.0.10:80: user 'itadmin', password P******* | T1040 |
| high | 00:06:40 | dns_tunneling | 50 unique subdomains of exfil-demo.net (avg 53 chars, entropy 3.82 bits/char); 2,540 characters of data in query names | T1071.004, T1048 |
| medium | 00:02:00 | host_sweep | 10.0.0.66 sent ICMP echo requests to 40 hosts (ping sweep) | T1018 |
| medium | 00:04:20 | cleartext_credentials | FTP username sent in cleartext from 10.0.0.31 to 10.0.0.5:21: user 'backup_admin' | T1040 |

## ATT&CK techniques observed

- **T1018** Remote System Discovery (discovery)
- **T1040** Network Sniffing (credential-access)
- **T1046** Network Service Discovery (discovery)
- **T1048** Exfiltration Over Alternative Protocol (exfiltration)
- **T1071** Application Layer Protocol (command-and-control)
- **T1071.004** Application Layer Protocol: DNS (command-and-control)
- **T1499.001** Endpoint Denial of Service: OS Exhaustion Flood (impact)
- **T1557.002** Adversary-in-the-Middle: ARP Cache Poisoning (credential-access)

## Recommended actions

- Block the beacon destination at the egress firewall and investigate the source host for a command-and-control implant.
- Block or isolate the scanning host and confirm whether the scan was authorized; close or firewall any open ports that do not need to be exposed.
- Enable Dynamic ARP Inspection and DHCP snooping on the switch, pin a static ARP entry for the gateway, and investigate the host that owns the spoofing MAC.
- Reset the exposed credentials, then replace the cleartext protocol with an encrypted one (SFTP/FTPS, HTTPS, IMAPS/POP3S).
- Enable SYN cookies and per-source rate limits on the target, and ask the upstream provider or DDoS service to filter the flood.
- Block the tunneling domain at the DNS resolver, force all clients through internal resolvers, and image the client host for malware.
- Treat the sweeping host as a possible foothold doing reconnaissance; restrict ICMP and east-west traffic between workstation subnets.
