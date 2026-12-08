"""MITRE ATT&CK techniques used by the detectors (Enterprise matrix)."""
TECHNIQUES = {
    "T1046": ("Network Service Discovery", "discovery"),
    "T1018": ("Remote System Discovery", "discovery"),
    "T1499.001": ("Endpoint Denial of Service: OS Exhaustion Flood", "impact"),
    "T1557.002": ("Adversary-in-the-Middle: ARP Cache Poisoning", "credential-access"),
    "T1071.004": ("Application Layer Protocol: DNS", "command-and-control"),
    "T1048": ("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1071": ("Application Layer Protocol", "command-and-control"),
    "T1040": ("Network Sniffing", "credential-access"),
}


def name(tid):
    return TECHNIQUES.get(tid, ("Unknown", ""))[0]
