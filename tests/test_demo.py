"""End to end: the demo capture produces exactly the seven planted attacks."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_demo_capture(tmp_path):
    subprocess.run([sys.executable, "scripts/make_demo_pcap.py"], cwd=ROOT, check=True, capture_output=True)
    out = tmp_path / "f.json"
    layer = tmp_path / "layer.json"
    r = subprocess.run([sys.executable, "-m", "hunter", "samples/office-lan-incident.pcap", "--no-color",
                        "--json", str(out), "--navigator", str(layer)], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 1  # high-severity findings present
    found = {f["detector"] for f in json.loads(out.read_text())["findings"]}
    assert found == {"port_scan", "host_sweep", "syn_flood", "arp_spoofing",
                     "dns_tunneling", "beaconing", "cleartext_credentials"}
    techniques = {t["techniqueID"] for t in json.loads(layer.read_text())["techniques"]}
    assert {"T1046", "T1557.002", "T1071.004", "T1499.001", "T1040"} <= techniques
