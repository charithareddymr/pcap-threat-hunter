"""Command-line entry point: python -m hunter capture.pcap"""
import argparse
import sys
from pathlib import Path

from . import detectors, report
from .decode import decode
from .pcap import PcapError, read_packets


def load(path):
    pkts = []
    for ts, linktype, frame in read_packets(path):
        p = decode(ts, linktype, frame)
        if p is not None:
            pkts.append(p)
    return pkts


def stats(pkts):
    hosts = {h for p in pkts for h in (p.src, p.dst) if h}
    ts = [p.ts for p in pkts if p.ts]
    return {"packets": len(pkts), "hosts": len(hosts),
            "duration_s": round(max(ts) - min(ts), 1) if ts else 0.0}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pcap-threat-hunter",
                                 description="Find network attacks in a .pcap or .pcapng file.")
    ap.add_argument("pcap", help="capture file (.pcap or .pcapng)")
    ap.add_argument("--json", metavar="FILE", help="write findings as JSON")
    ap.add_argument("--markdown", metavar="FILE", help="write a Markdown incident report")
    ap.add_argument("--navigator", metavar="FILE", help="write an ATT&CK Navigator layer")
    ap.add_argument("--only", nargs="+", choices=[d.__name__ for d in detectors.ALL],
                    help="run only these detectors")
    ap.add_argument("--scan-ports", type=int, help="ports probed before a port scan is reported (default 15)")
    ap.add_argument("--sweep-hosts", type=int, help="hosts probed before a sweep is reported (default 10)")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    t = detectors.Thresholds()
    if args.scan_ports:
        t.scan_ports = args.scan_ports
    if args.sweep_hosts:
        t.sweep_hosts = args.sweep_hosts

    try:
        pkts = load(args.pcap)
    except (OSError, PcapError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    findings = detectors.run_all(pkts, t, args.only)
    s = stats(pkts)
    source = Path(args.pcap).name
    print(report.text(findings, s, color=not args.no_color and sys.stdout.isatty()))
    if args.json:
        Path(args.json).write_text(report.to_json(findings, s))
    if args.markdown:
        Path(args.markdown).write_text(report.markdown(findings, s, source))
    if args.navigator:
        Path(args.navigator).write_text(report.navigator_layer(findings, source))
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
