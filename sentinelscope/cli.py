import argparse, sys
from . import __version__
from .scanner import scan
from .report import to_json, to_html
def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinelscope", description="Authorized web security posture scanner")
    ap.add_argument("url"); ap.add_argument("--html", metavar="FILE"); ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--i-am-authorized", action="store_true", help="Confirm you own or may test this target")
    ap.add_argument("--no-tls", action="store_true", help="Skip the TLS handshake/certificate check")
    ap.add_argument("--no-cors-probe", action="store_true", help="Skip the extra request with a probe Origin header")
    ap.add_argument("--version", action="version", version=f"sentinelscope {__version__}")
    a = ap.parse_args(argv)
    if not a.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own or may test this target.", file=sys.stderr); return 2
    try:
        r = scan(a.url, tls=not a.no_tls, cors_probe=not a.no_cors_probe)
    except Exception as e:
        print(f"Error: scan failed: {e}", file=sys.stderr); return 1
    print(f"Target {r['target']}  Score {r['score']}/100  Grade {r['grade']}  Findings {len(r['findings'])}")
    for f in r["findings"]:
        print(f"[{f['severity'].upper():8}] {f['title']} - {f['detail']}")
    try:
        if a.json:
            with open(a.json, "w") as fh: fh.write(to_json(r))
            print("JSON:", a.json)
        if a.html:
            with open(a.html, "w") as fh: fh.write(to_html(r))
            print("HTML:", a.html)
    except OSError as e:
        print(f"Error: could not write report: {e}", file=sys.stderr); return 1
    return 0
if __name__ == "__main__": raise SystemExit(main())
