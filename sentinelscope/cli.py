import argparse, sys
from .scanner import scan
from .report import to_json, to_html
def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinelscope", description="Authorized web security posture scanner")
    ap.add_argument("url"); ap.add_argument("--html", metavar="FILE"); ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--i-am-authorized", action="store_true", help="Confirm you own or may test this target")
    a = ap.parse_args(argv)
    if not a.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own or may test this target.", file=sys.stderr); return 2
    r = scan(a.url)
    print(f"Target {r['target']}  Score {r['score']}/100  Grade {r['grade']}  Findings {len(r['findings'])}")
    for f in r["findings"]:
        print(f"[{f['severity'].upper():8}] {f['title']} - {f['detail']}")
    if a.json: open(a.json, "w").write(to_json(r)); print("JSON:", a.json)
    if a.html: open(a.html, "w").write(to_html(r)); print("HTML:", a.html)
    return 0
if __name__ == "__main__": raise SystemExit(main())
