import argparse, sys
from . import __version__
from .scanner import (scan, scan_many, fetch_sitemap, severity_at_least,
                      SEVERITY_ORDER, MAX_URLS_DEFAULT, MAX_URLS_HARD)
from .report import to_json, to_html, to_sarif

def _print_target(r):
    if r.get("error"):
        print(f"Target {r['target']}  ERROR: {r['error']}")
        return
    print(f"Target {r['target']}  Score {r['score']}/100  Grade {r['grade']}  Findings {len(r['findings'])}")
    for hop in r.get("redirects", []):
        print(f"  Redirect {hop['status']}: {hop['url']} -> {hop['location']}")
    for f in r["findings"]:
        print(f"[{f['severity'].upper():8}] {f['title']} - {f['detail']}")

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sentinelscope",
        description="Authorized web security posture scanner",
        epilog="Exit codes: 0 = scan completed (and --fail-on threshold not met); "
               "1 = scan/report error, a target in a batch failed, or the "
               "--fail-on threshold was met; 2 = usage error or missing "
               "--i-am-authorized.")
    ap.add_argument("urls", nargs="*", metavar="URL",
                    help="one or more URLs to scan (optional if --sitemap is given)")
    ap.add_argument("--sitemap", metavar="URL",
                    help="also scan page URLs listed in this sitemap.xml "
                         "(a sitemap index is followed one level)")
    ap.add_argument("--max-urls", type=int, default=MAX_URLS_DEFAULT, metavar="N",
                    help=f"max URLs scanned per batch (default {MAX_URLS_DEFAULT}, "
                         f"hard cap {MAX_URLS_HARD}); extras are skipped and reported")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                    help="exit 1 if any finding is at or above this severity "
                         "(info|low|medium|high|critical), for CI gating")
    ap.add_argument("--html", metavar="FILE"); ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--sarif", metavar="FILE", help="write a SARIF 2.1.0 report")
    ap.add_argument("--i-am-authorized", action="store_true", help="Confirm you own or may test this target")
    ap.add_argument("--no-tls", action="store_true", help="Skip the TLS handshake/certificate check")
    ap.add_argument("--no-cors-probe", action="store_true", help="Skip the extra request with a probe Origin header")
    ap.add_argument("--version", action="version", version=f"sentinelscope {__version__}")
    a = ap.parse_args(argv)
    if not 1 <= a.max_urls <= MAX_URLS_HARD:
        ap.error(f"--max-urls must be between 1 and {MAX_URLS_HARD}")
    if not a.urls and not a.sitemap:
        ap.error("give at least one URL or --sitemap URL")
    if not a.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own or may test this target.", file=sys.stderr); return 2
    urls = list(a.urls)
    if a.sitemap:
        sitemap_url = a.sitemap if a.sitemap.startswith(("http://", "https://")) else "https://" + a.sitemap
        try:
            found = fetch_sitemap(sitemap_url, limit=a.max_urls)
        except Exception as e:
            print(f"Error: could not fetch sitemap: {e}", file=sys.stderr)
            if not urls:
                return 1
            found = []
        if not found and not urls:
            print("Error: sitemap listed no page URLs.", file=sys.stderr); return 1
        print(f"Sitemap {sitemap_url}: {len(found)} URL(s)")
        urls += found
    kwargs = {"tls": not a.no_tls, "cors_probe": not a.no_cors_probe}
    batch = len(urls) > 1
    try:
        r = scan_many(urls, max_urls=a.max_urls, **kwargs) if batch else scan(urls[0], **kwargs)
    except Exception as e:
        print(f"Error: scan failed: {e}", file=sys.stderr); return 1
    if batch:
        s = r["summary"]
        print(f"Comparison (worst first): {s['scanned']} scanned, {s['errors']} error(s), "
              f"average score {s['average_score']}")
        for i, row in enumerate(s["ranking"], 1):
            if row["error"]:
                print(f"{i:3}. ERROR  {row['target']}  ({row['error']})")
            else:
                print(f"{i:3}. {row['score']:3}/100 {row['grade']}  "
                      f"{row['findings']} finding(s)  {row['target']}")
        if s["truncated"]:
            print(f"Warning: {s['truncated']} URL(s) skipped over the --max-urls "
                  f"limit of {s['limit']}.", file=sys.stderr)
        for target in r["results"]:
            print()
            _print_target(target)
    else:
        _print_target(r)
    try:
        if a.json:
            with open(a.json, "w") as fh: fh.write(to_json(r))
            print("JSON:", a.json)
        if a.html:
            with open(a.html, "w") as fh: fh.write(to_html(r))
            print("HTML:", a.html)
        if a.sarif:
            with open(a.sarif, "w") as fh: fh.write(to_sarif(r))
            print("SARIF:", a.sarif)
    except OSError as e:
        print(f"Error: could not write report: {e}", file=sys.stderr); return 1
    if batch and r["summary"]["errors"]:
        return 1
    if a.fail_on:
        findings = [f for t in (r["results"] if batch else [r]) for f in t["findings"]]
        if severity_at_least(findings, a.fail_on):
            print(f"Failing: findings at or above '{a.fail_on}' severity present (--fail-on).",
                  file=sys.stderr)
            return 1
    return 0
if __name__ == "__main__": raise SystemExit(main())
