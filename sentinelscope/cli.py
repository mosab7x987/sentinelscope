import argparse, os, sys
from . import __version__
from .config import load_config
from .monitor import baseline_json, evaluate_monitor, format_alert, write_atomic
from .scanner import (scan, scan_many, fetch_sitemap, severity_at_least,
                      SEVERITY_ORDER, MAX_URLS_DEFAULT, MAX_URLS_HARD,
                      CONCURRENCY_DEFAULT, CONCURRENCY_HARD,
                      TIMEOUT_DEFAULT, TIMEOUT_MAX,
                      MAX_BODY_DEFAULT, MAX_BODY_MIN, MAX_BODY_HARD)
from .findings import finding_confidence
from .dns_checks import DEFAULT_DOH_URL
from .report import to_badge, to_json, to_html, to_sarif
from .report_diff import compare_reports, load_report_file

def _print_target(r):
    if r.get("error"):
        print(f"Target {r['target']}  ERROR: {r['error']}")
        return
    print(f"Target {r['target']}  Score {r['score']}/100  Grade {r['grade']}  Findings {len(r['findings'])}")
    for hop in r.get("redirects", []):
        print(f"  Redirect {hop['status']}: {hop['url']} -> {hop['location']}")
    for f in r["findings"]:
        confidence = finding_confidence(f)[0]
        print(f"[{f['severity'].upper():8}] {f['title']} - {f['detail']} "
              f"(confidence: {confidence})")

_DIFF_PRINT_CAP = 20

def _print_diff(diff, heading="Diff vs previous report"):
    score = diff["score"]
    delta = score["delta"]
    delta_text = f"{delta:+g}" if delta is not None else "n/a"
    print(f"{heading}: score {score['previous']} -> "
          f"{score['current']} ({delta_text}); "
          f"{diff['summary']['new']} new, {diff['summary']['fixed']} fixed, "
          f"{diff['summary']['remaining']} remaining finding(s)")
    for target in diff["targets"]:
        label = target["target"]
        if target.get("status"):
            label += f" ({target['status']} target)"
        if target.get("current_error"):
            print(f"  {label}: now errors: {target['current_error']}")
            continue
        for kind, sign in (("new", "+"), ("fixed", "-")):
            for f in target[kind][:_DIFF_PRINT_CAP]:
                print(f"  {sign} [{f['severity'].upper():8}] {label} "
                      f"{f['id']} - {f['detail']}")
            extra = len(target[kind]) - _DIFF_PRINT_CAP
            if extra > 0:
                print(f"  {sign} ... and {extra} more {kind} finding(s) "
                      f"for {label}")
        for change in target["severity_changed"]:
            print(f"  ~ {label} {change['id']}: severity "
                  f"{change['from']} -> {change['to']}")
    if diff["regression"]:
        print("Serious regression vs previous report:", file=sys.stderr)
        for reason in diff["regression_reasons"]:
            print(f"  - {reason}", file=sys.stderr)

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sentinelscope",
        description="Authorized web security posture scanner",
        epilog="Exit codes: 0 = scan completed (and --fail-on threshold not met); "
               "1 = scan/report error, a target in a batch failed, the "
               "--fail-on threshold was met, or --diff/--monitor found a "
               "serious regression (new/worsened high+ finding, a target "
               "that now errors, or a score drop of 10+); 2 = usage error, "
               "missing --i-am-authorized, or an unreadable/invalid "
               "--config, --diff or --monitor baseline file. Options may "
               "come from a TOML --config file; CLI flags override it.")
    ap.add_argument("urls", nargs="*", metavar="URL",
                    help="one or more URLs to scan (optional if --sitemap "
                         "is given or the config file lists urls)")
    ap.add_argument("--config", metavar="FILE",
                    help="TOML config file with common options (urls, "
                         "fail_on, max_urls, concurrency, no_dns, report "
                         "paths, ...); CLI flags override it. "
                         "--i-am-authorized cannot be set there")
    ap.add_argument("--sitemap", metavar="URL",
                    help="also scan page URLs listed in this sitemap.xml "
                         "(a sitemap index is followed one level)")
    ap.add_argument("--max-urls", type=int, default=None, metavar="N",
                    help=f"max URLs scanned per batch (default {MAX_URLS_DEFAULT}, "
                         f"hard cap {MAX_URLS_HARD}); extras are skipped and reported")
    ap.add_argument("--concurrency", type=int, default=None, metavar="N",
                    help=f"targets scanned in parallel in a batch (default "
                         f"{CONCURRENCY_DEFAULT}, 1 = sequential, hard cap "
                         f"{CONCURRENCY_HARD}); results keep input order")
    ap.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                    help=f"per-request timeout in seconds (default "
                         f"{TIMEOUT_DEFAULT}, max {TIMEOUT_MAX}); bounds the "
                         f"page fetch, CORS probe, exposed-file probes, TLS "
                         f"handshake and each DNS query")
    ap.add_argument("--max-body-bytes", type=int, default=None, metavar="N",
                    help=f"max bytes of the main page body read and graded "
                         f"(default {MAX_BODY_DEFAULT}, "
                         f"{MAX_BODY_MIN}-{MAX_BODY_HARD})")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                    help="exit 1 if any finding is at or above this severity "
                         "(info|low|medium|high|critical), for CI gating")
    ap.add_argument("--html", metavar="FILE"); ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--sarif", metavar="FILE", help="write a SARIF 2.1.0 report")
    ap.add_argument("--badge", metavar="FILE",
                    help="write a self-contained SVG score badge "
                         "(batch: average score)")
    ap.add_argument("--badge-label", metavar="TEXT",
                    help="left-hand text of the --badge SVG "
                         "(default SentinelScope)")
    ap.add_argument("--i-am-authorized", action="store_true", help="Confirm you own or may test this target")
    ap.add_argument("--diff", metavar="FILE",
                    help="compare against a previous JSON report: new/fixed/"
                         "remaining findings and score change; exit 1 on a "
                         "serious regression")
    ap.add_argument("--monitor", metavar="FILE",
                    help="monitor mode: compare against the baseline "
                         "report in FILE (created on the first run), alert "
                         "only on a serious regression (exit 1), and "
                         "update the baseline only when there is no "
                         "regression, so an alert keeps firing until fixed")
    ap.add_argument("--alert", metavar="FILE",
                    help="with --monitor: write the regression alert to "
                         "FILE (removed again by a later clean run, so "
                         "its existence means the latest run regressed); "
                         "without it the alert is printed to stderr")
    ap.add_argument("--monitor-accept", action="store_true",
                    help="with --monitor: update the baseline even on a "
                         "regression, accepting the new state (that run "
                         "still alerts and exits 1)")
    ap.add_argument("--no-tls", dest="no_tls", action="store_true", default=None,
                    help="Skip the TLS handshake/certificate check")
    ap.add_argument("--tls", dest="no_tls", action="store_false",
                    default=argparse.SUPPRESS,
                    help="Run the TLS check (overrides no_tls in --config)")
    ap.add_argument("--no-dns", dest="no_dns", action="store_true", default=None,
                    help="Skip SPF/DMARC/CAA checks (DNS-over-HTTPS)")
    ap.add_argument("--dns", dest="no_dns", action="store_false",
                    default=argparse.SUPPRESS,
                    help="Run the DNS checks (overrides no_dns in --config)")
    ap.add_argument("--doh-url", metavar="URL", default=None,
                    help=f"DNS-over-HTTPS JSON endpoint (default {DEFAULT_DOH_URL})")
    ap.add_argument("--no-cors-probe", dest="no_cors_probe", action="store_true",
                    default=None,
                    help="Skip the extra request with a probe Origin header")
    ap.add_argument("--cors-probe", dest="no_cors_probe", action="store_false",
                    default=argparse.SUPPRESS,
                    help="Send the CORS probe (overrides no_cors_probe in --config)")
    ap.add_argument("--version", action="version", version=f"sentinelscope {__version__}")
    a = ap.parse_args(argv)
    config = {}
    if a.config:
        try:
            config = load_config(a.config)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr); return 2

    def pick(cli_value, key, default=None):
        """CLI flag > config value > built-in default."""
        if cli_value is not None:
            return cli_value
        return config.get(key, default)

    max_urls = pick(a.max_urls, "max_urls", MAX_URLS_DEFAULT)
    timeout = pick(a.timeout, "timeout", TIMEOUT_DEFAULT)
    max_body_bytes = pick(a.max_body_bytes, "max_body_bytes", MAX_BODY_DEFAULT)
    concurrency = pick(a.concurrency, "concurrency", CONCURRENCY_DEFAULT)
    fail_on = pick(a.fail_on, "fail_on")
    sitemap = pick(a.sitemap, "sitemap")
    diff_path = pick(a.diff, "diff")
    monitor_path = pick(a.monitor, "monitor")
    alert_path = pick(a.alert, "alert")
    html_path = pick(a.html, "html")
    json_path = pick(a.json, "json")
    sarif_path = pick(a.sarif, "sarif")
    badge_path = pick(a.badge, "badge")
    badge_label = pick(a.badge_label, "badge_label", "SentinelScope")
    doh_url = pick(a.doh_url, "doh_url", DEFAULT_DOH_URL)
    no_tls = pick(a.no_tls, "no_tls", False)
    no_dns = pick(a.no_dns, "no_dns", False)
    no_cors_probe = pick(a.no_cors_probe, "no_cors_probe", False)
    if not 1 <= max_urls <= MAX_URLS_HARD:
        ap.error(f"--max-urls must be between 1 and {MAX_URLS_HARD}")
    if not 1 <= concurrency <= CONCURRENCY_HARD:
        ap.error(f"--concurrency must be between 1 and {CONCURRENCY_HARD}")
    if not 0 < timeout <= TIMEOUT_MAX:
        ap.error(f"--timeout must be in (0, {TIMEOUT_MAX}] seconds")
    if not MAX_BODY_MIN <= max_body_bytes <= MAX_BODY_HARD:
        ap.error(f"--max-body-bytes must be between {MAX_BODY_MIN} and "
                 f"{MAX_BODY_HARD}")
    if alert_path and not monitor_path:
        ap.error("--alert only makes sense together with --monitor")
    if a.monitor_accept and not monitor_path:
        ap.error("--monitor-accept only makes sense together with --monitor")
    urls = list(a.urls) or list(config.get("urls", []))
    if not urls and not sitemap:
        ap.error("give at least one URL or --sitemap URL")
    if not a.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own or may test this target.", file=sys.stderr); return 2
    previous = None
    if diff_path:
        try:
            previous = load_report_file(diff_path)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr); return 2
    baseline = None
    if monitor_path and os.path.exists(monitor_path):
        try:
            baseline = load_report_file(monitor_path, label="--monitor")
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr); return 2
    if sitemap:
        sitemap_url = sitemap if sitemap.startswith(("http://", "https://")) else "https://" + sitemap
        try:
            found = fetch_sitemap(sitemap_url, limit=max_urls, timeout=timeout)
        except Exception as e:
            print(f"Error: could not fetch sitemap: {e}", file=sys.stderr)
            if not urls:
                return 1
            found = []
        if not found and not urls:
            print("Error: sitemap listed no page URLs.", file=sys.stderr); return 1
        print(f"Sitemap {sitemap_url}: {len(found)} URL(s)")
        urls += found
    kwargs = {"tls": not no_tls, "cors_probe": not no_cors_probe,
              "dns": not no_dns, "doh_url": doh_url,
              "timeout": timeout, "max_body_bytes": max_body_bytes}
    batch = len(urls) > 1
    try:
        r = (scan_many(urls, max_urls=max_urls, concurrency=concurrency, **kwargs)
             if batch else scan(urls[0], **kwargs))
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
    diff = None
    if previous is not None:
        diff = compare_reports(previous, r)
        r["diff"] = diff  # included in --json/--html output
        print()
        _print_diff(diff)
    monitor = None
    write_failed = False
    if monitor_path:
        monitor = evaluate_monitor(baseline, r)
        update = monitor["update_baseline"] or (
            a.monitor_accept and not monitor["first_run"])
        monitor["baseline"] = monitor_path
        monitor["baseline_updated"] = False
        monitor["alert"] = alert_path
        r["monitor"] = {k: monitor[k] for k in
                        ("first_run", "regression", "regression_reasons",
                         "baseline", "baseline_updated", "alert")}
        print()
        if monitor["first_run"]:
            print(f"Monitor: no baseline at {monitor_path} yet.")
        else:
            _print_diff(monitor["diff"], heading="Monitor vs baseline")
        try:
            if monitor["regression"]:
                alert_text = format_alert(monitor, r)
                if alert_path:
                    write_atomic(alert_path, alert_text)
                    print(f"Monitor alert written to {alert_path}",
                          file=sys.stderr)
                else:
                    print(alert_text, file=sys.stderr, end="")
            elif alert_path and os.path.exists(alert_path):
                os.unlink(alert_path)  # stale alert: latest run is clean
                print(f"Monitor: removed stale alert {alert_path}")
            if update:
                write_atomic(monitor_path, baseline_json(r))
                monitor["baseline_updated"] = True
                r["monitor"]["baseline_updated"] = True
                print(f"Monitor: baseline {'created' if monitor['first_run'] else 'updated'} "
                      f"at {monitor_path}")
            elif monitor["regression"] and not a.monitor_accept:
                print("Monitor: baseline not updated (regression); the "
                      "alert will keep firing until it is fixed or "
                      "accepted with --monitor-accept.", file=sys.stderr)
            else:
                print("Monitor: baseline not updated (scan had errored "
                      "targets).", file=sys.stderr)
        except OSError as e:
            print(f"Error: could not write monitor file: {e}", file=sys.stderr)
            write_failed = True
    try:
        if json_path:
            with open(json_path, "w") as fh: fh.write(to_json(r))
            print("JSON:", json_path)
        if html_path:
            with open(html_path, "w") as fh: fh.write(to_html(r))
            print("HTML:", html_path)
        if sarif_path:
            with open(sarif_path, "w") as fh: fh.write(to_sarif(r))
            print("SARIF:", sarif_path)
        if badge_path:
            with open(badge_path, "w") as fh: fh.write(to_badge(r, badge_label))
            print("Badge:", badge_path)
    except OSError as e:
        print(f"Error: could not write report: {e}", file=sys.stderr)
        write_failed = True
    if write_failed:
        return 1
    if batch and r["summary"]["errors"]:
        return 1
    if fail_on:
        findings = [f for t in (r["results"] if batch else [r]) for f in t["findings"]]
        if severity_at_least(findings, fail_on):
            print(f"Failing: findings at or above '{fail_on}' severity present (--fail-on).",
                  file=sys.stderr)
            return 1
    if diff is not None and diff["regression"]:
        return 1
    if monitor is not None and monitor["regression"]:
        return 1
    return 0
if __name__ == "__main__": raise SystemExit(main())
