import hashlib, html, json, re
from . import __version__

COLORS = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#6b7280"}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def to_json(r): return json.dumps(r, indent=2, ensure_ascii=False)

def _results(r):
    """Normalize a single-scan or scan_many() result to a list of targets."""
    return r["results"] if "results" in r else [r]

def to_sarif(r):
    """SARIF 2.1.0 log for a single scan or a scan_many() batch. Each
    finding becomes a result whose location is the scanned URL (these are
    web findings, not source lines, so there is no region); rules are
    deduplicated by finding id with the highest severity seen as the
    default level. Targets that errored are reported as tool execution
    notifications rather than results."""
    rules, results, notifications = {}, [], []
    for target in _results(r):
        if target.get("error"):
            notifications.append({
                "level": "error",
                "message": {"text": f"Scan failed for {target['target']}: {target['error']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": target["target"]}}}]})
            continue
        for f in target["findings"]:
            rule = rules.get(f["id"])
            if rule is None:
                rules[f["id"]] = rule = {
                    "id": f["id"],
                    "name": "".join(p.capitalize() for p in re.split(r"[^A-Za-z0-9]+", f["id"]) if p),
                    "shortDescription": {"text": f["title"]},
                    "fullDescription": {"text": f["recommendation"]},
                    "defaultConfiguration": {"level": _SARIF_LEVEL[f["severity"]]},
                    "properties": {"severity": f["severity"], "tags": ["security"]},
                }
            elif _SEV_RANK[f["severity"]] > _SEV_RANK[rule["properties"]["severity"]]:
                rule["defaultConfiguration"]["level"] = _SARIF_LEVEL[f["severity"]]
                rule["properties"]["severity"] = f["severity"]
            fingerprint = hashlib.sha256(
                f"{f['id']}\n{target['target']}\n{f['detail']}".encode()).hexdigest()
            results.append({
                "ruleId": f["id"],
                "level": _SARIF_LEVEL[f["severity"]],
                "message": {"text": f"{f['title']}: {f['detail']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": target.get("final_url") or target["target"]}}}],
                "partialFingerprints": {"sentinelscope/v1": fingerprint},
                "properties": {"severity": f["severity"],
                               "recommendation": f["recommendation"],
                               "target": target["target"]},
            })
    run = {
        "tool": {"driver": {
            "name": "SentinelScope",
            "version": __version__,
            "informationUri": "https://github.com/mosab7x987/sentinelscope",
            "rules": [rules[k] for k in sorted(rules)],
        }},
        "results": results,
        "invocations": [{"executionSuccessful": not notifications,
                         **({"toolExecutionNotifications": notifications}
                            if notifications else {})}],
    }
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "version": "2.1.0", "runs": [run]},
                      indent=2, ensure_ascii=False)

def _finding_rows(r):
    return "".join(
        f"<tr><td><span style='background:{COLORS[f['severity']]};color:#fff;padding:2px 8px;border-radius:8px'>{f['severity'].upper()}</span></td>"
        f"<td><b>{html.escape(f['title'])}</b><br>{html.escape(f['detail'])}<br><i>{html.escape(f['recommendation'])}</i></td></tr>"
        for f in r["findings"]) or "<tr><td colspan=2>No findings. Excellent posture.</td></tr>"

def _target_section(r):
    if r.get("error"):
        return (f"<h2>{html.escape(r['target'])}</h2>"
                f"<p>Scan failed: {html.escape(r['error'])}</p>")
    chain = ""
    if r.get("redirects"):
        hops = "".join(
            f"<li>{html.escape(h['url'])} → {h['status']} → {html.escape(h['location'])}</li>"
            for h in r["redirects"])
        chain = f"<p>Redirect chain:</p><ol>{hops}</ol>"
    final = (f" · final URL {html.escape(r['final_url'])}"
             if r.get("final_url") and r["final_url"] != r["target"] else "")
    return (f"<h2>{html.escape(r['target'])}</h2>"
            f"<p>{html.escape(r.get('scanned_at', ''))}{final}</p>"
            f"<div class=score>{r['score']}/100 · Grade {r['grade']}</div>"
            f"{chain}<table>{_finding_rows(r)}</table>")

def _diff_section(diff):
    score = diff["score"]
    delta = score["delta"]
    delta_text = f"{delta:+g}" if delta is not None else "n/a"
    rows = []
    for target in diff["targets"]:
        label = html.escape(target["target"])
        if target.get("status"):
            label += f" ({html.escape(target['status'])} target)"
        if target.get("current_error"):
            rows.append(f"<li>{label}: now errors: "
                        f"{html.escape(target['current_error'])}</li>")
        for kind, sign in (("new", "+"), ("fixed", "-")):
            for f in target[kind]:
                rows.append(
                    f"<li>{sign} [{html.escape(f['severity'].upper())}] {label} "
                    f"{html.escape(f['id'])} - {html.escape(f['detail'])}</li>")
        for change in target["severity_changed"]:
            rows.append(f"<li>~ {label} {html.escape(change['id'])}: severity "
                        f"{html.escape(change['from'])} -&gt; "
                        f"{html.escape(change['to'])}</li>")
    regression = ""
    if diff["regression"]:
        reasons = "".join(f"<li>{html.escape(r)}</li>"
                          for r in diff["regression_reasons"])
        regression = f"<p>Serious regression:</p><ul>{reasons}</ul>"
    listing = f"<ul>{''.join(rows)}</ul>" if rows else "<p>No finding changes.</p>"
    return (f"<h2>Diff vs previous report</h2>"
            f"<p>Score {score['previous']} -&gt; {score['current']} ({delta_text}); "
            f"{diff['summary']['new']} new, {diff['summary']['fixed']} fixed, "
            f"{diff['summary']['remaining']} remaining finding(s).</p>"
            f"{regression}{listing}")

def to_html(r):
    if "results" in r:
        s = r["summary"]
        rows = "".join(
            f"<tr><td>{i}</td><td>{html.escape(row['target'])}</td>"
            f"<td>{'ERROR' if row['error'] else row['score']}</td>"
            f"<td>{row['grade'] or '-'}</td><td>{row['findings']}</td></tr>"
            for i, row in enumerate(s["ranking"], 1))
        comparison = (
            f"<p>{s['scanned']} scanned · {s['errors']} errors · "
            f"average score {s['average_score']}"
            + (f" · {s['truncated']} URL(s) skipped over the limit of {s['limit']}"
               if s["truncated"] else "") + "</p>"
            "<h2>Comparison (worst first)</h2>"
            "<table><tr><th>#</th><th>Target</th><th>Score</th><th>Grade</th>"
            f"<th>Findings</th></tr>{rows}</table>")
        body = comparison + "".join(_target_section(t) for t in r["results"])
    else:
        body = _target_section(r)
    if r.get("diff"):
        body += _diff_section(r["diff"])
    return f"""<!doctype html><html><head><meta charset=utf-8><title>SentinelScope Report</title>
<style>body{{font-family:system-ui;margin:40px;background:#0f172a;color:#e2e8f0}}table{{width:100%;border-collapse:collapse}}
td,th{{padding:12px;border-bottom:1px solid #334155;vertical-align:top;text-align:left}}.score{{font-size:64px;font-weight:800}}</style></head>
<body><h1>🛡️ SentinelScope</h1>{body}
<p>Generated by SentinelScope. Scan only systems you own or are authorized to test.</p></body></html>"""
