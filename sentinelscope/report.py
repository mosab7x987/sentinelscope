import hashlib, html, json, re
from . import SCHEMA_VERSION, __version__
from .findings import SEVERITY_ORDER, finding_confidence, grade_for_score

COLORS = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#6b7280"}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def to_json(r):
    """JSON report text. Always carries schema_version (inserted when a
    hand-built report dict lacks it), so consumers can tell which report
    shape they are reading."""
    if "schema_version" not in r:
        r = {"schema_version": SCHEMA_VERSION, **r}
    return json.dumps(r, indent=2, ensure_ascii=False)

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
            confidence, confidence_reason, verification = \
                finding_confidence(f)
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
                               "confidence": confidence,
                               "confidence_reason": confidence_reason,
                               "verification": verification,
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

# --- SVG score badge (--badge) -------------------------------------------
# Generated locally as a static SVG string: no external fonts, images or
# links, so it can be committed to a repo or embedded anywhere offline.

_GRADE_COLORS = {"A": "#15803d", "B": "#65a30d", "C": "#ca8a04",
                 "D": "#ea580c", "F": "#b91c1c"}
_BADGE_LABEL_BG = "#334155"
_BADGE_UNKNOWN_BG = "#6b7280"

def badge_svg(score, grade, label="SentinelScope"):
    """A shields-style two-segment badge: label on the left, "92/100 · A"
    on the right, colored by grade (green A/B, amber C, orange D, red F,
    grey when there is no score). All text is XML-escaped; the width is
    estimated from text length so longer labels still fit."""
    if score is None:
        value, color = "no score", _BADGE_UNKNOWN_BG
    else:
        score = max(0, min(100, score))
        shown = f"{score:g}" if isinstance(score, float) else str(score)
        value = f"{shown}/100" + (f" · {grade}" if grade else "")
        color = _GRADE_COLORS.get(grade, _BADGE_UNKNOWN_BG)
    label = str(label)
    # ~6.5px per character at 11px Verdana-like metrics, plus padding.
    label_w = int(len(label) * 6.5) + 16
    value_w = int(len(value) * 6.5) + 16
    width, height = label_w + value_w, 20
    esc_label, esc_value = html.escape(label), html.escape(value)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" role="img" aria-label="{html.escape(label + ': ' + value, quote=True)}">
<title>{esc_label}: {esc_value}</title>
<rect width="{label_w}" height="{height}" fill="{_BADGE_LABEL_BG}"/>
<rect x="{label_w}" width="{value_w}" height="{height}" fill="{color}"/>
<g fill="#ffffff" font-family="Verdana, Geneva, sans-serif" font-size="11" text-anchor="middle">
<text x="{label_w / 2:g}" y="14">{esc_label}</text>
<text x="{label_w + value_w / 2:g}" y="14">{esc_value}</text>
</g>
</svg>
"""

def to_badge(r, label="SentinelScope"):
    """Badge for a scan result. A batch badges its average score (grade
    derived from that average); a batch where every target errored, or a
    single errored target, badges grey "no score" -- never a fake 0."""
    if "results" in r:
        average = (r.get("summary") or {}).get("average_score")
        return badge_svg(average, grade_for_score(average), label)
    if r.get("error"):
        return badge_svg(None, None, label)
    return badge_svg(r.get("score"), r.get("grade"), label)

# --- Interactive HTML report (--html) ------------------------------------
# One self-contained file: inline CSS/JS only, no external resources.
# Findings can be filtered by severity and searched by text in the
# browser; with JavaScript off, everything is simply visible.

def _finding_rows(r):
    rows = []
    for f in r["findings"]:
        confidence, confidence_reason, verification = finding_confidence(f)
        search_text = " ".join([f["id"], f["title"], f["detail"],
                                f["recommendation"], f["severity"],
                                confidence]).lower()
        rows.append(
            f"<tr class=finding data-severity='{html.escape(f['severity'], quote=True)}' "
            f"data-confidence='{html.escape(confidence, quote=True)}' "
            f"data-text=\"{html.escape(search_text, quote=True)}\">"
            f"<td><span class='sev' style='background:{COLORS[f['severity']]}'>"
            f"{html.escape(f['severity'].upper())}</span><br>"
            f"<span class='conf'>{html.escape(confidence)}</span></td>"
            f"<td><b>{html.escape(f['title'])}</b> "
            f"<code>{html.escape(f['id'])}</code><br>{html.escape(f['detail'])}"
            f"<br><i>{html.escape(f['recommendation'])}</i>"
            f"<br><span class='conf-note'>Confidence: "
            f"{html.escape(confidence)} — {html.escape(confidence_reason)} "
            f"Verify: {html.escape(verification)}</span></td></tr>")
    return "".join(rows) or "<tr><td colspan=2>No findings. Excellent posture.</td></tr>"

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
            f"<div class=score>{r['score']}/100 · Grade {html.escape(str(r['grade']))}</div>"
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

def _filter_controls(r):
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for target in _results(r):
        for f in target.get("findings") or []:
            if f["severity"] in counts:
                counts[f["severity"]] += 1
    total = sum(counts.values())
    buttons = [f"<button type=button class='filter active' data-filter=all>"
               f"All ({total})</button>"]
    for sev in reversed(SEVERITY_ORDER):
        buttons.append(
            f"<button type=button class=filter data-filter={sev}>"
            f"<span class='sev' style='background:{COLORS[sev]}'>"
            f"{sev.upper()}</span> ({counts[sev]})</button>")
    return ("<div class=controls><label>Search findings "
            "<input type=search id=search placeholder='id, title, detail…'>"
            "</label>" + "".join(buttons) +
            "<span id=visible-count aria-live=polite></span></div>"
            "<p id=no-matches hidden>No findings match the current filter.</p>")

_FILTER_SCRIPT = """<script>
(function () {
  var severity = "all";
  var search = document.getElementById("search");
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr.finding"));
  var count = document.getElementById("visible-count");
  var empty = document.getElementById("no-matches");
  function apply() {
    var query = search.value.trim().toLowerCase();
    var visible = 0;
    rows.forEach(function (row) {
      var show = (severity === "all" || row.dataset.severity === severity) &&
                 (!query || row.dataset.text.indexOf(query) !== -1);
      row.hidden = !show;
      if (show) { visible += 1; }
    });
    count.textContent = visible + " of " + rows.length + " finding(s) shown";
    empty.hidden = visible !== 0;
  }
  document.querySelectorAll("button.filter").forEach(function (button) {
    button.addEventListener("click", function () {
      severity = button.dataset.filter;
      document.querySelectorAll("button.filter").forEach(function (other) {
        other.classList.toggle("active", other === button);
      });
      apply();
    });
  });
  search.addEventListener("input", apply);
  apply();
})();
</script>"""

def to_html(r):
    if "results" in r:
        s = r["summary"]
        rows = "".join(
            f"<tr><td>{i}</td><td>{html.escape(row['target'])}</td>"
            f"<td>{'ERROR' if row['error'] else row['score']}</td>"
            f"<td>{html.escape(str(row['grade'])) if row['grade'] else '-'}</td>"
            f"<td>{row['findings']}</td></tr>"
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
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>SentinelScope Report</title>
<style>body{{font-family:system-ui;margin:40px;background:#0f172a;color:#e2e8f0}}table{{width:100%;border-collapse:collapse}}
td,th{{padding:12px;border-bottom:1px solid #334155;vertical-align:top;text-align:left}}.score{{font-size:64px;font-weight:800}}
.sev{{color:#fff;padding:2px 8px;border-radius:8px;font-size:12px;font-weight:700}}.conf{{color:#94a3b8;font-size:12px}}.conf-note{{color:#94a3b8;font-size:13px}}
.controls{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:16px 0}}
.controls input{{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:8px;padding:6px 10px}}
button.filter{{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:8px;padding:6px 10px;cursor:pointer}}
button.filter.active{{border-color:#e2e8f0;font-weight:700}}code{{color:#94a3b8}}</style></head>
<body><h1>🛡️ SentinelScope</h1>{_filter_controls(r)}{body}
<p>Generated by SentinelScope. Scan only systems you own or are authorized to test.</p>
{_FILTER_SCRIPT}</body></html>"""
