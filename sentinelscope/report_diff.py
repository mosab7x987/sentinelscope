"""Compare a scan report with a previous JSON report (--diff).

Identity of a finding is (id, detail): the same check firing with a
different detail (another cookie, another URL, a changed day count) is
reported as one fixed plus one new finding, not as unchanged. That is a
deliberate, documented simplification -- details are what distinguish
repeat findings of the same type.

A "serious regression" (CLI exit 1) is any of:
- a new finding of severity high or critical,
- a remaining finding whose severity worsened to high or critical,
- a target that scanned successfully before and now errors,
- an overall score drop of 10 points or more (single score, or the
  batch average).
"""
from __future__ import annotations
import json
from collections import defaultdict

from . import SCHEMA_VERSION
from .findings import SEVERITY_ORDER

_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
SCORE_DROP_REGRESSION = 10


def load_report_file(path, label="--diff"):
    """Read and validate a previous JSON report. Raises ValueError with a
    user-facing message on any problem. `label` names the CLI option the
    file came from, for error messages (--diff / --monitor)."""
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except OSError as e:
        raise ValueError(f"cannot read {label} file {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise ValueError(f"{label} file {path} is not valid JSON: {e}") from e
    _targets(report, path)  # validates shape
    return report


def _targets(report, source="report"):
    if not isinstance(report, dict):
        raise ValueError(f"{source}: expected a JSON object from a previous scan")
    schema = report.get("schema_version")
    if schema is not None and schema != SCHEMA_VERSION:
        # Missing = pre-1.5.0 report, same shape as schema 1. Anything
        # else (newer schema, wrong type) is refused, not guessed at.
        raise ValueError(f"{source}: unsupported schema_version {schema!r} "
                         f"(this version reads schema {SCHEMA_VERSION} and "
                         "pre-1.5.0 reports without the field)")
    if "results" in report:
        targets = report["results"]
        if not isinstance(targets, list):
            raise ValueError(f"{source}: 'results' is not a list")
    elif "findings" in report and "target" in report:
        targets = [report]
    else:
        raise ValueError(f"{source}: not a SentinelScope report "
                         "(no 'results' batch and no single-target 'findings')")
    for target in targets:
        if not isinstance(target, dict) or "target" not in target:
            raise ValueError(f"{source}: a target entry has no 'target' URL")
        findings = target.get("findings") or []
        for finding in findings:
            if not isinstance(finding, dict) or "id" not in finding \
                    or finding.get("severity") not in _RANK:
                raise ValueError(f"{source}: malformed finding in target "
                                 f"{target['target']!r}")
    return targets


def _report_score(report, targets):
    if "results" not in report:
        return report.get("score")
    summary = report.get("summary") or {}
    if summary.get("average_score") is not None:
        return summary["average_score"]
    scores = [t["score"] for t in targets if t.get("score") is not None]
    return round(sum(scores) / len(scores), 1) if scores else None


def _sort_key(finding):
    return (-_RANK[finding["severity"]], finding["id"], finding.get("detail", ""))


def _diff_findings(previous, current):
    """Multiset diff by (id, detail). Returns (new, fixed, remaining,
    severity_changed) finding lists, worst severity first."""
    pool = defaultdict(list)
    for finding in previous:
        pool[(finding["id"], finding.get("detail", ""))].append(finding)
    new, remaining, changed = [], [], []
    for finding in current:
        key = (finding["id"], finding.get("detail", ""))
        if pool.get(key):
            before = pool[key].pop()
            remaining.append(finding)
            if before["severity"] != finding["severity"]:
                changed.append({"id": finding["id"],
                                "title": finding.get("title", finding["id"]),
                                "detail": finding.get("detail", ""),
                                "from": before["severity"],
                                "to": finding["severity"],
                                "worsened": _RANK[finding["severity"]]
                                            > _RANK[before["severity"]]})
        else:
            new.append(finding)
    fixed = [finding for leftovers in pool.values() for finding in leftovers]
    return (sorted(new, key=_sort_key), sorted(fixed, key=_sort_key),
            sorted(remaining, key=_sort_key),
            sorted(changed, key=lambda c: -_RANK[c["to"]]))


def compare_reports(previous, current):
    """Diff two report dicts (single scan or batch, in any combination).
    Targets are matched by exact target URL; when both reports hold a
    single target they are compared even if the URL string differs
    (e.g. a trailing slash was added), with both URLs recorded."""
    prev_targets = _targets(previous, "previous report")
    curr_targets = _targets(current, "current report")
    prev_by_url = {t["target"]: t for t in prev_targets}
    curr_by_url = {t["target"]: t for t in curr_targets}
    pairs, added, removed = [], [], []
    if len(prev_targets) == 1 and len(curr_targets) == 1 \
            and prev_targets[0]["target"] != curr_targets[0]["target"]:
        pairs.append((prev_targets[0], curr_targets[0]))
    else:
        for url, target in curr_by_url.items():
            if url in prev_by_url:
                pairs.append((prev_by_url[url], target))
            else:
                added.append(target)
        removed = [t for url, t in prev_by_url.items() if url not in curr_by_url]

    target_diffs, reasons = [], []
    totals = {"new": 0, "fixed": 0, "remaining": 0, "severity_worsened": 0,
              "severity_improved": 0}
    for before, after in pairs:
        entry = {"target": after["target"],
                 "previous_target": before["target"],
                 "previous_score": before.get("score"),
                 "current_score": after.get("score"),
                 "score_delta": (after["score"] - before["score"]
                                 if before.get("score") is not None
                                 and after.get("score") is not None else None),
                 "previous_error": before.get("error"),
                 "current_error": after.get("error")}
        if before.get("error") or after.get("error"):
            entry.update({"new": [], "fixed": [], "remaining": [],
                          "severity_changed": []})
            if after.get("error") and not before.get("error"):
                reasons.append(f"{after['target']} scanned successfully before "
                               f"but now errors: {after['error']}")
            target_diffs.append(entry)
            continue
        new, fixed, remaining, changed = _diff_findings(
            before.get("findings") or [], after.get("findings") or [])
        entry.update({"new": new, "fixed": fixed, "remaining": remaining,
                      "severity_changed": changed})
        totals["new"] += len(new); totals["fixed"] += len(fixed)
        totals["remaining"] += len(remaining)
        for change in changed:
            totals["severity_worsened" if change["worsened"]
                   else "severity_improved"] += 1
            if change["worsened"] and _RANK[change["to"]] >= _RANK["high"]:
                reasons.append(f"{after['target']}: {change['id']} worsened "
                               f"{change['from']} -> {change['to']}")
        for finding in new:
            if _RANK[finding["severity"]] >= _RANK["high"]:
                reasons.append(f"{after['target']}: new {finding['severity']} "
                               f"finding {finding['id']}")
        target_diffs.append(entry)

    for target in added:
        findings = sorted(target.get("findings") or [], key=_sort_key)
        totals["new"] += len(findings)
        for finding in findings:
            if _RANK[finding["severity"]] >= _RANK["high"]:
                reasons.append(f"{target['target']} (new target): "
                               f"{finding['severity']} finding {finding['id']}")
        target_diffs.append({"target": target["target"], "status": "added",
                             "previous_score": None,
                             "current_score": target.get("score"),
                             "score_delta": None, "new": findings,
                             "fixed": [], "remaining": [],
                             "severity_changed": []})
    for target in removed:
        findings = sorted(target.get("findings") or [], key=_sort_key)
        totals["fixed"] += len(findings)
        target_diffs.append({"target": target["target"], "status": "removed",
                             "previous_score": target.get("score"),
                             "current_score": None, "score_delta": None,
                             "new": [], "fixed": findings, "remaining": [],
                             "severity_changed": []})

    prev_score = _report_score(previous, prev_targets)
    curr_score = _report_score(current, curr_targets)
    score_delta = (round(curr_score - prev_score, 1)
                   if prev_score is not None and curr_score is not None else None)
    if score_delta is not None and score_delta <= -SCORE_DROP_REGRESSION:
        reasons.append(f"overall score dropped {abs(score_delta)} points "
                       f"({prev_score} -> {curr_score})")
    return {
        "previous_scanned_at": previous.get("scanned_at"),
        "current_scanned_at": current.get("scanned_at"),
        "score": {"previous": prev_score, "current": curr_score,
                  "delta": score_delta},
        "grade": {"previous": previous.get("grade"),
                  "current": current.get("grade")},
        "summary": totals,
        "added_targets": [t["target"] for t in added],
        "removed_targets": [t["target"] for t in removed],
        "targets": target_diffs,
        "regression": bool(reasons),
        "regression_reasons": reasons,
    }
