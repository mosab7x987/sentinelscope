"""Monitor mode (--monitor STATE.json [--alert FILE]).

Each run scans, then compares against the last saved baseline report:

- No baseline file yet: the current report becomes the baseline, no
  alert is written, and the run exits as a normal scan would. (A
  baseline is only created from a scan with no errored targets; if the
  first scan errors, nothing is saved and the next run retries.)
- Baseline exists, no serious regression (same definition as --diff:
  a new/worsened high+ finding, a target that now errors, or a score
  drop of 10+): the baseline is updated to the current report and any
  stale alert file is removed, so "alert file exists" always means
  "the latest run regressed".
- Serious regression: an alert is written (to --alert FILE, or printed
  to stderr when no file is given), the exit code is 1 for CI/cron
  gating, and the baseline is deliberately NOT updated -- so the alert
  keeps firing on every run until the regression is fixed. To accept
  the new state as the baseline anyway, re-run once with
  --monitor-accept (that run still alerts and exits 1), or delete the
  baseline file to start over.

The baseline is also not updated when the current scan has errored
targets, even without a regression (e.g. the baseline already had that
target erroring): a partial report never replaces a fuller baseline.

Baseline and alert writes are atomic (temp file + rename in the same
directory), so a crash mid-write cannot corrupt the baseline.
"""
from __future__ import annotations
import os
import tempfile
from datetime import datetime, timezone

from .report import to_json
from .report_diff import compare_reports


def _targets(report):
    return report["results"] if "results" in report else [report]


def has_errors(report):
    return any(t.get("error") for t in _targets(report))


def evaluate_monitor(previous, current):
    """Pure monitor decision. `previous` is the loaded baseline report
    or None when no baseline file exists yet. Returns a dict with the
    diff (None on first run), whether this is a regression, and whether
    the baseline may be updated (before --monitor-accept is applied)."""
    if previous is None:
        return {"first_run": True, "diff": None, "regression": False,
                "regression_reasons": [],
                "update_baseline": not has_errors(current)}
    diff = compare_reports(previous, current)
    return {"first_run": False, "diff": diff,
            "regression": diff["regression"],
            "regression_reasons": diff["regression_reasons"],
            "update_baseline": not diff["regression"]
                               and not has_errors(current)}


def format_alert(decision, current):
    """Plain-text alert for a regressed run: what dropped, why, and the
    new high/critical findings. Written only on regression."""
    diff = decision["diff"]
    score = diff["score"]
    lines = [
        "SentinelScope monitor alert: security posture regression",
        f"Detected at {datetime.now(timezone.utc).isoformat()}",
        f"Score {score['previous']} -> {score['current']} "
        f"({score['delta']:+g})" if score["delta"] is not None
        else f"Score {score['previous']} -> {score['current']}",
        "",
        "Regression reasons:",
    ]
    lines += [f"  - {reason}" for reason in decision["regression_reasons"]]
    serious = [(t["target"], f) for t in diff["targets"]
               for f in t.get("new", [])
               if f["severity"] in ("high", "critical")]
    if serious:
        lines += ["", "New high/critical findings:"]
        lines += [f"  [{f['severity'].upper()}] {target} {f['id']} - "
                  f"{f['detail']}" for target, f in serious]
    lines += ["",
              "The baseline report was not updated; this alert will keep "
              "firing until the regression is fixed, or the new state is "
              "accepted with --monitor-accept."]
    return "\n".join(lines) + "\n"


def baseline_json(current):
    """The report as stored in the baseline file: the scan itself,
    without this run's diff/monitor annotations, so baselines never
    nest earlier comparisons."""
    clean = {k: v for k, v in current.items()
             if k not in ("diff", "monitor")}
    return to_json(clean)


def write_atomic(path, text):
    """Write `text` to `path` atomically (same-directory temp + rename).
    Raises OSError on failure, leaving any previous file untouched."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".sentinelscope-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
