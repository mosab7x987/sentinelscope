#!/usr/bin/env python3
"""Run the synthetic labeled benchmark and report TP/FP/FN/TN.

Usage (from the repository root, standard library only, offline):

    python benchmarks/run_benchmarks.py            # print the table
    python benchmarks/run_benchmarks.py --json     # machine-readable
    python benchmarks/run_benchmarks.py --write-md benchmarks/BENCHMARKS.md

Cases live in benchmarks/cases.py. Every case is synthetic and
hand-labeled; no live target is contacted. See BENCHMARKS.md for the
methodology and, importantly, what these numbers do not prove.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from cases import CASES, LABELS  # noqa: E402
from sentinelscope import __version__  # noqa: E402


def run_benchmarks(cases=CASES, labels=LABELS):
    """Score every case. Returns per-category and overall confusion
    counts plus the false-positive / false-negative case details.

    Multi-label scoring per case: TP = expected and emitted,
    FP = emitted but not expected, FN = expected but not emitted,
    TN = in the category label space but neither expected nor emitted.
    Raises ValueError if a case emits or expects an id outside its
    category label space, so the space cannot silently drift."""
    per_category = {}
    false_positives, false_negatives = [], []
    exact = 0
    for entry in cases:
        category = entry["category"]
        space = labels[category]
        expected = set(entry["expected"])
        actual = set(entry["run"]())
        outside = (expected | actual) - space
        if outside:
            raise ValueError(
                f"case {category}/{entry['name']}: ids outside the "
                f"label space: {sorted(outside)} -- add them to "
                f"LABELS in benchmarks/cases.py deliberately")
        counts = per_category.setdefault(
            category, {"cases": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0,
                       "exact": 0})
        counts["cases"] += 1
        counts["tp"] += len(expected & actual)
        counts["fp"] += len(actual - expected)
        counts["fn"] += len(expected - actual)
        counts["tn"] += len(space - expected - actual)
        if actual == expected:
            counts["exact"] += 1
            exact += 1
        for finding_id in sorted(actual - expected):
            false_positives.append({"category": category,
                                    "case": entry["name"],
                                    "id": finding_id,
                                    "note": entry["note"]})
        for finding_id in sorted(expected - actual):
            false_negatives.append({"category": category,
                                    "case": entry["name"],
                                    "id": finding_id,
                                    "note": entry["note"]})
    overall = {"cases": len(cases), "exact": exact,
               **{key: sum(c[key] for c in per_category.values())
                  for key in ("tp", "fp", "fn", "tn")}}
    for counts in list(per_category.values()) + [overall]:
        counts["precision"] = _ratio(counts["tp"],
                                     counts["tp"] + counts["fp"])
        counts["recall"] = _ratio(counts["tp"],
                                  counts["tp"] + counts["fn"])
        counts["f1"] = _ratio(2 * counts["tp"],
                              2 * counts["tp"] + counts["fp"] + counts["fn"])
    return {"version": __version__, "overall": overall,
            "per_category": per_category,
            "false_positives": false_positives,
            "false_negatives": false_negatives}


def _ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def _pct(value):
    return "n/a" if value is None else f"{value * 100:.1f}%"


def format_table(results):
    lines = [f"SentinelScope {results['version']} synthetic benchmark: "
             f"{results['overall']['cases']} cases",
             "",
             f"{'category':<20} {'cases':>5} {'TP':>4} {'FP':>4} "
             f"{'FN':>4} {'TN':>5} {'precision':>10} {'recall':>8}"]
    for category in sorted(results["per_category"]):
        c = results["per_category"][category]
        lines.append(f"{category:<20} {c['cases']:>5} {c['tp']:>4} "
                     f"{c['fp']:>4} {c['fn']:>4} {c['tn']:>5} "
                     f"{_pct(c['precision']):>10} {_pct(c['recall']):>8}")
    o = results["overall"]
    lines.append(f"{'OVERALL':<20} {o['cases']:>5} {o['tp']:>4} "
                 f"{o['fp']:>4} {o['fn']:>4} {o['tn']:>5} "
                 f"{_pct(o['precision']):>10} {_pct(o['recall']):>8}")
    lines.append(f"exact-match cases: {o['exact']}/{o['cases']} "
                 f"({_pct(_ratio(o['exact'], o['cases']))}); "
                 f"F1 {_pct(o['f1'])}")
    for title, rows in (("False positives", results["false_positives"]),
                        ("False negatives", results["false_negatives"])):
        if rows:
            lines.append("")
            lines.append(title + ":")
            for row in rows:
                lines.append(f"  [{row['category']}] {row['case']}: {row['id']}"
                             + (f" -- {row['note']}" if row["note"] else ""))
    return "\n".join(lines) + "\n"


def format_markdown(results):
    o = results["overall"]
    lines = [
        "# Benchmarks",
        "",
        f"Synthetic detection benchmark for SentinelScope "
        f"{results['version']}: **{o['cases']} hand-labeled cases**, "
        f"precision **{_pct(o['precision'])}**, recall "
        f"**{_pct(o['recall'])}**, F1 **{_pct(o['f1'])}**, exact-match "
        f"**{o['exact']}/{o['cases']}** cases.",
        "",
        "Generated by `python benchmarks/run_benchmarks.py "
        "--write-md benchmarks/BENCHMARKS.md`. Do not edit the numbers "
        "by hand; change the cases or the checks and regenerate.",
        "",
        "## Results",
        "",
        "| Category | Cases | TP | FP | FN | TN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for category in sorted(results["per_category"]):
        c = results["per_category"][category]
        lines.append(f"| {category} | {c['cases']} | {c['tp']} | {c['fp']} "
                     f"| {c['fn']} | {c['tn']} | {_pct(c['precision'])} "
                     f"| {_pct(c['recall'])} |")
    lines.append(f"| **Overall** | **{o['cases']}** | **{o['tp']}** | "
                 f"**{o['fp']}** | **{o['fn']}** | **{o['tn']}** | "
                 f"**{_pct(o['precision'])}** | **{_pct(o['recall'])}** |")
    lines += [
        "",
        "## False positives",
        "",
    ]
    if results["false_positives"]:
        for row in results["false_positives"]:
            lines.append(f"- [{row['category']}] {row['case']}: "
                         f"`{row['id']}`"
                         + (f" — {row['note']}" if row["note"] else ""))
    else:
        lines.append("None on this synthetic set. That is a statement "
                     "about these cases, not about real sites (see "
                     "limits below).")
    lines += ["", "## False negatives (known gaps)", ""]
    if results["false_negatives"]:
        for row in results["false_negatives"]:
            lines.append(f"- [{row['category']}] {row['case']}: "
                         f"`{row['id']}`"
                         + (f" — {row['note']}" if row["note"] else ""))
    else:
        lines.append("None on this synthetic set.")
    lines += [
        "",
        "## Methodology",
        "",
        "- Cases are synthetic inputs (header dicts, cookie strings, "
        "redirect chains, HTML snippets, DNS record lists, simulated "
        "certificate dicts) fed to the pure check functions. No live "
        "target, network or DNS resolver is involved, so results are "
        "deterministic and reproducible offline.",
        "- Expected finding ids were labeled from the relevant "
        "specification/guidance and the tool's documented behavior. "
        "Documented info-level prompts (for example `hsts-no-preload`) "
        "count as expected when their condition holds: this measures "
        "detection correctness, not whether a severity is well judged.",
        "- Several cases are deliberate known gaps: the expected id is "
        "what a stricter checker would report and SentinelScope does "
        "not implement it, so it counts as a false negative and lowers "
        "recall instead of being left out.",
        "- Scoring is multi-label per case. TN is counted against each "
        "category's label space (every id that check can emit, plus "
        "the known-gap ids, listed in `benchmarks/cases.py`), so the "
        "TN total depends on that space's size; precision and recall "
        "are the meaningful figures.",
        "- Severity correctness, score/grade calibration, performance "
        "and end-to-end network behavior are not measured here. The "
        "unit tests cover those paths separately, including DER "
        "certificate parsing against locally generated fixtures, which "
        "this benchmark only simulates with dicts (so weak-key / "
        "weak-signature / long-validity detection is not in these "
        "numbers).",
        "",
        "## Limits of this measurement (read before quoting it)",
        "",
        "- **Author-labeled.** The same project wrote the checks and "
        "the labels. Cases were chosen to include tricky negatives "
        "(nonce-mitigated CSP, SPA fallbacks, flag words in cookie "
        "values, duplicate headers) and known gaps, but this is not "
        "an independent evaluation and cannot catch a misconception "
        "shared by check and label.",
        "- **Synthetic prevalence.** Real sites do not distribute "
        "configurations like this case list. Precision/recall here "
        "say nothing about the false-alarm rate on any real population "
        "of sites, and a 100% precision figure on synthetic cases "
        "must not be quoted as a real-world false-positive rate.",
        "- **One response, static HTML.** The benchmark inherits the "
        "scanner's limits: authenticated views, JavaScript-injected "
        "resources, other paths and other virtual hosts are unseen.",
        "- **DNS and TLS are simulated.** DNS cases grade record lists, "
        "not resolver behavior, split-horizon DNS or the registrable-"
        "domain guess; TLS cases grade negotiated parameters and "
        "certificate dicts, not whether a server also accepts weaker "
        "protocols from another client.",
        "- Adding a check without adding cases leaves it unmeasured; "
        "the runner fails if a case emits an id outside its category "
        "label space, but it cannot force coverage of new behavior.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true",
                        help="print results as JSON")
    parser.add_argument("--write-md", metavar="FILE",
                        help="write the BENCHMARKS.md document to FILE")
    args = parser.parse_args(argv)
    results = run_benchmarks()
    if args.write_md:
        pathlib.Path(args.write_md).write_text(
            format_markdown(results), encoding="utf-8")
        print(f"wrote {args.write_md}")
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(format_table(results), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
