"""Shared finding type and severity tables (standard library only)."""
from __future__ import annotations
from dataclasses import dataclass


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    detail: str
    recommendation: str


SEV_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def grade_for_score(score):
    """Letter grade for a 0-100 score (None score -> None grade)."""
    if score is None:
        return None
    return ("A" if score >= 90 else "B" if score >= 75 else
            "C" if score >= 60 else "D" if score >= 40 else "F")
