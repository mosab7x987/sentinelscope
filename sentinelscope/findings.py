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
