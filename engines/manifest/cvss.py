"""CVSS 3.0/3.1 base score computation from vector strings, per the FIRST
specification. Used to turn OSV severity vectors into defensible
CRITICAL/HIGH/MEDIUM/LOW classifications instead of guesses.
"""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    """CVSS spec Roundup: smallest number with one decimal >= x."""
    intx = int(round(x * 100000))
    if intx % 10000 == 0:
        return intx / 100000.0
    return (math.floor(intx / 10000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    """Compute the CVSS 3.x base score, or None if the vector is unusable."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope_changed = parts["S"] == "C"
        av = _AV[parts["AV"]]
        ac = _AC[parts["AC"]]
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        ui = _UI[parts["UI"]]
        c, i, a = _CIA[parts["C"]], _CIA[parts["I"]], _CIA[parts["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def severity_label(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def classify(vector_or_label: str) -> str:
    """Accepts either a CVSS 3.x vector or a database severity word;
    returns a normalized severity label ('' when indeterminate)."""
    s = (vector_or_label or "").strip()
    if not s:
        return ""
    up = s.upper()
    if up in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        return "MEDIUM" if up == "MODERATE" else up
    score = base_score(s)
    return severity_label(score)
