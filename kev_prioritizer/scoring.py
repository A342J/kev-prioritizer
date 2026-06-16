"""Risk scoring engine.

Turns a raw vulnerability finding into an exploitability-driven priority.

The model is deliberately transparent: every finding carries a 0-100 score
that decomposes into four named components, plus a human-readable rationale.
Security teams distrust black boxes, so the breakdown is part of the output.

Weighting rationale
-------------------
    CVSS         max 40   technical severity, the classic baseline
    EPSS         max 30   probability of exploitation in the next 30 days
    KEV          fixed 20 binary: is it on CISA's actively-exploited list
    Criticality  max 10   how much the affected asset matters to the business

A finding that appears in the CISA KEV catalog is always escalated to P1
regardless of its numeric score: "actively exploited in the wild" outranks
everything else in real remediation queues.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# Component ceilings (must sum to 100).
W_CVSS = 40.0
W_EPSS = 30.0
W_KEV = 20.0
W_CRITICALITY = 10.0

# Tier thresholds applied to the final 0-100 score.
TIER_P1 = 70.0
TIER_P2 = 50.0
TIER_P3 = 30.0


@dataclass
class Finding:
    """A single vulnerability observation from a scan export."""

    cve: str
    asset: str
    cvss: float = 0.0
    ip: str = ""
    severity: str = ""
    asset_criticality: int = 3  # 1 (lowest) .. 5 (crown-jewel)

    # Enrichment, populated by the pipeline.
    in_kev: bool = False
    epss: float = 0.0

    # Results, populated by score().
    score: float = 0.0
    tier: str = ""
    rationale: list[str] = field(default_factory=list)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def score_finding(finding: Finding) -> Finding:
    """Compute the priority score, tier, and rationale for one finding.

    Mutates and returns the same object so it slots cleanly into a map().
    """
    cvss = _clamp(finding.cvss, 0.0, 10.0)
    epss = _clamp(finding.epss, 0.0, 1.0)
    criticality = _clamp(float(finding.asset_criticality), 1.0, 5.0)

    cvss_pts = (cvss / 10.0) * W_CVSS
    epss_pts = epss * W_EPSS
    kev_pts = W_KEV if finding.in_kev else 0.0
    crit_pts = (criticality / 5.0) * W_CRITICALITY

    finding.score = round(cvss_pts + epss_pts + kev_pts + crit_pts, 1)

    # Build the rationale, most-decisive signal first.
    rationale: list[str] = []
    if finding.in_kev:
        rationale.append("Actively exploited (CISA KEV)")
    if epss >= 0.5:
        rationale.append(f"High exploitation likelihood (EPSS {epss:.2f})")
    if cvss >= 9.0:
        rationale.append(f"Critical CVSS {cvss:.1f}")
    elif cvss >= 7.0:
        rationale.append(f"High CVSS {cvss:.1f}")
    if criticality >= 4:
        rationale.append(f"Business-critical asset (criticality {int(criticality)})")
    if not rationale:
        rationale.append(f"CVSS {cvss:.1f}, EPSS {epss:.2f}")
    finding.rationale = rationale

    # Assign tier. KEV findings are force-escalated to P1.
    if finding.in_kev or finding.score >= TIER_P1:
        finding.tier = "P1"
    elif finding.score >= TIER_P2:
        finding.tier = "P2"
    elif finding.score >= TIER_P3:
        finding.tier = "P3"
    else:
        finding.tier = "P4"

    return finding


def prioritize(findings: list[Finding]) -> list[Finding]:
    """Score every finding and return them sorted highest-risk first."""
    scored = [score_finding(f) for f in findings]
    # KEV first, then score, then CVSS as a tiebreaker.
    scored.sort(key=lambda f: (f.in_kev, f.score, f.cvss), reverse=True)
    return scored


def summarize(findings: list[Finding]) -> dict[str, object]:
    """Roll up scored findings into the numbers leadership actually reads."""
    total = len(findings)
    tiers = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    kev_count = 0
    for f in findings:
        tiers[f.tier] = tiers.get(f.tier, 0) + 1
        if f.in_kev:
            kev_count += 1

    kev_pct = round((kev_count / total) * 100, 1) if total else 0.0
    return {
        "total": total,
        "tiers": tiers,
        "kev_count": kev_count,
        "kev_pct": kev_pct,
        "immediate": tiers["P1"],  # the queue you work today
    }
