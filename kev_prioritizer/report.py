"""Output rendering: console table, CSV export, and Markdown report."""

from __future__ import annotations

import csv
from pathlib import Path

from .scoring import Finding

_TIER_LABEL = {
    "P1": "P1 - Immediate",
    "P2": "P2 - High",
    "P3": "P3 - Scheduled",
    "P4": "P4 - Backlog",
}


def render_console(findings: list[Finding], summary: dict, top: int = 20) -> str:
    """Build a plain-text triage view for the terminal."""
    lines: list[str] = []
    lines.append("")
    lines.append("EXPOSURE TRIAGE  —  exploitability-driven prioritization")
    lines.append("=" * 78)
    lines.append(
        f"{'TIER':<6}{'SCORE':>6}  {'CVE':<16}{'CVSS':>5}{'EPSS':>7}  "
        f"{'KEV':>4}  ASSET / RATIONALE"
    )
    lines.append("-" * 78)
    for f in findings[:top]:
        kev = "yes" if f.in_kev else "-"
        lines.append(
            f"{f.tier:<6}{f.score:>6.1f}  {f.cve:<16}{f.cvss:>5.1f}"
            f"{f.epss:>7.2f}  {kev:>4}  {f.asset}"
        )
        lines.append(f"{'':<13}> {'; '.join(f.rationale)}")
    if len(findings) > top:
        lines.append(f"... {len(findings) - top} more findings (see exported report)")

    t = summary["tiers"]
    lines.append("")
    lines.append("SUMMARY")
    lines.append("-" * 78)
    lines.append(f"  Total findings        : {summary['total']}")
    lines.append(
        f"  Actively exploited    : {summary['kev_count']} "
        f"({summary['kev_pct']}% on CISA KEV)"
    )
    lines.append(
        f"  Work-today queue (P1) : {t['P1']}    "
        f"P2: {t['P2']}   P3: {t['P3']}   P4: {t['P4']}"
    )
    lines.append("")
    return "\n".join(lines)


def export_csv(findings: list[Finding], path: Path) -> None:
    """Write the full prioritized list to CSV for ticketing/handoff."""
    with Path(path).open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["tier", "score", "cve", "cvss", "epss", "in_kev", "asset", "ip",
             "asset_criticality", "rationale"]
        )
        for f in findings:
            writer.writerow(
                [f.tier, f.score, f.cve, f.cvss, f.epss, f.in_kev, f.asset,
                 f.ip, f.asset_criticality, "; ".join(f.rationale)]
            )


def export_markdown(findings: list[Finding], summary: dict, path: Path) -> None:
    """Write a leadership-facing Markdown report."""
    t = summary["tiers"]
    out: list[str] = []
    out.append("# Exposure Triage Report\n")
    out.append("_Risk-based, exploitability-driven prioritization "
               "(CISA KEV + EPSS + CVSS + asset criticality)._\n")
    out.append("## Summary\n")
    out.append(f"- **Total findings:** {summary['total']}")
    out.append(f"- **Actively exploited (CISA KEV):** {summary['kev_count']} "
               f"({summary['kev_pct']}%)")
    out.append(f"- **Immediate (P1):** {t['P1']} &nbsp; "
               f"**High (P2):** {t['P2']} &nbsp; "
               f"**Scheduled (P3):** {t['P3']} &nbsp; "
               f"**Backlog (P4):** {t['P4']}\n")
    out.append("## Priority queue\n")
    out.append("| Tier | Score | CVE | CVSS | EPSS | KEV | Asset | Rationale |")
    out.append("|------|------:|-----|-----:|-----:|:---:|-------|-----------|")
    for f in findings:
        kev = "✅" if f.in_kev else ""
        out.append(
            f"| {_TIER_LABEL.get(f.tier, f.tier)} | {f.score:.1f} | {f.cve} | "
            f"{f.cvss:.1f} | {f.epss:.2f} | {kev} | {f.asset} | "
            f"{'; '.join(f.rationale)} |"
        )
    Path(path).write_text("\n".join(out) + "\n", encoding="utf-8")
