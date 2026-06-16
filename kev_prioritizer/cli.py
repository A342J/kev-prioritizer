"""Command-line interface for kev-prioritizer.

Pipeline: read scan CSV -> enrich with KEV + EPSS -> score -> report.

Usage examples
--------------
    python -m kev_prioritizer.cli data/sample_scan.csv
    python -m kev_prioritizer.cli scan.csv --fetch-kev --fetch-epss
    python -m kev_prioritizer.cli scan.csv --csv out.csv --md report.md
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from . import epss as epss_mod
from . import kev as kev_mod
from . import report as report_mod
from .scoring import Finding, prioritize, summarize

# Accepted column aliases -> canonical field. Real exports are messy, so we
# match on a normalized key (lowercased, stripped of spaces/_/-/.) — that lets
# "CVSS3 Base Score", "cvss_base_score", and "cvss3basescore" all resolve.
_ALIASES = {
    "cve": {"cve", "cveid", "vulnerability", "vulnid", "vulnerabilityid"},
    "asset": {"asset", "hostname", "host", "assetname", "dns", "dnsname",
              "netbiosname", "machine", "device"},
    "ip": {"ip", "ipaddress", "address", "ipaddr"},
    "cvss": {"cvss", "cvssscore", "cvss3", "cvss3basescore", "cvssbasescore",
             "basescore", "cvssv3", "cvssv3basescore", "cvss3score",
             "cvssbase", "cvss2basescore"},
    "severity": {"severity", "risk", "risklevel", "qidseverity", "threatlevel"},
    "asset_criticality": {"assetcriticality", "criticality",
                          "businesscriticality", "criticalityscore"},
}


def _norm(name: str) -> str:
    """Normalize a header for fuzzy matching: lowercase, alphanumerics only."""
    return "".join(ch for ch in name.lower() if ch.isalnum())


def _build_header_map(fieldnames: list[str]) -> dict[str, str]:
    """Map a CSV's actual headers onto our canonical field names."""
    resolved: dict[str, str] = {}
    normalized = {_norm(name): name for name in fieldnames}
    for canonical, aliases in _ALIASES.items():
        for alias in aliases:
            if alias in normalized:
                resolved[canonical] = normalized[alias]
                break
    return resolved


def read_scan(path: Path) -> list[Finding]:
    """Parse a scanner CSV export into Finding objects."""
    findings: list[Finding] = []
    with Path(path).open(encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return findings
        hmap = _build_header_map(reader.fieldnames)
        if "cve" not in hmap:
            raise ValueError(
                "Could not find a CVE column. Expected one of: "
                + ", ".join(sorted(_ALIASES["cve"]))
            )
        for row in reader:
            cve = (row.get(hmap["cve"], "") or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            findings.append(
                Finding(
                    cve=cve,
                    asset=row.get(hmap.get("asset", ""), "").strip() or "unknown",
                    ip=row.get(hmap.get("ip", ""), "").strip(),
                    cvss=_to_float(row.get(hmap.get("cvss", ""), 0)),
                    severity=row.get(hmap.get("severity", ""), "").strip(),
                    asset_criticality=_to_int(
                        row.get(hmap.get("asset_criticality", ""), 3), default=3
                    ),
                )
            )
    return findings


def _to_float(value, default: float = 0.0) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def _to_int(value, default: int = 3) -> int:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def enrich(findings: list[Finding], *, fetch_kev: bool, fetch_epss: bool) -> None:
    """Attach KEV membership and EPSS scores to each finding in place."""
    cves = {f.cve for f in findings}
    kev_set = kev_mod.fetch_kev() if fetch_kev else kev_mod.load_kev()
    epss_scores = epss_mod.fetch_epss(cves) if fetch_epss else epss_mod.load_epss()
    for f in findings:
        f.in_kev = f.cve in kev_set
        f.epss = epss_scores.get(f.cve, 0.0)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kev-prioritizer",
        description="Exploitability-driven vulnerability prioritization "
                    "(CISA KEV + EPSS + CVSS + asset criticality).",
    )
    p.add_argument("scan", type=Path, help="Path to scanner CSV export")
    p.add_argument("--fetch-kev", action="store_true",
                   help="Pull the live CISA KEV catalog instead of the snapshot")
    p.add_argument("--fetch-epss", action="store_true",
                   help="Query the live FIRST.org EPSS API instead of the snapshot")
    p.add_argument("--top", type=int, default=20,
                   help="How many findings to show in the console (default 20)")
    p.add_argument("--csv", type=Path, metavar="PATH",
                   help="Export the full prioritized list to CSV")
    p.add_argument("--md", type=Path, metavar="PATH",
                   help="Export a Markdown report for leadership")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.scan.exists():
        print(f"error: scan file not found: {args.scan}", file=sys.stderr)
        return 2

    try:
        findings = read_scan(args.scan)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print("No CVE findings parsed from the scan file.", file=sys.stderr)
        return 1

    enrich(findings, fetch_kev=args.fetch_kev, fetch_epss=args.fetch_epss)
    ordered = prioritize(findings)
    summary = summarize(ordered)

    print(report_mod.render_console(ordered, summary, top=args.top))

    if args.csv:
        report_mod.export_csv(ordered, args.csv)
        print(f"[+] CSV written to {args.csv}")
    if args.md:
        report_mod.export_markdown(ordered, summary, args.md)
        print(f"[+] Markdown report written to {args.md}")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        # Output was piped into a reader that closed early (e.g. `| head`).
        import os
        import sys
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        raise SystemExit(0)
