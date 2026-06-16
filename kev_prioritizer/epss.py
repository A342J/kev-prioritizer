"""EPSS (Exploit Prediction Scoring System) enrichment.

EPSS gives each CVE a 0-1 probability of being exploited in the next 30 days.
It complements CVSS: CVSS says how bad an exploit *would* be, EPSS says how
*likely* one is. Combining them is the core of exploitability-driven triage.

By default scores are read from a bundled CSV; pass --fetch-epss to query the
live FIRST.org API for the CVEs present in the scan.
"""

from __future__ import annotations

import csv
import json
import urllib.parse
import urllib.request
from pathlib import Path

EPSS_API = "https://api.first.org/data/v1/epss"

_DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "epss_sample.csv"


def load_epss(path: Path | None = None) -> dict[str, float]:
    """Load CVE -> EPSS probability from a local CSV (columns: cve, epss)."""
    snapshot = Path(path) if path else _DEFAULT_SNAPSHOT
    scores: dict[str, float] = {}
    if not snapshot.exists():
        return scores
    with snapshot.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            cve = (row.get("cve") or "").strip().upper()
            if not cve:
                continue
            try:
                scores[cve] = float(row.get("epss", 0) or 0)
            except ValueError:
                scores[cve] = 0.0
    return scores


def fetch_epss(cves: set[str], timeout: int = 30) -> dict[str, float]:
    """Fetch EPSS scores for the given CVEs from the FIRST.org API.

    The API is queried in batches; any CVE without a score defaults to 0.
    Falls back to the bundled snapshot on failure.
    """
    scores: dict[str, float] = {}
    cve_list = sorted(c for c in cves if c)
    if not cve_list:
        return scores
    try:
        # Batch to keep URLs sane.
        for i in range(0, len(cve_list), 50):
            batch = cve_list[i : i + 50]
            query = urllib.parse.urlencode({"cve": ",".join(batch)})
            req = urllib.request.Request(
                f"{EPSS_API}?{query}", headers={"User-Agent": "kev-prioritizer"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                payload = json.load(resp)
            for item in payload.get("data", []):
                cve = item.get("cve", "").strip().upper()
                if cve:
                    scores[cve] = float(item.get("epss", 0) or 0)
        return scores
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"[epss] live fetch failed ({exc}); using bundled snapshot")
        return load_epss()
