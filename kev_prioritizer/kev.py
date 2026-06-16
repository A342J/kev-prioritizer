"""CISA KEV (Known Exploited Vulnerabilities) enrichment.

The catalog is the authoritative list of CVEs confirmed exploited in the wild.
By default we read a bundled snapshot so the tool runs offline; pass --fetch-kev
to pull the live feed from CISA at run time.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

_DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "kev_sample.json"


def _extract_cves(catalog: dict) -> set[str]:
    """Pull the CVE IDs out of a CISA KEV catalog document."""
    return {
        entry["cveID"].strip().upper()
        for entry in catalog.get("vulnerabilities", [])
        if entry.get("cveID")
    }


def load_kev(path: Path | None = None) -> set[str]:
    """Load the KEV CVE set from a local snapshot file."""
    snapshot = Path(path) if path else _DEFAULT_SNAPSHOT
    with snapshot.open(encoding="utf-8") as fh:
        return _extract_cves(json.load(fh))


def fetch_kev(timeout: int = 30) -> set[str]:
    """Fetch the live KEV catalog from CISA.

    Falls back to the bundled snapshot if the network call fails, so a flaky
    connection never blocks a scan triage.
    """
    try:
        req = urllib.request.Request(
            CISA_KEV_URL, headers={"User-Agent": "kev-prioritizer"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return _extract_cves(json.load(resp))
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"[kev] live fetch failed ({exc}); using bundled snapshot")
        return load_kev()
