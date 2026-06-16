# kev-prioritizer

**Exploitability-driven vulnerability prioritization.** Feed it a scanner CSV
export and it tells you what to actually fix first — not by raw CVSS, but by
whether a vulnerability is *being exploited in the wild* right now.

A 10,000-asset scan returns tens of thousands of findings. CVSS alone floods
the queue: thousands of "Critical" findings, most of which no attacker is
touching. This tool re-ranks them the way a modern Continuous Threat Exposure
Management (CTEM) program does — by combining four signals into one transparent
score.

```
CVSS         technical severity            (weight 40)
EPSS         probability of exploitation    (weight 30)
CISA KEV     confirmed exploited in wild    (weight 20, force-escalates to P1)
Criticality  how much the asset matters     (weight 10)
```

## Why it matters (the output proves the point)

Run it on the included sample and look at two findings:

| CVE | CVSS | EPSS | On KEV | Tier |
|-----|-----:|-----:|:------:|------|
| CVE-2014-0160 (Heartbleed) | 7.5 | 0.94 | ✅ | **P1 — fix today** |
| CVE-2022-21500 | 8.8 | 0.04 |  | P3 — schedule it |

The second finding has a *higher* CVSS but a lower priority, because nobody is
exploiting it. That inversion is the whole reason exposure management exists,
and it's exactly what a severity-only queue gets wrong.

## Install

No third-party dependencies for the core tool — Python 3.10+ standard library only.

```bash
git clone https://github.com/<your-username>/kev-prioritizer.git
cd kev-prioritizer
```

## Usage

```bash
# Triage the bundled sample (runs fully offline)
python -m kev_prioritizer.cli data/sample_scan.csv

# Pull the live CISA KEV catalog and live EPSS scores at run time
python -m kev_prioritizer.cli data/sample_scan.csv --fetch-kev --fetch-epss

# Export for ticketing and for leadership
python -m kev_prioritizer.cli data/sample_scan.csv --csv triage.csv --md report.md
```

### Input format

Any CSV with a CVE column works. Common scanner header names
(Qualys, Nessus, Tenable.io, Rapid7 InsightVM) are auto-detected:

| Field | Accepted headers |
|-------|------------------|
| CVE | `cve`, `cve_id`, `vulnerability` |
| Asset | `asset`, `hostname`, `host`, `dns` |
| CVSS | `cvss`, `cvss_score`, `base_score` |
| Criticality | `asset_criticality`, `criticality` (1–5, default 3) |

Missing columns degrade gracefully — CVE is the only hard requirement.

## How scoring works

Every finding gets a 0–100 score that decomposes into the four named components
above, plus a plain-English rationale string so an analyst can see *why* a
finding ranked where it did. Anything on the CISA KEV catalog is escalated to
**P1** regardless of its numeric score, because "actively exploited" outranks
everything. Full logic lives in [`scoring.py`](kev_prioritizer/scoring.py).

```
P1  Immediate   KEV-listed, or score ≥ 70
P2  High        score 50–69
P3  Scheduled   score 30–49
P4  Backlog     score < 30
```

## Data sources

- **CISA KEV** — `cisa.gov` Known Exploited Vulnerabilities catalog
- **EPSS** — FIRST.org Exploit Prediction Scoring System API

Bundled snapshots in `data/` let the tool run with no network access; the
`--fetch-*` flags switch to live feeds.

## Tests

```bash
pip install pytest
pytest
```

## Roadmap

- Native Qualys VMDR / Tenable.io API ingestion (skip the CSV export step)
- ServiceNow ticket creation for the P1 queue
- HTML dashboard output with severity heatmap

## License

MIT — see [LICENSE](LICENSE).
