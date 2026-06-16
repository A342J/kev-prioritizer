"""Tests for the scoring engine. Run with: pytest"""

from kev_prioritizer.scoring import Finding, prioritize, score_finding, summarize


def test_kev_forces_p1_even_with_low_cvss():
    f = Finding(cve="CVE-2014-0160", asset="vpn", cvss=4.0, in_kev=True, epss=0.1)
    score_finding(f)
    assert f.tier == "P1"
    assert "Actively exploited (CISA KEV)" in f.rationale[0]


def test_high_cvss_high_epss_lands_p1():
    # Not on KEV, so the 20-point KEV component is absent; ceiling is 80.
    f = Finding(cve="CVE-2021-44228", asset="web", cvss=10.0, epss=0.97,
                asset_criticality=5)
    score_finding(f)
    assert f.tier == "P1"
    assert f.score >= 75


def test_low_everything_lands_backlog():
    f = Finding(cve="CVE-2011-3389", asset="test", cvss=2.0, epss=0.01,
                asset_criticality=1)
    score_finding(f)
    assert f.tier == "P4"


def test_score_is_bounded_0_100():
    f = Finding(cve="CVE-X", asset="a", cvss=10.0, epss=1.0, in_kev=True,
                asset_criticality=5)
    score_finding(f)
    assert f.score == 100.0


def test_prioritize_sorts_kev_first():
    findings = [
        Finding(cve="CVE-LOW", asset="a", cvss=9.9, epss=0.9),
        Finding(cve="CVE-KEV", asset="b", cvss=5.0, epss=0.1, in_kev=True),
    ]
    ordered = prioritize(findings)
    assert ordered[0].cve == "CVE-KEV"


def test_summary_counts_kev_percentage():
    findings = [
        Finding(cve="CVE-A", asset="a", cvss=8.0, in_kev=True),
        Finding(cve="CVE-B", asset="b", cvss=3.0),
    ]
    ordered = prioritize(findings)
    summary = summarize(ordered)
    assert summary["total"] == 2
    assert summary["kev_count"] == 1
    assert summary["kev_pct"] == 50.0
