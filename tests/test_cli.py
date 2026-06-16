"""Tests for scanner CSV ingestion and header auto-detection."""

from pathlib import Path

from kev_prioritizer.cli import _build_header_map, _norm, read_scan


def test_norm_strips_spaces_and_punctuation():
    assert _norm("CVSS3 Base Score") == "cvss3basescore"
    assert _norm("IP Address") == "ipaddress"


def test_detects_tenable_style_headers():
    headers = ["Host", "IP Address", "CVE", "CVSS3 Base Score", "Risk", "criticality"]
    hmap = _build_header_map(headers)
    assert hmap["cve"] == "CVE"
    assert hmap["cvss"] == "CVSS3 Base Score"
    assert hmap["asset"] == "Host"
    assert hmap["ip"] == "IP Address"


def test_detects_qualys_style_headers():
    headers = ["DNS", "CVE_ID", "CVSS_Base_Score", "QID_Severity"]
    hmap = _build_header_map(headers)
    assert hmap["cve"] == "CVE_ID"
    assert hmap["cvss"] == "CVSS_Base_Score"
    assert hmap["asset"] == "DNS"


def test_read_scan_parses_cvss_from_spaced_header(tmp_path: Path):
    csv = tmp_path / "scan.csv"
    csv.write_text(
        "Host,IP Address,CVE,CVSS3 Base Score,Risk,criticality\n"
        "web01,1.2.3.4,CVE-2021-44228,10.0,Critical,5\n",
        encoding="utf-8",
    )
    findings = read_scan(csv)
    assert len(findings) == 1
    assert findings[0].cve == "CVE-2021-44228"
    assert findings[0].cvss == 10.0  # the bug that verification caught
    assert findings[0].asset_criticality == 5


def test_skips_rows_without_valid_cve(tmp_path: Path):
    csv = tmp_path / "scan.csv"
    csv.write_text("cve,cvss\nnot-a-cve,5.0\nCVE-2020-1472,10.0\n", encoding="utf-8")
    findings = read_scan(csv)
    assert [f.cve for f in findings] == ["CVE-2020-1472"]
