"""Tests for CKLB (v3 JSON checklist) conversion to CSV, JSON, and Markdown."""

import argparse
import csv
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from stig_converter.stig_converter import (
    _SUPPORTED_CONVERSIONS,
    STIGConverter,
    validate_file_conversion,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_CKL = PROJECT_ROOT / "data" / "Test_ASD_Checklist.ckl"
SAMPLE_CKLB = PROJECT_ROOT / "data" / "Test_ASD_Checklist.cklb"


def _make_sample_cklb(tmp_path: Path) -> Path:
    cklb_data = {
        "title": "Sample Checklist",
        "id": "checklist-uuid",
        "cklb_version": "1.0",
        "target_data": {
            "host_name": "app-01",
            "ip_address": "10.0.0.10",
        },
        "stigs": [
            {
                "stig_name": "Sample STIG",
                "rules": [
                    {
                        "group_id": "V-100001",
                        "severity": "high",
                        "srg_id": "SRG-APP-000001",
                        "rule_id_src": "SV-100001r1_rule",
                        "rule_id": "SV-100001r1",
                        "rule_version": "APSC-DV-000010",
                        "rule_title": "Line one\nLine two",
                        "fix_text": "Apply patch\nVerify service.",
                        "status": "open",
                        "finding_details": "Missing control",
                        "comments": "Needs remediation",
                    },
                    {
                        "group_id": "V-100002",
                        "severity": "low",
                        "srg_id": "SRG-APP-000002",
                        "rule_id": "SV-100002r1",
                        "rule_version": "APSC-DV-000020",
                        "rule_title": "Second rule",
                        "fix_text": None,
                        "status": "not_a_finding",
                        "finding_details": "",
                        "comments": "",
                    },
                ],
            }
        ],
    }
    cklb_path = tmp_path / "sample.cklb"
    cklb_path.write_text(json.dumps(cklb_data), encoding="utf-8")
    return cklb_path


def test_supported_conversions_include_cklb_outputs():
    assert {"ckl", "csv", "json", "md"}.issubset(set(_SUPPORTED_CONVERSIONS["cklb"]))


def test_cklb_to_json_converter_and_dispatch(tmp_path):
    from stig_converter.converters.cklb_to_json import convert_cklb_to_json

    cklb_path = _make_sample_cklb(tmp_path)
    out_path = tmp_path / "out.json"

    with patch(
        "stig_converter.converters.cklb_to_json.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        result = convert_cklb_to_json(cklb_path, out_path)

    assert Path(result) == out_path.resolve()
    findings = json.loads(out_path.read_text(encoding="utf-8"))
    assert len(findings) == 2

    first, second = findings
    assert first["HOST_NAME"] == "app-01"
    assert first["HOST_IP"] == "10.0.0.10"
    assert first["Vuln_Num"] == "V-100001"
    assert first["Severity"] == "high"
    assert first["Group_Title"] == "SRG-APP-000001"
    assert first["Rule_ID"] == "SV-100001r1_rule"
    assert first["Rule_Ver"] == "APSC-DV-000010"
    assert first["Rule_Title"] == "Line one Line two"
    assert first["Fix_Text"] == "Apply patch Verify service."
    assert first["STATUS"] == "Open"
    assert first["FINDING_DETAILS"] == "Missing control"
    assert first["COMMENTS"] == "Needs remediation"
    assert len(first["DATE"]) == 8

    assert second["Rule_ID"] == "SV-100002r1_rule"
    assert second["Fix_Text"] == ""
    assert second["STATUS"] == "NotAFinding"

    validate_file_conversion(cklb_path, tmp_path / "dispatch.json")
    args = argparse.Namespace(
        input=cklb_path,
        output=tmp_path / "dispatch.json",
        name=None,
        template_ckl=None,
    )
    with patch(
        "stig_converter.converters.cklb_to_json.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        STIGConverter(args).convert()
    assert (tmp_path / "dispatch.json").is_file()


def test_cklb_to_csv_converter_matches_fields(tmp_path):
    from stig_converter.converters.cklb_to_csv import convert_cklb_to_csv

    cklb_path = _make_sample_cklb(tmp_path)
    out_path = tmp_path / "out.csv"

    with patch(
        "stig_converter.converters.cklb_to_csv.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        result = convert_cklb_to_csv(cklb_path, out_path)

    assert Path(result) == out_path.resolve()
    with open(out_path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 2
    assert list(rows[0].keys()) == [
        "DATE",
        "HOST_NAME",
        "HOST_IP",
        "Vuln_Num",
        "Severity",
        "Group_Title",
        "Rule_ID",
        "Rule_Ver",
        "Rule_Title",
        "Fix_Text",
        "STATUS",
        "FINDING_DETAILS",
        "COMMENTS",
    ]
    assert rows[0]["HOST_NAME"] == "app-01"
    assert rows[0]["Rule_Title"] == "Line one Line two"
    assert rows[0]["STATUS"] == "Open"
    assert rows[1]["STATUS"] == "NotAFinding"


def test_cklb_to_md_converter_groups_open_findings(tmp_path):
    from stig_converter.converters.cklb_to_markdown import convert_cklb_to_md

    cklb_path = _make_sample_cklb(tmp_path)
    out_path = tmp_path / "out.md"

    with patch(
        "stig_converter.converters.cklb_to_markdown.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        result = convert_cklb_to_md(cklb_path, out_path)

    assert Path(result) == out_path.resolve()
    content = out_path.read_text(encoding="utf-8")
    assert "# STIG Checklist Report" in content
    assert "**Host:** app-01 (10.0.0.10)" in content
    assert "| Open | 1 |" in content
    assert "| NotAFinding | 1 |" in content
    assert "## Open Findings" in content
    assert "### V-100001: Line one Line two" in content
    assert "## All Other Findings" in content
    assert "### V-100002: Second rule" in content


def test_cklb_matches_ckl_sample_data(tmp_path):
    from stig_converter.converters.ckl_to_json import convert_ckl_to_json
    from stig_converter.converters.cklb_to_json import convert_cklb_to_json

    ckl_json_path = tmp_path / "from_ckl.json"
    cklb_json_path = tmp_path / "from_cklb.json"

    with (
        patch(
            "stig_converter.converters.ckl_to_json.get_default_allowed_dirs",
            return_value=[tmp_path],
        ),
        patch(
            "stig_converter.converters.cklb_to_json.get_default_allowed_dirs",
            return_value=[tmp_path],
        ),
    ):
        convert_ckl_to_json(SAMPLE_CKL, ckl_json_path)
        convert_cklb_to_json(SAMPLE_CKLB, cklb_json_path)

    from_ckl = json.loads(ckl_json_path.read_text(encoding="utf-8"))
    from_cklb = json.loads(cklb_json_path.read_text(encoding="utf-8"))
    assert len(from_cklb) == len(from_ckl) == 286
    assert from_cklb == from_ckl


def test_cklb_missing_file_raises(tmp_path):
    from stig_converter.converters.cklb_to_csv import convert_cklb_to_csv
    from stig_converter.converters.cklb_to_json import convert_cklb_to_json
    from stig_converter.converters.cklb_to_markdown import convert_cklb_to_md

    missing = tmp_path / "does_not_exist.cklb"
    with pytest.raises(FileNotFoundError):
        convert_cklb_to_json(missing, tmp_path / "out.json")
    with pytest.raises(FileNotFoundError):
        convert_cklb_to_csv(missing, tmp_path / "out.csv")
    with pytest.raises(FileNotFoundError):
        convert_cklb_to_md(missing, tmp_path / "out.md")


def test_cklb_path_traversal_rejected(tmp_path):
    from stig_converter.converters.cklb_to_csv import convert_cklb_to_csv
    from stig_converter.converters.cklb_to_json import convert_cklb_to_json
    from stig_converter.converters.cklb_to_markdown import convert_cklb_to_md

    cklb_path = _make_sample_cklb(tmp_path)
    outside = tmp_path.parent / "outside_escape"

    with patch(
        "stig_converter.converters.cklb_to_json.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        with pytest.raises(ValueError, match="not allowed"):
            convert_cklb_to_json(cklb_path, outside.with_suffix(".json"))

    with patch(
        "stig_converter.converters.cklb_to_csv.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        with pytest.raises(ValueError, match="not allowed"):
            convert_cklb_to_csv(cklb_path, outside.with_suffix(".csv"))

    with patch(
        "stig_converter.converters.cklb_to_markdown.get_default_allowed_dirs",
        return_value=[tmp_path],
    ):
        with pytest.raises(ValueError, match="not allowed"):
            convert_cklb_to_md(cklb_path, outside.with_suffix(".md"))
