# cklb_to_json.py
# Convert STIG .cklb (JSON) checklists to normalized .json format

import json
from datetime import datetime
from pathlib import Path

from stig_converter.converters.cklb_to_ckl import _STATUS_MAP
from stig_converter.security_utils import get_default_allowed_dirs, validate_output_path


def _clean_text(value) -> str:
    """Return string value with newlines collapsed to spaces, or empty string if None."""
    if value is None:
        return ""
    return str(value).replace("\n", " ")


def extract_cklb_findings(cklb_path: Path) -> list[dict]:
    """
    Parse a STIG CKLB (v3 JSON) checklist into normalized finding dicts
    matching the format produced by ckl_to_json.
    :param cklb_path: Path to the input .cklb file
    :return: List of normalized finding dicts
    """
    current_date = datetime.now().strftime("%Y%m%d")

    with open(cklb_path, encoding="utf-8") as f:
        data = json.load(f)

    target = data.get("target_data") or {}
    host_name = target.get("host_name") or ""
    host_ip = target.get("ip_address") or ""

    findings = []
    for stig in data.get("stigs") or []:
        for rule in stig.get("rules") or []:
            rule_id_src = rule.get("rule_id_src") or ""
            if not rule_id_src and rule.get("rule_id"):
                rule_id_src = f"{rule['rule_id']}_rule"

            status_key = (rule.get("status") or "not_reviewed").lower()
            ckl_status = _STATUS_MAP.get(status_key, "Not_Reviewed")

            findings.append(
                {
                    "DATE": current_date,
                    "HOST_NAME": host_name,
                    "HOST_IP": host_ip,
                    "Vuln_Num": _clean_text(rule.get("group_id")),
                    "Severity": _clean_text(rule.get("severity")),
                    "Group_Title": _clean_text(rule.get("srg_id")),
                    "Rule_ID": _clean_text(rule_id_src),
                    "Rule_Ver": _clean_text(rule.get("rule_version")),
                    "Rule_Title": _clean_text(rule.get("rule_title")),
                    "Fix_Text": _clean_text(rule.get("fix_text")),
                    "STATUS": ckl_status,
                    "FINDING_DETAILS": rule.get("finding_details") or "",
                    "COMMENTS": rule.get("comments") or "",
                }
            )

    return findings


def convert_cklb_to_json(cklb_file, json_path) -> str:
    """
    Convert a STIG CKLB (JSON) checklist to normalized JSON format.
    :param cklb_file: Path to the .cklb file to convert
    :param json_path: Output directory or file path for the .json
    :return: Path to the created .json file
    """
    cklb_path = Path(cklb_file)
    if not cklb_path.is_file():
        raise FileNotFoundError(f"[X] CKLB file does not exist: {cklb_path}")

    new_json_path = validate_output_path(
        json_path, cklb_file, get_default_allowed_dirs(), extension=".json"
    )

    print(f"[*] Converting CKLB → JSON: {cklb_path}")
    findings = extract_cklb_findings(cklb_path)

    with open(new_json_path, "w", encoding="utf-8") as json_file:
        json.dump(findings, json_file, indent=4)

    print(f"[*] New JSON created: {new_json_path}")
    return str(new_json_path)
