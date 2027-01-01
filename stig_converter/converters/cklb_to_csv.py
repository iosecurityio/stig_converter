# cklb_to_csv.py
# Convert STIG .cklb (JSON) checklists to .csv format

import csv
from pathlib import Path

from stig_converter.converters.cklb_to_json import extract_cklb_findings
from stig_converter.security_utils import get_default_allowed_dirs, validate_output_path

_FIELDNAMES = [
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


def convert_cklb_to_csv(cklb_file, csv_path) -> str:
    """
    Convert a STIG CKLB (JSON) checklist to a CSV file.
    :param cklb_file: Path to the STIG Checklist .cklb file
    :param csv_path: Output directory or file path for the .csv
    :return: Path to the created .csv file
    """
    cklb_path = Path(cklb_file)
    if not cklb_path.is_file():
        raise FileNotFoundError(f"[X] CKLB file does not exist: {cklb_path}")

    new_csv_path = validate_output_path(
        csv_path, cklb_file, get_default_allowed_dirs(), extension=".csv"
    )

    print(f"[*] Converting CKLB → CSV: {cklb_path}")
    findings = extract_cklb_findings(cklb_path)

    with open(new_csv_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(findings)

    print(f"[*] New CSV created: {new_csv_path}")
    return str(new_csv_path)
