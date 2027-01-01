# cklb_to_markdown.py
# Convert a STIG CKLB (JSON) checklist to a Markdown report.

from pathlib import Path

from stig_converter.converters.cklb_to_json import extract_cklb_findings
from stig_converter.converters.json_to_markdown import convert_checklist_to_md
from stig_converter.security_utils import get_default_allowed_dirs, validate_output_path


def convert_cklb_to_md(cklb_file, output_path) -> str:
    """
    Convert a STIG CKLB (JSON) file to a Markdown report.
    :param cklb_file: Path to the input .cklb file
    :param output_path: Output directory or file path for the .md report
    :return: Path to the created Markdown file
    """
    cklb_path = Path(cklb_file)
    if not cklb_path.is_file():
        raise FileNotFoundError(f"[X] CKLB file does not exist: {cklb_path}")

    new_md_path = validate_output_path(
        output_path, cklb_file, get_default_allowed_dirs(), extension=".md"
    )

    print(f"[*] Converting CKLB → Markdown: {cklb_path}")
    findings = extract_cklb_findings(cklb_path)
    return convert_checklist_to_md(findings, new_md_path)
