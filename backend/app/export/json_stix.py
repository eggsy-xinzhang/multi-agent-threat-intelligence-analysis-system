"""JSON exporter (Layer ⑦).

B4: plain JSON serialisation of ReportContent.
H3: upgrade this module to emit a full STIX 2.1 bundle with ATT&CK/TLP fields;
    the export_json() signature stays the same so callers need no changes.
"""

from ..models import ReportContent


def export_json(report: ReportContent) -> str:
    """Serialize ReportContent to a JSON string."""
    return report.model_dump_json(indent=2)


def export_json_file(report: ReportContent, path: str) -> None:
    """Write ReportContent JSON to a file."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(export_json(report))
