"""JSON report generator for API security scan results."""

import json
from pathlib import Path

from src.core.models import ScanResult, Severity


def generate_json_report(result: ScanResult, output_path: str) -> None:
    """Generate a structured JSON report from scan results and write it to disk."""
    severity_counts = result.count_by_severity()

    summary = {s.value.lower(): severity_counts[s.value] for s in Severity}
    summary["total"] = sum(severity_counts.values())

    findings = [
        {
            "plugin": f.plugin,
            "severity": f.severity.value,
            "title": f.title,
            "endpoint": f.endpoint,
            "method": f.method,
            "description": f.description,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "cwe_id": f.cwe_id,
            "owasp_category": f.owasp_category,
        }
        for f in result.findings
    ]

    data = {
        "scan": {
            "target": result.target,
            "timestamp": result.timestamp,
            "duration_seconds": result.duration_seconds,
            "plugins_run": result.plugins_run,
            "endpoints_tested": result.endpoints_tested,
        },
        "summary": summary,
        "findings": findings,
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2))
