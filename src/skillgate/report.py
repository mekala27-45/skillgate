from __future__ import annotations

import json

from . import __version__
from .models import Severity, SkillReport

SCHEMA_VERSION = 1


def scan_payload(reports: list[SkillReport]) -> dict:
    counts = {item.label: 0 for item in Severity}
    for report in reports:
        for finding in report.findings:
            counts[finding.severity.label] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "skillgate",
        "version": __version__,
        "skills_scanned": len(reports),
        "finding_counts": counts,
        "max_permission_risk": max((item.permission_risk for item in reports), default=0),
        "skills": [item.to_dict() for item in reports],
        "limits": [
            "Static scanning is triage, not proof of safety.",
            "Runtime tool permissions and remote content are not verified.",
        ],
    }


def render_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_scan_text(reports: list[SkillReport]) -> str:
    lines: list[str] = []
    for report in reports:
        lines.append(
            f"{report.skill.name}  risk={report.permission_risk} ({report.permission_grade})  "
            f"findings={len(report.findings)}  path={report.skill.relative_path}"
        )
        for finding in report.findings:
            location = finding.path
            if finding.line is not None:
                location += f":{finding.line}"
            lines.append(
                f"  [{finding.severity.label}] {finding.rule_id} {location} {finding.message}"
            )
            if finding.evidence:
                lines.append(f"    evidence: {finding.evidence}")
            if finding.remediation:
                lines.append(f"    fix: {finding.remediation}")
    total = sum(len(item.findings) for item in reports)
    lines.append(f"Scanned {len(reports)} skill(s), {total} finding(s).")
    lines.append("Static scanning is triage, not proof of safety.")
    return "\n".join(lines) + "\n"


def render_eval_text(payload: dict) -> str:
    lines = [f"Skills: {', '.join(payload['skills'])}"]
    for method, metrics in payload["methods"].items():
        lines.append(
            f"{method}: accuracy={metrics['accuracy']:.4f} "
            f"ci95={metrics['accuracy_ci95']} "
            f"abstention={metrics['abstention_rate']:.4f} "
            f"false_trigger={metrics['false_trigger_rate']:.4f} "
            f"threshold={metrics['threshold']}"
        )
        for name, values in metrics["per_skill"].items():
            lines.append(
                f"  {name}: precision={values['precision']:.4f} "
                f"recall={values['recall']:.4f} f1={values['f1']:.4f} "
                f"support={values['support']}"
            )
    for method, errors in payload["errors"].items():
        lines.append(f"{method} errors: {len(errors)}")
        for error in errors:
            lines.append(
                f"  expected={error['expected']} predicted={error['predicted']} "
                f"prompt={error['prompt']}"
            )
    return "\n".join(lines) + "\n"
