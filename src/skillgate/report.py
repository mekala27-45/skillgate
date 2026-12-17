from __future__ import annotations

import json

from . import __version__
from .models import Severity, SkillReport
from .repair import build_repair_plan

SCHEMA_VERSION = 1


def prerequisite_frontier(reports: list[SkillReport]) -> list[dict]:
    grouped: dict[tuple[str, str, str], dict] = {}
    for report in reports:
        for item in report.unmet_prerequisites:
            key = (item["kind"], item["name"], item["reason"])
            entry = grouped.setdefault(
                key,
                {
                    "kind": item["kind"],
                    "name": item["name"],
                    "reason": item["reason"],
                    "severity": item["severity"],
                    "consumers": [],
                    "providers": [],
                    "blocked_by": [],
                },
            )
            if Severity.parse(entry["severity"]) < Severity.parse(item["severity"]):
                entry["severity"] = item["severity"]
            for field_name, values in (
                ("consumers", [item["skill"]]),
                ("providers", item["providers"]),
                ("blocked_by", item["blocked_by"]),
            ):
                for value in values:
                    if value not in entry[field_name]:
                        entry[field_name].append(value)
    frontier = list(grouped.values())
    for entry in frontier:
        entry["consumers"].sort()
        entry["providers"].sort()
        entry["blocked_by"].sort()
    frontier.sort(
        key=lambda item: (
            -Severity.parse(item["severity"]),
            item["kind"],
            item["name"],
            item["reason"],
        )
    )
    return frontier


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
        "min_execution_readiness": min(
            (item.execution_readiness for item in reports), default=100
        ),
        "prerequisite_frontier": prerequisite_frontier(reports),
        "repair_plan": build_repair_plan(reports),
        "skills": [item.to_dict() for item in reports],
        "limits": [
            "Static scanning is triage, not proof of safety.",
            "Runtime tool permissions and remote content are not verified.",
        "Prerequisite checks cover declared inputs, tools, and permissions only.",
        ],
    }


def render_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_repair_plan_text(reports: list[SkillReport]) -> list[str]:
    plan = build_repair_plan(reports)
    if not plan["steps"]:
        return ["Repair plan: no repairs needed."]
    lines = [
        f"Repair plan: {plan['step_count']} step(s), "
        f"{plan['total_effort_points']} effort point(s), "
        f"resolves {plan['unmet_prerequisites']} unmet prerequisite(s)."
    ]
    for step in plan["steps"]:
        line = (
            f"  {step['step']}. [{step['severity']}] {step['action']} "
            f"{step['kind']}:{step['name']} effort={step['effort']} "
            f"consumers={','.join(step['consumers'])}"
        )
        if step["target_skill"]:
            line += f" target={step['target_skill']}"
        if step["depends_on"]:
            line += f" depends_on={','.join(str(dep) for dep in step['depends_on'])}"
        lines.append(line)
        lines.append(f"     {step['summary']}")
    return lines


def render_scan_text(reports: list[SkillReport], repair_plan: bool = False) -> str:
    lines: list[str] = []
    for report in reports:
        lines.append(
            f"{report.skill.name}  risk={report.permission_risk} ({report.permission_grade})  "
            f"readiness={report.execution_readiness}  "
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
    frontier = prerequisite_frontier(reports)
    if frontier:
        lines.append("Prerequisite frontier:")
        for item in frontier:
            line = (
                f"  [{item['severity']}] {item['kind']}:{item['name']} "
                f"reason={item['reason']} consumers={','.join(item['consumers'])}"
            )
            if item["providers"]:
                line += f" providers={','.join(item['providers'])}"
            if item["blocked_by"]:
                line += f" blocked_by={','.join(item['blocked_by'])}"
            lines.append(line)
    if frontier or repair_plan:
        lines.extend(render_repair_plan_text(reports))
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
