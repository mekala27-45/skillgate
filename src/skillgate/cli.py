from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .lockfile import (
    build_lock_for_target,
    default_lock_path,
    render_lock_json,
    render_lock_text,
    write_lock_json,
)
from .manifest import (
    load_evaluation_report,
    render_manifest_text,
    render_verify_text,
    verify_manifest,
    write_manifest,
)
from .models import Severity, SkillReport
from .parser import discover_skills, load_skill
from .prerequisites import analyze_prerequisites
from .report import render_eval_text, render_json, render_scan_text, scan_payload
from .rules import duplicate_name_findings, scan_skill
from .scoring import permission_risk
from .trigger import evaluate, load_prompts

EXIT_PASS = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_reports(target: Path) -> list[SkillReport]:
    paths = discover_skills(target)
    if not paths:
        raise ValueError(f"no SKILL.md files found under {target}")
    root = target.resolve() if target.is_dir() else target.resolve().parent.parent
    skills = [load_skill(path, root) for path in paths]
    duplicates = duplicate_name_findings(skills)
    prerequisites = analyze_prerequisites(skills)
    reports: list[SkillReport] = []
    for skill in skills:
        findings = scan_skill(skill)
        findings.extend(duplicates.get(skill.relative_path, []))
        findings.extend(prerequisites.findings_for(skill.relative_path))
        findings.sort(key=lambda item: (item.path, item.line or 0, item.rule_id))
        risk, grade, classes = permission_risk(skill.allowed_tools)
        reports.append(
            SkillReport(
                skill,
                findings,
                risk,
                grade,
                classes,
                execution_readiness=prerequisites.readiness_by_path.get(
                    skill.relative_path, 100
                ),
                unmet_prerequisites=[
                    item.to_dict()
                    for item in prerequisites.unmet_by_path.get(skill.relative_path, [])
                ],
            )
        )
    return reports


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillgate",
        description="Safety, permission, and routing checks for agent skill packs.",
    )
    parser.add_argument("--version", action="version", version=f"skillgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a skill folder or a pack of skills")
    scan.add_argument("target", type=Path)
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument(
        "--fail-on",
        default="high",
        help="Lowest severity that fails the gate: info, low, medium, high, critical",
    )
    scan.add_argument(
        "--max-risk",
        type=int,
        default=70,
        help="Fail when permission risk exceeds this score from 0 to 100",
    )
    scan.add_argument(
        "--min-readiness",
        type=int,
        default=0,
        help="Fail when execution readiness falls below this score from 0 to 100",
    )
    scan.add_argument(
        "--repair-plan",
        action="store_true",
        help="Show the ordered repair plan even when no repair is needed",
    )

    ev = sub.add_parser("eval", help="Compare keyword and TF-IDF trigger routing")
    ev.add_argument("target", type=Path)
    ev.add_argument("prompts", type=Path)
    ev.add_argument("--format", choices=("text", "json"), default="text")
    ev.add_argument("--keyword-threshold", type=float, default=0.08)
    ev.add_argument("--tfidf-threshold", type=float, default=0.12)
    ev.add_argument(
        "--min-accuracy",
        type=float,
        default=0.0,
        help="Fail when TF-IDF accuracy is below this value",
    )

    manifest = sub.add_parser(
        "manifest", help="Write a package integrity manifest for a skill folder or pack"
    )
    manifest.add_argument("target", type=Path)
    manifest.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Manifest path, default skillgate-manifest.json inside the target",
    )
    attach = manifest.add_mutually_exclusive_group()
    attach.add_argument(
        "--eval-report",
        type=Path,
        default=None,
        help="Evaluation report JSON whose summary is bound into the package digest",
    )
    attach.add_argument(
        "--eval-prompts",
        type=Path,
        default=None,
        help="Labeled prompts JSONL to evaluate now and bind the summary into the digest",
    )
    manifest.add_argument("--tfidf-threshold", type=float, default=0.12)
    manifest.add_argument("--format", choices=("text", "json"), default="text")

    verify = sub.add_parser(
        "verify", help="Verify a skill folder or pack against its integrity manifest"
    )
    verify.add_argument("target", type=Path)
    verify.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Manifest path, default skillgate-manifest.json inside the target",
    )
    verify.add_argument(
        "--require-evaluation",
        action="store_true",
        help="Fail when the manifest carries no attached evaluation summary",
    )
    verify.add_argument("--format", choices=("text", "json"), default="text")

    lock = sub.add_parser(
        "lock", help="Resolve provides and requires into a dependency lockfile"
    )
    lock.add_argument("target", type=Path)
    lock.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the lock JSON here; default prints it, or skillgate-lock.json "
        "inside the target with --check",
    )
    lock.add_argument(
        "--check",
        action="store_true",
        help="Compare the existing lockfile byte for byte instead of writing",
    )
    lock.add_argument("--format", choices=("text", "json"), default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "scan":
            if not 0 <= args.max_risk <= 100:
                raise ValueError("--max-risk must be between 0 and 100")
            if not 0 <= args.min_readiness <= 100:
                raise ValueError("--min-readiness must be between 0 and 100")
            threshold = Severity.parse(args.fail_on)
            reports = build_reports(args.target)
            if args.format == "json":
                sys.stdout.write(render_json(scan_payload(reports)))
            else:
                sys.stdout.write(render_scan_text(reports, repair_plan=args.repair_plan))
            failed = (
                any(
                    finding.severity >= threshold
                    for report in reports
                    for finding in report.findings
                )
                or any(report.permission_risk > args.max_risk for report in reports)
                or any(report.execution_readiness < args.min_readiness for report in reports)
            )
            return EXIT_FINDINGS if failed else EXIT_PASS
        if args.command == "manifest":
            evaluation = None
            if args.eval_report is not None:
                evaluation = load_evaluation_report(args.eval_report)
            elif args.eval_prompts is not None:
                reports = build_reports(args.target)
                evaluation = evaluate(
                    [report.skill for report in reports],
                    load_prompts(args.eval_prompts),
                    tfidf_threshold=args.tfidf_threshold,
                )
            destination, manifest = write_manifest(args.target, args.output, evaluation)
            if args.format == "json":
                sys.stdout.write(render_json(manifest))
            else:
                sys.stdout.write(render_manifest_text(destination, manifest))
            return EXIT_PASS
        if args.command == "verify":
            result = verify_manifest(
                args.target, args.manifest, require_evaluation=args.require_evaluation
            )
            if args.format == "json":
                sys.stdout.write(render_json(result.to_dict()))
            else:
                sys.stdout.write(render_verify_text(result))
            return EXIT_PASS if result.ok else EXIT_FINDINGS
        if args.command == "lock":
            payload = build_lock_for_target(args.target)
            output_format = args.format or (
                "text" if (args.output is not None or args.check) else "json"
            )
            if args.check:
                destination = args.output or default_lock_path(args.target)
                if destination.is_symlink() or not destination.is_file():
                    raise ValueError(f"lockfile not found: {destination}")
                matches = destination.read_text(encoding="utf-8") == render_lock_json(
                    payload
                )
                if output_format == "json":
                    sys.stdout.write(
                        render_json({**payload, "matches_existing": matches})
                    )
                else:
                    sys.stdout.write(render_lock_text(payload))
                    state = "matches" if matches else "differs from"
                    sys.stdout.write(f"existing lockfile {state} the pack\n")
                return EXIT_PASS if (matches and payload["ok"]) else EXIT_FINDINGS
            if args.output is not None and payload["ok"]:
                write_lock_json(args.output, payload)
            if output_format == "json":
                sys.stdout.write(render_lock_json(payload))
            else:
                sys.stdout.write(render_lock_text(payload))
                if args.output is not None and not payload["ok"]:
                    sys.stdout.write("lockfile not written while the pack is blocked\n")
            return EXIT_PASS if payload["ok"] else EXIT_FINDINGS
        reports = build_reports(args.target)
        cases = load_prompts(args.prompts)
        payload = evaluate(
            [report.skill for report in reports],
            cases,
            keyword_threshold=args.keyword_threshold,
            tfidf_threshold=args.tfidf_threshold,
        )
        if args.format == "json":
            sys.stdout.write(render_json(payload))
        else:
            sys.stdout.write(render_eval_text(payload))
        accuracy = payload["methods"]["tfidf"]["accuracy"]  # type: ignore[index]
        return EXIT_FINDINGS if accuracy < args.min_accuracy else EXIT_PASS
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"skillgate: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
