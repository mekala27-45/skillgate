from __future__ import annotations

import json
from pathlib import Path

import pytest

from skillgate.cli import build_reports, main
from skillgate.repair import build_repair_plan
from skillgate.report import scan_payload

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "skills"
FIXTURE = ROOT / "tests" / "fixtures_prerequisite"


def write_skill(tmp_path: Path, name: str, extra: str = "", tools: str = "[Read]") -> None:
    folder = tmp_path / name
    folder.mkdir(parents=True)
    text = (
        f"---\nname: {name}\n"
        f"description: Use when testing repair plans for the {name} skill in a pack.\n"
        f"allowed-tools: {tools}\n{extra}---\nBody text for {name}.\n"
    )
    (folder / "SKILL.md").write_text(text, encoding="utf-8")


def test_fixture_plan_orders_by_severity_then_effort() -> None:
    plan = build_repair_plan(build_reports(FIXTURE))
    assert [(step["action"], step["name"]) for step in plan["steps"]] == [
        ("declare-tool", "deploy"),
        ("grant-permission", "network"),
        ("supply-input", "approved-summary"),
        ("supply-input", "source-file"),
    ]
    assert [step["step"] for step in plan["steps"]] == [1, 2, 3, 4]
    assert plan["step_count"] == 4
    assert plan["total_effort_points"] == 5
    assert plan["unmet_prerequisites"] == 4
    assert plan["blocked_skills"] == ["a-extract", "c-publish"]
    grant = plan["steps"][1]
    assert grant["effort"] == "medium"
    assert grant["target_skill"] == "c-publish"
    assert all(step["depends_on"] == [] for step in plan["steps"])


def test_plan_resolves_every_unmet_item_exactly_once() -> None:
    reports = build_reports(FIXTURE)
    plan = build_repair_plan(reports)
    resolved = [
        (entry["skill"], entry["kind"], entry["name"])
        for step in plan["steps"]
        for entry in step["resolves"]
    ]
    unmet = [
        (item["skill"], item["kind"], item["name"])
        for report in reports
        for item in report.unmet_prerequisites
    ]
    assert sorted(resolved) == sorted(unmet)
    assert len(resolved) == len(set(resolved))


def test_clean_pack_plan_is_empty_and_flag_shows_it(
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = build_repair_plan(build_reports(EXAMPLES))
    assert plan == {
        "steps": [],
        "step_count": 0,
        "total_effort_points": 0,
        "blocked_skills": [],
        "unmet_prerequisites": 0,
    }
    assert main(["scan", str(EXAMPLES)]) == 0
    assert "Repair plan" not in capsys.readouterr().out
    assert main(["scan", str(EXAMPLES), "--repair-plan"]) == 0
    assert "Repair plan: no repairs needed." in capsys.readouterr().out


def test_reorder_and_add_provider_actions(tmp_path: Path) -> None:
    write_skill(
        tmp_path,
        "a-consumer",
        "provides: [input:own-output]\nrequires-inputs: [own-output, later-data]\n",
    )
    write_skill(tmp_path, "b-provider", "provides: [input:later-data]\n")
    plan = build_repair_plan(build_reports(tmp_path))
    assert [(step["action"], step["name"]) for step in plan["steps"]] == [
        ("reorder-pack", "later-data"),
        ("add-provider-skill", "own-output"),
    ]
    reorder, add_provider = plan["steps"]
    assert reorder["target_skill"] == "b-provider"
    assert reorder["effort"] == "low"
    assert "Move b-provider before a-consumer" in reorder["summary"]
    assert add_provider["effort"] == "high"
    assert add_provider["effort_points"] == 3


def test_blocked_provider_plan_depends_on_root_fix(tmp_path: Path) -> None:
    write_skill(
        tmp_path,
        "a-provider",
        "provides: [input:clean-table]\nrequires-tools: [Deploy]\n",
    )
    write_skill(tmp_path, "b-consumer", "requires-inputs: [clean-table]\n")
    write_skill(tmp_path, "c-consumer", "requires-inputs: [clean-table]\n")
    plan = build_repair_plan(build_reports(tmp_path))
    assert [(step["action"], step["name"]) for step in plan["steps"]] == [
        ("declare-tool", "deploy"),
        ("unblock-provider", "a-provider"),
    ]
    root, unblock = plan["steps"]
    assert root["target_skill"] == "a-provider"
    assert unblock["depends_on"] == [root["step"]]
    assert unblock["consumers"] == ["b-consumer", "c-consumer"]
    assert len(unblock["resolves"]) == 2
    assert plan["unmet_prerequisites"] == 3


def test_shared_input_merges_but_tool_declaration_stays_per_skill(
    tmp_path: Path,
) -> None:
    write_skill(tmp_path, "a-one", "requires-inputs: [seed]\nrequires-tools: [Deploy]\n")
    write_skill(tmp_path, "b-two", "requires-inputs: [seed]\nrequires-tools: [Deploy]\n")
    plan = build_repair_plan(build_reports(tmp_path))
    supply = [step for step in plan["steps"] if step["action"] == "supply-input"]
    declare = [step for step in plan["steps"] if step["action"] == "declare-tool"]
    assert len(supply) == 1
    assert supply[0]["consumers"] == ["a-one", "b-two"]
    assert len(declare) == 2
    assert [step["target_skill"] for step in declare] == ["a-one", "b-two"]
    assert plan["step_count"] == 3
    assert plan["unmet_prerequisites"] == 4


def test_read_permission_grant_is_low_effort(tmp_path: Path) -> None:
    write_skill(tmp_path, "a-needs", "requires-permissions: [read]\n", tools="[Write]")
    plan = build_repair_plan(build_reports(tmp_path))
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["action"] == "grant-permission"
    assert plan["steps"][0]["effort"] == "low"


def test_plan_is_deterministic_and_in_json_and_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    reports = build_reports(FIXTURE)
    assert build_repair_plan(reports) == build_repair_plan(build_reports(FIXTURE))
    payload = scan_payload(reports)
    assert payload["repair_plan"]["step_count"] == 4
    assert main(["scan", str(FIXTURE), "--format", "json"]) == 1
    from_cli = json.loads(capsys.readouterr().out)
    assert from_cli["repair_plan"] == payload["repair_plan"]
    assert main(["scan", str(FIXTURE)]) == 1
    text = capsys.readouterr().out
    assert "Repair plan: 4 step(s), 5 effort point(s)" in text
    assert "1. [high] declare-tool tool:deploy" in text
