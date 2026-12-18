from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from skillgate.cli import build_reports, main
from skillgate.manifest import (
    MANIFEST_NAME,
    build_manifest,
    canonical_digest,
    load_evaluation_report,
    summarize_evaluation,
    verify_manifest,
    write_manifest,
)
from skillgate.trigger import evaluate, load_prompts

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "skills"
PROMPTS = ROOT / "eval" / "prompts.jsonl"

SKILL = (
    "---\nname: {name}\nversion: 1.0.0\nlicense: MIT\n"
    "description: Use when testing evaluation attachment integrity end to end.\n"
    "allowed-tools: [Read]\n---\nBody text for {name}.\n"
)

SUMMARY = {
    "kind": "routing",
    "method": "tfidf",
    "cases": 10,
    "pass_rate": 0.9,
    "per_category": {
        "direct": {"cases": 6, "pass_rate": 1.0},
        "hard": {"cases": 4, "pass_rate": 0.75},
    },
}


def write_pack(tmp_path: Path, body: str = "Reference notes.\n") -> Path:
    pack = tmp_path / "pack"
    folder = pack / "alpha"
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(SKILL.format(name="alpha"), encoding="utf-8")
    (folder / "notes.md").write_text(body, encoding="utf-8")
    return pack


def eval_payload() -> dict:
    reports = build_reports(EXAMPLES)
    return evaluate([report.skill for report in reports], load_prompts(PROMPTS))


def test_eval_payload_summarizes_to_cases_pass_rate_and_categories() -> None:
    payload = eval_payload()
    assert payload["methods"]["tfidf"]["per_family"]["negation"] == {
        "cases": 1,
        "correct": 0,
        "accuracy": 0.0,
    }
    summary = summarize_evaluation(payload)
    assert summary["kind"] == "routing"
    assert summary["method"] == "tfidf"
    assert summary["cases"] == 18
    assert summary["pass_rate"] == 0.9444
    assert summary["per_category"]["direct"] == {"cases": 6, "pass_rate": 1.0}
    assert summary["per_category"]["negative"] == {"cases": 5, "pass_rate": 1.0}
    assert summary["per_category"]["negation"] == {"cases": 1, "pass_rate": 0.0}
    assert sum(entry["cases"] for entry in summary["per_category"].values()) == 18


def test_older_eval_report_without_per_family_still_summarizes() -> None:
    payload = eval_payload()
    for metrics in payload["methods"].values():
        del metrics["per_family"]
    summary = summarize_evaluation(payload)
    assert summary["cases"] == 18
    assert summary["pass_rate"] == 0.9444
    assert summary["per_category"]["negation"] == {"cases": 1, "pass_rate": 0.0}
    assert summary["per_category"]["direct"] == {"cases": 6, "pass_rate": 1.0}


def test_plain_summary_accepts_bare_category_scores() -> None:
    summary = summarize_evaluation(
        {"cases": 4, "pass_rate": 0.5, "per_category_scores": {"smoke": 1, "deep": 0.25}}
    )
    assert summary["kind"] == "evaluation"
    assert summary["per_category"] == {
        "deep": {"pass_rate": 0.25},
        "smoke": {"pass_rate": 1.0},
    }


@pytest.mark.parametrize(
    "report",
    [
        {"cases": 0, "pass_rate": 0.5, "per_category": {"a": 0.5}},
        {"cases": True, "pass_rate": 0.5, "per_category": {"a": 0.5}},
        {"cases": 4, "pass_rate": 1.5, "per_category": {"a": 0.5}},
        {"cases": 4, "pass_rate": 0.5, "per_category": {}},
        {"cases": 4, "pass_rate": 0.5, "per_category": {"a": {"cases": 4}}},
        {"cases": 4, "pass_rate": 0.5, "per_category": {"a": -0.1}},
        {"methods": {"keyword": {"cases": 4, "accuracy": 0.5}}},
        {
            "methods": {
                "tfidf": {
                    "cases": 4,
                    "accuracy": 0.5,
                    "per_family": {"direct": {"cases": 3, "accuracy": 0.5}},
                }
            }
        },
        "not a report",
    ],
)
def test_malformed_evaluation_reports_are_rejected(report: object) -> None:
    with pytest.raises(ValueError, match="evaluation"):
        summarize_evaluation(report)


def test_attachment_joins_digest_domain_and_records_evaluated_package(
    tmp_path: Path,
) -> None:
    pack = write_pack(tmp_path)
    plain = build_manifest(pack)
    attached = build_manifest(pack, evaluation=SUMMARY)
    assert attached["package_sha256"] != plain["package_sha256"]
    assert attached["evaluation"]["evaluated_package_sha256"] == plain["package_sha256"]
    assert attached["evaluation"]["pass_rate"] == 0.9
    payload = {
        key: attached[key]
        for key in ("schema_version", "algorithm", "files", "skills", "evaluation")
    }
    assert canonical_digest(payload) == attached["package_sha256"]
    assert build_manifest(pack, evaluation=SUMMARY) == attached
    changed_score = {**SUMMARY, "pass_rate": 0.8}
    assert build_manifest(pack, evaluation=changed_score)["package_sha256"] != (
        attached["package_sha256"]
    )


def test_write_then_verify_round_trip_with_attachment(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    _destination, manifest = write_manifest(pack, evaluation=SUMMARY)
    result = verify_manifest(pack, require_evaluation=True)
    assert result.ok is True
    assert result.evaluation_attached is True
    assert result.evaluation_stale is False
    assert result.package_sha256 == manifest["package_sha256"]
    payload = result.to_dict()
    assert payload["evaluation"]["cases"] == 10
    assert payload["evaluation"]["per_category"]["hard"]["pass_rate"] == 0.75


def test_summary_tamper_breaks_stored_digest(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    destination, _manifest = write_manifest(pack, evaluation=SUMMARY)
    data = json.loads(destination.read_text(encoding="utf-8"))
    data["evaluation"]["pass_rate"] = 1.0
    data["evaluation"]["per_category"]["hard"]["pass_rate"] = 1.0
    destination.write_text(json.dumps(data), encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.manifest_digest_matches is False
    assert result.evaluation_stale is False
    assert result.modified == []


def test_summary_from_another_package_is_stale_even_with_fresh_digest(
    tmp_path: Path,
) -> None:
    pack = write_pack(tmp_path)
    other = write_pack(tmp_path / "other-root", body="Different notes.\n")
    foreign = build_manifest(other, evaluation=SUMMARY)["evaluation"]
    destination, _manifest = write_manifest(pack, evaluation=SUMMARY)
    data = json.loads(destination.read_text(encoding="utf-8"))
    data["evaluation"] = foreign
    payload = {
        key: data[key]
        for key in ("schema_version", "algorithm", "files", "skills", "evaluation")
    }
    data["package_sha256"] = canonical_digest(payload)
    destination.write_text(json.dumps(data), encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.manifest_digest_matches is True
    assert result.evaluation_stale is True
    assert result.modified == []


def test_package_change_after_evaluation_is_stale(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack, evaluation=SUMMARY)
    (pack / "alpha" / "notes.md").write_text("Reference notes, edited.\n", encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.evaluation_stale is True
    assert result.modified == ["alpha/notes.md"]


def test_require_evaluation_fails_without_attachment(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    assert verify_manifest(pack).ok is True
    result = verify_manifest(pack, require_evaluation=True)
    assert result.ok is False
    assert result.evaluation_attached is False
    assert result.evaluation_required is True


@pytest.mark.parametrize(
    "edit",
    [
        lambda data: data["evaluation"].update(pass_rate=1.5),
        lambda data: data["evaluation"].update(evaluated_package_sha256="not-a-digest"),
        lambda data: data["evaluation"].update(extra_field=1),
        lambda data: data.update(extra_field=1),
        lambda data: data["evaluation"]["per_category"].update(direct={"pass_rate": 2}),
    ],
)
def test_malformed_stored_attachment_is_rejected(tmp_path: Path, edit) -> None:
    pack = write_pack(tmp_path)
    destination, _manifest = write_manifest(pack, evaluation=SUMMARY)
    data = json.loads(destination.read_text(encoding="utf-8"))
    edit(data)
    destination.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        verify_manifest(pack)


def test_load_evaluation_report_reads_eval_json(tmp_path: Path) -> None:
    report = tmp_path / "eval.json"
    report.write_text(json.dumps(eval_payload()), encoding="utf-8")
    summary = load_evaluation_report(report)
    assert summary["cases"] == 18
    assert summary["pass_rate"] == 0.9444
    report.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_evaluation_report(report)


def test_cli_eval_prompts_attaches_and_verify_requires_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack = tmp_path / "skills"
    shutil.copytree(EXAMPLES, pack)
    assert main(["manifest", str(pack), "--eval-prompts", str(PROMPTS)]) == 0
    out = capsys.readouterr().out
    assert "Evaluation: kind=routing cases=18 pass_rate=0.9444 categories=5" in out
    manifest = json.loads((pack / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["evaluation"]["per_category"]["negation"]["pass_rate"] == 0.0

    assert main(["verify", str(pack), "--require-evaluation"]) == 0
    assert "Evaluation: kind=routing" in capsys.readouterr().out
    assert main(["verify", str(pack), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["evaluation_attached"] is True
    assert payload["evaluation_stale"] is False

    skill = pack / "csv-profiler" / "SKILL.md"
    skill.write_text(skill.read_text(encoding="utf-8") + "\nExtra line.\n", encoding="utf-8")
    assert main(["verify", str(pack), "--require-evaluation"]) == 1
    assert "evaluation summary is stale" in capsys.readouterr().out


def test_cli_eval_report_and_tamper_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack = write_pack(tmp_path)
    report = tmp_path / "summary.json"
    report.write_text(json.dumps(SUMMARY), encoding="utf-8")
    assert main(["manifest", str(pack), "--eval-report", str(report)]) == 0
    capsys.readouterr()
    assert main(["verify", str(pack), "--require-evaluation"]) == 0
    capsys.readouterr()

    destination = pack / MANIFEST_NAME
    data = json.loads(destination.read_text(encoding="utf-8"))
    data["evaluation"]["cases"] = 999
    destination.write_text(json.dumps(data), encoding="utf-8")
    assert main(["verify", str(pack)]) == 1
    assert "do not match the stored package digest" in capsys.readouterr().out

    plain = write_pack(tmp_path / "plain-root")
    assert main(["manifest", str(plain)]) == 0
    capsys.readouterr()
    assert main(["verify", str(plain), "--require-evaluation"]) == 1
    assert "none is attached" in capsys.readouterr().out
    assert main(["manifest", str(plain), "--eval-report", str(tmp_path / "missing.json")]) == 2
    assert "skillgate:" in capsys.readouterr().err


def test_cli_eval_sources_are_mutually_exclusive(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "manifest",
                str(pack),
                "--eval-report",
                "report.json",
                "--eval-prompts",
                "prompts.jsonl",
            ]
        )
    assert excinfo.value.code == 2
