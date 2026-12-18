from __future__ import annotations

from skillgate.verdict_report import verdict_report


def pack(name, status, counts=None):
    verdict = {"status": status}
    if counts is not None:
        verdict["severity_counts"] = counts
    return {"skill_name": name, "scan_verdict": verdict}


def test_status_counts_and_pass_rate():
    report = verdict_report([pack("a", "pass"), pack("b", "pass"),
                             pack("c", "warn"), pack("d", "fail")])
    assert report.by_status == {"pass": 2, "warn": 1, "fail": 1}
    assert report.pass_rate == 0.5
    assert report.failing == ("d",)
    assert report.warning == ("c",)


def test_severity_totals_folded():
    report = verdict_report([
        pack("a", "warn", {"medium": 2, "low": 1}),
        pack("b", "fail", {"high": 1, "medium": 1}),
    ])
    assert report.severity_totals == {"high": 1, "low": 1, "medium": 3}


def test_malformed_verdict_named_not_guessed():
    report = verdict_report([pack("a", "pass"), {"skill_name": "b"},
                             {"skill_name": "c", "scan_verdict": {"status": "ok"}}])
    assert report.malformed == ("b", "c")
    assert report.pass_rate == 1.0


def test_string_verdict_accepted():
    report = verdict_report([{"skill_name": "a", "scan_verdict": "fail"}])
    assert report.failing == ("a",)


def test_empty_fleet():
    report = verdict_report([])
    assert report.total == 0
    assert report.pass_rate is None


def test_markdown_names_failing():
    assert "failing: d" in verdict_report([pack("d", "fail")]).to_markdown()
