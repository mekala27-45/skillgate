from __future__ import annotations

import pytest

from skillgate.lock_depth import lock_depth_report

LOCK = {"skills": [
    {"name": "base", "provides": [{"kind": "tool", "name": "read"}], "requires": []},
    {"name": "mid", "provides": [{"kind": "tool", "name": "plan"}],
     "requires": [{"kind": "tool", "name": "read"}]},
    {"name": "top", "provides": [],
     "requires": [{"kind": "tool", "name": "plan"}, {"kind": "tool", "name": "read"}]},
]}


def test_depth_and_fan_in():
    report = lock_depth_report(LOCK)
    assert report.depth_by_skill == {"base": 0, "mid": 1, "top": 2}
    assert report.max_depth == 2
    assert report.deepest == ("top",)
    assert report.fan_in["base"] == 2


def test_unresolved_named():
    lock = {"skills": [{"name": "a", "provides": [],
                        "requires": [{"kind": "tool", "name": "ghost"}]}]}
    report = lock_depth_report(lock)
    assert report.unresolved == ("a requires tool:ghost",)
    assert report.depth_by_skill["a"] == 0


def test_cycle_members_named():
    lock = {"skills": [
        {"name": "a", "provides": [{"kind": "t", "name": "a"}],
         "requires": [{"kind": "t", "name": "b"}]},
        {"name": "b", "provides": [{"kind": "t", "name": "b"}],
         "requires": [{"kind": "t", "name": "a"}]},
    ]}
    report = lock_depth_report(lock)
    assert set(report.cycle_members) == {"a", "b"}


def test_duplicate_skill_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        lock_depth_report({"skills": [{"name": "a"}, {"name": "a"}]})


def test_empty_lockfile():
    report = lock_depth_report({"skills": []})
    assert report.skills == 0
    assert report.max_depth == 0


def test_markdown_names_deepest():
    assert "deepest: top" in lock_depth_report(LOCK).to_markdown()
