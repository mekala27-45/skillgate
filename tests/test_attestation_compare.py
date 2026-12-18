from __future__ import annotations

import pytest

from skillgate.attestation_compare import compare_attestations


def attestation(version="1.0.0", files=None, verdict="pass"):
    return {
        "skill_name": "deploy-helper", "version": version,
        "scan_verdict": verdict,
        "files": files if files is not None else [
            {"path": "SKILL.md", "sha256": "a" * 64, "size": 100},
            {"path": "run.py", "sha256": "b" * 64, "size": 200},
        ],
    }


def test_identical_attestations():
    result = compare_attestations(attestation(), attestation())
    assert result.identical_content
    assert result.unchanged == 2
    assert not result.verdict_changed


def test_added_removed_changed_named():
    after = attestation("1.1.0", files=[
        {"path": "SKILL.md", "sha256": "a" * 64, "size": 100},
        {"path": "run.py", "sha256": "c" * 64, "size": 260},
        {"path": "extra.md", "sha256": "d" * 64, "size": 10},
    ])
    result = compare_attestations(attestation(), after)
    assert result.added == ("extra.md",)
    assert result.removed == ()
    assert result.changed[0].path == "run.py"
    assert result.changed[0].size_delta == 60
    assert result.after_version == "1.1.0"


def test_executable_flip_counts_as_change():
    after = attestation(files=[
        {"path": "SKILL.md", "sha256": "a" * 64, "size": 100, "executable": True},
        {"path": "run.py", "sha256": "b" * 64, "size": 200},
    ])
    result = compare_attestations(attestation(), after)
    assert result.changed[0].executable_changed


def test_verdict_change_reported():
    result = compare_attestations(attestation(), attestation(verdict="fail"))
    assert result.verdict_changed
    assert result.identical_content


def test_different_skill_rejected():
    other = attestation()
    other["skill_name"] = "other"
    with pytest.raises(ValueError, match="same skill"):
        compare_attestations(attestation(), other)


def test_duplicate_paths_rejected():
    bad = attestation(files=[
        {"path": "x", "sha256": "a" * 64, "size": 1},
        {"path": "x", "sha256": "b" * 64, "size": 1},
    ])
    with pytest.raises(ValueError, match="duplicate"):
        compare_attestations(bad, attestation())


def test_markdown_names_versions():
    text = compare_attestations(attestation(), attestation("2.0.0")).to_markdown()
    assert "1.0.0 to 2.0.0" in text
