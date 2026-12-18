from __future__ import annotations

import json
from pathlib import Path

import pytest

from skillgate import Attestation, build_attestation, verify_attestation
from skillgate.provenance import (
    canonical_content_hash,
    hash_file_set,
    normalize_package_path,
    normalize_scan_verdict,
)

SKILL = (
    "---\nname: alpha\nversion: 1.2.0\n"
    "description: Use when testing provenance attestation records end to end.\n"
    "allowed-tools: [Read]\n---\nBody text.\n"
)


def package() -> dict[str, str]:
    return {"SKILL.md": SKILL, "notes/reference.md": "Reference notes.\n"}


def test_attestation_binds_identity_files_and_verdict() -> None:
    record = build_attestation(package(), {"status": "pass", "permission_risk": 10})
    assert record.skill_name == "alpha"
    assert record.version == "1.2.0"
    assert [entry.path for entry in record.files] == ["SKILL.md", "notes/reference.md"]
    assert record.content_sha256 == canonical_content_hash(package())
    assert record.scan_verdict == {"status": "pass", "permission_risk": 10}
    assert verify_attestation(record, package()).ok is True


def test_order_never_changes_hash_or_attestation() -> None:
    forward = package()
    backward = dict(reversed(list(package().items())))
    assert canonical_content_hash(forward) == canonical_content_hash(backward)
    assert hash_file_set(forward) == hash_file_set(backward)
    assert build_attestation(forward, "pass") == build_attestation(backward, "pass")


def test_changed_added_and_missing_files_are_named() -> None:
    record = build_attestation(package(), "pass")
    changed = package()
    changed["notes/reference.md"] = "Edited notes.\n"
    result = verify_attestation(record, changed)
    assert result.ok is False
    assert result.changed == ["notes/reference.md"]
    assert result.added == []
    assert result.missing == []

    added = {**package(), "extra.md": "Extra.\n"}
    assert verify_attestation(record, added).added == ["extra.md"]

    missing = {"SKILL.md": SKILL}
    assert verify_attestation(record, missing).missing == ["notes/reference.md"]


def test_rename_changes_content_hash() -> None:
    renamed = {"SKILL.md": SKILL, "notes/guide.md": "Reference notes.\n"}
    assert canonical_content_hash(renamed) != canonical_content_hash(package())


def test_version_absent_stays_none_and_name_can_be_supplied() -> None:
    files = {"data.txt": "payload\n"}
    record = build_attestation(files, "warn", skill_name="data-pack")
    assert record.version is None
    assert record.skill_name == "data-pack"
    assert verify_attestation(record, files).ok is True
    with pytest.raises(ValueError, match="skill name is required"):
        build_attestation(files, "warn")


def test_declared_identity_mismatch_is_rejected() -> None:
    with pytest.raises(ValueError, match="does not match declared"):
        build_attestation(package(), "pass", skill_name="beta")
    with pytest.raises(ValueError, match="does not match declared"):
        build_attestation(package(), "pass", version="9.9.9")


def test_identity_drift_fails_verification() -> None:
    record = build_attestation(package(), "pass")
    drifted = package()
    drifted["SKILL.md"] = SKILL.replace("version: 1.2.0", "version: 1.3.0")
    result = verify_attestation(record, drifted)
    assert result.ok is False
    assert result.identity_matches is False
    assert result.changed == ["SKILL.md"]


@pytest.mark.parametrize(
    "path",
    ["../escape.md", "notes/../../escape.md", "/absolute.md", "notes\\win.md",
     "./SKILL.md", "notes//reference.md", "", "C:/windows.md", "notes/"],
)
def test_traversal_and_unsafe_paths_are_rejected(path: str) -> None:
    with pytest.raises(ValueError, match="safe relative path|non empty"):
        normalize_package_path(path)
    with pytest.raises(ValueError):
        hash_file_set({path: "x"})


def test_duplicate_and_empty_file_sets_are_rejected() -> None:
    with pytest.raises(ValueError, match="empty"):
        hash_file_set({})
    with pytest.raises(ValueError, match="twice"):
        hash_file_set([("a.md", "one"), ("a.md", "two")])


def test_record_round_trip_and_tamper_detection() -> None:
    record = build_attestation(package(), "pass")
    restored = Attestation.from_dict(json.loads(json.dumps(record.to_dict())))
    assert restored == record
    assert verify_attestation(restored, package()).ok is True

    tampered = record.to_dict()
    tampered["scan_verdict"] = {"status": "fail"}
    result = verify_attestation(tampered, package())
    assert result.ok is False
    assert result.attestation_digest_matches is False

    traversal = record.to_dict()
    traversal["files"] = [
        {"path": "../escape.md", "sha256": "0" * 64, "size": 1}
    ]
    with pytest.raises(ValueError, match="safe relative path"):
        Attestation.from_dict(traversal)


def test_verdict_normalization_is_closed() -> None:
    assert normalize_scan_verdict(" PASS ") == {"status": "pass"}
    verdict = normalize_scan_verdict(
        {"status": "warn", "worst_severity": "MEDIUM",
         "finding_counts": {"medium": 2}}
    )
    assert verdict["worst_severity"] == "medium"
    assert verdict["finding_counts"]["medium"] == 2
    assert verdict["finding_counts"]["high"] == 0
    with pytest.raises(ValueError, match="unknown fields"):
        normalize_scan_verdict({"status": "pass", "note": "free text"})
    with pytest.raises(ValueError, match="status must be"):
        normalize_scan_verdict("looks fine")


def test_directory_source_and_symlink_refusal(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    (pack / "notes").mkdir(parents=True)
    (pack / "SKILL.md").write_text(SKILL, encoding="utf-8")
    (pack / "notes" / "reference.md").write_text("Reference notes.\n", encoding="utf-8")
    record = build_attestation(pack, "pass")
    assert record.skill_name == "alpha"
    assert verify_attestation(record, pack).ok is True
    assert record.content_sha256 == canonical_content_hash(package())

    (pack / "linked.md").symlink_to(pack / "SKILL.md")
    with pytest.raises(ValueError, match="symlinked"):
        build_attestation(pack, "pass")
