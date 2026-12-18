from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from skillgate.cli import main
from skillgate.manifest import (
    MANIFEST_NAME,
    build_manifest,
    canonical_digest,
    verify_manifest,
    write_manifest,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "skills"

SKILL = (
    "---\nname: {name}\nversion: 1.2.0\nlicense: MIT\n"
    "description: Use when testing package manifest integrity checks end to end.\n"
    "allowed-tools: [Read, Grep]\n---\nBody text for {name}.\n"
)


def write_pack(tmp_path: Path) -> Path:
    pack = tmp_path / "pack"
    for name in ("alpha", "beta"):
        folder = pack / name
        folder.mkdir(parents=True)
        (folder / "SKILL.md").write_text(SKILL.format(name=name), encoding="utf-8")
    (pack / "alpha" / "notes.md").write_text("Reference notes.\n", encoding="utf-8")
    script = pack / "beta" / "run.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    script.chmod(0o755)
    return pack


def test_manifest_is_deterministic_and_self_consistent(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    first = build_manifest(pack)
    second = build_manifest(pack)
    assert first == second
    payload = {key: first[key] for key in ("schema_version", "algorithm", "files", "skills")}
    assert canonical_digest(payload) == first["package_sha256"]
    assert [entry["path"] for entry in first["files"]] == sorted(
        entry["path"] for entry in first["files"]
    )
    assert [skill["name"] for skill in first["skills"]] == ["alpha", "beta"]
    assert first["skills"][0]["allowed-tools"] == ["Read", "Grep"]
    script = next(entry for entry in first["files"] if entry["path"].endswith("run.sh"))
    assert script["executable"] is True


def test_creation_order_does_not_change_digest(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    rebuilt = tmp_path / "rebuilt"
    for source in sorted(pack.rglob("*"), reverse=True):
        if source.is_file():
            destination = rebuilt / source.relative_to(pack)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
            destination.chmod(stat.S_IMODE(source.stat().st_mode))
    assert build_manifest(rebuilt)["package_sha256"] == build_manifest(pack)["package_sha256"]


def test_write_then_verify_round_trip(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    destination, manifest = write_manifest(pack)
    assert destination == pack / MANIFEST_NAME
    assert json.loads(destination.read_text(encoding="utf-8")) == manifest
    result = verify_manifest(pack)
    assert result.ok is True
    assert result.package_sha256 == manifest["package_sha256"]


def test_tampered_file_is_modified(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    (pack / "alpha" / "notes.md").write_text("Reference notes, edited.\n", encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.modified == ["alpha/notes.md"]
    assert result.missing == [] and result.extra == []


def test_missing_and_extra_files_are_named(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    (pack / "alpha" / "notes.md").unlink()
    (pack / "beta" / "extra.py").write_text("print('new')\n", encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.missing == ["alpha/notes.md"]
    assert result.extra == ["beta/extra.py"]


def test_metadata_tamper_breaks_metadata_match(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    skill = pack / "alpha" / "SKILL.md"
    skill.write_text(
        skill.read_text(encoding="utf-8").replace("[Read, Grep]", "[Read, Grep, Bash]"),
        encoding="utf-8",
    )
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.metadata_matches is False
    assert result.modified == ["alpha/SKILL.md"]


def test_executable_bit_change_is_modified(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    (pack / "beta" / "run.sh").chmod(0o644)
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.modified == ["beta/run.sh"]


def test_edited_manifest_entry_breaks_stored_digest(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    destination, _manifest = write_manifest(pack)
    data = json.loads(destination.read_text(encoding="utf-8"))
    data["files"][0]["size"] += 1
    destination.write_text(json.dumps(data), encoding="utf-8")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.manifest_digest_matches is False


def test_symlink_is_reported_and_never_followed(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    write_manifest(pack)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    try:
        os.symlink(outside, pack / "alpha" / "linked.txt")
    except OSError:
        pytest.skip("symlinks unavailable")
    result = verify_manifest(pack)
    assert result.ok is False
    assert result.symlinks == ["alpha/linked.txt"]
    with pytest.raises(ValueError, match="symlinked"):
        build_manifest(pack)


def test_manifest_path_traversal_is_rejected(tmp_path: Path) -> None:
    pack = write_pack(tmp_path)
    destination, _manifest = write_manifest(pack)
    data = json.loads(destination.read_text(encoding="utf-8"))
    data["files"][0]["path"] = "../escape.md"
    destination.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="safe relative path"):
        verify_manifest(pack)


def test_package_without_skill_is_rejected(tmp_path: Path) -> None:
    folder = tmp_path / "empty-pack"
    folder.mkdir()
    (folder / "readme.txt").write_text("no skill here\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no SKILL.md"):
        build_manifest(folder)


def test_cli_manifest_and_verify_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack = write_pack(tmp_path)
    assert main(["manifest", str(pack)]) == 0
    assert "Package sha256:" in capsys.readouterr().out
    assert main(["verify", str(pack), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True

    (pack / "beta" / "run.sh").write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
    (pack / "beta" / "run.sh").chmod(0o755)
    assert main(["verify", str(pack)]) == 1
    assert "modified: beta/run.sh" in capsys.readouterr().out

    assert main(["verify", str(tmp_path / "missing-pack")]) == 2
    assert "skillgate:" in capsys.readouterr().err


def test_examples_pack_manifests_cleanly(tmp_path: Path) -> None:
    output = tmp_path / "examples-manifest.json"
    destination, manifest = write_manifest(EXAMPLES, output)
    assert destination == output
    assert len(manifest["skills"]) == 3
    assert verify_manifest(EXAMPLES, output).ok is True
