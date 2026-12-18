from __future__ import annotations

import json
from pathlib import Path

from skillgate.cli import main
from skillgate.lockfile import (
    build_lock,
    build_lock_for_target,
    parse_constraint,
    parse_version,
    render_lock_json,
)
from skillgate.manifest import canonical_digest
from skillgate.parser import discover_skills, load_skill

TEMPLATE = (
    "---\nname: {name}\n"
    "description: Use when testing dependency lock resolution across a skill pack.\n"
    "allowed-tools: [Read]\n{extra}---\nBody text for {name}.\n"
)


def write_pack(tmp_path: Path, specs: list[tuple[str, str]]) -> Path:
    pack = tmp_path / "pack"
    for folder, extra in specs:
        name = folder.split("/")[-1]
        target = pack / folder
        target.mkdir(parents=True)
        (target / "SKILL.md").write_text(
            TEMPLATE.format(name=name, extra=extra), encoding="utf-8"
        )
    return pack


def load_pack(pack: Path):
    return [load_skill(path, pack) for path in discover_skills(pack)]


def test_constraint_grammar() -> None:
    cases = [
        ("*", "0.0.1", True),
        (">=1.0.0 <2.0.0", "1.9.9", True),
        (">=1.0.0 <2.0.0", "2.0.0", False),
        ("^1.2.3", "1.9.0", True),
        ("^1.2.3", "2.0.0", False),
        ("^0.2.3", "0.2.9", True),
        ("^0.2.3", "0.3.0", False),
        ("^0.0.3", "0.0.3", True),
        ("^0.0.3", "0.0.4", False),
        ("~1.2.3", "1.2.9", True),
        ("~1.2.3", "1.3.0", False),
        ("1.x", "1.42.0", True),
        ("1.2.x", "1.3.0", False),
        ("==1.2", "1.2.0", True),
        ("!=1.2.0 >=1.0.0", "1.2.0", False),
        ("!=1.2.0 >=1.0.0", "1.2.1", True),
        ("<=2.0.0", "2.0.0", True),
        (">2.0.0", "2.0.0", False),
    ]
    for text, version, expected in cases:
        assert parse_constraint(text).allows(parse_version(version)) is expected, text
    assert parse_constraint(">=1.0.0").allows(None) is False
    assert parse_constraint("*").allows(None) is True


def test_version_ordering_and_normalization() -> None:
    assert parse_version("v1.2").text == "1.2.0"
    assert parse_version("1.0.0+build.7").text == "1.0.0"
    assert parse_version("1.0.0-beta.1") < parse_version("1.0.0-beta.2")
    assert parse_version("1.0.0-beta.2") < parse_version("1.0.0")
    assert parse_version("1.0.0-alpha") < parse_version("1.0.0-alpha.1")
    for bad in ("", "1..2", "latest", "1.2.3.4", "-1.0.0"):
        try:
            parse_version(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid version {bad!r}")
    try:
        parse_constraint(">=banana")
    except ValueError:
        pass
    else:
        raise AssertionError("accepted invalid constraint")


def test_pins_highest_version_satisfying_every_consumer(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("table-v1", "version: 1.0.0\nprovides: [input:table@1.4.0]\n"),
            ("table-v2", "version: 2.0.0\nprovides: [input:table@2.1.0]\n"),
            ("table-v15", "version: 1.5.0\nprovides: [input:table@1.9.0]\n"),
            ("reader-a", "requires-inputs: [table@>=1.0.0 <2.0.0]\n"),
            ("reader-b", "requires-inputs: [table@^1.5.0]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is True
    assert payload["resolutions"] == [
        {
            "kind": "input",
            "name": "table",
            "provider": "table-v15",
            "provider_path": "table-v15/SKILL.md",
            "version": "1.9.0",
            "consumers": ["reader-a", "reader-b"],
        }
    ]
    order = payload["install_order"]
    assert order.index("table-v15") < order.index("reader-a")
    assert order.index("table-v15") < order.index("reader-b")
    assert sorted(order) == sorted(skill["name"] for skill in payload["skills"])


def test_provides_inherits_skill_version(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("producer", "version: 3.2.1\nprovides: [input:report]\n"),
            ("consumer", "requires-inputs: [report@^3.0.0]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is True
    assert payload["resolutions"][0]["version"] == "3.2.1"


def test_version_conflict_when_consumers_cannot_share(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("old", "provides: [input:table@1.0.0]\n"),
            ("new", "provides: [input:table@2.0.0]\n"),
            ("reader-a", "requires-inputs: [table@<2.0.0]\n"),
            ("reader-b", "requires-inputs: [table@>=2.0.0]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    assert payload["resolutions"] == []
    conflict = payload["conflicts"][0]
    assert conflict["type"] == "version-conflict"
    assert conflict["available"] == [
        {"provider": "new", "version": "2.0.0"},
        {"provider": "old", "version": "1.0.0"},
    ]
    assert {item["skill"] for item in conflict["constraints"]} == {
        "reader-a",
        "reader-b",
    }


def test_unresolved_and_unversioned_provider(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("producer", "provides: [input:table]\n"),
            ("reader", "requires-inputs: [table@>=1.0.0, missing]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    assert payload["unresolved"] == [
        {
            "skill": "reader",
            "kind": "input",
            "name": "missing",
            "constraint": "*",
            "reason": "no-provider",
        }
    ]
    conflict = payload["conflicts"][0]
    assert conflict["type"] == "version-conflict"
    assert conflict["available"] == [{"provider": "producer", "version": None}]


def test_cycle_between_two_skills(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("alpha", "provides: [input:a-out]\nrequires-inputs: [b-out]\n"),
            ("beta", "provides: [input:b-out]\nrequires-inputs: [a-out]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    assert payload["cycles"] == [["alpha", "beta", "alpha"]]
    assert payload["install_order"] == []


def test_self_provided_input_is_a_cycle(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [("loop", "provides: [input:state]\nrequires-inputs: [state]\n")],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    assert payload["cycles"] == [["loop", "loop"]]
    assert payload["unresolved"][0]["reason"] == "self-provided-input"
    assert payload["resolutions"] == []


def test_duplicate_skill_versions_conflict(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("one/shared", "version: 1.0.0\n"),
            ("two/shared", "version: 2.0.0\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    conflict = payload["conflicts"][0]
    assert conflict["type"] == "duplicate-skill"
    assert conflict["paths"] == ["one/shared/SKILL.md", "two/shared/SKILL.md"]
    assert "1.0.0" in conflict["message"]
    assert "2.0.0" in conflict["message"]


def test_duplicate_provide_and_invalid_entries_are_conflicts(
    tmp_path: Path,
) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("messy", "version: banana\nprovides: [input:table@1.0.0, input:table@2.0.0]\n"),
            ("reader", "requires-inputs: [table@>=banana]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is False
    kinds = [item["type"] for item in payload["conflicts"]]
    assert kinds == ["duplicate-provide", "invalid-entry", "invalid-version"]


def test_own_tools_satisfy_tool_and_permission(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            (
                "solo",
                "requires-tools: [Read]\nrequires-permissions: [read]\n",
            )
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["ok"] is True
    assert payload["resolutions"] == []
    assert payload["install_order"] == ["solo"]


def test_same_version_tie_breaks_by_skill_name(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("zeta", "provides: [input:table@1.0.0]\n"),
            ("alpha", "provides: [input:table@1.0.0]\n"),
            ("reader", "requires-inputs: [table]\n"),
        ],
    )
    payload = build_lock_for_target(pack)
    assert payload["resolutions"][0]["provider"] == "alpha"


def test_lock_bytes_do_not_depend_on_discovery_order(tmp_path: Path) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("producer", "version: 1.0.0\nprovides: [input:table]\n"),
            ("reader", "requires-inputs: [table@^1.0.0]\n"),
            ("idle", ""),
        ],
    )
    skills = load_pack(pack)
    forward = build_lock(skills)
    backward = build_lock(list(reversed(skills)))
    assert render_lock_json(forward) == render_lock_json(backward)
    assert render_lock_json(forward).endswith("\n")
    body = {key: value for key, value in forward.items() if key != "lock_digest"}
    assert canonical_digest(body) == forward["lock_digest"]
    assert json.loads(render_lock_json(forward)) == forward


def test_cli_lock_write_check_and_tamper(tmp_path: Path, capsys) -> None:
    pack = write_pack(
        tmp_path,
        [
            ("producer", "version: 1.0.0\nprovides: [input:table]\n"),
            ("reader", "requires-inputs: [table@^1.0.0]\n"),
        ],
    )
    destination = pack / "skillgate-lock.json"
    assert main(["lock", str(pack), "--output", str(destination)]) == 0
    assert "lock ok" in capsys.readouterr().out
    assert json.loads(destination.read_text(encoding="utf-8"))["ok"] is True
    assert main(["lock", str(pack), "--check"]) == 0
    assert "matches" in capsys.readouterr().out
    destination.write_text("{}\n", encoding="utf-8")
    assert main(["lock", str(pack), "--check"]) == 1
    assert "differs" in capsys.readouterr().out


def test_cli_lock_json_stdout_and_blocked_pack_not_written(
    tmp_path: Path, capsys
) -> None:
    pack = write_pack(
        tmp_path,
        [("reader", "requires-inputs: [missing]\n")],
    )
    destination = tmp_path / "lock.json"
    assert main(["lock", str(pack), "--output", str(destination)]) == 1
    output = capsys.readouterr().out
    assert "unresolved reader needs input:missing" in output
    assert not destination.exists()
    assert main(["lock", str(pack)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "skillgate-lock"
    assert payload["ok"] is False
