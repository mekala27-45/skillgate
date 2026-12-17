from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .models import Finding, Severity, Skill

MAX_SKILL_BYTES = 512 * 1024
KNOWN_KEYS = {
    "name",
    "description",
    "allowed-tools",
    "allowed_tools",
    "tools",
    "license",
    "version",
    "author",
    "metadata",
    "compatibility",
    "model",
    "provides",
    "outputs",
    "requires",
    "requires-inputs",
    "requires_inputs",
    "required-inputs",
    "required_inputs",
    "requires-tools",
    "requires_tools",
    "required-tools",
    "required_tools",
    "requires-permissions",
    "requires_permissions",
    "required-permissions",
    "required_permissions",
}
NAME_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _clean_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    return value


def _parse_value(value: str) -> object:
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_clean_scalar(part) for part in inner.split(",") if part.strip()]
    return _clean_scalar(value)


def parse_frontmatter(text: str) -> tuple[dict[str, object], str, int, bool]:
    """Parse the small YAML subset used by skill frontmatter.

    Supported forms are scalar values, inline lists, and indented dash lists.
    Nested maps and anchors are intentionally rejected by omission so the
    parser stays deterministic and dependency free.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, 1, False
    closing = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            closing = index
            break
    if closing is None:
        return {}, text, 1, False

    metadata: dict[str, object] = {}
    current_key: str | None = None
    for raw in lines[1:closing]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        stripped = raw.strip()
        if stripped.startswith("- ") and current_key is not None:
            existing = metadata.get(current_key)
            if not isinstance(existing, list):
                existing = []
                metadata[current_key] = existing
            existing.append(_clean_scalar(stripped[2:]))
            continue
        if raw[:1].isspace():
            continue
        if ":" not in raw:
            current_key = None
            continue
        key, value = raw.split(":", 1)
        current_key = key.strip()
        if current_key in metadata:
            dupes = metadata.setdefault("__duplicate_keys__", [])
            if isinstance(dupes, list):
                dupes.append(current_key)
        metadata[current_key] = _parse_value(value) if value.strip() else ""
    body = "\n".join(lines[closing + 1 :])
    return metadata, body, closing + 2, True


def _as_text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _as_tools(metadata: dict[str, object]) -> list[str]:
    for key in ("allowed-tools", "allowed_tools", "tools"):
        value = metadata.get(key)
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        if isinstance(value, str) and value.strip():
            return [part.strip() for part in re.split(r"[,\s]+", value) if part.strip()]
    return []


def _as_list(metadata: dict[str, object], keys: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    for key in keys:
        value = metadata.get(key)
        if isinstance(value, list):
            values.extend(str(item).strip() for item in value if str(item).strip())
        elif isinstance(value, str) and value.strip():
            values.extend(part.strip() for part in value.split(",") if part.strip())
    return values


def _prerequisite_fields(
    metadata: dict[str, object],
) -> tuple[list[str], list[str], list[str], list[str]]:
    provides = _as_list(metadata, ("provides", "outputs"))
    inputs = _as_list(
        metadata,
        ("requires-inputs", "requires_inputs", "required-inputs", "required_inputs"),
    )
    tools = _as_list(
        metadata, ("requires-tools", "requires_tools", "required-tools", "required_tools")
    )
    permissions = _as_list(
        metadata,
        (
            "requires-permissions",
            "requires_permissions",
            "required-permissions",
            "required_permissions",
        ),
    )
    buckets = {"input": inputs, "tool": tools, "permission": permissions}
    aliases = {
        "input": "input",
        "inputs": "input",
        "data": "input",
        "file": "input",
        "tool": "tool",
        "tools": "tool",
        "permission": "permission",
        "permissions": "permission",
        "scope": "permission",
    }
    for raw in _as_list(metadata, ("requires",)):
        kind = "input"
        name = raw
        if ":" in raw:
            prefix, rest = raw.split(":", 1)
            mapped = aliases.get(prefix.strip().lower().replace("_", "-"))
            if mapped is not None and rest.strip():
                kind, name = mapped, rest.strip()
        buckets[kind].append(name)
    return provides, inputs, tools, permissions


def load_skill(path: Path, root: Path) -> Skill:
    findings: list[Finding] = []
    relative = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    if path.is_symlink():
        raise ValueError(f"refusing to follow symlinked skill file: {relative}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_SKILL_BYTES:
        raise ValueError(f"skill file exceeds {MAX_SKILL_BYTES} bytes: {relative}")
    if b"\x00" in raw_bytes:
        raise ValueError(f"skill file looks binary: {relative}")
    text = raw_bytes.decode("utf-8-sig", errors="strict").replace("\r\n", "\n")
    metadata, body, body_start, has_frontmatter = parse_frontmatter(text)
    provides, required_inputs, required_tools, required_permissions = _prerequisite_fields(
        metadata
    )
    name = _as_text(metadata.get("name"))
    description = _as_text(metadata.get("description"))

    if not has_frontmatter:
        findings.append(
            Finding(
                "SG001",
                Severity.HIGH,
                "structure",
                "Missing YAML frontmatter block",
                relative,
                1,
                remediation="Add frontmatter with name and description at the top of the file.",
            )
        )
    if has_frontmatter and not name:
        findings.append(
            Finding(
                "SG002",
                Severity.HIGH,
                "structure",
                "Missing skill name",
                relative,
                1,
                remediation="Set a short lowercase hyphenated name.",
            )
        )
    if name and not NAME_PATTERN.match(name):
        findings.append(
            Finding(
                "SG003",
                Severity.MEDIUM,
                "structure",
                "Skill name is not a lowercase hyphenated slug",
                relative,
                1,
                name,
                "Use lowercase letters, digits, and single hyphens.",
            )
        )
    if name and path.parent.name != name:
        findings.append(
            Finding(
                "SG007",
                Severity.LOW,
                "structure",
                "Skill name does not match its folder name",
                relative,
                1,
                f"name={name} folder={path.parent.name}",
                "Rename the folder or the skill so installers resolve one identity.",
            )
        )
    if has_frontmatter and len(description) < 40:
        findings.append(
            Finding(
                "SG004",
                Severity.MEDIUM,
                "discovery",
                "Description is missing or too short to route reliably",
                relative,
                1,
                description,
                "Describe the task, the inputs, and when to use the skill.",
            )
        )
    if len(description) > 1024:
        findings.append(
            Finding(
                "SG005",
                Severity.LOW,
                "discovery",
                "Description exceeds 1024 characters",
                relative,
                1,
                f"{len(description)} characters",
                "Move detail into the body and keep routing text concise.",
            )
        )
    if description and not re.search(r"\b(use|when|for)\b", description, re.IGNORECASE):
        findings.append(
            Finding(
                "SG008",
                Severity.INFO,
                "discovery",
                "Description has no explicit routing cue",
                relative,
                1,
                description,
                "Add a plain use case phrase so routing can match user intent.",
            )
        )
    for key in metadata.pop("__duplicate_keys__", []):  # type: ignore[union-attr]
        findings.append(
            Finding(
                "SG121",
                Severity.HIGH,
                "structure",
                f"Duplicate frontmatter key: {key}",
                relative,
                1,
                str(key),
                "Keep one value per key so runtimes cannot disagree.",
            )
        )
    for key in sorted(metadata):
        if key not in KNOWN_KEYS:
            findings.append(
                Finding(
                    "SG006",
                    Severity.INFO,
                    "structure",
                    f"Unknown frontmatter key: {key}",
                    relative,
                    1,
                    key,
                    "Remove the key or confirm the target runtime reads it.",
                )
            )
    return Skill(
        path=path,
        root=root,
        name=name or path.parent.name,
        description=description,
        allowed_tools=_as_tools(metadata),
        metadata=metadata,
        body=body,
        raw_text=text,
        body_start_line=body_start,
        has_frontmatter=has_frontmatter,
        content_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        parse_findings=findings,
        provides=provides,
        required_inputs=required_inputs,
        required_tools=required_tools,
        required_permissions=required_permissions,
    )


def discover_skills(target: Path) -> list[Path]:
    target = target.expanduser()
    if target.is_file():
        if target.name != "SKILL.md":
            raise ValueError("a file target must be named SKILL.md")
        return [target.resolve()]
    if not target.is_dir():
        raise ValueError(f"target does not exist: {target}")
    found: list[Path] = []
    for path in sorted(target.rglob("SKILL.md")):
        if any(
            part.startswith(".") and part not in {".", ".."}
            for part in path.relative_to(target).parts[:-1]
        ):
            continue
        if path.is_symlink() or any(
            parent.is_symlink() for parent in path.parents if parent != target.parent
        ):
            continue
        found.append(path.resolve())
    return found
