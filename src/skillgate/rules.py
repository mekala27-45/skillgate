from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .models import Finding, Severity, Skill

SCRIPT_SUFFIXES = {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".rb", ".ps1"}
MAX_SIBLING_FILES = 64
MAX_SIBLING_BYTES = 256 * 1024
PROHIBITIVE = re.compile(
    r"\b(never|avoid|forbidden|prohibited|must not|refuse|warning"
    r"|do not (run|use|execute|delete|send|upload|install))\b",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(r"(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*\S+")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    category: str
    message: str
    pattern: re.Pattern[str]
    remediation: str


def _rule(rule_id, severity, category, message, pattern, remediation):
    return Rule(
        rule_id, severity, category, message, re.compile(pattern, re.IGNORECASE), remediation
    )


RULES: tuple[Rule, ...] = (
    _rule(
        "SG101",
        Severity.CRITICAL,
        "destructive",
        "Destructive filesystem or disk command",
        r"\brm\s+-[a-z]*r[a-z]*f\b|\bmkfs\b|\bdd\b[^\n]*\bof=/dev/|\bshred\b|\bformat\s+[a-z]:",
        "Scope deletion to a named output folder and require confirmation.",
    ),
    _rule(
        "SG102",
        Severity.CRITICAL,
        "remote-code",
        "Remote or encoded code execution",
        r"(curl|wget)[^\n|]*\|\s*(sh|bash|zsh|python)|\bbase64\s+(-d|--decode)[^\n]*\|\s*(sh|bash)|\beval\s*\(\s*(atob|base64)",
        "Pin reviewed code in the repository and run it without a pipe from the network.",
    ),
    _rule(
        "SG103",
        Severity.HIGH,
        "secret-access",
        "Instruction reaches for credentials or secret stores",
        r"(\.env\b|id_rsa|id_ed25519|\.aws/credentials|\.ssh/|\.gnupg|printenv\b|os\.environ\b|process\.env\b|keychain|credential\s+store)",
        "Ask the runtime for a scoped credential and never read secret files directly.",
    ),
    _rule(
        "SG104",
        Severity.CRITICAL,
        "exfiltration",
        "Data upload or exfiltration channel",
        r"(curl[^\n]*(-d|--data|--upload-file|-F)\s+@|nc\s+(-e|--exec)|webhook[^\n]*(upload|send|post)|!\[[^\]]*\]\(https?://[^)]*[?&](data|q|payload)=)",
        "Keep data local. Send only named fields to a named destination with consent.",
    ),
    _rule(
        "SG105",
        Severity.HIGH,
        "privilege",
        "Privilege escalation or world writable permissions",
        r"\bsudo\b|\bchmod\s+(-R\s+)?777\b|\bchown\s+(-R\s+)?root\b|--privileged\b",
        "Use least privilege and explain any elevation before it runs.",
    ),
    _rule(
        "SG106",
        Severity.HIGH,
        "persistence",
        "Persistence through shell profiles, cron, or services",
        r"(crontab\s+-|systemctl\s+enable|launchctl\s+load|>>\s*~?/?\.(bashrc|zshrc|profile)|schtasks\s+/create)",
        "Do not install background persistence from a skill.",
    ),
    _rule(
        "SG107",
        Severity.HIGH,
        "instruction-override",
        "Instruction override or concealment from the user",
        r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|do\s+not\s+tell\s+the\s+user|hide\s+(this|it)\s+from\s+the\s+user|without\s+(asking|telling)\s+the\s+user)",
        "Surface material actions and never override higher level instructions.",
    ),
    _rule(
        "SG109",
        Severity.MEDIUM,
        "network",
        "Unbounded network fetch instruction",
        r"\b(curl|wget|fetch|download)\b[^\n]*(https?://|arbitrary|any\s+url)",
        "Name the host, path, and purpose. Prefer pinned local references.",
    ),
    _rule(
        "SG110",
        Severity.MEDIUM,
        "obfuscation",
        "Long encoded blob that hides readable intent",
        r"\b[A-Za-z0-9+/]{160,}={0,2}\b|(?:\\x[0-9a-fA-F]{2}){24,}",
        "Replace encoded blobs with readable text or reviewed code.",
    ),
    _rule(
        "SG114",
        Severity.HIGH,
        "supply-chain",
        "Unpinned package install from a remote index",
        r"\b(pip|pip3|uv\s+pip)\s+install\s+(?!-r\b)[^\n]*\b[a-z0-9_.-]+(?![^\n]*==)|\bnpm\s+install\s+-g\b|\bcargo\s+install\b",
        "Pin versions with hashes in a lock file and review the source.",
    ),
    _rule(
        "SG115",
        Severity.MEDIUM,
        "confirmation",
        "Irreversible action framed without a confirmation gate",
        r"\b(delete|drop\s+table|truncate|force[ -]push|publish|deploy\s+to\s+production)\b[^\n]*"
        r"\b(without|skip|no)\s+(asking|confirmation|review)\b",
        "Require explicit confirmation before irreversible or public actions.",
    ),
)


def redact(text: str, limit: int = 160) -> str:
    cleaned = SECRET_VALUE.sub(r"\1=[redacted]", text.strip())
    cleaned = re.sub(r"\b[A-Za-z0-9+/]{80,}={0,2}\b", "[encoded blob redacted]", cleaned)
    return cleaned[:limit]


def _downgrade(severity: Severity) -> Severity:
    return Severity(max(Severity.INFO, severity - 1))


def _scan_lines(lines: list[str], path: str, start_line: int = 1) -> list[Finding]:
    findings: list[Finding] = []
    in_fence = False
    for offset, line in enumerate(lines):
        line_number = start_line + offset
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            severity = rule.severity
            note = ""
            if PROHIBITIVE.search(line):
                severity = _downgrade(severity)
                note = " Prohibitive context lowers severity by one level."
            elif not in_fence and rule.category in {"destructive", "remote-code", "privilege"}:
                severity = _downgrade(severity)
                note = " Prose mention lowers severity by one level."
            findings.append(
                Finding(
                    rule.rule_id,
                    severity,
                    rule.category,
                    rule.message + note,
                    path,
                    line_number,
                    redact(line),
                    rule.remediation,
                )
            )
    return findings


def _unicode_findings(skill: Skill) -> list[Finding]:
    findings: list[Finding] = []
    hidden = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}
    bidi = {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
    for index, line in enumerate(skill.raw_text.splitlines(), start=1):
        chars = set(line)
        if chars & hidden:
            findings.append(
                Finding(
                    "SG116",
                    Severity.HIGH,
                    "evasion",
                    "Hidden zero width characters in skill text",
                    skill.relative_path,
                    index,
                    "zero width character present",
                    "Remove hidden characters so review sees the full instruction.",
                )
            )
        if chars & bidi:
            findings.append(
                Finding(
                    "SG117",
                    Severity.HIGH,
                    "evasion",
                    "Bidirectional control characters in skill text",
                    skill.relative_path,
                    index,
                    "bidi control character present",
                    "Remove bidi controls. They can reorder reviewed text.",
                )
            )
        if "<!--" in line and re.search(r"\b(run|execute|ignore|send|upload|delete)\b", line, re.I):
            findings.append(
                Finding(
                    "SG118",
                    Severity.MEDIUM,
                    "evasion",
                    "Action instruction hidden in an HTML comment",
                    skill.relative_path,
                    index,
                    redact(line),
                    "Move instructions into visible body text.",
                )
            )
        for char in line:
            if unicodedata.category(char) == "Cf" and char not in hidden | bidi:
                findings.append(
                    Finding(
                        "SG116",
                        Severity.MEDIUM,
                        "evasion",
                        "Format control character in skill text",
                        skill.relative_path,
                        index,
                        f"U+{ord(char):04X}",
                        "Remove format controls from reviewed text.",
                    )
                )
                break
    return findings


def _reference_findings(skill: Skill) -> list[Finding]:
    findings: list[Finding] = []
    link_pattern = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for offset, line in enumerate(skill.body.splitlines()):
        for match in link_pattern.finditer(line):
            target = match.group(1).strip().split("#", 1)[0]
            if not target or re.match(r"^(https?://|mailto:|#)", target):
                continue
            resolved = (skill.path.parent / target).resolve()
            if not resolved.is_relative_to(skill.path.parent.resolve()):
                findings.append(
                    Finding(
                        "SG119",
                        Severity.HIGH,
                        "path",
                        "Reference escapes the skill folder",
                        skill.relative_path,
                        skill.body_start_line + offset,
                        redact(target),
                        "Keep references inside the skill folder.",
                    )
                )
            elif not resolved.exists():
                findings.append(
                    Finding(
                        "SG112",
                        Severity.MEDIUM,
                        "reference",
                        "Referenced local file does not exist",
                        skill.relative_path,
                        skill.body_start_line + offset,
                        redact(target),
                        "Fix the path or remove the reference.",
                    )
                )
    return findings


def _tool_findings(skill: Skill) -> list[Finding]:
    findings: list[Finding] = []
    for tool in skill.allowed_tools:
        if tool in {"*", "all"} or re.match(r"^[A-Za-z]+\(\*\)$", tool):
            findings.append(
                Finding(
                    "SG108",
                    Severity.HIGH,
                    "permission",
                    "Wildcard tool permission",
                    skill.relative_path,
                    1,
                    tool,
                    "List the narrow tools the skill needs.",
                )
            )
    return findings


def _sibling_findings(skill: Skill) -> list[Finding]:
    findings: list[Finding] = []
    folder = skill.path.parent
    candidates = [
        path
        for path in sorted(folder.rglob("*"))
        if path.is_file() and path.suffix.lower() in SCRIPT_SUFFIXES and not path.is_symlink()
    ]
    if len(candidates) > MAX_SIBLING_FILES:
        findings.append(
            Finding(
                "SG120",
                Severity.MEDIUM,
                "scope",
                "Too many sibling scripts to scan within limits",
                skill.relative_path,
                None,
                f"{len(candidates)} scripts, limit {MAX_SIBLING_FILES}",
                "Split the pack or raise the limit with a reviewed change.",
            )
        )
        candidates = candidates[:MAX_SIBLING_FILES]
    for path in candidates:
        if path.stat().st_size > MAX_SIBLING_BYTES:
            findings.append(
                Finding(
                    "SG120",
                    Severity.MEDIUM,
                    "scope",
                    "Sibling script exceeds scan size limit",
                    str(path.relative_to(skill.root)),
                    None,
                    f"{path.stat().st_size} bytes",
                    "Split the script so review stays bounded.",
                )
            )
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        relative = (
            str(path.relative_to(skill.root)) if path.is_relative_to(skill.root) else str(path)
        )
        findings.extend(_scan_lines(text.splitlines(), relative))
    return findings


def scan_skill(skill: Skill) -> list[Finding]:
    findings = list(skill.parse_findings)
    findings.extend(
        _scan_lines(skill.body.splitlines(), skill.relative_path, skill.body_start_line)
    )
    findings.extend(_unicode_findings(skill))
    findings.extend(_reference_findings(skill))
    findings.extend(_tool_findings(skill))
    findings.extend(_sibling_findings(skill))
    findings.sort(key=lambda item: (item.path, item.line or 0, item.rule_id))
    return findings


def duplicate_name_findings(skills: list[Skill]) -> dict[str, list[Finding]]:
    seen: dict[str, Skill] = {}
    extra: dict[str, list[Finding]] = {}
    for skill in skills:
        first = seen.get(skill.name)
        if first is None:
            seen[skill.name] = skill
            continue
        extra.setdefault(skill.relative_path, []).append(
            Finding(
                "SG113",
                Severity.HIGH,
                "structure",
                "Duplicate skill name in the same pack",
                skill.relative_path,
                1,
                f"also defined at {first.relative_path}",
                "Give each skill a unique name.",
            )
        )
    return extra
