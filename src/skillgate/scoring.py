from __future__ import annotations

import re

READ_TOOLS = {"read", "grep", "glob", "search", "list", "view", "fetch_docs"}
WRITE_TOOLS = {"write", "edit", "create", "update", "apply_patch"}
EXEC_TOOLS = {"bash", "shell", "terminal", "run", "execute", "python"}
NETWORK_TOOLS = {"webfetch", "websearch", "browser", "http", "curl", "fetch"}
ADMIN_TOOLS = {"deploy", "publish", "admin", "database_admin"}
WEIGHTS = {
    "read": 4,
    "write": 16,
    "execute": 30,
    "network": 20,
    "admin": 34,
    "unknown": 10,
    "wildcard": 75,
}


def classify_tool(tool: str) -> str:
    base = re.split(r"[\s(]", tool.strip(), maxsplit=1)[0].lower()
    if tool.strip() in {"*", "all"} or tool.strip().endswith("(*)"):
        return "wildcard"
    if base in READ_TOOLS:
        return "read"
    if base in WRITE_TOOLS:
        return "write"
    if base in EXEC_TOOLS:
        return "execute"
    if base in NETWORK_TOOLS:
        return "network"
    if base in ADMIN_TOOLS:
        return "admin"
    if "read" in base or "search" in base or "list" in base:
        return "read"
    if "write" in base or "edit" in base or "create" in base:
        return "write"
    return "unknown"


def permission_risk(tools: list[str]) -> tuple[int, str, dict[str, str]]:
    classes = {tool: classify_tool(tool) for tool in tools}
    if not tools:
        return 0, "none declared", classes
    # Diminishing returns per extra tool in the same class keeps the score
    # from saturating on long read only lists while still pricing breadth.
    counts: dict[str, int] = {}
    score = 0.0
    for tool_class in classes.values():
        seen = counts.get(tool_class, 0)
        score += WEIGHTS[tool_class] * (0.55**seen)
        counts[tool_class] = seen + 1
    if "execute" in counts and "network" in counts:
        score += 14
    if "execute" in counts and "write" in counts:
        score += 8
    risk = min(100, round(score))
    if risk < 15:
        grade = "low"
    elif risk < 40:
        grade = "moderate"
    elif risk < 70:
        grade = "high"
    else:
        grade = "severe"
    return risk, grade, classes


READINESS_PENALTIES = {"info": 3, "low": 8, "medium": 18, "high": 34, "critical": 50}


def execution_readiness(severities: list) -> int:
    """Score declared prerequisite readiness from 0 to 100.

    No unmet prerequisites scores 100. Each unmet item subtracts a fixed
    penalty by severity. The score prices how much of the declared
    execution surface the pack cannot satisfy on its own. It is separate
    from permission risk, which prices how wide the granted surface is.
    """
    penalty = sum(READINESS_PENALTIES[item.label] for item in severities)
    return max(0, 100 - penalty)
