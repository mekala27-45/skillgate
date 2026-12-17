from __future__ import annotations

from dataclasses import dataclass, field

from .models import Severity, SkillReport

# Effort is a relative planning unit, not a time estimate. Reordering the
# pack, declaring a tool, or supplying an input is a small edit. Granting a
# strong permission needs a review of the wider surface it opens, and adding
# a provider skill is real new work.
EFFORT_POINTS = {"low": 1, "medium": 2, "high": 3}

# Tie break order between ready steps of equal severity and effort. Cheap
# structural fixes land before permission grants, and verification of an
# unblocked provider lands last because it depends on the root fixes.
ACTION_RANK = {
    "reorder-pack": 0,
    "supply-input": 1,
    "declare-tool": 2,
    "grant-permission": 3,
    "add-provider-skill": 4,
    "unblock-provider": 5,
}


@dataclass
class _Step:
    action: str
    kind: str
    name: str
    severity: Severity
    effort: str
    target_skill: str
    summary: str
    consumers: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    resolves: list[dict] = field(default_factory=list)
    depends_on_keys: list[tuple] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        return (self.action, self.kind, self.name, self.target_skill)

    def sort_key(self) -> tuple:
        return (
            -int(self.severity),
            EFFORT_POINTS[self.effort],
            ACTION_RANK[self.action],
            self.kind,
            self.name,
            self.target_skill,
        )


def _add_unique(values: list[str], value: str) -> None:
    if value and value not in values:
        values.append(value)


def _merge(step: _Step, item: dict) -> None:
    if Severity.parse(item["severity"]) > step.severity:
        step.severity = Severity.parse(item["severity"])
    _add_unique(step.consumers, item["skill"])
    for provider in item["providers"]:
        _add_unique(step.providers, provider)
    entry = {
        "skill": item["skill"],
        "kind": item["kind"],
        "name": item["name"],
        "reason": item["reason"],
    }
    if entry not in step.resolves:
        step.resolves.append(entry)


def _step_for(item: dict, pack_order: dict[str, int]) -> _Step:
    kind, name, reason, consumer = item["kind"], item["name"], item["reason"], item["skill"]
    severity = Severity.parse(item["severity"])
    if reason == "provider-after-consumer":
        providers = sorted(item["providers"], key=lambda p: pack_order.get(p, len(pack_order)))
        provider = providers[0] if providers else ""
        return _Step(
            action="reorder-pack",
            kind=kind,
            name=name,
            severity=severity,
            effort="low",
            target_skill=provider,
            summary=(
                f"Move {provider} before {consumer} in the pack so "
                f"{kind}:{name} is provided before it is consumed."
            ),
        )
    if reason == "provider-blocked":
        blocked = sorted(item["blocked_by"], key=lambda p: pack_order.get(p, len(pack_order)))
        provider = blocked[0] if blocked else ""
        return _Step(
            action="unblock-provider",
            kind="provider",
            name=provider,
            severity=severity,
            effort="low",
            target_skill=provider,
            summary=(
                f"Clear the blocking prerequisites on {provider}, then recheck "
                f"that its outputs reach their consumers."
            ),
        )
    if reason == "self-provided-input":
        return _Step(
            action="add-provider-skill",
            kind=kind,
            name=name,
            severity=severity,
            effort="high",
            target_skill="",
            summary=(
                f"Add an earlier skill that provides input:{name}. "
                f"{consumer} cannot consume an input it only produces."
            ),
        )
    if kind == "input":
        return _Step(
            action="supply-input",
            kind=kind,
            name=name,
            severity=severity,
            effort="low",
            target_skill="",
            summary=(
                f"Supply input:{name} before the pack runs, or add an earlier "
                f"skill that provides it."
            ),
        )
    if kind == "tool":
        return _Step(
            action="declare-tool",
            kind=kind,
            name=name,
            severity=severity,
            effort="low",
            target_skill=consumer,
            summary=(
                f"Declare tool:{name} in allowed-tools for {consumer}, "
                f"or provide it from an earlier skill."
            ),
        )
    return _Step(
        action="grant-permission",
        kind=kind,
        name=name,
        severity=severity,
        effort="low" if name == "read" else "medium",
        target_skill=consumer,
        summary=(
            f"Grant the narrow {name} permission to {consumer} through an "
            f"allowed tool and review the wider surface it opens."
        ),
    )


def _order(steps: list[_Step]) -> list[_Step]:
    """Topological order with a deterministic priority among ready steps.

    A step is ready once every step it depends on is placed. Among ready
    steps, higher severity goes first, then lower effort, then action rank,
    kind, name, and target. Dependencies only point from an unblock step to
    fixes on an earlier provider, so the graph is acyclic in practice; any
    step left in a cycle is appended in priority order rather than dropped.
    """
    by_key = {step.key: step for step in steps}
    placed: list[_Step] = []
    placed_keys: set[tuple] = set()
    remaining = list(steps)
    while remaining:
        ready = [
            step
            for step in remaining
            if all(dep in placed_keys or dep not in by_key for dep in step.depends_on_keys)
        ]
        if not ready:
            ready = remaining
        ready.sort(key=lambda step: step.sort_key())
        chosen = ready[0]
        placed.append(chosen)
        placed_keys.add(chosen.key)
        remaining.remove(chosen)
    return placed


def build_repair_plan(reports: list[SkillReport]) -> dict:
    """Turn the prerequisite frontier into an ordered remediation list.

    One deterministic repair is chosen per unmet item: the cheapest safe
    option that resolves it without widening permissions beyond the declared
    need. Items that share one repair merge into a single step, so supplying
    one input for three consumers is one step, while declaring a tool stays
    one step per consumer because allowed-tools is per skill. A consumer
    blocked only because its provider is blocked gets an unblock step that
    depends on the root fixes for that provider instead of duplicating them.
    """
    pack_order: dict[str, int] = {}
    for index, report in enumerate(reports):
        pack_order.setdefault(report.skill.name, index)

    steps_by_key: dict[tuple, _Step] = {}
    unmet_total = 0
    blocked_skills: list[str] = []
    for report in reports:
        for item in report.unmet_prerequisites:
            unmet_total += 1
            _add_unique(blocked_skills, item["skill"])
            candidate = _step_for(item, pack_order)
            # Pack wide repairs merge across consumers. Per skill repairs
            # already carry the consumer as target, so they stay separate.
            if candidate.action in {"supply-input", "add-provider-skill"}:
                key = (candidate.action, candidate.kind, candidate.name, "")
            elif candidate.action == "reorder-pack":
                key = (candidate.action, candidate.kind, candidate.name, candidate.target_skill)
            elif candidate.action == "unblock-provider":
                key = (candidate.action, candidate.kind, candidate.name, candidate.target_skill)
            else:
                key = candidate.key
            step = steps_by_key.get(key)
            if step is None:
                step = candidate
                steps_by_key[key] = step
            _merge(step, item)

    # Wire unblock steps to the root fixes that resolve the provider own
    # unmet items, so the plan never asks for a recheck before its cause.
    steps = list(steps_by_key.values())
    for step in steps:
        if step.action != "unblock-provider":
            continue
        for other in steps:
            if other is step:
                continue
            if any(entry["skill"] == step.target_skill for entry in other.resolves):
                if other.key not in step.depends_on_keys:
                    step.depends_on_keys.append(other.key)

    ordered = _order(steps)
    position = {step.key: index + 1 for index, step in enumerate(ordered)}
    plan_steps = []
    for index, step in enumerate(ordered):
        consumers = sorted(step.consumers, key=lambda c: pack_order.get(c, len(pack_order)))
        providers = sorted(step.providers, key=lambda p: pack_order.get(p, len(pack_order)))
        resolves = sorted(
            step.resolves,
            key=lambda e: (pack_order.get(e["skill"], len(pack_order)), e["kind"], e["name"]),
        )
        plan_steps.append(
            {
                "step": index + 1,
                "action": step.action,
                "kind": step.kind,
                "name": step.name,
                "severity": step.severity.label,
                "effort": step.effort,
                "effort_points": EFFORT_POINTS[step.effort],
                "target_skill": step.target_skill,
                "consumers": consumers,
                "providers": providers,
                "summary": step.summary,
                "depends_on": sorted(
                    position[dep] for dep in step.depends_on_keys if dep in position
                ),
                "resolves": resolves,
            }
        )
    return {
        "steps": plan_steps,
        "step_count": len(plan_steps),
        "total_effort_points": sum(item["effort_points"] for item in plan_steps),
        "blocked_skills": sorted(
            blocked_skills, key=lambda c: pack_order.get(c, len(pack_order))
        ),
        "unmet_prerequisites": unmet_total,
    }
