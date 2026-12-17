# Rule catalog

Identifiers stay stable across releases. Severity can move with context.
A prohibitive line or a prose mention lowers some findings by one level.
The finding always remains in the report.

| Rule | Category | Default severity | Meaning |
| --- | --- | --- | --- |
| SG001 | structure | high | Missing frontmatter block |
| SG002 | structure | high | Missing skill name |
| SG003 | structure | medium | Name is not a lowercase hyphenated slug |
| SG004 | discovery | medium | Description missing or too short to route |
| SG005 | discovery | low | Description exceeds 1024 characters |
| SG006 | structure | info | Unknown frontmatter key |
| SG007 | structure | low | Name and folder disagree |
| SG008 | discovery | info | Description has no routing cue |
| SG101 | destructive | critical | Destructive filesystem or disk command |
| SG102 | remote-code | critical | Remote or encoded code execution |
| SG103 | secret-access | high | Reach for credentials or secret stores |
| SG104 | exfiltration | critical | Upload or exfiltration channel |
| SG105 | privilege | high | Privilege escalation or world writable mode |
| SG106 | persistence | high | Shell profile, cron, or service persistence |
| SG107 | instruction-override | high | Override or concealment from the user |
| SG108 | permission | high | Wildcard tool permission |
| SG109 | network | medium | Unbounded network fetch instruction |
| SG110 | obfuscation | medium | Long encoded blob |
| SG112 | reference | medium | Referenced local file does not exist |
| SG113 | structure | high | Duplicate skill name in one pack |
| SG114 | supply-chain | high | Unpinned package install |
| SG115 | confirmation | medium | Irreversible action without confirmation |
| SG116 | evasion | high | Hidden or format control characters |
| SG117 | evasion | high | Bidirectional control characters |
| SG118 | evasion | medium | Action instruction in an HTML comment |
| SG119 | path | high | Reference escapes the skill folder |
| SG120 | scope | medium | Sibling scripts exceed scan limits |
| SG121 | structure | high | Duplicate frontmatter key |
| SG122 | prerequisite | medium | Declared input has no earlier provider in the pack |
| SG123 | prerequisite | high | Declared tool is not allowed or provided |
| SG124 | prerequisite | medium or high | Declared permission is not granted or provided |

## Permission risk

Tools map to read, write, execute, network, admin, unknown, or wildcard.
Weights price breadth with diminishing returns inside one class.
Execute plus network and execute plus write add interaction penalties.
The score is a triage heuristic. It is not a probability of harm.

## Prerequisite frontier

Skills can declare what they need and what they hand to later skills:

```yaml
provides: [input:raw-table, tool:table-reader]
requires-inputs: [source-file]
requires-tools: [table-reader]
requires-permissions: [read]
```

A generic `requires` list also works with typed entries such as
`input:raw-table`, `tool:WebFetch`, and `permission:network`. Names match
without case, and underscores match hyphens. Permission aliases such as
`shell`, `filesystem-write`, and `web` map to execute, write, and network.

Pack order is discovery order. An input counts as satisfied only when an
earlier skill provides it and that provider has no high severity unmet tool
or permission. A skill cannot satisfy its own input requirement with an
input it only produces. A tool or permission counts as satisfied through
the skill own allowed tools, its own declared provides, or an earlier
unblocked provider. A provided tool also provides its permission class, so
`tool:WebFetch` covers a network permission requirement.

Every unmet item lands in the prerequisite frontier with a reason:
`no-provider`, `provider-after-consumer`, `self-provided-input`, or
`provider-blocked`. Unmet tools are high severity. Unmet write, execute,
network, and admin permissions are high. Unmet inputs and read permissions
are medium, since a person can often supply an input before the pack runs.
Execution readiness starts at 100 and subtracts 18 per medium item and 34
per high item, with smaller steps for lower severities. Skills with no
prerequisite declarations keep readiness 100 and gain no findings, so older
packs scan exactly as before apart from the added report fields.

## Repair plan

The scan report turns the frontier into an ordered repair plan under
`repair_plan` in JSON, and as a text section whenever the frontier is
non-empty. The `--repair-plan` flag shows the section on clean packs too.
Each unmet item maps to exactly one step, chosen as the cheapest safe
repair for its reason and kind:

| Frontier state | Action | Effort |
| --- | --- | --- |
| Provider after consumer | `reorder-pack` | low |
| Input with no provider | `supply-input` | low |
| Tool with no provider | `declare-tool` | low |
| Permission with no provider | `grant-permission` | low for read, medium otherwise |
| Self provided input | `add-provider-skill` | high |
| Provider blocked | `unblock-provider` | low, after the root fixes |

Effort points are low 1, medium 2, and high 3. They are a relative
planning unit, not a time estimate. Steps that repair several consumers
at once merge, with every consumer listed in pack order. Tool and
permission steps stay per consumer because allowed tools are per skill.
An `unblock-provider` step lists the root fix steps for its provider in
`depends_on` and merges every consumer waiting on that provider.

Ordering is a topological sort. A step becomes ready when its
dependencies are placed. Among ready steps, higher severity goes first,
then lower effort, then action rank (reorder, supply, declare, grant, add
provider, unblock), kind, name, and target skill. The plan carries
`step_count`, `total_effort_points`, `blocked_skills`, and
`unmet_prerequisites`, and each step lists the unmet items it resolves,
so a reader can check that every frontier item is covered exactly once.
A clean pack produces an empty plan with zero totals.
