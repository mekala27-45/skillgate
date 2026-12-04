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

## Permission risk

Tools map to read, write, execute, network, admin, unknown, or wildcard.
Weights price breadth with diminishing returns inside one class.
Execute plus network and execute plus write add interaction penalties.
The score is a triage heuristic. It is not a probability of harm.
