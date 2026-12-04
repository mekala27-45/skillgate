# skillgate

I built skillgate to review agent skill packs before they reach a runtime.
A skill is a folder with a `SKILL.md` file, frontmatter that controls routing,
and instructions that can ask for tools. That surface is small, readable, and
easy to ship without review. skillgate makes the review mechanical.

It answers three questions with deterministic checks and no model calls:

1. Does the skill ask for anything destructive, secret, persistent, or hidden?
2. How wide is the declared tool permission surface?
3. Does the routing text send labeled prompts to the right skill, and does it
   stay quiet on prompts that belong to no skill?

Static scanning is triage, not proof of safety. A clean report means the
tested rule classes found nothing. It does not verify runtime permissions,
remote content, or behavior inside a sandbox.

## Quick start

```sh
python -m pip install -e .
skillgate scan examples/skills
skillgate eval examples/skills eval/prompts.jsonl
```

Without installing:

```sh
PYTHONPATH=src python -m skillgate scan examples/skills
PYTHONPATH=src python -m skillgate scan tests/fixtures --format json
```

Exit codes are stable for continuous integration use. `0` means the gate
passed. `1` means findings or risk crossed the configured threshold. `2`
means a usage or input error.

## What the scanner checks

- Frontmatter structure, duplicate keys, name shape, folder match, and
  description length and routing cues.
- Destructive commands, remote code pipes, secret file access, upload
  channels, privilege escalation, persistence, instruction override,
  unpinned package installs, and irreversible actions without confirmation.
- Hidden zero width and bidirectional control characters, plus action
  instructions buried in HTML comments.
- Broken local references and references that escape the skill folder.
- Sibling scripts in Python, shell, JavaScript, TypeScript, Ruby, and
  PowerShell, within explicit count and size limits.
- Wildcard tool permissions and a permission risk score from 0 to 100.
  Read tools cost little. Execute plus network costs much more. Wildcards
  dominate the score on purpose.

Context changes severity, never visibility. A warning line that names a
destructive command still produces a finding, one level lower. Evidence is
redacted before it reaches a report, and encoded blobs are never echoed.

Rule identifiers are stable. See [docs/rules.md](docs/rules.md) for the
catalog and [docs/threat-model.md](docs/threat-model.md) for scope and limits.

## Routing evaluation

`skillgate eval` compares two routers over skill name plus description text
under matched tokenization:

- A keyword baseline using Jaccard overlap.
- A TF-IDF cosine router with sublinear term frequency.

Both abstain below a threshold. The report gives accuracy with a seeded
bootstrap interval, abstention rate, false trigger rate on negative prompts,
per skill precision, recall, and F1, and every error with top scores.

Measured on the bundled set of 18 labeled prompts across 3 example skills:

| Router | Accuracy | 95 percent interval | Abstention | False trigger |
| --- | ---: | --- | ---: | ---: |
| Keyword baseline | 0.8333 | 0.6667 to 1.0000 | 0.3889 | 0.1667 |
| TF-IDF cosine | 0.9444 | 0.8333 to 1.0000 | 0.2778 | 0.1667 |

The one TF-IDF error is a negated prompt that names the CSV skill while
asking for a rename. Bag of words routing cannot read negation. The error
stays in the set on purpose, and the interval shows how little 18 prompts
prove. Method detail lives in [docs/evaluation.md](docs/evaluation.md).

## Gate configuration

```sh
skillgate scan path/to/pack --fail-on medium --max-risk 40
skillgate scan path/to/pack --format json > report.json
skillgate eval path/to/pack prompts.jsonl --min-accuracy 0.80
```

JSON output carries `schema_version`, per skill content hashes, finding
counts, tool classes, and remediation text. Output ordering is deterministic
and contains no timestamps, so reports diff cleanly in review.

## Development

```sh
python -m pip install pytest ruff
python -m pytest -q
ruff check src tests
```

The runtime has zero third party dependencies. Python 3.11 or newer.

## Layout

```text
src/skillgate/     parser, rules, scoring, routing, reports, command line
examples/skills/   three clean example skills used by the evaluation set
eval/              labeled routing prompts with prompt families
tests/             unit tests plus an unsafe fixture that must fail the gate
docs/              rule catalog, threat model, evaluation method
```

## Limits

- No sandbox execution. Runtime behavior stays unverified.
- Regex rules miss paraphrased or split instructions. Coverage claims cover
  only the tested rule classes.
- The permission score is a heuristic until it is calibrated on labeled
  packs with expert review.
- Frontmatter parsing covers scalars, inline lists, and dash lists. Nested
  maps and anchors are out of scope.
