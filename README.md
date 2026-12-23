# skillgate

I built skillgate to review agent skill packs before they reach a runtime.
A skill is a folder with a `SKILL.md` file, frontmatter that controls routing,
and instructions that can ask for tools. That surface is small, readable, and
easy to ship without review. skillgate makes the review mechanical.

It answers seven questions with deterministic checks and no model calls:

1. Does the skill ask for anything destructive, secret, persistent, or hidden?
2. How wide is the declared tool permission surface?
3. Does the routing text send labeled prompts to the right skill, and does it
   stay quiet on prompts that belong to no skill?
4. Can the pack actually run in order, or does a skill need an input, tool,
   or permission that nothing earlier in the pack provides?
5. Is the package on disk byte for byte the package that was reviewed?
6. Does the attached evaluation summary still belong to this exact package?
7. Can every consumer in the pack share one pinned provider version per
   capability, with no dependency cycle?

Static scanning is triage, not proof of safety. A clean report means the
tested rule classes found nothing. It does not verify runtime permissions,
remote content, or behavior inside a sandbox.

## Quick start

```sh
python -m pip install -e .
skillgate scan examples/skills
skillgate eval examples/skills eval/prompts.jsonl
skillgate manifest examples/skills --eval-prompts eval/prompts.jsonl
skillgate verify examples/skills --require-evaluation
skillgate lock path/to/pack --output path/to/pack/skillgate-lock.json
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
- Declared prerequisites against declared provides, in pack order. The
  report names the unmet prerequisite frontier and an execution readiness
  score per skill.

Context changes severity, never visibility. A warning line that names a
destructive command still produces a finding, one level lower. Evidence is
redacted before it reaches a report, and encoded blobs are never echoed.

Rule identifiers are stable. See [docs/rules.md](docs/rules.md) for the
catalog and [docs/threat-model.md](docs/threat-model.md) for scope and limits.

## Prerequisite frontier

A skill can declare what it hands to later skills and what it needs first:

```yaml
provides: [input:raw-table, tool:table-reader]
requires-inputs: [source-file]
requires-tools: [table-reader]
requires-permissions: [read]
```

The check walks the pack in discovery order. An input is satisfied only by
an earlier unblocked provider, so a provider that sits after its consumer
still leaves the consumer unmet, and a skill cannot feed itself an input it
only produces. Tools and permissions are satisfied by the skill own allowed
tools, its own declared provides, or an earlier unblocked provider. When a
provider is blocked by a high severity unmet tool or permission, consumers
of its outputs report `provider-blocked` instead of looking ready.

Unmet tools and strong permissions are high severity findings. Unmet inputs
are medium, since a person can supply an input before the pack runs. Each
skill also gets an execution readiness score from 0 to 100. Skills with no
prerequisite declarations keep readiness 100 and gain no findings, so older
packs behave as before.

The bundled fixture pack shows the full picture:

```sh
PYTHONPATH=src python -m skillgate scan tests/fixtures_prerequisite
PYTHONPATH=src python -m skillgate scan tests/fixtures_prerequisite --min-readiness 50
```

Measured on that fixture: `a-extract` scores readiness 82 with one medium
frontier input, `b-summarize` scores 100 because the earlier skill provides
its input and tool, and `c-publish` scores 14 with a missing input plus
high severity tool and permission gaps. The scan exits 1 at the default
gate. JSON output carries the same frontier under `prerequisite_frontier`,
plus per skill `execution_readiness` and `unmet_prerequisites` fields.
Field detail and aliases live in [docs/rules.md](docs/rules.md).

## Repair plan

The frontier says what is blocked. The repair plan says what to do about
it, in order. Each unmet item maps to one deterministic repair, the
cheapest safe option that resolves it: `reorder-pack` when a provider sits
after its consumer, `supply-input` for an input nobody provides,
`declare-tool` for a missing tool, `grant-permission` for a missing
permission, `add-provider-skill` when a skill consumes an input it only
produces, and `unblock-provider` when the provider itself is blocked.

Items that share one repair merge into a single step, so supplying one
input for three consumers is one step. Declaring a tool and granting a
permission stay one step per consumer, because allowed tools are per
skill. An unblock step depends on the root fixes for its provider instead
of duplicating them, so the plan never asks for a recheck before its
cause. Ready steps order by severity, then effort, then action, kind,
name, and target, so the same pack always produces the same plan.

Effort is a relative planning unit, not a time estimate. Reordering,
supplying an input, and declaring a tool are low. Granting a strong
permission is medium because it needs a review of the wider surface.
Adding a provider skill is high. A read permission grant is low.

On the fixture pack the plan is four steps and five effort points:
declare the deploy tool for `c-publish`, grant its network permission,
then supply the approved summary and the source file. Text output shows
the plan whenever the frontier is non-empty. The `--repair-plan` flag
also shows it on a clean pack, where it reports that no repairs are
needed. JSON output always carries the plan under `repair_plan`, with
step order, action, severity, effort, consumers, providers, dependencies,
and the unmet items each step resolves.

## Dependency lockfile

The frontier checks one pack order. The lockfile resolves the whole pack
at once and pins the answer, the way a dependency lockfile pins one
version per package. A provides entry can carry a version and a requires
entry can carry a constraint:

```yaml
version: 1.4.0
provides: [input:raw-table@1.4.0]
requires-inputs: [source-file@>=2.0.0 <3.0.0]
```

A provides entry with no version inherits the skill version. A requires
entry with no constraint accepts any version, including an unversioned
provider. A versioned constraint never matches an unversioned provider,
so a consumer that needs a floor cannot silently bind to a skill that
declared no version at all. Constraints are space separated comparators
that must all hold. Exact versions, `>=`, `<=`, `>`, `<`, `==`, `!=`,
caret ranges, tilde ranges, and wildcards such as `1.x` are supported.
Commas stay out of the grammar because frontmatter inline lists already
split on commas. Prerelease versions order below the matching release,
and build metadata does not affect precedence.

One provider is pinned per capability for the whole pack: the highest
provided version that satisfies every consumer constraint on that
capability, with skill name and path breaking ties. When no single
provider satisfies every consumer, the lock reports a version conflict
with each consumer constraint and each available provider version,
instead of letting two consumers bind to different versions of the same
capability. A capability nobody provides is unresolved. A tool or
permission requirement the skill already meets with its own allowed
tools or declared provides needs no pin. Duplicate skill names,
duplicate provides at different versions, and malformed versions or
constraints are conflicts, reported in the payload rather than raised,
so one bad entry does not hide the rest of the pack.

Dependency cycles come from the pinned graph, consumer to provider.
Each strongly connected component reports one concrete cycle path, and
a skill that consumes an input only it provides reports a self cycle
plus a self-provided-input unresolved entry. When the graph is acyclic
the lock also carries an install order with providers before consumers,
lexicographic among the skills ready at each step.

```sh
skillgate lock path/to/pack
skillgate lock path/to/pack --output path/to/pack/skillgate-lock.json
skillgate lock path/to/pack --check
```

With no output flag the lock JSON prints to standard output. With an
output flag the file is written only when the pack resolves clean, so a
blocked pack never leaves a lockfile that looks trusted. The check flag
recomputes the lock and compares the existing file byte for byte,
defaulting to `skillgate-lock.json` inside the target. Exit code 0
means the pack resolved, and with check it also means the file matches.
Exit code 1 means conflicts, unresolved entries, cycles, or a stale
file. Exit code 2 means the target or lockfile could not be read.

The lock JSON is deterministic. It carries no timestamps, every list is
sorted, and keys render in sorted order, so the same pack produces the
same bytes whatever order skills were discovered in. Each skill entry
records name, path, version, content hash, provides, and requires.
Resolutions record the pinned provider, version, and consumers. The
`lock_digest` field is a canonical hash over the rest of the payload,
so editing a pin without recomputing the digest is visible in review
and fails the byte comparison under check.

On the prerequisite fixture pack the lock pins two capabilities,
`input:raw-table` and `tool:table-reader`, both from `a-extract`, and
reports four unresolved entries: the source file, the approved summary,
the deploy tool, and the network permission. The command exits 1 and
writes nothing. That split is the point of the slice. The frontier
explains order and readiness, the repair plan orders the fixes, and the
lock states exactly which provider version every consumer binds to once
the pack is whole.

## Package manifest

Signed skill packages ship with an evaluation report and a software bill of
materials so a consumer can check what was reviewed before trusting it.
skillgate covers the integrity half of that pattern locally. The manifest
command writes `skillgate-manifest.json` into the package:

```sh
skillgate manifest path/to/pack
skillgate verify path/to/pack
skillgate verify path/to/pack --format json
```

The manifest lists every regular file in the package with its raw byte
SHA-256, size, and executable bit, plus the declared metadata of each
`SKILL.md`: name, description, version, license, allowed tools, provides,
and prerequisite declarations. The package digest is a canonical hash over
that whole payload, with sorted keys and fixed separators, so it depends on
content only and never on JSON formatting or file creation order. The
manifest file itself is the only exclusion.

Verify recomputes the package and names every difference: modified files,
missing files, extra files, symlinked paths, and declared metadata drift.
It also checks that the manifest entries still hash to the stored package
digest, so editing an entry without recomputing the digest fails too.
Symlinks are reported and never followed, since a link can point outside
the reviewed package. Exit code 0 means the package matches, 1 means it
differs, and 2 means the manifest or target could not be read.

An evaluation summary can ride inside the same digest. Two routes attach
one, and they cannot combine in a single run:

```sh
skillgate manifest path/to/pack --eval-prompts prompts.jsonl
skillgate manifest path/to/pack --eval-report eval-report.json
skillgate verify path/to/pack --require-evaluation
```

The first route runs the routing evaluation on the pack and binds the
result. The second route reads a report file. A skillgate eval report
contributes its TF-IDF cases, accuracy as the pass rate, and per family
scores as the categories. A plain summary file with `cases`, `pass_rate`,
and `per_category` scores works too, for evaluation harnesses outside this
tool. Scores are validated, rounded to four decimals, and capped at 128
categories before anything is bound.

The summary joins the manifest payload, so the package digest covers the
reported cases, pass rate, and per category scores along with the files.
Raising a score in the manifest without recomputing the digest fails
verification the same way an edited file entry does. The attachment also
records `evaluated_package_sha256`, the digest of the package without the
attachment, which is the package the evaluation ran against. Verify checks
that record against both the manifest entries and the package on disk. A
summary carried over from another package, or left behind after a skill
file changed, reports as stale and fails, even when the manifest digest
was recomputed to match the swapped summary. The `--require-evaluation`
flag closes the other side: a manifest with no attachment fails instead of
passing without evidence. JSON verify output carries the summary plus
`evaluation_attached` and `evaluation_stale` flags.

Measured on the bundled pack, the attached summary reads 18 cases, pass
rate 0.9444, and five categories, with the negation family at 0.0 and the
other four families at 1.0. Only the summary is bound. Prompts and error
rows stay outside the manifest, so the attachment is a checked claim about
a run, not a copy of the run. Keep the full report with the release record
when the claim needs an audit trail.

A manifest proves the package matches the manifest. It does not prove who
wrote either one. Sign the package digest with a release key, or store the
manifest somewhere the package cannot rewrite, before treating a match as
publisher proof. Empty folders are not tracked, and file hashes cover raw
bytes, so a line ending change is a change on purpose.

## Provenance attestation

The manifest covers a whole pack. An attestation binds one skill to the
exact bytes that earned a scan verdict. `build_attestation` records the
skill name, the declared version when one is present, a SHA-256 hash and
size for every file, a canonical content hash over the sorted file set,
and a closed scan verdict with status plus optional severity and
permission fields. Name and version fall back to a top level `SKILL.md`
declaration, and an explicit value that disagrees with the declaration
is rejected.

```python
from pathlib import Path

from skillgate import build_attestation, verify_attestation

record = build_attestation(Path("path/to/skill"), {"status": "pass"})
result = verify_attestation(record, Path("path/to/skill"))
```

Verification names changed, added, and missing files, checks the record
digest and content hash, and flags declared name or version drift.
Absolute paths, parent traversal, and backslash separators are rejected,
and symlinks are refused rather than followed. The record is unsigned,
so it proves a package still matches the record, not who wrote either
one. Sign the attestation digest before treating a match as publisher
proof.

## Routing evaluation

`skillgate eval` compares two routers over skill name plus description text
under matched tokenization:

- A keyword baseline using Jaccard overlap.
- A TF-IDF cosine router with sublinear term frequency.

Both abstain below a threshold. The report gives accuracy with a seeded
bootstrap interval, abstention rate, false trigger rate on negative prompts,
per skill precision, recall, and F1, per family case counts and accuracy,
and every error with top scores. The per family scores are the categories
that the manifest attachment binds.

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
skillgate scan path/to/pack --min-readiness 80
skillgate scan path/to/pack --repair-plan
skillgate scan path/to/pack --format json > report.json
skillgate eval path/to/pack prompts.jsonl --min-accuracy 0.80
skillgate manifest path/to/pack --output release-manifest.json
skillgate manifest path/to/pack --eval-report eval-report.json
skillgate verify path/to/pack --manifest release-manifest.json
skillgate verify path/to/pack --require-evaluation --format json
skillgate lock path/to/pack --output path/to/pack/skillgate-lock.json
skillgate lock path/to/pack --check --format json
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
src/skillgate/     parser, rules, prerequisites, repair plan, lockfile, manifest, scoring, routing, reports, CLI
examples/skills/   three clean example skills used by the evaluation set
eval/              labeled routing prompts with prompt families
tests/             unit tests plus an unsafe fixture that must fail the gate
docs/              rule catalog, threat model, evaluation method
ARCHITECTURE.md    module map and the manifest canonicalization contract
```

## Limits

- No sandbox execution. Runtime behavior stays unverified.
- Regex rules miss paraphrased or split instructions. Coverage claims cover
  only the tested rule classes.
- The permission score is a heuristic until it is calibrated on labeled
  packs with expert review.
- Frontmatter parsing covers scalars, inline lists, and dash lists. Nested
  maps and anchors are out of scope.
- Prerequisite checks cover declared fields only. A skill that needs a tool
  without declaring it stays invisible to the frontier.
- The manifest is unsigned. It detects drift from a reviewed package, not
  publisher identity, until the digest is signed or stored separately.
- The lockfile resolves declared provides and requires only. It does not
  fetch packs, choose between pack versions from a registry, or prove a
  provider behaves as its declared version claims.
- The evaluation attachment binds a summary, not the full report. A stale
  or edited summary is detected, but a summary that was wrong when it was
  attached stays wrong until the evaluation runs again.

## Revocation registry

Attestation proves a pack is the content that was scanned. The
revocation registry covers content that later turns out to be bad. An
entry names a skill, optionally one version, optionally one content
hash, and a reason. A name only entry revokes every version. A content
hash entry revokes that exact pack under any version label. The
registry serializes to JSON with a digest over its entries, duplicate
entries are rejected, and malformed hashes fail closed.

Limits: the registry is only as fresh as the copy a runner checks.
Distribution and signing of registry updates are follow up work.

## Attestation comparison

Verification answers whether a pack still matches its attestation.
Comparison answers what changed between the approved attestation and
its replacement: added, removed, and changed files with size movement,
executable bit flips, version movement, and scan verdict movement.

Limits: comparison trusts the file lists in both attestations. Verify
each side against its pack before trusting the delta.

## Scan verdict report

One attestation binds one scan verdict. The verdict report folds a
fleet of attestations into status counts, severity totals, pass rate,
and the named packs failing, warning, or carrying a malformed verdict.
Malformed verdicts are counted apart instead of guessed into a pass.

Limits: the report reads verdicts as attested. A stale attestation
reports a stale verdict with full confidence.

## Lockfile dependency depth

A lockfile pins providers and install order. Dependency depth shows
how deep the chain runs, which skills are deepest, fan in per
provider, unresolved requirements, and cycle members. Depth is where
upgrade risk concentrates.

Limits: depth resolves requires against provides as written. A
provider that satisfies a requirement at runtime but never declares
it reads as unresolved.

## Version pins

A pin without a version pins whatever the provider declares next,
which is a lock in name only. The pin report names unversioned
skills, unversioned pins, and pins sourced from unversioned skills.

Limits: versions are read as written. The report does not judge
whether a pinned version is current.

## Attestation age

Content that has not changed still ages against new scanner rules,
so an old pass is weaker evidence than a fresh one. Attestation age
names packs past a freshness window and ranks rescan order. Age
never overrides a verdict.

Limits: age reads the issued timestamp as recorded. A reissued
attestation without a rescan resets the clock without new evidence.

## Severity mix

A pack can pass with warnings until warnings become the normal
state. Severity mix folds findings into counts per severity and
rule, critical packs, and blocking share, so triage starts where
severity concentrates.

Limits: findings are read as recorded. A rule that never fires and
a rule never enabled look the same here.

## Rule coverage

Severity mix shows findings that fired. Coverage shows rules that
never did, which is either a clean fleet or a dead rule. Silent and
unknown rules are named apart.

Limits: silent means no findings in the supplied set. A newly
enabled rule is silent for a good reason.

## Pack size

Pack size is review surface. Pack size report folds file
inventories into file counts, byte totals, largest files, and packs
past a review budget.

Limits: generated files count the same as handwritten ones until
someone labels them.

## Digest coverage

A pack with no digest cannot be bound to a verdict, and a digest
shared by two packs means one verdict covers both. Digest report
names missing digests and collisions.

Limits: digests compare as supplied. The report does not recompute
hashes.

## Scan freshness

Attestation age dates the verdict. Scan freshness dates the last
look, including blocked scans, and names packs never scanned in the
supplied set.

Limits: never scanned means absent from supplied records. A gappy
scan log reads as unscanned packs.
