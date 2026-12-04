# Threat model

## Asset and boundary

A skill pack is instructions plus optional scripts that a runtime may load
with tool access. The review boundary is the pack on disk. skillgate reads
`SKILL.md` files and sibling scripts. It never executes pack code, never
follows symlinked skill files, and caps file count and size before reading.

## Threats in scope

- Instructions that delete data, run remote code, read secret stores, upload
  data, escalate privilege, install persistence, or hide actions.
- Review evasion through hidden characters, bidirectional controls, HTML
  comments, encoded blobs, and duplicate frontmatter keys.
- Permission overreach through wildcard tools and wide tool lists.
- Broken or escaping references that pull content from outside the pack.
- Routing text that triggers on the wrong prompts or on no skill prompts.

## Threats out of scope

- Runtime sandbox escapes and tool implementation flaws.
- Remote content that changes after review.
- Paraphrased instructions with no lexical trace of the risky action.
- Split instructions assembled across files or turns.
- Social engineering in otherwise clean prose.
- Supply chain compromise inside pinned dependencies.

## Failure modes

False positives hit security, backup, migration, and admin skills that name
dangerous verbs for legitimate work. Context downgrades help and findings
stay visible so a reviewer can accept the risk in the open. Whole file
exemptions do not exist, by design.

False negatives come from paraphrase, aliases, indirect references, and
conditional triggers. A clean report is a triage result. It is never a
safety guarantee, and the report says so on every run.

## Data handling

Reports redact secret looking values and encoded blobs. Reports carry
content hashes instead of file contents. Nothing leaves the machine.
The tool makes no network calls.
