# Architecture

skillgate is a dependency free Python package. Every check is deterministic,
offline, and read only, apart from the manifest command writing its one JSON
file. The same input always produces the same report, so reports and
manifests diff cleanly in review.

## Module map

| Module | Responsibility |
| --- | --- |
| `parser` | Frontmatter subset parsing, skill loading, pack discovery. Refuses symlinked skill files and caps skill size. |
| `rules` | Static safety findings over instructions and sibling scripts, with stable rule identifiers and redacted evidence. |
| `scoring` | Tool classification, permission risk, execution readiness. |
| `prerequisites` | Declared provides and requires walked in pack order, producing the unmet frontier. |
| `repair` | The frontier turned into an ordered, merged repair plan. |
| `trigger` | Keyword and TF-IDF routing evaluation over labeled prompts. |
| `manifest` | Package integrity manifest build and verification. |
| `report` | Deterministic text and JSON rendering. No timestamps anywhere. |
| `cli` | `scan`, `eval`, `manifest`, and `verify` subcommands with stable exit codes: 0 pass, 1 findings or mismatch, 2 usage or input error. |

Data flows one way. The parser produces `Skill` records, analysis modules
read them and return findings or payloads, and the report layer renders.
The manifest module reads the package from disk directly because it covers
every file, not only `SKILL.md` files and sibling scripts.

## Manifest canonicalization

The manifest is the local half of the signed package pattern: an inventory
of what was reviewed, in the spirit of a software bill of materials, with a
single digest standing for the whole package.

- Files are collected recursively, sorted by POSIX relative path, and the
  manifest file itself is the only exclusion. Hidden files count. Empty
  folders do not, since they carry no content to review.
- Each entry records the raw byte SHA-256, the size, and the owner
  executable bit. Hashing streams in chunks and enforces file count, file
  size, and total size caps before anything is trusted.
- Symlinks are never followed. Building a manifest over a symlinked path
  fails, and verification reports the link as a mismatch, because linked
  bytes live outside the reviewed package.
- Each `SKILL.md` also contributes its declared metadata: name, description,
  version, license, allowed tools, provides, and prerequisite declarations.
  A reviewer can see which identities and permission surfaces a digest
  stands for without unpacking the package.
- The package digest is SHA-256 over the canonical JSON encoding of the
  payload: sorted keys at every level, fixed separators, UTF-8. Formatting
  and file creation order cannot change it. Any content, rename, metadata,
  or executable bit change does.
- An evaluation summary can join the payload as an `evaluation` block:
  kind, method, cases, pass rate, and per category scores, normalized and
  shape checked before binding. The block also records
  `evaluated_package_sha256`, the digest of the payload without the block.
  That second digest is what ties the summary to one exact package. The
  full report stays outside the manifest; only the summary is bound.

Verification recomputes the package and diffs it against the manifest,
naming modified, missing, and extra files, symlinks, and metadata drift.
It also rehashes the manifest entries against the stored package digest,
so a hand edited manifest fails even when the package is untouched. The
same rehash covers an attached evaluation summary, so an edited score
fails without a digest recompute, and the recorded evaluated digest must
match both the manifest entries and the package on disk, so a summary
measured on another package reads as stale even after a recompute.
Manifest paths are validated as safe relative paths before use, and digest
and size fields are shape checked, so a hostile manifest cannot steer the
check outside the package.

## Trust boundary

The manifest is unsigned by design. Verification proves the package on
disk matches the manifest it is checked against. Publisher proof needs one
more step outside this tool: sign the package digest with a release key, or
fetch the manifest from a channel the package cannot rewrite. The scan and
eval reports pair with the manifest the same way an evaluation report pairs
with a signed release: review first, freeze the digest, verify at install
time, and rescan when the digest moves.
