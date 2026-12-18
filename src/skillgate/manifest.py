from __future__ import annotations

import hashlib
import json
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .parser import parse_frontmatter

MANIFEST_NAME = "skillgate-manifest.json"
MANIFEST_SCHEMA_VERSION = 1
ALGORITHM = "sha256"
MAX_PACKAGE_FILES = 512
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
_CHUNK_BYTES = 64 * 1024
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_EVALUATION_CATEGORIES = 128
MAX_EVALUATION_REPORT_BYTES = 8 * 1024 * 1024
_EVALUATION_KEYS = frozenset(
    {"kind", "method", "cases", "pass_rate", "per_category", "evaluated_package_sha256"}
)
_LABEL_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
# Frontmatter fields copied into the manifest. The full file hash already
# covers every byte; this block exists so a reviewer can see which skill
# identities and permission surfaces a digest stands for without unpacking.
_SKILL_METADATA_KEYS = (
    "name",
    "description",
    "version",
    "license",
    "allowed-tools",
    "allowed_tools",
    "tools",
    "provides",
    "requires-inputs",
    "requires-tools",
    "requires-permissions",
)


def _canonical_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_digest(payload: dict) -> str:
    """Hash a manifest payload in its canonical form.

    Keys sort at every level and separators are fixed, so the digest depends
    on content only, never on how the JSON happened to be formatted.
    """
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _check_cases(value: object, label: str, *, allow_zero: bool = False) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"evaluation {label} must be an integer case count")
    if value < 0 or (value == 0 and not allow_zero):
        raise ValueError(f"evaluation {label} must be a positive case count")
    return value


def _check_rate(value: object, label: str) -> float:
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise ValueError(f"evaluation {label} must be a number from 0 to 1")
    rate = float(value)
    if not 0.0 <= rate <= 1.0:
        raise ValueError(f"evaluation {label} must be a number from 0 to 1")
    return round(rate, 4)


def _check_label(value: object, label: str) -> str:
    if not isinstance(value, str) or not _LABEL_PATTERN.match(value):
        raise ValueError(f"evaluation {label} must be a short lowercase label")
    return value


def _normalize_categories(raw: object) -> dict[str, dict]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError("evaluation per_category must be a non-empty object")
    if len(raw) > MAX_EVALUATION_CATEGORIES:
        raise ValueError(
            f"evaluation per_category exceeds {MAX_EVALUATION_CATEGORIES} categories"
        )
    categories: dict[str, dict] = {}
    for name in sorted(raw, key=str):
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 128:
            raise ValueError(f"evaluation category name is malformed: {name!r}")
        value = raw[name]
        entry: dict[str, object] = {}
        if isinstance(value, dict):
            unknown = set(value) - {"cases", "correct", "pass_rate", "accuracy", "score"}
            if unknown:
                raise ValueError(
                    f"evaluation category {name} has unknown fields: {sorted(unknown)}"
                )
            score = next(
                (value[key] for key in ("pass_rate", "accuracy", "score") if key in value),
                None,
            )
            if score is None:
                raise ValueError(f"evaluation category {name} has no pass_rate score")
            if "cases" in value:
                entry["cases"] = _check_cases(
                    value["cases"], f"category {name} cases", allow_zero=True
                )
        else:
            score = value
        entry["pass_rate"] = _check_rate(score, f"category {name} pass_rate")
        categories[name.strip()] = entry
    return categories


def summarize_evaluation(report: object) -> dict:
    """Reduce an evaluation report to the summary bound into a manifest.

    Two report shapes are accepted. A skillgate eval payload contributes its
    TF-IDF method: total cases, accuracy as the pass rate, and per family
    scores as the categories. A plain summary contributes ``cases``,
    ``pass_rate``, and ``per_category`` scores directly, with an optional
    ``kind`` and ``method`` label. Only the summary is bound. Prompts, error
    rows, and other report fields stay outside the manifest, so the summary
    is a claim about a run, not a copy of the run. Scores are stored rounded
    to four decimals so the digest is stable across report formatting.
    """
    if not isinstance(report, dict):
        raise ValueError("evaluation report must be a JSON object")
    methods = report.get("methods")
    if isinstance(methods, dict):
        tfidf = methods.get("tfidf")
        if not isinstance(tfidf, dict):
            raise ValueError("evaluation report has no tfidf method results")
        per_family = tfidf.get("per_family")
        if not isinstance(per_family, dict):
            # Reports written before per family scores existed still carry
            # family counts and every error row, which is enough to derive
            # the same category scores without rerunning the evaluation.
            families = report.get("families")
            errors = report.get("errors")
            if not isinstance(families, dict) or not isinstance(errors, dict):
                raise ValueError("evaluation report has no per family scores")
            missed: dict[str, int] = {}
            for error in errors.get("tfidf", []):
                if isinstance(error, dict):
                    family = str(error.get("family", "default"))
                    missed[family] = missed.get(family, 0) + 1
            per_family = {
                str(family): {
                    "cases": count,
                    "pass_rate": (
                        (count - missed.get(str(family), 0)) / count
                        if isinstance(count, int) and count > 0
                        else 0.0
                    ),
                }
                for family, count in families.items()
            }
        summary = {
            "kind": "routing",
            "method": "tfidf",
            "cases": _check_cases(tfidf.get("cases"), "cases"),
            "pass_rate": _check_rate(tfidf.get("accuracy"), "pass_rate"),
            "per_category": _normalize_categories(per_family),
        }
        counted = sum(entry.get("cases", 0) for entry in summary["per_category"].values())
        if counted != summary["cases"]:
            raise ValueError("evaluation category cases do not add up to total cases")
        return summary
    raw_categories = report.get("per_category", report.get("per_category_scores"))
    summary = {
        "kind": _check_label(report.get("kind", "evaluation"), "kind"),
        "cases": _check_cases(report.get("cases"), "cases"),
        "pass_rate": _check_rate(report.get("pass_rate"), "pass_rate"),
        "per_category": _normalize_categories(raw_categories),
    }
    if "method" in report:
        summary["method"] = _check_label(report["method"], "method")
    return summary


def load_evaluation_report(path: Path) -> dict:
    """Read an evaluation report file and return its bindable summary."""
    source = path.expanduser()
    if source.stat().st_size > MAX_EVALUATION_REPORT_BYTES:
        raise ValueError(f"evaluation report exceeds {MAX_EVALUATION_REPORT_BYTES} bytes")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"evaluation report is not valid JSON: {source}") from exc
    return summarize_evaluation(data)


def _validate_evaluation(value: object) -> dict:
    """Shape check a stored evaluation attachment before trusting it."""
    if not isinstance(value, dict):
        raise ValueError("manifest evaluation must be an object")
    unknown = set(value) - _EVALUATION_KEYS
    if unknown:
        raise ValueError(f"manifest evaluation has unknown fields: {sorted(unknown)}")
    summary = summarize_evaluation(
        {key: item for key, item in value.items() if key != "evaluated_package_sha256"}
    )
    # The stored form must already be normalized. A summary that changes
    # under normalization was hand edited after the digest was computed.
    stored = {key: item for key, item in value.items() if key != "evaluated_package_sha256"}
    if stored != summary:
        raise ValueError("manifest evaluation summary is not in normalized form")
    evaluated = value.get("evaluated_package_sha256")
    if not isinstance(evaluated, str) or not _DIGEST_PATTERN.match(evaluated):
        raise ValueError("manifest evaluation evaluated_package_sha256 is malformed")
    return value


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise ValueError(f"file exceeds {MAX_FILE_BYTES} bytes: {path.name}")
            digest.update(chunk)
    return digest.hexdigest(), size


def _collect_files(target: Path, exclude: Path | None) -> tuple[list[Path], list[str]]:
    """Return package files in sorted relative order plus symlink paths.

    Symlinks are reported, never followed, matching the scanner. A linked
    file can point outside the reviewed package, so its bytes are not part
    of what a reviewer approved.
    """
    files: list[Path] = []
    symlinks: list[str] = []
    for path in sorted(target.rglob("*"), key=lambda item: item.relative_to(target).as_posix()):
        relative = path.relative_to(target).as_posix()
        if exclude is not None and path.resolve() == exclude:
            continue
        if path.is_symlink():
            symlinks.append(relative)
        elif path.is_file():
            files.append(path)
    return files, symlinks


def _skill_metadata(target: Path, files: list[Path]) -> list[dict]:
    skills: list[dict] = []
    for path in files:
        if path.name != "SKILL.md":
            continue
        text = path.read_bytes().decode("utf-8-sig", errors="strict").replace("\r\n", "\n")
        metadata, _body, _start, _present = parse_frontmatter(text)
        entry: dict[str, object] = {"path": path.relative_to(target).as_posix()}
        for key in _SKILL_METADATA_KEYS:
            value = metadata.get(key)
            if isinstance(value, str) and value.strip():
                entry[key] = value.strip()
            elif isinstance(value, list) and value:
                entry[key] = [str(item).strip() for item in value if str(item).strip()]
        skills.append(entry)
    return skills


def build_manifest(
    target: Path, exclude: Path | None = None, evaluation: dict | None = None
) -> dict:
    """Build the integrity manifest for a skill folder or pack.

    The manifest lists every regular file with its raw byte hash, size, and
    executable bit, plus the declared metadata of each SKILL.md. The package
    digest is the canonical hash of that whole payload, so changing any
    file, renaming one, or editing declared metadata changes the digest.
    The manifest file itself is the only exclusion.

    An evaluation report or summary can be attached. Its normalized summary
    joins the payload, so the package digest covers the reported cases, pass
    rate, and per category scores as well as the files. The attachment also
    records the digest of the package without the attachment, which is the
    package the evaluation actually ran against. Verification compares that
    record with the package on disk, so a summary carried over from another
    package, or left behind after the package changed, reads as stale
    instead of passing silently.
    """
    target = target.expanduser()
    if not target.is_dir():
        raise ValueError(f"package target is not a directory: {target}")
    target = target.resolve()
    excluded = exclude.resolve() if exclude is not None else target / MANIFEST_NAME
    files, symlinks = _collect_files(target, excluded)
    if symlinks:
        raise ValueError(f"refusing to manifest symlinked paths: {', '.join(symlinks)}")
    if not files:
        raise ValueError(f"no files found under {target}")
    if len(files) > MAX_PACKAGE_FILES:
        raise ValueError(f"package exceeds {MAX_PACKAGE_FILES} files: {len(files)}")
    if not any(path.name == "SKILL.md" for path in files):
        raise ValueError(f"no SKILL.md found under {target}")

    entries: list[dict] = []
    total_bytes = 0
    for path in files:
        digest, size = _hash_file(path)
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            raise ValueError(f"package exceeds {MAX_TOTAL_BYTES} bytes in total")
        entries.append(
            {
                "path": path.relative_to(target).as_posix(),
                "sha256": digest,
                "size": size,
                "executable": bool(path.stat().st_mode & stat.S_IXUSR),
            }
        )
    payload = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "files": entries,
        "skills": _skill_metadata(target, files),
    }
    if evaluation is not None:
        attachment = {
            **summarize_evaluation(evaluation),
            "evaluated_package_sha256": canonical_digest(payload),
        }
        payload = {**payload, "evaluation": attachment}
    return {**payload, "package_sha256": canonical_digest(payload)}


def write_manifest(
    target: Path, output: Path | None = None, evaluation: dict | None = None
) -> tuple[Path, dict]:
    """Build a manifest and write it as deterministic JSON."""
    target = target.expanduser()
    destination = output.expanduser() if output is not None else target / MANIFEST_NAME
    manifest = build_manifest(target, exclude=destination, evaluation=evaluation)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return destination, manifest


def _validate_manifest(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    if data.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise ValueError(f"unsupported manifest schema_version: {data.get('schema_version')!r}")
    if data.get("algorithm") != ALGORITHM:
        raise ValueError(f"unsupported manifest algorithm: {data.get('algorithm')!r}")
    package_digest = data.get("package_sha256")
    if not isinstance(package_digest, str) or not _DIGEST_PATTERN.match(package_digest):
        raise ValueError("manifest package_sha256 is missing or malformed")
    files = data.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("manifest files must be a non-empty list")
    seen: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("manifest file entries must be objects")
        path = entry.get("path")
        if (
            not isinstance(path, str)
            or not path
            or path.startswith("/")
            or ".." in Path(path).parts
            or "\\" in path
        ):
            raise ValueError(f"manifest file path is not a safe relative path: {path!r}")
        if path in seen:
            raise ValueError(f"manifest lists a file twice: {path}")
        seen.add(path)
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not _DIGEST_PATTERN.match(digest):
            raise ValueError(f"manifest digest is malformed for {path}")
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"manifest size is malformed for {path}")
        if not isinstance(entry.get("executable"), bool):
            raise ValueError(f"manifest executable flag is malformed for {path}")
    if not isinstance(data.get("skills"), list):
        raise ValueError("manifest skills must be a list")
    unknown = set(data) - {
        "schema_version",
        "algorithm",
        "files",
        "skills",
        "evaluation",
        "package_sha256",
    }
    if unknown:
        raise ValueError(f"manifest has unknown fields: {sorted(unknown)}")
    if "evaluation" in data:
        _validate_evaluation(data["evaluation"])
    return data


def load_manifest(path: Path) -> dict:
    try:
        data = json.loads(path.expanduser().read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"manifest is not valid JSON: {path}") from exc
    return _validate_manifest(data)


@dataclass
class ManifestVerification:
    package_sha256: str
    current_package_sha256: str
    manifest_digest_matches: bool
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    symlinks: list[str] = field(default_factory=list)
    metadata_matches: bool = True
    evaluation: dict | None = None
    evaluation_stale: bool = False
    evaluation_required: bool = False

    @property
    def evaluation_attached(self) -> bool:
        return self.evaluation is not None

    @property
    def ok(self) -> bool:
        return (
            self.manifest_digest_matches
            and self.metadata_matches
            and not self.missing
            and not self.extra
            and not self.modified
            and not self.symlinks
            and not self.evaluation_stale
            and (self.evaluation_attached or not self.evaluation_required)
            and self.package_sha256 == self.current_package_sha256
        )

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "package_sha256": self.package_sha256,
            "current_package_sha256": self.current_package_sha256,
            "manifest_digest_matches": self.manifest_digest_matches,
            "metadata_matches": self.metadata_matches,
            "missing": self.missing,
            "extra": self.extra,
            "modified": self.modified,
            "symlinks": self.symlinks,
            "evaluation_attached": self.evaluation_attached,
            "evaluation_stale": self.evaluation_stale,
            "evaluation_required": self.evaluation_required,
            "evaluation": self.evaluation,
        }


def verify_manifest(
    target: Path,
    manifest_path: Path | None = None,
    require_evaluation: bool = False,
) -> ManifestVerification:
    """Check a package on disk against its manifest.

    Detects modified, missing, and extra files, symlinked paths, declared
    metadata drift, and a manifest whose entries were edited without
    recomputing the package digest. An attached evaluation summary sits in
    the same digest domain, so editing its cases, pass rate, or category
    scores without recomputing the digest fails the same way. The summary
    also names the package digest it was measured on. That record must
    match both the manifest entries and the package on disk. When either
    one differs, the attachment is stale: it was measured on a different
    package than the one being verified. With ``require_evaluation``, a manifest with no
    attachment fails as well. It proves the package matches the manifest.
    It does not prove who wrote either one; sign the package digest or
    store the manifest separately for that.
    """
    target = target.expanduser()
    if not target.is_dir():
        raise ValueError(f"package target is not a directory: {target}")
    target = target.resolve()
    source = manifest_path.expanduser() if manifest_path is not None else target / MANIFEST_NAME
    manifest = load_manifest(source)

    base_payload = {
        key: manifest[key] for key in ("schema_version", "algorithm", "files", "skills")
    }
    payload = dict(base_payload)
    evaluation = manifest.get("evaluation")
    if evaluation is not None:
        payload["evaluation"] = evaluation
    manifest_digest_matches = canonical_digest(payload) == manifest["package_sha256"]

    files, symlinks = _collect_files(target, source.resolve())
    if len(files) > MAX_PACKAGE_FILES:
        raise ValueError(f"package exceeds {MAX_PACKAGE_FILES} files: {len(files)}")
    current_entries: list[dict] = []
    total_bytes = 0
    for path in files:
        digest, size = _hash_file(path)
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            raise ValueError(f"package exceeds {MAX_TOTAL_BYTES} bytes in total")
        current_entries.append(
            {
                "path": path.relative_to(target).as_posix(),
                "sha256": digest,
                "size": size,
                "executable": bool(path.stat().st_mode & stat.S_IXUSR),
            }
        )
    current_skills = _skill_metadata(target, files) if files else []
    current_base_payload = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "files": current_entries,
        "skills": current_skills,
    }
    current_payload = dict(current_base_payload)
    if evaluation is not None:
        current_payload["evaluation"] = evaluation
    evaluation_stale = evaluation is not None and (
        evaluation["evaluated_package_sha256"] != canonical_digest(base_payload)
        or evaluation["evaluated_package_sha256"] != canonical_digest(current_base_payload)
    )

    expected = {entry["path"]: entry for entry in manifest["files"]}
    current = {entry["path"]: entry for entry in current_entries}
    return ManifestVerification(
        package_sha256=manifest["package_sha256"],
        current_package_sha256=canonical_digest(current_payload),
        manifest_digest_matches=manifest_digest_matches,
        missing=sorted(set(expected) - set(current)),
        extra=sorted(set(current) - set(expected)),
        modified=sorted(
            path for path in set(expected) & set(current) if expected[path] != current[path]
        ),
        symlinks=sorted(symlinks),
        metadata_matches=current_skills == manifest["skills"],
        evaluation=evaluation,
        evaluation_stale=evaluation_stale,
        evaluation_required=require_evaluation,
    )


def _evaluation_line(evaluation: dict) -> str:
    return (
        f"Evaluation: kind={evaluation['kind']} cases={evaluation['cases']} "
        f"pass_rate={evaluation['pass_rate']:.4f} "
        f"categories={len(evaluation['per_category'])} "
        f"evaluated_package_sha256={evaluation['evaluated_package_sha256']}"
    )


def render_manifest_text(destination: Path, manifest: dict) -> str:
    lines = [
        f"Manifest: {destination}",
        f"Files: {len(manifest['files'])}  Skills: {len(manifest['skills'])}",
        f"Package sha256: {manifest['package_sha256']}",
    ]
    if manifest.get("evaluation") is not None:
        lines.append(_evaluation_line(manifest["evaluation"]))
    return "\n".join(lines) + "\n"


def render_verify_text(result: ManifestVerification) -> str:
    if result.ok:
        lines = [f"Manifest verified. Package sha256: {result.package_sha256}"]
        if result.evaluation is not None:
            lines.append(_evaluation_line(result.evaluation))
        return "\n".join(lines) + "\n"
    lines = ["Manifest verification failed."]
    if not result.manifest_digest_matches:
        lines.append("  manifest entries do not match the stored package digest")
    if result.evaluation_stale:
        lines.append(
            "  evaluation summary is stale: it was measured on a different package digest"
        )
    if result.evaluation_required and not result.evaluation_attached:
        lines.append("  evaluation summary is required but none is attached")
    if not result.metadata_matches:
        lines.append("  declared skill metadata differs from the manifest")
    for label, paths in (
        ("modified", result.modified),
        ("missing", result.missing),
        ("extra", result.extra),
        ("symlink", result.symlinks),
    ):
        for path in paths:
            lines.append(f"  {label}: {path}")
    lines.append(f"  expected package sha256: {result.package_sha256}")
    lines.append(f"  current package sha256:  {result.current_package_sha256}")
    return "\n".join(lines) + "\n"
