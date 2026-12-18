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


def build_manifest(target: Path, exclude: Path | None = None) -> dict:
    """Build the integrity manifest for a skill folder or pack.

    The manifest lists every regular file with its raw byte hash, size, and
    executable bit, plus the declared metadata of each SKILL.md. The package
    digest is the canonical hash of that whole payload, so changing any
    file, renaming one, or editing declared metadata changes the digest.
    The manifest file itself is the only exclusion.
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
    return {**payload, "package_sha256": canonical_digest(payload)}


def write_manifest(target: Path, output: Path | None = None) -> tuple[Path, dict]:
    """Build a manifest and write it as deterministic JSON."""
    target = target.expanduser()
    destination = output.expanduser() if output is not None else target / MANIFEST_NAME
    manifest = build_manifest(target, exclude=destination)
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

    @property
    def ok(self) -> bool:
        return (
            self.manifest_digest_matches
            and self.metadata_matches
            and not self.missing
            and not self.extra
            and not self.modified
            and not self.symlinks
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
        }


def verify_manifest(target: Path, manifest_path: Path | None = None) -> ManifestVerification:
    """Check a package on disk against its manifest.

    Detects modified, missing, and extra files, symlinked paths, declared
    metadata drift, and a manifest whose entries were edited without
    recomputing the package digest. It proves the package matches the
    manifest. It does not prove who wrote either one; sign the package
    digest or store the manifest separately for that.
    """
    target = target.expanduser()
    if not target.is_dir():
        raise ValueError(f"package target is not a directory: {target}")
    target = target.resolve()
    source = manifest_path.expanduser() if manifest_path is not None else target / MANIFEST_NAME
    manifest = load_manifest(source)

    payload = {key: manifest[key] for key in ("schema_version", "algorithm", "files", "skills")}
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
    current_payload = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "files": current_entries,
        "skills": current_skills,
    }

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
    )


def render_manifest_text(destination: Path, manifest: dict) -> str:
    lines = [
        f"Manifest: {destination}",
        f"Files: {len(manifest['files'])}  Skills: {len(manifest['skills'])}",
        f"Package sha256: {manifest['package_sha256']}",
    ]
    return "\n".join(lines) + "\n"


def render_verify_text(result: ManifestVerification) -> str:
    if result.ok:
        return f"Manifest verified. Package sha256: {result.package_sha256}\n"
    lines = ["Manifest verification failed."]
    if not result.manifest_digest_matches:
        lines.append("  manifest entries do not match the stored package digest")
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
