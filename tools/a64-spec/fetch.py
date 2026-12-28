#!/usr/bin/env python3
"""On-demand downloader, SHA-256 verifier, and safe extractor for Arm ISA_A64_xml.

Caches and unpacks XML files strictly inside a gitignored directory (default:
`.antt-cache/a64-spec/`) and refuses to unpack into any git-tracked repository
path so Arm XML files are never committed or redistributed.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path
from typing import Callable

TOOL_DIR = Path(__file__).resolve().parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from manifest import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
    REPO_ROOT,
    SpecManifest,
)

Downloader = Callable[[str, Path], None]


class FetchError(RuntimeError):
    """Base error for Arm ISA_A64_xml archive fetching and extraction."""


class ChecksumMismatchError(FetchError):
    """Raised when an archive's SHA-256 digest does not match the pinned manifest."""


class UnsafeCachePathError(FetchError):
    """Raised when the requested cache directory is inside a non-gitignored repo path."""


class UnsafeArchiveMemberError(FetchError):
    """Raised when a tar archive member attempts path traversal or uses unsafe links."""


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected_sha256: str) -> str:
    actual = compute_sha256(path)
    expected = expected_sha256.lower().strip()
    if actual != expected:
        raise ChecksumMismatchError(
            f"SHA-256 mismatch for {path}: expected {expected}, got {actual}"
        )
    return actual


def validate_cache_dir(cache_dir: Path, repo_root: Path = REPO_ROOT) -> None:
    """Ensure `cache_dir` is either outside `repo_root` or strictly gitignored."""
    resolved_cache = cache_dir.resolve()
    resolved_root = repo_root.resolve()
    try:
        rel = resolved_cache.relative_to(resolved_root)
    except ValueError:
        # Outside the repository working tree: safe.
        return

    if not rel.parts:
        raise UnsafeCachePathError(
            f"Refusing to use repository root {resolved_root} as XML cache directory."
        )

    # Probe git check-ignore on the candidate path (works even before directory exists).
    res = subprocess.run(
        ["git", "check-ignore", "-q", "--no-index", str(rel)],
        cwd=resolved_root,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise UnsafeCachePathError(
            f"Refusing to cache Arm ISA_A64_xml under non-gitignored repo path '{rel}'. "
            f"Use a gitignored directory such as '.antt-cache/a64-spec/'."
        )


def default_downloader(url: str, dest: Path) -> None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "antt-aarch64-a64-spec/1.0"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1 << 20)


def extract_archive(
    archive_path: Path,
    dest_dir: Path,
    prefix: str | None = None,
) -> Path:
    """Safely extract members (optionally restricted to `prefix`) into `dest_dir`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    norm_prefix = (prefix.rstrip("/") + "/") if prefix else ""

    with tarfile.open(archive_path, mode="r:gz") as tf:
        selected: list[tarfile.TarInfo] = []
        for member in tf.getmembers():
            name = member.name.lstrip("./") if member.name.startswith("./") else member.name
            parts = Path(name).parts
            if Path(name).is_absolute() or ".." in parts:
                raise UnsafeArchiveMemberError(
                    f"Archive member has unsafe path: {member.name!r}"
                )
            if norm_prefix and not (
                name == norm_prefix.rstrip("/") or name.startswith(norm_prefix)
            ):
                continue
            if member.issym() or member.islnk() or member.isdev():
                raise UnsafeArchiveMemberError(
                    f"Archive member uses disallowed link/device type: {member.name!r}"
                )
            target = (resolved_dest / name).resolve()
            try:
                target.relative_to(resolved_dest)
            except ValueError as exc:
                raise UnsafeArchiveMemberError(
                    f"Archive member escapes extraction root: {member.name!r}"
                ) from exc
            selected.append(member)

        if not selected:
            raise FetchError(
                f"Archive {archive_path} contained no matching entries for prefix {prefix!r}"
            )

        for member in selected:
            tf.extract(member, path=resolved_dest, filter="data")

    return resolved_dest / prefix if prefix else resolved_dest


def resolve_cache_dir(cache_dir: Path | None = None) -> Path:
    """Resolve the active cache directory (explicit arg > A64_SPEC_CACHE_DIR > DEFAULT_CACHE_DIR)."""
    if cache_dir is not None:
        return cache_dir.resolve()
    env_dir = os.environ.get("A64_SPEC_CACHE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return DEFAULT_CACHE_DIR.resolve()


def ensure_spec_xml(
    cache_dir: Path | None = None,
    manifest: SpecManifest | None = None,
    repo_root: Path = REPO_ROOT,
    offline: bool = False,
    downloader: Downloader = default_downloader,
) -> Path:
    """Return path to the verified unpacked Arm `ISA_A64_xml` directory.

    Downloads on demand when missing (unless `offline=True`), verifies the pinned
    SHA-256 digest before extraction, and caches strictly in a gitignored directory.
    """
    active_manifest = manifest if manifest is not None else DEFAULT_MANIFEST
    cache_dir = resolve_cache_dir(cache_dir)
    validate_cache_dir(cache_dir, repo_root=repo_root)
    archive_path = cache_dir / active_manifest.filename
    extracted_root = cache_dir / "extracted"
    xml_dir = extracted_root / active_manifest.extracted_subdir
    marker_path = xml_dir / ".verified.sha256"

    # Fast cache hit if already extracted and verified for this exact digest.
    if (
        (xml_dir / "encodingindex.xml").is_file()
        and marker_path.is_file()
        and marker_path.read_text(encoding="utf-8").strip() == active_manifest.sha256
    ):
        return xml_dir

    # If the archive is already cached, verify its digest before reusing it.
    cache_dir.mkdir(parents=True, exist_ok=True)
    if archive_path.is_file():
        verify_sha256(archive_path, active_manifest.sha256)
    else:
        if offline:
            raise FetchError(
                f"Offline mode requested, but cached archive is missing at {archive_path}"
            )
        part_path = cache_dir / f"{active_manifest.filename}.part"
        try:
            downloader(active_manifest.url, part_path)
            verify_sha256(part_path, active_manifest.sha256)
            part_path.replace(archive_path)
        except Exception:
            if part_path.exists():
                part_path.unlink()
            raise

    # Extract cleanly into a fresh subdir to avoid partial stale XMLs.
    if xml_dir.exists():
        shutil.rmtree(xml_dir)
    extract_archive(archive_path, extracted_root, prefix=active_manifest.extracted_subdir)
    if not (xml_dir / "encodingindex.xml").is_file():
        raise FetchError(
            f"Extracted directory {xml_dir} is missing encodingindex.xml"
        )
    marker_path.write_text(active_manifest.sha256 + "\n", encoding="utf-8")
    return xml_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch, verify, and cache Arm ISA_A64_xml (2026-06) into a gitignored directory."
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Gitignored cache directory (default: .antt-cache/a64-spec).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Require cached archive/XML without network access.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify archive SHA-256 and cache location without printing extra info.",
    )
    args = parser.parse_args(argv)

    cache_dir = resolve_cache_dir(args.cache_dir)
    xml_dir = ensure_spec_xml(
        cache_dir=cache_dir,
        manifest=DEFAULT_MANIFEST,
        offline=args.offline,
    )
    if args.verify_only:
        archive = cache_dir / DEFAULT_MANIFEST.filename
        if not archive.is_file():
            raise FetchError(
                f"Cannot verify archive SHA-256: cached archive is missing at {archive}"
            )
        verify_sha256(archive, DEFAULT_MANIFEST.sha256)
    print(xml_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
