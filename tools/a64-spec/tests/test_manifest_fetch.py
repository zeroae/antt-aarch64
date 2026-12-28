"""Unit and integration tests for tools/a64-spec manifest and archive fetcher."""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

TOOL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOL_DIR.parent.parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import fetch  # noqa: E402
from fetch import (  # noqa: E402
    ChecksumMismatchError,
    FetchError,
    UnsafeArchiveMemberError,
    UnsafeCachePathError,
    ensure_spec_xml,
    extract_archive,
    resolve_cache_dir,
    validate_cache_dir,
    verify_sha256,
)
from manifest import (  # noqa: E402
    ARCHIVE_FILENAME,
    ARCHIVE_SHA256,
    ARCHIVE_URL,
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
    SPEC_RELEASE,
    SpecManifest,
)


def _make_tar_gz(members: dict[str, bytes]) -> tuple[bytes, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()


class ManifestFetchTests(unittest.TestCase):
    def test_pinned_manifest_is_2026_06_arm_cdn(self) -> None:
        self.assertEqual(SPEC_RELEASE, "2026-06")
        self.assertEqual(ARCHIVE_FILENAME, "ISA_A64_xml_A_profile-2026-06.tar.gz")
        self.assertTrue(ARCHIVE_URL.startswith("https://developer.arm.com/"))
        self.assertTrue(ARCHIVE_URL.endswith(ARCHIVE_FILENAME))
        self.assertEqual(len(ARCHIVE_SHA256), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in ARCHIVE_SHA256))
        self.assertEqual(DEFAULT_MANIFEST.url, ARCHIVE_URL)
        self.assertEqual(DEFAULT_MANIFEST.sha256, ARCHIVE_SHA256)

    def test_verify_sha256_accepts_match_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.tar.gz"
            data = b"arm-spec-test-bytes"
            p.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(verify_sha256(p, digest), digest)
            with self.assertRaises(ChecksumMismatchError):
                verify_sha256(p, "0" * 64)

    def test_validate_cache_dir_rejects_tracked_repo_paths_and_allows_gitignored(self) -> None:
        # Gitignored default cache dir under repo root must be accepted
        validate_cache_dir(REPO_ROOT / ".antt-cache" / "a64-spec", REPO_ROOT)
        # Tracked paths inside repo root must be rejected
        with self.assertRaises(UnsafeCachePathError):
            validate_cache_dir(REPO_ROOT / "tools" / "a64-spec" / "xml-cache", REPO_ROOT)
        with self.assertRaises(UnsafeCachePathError):
            validate_cache_dir(REPO_ROOT / "aarch64" / "xml", REPO_ROOT)
        # External temporary directory outside repo root is safe
        with tempfile.TemporaryDirectory() as td:
            validate_cache_dir(Path(td) / "cache", REPO_ROOT)

    def test_extract_archive_rejects_path_traversal(self) -> None:
        for bad_member in ("../escape.xml", "./../escape.xml"):
            with self.subTest(bad_member=bad_member):
                raw, _ = _make_tar_gz({bad_member: b"<bad/>"})
                with tempfile.TemporaryDirectory() as td:
                    tar_path = Path(td) / "bad.tar.gz"
                    tar_path.write_bytes(raw)
                    with self.assertRaises(UnsafeArchiveMemberError):
                        extract_archive(tar_path, Path(td) / "out", prefix="")

    def test_extract_archive_prefix_does_not_match_dot_prefixed_sibling(self) -> None:
        raw, _ = _make_tar_gz(
            {
                "./sub/ok.xml": b"<ok/>",
                "./.sub/evil.xml": b"<evil/>",
            }
        )
        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "mixed.tar.gz"
            tar_path.write_bytes(raw)
            out_dir = Path(td) / "out"
            extracted = extract_archive(tar_path, out_dir, prefix="sub")
            self.assertTrue((extracted / "ok.xml").is_file())
            self.assertFalse((out_dir / ".sub").exists())

    def test_ensure_spec_xml_downloads_verifies_extracts_and_reuses_cache(self) -> None:
        subdir = "ISA_A64_xml_A_profile-2026-06"
        raw, digest = _make_tar_gz(
            {
                f"{subdir}/encodingindex.xml": b"<encodingindex/>",
                f"{subdir}/add_addsub_imm.xml": b"<instructionsection/>",
                "other_unused.pdf": b"%PDF-1.4",
            }
        )
        manifest = SpecManifest(
            release="2026-06",
            filename="test.tar.gz",
            url="https://example.invalid/test.tar.gz",
            sha256=digest,
            extracted_subdir=subdir,
        )
        downloads: list[str] = []

        def fake_downloader(url: str, dest: Path) -> None:
            downloads.append(url)
            dest.write_bytes(raw)

        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "a64-spec-cache"
            xml_dir = ensure_spec_xml(
                cache_dir=cache_dir,
                manifest=manifest,
                repo_root=REPO_ROOT,
                downloader=fake_downloader,
            )
            self.assertEqual(len(downloads), 1)
            self.assertTrue((xml_dir / "encodingindex.xml").is_file())
            self.assertTrue((xml_dir / "add_addsub_imm.xml").is_file())
            # Unrelated non-subdir PDF should not be unpacked
            self.assertFalse((cache_dir / "extracted" / "other_unused.pdf").exists())

            # Second call hits cache without re-downloading
            xml_dir2 = ensure_spec_xml(
                cache_dir=cache_dir,
                manifest=manifest,
                repo_root=REPO_ROOT,
                offline=True,
                downloader=fake_downloader,
            )
            self.assertEqual(xml_dir, xml_dir2)
            self.assertEqual(len(downloads), 1)

    def test_ensure_spec_xml_deletes_corrupt_download_on_checksum_mismatch(self) -> None:
        raw, _ = _make_tar_gz({"ISA_A64_xml_A_profile-2026-06/encodingindex.xml": b"<x/>"})
        manifest = SpecManifest(
            release="2026-06",
            filename="test.tar.gz",
            url="https://example.invalid/test.tar.gz",
            sha256="f" * 64,
            extracted_subdir="ISA_A64_xml_A_profile-2026-06",
        )

        def fake_downloader(url: str, dest: Path) -> None:
            dest.write_bytes(raw)

        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            with self.assertRaises(ChecksumMismatchError):
                ensure_spec_xml(
                    cache_dir=cache_dir,
                    manifest=manifest,
                    repo_root=REPO_ROOT,
                    downloader=fake_downloader,
                )
            self.assertFalse((cache_dir / "test.tar.gz").exists())
            self.assertFalse((cache_dir / "test.tar.gz.part").exists())

    def test_resolve_cache_dir_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            explicit = Path(td) / "explicit"
            env_dir = Path(td) / "from-env"
            with mock.patch.dict(os.environ, {"A64_SPEC_CACHE_DIR": str(env_dir)}, clear=False):
                self.assertEqual(resolve_cache_dir(explicit), explicit.resolve())
                self.assertEqual(resolve_cache_dir(None), env_dir.resolve())
            with mock.patch.dict(os.environ, {"A64_SPEC_CACHE_DIR": ""}, clear=False):
                self.assertEqual(resolve_cache_dir(None), DEFAULT_CACHE_DIR.resolve())
            env_without = {k: v for k, v in os.environ.items() if k != "A64_SPEC_CACHE_DIR"}
            with mock.patch.dict(os.environ, env_without, clear=True):
                self.assertEqual(resolve_cache_dir(None), DEFAULT_CACHE_DIR.resolve())

    def test_verify_only_honors_env_cache_dir_and_detects_corrupt_or_missing_archive(self) -> None:
        subdir = "ISA_A64_xml_A_profile-2026-06"
        raw, digest = _make_tar_gz({f"{subdir}/encodingindex.xml": b"<encodingindex/>"})
        manifest = SpecManifest(
            release="2026-06",
            filename="test.tar.gz",
            url="https://example.invalid/test.tar.gz",
            sha256=digest,
            extracted_subdir=subdir,
        )

        def fake_downloader(url: str, dest: Path) -> None:
            dest.write_bytes(raw)

        with tempfile.TemporaryDirectory() as td:
            env_cache = Path(td) / "env-cache"
            explicit_cache = Path(td) / "explicit-cache"
            xml_env = ensure_spec_xml(
                cache_dir=env_cache,
                manifest=manifest,
                repo_root=REPO_ROOT,
                downloader=fake_downloader,
            )
            xml_explicit = ensure_spec_xml(
                cache_dir=explicit_cache,
                manifest=manifest,
                repo_root=REPO_ROOT,
                downloader=fake_downloader,
            )

            with (
                mock.patch.object(fetch, "DEFAULT_MANIFEST", manifest),
                mock.patch.dict(os.environ, {"A64_SPEC_CACHE_DIR": str(env_cache)}, clear=False),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = fetch.main(["--verify-only", "--offline"])
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), str(xml_env))

                # Corrupt the cached archive while leaving extracted XML and marker intact.
                archive_path = env_cache / manifest.filename
                archive_path.write_bytes(raw + b"corrupted")
                with self.assertRaises(ChecksumMismatchError):
                    fetch.main(["--verify-only", "--offline"])

                # Explicit --cache-dir must override A64_SPEC_CACHE_DIR.
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = fetch.main(
                        ["--verify-only", "--offline", "--cache-dir", str(explicit_cache)]
                    )
                self.assertEqual(rc2, 0)
                self.assertEqual(buf2.getvalue().strip(), str(xml_explicit))

                # Missing archive in active cache dir must fail clearly under --verify-only.
                archive_path.unlink()
                with self.assertRaises(FetchError):
                    fetch.main(["--verify-only", "--offline"])

    def test_repo_tracks_zero_xml_files(self) -> None:
        res = subprocess.run(
            ["git", "ls-files", "*.xml", "**/*.xml"],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(res.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
