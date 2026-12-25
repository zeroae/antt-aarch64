"""Unit and integration tests for tools/a64-spec/gen_tables.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOL_DIR.parent.parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from gen_tables import (  # noqa: E402
    DEFAULT_TABLE_CLASSES,
    generate_or_check,
    main as gen_tables_main,
    render_fp_simd_tables,
)
from manifest import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
    FP_SIMD_TABLE_CLASSES,
)
from xml_parser import parse_spec  # noqa: E402


def _resolve_antt_bin_and_lib() -> tuple[Path, Path] | None:
    try:
        out = subprocess.check_output(
            ["npx", "-y", "@zeroae/antt", "home"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (subprocess.SubprocessError, OSError):
        return None
    antt_home = Path(out).resolve()
    for plat in ("antt-linux-arm64", "antt-linux-x64", "antt-darwin-arm64"):
        cand = antt_home.parent / plat / "bin" / "antt"
        if cand.is_file():
            return cand, antt_home / "lib"
    return None


class GenTablesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.xml_dir = DEFAULT_CACHE_DIR / "extracted" / DEFAULT_MANIFEST.extracted_subdir
        cls.spec = parse_spec(cls.xml_dir) if (cls.xml_dir / "encodingindex.xml").is_file() else None

    def _require_spec(self):
        if self.spec is None:
            self.skipTest("Cached 2026-06 ISA_A64_xml not present")
        return self.spec

    def test_deterministic_output_and_strict_baseline_filtering(self) -> None:
        spec = self._require_spec()
        out1 = render_fp_simd_tables(spec)
        out2 = render_fp_simd_tables(spec)
        self.assertEqual(out1, out2)

        # Every FP/AdvSIMD class table must be present
        for ic in DEFAULT_TABLE_CLASSES:
            self.assertIn(f"unfoldable pub {ic}Table : List SparseOpEntry", out1)

        # Included baseline features present
        self.assertIn("FADD_H_floatdp2", out1)
        self.assertIn("SQRDMLAH_asimdsame2_only", out1)
        self.assertIn("PMULL_asimddiff_L", out1)

        # Excluded optional ARMv8.2-A crypto & ARMv8.3+ features must NEVER appear
        for forbidden in (
            "AESE_",
            "AESD_",
            "SHA1",
            "SHA256",
            "SHA512",
            "EOR3_",
            "BCAX_",
            "FEAT_AES",
            "FEAT_PMULL",
            "FEAT_SHA",
            "FEAT_FP8",
            "FEAT_FAMINMAX",
            "FEAT_FPRCVT",
            "FEAT_FHM",
        ):
            self.assertNotIn(forbidden, out1, f"Excluded symbol leaked into tables: {forbidden}")

    def test_check_mode_detects_clean_drift_and_missing(self) -> None:
        spec = self._require_spec()
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "FpSimdTables.antt"

            # Missing file -> drift
            ok_missing, msg_missing = generate_or_check(
                spec, out_path, check=True, classes=("asimdsame2", "floatimm")
            )
            self.assertFalse(ok_missing)
            self.assertIn("missing", msg_missing.lower())

            # Write file -> clean
            ok_write, _ = generate_or_check(
                spec, out_path, check=False, classes=("asimdsame2", "floatimm")
            )
            self.assertTrue(ok_write)
            self.assertTrue(out_path.is_file())

            # CLI --check passes with exit 0
            rc_ok = gen_tables_main(
                [
                    "--xml-dir",
                    str(self.xml_dir),
                    "--classes",
                    "asimdsame2,floatimm",
                    "--output",
                    str(out_path),
                    "--check",
                ]
            )
            self.assertEqual(rc_ok, 0)

            # Mutate file -> CLI --check fails with exit 1
            out_path.write_text(
                out_path.read_text(encoding="utf-8") + "-- drift\n", encoding="utf-8"
            )
            rc_drift = gen_tables_main(
                [
                    "--xml-dir",
                    str(self.xml_dir),
                    "--classes",
                    "asimdsame2,floatimm",
                    "--output",
                    str(out_path),
                    "--check",
                ]
            )
            self.assertEqual(rc_drift, 1)

    def test_generated_table_passes_antt_fmt_and_typechecks(self) -> None:
        spec = self._require_spec()
        resolved = _resolve_antt_bin_and_lib()
        if resolved is None:
            self.skipTest("@zeroae/antt not available")
        antt_bin, lib_dir = resolved

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            src = proj / "src"
            src.mkdir()
            (proj / ".antt").mkdir()
            (proj / ".antt" / "lib").symlink_to(lib_dir)
            (proj / "antt-project.json").write_text(
                f"""{{
  "name": "TableCheck",
  "src": "src",
  "native-extensions": ["nat"],
  "mounts": {{
    "std": ".antt/lib",
    "native": ".antt/lib/native",
    "AArch64": "{(REPO_ROOT / 'aarch64').resolve()}"
  }}
}}
""",
                encoding="utf-8",
            )
            (src / "Lib.antt").write_text("pub mod FpSimdTables\n", encoding="utf-8")
            table_file = src / "FpSimdTables.antt"
            table_file.write_text(
                render_fp_simd_tables(spec, classes=FP_SIMD_TABLE_CLASSES), encoding="utf-8"
            )

            # 1) Must pass `antt fmt --check` byte-for-byte
            fmt_res = subprocess.run(
                [str(antt_bin), "fmt", "--check", str(table_file)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(
                fmt_res.returncode,
                0,
                f"Generated FpSimdTables.antt is not antt-fmt clean:\n{fmt_res.stdout}\n{fmt_res.stderr}",
            )

            # 2) Must typecheck cleanly against AArch64 with zero warnings / zero axioms
            env = os.environ.copy()
            env["ANTT_CACHE_DIR"] = str(DEFAULT_CACHE_DIR / "antt-cache")
            chk_res = subprocess.run(
                [str(antt_bin), "check", "-j", "4", "--no-advice", "src/FpSimdTables.antt"],
                cwd=proj,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(
                chk_res.returncode,
                0,
                f"Generated FpSimdTables.antt failed antt check:\n{chk_res.stdout}\n{chk_res.stderr}",
            )
            self.assertNotIn("warning:", chk_res.stdout)
            self.assertNotIn("axiom:", chk_res.stdout)


if __name__ == "__main__":
    unittest.main()
