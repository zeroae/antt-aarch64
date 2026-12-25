"""Unit and integration tests for tools/a64-spec/emit_vectors.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOL_DIR.parent.parent
DIFF_HARNESS_DIR = REPO_ROOT / "tools" / "diff-harness"
for p in (TOOL_DIR, DIFF_HARNESS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from corpus import TestCase  # noqa: E402
from emit_vectors import (  # noqa: E402
    EmittedVector,
    emit_vectors,
    main as emit_vectors_main,
    to_diff_harness_test_cases,
)
from manifest import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
)
from xml_parser import parse_spec  # noqa: E402


class EmitVectorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.xml_dir = DEFAULT_CACHE_DIR / "extracted" / DEFAULT_MANIFEST.extracted_subdir
        cls.spec = parse_spec(cls.xml_dir) if (cls.xml_dir / "encodingindex.xml").is_file() else None

    def _require_spec(self):
        if self.spec is None:
            self.skipTest("Cached 2026-06 ISA_A64_xml not present")
        return self.spec

    def test_deterministic_emission_across_categories_and_features(self) -> None:
        spec = self._require_spec()
        classes = ("addsub_imm", "floatdp2", "asimdsame2", "comswap")
        v1 = emit_vectors(spec, classes=classes, seed=12345)
        v2 = emit_vectors(spec, classes=classes, seed=12345)
        self.assertEqual(v1, v2)

        categories = {v.category for v in v1}
        self.assertIn("valid", categories)
        self.assertIn("boundary", categories)
        self.assertIn("feature_gated", categories)
        self.assertIn("unallocated_flip", categories)

        # Verify FEAT_FP16 and FEAT_RDM gated vectors are present
        fg = [v for v in v1 if v.category == "feature_gated"]
        self.assertTrue(any("FEAT_FP16" in v.required_features for v in fg))
        self.assertTrue(any("FEAT_RDM" in v.required_features for v in fg))
        self.assertTrue(any("FEAT_LSE" in v.required_features for v in fg))

        # Every valid/boundary/feature_gated word must match its own XML encoding entry
        all_baseline = [
            e for ec in spec.baseline_classes.values() for e in ec.baseline_entries
        ]
        by_encname = {e.encname: e for e in all_baseline}
        for v in v1:
            self.assertGreaterEqual(v.word, 0)
            self.assertLess(v.word, 1 << 32)
            if v.expected_valid:
                self.assertTrue(
                    by_encname[v.encname].matches_word(v.word),
                    f"Emitted valid word 0x{v.word:08x} does not match {v.encname}",
                )
            else:
                # Every unallocated_flip word must NOT match ANY baseline encoding in all 82 classes
                colliders = [e.encname for e in all_baseline if e.matches_word(v.word)]
                self.assertEqual(
                    colliders,
                    [],
                    f"Unallocated flip 0x{v.word:08x} ({v.name}) collided with {colliders}",
                )

    def test_diff_harness_consumability_and_cli_jsonl_output(self) -> None:
        spec = self._require_spec()
        vecs = emit_vectors(spec, classes=("addsub_imm", "dp_2src"), seed=42)
        valid_vecs = [v for v in vecs if v.expected_valid]
        cases = to_diff_harness_test_cases(valid_vecs, seed=42)
        self.assertEqual(len(cases), len(valid_vecs))
        for tc, vec in zip(cases, valid_vecs):
            self.assertIsInstance(tc, TestCase)
            self.assertEqual(tc.enc_class, vec.enc_class)
            self.assertEqual(tc.words, [vec.word])
            self.assertEqual(len(tc.pre.x), 31)

        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "vectors.jsonl"
            rc = emit_vectors_main(
                [
                    "--xml-dir",
                    str(self.xml_dir),
                    "--classes",
                    "addsub_imm,floatdp2,asimdsame2",
                    "--seed",
                    "42",
                    "--output",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            lines = out_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertGreater(len(lines), 20)
            parsed = [json.loads(line) for line in lines]
            for row in parsed:
                self.assertIn("name", row)
                self.assertIn("enc_class", row)
                self.assertIn("word", row)
                self.assertIn("words", row)
                self.assertIn("expected_valid", row)
                self.assertEqual(row["words"], [row["word"]])


if __name__ == "__main__":
    unittest.main()
