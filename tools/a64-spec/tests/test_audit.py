"""Unit and integration tests for tools/a64-spec/audit.py (80-Encoding-Class auditor)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from audit import (  # noqa: E402
    ASL_ALLOWLIST,
    AuditProbe,
    DecodeTag,
    audit_classes,
    build_audit_probes,
    main as audit_main,
)
from manifest import (  # noqa: E402
    ADVSIMD_SCALAR_CLASSES,
    ADVSIMD_VEC_CORE_CLASSES,
    ADVSIMD_VEC_LANE_CLASSES,
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
    IMPLEMENTED_45_CLASSES,
    IMPLEMENTED_CLASSES,
    SCALAR_FP_CLASSES,
)
from xml_parser import parse_spec  # noqa: E402


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.xml_dir = DEFAULT_CACHE_DIR / "extracted" / DEFAULT_MANIFEST.extracted_subdir
        cls.spec = parse_spec(cls.xml_dir) if (cls.xml_dir / "encodingindex.xml").is_file() else None

    def _require_spec(self):
        if self.spec is None:
            self.skipTest("Cached 2026-06 ISA_A64_xml not present")
        return self.spec

    def test_audit_detects_valid_feature_constraint_and_unallocated_discrepancies(self) -> None:
        spec = self._require_spec()
        probes = build_audit_probes(
            spec,
            classes=("addsub_imm", "comswap", "barriers"),
            implemented_classes=IMPLEMENTED_45_CLASSES,
        )
        kinds = {p.kind for p in probes}
        self.assertIn("valid", kinds)
        self.assertIn("feature_gate", kinds)
        self.assertIn("unallocated", kinds)

        # Fake evaluator returning the exact expected tag for every probe -> 0 discrepancies
        clean_report = audit_classes(
            spec,
            classes=("addsub_imm", "comswap", "barriers"),
            implemented_classes=IMPLEMENTED_45_CLASSES,
            evaluator=lambda ps: [p.expected for p in ps],
        )
        self.assertEqual(clean_report.unexpected_discrepancies, ())
        self.assertTrue(clean_report.passed)

        # Flip one valid probe to UNDEFINED -> auditor must report unexpected discrepancy
        def broken_valid(ps: list[AuditProbe]) -> list[DecodeTag]:
            out = [p.expected for p in ps]
            for i, p in enumerate(ps):
                if p.kind == "valid" and p.iclass == "addsub_imm":
                    out[i] = DecodeTag.UNDEFINED
                    break
            return out

        bad_valid = audit_classes(
            spec,
            classes=("addsub_imm",),
            implemented_classes=IMPLEMENTED_45_CLASSES,
            evaluator=broken_valid,
        )
        self.assertFalse(bad_valid.passed)
        self.assertEqual(len(bad_valid.unexpected_discrepancies), 1)
        self.assertEqual(bad_valid.unexpected_discrepancies[0].probe.kind, "valid")

        # Flip one feature_gate probe to OK -> auditor must catch missing feature gate
        def broken_gate(ps: list[AuditProbe]) -> list[DecodeTag]:
            out = [p.expected for p in ps]
            for i, p in enumerate(ps):
                if p.kind == "feature_gate" and p.iclass == "comswap":
                    out[i] = DecodeTag.OK
                    break
            return out

        bad_gate = audit_classes(
            spec,
            classes=("comswap",),
            implemented_classes=IMPLEMENTED_45_CLASSES,
            evaluator=broken_gate,
        )
        self.assertFalse(bad_gate.passed)
        self.assertEqual(len(bad_gate.unexpected_discrepancies), 1)
        self.assertEqual(bad_gate.unexpected_discrepancies[0].probe.kind, "feature_gate")

        # Flip one unallocated probe to OK -> auditor must catch over-decoding
        def broken_unalloc(ps: list[AuditProbe]) -> list[DecodeTag]:
            out = [p.expected for p in ps]
            for i, p in enumerate(ps):
                if p.kind == "unallocated" and p.iclass == "barriers":
                    out[i] = DecodeTag.OK
                    break
            return out

        bad_unalloc = audit_classes(
            spec,
            classes=("barriers",),
            implemented_classes=IMPLEMENTED_45_CLASSES,
            evaluator=broken_unalloc,
        )
        self.assertFalse(bad_unalloc.passed)
        self.assertEqual(len(bad_unalloc.unexpected_discrepancies), 1)
        self.assertEqual(bad_unalloc.unexpected_discrepancies[0].probe.kind, "unallocated")

    def test_asl_allowlist_is_small_and_documented(self) -> None:
        # Every allowlist entry must carry a non-empty documented reason
        self.assertLessEqual(len(ASL_ALLOWLIST), 25)
        for key, reason in ASL_ALLOWLIST.items():
            self.assertIsInstance(key, tuple)
            self.assertEqual(len(key), 3)
            self.assertTrue(reason.strip(), f"Empty reason for allowlist key {key}")

    def test_live_audit_implemented_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        report = audit_classes(
            spec,
            classes=sorted(IMPLEMENTED_CLASSES),
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), len(IMPLEMENTED_CLASSES))
        self.assertGreater(report.total_probes, 700)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in implemented classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_all_21_ldst_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        ldst_classes = tuple(
            sorted(ic for ic, ec in spec.baseline_classes.items() if ec.top_group == "ldst")
        )
        self.assertEqual(len(ldst_classes), 21)
        report = audit_classes(
            spec,
            classes=ldst_classes,
            implemented_classes=IMPLEMENTED_CLASSES,
            fp_ldst_implemented=True,
        )
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in 21 ldst classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_scalar_fp_9_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        report = audit_classes(
            spec,
            classes=sorted(SCALAR_FP_CLASSES),
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), 9)
        self.assertGreater(report.total_probes, 400)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in 9 scalar FP classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_advsimd_vec_core_6_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        report = audit_classes(
            spec,
            classes=sorted(ADVSIMD_VEC_CORE_CLASSES),
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), 6)
        self.assertGreater(report.total_probes, 500)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in 6 AdvSIMD vector core classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_advsimd_vec_lane_8_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        report = audit_classes(
            spec,
            classes=sorted(ADVSIMD_VEC_LANE_CLASSES),
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), 8)
        self.assertGreater(report.total_probes, 250)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in 8 AdvSIMD vector lane classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_advsimd_vec_all_14_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        vec_14 = tuple(sorted((*ADVSIMD_VEC_CORE_CLASSES, *ADVSIMD_VEC_LANE_CLASSES)))
        self.assertEqual(len(vec_14), 14)
        report = audit_classes(
            spec,
            classes=vec_14,
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), 14)
        self.assertGreater(report.total_probes, 800)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in all 14 AdvSIMD vector classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_advsimd_scalar_10_classes_zero_unexpected_discrepancies(self) -> None:
        spec = self._require_spec()
        self.assertEqual(len(ADVSIMD_SCALAR_CLASSES), 10)
        report = audit_classes(
            spec,
            classes=sorted(ADVSIMD_SCALAR_CLASSES),
            implemented_classes=IMPLEMENTED_CLASSES,
        )
        self.assertEqual(len(report.audited_classes), 10)
        self.assertGreater(report.total_probes, 350)
        self.assertEqual(
            report.unexpected_discrepancies,
            (),
            "Unexpected discrepancies in 10 AdvSIMD scalar classes:\n"
            + "\n".join(str(d) for d in report.unexpected_discrepancies),
        )
        self.assertTrue(report.passed)

    def test_live_audit_all_82_baseline_classes_cli_passes(self) -> None:
        spec = self._require_spec()
        self.assertEqual(len(IMPLEMENTED_CLASSES), 82)
        self.assertEqual(IMPLEMENTED_CLASSES, frozenset(spec.baseline_classes.keys()))
        rc = audit_main(["--xml-dir", str(self.xml_dir), "--all"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
