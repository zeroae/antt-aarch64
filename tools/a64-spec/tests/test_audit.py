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
    AllowlistEntry,
    AuditProbe,
    DecodeTag,
    _lookup_allowlist,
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
from xml_parser import (  # noqa: E402
    BitConstraint,
    EncodingClass,
    EncodingEntry,
    SpecIndex,
    parse_spec,
)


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
        # Every allowlist entry must specify an expected actual DecodeTag and a non-empty reason
        self.assertLessEqual(len(ASL_ALLOWLIST), 25)
        for key, entry in ASL_ALLOWLIST.items():
            self.assertIsInstance(key, tuple)
            self.assertEqual(len(key), 3)
            self.assertIsInstance(entry, AllowlistEntry)
            self.assertIsInstance(entry.expected_actual, DecodeTag)
            self.assertTrue(entry.reason.strip(), f"Empty reason for allowlist key {key}")

    def test_allowlist_requires_matching_actual_decode_tag(self) -> None:
        # Build a self-contained synthetic SpecIndex with both an exact allowlist entry
        # (ldst_regoff/PRFM_P_ldst_regoff neg_constraint) and a wildcard allowlist entry
        # (pstate/*/non_baseline) so this test always runs even without cached Arm XML.
        prfm_entry = EncodingEntry(
            encname="PRFM_P_ldst_regoff",
            iclass="ldst_regoff",
            top_group="ldst",
            iformid="prfm_reg",
            iformfile="prfm_reg.xml",
            label="PRFM",
            fixed_mask=0xFFE0_0C00,
            fixed_value=0xF8A0_0800,
            constraints=(
                BitConstraint(
                    field_name="Rt",
                    lo=0,
                    width=5,
                    mask=0b11000,
                    value=0b11000,
                    raw="!= 11xxx",
                ),
            ),
            features=frozenset(),
            all_feature_variants=("",),
            in_baseline=True,
            is_crypto=False,
            is_unallocated=False,
            is_undef=False,
            is_reserved_nop_hint=False,
            asl_extra_features=frozenset(),
            has_asl_decode_checks=False,
            row_index=0,
        )
        cfinv_entry = EncodingEntry(
            encname="CFINV_M_pstate",
            iclass="pstate",
            top_group="control",
            iformid="cfinv",
            iformfile="cfinv.xml",
            label="CFINV",
            fixed_mask=0xFFFF_FFFF,
            fixed_value=0xD500_401F,
            constraints=(),
            features=frozenset(),
            all_feature_variants=("FEAT_FlagM",),
            in_baseline=False,
            is_crypto=False,
            is_unallocated=False,
            is_undef=False,
            is_reserved_nop_hint=False,
            asl_extra_features=frozenset(),
            has_asl_decode_checks=False,
            row_index=0,
        )
        synthetic_spec = SpecIndex(
            xml_dir=Path("/nonexistent"),
            classes={
                "ldst_regoff": EncodingClass(
                    iclass="ldst_regoff",
                    top_group="ldst",
                    title="Load/store register (register offset)",
                    class_mask=0,
                    class_value=0,
                    class_constraints=(),
                    fields=(),
                    entries=(prfm_entry,),
                ),
                "pstate": EncodingClass(
                    iclass="pstate",
                    top_group="control",
                    title="PSTATE",
                    class_mask=0,
                    class_value=0,
                    class_constraints=(),
                    fields=(),
                    entries=(cfinv_entry,),
                ),
            },
        )
        impl = frozenset({"ldst_regoff", "pstate"})

        # Returning the expected actual tag (OK) for both allowlisted discrepancies passes
        # and records both as allowlisted.
        def eval_matching_allowlist(ps: list[AuditProbe]) -> list[DecodeTag]:
            return [
                DecodeTag.OK if p.kind in ("neg_constraint", "non_baseline") else p.expected
                for p in ps
            ]

        ok_report = audit_classes(
            synthetic_spec,
            classes=("ldst_regoff", "pstate"),
            implemented_classes=impl,
            evaluator=eval_matching_allowlist,
        )
        self.assertTrue(ok_report.passed)
        self.assertEqual(ok_report.unexpected_discrepancies, ())
        self.assertEqual(len(ok_report.allowlisted_discrepancies), 2)
        self.assertEqual(
            {(d.probe.iclass, d.probe.encname, d.probe.kind, d.actual) for d in ok_report.allowlisted_discrepancies},
            {
                ("ldst_regoff", "PRFM_P_ldst_regoff", "neg_constraint", DecodeTag.OK),
                ("pstate", "CFINV_M_pstate", "non_baseline", DecodeTag.OK),
            },
        )

        # Returning a different actual tag (UNMODELLED) must NOT be allowlisted and must fail.
        def eval_regressed_to_unmodelled(ps: list[AuditProbe]) -> list[DecodeTag]:
            return [
                DecodeTag.UNMODELLED if p.kind in ("neg_constraint", "non_baseline") else p.expected
                for p in ps
            ]

        bad_report = audit_classes(
            synthetic_spec,
            classes=("ldst_regoff", "pstate"),
            implemented_classes=impl,
            evaluator=eval_regressed_to_unmodelled,
        )
        self.assertFalse(bad_report.passed)
        self.assertEqual(bad_report.allowlisted_discrepancies, ())
        self.assertEqual(len(bad_report.unexpected_discrepancies), 2)
        self.assertEqual(
            {(d.probe.iclass, d.probe.encname, d.probe.kind, d.actual) for d in bad_report.unexpected_discrepancies},
            {
                ("ldst_regoff", "PRFM_P_ldst_regoff", "neg_constraint", DecodeTag.UNMODELLED),
                ("pstate", "CFINV_M_pstate", "non_baseline", DecodeTag.UNMODELLED),
            },
        )

        # Direct check on _lookup_allowlist(probe, actual) for both matching and mismatching tags.
        probe_exact = AuditProbe(
            iclass="ldst_regoff",
            encname="PRFM_P_ldst_regoff",
            kind="neg_constraint",
            config_name="full",
            word=0xF8A0_485A,
            expected=DecodeTag.UNDEFINED,
        )
        self.assertIsNotNone(_lookup_allowlist(probe_exact, DecodeTag.OK))
        self.assertIsNone(_lookup_allowlist(probe_exact, DecodeTag.UNMODELLED))
        self.assertIsNone(_lookup_allowlist(probe_exact, DecodeTag.UNDEFINED))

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
