"""Unit and integration tests for tools/a64-spec/xml_parser.py."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TESTS_DIR = Path(__file__).resolve().parent
TOOL_DIR = TESTS_DIR.parent
for p in (TOOL_DIR, TESTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from live_spec import require_live_spec  # noqa: E402
from manifest import (  # noqa: E402
    DEFAULT_MANIFEST,
    FP_SIMD_TABLE_CLASSES,
    IMPLEMENTED_45_CLASSES,
)
from xml_parser import (  # noqa: E402
    BitConstraint,
    feature_expr_in_baseline,
    parse_bit_pattern,
    parse_constraint,
    parse_spec,
)


SYNTH_ENCODINGINDEX = """\
<encodingindex>
  <hierarchy>
    <node groupname="dpimm">
      <node iclass="addsub_imm"/>
    </node>
    <node groupname="simd_dp">
      <node iclass="floatdp2"/>
      <node iclass="asimddiff"/>
      <node iclass="cryptoaes"/>
    </node>
    <node groupname="sve">
      <node iclass="sve_int_bin_cons_arit_0"/>
    </node>
  </hierarchy>

  <iclass_sect id="addsub_imm" title="Add/subtract (immediate)">
    <regdiagram form="32">
      <box hibit="31" name="sf"><c/></box>
      <box hibit="30" name="op"><c/></box>
      <box hibit="29" name="S"><c/></box>
      <box hibit="28" width="6"><c>1</c><c>0</c><c>0</c><c>0</c><c>1</c><c>0</c></box>
      <box hibit="22" name="sh"><c/></box>
      <box hibit="21" width="12" name="imm12"><c colspan="12"/></box>
      <box hibit="9" width="5" name="Rn"><c colspan="5"/></box>
      <box hibit="4" width="5" name="Rd"><c colspan="5"/></box>
    </regdiagram>
    <instructiontable iclass="addsub_imm">
      <thead>
        <tr id="heading2">
          <th class="bitfields">sf</th>
          <th class="bitfields">op</th>
          <th class="bitfields">S</th>
        </tr>
      </thead>
      <tbody>
        <tr class="instructiontable" encname="ADD_64_addsub_imm" iformfile="add_addsub_imm.xml" label="64-bit">
          <td class="bitfield" bitwidth="1">1</td>
          <td class="bitfield" bitwidth="1">0</td>
          <td class="bitfield" bitwidth="1">0</td>
          <td class="iformname" iformid="ADD_addsub_imm">ADD (immediate)</td>
        </tr>
        <tr class="instructiontable" encname="UNALLOCATED_test" unallocated="1">
          <td class="bitfield" bitwidth="1">1</td>
          <td class="bitfield" bitwidth="1">1</td>
          <td class="bitfield" bitwidth="1">1</td>
        </tr>
      </tbody>
    </instructiontable>
  </iclass_sect>

  <iclass_sect id="floatdp2" title="Floating-point data-processing (2 source)">
    <regdiagram form="32">
      <box hibit="31" width="3"><c>0</c><c>0</c><c>0</c></box>
      <box hibit="28" width="5"><c>1</c><c>1</c><c>1</c><c>1</c><c>0</c></box>
      <box hibit="23" width="2" name="ftype"><c colspan="2"/></box>
      <box hibit="21"><c>1</c></box>
      <box hibit="20" width="5" name="Rm"><c colspan="5"/></box>
      <box hibit="15" width="4" name="opcode"><c colspan="4"/></box>
      <box hibit="11" width="2"><c>1</c><c>0</c></box>
      <box hibit="9" width="5" name="Rn"><c colspan="5"/></box>
      <box hibit="4" width="5" name="Rd"><c colspan="5"/></box>
    </regdiagram>
    <instructiontable iclass="floatdp2">
      <thead>
        <tr id="heading2">
          <th class="bitfields">ftype</th>
          <th class="bitfields">opcode</th>
        </tr>
      </thead>
      <tbody>
        <tr class="instructiontable" encname="FADD_H_floatdp2" iformfile="fadd_float.xml" label="Half-precision">
          <td class="bitfield" bitwidth="2">11</td>
          <td class="bitfield" bitwidth="4">0010</td>
          <td class="iformname" iformid="FADD_float">FADD (scalar)</td>
        </tr>
        <tr class="instructiontable" encname="FADD_S_floatdp2" iformfile="fadd_float.xml" label="Single-precision">
          <td class="bitfield" bitwidth="2">00</td>
          <td class="bitfield" bitwidth="4">0010</td>
          <td class="iformname" iformid="FADD_float">FADD (scalar)</td>
        </tr>
        <tr class="instructiontable" encname="FUTURE_floatdp2" iformfile="future_fp.xml" label="Future">
          <td class="bitfield" bitwidth="2">10</td>
          <td class="bitfield" bitwidth="4">!= xx10</td>
          <td class="iformname" iformid="FUTURE_fp">FUTURE</td>
        </tr>
      </tbody>
    </instructiontable>
  </iclass_sect>

  <iclass_sect id="asimddiff" title="Advanced SIMD three different">
    <regdiagram form="32">
      <box hibit="31"><c>0</c></box>
      <box hibit="30" name="Q"><c/></box>
      <box hibit="29" name="U"><c/></box>
      <box hibit="28" width="5"><c>0</c><c>1</c><c>1</c><c>1</c><c>0</c></box>
      <box hibit="23" width="2" name="size"><c colspan="2"/></box>
      <box hibit="21"><c>1</c></box>
      <box hibit="20" width="5" name="Rm"><c colspan="5"/></box>
      <box hibit="15" width="4" name="opcode"><c colspan="4"/></box>
      <box hibit="11" width="2"><c>0</c><c>0</c></box>
      <box hibit="9" width="5" name="Rn"><c colspan="5"/></box>
      <box hibit="4" width="5" name="Rd"><c colspan="5"/></box>
    </regdiagram>
    <instructiontable iclass="asimddiff">
      <thead>
        <tr id="heading2">
          <th class="bitfields">U</th>
          <th class="bitfields">size</th>
          <th class="bitfields">opcode</th>
        </tr>
      </thead>
      <tbody>
        <tr class="instructiontable" encname="PMULL_asimddiff_L" iformfile="pmull_advsimd.xml" label="PMULL">
          <td class="bitfield" bitwidth="1">0</td>
          <td class="bitfield" bitwidth="2"></td>
          <td class="bitfield" bitwidth="4">1110</td>
          <td class="iformname" iformid="PMULL_advsimd">PMULL</td>
        </tr>
      </tbody>
    </instructiontable>
  </iclass_sect>

  <iclass_sect id="cryptoaes" title="Cryptographic AES">
    <regdiagram form="32">
      <box hibit="31" width="15"><c>0</c><c>1</c><c>0</c><c>0</c><c>1</c><c>1</c><c>1</c><c>0</c><c>0</c><c>0</c><c>1</c><c>0</c><c>1</c><c>0</c><c>0</c></box>
      <box hibit="16" width="5" name="opcode"><c colspan="5"/></box>
      <box hibit="11" width="2"><c>1</c><c>0</c></box>
      <box hibit="9" width="5" name="Rn"><c colspan="5"/></box>
      <box hibit="4" width="5" name="Rd"><c colspan="5"/></box>
    </regdiagram>
    <instructiontable iclass="cryptoaes">
      <thead>
        <tr id="heading2">
          <th class="bitfields">opcode</th>
        </tr>
      </thead>
      <tbody>
        <tr class="instructiontable" encname="AESE_B_cryptoaes" iformfile="aese.xml" label="AESE">
          <td class="bitfield" bitwidth="5">00100</td>
          <td class="iformname" iformid="AESE_cryptoaes">AESE</td>
        </tr>
      </tbody>
    </instructiontable>
  </iclass_sect>
</encodingindex>
"""

SYNTH_FILES = {
    "encodingindex.xml": SYNTH_ENCODINGINDEX,
    "add_addsub_imm.xml": """\
<instructionsection>
  <classes><iclass id="i1">
    <encoding name="ADD_64_addsub_imm"/>
  </iclass></classes>
</instructionsection>
""",
    "fadd_float.xml": """\
<instructionsection>
  <classes><iclass id="i1">
    <encoding name="FADD_H_floatdp2">
      <arch_variants><arch_variant feature="FEAT_FP16" name="v8Ap2"/></arch_variants>
    </encoding>
    <encoding name="FADD_S_floatdp2">
      <arch_variants><arch_variant feature="FEAT_FP" name="v8Ap0"/></arch_variants>
    </encoding>
    <ps_section><ps><pstext>
      if !IsFeatureImplemented(FEAT_FP) then EndOfDecode(Decode_UNDEF); end;
      if ftype == '11' &amp;&amp; !IsFeatureImplemented(FEAT_FP16) then EndOfDecode(Decode_UNDEF); end;
    </pstext></ps></ps_section>
  </iclass></classes>
</instructionsection>
""",
    "future_fp.xml": """\
<instructionsection>
  <classes><iclass id="i1">
    <arch_variants><arch_variant feature="FEAT_FP8" name="v9Ap5"/></arch_variants>
    <encoding name="FUTURE_floatdp2"/>
  </iclass></classes>
</instructionsection>
""",
    "pmull_advsimd.xml": """\
<instructionsection>
  <classes><iclass id="i1">
    <arch_variants><arch_variant feature="FEAT_AdvSIMD" name="v8Ap0"/></arch_variants>
    <encoding name="PMULL_asimddiff_L"/>
    <ps_section><ps><pstext>
      if !IsFeatureImplemented(FEAT_AdvSIMD) then EndOfDecode(Decode_UNDEF); end;
      if size == '01' || size == '10' then EndOfDecode(Decode_UNDEF); end;
      if size == '11' &amp;&amp; !IsFeatureImplemented(FEAT_PMULL) then EndOfDecode(Decode_UNDEF); end;
    </pstext></ps></ps_section>
  </iclass></classes>
</instructionsection>
""",
    "aese.xml": """\
<instructionsection>
  <classes><iclass id="i1">
    <arch_variants><arch_variant feature="FEAT_AES" name="v8Ap0"/></arch_variants>
    <encoding name="AESE_B_cryptoaes"/>
  </iclass></classes>
</instructionsection>
""",
}


def write_synthetic_spec(xml_dir: Path) -> None:
    for name, content in SYNTH_FILES.items():
        (xml_dir / name).write_text(content, encoding="utf-8")


class XmlParserTests(unittest.TestCase):
    def test_parse_bit_pattern_and_constraints(self) -> None:
        self.assertEqual(parse_bit_pattern("10x0", 4), (0b1101, 0b1000))
        c1 = parse_constraint("!= 11111", "Rt", 0, 5)
        self.assertEqual(c1, BitConstraint("Rt", 0, 5, 0b11111, 0b11111, "!= 11111"))
        self.assertTrue(c1.is_violated(0x0000001F))
        self.assertFalse(c1.is_violated(0x0000001E))

        c2 = parse_constraint("!= xx10", "opcode", 12, 4)
        self.assertEqual(c2.mask, 0b0011)
        self.assertEqual(c2.value, 0b0010)
        self.assertTrue(c2.is_violated(0b1110 << 12))
        self.assertTrue(c2.is_violated(0b0010 << 12))
        self.assertFalse(c2.is_violated(0b0011 << 12))

    def test_feature_expr_baseline_filter(self) -> None:
        self.assertTrue(feature_expr_in_baseline(""))
        self.assertTrue(feature_expr_in_baseline("FEAT_LSE"))
        self.assertTrue(feature_expr_in_baseline("FEAT_FP"))
        self.assertTrue(feature_expr_in_baseline("FEAT_FP16"))
        self.assertTrue(feature_expr_in_baseline("FEAT_AdvSIMD && FEAT_FP16"))
        self.assertTrue(feature_expr_in_baseline("FEAT_RDM"))
        self.assertFalse(feature_expr_in_baseline("FEAT_AES"))
        self.assertFalse(feature_expr_in_baseline("FEAT_PMULL"))
        self.assertFalse(feature_expr_in_baseline("FEAT_SHA256"))
        self.assertFalse(feature_expr_in_baseline("FEAT_PAuth"))
        self.assertFalse(feature_expr_in_baseline("FEAT_AdvSIMD && FEAT_FAMINMAX"))

    def test_parse_synthetic_spec_masks_features_constraints_and_crypto(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            write_synthetic_spec(d)
            spec = parse_spec(d)

        # SVE is excluded
        self.assertNotIn("sve_int_bin_cons_arit_0", spec.classes)
        # Baseline classes exclude cryptoaes
        self.assertIn("addsub_imm", spec.baseline_classes)
        self.assertIn("floatdp2", spec.baseline_classes)
        self.assertIn("asimddiff", spec.baseline_classes)
        self.assertNotIn("cryptoaes", spec.baseline_classes)
        self.assertTrue(spec.classes["cryptoaes"].entries[0].is_crypto)

        # ADD X0, X1, #1 == 0x91000420 matches ADD_64_addsub_imm
        add64 = spec.classes["addsub_imm"].baseline_entries[0]
        self.assertEqual(add64.encname, "ADD_64_addsub_imm")
        self.assertTrue(add64.matches_word(0x91000420))
        self.assertFalse(add64.matches_word(0x11000420))  # sf=0
        self.assertEqual(len(spec.classes["addsub_imm"].unallocated_entries), 1)

        # FADD_H requires FEAT_FP + FEAT_FP16; FUTURE_floatdp2 is excluded and keeps != xx10
        f2 = spec.classes["floatdp2"]
        by_name = {e.encname: e for e in f2.entries}
        self.assertEqual(by_name["FADD_H_floatdp2"].features, frozenset({"FEAT_FP", "FEAT_FP16"}))
        self.assertTrue(by_name["FADD_H_floatdp2"].matches_word(0x1EE22820))
        self.assertEqual(by_name["FADD_S_floatdp2"].features, frozenset({"FEAT_FP"}))
        self.assertFalse(by_name["FUTURE_floatdp2"].in_baseline)
        self.assertEqual(len(by_name["FUTURE_floatdp2"].constraints), 1)
        self.assertEqual(by_name["FUTURE_floatdp2"].constraints[0].raw, "!= xx10")

        # PMULL_asimddiff_L: base 8-bit size=00 stays in baseline, 64-bit size=11 (FEAT_PMULL) excluded
        pmull = spec.classes["asimddiff"].baseline_entries[0]
        self.assertEqual(pmull.encname, "PMULL_asimddiff_L")
        self.assertIn("FEAT_PMULL", pmull.asl_extra_features)
        # size[23:22] must be narrowed to 00 in baseline mask
        self.assertEqual((pmull.fixed_mask >> 22) & 0b11, 0b11)
        self.assertEqual((pmull.fixed_value >> 22) & 0b11, 0b00)

    def test_live_spec_uses_environment_cache_and_skips_missing_xml(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"A64_SPEC_CACHE_DIR": td}):
            with self.assertRaisesRegex(unittest.SkipTest, "ISA_A64_xml"):
                require_live_spec()

            xml_dir = Path(td) / "extracted" / DEFAULT_MANIFEST.extracted_subdir
            xml_dir.mkdir(parents=True)
            write_synthetic_spec(xml_dir)
            try:
                spec = require_live_spec()
            except unittest.SkipTest as error:
                self.fail(f"Skipped cached XML: {error}")
            self.assertEqual(spec.xml_dir, xml_dir.resolve())

    def test_parse_live_2026_06_xml_baseline_classes(self) -> None:
        spec = require_live_spec()
        # 80 base+LSE+FP+FP16+AdvSIMD+CRC32 classes + 2 FEAT_RDM classes = 82 baseline classes
        self.assertEqual(len(spec.baseline_classes), 82)
        self.assertTrue(IMPLEMENTED_45_CLASSES.issubset(set(spec.baseline_classes)))
        self.assertTrue(set(FP_SIMD_TABLE_CLASSES).issubset(set(spec.baseline_classes)))
        # Ensure zero crypto classes leak into baseline_classes
        for ic in spec.baseline_classes:
            self.assertFalse(ic.startswith("crypto"), f"Crypto class leaked: {ic}")
        # Verify known-good encodings from Arm ARM
        add64 = [
            e
            for e in spec.classes["addsub_imm"].baseline_entries
            if e.encname == "ADD_64_addsub_imm"
        ][0]
        self.assertTrue(add64.matches_word(0x91000420))
        fadd_h = [
            e
            for e in spec.classes["floatdp2"].baseline_entries
            if e.encname == "FADD_H_floatdp2"
        ][0]
        self.assertEqual(fadd_h.features, frozenset({"FEAT_FP", "FEAT_FP16"}))
        self.assertTrue(fadd_h.matches_word(0x1EE22820))
        # Verify SQRDMLAH (FEAT_RDM) in asimdsame2 requires FEAT_AdvSIMD + FEAT_RDM
        rdm = [
            e
            for e in spec.classes["asimdsame2"].baseline_entries
            if e.encname == "SQRDMLAH_asimdsame2_only"
        ][0]
        self.assertEqual(rdm.features, frozenset({"FEAT_AdvSIMD", "FEAT_RDM"}))


if __name__ == "__main__":
    unittest.main()
