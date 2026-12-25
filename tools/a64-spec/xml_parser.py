"""Deterministic parser for Arm ISA_A64_xml (2026-06) encodingindex and per-instruction XMLs.

Extracts flat 32-bit bitmasks, fixed opcode bits, flat `!=` negative constraints,
architectural feature tags, unallocated rows, and ASL decode metadata across all
non-SVE/SME A64 Encoding Classes, filtered strictly to our ARMv8.2-A + FEAT_LSE +
FEAT_FP + optional FEAT_FP16 + FEAT_AdvSIMD + FEAT_CRC32 + FEAT_RDM baseline.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from manifest import (  # noqa: E402
    BASELINE_FEATURE_ATOMS,
    BASELINE_TOP_GROUPS,
    EXCLUDED_CRYPTO_FEATURES,
)

_ASL_FEAT_RE = re.compile(r"IsFeatureImplemented\((FEAT_[A-Za-z0-9_]+)\)")
_ASL_UNDEF_RE = re.compile(r"(?:EndOfDecode\(Decode_UNDEF\)|UnallocatedEncoding\(\))")


@dataclass(frozen=True)
class BitConstraint:
    """Flat `!= <pattern>` negative bit constraint on `[lo + width - 1 : lo]`."""

    field_name: str
    lo: int
    width: int
    mask: int
    value: int
    raw: str

    def word_mask(self) -> int:
        return self.mask << self.lo

    def word_value(self) -> int:
        return self.value << self.lo

    def is_violated(self, word: int) -> bool:
        field_val = (word >> self.lo) & ((1 << self.width) - 1)
        return (field_val & self.mask) == self.value


@dataclass(frozen=True)
class FieldBox:
    """One `<box>` field inside a 32-bit `<regdiagram>`."""

    name: str
    hi: int
    lo: int
    width: int
    fixed_mask: int
    fixed_value: int
    constraints: tuple[BitConstraint, ...]
    should_be_mask: int = 0
    should_be_value: int = 0


@dataclass(frozen=True)
class EncodingEntry:
    """One encoding row inside an Encoding Class (`iclass_sect`)."""

    encname: str
    iclass: str
    top_group: str
    iformid: str
    iformfile: str
    label: str
    fixed_mask: int
    fixed_value: int
    constraints: tuple[BitConstraint, ...]
    features: frozenset[str]
    all_feature_variants: tuple[str, ...]
    in_baseline: bool
    is_crypto: bool
    is_unallocated: bool
    is_undef: bool
    is_reserved_nop_hint: bool
    asl_extra_features: frozenset[str]
    has_asl_decode_checks: bool
    row_index: int
    should_be_mask: int = 0
    should_be_value: int = 0

    def matches_word(self, word: int) -> bool:
        if (word & self.fixed_mask) != self.fixed_value:
            return False
        for c in self.constraints:
            if c.is_violated(word):
                return False
        return True


@dataclass(frozen=True)
class EncodingClass:
    """One level-2 A64 Encoding Class (`iclass_sect`) with its rows and bit layout."""

    iclass: str
    top_group: str
    title: str
    class_mask: int
    class_value: int
    class_constraints: tuple[BitConstraint, ...]
    fields: tuple[FieldBox, ...]
    entries: tuple[EncodingEntry, ...]

    @property
    def baseline_entries(self) -> tuple[EncodingEntry, ...]:
        return tuple(e for e in self.entries if e.in_baseline)

    @property
    def unallocated_entries(self) -> tuple[EncodingEntry, ...]:
        return tuple(e for e in self.entries if e.is_unallocated or e.is_undef)

    @property
    def non_baseline_entries(self) -> tuple[EncodingEntry, ...]:
        return tuple(
            e
            for e in self.entries
            if not e.in_baseline
            and not e.is_unallocated
            and not e.is_undef
            and not e.is_reserved_nop_hint
        )


@dataclass(frozen=True)
class SpecIndex:
    """Parsed ARMv8.2-A non-SVE/SME A64 specification index."""

    xml_dir: Path
    classes: dict[str, EncodingClass]

    @property
    def baseline_classes(self) -> dict[str, EncodingClass]:
        return {k: v for k, v in self.classes.items() if v.baseline_entries}


def parse_bit_pattern(pat: str, width: int) -> tuple[int, int]:
    """Parse a bit string of `'0'`, `'1'`, `'x'` of length `width` into `(mask, value)`."""
    s = pat.strip()
    if len(s) != width:
        raise ValueError(f"Bit pattern {pat!r} length {len(s)} != expected width {width}")
    mask = 0
    value = 0
    for ch in s:
        mask <<= 1
        value <<= 1
        if ch == "0":
            mask |= 1
        elif ch == "1":
            mask |= 1
            value |= 1
        elif ch in ("x", "X", "_"):
            pass
        else:
            raise ValueError(f"Unsupported bit character {ch!r} in pattern {pat!r}")
    return mask, value


def parse_constraint(raw: str, field_name: str, lo: int, width: int) -> BitConstraint:
    """Parse a flat `!= <pattern>` constraint string into a `BitConstraint`."""
    text = raw.strip()
    if not text.startswith("!="):
        raise ValueError(f"Expected '!=' constraint, got {raw!r}")
    pat = text[2:].strip()
    mask, value = parse_bit_pattern(pat, width)
    return BitConstraint(
        field_name=field_name,
        lo=lo,
        width=width,
        mask=mask,
        value=value,
        raw=text,
    )


def parse_feature_atoms(expr: str) -> frozenset[str]:
    """Split an `<arch_variant feature="...">` expression into feature atom names."""
    s = expr.strip()
    if not s:
        return frozenset()
    atoms: set[str] = set()
    for part in s.split("&&"):
        p = part.strip()
        if p:
            atoms.add(p)
    return frozenset(atoms)


def feature_expr_in_baseline(expr: str) -> bool:
    """Return True iff every feature atom in `expr` is inside our ARMv8.2-A baseline."""
    s = expr.strip()
    if not s:
        return True
    if "||" in s:
        return any(feature_expr_in_baseline(branch) for branch in s.split("||"))
    atoms = parse_feature_atoms(s)
    return all(a in BASELINE_FEATURE_ATOMS for a in atoms)


def feature_expr_is_crypto(expr: str) -> bool:
    atoms = parse_feature_atoms(expr)
    return any(a in EXCLUDED_CRYPTO_FEATURES for a in atoms)


def _normalize_baseline_features(
    raw_atoms: frozenset[str],
    top_group: str,
    iclass: str,
    asl_feats: frozenset[str],
) -> frozenset[str]:
    """Normalize required `DecodeConfig` features for a baseline encoding."""
    feats = set(raw_atoms)
    # Scalar FP FP16 encodings require both FEAT_FP and FEAT_FP16.
    if "FEAT_FP16" in feats and "FEAT_AdvSIMD" not in feats and top_group == "simd_dp":
        if iclass.startswith("float"):
            feats.add("FEAT_FP")
        else:
            feats.add("FEAT_AdvSIMD")
    # FEAT_RDM encodings live inside AdvSIMD and require cfg.advsimd && cfg.rdm.
    if "FEAT_RDM" in feats:
        feats.add("FEAT_AdvSIMD")
    # Also incorporate explicit baseline ASL feature prerequisites (e.g., FEAT_FP on FADD_H).
    for af in asl_feats:
        if af in ("FEAT_FP", "FEAT_AdvSIMD") and af not in feats:
            if top_group == "simd_dp" and (
                (af == "FEAT_FP" and iclass.startswith("float"))
                or (af == "FEAT_AdvSIMD" and not iclass.startswith("float"))
            ):
                feats.add(af)
    return frozenset(feats)


def _parse_regdiagram_box(
    box: ET.Element,
) -> tuple[FieldBox, int, int, list[BitConstraint], int, int]:
    hi = int(box.attrib["hibit"])
    width = int(box.attrib.get("width", "1"))
    lo = hi - width + 1
    name = box.attrib.get("name", "")
    cells = box.findall("c")

    box_mask = 0
    box_val = 0
    sb_mask = 0
    sb_val = 0
    constraints: list[BitConstraint] = []

    if len(cells) == 1:
        txt = (cells[0].text or "").strip()
        if txt.startswith("!="):
            constraints.append(parse_constraint(txt, name or f"b{hi}_{lo}", lo, width))
        elif txt in ("(0)", "(1)") and width == 1:
            sb_mask = 1 << lo
            sb_val = (1 if txt == "(1)" else 0) << lo
        elif txt and len(txt) == width and all(ch in "01xX" for ch in txt):
            m, v = parse_bit_pattern(txt, width)
            box_mask = m << lo
            box_val = v << lo
        elif width == 1 and txt in ("0", "1"):
            box_mask = 1 << lo
            box_val = (1 if txt == "1" else 0) << lo
    else:
        pos = hi
        for c in cells:
            span = int(c.attrib.get("colspan", "1"))
            txt = (c.text or "").strip()
            cell_lo = pos - span + 1
            if txt.startswith("!="):
                constraints.append(
                    parse_constraint(txt, name or f"b{pos}_{cell_lo}", cell_lo, span)
                )
            elif span == 1 and txt in ("(0)", "(1)"):
                sb_mask |= 1 << pos
                if txt == "(1)":
                    sb_val |= 1 << pos
            elif span == 1 and txt in ("0", "1"):
                box_mask |= 1 << pos
                if txt == "1":
                    box_val |= 1 << pos
            elif txt and len(txt) == span and all(ch in "01xX" for ch in txt):
                m, v = parse_bit_pattern(txt, span)
                box_mask |= m << cell_lo
                box_val |= v << cell_lo
            pos -= span

    fb = FieldBox(
        name=name,
        hi=hi,
        lo=lo,
        width=width,
        fixed_mask=box_mask,
        fixed_value=box_val,
        constraints=tuple(constraints),
        should_be_mask=sb_mask,
        should_be_value=sb_val,
    )
    return fb, box_mask, box_val, constraints, sb_mask, sb_val


def _extract_arch_variants(el: ET.Element | None) -> list[str]:
    if el is None:
        return []
    avs = el.find("arch_variants")
    if avs is None:
        return []
    return [av.attrib.get("feature", "").strip() for av in avs.findall("arch_variant")]


def _parse_encoding_xml_metadata(
    doc: ET.Element,
    encname: str,
) -> tuple[list[str], int, int, list[BitConstraint], int, int, frozenset[str], bool]:
    """Extract arch_variants, per-encoding fixed/should_be bits/`!=` boxes, and ASL metadata."""
    enc_el: ET.Element | None = None
    iclass_el: ET.Element | None = None
    for ic in doc.findall(".//iclass"):
        for enc in ic.findall("encoding"):
            if enc.attrib.get("name") == encname:
                enc_el = enc
                iclass_el = ic
                break
        if enc_el is not None:
            break

    variants = _extract_arch_variants(enc_el)
    if not variants:
        variants = _extract_arch_variants(iclass_el)
    if not variants:
        variants = [""]

    extra_mask = 0
    extra_val = 0
    extra_sb_mask = 0
    extra_sb_val = 0
    extra_constraints: list[BitConstraint] = []

    # Also capture `(0)`/`(1)` should-be bits from the iclass `<regdiagram>` (e.g. Rs/Rt2 = (1)^5
    # in LDXR/STXR/LDAR/STLR/LDLAR/STLLR).
    if iclass_el is not None:
        ic_diag = iclass_el.find("regdiagram")
        if ic_diag is not None:
            for box in ic_diag.findall("box"):
                _, _, _, _, sbm, sbv = _parse_regdiagram_box(box)
                extra_sb_mask |= sbm
                extra_sb_val = (extra_sb_val & ~sbm) | sbv

    if enc_el is not None:
        for box in enc_el.findall("box"):
            _, bm, bv, bcs, sbm, sbv = _parse_regdiagram_box(box)
            extra_mask |= bm
            extra_val = (extra_val & ~bm) | bv
            extra_sb_mask |= sbm
            extra_sb_val = (extra_sb_val & ~sbm) | sbv
            extra_constraints.extend(bcs)

    asl_feats: set[str] = set()
    has_asl_undef = False
    if iclass_el is not None:
        for ps in iclass_el.findall("./ps_section/ps"):
            txt = "".join(ps.itertext())
            asl_feats.update(_ASL_FEAT_RE.findall(txt))
            if _ASL_UNDEF_RE.search(txt):
                has_asl_undef = True

    return (
        variants,
        extra_mask,
        extra_val,
        extra_constraints,
        extra_sb_mask,
        extra_sb_val,
        frozenset(asl_feats),
        has_asl_undef,
    )


def _apply_baseline_subencoding_narrowing(
    encname: str,
    fixed_mask: int,
    fixed_value: int,
) -> tuple[int, int]:
    """Narrow mixed baseline/excluded encodings whose exclusion lives in ASL decode bodies.

    Specifically: `PMULL_asimddiff_L` uses `size == '00'` for baseline 8-bit `FEAT_AdvSIMD`
    and `size == '11'` for optional crypto 64-bit `FEAT_PMULL` (with `01`/`10` UNDEF).
    Per ADR-0001-003 and Spec #19, baseline tables include only 8-bit `PMULL` (`size == 00`).
    """
    if encname == "PMULL_asimddiff_L":
        size_mask = 0b11 << 22
        fixed_mask |= size_mask
        fixed_value &= ~size_mask
    return fixed_mask, fixed_value


def parse_spec(xml_dir: Path) -> SpecIndex:
    """Parse `encodingindex.xml` and all referenced per-instruction XMLs in `xml_dir`."""
    index_path = xml_dir / "encodingindex.xml"
    if not index_path.is_file():
        raise FileNotFoundError(f"encodingindex.xml not found in {xml_dir}")

    root = ET.parse(index_path).getroot()
    hier = root.find("hierarchy")
    if hier is None:
        raise ValueError(f"Missing <hierarchy> element in {index_path}")

    iclass_to_group: dict[str, str] = {}
    for top_node in hier.findall("node"):
        gname = top_node.attrib.get("groupname")
        if gname not in BASELINE_TOP_GROUPS:
            continue

        def walk(node: ET.Element, group: str) -> None:
            ic = node.attrib.get("iclass")
            if ic and not ic.startswith("UNALLOCATED"):
                iclass_to_group[ic] = group
            for child in node.findall("node"):
                walk(child, group)

        walk(top_node, gname)

    iclass_sects = {s.attrib["id"]: s for s in root.findall("iclass_sect")}
    doc_cache: dict[str, ET.Element] = {}

    def load_doc(fname: str) -> ET.Element:
        if fname not in doc_cache:
            doc_cache[fname] = ET.parse(xml_dir / fname).getroot()
        return doc_cache[fname]

    classes: dict[str, EncodingClass] = {}
    for ic_id in sorted(iclass_to_group):
        top_group = iclass_to_group[ic_id]
        sect = iclass_sects.get(ic_id)
        if sect is None:
            continue
        title = sect.attrib.get("title", "")
        diag = sect.find("regdiagram")
        if diag is None:
            continue

        fields: list[FieldBox] = []
        field_by_name: dict[str, FieldBox] = {}
        class_mask = 0
        class_val = 0
        class_sb_mask = 0
        class_sb_val = 0
        class_constraints: list[BitConstraint] = []

        for box in diag.findall("box"):
            fb, bm, bv, bcs, sbm, sbv = _parse_regdiagram_box(box)
            fields.append(fb)
            if fb.name:
                field_by_name[fb.name] = fb
            class_mask |= bm
            class_val |= bv
            class_sb_mask |= sbm
            class_sb_val |= sbv
            class_constraints.extend(bcs)

        th_cols = [
            (th.text or "").strip()
            for th in sect.findall(".//thead/tr[@id='heading2']/th[@class='bitfields']")
        ]

        entries: list[EncodingEntry] = []
        for row_idx, tr in enumerate(sect.findall(".//tbody/tr")):
            encname = tr.attrib.get("encname", f"{ic_id}_row_{row_idx}")
            iformfile = tr.attrib.get("iformfile", "")
            label = tr.attrib.get("label", "")
            is_unalloc = tr.attrib.get("unallocated") == "1"
            is_undef = tr.attrib.get("undef") == "1"
            is_res_nop = tr.attrib.get("reserved_nop_hint") == "1"

            iform_td = tr.find("td[@class='iformname']")
            iformid = iform_td.attrib.get("iformid", "") if iform_td is not None else ""

            row_mask = class_mask
            row_val = class_val
            row_sb_mask = class_sb_mask
            row_sb_val = class_sb_val
            row_constraints = list(class_constraints)

            tds = tr.findall("td[@class='bitfield']")
            for col_name, td in zip(th_cols, tds):
                cell_txt = (td.text or "").strip()
                if not cell_txt:
                    continue
                fb = field_by_name[col_name]
                if cell_txt.startswith("!="):
                    row_constraints.append(
                        parse_constraint(cell_txt, fb.name, fb.lo, fb.width)
                    )
                else:
                    m, v = parse_bit_pattern(cell_txt, fb.width)
                    row_mask |= m << fb.lo
                    row_val = (row_val & ~(m << fb.lo)) | (v << fb.lo)

            variants: list[str] = []
            asl_feats: frozenset[str] = frozenset()
            has_asl_undef = False
            in_baseline = False
            is_crypto = False
            req_features: frozenset[str] = frozenset()

            if not (is_unalloc or is_undef or is_res_nop) and iformfile:
                doc = load_doc(iformfile)
                (
                    variants,
                    extra_m,
                    extra_v,
                    extra_cs,
                    extra_sbm,
                    extra_sbv,
                    asl_feats,
                    has_asl_undef,
                ) = _parse_encoding_xml_metadata(doc, encname)
                row_mask |= extra_m
                row_val = (row_val & ~extra_m) | extra_v
                row_sb_mask |= extra_sbm
                row_sb_val = (row_sb_val & ~extra_sbm) | extra_sbv
                for c in extra_cs:
                    if c not in row_constraints:
                        row_constraints.append(c)

                baseline_variants = [v for v in variants if feature_expr_in_baseline(v)]
                is_crypto = any(feature_expr_is_crypto(v) for v in variants) or (
                    ic_id.startswith("crypto")
                )
                if baseline_variants and not is_crypto:
                    in_baseline = True
                    # Choose the minimal-requirement baseline variant deterministically.
                    chosen = sorted(
                        baseline_variants,
                        key=lambda v: (len(parse_feature_atoms(v)), v),
                    )[0]
                    req_features = _normalize_baseline_features(
                        parse_feature_atoms(chosen), top_group, ic_id, asl_feats
                    )
                    row_mask, row_val = _apply_baseline_subencoding_narrowing(
                        encname, row_mask, row_val
                    )

            # Canonicalize row_val and row_sb_val so cleared mask bits are always 0.
            row_val &= row_mask
            row_sb_mask &= ~row_mask
            row_sb_val &= row_sb_mask

            entries.append(
                EncodingEntry(
                    encname=encname,
                    iclass=ic_id,
                    top_group=top_group,
                    iformid=iformid,
                    iformfile=iformfile,
                    label=label,
                    fixed_mask=row_mask,
                    fixed_value=row_val,
                    constraints=tuple(row_constraints),
                    features=req_features,
                    all_feature_variants=tuple(variants),
                    in_baseline=in_baseline,
                    is_crypto=is_crypto,
                    is_unallocated=is_unalloc,
                    is_undef=is_undef,
                    is_reserved_nop_hint=is_res_nop,
                    asl_extra_features=asl_feats,
                    has_asl_decode_checks=has_asl_undef,
                    row_index=row_idx,
                    should_be_mask=row_sb_mask,
                    should_be_value=row_sb_val,
                )
            )

        classes[ic_id] = EncodingClass(
            iclass=ic_id,
            top_group=top_group,
            title=title,
            class_mask=class_mask,
            class_value=class_val & class_mask,
            class_constraints=tuple(class_constraints),
            fields=tuple(fields),
            entries=tuple(entries),
        )

    return SpecIndex(xml_dir=xml_dir, classes=classes)
