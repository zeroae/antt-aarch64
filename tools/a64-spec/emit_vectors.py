#!/usr/bin/env python3
"""Independent deterministic A64 test-vector emitter from Arm ISA_A64_xml.

Synthesizes concrete 32-bit instruction words directly from Arm ISA_A64_xml
bitmasks, `!=` constraints, and feature tags (independent of AArch64.Encode and
tools/diff-harness/corpus.py):
  - valid encodings (nominal non-trivial register/immediate fills)
  - boundary bitfields (min/max registers including 31, zero/max immediates)
  - feature-gated FEAT_FP16 / FEAT_RDM / FEAT_LSE / FEAT_CRC32 encodings
  - nearby single-bit-flip UNALLOCATED words guaranteed not to collide with any
    ARMv8.2-A baseline encoding or uniform 7-bit HINT space

Emits JSONL/JSON consumable directly by `tools/diff-harness/` and provides
`to_diff_harness_test_cases()` to construct `corpus.TestCase` objects directly.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
DIFF_HARNESS_DIR = REPO_ROOT / "tools" / "diff-harness"
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from fetch import ensure_spec_xml  # noqa: E402
from manifest import DEFAULT_MANIFEST  # noqa: E402
from xml_parser import BitConstraint, EncodingEntry, SpecIndex, parse_spec  # noqa: E402

DEFAULT_SEED = 0xA64_2026

# Features of special interest for dedicated `feature_gated` vectors.
GATED_FEATURES: frozenset[str] = frozenset(
    {"FEAT_FP16", "FEAT_RDM", "FEAT_LSE", "FEAT_CRC32"}
)

# Uniform 7-bit HINT space (ADR-0001-005): 1101_0101_0000_0011_0010_xxxx_xxx1_1111
_HINT_MASK = 0xFFFF_F01F
_HINT_VAL = 0xD503_201F


@dataclass(frozen=True)
class EmittedVector:
    name: str
    enc_class: str
    top_group: str
    encname: str
    iformid: str
    category: str  # "valid" | "boundary" | "feature_gated" | "unallocated_flip"
    word: int
    required_features: tuple[str, ...]
    expected_valid: bool
    desc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enc_class": self.enc_class,
            "top_group": self.top_group,
            "encname": self.encname,
            "iformid": self.iformid,
            "category": self.category,
            "word": self.word,
            "word_hex": f"0x{self.word:08x}",
            "words": [self.word],
            "required_features": list(self.required_features),
            "expected_valid": self.expected_valid,
            "desc": self.desc,
        }


def _apply_fill(
    entry: EncodingEntry,
    fill: int,
    avoid_entries: Sequence[EncodingEntry] = (),
) -> int | None:
    eff_mask = entry.fixed_mask | entry.should_be_mask
    eff_val = (entry.fixed_value & entry.fixed_mask) | (
        entry.should_be_value & (entry.should_be_mask & ~entry.fixed_mask)
    )
    free_mask = (~eff_mask) & 0xFFFF_FFFF
    w = eff_val | (fill & free_mask)
    if any(c.is_violated(w) for c in entry.constraints):
        # Attempt deterministic escape on violated constraint fields
        for c in entry.constraints:
            if c.is_violated(w):
                f_mask = (c.mask << c.lo) & free_mask
                if not f_mask:
                    return None
                w = (w & ~f_mask) | ((~(c.value << c.lo)) & f_mask)
    if any(c.is_violated(w) for c in entry.constraints):
        return None
    if any(e.matches_word(w) for e in avoid_entries):
        return None
    return w


def _build_op0_index(spec: SpecIndex) -> dict[int, list[EncodingEntry]]:
    """Bucket all baseline encodings across all classes by top-level `op0 = word[28:25]`."""
    buckets: dict[int, list[EncodingEntry]] = {i: [] for i in range(16)}
    for ec in spec.baseline_classes.values():
        for e in ec.baseline_entries:
            op0_mask = (e.fixed_mask >> 25) & 0xF
            op0_val = (e.fixed_value >> 25) & 0xF
            for op0 in range(16):
                if (op0 & op0_mask) == op0_val:
                    buckets[op0].append(e)
    return buckets


def _collides_any_baseline(word: int, op0_buckets: dict[int, list[EncodingEntry]]) -> bool:
    if (word & _HINT_MASK) == _HINT_VAL:
        return True
    op0 = (word >> 25) & 0xF
    for e in op0_buckets[op0]:
        if e.matches_word(word):
            return True
    return False


def _find_unallocated_bit_flip(
    base_word: int,
    entry: EncodingEntry,
    op0_buckets: dict[int, list[EncodingEntry]],
) -> tuple[int, int] | None:
    """Flip one fixed opcode bit of `base_word` to produce a nearby UNALLOCATED word."""
    # Prefer flipping bits inside the class/opcode region (bits 10..31) first.
    bit_order = list(range(10, 32)) + list(range(0, 10))
    for bit in bit_order:
        if not ((entry.fixed_mask >> bit) & 1):
            continue
        cand = base_word ^ (1 << bit)
        if not _collides_any_baseline(cand, op0_buckets):
            return cand, bit
    return None


def emit_vectors(
    spec: SpecIndex,
    classes: Sequence[str] | None = None,
    seed: int = DEFAULT_SEED,
    include_boundary: bool = True,
    include_feature_gated: bool = True,
    include_unallocated: bool = True,
) -> list[EmittedVector]:
    """Emit deterministic, independent 32-bit A64 test vectors from Arm ISA_A64_xml."""
    rng = random.Random(seed)
    target_classes = (
        tuple(classes)
        if classes is not None
        else tuple(sorted(spec.baseline_classes.keys()))
    )
    missing = [c for c in target_classes if c not in spec.classes]
    if missing:
        raise ValueError(f"Unknown Encoding Class(es): {', '.join(missing)}")

    op0_buckets = _build_op0_index(spec)
    vectors: list[EmittedVector] = []
    seen_unalloc_words: set[int] = set()

    for ic in target_classes:
        ec = spec.classes[ic]
        unalloc_rows = ec.unallocated_entries

        for entry in ec.baseline_entries:
            feats = tuple(sorted(entry.features))
            # Nominal fill: deterministic random word keeping bit 14=1 & even low regs as
            # first attempt, falling back to canonical patterns.
            rand_fill = (rng.getrandbits(32) & ~0x0001_0001) | 0x0000_4842
            nominal_word: int | None = None
            for cand_fill in (rand_fill, 0x0000_4842, 0x0002_4842, 0x0042_4842, 0x0000_0421):
                nominal_word = _apply_fill(entry, cand_fill, avoid_entries=unalloc_rows)
                if nominal_word is not None:
                    break
            if nominal_word is None:
                continue

            vectors.append(
                EmittedVector(
                    name=f"{ic}__{entry.encname}__valid",
                    enc_class=ic,
                    top_group=ec.top_group,
                    encname=entry.encname,
                    iformid=entry.iformid,
                    category="valid",
                    word=nominal_word,
                    required_features=feats,
                    expected_valid=True,
                    desc=f"{entry.encname} [valid] ({ic})",
                )
            )

            # Feature-gated tag for FEAT_FP16 / FEAT_RDM / FEAT_LSE / FEAT_CRC32
            if include_feature_gated and any(f in GATED_FEATURES for f in feats):
                fg_fill = (rng.getrandbits(32) & ~0x0001_0001) | 0x0000_4844
                fg_word = _apply_fill(entry, fg_fill, avoid_entries=unalloc_rows) or nominal_word
                vectors.append(
                    EmittedVector(
                        name=f"{ic}__{entry.encname}__feature_gated",
                        enc_class=ic,
                        top_group=ec.top_group,
                        encname=entry.encname,
                        iformid=entry.iformid,
                        category="feature_gated",
                        word=fg_word,
                        required_features=feats,
                        expected_valid=True,
                        desc=f"{entry.encname} [feature_gated={','.join(feats)}] ({ic})",
                    )
                )

            # Boundary bitfields: all-0s and all-1s (e.g. reg=31 SP/ZR, min/max immediates)
            if include_boundary:
                emitted_b: set[int] = {nominal_word}
                for btag, bfill in (("min", 0x0000_0000), ("max", 0xFFFF_FFFF)):
                    bw = _apply_fill(entry, bfill, avoid_entries=unalloc_rows)
                    if bw is not None and bw not in emitted_b:
                        emitted_b.add(bw)
                        vectors.append(
                            EmittedVector(
                                name=f"{ic}__{entry.encname}__boundary_{btag}",
                                enc_class=ic,
                                top_group=ec.top_group,
                                encname=entry.encname,
                                iformid=entry.iformid,
                                category="boundary",
                                word=bw,
                                required_features=feats,
                                expected_valid=True,
                                desc=f"{entry.encname} [boundary_{btag}] ({ic})",
                            )
                        )

            # Nearby single-bit-flip UNALLOCATED word
            if include_unallocated:
                flipped = _find_unallocated_bit_flip(nominal_word, entry, op0_buckets)
                if flipped is not None:
                    uword, bit = flipped
                    if uword not in seen_unalloc_words:
                        seen_unalloc_words.add(uword)
                        vectors.append(
                            EmittedVector(
                                name=f"{ic}__{entry.encname}__unalloc_flip_b{bit}",
                                enc_class=ic,
                                top_group=ec.top_group,
                                encname=entry.encname,
                                iformid=entry.iformid,
                                category="unallocated_flip",
                                word=uword,
                                required_features=(),
                                expected_valid=False,
                                desc=f"{entry.encname} [unallocated flip bit {bit}] ({ic})",
                            )
                        )

    return vectors


def to_diff_harness_test_cases(
    vectors: Sequence[EmittedVector],
    seed: int = DEFAULT_SEED,
) -> list[Any]:
    """Convert emitted valid vectors directly into `tools/diff-harness/corpus.py` `TestCase`s."""
    if str(DIFF_HARNESS_DIR) not in sys.path:
        sys.path.insert(0, str(DIFF_HARNESS_DIR))
    from corpus import TestCase, det_state  # noqa: E402

    rng = random.Random(seed)
    cases: list[TestCase] = []
    for vec in vectors:
        cases.append(
            TestCase(
                name=vec.name,
                enc_class=vec.enc_class,
                desc=vec.desc,
                words=[vec.word],
                pre=det_state(rng),
                uses_mem=(vec.top_group == "ldst"),
            )
        )
    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit independent deterministic A64 test vectors from Arm ISA_A64_xml."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output file path (default: stdout).",
    )
    parser.add_argument(
        "--format",
        choices=("jsonl", "json"),
        default="jsonl",
        help="Output format (default: jsonl).",
    )
    parser.add_argument(
        "--classes",
        type=str,
        default=None,
        help="Comma-separated list of Encoding Classes (default: all 82 baseline classes).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic PRNG seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--xml-dir",
        type=Path,
        default=None,
        help="Path to unpacked ISA_A64_xml directory (bypasses fetch).",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Gitignored cache directory for Arm ISA_A64_xml.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Fail instead of downloading if cached XML is absent.",
    )
    args = parser.parse_args(argv)

    xml_dir = args.xml_dir or ensure_spec_xml(cache_dir=args.cache_dir, offline=args.offline)
    spec = parse_spec(xml_dir)
    selected = (
        tuple(c.strip() for c in args.classes.split(",") if c.strip())
        if args.classes
        else None
    )
    vectors = emit_vectors(spec, classes=selected, seed=args.seed)

    if args.format == "json":
        rendered = (
            json.dumps(
                {
                    "release": DEFAULT_MANIFEST.release,
                    "seed": args.seed,
                    "count": len(vectors),
                    "vectors": [v.to_dict() for v in vectors],
                },
                indent=2,
            )
            + "\n"
        )
    else:
        rendered = "\n".join(json.dumps(v.to_dict()) for v in vectors) + "\n"

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
