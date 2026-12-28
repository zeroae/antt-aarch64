#!/usr/bin/env python3
"""Mechanical 82-Encoding-Class auditor cross-checking Arm ISA_A64_xml against AArch64.Decode.

Extracts flat 32-bit bitmasks, fixed opcode bits, architectural feature tags, and
flat `!=` negative constraints from `encodingindex.xml` and per-instruction XMLs,
synthesizes deterministic concrete 32-bit probe words, evaluates real
`AArch64.Decode.decode` inside AnTT (`antt nf --whole` with default step budget),
and reports any unexpected discrepancies outside the small documented ASL allowlist.

Usage:
  python3 tools/a64-spec/audit.py                  # audit all 82 implemented baseline classes
  python3 tools/a64-spec/audit.py --all            # audit all 82 ARMv8.2-A baseline classes
  python3 tools/a64-spec/audit.py --classes addsub_imm,memop
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Callable, Sequence

TOOL_DIR = Path(__file__).resolve().parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from fetch import ensure_spec_xml  # noqa: E402
from manifest import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    DEFAULT_MANIFEST,
    FEATURE_TO_ANTT,
    IMPLEMENTED_CLASSES,
    REPO_ROOT,
)
from xml_parser import (  # noqa: E402
    BitConstraint,
    EncodingClass,
    EncodingEntry,
    SpecIndex,
    parse_spec,
)


class DecodeTag(IntEnum):
    UNDEFINED = 0
    OK = 1
    UNMODELLED = 2


# Map DecodeConfig preset names used in generated AnTT probe drivers.
# `full` enables all ARMv8.2-A features; `no_<feat>` disables one feature from `full`;
# `no_fp_advsimd` disables both `fp` and `advsimd` (for V=1 FP/AdvSIMD load/store gates).
CONFIG_EXPRS: dict[str, str] = {
    "full": "DecodeConfig-full",
    "baseline": "DecodeConfig-baseline",
    "no_lse": "DecodeConfig-withFeature DecodeConfig-full lse false",
    "no_fp": "DecodeConfig-withFeature DecodeConfig-full fp false",
    "no_advsimd": "DecodeConfig-withFeature DecodeConfig-full advsimd false",
    "no_crc32": "DecodeConfig-withFeature DecodeConfig-full crc32 false",
    "no_rdm": "DecodeConfig-withFeature DecodeConfig-full rdm false",
    "no_fp16": "DecodeConfig-withFeature DecodeConfig-full fp16 false",
    "no_fp_advsimd": (
        "DecodeConfig-withFeature "
        "(DecodeConfig-withFeature DecodeConfig-full fp false) advsimd false"
    ),
}

@dataclass(frozen=True)
class AllowlistEntry:
    expected_actual: DecodeTag
    reason: str


# Small code-reviewed allowlist for complex ASL-computed decode predicates and intentional
# ADR-0001-005 generic EL0/EL1 decode decisions (no Python ASL interpreter required).
# Key: (iclass, encname_or_wildcard, probe_kind) -> AllowlistEntry(expected_actual, reason).
ASL_ALLOWLIST: dict[tuple[str, str, str], AllowlistEntry] = {
    (
        "ldst_regoff",
        "PRFM_P_ldst_regoff",
        "neg_constraint",
    ): AllowlistEntry(
        expected_actual=DecodeTag.OK,
        reason=(
            "ARMv8.2-A PRFM accepts all 5-bit prfop (Rt[4:0]); "
            "2026-06 XML added Rt != 11xxx for ARMv8.9 FEAT_RPRFM."
        ),
    ),
    (
        "ldst_regoff",
        "RPRFM_R_ldst_regoff",
        "non_baseline",
    ): AllowlistEntry(
        expected_actual=DecodeTag.OK,
        reason=(
            "ARMv8.9 FEAT_RPRFM overlaps ARMv8.2-A PRFM prfop=11xxx space; "
            "ARMv8.2-A decodes PRFM across all Rt[4:0]."
        ),
    ),
    (
        "pstate",
        "MSR_SI_pstate",
        "neg_constraint",
    ): AllowlistEntry(
        expected_actual=DecodeTag.OK,
        reason=(
            "ADR-0001-005 decodes MSR (imm) generically across all (op1, CRm, op2) "
            "with Rt=31 for EL1 extensibility."
        ),
    ),
    (
        "pstate",
        "*",
        "non_baseline",
    ): AllowlistEntry(
        expected_actual=DecodeTag.OK,
        reason=(
            "ADR-0001-005 generic MSR (imm) intentionally covers op1=000 "
            "ARMv8.4 FEAT_FlagM/FlagM2 PSTATE slots."
        ),
    ),
}

# Candidate bit patterns mixed into unconstrained variable fields when synthesizing probe words.
# Starting with even registers and option<1>=1 (bit 14) avoids ASL-only odd-register (CASP)
# and invalid-option (ldst_regoff) traps without needing an ASL interpreter.
_FILL_CANDIDATES: tuple[int, ...] = (
    0x0000_4842,  # Rd/Rt=2 (even), Rn=2, option<1>=1 (bit 14), non-zero imm
    0x0002_4842,  # Rd/Rt=2, Rn=2, Rm/Rs=2 (even)
    0x0042_4842,  # includes N/b22=1 for 64-bit bitfield/extract/log_imm
    0x0000_0421,
    0x0000_0000,
    0x1555_5555,
    0x0AAA_AAAA,
    0x5555_5555,
    0xAAAA_AAAA,
    0xFFFF_FFFF,
)

# Per-class and per-entry fill overrides for ASL-only bit constraints that conflict with the
# default fill (e.g., `float2fix` requires `scale[5] = 1` when `sf = 0`; `SQDMULH`/`SQRDMULH`,
# `asimdsame2`, `SQDMLAL`/`SQDMLSL`/`SQDMULL`, and `asimdelem` integer ops require `size ∈ {01, 10}`;
# `asimdshf` fixed-point ops require `immh ∈ {01xx}` for non-FP16 and `immh[3] = 0` for narrow/widen;
# `asimdins` requires `imm5[3:0] != 0000`; `asimdext` requires `!(Q=0 && imm4[3]=1)`).
_CLASS_FILL_CANDIDATES: dict[str, tuple[int, ...]] = {
    "float2fix": (0x0000_C842, *_FILL_CANDIDATES),
    "asimdsame2": (0x0040_4842, *_FILL_CANDIDATES),
    "asimdelem": (0x4040_4842, *_FILL_CANDIDATES),
    "asimdext": (0x4000_4842, *_FILL_CANDIDATES),
    "asimdins": (0x0002_4842, *_FILL_CANDIDATES),
    "asimdshf": (0x0020_4842, *_FILL_CANDIDATES),
    "asisddiff": (0x0040_4842, *_FILL_CANDIDATES),
    "asisdelem": (0x0040_4842, *_FILL_CANDIDATES),
    "asisdone": (0x0002_4842, *_FILL_CANDIDATES),
    "asisdsame2": (0x0040_4842, *_FILL_CANDIDATES),
    "asisdshf": (0x0020_4842, *_FILL_CANDIDATES),
}

_ENTRY_FILL_CANDIDATES: dict[str, tuple[int, ...]] = {
    "SQDMULH_asimdsame_only": (0x0040_4842, *_FILL_CANDIDATES),
    "SQRDMULH_asimdsame_only": (0x0040_4842, *_FILL_CANDIDATES),
    "SQDMLAL_asimddiff_L": (0x0040_4842, *_FILL_CANDIDATES),
    "SQDMLSL_asimddiff_L": (0x0040_4842, *_FILL_CANDIDATES),
    "SQDMULL_asimddiff_L": (0x0040_4842, *_FILL_CANDIDATES),
    "SQDMULH_asisdsame_only": (0x0040_4842, *_FILL_CANDIDATES),
    "SQRDMULH_asisdsame_only": (0x0040_4842, *_FILL_CANDIDATES),
}


@dataclass(frozen=True)
class AuditProbe:
    iclass: str
    encname: str
    kind: str  # "valid" | "feature_gate" | "neg_constraint" | "unallocated" | "non_baseline"
    config_name: str
    word: int
    expected: DecodeTag
    detail: str = ""


@dataclass(frozen=True)
class AuditDiscrepancy:
    probe: AuditProbe
    actual: DecodeTag
    allowlisted: bool = False
    allowlist_reason: str = ""

    def __str__(self) -> str:
        status = f"ALLOWLISTED ({self.allowlist_reason})" if self.allowlisted else "UNEXPECTED"
        return (
            f"[{status}] {self.probe.iclass}/{self.probe.encname} "
            f"({self.probe.kind}, cfg={self.probe.config_name}, word=0x{self.probe.word:08x}): "
            f"expected {self.probe.expected.name}, got {self.actual.name}"
            + (f" [{self.probe.detail}]" if self.probe.detail else "")
        )


@dataclass(frozen=True)
class AuditReport:
    audited_classes: tuple[str, ...]
    total_probes: int
    allowlisted_discrepancies: tuple[AuditDiscrepancy, ...]
    unexpected_discrepancies: tuple[AuditDiscrepancy, ...]
    counts_by_kind: dict[str, int]

    @property
    def passed(self) -> bool:
        return self.total_probes > 0 and not self.unexpected_discrepancies


ProbeEvaluator = Callable[[list[AuditProbe]], list[DecodeTag]]


def _synthesize_word(
    fixed_mask: int,
    fixed_value: int,
    constraints: Sequence[BitConstraint],
    avoid_entries: Sequence[EncodingEntry] = (),
    should_be_mask: int = 0,
    should_be_value: int = 0,
    fill_candidates: Sequence[int] = _FILL_CANDIDATES,
) -> int | None:
    """Deterministically synthesize a 32-bit word matching mask/value, should_be, and constraints."""
    eff_mask = fixed_mask | should_be_mask
    eff_value = (fixed_value & fixed_mask) | (should_be_value & (should_be_mask & ~fixed_mask))
    free_mask = (~eff_mask) & 0xFFFF_FFFF
    for fill in fill_candidates:
        w = eff_value | (fill & free_mask)
        if any(c.is_violated(w) for c in constraints):
            continue
        if any(e.matches_word(w) for e in avoid_entries):
            continue
        return w

    # Fallback: systematically vary each constraint field to escape forbidden patterns.
    base = eff_value
    for step in range(1, 64):
        w = base
        for c in constraints:
            # Try setting the lowest masked bit of constraint to its inverted value.
            f_mask = (c.mask << c.lo) & free_mask
            if f_mask:
                inv = (~(c.value << c.lo)) & f_mask
                w = (w & ~f_mask) | inv
        # Mix deterministic step bits into remaining free bits
        w |= ((step * 0x0101_0101) & free_mask)
        # Re-apply constraint avoidance if step clobbered it
        for c in constraints:
            if c.is_violated(w):
                f_mask = (c.mask << c.lo) & free_mask
                if f_mask:
                    w = (w & ~f_mask) | ((~(c.value << c.lo)) & f_mask)
        if any(c.is_violated(w) for c in constraints):
            continue
        if any(e.matches_word(w) for e in avoid_entries):
            continue
        return w
    return None


def _synthesize_constraint_violation(
    base_word: int,
    entry: EncodingEntry,
    constraint: BitConstraint,
    other_baseline: Sequence[EncodingEntry],
) -> int | None:
    """Mutate `base_word` to violate `constraint` while keeping `entry`'s fixed bits intact."""
    c_word_mask = constraint.word_mask()
    c_word_val = constraint.word_value()
    # If the constraint overlaps fixed bits incompatibly, violation is impossible.
    if (c_word_mask & entry.fixed_mask) != 0:
        if (entry.fixed_value & c_word_mask & entry.fixed_mask) != (
            c_word_val & entry.fixed_mask
        ):
            return None

    w = (base_word & ~c_word_mask) | c_word_val
    w = (w & ~entry.fixed_mask) | entry.fixed_value
    if not constraint.is_violated(w):
        return None
    # Skip if another valid baseline entry legitimately claims the mutated word.
    if any(other.matches_word(w) for other in other_baseline):
        return None
    return w


def _expected_tag_for_baseline_entry(
    entry: EncodingEntry,
    implemented_classes: frozenset[str],
) -> DecodeTag:
    if entry.iclass not in implemented_classes:
        return DecodeTag.UNMODELLED
    return DecodeTag.OK


def build_audit_probes(
    spec: SpecIndex,
    classes: Sequence[str],
    implemented_classes: frozenset[str] = IMPLEMENTED_CLASSES,
) -> list[AuditProbe]:
    """Build deterministic audit probes covering masks, fixed bits, feature gates, and `!=`."""
    # Pre-index all baseline entries by top_group so negative-constraint mutation checks
    # recognize when violating a class-dispatch `!=` (e.g. `asimdshf` `immh != 0000`) lands
    # on a valid sibling class (`asimdimm` `immh == 0000`).
    group_baseline: dict[str, list[EncodingEntry]] = {}
    for _ec in spec.classes.values():
        if _ec.baseline_entries:
            group_baseline.setdefault(_ec.top_group, []).extend(_ec.baseline_entries)

    probes: list[AuditProbe] = []
    for ic in classes:
        ec = spec.classes[ic]
        baseline_entries = ec.baseline_entries
        unalloc_entries = ec.unallocated_entries
        fills = _CLASS_FILL_CANDIDATES.get(ic, _FILL_CANDIDATES)

        # 1) Valid-word, feature-gate, and flat `!=` negative-constraint probes
        for entry in baseline_entries:
            # Avoid explicit unallocated/undef rows inside the same class
            entry_fills = _ENTRY_FILL_CANDIDATES.get(entry.encname, fills)
            w = _synthesize_word(
                entry.fixed_mask,
                entry.fixed_value,
                entry.constraints,
                avoid_entries=unalloc_entries,
                should_be_mask=entry.should_be_mask,
                should_be_value=entry.should_be_value,
                fill_candidates=entry_fills,
            )
            if w is None:
                continue

            exp_valid = _expected_tag_for_baseline_entry(
                entry, implemented_classes
            )
            probes.append(
                AuditProbe(
                    iclass=ic,
                    encname=entry.encname,
                    kind="valid",
                    config_name="full",
                    word=w,
                    expected=exp_valid,
                    detail=f"features={sorted(entry.features)}",
                )
            )

            # Feature-gate probes: turning off each required feature must yield UNDEFINED.
            # For stubbed (not-yet-implemented) non-FP16 simd_dp classes, `decodeFpSimdGate`
            # currently uses the coarse `cfg.fp || cfg.advsimd` gate, so disabling both
            # (`no_fp_advsimd`) must return UNDEFINED; FP16 and implemented classes test
            # every individual feature flag strictly.
            if entry.top_group == "ldst" and entry.features == frozenset({"FEAT_FP"}):
                # V=1 SIMD&FP load/store instructions require `fp || advsimd` in ARMv8.2-A.
                probes.append(
                    AuditProbe(
                        iclass=ic,
                        encname=entry.encname,
                        kind="feature_gate",
                        config_name="no_fp_advsimd",
                        word=w,
                        expected=DecodeTag.UNDEFINED,
                        detail="disable FEAT_FP+FEAT_AdvSIMD",
                    )
                )
            elif (
                exp_valid == DecodeTag.UNMODELLED
                and entry.top_group == "simd_dp"
                and "FEAT_FP16" not in entry.features
            ):
                probes.append(
                    AuditProbe(
                        iclass=ic,
                        encname=entry.encname,
                        kind="feature_gate",
                        config_name="no_fp_advsimd",
                        word=w,
                        expected=DecodeTag.UNDEFINED,
                        detail="disable FEAT_FP+FEAT_AdvSIMD (stub gate)",
                    )
                )
            else:
                for feat in sorted(entry.features):
                    antt_feat = FEATURE_TO_ANTT.get(feat)
                    if antt_feat is None:
                        continue
                    cfg_key = f"no_{antt_feat}"
                    probes.append(
                        AuditProbe(
                            iclass=ic,
                            encname=entry.encname,
                            kind="feature_gate",
                            config_name=cfg_key,
                            word=w,
                            expected=DecodeTag.UNDEFINED,
                            detail=f"disable {feat}",
                        )
                    )

            # Flat `!=` negative-constraint probes
            other_base = [
                o
                for o in group_baseline.get(ec.top_group, baseline_entries)
                if o.encname != entry.encname
            ]
            for cons in entry.constraints:
                w_viol = _synthesize_constraint_violation(w, entry, cons, other_base)
                if w_viol is None:
                    continue
                # If the class itself isn't implemented yet, decodeFpSimdGate/Op6/Op14
                # may return unmodelled at the coarse group level rather than checking leaf `!=`.
                if exp_valid == DecodeTag.OK:
                    probes.append(
                        AuditProbe(
                            iclass=ic,
                            encname=entry.encname,
                            kind="neg_constraint",
                            config_name="full",
                            word=w_viol,
                            expected=DecodeTag.UNDEFINED,
                            detail=f"violate {cons.field_name} {cons.raw}",
                        )
                    )

        # 2) Explicit XML UNALLOCATED / undef rows (for implemented classes)
        if ic in implemented_classes:
            for u in unalloc_entries:
                w_u = _synthesize_word(
                    u.fixed_mask,
                    u.fixed_value,
                    u.constraints,
                    avoid_entries=baseline_entries,
                )
                if w_u is None:
                    continue
                probes.append(
                    AuditProbe(
                        iclass=ic,
                        encname=u.encname,
                        kind="unallocated",
                        config_name="full",
                        word=w_u,
                        expected=DecodeTag.UNDEFINED,
                        detail="XML unallocated/undef row",
                    )
                )

            # 3) Non-baseline ARMv8.3+ / optional extensions inside implemented classes
            for nb in ec.non_baseline_entries:
                w_nb = _synthesize_word(
                    nb.fixed_mask,
                    nb.fixed_value,
                    nb.constraints,
                    avoid_entries=baseline_entries,
                    should_be_mask=nb.should_be_mask,
                    should_be_value=nb.should_be_value,
                )
                if w_nb is None:
                    continue
                # FEAT_LOR (LDLAR/STLLR) in ldstord is mandatory ARMv8.1 and explicitly
                # decoded as `unmodelled` in AArch64.Codec.Atomic.
                exp_nb = (
                    DecodeTag.UNMODELLED
                    if any("FEAT_LOR" in v for v in nb.all_feature_variants)
                    else DecodeTag.UNDEFINED
                )
                probes.append(
                    AuditProbe(
                        iclass=ic,
                        encname=nb.encname,
                        kind="non_baseline",
                        config_name="full",
                        word=w_nb,
                        expected=exp_nb,
                        detail=f"non-baseline {nb.all_feature_variants}",
                    )
                )

    return probes


def _resolve_antt_binary_and_lib(repo_root: Path = REPO_ROOT) -> tuple[Path, Path]:
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin:
        p = Path(env_bin).resolve()
        home_out = subprocess.check_output([str(p), "home"], text=True).strip()
        return p, Path(home_out).resolve() / "lib"

    aarch64_lib = repo_root / "aarch64" / ".antt" / "lib"
    if aarch64_lib.is_symlink() or aarch64_lib.is_dir():
        lib_dir = aarch64_lib.resolve()
        for plat in ("antt-linux-arm64", "antt-linux-x64", "antt-darwin-arm64"):
            cand = lib_dir.parent.parent / plat / "bin" / "antt"
            if cand.is_file():
                return cand, lib_dir

    home_out = subprocess.check_output(["npx", "-y", "@zeroae/antt", "home"], text=True).strip()
    antt_home = Path(home_out).resolve()
    for plat in ("antt-linux-arm64", "antt-linux-x64", "antt-darwin-arm64"):
        cand = antt_home.parent / plat / "bin" / "antt"
        if cand.is_file():
            return cand, antt_home / "lib"
    raise RuntimeError(f"Could not locate native @zeroae/antt binary under {antt_home.parent}")


_NF_NAT_LIST_RE = re.compile(r"^\[\]$|^[0-2](?:\s*∷\s*[0-2])*\s*∷\s*\[\]$")


def _parse_nf_nat_list(stdout: str) -> list[int]:
    """Parse `1 ∷ 0 ∷ 2 ∷ []` output from `antt nf --whole` into integer DecodeTags."""
    text = stdout.strip()
    if not _NF_NAT_LIST_RE.fullmatch(text):
        raise ValueError(f"Unexpected non-normalized antt nf output: {stdout!r}")
    if text == "[]":
        return []
    return [int(tok) for tok in re.findall(r"[0-2]", text)]


def evaluate_probes_antt(
    probes: list[AuditProbe],
    repo_root: Path = REPO_ROOT,
    cache_dir: Path | None = None,
    shard_size: int = 120,
) -> list[DecodeTag]:
    """Evaluate all `probes` against real `AArch64.Decode.decode` via sharded `antt nf --whole`."""
    if not probes:
        return []

    antt_bin, lib_dir = _resolve_antt_binary_and_lib(repo_root)
    base_cache = (cache_dir or DEFAULT_CACHE_DIR).resolve()
    proj_dir = base_cache / "audit-proj"
    src_dir = proj_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    dot_antt = proj_dir / ".antt"
    dot_antt.mkdir(exist_ok=True)
    link = dot_antt / "lib"
    if not link.exists() or link.resolve() != lib_dir:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(lib_dir)

    aarch64_dir = (repo_root / "aarch64").resolve()
    # Ensure aarch64/.antt/lib exists so AArch64's mounts resolve cleanly.
    a64_link = aarch64_dir / ".antt" / "lib"
    if not a64_link.exists():
        (aarch64_dir / ".antt").mkdir(exist_ok=True)
        a64_link.symlink_to(lib_dir)

    (proj_dir / "antt-project.json").write_text(
        json.dumps(
            {
                "name": "A64SpecAudit",
                "src": "src",
                "native-extensions": ["nat"],
                "mounts": {
                    "std": ".antt/lib",
                    "native": ".antt/lib/native",
                    "AArch64": str(aarch64_dir),
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # Map config names to dense ℕ IDs so AnTT evaluates one compact list per shard.
    cfg_names = sorted({p.config_name for p in probes})
    cfg_id_map = {name: idx for idx, name in enumerate(cfg_names)}

    # Build shards
    shards: list[tuple[int, str, list[AuditProbe]]] = []
    for s_idx, start in enumerate(range(0, len(probes), shard_size)):
        chunk = probes[start : start + shard_size]
        mod_name = f"Shard{s_idx}"
        shards.append((s_idx, mod_name, chunk))

    # Write Lib.antt exporting Common + all Shard modules
    lib_lines = ["pub mod Common"] + [f"pub mod {m}" for _, m, _ in shards]
    (src_dir / "Lib.antt").write_text("\n".join(lib_lines) + "\n", encoding="utf-8")

    # Write Common.antt with config lookup and tag evaluator
    cfg_body = "DecodeConfig-full"
    for idx in range(len(cfg_names) - 1, -1, -1):
        name = cfg_names[idx]
        cfg_body = f"cond (nat_eqb k {idx}) ({CONFIG_EXPRS[name]}) ({cfg_body})"

    common_src = "\n".join(
        [
            "from AArch64.Base.Bits use ofNat32",
            "from AArch64.Config.DecodeConfig use DecodeConfig, DecodeConfig-baseline, DecodeConfig-full, DecodeConfig-withFeature",
            "from AArch64.Config.Feature use advsimd, crc32, fp, fp16, lse, rdm",
            "from AArch64.Decode use DecodeResult, decode, ok, undefined, unmodelled",
            "from Prim.Native.Nat use ℕ",
            "from native.Bool use eqb as nat_eqb",
            "from std.Bool use cond, false",
            "from std.List use List, [], ◌∷◌",
            "",
            "unfoldable pub cfgById : ℕ → DecodeConfig",
            f"cfgById k = {cfg_body}",
            "",
            "unfoldable pub tagOf : DecodeResult → ℕ",
            "tagOf (ok _) = 1",
            "tagOf undefined = 0",
            "tagOf unmodelled = 2",
            "",
            "unfoldable pub evalProbes : List (ℕ × ℕ) → List ℕ",
            "evalProbes [] = []",
            "evalProbes ((cid, w) ∷ rest) = tagOf (decode (cfgById cid) (ofNat32 w)) ∷ evalProbes rest",
        ]
    ) + "\n"
    (src_dir / "Common.antt").write_text(common_src, encoding="utf-8")

    for _, mod_name, chunk in shards:
        pairs = ", ".join(f"({cfg_id_map[p.config_name]}, {p.word})" for p in chunk)
        shard_src = "\n".join(
            [
                "from AArch64.Proofs.Unfold.All use all",
                "from A64SpecAudit.Common use cfgById, evalProbes, tagOf",
                "from Prim.Native.Nat use ℕ",
                "from std.List use List, [], ◌∷◌",
                "",
                "pub results : List ℕ",
                "unfolding all cfgById tagOf evalProbes",
                f"results = evalProbes [ {pairs} ]",
            ]
        ) + "\n"
        (src_dir / f"{mod_name}.antt").write_text(shard_src, encoding="utf-8")

    env = os.environ.copy()
    env["ANTT_CACHE_DIR"] = str(base_cache / "antt-cache")
    env["TERM"] = "dumb"

    # Warm Common.antt (and AArch64 dependencies) once before fanning out shards.
    warm = subprocess.run(
        [str(antt_bin), "check", "-j", str(os.cpu_count() or 4), "--no-advice", "src/Common.antt"],
        cwd=proj_dir,
        env=env,
        text=True,
        capture_output=True,
    )
    if warm.returncode != 0:
        raise RuntimeError(f"Audit Common.antt failed:\n{warm.stdout}\n{warm.stderr}")

    def run_shard(item: tuple[int, str, list[AuditProbe]]) -> tuple[int, list[DecodeTag]]:
        s_idx, mod_name, chunk = item
        res = subprocess.run(
            [str(antt_bin), "nf", "--whole", f"src/{mod_name}.antt", "results"],
            cwd=proj_dir,
            env=env,
            text=True,
            capture_output=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"antt nf failed on {mod_name}:\n{res.stdout}\n{res.stderr}"
            )
        nums = _parse_nf_nat_list(res.stdout)
        if len(nums) != len(chunk):
            raise RuntimeError(
                f"{mod_name}: expected {len(chunk)} results, parsed {len(nums)} from:\n{res.stdout}"
            )
        return s_idx, [DecodeTag(n) for n in nums]

    shard_results: dict[int, list[DecodeTag]] = {}
    workers = min(len(shards), os.cpu_count() or 4)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for s_idx, tags in pool.map(run_shard, shards):
            shard_results[s_idx] = tags

    flat: list[DecodeTag] = []
    for s_idx in range(len(shards)):
        flat.extend(shard_results[s_idx])
    return flat


def _lookup_allowlist(probe: AuditProbe, actual: DecodeTag) -> str | None:
    for key in (
        (probe.iclass, probe.encname, probe.kind),
        (probe.iclass, "*", probe.kind),
    ):
        entry = ASL_ALLOWLIST.get(key)
        if entry is not None:
            return entry.reason if actual == entry.expected_actual else None
    return None


def audit_classes(
    spec: SpecIndex,
    classes: Sequence[str],
    implemented_classes: frozenset[str] = IMPLEMENTED_CLASSES,
    evaluator: ProbeEvaluator | None = None,
    cache_dir: Path | None = None,
) -> AuditReport:
    """Audit `classes` against `AArch64.Decode` and classify any discrepancies."""
    ordered = tuple(classes)
    probes = build_audit_probes(
        spec,
        classes=ordered,
        implemented_classes=implemented_classes,
    )
    if evaluator is None:
        actuals = evaluate_probes_antt(probes, cache_dir=cache_dir)
    else:
        actuals = evaluator(probes)

    if len(actuals) != len(probes):
        raise RuntimeError(
            f"Evaluator returned {len(actuals)} tags for {len(probes)} probes"
        )

    counts: dict[str, int] = {}
    allowlisted: list[AuditDiscrepancy] = []
    unexpected: list[AuditDiscrepancy] = []
    for probe, actual in zip(probes, actuals):
        counts[probe.kind] = counts.get(probe.kind, 0) + 1
        if actual == probe.expected:
            continue
        reason = _lookup_allowlist(probe, actual)
        if reason is not None:
            allowlisted.append(
                AuditDiscrepancy(probe, actual, allowlisted=True, allowlist_reason=reason)
            )
        else:
            unexpected.append(AuditDiscrepancy(probe, actual, allowlisted=False))

    return AuditReport(
        audited_classes=ordered,
        total_probes=len(probes),
        allowlisted_discrepancies=tuple(allowlisted),
        unexpected_discrepancies=tuple(unexpected),
        counts_by_kind=counts,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mechanically audit ARMv8.2-A Encoding Classes against AArch64.Decode."
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Audit all 82 ARMv8.2-A baseline Encoding Classes.",
    )
    parser.add_argument(
        "--classes",
        type=str,
        default=None,
        help="Comma-separated list of Encoding Classes to audit.",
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
        help="Gitignored cache directory for Arm ISA_A64_xml and AnTT audit project.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Fail instead of downloading if cached XML is absent.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON audit summary.",
    )
    args = parser.parse_args(argv)

    def selection_error(message: str) -> int:
        print(f"Audit error: {message}", file=sys.stderr)
        if args.json:
            print(json.dumps({"passed": False, "error": message}))
        return 2

    target_classes = None
    if args.classes is not None:
        target_classes = tuple(c.strip() for c in args.classes.split(",") if c.strip())
        if not target_classes:
            return selection_error("--classes selected no classes")

    xml_dir = args.xml_dir or ensure_spec_xml(cache_dir=args.cache_dir, offline=args.offline)
    spec = parse_spec(xml_dir)

    if target_classes is None:
        target_classes = tuple(sorted(spec.baseline_classes if args.all else IMPLEMENTED_CLASSES))

    unknown = [name for name in target_classes if name not in spec.classes]
    if unknown:
        return selection_error(f"Unknown encoding class: {', '.join(unknown)}")

    report = audit_classes(
        spec,
        classes=target_classes,
        implemented_classes=IMPLEMENTED_CLASSES,
        cache_dir=args.cache_dir,
    )

    if report.total_probes == 0:
        print("Audit failed: selected classes produced zero probes.", file=sys.stderr)

    if args.json:
        print(
            json.dumps(
                {
                    "release": DEFAULT_MANIFEST.release,
                    "audited_classes": list(report.audited_classes),
                    "total_probes": report.total_probes,
                    "counts_by_kind": report.counts_by_kind,
                    "allowlisted_count": len(report.allowlisted_discrepancies),
                    "unexpected_count": len(report.unexpected_discrepancies),
                    "passed": report.passed,
                    "unexpected": [str(d) for d in report.unexpected_discrepancies],
                },
                indent=2,
            )
        )
    else:
        print(
            f"Audit ({DEFAULT_MANIFEST.release}): {len(report.audited_classes)} classes, "
            f"{report.total_probes} probes ({report.counts_by_kind}), "
            f"{len(report.allowlisted_discrepancies)} allowlisted, "
            f"{len(report.unexpected_discrepancies)} unexpected."
        )
        for d in report.unexpected_discrepancies:
            print(f"  {d}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
