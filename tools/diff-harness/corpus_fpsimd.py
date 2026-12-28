#!/usr/bin/env python3
"""Deterministic FP & AdvSIMD A64 corpus for the Tier 1 Differential Harness.

Covers all 33 ARMv8.2-A `simd_dp` Encoding Classes (9 scalar FP, 14 AdvSIMD
vector, 10 AdvSIMD scalar) plus FP single/pair/literal load/store and all 4
AdvSIMD structure load/store classes (`asisdlse`, `asisdlsep`, `asisdlso`,
`asisdlsop`), with dedicated IEEE-754 ARMv8.2-A corner cases, all 6 rounding
modes, `FPCR` mode switches (`DN`, `FZ`, `FZ16`, `AHP`, `RMode`), bit-exact
estimates, `FEAT_RDM`, sticky `FPSR.qc`, and independent vectors derived from
`tools/a64-spec/emit_vectors.py`.
"""

from __future__ import annotations

import ctypes
import random
import sys
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from corpus import (
    MASK32,
    MASK64,
    MASK128,
    RegState,
    TestCase,
    det_state,
    le_bytes_init,
)

# All 33 ARMv8.2-A FP & AdvSIMD data-processing Encoding Classes.
ALL_FPSIMD_DP_CLASSES: Tuple[str, ...] = (
    # Scalar FP (9)
    "floatdp1",
    "floatdp2",
    "floatdp3",
    "floatimm",
    "floatsel",
    "floatcmp",
    "floatccmp",
    "float2int",
    "float2fix",
    # AdvSIMD Vector Core Arithmetic (6)
    "asimdsame",
    "asimdsamefp16",
    "asimdsame2",
    "asimdmisc",
    "asimdmiscfp16",
    "asimdall",
    # AdvSIMD Vector Widening / Elem / Shift / Imm / Copy / Perm / Ext / Tbl (8)
    "asimddiff",
    "asimdelem",
    "asimdshf",
    "asimdimm",
    "asimdins",
    "asimdperm",
    "asimdext",
    "asimdtbl",
    # AdvSIMD Scalar Data Processing (10)
    "asisdsame",
    "asisdsamefp16",
    "asisdsame2",
    "asisdmisc",
    "asisdmiscfp16",
    "asisdpair",
    "asisdone",
    "asisddiff",
    "asisdelem",
    "asisdshf",
)

# FP16-only classes (executed whenever host supports FEAT_FP16).
FP16_ONLY_CLASSES: frozenset[str] = frozenset(
    {
        "asimdsamefp16",
        "asimdmiscfp16",
        "asisdsamefp16",
        "asisdmiscfp16",
    }
)

# FP/AdvSIMD Load/Store & Structure Encoding Classes.
ALL_FPSIMD_MEM_CLASSES: Tuple[str, ...] = (
    "fp_ldst_single",
    "fp_ldst_pair",
    "fp_loadlit",
    "asisdlse",
    "asisdlsep",
    "asisdlso",
    "asisdlsop",
)

# FPCR architectural bit constants
FPCR_RN = 0 << 22
FPCR_RP = 1 << 22
FPCR_RM = 2 << 22
FPCR_RZ = 3 << 22
FPCR_FZ16 = 1 << 19
FPCR_FZ = 1 << 24
FPCR_DN = 1 << 25
FPCR_AHP = 1 << 26

# FPSR sticky bits
FPSR_QC = 1 << 27

# Canonical bit patterns (half / single / double)
H_PZERO = 0x0000
H_NZERO = 0x8000
H_SUB_MIN = 0x0001
H_SUB_MAX = 0x03FF
H_NORM_MIN = 0x0400  # 2^-14
H_HALF = 0x3800  # 0.5
H_ONE = 0x3C00  # 1.0
H_ONE_HALF = 0x3E00  # 1.5
H_TWO = 0x4000  # 2.0
H_THREE = 0x4200  # 3.0
H_NEG_ONE = 0xBC00  # -1.0
H_NEG_TWO_HALF = 0xC100  # -2.5
H_BEFORE_TINY_B = 0x3BFF  # 1 - 2^-11 (exact before-rounding tiny with H_NORM_MIN)
H_MAX = 0x7BFF  # 65504.0
H_PINF = 0x7C00
H_NINF = 0xFC00
H_DEF_NAN = 0x7E00
H_QNAN_1 = 0x7E05
H_QNAN_NEG = 0xFE12
H_SNAN_1 = 0x7C03
H_SNAN_NEG = 0xFC07

S_PZERO = 0x0000_0000
S_NZERO = 0x8000_0000
S_SUB_MIN = 0x0000_0001
S_SUB_MAX = 0x007F_FFFF
S_NORM_MIN = 0x0080_0000  # 2^-126
S_PT3 = 0x3E99_999A  # ~0.3 (inexact binary fraction)
S_HALF = 0x3F00_0000  # 0.5
S_BEFORE_TINY_B = 0x3F7F_FFFF  # 1 - 2^-24 (product with S_NORM_MIN is < 2^-126, rounds to 2^-126!)
S_ONE = 0x3F80_0000  # 1.0
S_ONE_HALF = 0x3FC0_0000  # 1.5
S_TWO = 0x4000_0000  # 2.0
S_TWO_HALF = 0x4020_0000  # 2.5
S_THREE = 0x4040_0000  # 3.0
S_NEG_ONE_HALF = 0xBFC0_0000  # -1.5
S_NEG_TWO_HALF = 0xC020_0000  # -2.5
S_LARGE_131008 = 0x47FF_E000  # 131008.0 (max AHP half finite)
S_LARGE_65536 = 0x4780_0000  # 65536.0 (AHP half 0x7C00)
S_LARGE_200000 = 0x4843_5000  # 200000.0 (overflows AHP half -> 0x7FFF + IOC)
S_BIG_INT_OVR = 0x5F80_0000  # 2^64 (overflows signed/unsigned 64-bit)
S_NEG_BIG = 0xDF00_0000  # -2^63
S_MAX = 0x7F7F_FFFF
S_PINF = 0x7F80_0000
S_NINF = 0xFF80_0000
S_DEF_NAN = 0x7FC0_0000
S_QNAN_1 = 0x7FC0_0001
S_QNAN_2 = 0x7FC0_1234
S_QNAN_NEG = 0xFFC0_00AB
S_SNAN_1 = 0x7F80_0005
S_SNAN_NEG = 0xFF80_0077

D_PZERO = 0x0000_0000_0000_0000
D_NZERO = 0x8000_0000_0000_0000
D_SUB_MIN = 0x0000_0000_0000_0001
D_SUB_MAX = 0x000F_FFFF_FFFF_FFFF
D_NORM_MIN = 0x0010_0000_0000_0000  # 2^-1022
D_PT3 = 0x3FD3_3333_3333_3333  # ~0.3
D_HALF = 0x3FE0_0000_0000_0000  # 0.5
D_BEFORE_TINY_B = 0x3FEF_FFFF_FFFF_FFFF  # 1 - 2^-53
D_ONE = 0x3FF0_0000_0000_0000  # 1.0
D_ONE_HALF = 0x3FF8_0000_0000_0000  # 1.5
D_TWO = 0x4000_0000_0000_0000  # 2.0
D_TWO_HALF = 0x4004_0000_0000_0000  # 2.5
D_THREE = 0x4008_0000_0000_0000  # 3.0
D_NEG_TWO_HALF = 0xC004_0000_0000_0000  # -2.5
D_ODD_TEST = 0x3FF0_0000_0000_0001  # 1 + 2^-52 (inexact in single -> FCVTXN sets LSB=1!)
D_MAX = 0x7FEF_FFFF_FFFF_FFFF
D_PINF = 0x7FF0_0000_0000_0000
D_NINF = 0xFFF0_0000_0000_0000
D_DEF_NAN = 0x7FF8_0000_0000_0000
D_QNAN_1 = 0x7FF8_0000_0000_0011
D_QNAN_NEG = 0xFFF8_0000_0000_0022
D_SNAN_1 = 0x7FF0_0000_0000_0033
D_SNAN_NEG = 0xFFF0_0000_0000_0044


def detect_host_features() -> Dict[str, bool]:
    """Detect native AArch64 host FP/AdvSIMD features (`fp`, `asimd`, `fp16`, `rdm`)."""
    feats: set[str] = set()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("features"):
                _, _, rhs = line.partition(":")
                feats.update(rhs.strip().split())
                break
    if not feats:
        try:
            libc = ctypes.CDLL(None)
            libc.getauxval.argtypes = [ctypes.c_ulong]
            libc.getauxval.restype = ctypes.c_ulong
            hwcap = int(libc.getauxval(16))  # AT_HWCAP = 16
            if hwcap & (1 << 0):
                feats.add("fp")
            if hwcap & (1 << 1):
                feats.add("asimd")
            if hwcap & (1 << 9):
                feats.add("fphp")
            if hwcap & (1 << 10):
                feats.add("asimdhp")
            if hwcap & (1 << 12):
                feats.add("asimdrdm")
        except Exception:
            pass
    return {
        "fp": "fp" in feats,
        "asimd": "asimd" in feats,
        "fp16": ("fphp" in feats and "asimdhp" in feats),
        "rdm": "asimdrdm" in feats,
    }


def pack_lanes(width: int, lanes: Sequence[int]) -> int:
    mask = (1 << width) - 1
    acc = 0
    for i, v in enumerate(lanes):
        acc |= (v & mask) << (i * width)
    return acc & MASK128


def det_fp_state(rng: random.Random, fpcr: int = 0, fpsr: int = 0) -> RegState:
    """Deterministic pre-state with rich non-zero 128-bit values across ALL V0..V31."""
    st = det_state(rng)
    st.fpcr = fpcr
    st.fpsr = fpsr
    # Populate all 32 128-bit vector registers with diverse non-trivial finite/edge lanes
    # (including upper 64 bits set so scalar zero-extension and V0/V1 preservation are always tested).
    s_pool = [
        S_ONE, S_NEG_ONE_HALF, S_TWO_HALF, S_HALF, S_PT3, S_PZERO, S_NZERO, S_THREE,
        0x4128_0000, 0xC1A4_0000, 0x3E80_0000, 0xBF40_0000, S_NORM_MIN, S_SUB_MAX,
    ]
    d_pool = [
        D_ONE, D_ONE_HALF, D_NEG_TWO_HALF, D_HALF, D_PT3, D_TWO, D_THREE, D_PZERO, D_NZERO,
        0x4024_0000_0000_0000, 0xC039_8000_0000_0000, D_NORM_MIN,
    ]
    vs: List[int] = []
    for i in range(32):
        if i % 3 == 0:
            vs.append(pack_lanes(32, [s_pool[(i + k) % len(s_pool)] for k in range(4)]))
        elif i % 3 == 1:
            vs.append(pack_lanes(64, [d_pool[(i + k) % len(d_pool)] for k in range(2)]))
        else:
            lo = rng.getrandbits(64)
            hi = rng.getrandbits(64) | (1 << 62)
            vs.append(((hi << 64) | lo) & MASK128)
    st.v = vs
    return st


# ---------------------------------------------------------------------------
# A64 Scalar FP encoders (`floatdp1`, `floatdp2`, `floatdp3`, `floatimm`,
# `floatsel`, `floatcmp`, `floatccmp`, `float2int`, `float2fix`)
# ---------------------------------------------------------------------------

def enc_floatdp1(ftype: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((opcode & 0x3F) << 15)
        | (0b10000 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_floatdp2(ftype: int, opcode: int, rm: int, rn: int, rd: int) -> int:
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 0xF) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_floatdp3(ftype: int, o1: int, rm: int, o0: int, ra: int, rn: int, rd: int) -> int:
    return (
        (0b00011111 << 24)
        | ((ftype & 3) << 22)
        | ((o1 & 1) << 21)
        | ((rm & 31) << 16)
        | ((o0 & 1) << 15)
        | ((ra & 31) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_floatimm(ftype: int, imm8: int, rd: int) -> int:
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((imm8 & 0xFF) << 13)
        | (0b10000000 << 5)
        | (rd & 31)
    )


def enc_floatsel(ftype: int, rm: int, cond: int, rn: int, rd: int) -> int:
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((cond & 15) << 12)
        | (0b11 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_floatcmp(ftype: int, rm: int, opcode2: int, rn: int) -> int:
    # opcode2: 0x00=FCMP reg, 0x08=FCMP #0.0, 0x10=FCMPE reg, 0x18=FCMPE #0.0
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | (0b001000 << 10)
        | ((rn & 31) << 5)
        | (opcode2 & 0x1F)
    )


def enc_floatccmp(ftype: int, rm: int, cond: int, rn: int, op: int, nzcv: int) -> int:
    # op=0: FCCMP, op=1: FCCMPE
    return (
        (0b00011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((cond & 15) << 12)
        | (0b01 << 10)
        | ((rn & 31) << 5)
        | ((op & 1) << 4)
        | (nzcv & 15)
    )


def enc_float2int(sf: int, ftype: int, rmode: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b0011110 << 24)
        | ((ftype & 3) << 22)
        | (1 << 21)
        | ((rmode & 3) << 19)
        | ((opcode & 7) << 16)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_float2fix(sf: int, ftype: int, rmode: int, opcode: int, scale: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b0011110 << 24)
        | ((ftype & 3) << 22)
        | ((rmode & 3) << 19)
        | ((opcode & 7) << 16)
        | ((scale & 0x3F) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


# ---------------------------------------------------------------------------
# A64 AdvSIMD Vector & Scalar encoders
# ---------------------------------------------------------------------------

def enc_asimdsame(q: int, u: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((size & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 0x1F) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdsame2(q: int, u: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((size & 3) << 22)
        | ((rm & 31) << 16)
        | (0b10000 << 11)
        | ((opcode & 1) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdsamefp16(q: int, u: int, a: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((a & 1) << 23)
        | (0b10 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 7) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdmisc(q: int, u: int, size: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((size & 3) << 22)
        | (0b10000 << 17)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdmiscfp16(q: int, u: int, a: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((a & 1) << 23)
        | (0b1111000 << 16)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdall(q: int, u: int, size: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((size & 3) << 22)
        | (0b11000 << 17)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdperm(q: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | (0b001110 << 24)
        | ((size & 3) << 22)
        | ((rm & 31) << 16)
        | ((opcode & 7) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdext(q: int, rm: int, imm4: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | (0b101110000 << 21)
        | ((rm & 31) << 16)
        | ((imm4 & 15) << 11)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdtbl(q: int, rm: int, length: int, op: int, rn: int, rd: int) -> int:
    # length: 0..3 -> 1..4 regs; op: 0=TBL, 1=TBX
    return (
        ((q & 1) << 30)
        | (0b001110000 << 21)
        | ((rm & 31) << 16)
        | ((length & 3) << 13)
        | ((op & 1) << 12)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdins_gen(imm5: int, rn: int, rd: int) -> int:
    # INS Vd.<Ts>[index], Rn
    return (0b01001110000 << 21) | ((imm5 & 31) << 16) | (0b000111 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_asimdins_elem(imm5: int, imm4: int, rn: int, rd: int) -> int:
    # INS Vd.<Ts>[dst], Vn.<Ts>[src]
    return (
        (0b01101110000 << 21)
        | ((imm5 & 31) << 16)
        | ((imm4 & 15) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimd_dup_gen(q: int, imm5: int, rn: int, rd: int) -> int:
    return ((q & 1) << 30) | (0b001110000 << 21) | ((imm5 & 31) << 16) | (0b000011 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_asimd_umov(q: int, imm5: int, rn: int, rd: int) -> int:
    return ((q & 1) << 30) | (0b001110000 << 21) | ((imm5 & 31) << 16) | (0b001111 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_asimd_smov(q: int, imm5: int, rn: int, rd: int) -> int:
    return ((q & 1) << 30) | (0b001110000 << 21) | ((imm5 & 31) << 16) | (0b001011 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_asimddiff(q: int, u: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01110 << 24)
        | ((size & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 15) << 12)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdelem(
    q: int, u: int, size: int, lbit: int, mbit: int, rm4: int, opcode: int, hbit: int, rn: int, rd: int
) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b01111 << 24)
        | ((size & 3) << 22)
        | ((lbit & 1) << 21)
        | ((mbit & 1) << 20)
        | ((rm4 & 15) << 16)
        | ((opcode & 15) << 12)
        | ((hbit & 1) << 11)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdshf(q: int, u: int, immh: int, immb: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((u & 1) << 29)
        | (0b011110 << 23)
        | ((immh & 15) << 19)
        | ((immb & 7) << 16)
        | ((opcode & 31) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asimdimm(q: int, op: int, abc: int, cmode: int, o2: int, defgh: int, rd: int) -> int:
    return (
        ((q & 1) << 30)
        | ((op & 1) << 29)
        | (0b0111100000 << 19)
        | ((abc & 7) << 16)
        | ((cmode & 15) << 12)
        | ((o2 & 1) << 11)
        | (1 << 10)
        | ((defgh & 31) << 5)
        | (rd & 31)
    )


def enc_asisdmiscfp16(u: int, a: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((a & 1) << 23)
        | (0b111100 << 17)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisddiff(size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01011110 << 24)
        | ((size & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 15) << 12)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdelem(
    u: int, size: int, lbit: int, mbit: int, rm4: int, opcode: int, hbit: int, rn: int, rd: int
) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11111 << 24)
        | ((size & 3) << 22)
        | ((lbit & 1) << 21)
        | ((mbit & 1) << 20)
        | ((rm4 & 15) << 16)
        | ((opcode & 15) << 12)
        | ((hbit & 1) << 11)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdshf(u: int, immh: int, immb: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b111110 << 23)
        | ((immh & 15) << 19)
        | ((immb & 7) << 16)
        | ((opcode & 31) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdone(imm5: int, rn: int, rd: int) -> int:
    return (
        (0b01011110000 << 21)
        | ((imm5 & 31) << 16)
        | (0b000001 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdsame(u: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((size & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 0x1F) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdsame2(u: int, size: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    # SQRDMLAH (opcode=0) / SQRDMLSH (opcode=1), U=1, size=1 (H) or 2 (S)
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((size & 3) << 22)
        | ((rm & 31) << 16)
        | (0b10000 << 11)
        | ((opcode & 1) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdsamefp16(u: int, a: int, rm: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((a & 1) << 23)
        | (0b10 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 7) << 11)
        | (1 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdmisc(u: int, size: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((size & 3) << 22)
        | (0b10000 << 17)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_asisdpair(u: int, size: int, opcode: int, rn: int, rd: int) -> int:
    return (
        (0b01 << 30)
        | ((u & 1) << 29)
        | (0b11110 << 24)
        | ((size & 3) << 22)
        | (0b11000 << 17)
        | ((opcode & 0x1F) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


# ---------------------------------------------------------------------------
# A64 FP/AdvSIMD Load/Store & Structure encoders
# ---------------------------------------------------------------------------

def enc_fp_ldst_pos(size: int, opc: int, imm12: int, rn: int, rt: int) -> int:
    # V=1 unsigned offset: B(0,0/1), H(1,0/1), S(2,0/1), D(3,0/1), Q(0,2/3)
    return (
        ((size & 3) << 30)
        | (0b111101 << 24)
        | ((opc & 3) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_fp_ldst_imm(size: int, opc: int, imm9: int, mode: int, rn: int, rt: int) -> int:
    # mode: 0=unscaled(LDUR/STUR), 1=post-index, 3=pre-index
    return (
        ((size & 3) << 30)
        | (0b111100 << 24)
        | ((opc & 3) << 22)
        | ((imm9 & 0x1FF) << 12)
        | ((mode & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_fp_ldst_regoff(size: int, opc: int, rm: int, option: int, s: int, rn: int, rt: int) -> int:
    return (
        ((size & 3) << 30)
        | (0b111100 << 24)
        | ((opc & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((option & 7) << 13)
        | ((s & 1) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_fp_loadlit(opc: int, imm19: int, rt: int) -> int:
    # opc: 0=S, 1=D, 2=Q
    return ((opc & 3) << 30) | (0b011100 << 24) | ((imm19 & 0x7FFFF) << 5) | (rt & 31)


def enc_fp_ldst_pair(opc: int, mode: int, lbit: int, imm7: int, rt2: int, rn: int, rt: int) -> int:
    # opc: 0=S, 1=D, 2=Q; mode: 0=NP, 1=post, 2=off, 3=pre; lbit: 0=STP, 1=LDP
    return (
        ((opc & 3) << 30)
        | (0b1011 << 26)
        | ((mode & 3) << 23)
        | ((lbit & 1) << 22)
        | ((imm7 & 0x7F) << 15)
        | ((rt2 & 31) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_asisdlse(q: int, lbit: int, opcode: int, size: int, rn: int, rt: int) -> int:
    # AdvSIMD multiple structures no-wb:
    # opcode: 0=LD4/ST4, 2=LD1(4reg), 4=LD3/ST3, 6=LD1(3reg), 7=LD1(1reg), 8=LD2/ST2, 10=LD1(2reg)
    return (
        ((q & 1) << 30)
        | (0b0011000 << 23)
        | ((lbit & 1) << 22)
        | (0b000000 << 16)
        | ((opcode & 15) << 12)
        | ((size & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_asisdlsep(q: int, lbit: int, rm: int, opcode: int, size: int, rn: int, rt: int) -> int:
    # AdvSIMD multiple structures post-index: rm=31 -> imm post-index, rm=0..30 -> reg post-index
    return (
        ((q & 1) << 30)
        | (0b0011001 << 23)
        | ((lbit & 1) << 22)
        | ((rm & 31) << 16)
        | ((opcode & 15) << 12)
        | ((size & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_asisdlso(q: int, lbit: int, r: int, opcode: int, s: int, size: int, rn: int, rt: int) -> int:
    # AdvSIMD single structure / replicate no-wb
    return (
        ((q & 1) << 30)
        | (0b0011010 << 23)
        | ((lbit & 1) << 22)
        | ((r & 1) << 21)
        | (0b00000 << 16)
        | ((opcode & 7) << 13)
        | ((s & 1) << 12)
        | ((size & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_asisdlsop(q: int, lbit: int, r: int, rm: int, opcode: int, s: int, size: int, rn: int, rt: int) -> int:
    # AdvSIMD single structure / replicate post-index: rm=31 -> imm, rm=0..30 -> reg
    return (
        ((q & 1) << 30)
        | (0b0011011 << 23)
        | ((lbit & 1) << 22)
        | ((r & 1) << 21)
        | ((rm & 31) << 16)
        | ((opcode & 7) << 13)
        | ((s & 1) << 12)
        | ((size & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


# ---------------------------------------------------------------------------
# Independent XML-derived baseline words across all 33 `simd_dp` Encoding Classes
# (synthesized directly from Arm ISA_A64_xml by `tools/a64-spec/emit_vectors.py`,
# independent of `AArch64.Encode`, embedded as bare 32-bit integers for offline CI).
# ---------------------------------------------------------------------------

INDEPENDENT_XML_SIMD_WORDS: Tuple[Tuple[str, str, int, Tuple[str, ...]], ...] = (
    ("asimdall", "SADDLV_asimdall_only", 0x0E303800, ("FEAT_AdvSIMD",)),
    ("asimdall", "FMINV_asimdall_only_SD", 0x6EB0F9EA, ("FEAT_AdvSIMD",)),
    ("asimddiff", "SADDL_asimddiff_L", 0x4E660146, ("FEAT_AdvSIMD",)),
    ("asimddiff", "UMULL_asimddiff_L", 0x2E7EC266, ("FEAT_AdvSIMD",)),
    ("asimdelem", "SMLAL_asimdelem_L", 0x0F90285A, ("FEAT_AdvSIMD",)),
    ("asimdelem", "FMULX_asimdelem_R_SD", 0x2FAA9AF2, ("FEAT_AdvSIMD",)),
    ("asimdext", "EXT_asimdext_only", 0x6E0C6866, ("FEAT_AdvSIMD",)),
    ("asimdimm", "MOVI_asimdimm_L_sl", 0x0F0444C6, ("FEAT_AdvSIMD",)),
    ("asimdimm", "FMOV_asimdimm_D2_d", 0x6F02F642, ("FEAT_AdvSIMD",)),
    ("asimdins", "DUP_asimdins_DV_v", 0x0E1A0472, ("FEAT_AdvSIMD",)),
    ("asimdins", "INS_asimdins_IV_v", 0x6E1A6DC6, ("FEAT_AdvSIMD",)),
    ("asimdmisc", "REV64_asimdmisc_R", 0x4E600BDA, ("FEAT_AdvSIMD",)),
    ("asimdmisc", "FSQRT_asimdmisc_R", 0x6EA1F872, ("FEAT_AdvSIMD",)),
    ("asimdmiscfp16", "FRINTN_asimdmiscfp16_R", 0x0E798A5E, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asimdmiscfp16", "FSQRT_asimdmiscfp16_R", 0x2EF9FA7A, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asimdperm", "UZP1_asimdperm_only", 0x0E5E1A56, ("FEAT_AdvSIMD",)),
    ("asimdperm", "UZP1_asimdperm_only_q", 0x4E461946, ("FEAT_AdvSIMD",)),
    ("asimdsame", "SHADD_asimdsame_only", 0x0EB0054A, ("FEAT_AdvSIMD",)),
    ("asimdsame", "BIF_asimdsame_only", 0x2EE01CC2, ("FEAT_AdvSIMD",)),
    ("asimdsame2", "SQRDMLAH_asimdsame2_only", 0x2E588642, ("FEAT_AdvSIMD", "FEAT_RDM")),
    ("asimdsame2", "SQRDMLSH_asimdsame2_only", 0x6E468D76, ("FEAT_AdvSIMD", "FEAT_RDM")),
    ("asimdsamefp16", "FMAXNM_asimdsamefp16_only", 0x4E4607EE, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asimdsamefp16", "FMINP_asimdsamefp16_only", 0x2ECE37EA, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asimdshf", "SSHR_asimdshf_R", 0x0F3006DA, ("FEAT_AdvSIMD",)),
    ("asimdshf", "FCVTZU_asimdshf_C", 0x2F36FEEA, ("FEAT_AdvSIMD",)),
    ("asimdtbl", "TBL_asimdtbl_L1_1", 0x0E06007A, ("FEAT_AdvSIMD",)),
    ("asimdtbl", "TBX_asimdtbl_L4_4", 0x0E027262, ("FEAT_AdvSIMD",)),
    ("asisddiff", "SQDMLSL_asisddiff_only", 0x5E64B25E, ("FEAT_AdvSIMD",)),
    ("asisddiff", "SQDMULL_asisddiff_only", 0x5EA0D2F2, ("FEAT_AdvSIMD",)),
    ("asisdelem", "SQDMLAL_asisdelem_L", 0x5FBC3A52, ("FEAT_AdvSIMD",)),
    ("asisdelem", "FMULX_asisdelem_R_SD", 0x7FAA9B5E, ("FEAT_AdvSIMD",)),
    ("asisdmisc", "SUQADD_asisdmisc_R", 0x5EA0384A, ("FEAT_AdvSIMD",)),
    ("asisdmisc", "NEG_asisdmisc_R", 0x7EE0B86A, ("FEAT_AdvSIMD",)),
    ("asisdmiscfp16", "FCVTNS_asisdmiscfp16_R", 0x5E79AA42, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asisdmiscfp16", "FRSQRTE_asisdmiscfp16_R", 0x7EF9D8D2, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asisdone", "DUP_asisdone_only", 0x5E0807C6, ("FEAT_AdvSIMD",)),
    ("asisdpair", "FMAXNMP_asisdpair_only_H", 0x5E30CBF2, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asisdpair", "FMINP_asisdpair_only_SD", 0x7EF0F8D6, ("FEAT_AdvSIMD",)),
    ("asisdsame", "SQADD_asisdsame_only", 0x5EA60DDE, ("FEAT_AdvSIMD",)),
    ("asisdsame", "CMEQ_asisdsame_only", 0x7EEE8F62, ("FEAT_AdvSIMD",)),
    ("asisdsame2", "SQRDMLAH_asisdsame2_only", 0x7E52855A, ("FEAT_AdvSIMD", "FEAT_RDM")),
    ("asisdsame2", "SQRDMLSH_asisdsame2_only", 0x7E5C8ED2, ("FEAT_AdvSIMD", "FEAT_RDM")),
    ("asisdsamefp16", "FMULX_asisdsamefp16_only", 0x5E441E4E, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asisdsamefp16", "FACGT_asisdsamefp16_only", 0x7EDE2E4E, ("FEAT_AdvSIMD", "FEAT_FP16")),
    ("asisdshf", "SSHR_asisdshf_R", 0x5F460752, ("FEAT_AdvSIMD",)),
    ("asisdshf", "FCVTZU_asisdshf_C", 0x7F74FE66, ("FEAT_AdvSIMD",)),
    ("float2fix", "SCVTF_S32_float2fix", 0x1E02FFFF, ("FEAT_FP",)),
    ("float2fix", "FCVTZU_64H_float2fix", 0x9ED9DD46, ("FEAT_FP", "FEAT_FP16")),
    ("float2int", "FCVTNS_32S_float2int", 0x1E200166, ("FEAT_FP",)),
    ("float2int", "FCVTZU_64H_float2int", 0x9EF901E6, ("FEAT_FP", "FEAT_FP16")),
    ("floatccmp", "FCCMP_S_floatccmp", 0x1E30E562, ("FEAT_FP",)),
    ("floatccmp", "FCCMPE_H_floatccmp", 0x1EF854DA, ("FEAT_FP", "FEAT_FP16")),
    ("floatcmp", "FCMP_S_floatcmp", 0x1E2A2240, ("FEAT_FP",)),
    ("floatcmp", "FCMPE_HZ_floatcmp", 0x1EE02178, ("FEAT_FP", "FEAT_FP16")),
    ("floatdp1", "FMOV_S_floatdp1", 0x1E204262, ("FEAT_FP",)),
    ("floatdp1", "FRINTI_H_floatdp1", 0x1EE7C176, ("FEAT_FP", "FEAT_FP16")),
    ("floatdp2", "FMUL_S_floatdp2", 0x1E22087A, ("FEAT_FP",)),
    ("floatdp2", "FNMUL_H_floatdp2", 0x1EE88AF2, ("FEAT_FP", "FEAT_FP16")),
    ("floatdp3", "FMADD_S_floatdp3", 0x1F067D52, ("FEAT_FP",)),
    ("floatdp3", "FNMSUB_H_floatdp3", 0x1FE4DDE6, ("FEAT_FP", "FEAT_FP16")),
    ("floatimm", "FMOV_S_floatimm", 0x1E20501A, ("FEAT_FP",)),
    ("floatimm", "FMOV_H_floatimm", 0x1EE2D006, ("FEAT_FP", "FEAT_FP16")),
    ("floatsel", "FCSEL_S_floatsel", 0x1E2ACFF2, ("FEAT_FP",)),
    ("floatsel", "FCSEL_H_floatsel", 0x1EE2FEEA, ("FEAT_FP", "FEAT_FP16")),
)


def build_fpsimd_corpus(
    seed: int = 0xA64_F919,
    quick: bool = False,
    has_fp16: bool | None = None,
) -> List[TestCase]:
    """Build deterministic FP & AdvSIMD register corpus covering all 33 `simd_dp` classes
    and every ARMv8.2-A IEEE-754, rounding, FPCR, estimate, RDM, and AdvSIMD corner case."""
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]

    rng = random.Random(seed)
    cases: List[TestCase] = []
    idx = 0

    def add_fp(
        enc_class: str,
        desc: str,
        words: List[int],
        pre: RegState | None = None,
    ) -> None:
        nonlocal idx
        st = pre.copy() if pre is not None else det_fp_state(rng)
        cases.append(
            TestCase(
                name=f"fp_{idx:04d}_{enc_class}",
                enc_class=enc_class,
                desc=desc,
                words=words,
                pre=st,
                uses_fp=True,
            )
        )
        idx += 1

    # Active scalar FP types: single (0), double (1), and half (3) if host supports FEAT_FP16
    fp_types = [(0, "S", S_ONE, S_ONE_HALF, S_NEG_TWO_HALF, S_PZERO, S_NZERO, S_PINF, S_NINF,
                 S_SUB_MIN, S_NORM_MIN, S_BEFORE_TINY_B, S_PT3, S_QNAN_1, S_QNAN_NEG, S_SNAN_1),
                (1, "D", D_ONE, D_ONE_HALF, D_NEG_TWO_HALF, D_PZERO, D_NZERO, D_PINF, D_NINF,
                 D_SUB_MIN, D_NORM_MIN, D_BEFORE_TINY_B, D_PT3, D_QNAN_1, D_QNAN_NEG, D_SNAN_1)]
    if has_fp16:
        fp_types.append(
            (3, "H", H_ONE, H_ONE_HALF, H_NEG_TWO_HALF, H_PZERO, H_NZERO, H_PINF, H_NINF,
             H_SUB_MIN, H_NORM_MIN, H_BEFORE_TINY_B, H_HALF, H_QNAN_1, H_QNAN_NEG, H_SNAN_1)
        )

    # =========================================================================
    # 1. Scalar FP: arithmetic, NaN priority, DN=1, FPMulAdd(0,Inf,qNaN),
    #    before-rounding tininess, FZ=1, FZ16=1, AHP=1, all 6 rounding modes,
    #    FMIN/FMAX vs FMINNM/FMAXNM, pure bit-level FMOV/FNEG/FABS/FCSEL
    # =========================================================================
    for ftype, ftag, f_one, f_1p5, f_n2p5, f_pz, f_nz, f_pinf, f_ninf, f_sub, f_nmin, f_btiny, f_pt3, f_q1, f_qn, f_s1 in fp_types:
        # 1a. Pure bit-level FMOV, FABS, FNEG (must NEVER quiet sNaN or raise FPSR flags!)
        for opc, mname in ((0, "FMOV"), (1, "FABS"), (2, "FNEG")):
            st = det_fp_state(rng)
            st.v[1] = (0xDEAD_BEEF_CAFE_BABE << 64) | f_s1
            add_fp("floatdp1", f"{mname}({ftag}) on sNaN (bit-level, no IOC)", [enc_floatdp1(ftype, opc, 1, 0)], st)
            st2 = det_fp_state(rng)
            st2.v[1] = (0x1111_2222_3333_4444 << 64) | f_qn
            add_fp("floatdp1", f"{mname}({ftag}) on -qNaN (bit-level)", [enc_floatdp1(ftype, opc, 1, 0)], st2)

        # 1b. FSQRT (normal, -0.0 -> -0.0, -1.0 -> defaultNan+IOC, +Inf, sNaN)
        for vtag, vval in (("1.5", f_1p5), ("-0.0", f_nz), ("-2.5(IOC)", f_n2p5), ("+Inf", f_pinf), ("sNaN", f_s1)):
            if quick and vtag in ("+Inf", "sNaN"):
                continue
            st = det_fp_state(rng)
            st.v[1] = (0xAAAA_5555_0000_0000 << 64) | vval
            add_fp("floatdp1", f"FSQRT({ftag}) {vtag}", [enc_floatdp1(ftype, 3, 1, 0)], st)

        # 1c. FRINT{N,P,M,Z,A,X,I} across ties (1.5, -2.5) and dynamic FPCR.RMode
        r_specs = [(8, "FRINTN"), (9, "FRINTP"), (10, "FRINTM"), (11, "FRINTZ"), (12, "FRINTA"), (14, "FRINTX"), (15, "FRINTI")]
        for opc, rname in r_specs:
            st = det_fp_state(rng, fpcr=FPCR_RP if opc == 15 else 0)
            st.v[1] = f_n2p5
            add_fp("floatdp1", f"{rname}({ftag}) -2.5", [enc_floatdp1(ftype, opc, 1, 0)], st)
            if not quick:
                st2 = det_fp_state(rng, fpcr=FPCR_RM if opc == 15 else 0)
                st2.v[1] = f_1p5
                add_fp("floatdp1", f"{rname}({ftag}) 1.5", [enc_floatdp1(ftype, opc, 1, 0)], st2)

        # 1d. Dynamic FPCR.RMode (RN, RP, RM, RZ) on FADD/FMUL/FDIV
        for rm_bits, rm_name in ((FPCR_RN, "RN"), (FPCR_RP, "RP"), (FPCR_RM, "RM"), (FPCR_RZ, "RZ")):
            st = det_fp_state(rng, fpcr=rm_bits)
            st.v[1] = f_n2p5
            st.v[2] = f_pt3
            add_fp("floatdp2", f"FDIV({ftag}) {rm_name}", [enc_floatdp2(ftype, 1, 2, 1, 0)], st)

        # 1e. FADD/FSUB/FMUL/FDIV/FNMUL + sNaN-over-qNaN + DN=1 + defaultNan (0/0, Inf-Inf)
        st_snan = det_fp_state(rng)
        st_snan.v[1] = f_q1
        st_snan.v[2] = f_s1
        add_fp("floatdp2", f"FADD({ftag}) qNaN + sNaN (sNaN beats qNaN + IOC)", [enc_floatdp2(ftype, 2, 2, 1, 0)], st_snan)

        st_dn = det_fp_state(rng, fpcr=FPCR_DN)
        st_dn.v[1] = f_qn
        st_dn.v[2] = f_one
        add_fp("floatdp2", f"FADD({ftag}) DN=1 canonicalizes -qNaN to positive defaultNan", [enc_floatdp2(ftype, 2, 2, 1, 0)], st_dn)

        st_inv = det_fp_state(rng)
        st_inv.v[1] = f_pz
        st_inv.v[2] = f_pz
        add_fp("floatdp2", f"FDIV({ftag}) 0/0 -> positive defaultNan + IOC", [enc_floatdp2(ftype, 1, 2, 1, 0)], st_inv)

        st_infsub = det_fp_state(rng)
        st_infsub.v[1] = f_pinf
        st_infsub.v[2] = f_pinf
        add_fp("floatdp2", f"FSUB({ftag}) +Inf - +Inf -> positive defaultNan + IOC", [enc_floatdp2(ftype, 3, 2, 1, 0)], st_infsub)

        st_fnmul = det_fp_state(rng)
        st_fnmul.v[1] = f_1p5
        st_fnmul.v[2] = f_n2p5
        add_fp("floatdp2", f"FNMUL({ftag}) 1.5 * -2.5", [enc_floatdp2(ftype, 8, 2, 1, 0)], st_fnmul)

        # 1f. Before-rounding tininess: minNormal * (1 - 2^-(p+1)) -> rounds to minNormal AND raises UFC+IXC!
        st_bt = det_fp_state(rng)
        st_bt.v[1] = f_nmin
        st_bt.v[2] = f_btiny
        add_fp("floatdp2", f"FMUL({ftag}) before-rounding tininess (UFC+IXC)", [enc_floatdp2(ftype, 0, 2, 1, 0)], st_bt)

        # 1g. FPCR.FZ=1 (single/double: IDC on subnormal in, UFC without IXC on tiny out)
        #     and FPCR.FZ16=1 (half: IDC=0 on subnormal in, UFC without IXC on tiny out!)
        fz_bit = FPCR_FZ16 if ftype == 3 else FPCR_FZ
        fz_tag = "FZ16" if ftype == 3 else "FZ"
        st_fz_in = det_fp_state(rng, fpcr=fz_bit)
        st_fz_in.v[1] = f_sub
        st_fz_in.v[2] = f_one
        add_fp("floatdp2", f"FADD({ftag}) {fz_tag}=1 subnormal input flush", [enc_floatdp2(ftype, 2, 2, 1, 0)], st_fz_in)

        st_fz_out = det_fp_state(rng, fpcr=fz_bit)
        st_fz_out.v[1] = f_nmin
        st_fz_out.v[2] = f_pt3
        add_fp("floatdp2", f"FMUL({ftag}) {fz_tag}=1 tiny output flush (UFC, no IXC)", [enc_floatdp2(ftype, 0, 2, 1, 0)], st_fz_out)

        # 1h. FMIN/FMAX vs FMINNM/FMAXNM (-0.0/+0.0, qNaN, sNaN)
        for opc, mname in ((4, "FMAX"), (5, "FMIN"), (6, "FMAXNM"), (7, "FMINNM")):
            st_z = det_fp_state(rng)
            st_z.v[1] = f_nz
            st_z.v[2] = f_pz
            add_fp("floatdp2", f"{mname}({ftag}) -0.0 vs +0.0", [enc_floatdp2(ftype, opc, 2, 1, 0)], st_z)
            st_q = det_fp_state(rng)
            st_q.v[1] = f_q1
            st_q.v[2] = f_one
            add_fp("floatdp2", f"{mname}({ftag}) qNaN vs 1.0", [enc_floatdp2(ftype, opc, 2, 1, 0)], st_q)
            if not quick:
                st_s = det_fp_state(rng)
                st_s.v[1] = f_one
                st_s.v[2] = f_s1
                add_fp("floatdp2", f"{mname}({ftag}) 1.0 vs sNaN", [enc_floatdp2(ftype, opc, 2, 1, 0)], st_s)

        # 1i. floatdp3: FMADD/FMSUB/FNMADD/FNMSUB + FPMulAdd(0, Inf, qNaN) -> defaultNan + IOC even with DN=0!
        st_fma_q = det_fp_state(rng, fpcr=0)
        st_fma_q.v[1] = f_pz     # rn = +0.0
        st_fma_q.v[2] = f_pinf   # rm = +Inf
        st_fma_q.v[3] = f_q1     # ra = qNaN
        add_fp("floatdp3", f"FMADD({ftag}) (0, Inf, qNaN) DN=0 -> defaultNan + IOC", [enc_floatdp3(ftype, 0, 2, 0, 3, 1, 0)], st_fma_q)

        st_fma_s = det_fp_state(rng, fpcr=0)
        st_fma_s.v[1] = f_q1     # rn = qNaN
        st_fma_s.v[2] = f_s1     # rm = sNaN
        st_fma_s.v[3] = f_qn     # ra = -qNaN
        add_fp("floatdp3", f"FMADD({ftag}) (qNaN, sNaN, -qNaN) -> sNaN beats qNaN", [enc_floatdp3(ftype, 0, 2, 0, 3, 1, 0)], st_fma_s)

        for o1, o0, fname in ((0, 0, "FMADD"), (0, 1, "FMSUB"), (1, 0, "FNMADD"), (1, 1, "FNMSUB")):
            st_f3 = det_fp_state(rng)
            st_f3.v[1] = f_1p5
            st_f3.v[2] = f_n2p5
            st_f3.v[3] = f_pt3
            add_fp("floatdp3", f"{fname}({ftag}) fused single-rounding", [enc_floatdp3(ftype, o1, 2, o0, 3, 1, 0)], st_f3)

        # 1j. floatimm: FMOV #imm8
        add_fp("floatimm", f"FMOV({ftag}) #imm8=0x70 (1.0)", [enc_floatimm(ftype, 0x70, 0)])
        add_fp("floatimm", f"FMOV({ftag}) #imm8=0xF6 (-2.75)", [enc_floatimm(ftype, 0xF6, 1)])

        # 1k. floatsel: FCSEL (pure bit-level on sNaN, cond true & false)
        st_sel = det_fp_state(rng)
        st_sel.flags = 0b0100  # Z=1 -> EQ true
        st_sel.v[1] = f_s1
        st_sel.v[2] = f_qn
        add_fp("floatsel", f"FCSEL({ftag}) EQ true picks sNaN without quieting", [enc_floatsel(ftype, 2, 0, 1, 0)], st_sel)
        st_sel2 = st_sel.copy()
        st_sel2.flags = 0b0000  # Z=0 -> EQ false
        add_fp("floatsel", f"FCSEL({ftag}) EQ false picks -qNaN without quieting", [enc_floatsel(ftype, 2, 0, 1, 0)], st_sel2)

        # 1l. floatcmp & floatccmp (lt, eq, gt, unordered, qNaN quiet vs FCMPE IOC, sNaN IOC, #0.0)
        for v1, v2, ctag in ((f_n2p5, f_1p5, "lt"), (f_nz, f_pz, "-0==+0"), (f_1p5, f_n2p5, "gt"), (f_q1, f_one, "qNaN"), (f_s1, f_one, "sNaN")):
            if quick and ctag in ("gt", "sNaN"):
                continue
            st_c = det_fp_state(rng)
            st_c.v[1] = v1
            st_c.v[2] = v2
            add_fp("floatcmp", f"FCMP({ftag}) {ctag}", [enc_floatcmp(ftype, 2, 0x00, 1)], st_c)
            add_fp("floatcmp", f"FCMPE({ftag}) {ctag}", [enc_floatcmp(ftype, 2, 0x10, 1)], st_c)
        st_cz = det_fp_state(rng)
        st_cz.v[1] = f_n2p5
        add_fp("floatcmp", f"FCMP({ftag}) #0.0", [enc_floatcmp(ftype, 0, 0x08, 1)], st_cz)
        add_fp("floatcmp", f"FCMPE({ftag}) #0.0", [enc_floatcmp(ftype, 0, 0x18, 1)], st_cz)

        st_cc = det_fp_state(rng)
        st_cc.flags = 0b0100  # EQ true
        st_cc.v[1] = f_q1
        st_cc.v[2] = f_one
        add_fp("floatccmp", f"FCCMP({ftag}) EQ true qNaN", [enc_floatccmp(ftype, 2, 0, 1, 0, 0b1010)], st_cc)
        add_fp("floatccmp", f"FCCMPE({ftag}) EQ true qNaN (IOC)", [enc_floatccmp(ftype, 2, 0, 1, 1, 0b1010)], st_cc)
        st_ccf = st_cc.copy()
        st_ccf.flags = 0b0000  # EQ false -> takes #nzcv without raising IOC!
        add_fp("floatccmp", f"FCCMPE({ftag}) EQ false takes imm4 no IOC", [enc_floatccmp(ftype, 2, 0, 1, 1, 0b1010)], st_ccf)

    # 1m. FCVT half<->single<->double including FPCR.AHP=1, FPCR.FZ16=1 ignored by FCVT, and FEAT_FP16 ignoring AHP=1!
    for opc, cname, val, fpcr_v in (
        (5, "FCVT D<-S (subnormal, FZ=1)", S_SUB_MAX, FPCR_FZ),
        (4, "FCVT S<-D (before-rounding tiny)", 0x380F_FFFF_FFFF_FFFF, 0),
        (7, "FCVT H<-S (1.5, IEEE)", S_ONE_HALF, 0),
        (7, "FCVT H<-S (65536.0, AHP=1 -> 0x7C00)", S_LARGE_65536, FPCR_AHP),
        (7, "FCVT H<-S (131008.0, AHP=1 -> 0x7FFF)", S_LARGE_131008, FPCR_AHP),
        (7, "FCVT H<-S (200000.0, AHP=1 overflow -> 0x7FFF+IOC)", S_LARGE_200000, FPCR_AHP),
        (7, "FCVT H<-S (qNaN, AHP=1 -> +0.0+IOC)", S_QNAN_1, FPCR_AHP),
        (7, "FCVT H<-S (half subnormal, FZ16=1 ignored!)", 0x3800_0000, FPCR_FZ16 if has_fp16 else 0),
        (4, "FCVT S<-H (0x7C00, AHP=1 -> 65536.0)", H_PINF, FPCR_AHP),
        (4, "FCVT S<-H (0xFFFF, AHP=1 -> -131008.0)", 0xFFFF, FPCR_AHP),
        (4, "FCVT S<-H (subnormal, FZ16=1 ignored!)", H_SUB_MAX, FPCR_FZ16 if has_fp16 else 0),
        (5, "FCVT D<-H (0x7FFF, AHP=1 -> 131008.0)", 0x7FFF, FPCR_AHP),
        (7, "FCVT H<-D (65536.0, AHP=1)", 0x40F0_0000_0000_0000, FPCR_AHP),
    ):
        # Determine source ftype from cname
        src_ft = 0 if "<-S" in cname else (1 if "<-D" in cname else 3)
        st = det_fp_state(rng, fpcr=fpcr_v)
        st.v[1] = val
        add_fp("floatdp1", cname, [enc_floatdp1(src_ft, opc, 1, 0)], st)

    if has_fp16:
        # FEAT_FP16 arithmetic MUST ignore FPCR.AHP=1 (0x7C00 is +Inf, not 65536.0!)
        st_ahp16 = det_fp_state(rng, fpcr=FPCR_AHP)
        st_ahp16.v[1] = H_PINF
        st_ahp16.v[2] = H_ONE
        add_fp("floatdp2", "FADD(H) with AHP=1 ignores AHP (+Inf + 1.0 = +Inf)", [enc_floatdp2(3, 2, 2, 1, 0)], st_ahp16)

    # 1n. float2int: saturating FCVT{N,P,M,Z,A}{S,U}, SCVTF, UCVTF, FMOV GPR<->FP (incl. top64)
    f2i_cases = [
        # (sf, ftype, rmode, opc, val_v1, val_x1, desc)
        (0, 0, 0, 0, S_TWO_HALF, 0, "FCVTNS W0, S1 (2.5 -> 2)"),
        (0, 0, 0, 1, S_NEG_ONE_HALF, 0, "FCVTNU W0, S1 (-1.5 -> 0+IOC)"),
        (1, 0, 1, 0, S_ONE_HALF, 0, "FCVTPS X0, S1 (1.5 -> 2+IXC)"),
        (1, 0, 2, 0, S_NEG_ONE_HALF, 0, "FCVTMS X0, S1 (-1.5 -> -2+IXC)"),
        (1, 0, 3, 0, S_BIG_INT_OVR, 0, "FCVTZS X0, S1 (2^64 saturate max+IOC)"),
        (1, 0, 3, 1, S_QNAN_1, 0, "FCVTZU X0, S1 (qNaN -> 0+IOC)"),
        (0, 0, 0, 4, S_NEG_TWO_HALF, 0, "FCVTAS W0, S1 (-2.5 tiesAway -> -3+IXC)"),
        (1, 1, 0, 5, D_TWO_HALF, 0, "FCVTAU X0, D1 (2.5 tiesAway -> 3+IXC)"),
        (0, 0, 0, 2, 0, 0xFFFF_FFFB, "SCVTF S0, W1 (-5)"),
        (1, 1, 0, 3, 0, 0xFFFF_FFFF_FFFF_FFFE, "UCVTF D0, X1 (inexact)"),
        (0, 0, 0, 6, S_SNAN_1, 0, "FMOV W0, S1 (bit-level sNaN)"),
        (0, 0, 0, 7, 0, S_SNAN_NEG, "FMOV S0, W1 (bit-level sNaN)"),
        (1, 1, 0, 6, D_SNAN_1, 0, "FMOV X0, D1 (bit-level sNaN)"),
        (1, 1, 0, 7, 0, D_SNAN_NEG, "FMOV D0, X1 (bit-level sNaN)"),
        (1, 2, 1, 6, (D_SNAN_NEG << 64) | D_ONE, 0, "FMOV X0, V1.D[1] (top 64b)"),
        (1, 2, 1, 7, (D_ONE << 64) | D_TWO, D_SNAN_1, "FMOV V0.D[1], X1 (preserves lo 64b)"),
    ]
    if has_fp16:
        f2i_cases.extend([
            (0, 3, 0, 0, H_ONE_HALF, 0, "FCVTNS W0, H1"),
            (1, 3, 3, 1, H_PINF, 0, "FCVTZU X0, H1 (+Inf saturate+IOC)"),
            (0, 3, 0, 2, 0, 0xFFFF_FFE0, "SCVTF H0, W1 (-32)"),
            (1, 3, 0, 6, H_SNAN_1, 0, "FMOV X0, H1 (bit-level)"),
            (0, 3, 0, 7, 0, H_SNAN_NEG, "FMOV H0, W1 (bit-level)"),
        ])
    for sf, ftype, rmode, opc, vv, xv, desc in f2i_cases:
        st = det_fp_state(rng)
        st.v[1] = vv if vv != 0 else st.v[1]
        st.v[0] = (0xCAFE_BABE_1234_5678 << 64) | D_TWO
        st.x[1] = xv if xv != 0 else st.x[1]
        add_fp("float2int", desc, [enc_float2int(sf, ftype, rmode, opc, 1, 0)], st)

    # 1o. float2fix: fixed-point FCVTZS/FCVTZU/SCVTF/UCVTF
    f2fix_cases = [
        (0, 0, 3, 0, 64 - 4, S_ONE_HALF, 0, "FCVTZS W0, S1, #4 (1.5*16=24)"),
        (1, 1, 3, 1, 64 - 8, D_TWO_HALF, 0, "FCVTZU X0, D1, #8 (2.5*256=640)"),
        (1, 1, 3, 0, 64 - 16, D_NINF, 0, "FCVTZS X0, D1, #16 (-Inf sat+IOC)"),
        (0, 0, 0, 2, 64 - 3, 0, 0xFFFF_FFFB, "SCVTF S0, W1, #3 (-5/8)"),
        (1, 1, 0, 3, 64 - 12, 0, 0x123456789ABCDEF, "UCVTF D0, X1, #12"),
    ]
    if has_fp16:
        f2fix_cases.extend([
            (0, 3, 3, 0, 64 - 4, H_ONE_HALF, 0, "FCVTZS W0, H1, #4"),
            (0, 3, 0, 2, 64 - 2, 0, 7, "SCVTF H0, W1, #2"),
        ])
    for sf, ftype, rmode, opc, scale, vv, xv, desc in f2fix_cases:
        st = det_fp_state(rng)
        if vv:
            st.v[1] = vv
        if xv:
            st.x[1] = xv
        add_fp("float2fix", desc, [enc_float2fix(sf, ftype, rmode, opc, scale, 1, 0)], st)

    # =========================================================================
    # 2. Bit-exact Estimates: FRECPE, FRSQRTE, URECPE, URSQRTE, FRECPS,
    #    FRSQRTS, FRECPX, FMULX + FCVTXN (round-to-odd!)
    # =========================================================================
    # Scalar & vector FRECPE / FRSQRTE / FRECPX / FCVTXN (round to odd)
    est_s_vals = pack_lanes(32, [S_ONE, S_TWO_HALF, S_SUB_MAX, S_PINF])
    est_s_vals2 = pack_lanes(32, [S_PZERO, S_NZERO, S_NEG_ONE_HALF, S_QNAN_1])
    est_d_vals = pack_lanes(64, [D_ONE_HALF, D_ODD_TEST])

    st_est = det_fp_state(rng)
    st_est.v[1] = est_s_vals
    st_est.v[2] = est_s_vals2
    st_est.v[3] = est_d_vals
    st_est.v[4] = pack_lanes(32, [0, 1, 0x7FFF_FFFF, 0xFFFF_FFFF])

    # Vector FRECPE.4S (U=0, size=2, opc=0x1D), FRSQRTE.4S (U=1, size=2, opc=0x1D)
    add_fp("asimdmisc", "FRECPE V0.4S, V1.4S (normal, subnormal, +Inf)", [enc_asimdmisc(1, 0, 2, 0x1D, 1, 0)], st_est)
    add_fp("asimdmisc", "FRECPE V0.4S, V2.4S (+0, -0, neg, qNaN)", [enc_asimdmisc(1, 0, 2, 0x1D, 2, 0)], st_est)
    add_fp("asimdmisc", "FRSQRTE V0.4S, V1.4S", [enc_asimdmisc(1, 1, 2, 0x1D, 1, 0)], st_est)
    add_fp("asimdmisc", "FRSQRTE V0.4S, V2.4S (neg -> defaultNan+IOC)", [enc_asimdmisc(1, 1, 2, 0x1D, 2, 0)], st_est)
    add_fp("asimdmisc", "FRECPE V0.2D, V3.2D", [enc_asimdmisc(1, 0, 3, 0x1D, 3, 0)], st_est)
    add_fp("asimdmisc", "FRSQRTE V0.2D, V3.2D", [enc_asimdmisc(1, 1, 3, 0x1D, 3, 0)], st_est)
    # Vector URECPE.4S (U=0, size=2, opc=0x1C), URSQRTE.4S (U=1, size=2, opc=0x1C)
    add_fp("asimdmisc", "URECPE V0.4S, V4.4S (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)", [enc_asimdmisc(1, 0, 2, 0x1C, 4, 0)], st_est)
    add_fp("asimdmisc", "URSQRTE V0.4S, V4.4S (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)", [enc_asimdmisc(1, 1, 2, 0x1C, 4, 0)], st_est)
    # FCVTXN (round to odd!): U=1, size=1 (D->S), opc=0x16 -> V0.2S, V3.2D & scalar S0, D3
    add_fp("asimdmisc", "FCVTXN V0.2S, V3.2D (round-to-odd!)", [enc_asimdmisc(0, 1, 1, 0x16, 3, 0)], st_est)
    add_fp("asisdmisc", "FCVTXN S0, D3 (scalar round-to-odd!)", [enc_asisdmisc(1, 1, 0x16, 3, 0)], st_est)
    # Scalar FRECPE, FRSQRTE, FRECPX (U=0, size=2/3, opc=0x1F)
    add_fp("asisdmisc", "FRECPE S0, S1", [enc_asisdmisc(0, 2, 0x1D, 1, 0)], st_est)
    add_fp("asisdmisc", "FRSQRTE D0, D3", [enc_asisdmisc(1, 3, 0x1D, 3, 0)], st_est)
    add_fp("asisdmisc", "FRECPX S0, S1", [enc_asisdmisc(0, 2, 0x1F, 1, 0)], st_est)
    add_fp("asisdmisc", "FRECPX D0, D3", [enc_asisdmisc(0, 3, 0x1F, 3, 0)], st_est)

    # Vector & scalar FRECPS, FRSQRTS, FMULX (including 0 * Inf = 2.0 without IOC!)
    st_fstep = det_fp_state(rng)
    st_fstep.v[1] = pack_lanes(32, [S_PZERO, S_NZERO, S_ONE_HALF, S_PINF])
    st_fstep.v[2] = pack_lanes(32, [S_PINF, S_PINF, S_TWO_HALF, S_PZERO])
    add_fp("asimdsame", "FRECPS V0.4S, V1.4S, V2.4S (0*Inf -> 2.0 no IOC)", [enc_asimdsame(1, 0, 0, 2, 0x1F, 1, 0)], st_fstep)
    add_fp("asimdsame", "FRSQRTS V0.4S, V1.4S, V2.4S (0*Inf -> 1.5 no IOC)", [enc_asimdsame(1, 0, 2, 2, 0x1F, 1, 0)], st_fstep)
    add_fp("asimdsame", "FMULX V0.4S, V1.4S, V2.4S (0*Inf -> +-2.0 no IOC)", [enc_asimdsame(1, 0, 0, 2, 0x1B, 1, 0)], st_fstep)
    add_fp("asisdsame", "FRECPS S0, S1, S2 (0*Inf -> 2.0)", [enc_asisdsame(0, 0, 2, 0x1F, 1, 0)], st_fstep)
    add_fp("asisdsame", "FRSQRTS S0, S1, S2 (0*Inf -> 1.5)", [enc_asisdsame(0, 2, 2, 0x1F, 1, 0)], st_fstep)
    add_fp("asisdsame", "FMULX S0, S1, S2 (0*Inf -> +2.0)", [enc_asisdsame(0, 0, 2, 0x1B, 1, 0)], st_fstep)

    # NaN-operand FRECPS & FRSQRTS (op1 negated before FPProcessNaNs; DN=0 vs DN=1; H/S/D scalar & 4S/2D vector)
    for dn_label, fpcr_dn in (("DN=0", 0), ("DN=1", FPCR_DN)):
        st_nan_s = det_fp_state(rng, fpcr=fpcr_dn)
        st_nan_s.v[1] = pack_lanes(32, [S_QNAN_1, S_SNAN_1, S_QNAN_NEG, S_ONE])
        st_nan_s.v[2] = pack_lanes(32, [S_ONE, S_ONE, S_ONE, S_QNAN_2])
        add_fp("asimdsame", f"FRECPS V0.4S, V1.4S, V2.4S (NaN op1/op2, {dn_label})", [enc_asimdsame(1, 0, 0, 2, 0x1F, 1, 0)], st_nan_s)
        add_fp("asimdsame", f"FRSQRTS V0.4S, V1.4S, V2.4S (NaN op1/op2, {dn_label})", [enc_asimdsame(1, 0, 2, 2, 0x1F, 1, 0)], st_nan_s)
        add_fp("asisdsame", f"FRECPS S0, S1, S2 (NaN op1, {dn_label})", [enc_asisdsame(0, 0, 2, 0x1F, 1, 0)], st_nan_s)
        add_fp("asisdsame", f"FRSQRTS S0, S1, S2 (NaN op1, {dn_label})", [enc_asisdsame(0, 2, 2, 0x1F, 1, 0)], st_nan_s)

        st_nan_d = det_fp_state(rng, fpcr=fpcr_dn)
        st_nan_d.v[1] = pack_lanes(64, [D_SNAN_1, D_QNAN_NEG])
        st_nan_d.v[2] = pack_lanes(64, [D_ONE, D_ONE])
        add_fp("asimdsame", f"FRECPS V0.2D, V1.2D, V2.2D (NaN op1, {dn_label})", [enc_asimdsame(1, 0, 1, 2, 0x1F, 1, 0)], st_nan_d)
        add_fp("asimdsame", f"FRSQRTS V0.2D, V1.2D, V2.2D (NaN op1, {dn_label})", [enc_asimdsame(1, 0, 3, 2, 0x1F, 1, 0)], st_nan_d)
        add_fp("asisdsame", f"FRECPS D0, D1, D2 (sNaN op1, {dn_label})", [enc_asisdsame(0, 1, 2, 0x1F, 1, 0)], st_nan_d)
        add_fp("asisdsame", f"FRSQRTS D0, D1, D2 (sNaN op1, {dn_label})", [enc_asisdsame(0, 3, 2, 0x1F, 1, 0)], st_nan_d)

        if has_fp16:
            st_nan_h = det_fp_state(rng, fpcr=fpcr_dn)
            st_nan_h.v[1] = pack_lanes(16, [0x7F00, H_SNAN_1, H_QNAN_NEG, H_ONE, H_QNAN_1, H_SNAN_NEG, H_ONE, H_ONE])
            st_nan_h.v[2] = pack_lanes(16, [H_ONE, H_ONE, H_ONE, H_QNAN_1, H_SNAN_1, H_ONE, H_SNAN_NEG, H_ONE])
            add_fp("asisdsamefp16", f"FRECPS H0, H1, H2 (qNaN 0x7f00 op1, {dn_label})", [enc_asisdsamefp16(0, 0, 2, 7, 1, 0)], st_nan_h)
            add_fp("asisdsamefp16", f"FRSQRTS H0, H1, H2 (qNaN 0x7f00 op1, {dn_label})", [enc_asisdsamefp16(0, 1, 2, 7, 1, 0)], st_nan_h)
            add_fp("asimdsamefp16", f"FRECPS V0.8H, V1.8H, V2.8H (NaN op1/op2, {dn_label})", [enc_asimdsamefp16(1, 0, 0, 2, 7, 1, 0)], st_nan_h)
            add_fp("asimdsamefp16", f"FRSQRTS V0.8H, V1.8H, V2.8H (NaN op1/op2, {dn_label})", [enc_asimdsamefp16(1, 0, 1, 2, 7, 1, 0)], st_nan_h)

    # =========================================================================
    # 3. FEAT_RDM (`SQRDMLAH`/`SQRDMLSH`) and sticky `FPSR.qc`
    # =========================================================================
    st_rdm = det_fp_state(rng, fpsr=0)
    # Include saturation corner (-32768 * -32768 * 2 -> saturates and sets FPSR.qc!)
    st_rdm.v[0] = pack_lanes(16, [0x7FFF, 0x8000, 0x1234, 0xFEDC, 0x7FFF, 0x8000, 0x0001, 0xFFFF])
    st_rdm.v[1] = pack_lanes(16, [0x8000, 0x8000, 0x4000, 0xC000, 0x7FFF, 0x8000, 0x4000, 0x4000])
    st_rdm.v[2] = pack_lanes(16, [0x8000, 0x7FFF, 0x3000, 0x5000, 0x7FFF, 0x8000, 0x2000, 0x6000])
    add_fp("asimdsame2", "SQRDMLAH V0.8H, V1.8H, V2.8H (saturates + QC)", [enc_asimdsame2(1, 1, 1, 2, 0, 1, 0)], st_rdm)
    add_fp("asimdsame2", "SQRDMLSH V0.8H, V1.8H, V2.8H (saturates + QC)", [enc_asimdsame2(1, 1, 1, 2, 1, 1, 0)], st_rdm)
    # Sticky QC check: SQRDMLAH sets QC=1, then plain ADD V3.4S leaves QC=1 sticky!
    add_fp(
        "asimdsame2",
        "SQRDMLAH V0.8H sets QC=1; ADD V3.4S keeps QC=1 sticky",
        [enc_asimdsame2(1, 1, 1, 2, 0, 1, 0), enc_asimdsame(1, 0, 2, 2, 0x10, 1, 3)],
        st_rdm,
    )

    st_rdm32 = det_fp_state(rng, fpsr=0)
    st_rdm32.v[0] = pack_lanes(32, [0x7FFF_FFFF, 0x8000_0000, 0x1234_5678, 0xFEDC_BA98])
    st_rdm32.v[1] = pack_lanes(32, [0x8000_0000, 0x8000_0000, 0x4000_0000, 0xC000_0000])
    st_rdm32.v[2] = pack_lanes(32, [0x8000_0000, 0x7FFF_FFFF, 0x2000_0000, 0x3000_0000])
    add_fp("asimdsame2", "SQRDMLAH V0.4S, V1.4S, V2.4S (32-bit sat + QC)", [enc_asimdsame2(1, 1, 2, 2, 0, 1, 0)], st_rdm32)
    add_fp("asimdsame2", "SQRDMLSH V0.4S, V1.4S, V2.4S (32-bit sat + QC)", [enc_asimdsame2(1, 1, 2, 2, 1, 1, 0)], st_rdm32)
    add_fp("asisdsame2", "SQRDMLAH H0, H1, H2 (scalar sat + QC)", [enc_asisdsame2(1, 1, 2, 0, 1, 0)], st_rdm)
    add_fp("asisdsame2", "SQRDMLSH S0, S1, S2 (scalar sat + QC)", [enc_asisdsame2(1, 2, 2, 1, 1, 0)], st_rdm32)

    # Saturating AdvSIMD arithmetic setting FPSR.qc (SQADD, UQSUB, SQABS, SQNEG)
    st_sat = det_fp_state(rng, fpsr=0)
    st_sat.v[1] = pack_lanes(8, [0x7F, 0x80, 0x00, 0xFF] * 4)
    st_sat.v[2] = pack_lanes(8, [0x01, 0x80, 0x01, 0x02] * 4)
    add_fp("asimdsame", "SQADD V0.16B, V1.16B, V2.16B (overflow + QC)", [enc_asimdsame(1, 0, 0, 2, 0x01, 1, 0)], st_sat)
    add_fp("asimdsame", "UQSUB V0.16B, V1.16B, V2.16B (underflow + QC)", [enc_asimdsame(1, 1, 0, 2, 0x05, 1, 0)], st_sat)
    add_fp("asimdmisc", "SQABS V0.16B, V1.16B (INT8_MIN sat + QC)", [enc_asimdmisc(1, 0, 0, 0x07, 1, 0)], st_sat)
    add_fp("asimdmisc", "SQNEG V0.16B, V1.16B (INT8_MIN sat + QC)", [enc_asimdmisc(1, 1, 0, 0x07, 1, 0)], st_sat)
    # Non-saturating case verifies QC stays 0 when already 0
    st_nosat = det_fp_state(rng, fpsr=0)
    st_nosat.v[1] = pack_lanes(8, [10] * 16)
    st_nosat.v[2] = pack_lanes(8, [20] * 16)
    add_fp("asimdsame", "SQADD V0.16B no saturation (QC stays 0)", [enc_asimdsame(1, 0, 0, 2, 0x01, 1, 0)], st_nosat)

    # =========================================================================
    # 4. AdvSIMD Shuffles, INS, EXT, TBL/TBX (incl. V30/V31 wraparound!),
    #    Vector/Scalar Arithmetic, Pairwise, Across-All-Lanes
    # =========================================================================
    # Permute: UZP1, TRN1, ZIP1, UZP2, TRN2, ZIP2
    for opc, pname in ((1, "UZP1"), (2, "TRN1"), (3, "ZIP1"), (5, "UZP2"), (6, "TRN2"), (7, "ZIP2")):
        add_fp("asimdperm", f"{pname} V0.4S, V1.4S, V2.4S", [enc_asimdperm(1, 2, 2, opc, 1, 0)])
        if not quick:
            add_fp("asimdperm", f"{pname} V0.8B, V1.8B, V2.8B", [enc_asimdperm(0, 0, 2, opc, 1, 0)])

    # EXT (8B and 16B)
    add_fp("asimdext", "EXT V0.8B, V1.8B, V2.8B, #3", [enc_asimdext(0, 2, 3, 1, 0)])
    add_fp("asimdext", "EXT V0.16B, V1.16B, V2.16B, #11", [enc_asimdext(1, 2, 11, 1, 0)])

    # TBL / TBX (1-reg and 4-reg with V30/V31/V0/V1 wraparound and out-of-range indices!)
    st_tbl = det_fp_state(rng)
    st_tbl.v[5] = pack_lanes(8, [0, 15, 16, 31, 32, 47, 48, 63, 64, 128, 255, 7, 23, 39, 55, 12])
    add_fp("asimdtbl", "TBL V3.16B, {V30.16B, V31.16B, V0.16B, V1.16B}, V5.16B (wrap+OOR)", [enc_asimdtbl(1, 5, 3, 0, 30, 3)], st_tbl)
    add_fp("asimdtbl", "TBX V3.16B, {V30.16B, V31.16B, V0.16B, V1.16B}, V5.16B (wrap+OOR keep Vd)", [enc_asimdtbl(1, 5, 3, 1, 30, 3)], st_tbl)
    add_fp("asimdtbl", "TBL V3.8B, {V1.16B}, V5.8B", [enc_asimdtbl(0, 5, 0, 0, 1, 3)], st_tbl)

    # INS (general & element), DUP (general), SMOV, UMOV
    add_fp("asimdins", "INS V0.B[5], W1", [enc_asimdins_gen(0b01011, 1, 0)])
    add_fp("asimdins", "INS V0.H[3], W2", [enc_asimdins_gen(0b01110, 2, 0)])
    add_fp("asimdins", "INS V0.S[2], W3", [enc_asimdins_gen(0b10100, 3, 0)])
    add_fp("asimdins", "INS V0.D[1], X4", [enc_asimdins_gen(0b11000, 4, 0)])
    add_fp("asimdins", "INS V0.S[3], V2.S[1]", [enc_asimdins_elem(0b11100, 0b0100, 2, 0)])
    add_fp("asimdins", "DUP V0.4S, W5", [enc_asimd_dup_gen(1, 0b00100, 5, 0)])
    add_fp("asimdins", "UMOV X6, V1.D[1]", [enc_asimd_umov(1, 0b11000, 1, 6)])
    add_fp("asimdins", "SMOV X7, V1.H[3]", [enc_asimd_smov(1, 0b01110, 1, 7)])

    # =========================================================================
    # 5. Independent XML-derived vectors covering EVERY ONE of the 33 simd_dp
    #    Encoding Classes (synthesized by `tools/a64-spec/emit_vectors.py`)
    # =========================================================================
    for cls, encname, word, req_feats in INDEPENDENT_XML_SIMD_WORDS:
        if "FEAT_FP16" in req_feats and not has_fp16:
            continue
        add_fp(cls, f"XML independent: {encname} (0x{word:08x})", [word])

    # Verify 100% class coverage of all active `simd_dp` Encoding Classes
    expected_classes = set(ALL_FPSIMD_DP_CLASSES)
    if not has_fp16:
        expected_classes -= FP16_ONLY_CLASSES
    present = {c.enc_class for c in cases}
    missing = expected_classes - present
    assert not missing, f"Missing FP/AdvSIMD Encoding Classes in corpus: {sorted(missing)}"

    return cases


def build_fpsimd_mem_corpus(seed: int = 0xA64_F950, quick: bool = False) -> List[TestCase]:
    """Build deterministic FP/AdvSIMD Load/Store & Structure (`LD1`-`LD4`/`ST1`-`ST4`/`LD1R`-`LD4R`) corpus."""
    rng = random.Random(seed)
    cases: List[TestCase] = []
    idx = 0

    def add_fpmem(
        enc_class: str,
        desc: str,
        words: List[int],
        pre: RegState | None = None,
        lit_delta: int = 0,
        lit_val: int = 0,
        arena_regs: List[Tuple[int, int]] | None = None,
        mem_init: List[Tuple[int, int]] | None = None,
    ) -> None:
        nonlocal idx
        st = pre.copy() if pre is not None else det_fp_state(rng)
        cases.append(
            TestCase(
                name=f"fpmem_{idx:04d}_{enc_class}",
                enc_class=enc_class,
                desc=desc,
                words=words,
                pre=st,
                uses_fp=True,
                uses_mem=True,
                lit_delta=lit_delta,
                lit_val=lit_val,
                arena_regs=list(arena_regs) if arena_regs else [],
                mem_init=list(mem_init) if mem_init else [],
            )
        )
        idx += 1

    # ---- 1. fp_ldst_single: LDR/STR B/H/S/D/Q (pos, unscaled, pre, post, regoff) ----
    single_forms = [
        (0, 0, 1, "B"),
        (1, 0, 2, "H"),
        (2, 0, 4, "S"),
        (3, 0, 8, "D"),
        (0, 2, 16, "Q"),
    ]
    for sz, st_opc, nbytes, tag in single_forms:
        ld_opc = st_opc + 1
        # Unsigned offset
        add_fpmem("fp_ldst_single", f"STR {tag}2, [X10, #{3*nbytes}]", [enc_fp_ldst_pos(sz, st_opc, 3, 10, 2)], arena_regs=[(10, 128)])
        add_fpmem("fp_ldst_single", f"LDR {tag}3, [X10, #{3*nbytes}] (zero-extends V3)", [enc_fp_ldst_pos(sz, ld_opc, 3, 10, 3)], arena_regs=[(10, 128)])
        if not quick or tag in ("B", "D", "Q"):
            # Unscaled negative offset
            add_fpmem("fp_ldst_single", f"STUR {tag}4, [X10, #-13]", [enc_fp_ldst_imm(sz, st_opc, -13, 0, 10, 4)], arena_regs=[(10, 256)])
            add_fpmem("fp_ldst_single", f"LDUR {tag}5, [X10, #-13]", [enc_fp_ldst_imm(sz, ld_opc, -13, 0, 10, 5)], arena_regs=[(10, 256)])
            # Pre-index & post-index
            add_fpmem("fp_ldst_single", f"STR {tag}6, [X10, #17]!", [enc_fp_ldst_imm(sz, st_opc, 17, 3, 10, 6)], arena_regs=[(10, 256)])
            add_fpmem("fp_ldst_single", f"LDR {tag}7, [X10], #-19", [enc_fp_ldst_imm(sz, ld_opc, -19, 1, 10, 7)], arena_regs=[(10, 256)])
            # Register offset (LSL scaled)
            st_ro = det_fp_state(rng)
            st_ro.x[11] = 5
            add_fpmem("fp_ldst_single", f"LDR {tag}8, [X10, X11, LSL]", [enc_fp_ldst_regoff(sz, ld_opc, 11, 3, 1, 10, 8)], st_ro, arena_regs=[(10, 320)])

    # ---- 2. fp_ldst_pair: LDP/STP/LDNP/STNP S/D/Q (off, pre, post, np, SP base) ----
    for opc, ptag in ((0, "S"), (1, "D"), (2, "Q")):
        for mode, mtag in ((2, "off"), (3, "pre"), (1, "post"), (0, "np")):
            if quick and mode == 3 and ptag == "S":
                continue
            imm7 = -2 if mode != 1 else 2
            add_fpmem(
                "fp_ldst_pair",
                f"STP({mtag}) {ptag}2, {ptag}3, [X10]",
                [enc_fp_ldst_pair(opc, mode, 0, imm7, 3, 10, 2)],
                arena_regs=[(10, 512)],
            )
            add_fpmem(
                "fp_ldst_pair",
                f"LDP({mtag}) {ptag}4, {ptag}5, [SP]",
                [enc_fp_ldst_pair(opc, mode, 1, imm7, 5, 31, 4)],
                arena_regs=[(31, 512)],
            )

    # ---- 3. fp_loadlit: LDR S/D/Q PC-relative literal (incl. full 128-bit Q literal!) ----
    lit128 = (0x0123_4567_89AB_CDEF << 64) | 0xFEDC_BA98_7654_3210
    add_fpmem("fp_loadlit", "LDR S0, .+64 (literal)", [enc_fp_loadlit(0, 16, 0)], lit_delta=64, lit_val=lit128)
    add_fpmem("fp_loadlit", "LDR D1, .-64 (neg literal)", [enc_fp_loadlit(1, -16, 1)], lit_delta=-64, lit_val=lit128)
    add_fpmem("fp_loadlit", "LDR Q2, .+128 (128-bit literal)", [enc_fp_loadlit(2, 32, 2)], lit_delta=128, lit_val=lit128)

    # ---- 4. asisdlse: LD1-LD4 / ST1-ST4 multiple structures (no writeback, incl. V30/V31 wraparound) ----
    mult_specs = [
        (0, 7, 0, "1reg 8B"),
        (1, 7, 2, "1reg 4S"),
        (1, 10, 1, "2reg 8H"),
        (1, 6, 3, "3reg 2D"),
        (1, 2, 0, "4reg 16B"),
        (1, 8, 2, "LD2/ST2 4S"),
        (0, 8, 1, "LD2/ST2 4H"),
        (1, 4, 1, "LD3/ST3 8H"),
        (1, 0, 2, "LD4/ST4 4S"),
        (1, 0, 3, "LD4/ST4 2D"),
    ]
    for q, opc, sz, desc in mult_specs:
        if quick and desc in ("2reg 8H", "3reg 2D", "LD2/ST2 4H"):
            continue
        rt = 30 if opc in (0, 2, 4, 8) else 4  # Test V30->V31->V0->V1 wraparound!
        add_fpmem("asisdlse", f"ST* {desc} V{rt}.. [X10]", [enc_asisdlse(q, 0, opc, sz, 10, rt)], arena_regs=[(10, 1024)])
        add_fpmem("asisdlse", f"LD* {desc} V{rt}.. [X10]", [enc_asisdlse(q, 1, opc, sz, 10, rt)], arena_regs=[(10, 1024)])

    # ---- 5. asisdlsep: LD1-LD4 / ST1-ST4 multiple structures post-index (imm Rm=31 and reg Rm=11) ----
    st_pi = det_fp_state(rng)
    st_pi.x[11] = 48
    for q, opc, sz, desc in ((1, 7, 0, "LD1/ST1 16B"), (1, 8, 2, "LD2/ST2 4S"), (1, 4, 1, "LD3/ST3 8H"), (1, 0, 2, "LD4/ST4 4S")):
        add_fpmem("asisdlsep", f"ST* {desc} [X10], #imm", [enc_asisdlsep(q, 0, 31, opc, sz, 10, 29)], st_pi, arena_regs=[(10, 1280)])
        add_fpmem("asisdlsep", f"LD* {desc} [X10], X11", [enc_asisdlsep(q, 1, 11, opc, sz, 10, 29)], st_pi, arena_regs=[(10, 1280)])

    # ---- 6. asisdlso: single-lane LD1-LD4/ST1-ST4 & LD1R-LD4R replicate (no writeback) ----
    # Single-lane B (opcode=0/1), H (opcode=2/3), S (opcode=4/5, size=0), D (opcode=4/5, size=1)
    single_struct_specs = [
        # (q, lbit, r, opc, s, sz, desc)
        (1, 0, 0, 0, 1, 2, "ST1 {V2.B}[14]"),
        (1, 1, 0, 0, 1, 2, "LD1 {V2.B}[14] (preserves other lanes)"),
        (1, 0, 1, 2, 1, 0, "ST2 {V31.H,V0.H}[6] (wrap)"),
        (1, 1, 1, 2, 1, 0, "LD2 {V31.H,V0.H}[6] (wrap+preserve)"),
        (1, 0, 0, 5, 0, 0, "ST3 {V30.S..}[2] (wrap)"),
        (1, 1, 0, 5, 0, 0, "LD3 {V30.S..}[2] (wrap+preserve)"),
        (1, 0, 1, 5, 0, 1, "ST4 {V29.D..}[1] (wrap)"),
        (1, 1, 1, 5, 0, 1, "LD4 {V29.D..}[1] (wrap+preserve)"),
        # LD1R-LD4R replicate: L=1, opcode=6 (LD1R/LD2R) or 7 (LD3R/LD4R), S=0
        (0, 1, 0, 6, 0, 0, "LD1R {V4.8B}"),
        (1, 1, 0, 6, 0, 2, "LD1R {V4.4S}"),
        (1, 1, 1, 6, 0, 1, "LD2R {V31.8H,V0.8H}"),
        (1, 1, 0, 7, 0, 2, "LD3R {V30.4S..}"),
        (1, 1, 1, 7, 0, 3, "LD4R {V29.2D..}"),
    ]
    for q, lb, rbit, opc, sbit, sz, desc in single_struct_specs:
        rt = 29 if "V29" in desc else (30 if "V30" in desc else (31 if "V31" in desc else (4 if "V4" in desc else 2)))
        add_fpmem("asisdlso", f"{desc} [X10]", [enc_asisdlso(q, lb, rbit, opc, sbit, sz, 10, rt)], arena_regs=[(10, 1536)])

    # ---- 7. asisdlsop: single-lane & replicate post-index (imm Rm=31 and reg Rm=11) ----
    st_sp = det_fp_state(rng)
    st_sp.x[11] = 24
    for q, lb, rbit, opc, sbit, sz, rm, desc in (
        (1, 0, 1, 4, 0, 0, 31, "ST2 {V31.S,V0.S}[2], [X10], #8"),
        (1, 1, 1, 4, 0, 0, 11, "LD2 {V31.S,V0.S}[2], [X10], X11"),
        (1, 1, 0, 6, 0, 2, 31, "LD1R {V4.4S}, [X10], #4"),
        (1, 1, 1, 7, 0, 1, 11, "LD4R {V29.8H..}, [X10], X11"),
    ):
        rt = 29 if "V29" in desc else (31 if "V31" in desc else 4)
        add_fpmem("asisdlsop", desc, [enc_asisdlsop(q, lb, rbit, rm, opc, sbit, sz, 10, rt)], st_sp, arena_regs=[(10, 1792)])

    present = {c.enc_class for c in cases}
    missing = set(ALL_FPSIMD_MEM_CLASSES) - present
    assert not missing, f"Missing FP/AdvSIMD Memory Classes in corpus: {sorted(missing)}"

    return cases


def build_fpsimd_snippet_case(seed: int = 0xA64_F919, has_fp16: bool | None = None) -> TestCase:
    """Build a mixed 12-instruction FP/AdvSIMD + structure load/store + FEAT_RDM snippet."""
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]
    rng = random.Random(seed + 77)
    st = det_fp_state(rng, fpcr=0, fpsr=0)
    st.v[0] = pack_lanes(32, [S_ONE, S_TWO, S_THREE, S_HALF])
    st.v[1] = pack_lanes(32, [S_ONE_HALF, S_NEG_ONE_HALF, S_TWO_HALF, S_PT3])
    st.v[2] = pack_lanes(16, [0x7FFF, 0x8000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000])
    st.v[3] = pack_lanes(16, [0x8000, 0x8000, 0x4000, 0x4000, 0x4000, 0x4000, 0x4000, 0x4000])
    st.v[4] = pack_lanes(16, [0x8000, 0x7FFF, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000])
    words = [
        enc_asisdlsep(1, 0, 31, 8, 2, 10, 0),            # ST2 {V0.4S, V1.4S}, [X10], #32
        enc_fp_ldst_pair(2, 2, 1, 0, 6, 11, 5),          # LDP Q5, Q6, [X11]
        enc_asimdsame(1, 0, 0, 6, 0x1A, 5, 7),           # FADD V7.4S, V5.4S, V6.4S
        enc_asimdmisc(1, 0, 2, 0x1D, 7, 8),              # FRECPE V8.4S, V7.4S
        enc_asimdsame(1, 0, 0, 8, 0x1F, 7, 9),           # FRECPS V9.4S, V7.4S, V8.4S
        enc_asimdsame2(1, 1, 1, 4, 0, 3, 2),             # SQRDMLAH V2.8H, V3.8H, V4.8H (sets QC!)
        enc_asimdperm(1, 2, 8, 3, 7, 10),                # ZIP1 V10.4S, V7.4S, V8.4S
        enc_asimdext(1, 9, 4, 10, 11),                   # EXT V11.16B, V10.16B, V9.16B, #4
        enc_floatdp3(0, 0, 8, 0, 9, 7, 12),              # FMADD S12, S7, S8, S9
        enc_floatcmp(0, 12, 0x00, 7),                    # FCMP S7, S12
        enc_floatsel(0, 12, 0xB, 7, 13),                 # FCSEL S13, S7, S12, LT
        enc_fp_ldst_pos(0, 2, 0, 10, 11),                # STR Q11, [X10]
    ]
    return TestCase(
        name="fpsimd_snippet_mixed",
        enc_class="fpsimd_snippet",
        desc="12-insn mixed ST2/LDP-Q/FADD/FRECPE/FRECPS/SQRDMLAH(QC)/ZIP1/EXT/FMADD/FCMP/FCSEL/STR-Q",
        words=words,
        pre=st,
        uses_fp=True,
        uses_mem=True,
        arena_regs=[(10, 512), (11, 512)],
    )


def build_xml_simd_cases(
    seed: int = 0xA64_2026,
    has_fp16: bool | None = None,
) -> List[TestCase]:
    """Load ALL valid `simd_dp` encodings directly from `tools/a64-spec/emit_vectors.py`
    when the offline Arm `ISA_A64_xml` cache is available."""
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]
    spec_dir = Path(__file__).resolve().parent.parent / "a64-spec"
    if str(spec_dir) not in sys.path:
        sys.path.insert(0, str(spec_dir))
    from emit_vectors import emit_vectors  # noqa: E402
    from fetch import ensure_spec_xml  # noqa: E402
    from xml_parser import parse_spec  # noqa: E402

    spec = parse_spec(ensure_spec_xml(offline=True))
    simd_classes = sorted(k for k, v in spec.baseline_classes.items() if v.top_group == "simd_dp")
    vecs = emit_vectors(
        spec,
        classes=simd_classes,
        seed=seed,
        include_boundary=False,
        include_feature_gated=False,
        include_unallocated=False,
    )
    rng = random.Random(seed ^ 0x514D)
    cases: List[TestCase] = []
    for i, vec in enumerate(vecs):
        if "FEAT_FP16" in vec.required_features and not has_fp16:
            continue
        cases.append(
            TestCase(
                name=f"xml_{i:04d}_{vec.encname}",
                enc_class=vec.enc_class,
                desc=f"XML {vec.encname} (0x{vec.word:08x})",
                words=[vec.word],
                pre=det_fp_state(rng),
                uses_fp=True,
            )
        )
    return cases


# ---------------------------------------------------------------------------
# Extended Randomized Fuzz Generators (FP/AdvSIMD DP, Mem/Struct, & Snippets)
# ---------------------------------------------------------------------------

_FUZZ_H_EDGE = (
    H_PZERO, H_NZERO, H_SUB_MIN, H_SUB_MAX, H_NORM_MIN, H_HALF, H_ONE, H_ONE_HALF,
    H_TWO, H_THREE, H_NEG_ONE, H_NEG_TWO_HALF, H_BEFORE_TINY_B, H_MAX, H_PINF,
    H_NINF, H_DEF_NAN, H_QNAN_1, H_QNAN_NEG, H_SNAN_1, H_SNAN_NEG,
)
_FUZZ_S_EDGE = (
    S_PZERO, S_NZERO, S_SUB_MIN, S_SUB_MAX, S_NORM_MIN, S_PT3, S_HALF, S_BEFORE_TINY_B,
    S_ONE, S_ONE_HALF, S_TWO, S_TWO_HALF, S_THREE, S_NEG_ONE_HALF, S_NEG_TWO_HALF,
    S_LARGE_65536, S_LARGE_131008, S_LARGE_200000, S_BIG_INT_OVR, S_NEG_BIG,
    S_MAX, S_PINF, S_NINF, S_DEF_NAN, S_QNAN_1, S_QNAN_2, S_QNAN_NEG, S_SNAN_1, S_SNAN_NEG,
)
_FUZZ_D_EDGE = (
    D_PZERO, D_NZERO, D_SUB_MIN, D_SUB_MAX, D_NORM_MIN, D_PT3, D_HALF, D_BEFORE_TINY_B,
    D_ONE, D_ONE_HALF, D_TWO, D_TWO_HALF, D_THREE, D_NEG_TWO_HALF, D_ODD_TEST,
    D_MAX, D_PINF, D_NINF, D_DEF_NAN, D_QNAN_1, D_QNAN_NEG, D_SNAN_1, D_SNAN_NEG,
)

_XML_BY_CLASS: Dict[str, List[Tuple[str, int, Tuple[str, ...]]]] = {}
for _cls, _encname, _word, _feats in INDEPENDENT_XML_SIMD_WORDS:
    _XML_BY_CLASS.setdefault(_cls, []).append((_encname, _word, _feats))

# Valid AdvSIMD multiple-structure (q, opcode, size) tuples (no UNALLOCATED combinations)
_FUZZ_ASISDLSE_SPECS = (
    (0, 7, 0), (0, 7, 1), (0, 7, 2), (0, 7, 3),
    (1, 7, 0), (1, 7, 1), (1, 7, 2), (1, 7, 3),
    (0, 10, 0), (0, 10, 1), (0, 10, 2), (0, 10, 3),
    (1, 10, 0), (1, 10, 1), (1, 10, 2), (1, 10, 3),
    (0, 6, 0), (0, 6, 1), (0, 6, 2), (0, 6, 3),
    (1, 6, 0), (1, 6, 1), (1, 6, 2), (1, 6, 3),
    (0, 2, 0), (0, 2, 1), (0, 2, 2), (0, 2, 3),
    (1, 2, 0), (1, 2, 1), (1, 2, 2), (1, 2, 3),
    (0, 8, 0), (0, 8, 1), (0, 8, 2),
    (1, 8, 0), (1, 8, 1), (1, 8, 2), (1, 8, 3),
    (0, 4, 0), (0, 4, 1), (0, 4, 2),
    (1, 4, 0), (1, 4, 1), (1, 4, 2), (1, 4, 3),
    (0, 0, 0), (0, 0, 1), (0, 0, 2),
    (1, 0, 0), (1, 0, 1), (1, 0, 2), (1, 0, 3),
)

# Valid AdvSIMD single-lane (q, r, opcode, s, size) tuples (valid for both L=0 ST and L=1 LD)
_FUZZ_ASISDLSO_LANE_SPECS = (
    # 8-bit B: opcode 0 (LD1/LD2) or 1 (LD3/LD4), any Q/S/size
    (0, 0, 0, 0, 0), (1, 0, 0, 1, 2), (0, 1, 0, 1, 3), (1, 1, 0, 0, 1),
    (0, 0, 1, 1, 0), (1, 0, 1, 0, 3), (0, 1, 1, 0, 2), (1, 1, 1, 1, 1),
    # 16-bit H: opcode 2 (LD1/LD2) or 3 (LD3/LD4), size in (0, 2)
    (0, 0, 2, 0, 0), (1, 0, 2, 1, 2), (1, 1, 2, 1, 0), (0, 1, 2, 0, 2),
    (0, 0, 3, 1, 0), (1, 0, 3, 0, 2), (1, 1, 3, 1, 2), (0, 1, 3, 0, 0),
    # 32-bit S: opcode 4 (LD1/LD2) or 5 (LD3/LD4), size=0
    (0, 0, 4, 0, 0), (1, 0, 4, 1, 0), (0, 1, 4, 1, 0), (1, 1, 4, 0, 0),
    (0, 0, 5, 0, 0), (1, 0, 5, 1, 0), (0, 1, 5, 1, 0), (1, 1, 5, 0, 0),
    # 64-bit D: opcode 4 (LD1/LD2) or 5 (LD3/LD4), S=0, size=1
    (0, 0, 4, 0, 1), (1, 0, 4, 0, 1), (0, 1, 4, 0, 1), (1, 1, 4, 0, 1),
    (0, 0, 5, 0, 1), (1, 0, 5, 0, 1), (0, 1, 5, 0, 1), (1, 1, 5, 0, 1),
)

# Valid AdvSIMD replicate (q, r, opcode, s=0, size) tuples (L=1 LD1R..LD4R only)
_FUZZ_ASISDLSO_REP_SPECS = (
    (0, 0, 6, 0, 0), (1, 0, 6, 0, 0), (0, 0, 6, 0, 1), (1, 0, 6, 0, 1),
    (0, 0, 6, 0, 2), (1, 0, 6, 0, 2), (1, 0, 6, 0, 3),
    (0, 1, 6, 0, 0), (1, 1, 6, 0, 1), (1, 1, 6, 0, 2), (1, 1, 6, 0, 3),
    (0, 0, 7, 0, 0), (1, 0, 7, 0, 1), (1, 0, 7, 0, 2), (1, 0, 7, 0, 3),
    (0, 1, 7, 0, 0), (1, 1, 7, 0, 1), (1, 1, 7, 0, 2), (1, 1, 7, 0, 3),
)


def _rand_fpcr(rng: random.Random, has_fp16: bool) -> int:
    if rng.randrange(3) == 0:
        return 0
    rmode = rng.choice((FPCR_RN, FPCR_RP, FPCR_RM, FPCR_RZ))
    val = rmode
    if rng.randrange(4) == 0:
        val |= FPCR_DN
    if rng.randrange(4) == 0:
        val |= FPCR_FZ
    if has_fp16 and rng.randrange(4) == 0:
        val |= FPCR_FZ16
    if rng.randrange(6) == 0:
        val |= FPCR_AHP
    return val


def _rand_fpsr(rng: random.Random) -> int:
    if rng.randrange(2) == 0:
        return 0
    return rng.getrandbits(32) & 0x0800_009F


def _rand_fp_state(rng: random.Random, has_fp16: bool) -> RegState:
    st = det_state(rng)
    st.fpcr = _rand_fpcr(rng, has_fp16)
    st.fpsr = _rand_fpsr(rng)
    vs: List[int] = []
    for _ in range(32):
        mode = rng.randrange(4)
        if mode == 0:
            vs.append(pack_lanes(32, [rng.choice(_FUZZ_S_EDGE) for _ in range(4)]))
        elif mode == 1:
            vs.append(pack_lanes(64, [rng.choice(_FUZZ_D_EDGE) for _ in range(2)]))
        elif mode == 2:
            vs.append(pack_lanes(16, [rng.choice(_FUZZ_H_EDGE) for _ in range(8)]))
        else:
            vs.append(rng.getrandbits(128) & MASK128)
    st.v = vs
    return st


SINGLE_FP_MEM_FORMS: Tuple[Tuple[int, int, int], ...] = (
    (0, 0, 1),
    (1, 0, 2),
    (2, 0, 4),
    (3, 0, 8),
    (0, 2, 16),
)

_DET_DP_TEMPLATES_CACHE: Dict[bool, Dict[str, List[int]]] = {}

# Valid `imm5` encodings for `asisdone` (`DUP <V><d>, <Vn>.<Ts>[<index>]`): `imm5[3:0] != 0000`.
_VALID_ASISDONE_IMM5: Tuple[int, ...] = tuple(i for i in range(1, 32) if (i & 0xF) != 0)


def _build_extra_advsimd_dp_templates(has_fp16: bool) -> Dict[str, List[int]]:
    """Verified ARMv8.2-A baseline template pool across AdvSIMD DP classes
    (matching `AArch64.Codec.FpSimd*` predicates)."""
    extra: Dict[str, List[int]] = {}

    vec_fp_same = (
        (0, 0, (0, 1, 2, 3, 4, 6, 7)),
        (0, 1, (0, 1, 2, 6, 7)),
        (1, 0, (0, 2, 3, 4, 5, 6, 7)),
        (1, 1, (0, 2, 4, 5, 6)),
    )
    vec_fp_misc = (
        (0, 0, (24, 25, 26, 27, 28, 29)),
        (0, 1, (12, 13, 14, 15, 24, 25, 26, 27, 29)),
        (1, 0, (24, 25, 26, 27, 28, 29)),
        (1, 1, (12, 13, 15, 25, 26, 27, 29, 31)),
    )
    sc_fp_same = (
        (0, 0, (3, 4, 7)),
        (0, 1, (7,)),
        (1, 0, (4, 5)),
        (1, 1, (2, 4, 5)),
    )
    sc_fp_misc = (
        (0, 0, (26, 27, 28, 29)),
        (0, 1, (12, 13, 14, 26, 27, 29, 31)),
        (1, 0, (26, 27, 28, 29)),
        (1, 1, (12, 13, 26, 27, 29)),
    )

    # 1. `asimdsame`: all 77 baseline opcodes (53 int/logical + 24 FP32/FP64) across valid Q/size.
    vsame_words: List[int] = []
    for q in (0, 1):
        for u in (0, 1):
            for sz in range(4):
                vsame_words.append(enc_asimdsame(q, u, sz, 2, 3, 1, 0))  # AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF
        for sz in (0, 1, 2):
            vsame_words.append(enc_asimdsame(q, 0, sz, 2, 19, 1, 0))  # MUL (no64)
            for u in (0, 1):
                for opc in (0, 2, 4, 12, 13, 14, 15, 18, 20, 21):  # no64 integer ops
                    vsame_words.append(enc_asimdsame(q, u, sz, 2, opc, 1, 0))
        vsame_words.append(enc_asimdsame(q, 1, 0, 2, 19, 1, 0))  # PMUL (8B/16B)
        for u in (0, 1):
            for sz in (1, 2):
                vsame_words.append(enc_asimdsame(q, u, sz, 2, 22, 1, 0))  # SQDMULH/SQRDMULH (H/S)
        for sz in (0, 1, 2, 3):
            if q == 0 and sz == 3:
                continue  # no1D
            vsame_words.append(enc_asimdsame(q, 0, sz, 2, 23, 1, 0))  # ADDP
            for u in (0, 1):
                for opc in (1, 5, 6, 7, 8, 9, 10, 11, 16, 17):  # no1D integer ops
                    vsame_words.append(enc_asimdsame(q, u, sz, 2, opc, 1, 0))
        for u, a, opcs in vec_fp_same:
            for sz_bit in (0, 1):
                if q == 0 and sz_bit == 1:
                    continue  # FP64 requires Q=1 (2D)
                sz = (a << 1) | sz_bit
                for opc3 in opcs:
                    vsame_words.append(enc_asimdsame(q, u, sz, 2, 24 + opc3, 1, 0))
    extra["asimdsame"] = vsame_words

    # 2. `asimdsamefp16`: all 24 FP16 vector three-same opcodes across Q in (0, 1).
    if has_fp16:
        extra["asimdsamefp16"] = [
            enc_asimdsamefp16(q, u, a, 2, opc3, 1, 0)
            for u, a, opcs in vec_fp_same
            for opc3 in opcs
            for q in (0, 1)
        ]

    # 3. `asimdmisc`: all 62 baseline opcodes (33 int/narrow/widen + 29 FP32/FP64) across valid Q/size.
    vmisc_words: List[int] = []
    for q in (0, 1):
        for sz in (0, 1, 2):
            vmisc_words.append(enc_asimdmisc(q, 0, sz, 0, 1, 0))  # REV64
            vmisc_words.append(enc_asimdmisc(q, 1, sz, 19, 1, 0))  # SHLL
            for u in (0, 1):
                for opc in (2, 4, 6, 18, 20):  # SADDLP/UADDLP, CLS/CLZ, SADALP/UADALP, XTN/SQXTUN, SQXTN/UQXTN
                    vmisc_words.append(enc_asimdmisc(q, u, sz, opc, 1, 0))
        for sz in (0, 1):
            vmisc_words.append(enc_asimdmisc(q, 1, sz, 0, 1, 0))  # REV32 (B/H)
            vmisc_words.append(enc_asimdmisc(q, 1, sz, 5, 1, 0))  # NOT (sz=0) / RBIT (sz=1)
            vmisc_words.append(enc_asimdmisc(q, 0, sz, 22, 1, 0))  # FCVTN (S->H / D->S)
            vmisc_words.append(enc_asimdmisc(q, 0, sz, 23, 1, 0))  # FCVTL (H->S / S->D)
        vmisc_words.append(enc_asimdmisc(q, 0, 0, 1, 1, 0))  # REV16 (B)
        vmisc_words.append(enc_asimdmisc(q, 0, 0, 5, 1, 0))  # CNT (B)
        vmisc_words.append(enc_asimdmisc(q, 1, 1, 22, 1, 0))  # FCVTXN (D->S)
        for u in (0, 1):
            vmisc_words.append(enc_asimdmisc(q, u, 2, 28, 1, 0))  # URECPE / URSQRTE (2S/4S)
        for sz in (0, 1, 2, 3):
            if q == 0 and sz == 3:
                continue  # no1D
            vmisc_words.append(enc_asimdmisc(q, 0, sz, 10, 1, 0))  # CMLT #0
            for u in (0, 1):
                for opc in (3, 7, 8, 9, 11):  # SUQADD/USQADD, SQABS/SQNEG, CMGT/CMGE, CMEQ/CMLE, ABS/NEG
                    vmisc_words.append(enc_asimdmisc(q, u, sz, opc, 1, 0))
        for u, a, opcs in vec_fp_misc:
            for sz_bit in (0, 1):
                if q == 0 and sz_bit == 1:
                    continue  # FP64 requires Q=1 (2D)
                sz = (a << 1) | sz_bit
                for opc in opcs:
                    vmisc_words.append(enc_asimdmisc(q, u, sz, opc, 1, 0))
    extra["asimdmisc"] = vmisc_words

    # 4. `asimdmiscfp16`: all 29 FP16 vector misc opcodes across Q in (0, 1).
    if has_fp16:
        extra["asimdmiscfp16"] = [
            enc_asimdmiscfp16(q, u, a, opc, 1, 0)
            for u, a, opcs in vec_fp_misc
            for opc in opcs
            for q in (0, 1)
        ]

    # 5. `asisdsame`: all 31 baseline scalar three-same opcodes (22 int + 9 FP32/FP64) across valid sizes.
    scsame_words: List[int] = []
    for u in (0, 1):
        for sz in range(4):
            for opc in (1, 5, 9, 11):  # SQADD/UQADD, SQSUB/UQSUB, SQSHL/UQSHL, SQRSHL/UQRSHL
                scsame_words.append(enc_asisdsame(u, sz, 2, opc, 1, 0))
        for opc in (6, 7, 8, 10, 16, 17):  # D-only integer ops (CMGT/CMHI, CMGE/CMHS, SSHL/USHL, SRSHL/URSHL, ADD/SUB, CMTST/CMEQ)
            scsame_words.append(enc_asisdsame(u, 3, 2, opc, 1, 0))
        for sz in (1, 2):  # SQDMULH / SQRDMULH (H/S)
            scsame_words.append(enc_asisdsame(u, sz, 2, 22, 1, 0))
    for u, a, opcs in sc_fp_same:
        for sz_bit in (0, 1):  # S (sz_bit=0) and D (sz_bit=1)
            sz = (a << 1) | sz_bit
            for opc3 in opcs:
                scsame_words.append(enc_asisdsame(u, sz, 2, 24 + opc3, 1, 0))
    extra["asisdsame"] = scsame_words

    # 6. `asisdsamefp16`: all 9 FP16 scalar three-same opcodes.
    if has_fp16:
        extra["asisdsamefp16"] = [
            enc_asisdsamefp16(u, a, 2, opc3, 1, 0)
            for u, a, opcs in sc_fp_same
            for opc3 in opcs
        ]

    # 7. `asisdmisc`: all 35 baseline scalar misc opcodes (15 int/narrow + 20 FP32/FP64) across valid sizes.
    scmisc_words: List[int] = []
    for u in (0, 1):
        for sz in range(4):
            for opc in (3, 7):  # SUQADD/USQADD, SQABS/SQNEG
                scmisc_words.append(enc_asisdmisc(u, sz, opc, 1, 0))
        for opc in (8, 9, 11):  # CMGT/CMGE #0, CMEQ/CMLE #0, ABS/NEG (D)
            scmisc_words.append(enc_asisdmisc(u, 3, opc, 1, 0))
        for sz in (0, 1, 2):  # SQXTN / UQXTN (B/H/S)
            scmisc_words.append(enc_asisdmisc(u, sz, 20, 1, 0))
    scmisc_words.append(enc_asisdmisc(0, 3, 10, 1, 0))  # CMLT #0 (D)
    for sz in (0, 1, 2):
        scmisc_words.append(enc_asisdmisc(1, sz, 18, 1, 0))  # SQXTUN (B/H/S)
    scmisc_words.append(enc_asisdmisc(1, 1, 22, 1, 0))  # FCVTXN (D->S)
    for u, a, opcs in sc_fp_misc:
        for sz_bit in (0, 1):  # S (sz_bit=0) and D (sz_bit=1)
            sz = (a << 1) | sz_bit
            for opc in opcs:
                scmisc_words.append(enc_asisdmisc(u, sz, opc, 1, 0))
    extra["asisdmisc"] = scmisc_words

    # 8. `asisdmiscfp16`: all 20 FP16 scalar misc opcodes.
    if has_fp16:
        extra["asisdmiscfp16"] = [
            enc_asisdmiscfp16(u, a, opc, 1, 0)
            for u, a, opcs in sc_fp_misc
            for opc in opcs
        ]

    # 9. `asimdall`: all 11 non-FP16 forms (7 int across valid widths/Q + 4 FP32) + 4 FP16 forms.
    all_words: List[int] = []
    for q, sz in ((0, 0), (1, 0), (0, 1), (1, 1), (1, 2)):
        for u in (0, 1):
            for opc in (3, 10, 26):  # SADDLV/UADDLV, SMAXV/UMAXV, SMINV/UMINV
                all_words.append(enc_asimdall(q, u, sz, opc, 1, 0))
        all_words.append(enc_asimdall(q, 0, sz, 27, 1, 0))  # ADDV
    for sz in (0, 2):
        for opc in (12, 15):  # FMAXNMV/FMINNMV, FMAXV/FMINV (FP32 4S: U=1, Q=1)
            all_words.append(enc_asimdall(1, 1, sz, opc, 1, 0))
            if has_fp16:
                for q in (0, 1):  # FP16 (4H/8H: U=0, Q in {0,1})
                    all_words.append(enc_asimdall(q, 0, sz, opc, 1, 0))
    extra["asimdall"] = all_words

    # 10. `asimddiff`: all 26 ARMv8.2-A baseline widening/narrowing/long/PMULL8 opcodes.
    diff_words: List[int] = []
    for q in (0, 1):
        for u in (0, 1):
            for opc in (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12):
                for sz in (0, 1, 2):
                    diff_words.append(enc_asimddiff(q, u, sz, 2, opc, 1, 0))
        for opc in (9, 11, 13):  # SQDMLAL, SQDMLSL, SQDMULL
            for sz in (1, 2):
                diff_words.append(enc_asimddiff(q, 0, sz, 2, opc, 1, 0))
        diff_words.append(enc_asimddiff(q, 0, 0, 2, 14, 1, 0))  # PMULL/PMULL2 (8-bit baseline)
    extra["asimddiff"] = diff_words

    # 11. `asisddiff`: all 3 scalar baseline forms (SQDMLAL, SQDMLSL, SQDMULL) x H/S.
    extra["asisddiff"] = [
        enc_asisddiff(sz, 2, opc, 1, 0)
        for opc in (9, 11, 13)
        for sz in (1, 2)
    ]

    # 12. `asimdelem`: all 20 non-FP16 (int, FEAT_RDM, FP32/64) + 4 FP16 forms.
    velem_words: List[int] = []
    for q in (0, 1):
        for sz in (1, 2):
            for opc in (2, 3, 6, 7, 8, 10, 11, 12, 13):
                velem_words.append(enc_asimdelem(q, 0, sz, 0, 0, 2, opc, 0, 1, 0))
            for opc in (0, 2, 4, 6, 10, 13, 15):
                velem_words.append(enc_asimdelem(q, 1, sz, 0, 0, 2, opc, 0, 1, 0))
    fp_elem_ops = ((0, 1), (0, 5), (0, 9), (1, 9))  # FMLA, FMLS, FMUL, FMULX
    for u, opc in fp_elem_ops:
        for q in (0, 1):
            velem_words.append(enc_asimdelem(q, u, 2, 0, 0, 2, opc, 0, 1, 0))  # FP32 (2S/4S)
            if has_fp16:
                velem_words.append(enc_asimdelem(q, u, 0, 0, 0, 2, opc, 0, 1, 0))  # FP16 (4H/8H)
        velem_words.append(enc_asimdelem(1, u, 3, 0, 0, 2, opc, 0, 1, 0))  # FP64 (2D, Q=1, L=0)
    extra["asimdelem"] = velem_words

    # 13. `asisdelem`: all 11 non-FP16 (5 int, 2 FEAT_RDM, 4 FP32/64) + 4 FP16 forms.
    selem_words: List[int] = []
    for sz in (1, 2):
        for opc in (3, 7, 11, 12, 13):
            selem_words.append(enc_asisdelem(0, sz, 0, 0, 2, opc, 0, 1, 0))
        for opc in (13, 15):
            selem_words.append(enc_asisdelem(1, sz, 0, 0, 2, opc, 0, 1, 0))
    for u, opc in fp_elem_ops:
        selem_words.append(enc_asisdelem(u, 2, 0, 0, 2, opc, 0, 1, 0))  # FP32
        selem_words.append(enc_asisdelem(u, 3, 0, 0, 2, opc, 0, 1, 0))  # FP64 (L=0)
        if has_fp16:
            selem_words.append(enc_asisdelem(u, 0, 0, 0, 2, opc, 0, 1, 0))  # FP16
    extra["asisdelem"] = selem_words

    # 14. `asimdshf`: all 28 opcodes across valid element widths (immh=1/2/4/8 representatives;
    #    `_randomize_xml_template` varies `immh:immb` across the full width class).
    vshf_words: List[int] = []
    for u in (0, 1):
        for opc in (0, 2, 4, 6, 10, 14):  # SSHR/USHR, SSRA/USRA, SRSHR/URSHR, SRSRA/URSRA, SHL/SLI, SQSHL/UQSHL
            for q, immh in ((0, 1), (1, 1), (0, 2), (1, 2), (0, 4), (1, 4), (1, 8)):
                vshf_words.append(enc_asimdshf(q, u, immh, 3, opc, 1, 0))
        for opc in (16, 17, 18, 19, 20):  # SHRN/SQSHRUN, RSHRN/SQRSHRUN, SQSHRN/UQSHRN, SQRSHRN/UQRSHRN, SSHLL/USHLL
            for q in (0, 1):
                for immh in (1, 2, 4):
                    vshf_words.append(enc_asimdshf(q, u, immh, 3, opc, 1, 0))
        for opc in (28, 31):  # SCVTF/UCVTF, FCVTZS/FCVTZU fixed-point
            for q, immh in ((0, 4), (1, 4), (1, 8)):
                vshf_words.append(enc_asimdshf(q, u, immh, 3, opc, 1, 0))
            if has_fp16:
                for q in (0, 1):
                    vshf_words.append(enc_asimdshf(q, u, 2, 3, opc, 1, 0))
    for opc in (8, 12):  # SRI, SQSHLU (U=1)
        for q, immh in ((0, 1), (1, 1), (0, 2), (1, 2), (0, 4), (1, 4), (1, 8)):
            vshf_words.append(enc_asimdshf(q, 1, immh, 3, opc, 1, 0))
    extra["asimdshf"] = vshf_words

    # 15. `asisdshf`: all 24 scalar shift opcodes across valid element widths.
    sshf_words: List[int] = []
    for u in (0, 1):
        for opc in (0, 2, 4, 6, 10):  # 64-bit scalar shifts (immh in 8..15)
            sshf_words.append(enc_asisdshf(u, 8, 3, opc, 1, 0))
        for immh in (1, 2, 4, 8):  # SQSHL / UQSHL (all widths)
            sshf_words.append(enc_asisdshf(u, immh, 3, 14, 1, 0))
        for opc in (18, 19):  # SQSHRN/UQSHRN, SQRSHRN/UQRSHRN (immh in 1..7)
            for immh in (1, 2, 4):
                sshf_words.append(enc_asisdshf(u, immh, 3, opc, 1, 0))
        for opc in (28, 31):  # SCVTF/UCVTF, FCVTZS/FCVTZU fixed-point
            for immh in (4, 8):
                sshf_words.append(enc_asisdshf(u, immh, 3, opc, 1, 0))
            if has_fp16:
                sshf_words.append(enc_asisdshf(u, 2, 3, opc, 1, 0))
    sshf_words.append(enc_asisdshf(1, 8, 3, 8, 1, 0))  # SRI (64-bit, U=1)
    for immh in (1, 2, 4, 8):  # SQSHLU (all widths, U=1)
        sshf_words.append(enc_asisdshf(1, immh, 3, 12, 1, 0))
    for opc in (16, 17):  # SQSHRUN, SQRSHRUN (immh in 1..7, U=1)
        for immh in (1, 2, 4):
            sshf_words.append(enc_asisdshf(1, immh, 3, opc, 1, 0))
    extra["asisdshf"] = sshf_words

    # 16. `asimdimm`: all 15 non-FP16 forms (o2=0) + FP16 FMOV (o2=1, op=0, cmode=15).
    imm_words: List[int] = []
    for q in (0, 1):
        for op in (0, 1):
            for cmode in range(16):
                if op == 1 and cmode == 15 and q == 0:
                    continue  # UNALLOCATED per `vecImmValid`
                imm_words.append(enc_asimdimm(q, op, 3, cmode, 0, 17, 0))
        if has_fp16:
            imm_words.append(enc_asimdimm(q, 0, 3, 15, 1, 17, 0))
    extra["asimdimm"] = imm_words

    # 17. `asisdpair`: all 6 non-FP16 forms (ADDP + FP32/64 pairwise) + 5 FP16 forms.
    pair_words: List[int] = [enc_asisdpair(0, 3, 27, 1, 0)]  # ADDP Dd, Vn.2D
    for sz in (0, 1, 2, 3):  # FMAXNMP/FMINNMP, FMAXP/FMINP (S/D: U=1)
        pair_words.append(enc_asisdpair(1, sz, 12, 1, 0))
        pair_words.append(enc_asisdpair(1, sz, 15, 1, 0))
    for sz in (0, 1):  # FADDP (S/D: U=1)
        pair_words.append(enc_asisdpair(1, sz, 13, 1, 0))
    if has_fp16:
        for sz in (0, 2):  # FMAXNMP/FMINNMP, FMAXP/FMINP (H: U=0)
            pair_words.append(enc_asisdpair(0, sz, 12, 1, 0))
            pair_words.append(enc_asisdpair(0, sz, 15, 1, 0))
        pair_words.append(enc_asisdpair(0, 0, 13, 1, 0))  # FADDP (H: U=0)
    extra["asisdpair"] = pair_words

    return extra


def _is_asimdins_gpr_write(word: int) -> bool:
    """Return True for `asimdins` encodings that write a GPR (`SMOV`/`UMOV`)."""
    return ((word >> 29) & 1) == 0 and ((word >> 10) & 0x3F) in (0b001011, 0b001111)


def _template_opcode_key(enc_class: str, word: int) -> int:
    """Mask out variable register/immediate/lane fields randomized by `_randomize_xml_template`."""
    if enc_class == "asimdimm":
        return word & ~(0x7 << 16) & ~0x3FF
    if enc_class in ("asimdshf", "asisdshf"):
        # Collapse `immh:immb` to element-width class (`immh.bit_length()`) so distinct shift
        # amounts in the same width class share a template key while widths stay distinct.
        immh = (word >> 19) & 0xF
        wclass = immh.bit_length()
        return (word & ~(0x7F << 16) & ~0x3FF) | (wclass << 19)
    if enc_class in ("asimdelem", "asisdelem"):
        return word & ~(0x3F << 16) & ~(1 << 11) & ~0x3FF
    if enc_class in (
        "asimdmisc", "asimdmiscfp16", "asimdall", "asimdins",
        "asisdmisc", "asisdmiscfp16", "asisdone", "asisdpair",
    ):
        return word & ~0x3FF
    return word & ~(0x1F << 16) & ~0x3FF


def _get_det_dp_templates(has_fp16: bool) -> Dict[str, List[int]]:
    """Build and cache deduplicated single-instruction templates from `build_fpsimd_corpus`
    merged with the comprehensive ARMv8.2-A baseline template pool across AdvSIMD DP classes."""
    cached = _DET_DP_TEMPLATES_CACHE.get(has_fp16)
    if cached is not None:
        return cached
    by_class: Dict[str, List[int]] = {}
    seen_keys: Dict[str, set[int]] = {}

    def _add(enc_class: str, word: int) -> None:
        key = _template_opcode_key(enc_class, word)
        seen = seen_keys.setdefault(enc_class, set())
        if key not in seen:
            seen.add(key)
            by_class.setdefault(enc_class, []).append(word)

    for tc in build_fpsimd_corpus(has_fp16=has_fp16):
        if len(tc.words) != 1:
            continue
        _add(tc.enc_class, tc.words[0])
    for enc_class, words in _build_extra_advsimd_dp_templates(has_fp16=has_fp16).items():
        for word in words:
            _add(enc_class, word)
    _DET_DP_TEMPLATES_CACHE[has_fp16] = by_class
    return by_class


def _randomize_xml_template(rng: random.Random, enc_class: str, word: int) -> int:
    """Randomize architectural register operands and safe variable immediate/lane/shift fields."""
    rd = rng.randrange(32)
    rn = rng.randrange(32)
    rm = rng.randrange(32)
    if enc_class == "asisdone":
        return enc_asisdone(rng.choice(_VALID_ASISDONE_IMM5), rn, rd)
    if enc_class == "asimdimm":
        abc = rng.randrange(8)
        defgh = rng.randrange(32)
        return (word & ~(0x7 << 16) & ~0x3FF) | (abc << 16) | (defgh << 5) | rd
    if enc_class in ("asimdshf", "asisdshf"):
        immh_orig = (word >> 19) & 0xF
        if immh_orig == 1:
            new_immh = 1
        elif immh_orig <= 3:
            new_immh = rng.randint(2, 3)
        elif immh_orig <= 7:
            new_immh = rng.randint(4, 7)
        else:
            new_immh = rng.randint(8, 15)
        new_immb = rng.randrange(8)
        return (
            (word & ~(0x7F << 16) & ~0x3FF)
            | (new_immh << 19)
            | (new_immb << 16)
            | (rn << 5)
            | rd
        )
    if enc_class in ("asimdelem", "asisdelem"):
        size = (word >> 22) & 3
        rm4 = rng.randrange(16)
        mbit = rng.randrange(2)
        hbit = rng.randrange(2)
        # FP64 (`size == 3`) requires `L == 0`; H/S/FP16 (`size in {0,1,2}`) allow any `L`.
        lbit = 0 if size == 3 else rng.randrange(2)
        return (
            (word & ~(0x3F << 16) & ~(1 << 11) & ~0x3FF)
            | (lbit << 21)
            | (mbit << 20)
            | (rm4 << 16)
            | (hbit << 11)
            | (rn << 5)
            | rd
        )
    if enc_class in (
        "asimdmisc", "asimdmiscfp16", "asimdall", "asimdins",
        "asisdmisc", "asisdmiscfp16", "asisdpair",
    ):
        return (word & ~0x3FF) | (rn << 5) | rd
    # 3-register AdvSIMD classes (asimdsame, asimdsame2, asimdsamefp16, asimddiff,
    # asimdperm, asimdtbl, asisdsame, asisdsame2, asisdsamefp16, asisddiff)
    return (word & ~(0x1F << 16) & ~0x3FF) | (rm << 16) | (rn << 5) | rd


def _rand_fpsimd_dp_word(
    rng: random.Random,
    enc_class: str,
    has_fp16: bool,
    allow_gpr_write: bool = True,
) -> int:
    """Synthesize one valid randomized FP/AdvSIMD DP instruction for `enc_class`."""
    ftypes = (0, 1, 3) if has_fp16 else (0, 1)
    ft = rng.choice(ftypes)
    rd = rng.randrange(32)
    rn = rng.randrange(32)
    rm = rng.randrange(32)
    ra = rng.randrange(32)

    if enc_class == "floatdp1":
        valid_opcs = [0, 1, 2, 3, 8, 9, 10, 11, 12, 14, 15]
        for cvt_opc, tgt_ft in ((4, 0), (5, 1), (7, 3)):
            if tgt_ft != ft:
                valid_opcs.append(cvt_opc)
        return enc_floatdp1(ft, rng.choice(valid_opcs), rn, rd)
    if enc_class == "floatdp2":
        return enc_floatdp2(ft, rng.randrange(9), rm, rn, rd)
    if enc_class == "floatdp3":
        return enc_floatdp3(ft, rng.randrange(2), rm, rng.randrange(2), ra, rn, rd)
    if enc_class == "floatimm":
        return enc_floatimm(ft, rng.randrange(256), rd)
    if enc_class == "floatsel":
        return enc_floatsel(ft, rm, rng.randrange(16), rn, rd)
    if enc_class == "floatcmp":
        opc2 = rng.choice((0x00, 0x08, 0x10, 0x18))
        rm_c = 0 if (opc2 & 0x08) else rm
        return enc_floatcmp(ft, rm_c, opc2, rn)
    if enc_class == "floatccmp":
        return enc_floatccmp(ft, rm, rng.randrange(16), rn, rng.randrange(2), rng.randrange(16))
    if enc_class == "float2int":
        sf = rng.randrange(2)
        if allow_gpr_write:
            sub = rng.randrange(4)
        else:
            # Restrict to GPR -> FP direction so reserved base GPRs are never overwritten
            sub = rng.choice((2, 3))
        if sub == 0:
            return enc_float2int(sf, ft, rng.randrange(4), rng.randrange(2), rn, rd)
        if sub == 1:
            return enc_float2int(sf, ft, 0, rng.choice((4, 5)), rn, rd)
        if sub == 2:
            return enc_float2int(sf, ft, 0, rng.choice((2, 3)), rn, rd)
        # FMOV GPR <-> FP
        fmov_opts = [(0, 0, 0, 7), (1, 1, 0, 7), (1, 2, 1, 7)]
        if allow_gpr_write:
            fmov_opts.extend([(0, 0, 0, 6), (1, 1, 0, 6), (1, 2, 1, 6)])
        if has_fp16:
            fmov_opts.extend([(0, 3, 0, 7), (1, 3, 0, 7)])
            if allow_gpr_write:
                fmov_opts.extend([(0, 3, 0, 6), (1, 3, 0, 6)])
        sf_m, ft_m, rm_m, opc_m = rng.choice(fmov_opts)
        return enc_float2int(sf_m, ft_m, rm_m, opc_m, rn, rd)
    if enc_class == "float2fix":
        sf = rng.randrange(2)
        scale = rng.randint(0, 63) if sf else rng.randint(32, 63)
        if allow_gpr_write and rng.randrange(2) == 0:
            return enc_float2fix(sf, ft, 3, rng.randrange(2), scale, rn, rd)
        return enc_float2fix(sf, ft, 0, rng.choice((2, 3)), scale, rn, rd)
    if enc_class == "asimdperm":
        q = rng.randrange(2)
        sz = rng.randrange(4 if q else 3)
        opc = rng.choice((1, 2, 3, 5, 6, 7))
        return enc_asimdperm(q, sz, rm, opc, rn, rd)
    if enc_class == "asimdext":
        q = rng.randrange(2)
        return enc_asimdext(q, rm, rng.randrange(16 if q else 8), rn, rd)
    if enc_class == "asimdtbl":
        return enc_asimdtbl(rng.randrange(2), rm, rng.randrange(4), rng.randrange(2), rn, rd)
    if enc_class == "asimdsame2":
        q = rng.randrange(2)
        sz = rng.choice((1, 2))
        return enc_asimdsame2(q, 1, sz, rm, rng.randrange(2), rn, rd)
    if enc_class == "asisdsame2":
        sz = rng.choice((1, 2))
        return enc_asisdsame2(1, sz, rm, rng.randrange(2), rn, rd)

    # All remaining AdvSIMD classes: draw across all distinct deterministic corpus forms
    # for `enc_class`, falling back to `_XML_BY_CLASS` only if a class has no deterministic forms.
    det_templates = _get_det_dp_templates(has_fp16).get(enc_class, [])
    if not allow_gpr_write and enc_class == "asimdins":
        det_templates = [w for w in det_templates if not _is_asimdins_gpr_write(w)]
    if det_templates:
        base_word = rng.choice(det_templates)
    else:
        xml_templates = [
            w
            for _, w, feats in _XML_BY_CLASS[enc_class]
            if ("FEAT_FP16" not in feats or has_fp16)
            and (allow_gpr_write or enc_class != "asimdins" or not _is_asimdins_gpr_write(w))
        ]
        base_word = rng.choice(xml_templates)
    return _randomize_xml_template(rng, enc_class, base_word)


def build_fpsimd_fuzz_corpus(
    count: int,
    seed: int = 0xA64_F919,
    has_fp16: bool | None = None,
) -> List[TestCase]:
    """Generate `count` deterministic randomized vectors spanning all active `simd_dp` classes."""
    if count <= 0:
        return []
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]

    active_classes = [
        c for c in ALL_FPSIMD_DP_CLASSES if (has_fp16 or c not in FP16_ONLY_CLASSES)
    ]
    rng = random.Random(seed ^ 0xF919_0005)
    class_order = list(active_classes)
    rng.shuffle(class_order)

    cases: List[TestCase] = []
    for idx in range(count):
        enc_class = class_order[idx] if idx < len(class_order) else rng.choice(active_classes)
        word = _rand_fpsimd_dp_word(rng, enc_class, has_fp16=has_fp16)
        st = _rand_fp_state(rng, has_fp16=has_fp16)
        cases.append(
            TestCase(
                name=f"fuzz_fp_{idx:05d}_{enc_class}",
                enc_class=enc_class,
                desc=f"fuzz {enc_class} 0x{word:08x}",
                words=[word],
                pre=st,
                uses_fp=True,
            )
        )
    return cases


def _rand_fpsimd_mem_case_for_class(
    rng: random.Random,
    enc_class: str,
    idx: int,
    has_fp16: bool,
) -> TestCase:
    """Synthesize one valid, scratch-arena-safe randomized FP/AdvSIMD load/store vector."""
    st = _rand_fp_state(rng, has_fp16=has_fp16)
    arena_regs: List[Tuple[int, int]] = []
    lit_delta = 0
    lit_val = 0

    if enc_class == "fp_ldst_single":
        sz, st_opc, nbytes = rng.choice(SINGLE_FP_MEM_FORMS)
        is_load = rng.randrange(2) == 1
        opc = st_opc + (1 if is_load else 0)
        rt = rng.randrange(32)
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        form = rng.randrange(5)  # 0=pos, 1=unscaled, 2=post, 3=pre, 4=regoff
        if form == 0:
            base_off = rng.randrange(0, 2048, 16) if use_sp else rng.randrange(0, 2048)
            shift = 4 if nbytes == 16 else sz
            max_imm12 = min(4095, (4096 - nbytes - base_off) >> shift)
            imm12 = rng.randint(0, max(0, max_imm12))
            word = enc_fp_ldst_pos(sz, opc, imm12, rn, rt)
        elif form in (1, 2, 3):
            mode = (0, 1, 3)[form - 1]
            base_off = rng.randrange(512, 3584, 16) if use_sp else rng.randrange(512, 3584)
            imm9 = rng.randint(-256, 255)
            word = enc_fp_ldst_imm(sz, opc, imm9, mode, rn, rt)
        else:
            opt = rng.choice((2, 3, 6, 7))
            sc = rng.randrange(2)
            rm = rng.choice([r for r in range(32) if r != rn])
            base_off = rng.randrange(1024, 3072, 16) if use_sp else rng.randrange(1024, 3072)
            if rm < 31:
                if opt == 2:
                    iv = rng.randint(0, 31)
                    st.x[rm] = (iv & MASK32) | (rng.getrandbits(32) << 32)
                elif opt == 6:
                    iv = rng.randint(-32, 31)
                    st.x[rm] = (iv & MASK32) | (rng.getrandbits(32) << 32)
                else:
                    iv = rng.randint(-32, 31)
                    st.x[rm] = iv & MASK64
            word = enc_fp_ldst_regoff(sz, opc, rm, opt, sc, rn, rt)
        arena_regs = [(rn, base_off)]
    elif enc_class == "fp_ldst_pair":
        opc = rng.randrange(3)  # 0=S, 1=D, 2=Q
        mode = rng.randrange(4)  # 0=NP, 1=post, 2=off, 3=pre
        lbit = rng.randrange(2)
        rt, rt2 = rng.sample(range(32), 2)
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        base_off = rng.randrange(1024, 3072, 16) if use_sp else rng.randrange(1024, 3072)
        imm7 = rng.randint(-32, 31)
        word = enc_fp_ldst_pair(opc, mode, lbit, imm7, rt2, rn, rt)
        arena_regs = [(rn, base_off)]
    elif enc_class == "fp_loadlit":
        opc = rng.randrange(3)
        rt = rng.randrange(32)
        lit_delta = rng.choice((-256, -64, -16, 16, 64, 128, 256))
        lit_val = rng.getrandbits(128) & MASK128
        word = enc_fp_loadlit(opc, lit_delta // 4, rt)
    elif enc_class == "asisdlse":
        q, opc, sz = rng.choice(_FUZZ_ASISDLSE_SPECS)
        lbit = rng.randrange(2)
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        rt = rng.randrange(32)
        base_off = rng.randrange(256, 3584, 16) if use_sp else rng.randrange(256, 3584)
        word = enc_asisdlse(q, lbit, opc, sz, rn, rt)
        arena_regs = [(rn, base_off)]
    elif enc_class == "asisdlsep":
        q, opc, sz = rng.choice(_FUZZ_ASISDLSE_SPECS)
        lbit = rng.randrange(2)
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        rt = rng.randrange(32)
        if rng.randrange(2) == 0:
            rm = 31  # immediate post-index
        else:
            rm = rng.choice([r for r in range(31) if r != rn])
            st.x[rm] = rng.randint(-64, 64) & MASK64
        base_off = rng.randrange(256, 3584, 16) if use_sp else rng.randrange(256, 3584)
        word = enc_asisdlsep(q, lbit, rm, opc, sz, rn, rt)
        arena_regs = [(rn, base_off)]
    elif enc_class == "asisdlso":
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        rt = rng.randrange(32)
        base_off = rng.randrange(256, 3584, 16) if use_sp else rng.randrange(256, 3584)
        if rng.randrange(3) == 0:
            q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_REP_SPECS)
            lbit = 1
        else:
            q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_LANE_SPECS)
            lbit = rng.randrange(2)
        word = enc_asisdlso(q, lbit, rbit, opc, sbit, sz, rn, rt)
        arena_regs = [(rn, base_off)]
    elif enc_class == "asisdlsop":
        use_sp = rng.randrange(5) == 0
        rn = 31 if use_sp else rng.randrange(31)
        rt = rng.randrange(32)
        if rng.randrange(2) == 0:
            rm = 31
        else:
            rm = rng.choice([r for r in range(31) if r != rn])
            st.x[rm] = rng.randint(-64, 64) & MASK64
        base_off = rng.randrange(256, 3584, 16) if use_sp else rng.randrange(256, 3584)
        if rng.randrange(3) == 0:
            q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_REP_SPECS)
            lbit = 1
        else:
            q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_LANE_SPECS)
            lbit = rng.randrange(2)
        word = enc_asisdlsop(q, lbit, rbit, rm, opc, sbit, sz, rn, rt)
        arena_regs = [(rn, base_off)]
    else:
        raise ValueError(f"Unknown FP/AdvSIMD Memory Class: {enc_class}")

    return TestCase(
        name=f"fuzz_fpmem_{idx:05d}_{enc_class}",
        enc_class=enc_class,
        desc=f"fuzz {enc_class} 0x{word:08x}",
        words=[word],
        pre=st,
        uses_fp=True,
        uses_mem=True,
        lit_delta=lit_delta,
        lit_val=lit_val,
        arena_regs=arena_regs,
    )


def build_fpsimd_mem_fuzz_corpus(
    count: int,
    seed: int = 0xA64_F950,
    has_fp16: bool | None = None,
) -> List[TestCase]:
    """Generate `count` deterministic randomized vectors spanning all 7 FP/AdvSIMD Mem classes."""
    if count <= 0:
        return []
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]

    rng = random.Random(seed ^ 0xF950_0006)
    class_order = list(ALL_FPSIMD_MEM_CLASSES)
    rng.shuffle(class_order)

    cases: List[TestCase] = []
    for idx in range(count):
        enc_class = class_order[idx] if idx < len(class_order) else rng.choice(ALL_FPSIMD_MEM_CLASSES)
        cases.append(_rand_fpsimd_mem_case_for_class(rng, enc_class, idx, has_fp16=has_fp16))
    return cases


def build_fpsimd_fuzz_snippets(
    count: int,
    seed: int = 0xA64_F919,
    has_fp16: bool | None = None,
    min_len: int = 10,
    max_len: int = 20,
) -> List[TestCase]:
    """Generate `count` randomized multi-instruction FP/AdvSIMD + structure load/store snippets.

    Reserves X10 (arena+512) and X11 (arena+1024) as fixed 16-byte-aligned scratch-arena
    base registers so every randomized sequence stays strictly in bounds and non-faulting.
    """
    if count <= 0:
        return []
    if has_fp16 is None:
        has_fp16 = detect_host_features()["fp16"]

    rng = random.Random(seed ^ 0xF919_0007)
    active_dp = [
        c
        for c in ALL_FPSIMD_DP_CLASSES
        if (has_fp16 or c not in FP16_ONLY_CLASSES)
    ]
    base_regs = (10, 11)
    cases: List[TestCase] = []

    for i in range(count):
        length = rng.randint(min_len, max_len)
        st = _rand_fp_state(rng, has_fp16=has_fp16)
        words: List[int] = []
        for _ in range(length):
            kind = rng.randrange(10)
            if kind < 6:
                # Randomized FP/AdvSIMD DP instruction (never writes reserved base GPRs X10/X11)
                dp_cls = rng.choice(active_dp)
                words.append(
                    _rand_fpsimd_dp_word(rng, dp_cls, has_fp16=has_fp16, allow_gpr_write=False)
                )
            elif kind == 6:
                # FP single load/store (unsigned offset, no writeback)
                sz, st_opc, _ = rng.choice(SINGLE_FP_MEM_FORMS)
                opc = st_opc + rng.randrange(2)
                rn = rng.choice(base_regs)
                rt = rng.randrange(32)
                words.append(enc_fp_ldst_pos(sz, opc, rng.randint(0, 8), rn, rt))
            elif kind == 7:
                # FP pair load/store (offset or non-temporal, no writeback)
                opc = rng.randrange(3)
                mode = rng.choice((0, 2))
                lbit = rng.randrange(2)
                rn = rng.choice(base_regs)
                rt, rt2 = rng.sample(range(32), 2)
                words.append(enc_fp_ldst_pair(opc, mode, lbit, rng.randint(-4, 4), rt2, rn, rt))
            elif kind == 8:
                # AdvSIMD multiple-structure load/store (no writeback)
                q, opc, sz = rng.choice(_FUZZ_ASISDLSE_SPECS)
                rn = rng.choice(base_regs)
                rt = rng.randrange(32)
                words.append(enc_asisdlse(q, rng.randrange(2), opc, sz, rn, rt))
            else:
                # AdvSIMD single-lane or replicate structure load/store (no writeback)
                rn = rng.choice(base_regs)
                rt = rng.randrange(32)
                if rng.randrange(3) == 0:
                    q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_REP_SPECS)
                    lbit = 1
                else:
                    q, rbit, opc, sbit, sz = rng.choice(_FUZZ_ASISDLSO_LANE_SPECS)
                    lbit = rng.randrange(2)
                words.append(enc_asisdlso(q, lbit, rbit, opc, sbit, sz, rn, rt))

        cases.append(
            TestCase(
                name=f"fuzz_fp_snip_{i:03d}_{len(words)}",
                enc_class="fpsimd_fuzz_snippet",
                desc=f"randomized {len(words)}-insn FP/AdvSIMD + struct mem snippet #{i}",
                words=words,
                pre=st,
                uses_fp=True,
                uses_mem=True,
                arena_regs=[(10, 512), (11, 1024)],
            )
        )
    return cases
