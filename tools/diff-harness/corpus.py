#!/usr/bin/env python3
"""Deterministic A64 Encoding Class encoders and comprehensive Tier 1 test corpus.

Covers every implemented EL0 integer, bitfield, multiply/divide, FEAT_CRC32,
branch, conditional-select, conditional-compare, hint, barrier, and EL0 system
Encoding Class, plus straight-line multi-instruction snippets scaling up to
1,000 instructions.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import List, Tuple

MASK128 = (1 << 128) - 1
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

EDGE_VALS_64 = [
    0,
    1,
    2,
    3,
    7,
    15,
    31,
    32,
    63,
    64,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0xDEAD_BEEF_0000_0000,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0123_4567_89AB_CDEF,
    0xFEDC_BA98_7654_3210,
    0x5555_5555_5555_5555,
    0xAAAA_AAAA_AAAA_AAAA,
]


@dataclass
class RegState:
    flags: int  # 4-bit nibble: bit3=N, bit2=Z, bit1=C, bit0=V
    pc: int
    sp: int
    tpidr_el0: int
    x: List[int]  # 31 elements: x0..x30
    fpcr: int = 0
    fpsr: int = 0
    v: List[int] = field(default_factory=lambda: [0] * 32)  # 32 elements: v0..v31 (128-bit)

    def flags_tuple(self) -> Tuple[bool, bool, bool, bool]:
        return (
            bool((self.flags >> 3) & 1),
            bool((self.flags >> 2) & 1),
            bool((self.flags >> 1) & 1),
            bool(self.flags & 1),
        )

    def copy(self) -> "RegState":
        return RegState(
            flags=self.flags,
            pc=self.pc,
            sp=self.sp,
            tpidr_el0=self.tpidr_el0,
            x=list(self.x),
            fpcr=self.fpcr,
            fpsr=self.fpsr,
            v=list(self.v),
        )


@dataclass
class TestCase:
    name: str
    enc_class: str
    desc: str
    words: List[int]
    pre: RegState
    branch_delta: int = 0
    patch_reg: int = -1
    pc_align: int = 0
    uses_mem: bool = False
    uses_fp: bool = False
    lit_delta: int = 0
    lit_val: int = 0
    arena_regs: List[Tuple[int, int]] = field(default_factory=list)
    mem_init: List[Tuple[int, int]] = field(default_factory=list)
    # Populated at runtime by native_exec:
    arena_base: int = 0
    host_dczid: int = 4


# ---------------------------------------------------------------------------
# A64 instruction encoders covering all implemented EL0 Encoding Classes
# ---------------------------------------------------------------------------

def enc_pcreladdr(op: int, imm21: int, rd: int) -> int:
    u = imm21 & 0x1FFFFF
    immlo = u & 3
    immhi = (u >> 2) & 0x7FFFF
    return ((op & 1) << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | (rd & 31)


def enc_add_sub_imm(sf: int, op: int, s: int, sh: int, imm12: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | ((s & 1) << 29)
        | (0b100010 << 23)
        | ((sh & 1) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_log_imm(sf: int, opc: int, nbit: int, immr: int, imms: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((opc & 3) << 29)
        | (0b100100 << 23)
        | ((nbit & 1) << 22)
        | ((immr & 63) << 16)
        | ((imms & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_move_wide(sf: int, opc: int, hw: int, imm16: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((opc & 3) << 29)
        | (0b100101 << 23)
        | ((hw & 3) << 21)
        | ((imm16 & 0xFFFF) << 5)
        | (rd & 31)
    )


def enc_bitfield(sf: int, opc: int, immr: int, imms: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((opc & 3) << 29)
        | (0b100110 << 23)
        | ((sf & 1) << 22)
        | ((immr & 63) << 16)
        | ((imms & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_extract(sf: int, rm: int, imms: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b00100111 << 23)
        | ((sf & 1) << 22)
        | ((rm & 31) << 16)
        | ((imms & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_log_shift(
    sf: int, opc: int, shift: int, nbit: int, imm6: int, rm: int, rn: int, rd: int
) -> int:
    return (
        ((sf & 1) << 31)
        | ((opc & 3) << 29)
        | (0b01010 << 24)
        | ((shift & 3) << 22)
        | ((nbit & 1) << 21)
        | ((rm & 31) << 16)
        | ((imm6 & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_add_sub_shift(
    sf: int, op: int, s: int, shift: int, imm6: int, rm: int, rn: int, rd: int
) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | ((s & 1) << 29)
        | (0b01011 << 24)
        | ((shift & 3) << 22)
        | ((rm & 31) << 16)
        | ((imm6 & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_add_sub_ext(
    sf: int, op: int, s: int, rm: int, option: int, imm3: int, rn: int, rd: int
) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | ((s & 1) << 29)
        | (0b01011001 << 21)
        | ((rm & 31) << 16)
        | ((option & 7) << 13)
        | ((imm3 & 7) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_add_sub_carry(sf: int, op: int, s: int, rm: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | ((s & 1) << 29)
        | (0b11010000 << 21)
        | ((rm & 31) << 16)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_cond_cmp_reg(sf: int, op: int, rm: int, cond: int, rn: int, nzcv: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | (0b111010010 << 21)
        | ((rm & 31) << 16)
        | ((cond & 15) << 12)
        | (0b00 << 10)
        | ((rn & 31) << 5)
        | (nzcv & 15)
    )


def enc_cond_cmp_imm(sf: int, op: int, imm5: int, cond: int, rn: int, nzcv: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | (0b111010010 << 21)
        | ((imm5 & 31) << 16)
        | ((cond & 15) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (nzcv & 15)
    )


def enc_cond_select(sf: int, op: int, rm: int, cond: int, op2: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((op & 1) << 30)
        | (0b11010100 << 21)
        | ((rm & 31) << 16)
        | ((cond & 15) << 12)
        | ((op2 & 3) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_dp1src(sf: int, opcode: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b1011010110 << 21)
        | ((opcode & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_dp2src(sf: int, opcode: int, rm: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b0011010110 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_crc32(sf: int, is_c: int, sz: int, rm: int, rn: int, rd: int) -> int:
    opcode = 0b010000 | ((is_c & 1) << 2) | (sz & 3)
    return enc_dp2src(sf, opcode, rm, rn, rd)


def enc_dp3src(sf: int, op31: int, rm: int, o0: int, ra: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b0011011 << 24)
        | ((op31 & 7) << 21)
        | ((rm & 31) << 16)
        | ((o0 & 1) << 15)
        | ((ra & 31) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_branch_imm(link: int, byte_delta: int) -> int:
    imm26 = (byte_delta // 4) & 0x3FFFFFF
    return ((link & 1) << 31) | (0b00101 << 26) | imm26


def enc_branch_reg(opc: int, rn: int) -> int:
    return (0b1101011 << 25) | ((opc & 15) << 21) | (0b11111000000 << 10) | ((rn & 31) << 5)


def enc_branch_cond(byte_delta: int, cond: int) -> int:
    imm19 = (byte_delta // 4) & 0x7FFFF
    return (0b01010100 << 24) | (imm19 << 5) | (cond & 15)


def enc_comp_branch(sf: int, is_nz: int, byte_delta: int, rt: int) -> int:
    imm19 = (byte_delta // 4) & 0x7FFFF
    return ((sf & 1) << 31) | (0b011010 << 25) | ((is_nz & 1) << 24) | (imm19 << 5) | (rt & 31)


def enc_test_branch(is_nz: int, bit_num: int, byte_delta: int, rt: int) -> int:
    b5 = (bit_num >> 5) & 1
    b40 = bit_num & 31
    imm14 = (byte_delta // 4) & 0x3FFF
    return (
        (b5 << 31)
        | (0b011011 << 25)
        | ((is_nz & 1) << 24)
        | (b40 << 19)
        | (imm14 << 5)
        | (rt & 31)
    )


def enc_hint(imm7: int) -> int:
    return 0xD503201F | ((imm7 & 0x7F) << 5)


def enc_barrier(op2: int, crm: int) -> int:
    return 0xD503301F | ((crm & 15) << 8) | ((op2 & 7) << 5)


def enc_mrs(sysreg16: int, rt: int) -> int:
    # 1101010100[31:22] L=1[21] op0[20:19](=1X) op1[18:16] CRn[15:12] CRm[11:8] op2[7:5] Rt[4:0]
    return 0xD5200000 | ((sysreg16 & 0xFFFF) << 5) | (rt & 31)


def enc_msr_reg(sysreg16: int, rt: int) -> int:
    return 0xD5000000 | ((sysreg16 & 0xFFFF) << 5) | (rt & 31)


SYSREG_NZCV = 0xDA10
SYSREG_FPCR = 0xDA20
SYSREG_FPSR = 0xDA21
SYSREG_TPIDR_EL0 = 0xDE82


# ---------------------------------------------------------------------------
# Deterministic state generator
# ---------------------------------------------------------------------------

def det_state(rng: random.Random) -> RegState:
    xs = [
        rng.choice(EDGE_VALS_64) if rng.random() < 0.4 else rng.getrandbits(64)
        for _ in range(31)
    ]
    sp = rng.choice(EDGE_VALS_64) if rng.random() < 0.3 else (rng.getrandbits(64) | 1)
    tpidr = rng.choice(EDGE_VALS_64) if rng.random() < 0.3 else rng.getrandbits(64)
    return RegState(
        flags=rng.randrange(16),
        pc=0,  # filled in with exact runtime JIT pc_in by native_exec
        sp=sp,
        tpidr_el0=tpidr,
        x=xs,
    )


# Valid (sf, nbit, immr, imms) tuples spanning all esizes 2, 4, 8, 16, 32, 64
LOG_IMM_VALID_SAMPLES: List[Tuple[int, int, int, int, str]] = [
    # (sf, N, immr, imms, label)
    (1, 1, 0, 0, "e64_s0_r0"),
    (1, 1, 0, 7, "e64_0xff"),
    (1, 1, 1, 0, "e64_signbit"),
    (1, 1, 4, 59, "e64_sp_align"),
    (1, 1, 17, 31, "e64_rot17"),
    (1, 1, 63, 62, "e64_63ones"),
    (1, 0, 0, 15, "e32_0xffff"),
    (1, 0, 8, 7, "e32_rot8"),
    (1, 0, 16, 30, "e32_rot16"),
    (1, 0, 0, 39, "e16_0x00ff"),
    (1, 0, 4, 35, "e16_rot4"),
    (1, 0, 0, 51, "e8_0x0f"),
    (1, 0, 4, 51, "e8_0xf0"),
    (1, 0, 0, 57, "e4_0x3"),
    (1, 0, 2, 57, "e4_0xc"),
    (1, 0, 0, 60, "e2_0x55"),
    (1, 0, 1, 60, "e2_0xaa"),
    (0, 0, 0, 7, "w32_e32_0xff"),
    (0, 0, 1, 0, "w32_e32_sign"),
    (0, 0, 12, 19, "w32_e32_rot12"),
    (0, 0, 0, 35, "w32_e16_0x000f"),
    (0, 0, 4, 51, "w32_e8_0xf0"),
    (0, 0, 1, 57, "w32_e4_rot1"),
    (0, 0, 0, 60, "w32_e2_0x55"),
]


# ---------------------------------------------------------------------------
# Comprehensive deterministic corpus covering ALL 25 EL0 Encoding Classes
# ---------------------------------------------------------------------------

ALL_EL0_CLASSES = [
    # DataProcImm (6)
    "pcreladdr",
    "addsub_imm",
    "log_imm",
    "movewide",
    "bitfield",
    "extract",
    # DataProcReg (10 incl. FEAT_CRC32)
    "log_shift",
    "addsub_shift",
    "addsub_ext",
    "addsub_carry",
    "condcmp_reg",
    "condcmp_imm",
    "condsel",
    "dp_1src",
    "dp_2src",
    "crc32",
    "dp_3src",
    # Branch (5)
    "branch_imm",
    "branch_reg",
    "condbranch",
    "compbranch",
    "testbranch",
    # EL0 System (3)
    "hints",
    "barriers",
    "systemmove",
]


def build_class_corpus(seed: int = 0xA64_2026, quick: bool = False) -> List[TestCase]:
    """Build deterministic vectors covering every implemented EL0 Encoding Class."""
    rng = random.Random(seed)
    cases: List[TestCase] = []

    def add(
        enc_class: str,
        desc: str,
        word: int,
        pre: RegState | None = None,
        branch_delta: int = 0,
        patch_reg: int = -1,
        pc_align: int = 0,
    ) -> None:
        cases.append(
            TestCase(
                name=f"{enc_class}_{len(cases)}",
                enc_class=enc_class,
                desc=desc,
                words=[word],
                pre=pre.copy() if pre is not None else det_state(rng),
                branch_delta=branch_delta,
                patch_reg=patch_reg,
                pc_align=pc_align,
            )
        )

    # ---- 1. pcreladdr (ADR, ADRP) ----
    for op, mn in ((0, "ADR"), (1, "ADRP")):
        imms = [0, 1, -1, 64, -64] if quick else [0, 1, 2, -1, -2, 64, -64, 0xFFFFF, -0x100000]
        aligns = [0, 0x124, 0xFFC] if not quick else [0, 0x124]
        for imm in imms:
            for al in aligns:
                rd = rng.choice([0, 1, 15, 30, 31])
                add("pcreladdr", f"{mn} x{rd}, #{imm} (align={al:#x})", enc_pcreladdr(op, imm, rd), pc_align=al)

    # ---- 2. addsub_imm (ADD/ADDS/SUB/SUBS imm, 32/64, sh=0/1, SP/XZR) ----
    for sf in (0, 1):
        w = "X" if sf else "W"
        smin = (1 << 63) if sf else (1 << 31)
        smax = smin - 1
        mx = MASK64 if sf else MASK32
        for op in (0, 1):
            for s in (0, 1):
                for sh in (0, 1):
                    imm_list = [0, 1, 0xFFF] if quick else [0, 1, 0x123, 0x800, 0xFFF]
                    for imm12 in imm_list:
                        st = det_state(rng)
                        rn = 31 if (imm12 == 0xFFF) else rng.randrange(31)
                        rd = 31 if (imm12 == 0xFFF or (s == 1 and imm12 == 0)) else rng.randrange(31)
                        add(
                            "addsub_imm",
                            f"{'SUB' if op else 'ADD'}{'S' if s else ''}({w}) sh={sh} imm={imm12:#x} rn={rn} rd={rd}",
                            enc_add_sub_imm(sf, op, s, sh, imm12, rn, rd),
                            st,
                        )
        # Signed/unsigned overflow boundary cases + SP/WSP -> SP/WSP
        for val, imm12, op in [(smax, 1, 0), (smin, 1, 1), (mx, 1, 0), (0, 1, 1), (0x100, 0x100, 1)]:
            st = det_state(rng)
            st.x[1] = val | (0xDEAD_BEEF_0000_0000 if sf == 0 else 0)
            st.x[0] = MASK64
            add(
                "addsub_imm",
                f"{'SUBS' if op else 'ADDS'}({w}) edge {val:#x} op {imm12:#x}",
                enc_add_sub_imm(sf, op, 1, 0, imm12, 1, 0),
                st,
            )
        # Explicit SP/WSP -> SP/WSP (verifying 32-bit WSP write zero-extends SP)
        for op in (0, 1):
            st = det_state(rng)
            st.sp = 0xDEAD_BEEF_0000_1235
            add(
                "addsub_imm",
                f"{'SUB' if op else 'ADD'}({w}) SP, SP, #0x40",
                enc_add_sub_imm(sf, op, 0, 0, 0x40, 31, 31),
                st,
            )

    # ---- 3. log_imm (AND/ORR/EOR/ANDS across esize 2/4/8/16/32/64) ----
    samples = LOG_IMM_VALID_SAMPLES[:10] if quick else LOG_IMM_VALID_SAMPLES
    for sf, nbit, immr, imms, lbl in samples:
        for opc, mn in ((0, "AND"), (1, "ORR"), (2, "EOR"), (3, "ANDS")):
            st = det_state(rng)
            if opc == 3:
                st.flags = 0xF  # Verify ANDS clears C and V
            rn = 31 if (opc == 1 and immr == 0) else rng.randrange(31)
            rd = 31 if (lbl in ("e64_sp_align", "w32_e32_0xff")) else rng.randrange(31)
            add(
                "log_imm",
                f"{mn}({'X' if sf else 'W'}) {lbl} rn={rn} rd={rd}",
                enc_log_imm(sf, opc, nbit, immr, imms, rn, rd),
                st,
            )
    if not quick:
        # Sweep every valid `imms` across both N=0 (esize 2..32) and N=1 (esize 64)
        invalid_n0 = {31, 47, 55, 59, 61, 62, 63}
        for imms in range(63):
            if imms not in invalid_n0:
                immr = (imms * 7 + 3) & 63
                add(
                    "log_imm",
                    f"EOR(X) N=0 imms={imms} immr={immr}",
                    enc_log_imm(1, 2, 0, immr, imms, 1, 2),
                )
            immr64 = (imms * 11 + 5) & 63
            add(
                "log_imm",
                f"ORR(X) N=1 imms={imms} immr={immr64}",
                enc_log_imm(1, 1, 1, immr64, imms, 3, 4),
            )

    # ---- 4. movewide (MOVN/MOVZ/MOVK, 32/64, hw=0..3) ----
    for sf in (0, 1):
        for opc, mn in ((0, "MOVN"), (2, "MOVZ"), (3, "MOVK")):
            for hw in range(4 if sf else 2):
                imms = [0, 0xFFFF] if quick else [0, 1, 0x5A5A, 0xFFFF]
                for imm16 in imms:
                    rd = 31 if (opc == 2 and imm16 == 0 and hw == 0) else rng.randrange(31)
                    st = det_state(rng)
                    if rd < 31:
                        st.x[rd] = 0xFEDC_BA98_7654_3210
                    add(
                        "movewide",
                        f"{mn}({'X' if sf else 'W'}) #{imm16:#x} lsl#{hw*16} rd={rd}",
                        enc_move_wide(sf, opc, hw, imm16, rd),
                        st,
                    )

    # ---- 5. bitfield (SBFM/BFM/UBFM, S>=R and S<R, 32/64, sign bit 0 & 1) ----
    bf_pairs_32 = [(0, 0), (0, 7), (4, 15), (16, 31), (28, 7), (1, 0), (31, 0), (31, 31)]
    bf_pairs_64 = [(0, 0), (0, 31), (4, 15), (32, 63), (60, 7), (1, 0), (63, 0), (63, 63), (12, 4)]
    for sf, pairs in ((0, bf_pairs_32), (1, bf_pairs_64)):
        use_pairs = pairs[:4] if quick else pairs
        for opc, mn in ((0, "SBFM"), (1, "BFM"), (2, "UBFM")):
            for immr, imms in use_pairs:
                src_vals = [0x89AB_CDEF_8000_08EF] if quick else [0x89AB_CDEF_8000_08EF, 0x7654_3210_7FFF_F710]
                for sv in src_vals:
                    st = det_state(rng)
                    rn = 31 if (immr == 0 and imms == 0 and sv == src_vals[0]) else 2
                    rd = 31 if (immr == 31 and imms == 31 and sv == src_vals[0]) else 3
                    st.x[2] = sv
                    st.x[3] = 0x1111_2222_3333_4444
                    add(
                        "bitfield",
                        f"{mn}({'X' if sf else 'W'}) r={immr} s={imms} rn={rn} rd={rd}",
                        enc_bitfield(sf, opc, immr, imms, rn, rd),
                        st,
                    )

    # ---- 6. extract (EXTR / ROR imm, 32/64, lsb=0 and lsb>0, Rn==Rm and Rn!=Rm) ----
    for sf, lsbs in ((0, [0, 1, 7, 16, 31]), (1, [0, 1, 12, 32, 48, 63])):
        use_lsbs = lsbs[:3] if quick else lsbs
        for lsb in use_lsbs:
            for same in (False, True):
                rn = 4
                rm = 4 if same else 5
                rd = 6
                add(
                    "extract",
                    f"EXTR({'X' if sf else 'W'}) lsb={lsb} {'Rn==Rm' if same else 'Rn!=Rm'}",
                    enc_extract(sf, rm, lsb, rn, rd),
                )
    add("extract", "EXTR(X) rn=XZR rm=XZR", enc_extract(1, 31, 13, 31, 7))

    # ---- 7. log_shift (AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS, 32/64, LSL/LSR/ASR/ROR) ----
    for sf in (0, 1):
        imms = [0, 17] if quick else ([0, 1, 15, 31] if sf == 0 else [0, 1, 17, 32, 63])
        for opc in range(4):
            for nbit in (0, 1):
                for sh in range(4):
                    imm6 = rng.choice(imms)
                    st = det_state(rng)
                    if opc == 3:
                        st.flags = 0xF
                    rn = 31 if (opc == 1 and nbit == 1 and sh == 0) else rng.randrange(31)
                    rm = rng.randrange(31)
                    rd = 31 if (opc == 3 and sh == 3) else rng.randrange(31)
                    names = ["AND", "ORR", "EOR", "ANDS"] if nbit == 0 else ["BIC", "ORN", "EON", "BICS"]
                    add(
                        "log_shift",
                        f"{names[opc]}({'X' if sf else 'W'}) sh={sh}#{imm6}",
                        enc_log_shift(sf, opc, sh, nbit, imm6, rm, rn, rd),
                        st,
                    )

    # ---- 8. addsub_shift (ADD/ADDS/SUB/SUBS shifted, 32/64, LSL/LSR/ASR) ----
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        smin = (1 << 63) if sf else (1 << 31)
        smax = smin - 1
        for op in (0, 1):
            for s in (0, 1):
                for sh in (0, 1, 2):  # shift=3 reserved
                    imm6 = 0 if sh == 0 else (15 if sf == 0 else 45)
                    add(
                        "addsub_shift",
                        f"{'SUB' if op else 'ADD'}{'S' if s else ''}({'X' if sf else 'W'}) sh={sh}#{imm6}",
                        enc_add_sub_shift(sf, op, s, sh, imm6, 8, 9, 10),
                    )
        # Signed/unsigned overflow edges
        for a, b in [(0, 0), (0, 1), (mx, 1), (mx, mx), (smax, 1), (smin, 1), (smin, smin)]:
            for op in (0, 1):
                st = det_state(rng)
                st.x[1] = a | (0xDEAD_BEEF_0000_0000 if sf == 0 else 0)
                st.x[2] = b | (0xCAFE_BABE_0000_0000 if sf == 0 else 0)
                st.x[0] = MASK64
                add(
                    "addsub_shift",
                    f"{'SUBS' if op else 'ADDS'}({'X' if sf else 'W'}) {a:#x}, {b:#x}",
                    enc_add_sub_shift(sf, op, 1, 0, 0, 2, 1, 0),
                    st,
                )

    # ---- 9. addsub_ext (ADD/ADDS/SUB/SUBS extended, all 8 ExtendTypes, imm3=0..4, SP/XZR) ----
    ext_names = ["UXTB", "UXTH", "UXTW", "UXTX", "SXTB", "SXTH", "SXTW", "SXTX"]
    for sf in (0, 1):
        for option in range(8):
            imm3s = [0, 4] if quick else [0, 1, 2, 3, 4]
            for imm3 in imm3s:
                op = (option + imm3) & 1
                s = (option >> 1) & 1
                rn = 31 if imm3 == 0 else 11
                rd = 31 if (imm3 == 4) else 12
                st = det_state(rng)
                st.x[13] = 0xFEDC_BA98_8000_8080  # sign bit set at 8, 16, 32, 64!
                add(
                    "addsub_ext",
                    f"{'SUB' if op else 'ADD'}{'S' if s else ''}({'X' if sf else 'W'}) {ext_names[option]}#{imm3} rn={rn} rd={rd}",
                    enc_add_sub_ext(sf, op, s, 13, option, imm3, rn, rd),
                    st,
                )

    # ---- 10. addsub_carry (ADC/ADCS/SBC/SBCS, 32/64, C=0/1) ----
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        smin = (1 << 63) if sf else (1 << 31)
        smax = smin - 1
        for op in (0, 1):
            for s in (0, 1):
                for cin in (0, 1):
                    pairs = [(mx, 0), (0, 0), (smax, 0), (smin, 0)] if not quick else [(mx, 0), (0, 0)]
                    for a, b in pairs:
                        st = det_state(rng)
                        st.x[3] = a
                        st.x[4] = b
                        st.flags = (cin << 1) | 0b1101
                        add(
                            "addsub_carry",
                            f"{'SBC' if op else 'ADC'}{'S' if s else ''}({'X' if sf else 'W'}) cin={cin} {a:#x},{b:#x}",
                            enc_add_sub_carry(sf, op, s, 4, 3, 5),
                            st,
                        )

    # ---- 11. condcmp_reg (CCMN/CCMP reg, 32/64, all 16 conds) ----
    for sf in (0, 1):
        for op in (0, 1):
            conds = [0, 1, 10, 14, 15] if quick else range(16)
            for cnd in conds:
                for fl_in in (0x0, 0xF):
                    st = det_state(rng)
                    st.flags = fl_in
                    nzcv_imm = (cnd ^ 0x5) & 0xF
                    add(
                        "condcmp_reg",
                        f"{'CCMP' if op else 'CCMN'}({'X' if sf else 'W'}) cond={cnd} nzcv={nzcv_imm:#x} fl={fl_in:#x}",
                        enc_cond_cmp_reg(sf, op, 14, cnd, 15, nzcv_imm),
                        st,
                    )

    # ---- 12. condcmp_imm (CCMN/CCMP imm, 32/64, all 16 conds) ----
    for sf in (0, 1):
        for op in (0, 1):
            conds = [0, 1, 12, 14, 15] if quick else range(16)
            for cnd in conds:
                for fl_in in (0x4, 0x9):
                    st = det_state(rng)
                    st.flags = fl_in
                    imm5 = (cnd * 2 + 1) & 31
                    nzcv_imm = (cnd ^ 0xA) & 0xF
                    add(
                        "condcmp_imm",
                        f"{'CCMP' if op else 'CCMN'}({'X' if sf else 'W'}) imm={imm5} cond={cnd} nzcv={nzcv_imm:#x}",
                        enc_cond_cmp_imm(sf, op, imm5, cnd, 16, nzcv_imm),
                        st,
                    )

    # ---- 13. condsel (CSEL/CSINC/CSINV/CSNEG, 32/64, all 16 conds) ----
    for sf in (0, 1):
        for op, op2, mn in ((0, 0, "CSEL"), (0, 1, "CSINC"), (1, 0, "CSINV"), (1, 1, "CSNEG")):
            conds = [0, 1, 14, 15] if quick else range(16)
            for cnd in conds:
                st = det_state(rng)
                st.flags = cnd
                st.x[6] = 0x8000_0000_8000_0000
                st.x[7] = MASK64 if (cnd & 1) else (1 << 63)
                add(
                    "condsel",
                    f"{mn}({'X' if sf else 'W'}) cond={cnd} fl={cnd:#x}",
                    enc_cond_select(sf, op, 7, cnd, op2, 6, 8),
                    st,
                )

    # ---- 14. dp_1src (RBIT/REV16/REV32/REV64/CLZ/CLS, 32/64) ----
    dp1_vals = [
        0,
        1,
        MASK64,
        1 << 63,
        (1 << 63) - 1,
        0xC000_0000_C000_0000,
        0x3FFF_FFFF_3FFF_FFFF,
        1 << 31,
        0x0123_4567_89AB_CDEF,
        0xFFFF_FFFF_0000_0000,
        0x0000_0001_0000_0000,
    ]
    if quick:
        dp1_vals = [0, MASK64, 0x0123_4567_89AB_CDEF]
    for sf in (0, 1):
        ops = [(0, "RBIT"), (1, "REV16"), (2, "REV32"), (4, "CLZ"), (5, "CLS")]
        if sf == 1:
            ops.append((3, "REV64"))
        for opcode, mn in ops:
            for val in dp1_vals:
                st = det_state(rng)
                st.x[17] = val
                st.x[18] = MASK64
                add("dp_1src", f"{mn}({'X' if sf else 'W'}) val={val:#x}", enc_dp1src(sf, opcode, 17, 18), st)

    # ---- 15. dp_2src (UDIV/SDIV/LSLV/LSRV/ASRV/RORV, 32/64) ----
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        smin = (1 << 63) if sf else (1 << 31)
        div_pairs = [
            (12345, 0),
            (0, 7),
            (smin, mx),  # INT_MIN / -1
            (mx, 2),
            ((mx - 6) & mx, 3),  # -7 / 3
            (7, (mx - 2) & mx),  # 7 / -3
            ((mx - 6) & mx, (mx - 2) & mx),  # -7 / -3
            (mx, 1),
            (mx, mx),
        ]
        if quick:
            div_pairs = div_pairs[:5]
        for opcode, mn in ((2, "UDIV"), (3, "SDIV")):
            for num, den in div_pairs:
                st = det_state(rng)
                st.x[10] = num | (0xDEAD_BEEF_0000_0000 if sf == 0 else 0)
                st.x[11] = den | (0xCAFE_BABE_0000_0000 if sf == 0 else 0)
                st.x[12] = MASK64
                add("dp_2src", f"{mn}({'X' if sf else 'W'}) {num:#x}/{den:#x}", enc_dp2src(sf, opcode, 11, 10, 12), st)

        sh_amts = [0, 1, 31, 32, 63, 64, MASK64] if not quick else [0, 17, 32, 63]
        for opcode, mn in ((8, "LSLV"), (9, "LSRV"), (10, "ASRV"), (11, "RORV")):
            for amt in sh_amts:
                st = det_state(rng)
                st.x[10] = 0x89AB_CDEF_8123_4567
                st.x[11] = amt
                st.x[12] = MASK64
                add("dp_2src", f"{mn}({'X' if sf else 'W'}) amt={amt:#x}", enc_dp2src(sf, opcode, 11, 10, 12), st)

    # ---- 16. crc32 (FEAT_CRC32: all 8 CRC32{,C}{B,H,W,X}) ----
    crc_specs = [
        (0, 0, 0, "CRC32B"),
        (0, 0, 1, "CRC32H"),
        (0, 0, 2, "CRC32W"),
        (1, 0, 3, "CRC32X"),
        (0, 1, 0, "CRC32CB"),
        (0, 1, 1, "CRC32CH"),
        (0, 1, 2, "CRC32CW"),
        (1, 1, 3, "CRC32CX"),
    ]
    crc_pairs = [
        (0, 0),
        (0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF),
        (0xDEAD_BEEF_1234_5678, 0x0123_4567_89AB_CDEF),
        (0xCAFE_BABE_0000_0001, 0x8000_0000_8000_0080),
    ]
    if quick:
        crc_pairs = crc_pairs[:2]
    for sf, is_c, sz, mn in crc_specs:
        for acc, dat in crc_pairs:
            st = det_state(rng)
            st.x[20] = acc
            st.x[21] = dat
            st.x[22] = MASK64
            add("crc32", f"{mn} acc={acc:#x} dat={dat:#x}", enc_crc32(sf, is_c, sz, 21, 20, 22), st)

    # ---- 17. dp_3src (MADD/MSUB/SMADDL/SMSUBL/SMULH/UMADDL/UMSUBL/UMULH) ----
    dp3_specs = [
        (0, 0, 0, "MADD(W)"),
        (0, 0, 1, "MSUB(W)"),
        (1, 0, 0, "MADD(X)"),
        (1, 0, 1, "MSUB(X)"),
        (1, 1, 0, "SMADDL"),
        (1, 1, 1, "SMSUBL"),
        (1, 2, 0, "SMULH"),
        (1, 5, 0, "UMADDL"),
        (1, 5, 1, "UMSUBL"),
        (1, 6, 0, "UMULH"),
    ]
    mul_pairs = [
        (0, 0),
        (0, MASK64),
        (MASK64, 0),
        (MASK64, MASK64),
        (MASK64, 1),
        (1, MASK64),
        (1 << 63, 1 << 63),
        (1 << 63, (1 << 63) - 1),
        (1 << 63, MASK64),
        ((1 << 63) - 1, (1 << 63) - 1),
        (0xFFFF_FFFF_8000_0000, 0x1234_5678_FFFF_FFFF),
        (0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210),
    ]
    if quick:
        mul_pairs = mul_pairs[:4]
    for sf, op31, o0, mn in dp3_specs:
        for a, b in mul_pairs:
            st = det_state(rng)
            st.x[23] = a
            st.x[24] = b
            st.x[25] = 0x1122_3344_5566_7788
            st.x[26] = MASK64
            ra = 31 if (mn in ("SMULH", "UMULH") and a == 0) else 25
            add("dp_3src", f"{mn} {a:#x}*{b:#x} ra={ra}", enc_dp3src(sf, op31, 24, o0, ra, 23, 26), st)

    # ---- 18. branch_imm (B, BL forward & backward) ----
    b_deltas = [4, 8, -4, 64, -64] if quick else [4, 8, -4, 64, -64, 4096, -4096, 65536, -65536]
    for link, mn in ((0, "B"), (1, "BL")):
        for delta in b_deltas:
            add("branch_imm", f"{mn} #{delta:+d}", enc_branch_imm(link, delta), branch_delta=delta)

    # ---- 19. branch_reg (BR, BLR, RET including BLR X30 & BR X0) ----
    br_specs = [
        (0, "BR", 0, 128),
        (0, "BR", 15, -64),
        (0, "BR", 30, 512),
        (1, "BLR", 0, 256),
        (1, "BLR", 17, -128),
        (1, "BLR", 30, -64),  # BLR X30: reads old X30 BEFORE writing link X30 = pc + 4!
        (2, "RET", 30, 1024),
        (2, "RET", 1, -256),
        (2, "RET", 0, 64),
    ]
    for opc, mn, rn, delta in br_specs:
        add(
            "branch_reg",
            f"{mn} x{rn} (target {delta:+d})",
            enc_branch_reg(opc, rn),
            branch_delta=delta,
            patch_reg=rn,
        )

    # ---- 20. condbranch (B.cond: exhaustive 16x16 cond x NZCV truth table in full mode!) ----
    if quick:
        for cnd in (0, 1, 10, 12, 14, 15):
            for fl_in, delta in ((cnd, 64), (cnd ^ 0xF, -64)):
                st = det_state(rng)
                st.flags = fl_in
                add(
                    "condbranch",
                    f"B.cond({cnd}) fl={fl_in:#x} delta={delta:+d}",
                    enc_branch_cond(delta, cnd),
                    st,
                    branch_delta=delta,
                )
    else:
        for cnd in range(16):
            for fl_in in range(16):
                delta = 64 if ((cnd + fl_in) & 1) == 0 else -64
                st = det_state(rng)
                st.flags = fl_in
                add(
                    "condbranch",
                    f"B.cond({cnd}) fl={fl_in:#x} delta={delta:+d}",
                    enc_branch_cond(delta, cnd),
                    st,
                    branch_delta=delta,
                )

    # ---- 21. compbranch (CBZ, CBNZ, 32/64, dirty upper 32, XZR, fwd/bwd) ----
    for sf in (0, 1):
        for is_nz, mn in ((0, "CBZ"), (1, "CBNZ")):
            vals = [0, 1, 0xDEAD_BEEF_0000_0000]
            for val in vals:
                delta = 128 if (val == 0) else -64
                st = det_state(rng)
                st.x[27] = val
                add(
                    "compbranch",
                    f"{mn}({'X' if sf else 'W'}) val={val:#x} delta={delta:+d}",
                    enc_comp_branch(sf, is_nz, delta, 27),
                    st,
                    branch_delta=delta,
                )
            # Also Rt = XZR/WZR
            add("compbranch", f"{mn}({'X' if sf else 'W'}) XZR", enc_comp_branch(sf, is_nz, 32, 31), branch_delta=32)

    # ---- 22. testbranch (TBZ, TBNZ, b5=0/1, extreme imm14 offsets) ----
    tb_bits = [0, 31, 32, 63] if quick else [0, 1, 15, 31, 32, 47, 63]
    for is_nz, mn in ((0, "TBZ"), (1, "TBNZ")):
        for bnum in tb_bits:
            for bit_set in (False, True):
                delta = 32764 if (bnum == 63 and bit_set) else (-32768 if (bnum == 0 and not bit_set) else (64 if bit_set else -64))
                st = det_state(rng)
                st.x[28] = (1 << bnum) if bit_set else (~(1 << bnum) & MASK64)
                add(
                    "testbranch",
                    f"{mn} x28, #{bnum} (bit={int(bit_set)}) delta={delta:+d}",
                    enc_test_branch(is_nz, bnum, delta, 28),
                    st,
                    branch_delta=delta,
                )
        add("testbranch", f"{mn} XZR, #5", enc_test_branch(is_nz, 5, 16, 31), branch_delta=16)

    # ---- 23. hints (NOP, YIELD, SEV, SEVL, unallocated NOP-compatible hints) ----
    for imm7, mn in ((0, "NOP"), (1, "YIELD"), (4, "SEV"), (5, "SEVL"), (6, "HINT#6"), (127, "HINT#127")):
        add("hints", f"{mn} (imm7={imm7})", enc_hint(imm7))

    # ---- 24. barriers (DMB, DSB, ISB, CLREX, incl. reserved CRm=0) ----
    for op2, crm, mn in (
        (5, 15, "DMB SY"),
        (5, 11, "DMB ISH"),
        (5, 9, "DMB ISHLD"),
        (5, 10, "DMB ISHST"),
        (5, 0, "DMB #0"),
        (4, 15, "DSB SY"),
        (4, 1, "DSB OSHLD"),
        (6, 15, "ISB"),
        (2, 15, "CLREX"),
    ):
        add("barriers", mn, enc_barrier(op2, crm))

    # ---- 25. systemmove (MRS/MSR NZCV, FPCR, FPSR, TPIDR_EL0) ----
    for fl in ([0x0, 0x5, 0xA, 0xF] if quick else range(16)):
        st = det_state(rng)
        st.flags = fl
        rt = 31 if fl == 0xF else (fl % 31)
        add("systemmove", f"MRS x{rt}, NZCV (fl={fl:#x})", enc_mrs(SYSREG_NZCV, rt), st)
    for fl in (0x0, 0x5, 0xA, 0xF):
        st = det_state(rng)
        st.flags = fl ^ 0xF
        st.x[29] = (fl << 28) | 0xF000_0000_0FFF_FFFF  # noise outside [31:28] must be ignored!
        add("systemmove", f"MSR NZCV, x29 (fl={fl:#x})", enc_msr_reg(SYSREG_NZCV, 29), st)
    add("systemmove", "MSR NZCV, XZR", enc_msr_reg(SYSREG_NZCV, 31), RegState(0xF, 0, 0, 0, [0] * 31))

    # FPCR: ARMv8.2-A baseline writable bits [26:22] (AHP/DN/FZ/RMode = 0x07C0_0000) + RES0 noise
    # in [63:32], [31:27], [15:14], [12:3] (0xDEAD_BEEF_F800_DFF8), identically RAZ/WI on baseline &
    # modern ARMv8/v9 silicon. The noise omits the bits that some CPUs keep and `MSR FPCR` stops on
    # as unmodelled: [2:0] AH/FIZ/NEP, [13] EBF, [18:16] Len and [21:20] Stride.
    fpcr_vals = [0x0, 0x0040_0000, 0x07C0_0000] if quick else [
        0x0,
        0x0040_0000,  # RMode = RP (01)
        0x0080_0000,  # RMode = RM (10)
        0x00C0_0000,  # RMode = RZ (11)
        0x0100_0000,  # FZ
        0x0200_0000,  # DN
        0x0400_0000,  # AHP
        0x07C0_0000,  # AHP | DN | FZ | RMode=11
    ]
    fpcr_res0_noise = 0xDEAD_BEEF_F800_DFF8
    for fv in fpcr_vals:
        st = det_state(rng)
        st.fpcr = fv
        add("systemmove", f"MRS x21, FPCR ({fv:#x})", enc_mrs(SYSREG_FPCR, 21), st)
        st2 = det_state(rng)
        st2.fpcr = 0x07C0_0000 ^ fv
        st2.x[22] = fv | fpcr_res0_noise
        add("systemmove", f"MSR FPCR, x22 ({fv:#x} | RES0)", enc_msr_reg(SYSREG_FPCR, 22), st2)
    st_fpcr_zr = det_state(rng)
    st_fpcr_zr.fpcr = 0x07C0_0000
    add("systemmove", "MSR FPCR, XZR", enc_msr_reg(SYSREG_FPCR, 31), st_fpcr_zr)
    st_fpcr_rt = det_state(rng)
    st_fpcr_rt.x[22] = 0x0580_0000 | fpcr_res0_noise
    cases.append(
        TestCase(
            name=f"systemmove_{len(cases)}",
            enc_class="systemmove",
            desc="MSR FPCR, x22; MRS x23, FPCR (RES0 masking round-trip)",
            words=[enc_msr_reg(SYSREG_FPCR, 22), enc_mrs(SYSREG_FPCR, 23)],
            pre=st_fpcr_rt,
        )
    )

    # FPSR: writable bits 0x0800_009F (QC, IDC, IXC/UFC/OFC/DZC/IOC) + RES0 noise in
    # [63:32], [26:8], [6:5] (0xFFFF_FFFF_07FF_FF60), omitting [31:28] which some CPUs keep
    # (Cortex-X925) and others drop (Cortex-A725), so `MSR FPSR` stops on them as unmodelled.
    fpsr_vals = [0x0, 0x0000_009F, 0x0800_009F] if quick else [
        0x0,
        0x0000_0001,  # IOC
        0x0000_001F,  # IXC..IOC
        0x0000_0080,  # IDC
        0x0800_0000,  # QC
        0x0800_009F,  # all writable FPSR bits
    ]
    fpsr_res0_noise = 0xFFFF_FFFF_07FF_FF60
    for sv in fpsr_vals:
        st = det_state(rng)
        st.fpsr = sv
        add("systemmove", f"MRS x24, FPSR ({sv:#x})", enc_mrs(SYSREG_FPSR, 24), st)
        st2 = det_state(rng)
        st2.fpsr = 0x0800_009F ^ sv
        st2.x[25] = sv | fpsr_res0_noise
        add("systemmove", f"MSR FPSR, x25 ({sv:#x} | RES0)", enc_msr_reg(SYSREG_FPSR, 25), st2)
    st_fpsr_zr = det_state(rng)
    st_fpsr_zr.fpsr = 0x0800_009F
    add("systemmove", "MSR FPSR, XZR", enc_msr_reg(SYSREG_FPSR, 31), st_fpsr_zr)
    st_fpsr_rt = det_state(rng)
    st_fpsr_rt.x[25] = 0x0800_009F | fpsr_res0_noise
    cases.append(
        TestCase(
            name=f"systemmove_{len(cases)}",
            enc_class="systemmove",
            desc="MSR FPSR, x25 (all writable | RES0); MRS x26, FPSR (RES0 masking round-trip)",
            words=[enc_msr_reg(SYSREG_FPSR, 25), enc_mrs(SYSREG_FPSR, 26)],
            pre=st_fpsr_rt,
        )
    )

    for tp in (0, 0x1122_3344_5566_7788, MASK64):
        st = det_state(rng)
        st.tpidr_el0 = tp
        add("systemmove", f"MRS x19, TPIDR_EL0 ({tp:#x})", enc_mrs(SYSREG_TPIDR_EL0, 19), st)
        st2 = det_state(rng)
        st2.x[20] = tp
        add("systemmove", f"MSR TPIDR_EL0, x20 ({tp:#x})", enc_msr_reg(SYSREG_TPIDR_EL0, 20), st2)
    add("systemmove", "MRS XZR, TPIDR_EL0", enc_mrs(SYSREG_TPIDR_EL0, 31))
    add("systemmove", "MSR TPIDR_EL0, XZR", enc_msr_reg(SYSREG_TPIDR_EL0, 31))

    # Sanity check: verify all 25 classes are present!
    present = {c.enc_class for c in cases}
    missing = set(ALL_EL0_CLASSES) - present
    assert not missing, f"Missing Encoding Classes in corpus: {sorted(missing)}"

    return cases


def _random_straight_line_word(rng: random.Random) -> int:
    """Emit a deterministic straight-line EL0 instruction across DataProcImm/Reg/CRC32/System."""
    kind = rng.randrange(14)
    sf = rng.randrange(2)
    rd = rng.randrange(31)
    rn = rng.randrange(31)
    rm = rng.randrange(31)
    ra = rng.randrange(31)

    if kind == 0:
        return enc_add_sub_imm(sf, rng.randrange(2), rng.randrange(2), rng.randrange(2), rng.randrange(4096), rn, rd)
    if kind == 1:
        sf_i, nbit, immr, imms, _ = rng.choice(LOG_IMM_VALID_SAMPLES)
        return enc_log_imm(sf_i, rng.randrange(4), nbit, immr, imms, rn, rd)
    if kind == 2:
        opc = rng.choice([0, 2, 3])
        hw = rng.randrange(4 if sf else 2)
        return enc_move_wide(sf, opc, hw, rng.randrange(65536), rd)
    if kind == 3:
        lim = 64 if sf else 32
        return enc_bitfield(sf, rng.randrange(3), rng.randrange(lim), rng.randrange(lim), rn, rd)
    if kind == 4:
        return enc_extract(sf, rm, rng.randrange(64 if sf else 32), rn, rd)
    if kind == 5:
        return enc_pcreladdr(rng.randrange(2), rng.randrange(-1024, 1024), rd)
    if kind == 6:
        return enc_log_shift(sf, rng.randrange(4), rng.randrange(4), rng.randrange(2), rng.randrange(64 if sf else 32), rm, rn, rd)
    if kind == 7:
        return enc_add_sub_shift(sf, rng.randrange(2), rng.randrange(2), rng.randrange(3), rng.randrange(64 if sf else 32), rm, rn, rd)
    if kind == 8:
        return enc_add_sub_ext(sf, rng.randrange(2), rng.randrange(2), rm, rng.randrange(8), rng.randrange(5), rn, rd)
    if kind == 9:
        return enc_add_sub_carry(sf, rng.randrange(2), rng.randrange(2), rm, rn, rd)
    if kind == 10:
        if rng.randrange(2) == 0:
            return enc_cond_select(sf, rng.randrange(2), rm, rng.randrange(16), rng.randrange(2), rn, rd)
        return enc_cond_cmp_reg(sf, rng.randrange(2), rm, rng.randrange(16), rn, rng.randrange(16))
    if kind == 11:
        if rng.randrange(2) == 0:
            ops = [0, 1, 2, 3, 4, 5] if sf else [0, 1, 2, 4, 5]
            return enc_dp1src(sf, rng.choice(ops), rn, rd)
        return enc_dp2src(sf, rng.choice([2, 3, 8, 9, 10, 11]), rm, rn, rd)
    if kind == 12:
        if rng.randrange(2) == 0:
            sz = rng.randrange(4)
            return enc_crc32(1 if sz == 3 else 0, rng.randrange(2), sz, rm, rn, rd)
        op31, o0 = rng.choice([(0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (5, 0), (5, 1), (6, 0)])
        sf3 = 1 if op31 != 0 else sf
        return enc_dp3src(sf3, op31, rm, o0, ra, rn, rd)
    # kind == 13: hints / barriers / MRS/MSR NZCV / TPIDR_EL0
    sub = rng.randrange(5)
    if sub == 0:
        return enc_hint(rng.choice([0, 1, 4, 5]))
    if sub == 1:
        return enc_barrier(rng.choice([5, 6]), 15)
    if sub == 2:
        return enc_mrs(SYSREG_NZCV, rd)
    if sub == 3:
        return enc_msr_reg(SYSREG_NZCV, rn)
    return enc_mrs(SYSREG_TPIDR_EL0, rd)


def build_snippet_case(length: int, seed: int = 0xA64_2026) -> TestCase:
    """Build a deterministic straight-line snippet of `length` EL0 instructions."""
    rng = random.Random(seed + length * 997)
    words = [_random_straight_line_word(rng) for _ in range(length)]
    return TestCase(
        name=f"snip_{length}",
        enc_class="snippet",
        desc=f"{length}-instruction straight-line multi-class snippet",
        words=words,
        pre=det_state(rng),
    )


# ---------------------------------------------------------------------------
# Spec #18 Load/Store, Pair, Exclusive, Ordered, FEAT_LSE & Cache encoders
# ---------------------------------------------------------------------------

def enc_ldst_pos(sz: int, opc: int, imm12: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (0b111001 << 24)
        | ((opc & 3) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_ldst_imm(sz: int, opc: int, imm9: int, mode: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (0b111000 << 24)
        | ((opc & 3) << 22)
        | ((imm9 & 0x1FF) << 12)
        | ((mode & 3) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_ldst_reg(sz: int, opc: int, rm: int, opt: int, scale: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (0b111000 << 24)
        | ((opc & 3) << 22)
        | (1 << 21)
        | ((rm & 31) << 16)
        | ((opt & 7) << 13)
        | ((scale & 1) << 12)
        | (0b10 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_load_lit(opc: int, byte_delta: int, rt: int) -> int:
    imm19 = (byte_delta // 4) & 0x7FFFF
    return ((opc & 3) << 30) | (0b011000 << 24) | (imm19 << 5) | (rt & 31)


def enc_ldst_pair(opc: int, mode: int, lbit: int, imm7: int, rt2: int, rn: int, rt: int) -> int:
    return (
        ((opc & 3) << 30)
        | (0b10100 << 25)
        | ((mode & 3) << 23)
        | ((lbit & 1) << 22)
        | ((imm7 & 0x7F) << 15)
        | ((rt2 & 31) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_ldxr(sz: int, acq: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (0x085F << 16)
        | ((acq & 1) << 15)
        | (31 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_stxr(sz: int, rel: int, rs: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (64 << 21)
        | ((rs & 31) << 16)
        | ((rel & 1) << 15)
        | (31 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_ldxp(sf: int, acq: int, rt2: int, rn: int, rt: int) -> int:
    return (
        (1 << 31)
        | ((sf & 1) << 30)
        | (0x087F << 16)
        | ((acq & 1) << 15)
        | ((rt2 & 31) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_stxp(sf: int, rel: int, rs: int, rt2: int, rn: int, rt: int) -> int:
    return (
        (1 << 31)
        | ((sf & 1) << 30)
        | (65 << 21)
        | ((rs & 31) << 16)
        | ((rel & 1) << 15)
        | ((rt2 & 31) << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_ldar(sz: int, rn: int, rt: int) -> int:
    return ((sz & 3) << 30) | (145407 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_stlr(sz: int, rn: int, rt: int) -> int:
    return ((sz & 3) << 30) | (141311 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_cas(sz: int, acq: int, rel: int, rs: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (17 << 23)
        | ((acq & 1) << 22)
        | (1 << 21)
        | ((rs & 31) << 16)
        | ((rel & 1) << 15)
        | (31 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_casp(sf: int, acq: int, rel: int, rs: int, rn: int, rt: int) -> int:
    return (
        ((sf & 1) << 30)
        | (16 << 23)
        | ((acq & 1) << 22)
        | (1 << 21)
        | ((rs & 31) << 16)
        | ((rel & 1) << 15)
        | (31 << 10)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_atomic_mem(sz: int, op: int, acq: int, rel: int, rs: int, rn: int, rt: int) -> int:
    return (
        ((sz & 3) << 30)
        | (0b111000 << 24)
        | ((acq & 1) << 23)
        | ((rel & 1) << 22)
        | (1 << 21)
        | ((rs & 31) << 16)
        | ((op & 15) << 12)
        | ((rn & 31) << 5)
        | (rt & 31)
    )


def enc_sys(op1: int, crn: int, crm: int, op2: int, rt: int) -> int:
    return (
        0xD5080000
        | ((op1 & 7) << 16)
        | ((crn & 15) << 12)
        | ((crm & 15) << 8)
        | ((op2 & 7) << 5)
        | (rt & 31)
    )


def le_bytes_init(off: int, val: int, nbytes: int) -> List[Tuple[int, int]]:
    return [(off + i, (val >> (8 * i)) & 0xFF) for i in range(nbytes)]


ALL_MEM_CLASSES = [
    # Scalar Load/Store (7)
    "ldst_pos",
    "ldst_unscaled",
    "ldst_immpost",
    "ldst_unpriv",
    "ldst_immpre",
    "ldst_regoff",
    "loadlit",
    # Register Pairs (4)
    "ldstnapair_offs",
    "ldstpair_post",
    "ldstpair_off",
    "ldstpair_pre",
    # Exclusives & Ordered (3)
    "ldxr_stxr",
    "ldxp_stxp",
    "ldar_stlr",
    # FEAT_LSE Atomics (3)
    "cas",
    "casp",
    "ldst_memop",
    # EL0 Cache Maintenance & Memory Barriers (1)
    "cache_maint",
]

# All 14 single-register scalar (sz, opc, name, nbytes, is_store, is_prfm) specs
LDST_SINGLE_OPS = [
    (0, 0, "STRB", 1, True, False),
    (0, 1, "LDRB", 1, False, False),
    (0, 2, "LDRSB64", 1, False, False),
    (0, 3, "LDRSB32", 1, False, False),
    (1, 0, "STRH", 2, True, False),
    (1, 1, "LDRH", 2, False, False),
    (1, 2, "LDRSH64", 2, False, False),
    (1, 3, "LDRSH32", 2, False, False),
    (2, 0, "STRW", 4, True, False),
    (2, 1, "LDRW", 4, False, False),
    (2, 2, "LDRSW", 4, False, False),
    (3, 0, "STRX", 8, True, False),
    (3, 1, "LDRX", 8, False, False),
    (3, 2, "PRFM", 8, False, True),
]

PAIR_OPS = [
    (0, 0, "STPW", 4, True),
    (0, 1, "LDPW", 4, False),
    (1, 1, "LDPSW", 4, False),
    (2, 0, "STPX", 8, True),
    (2, 1, "LDPX", 8, False),
]

ATOMIC_MEM_OPS = [
    (0, "ADD"),
    (1, "CLR"),
    (2, "EOR"),
    (3, "SET"),
    (4, "SMAX"),
    (5, "SMIN"),
    (6, "UMAX"),
    (7, "UMIN"),
    (8, "SWP"),
]


def build_mem_corpus(seed: int = 0xA64_5E18, quick: bool = False) -> List[TestCase]:
    """Build deterministic vectors covering every Spec #18 Memory, Pair, Exclusive,
    Ordered, FEAT_LSE Atomic, Barrier, and EL0 Cache-Maintenance Encoding Class."""
    rng = random.Random(seed)
    cases: List[TestCase] = []

    def add_mem(
        enc_class: str,
        desc: str,
        words: List[int],
        pre: RegState | None = None,
        arena_regs: List[Tuple[int, int]] | None = None,
        mem_init: List[Tuple[int, int]] | None = None,
        lit_delta: int = 0,
        lit_val: int = 0,
        pc_align: int = 0,
    ) -> None:
        cases.append(
            TestCase(
                name=f"mem_{enc_class}_{len(cases)}",
                enc_class=enc_class,
                desc=desc,
                words=words,
                pre=pre.copy() if pre is not None else det_state(rng),
                pc_align=pc_align,
                uses_mem=True,
                lit_delta=lit_delta,
                lit_val=lit_val,
                arena_regs=list(arena_regs) if arena_regs else [],
                mem_init=list(mem_init) if mem_init else [],
            )
        )

    # ---- 1. ldst_pos (unsigned offset imm12: aligned, unaligned, SP, XZR, sign boundaries) ----
    for sz, opc, mn, nbytes, is_store, is_prfm in LDST_SINGLE_OPS:
        base_offs = [256] if quick else [256, 259]  # aligned & unaligned!
        for base_off in base_offs:
            imm12s = [0, 3] if quick else [0, 1, 7, 128]
            for imm12 in imm12s:
                if is_prfm and base_off != 256:
                    continue
                rn = 31 if (imm12 == 0 and base_off == 256) else 2
                rt = 31 if (imm12 == 7) else 3
                st = det_state(rng)
                st.x[3] = 0xDEAD_BEEF_89AB_CDEF
                eff_off = base_off + (imm12 << sz)
                # Put sign-bit-set value on odd imm12 and sign-bit-clear on even
                minit = []
                if not is_store and not is_prfm:
                    sign_val = (1 << (8 * nbytes - 1)) | 0x25 if (imm12 & 1) else ((1 << (8 * nbytes - 1)) - 1)
                    minit = le_bytes_init(eff_off, sign_val, nbytes)
                add_mem(
                    "ldst_pos",
                    f"{mn} x{rt}, [r{rn}, #{imm12 << sz}] (off={eff_off})",
                    [enc_ldst_pos(sz, opc, imm12, rn, rt)],
                    st,
                    arena_regs=[(rn, base_off)],
                    mem_init=minit,
                )

    # ---- 2-5. ldst_unscaled, ldst_immpost, ldst_unpriv, ldst_immpre ----
    imm_modes = [
        (0, "ldst_unscaled", "U"),
        (1, "ldst_immpost", "POST"),
        (2, "ldst_unpriv", "TR"),
        (3, "ldst_immpre", "PRE"),
    ]
    for mode, cls_name, tag in imm_modes:
        imm9_vals = [0, -13] if quick else [0, 1, 16, -1, -16, -256, 255]
        for sz, opc, mn, nbytes, is_store, is_prfm in LDST_SINGLE_OPS:
            if is_prfm and mode != 0:
                continue
            for idx_i, imm9 in enumerate(imm9_vals):
                if quick and idx_i >= 2:
                    break
                # Keep Rn = SP only on 16-byte aligned base_off = 1024
                use_sp = (idx_i == 0 and not is_prfm)
                rn = 31 if use_sp else 4
                # Avoid CONSTRAINED UNPREDICTABLE Rn==Rt on writeback
                rt = 31 if (idx_i == 3 and not is_prfm) else 5
                # Vary alignment on non-SP bases
                base_off = 1024 if use_sp else (1024 + (idx_i % 3))
                eff_off = base_off if mode == 1 else (base_off + imm9)
                st = det_state(rng)
                st.x[5] = 0xCAFE_BABE_8000_8080
                minit = []
                if not is_store and not is_prfm:
                    val = (1 << (8 * nbytes - 1)) | 0x3A if (imm9 < 0) else 0x1234_5678_7F5A_3C1E
                    minit = le_bytes_init(eff_off, val, nbytes)
                add_mem(
                    cls_name,
                    f"{mn}({tag}) r{rt}, [r{rn}, #{imm9}] (ea={eff_off})",
                    [enc_ldst_imm(sz, opc, imm9, mode, rn, rt)],
                    st,
                    arena_regs=[(rn, base_off)],
                    mem_init=minit,
                )

    # ---- 6. ldst_regoff (all 14 ops x all 4 RegOffExtend modes x S=0/1, pos & neg indices) ----
    regoff_exts = [(2, "UXTW"), (3, "LSL"), (6, "SXTW"), (7, "SXTX")]
    for sz, opc, mn, nbytes, is_store, is_prfm in LDST_SINGLE_OPS:
        for opt, ename in regoff_exts:
            scales = [0, 1] if not quick else [1 if (opt in (2, 7)) else 0]
            for sc in scales:
                # Choose positive and negative indices for signed extends, plus unaligned
                idx_samples = [3] if quick else ([5, -7] if opt in (6, 7) else [0, 5])
                for iv in idx_samples:
                    st = det_state(rng)
                    base_off = 1024 if (iv == 0) else 1027
                    rn = 31 if (iv == 0) else 6
                    rm = 31 if (opt == 3 and sc == 0 and iv == 0) else 7
                    rt = 31 if (opt == 6 and sc == 1 and iv == 5) else 8
                    if rm < 31:
                        if opt == 2:  # UXTW: dirty upper 32 bits must be ignored!
                            st.x[rm] = (iv & MASK32) | 0xDEAD_BEEF_0000_0000
                        elif opt == 6:  # SXTW: dirty upper 32 bits ignored, 32-bit sign extended!
                            st.x[rm] = (iv & MASK32) | 0x1234_5678_0000_0000
                        else:  # LSL / SXTX: full 64-bit
                            st.x[rm] = iv & MASK64
                    st.x[8] = 0x0123_4567_89AB_CDEF
                    add_mem(
                        "ldst_regoff",
                        f"{mn} r{rt}, [r{rn}, r{rm}, {ename} #{sz if sc else 0}] (idx={iv})",
                        [enc_ldst_reg(sz, opc, rm, opt, sc, rn, rt)],
                        st,
                        arena_regs=[(rn, base_off)],
                    )

    # Explicit silicon check: PRFM with misaligned SP must NOT raise SP alignment fault
    for desc_p, w_p in (
        ("PRFM(POS) misaligned SP", enc_ldst_pos(3, 2, 1, 31, 0)),
        ("PRFM(U) misaligned SP", enc_ldst_imm(3, 2, 8, 0, 31, 0)),
        ("PRFM(REG) misaligned SP", enc_ldst_reg(3, 2, 7, 3, 1, 31, 0)),
    ):
        st_p = det_state(rng)
        st_p.x[7] = 2
        add_mem(
            "ldst_pos" if "POS" in desc_p else ("ldst_unscaled" if "(U)" in desc_p else "ldst_regoff"),
            desc_p,
            [w_p],
            st_p,
            arena_regs=[(31, 259)],  # 259 is NOT 16-byte aligned!
        )

    # ---- 7. loadlit (LDR W, LDR X, LDRSW, PRFM literal: fwd/bwd, aligned/4B-aligned PC, XZR) ----
    lit_specs = [(0, "LDR(W) lit"), (1, "LDR(X) lit"), (2, "LDRSW lit"), (3, "PRFM lit")]
    lit_deltas = [16, -8] if quick else [16, -8, 256, -256, 4096, -4096]
    lit_vals = [0x89AB_CDEF_8000_0001, 0x0123_4567_7FFF_FFFE]
    for opc, mn in lit_specs:
        for i_d, delta in enumerate(lit_deltas):
            lv = lit_vals[i_d % len(lit_vals)]
            rt = 31 if (i_d == len(lit_deltas) - 1 and opc != 3) else 9
            pc_al = 4 if (i_d & 1) else 0  # Test 4B-aligned (non-8B-aligned) PC for LDR X too!
            add_mem(
                "loadlit",
                f"{mn} r{rt}, .{delta:+d} (pc_align={pc_al})",
                [enc_load_lit(opc, delta, rt)],
                lit_delta=delta,
                lit_val=lv,
                pc_align=pc_al,
            )

    # ---- 8-11. Pairs: ldstnapair_offs, ldstpair_post, ldstpair_off, ldstpair_pre ----
    pair_modes = [
        (0, "ldstnapair_offs", "NP"),
        (1, "ldstpair_post", "POST"),
        (2, "ldstpair_off", "OFF"),
        (3, "ldstpair_pre", "PRE"),
    ]
    for mode, cls_name, tag in pair_modes:
        imm7s = [0, -2] if quick else [0, 1, 7, -1, -8, -64, 63]
        for opc, lbit, mn, ebytes, is_store in PAIR_OPS:
            if mode == 0 and opc == 1:
                continue  # LDPSW not valid in ldstnapair_offs
            scale = 3 if ebytes == 8 else 2
            for idx_i, imm7 in enumerate(imm7s):
                use_sp = (idx_i == 0)
                rn = 31 if use_sp else 10
                # Distinct Rt != Rt2 != Rn (avoid CONSTRAINED UNPREDICTABLE)
                rt = 31 if (idx_i == 2) else 11
                rt2 = 31 if (idx_i == 3) else 12
                base_off = 1024 if use_sp else (1024 + (idx_i % 3))  # test unaligned pairs too!
                eff_off = base_off if mode == 1 else (base_off + (imm7 << scale))
                st = det_state(rng)
                st.x[11] = 0x1122_3344_8000_0001
                st.x[12] = 0x5566_7788_7FFF_FFFF
                minit = []
                if not is_store:
                    v1 = 0x8000_0001_8000_0002 if (imm7 < 0) else 0x7FFF_FFFF_0123_4567
                    v2 = 0xFFFF_FFFF_89AB_CDEF if (imm7 & 1) else 0x0000_0000_7654_3210
                    minit = le_bytes_init(eff_off, v1, ebytes) + le_bytes_init(eff_off + ebytes, v2, ebytes)
                add_mem(
                    cls_name,
                    f"{mn}({tag}) r{rt}, r{rt2}, [r{rn}, #{imm7 << scale}] (ea={eff_off})",
                    [enc_ldst_pair(opc, mode, lbit, imm7, rt2, rn, rt)],
                    st,
                    arena_regs=[(rn, base_off)],
                    mem_init=minit,
                )

    # ---- 12. ldxr_stxr (LDXR/LDAXR/STXR/STLXR across 8/16/32/64-bit, pass/fail/CLREX/SP/WZR) ----
    sz_names = [(0, "B", 1), (1, "H", 2), (2, "W", 4), (3, "X", 8)]
    for sz, sfx, nbytes in sz_names:
        for ord_bit in (0, 1):
            a_tag = "A" if ord_bit else ""
            l_tag = "L" if ord_bit else ""
            base_off = 512  # 16-byte aligned (naturally aligned for all sizes)
            # a) Standalone LDXR / LDAXR
            add_mem(
                "ldxr_stxr",
                f"LD{a_tag}XR{sfx} r14, [x13]",
                [enc_ldxr(sz, ord_bit, 13, 14)],
                arena_regs=[(13, base_off)],
            )
            # b) Standalone STXR / STLXR (must FAIL with status=1, no memory write!)
            st_fail = det_state(rng)
            st_fail.x[14] = 0xDEAD_BEEF_CAFE_BABE
            st_fail.x[15] = 0xFFFF_FFFF_FFFF_FFFF  # verify Ws=1 zero-extends upper 32 bits
            add_mem(
                "ldxr_stxr",
                f"ST{l_tag}XR{sfx} w15, r14, [x13] (no-prior-LDXR fail)",
                [enc_stxr(sz, ord_bit, 15, 13, 14)],
                st_fail,
                arena_regs=[(13, base_off)],
            )
            # c) Paired [LDXR, STXR, CBNZ retry] / [LDAXR, STLXR, CBNZ retry] (must SUCCEED with status=0,
            #    memory written! The CBNZ retry handles rare OS-preemption spurious LL/SC fails on silicon.)
            st_ok = det_state(rng)
            st_ok.x[14] = 0x55AA_33CC_9911_77EE
            st_ok.x[15] = 0xFFFF_FFFF_FFFF_FFFF  # verify Ws=0 clears upper 32 bits!
            add_mem(
                "ldxr_stxr",
                f"LD{a_tag}XR{sfx} + ST{l_tag}XR{sfx} (pass)",
                [
                    enc_ldxr(sz, ord_bit, 13, 16),
                    enc_stxr(sz, ord_bit, 15, 13, 14),
                    enc_comp_branch(0, 1, -8, 15),  # CBNZ W15, .-8 (retry on spurious fail)
                ],
                st_ok,
                arena_regs=[(13, base_off)],
            )
            # d) [LDXR, CLREX, STXR] (CLREX clears monitor -> must FAIL with status=1!)
            add_mem(
                "ldxr_stxr",
                f"LD{a_tag}XR{sfx} + CLREX + ST{l_tag}XR{sfx} (CLREX fail)",
                [enc_ldxr(sz, ord_bit, 13, 16), enc_barrier(2, 15), enc_stxr(sz, ord_bit, 15, 13, 14)],
                st_ok,
                arena_regs=[(13, base_off)],
            )
    # Also test SP base and WZR status on LDXR/STXR, plus mismatched-granule (>2048B ERG) failure
    st_sp_x = det_state(rng)
    st_sp_x.x[14] = 0x1122_3344_5566_7788
    add_mem(
        "ldxr_stxr",
        "LDAXR X16, [SP]; STLXR WZR, X14, [SP] (pass w/ WZR status)",
        [
            enc_ldxr(3, 1, 31, 16),
            enc_stxr(3, 1, 31, 31, 14),
            enc_ldst_pos(3, 1, 0, 31, 17),          # LDR X17, [SP]
            enc_add_sub_shift(1, 1, 1, 0, 0, 14, 17, 31),  # SUBS XZR, X17, X14
            enc_branch_cond(-16, 1),                # B.NE .-16 (retry if preempted)
        ],
        st_sp_x,
        arena_regs=[(31, 512)],
    )
    add_mem(
        "ldxr_stxr",
        "LDXR X16, [X13]; STXR W15, X14, [X12] (different ERG fail)",
        [enc_ldxr(3, 0, 13, 16), enc_stxr(3, 0, 15, 12, 14)],
        st_sp_x,
        arena_regs=[(13, 256), (12, 2560)],
    )

    # ---- 13. ldxp_stxp (LDXP/LDAXP/STXP/STLXP 32 & 64-bit, pass/fail/CLREX/SP/WZR) ----
    for sf, wtag in ((0, "W"), (1, "X")):
        for ord_bit in (0, 1):
            a_tag = "A" if ord_bit else ""
            l_tag = "L" if ord_bit else ""
            base_off = 528  # 16-byte aligned!
            # Standalone LDXP / LDAXP
            add_mem(
                "ldxp_stxp",
                f"LD{a_tag}XP({wtag}) r16, r17, [x13]",
                [enc_ldxp(sf, ord_bit, 17, 13, 16)],
                arena_regs=[(13, base_off)],
            )
            # Standalone STXP / STLXP (fail)
            st_p = det_state(rng)
            st_p.x[14] = 0xAAAA_BBBB_CCCC_DDDD
            st_p.x[15] = 0x1111_2222_3333_4444
            st_p.x[18] = MASK64
            add_mem(
                "ldxp_stxp",
                f"ST{l_tag}XP({wtag}) w18, r14, r15, [x13] (fail)",
                [enc_stxp(sf, ord_bit, 18, 15, 13, 14)],
                st_p,
                arena_regs=[(13, base_off)],
            )
            # Paired [LDXP, STXP, CBNZ retry] (pass)
            add_mem(
                "ldxp_stxp",
                f"LD{a_tag}XP({wtag}) + ST{l_tag}XP({wtag}) (pass)",
                [
                    enc_ldxp(sf, ord_bit, 17, 13, 16),
                    enc_stxp(sf, ord_bit, 18, 15, 13, 14),
                    enc_comp_branch(0, 1, -8, 18),  # CBNZ W18, .-8 (retry on spurious fail)
                ],
                st_p,
                arena_regs=[(13, base_off)],
            )
            # Paired [LDXP, CLREX, STXP] (CLREX fail)
            add_mem(
                "ldxp_stxp",
                f"LD{a_tag}XP({wtag}) + CLREX + ST{l_tag}XP({wtag}) (CLREX fail)",
                [enc_ldxp(sf, ord_bit, 17, 13, 16), enc_barrier(2, 15), enc_stxp(sf, ord_bit, 18, 15, 13, 14)],
                st_p,
                arena_regs=[(13, base_off)],
            )
    st_sp_p = det_state(rng)
    st_sp_p.x[14] = 0x2233_4455_6677_8899
    st_sp_p.x[15] = 0x9988_7766_5544_3322
    add_mem(
        "ldxp_stxp",
        "LDAXP X16, X17, [SP]; STLXP WZR, X14, X15, [SP] (pass w/ WZR status)",
        [
            enc_ldxp(1, 1, 17, 31, 16),
            enc_stxp(1, 1, 31, 15, 31, 14),
            enc_ldst_pos(3, 1, 0, 31, 18),                 # LDR X18, [SP]
            enc_add_sub_shift(1, 1, 1, 0, 0, 14, 18, 31),  # SUBS XZR, X18, X14
            enc_branch_cond(-16, 1),                       # B.NE .-16 (retry if preempted)
        ],
        st_sp_p,
        arena_regs=[(31, 544)],
    )

    # ---- 14. ldar_stlr (LDAR{B,H,}/STLR{B,H,}: all 4 sizes, SP base, XZR) ----
    for sz, sfx, nbytes in sz_names:
        base_off = 560  # 16-byte aligned
        for rn in ([13] if quick else [13, 31]):
            for rt in ([14] if quick else [14, 31]):
                st = det_state(rng)
                st.x[14] = 0xFEDC_BA98_7654_3210
                add_mem(
                    "ldar_stlr",
                    f"LDAR{sfx} r{rt}, [r{rn}]",
                    [enc_ldar(sz, rn, rt)],
                    st,
                    arena_regs=[(rn, base_off)],
                )
                add_mem(
                    "ldar_stlr",
                    f"STLR{sfx} r{rt}, [r{rn}]",
                    [enc_stlr(sz, rn, rt)],
                    st,
                    arena_regs=[(rn, base_off)],
                )

    # ---- 15. cas (FEAT_LSE CAS{,A,L,AL}{B,H,W,X}: pass + fail + dirty upper bits + SP + XZR) ----
    ord_specs = [(0, 0, ""), (1, 0, "A"), (0, 1, "L"), (1, 1, "AL")]
    for sz, sfx, nbytes in sz_names:
        mask = (1 << (8 * nbytes)) - 1
        use_ords = ord_specs[:2] if quick else ord_specs
        for acq, rel, otag in use_ords:
            base_off = 576  # 16-byte aligned
            mem_val = 0x89AB_CDEF_1234_5678 & mask
            new_val = 0x0123_4567_FEDC_BA98 & mask
            # Passing CAS (with dirty upper bits on sub-64-bit sizes!)
            st_hit = det_state(rng)
            st_hit.x[19] = mem_val | ((~mask) & 0xDEAD_BEEF_CAFE_0000)
            st_hit.x[20] = new_val | ((~mask) & 0x1111_2222_3333_0000)
            add_mem(
                "cas",
                f"CAS{otag}{sfx} x19, x20, [x13] (hit)",
                [enc_cas(sz, acq, rel, 19, 13, 20)],
                st_hit,
                arena_regs=[(13, base_off)],
                mem_init=le_bytes_init(base_off, mem_val, nbytes),
            )
            # Failing CAS
            st_miss = det_state(rng)
            st_miss.x[19] = (mem_val ^ 0x55) & mask | ((~mask) & 0xAAAA_BBBB_CCCC_0000)
            st_miss.x[20] = new_val
            add_mem(
                "cas",
                f"CAS{otag}{sfx} x19, x20, [x13] (miss)",
                [enc_cas(sz, acq, rel, 19, 13, 20)],
                st_miss,
                arena_regs=[(13, base_off)],
                mem_init=le_bytes_init(base_off, mem_val, nbytes),
            )
    # CAS with SP base and XZR compare/swap
    add_mem(
        "cas",
        "CASAL XZR, X20, [SP] (hit 0 -> new)",
        [enc_cas(3, 1, 1, 31, 31, 20)],
        det_state(rng),
        arena_regs=[(31, 592)],
        mem_init=le_bytes_init(592, 0, 8),
    )

    # ---- 16. casp (FEAT_LSE CASP{,A,L,AL} 32 & 64-bit: hit, lo-miss, hi-miss, SP, X30/XZR) ----
    for sf, wtag, ebytes in ((0, "W", 4), (1, "X", 8)):
        mask = MASK64 if sf else MASK32
        use_ords = [(0, 0, ""), (1, 1, "AL")] if quick else ord_specs
        for acq, rel, otag in use_ords:
            base_off = 608  # 16-byte aligned!
            lo0 = 0x1122_3344_5566_7788 & mask
            hi0 = 0x99AA_BBCC_DDEE_FF00 & mask
            lo1 = 0xCAFE_BABE_DEAD_BEEF & mask
            hi1 = 0x0123_4567_89AB_CDEF & mask
            minit = le_bytes_init(base_off, lo0, ebytes) + le_bytes_init(base_off + ebytes, hi0, ebytes)
            # Hit (with dirty upper 32 bits on W!)
            st_hit = det_state(rng)
            st_hit.x[2] = lo0 | (0xDEAD_0000_0000_0000 if sf == 0 else 0)
            st_hit.x[3] = hi0 | (0xBEEF_0000_0000_0000 if sf == 0 else 0)
            st_hit.x[4] = lo1 | (0xCAFE_0000_0000_0000 if sf == 0 else 0)
            st_hit.x[5] = hi1 | (0xBABE_0000_0000_0000 if sf == 0 else 0)
            add_mem(
                "casp",
                f"CASP{otag}({wtag}) r2,r3, r4,r5, [x13] (hit)",
                [enc_casp(sf, acq, rel, 2, 13, 4)],
                st_hit,
                arena_regs=[(13, base_off)],
                mem_init=minit,
            )
            # Lo mismatch
            st_lo = det_state(rng)
            st_lo.x[2] = (lo0 ^ 1) & mask
            st_lo.x[3] = hi0
            st_lo.x[4] = lo1
            st_lo.x[5] = hi1
            add_mem(
                "casp",
                f"CASP{otag}({wtag}) r2,r3, r4,r5, [x13] (lo-miss)",
                [enc_casp(sf, acq, rel, 2, 13, 4)],
                st_lo,
                arena_regs=[(13, base_off)],
                mem_init=minit,
            )
            # Hi mismatch
            st_hi = det_state(rng)
            st_hi.x[2] = lo0
            st_hi.x[3] = (hi0 ^ 1) & mask
            st_hi.x[4] = lo1
            st_hi.x[5] = hi1
            add_mem(
                "casp",
                f"CASP{otag}({wtag}) r2,r3, r4,r5, [x13] (hi-miss)",
                [enc_casp(sf, acq, rel, 2, 13, 4)],
                st_hi,
                arena_regs=[(13, base_off)],
                mem_init=minit,
            )
    # CASP with SP base and X30/XZR pair
    st_casp_sp = det_state(rng)
    st_casp_sp.x[30] = 0x1234_5678_9ABC_DEF0
    st_casp_sp.x[4] = 0xAAAA_AAAA_AAAA_AAAA
    st_casp_sp.x[5] = 0xBBBB_BBBB_BBBB_BBBB
    add_mem(
        "casp",
        "CASPAL X30,XZR, X4,X5, [SP] (hit with XZR hi=0)",
        [enc_casp(1, 1, 1, 30, 31, 4)],
        st_casp_sp,
        arena_regs=[(31, 624)],
        mem_init=le_bytes_init(624, 0x1234_5678_9ABC_DEF0, 8) + le_bytes_init(632, 0, 8),
    )

    # ---- 17. ldst_memop (FEAT_LSE LDADD..LDUMIN, SWP, ST* across all sizes, orderings, edge values) ----
    for op_code, op_name in ATOMIC_MEM_OPS:
        for sz, sfx, nbytes in sz_names:
            mask = (1 << (8 * nbytes)) - 1
            smin = 1 << (8 * nbytes - 1)
            smax = smin - 1
            base_off = 640  # 16-byte aligned
            # Edge value pairs specifically exercising wraparound, signed/unsigned min/max, bit ops
            if op_name in ("SMAX", "SMIN", "UMAX", "UMIN"):
                val_pairs = [(smax, smin), (smin, smax)] if quick else [(smax, smin), (smin, smax), (mask, 0), (0, mask)]
            elif op_name == "ADD":
                val_pairs = [(mask, 1)] if quick else [(mask, 1), (smax, 1), (0x1234_5678_9ABC_DEF0 & mask, 0x0F0F_0F0F_0F0F_0F0F & mask)]
            else:
                val_pairs = [(0xA5A5_5A5A_F0F0_0F0F & mask, 0x3C3C_C3C3_FF00_00FF & mask)]
            for vp_i, (old_v, op_v) in enumerate(val_pairs):
                acq, rel, otag = ord_specs[(op_code + sz + vp_i) % 4]
                st = det_state(rng)
                st.x[21] = op_v | ((~mask) & 0xDEAD_BEEF_0000_0000)
                st.x[22] = MASK64
                mn = f"SWP{otag}{sfx}" if op_name == "SWP" else f"LD{op_name}{otag}{sfx}"
                add_mem(
                    "ldst_memop",
                    f"{mn} r21, r22, [x13] ({old_v:#x}, {op_v:#x})",
                    [enc_atomic_mem(sz, op_code, acq, rel, 21, 13, 22)],
                    st,
                    arena_regs=[(13, base_off)],
                    mem_init=le_bytes_init(base_off, old_v, nbytes),
                )
            # Also ST* form (Rt = XZR/WZR = 31) with plain and release ordering
            if op_name != "SWP" or not quick:
                st_f = det_state(rng)
                st_f.x[21] = (0x0123_4567_89AB_CDEF & mask)
                rel_st = 1 if (sz & 1) else 0
                add_mem(
                    "ldst_memop",
                    f"ST{op_name}{'L' if rel_st else ''}{sfx} r21, [x13] (Rt=XZR)",
                    [enc_atomic_mem(sz, op_code, 0, rel_st, 21, 13, 31)],
                    st_f,
                    arena_regs=[(13, base_off)],
                    mem_init=le_bytes_init(base_off, smax, nbytes),
                )
    # Extra edge cases for ldst_memop: Rs == Rt, Rn == Rt, SP base, all 4 orderings on LDADD X
    for acq, rel, otag in ord_specs:
        add_mem(
            "ldst_memop",
            f"LDADD{otag} x21, x21, [SP] (Rs==Rt, SP base)",
            [enc_atomic_mem(3, 0, acq, rel, 21, 31, 21)],
            det_state(rng),
            arena_regs=[(31, 656)],
        )
    add_mem(
        "ldst_memop",
        "SWPAL x21, x13, [x13] (Rn==Rt)",
        [enc_atomic_mem(3, 8, 1, 1, 21, 13, 13)],
        det_state(rng),
        arena_regs=[(13, 672)],
    )

    # ---- 18. cache_maint (DC CVAU, IC IVAU, DC ZVA aligned & unaligned, plus barriers with mem) ----
    # DC CVAU X13 (op1=3, CRn=7, CRm=11, op2=1)
    add_mem(
        "cache_maint",
        "DC CVAU x13 (aligned)",
        [enc_sys(3, 7, 11, 1, 13)],
        arena_regs=[(13, 1024)],
    )
    add_mem(
        "cache_maint",
        "DC CVAU x13 (unaligned +17)",
        [enc_sys(3, 7, 11, 1, 13)],
        arena_regs=[(13, 1041)],
    )
    # IC IVAU X13 (op1=3, CRn=7, CRm=5, op2=1)
    add_mem(
        "cache_maint",
        "IC IVAU x13 (aligned)",
        [enc_sys(3, 7, 5, 1, 13)],
        arena_regs=[(13, 1024)],
    )
    add_mem(
        "cache_maint",
        "IC IVAU x13 (unaligned +23)",
        [enc_sys(3, 7, 5, 1, 13)],
        arena_regs=[(13, 1047)],
    )
    # DC ZVA X13 (op1=3, CRn=7, CRm=4, op2=1): aligned and unaligned inside scratch arena!
    add_mem(
        "cache_maint",
        "DC ZVA x13 (aligned 2048)",
        [enc_sys(3, 7, 4, 1, 13)],
        arena_regs=[(13, 2048)],
    )
    add_mem(
        "cache_maint",
        "DC ZVA x13 (unaligned 2048+19)",
        [enc_sys(3, 7, 4, 1, 13)],
        arena_regs=[(13, 2067)],
    )
    # Memory + Barrier sequences (STR + DMB/DSB/ISB + LDR)
    st_bar = det_state(rng)
    st_bar.x[2] = 0x1234_5678_9ABC_DEF0
    for op2, crm, bname in (
        (5, 15, "DMB SY"),
        (5, 11, "DMB ISH"),
        (5, 10, "DMB ISHST"),
        (5, 9, "DMB ISHLD"),
        (4, 15, "DSB SY"),
        (4, 11, "DSB ISH"),
        (6, 15, "ISB"),
    ):
        add_mem(
            "cache_maint",
            f"STR X2, [X13]; {bname}; LDR X3, [X13]",
            [enc_ldst_pos(3, 0, 0, 13, 2), enc_barrier(op2, crm), enc_ldst_pos(3, 1, 0, 13, 3)],
            st_bar,
            arena_regs=[(13, 768)],
        )

    present = {c.enc_class for c in cases}
    missing = set(ALL_MEM_CLASSES) - present
    assert not missing, f"Missing Memory Encoding Classes in corpus: {sorted(missing)}"

    return cases


def build_mem_snippet_case(seed: int = 0xA64_5E18) -> TestCase:
    """Build a multi-instruction mixed memory/pair/exclusive/LSE/barrier/ALU snippet."""
    rng = random.Random(seed + 41)
    st = det_state(rng)
    st.x[1] = 0x0102_0304_0506_0708
    st.x[2] = 0xF1F2_F3F4_F5F6_F7F8
    st.x[3] = 0x0000_0000_0000_0040
    st.x[4] = 0x0000_0000_0000_0005
    words = [
        # Store pair pre-indexed on SP (arena + 1024 -> 1008)
        enc_ldst_pair(2, 3, 0, -2, 2, 31, 1),          # STP X1, X2, [SP, #-16]!
        enc_barrier(5, 11),                             # DMB ISH
        enc_ldst_pos(3, 1, 0, 31, 5),                   # LDR X5, [SP]
        enc_ldst_pos(3, 1, 1, 31, 6),                   # LDR X6, [SP, #8]
        enc_atomic_mem(3, 0, 1, 1, 4, 31, 7),           # LDADDAL X4, X7, [SP]
        enc_ldxr(3, 1, 0, 8),                           # LDAXR X8, [X0]
        enc_add_sub_imm(1, 0, 0, 0, 1, 8, 9),           # ADD X9, X8, #1
        enc_stxr(3, 1, 10, 0, 9),                       # STLXR W10, X9, [X0]
        enc_comp_branch(0, 1, -12, 10),                 # CBNZ W10, .-12 (retry on spurious fail)
        enc_cas(3, 1, 1, 9, 0, 1),                      # CASAL X9, X1, [X0] (hit!)
        enc_ldst_imm(2, 2, 4, 0, 0, 11),                # LDURSW X11, [X0, #4]
        enc_sys(3, 7, 11, 1, 0),                        # DC CVAU X0
        enc_barrier(4, 15),                             # DSB SY
        enc_barrier(6, 15),                             # ISB
        enc_ldst_pair(2, 1, 1, 2, 13, 31, 12),          # LDP X12, X13, [SP], #16
    ]
    return TestCase(
        name="mem_snippet_mixed",
        enc_class="mem_snippet",
        desc="15-insn mixed pair/LSE/LL-SC/CAS/scalar/barrier/cache snippet",
        words=words,
        pre=st,
        uses_mem=True,
        arena_regs=[(0, 512), (31, 1024)],
    )


# ---------------------------------------------------------------------------
# Extended Randomized Fuzz Generators (Integer/Branch/System + Memory/Atomic)
# ---------------------------------------------------------------------------

_LOG_IMM_INVALID_N0 = frozenset({31, 47, 55, 59, 61, 62, 63})
_LOG_IMM_VALID_IMMS_N0 = tuple(i for i in range(61) if i not in _LOG_IMM_INVALID_N0)

_FUZZ_HINT_IMM7S = (0, 1, 4, 5, 6, 127)
_FUZZ_BARRIER_SPECS = (
    (5, 15, "DMB SY"),
    (5, 11, "DMB ISH"),
    (5, 9, "DMB ISHLD"),
    (5, 10, "DMB ISHST"),
    (5, 0, "DMB #0"),
    (4, 15, "DSB SY"),
    (4, 11, "DSB ISH"),
    (4, 1, "DSB OSHLD"),
    (6, 15, "ISB"),
    (2, 15, "CLREX"),
)
_FUZZ_DP3_SPECS = (
    (0, 0, 0),
    (0, 0, 1),
    (1, 0, 0),
    (1, 0, 1),
    (1, 1, 0),
    (1, 1, 1),
    (1, 2, 0),
    (1, 5, 0),
    (1, 5, 1),
    (1, 6, 0),
)
_FPCR_BASELINE_WRITABLE = 0x07C0_0000
_FPCR_SAFE_RES0_NOISE = 0xDEAD_BEEF_F800_DFF8
_FPSR_WRITABLE = 0x0800_009F
_FPSR_SAFE_RES0_NOISE = 0xFFFF_FFFF_07FF_FF60


def _rand_nonzero_branch_delta(rng: random.Random, max_abs: int = 65536) -> int:
    """Return a non-zero 4-byte-aligned branch delta within [-max_abs, max_abs]."""
    max_words = max(1, max_abs // 4)
    w = rng.randint(1, max_words)
    if rng.randrange(2) == 0:
        return w * 4
    return -w * 4


def _rand_int_case_for_class(rng: random.Random, enc_class: str, idx: int) -> TestCase:
    """Synthesize one valid, silicon-safe randomized vector for `enc_class`."""
    st = det_state(rng)
    sf = rng.randrange(2)
    rn = rng.randrange(32)
    rm = rng.randrange(32)
    rd = rng.randrange(32)
    ra = rng.randrange(32)
    branch_delta = 0
    patch_reg = -1
    pc_align = 0

    if enc_class == "pcreladdr":
        op = rng.randrange(2)
        imm21 = rng.randint(-0x100000, 0xFFFFF)
        pc_align = rng.choice((0, 4, 0x124, 0xFFC))
        word = enc_pcreladdr(op, imm21, rd)
    elif enc_class == "addsub_imm":
        word = enc_add_sub_imm(
            sf, rng.randrange(2), rng.randrange(2), rng.randrange(2), rng.randrange(4096), rn, rd
        )
    elif enc_class == "log_imm":
        if sf == 1 and rng.randrange(2) == 0:
            nbit = 1
            imms = rng.randrange(63)
            immr = rng.randrange(64)
        else:
            nbit = 0
            imms = rng.choice(_LOG_IMM_VALID_IMMS_N0)
            immr = rng.randrange(64 if sf else 32)
        word = enc_log_imm(sf, rng.randrange(4), nbit, immr, imms, rn, rd)
    elif enc_class == "movewide":
        opc = rng.choice((0, 2, 3))
        hw = rng.randrange(4 if sf else 2)
        word = enc_move_wide(sf, opc, hw, rng.randrange(65536), rd)
    elif enc_class == "bitfield":
        lim = 64 if sf else 32
        word = enc_bitfield(sf, rng.randrange(3), rng.randrange(lim), rng.randrange(lim), rn, rd)
    elif enc_class == "extract":
        lim = 64 if sf else 32
        word = enc_extract(sf, rm, rng.randrange(lim), rn, rd)
    elif enc_class == "log_shift":
        lim = 64 if sf else 32
        word = enc_log_shift(
            sf, rng.randrange(4), rng.randrange(4), rng.randrange(2), rng.randrange(lim), rm, rn, rd
        )
    elif enc_class == "addsub_shift":
        lim = 64 if sf else 32
        word = enc_add_sub_shift(
            sf, rng.randrange(2), rng.randrange(2), rng.randrange(3), rng.randrange(lim), rm, rn, rd
        )
    elif enc_class == "addsub_ext":
        word = enc_add_sub_ext(
            sf, rng.randrange(2), rng.randrange(2), rm, rng.randrange(8), rng.randrange(5), rn, rd
        )
    elif enc_class == "addsub_carry":
        word = enc_add_sub_carry(sf, rng.randrange(2), rng.randrange(2), rm, rn, rd)
    elif enc_class == "condcmp_reg":
        word = enc_cond_cmp_reg(
            sf, rng.randrange(2), rm, rng.randrange(16), rn, rng.randrange(16)
        )
    elif enc_class == "condcmp_imm":
        word = enc_cond_cmp_imm(
            sf, rng.randrange(2), rng.randrange(32), rng.randrange(16), rn, rng.randrange(16)
        )
    elif enc_class == "condsel":
        word = enc_cond_select(
            sf, rng.randrange(2), rm, rng.randrange(16), rng.randrange(2), rn, rd
        )
    elif enc_class == "dp_1src":
        ops = (0, 1, 2, 3, 4, 5) if sf else (0, 1, 2, 4, 5)
        word = enc_dp1src(sf, rng.choice(ops), rn, rd)
    elif enc_class == "dp_2src":
        word = enc_dp2src(sf, rng.choice((2, 3, 8, 9, 10, 11)), rm, rn, rd)
    elif enc_class == "crc32":
        sz = rng.randrange(4)
        word = enc_crc32(1 if sz == 3 else 0, rng.randrange(2), sz, rm, rn, rd)
    elif enc_class == "dp_3src":
        sf3, op31, o0 = rng.choice(_FUZZ_DP3_SPECS)
        word = enc_dp3src(sf3, op31, rm, o0, ra, rn, rd)
    elif enc_class == "branch_imm":
        branch_delta = _rand_nonzero_branch_delta(rng, 65536)
        word = enc_branch_imm(rng.randrange(2), branch_delta)
    elif enc_class == "branch_reg":
        opc = rng.randrange(3)
        rn_br = rng.randrange(31)
        branch_delta = _rand_nonzero_branch_delta(rng, 65536)
        patch_reg = rn_br
        word = enc_branch_reg(opc, rn_br)
    elif enc_class == "condbranch":
        branch_delta = _rand_nonzero_branch_delta(rng, 65536)
        word = enc_branch_cond(branch_delta, rng.randrange(16))
    elif enc_class == "compbranch":
        rt_cb = rng.randrange(32)
        if rt_cb < 31 and rng.randrange(2) == 0:
            st.x[rt_cb] = 0 if sf else (rng.getrandbits(32) << 32)
        branch_delta = _rand_nonzero_branch_delta(rng, 65536)
        word = enc_comp_branch(sf, rng.randrange(2), branch_delta, rt_cb)
    elif enc_class == "testbranch":
        rt_tb = rng.randrange(32)
        bnum = rng.randrange(64)
        branch_delta = _rand_nonzero_branch_delta(rng, 32764)
        word = enc_test_branch(rng.randrange(2), bnum, branch_delta, rt_tb)
    elif enc_class == "hints":
        word = enc_hint(rng.choice(_FUZZ_HINT_IMM7S))
    elif enc_class == "barriers":
        op2, crm, _ = rng.choice(_FUZZ_BARRIER_SPECS)
        word = enc_barrier(op2, crm)
    elif enc_class == "systemmove":
        sub = rng.randrange(8)
        if sub == 0:
            word = enc_mrs(SYSREG_NZCV, rd)
        elif sub == 1:
            word = enc_msr_reg(SYSREG_NZCV, rn)
        elif sub == 2:
            st.fpcr = rng.getrandbits(32) & _FPCR_BASELINE_WRITABLE
            word = enc_mrs(SYSREG_FPCR, rd)
        elif sub == 3:
            st.fpcr = rng.getrandbits(32) & _FPCR_BASELINE_WRITABLE
            rt_sr = rng.randrange(32)
            if rt_sr < 31:
                st.x[rt_sr] = (rng.getrandbits(32) & _FPCR_BASELINE_WRITABLE) | (
                    rng.getrandbits(64) & _FPCR_SAFE_RES0_NOISE
                )
            word = enc_msr_reg(SYSREG_FPCR, rt_sr)
        elif sub == 4:
            st.fpsr = rng.getrandbits(32) & _FPSR_WRITABLE
            word = enc_mrs(SYSREG_FPSR, rd)
        elif sub == 5:
            st.fpsr = rng.getrandbits(32) & _FPSR_WRITABLE
            rt_sr = rng.randrange(32)
            if rt_sr < 31:
                st.x[rt_sr] = (rng.getrandbits(32) & _FPSR_WRITABLE) | (
                    rng.getrandbits(64) & _FPSR_SAFE_RES0_NOISE
                )
            word = enc_msr_reg(SYSREG_FPSR, rt_sr)
        elif sub == 6:
            word = enc_mrs(SYSREG_TPIDR_EL0, rd)
        else:
            word = enc_msr_reg(SYSREG_TPIDR_EL0, rn)
    else:
        raise ValueError(f"Unknown EL0 Encoding Class: {enc_class}")

    return TestCase(
        name=f"fuzz_int_{idx:05d}_{enc_class}",
        enc_class=enc_class,
        desc=f"fuzz {enc_class} 0x{word:08x}",
        words=[word],
        pre=st,
        branch_delta=branch_delta,
        patch_reg=patch_reg,
        pc_align=pc_align,
    )


def build_int_fuzz_corpus(count: int, seed: int = 0xA64_2026) -> List[TestCase]:
    """Generate `count` deterministic randomized vectors spanning ALL 25 EL0 Encoding Classes."""
    if count <= 0:
        return []
    rng = random.Random(seed ^ 0x1A7F_0001)
    cases: List[TestCase] = []
    # Guarantee every EL0 Encoding Class is covered first (whenever count >= 25),
    # then sample uniformly across all 25 classes.
    class_order = list(ALL_EL0_CLASSES)
    rng.shuffle(class_order)
    for idx in range(count):
        enc_class = class_order[idx] if idx < len(class_order) else rng.choice(ALL_EL0_CLASSES)
        cases.append(_rand_int_case_for_class(rng, enc_class, idx))
    return cases


def _pick_distinct_gprs(rng: random.Random, k: int) -> List[int]:
    return rng.sample(range(31), k)


def _rand_mem_case_for_class(rng: random.Random, enc_class: str, idx: int) -> TestCase:
    """Synthesize one valid, scratch-arena-safe randomized memory/atomic vector."""
    st = det_state(rng)
    words: List[int]
    arena_regs: List[Tuple[int, int]] = []
    mem_init: List[Tuple[int, int]] = []
    lit_delta = 0
    lit_val = 0
    pc_align = 0

    if enc_class == "ldst_pos":
        sz, opc, _, nbytes, is_store, is_prfm = rng.choice(LDST_SINGLE_OPS)
        rn = 31 if rng.randrange(5) == 0 else rng.randrange(31)
        rt = rng.randrange(32)
        if rn == 31 and not is_prfm:
            base_off = rng.randrange(0, 2048, 16)
        else:
            base_off = rng.randrange(0, 2048)
        max_imm12 = min(4095, (4096 - nbytes - base_off) >> sz)
        imm12 = rng.randint(0, max(0, max_imm12))
        eff_off = base_off + (imm12 << sz)
        if not is_store and not is_prfm and rng.randrange(2) == 0:
            mem_init = le_bytes_init(eff_off, rng.getrandbits(8 * nbytes), nbytes)
        words = [enc_ldst_pos(sz, opc, imm12, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class in ("ldst_unscaled", "ldst_immpost", "ldst_unpriv", "ldst_immpre"):
        mode_map = {
            "ldst_unscaled": 0,
            "ldst_immpost": 1,
            "ldst_unpriv": 2,
            "ldst_immpre": 3,
        }
        mode = mode_map[enc_class]
        ops = LDST_SINGLE_OPS if mode == 0 else [o for o in LDST_SINGLE_OPS if not o[5]]
        sz, opc, _, nbytes, is_store, is_prfm = rng.choice(ops)
        use_sp = (rng.randrange(5) == 0) and not is_prfm
        rn = 31 if use_sp else rng.randrange(31)
        if mode in (1, 3):
            # Avoid CONSTRAINED UNPREDICTABLE Rn == Rt on writeback
            rt_candidates = [r for r in range(32) if r != rn]
            rt = rng.choice(rt_candidates)
        else:
            rt = rng.randrange(32)
        base_off = rng.randrange(512, 3584, 16) if use_sp else rng.randrange(512, 3584)
        imm9 = rng.randint(-256, 255)
        eff_off = base_off if mode == 1 else (base_off + imm9)
        if not is_store and not is_prfm and rng.randrange(2) == 0:
            mem_init = le_bytes_init(eff_off, rng.getrandbits(8 * nbytes), nbytes)
        words = [enc_ldst_imm(sz, opc, imm9, mode, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "ldst_regoff":
        sz, opc, _, nbytes, is_store, is_prfm = rng.choice(LDST_SINGLE_OPS)
        opt = rng.choice((2, 3, 6, 7))
        sc = rng.randrange(2)
        use_sp = (rng.randrange(5) == 0) and not is_prfm
        rn = 31 if use_sp else rng.randrange(31)
        rm_pool = [r for r in range(32) if r != rn]
        rm = rng.choice(rm_pool)
        rt = rng.randrange(32)
        base_off = rng.randrange(1024, 3072, 16) if use_sp else rng.randrange(1024, 3072)
        if rm == 31:
            iv = 0
        elif opt == 2:  # UXTW
            iv = rng.randint(0, 63)
            st.x[rm] = (iv & MASK32) | (rng.getrandbits(32) << 32)
        elif opt == 6:  # SXTW
            iv = rng.randint(-64, 63)
            st.x[rm] = (iv & MASK32) | (rng.getrandbits(32) << 32)
        else:  # LSL / SXTX
            iv = rng.randint(-64, 63)
            st.x[rm] = iv & MASK64
        eff_off = base_off + (iv << (sz if sc else 0))
        if not is_store and not is_prfm and rng.randrange(2) == 0:
            mem_init = le_bytes_init(eff_off, rng.getrandbits(8 * nbytes), nbytes)
        words = [enc_ldst_reg(sz, opc, rm, opt, sc, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "loadlit":
        opc = rng.randrange(4)
        rt = rng.randrange(32)
        lit_delta = rng.choice((-4096, -256, -64, -16, -8, 16, 64, 256, 4096))
        lit_val = rng.getrandbits(64)
        pc_align = rng.choice((0, 4))
        words = [enc_load_lit(opc, lit_delta, rt)]
    elif enc_class in ("ldstnapair_offs", "ldstpair_post", "ldstpair_off", "ldstpair_pre"):
        pmode_map = {
            "ldstnapair_offs": 0,
            "ldstpair_post": 1,
            "ldstpair_off": 2,
            "ldstpair_pre": 3,
        }
        mode = pmode_map[enc_class]
        pops = [p for p in PAIR_OPS if not (mode == 0 and p[0] == 1)]
        opc, lbit, _, ebytes, is_store = rng.choice(pops)
        scale = 3 if ebytes == 8 else 2
        use_sp = rng.randrange(5) == 0
        if use_sp:
            rn = 31
            rt, rt2 = _pick_distinct_gprs(rng, 2)
            if rng.randrange(6) == 0:
                rt2 = 31
        else:
            rn, rt, rt2 = _pick_distinct_gprs(rng, 3)
            if rng.randrange(6) == 0:
                rt = 31
        base_off = rng.randrange(1024, 3072, 16) if use_sp else rng.randrange(1024, 3072)
        imm7 = rng.randint(-64, 63)
        eff_off = base_off if mode == 1 else (base_off + (imm7 << scale))
        if not is_store and rng.randrange(2) == 0:
            mem_init = le_bytes_init(eff_off, rng.getrandbits(8 * ebytes), ebytes) + le_bytes_init(
                eff_off + ebytes, rng.getrandbits(8 * ebytes), ebytes
            )
        words = [enc_ldst_pair(opc, mode, lbit, imm7, rt2, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "ldxr_stxr":
        sz = rng.randrange(4)
        ord_bit = rng.randrange(2)
        use_sp = rng.randrange(5) == 0
        if use_sp:
            rn = 31
            rs, rt, rt_ld = _pick_distinct_gprs(rng, 3)
        else:
            rn, rs, rt, rt_ld = _pick_distinct_gprs(rng, 4)
        base_off = rng.randrange(256, 3584, 16)
        sub = rng.randrange(4)
        if sub == 0:
            words = [enc_ldxr(sz, ord_bit, rn, rt)]
        elif sub == 1:
            words = [enc_stxr(sz, ord_bit, rs, rn, rt)]
        elif sub == 2:
            words = [
                enc_ldxr(sz, ord_bit, rn, rt_ld),
                enc_stxr(sz, ord_bit, rs, rn, rt),
                enc_comp_branch(0, 1, -8, rs),
            ]
        else:
            words = [enc_ldxr(sz, ord_bit, rn, rt_ld), enc_barrier(2, 15), enc_stxr(sz, ord_bit, rs, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "ldxp_stxp":
        sf = rng.randrange(2)
        ord_bit = rng.randrange(2)
        use_sp = rng.randrange(5) == 0
        if use_sp:
            rn = 31
            rs, rt, rt2, l1, l2 = _pick_distinct_gprs(rng, 5)
        else:
            rn, rs, rt, rt2, l1, l2 = _pick_distinct_gprs(rng, 6)
        base_off = rng.randrange(256, 3584, 16)
        sub = rng.randrange(4)
        if sub == 0:
            words = [enc_ldxp(sf, ord_bit, rt2, rn, rt)]
        elif sub == 1:
            words = [enc_stxp(sf, ord_bit, rs, rt2, rn, rt)]
        elif sub == 2:
            words = [
                enc_ldxp(sf, ord_bit, l2, rn, l1),
                enc_stxp(sf, ord_bit, rs, rt2, rn, rt),
                enc_comp_branch(0, 1, -8, rs),
            ]
        else:
            words = [
                enc_ldxp(sf, ord_bit, l2, rn, l1),
                enc_barrier(2, 15),
                enc_stxp(sf, ord_bit, rs, rt2, rn, rt),
            ]
        arena_regs = [(rn, base_off)]
    elif enc_class == "ldar_stlr":
        sz = rng.randrange(4)
        rn = 31 if rng.randrange(5) == 0 else rng.randrange(31)
        rt = rng.randrange(32)
        base_off = rng.randrange(256, 3584, 16)
        words = [enc_ldar(sz, rn, rt) if rng.randrange(2) == 0 else enc_stlr(sz, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "cas":
        sz = rng.randrange(4)
        nbytes = 1 << sz
        mask = (1 << (8 * nbytes)) - 1
        acq, rel = rng.randrange(2), rng.randrange(2)
        use_sp = rng.randrange(5) == 0
        if use_sp:
            rn = 31
            rs, rt = _pick_distinct_gprs(rng, 2)
        else:
            rn, rs, rt = _pick_distinct_gprs(rng, 3)
        base_off = rng.randrange(256, 3584, 16)
        mem_val = rng.getrandbits(8 * nbytes) & mask
        hit = rng.randrange(2) == 0
        cmp_val = mem_val if hit else ((mem_val ^ (1 << rng.randrange(8 * nbytes))) & mask)
        st.x[rs] = cmp_val | (rng.getrandbits(64) & (~mask & MASK64))
        mem_init = le_bytes_init(base_off, mem_val, nbytes)
        words = [enc_cas(sz, acq, rel, rs, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "casp":
        sf = rng.randrange(2)
        ebytes = 8 if sf else 4
        mask = MASK64 if sf else MASK32
        acq, rel = rng.randrange(2), rng.randrange(2)
        evens = list(range(0, 30, 2))
        rs, rt = rng.sample(evens, 2)
        if rng.randrange(5) == 0:
            rn = 31
        else:
            forbidden = {rs, rs + 1, rt, rt + 1}
            rn = rng.choice([r for r in range(31) if r not in forbidden])
        base_off = rng.randrange(256, 3584, 16)
        lo0 = rng.getrandbits(8 * ebytes) & mask
        hi0 = rng.getrandbits(8 * ebytes) & mask
        mode_hit = rng.randrange(3)  # 0=hit, 1=lo-miss, 2=hi-miss
        c_lo = lo0 if mode_hit != 1 else ((lo0 ^ 1) & mask)
        c_hi = hi0 if mode_hit != 2 else ((hi0 ^ 1) & mask)
        st.x[rs] = c_lo | (0 if sf else (rng.getrandbits(32) << 32))
        st.x[rs + 1] = c_hi | (0 if sf else (rng.getrandbits(32) << 32))
        mem_init = le_bytes_init(base_off, lo0, ebytes) + le_bytes_init(base_off + ebytes, hi0, ebytes)
        words = [enc_casp(sf, acq, rel, rs, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "ldst_memop":
        op_code, _ = rng.choice(ATOMIC_MEM_OPS)
        sz = rng.randrange(4)
        nbytes = 1 << sz
        acq, rel = rng.randrange(2), rng.randrange(2)
        rn = 31 if rng.randrange(5) == 0 else rng.randrange(31)
        rs = rng.randrange(32)
        rt = 31 if (rng.randrange(5) == 0 and acq == 0) else rng.randrange(31)
        base_off = rng.randrange(256, 3584, 16)
        if rng.randrange(2) == 0:
            mem_init = le_bytes_init(base_off, rng.getrandbits(8 * nbytes), nbytes)
        words = [enc_atomic_mem(sz, op_code, acq, rel, rs, rn, rt)]
        arena_regs = [(rn, base_off)]
    elif enc_class == "cache_maint":
        rn = rng.randrange(31)
        sub = rng.randrange(4)
        base_off = rng.randrange(512, 3584)
        if sub == 0:
            words = [enc_sys(3, 7, 11, 1, rn)]  # DC CVAU
        elif sub == 1:
            words = [enc_sys(3, 7, 5, 1, rn)]  # IC IVAU
        elif sub == 2:
            words = [enc_sys(3, 7, 4, 1, rn)]  # DC ZVA
        else:
            rt_s, rt_l = _pick_distinct_gprs(rng, 2)
            op2, crm, _ = rng.choice(_FUZZ_BARRIER_SPECS[:9])
            cm_crm = rng.choice((4, 5, 11))  # DC ZVA / IC IVAU / DC CVAU
            base_off = rng.randrange(512, 3584, 8)
            words = [
                enc_ldst_pos(3, 0, 0, rn, rt_s),
                enc_sys(3, 7, cm_crm, 1, rn),
                enc_barrier(op2, crm),
                enc_ldst_pos(3, 1, 0, rn, rt_l),
            ]
        arena_regs = [(rn, base_off)]
    else:
        raise ValueError(f"Unknown Memory Encoding Class: {enc_class}")

    return TestCase(
        name=f"fuzz_mem_{idx:05d}_{enc_class}",
        enc_class=enc_class,
        desc=f"fuzz {enc_class} ({len(words)} insns)",
        words=words,
        pre=st,
        pc_align=pc_align,
        uses_mem=True,
        lit_delta=lit_delta,
        lit_val=lit_val,
        arena_regs=arena_regs,
        mem_init=mem_init,
    )


def build_mem_fuzz_corpus(count: int, seed: int = 0xA64_5E18) -> List[TestCase]:
    """Generate `count` deterministic randomized vectors spanning ALL 18 Memory Encoding Classes."""
    if count <= 0:
        return []
    rng = random.Random(seed ^ 0x5E18_0002)
    cases: List[TestCase] = []
    class_order = list(ALL_MEM_CLASSES)
    rng.shuffle(class_order)
    for idx in range(count):
        enc_class = class_order[idx] if idx < len(class_order) else rng.choice(ALL_MEM_CLASSES)
        cases.append(_rand_mem_case_for_class(rng, enc_class, idx))
    return cases


def build_int_fuzz_snippets(
    count: int,
    seed: int = 0xA64_2026,
    min_len: int = 12,
    max_len: int = 48,
) -> List[TestCase]:
    """Generate `count` randomized multi-instruction straight-line integer snippets."""
    if count <= 0:
        return []
    rng = random.Random(seed ^ 0x5A19_0003)
    cases: List[TestCase] = []
    for i in range(count):
        length = rng.randint(min_len, max_len)
        words = [_random_straight_line_word(rng) for _ in range(length)]
        cases.append(
            TestCase(
                name=f"fuzz_int_snip_{i:03d}_{length}",
                enc_class="int_fuzz_snippet",
                desc=f"randomized {length}-insn integer snippet #{i}",
                words=words,
                pre=det_state(rng),
            )
        )
    return cases


def build_mem_fuzz_snippets(
    count: int,
    seed: int = 0xA64_5E18,
    min_len: int = 10,
    max_len: int = 24,
) -> List[TestCase]:
    """Generate `count` randomized multi-instruction memory/atomic/barrier/ALU snippets.

    Reserves X0 (arena+512), X1 (arena+1024), X29 (arena+2048), and SP (arena+1536) as
    fixed 16-byte-aligned scratch-arena base registers so every randomized sequence stays
    strictly in bounds and non-faulting.
    """
    if count <= 0:
        return []
    rng = random.Random(seed ^ 0x5A19_0004)
    base_regs = (0, 1, 31)
    work_regs = list(range(2, 26))  # X2..X25 safe scratch data regs
    even_work = list(range(2, 24, 2))
    cases: List[TestCase] = []

    for i in range(count):
        target_len = rng.randint(min_len, max_len)
        st = det_state(rng)
        words: List[int] = []
        while len(words) < target_len:
            rem = target_len - len(words)
            kind = rng.randrange(9)
            if kind == 0:
                # Scalar unsigned offset load/store
                sz, opc, _, _, _, is_prfm = rng.choice(LDST_SINGLE_OPS)
                rn = rng.choice(base_regs)
                rt = 0 if is_prfm else rng.choice(work_regs)
                imm12 = rng.randint(0, 16)
                words.append(enc_ldst_pos(sz, opc, imm12, rn, rt))
            elif kind == 1:
                # Unscaled load/store within [-64, 64]
                sz, opc, _, _, _, is_prfm = rng.choice(LDST_SINGLE_OPS)
                rn = rng.choice(base_regs)
                rt = 0 if is_prfm else rng.choice(work_regs)
                imm9 = rng.randint(-64, 64)
                words.append(enc_ldst_imm(sz, opc, imm9, 0, rn, rt))
            elif kind == 2:
                # Register pair (off or np, no writeback to keep base fixed)
                mode = rng.choice((0, 2))
                pops = [p for p in PAIR_OPS if not (mode == 0 and p[0] == 1)]
                opc, lbit, _, _, _ = rng.choice(pops)
                rn = rng.choice(base_regs)
                rt, rt2 = rng.sample(work_regs, 2)
                imm7 = rng.randint(-8, 8)
                words.append(enc_ldst_pair(opc, mode, lbit, imm7, rt2, rn, rt))
            elif kind == 3:
                # LDAR / STLR naturally aligned
                sz = rng.randrange(4)
                rn = rng.choice(base_regs)
                rt = rng.choice(work_regs)
                words.append(enc_ldar(sz, rn, rt) if rng.randrange(2) == 0 else enc_stlr(sz, rn, rt))
            elif kind == 4:
                # FEAT_LSE CAS / CASP / LDADD..SWP
                sub = rng.randrange(3)
                rn = rng.choice(base_regs)
                acq, rel = rng.randrange(2), rng.randrange(2)
                if sub == 0:
                    rs, rt = rng.sample(work_regs, 2)
                    words.append(enc_cas(rng.randrange(4), acq, rel, rs, rn, rt))
                elif sub == 1:
                    rs, rt = rng.sample(even_work, 2)
                    words.append(enc_casp(rng.randrange(2), acq, rel, rs, rn, rt))
                else:
                    op_code, _ = rng.choice(ATOMIC_MEM_OPS)
                    rs, rt = rng.sample(work_regs, 2)
                    words.append(enc_atomic_mem(rng.randrange(4), op_code, acq, rel, rs, rn, rt))
            elif kind == 5 and rem >= 4:
                # LL/SC retry block using dedicated scratch regs X26, X27, X28
                sz = rng.randrange(4)
                ord_bit = rng.randrange(2)
                rn = rng.choice(base_regs)
                words.extend(
                    [
                        enc_ldxr(sz, ord_bit, rn, 26),
                        enc_add_sub_imm(1, 0, 0, 0, rng.randint(1, 31), 26, 27),
                        enc_stxr(sz, ord_bit, 28, rn, 27),
                        enc_comp_branch(0, 1, -12, 28),
                    ]
                )
            elif kind == 6:
                # Barrier
                op2, crm, _ = rng.choice(_FUZZ_BARRIER_SPECS[:9])
                words.append(enc_barrier(op2, crm))
            elif kind == 7:
                # EL0 cache maintenance (DC CVAU / IC IVAU / DC ZVA on X29)
                sub = rng.randrange(3)
                if sub == 0:
                    words.append(enc_sys(3, 7, 11, 1, rng.choice((0, 1, 29))))
                elif sub == 1:
                    words.append(enc_sys(3, 7, 5, 1, rng.choice((0, 1, 29))))
                else:
                    words.append(enc_sys(3, 7, 4, 1, 29))
            else:
                # Intervening integer ALU operating strictly on work_regs
                sf = rng.randrange(2)
                rd = rng.choice(work_regs)
                rn_a = rng.choice(work_regs)
                rm_a = rng.choice(work_regs)
                alu = rng.randrange(3)
                if alu == 0:
                    words.append(enc_add_sub_imm(sf, rng.randrange(2), rng.randrange(2), 0, rng.randrange(256), rn_a, rd))
                elif alu == 1:
                    words.append(enc_log_shift(sf, rng.randrange(4), rng.randrange(4), rng.randrange(2), rng.randrange(32), rm_a, rn_a, rd))
                else:
                    words.append(enc_add_sub_shift(sf, rng.randrange(2), rng.randrange(2), rng.randrange(3), rng.randrange(32), rm_a, rn_a, rd))

        cases.append(
            TestCase(
                name=f"fuzz_mem_snip_{i:03d}_{len(words)}",
                enc_class="mem_fuzz_snippet",
                desc=f"randomized {len(words)}-insn memory/atomic/barrier snippet #{i}",
                words=words,
                pre=st,
                uses_mem=True,
                arena_regs=[(0, 512), (1, 1024), (29, 2048), (31, 1536)],
            )
        )
    return cases
