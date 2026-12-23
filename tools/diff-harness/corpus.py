#!/usr/bin/env python3
"""Deterministic A64 Encoding Class encoders and comprehensive Tier 1 test corpus.

Covers every implemented EL0 integer, bitfield, multiply/divide, FEAT_CRC32,
branch, conditional-select, conditional-compare, hint, barrier, and EL0 system
Encoding Class, plus straight-line multi-instruction snippets scaling up to
1,000 instructions.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Tuple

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

    def flags_tuple(self) -> Tuple[bool, bool, bool, bool]:
        return (
            bool((self.flags >> 3) & 1),
            bool((self.flags >> 2) & 1),
            bool((self.flags >> 1) & 1),
            bool(self.flags & 1),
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
                pre=pre if pre is not None else det_state(rng),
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
    # in [63:32], [31:27], [15:14], [12:3] (0xDEAD_BEEF_F800_DFF8, omitting bit 13 FEAT_EBF16
    # FPCR.EBF), identically RAZ/WI on baseline & modern ARMv8/v9 silicon.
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
    # [63:32], [26:8], [6:5] (0xFFFF_FFFF_07FF_FF60), omitting [31:28] which are RW on AArch32-capable
    # cores and RAZ/WI on AArch64-only cores.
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
