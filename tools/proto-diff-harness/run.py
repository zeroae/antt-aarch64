#!/usr/bin/env python3
"""
THROWAWAY PROTOTYPE (wayfinder ticket #11):
Tier 1 Differential Harness validating A64 integer instructions on both
native AArch64 silicon (Cortex-X925 / Cortex-A725) and AnTT evaluation.

Usage:
    python3 tools/proto-diff-harness/run.py
    python3 tools/proto-diff-harness/run.py --demo-mismatch
    python3 tools/proto-diff-harness/run.py --quick
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
MODEL_DIR = HERE / "model"
SCRATCH_DIR = HERE / ".antt"
NATIVE_BIN = SCRATCH_DIR / "native_exec"
CACHE_DIR = SCRATCH_DIR / "diff-cache"
RUN_PROJ_DIR = SCRATCH_DIR / "run-proj"

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

EDGE_VALS_64 = [
    0,
    1,
    2,
    3,
    7,
    31,
    32,
    63,
    64,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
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
    x: List[int]  # 31 elements: x0..x30
    sp: int
    pc: int
    nzcv: int  # 4-bit nibble: bit3=N, bit2=Z, bit1=C, bit0=V

    def flags_tuple(self) -> Tuple[bool, bool, bool, bool]:
        return (
            bool((self.nzcv >> 3) & 1),
            bool((self.nzcv >> 2) & 1),
            bool((self.nzcv >> 1) & 1),
            bool(self.nzcv & 1),
        )

    def flags_str(self) -> str:
        n, z, c, v = self.flags_tuple()
        return f"N={int(n)} Z={int(z)} C={int(c)} V={int(v)} (0x{self.nzcv:x})"


@dataclass
class TestCase:
    name: str
    desc: str
    words: List[int]
    pre: RegState


# ---------------------------------------------------------------------------
# A64 instruction encoders (8 integer classes)
# ---------------------------------------------------------------------------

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


def enc_logical_shift(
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


def enc_move_wide(sf: int, opc: int, hw: int, imm16: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | ((opc & 3) << 29)
        | (0b100101 << 23)
        | ((hw & 3) << 21)
        | ((imm16 & 0xFFFF) << 5)
        | (rd & 31)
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


def enc_dp2src(sf: int, opcode: int, rm: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b11010110 << 21)
        | ((rm & 31) << 16)
        | ((opcode & 63) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_dp3src(sf: int, o0: int, rm: int, ra: int, rn: int, rd: int) -> int:
    return (
        ((sf & 1) << 31)
        | (0b11011 << 24)
        | ((rm & 31) << 16)
        | ((o0 & 1) << 15)
        | ((ra & 31) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


# ---------------------------------------------------------------------------
# Corpus generation
# ---------------------------------------------------------------------------

def rand_reg_state(rng: random.Random) -> RegState:
    x = []
    for _ in range(31):
        if rng.random() < 0.35:
            x.append(rng.choice(EDGE_VALS_64))
        else:
            x.append(rng.getrandbits(64))
    sp = rng.choice(EDGE_VALS_64) if rng.random() < 0.3 else rng.getrandbits(64)
    pc = (rng.getrandbits(48) & ~3) | 0x1000
    nzcv = rng.randrange(16)
    return RegState(x=x, sp=sp, pc=pc, nzcv=nzcv)


def random_a64_word(rng: random.Random) -> Tuple[int, str]:
    cls = rng.randrange(8)
    sf = rng.randrange(2)
    w = "X" if sf else "W"
    rd = rng.randrange(32)
    rn = rng.randrange(32)
    rm = rng.randrange(32)

    if cls == 0:  # Add/Sub imm
        op = rng.randrange(2)
        s = rng.randrange(2)
        sh = rng.randrange(2)
        imm12 = rng.choice([0, 1, 0xFFF, rng.randrange(4096)])
        mn = ("SUB" if op else "ADD") + ("S" if s else "")
        return enc_add_sub_imm(sf, op, s, sh, imm12, rn, rd), f"{mn}({w}) imm={imm12:#x} sh={sh} rn={rn} rd={rd}"
    elif cls == 1:  # Add/Sub shifted reg
        op = rng.randrange(2)
        s = rng.randrange(2)
        shift = rng.randrange(3)  # 0=LSL, 1=LSR, 2=ASR
        imm6 = rng.randrange(64 if sf else 32)
        mn = ("SUB" if op else "ADD") + ("S" if s else "")
        return enc_add_sub_shift(sf, op, s, shift, imm6, rm, rn, rd), f"{mn}({w}) sh={shift}#{imm6} rm={rm} rn={rn} rd={rd}"
    elif cls == 2:  # Add/Sub carry
        op = rng.randrange(2)
        s = rng.randrange(2)
        mn = ("SBC" if op else "ADC") + ("S" if s else "")
        return enc_add_sub_carry(sf, op, s, rm, rn, rd), f"{mn}({w}) rm={rm} rn={rn} rd={rd}"
    elif cls == 3:  # Logical shifted reg
        opc = rng.randrange(4)
        shift = rng.randrange(4)
        nbit = rng.randrange(2)
        imm6 = rng.randrange(64 if sf else 32)
        names = ["AND", "ORR", "EOR", "ANDS"] if nbit == 0 else ["BIC", "ORN", "EON", "BICS"]
        return enc_logical_shift(sf, opc, shift, nbit, imm6, rm, rn, rd), f"{names[opc]}({w}) sh={shift}#{imm6} rm={rm} rn={rn} rd={rd}"
    elif cls == 4:  # Move wide
        opc = rng.choice([0, 2, 3])
        hw = rng.randrange(4 if sf else 2)
        imm16 = rng.choice([0, 1, 0xFFFF, rng.randrange(65536)])
        mn = {0: "MOVN", 2: "MOVZ", 3: "MOVK"}[opc]
        return enc_move_wide(sf, opc, hw, imm16, rd), f"{mn}({w}) imm={imm16:#x} lsl#{hw*16} rd={rd}"
    elif cls == 5:  # Cond select
        op = rng.randrange(2)
        op2 = rng.randrange(2)
        cnd = rng.randrange(16)
        mn = {(0, 0): "CSEL", (0, 1): "CSINC", (1, 0): "CSINV", (1, 1): "CSNEG"}[(op, op2)]
        return enc_cond_select(sf, op, rm, cnd, op2, rn, rd), f"{mn}({w}) cond={cnd} rm={rm} rn={rn} rd={rd}"
    elif cls == 6:  # DP2Src
        opcode = rng.choice([2, 3, 8, 9, 10, 11])
        mn = {2: "UDIV", 3: "SDIV", 8: "LSLV", 9: "LSRV", 10: "ASRV", 11: "RORV"}[opcode]
        return enc_dp2src(sf, opcode, rm, rn, rd), f"{mn}({w}) rm={rm} rn={rn} rd={rd}"
    else:  # DP3Src
        o0 = rng.randrange(2)
        ra = rng.randrange(32)
        mn = "MSUB" if o0 else "MADD"
        return enc_dp3src(sf, o0, rm, ra, rn, rd), f"{mn}({w}) rm={rm} ra={ra} rn={rn} rd={rd}"


def build_targeted_cases(rng: random.Random) -> List[TestCase]:
    cases: List[TestCase] = []

    def add(desc: str, word: int, pre: RegState) -> None:
        cases.append(TestCase(name=f"edge_{len(cases)}", desc=desc, words=[word], pre=pre))

    # 1. Signed overflow & unsigned carry boundaries on ADDS/SUBS (64 & 32-bit)
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        smin = (1 << 63) if sf else (1 << 31)
        smax = smin - 1
        pairs = [
            (0, 0),
            (0, 1),
            (mx, 1),
            (mx, mx),
            (smax, 1),
            (smin, 1),
            (smin, smin),
            (0, smin),
        ]
        for a, b in pairs:
            for op in (0, 1):
                st = rand_reg_state(rng)
                st.x[1] = a | (0xDEAD_BEEF_0000_0000 if sf == 0 else 0)
                st.x[2] = b | (0xCAFE_BABE_0000_0000 if sf == 0 else 0)
                st.x[0] = 0xFFFF_FFFF_FFFF_FFFF  # Verify 32-bit zero-extension!
                add(
                    f"{'SUBS' if op else 'ADDS'}({'X' if sf else 'W'}) {a:#x}, {b:#x}",
                    enc_add_sub_shift(sf, op, 1, 0, 0, 2, 1, 0),
                    st,
                )

    # 2. SP vs XZR on ADD/ADDS/SUB/SUBS (imm)
    for s in (0, 1):
        for op in (0, 1):
            st = rand_reg_state(rng)
            st.sp = 0xDEAD_BEEF_1234_5679  # Deliberately unaligned SP!
            add(
                f"{'SUB' if op else 'ADD'}{'S' if s else ''} (imm) Rd=31 Rn=31",
                enc_add_sub_imm(1, op, s, 1, 0xABC, 31, 31),
                st,
            )

    # 3. ADC/ADCS/SBC/SBCS with C=0 and C=1 on borrow/carry wraparound
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        for op in (0, 1):
            for cin in (0, 1):
                st = rand_reg_state(rng)
                st.x[3] = mx if op == 0 else 0
                st.x[4] = 0
                st.nzcv = (cin << 1) | 0b1101
                add(
                    f"{'SBCS' if op else 'ADCS'}({'X' if sf else 'W'}) cin={cin}",
                    enc_add_sub_carry(sf, op, 1, 4, 3, 5),
                    st,
                )

    # 4. All 16 CSEL/CSNEG conditions including AL (14) and NV (15)
    for cnd in range(16):
        st = rand_reg_state(rng)
        st.nzcv = cnd  # Exercises varied NZCV patterns
        add(
            f"CSNEG cond={cnd} nzcv={cnd:#x}",
            enc_cond_select(1, 1, 7, cnd, 1, 6, 8),
            st,
        )

    # 5. SDIV / UDIV edge cases: div by 0, INT_MIN / -1, negative truncation toward zero
    for sf in (0, 1):
        mx = MASK64 if sf else MASK32
        smin = (1 << 63) if sf else (1 << 31)
        for opcode, label in ((2, "UDIV"), (3, "SDIV")):
            for num, den in [(12345, 0), (smin, mx), (mx, 2), ((mx - 6) & mx, 3), (7, (mx - 2) & mx)]:
                st = rand_reg_state(rng)
                st.x[10] = num
                st.x[11] = den
                st.x[12] = 0xFFFF_FFFF_FFFF_FFFF
                add(f"{label}({'X' if sf else 'W'}) {num:#x}/{den:#x}", enc_dp2src(sf, opcode, 11, 10, 12), st)

    # 6. MOVK 32-bit zero-extension + 64-bit lane preserve
    for sf in (0, 1):
        for hw in range(4 if sf else 2):
            st = rand_reg_state(rng)
            st.x[15] = 0xFEDC_BA98_7654_3210
            add(f"MOVK({'X' if sf else 'W'}) hw={hw}", enc_move_wide(sf, 3, hw, 0x1357, 15), st)

    # 7. ANDS/BICS clearing C and V flags
    st = rand_reg_state(rng)
    st.nzcv = 0xF
    add("BICS clears C and V", enc_logical_shift(1, 3, 3, 1, 17, 19, 18, 20), st)

    return cases


def build_corpus(total: int, seed: int) -> List[TestCase]:
    rng = random.Random(seed)
    cases = build_targeted_cases(rng)
    while len(cases) < total:
        w, desc = random_a64_word(rng)
        cases.append(TestCase(name=f"rnd_{len(cases)}", desc=desc, words=[w], pre=rand_reg_state(rng)))
    return cases[:total]


def build_snippet_case(length: int, seed: int) -> TestCase:
    rng = random.Random(seed + length * 97)
    words = [random_a64_word(rng)[0] for _ in range(length)]
    return TestCase(name=f"snip_{length}", desc=f"{length}-insn straight-line snippet", words=words, pre=rand_reg_state(rng))


# ---------------------------------------------------------------------------
# Environment / native binary resolution
# ---------------------------------------------------------------------------

def resolve_antt_binary() -> Tuple[Path, Path]:
    """Resolve the native @zeroae/antt binary and its lib directory once."""
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin and Path(env_bin).is_file():
        antt_bin = Path(env_bin).resolve()
        # Try to find lib dir via `npx` or sibling package
        lib_candidate = antt_bin.parent.parent.parent / "antt" / "lib"
        if lib_candidate.is_dir():
            return antt_bin, lib_candidate

    # Fast check: existing symlink in model/.antt/lib or repo aarch64/.antt/lib
    for sym in (MODEL_DIR / ".antt" / "lib", HERE.parent.parent / "aarch64" / ".antt" / "lib"):
        if sym.is_symlink() or sym.is_dir():
            lib_dir = sym.resolve()
            bin_candidate = lib_dir.parent.parent / "antt-linux-arm64" / "bin" / "antt"
            if bin_candidate.is_file():
                return bin_candidate, lib_dir

    # Fallback: ask `npx -y @zeroae/antt home` ONCE
    out = subprocess.check_output(["npx", "-y", "@zeroae/antt", "home"], text=True).strip()
    antt_home = Path(out).resolve()
    antt_bin = antt_home.parent / "antt-linux-arm64" / "bin" / "antt"
    if not antt_bin.is_file():
        raise RuntimeError(f"Could not locate native antt binary at {antt_bin}")
    return antt_bin, antt_home / "lib"


def ensure_native_exec() -> Path:
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    src_c = HERE / "native_exec.c"
    src_s = HERE / "trampoline.S"
    need_build = (
        not NATIVE_BIN.exists()
        or NATIVE_BIN.stat().st_mtime < src_c.stat().st_mtime
        or NATIVE_BIN.stat().st_mtime < src_s.stat().st_mtime
    )
    if need_build:
        subprocess.check_call(
            ["gcc", "-O2", "-Wall", "-Wextra", "-o", str(NATIVE_BIN), str(src_c), str(src_s)]
        )
    return NATIVE_BIN


def ensure_model_links(lib_dir: Path) -> None:
    model_antt = MODEL_DIR / ".antt"
    model_antt.mkdir(parents=True, exist_ok=True)
    link = model_antt / "lib"
    if not link.exists() or link.resolve() != lib_dir:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(lib_dir)


# ---------------------------------------------------------------------------
# Native silicon execution
# ---------------------------------------------------------------------------

def run_native_batch(
    cases: Sequence[TestCase], cpu_pin: Optional[int] = None
) -> Tuple[List[RegState], float]:
    lines = []
    for c in cases:
        parts = [str(len(c.words))]
        parts.extend(f"{w:08x}" for w in c.words)
        parts.extend(f"{v:x}" for v in c.pre.x)
        parts.append(f"{c.pre.sp:x}")
        parts.append(f"{c.pre.pc:x}")
        parts.append(f"{c.pre.nzcv:x}")
        lines.append(" ".join(parts))
    payload = "\n".join(lines) + "\n"

    cmd = [str(NATIVE_BIN)]
    if cpu_pin is not None and shutil.which("taskset"):
        cmd = ["taskset", "-c", str(cpu_pin)] + cmd

    t0 = time.perf_counter()
    res = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=True)
    dt = time.perf_counter() - t0

    outs: List[RegState] = []
    for line in res.stdout.strip().splitlines():
        toks = line.split()
        if len(toks) != 34:
            raise RuntimeError(f"Unexpected native_exec output tokens ({len(toks)}): {line}")
        xs = [int(toks[i], 16) for i in range(31)]
        sp = int(toks[31], 16)
        pc = int(toks[32], 16)
        nzcv = int(toks[33], 16)
        outs.append(RegState(x=xs, sp=sp, pc=pc, nzcv=nzcv))
    if len(outs) != len(cases):
        raise RuntimeError(f"Expected {len(cases)} outputs, got {len(outs)}")
    return outs, dt


# ---------------------------------------------------------------------------
# AnTT code generation & parsing
# ---------------------------------------------------------------------------

def fmt_bool(b: bool) -> str:
    return "true" if b else "false"


def fmt_user_regs(st: RegState) -> str:
    n, z, c, v = st.flags_tuple()
    fields = [f"x{i} = {st.x[i]}" for i in range(31)]
    fields.append(f"sp = {st.sp}")
    fields.append(f"pc = {st.pc}")
    fields.append(
        f"flags = record {{ n = {fmt_bool(n)}; z = {fmt_bool(z)}; c = {fmt_bool(c)}; v = {fmt_bool(v)} }}"
    )
    return "record { " + "; ".join(fields) + " }"


def fmt_word_list(words: Sequence[int]) -> str:
    if not words:
        return "[]"
    return "[ " + ", ".join(str(w) for w in words) + " ]"


def setup_run_project(lib_dir: Path, shard_names: Sequence[str], include_nf: bool = False) -> Path:
    if RUN_PROJ_DIR.exists():
        shutil.rmtree(RUN_PROJ_DIR)
    src_dir = RUN_PROJ_DIR / "Run"
    src_dir.mkdir(parents=True)

    proj = {
        "name": "DiffRun",
        "src": "Run",
        "mounts": {
            "std": ".antt/lib",
            "native": ".antt/lib/native",
            "ProtoA64": str(MODEL_DIR),
        },
        "native-extensions": ["nat"],
    }
    (RUN_PROJ_DIR / "antt-project.json").write_text(json.dumps(proj, indent=2) + "\n")
    (RUN_PROJ_DIR / ".antt").mkdir(parents=True, exist_ok=True)
    (RUN_PROJ_DIR / ".antt" / "lib").symlink_to(lib_dir)

    lib_lines = ["-- Generated Differential Harness batch root"]
    for name in shard_names:
        lib_lines.append(f"pub mod {name}")
    if shard_names:
        lib_lines.append("pub mod All")
    if include_nf:
        lib_lines.append("pub mod NfBatch")
    (src_dir / "Lib.antt").write_text("\n".join(lib_lines) + "\n")
    return src_dir


def emit_refl_shards(
    src_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    num_shards: int,
) -> List[str]:
    shard_names = [f"S{i}" for i in range(num_shards)]
    buckets: List[List[int]] = [[] for _ in range(num_shards)]
    for idx in range(len(cases)):
        buckets[idx % num_shards].append(idx)

    header = (
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n"
        "from ProtoA64.Exec use runSnap, snapOk\n"
        "from ProtoA64.Unfold use intBundle\n\n"
    )
    for s_idx, idxs in enumerate(buckets):
        lines = [header]
        for idx in idxs:
            c = cases[idx]
            exp = expected[idx]
            lines.append(
                f"t{idx} : runSnap {fmt_word_list(c.words)} ({fmt_user_regs(c.pre)}) ≡ snapOk ({fmt_user_regs(exp)})\n"
                f"unfolding intBundle\n"
                f"t{idx} = refl\n\n"
            )
        lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"S{s_idx}.antt").write_text("".join(lines))

    all_lines = ["from std.List use List, [], ◌∷◌"]
    all_lines.extend(f"from DiffRun.S{i} use done as d{i}" for i in range(num_shards))
    all_lines.append("")
    all_lines.append("pub allDone : List (Unit {0})")
    all_lines.append("allDone = [ " + ", ".join(f"d{i}" for i in range(num_shards)) + " ]")
    (src_dir / "All.antt").write_text("\n".join(all_lines) + "\n")
    return shard_names


def emit_nf_module(src_dir: Path, cases: Sequence[TestCase], mod_name: str = "NfBatch") -> Path:
    lines = [
        "from std.Bool use false, true\n",
        "from std.List use List, [], ◌∷◌\n",
        "from ProtoA64.Exec use SnapOutcome, runSnap\n\n",
        "pub results : List SnapOutcome\n",
        "results = [\n",
    ]
    for i, c in enumerate(cases):
        sep = "," if i + 1 < len(cases) else ""
        lines.append(f"  runSnap {fmt_word_list(c.words)} ({fmt_user_regs(c.pre)}){sep}\n")
    lines.append("]\n")
    out = src_dir / f"{mod_name}.antt"
    out.write_text("".join(lines))
    return out


def parse_user_regs_from_nf(text: str) -> List[RegState]:
    """Parse `snapOk (record { x0 = ...; flags = record { n = ... } })` items from `antt nf --whole`."""
    # Extract each `snapOk` payload in order
    states: List[RegState] = []
    # Match each UserRegs record body containing x0..x30, sp, pc, flags
    pat = re.compile(
        r"snapOk\s*\(\s*record\s*\{([^}]+flags\s*=\s*record\s*\{[^}]+\}[^}]*)\}\s*\)"
        r"|snapOk\s+record\s*\{([^}]+flags\s*=\s*record\s*\{[^}]+\}[^}]*)\}",
        re.DOTALL,
    )
    for m in pat.finditer(text):
        body = m.group(1) or m.group(2)
        xs = [0] * 31
        for i in range(31):
            rm = re.search(rf"\bx{i}\s*=\s*(\d+)", body)
            if not rm:
                raise RuntimeError(f"Missing x{i} in nf output: {body[:200]}")
            xs[i] = int(rm.group(1))
        sp = int(re.search(r"\bsp\s*=\s*(\d+)", body).group(1))
        pc = int(re.search(r"\bpc\s*=\s*(\d+)", body).group(1))
        fm = re.search(r"flags\s*=\s*record\s*\{([^}]+)\}", body)
        fbody = fm.group(1)
        nb = re.search(r"\bn\s*=\s*(true|false)", fbody).group(1) == "true"
        zb = re.search(r"\bz\s*=\s*(true|false)", fbody).group(1) == "true"
        cb = re.search(r"\bc\s*=\s*(true|false)", fbody).group(1) == "true"
        vb = re.search(r"\bv\s*=\s*(true|false)", fbody).group(1) == "true"
        nzcv = (int(nb) << 3) | (int(zb) << 2) | (int(cb) << 1) | int(vb)
        states.append(RegState(x=xs, sp=sp, pc=pc, nzcv=nzcv))
    return states


def format_state_diff(case: TestCase, silicon: RegState, model: RegState) -> str:
    lines = [
        f"  Case `{case.name}`: {case.desc}",
        f"  Words : {' '.join(f'0x{w:08x}' for w in case.words)}",
    ]
    diffs = 0
    for i in range(31):
        if silicon.x[i] != model.x[i]:
            diffs += 1
            lines.append(
                f"    x{i:<2d}   : silicon = 0x{silicon.x[i]:016x}   model = 0x{model.x[i]:016x}   "
                f"(pre = 0x{case.pre.x[i]:016x})"
            )
    if silicon.sp != model.sp:
        diffs += 1
        lines.append(
            f"    sp    : silicon = 0x{silicon.sp:016x}   model = 0x{model.sp:016x}   "
            f"(pre = 0x{case.pre.sp:016x})"
        )
    if silicon.pc != model.pc:
        diffs += 1
        lines.append(
            f"    pc    : silicon = 0x{silicon.pc:016x}   model = 0x{model.pc:016x}   "
            f"(pre = 0x{case.pre.pc:016x})"
        )
    if silicon.nzcv != model.nzcv:
        diffs += 1
        lines.append(
            f"    NZCV  : silicon = {silicon.flags_str()}   model = {model.flags_str()}   "
            f"(pre = {case.pre.flags_str()})"
        )
    if diffs == 0:
        lines.append("    (no architectural differences)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# AnTT runners & telemetry
# ---------------------------------------------------------------------------

def antt_env() -> Dict[str, str]:
    env = os.environ.copy()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    env["ANTT_CACHE_DIR"] = str(CACHE_DIR)
    env["TERM"] = "dumb"
    return env


def run_sharded_check(
    antt_bin: Path,
    lib_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    num_shards: int,
    jobs: int,
) -> Tuple[int, float, str]:
    shard_names = [f"S{i}" for i in range(num_shards)]
    src_dir = setup_run_project(lib_dir, shard_names)
    emit_refl_shards(src_dir, cases, expected, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/All.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def run_nf_batch(
    antt_bin: Path, lib_dir: Path, cases: Sequence[TestCase]
) -> Tuple[int, float, List[RegState], int, str]:
    src_dir = setup_run_project(lib_dir, [], include_nf=True)
    emit_nf_module(src_dir, cases, "NfBatch")

    cmd = [str(antt_bin), "nf", "--whole", "Run/NfBatch.antt", "results"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    parsed = parse_user_regs_from_nf(res.stdout) if res.returncode == 0 else []
    return res.returncode, dt, parsed, len(res.stdout.encode("utf-8")), res.stderr


def run_report_single(
    antt_bin: Path, lib_dir: Path, case: TestCase, expected: RegState
) -> Tuple[int, float, str]:
    src_dir = setup_run_project(lib_dir, ["S0"])
    emit_refl_shards(src_dir, [case], [expected], 1)

    cmd = [str(antt_bin), "report", "Run/S0.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def triage_failures(
    antt_bin: Path,
    lib_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    check_output: str,
) -> None:
    failed_ids = sorted({int(m) for m in re.findall(r"in `t(\d+)`", check_output)})
    print(f"\n  [Triage] `antt check` flagged {len(failed_ids)} failing declaration(s): {['t'+str(i) for i in failed_ids]}")
    if not failed_ids:
        print("  [Triage] Could not extract declaration IDs; raw output:\n" + check_output[:800])
        return
    sub_cases = [cases[i] for i in failed_ids]
    rc, dt, model_states, _, err = run_nf_batch(antt_bin, lib_dir, sub_cases)
    if rc != 0 or len(model_states) != len(sub_cases):
        print(f"  [Triage] `antt nf` failed (rc={rc}): {err}")
        return
    print(f"  [Triage] `antt nf --whole` reduced {len(sub_cases)} failing case(s) in {dt*1000:.1f} ms:")
    for case_idx, m_state in zip(failed_ids, model_states):
        print(format_state_diff(cases[case_idx], expected[case_idx], m_state))


# ---------------------------------------------------------------------------
# Main driver
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 1 AArch64 Differential Harness prototype (#11)")
    ap.add_argument("--seed", type=int, default=20261223, help="PRNG seed")
    ap.add_argument("--quick", action="store_true", help="Smaller batch sizes for fast smoke check")
    ap.add_argument("--demo-mismatch", action="store_true", help="Also run injected-bug failure triage demo")
    args = ap.parse_args()

    print("=== Tier 1 AArch64 Differential Harness Prototype (#11) ===")
    antt_bin, lib_dir = resolve_antt_binary()
    ensure_model_links(lib_dir)
    ensure_native_exec()
    ver = subprocess.check_output([str(antt_bin), "--version"], text=True).strip()
    print(f"AnTT binary : {antt_bin}")
    print(f"AnTT version: {ver}")
    print(f"Cache dir   : {CACHE_DIR}")

    # 0. Warm-cache ProtoA64 model (measure cold -> warm once)
    if CACHE_DIR.exists():
        shutil.rmtree(CACHE_DIR)
    t0 = time.perf_counter()
    subprocess.check_call(
        [str(antt_bin), "check", "-j", "8", "ProtoA64"],
        cwd=MODEL_DIR,
        env=antt_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cold_model_s = time.perf_counter() - t0
    print(f"Cold check of ProtoA64 + std + native: {cold_model_s*1000:.1f} ms\n")

    # 1. Native silicon execution & X925 vs A725 cross-check
    max_n = 500 if args.quick else 2000
    corpus = build_corpus(max_n, args.seed)
    print(f"--- 1. Native Silicon Execution ({max_n} A64 integer cases across 8 classes) ---")
    out_x925, dt_x925 = run_native_batch(corpus, cpu_pin=5)  # Cortex-X925 (0xd85)
    out_a725, dt_a725 = run_native_batch(corpus, cpu_pin=0)  # Cortex-A725 (0xd87)
    core_diffs = sum(1 for a, b in zip(out_x925, out_a725) if a != b)
    print(f"  Cortex-X925 (cpu 5): {dt_x925*1000:.2f} ms ({max_n / dt_x925:,.0f} cases/s)")
    print(f"  Cortex-A725 (cpu 0): {dt_a725*1000:.2f} ms ({max_n / dt_a725:,.0f} cases/s)")
    print(f"  X925 vs A725 architectural mismatches: {core_diffs} / {max_n}\n")
    if core_diffs != 0:
        return 1

    # 2. Sharded `antt check` (bare `refl`) throughput sweep
    print("--- 2. Sharded `antt check --no-advice` (bare `refl`, isolated per-case 50M-step budget) ---")
    sweep = (
        [(100, 1, 1), (100, 4, 4), (500, 8, 8)]
        if args.quick
        else [
            (100, 1, 1),
            (500, 1, 1),
            (500, 8, 8),
            (1000, 8, 8),
            (2000, 1, 1),
            (2000, 4, 4),
            (2000, 8, 8),
            (2000, 16, 16),
        ]
    )
    print(f"  {'Cases':>6} {'Shards':>6} {'Jobs':>4} {'Wall (ms)':>10} {'ms/case':>9} {'Cases/s':>10} {'Status':>8}")
    for n, shards, jobs in sweep:
        rc, dt, out = run_sharded_check(antt_bin, lib_dir, corpus[:n], out_x925[:n], shards, jobs)
        status = "PASS" if rc == 0 else f"FAIL({rc})"
        print(
            f"  {n:6d} {shards:6d} {jobs:4d} {dt*1000:10.1f} {dt*1000/n:9.3f} {n/dt:10,.0f} {status:>8}"
        )
        if rc != 0:
            triage_failures(antt_bin, lib_dir, corpus[:n], out_x925[:n], out)
            return 1
    print()

    # 3. Batched `antt nf --whole` (zero unfold bundle) throughput sweep
    print("--- 3. Batched `antt nf --whole` (single List, no `unfolding` bundle required) ---")
    nf_sizes = [50, 200] if args.quick else [50, 200, 500, 1000]
    print(f"  {'Cases':>6} {'Wall (ms)':>10} {'ms/case':>9} {'Cases/s':>10} {'Stdout KiB':>11} {'Diffs':>6}")
    for n in nf_sizes:
        rc, dt, parsed, nbytes, err = run_nf_batch(antt_bin, lib_dir, corpus[:n])
        if rc != 0:
            print(f"  {n:6d} FAILED (rc={rc}): {err[:200]}")
            return 1
        diffs = sum(1 for a, b in zip(out_x925[:n], parsed) if a != b)
        print(
            f"  {n:6d} {dt*1000:10.1f} {dt*1000/n:9.3f} {n/dt:10,.0f} {nbytes/1024:11.1f} {diffs:6d}"
        )
        if diffs != 0:
            for idx, (s, m) in enumerate(zip(out_x925[:n], parsed)):
                if s != m:
                    print(format_state_diff(corpus[idx], s, m))
                    break
            return 1
    print()

    # 4. Multi-instruction snippet step-limit scaling (`antt report`)
    print("--- 4. Multi-Instruction Snippet Step-Limit Scaling (`antt report`, 50M-step limit) ---")
    snip_lens = [1, 10, 50, 100] if args.quick else [1, 10, 50, 100, 250, 500, 1000]
    print(
        f"  {'Insns':>6} {'Wall (ms)':>10} {'E steps':>9} {'K steps':>10} {'K/insn':>8} "
        f"{'% of 50M':>9} {'Peak K':>10} {'K µs':>9} {'Status':>8}"
    )
    for k in snip_lens:
        scase = build_snippet_case(k, args.seed)
        sexp, _ = run_native_batch([scase], cpu_pin=5)
        rc, dt, rep = run_report_single(antt_bin, lib_dir, scase, sexp[0])
        e_steps = k_steps = k_per = pct = peak_k = k_us = "?"
        try:
            data = json.loads(rep)
            c = data["counters"]
            es = int(c["elab_steps"])
            ks = int(c["kernel_steps"])
            pk = int(c["kernel_peak_bytes"])
            ku = int(c["kernel_micros"])
            e_steps = f"{es:,}"
            k_steps = f"{ks:,}"
            k_per = f"{ks / k:.1f}"
            pct = f"{ks / 50_000_000 * 100:.4f}%"
            peak_k = f"{pk / 1024:.1f} KiB" if pk < 1024 * 1024 else f"{pk / (1024 * 1024):.2f} MiB"
            k_us = f"{ku:,}"
        except Exception:
            pass
        status = "PASS" if rc == 0 else f"FAIL({rc})"
        print(
            f"  {k:6d} {dt*1000:10.1f} {e_steps:>9} {k_steps:>10} {k_per:>8} "
            f"{pct:>9} {peak_k:>10} {k_us:>9} {status:>8}"
        )
        if rc != 0:
            print(rep[-400:])
            return 1
    print()

    # 5. Failure-triage & register/flag diff ergonomics demo
    if args.demo_mismatch or True:
        print("--- 5. Failure-Triage & Register/Flag Comparison Ergonomics (Injected Mismatch Demo) ---")
        demo_cases = corpus[:64]
        demo_exp = [RegState(list(s.x), s.sp, s.pc, s.nzcv) for s in out_x925[:64]]
        # Inject two deliberate mismatches: (a) flip C flag on case 7, (b) corrupt x0 on case 33
        demo_exp[7].nzcv ^= 0b0010  # Flip C flag
        demo_exp[33].x[0] ^= 0x100000000  # Flip bit 32 of x0
        rc, dt, out = run_sharded_check(antt_bin, lib_dir, demo_cases, demo_exp, 4, 4)
        print(f"  Injected 2 mismatches into 64-case batch -> `antt check` exited {rc} in {dt*1000:.1f} ms")
        # Show first TypeMismatch snippet from AnTT
        mm_lines = [ln for ln in out.splitlines() if "TypeMismatch" in ln or "differ" in ln or "in `t" in ln]
        print("  Raw AnTT diagnostic excerpt:")
        for ln in mm_lines[:6]:
            print("    " + ln)
        triage_failures(antt_bin, lib_dir, demo_cases, demo_exp, out)

    print("\n=== ALL PROTOTYPE VALIDATIONS PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
