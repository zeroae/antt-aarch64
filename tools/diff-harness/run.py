#!/usr/bin/env python3
"""Production Tier 1 native AArch64 Differential Harness for AArch64 AnTT model.

Executes deterministic vectors across all implemented EL0 A64 Encoding Classes
(25 integer/branch/system classes via `AArch64.Proofs.Unfold.Int` and 18
load/store, pair, exclusive, ordered, FEAT_LSE atomic, barrier, and EL0
cache-maintenance classes via `AArch64.Proofs.Unfold.Mem`) plus multi-instruction
snippets up to 1,000 instructions on native AArch64 Linux silicon (W^X JIT +
zero-reserved-GPR `fmov d0, x0` trampoline + isolated guard-paged scratch arena)
and verifies exact register and modified-memory-byte equality against
`AArch64.Isa.instructionCycle` via sharded `antt check -j N --no-advice` (`refl`)
with a warm `ANTT_CACHE_DIR` and minimal `antt nf --whole` failure dumps.

Usage:
    python3 tools/diff-harness/run.py                 # full int+mem classes + snippets + benchmark
    python3 tools/diff-harness/run.py --ci            # CI gate (full int+mem + 1000-insn + inject-failure)
    python3 tools/diff-harness/run.py --quick         # fast smoke run
    python3 tools/diff-harness/run.py --inject-failure  # verify non-zero exit + nf dump
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
AARCH64_DIR = REPO_ROOT / "aarch64"
SCRATCH_DIR = HERE / ".antt"
NATIVE_BIN = SCRATCH_DIR / "native_exec"
RUN_PROJ_DIR = SCRATCH_DIR / "run-proj"
DEFAULT_CACHE_DIR = REPO_ROOT / ".antt-cache" / "diff-harness"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from corpus import (  # noqa: E402
    ALL_EL0_CLASSES,
    ALL_MEM_CLASSES,
    MASK64,
    RegState,
    TestCase,
    build_class_corpus,
    build_mem_corpus,
    build_mem_snippet_case,
    build_snippet_case,
)

MemDiff = List[Tuple[int, int]]
MemExpected = Tuple[RegState, MemDiff]

# ---------------------------------------------------------------------------
# Direct @zeroae/antt binary & warm cache resolution
# ---------------------------------------------------------------------------

def resolve_antt_binary() -> Tuple[Path, Path]:
    """Resolve the direct native `@zeroae/antt` binary and its std/native lib directory."""
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin is not None:
        p = Path(env_bin)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(
                f"ANTT_BIN={env_bin!r} does not exist or is not executable"
            )
        antt_bin = p.resolve()
        try:
            home_out = subprocess.check_output([str(antt_bin), "home"], text=True).strip()
            if home_out:
                home_lib = Path(home_out).resolve() / "lib"
                if home_lib.is_dir():
                    return antt_bin, home_lib
        except (subprocess.SubprocessError, OSError):
            pass
        for cand in (
            antt_bin.parent.parent.parent / "antt" / "lib",
            AARCH64_DIR / ".antt" / "lib",
        ):
            if cand.is_dir():
                return antt_bin, cand.resolve()
        raise RuntimeError(
            f"Could not locate AnTT std/native lib directory for ANTT_BIN={antt_bin}"
        )

    for sym in (AARCH64_DIR / ".antt" / "lib", RUN_PROJ_DIR / ".antt" / "lib"):
        if sym.is_symlink() or sym.is_dir():
            lib_dir = sym.resolve()
            bin_candidate = lib_dir.parent.parent / "antt-linux-arm64" / "bin" / "antt"
            if bin_candidate.is_file():
                return bin_candidate, lib_dir

    out = subprocess.check_output(["npx", "-y", "@zeroae/antt", "home"], text=True).strip()
    antt_home = Path(out).resolve()
    antt_bin = antt_home.parent / "antt-linux-arm64" / "bin" / "antt"
    if not antt_bin.is_file():
        raise RuntimeError(f"Could not locate native antt binary at {antt_bin}")
    return antt_bin, antt_home / "lib"


def ensure_lib_symlink(proj_dir: Path, lib_dir: Path) -> None:
    dot_antt = proj_dir / ".antt"
    dot_antt.mkdir(parents=True, exist_ok=True)
    link = dot_antt / "lib"
    if not link.exists() or link.resolve() != lib_dir:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(lib_dir)


def resolve_cache_dir() -> Path:
    env_cache = os.environ.get("ANTT_CACHE_DIR")
    if env_cache:
        p = Path(env_cache).resolve()
    else:
        p = DEFAULT_CACHE_DIR.resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def antt_env(cache_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["ANTT_CACHE_DIR"] = str(cache_dir)
    env["TERM"] = "dumb"
    return env


# ---------------------------------------------------------------------------
# Native W^X JIT compilation & execution
# ---------------------------------------------------------------------------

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
            ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(NATIVE_BIN), str(src_c), str(src_s)]
        )
    return NATIVE_BIN


def _exec_native(cases: Sequence[TestCase]) -> Tuple[List[MemExpected], float]:
    """Execute `cases` natively on AArch64 silicon; updates each case's exact runtime
    `pre.pc`, indirect branch register, scratch `arena_base`, `host_dczid`, and bound
    arena registers (`pre.x[r]` / `pre.sp`) to match real hardware addresses."""
    lines: List[str] = []
    for c in cases:
        parts = [str(len(c.words))]
        parts.extend(f"{w:08x}" for w in c.words)
        parts.extend([str(c.branch_delta), str(c.patch_reg), str(c.pc_align)])
        parts.extend(
            [
                f"{c.pre.flags & 0xF:x}",
                f"{c.pre.sp:x}",
                f"{c.pre.tpidr_el0:x}",
                f"{c.pre.fpcr:x}",
                f"{c.pre.fpsr:x}",
            ]
        )
        parts.extend(f"{v:x}" for v in c.pre.x)
        if c.uses_mem:
            parts.extend(["M", str(c.lit_delta), f"{c.lit_val:x}", str(len(c.arena_regs))])
            for reg_idx, off in c.arena_regs:
                parts.extend([str(reg_idx), str(off)])
            parts.append(str(len(c.mem_init)))
            for off, bval in c.mem_init:
                parts.extend([str(off), f"{bval & 0xFF:x}"])
        lines.append(" ".join(parts))
    payload = "\n".join(lines) + "\n"

    t0 = time.perf_counter()
    res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True)
    dt = time.perf_counter() - t0
    if res.returncode != 0:
        err = res.stderr.strip()
        raise RuntimeError(
            f"native_exec failed with exit code {res.returncode}"
            + (f": {err}" if err else "")
        )

    raw_lines = res.stdout.strip().splitlines()
    if len(raw_lines) != len(cases):
        raise RuntimeError(f"Expected {len(cases)} native outputs, got {len(raw_lines)}")

    outs: List[MemExpected] = []
    for c, line in zip(cases, raw_lines):
        toks = line.split()
        if not c.uses_mem:
            if len(toks) != 38:
                raise RuntimeError(f"Unexpected native_exec tokens ({len(toks)}): {line}")
        else:
            if len(toks) < 42 or toks[38] != "M":
                raise RuntimeError(f"Expected M suffix from native_exec: {line}")

        pc_in = int(toks[0], 16)
        c.pre.pc = pc_in
        if c.patch_reg >= 0:
            c.pre.x[c.patch_reg] = (pc_in + c.branch_delta) & MASK64

        flags_out = int(toks[1], 16)
        pc_out = int(toks[2], 16)
        sp_out = int(toks[3], 16)
        tpidr_out = int(toks[4], 16)
        fpcr_out = int(toks[5], 16)
        fpsr_out = int(toks[6], 16)
        xs_out = [int(toks[7 + i], 16) for i in range(31)]

        mem_diff: MemDiff = []
        if c.uses_mem:
            arena_base = int(toks[39], 16)
            host_dczid = int(toks[40], 16)
            n_diff = int(toks[41], 10)
            if len(toks) != 42 + 2 * n_diff:
                raise RuntimeError(f"Unexpected native_exec diff count ({n_diff}): {line}")
            c.arena_base = arena_base
            c.host_dczid = host_dczid
            for reg_idx, off in c.arena_regs:
                addr = (arena_base + off) & MASK64
                if reg_idx < 31:
                    c.pre.x[reg_idx] = addr
                else:
                    c.pre.sp = addr
            mem_diff = [
                (int(toks[42 + 2 * i], 10), int(toks[43 + 2 * i], 16))
                for i in range(n_diff)
            ]

        reg_out = RegState(
            flags=flags_out,
            pc=pc_out,
            sp=sp_out,
            tpidr_el0=tpidr_out,
            x=xs_out,
            fpcr=fpcr_out,
            fpsr=fpsr_out,
        )
        outs.append((reg_out, mem_diff))
    return outs, dt


def run_native_batch(cases: Sequence[TestCase]) -> Tuple[List[RegState], float]:
    """Execute pure-integer/branch/system `cases` natively on AArch64 silicon."""
    raw, dt = _exec_native(cases)
    return [r for r, _ in raw], dt


def run_native_mem_batch(cases: Sequence[TestCase]) -> Tuple[List[MemExpected], float]:
    """Execute memory/atomic/barrier/cache `cases` natively with scratch-arena diff capture."""
    return _exec_native(cases)


# ---------------------------------------------------------------------------
# Generated AnTT DiffRun drivers & sharded `refl` / `antt nf --whole` runners
# ---------------------------------------------------------------------------

DRIVER_ANTT = """-- Generated Tier 1 Differential Harness driver over AArch64.Isa.instructionCycle
-- (unfolding AArch64.Proofs.Unfold.Int for pure-integer/branch/system shards).

from AArch64.Base.Bits use Bits, ofNat, ofNat32, ofNat64, zeroBits
from AArch64.Config.CpuModel use CpuModel-baseline
from AArch64.Isa use instructionCycle
from AArch64.Machine.Prog use Prog, done, exit, step
from AArch64.Machine.Request use Exit, barrier, branch, clearExcl, fetch, translate
from AArch64.Proofs.Unfold.Int use int
from AArch64.State.Flags use Flags
from AArch64.State.RegFile use GprMap, GprMap-map, VecMap-const
from AArch64.State.Regs use Regs, initRegs
from AArch64.State.SystemRegs use el0SystemRegs
from AArch64.State.Translation use normal, ok as trOk
from Prim.Native.Nat use ℕ, ◌*◌, ◌+◌
from native.List use length
from std.List use List, [], ◌∷◌
from std.Option use some

-- Flags/PC/SP-first architectural snapshot compared by refl and dumped by `antt nf --whole`.
pub record DiffSnap : Type 0 where
  pub flags : Flags
  pub pc : ℕ
  pub sp : ℕ
  pub tpidr_el0 : ℕ
  pub fpcr : ℕ
  pub fpsr : ℕ
  pub gpr : GprMap ℕ

pub data CycleRaw : Type 0 where
  rawOk : Regs → CycleRaw
  rawExit : Exit → CycleRaw
  rawUnexpected : CycleRaw

pub data DiffOutcome : Type 0 where
  diffOk : DiffSnap → DiffOutcome
  diffExit : Exit → DiffOutcome
  diffUnexpected : DiffOutcome

unfoldable pub snapToRegs : DiffSnap → Regs
snapToRegs s = initRegs (record {
  flags = s.flags;
  pc = ofNat64 s.pc;
  sp = ofNat64 s.sp;
  gpr = GprMap-map ofNat64 s.gpr;
  vec = VecMap-const (zeroBits 128);
  fpcr = ofNat64 s.fpcr;
  fpsr = ofNat64 s.fpsr;
  tpidr_el0 = ofNat64 s.tpidr_el0;
}) el0SystemRegs

unfoldable pub regsToSnap : Regs → DiffSnap
regsToSnap r = record {
  flags = r.user.flags;
  pc = r.user.pc.val;
  sp = r.user.sp.val;
  tpidr_el0 = r.user.tpidr_el0.val;
  fpcr = r.user.fpcr.val;
  fpsr = r.user.fpsr.val;
  gpr = GprMap-map (λ b. b.val) r.user.gpr;
}

unfoldable pub driveCycle : Bits 32 → Prog Regs → CycleRaw
driveCycle _ (done r) = rawOk r
driveCycle _ (exit ex) = rawExit ex
driveCycle w (step (translate va _ _) k) =
    driveCycle w (k (trOk [ va.val, va.val + 1, va.val + 2, va.val + 3 ] normal))
driveCycle w (step (fetch loc) k) = driveCycle w (k (some (ofNat (8 * length loc) w.val)))
driveCycle w (step (branch _) k) = driveCycle w (k tt)
driveCycle w (step (barrier _) k) = driveCycle w (k tt)
driveCycle w (step clearExcl k) = driveCycle w (k tt)
driveCycle _ (step _ _) = rawUnexpected

unfoldable pub runWordsRaw : List ℕ → Regs → CycleRaw
runWordsRaw [] r = rawOk r
runWordsRaw (w ∷ ws) r = elim (driveCycle (ofNat32 w) (instructionCycle CpuModel-baseline r)) [
  | rawOk r' ↦ runWordsRaw ws r'
  | rawExit ex ↦ rawExit ex
  | rawUnexpected ↦ rawUnexpected
]

unfoldable pub runSnap : List ℕ → DiffSnap → DiffOutcome
runSnap ws s = elim (runWordsRaw ws (snapToRegs s)) [
  | rawOk r' ↦ diffOk (regsToSnap r')
  | rawExit ex ↦ diffExit ex
  | rawUnexpected ↦ diffUnexpected
]

pub unfolding diffAll = (int, snapToRegs, regsToSnap, driveCycle, runWordsRaw, runSnap)
"""

MEM_DRIVER_ANTT = """-- Generated Tier 1 Differential Harness memory/atomic driver over AArch64.Isa.instructionCycle
-- (unfolding AArch64.Proofs.Unfold.Mem against a flat `Contents` scratch-arena snapshot).

from AArch64.Base.Address use
    Bytes-loc, Contents, Contents-read, Contents-write, Loc, Loc-place, PAddr, contiguous
from AArch64.Base.Bits use Bits, Byte, ofNat, ofNat32, ofNat64
from AArch64.Base.Table use get, ofFn, set
from AArch64.Config.CpuModel use CpuModel, CpuModel-baseline, IdRegs-baseline
from AArch64.Isa use instructionCycle
from AArch64.Machine.Memory use locEq
from AArch64.Machine.Prog use Prog, done, exit, step
from AArch64.Machine.Request use
    Exit, barrier, branch, cacheOp, choice, clearExcl, fetch, load, rmw, store, storeExcl,
    translate
from AArch64.Proofs.Unfold.Mem use mem
from AArch64.State.RegFile use zeroView
from AArch64.State.Regs use Regs
from AArch64.State.Translation use normal, ok as trOk
from DiffRun.Driver use DiffSnap, regsToSnap, snapToRegs
from Prim.Native.Nat use shift_right, ℕ, ◌*◌, ◌+◌, ◌-◌
from native.Bool use eqb as nat_eqb, leb as nat_leb, ltb as nat_ltb
from native.Decide use ℕ_discrete
from native.List use length
from std.Bool use Bool, cond, false, not, true, ◌&&◌
from std.List use List, [], ◌∷◌
from std.Option use Option, none, some

pub record MemExecState : Type 0 where
  pub regs : Regs
  pub mem : Contents
  pub xcl : Option Loc
  pub dirty : List PAddr

pub data MemCycleRaw : Type 0 where
  memRawOk : MemExecState → MemCycleRaw
  memRawExit : Exit → MemCycleRaw
  memRawUnexpected : MemCycleRaw

pub data MemDiffOutcome : Type 0 where
  memDiffOk : DiffSnap → List (ℕ × ℕ) → MemDiffOutcome
  memDiffOob : PAddr → MemDiffOutcome
  memDiffExit : Exit → MemDiffOutcome
  memDiffUnexpected : MemDiffOutcome

unfoldable pub initArenaByte : ℕ → Byte
initArenaByte off = ofNat 8 (off * 37 + 165)

unfoldable pub baseContents : ℕ → ℕ → ℕ → Contents
baseContents arenaBase litAddr litVal = ofFn (λ a.
    cond (nat_leb arenaBase a && nat_ltb a (arenaBase + 4096))
      (initArenaByte (a - arenaBase))
      (cond (not (nat_eqb litAddr 0) && nat_leb litAddr a && nat_ltb a (litAddr + 8))
        (ofNat 8 (shift_right litVal (8 * (a - litAddr))))
        (ofNat 8 0)))

unfoldable pub applyInit : ℕ → List (ℕ × ℕ) → Contents → Contents
applyInit _ [] c = c
applyInit arenaBase ((off, b) ∷ rest) c =
    applyInit arenaBase rest (set ⦃d = ℕ_discrete⦄ c (arenaBase + off) (ofNat 8 b))

unfoldable pub insertSortedNat : ℕ → List ℕ → List ℕ
insertSortedNat x [] = [ x ]
insertSortedNat x (y ∷ ys) =
    cond (nat_ltb x y) (x ∷ y ∷ ys)
      (cond (nat_eqb x y) (y ∷ ys) (y ∷ insertSortedNat x ys))

unfoldable pub addAddrs : List PAddr → List PAddr → List PAddr
addAddrs [] acc = acc
addAddrs (a ∷ rest) acc = addAddrs rest (insertSortedNat a acc)

unfoldable pub findOob : ℕ → List PAddr → Option PAddr
findOob _ [] = none
findOob arenaBase (a ∷ rest) =
    cond (nat_leb arenaBase a && nat_ltb a (arenaBase + 4096))
      (findOob arenaBase rest)
      (some a)

unfoldable pub collectDiff : ℕ → Contents → Contents → List PAddr → List (ℕ × ℕ)
collectDiff _ _ _ [] = []
collectDiff arenaBase initC curC (a ∷ rest) =
    let tail = collectDiff arenaBase initC curC rest in
    let v0 = (get initC a).val in
    let v1 = (get curC a).val in
    cond (nat_eqb v0 v1) tail ((a - arenaBase, v1) ∷ tail)

unfoldable pub driveMemCycle :
    Bits 32 → Contents → Option Loc → List PAddr → Prog Regs → MemCycleRaw
driveMemCycle _ c xcl dirty (done r) =
    memRawOk (record { regs = r; mem = c; xcl = xcl; dirty = dirty })
driveMemCycle _ _ _ _ (exit ex) = memRawExit ex
driveMemCycle w c xcl dirty (step (translate va n _) k) =
    driveMemCycle w c xcl dirty (k (trOk (contiguous va.val n) normal))
driveMemCycle w c xcl dirty (step (fetch loc) k) =
    driveMemCycle w c xcl dirty (k (some (ofNat (8 * length loc) w.val)))
driveMemCycle w c xcl dirty (step (choice _) k) =
    driveMemCycle w c xcl dirty (k false)
driveMemCycle w c xcl dirty (step (load loc _ excl _ _) k) =
    let v = Contents-read c loc in
    let xcl' = cond excl (some loc) xcl in
    driveMemCycle w c xcl' dirty (k (v, zeroView))
driveMemCycle w c xcl dirty (step (store bs _ _ _ _) k) =
    driveMemCycle w (Contents-write c bs) xcl (addAddrs (Bytes-loc bs) dirty) (k tt)
driveMemCycle w c xcl dirty (step (storeExcl bs _ _ _ _) k) =
    let loc = Bytes-loc bs in
    let ok : Bool = elim xcl [ none ↦ false | some xl ↦ locEq xl loc ] in
    cond ok
      (driveMemCycle w (Contents-write c bs) none (addAddrs loc dirty) (k (true, zeroView)))
      (driveMemCycle w c none dirty (k (false, zeroView)))
driveMemCycle w c _ dirty (step clearExcl k) =
    driveMemCycle w c none dirty (k tt)
driveMemCycle w c xcl dirty (step (rmw loc _ _ _ _ _ upd) k) =
    let oldVal = Contents-read c loc in
    elim (upd oldVal) [
      | none ↦ driveMemCycle w c xcl dirty (k (oldVal, zeroView))
      | some newVal ↦
          let bs = Loc-place loc newVal in
          driveMemCycle w (Contents-write c bs) xcl (addAddrs loc dirty) (k (oldVal, zeroView))
    ]
driveMemCycle w c xcl dirty (step (barrier _) k) =
    driveMemCycle w c xcl dirty (k tt)
driveMemCycle w c xcl dirty (step (branch _) k) =
    driveMemCycle w c xcl dirty (k tt)
driveMemCycle w c xcl dirty (step (cacheOp _ _) k) =
    driveMemCycle w c xcl dirty (k tt)
driveMemCycle _ _ _ _ (step _ _) = memRawUnexpected

unfoldable pub mkCpu : ℕ → CpuModel
mkCpu dczid = record CpuModel-baseline {
  idRegs = record IdRegs-baseline { dczid_el0 = ofNat64 dczid };
}

unfoldable pub runMemWordsRaw : CpuModel → List ℕ → MemExecState → MemCycleRaw
runMemWordsRaw _ [] st = memRawOk st
runMemWordsRaw cpu (w ∷ ws) st =
    elim (driveMemCycle (ofNat32 w) st.mem st.xcl st.dirty (instructionCycle cpu st.regs)) [
      | memRawOk st' ↦ runMemWordsRaw cpu ws st'
      | memRawExit ex ↦ memRawExit ex
      | memRawUnexpected ↦ memRawUnexpected
    ]

unfoldable pub runMemSnap :
    ℕ → ℕ → ℕ → ℕ → List (ℕ × ℕ) → List ℕ → DiffSnap → MemDiffOutcome
runMemSnap dczid arenaBase litAddr litVal memInit ws s =
    let initC = applyInit arenaBase memInit (baseContents arenaBase litAddr litVal) in
    let st0 : MemExecState = record {
      regs = snapToRegs s;
      mem = initC;
      xcl = none;
      dirty = [];
    } in
    elim (runMemWordsRaw (mkCpu dczid) ws st0) [
      | memRawOk st' ↦
          elim (findOob arenaBase st'.dirty) [
            | some badAddr ↦ memDiffOob badAddr
            | none ↦ memDiffOk (regsToSnap st'.regs) (collectDiff arenaBase initC st'.mem st'.dirty)
          ]
      | memRawExit ex ↦ memDiffExit ex
      | memRawUnexpected ↦ memDiffUnexpected
    ]

pub unfolding diffMemAll = (mem, snapToRegs, regsToSnap, initArenaByte, baseContents, applyInit,
    insertSortedNat, addAddrs, findOob, collectDiff, driveMemCycle, mkCpu, runMemWordsRaw,
    runMemSnap)
"""


def fmt_bool(b: bool) -> str:
    return "true" if b else "false"


def fmt_snap(st: RegState) -> str:
    n, z, c, v = st.flags_tuple()
    gpr_fields = "; ".join(f"x{i} = {st.x[i]}" for i in range(31))
    return (
        f"record {{ "
        f"flags = record {{ n = {fmt_bool(n)}; z = {fmt_bool(z)}; c = {fmt_bool(c)}; v = {fmt_bool(v)} }}; "
        f"pc = {st.pc}; sp = {st.sp}; tpidr_el0 = {st.tpidr_el0}; "
        f"fpcr = {st.fpcr}; fpsr = {st.fpsr}; "
        f"gpr = record {{ {gpr_fields} }} }}"
    )


def fmt_word_list(words: Sequence[int]) -> str:
    if not words:
        return "[]"
    return "[ " + ", ".join(str(w) for w in words) + " ]"


def fmt_pair_list(pairs: Sequence[Tuple[int, int]]) -> str:
    if not pairs:
        return "[]"
    return "[ " + ", ".join(f"({a}, {b})" for a, b in pairs) + " ]"


def fmt_mem_call(c: TestCase) -> str:
    lit_addr = ((c.pre.pc + c.lit_delta) & MASK64) if c.lit_delta != 0 else 0
    return (
        f"runMemSnap {c.host_dczid} {c.arena_base} {lit_addr} {c.lit_val} "
        f"{fmt_pair_list(c.mem_init)} {fmt_word_list(c.words)} ({fmt_snap(c.pre)})"
    )


def setup_run_project(
    lib_dir: Path,
    shard_names: Sequence[str],
    all_mod: str | None = "All",
    include_mem_driver: bool = False,
    extra_mods: Sequence[str] = (),
) -> Path:
    src_dir = RUN_PROJ_DIR / "Run"
    src_dir.mkdir(parents=True, exist_ok=True)

    proj = {
        "name": "DiffRun",
        "src": "Run",
        "mounts": {
            "std": ".antt/lib",
            "native": ".antt/lib/native",
            "AArch64": str(AARCH64_DIR),
        },
        "native-extensions": ["nat"],
    }
    proj_path = RUN_PROJ_DIR / "antt-project.json"
    proj_text = json.dumps(proj, indent=2) + "\n"
    if not proj_path.exists() or proj_path.read_text() != proj_text:
        proj_path.write_text(proj_text)

    ensure_lib_symlink(RUN_PROJ_DIR, lib_dir)

    driver_path = src_dir / "Driver.antt"
    if not driver_path.exists() or driver_path.read_text() != DRIVER_ANTT:
        driver_path.write_text(DRIVER_ANTT)

    mem_driver_path = src_dir / "MemDriver.antt"
    if include_mem_driver:
        if not mem_driver_path.exists() or mem_driver_path.read_text() != MEM_DRIVER_ANTT:
            mem_driver_path.write_text(MEM_DRIVER_ANTT)

    keep = {"Lib.antt", "Driver.antt", "MemDriver.antt"}
    if all_mod:
        keep.add(f"{all_mod}.antt")
    keep |= {f"{m}.antt" for m in shard_names}
    keep |= {f"{m}.antt" for m in extra_mods}
    for old in src_dir.glob("*.antt"):
        if old.name not in keep:
            old.unlink()

    lib_lines = ["-- Generated Differential Harness batch root", "pub mod Driver"]
    if include_mem_driver:
        lib_lines.append("pub mod MemDriver")
    for name in shard_names:
        lib_lines.append(f"pub mod {name}")
    if shard_names and all_mod:
        lib_lines.append(f"pub mod {all_mod}")
    for name in extra_mods:
        lib_lines.append(f"pub mod {name}")
    (src_dir / "Lib.antt").write_text("\n".join(lib_lines) + "\n")
    return src_dir


def emit_refl_shards(
    src_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    num_shards: int,
) -> List[str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"S{i}" for i in range(num_shards)]
    buckets: List[List[int]] = [[] for _ in range(num_shards)]
    for idx in range(len(cases)):
        buckets[idx % num_shards].append(idx)

    header = (
        "from DiffRun.Driver use diffAll, diffOk, runSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    for s_idx, idxs in enumerate(buckets):
        lines = [header]
        for idx in idxs:
            c = cases[idx]
            exp = expected[idx]
            lines.append(
                f"t{idx} : runSnap {fmt_word_list(c.words)} ({fmt_snap(c.pre)}) ≡ diffOk ({fmt_snap(exp)})\n"
                f"unfolding diffAll\n"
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


def emit_mem_refl_shards(
    src_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    num_shards: int,
) -> List[str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"M{i}" for i in range(num_shards)]
    buckets: List[List[int]] = [[] for _ in range(num_shards)]
    for idx in range(len(cases)):
        buckets[idx % num_shards].append(idx)

    header = (
        "from DiffRun.MemDriver use diffMemAll, memDiffOk, runMemSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    for s_idx, idxs in enumerate(buckets):
        lines = [header]
        for idx in idxs:
            c = cases[idx]
            exp_regs, exp_diff = expected[idx]
            lines.append(
                f"t{idx} : {fmt_mem_call(c)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
                f"unfolding diffMemAll\n"
                f"t{idx} = refl\n\n"
            )
        lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"M{s_idx}.antt").write_text("".join(lines))

    all_lines = ["from std.List use List, [], ◌∷◌"]
    all_lines.extend(f"from DiffRun.M{i} use done as d{i}" for i in range(num_shards))
    all_lines.append("")
    all_lines.append("pub allDone : List (Unit {0})")
    all_lines.append("allDone = [ " + ", ".join(f"d{i}" for i in range(num_shards)) + " ]")
    (src_dir / "MemAll.antt").write_text("\n".join(all_lines) + "\n")
    return shard_names


def run_sharded_check(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    num_shards: int,
    jobs: int,
) -> Tuple[int, float, str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"S{i}" for i in range(num_shards)]
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="All", include_mem_driver=False)
    emit_refl_shards(src_dir, cases, expected, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/All.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def run_sharded_mem_check(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    num_shards: int,
    jobs: int,
) -> Tuple[int, float, str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"M{i}" for i in range(num_shards)]
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="MemAll", include_mem_driver=True)
    emit_mem_refl_shards(src_dir, cases, expected, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/MemAll.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def parse_failing_ids(check_output: str) -> List[int]:
    """Extract sorted unique failing `t<id>` case IDs from `antt check` output."""
    return sorted({int(m) for m in re.findall(r"in `t(\d+)`", check_output)})


def dump_nf_failures(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    check_output: str,
) -> List[str]:
    """Minimal `antt nf --whole` failure dump for any failing `t<id>` declaration."""
    fail_ids = parse_failing_ids(check_output)
    print("\n=== DIFFERENTIAL MISMATCH DETECTED ===", file=sys.stderr)
    if not fail_ids:
        print("Could not extract failing `t<id>` from `antt check` output:", file=sys.stderr)
        print(check_output[-2000:], file=sys.stderr)
        return []

    print(f"Failing case IDs ({len(fail_ids)}): {', '.join(f't{i}' for i in fail_ids)}", file=sys.stderr)
    src_dir = setup_run_project(lib_dir, shard_names=[], all_mod=None, extra_mods=["NfFail"])

    lines = [
        "from DiffRun.Driver use DiffOutcome, runSnap\n",
        "from std.Bool use false, true\n",
        "from std.List use [], ◌∷◌\n\n",
    ]
    for fid in fail_ids:
        c = cases[fid]
        lines.append(
            f"pub f{fid} : DiffOutcome\n"
            f"f{fid} = runSnap {fmt_word_list(c.words)} ({fmt_snap(c.pre)})\n\n"
        )
    (src_dir / "NfFail.antt").write_text("".join(lines))

    dumped: List[str] = []
    for fid in fail_ids[:16]:
        c = cases[fid]
        exp = expected[fid]
        print(
            f"\n--- Failure t{fid} ({c.enc_class}: {c.name}) ---\n"
            f"  desc    : {c.desc}\n"
            f"  words   : {' '.join(f'0x{w:08x}' for w in c.words)}\n"
            f"  pre     : {fmt_snap(c.pre)}\n"
            f"  silicon : {fmt_snap(exp)}",
            file=sys.stderr,
        )
        decl_name = f"f{fid}"
        cmd = [str(antt_bin), "nf", "--whole", "Run/NfFail.antt", decl_name]
        res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
        out_text = (res.stdout or res.stderr).strip()
        print(f"  model (`antt nf --whole Run/NfFail.antt {decl_name}`, exit={res.returncode}):", file=sys.stderr)
        print(out_text, file=sys.stderr)
        if res.returncode == 0 and ("diffOk" in out_text or "diffExit" in out_text):
            dumped.append(decl_name)
    if len(fail_ids) > 16:
        print(f"\n... ({len(fail_ids) - 16} additional failing case(s) omitted)", file=sys.stderr)
    return dumped


def dump_mem_nf_failures(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    check_output: str,
) -> List[str]:
    """Minimal `antt nf --whole` failure dump for any failing memory/atomic `t<id>` declaration."""
    fail_ids = parse_failing_ids(check_output)
    print("\n=== DIFFERENTIAL MEMORY MISMATCH DETECTED ===", file=sys.stderr)
    if not fail_ids:
        print("Could not extract failing `t<id>` from `antt check` output:", file=sys.stderr)
        print(check_output[-2000:], file=sys.stderr)
        return []

    print(f"Failing mem case IDs ({len(fail_ids)}): {', '.join(f't{i}' for i in fail_ids)}", file=sys.stderr)
    src_dir = setup_run_project(
        lib_dir, shard_names=[], all_mod=None, include_mem_driver=True, extra_mods=["NfMemFail"]
    )

    lines = [
        "from DiffRun.MemDriver use MemDiffOutcome, runMemSnap\n",
        "from std.Bool use false, true\n",
        "from std.List use [], ◌∷◌\n\n",
    ]
    for fid in fail_ids:
        c = cases[fid]
        lines.append(
            f"pub f{fid} : MemDiffOutcome\n"
            f"f{fid} = {fmt_mem_call(c)}\n\n"
        )
    (src_dir / "NfMemFail.antt").write_text("".join(lines))

    dumped: List[str] = []
    for fid in fail_ids[:16]:
        c = cases[fid]
        exp_regs, exp_diff = expected[fid]
        print(
            f"\n--- Mem Failure t{fid} ({c.enc_class}: {c.name}) ---\n"
            f"  desc         : {c.desc}\n"
            f"  words        : {' '.join(f'0x{w:08x}' for w in c.words)}\n"
            f"  arena_base   : {c.arena_base:#x} (dczid={c.host_dczid:#x})\n"
            f"  silicon regs : {fmt_snap(exp_regs)}\n"
            f"  silicon mem  : {fmt_pair_list(exp_diff)}",
            file=sys.stderr,
        )
        decl_name = f"f{fid}"
        cmd = [str(antt_bin), "nf", "--whole", "Run/NfMemFail.antt", decl_name]
        res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
        out_text = (res.stdout or res.stderr).strip()
        print(f"  model (`antt nf --whole Run/NfMemFail.antt {decl_name}`, exit={res.returncode}):", file=sys.stderr)
        print(out_text, file=sys.stderr)
        if res.returncode == 0 and ("memDiffOk" in out_text or "memDiffExit" in out_text or "memDiffOob" in out_text):
            dumped.append(decl_name)
    if len(fail_ids) > 16:
        print(f"\n... ({len(fail_ids) - 16} additional failing case(s) omitted)", file=sys.stderr)
    return dumped


def run_inject_failure_gate(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    seed: int,
    shards: int,
    jobs: int,
) -> Tuple[bool, str]:
    """Run the 2-mismatch failure-injection self-check; verifies exact failing IDs `[5, 19]`
    and successful `antt nf --whole` dumps of both `f5` and `f19`."""
    cases = build_class_corpus(seed=seed, quick=True)[:32]
    expected, _ = run_native_batch(cases)
    expected[5].flags ^= 0b0010
    expected[19].x[0] ^= 0x1_0000_0000
    rc, dt, out = run_sharded_check(antt_bin, lib_dir, cache_dir, cases, expected, min(shards, 4), min(jobs, 4))
    summary = f"Injected 2 mismatches into 32-case batch -> antt check exited {rc} in {dt*1000:.1f} ms"
    if rc == 0:
        return False, f"{summary}; ERROR: injected mismatch unexpectedly passed!"
    fail_ids = parse_failing_ids(out)
    if fail_ids != [5, 19]:
        print(out[-2000:], file=sys.stderr)
        return False, f"{summary}; ERROR: expected failing IDs [5, 19], got {fail_ids}"
    dumped = dump_nf_failures(antt_bin, lib_dir, cache_dir, cases, expected, out)
    if dumped != ["f5", "f19"]:
        return False, f"{summary}; ERROR: expected nf dumps ['f5', 'f19'], got {dumped}"
    return True, summary


def run_inject_mem_failure_gate(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    seed: int,
    shards: int,
    jobs: int,
) -> Tuple[bool, str]:
    """Verify a corrupted scratch-arena byte in a memory shard triggers `antt check` failure
    and dumps `memDiffOk` via `antt nf --whole`."""
    cases = build_mem_corpus(seed=seed, quick=True)[:8]
    expected, _ = run_native_mem_batch(cases)
    # Find the first case with a non-empty modified memory diff and corrupt one byte.
    target_idx = next((i for i, (_, diff) in enumerate(expected) if diff), 0)
    regs_t, diff_t = expected[target_idx]
    if diff_t:
        off0, val0 = diff_t[0]
        corrupted_diff = [(off0, (val0 ^ 0xFF) & 0xFF)] + list(diff_t[1:])
    else:
        corrupted_diff = [(0, 0xFF)]
    expected[target_idx] = (regs_t, corrupted_diff)

    rc, dt, out = run_sharded_mem_check(antt_bin, lib_dir, cache_dir, cases, expected, min(shards, 4), min(jobs, 4))
    summary = f"Injected 1 mem-byte mismatch at t{target_idx} -> antt check exited {rc} in {dt*1000:.1f} ms"
    if rc == 0:
        return False, f"{summary}; ERROR: injected mem mismatch unexpectedly passed!"
    fail_ids = parse_failing_ids(out)
    if fail_ids != [target_idx]:
        print(out[-2000:], file=sys.stderr)
        return False, f"{summary}; ERROR: expected failing IDs [{target_idx}], got {fail_ids}"
    dumped = dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, cases, expected, out)
    if dumped != [f"f{target_idx}"]:
        return False, f"{summary}; ERROR: expected nf dumps ['f{target_idx}'], got {dumped}"
    return True, summary


def run_report_single(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    case: TestCase,
    exp: RegState,
) -> Tuple[int, float, dict | None, str]:
    """Run `antt report` on a single integer case to measure exact elab/kernel step counts."""
    src_dir = setup_run_project(lib_dir, shard_names=[], all_mod=None, extra_mods=["Bench"])
    bench_src = (
        "from DiffRun.Driver use diffAll, diffOk, runSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
        f"pub t0 : runSnap {fmt_word_list(case.words)} ({fmt_snap(case.pre)}) ≡ diffOk ({fmt_snap(exp)})\n"
        "unfolding diffAll\n"
        "t0 = refl\n"
    )
    (src_dir / "Bench.antt").write_text(bench_src)
    cmd = [str(antt_bin), "report", "Run/Bench.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    parsed = None
    try:
        parsed = json.loads(res.stdout.strip())
    except Exception:
        pass
    return res.returncode, dt, parsed, res.stdout + res.stderr


def run_report_mem_single(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    case: TestCase,
    exp: MemExpected,
) -> Tuple[int, float, dict | None, str]:
    """Run `antt report` on a single memory/atomic case under `AArch64.Proofs.Unfold.Mem`."""
    src_dir = setup_run_project(
        lib_dir, shard_names=[], all_mod=None, include_mem_driver=True, extra_mods=["MemBench"]
    )
    exp_regs, exp_diff = exp
    bench_src = (
        "from DiffRun.MemDriver use diffMemAll, memDiffOk, runMemSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
        f"pub t0 : {fmt_mem_call(case)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
        "unfolding diffMemAll\n"
        "t0 = refl\n"
    )
    (src_dir / "MemBench.antt").write_text(bench_src)
    cmd = [str(antt_bin), "report", "Run/MemBench.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    parsed = None
    try:
        parsed = json.loads(res.stdout.strip())
    except Exception:
        pass
    return res.returncode, dt, parsed, res.stdout + res.stderr


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Tier 1 native AArch64 Differential Harness")
    parser.add_argument(
        "--ci",
        action="store_true",
        help="CI gate mode: full int+mem class corpus + 1000-insn snippet + inject-failure self-checks",
    )
    parser.add_argument("--quick", action="store_true", help="Fast smoke mode (reduced vectors, snippets up to 100)")
    parser.add_argument("--seed", type=int, default=0xA64_2026, help="Deterministic PRNG seed")
    parser.add_argument("--shards", type=int, default=0, help="Shard count (default: min(nproc, 16))")
    parser.add_argument("--jobs", type=int, default=0, help="Parallel antt jobs (default: nproc)")
    parser.add_argument("--no-benchmark", action="store_true", help="Skip `antt report` snippet scaling table")
    parser.add_argument(
        "--inject-failure",
        action="store_true",
        help="Inject a deliberate mismatch to verify `antt nf --whole` dump and non-zero exit",
    )
    args = parser.parse_args()

    nproc = os.cpu_count() or 4
    jobs = args.jobs or nproc
    shards = args.shards or min(nproc, 16)

    antt_bin, lib_dir = resolve_antt_binary()
    cache_dir = resolve_cache_dir()
    ensure_lib_symlink(AARCH64_DIR, lib_dir)
    ensure_native_exec()

    print("=== Tier 1 Native AArch64 Differential Harness ===")
    print(f"  AnTT binary : {antt_bin}")
    print(f"  Cache dir   : {cache_dir}")
    print(f"  Shards/Jobs : {shards} / {jobs}")

    if args.inject_failure:
        ok, msg = run_inject_failure_gate(antt_bin, lib_dir, cache_dir, args.seed, shards, jobs)
        print(f"  {msg}")
        if not ok:
            return 2
        return 1

    # 1. Deterministic pure-integer/branch/system corpus (Unfold.Int)
    cases = build_class_corpus(seed=args.seed, quick=args.quick)
    expected, dt_nat = run_native_batch(cases)
    rc, dt_antt, out = run_sharded_check(antt_bin, lib_dir, cache_dir, cases, expected, shards, jobs)
    if rc != 0:
        dump_nf_failures(antt_bin, lib_dir, cache_dir, cases, expected, out)
        return 1
    print(
        f"  Class corpus: {len(cases)} vectors across {len(ALL_EL0_CLASSES)} Encoding Classes (Unfold.Int) "
        f"| native {dt_nat*1000:.1f} ms | antt {dt_antt*1000:.1f} ms ({len(cases)/dt_antt:,.0f} cases/s) "
        f"| 0 mismatches"
    )

    # 2. Deterministic memory/pair/exclusive/ordered/LSE/barrier/cache corpus (Unfold.Mem)
    mem_cases = build_mem_corpus(seed=args.seed ^ 0x5E18, quick=args.quick)
    mem_expected, dt_mnat = run_native_mem_batch(mem_cases)
    rc_m, dt_mantt, out_m = run_sharded_mem_check(
        antt_bin, lib_dir, cache_dir, mem_cases, mem_expected, shards, jobs
    )
    if rc_m != 0:
        dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, mem_cases, mem_expected, out_m)
        return 1
    print(
        f"  Mem corpus  : {len(mem_cases)} vectors across {len(ALL_MEM_CLASSES)} Encoding Classes (Unfold.Mem) "
        f"| native {dt_mnat*1000:.1f} ms | antt {dt_mantt*1000:.1f} ms ({len(mem_cases)/dt_mantt:,.0f} cases/s) "
        f"| 0 mismatches"
    )

    # 3. Multi-instruction straight-line snippets scaling up to 1,000 instructions + mixed memory snippet
    snip_lens = [1, 10, 50, 100] if args.quick else [1, 10, 50, 100, 250, 500, 1000]
    mem_snip = build_mem_snippet_case(seed=args.seed ^ 0x5E18)
    mem_snip_exp, dt_msn = run_native_mem_batch([mem_snip])
    if args.no_benchmark:
        snip_cases = [build_snippet_case(k, args.seed) for k in snip_lens]
        snip_exp, dt_sn = run_native_batch(snip_cases)
        rc, dt_sa, out = run_sharded_check(
            antt_bin, lib_dir, cache_dir, snip_cases, snip_exp, min(shards, len(snip_cases)), jobs
        )
        if rc != 0:
            dump_nf_failures(antt_bin, lib_dir, cache_dir, snip_cases, snip_exp, out)
            return 1
        rc_ms, dt_msa, out_ms = run_sharded_mem_check(
            antt_bin, lib_dir, cache_dir, [mem_snip], mem_snip_exp, 1, min(jobs, 4)
        )
        if rc_ms != 0:
            dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, [mem_snip], mem_snip_exp, out_ms)
            return 1
        print(
            f"  Snippets    : {snip_lens} + mem({len(mem_snip.words)}) "
            f"| native {(dt_sn+dt_msn)*1000:.1f} ms | antt {(dt_sa+dt_msa)*1000:.1f} ms | 0 mismatches"
        )
    else:
        print("\n--- Multi-Instruction Snippet Scaling & Polymorphic RegFile Benchmark (`antt report`) ---")
        print(
            f"  {'Insns':>6} {'Native(ms)':>10} {'Wall(ms)':>9} {'Elab':>10} {'Kernel':>11} "
            f"{'Steps/insn':>11} {'% of 50M':>9} {'Peak K':>10} {'Status':>8}"
        )
        last_steps_per_insn: float | None = None
        last_k = 0
        for k in snip_lens:
            scase = build_snippet_case(k, args.seed)
            sexp, dt_sn = run_native_batch([scase])
            rc, dt_rep, rep, raw_out = run_report_single(antt_bin, lib_dir, cache_dir, scase, sexp[0])
            if rc != 0:
                print(f"  {k:6d} FAILED (rc={rc}):\n{raw_out[-1000:]}", file=sys.stderr)
                dump_nf_failures(antt_bin, lib_dir, cache_dir, [scase], sexp, "in `t0`")
                return 1
            es = ks = k_per = pct = peak_k = "?"
            if rep and "counters" in rep:
                c = rep["counters"]
                e_val = int(c["elab_steps"])
                k_val = int(c["kernel_steps"])
                pk = int(c["kernel_peak_bytes"])
                es = f"{e_val:,}"
                ks = f"{k_val:,}"
                last_steps_per_insn = k_val / k
                last_k = k
                k_per = f"{last_steps_per_insn:,.1f}"
                pct = f"{k_val / 50_000_000 * 100:.3f}%"
                peak_k = f"{pk / 1024:.1f} KiB" if pk < 1024 * 1024 else f"{pk / (1024 * 1024):.2f} MiB"
            print(
                f"  {k:6d} {dt_sn*1000:10.2f} {dt_rep*1000:9.1f} {es:>10} {ks:>11} "
                f"{k_per:>11} {pct:>9} {peak_k:>10} {'PASS':>8}"
            )
        # Also report mixed memory/atomic snippet under Unfold.Mem
        rc_ms, dt_mrep, mrep, mraw = run_report_mem_single(
            antt_bin, lib_dir, cache_dir, mem_snip, mem_snip_exp[0]
        )
        if rc_ms != 0:
            print(f"  mem({len(mem_snip.words)}) FAILED (rc={rc_ms}):\n{mraw[-1000:]}", file=sys.stderr)
            dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, [mem_snip], mem_snip_exp, "in `t0`")
            return 1
        es = ks = k_per = pct = peak_k = "?"
        mlen = len(mem_snip.words)
        if mrep and "counters" in mrep:
            c = mrep["counters"]
            e_val = int(c["elab_steps"])
            k_val = int(c["kernel_steps"])
            pk = int(c["kernel_peak_bytes"])
            es = f"{e_val:,}"
            ks = f"{k_val:,}"
            k_per = f"{k_val / mlen:,.1f}"
            pct = f"{k_val / 50_000_000 * 100:.3f}%"
            peak_k = f"{pk / 1024:.1f} KiB" if pk < 1024 * 1024 else f"{pk / (1024 * 1024):.2f} MiB"
        print(
            f"  {'mem' + str(mlen):>6} {dt_msn*1000:10.2f} {dt_mrep*1000:9.1f} {es:>10} {ks:>11} "
            f"{k_per:>11} {pct:>9} {peak_k:>10} {'PASS':>8}"
        )
        if last_steps_per_insn is not None:
            print(
                f"  Baseline comparison: {last_steps_per_insn:,.1f} kernel steps/insn at {last_k} insns "
                f"(vs Prototype #11 raw-ℕ baseline ~60-92 kernel steps/insn; full AArch64.Isa + Codec + Bits + Views)"
            )

    # 4. In --ci mode, verify both register & memory-byte failure-injection self-checks!
    if args.ci:
        ok, msg = run_inject_failure_gate(antt_bin, lib_dir, cache_dir, args.seed, shards, jobs)
        if not ok:
            print(f"FAIL: --ci inject-failure gate failed: {msg}", file=sys.stderr)
            return 2
        ok_m, msg_m = run_inject_mem_failure_gate(
            antt_bin, lib_dir, cache_dir, args.seed ^ 0x5E18, shards, jobs
        )
        if not ok_m:
            print(f"FAIL: --ci inject-mem-failure gate failed: {msg_m}", file=sys.stderr)
            return 2
        print(
            f"  CI self-check: PASS ({msg}; verified failing IDs [5, 19] and nf dumps f5, f19; "
            f"mem check: {msg_m})"
        )

    total_classes = len(ALL_EL0_CLASSES) + len(ALL_MEM_CLASSES)
    print(f"\nPASS: 0 mismatches across all {total_classes} Encoding Classes and snippets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
