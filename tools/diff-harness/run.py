#!/usr/bin/env python3
"""Production Tier 1 native AArch64 Differential Harness for AArch64 AnTT model.

Executes deterministic vectors across all 82 implemented ARMv8.2-A Encoding Classes
(25 integer/branch/system classes via `AArch64.Proofs.Unfold.Int`, 18 load/store,
pair, exclusive, ordered, FEAT_LSE atomic, barrier, and EL0 cache-maintenance classes
via `AArch64.Proofs.Unfold.Mem`, and 33 FP/AdvSIMD data-processing + FP/AdvSIMD
load/store & structure classes via `AArch64.Proofs.Unfold.FpSimd`) plus
multi-instruction snippets up to 1,000 instructions on native AArch64 Linux silicon
(W^X JIT + PC-relative `ldr x0, .+8` trampoline preserving `V0`–`V31`/`FPCR`/`FPSR`
with zero clobbered GPRs or SIMD registers + isolated guard-paged scratch arena)
and verifies exact register, `V0`–`V31`/`FPCR`/`FPSR`, and modified-memory-byte
equality against `AArch64.Isa.instructionCycle` via sharded
`antt check -j N --no-advice` (`refl`) with a warm `ANTT_CACHE_DIR` and minimal
`antt nf --whole` failure dumps.

Usage:
    python3 tools/diff-harness/run.py                 # full int+mem+fpsimd classes + snippets + benchmark
    python3 tools/diff-harness/run.py --ci            # CI gate (all 82 classes + 1000-insn + inject-failure)
    python3 tools/diff-harness/run.py --quick         # fast smoke run
    python3 tools/diff-harness/run.py --nightly       # extended randomized fuzzing (30,000 vectors + snippets)
    python3 tools/diff-harness/run.py --fuzz-vectors 25000 --seed 0x1234
    python3 tools/diff-harness/run.py --inject-failure  # verify non-zero exit + nf dump
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, List, Sequence, Tuple, TypeVar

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
    build_int_fuzz_corpus,
    build_int_fuzz_snippets,
    build_mem_corpus,
    build_mem_fuzz_corpus,
    build_mem_fuzz_snippets,
    build_mem_snippet_case,
    build_snippet_case,
)
from corpus_fpsimd import (  # noqa: E402
    ALL_FPSIMD_DP_CLASSES,
    ALL_FPSIMD_MEM_CLASSES,
    FP16_ONLY_CLASSES,
    build_fpsimd_corpus,
    build_fpsimd_fuzz_corpus,
    build_fpsimd_fuzz_snippets,
    build_fpsimd_mem_corpus,
    build_fpsimd_mem_fuzz_corpus,
    build_fpsimd_snippet_case,
    build_xml_simd_cases,
    detect_host_features,
)

MemDiff = List[Tuple[int, int]]
MemExpected = Tuple[RegState, MemDiff]
_TExp = TypeVar("_TExp")

DEFAULT_NIGHTLY_VECTORS = 30_000
DEFAULT_NIGHTLY_SNIPPETS = 48
DEFAULT_INT_CHUNK_SIZE = 2000
DEFAULT_MEM_CHUNK_SIZE = 1000
DEFAULT_FP_DP_CHUNK_SIZE = 1000
DEFAULT_FP_MEM_CHUNK_SIZE = 500
DEFAULT_SNIPPET_CHUNK_SIZE = 16

# ---------------------------------------------------------------------------
# Direct @zeroae/antt binary & warm cache resolution
# ---------------------------------------------------------------------------

def resolve_antt_binary() -> Tuple[Path, Path]:
    """Resolve the direct native `@zeroae/antt` binary and its std/native lib directory."""
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin is not None:
        p: Path | None = None
        if env_bin:
            if os.sep in env_bin or (os.altsep and os.altsep in env_bin):
                p = Path(env_bin)
            else:
                found = shutil.which(env_bin)
                p = Path(found) if found is not None else Path(env_bin)
        if p is None or not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(
                f"ANTT_BIN={env_bin!r} does not exist or is not executable"
            )
        antt_bin = p.resolve()
        try:
            home_out = subprocess.check_output(
                [str(antt_bin), "home"], text=True, stderr=subprocess.DEVNULL
            ).strip()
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


_FATAL_SIGNAL_RE = re.compile(r"\bnative_exec: fatal signal (\d+) on case (-?\d+)\b")


class NativeExecError(RuntimeError):
    """Raised when `native_exec` exits non-zero or violates its wire protocol."""


class NativeUnsupportedInstructionError(NativeExecError):
    """Raised when `native_exec` terminates with SIGILL on an unsupported instruction."""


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
        send_vec = c.uses_fp or any(c.pre.v)
        if send_vec:
            parts.append("V")
            parts.extend(f"{v:x}" for v in c.pre.v)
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
        msg = (
            f"native_exec failed with exit code {res.returncode}"
            + (f": {err}" if err else "")
        )
        m = _FATAL_SIGNAL_RE.search(err)
        sig_num = int(m.group(1)) if m else None
        case_idx = int(m.group(2)) if m else None
        if (
            res.returncode == 128 + int(signal.SIGILL)
            and sig_num == int(signal.SIGILL)
            and case_idx is not None
            and case_idx >= 0
        ):
            raise NativeUnsupportedInstructionError(msg)
        raise NativeExecError(msg)

    raw_lines = res.stdout.strip().splitlines()
    if len(raw_lines) != len(cases):
        raise NativeExecError(f"Expected {len(cases)} native outputs, got {len(raw_lines)}")

    outs: List[MemExpected] = []
    for c, line in zip(cases, raw_lines):
        toks = line.split()
        send_vec = c.uses_fp or any(c.pre.v)
        pos = 38
        if len(toks) < pos:
            raise NativeExecError(f"Unexpected native_exec tokens ({len(toks)}): {line}")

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

        vs_out = [0] * 32
        if send_vec:
            if len(toks) < pos + 33 or toks[pos] != "V":
                raise NativeExecError(f"Expected V section from native_exec: {line}")
            vs_out = [int(toks[pos + 1 + i], 16) for i in range(32)]
            pos += 33

        mem_diff: MemDiff = []
        if c.uses_mem:
            if len(toks) < pos + 4 or toks[pos] != "M":
                raise NativeExecError(f"Expected M suffix from native_exec: {line}")
            arena_base = int(toks[pos + 1], 16)
            host_dczid = int(toks[pos + 2], 16)
            n_diff = int(toks[pos + 3], 10)
            if len(toks) != pos + 4 + 2 * n_diff:
                raise NativeExecError(f"Unexpected native_exec diff count ({n_diff}): {line}")
            c.arena_base = arena_base
            c.host_dczid = host_dczid
            for reg_idx, off in c.arena_regs:
                addr = (arena_base + off) & MASK64
                if reg_idx < 31:
                    c.pre.x[reg_idx] = addr
                else:
                    c.pre.sp = addr
            mem_diff = [
                (int(toks[pos + 4 + 2 * i], 10), int(toks[pos + 5 + 2 * i], 16))
                for i in range(n_diff)
            ]
        else:
            if len(toks) != pos:
                raise NativeExecError(f"Unexpected trailing native_exec tokens ({len(toks)} != {pos}): {line}")

        reg_out = RegState(
            flags=flags_out,
            pc=pc_out,
            sp=sp_out,
            tpidr_el0=tpidr_out,
            x=xs_out,
            fpcr=fpcr_out,
            fpsr=fpsr_out,
            v=vs_out,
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


def _filter_valid_xml(
    cases: Sequence[TestCase],
    run_batch: Callable[[Sequence[TestCase]], Tuple[List[RegState], float]] = run_native_batch,
) -> List[TestCase]:
    """Return the subset of `cases` supported on host silicon, dropping only SIGILL vectors.

    Protocol errors, timeouts, SIGSEGV, and any other `RuntimeError` propagate loudly.
    """
    if not cases:
        return []
    valid: List[TestCase] = []

    def _bisect(lo: int, hi: int) -> None:
        try:
            run_batch(cases[lo:hi])
            valid.extend(cases[lo:hi])
        except NativeUnsupportedInstructionError:
            if hi - lo > 1:
                mid = (lo + hi) // 2
                _bisect(lo, mid)
                _bisect(mid, hi)

    _bisect(0, len(cases))
    return valid


# ---------------------------------------------------------------------------
# Generated AnTT DiffRun drivers & sharded `refl` / `antt nf --whole` runners
# ---------------------------------------------------------------------------

DRIVER_ANTT = """-- Generated Tier 1 Differential Harness driver over AArch64.Isa.instructionCycle
-- (unfolding AArch64.Proofs.Unfold.Int for pure-integer/branch/system shards).

from AArch64.Base.Bits use Bits, ofNat, ofNat32, ofNat64
from AArch64.Config.CpuModel use CpuModel-baseline
from AArch64.Isa use instructionCycle
from AArch64.Machine.Prog use Prog, done, exit, step
from AArch64.Machine.Request use Exit, barrier, branch, clearExcl, fetch, translate
from AArch64.Proofs.Unfold.Int use int
from AArch64.State.Flags use Flags
from AArch64.State.RegFile use GprMap, GprMap-map, VecMap, VecMap-map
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
  pub vec : VecMap ℕ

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
  vec = VecMap-map (ofNat 128) s.vec;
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
  vec = VecMap-map (λ b. b.val) r.user.vec;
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
      (cond (not (nat_eqb litAddr 0) && nat_leb litAddr a && nat_ltb a (litAddr + 16))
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

FPSIMD_DRIVER_ANTT = """-- Generated Tier 1 Differential Harness FP/AdvSIMD driver over AArch64.Isa.instructionCycle
-- (unfolding AArch64.Proofs.Unfold.FpSimd for scalar FP, AdvSIMD vector/scalar, and FP/SIMD load/store).

from AArch64.Base.Bits use ofNat32, ofNat64
from AArch64.Config.CpuModel use CpuModel, CpuModel-baseline, IdRegs-baseline
from AArch64.Config.DecodeConfig use DecodeConfig-baseline
from AArch64.Isa use instructionCycle
from AArch64.Proofs.Unfold.FpSimd use fpsimd
from AArch64.State.Regs use Regs
from DiffRun.Driver use
    CycleRaw, DiffOutcome, DiffSnap, diffExit, diffOk, diffUnexpected, driveCycle, rawExit, rawOk,
    rawUnexpected, regsToSnap, snapToRegs
from DiffRun.MemDriver use
    MemDiffOutcome, MemExecState, addAddrs, applyInit, baseContents, collectDiff, driveMemCycle,
    findOob, initArenaByte, insertSortedNat, memDiffExit, memDiffOk, memDiffOob, memDiffUnexpected,
    memRawExit, memRawOk, memRawUnexpected, runMemWordsRaw
from Prim.Native.Nat use ℕ
from std.Bool use Bool
from std.List use List, [], ◌∷◌
from std.Option use none, some

unfoldable pub mkFpCpu : Bool → ℕ → CpuModel
mkFpCpu hasFp16 dczid = record CpuModel-baseline {
  decode = record DecodeConfig-baseline { fp16 = hasFp16 };
  idRegs = record IdRegs-baseline { dczid_el0 = ofNat64 dczid };
}

unfoldable pub runFpWordsRaw : CpuModel → List ℕ → Regs → CycleRaw
runFpWordsRaw _ [] r = rawOk r
runFpWordsRaw cpu (w ∷ ws) r = elim (driveCycle (ofNat32 w) (instructionCycle cpu r)) [
  | rawOk r' ↦ runFpWordsRaw cpu ws r'
  | rawExit ex ↦ rawExit ex
  | rawUnexpected ↦ rawUnexpected
]

unfoldable pub runFpSnap : Bool → List ℕ → DiffSnap → DiffOutcome
runFpSnap hasFp16 ws s = elim (runFpWordsRaw (mkFpCpu hasFp16 4) ws (snapToRegs s)) [
  | rawOk r' ↦ diffOk (regsToSnap r')
  | rawExit ex ↦ diffExit ex
  | rawUnexpected ↦ diffUnexpected
]

unfoldable pub runFpMemSnap :
    Bool → ℕ → ℕ → ℕ → ℕ → List (ℕ × ℕ) → List ℕ → DiffSnap → MemDiffOutcome
runFpMemSnap hasFp16 dczid arenaBase litAddr litVal memInit ws s =
    let initC = applyInit arenaBase memInit (baseContents arenaBase litAddr litVal) in
    let st0 : MemExecState = record {
      regs = snapToRegs s;
      mem = initC;
      xcl = none;
      dirty = [];
    } in
    elim (runMemWordsRaw (mkFpCpu hasFp16 dczid) ws st0) [
      | memRawOk st' ↦
          elim (findOob arenaBase st'.dirty) [
            | some badAddr ↦ memDiffOob badAddr
            | none ↦ memDiffOk (regsToSnap st'.regs) (collectDiff arenaBase initC st'.mem st'.dirty)
          ]
      | memRawExit ex ↦ memDiffExit ex
      | memRawUnexpected ↦ memDiffUnexpected
    ]

pub unfolding diffFpAll = (fpsimd, snapToRegs, regsToSnap, driveCycle, initArenaByte,
    baseContents, applyInit, insertSortedNat, addAddrs, findOob, collectDiff, driveMemCycle,
    mkFpCpu, runFpWordsRaw, runFpSnap, runMemWordsRaw, runFpMemSnap)
"""


def fmt_bool(b: bool) -> str:
    return "true" if b else "false"


def fmt_snap(st: RegState) -> str:
    n, z, c, v = st.flags_tuple()
    gpr_fields = "; ".join(f"x{i} = {st.x[i]}" for i in range(31))
    if any(st.v):
        vec_fields = "; ".join(f"v{i} = {st.v[i]}" for i in range(32))
        vec_expr = f"record {{ {vec_fields} }}"
    else:
        vec_expr = "VecMap-const 0"
    return (
        f"record {{ "
        f"flags = record {{ n = {fmt_bool(n)}; z = {fmt_bool(z)}; c = {fmt_bool(c)}; v = {fmt_bool(v)} }}; "
        f"pc = {st.pc}; sp = {st.sp}; tpidr_el0 = {st.tpidr_el0}; "
        f"fpcr = {st.fpcr}; fpsr = {st.fpsr}; "
        f"gpr = record {{ {gpr_fields} }}; "
        f"vec = {vec_expr} }}"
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


def fmt_fp_mem_call(c: TestCase, has_fp16: bool) -> str:
    lit_addr = ((c.pre.pc + c.lit_delta) & MASK64) if c.lit_delta != 0 else 0
    return (
        f"runFpMemSnap {fmt_bool(has_fp16)} {c.host_dczid} {c.arena_base} {lit_addr} {c.lit_val} "
        f"{fmt_pair_list(c.mem_init)} {fmt_word_list(c.words)} ({fmt_snap(c.pre)})"
    )


def _with_vec_const_import(header: str, body: str) -> str:
    if "VecMap-const" in body:
        return "from AArch64.State.RegFile use VecMap-const\n" + header + body
    return header + body


def setup_run_project(
    lib_dir: Path,
    shard_names: Sequence[str],
    all_mod: str | None = "All",
    include_mem_driver: bool = False,
    include_fp_driver: bool = False,
    extra_mods: Sequence[str] = (),
) -> Path:
    if include_fp_driver:
        include_mem_driver = True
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

    fp_driver_path = src_dir / "FpSimdDriver.antt"
    if include_fp_driver:
        if not fp_driver_path.exists() or fp_driver_path.read_text() != FPSIMD_DRIVER_ANTT:
            fp_driver_path.write_text(FPSIMD_DRIVER_ANTT)

    keep = {"Lib.antt", "Driver.antt", "MemDriver.antt", "FpSimdDriver.antt"}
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
    if include_fp_driver:
        lib_lines.append("pub mod FpSimdDriver")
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
        body_lines: List[str] = []
        for idx in idxs:
            c = cases[idx]
            exp = expected[idx]
            body_lines.append(
                f"t{idx} : runSnap {fmt_word_list(c.words)} ({fmt_snap(c.pre)}) ≡ diffOk ({fmt_snap(exp)})\n"
                f"unfolding diffAll\n"
                f"t{idx} = refl\n\n"
            )
        body_lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"S{s_idx}.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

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
        body_lines: List[str] = []
        for idx in idxs:
            c = cases[idx]
            exp_regs, exp_diff = expected[idx]
            body_lines.append(
                f"t{idx} : {fmt_mem_call(c)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
                f"unfolding diffMemAll\n"
                f"t{idx} = refl\n\n"
            )
        body_lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"M{s_idx}.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

    all_lines = ["from std.List use List, [], ◌∷◌"]
    all_lines.extend(f"from DiffRun.M{i} use done as d{i}" for i in range(num_shards))
    all_lines.append("")
    all_lines.append("pub allDone : List (Unit {0})")
    all_lines.append("allDone = [ " + ", ".join(f"d{i}" for i in range(num_shards)) + " ]")
    (src_dir / "MemAll.antt").write_text("\n".join(all_lines) + "\n")
    return shard_names


def emit_fp_refl_shards(
    src_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    has_fp16: bool,
    num_shards: int,
) -> List[str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"F{i}" for i in range(num_shards)]
    buckets: List[List[int]] = [[] for _ in range(num_shards)]
    for idx in range(len(cases)):
        buckets[idx % num_shards].append(idx)

    header = (
        "from DiffRun.Driver use diffOk\n"
        "from DiffRun.FpSimdDriver use diffFpAll, runFpSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    for s_idx, idxs in enumerate(buckets):
        body_lines: List[str] = []
        for idx in idxs:
            c = cases[idx]
            exp = expected[idx]
            body_lines.append(
                f"t{idx} : runFpSnap {fmt_bool(has_fp16)} {fmt_word_list(c.words)} ({fmt_snap(c.pre)}) ≡ diffOk ({fmt_snap(exp)})\n"
                f"unfolding diffFpAll\n"
                f"t{idx} = refl\n\n"
            )
        body_lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"F{s_idx}.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

    all_lines = ["from std.List use List, [], ◌∷◌"]
    all_lines.extend(f"from DiffRun.F{i} use done as d{i}" for i in range(num_shards))
    all_lines.append("")
    all_lines.append("pub allDone : List (Unit {0})")
    all_lines.append("allDone = [ " + ", ".join(f"d{i}" for i in range(num_shards)) + " ]")
    (src_dir / "FpAll.antt").write_text("\n".join(all_lines) + "\n")
    return shard_names


def emit_fp_mem_refl_shards(
    src_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    has_fp16: bool,
    num_shards: int,
) -> List[str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"FM{i}" for i in range(num_shards)]
    buckets: List[List[int]] = [[] for _ in range(num_shards)]
    for idx in range(len(cases)):
        buckets[idx % num_shards].append(idx)

    header = (
        "from DiffRun.FpSimdDriver use diffFpAll, runFpMemSnap\n"
        "from DiffRun.MemDriver use memDiffOk\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    for s_idx, idxs in enumerate(buckets):
        body_lines: List[str] = []
        for idx in idxs:
            c = cases[idx]
            exp_regs, exp_diff = expected[idx]
            body_lines.append(
                f"t{idx} : {fmt_fp_mem_call(c, has_fp16)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
                f"unfolding diffFpAll\n"
                f"t{idx} = refl\n\n"
            )
        body_lines.append("pub done : Unit {0}\ndone = tt\n")
        (src_dir / f"FM{s_idx}.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

    all_lines = ["from std.List use List, [], ◌∷◌"]
    all_lines.extend(f"from DiffRun.FM{i} use done as d{i}" for i in range(num_shards))
    all_lines.append("")
    all_lines.append("pub allDone : List (Unit {0})")
    all_lines.append("allDone = [ " + ", ".join(f"d{i}" for i in range(num_shards)) + " ]")
    (src_dir / "FpMemAll.antt").write_text("\n".join(all_lines) + "\n")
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
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="All", include_mem_driver=False, include_fp_driver=False)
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
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="MemAll", include_mem_driver=True, include_fp_driver=False)
    emit_mem_refl_shards(src_dir, cases, expected, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/MemAll.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def run_sharded_fp_check(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    has_fp16: bool,
    num_shards: int,
    jobs: int,
) -> Tuple[int, float, str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"F{i}" for i in range(num_shards)]
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="FpAll", include_fp_driver=True)
    emit_fp_refl_shards(src_dir, cases, expected, has_fp16, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/FpAll.antt"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
    dt = time.perf_counter() - t0
    return res.returncode, dt, res.stdout + res.stderr


def run_sharded_fp_mem_check(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    has_fp16: bool,
    num_shards: int,
    jobs: int,
) -> Tuple[int, float, str]:
    num_shards = max(1, min(num_shards, len(cases)))
    shard_names = [f"FM{i}" for i in range(num_shards)]
    src_dir = setup_run_project(lib_dir, shard_names, all_mod="FpMemAll", include_fp_driver=True)
    emit_fp_mem_refl_shards(src_dir, cases, expected, has_fp16, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/FpMemAll.antt"]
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

    header = (
        "from DiffRun.Driver use DiffOutcome, runSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n\n"
    )
    body_lines: List[str] = []
    for fid in fail_ids:
        c = cases[fid]
        body_lines.append(
            f"pub f{fid} : DiffOutcome\n"
            f"f{fid} = runSnap {fmt_word_list(c.words)} ({fmt_snap(c.pre)})\n\n"
        )
    (src_dir / "NfFail.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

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

    header = (
        "from DiffRun.MemDriver use MemDiffOutcome, runMemSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n\n"
    )
    body_lines: List[str] = []
    for fid in fail_ids:
        c = cases[fid]
        body_lines.append(
            f"pub f{fid} : MemDiffOutcome\n"
            f"f{fid} = {fmt_mem_call(c)}\n\n"
        )
    (src_dir / "NfMemFail.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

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


def dump_fp_nf_failures(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[RegState],
    has_fp16: bool,
    check_output: str,
) -> List[str]:
    """Minimal `antt nf --whole` failure dump for any failing FP/AdvSIMD `t<id>` declaration."""
    fail_ids = parse_failing_ids(check_output)
    print("\n=== DIFFERENTIAL FP/ADVSIMD MISMATCH DETECTED ===", file=sys.stderr)
    if not fail_ids:
        print("Could not extract failing `t<id>` from `antt check` output:", file=sys.stderr)
        print(check_output[-2000:], file=sys.stderr)
        return []

    print(f"Failing fp case IDs ({len(fail_ids)}): {', '.join(f't{i}' for i in fail_ids)}", file=sys.stderr)
    src_dir = setup_run_project(
        lib_dir, shard_names=[], all_mod=None, include_fp_driver=True, extra_mods=["NfFpFail"]
    )

    header = (
        "from DiffRun.Driver use DiffOutcome\n"
        "from DiffRun.FpSimdDriver use runFpSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n\n"
    )
    body_lines: List[str] = []
    for fid in fail_ids:
        c = cases[fid]
        body_lines.append(
            f"pub f{fid} : DiffOutcome\n"
            f"f{fid} = runFpSnap {fmt_bool(has_fp16)} {fmt_word_list(c.words)} ({fmt_snap(c.pre)})\n\n"
        )
    (src_dir / "NfFpFail.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

    dumped: List[str] = []
    for fid in fail_ids[:16]:
        c = cases[fid]
        exp = expected[fid]
        print(
            f"\n--- FP Failure t{fid} ({c.enc_class}: {c.name}) ---\n"
            f"  desc    : {c.desc}\n"
            f"  words   : {' '.join(f'0x{w:08x}' for w in c.words)}\n"
            f"  fpcr/sr : pre=({c.pre.fpcr:#x}, {c.pre.fpsr:#x}) silicon=({exp.fpcr:#x}, {exp.fpsr:#x})\n"
            f"  silicon : {fmt_snap(exp)}",
            file=sys.stderr,
        )
        decl_name = f"f{fid}"
        cmd = [str(antt_bin), "nf", "--whole", "Run/NfFpFail.antt", decl_name]
        res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
        out_text = (res.stdout or res.stderr).strip()
        print(f"  model (`antt nf --whole Run/NfFpFail.antt {decl_name}`, exit={res.returncode}):", file=sys.stderr)
        print(out_text, file=sys.stderr)
        if res.returncode == 0 and ("diffOk" in out_text or "diffExit" in out_text):
            dumped.append(decl_name)
    if len(fail_ids) > 16:
        print(f"\n... ({len(fail_ids) - 16} additional failing case(s) omitted)", file=sys.stderr)
    return dumped


def dump_fp_mem_nf_failures(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    cases: Sequence[TestCase],
    expected: Sequence[MemExpected],
    has_fp16: bool,
    check_output: str,
) -> List[str]:
    """Minimal `antt nf --whole` failure dump for any failing FP/AdvSIMD memory/structure `t<id>`."""
    fail_ids = parse_failing_ids(check_output)
    print("\n=== DIFFERENTIAL FP/ADVSIMD MEMORY MISMATCH DETECTED ===", file=sys.stderr)
    if not fail_ids:
        print("Could not extract failing `t<id>` from `antt check` output:", file=sys.stderr)
        print(check_output[-2000:], file=sys.stderr)
        return []

    print(f"Failing fp-mem case IDs ({len(fail_ids)}): {', '.join(f't{i}' for i in fail_ids)}", file=sys.stderr)
    src_dir = setup_run_project(
        lib_dir, shard_names=[], all_mod=None, include_fp_driver=True, extra_mods=["NfFpMemFail"]
    )

    header = (
        "from DiffRun.FpSimdDriver use runFpMemSnap\n"
        "from DiffRun.MemDriver use MemDiffOutcome\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n\n"
    )
    body_lines: List[str] = []
    for fid in fail_ids:
        c = cases[fid]
        body_lines.append(
            f"pub f{fid} : MemDiffOutcome\n"
            f"f{fid} = {fmt_fp_mem_call(c, has_fp16)}\n\n"
        )
    (src_dir / "NfFpMemFail.antt").write_text(_with_vec_const_import(header, "".join(body_lines)))

    dumped: List[str] = []
    for fid in fail_ids[:16]:
        c = cases[fid]
        exp_regs, exp_diff = expected[fid]
        print(
            f"\n--- FP Mem Failure t{fid} ({c.enc_class}: {c.name}) ---\n"
            f"  desc         : {c.desc}\n"
            f"  words        : {' '.join(f'0x{w:08x}' for w in c.words)}\n"
            f"  arena_base   : {c.arena_base:#x}\n"
            f"  silicon regs : {fmt_snap(exp_regs)}\n"
            f"  silicon mem  : {fmt_pair_list(exp_diff)}",
            file=sys.stderr,
        )
        decl_name = f"f{fid}"
        cmd = [str(antt_bin), "nf", "--whole", "Run/NfFpMemFail.antt", decl_name]
        res = subprocess.run(cmd, cwd=RUN_PROJ_DIR, env=antt_env(cache_dir), text=True, capture_output=True)
        out_text = (res.stdout or res.stderr).strip()
        print(f"  model (`antt nf --whole Run/NfFpMemFail.antt {decl_name}`, exit={res.returncode}):", file=sys.stderr)
        print(out_text, file=sys.stderr)
        if res.returncode == 0 and ("memDiffOk" in out_text or "memDiffExit" in out_text or "memDiffOob" in out_text):
            dumped.append(decl_name)
    if len(fail_ids) > 16:
        print(f"\n... ({len(fail_ids) - 16} additional failing case(s) omitted)", file=sys.stderr)
    return dumped


def run_inject_fp_failure_gate(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    seed: int,
    has_fp16: bool,
    shards: int,
    jobs: int,
) -> Tuple[bool, str]:
    """Verify a corrupted V0 upper bit and FPSR bit in an FP/AdvSIMD shard trigger
    `antt check` failure and dump `diffOk` via `antt nf --whole`."""
    cases = build_fpsimd_corpus(seed=seed, quick=True, has_fp16=has_fp16)[:8]
    expected, _ = run_native_batch(cases)
    expected[2].v[0] ^= 1 << 97
    expected[5].fpsr ^= 0x10
    rc, dt, out = run_sharded_fp_check(
        antt_bin, lib_dir, cache_dir, cases, expected, has_fp16, min(shards, 4), min(jobs, 4)
    )
    summary = f"Injected 2 FP mismatches (V0/FPSR) at [2, 5] -> antt check exited {rc} in {dt*1000:.1f} ms"
    if rc == 0:
        return False, f"{summary}; ERROR: injected FP mismatch unexpectedly passed!"
    fail_ids = parse_failing_ids(out)
    if fail_ids != [2, 5]:
        print(out[-2000:], file=sys.stderr)
        return False, f"{summary}; ERROR: expected failing IDs [2, 5], got {fail_ids}"
    dumped = dump_fp_nf_failures(antt_bin, lib_dir, cache_dir, cases, expected, has_fp16, out)
    if dumped != ["f2", "f5"]:
        return False, f"{summary}; ERROR: expected nf dumps ['f2', 'f5'], got {dumped}"
    return True, summary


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
    header = (
        "from DiffRun.Driver use diffAll, diffOk, runSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    body = (
        f"pub t0 : runSnap {fmt_word_list(case.words)} ({fmt_snap(case.pre)}) ≡ diffOk ({fmt_snap(exp)})\n"
        "unfolding diffAll\n"
        "t0 = refl\n"
    )
    (src_dir / "Bench.antt").write_text(_with_vec_const_import(header, body))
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
    header = (
        "from DiffRun.MemDriver use diffMemAll, memDiffOk, runMemSnap\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    body = (
        f"pub t0 : {fmt_mem_call(case)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
        "unfolding diffMemAll\n"
        "t0 = refl\n"
    )
    (src_dir / "MemBench.antt").write_text(_with_vec_const_import(header, body))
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


def run_report_fp_mem_single(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    case: TestCase,
    exp: MemExpected,
    has_fp16: bool,
) -> Tuple[int, float, dict | None, str]:
    """Run `antt report` on a single FP/AdvSIMD memory snippet under `AArch64.Proofs.Unfold.FpSimd`."""
    src_dir = setup_run_project(
        lib_dir, shard_names=[], all_mod=None, include_fp_driver=True, extra_mods=["FpMemBench"]
    )
    exp_regs, exp_diff = exp
    header = (
        "from DiffRun.FpSimdDriver use diffFpAll, runFpMemSnap\n"
        "from DiffRun.MemDriver use memDiffOk\n"
        "from std.Bool use false, true\n"
        "from std.List use [], ◌∷◌\n"
        "from std.Path use refl, ◌≡◌\n\n"
    )
    body = (
        f"pub t0 : {fmt_fp_mem_call(case, has_fp16)} ≡ memDiffOk ({fmt_snap(exp_regs)}) {fmt_pair_list(exp_diff)}\n"
        "unfolding diffFpAll\n"
        "t0 = refl\n"
    )
    (src_dir / "FpMemBench.antt").write_text(_with_vec_const_import(header, body))
    cmd = [str(antt_bin), "report", "Run/FpMemBench.antt"]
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
# Extended randomized fuzzing (chunked sharded execution)
# ---------------------------------------------------------------------------

def partition_fuzz_counts(total: int) -> Tuple[int, int, int, int]:
    """Split `total` fuzz vectors across (int, mem, fp_dp, fp_mem) with exact sum."""
    if total <= 0:
        return (0, 0, 0, 0)
    if total < 4:
        counts = [0, 0, 0, 0]
        for i in range(total):
            counts[i] = 1
        return (counts[0], counts[1], counts[2], counts[3])
    # 50% integer/branch/system, 25% memory/atomic/barrier, 18% FP/AdvSIMD DP, 7% FP/AdvSIMD Mem
    mem_n = max(1, (total * 25) // 100)
    fp_dp_n = max(1, (total * 18) // 100)
    fp_mem_n = max(1, (total * 7) // 100)
    int_n = total - mem_n - fp_dp_n - fp_mem_n
    assert int_n >= 1
    return (int_n, mem_n, fp_dp_n, fp_mem_n)


def partition_snippet_counts(total: int) -> Tuple[int, int, int]:
    """Split `total` randomized multi-instruction snippets across (int, mem, fpsimd)."""
    if total <= 0:
        return (0, 0, 0)
    base, rem = divmod(total, 3)
    return (base + (1 if rem > 0 else 0), base + (1 if rem > 1 else 0), base)


def run_chunked_batch(
    label: str,
    cases: Sequence[TestCase],
    chunk_size: int,
    native_fn: Callable[[Sequence[TestCase]], Tuple[List[_TExp], float]],
    check_fn: Callable[[Sequence[TestCase], Sequence[_TExp]], Tuple[int, float, str]],
    dump_fn: Callable[[Sequence[TestCase], Sequence[_TExp], str], List[str]],
) -> Tuple[bool, float, float, int]:
    """Execute `cases` in bounded sharded chunks, aborting with `antt nf --whole` on mismatch."""
    if not cases:
        return True, 0.0, 0.0, 0
    step = max(1, chunk_size)
    total_nat = 0.0
    total_antt = 0.0
    chunks_run = 0
    total_chunks = (len(cases) + step - 1) // step

    for chunk_idx, start in enumerate(range(0, len(cases), step)):
        chunks_run = chunk_idx + 1
        chunk = cases[start : start + step]
        try:
            expected, dt_nat = native_fn(chunk)
        except RuntimeError as exc:
            detail = (
                f"{label} native execution failed in chunk {chunks_run}/{total_chunks} "
                f"(global offset {start}, cases [{start}..{start + len(chunk) - 1}])"
            )
            m = re.search(r"\bon case (\d+)\b", str(exc))
            if m:
                local_idx = int(m.group(1))
                if 0 <= local_idx < len(chunk):
                    fc = chunk[local_idx]
                    hex_words = " ".join(f"0x{w:08x}" for w in fc.words)
                    detail += (
                        f"; failing case #{start + local_idx} "
                        f"(chunk index {local_idx}): {fc.name} [{fc.enc_class}] words=[{hex_words}]"
                    )
            raise RuntimeError(f"{detail}: {exc}") from exc
        total_nat += dt_nat
        rc, dt_antt, out = check_fn(chunk, expected)
        total_antt += dt_antt
        if rc != 0:
            print(
                f"FAIL: {label} chunk {chunks_run}/{total_chunks} "
                f"(cases [{start}..{start + len(chunk) - 1}]) failed with rc={rc}",
                file=sys.stderr,
            )
            dump_fn(chunk, expected, out)
            return False, total_nat, total_antt, chunks_run
    return True, total_nat, total_antt, chunks_run


def _effective_chunk_size(default_size: int, override: int | None) -> int:
    if override is not None and override > 0:
        return override
    return default_size


def run_fuzz_mode(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    total_vectors: int,
    total_snippets: int,
    seed: int,
    has_fp16: bool,
    shards: int,
    jobs: int,
    chunk_size_override: int | None = None,
) -> int:
    """Run extended randomized fuzzing across integer, memory/atomic, FP/AdvSIMD, and snippets."""
    t_all = time.perf_counter()
    int_n, mem_n, fp_dp_n, fp_mem_n = partition_fuzz_counts(total_vectors)
    int_sn, mem_sn, fp_sn = partition_snippet_counts(total_snippets)

    int_chunk = _effective_chunk_size(DEFAULT_INT_CHUNK_SIZE, chunk_size_override)
    mem_chunk = _effective_chunk_size(DEFAULT_MEM_CHUNK_SIZE, chunk_size_override)
    fp_dp_chunk = _effective_chunk_size(DEFAULT_FP_DP_CHUNK_SIZE, chunk_size_override)
    fp_mem_chunk = _effective_chunk_size(DEFAULT_FP_MEM_CHUNK_SIZE, chunk_size_override)
    snip_chunk = _effective_chunk_size(DEFAULT_SNIPPET_CHUNK_SIZE, chunk_size_override)

    print(
        f"  Fuzz mode   : {total_vectors:,} vectors ({int_n:,} int, {mem_n:,} mem, "
        f"{fp_dp_n:,} fp_dp, {fp_mem_n:,} fp_mem) + {total_snippets} snippets "
        f"| seed={seed:#x} ({seed})"
    )

    covered_groups: set[str] = set()
    family_group_counts: List[int] = []

    vector_specs = [
        (
            "Fuzz Int",
            "Fuzz Int",
            "Encoding Classes",
            "Unfold.Int",
            int_n,
            int_chunk,
            lambda: build_int_fuzz_corpus(count=int_n, seed=seed),
            run_native_batch,
            lambda ch, exp: run_sharded_check(antt_bin, lib_dir, cache_dir, ch, exp, shards, jobs),
            lambda ch, exp, out: dump_nf_failures(antt_bin, lib_dir, cache_dir, ch, exp, out),
        ),
        (
            "Fuzz Mem",
            "Fuzz Mem",
            "Encoding Classes",
            "Unfold.Mem",
            mem_n,
            mem_chunk,
            lambda: build_mem_fuzz_corpus(count=mem_n, seed=seed ^ 0x5E18),
            run_native_mem_batch,
            lambda ch, exp: run_sharded_mem_check(antt_bin, lib_dir, cache_dir, ch, exp, shards, jobs),
            lambda ch, exp, out: dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, ch, exp, out),
        ),
        (
            "Fuzz FP/SIMD DP",
            "Fuzz FP DP",
            "Encoding Classes",
            "Unfold.FpSimd",
            fp_dp_n,
            fp_dp_chunk,
            lambda: build_fpsimd_fuzz_corpus(count=fp_dp_n, seed=seed ^ 0xF919, has_fp16=has_fp16),
            run_native_batch,
            lambda ch, exp: run_sharded_fp_check(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, shards, jobs
            ),
            lambda ch, exp, out: dump_fp_nf_failures(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, out
            ),
        ),
        (
            "Fuzz FP/SIMD Mem",
            "Fuzz FP Mem",
            "generator groups",
            "Unfold.FpSimd",
            fp_mem_n,
            fp_mem_chunk,
            lambda: build_fpsimd_mem_fuzz_corpus(count=fp_mem_n, seed=seed ^ 0xF950, has_fp16=has_fp16),
            run_native_mem_batch,
            lambda ch, exp: run_sharded_fp_mem_check(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, shards, jobs
            ),
            lambda ch, exp, out: dump_fp_mem_nf_failures(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, out
            ),
        ),
    ]

    for label, col, unit, unfold, count, chunk_sz, build_fn, nat_fn, chk_fn, dmp_fn in vector_specs:
        if count <= 0:
            family_group_counts.append(0)
            continue
        cases = build_fn()
        groups = {c.enc_class for c in cases}
        covered_groups.update(groups)
        family_group_counts.append(len(groups))
        ok, dt_nat, dt_antt, n_chunks = run_chunked_batch(
            label=label,
            cases=cases,
            chunk_size=chunk_sz,
            native_fn=nat_fn,
            check_fn=chk_fn,
            dump_fn=dmp_fn,
        )
        if not ok:
            return 1
        print(
            f"  {col:<12}: {len(cases):,} vectors across {len(groups)} {unit} "
            f"({n_chunks} chunks, {unfold}) | native {dt_nat*1000:.1f} ms | "
            f"antt {dt_antt*1000:.1f} ms ({len(cases)/max(dt_antt, 1e-6):,.0f} cases/s) | 0 mismatches"
        )

    snippet_specs = [
        (
            "Fuzz Int Snippets",
            "Fuzz Snips I",
            "int snippets",
            "Unfold.Int",
            int_sn,
            lambda: build_int_fuzz_snippets(count=int_sn, seed=seed),
            run_native_batch,
            lambda ch, exp: run_sharded_check(antt_bin, lib_dir, cache_dir, ch, exp, shards, jobs),
            lambda ch, exp, out: dump_nf_failures(antt_bin, lib_dir, cache_dir, ch, exp, out),
        ),
        (
            "Fuzz Mem Snippets",
            "Fuzz Snips M",
            "mem snippets",
            "Unfold.Mem",
            mem_sn,
            lambda: build_mem_fuzz_snippets(count=mem_sn, seed=seed ^ 0x5E18),
            run_native_mem_batch,
            lambda ch, exp: run_sharded_mem_check(antt_bin, lib_dir, cache_dir, ch, exp, shards, jobs),
            lambda ch, exp, out: dump_mem_nf_failures(antt_bin, lib_dir, cache_dir, ch, exp, out),
        ),
        (
            "Fuzz FP Snippets",
            "Fuzz Snips F",
            "fp/simd snippets",
            "Unfold.FpSimd",
            fp_sn,
            lambda: build_fpsimd_fuzz_snippets(count=fp_sn, seed=seed ^ 0xF919, has_fp16=has_fp16),
            run_native_mem_batch,
            lambda ch, exp: run_sharded_fp_mem_check(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, shards, jobs
            ),
            lambda ch, exp, out: dump_fp_mem_nf_failures(
                antt_bin, lib_dir, cache_dir, ch, exp, has_fp16, out
            ),
        ),
    ]

    total_snip_insns = 0
    for label, col, kind_desc, unfold, count, build_fn, nat_fn, chk_fn, dmp_fn in snippet_specs:
        if count <= 0:
            continue
        snips = build_fn()
        insns = sum(len(c.words) for c in snips)
        total_snip_insns += insns
        ok, dt_nat, dt_antt, n_chunks = run_chunked_batch(
            label=label,
            cases=snips,
            chunk_size=snip_chunk,
            native_fn=nat_fn,
            check_fn=chk_fn,
            dump_fn=dmp_fn,
        )
        if not ok:
            return 1
        print(
            f"  {col:<12}: {len(snips)} {kind_desc} ({insns} insns, {n_chunks} chunks, {unfold}) "
            f"| native {dt_nat*1000:.1f} ms | antt {dt_antt*1000:.1f} ms | 0 mismatches"
        )

    n_int, n_mem, n_fp, n_fpmem = family_group_counts
    elapsed = time.perf_counter() - t_all
    print(
        f"\nPASS: 0 mismatches across {total_vectors} fuzz vectors "
        f"({len(covered_groups)} generator groups: {n_int} int, {n_mem} mem, {n_fp} fp-dp, {n_fpmem} fp-mem) "
        f"and {total_snippets} randomized multi-instruction snippets "
        f"({total_snip_insns} snippet insns, seed={seed:#x}) in {elapsed:.2f} s."
    )
    return 0


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def non_negative_int(value: str) -> int:
    count = int(value)
    if count < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Tier 1 native AArch64 Differential Harness")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--ci",
        action="store_true",
        help="CI gate mode: full int+mem+fpsimd class corpus + 1000-insn snippet + inject-failure self-checks",
    )
    modes.add_argument("--quick", action="store_true", help="Fast smoke mode (reduced vectors, snippets up to 100)")
    modes.add_argument(
        "--inject-failure",
        action="store_true",
        help="Inject a deliberate mismatch to verify `antt nf --whole` dump and non-zero exit",
    )
    parser.add_argument(
        "--nightly",
        action="store_true",
        help=(
            f"Extended randomized fuzzing mode (defaults to {DEFAULT_NIGHTLY_VECTORS:,} vectors "
            f"plus {DEFAULT_NIGHTLY_SNIPPETS} randomized multi-instruction snippets in bounded chunks)"
        ),
    )
    parser.add_argument(
        "--fuzz-vectors",
        type=int,
        default=None,
        help="Run extended randomized fuzzing with N total vectors across int, mem, and FP/AdvSIMD classes",
    )
    parser.add_argument(
        "--fuzz-snippets",
        type=int,
        default=None,
        help="Number of randomized multi-instruction snippets (int, mem, FP/AdvSIMD) to run in fuzz mode",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=None,
        help="Override max vectors per sharded `antt check` chunk in fuzz mode (omit for per-family defaults)",
    )
    parser.add_argument(
        "--xml-vectors",
        action="store_true",
        help="Also validate ALL valid simd_dp encodings from tools/a64-spec/emit_vectors.py (requires cached XML)",
    )
    parser.add_argument(
        "--seed",
        type=lambda s: int(s, 0),
        default=0xA64_2026,
        help="Deterministic PRNG seed (decimal or 0x hex)",
    )
    parser.add_argument(
        "--shards", type=non_negative_int, default=0, help="Shard count (0 or omitted uses min(nproc, 16))"
    )
    parser.add_argument("--jobs", type=non_negative_int, default=0, help="Parallel antt jobs (0 or omitted uses nproc)")
    parser.add_argument("--no-benchmark", action="store_true", help="Skip `antt report` snippet scaling table")
    args = parser.parse_args()

    if args.inject_failure and args.xml_vectors:
        parser.error("--inject-failure cannot be combined with --xml-vectors")

    fuzz_mode = args.nightly or (args.fuzz_vectors is not None)
    if args.fuzz_vectors is not None and args.fuzz_vectors <= 0:
        parser.error("--fuzz-vectors must be a positive integer")
    if args.fuzz_snippets is not None and args.fuzz_snippets < 0:
        parser.error("--fuzz-snippets must be a non-negative integer")
    if args.chunk_size is not None and args.chunk_size <= 0:
        parser.error("--chunk-size must be a positive integer")
    if args.fuzz_snippets is not None and not fuzz_mode:
        parser.error("--fuzz-snippets requires --nightly or --fuzz-vectors")
    if args.chunk_size is not None and not fuzz_mode:
        parser.error("--chunk-size requires --nightly or --fuzz-vectors")
    if fuzz_mode:
        conflicts = [
            flag
            for flag, active in (
                ("--ci", args.ci),
                ("--quick", args.quick),
                ("--inject-failure", args.inject_failure),
                ("--xml-vectors", args.xml_vectors),
            )
            if active
        ]
        if conflicts:
            parser.error(
                f"fuzz mode (--nightly/--fuzz-vectors) cannot be combined with {', '.join(conflicts)}"
            )

    nproc = os.cpu_count() or 4
    jobs = args.jobs or nproc
    shards = args.shards or min(nproc, 16)
    host_feats = detect_host_features()
    has_fp16 = host_feats["fp16"]

    antt_bin, lib_dir = resolve_antt_binary()
    cache_dir = resolve_cache_dir()
    ensure_lib_symlink(AARCH64_DIR, lib_dir)
    ensure_native_exec()

    print("=== Tier 1 Native AArch64 Differential Harness ===")
    print(f"  AnTT binary : {antt_bin}")
    print(f"  Cache dir   : {cache_dir}")
    print(f"  Shards/Jobs : {shards} / {jobs}")
    print(
        f"  Host SIMD   : fp={host_feats['fp']} asimd={host_feats['asimd']} "
        f"fp16={has_fp16} rdm={host_feats['rdm']}"
    )

    if args.inject_failure:
        ok, msg = run_inject_failure_gate(antt_bin, lib_dir, cache_dir, args.seed, shards, jobs)
        print(f"  {msg}")
        if not ok:
            return 2
        return 1

    if fuzz_mode:
        total_vectors = args.fuzz_vectors if args.fuzz_vectors is not None else DEFAULT_NIGHTLY_VECTORS
        if args.fuzz_snippets is not None:
            total_snippets = args.fuzz_snippets
        elif args.nightly:
            total_snippets = DEFAULT_NIGHTLY_SNIPPETS
        else:
            total_snippets = min(DEFAULT_NIGHTLY_SNIPPETS, max(3, total_vectors // 100))
        return run_fuzz_mode(
            antt_bin=antt_bin,
            lib_dir=lib_dir,
            cache_dir=cache_dir,
            total_vectors=total_vectors,
            total_snippets=total_snippets,
            seed=args.seed,
            has_fp16=has_fp16,
            shards=shards,
            jobs=jobs,
            chunk_size_override=args.chunk_size,
        )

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

    # 3. Deterministic FP & AdvSIMD register corpus (Unfold.FpSimd)
    fp_cases = build_fpsimd_corpus(seed=args.seed ^ 0xF919, quick=args.quick, has_fp16=has_fp16)
    fp_expected, dt_fnat = run_native_batch(fp_cases)
    rc_f, dt_fantt, out_f = run_sharded_fp_check(
        antt_bin, lib_dir, cache_dir, fp_cases, fp_expected, has_fp16, shards, jobs
    )
    if rc_f != 0:
        dump_fp_nf_failures(antt_bin, lib_dir, cache_dir, fp_cases, fp_expected, has_fp16, out_f)
        return 1
    active_fp_classes = len(ALL_FPSIMD_DP_CLASSES) - (0 if has_fp16 else len(FP16_ONLY_CLASSES))
    print(
        f"  FP/SIMD DP  : {len(fp_cases)} vectors across {active_fp_classes} Encoding Classes (Unfold.FpSimd) "
        f"| native {dt_fnat*1000:.1f} ms | antt {dt_fantt*1000:.1f} ms ({len(fp_cases)/dt_fantt:,.0f} cases/s) "
        f"| 0 mismatches"
    )

    # 4. Deterministic FP & AdvSIMD Load/Store & Structure corpus (Unfold.FpSimd)
    fp_mem_cases = build_fpsimd_mem_corpus(seed=args.seed ^ 0xF950, quick=args.quick)
    fp_mem_expected, dt_fmnat = run_native_mem_batch(fp_mem_cases)
    rc_fm, dt_fmantt, out_fm = run_sharded_fp_mem_check(
        antt_bin, lib_dir, cache_dir, fp_mem_cases, fp_mem_expected, has_fp16, shards, jobs
    )
    if rc_fm != 0:
        dump_fp_mem_nf_failures(
            antt_bin, lib_dir, cache_dir, fp_mem_cases, fp_mem_expected, has_fp16, out_fm
        )
        return 1
    print(
        f"  FP/SIMD Mem : {len(fp_mem_cases)} vectors across {len(ALL_FPSIMD_MEM_CLASSES)} groups/classes (Unfold.FpSimd) "
        f"| native {dt_fmnat*1000:.1f} ms | antt {dt_fmantt*1000:.1f} ms ({len(fp_mem_cases)/dt_fmantt:,.0f} cases/s) "
        f"| 0 mismatches"
    )

    # Optional: validate ALL silicon-valid live independent `emit_vectors.py` simd_dp encodings!
    if args.xml_vectors:
        raw_xml_cases = build_xml_simd_cases(seed=args.seed, has_fp16=has_fp16)
        xml_cases = _filter_valid_xml(raw_xml_cases)
        if not xml_cases:
            print(
                f"FAIL: --xml-vectors found no silicon-valid simd_dp vectors ({len(raw_xml_cases)} built)",
                file=sys.stderr,
            )
            return 1
        xml_expected, dt_xnat = run_native_batch(xml_cases)
        rc_x, dt_xantt, out_x = run_sharded_fp_check(
            antt_bin, lib_dir, cache_dir, xml_cases, xml_expected, has_fp16, shards, jobs
        )
        if rc_x != 0:
            dump_fp_nf_failures(
                antt_bin, lib_dir, cache_dir, xml_cases, xml_expected, has_fp16, out_x
            )
            return 1
        print(
            f"  XML simd_dp : {len(xml_cases)}/{len(raw_xml_cases)} silicon-valid Arm XML vectors (Unfold.FpSimd) "
            f"| native {dt_xnat*1000:.1f} ms | antt {dt_xantt*1000:.1f} ms ({len(xml_cases)/dt_xantt:,.0f} cases/s) "
            f"| 0 mismatches"
        )

    # 5. Multi-instruction straight-line snippets scaling up to 1,000 instructions + mixed mem & FP/SIMD snippets
    snip_lens = [1, 10, 50, 100] if args.quick else [1, 10, 50, 100, 250, 500, 1000]
    mem_snip = build_mem_snippet_case(seed=args.seed ^ 0x5E18)
    mem_snip_exp, dt_msn = run_native_mem_batch([mem_snip])
    fp_snip = build_fpsimd_snippet_case(seed=args.seed ^ 0xF919, has_fp16=has_fp16)
    fp_snip_exp, dt_fsn = run_native_mem_batch([fp_snip])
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
        rc_fs, dt_fsa, out_fs = run_sharded_fp_mem_check(
            antt_bin, lib_dir, cache_dir, [fp_snip], fp_snip_exp, has_fp16, 1, min(jobs, 4)
        )
        if rc_fs != 0:
            dump_fp_mem_nf_failures(
                antt_bin, lib_dir, cache_dir, [fp_snip], fp_snip_exp, has_fp16, out_fs
            )
            return 1
        print(
            f"  Snippets    : {snip_lens} + mem({len(mem_snip.words)}) + fpsimd({len(fp_snip.words)}) "
            f"| native {(dt_sn+dt_msn+dt_fsn)*1000:.1f} ms | antt {(dt_sa+dt_msa+dt_fsa)*1000:.1f} ms | 0 mismatches"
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
        # Also report mixed FP/AdvSIMD snippet under Unfold.FpSimd
        rc_fs, dt_frep, frep, fraw = run_report_fp_mem_single(
            antt_bin, lib_dir, cache_dir, fp_snip, fp_snip_exp[0], has_fp16
        )
        if rc_fs != 0:
            print(f"  fp({len(fp_snip.words)}) FAILED (rc={rc_fs}):\n{fraw[-1000:]}", file=sys.stderr)
            dump_fp_mem_nf_failures(
                antt_bin, lib_dir, cache_dir, [fp_snip], fp_snip_exp, has_fp16, "in `t0`"
            )
            return 1
        es = ks = k_per = pct = peak_k = "?"
        flen = len(fp_snip.words)
        if frep and "counters" in frep:
            c = frep["counters"]
            e_val = int(c["elab_steps"])
            k_val = int(c["kernel_steps"])
            pk = int(c["kernel_peak_bytes"])
            es = f"{e_val:,}"
            ks = f"{k_val:,}"
            k_per = f"{k_val / flen:,.1f}"
            pct = f"{k_val / 50_000_000 * 100:.3f}%"
            peak_k = f"{pk / 1024:.1f} KiB" if pk < 1024 * 1024 else f"{pk / (1024 * 1024):.2f} MiB"
        print(
            f"  {'fp' + str(flen):>6} {dt_fsn*1000:10.2f} {dt_frep*1000:9.1f} {es:>10} {ks:>11} "
            f"{k_per:>11} {pct:>9} {peak_k:>10} {'PASS':>8}"
        )
        if last_steps_per_insn is not None:
            print(
                f"  Baseline comparison: {last_steps_per_insn:,.1f} kernel steps/insn at {last_k} insns "
                f"(vs Prototype #11 raw-ℕ baseline ~60-92 kernel steps/insn; full AArch64.Isa + Codec + Bits + Views)"
            )

    # 6. In --ci mode, verify register, memory-byte, AND FP/AdvSIMD failure-injection self-checks!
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
        ok_f, msg_f = run_inject_fp_failure_gate(
            antt_bin, lib_dir, cache_dir, args.seed ^ 0xF919, has_fp16, shards, jobs
        )
        if not ok_f:
            print(f"FAIL: --ci inject-fp-failure gate failed: {msg_f}", file=sys.stderr)
            return 2
        print(
            f"  CI self-check: PASS ({msg}; verified failing IDs [5, 19] and nf dumps f5, f19; "
            f"mem check: {msg_m}; fp check: {msg_f})"
        )

    total_classes = len(ALL_EL0_CLASSES) + len(ALL_MEM_CLASSES) + active_fp_classes + 4
    print(f"\nPASS: 0 mismatches across all {total_classes} Encoding Classes and snippets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
