#!/usr/bin/env python3
"""Production Tier 1 native AArch64 Differential Harness for AArch64 AnTT model.

Executes deterministic vectors across all implemented EL0 A64 Encoding Classes
plus multi-instruction straight-line snippets up to 1,000 instructions on native
AArch64 Linux silicon (W^X JIT + zero-reserved-GPR `fmov d0, x0` trampoline) and
verifies exact equality against `AArch64.Isa.instructionCycle` via sharded
`antt check -j N --no-advice` (`refl` over `AArch64.Proofs.Unfold.Int`) with a
warm `ANTT_CACHE_DIR` and minimal `antt nf --whole` failure dumps.

Usage:
    python3 tools/diff-harness/run.py                 # full class + 1000-insn + benchmark
    python3 tools/diff-harness/run.py --ci            # CI gate (full class + 1000-insn + inject-failure self-check)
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
    MASK64,
    RegState,
    TestCase,
    build_class_corpus,
    build_snippet_case,
)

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
        # Resolve lib_dir via `<antt_bin> home`, falling back to sibling ../antt/lib or AARCH64_DIR/.antt/lib.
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


def run_native_batch(cases: Sequence[TestCase]) -> Tuple[List[RegState], float]:
    """Execute `cases` natively on AArch64 silicon; updates each case's exact runtime `pre.pc`
    (and `pre.x[patch_reg]` for indirect branches) to match real hardware addresses."""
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

    outs: List[RegState] = []
    for c, line in zip(cases, raw_lines):
        toks = line.split()
        if len(toks) != 38:
            raise RuntimeError(f"Unexpected native_exec tokens ({len(toks)}): {line}")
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
        outs.append(
            RegState(
                flags=flags_out,
                pc=pc_out,
                sp=sp_out,
                tpidr_el0=tpidr_out,
                x=xs_out,
                fpcr=fpcr_out,
                fpsr=fpsr_out,
            )
        )
    return outs, dt


# ---------------------------------------------------------------------------
# Generated AnTT DiffRun driver & sharded `refl` / `antt nf --whole` runner
# ---------------------------------------------------------------------------

DRIVER_ANTT = """-- Generated Tier 1 Differential Harness driver over AArch64.Isa.instructionCycle.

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


def setup_run_project(
    lib_dir: Path,
    shard_names: Sequence[str],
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

    # Remove stale shard files from previous runs with different shard counts
    keep = {"Lib.antt", "Driver.antt", "All.antt"} | {f"{m}.antt" for m in shard_names} | {f"{m}.antt" for m in extra_mods}
    for old in src_dir.glob("*.antt"):
        if old.name not in keep:
            old.unlink()

    lib_lines = ["-- Generated Differential Harness batch root", "pub mod Driver"]
    for name in shard_names:
        lib_lines.append(f"pub mod {name}")
    if shard_names:
        lib_lines.append("pub mod All")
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
    src_dir = setup_run_project(lib_dir, shard_names)
    emit_refl_shards(src_dir, cases, expected, num_shards)

    cmd = [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/All.antt"]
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
    """Minimal `antt nf --whole` failure dump for any failing `t<id>` declaration.

    Returns the list of dumped `f<id>` declaration names whose `antt nf --whole`
    succeeded with exit code 0.
    """
    fail_ids = parse_failing_ids(check_output)
    print("\n=== DIFFERENTIAL MISMATCH DETECTED ===", file=sys.stderr)
    if not fail_ids:
        print("Could not extract failing `t<id>` from `antt check` output:", file=sys.stderr)
        print(check_output[-2000:], file=sys.stderr)
        return []

    print(f"Failing case IDs ({len(fail_ids)}): {', '.join(f't{i}' for i in fail_ids)}", file=sys.stderr)
    src_dir = setup_run_project(lib_dir, shard_names=[], extra_mods=["NfFail"])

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
    # Deliberately corrupt flags on case 5 and x0 on case 19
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


def run_report_single(
    antt_bin: Path,
    lib_dir: Path,
    cache_dir: Path,
    case: TestCase,
    exp: RegState,
) -> Tuple[int, float, dict | None, str]:
    """Run `antt report` on a single case to measure exact elab/kernel step counts."""
    src_dir = setup_run_project(lib_dir, shard_names=[], extra_mods=["Bench"])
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
    raw = res.stdout.strip()
    parsed = None
    try:
        parsed = json.loads(raw)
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
        help="CI gate mode: full class corpus + 1000-insn snippet + inject-failure self-check",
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

    # 1. Deterministic full-class corpus
    cases = build_class_corpus(seed=args.seed, quick=args.quick)
    expected, dt_nat = run_native_batch(cases)
    rc, dt_antt, out = run_sharded_check(antt_bin, lib_dir, cache_dir, cases, expected, shards, jobs)
    if rc != 0:
        dump_nf_failures(antt_bin, lib_dir, cache_dir, cases, expected, out)
        return 1
    print(
        f"  Class corpus: {len(cases)} vectors across {len(ALL_EL0_CLASSES)} Encoding Classes "
        f"| native {dt_nat*1000:.1f} ms | antt {dt_antt*1000:.1f} ms ({len(cases)/dt_antt:,.0f} cases/s) "
        f"| 0 mismatches"
    )

    # 2. Multi-instruction straight-line snippets scaling up to 1,000 instructions + `antt report` benchmark
    snip_lens = [1, 10, 50, 100] if args.quick else [1, 10, 50, 100, 250, 500, 1000]
    if args.no_benchmark:
        snip_cases = [build_snippet_case(k, args.seed) for k in snip_lens]
        snip_exp, dt_sn = run_native_batch(snip_cases)
        rc, dt_sa, out = run_sharded_check(
            antt_bin, lib_dir, cache_dir, snip_cases, snip_exp, min(shards, len(snip_cases)), jobs
        )
        if rc != 0:
            dump_nf_failures(antt_bin, lib_dir, cache_dir, snip_cases, snip_exp, out)
            return 1
        print(
            f"  Snippets    : {snip_lens} | native {dt_sn*1000:.1f} ms | antt {dt_sa*1000:.1f} ms | 0 mismatches"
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
        if last_steps_per_insn is not None:
            print(
                f"  Baseline comparison: {last_steps_per_insn:,.1f} kernel steps/insn at {last_k} insns "
                f"(vs Prototype #11 raw-ℕ baseline ~60-92 kernel steps/insn; full AArch64.Isa + Codec + Bits + Views)"
            )

    # 3. In --ci mode, also verify the failure-injection self-check gate catches [5, 19] & dumps f5/f19.
    if args.ci:
        ok, msg = run_inject_failure_gate(antt_bin, lib_dir, cache_dir, args.seed, shards, jobs)
        if not ok:
            print(f"FAIL: --ci inject-failure gate failed: {msg}", file=sys.stderr)
            return 2
        print(f"  CI self-check: PASS ({msg}; verified failing IDs [5, 19] and nf dumps f5, f19)")

    print("\nPASS: 0 mismatches across all Encoding Classes and snippets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
