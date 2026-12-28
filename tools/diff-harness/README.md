# Tier 1 Native AArch64 Differential Harness

Validates `AArch64.Isa.instructionCycle` (AnTT) against real native AArch64 Linux silicon across all 80 implemented EL0 A64 Encoding Classes (25 integer/branch/system classes, 18 scalar memory/pair/exclusive/ordered/LSE-atomic/cache-maintenance classes, 33 FP/AdvSIMD data-processing classes, and 4 AdvSIMD structure load/store classes plus FP single/pair/literal loads and stores) plus multi-instruction snippets up to 1,000 instructions.

## Architecture

- **`trampoline.S`**: Zero-reserved-GPR, zero-SIMD-clobber AArch64 assembly trampoline preserving 100% of `X0`–`X30`, all 32 128-bit `V0`–`V31` (without clobbering `d0`/`d1`), arbitrary `SP`, exact post-`PC`, `PSTATE.NZCV`, `TPIDR_EL0`, `FPCR`, and `FPSR` while saving/restoring full host context and issuing `clrex` before JIT entry. Entry loads `pre->x[0]` via a PC-relative `ldr x0, .+8; b code_start` W^X prologue; exit uses `brk` traps captured on `sigaltstack` via `ucontext_t` (`FPSIMD_MAGIC`) and returns through `jit_epilogue`.
- **`native_exec.c`**: Native W^X JIT batch executor with safe forward/backward trap slots (`±120 KiB` around `code_start`), 8-byte/16-byte PC-relative literal pool slot inside the JIT code region for `loadlit` (`LDR W/X/S/D/Q`), an isolated page-aligned 4 KiB RW scratch memory arena flanked by `PROT_NONE` guard pages, runtime `DCZID_EL0` probing for `DC ZVA`, `sigaltstack` + TLS-free crash diagnostics, and exact `pc_in` / `pc_out`, `V0`–`V31`, and modified-arena-byte diff tracking.
- **`corpus.py` & `corpus_fpsimd.py`**: Deterministic corpora and extended randomized fuzz generators covering:
  - 25 pure-integer/branch/system Encoding Classes (`DataProcImm`, `DataProcReg`, `FEAT_CRC32`, `Branch`, `hints`, `barriers`, `systemmove`),
  - 18 memory/atomic/cache Encoding Classes (`ldst_pos`..`cache_maint`),
  - 33 FP/AdvSIMD data-processing Encoding Classes (scalar FP `half`/`single`/`double`, ARMv8.2-A NaN priority/`DN`/`FPMulAdd(0,Inf,qNaN)`/before-rounding tininess/`FZ`/`FZ16`/`AHP`, all 6 rounding modes, `FMIN`/`FMAX` vs `FMINNM`/`FMAXNM`, bit-level `FMOV`/`FNEG`/`FABS`/`FCSEL`, saturating float↔int & fixed-point, `FCMP`/`FCMPE`/`FCCMP`/`FCCMPE`, bit-exact `FRECPE`/`FRSQRTE`/`URECPE`/`URSQRTE`/`FRECPS`/`FRSQRTS`/`FRECPX`/`FMULX`, `FEAT_RDM` `SQRDMLAH`/`SQRDMLSH`, sticky `FPSR.qc`, AdvSIMD vector/scalar arithmetic, shuffles, `INS`, `EXT`, `TBL`/`TBX`, plus independent Arm XML-derived vectors),
  - FP single/pair/literal loads & stores and all 4 AdvSIMD structure classes (`asisdlse`, `asisdlsep`, `asisdlso`, `asisdlsop` — `LD1`–`LD4`/`ST1`–`ST4`/`LD1R`–`LD4R`),
  - Multi-instruction snippets up to 1,000 instructions plus mixed memory (`mem15`) and FP/AdvSIMD (`fp12`) snippets, and seeded randomized fuzz vectors (25,000–50,000+ vectors) plus randomized multi-instruction integer, memory/atomic, and FP/AdvSIMD snippets.
- **`run.py`**: Hybrid sharded `antt check -j N --no-advice` orchestrator with strict scoped unfold separation:
  - `Driver.antt`: `AArch64.Proofs.Unfold.Int` only (flags/pc/sp-first `DiffSnap` with `gpr` and `vec`),
  - `MemDriver.antt`: `AArch64.Proofs.Unfold.Mem` only,
  - `FpSimdDriver.antt`: `AArch64.Proofs.Unfold.FpSimd` (`runFpSnap` & `runFpMemSnap`),
  with zero `--step-limit` overrides, bounded-size chunked sharded execution for `--nightly` / `--fuzz-vectors` runs reusing a warm `ANTT_CACHE_DIR`, minimal `antt nf --whole` failure dumps, `antt report` kernel-step benchmarking, optional `--xml-vectors` validation of all silicon-valid `tools/a64-spec/emit_vectors.py` `simd_dp` encodings, and register, memory-byte, and FP/SIMD (`V0`/`FPSR`) `--ci` failure-injection self-checks.
- **`test_harness.py`**: Integration tests covering the native W^X JIT trampoline (all 31 GPRs + all 32 128-bit `V0`–`V31` without `d0`/`d1` clobber), 128-bit literal loads, isolated scratch arena and guard pages, `sigaltstack` crash reporting, `Unfold.Int`/`Unfold.Mem`/`Unfold.FpSimd` driver separation, deterministic randomized fuzz vector/snippet generation, chunked fuzz execution and mid-chunk failure reporting, full harness execution, and register, memory-byte, and FP/SIMD failure injection.

## Usage

```bash
python3 tools/diff-harness/run.py                  # Full 80-class corpus + snippets up to 1,000 insns + antt report benchmark
python3 tools/diff-harness/run.py --ci             # CI gate: full 80-class corpus + 1,000-insn/mem15/fp12 snippets + failure-injection self-checks
python3 tools/diff-harness/run.py --nightly        # Extended randomized fuzzing (30,000 vectors + 48 randomized snippets in bounded chunks)
python3 tools/diff-harness/run.py --fuzz-vectors 30000 --seed 0x1234  # Custom randomized fuzz vector count & seed
python3 tools/diff-harness/run.py --xml-vectors    # Also validate all silicon-valid Arm ISA_A64_xml simd_dp vectors (requires cached XML)
python3 tools/diff-harness/run.py --quick          # Fast smoke run
python3 tools/diff-harness/run.py --inject-failure # Confirm failing t<id> triggers `antt nf --whole` dump and exits non-zero
python3 -m unittest discover -s tools/diff-harness -v  # Run harness unit & integration tests
```

Choose at most one of `--ci`, `--quick`, and `--inject-failure`. Fuzz mode
(`--nightly` or `--fuzz-vectors`) excludes all three and `--xml-vectors`.
`--xml-vectors` requires at least one silicon-valid vector and cannot be
combined with `--inject-failure`.

Omit `--shards` and `--jobs` or pass `0` to use their defaults of
`min(nproc, 16)` and `nproc`, respectively. Negative values are rejected.

Compiled binaries (`tools/diff-harness/.antt/`) and warm caches (`.antt-cache/diff-harness/`) are gitignored.
