# Tier 1 Native AArch64 Differential Harness

Validates `AArch64.Isa.instructionCycle` (AnTT) against real native AArch64 Linux silicon across all 43 implemented EL0 A64 Encoding Classes (25 integer/branch/system classes and 18 memory/pair/exclusive/ordered/LSE-atomic/cache-maintenance classes) plus multi-instruction snippets up to 1,000 instructions.

## Architecture

- **`trampoline.S`**: Zero-reserved-GPR AArch64 assembly trampoline preserving 100% of `X0`–`X30` (via `fmov d0, x0` / `fmov x0, d0`), arbitrary `SP`, exact post-`PC` (via `d1`), `PSTATE.NZCV`, `TPIDR_EL0`, `FPCR`, and `FPSR` while saving/restoring host state and issuing `clrex` before JIT entry for deterministic exclusive-monitor initialization.
- **`native_exec.c`**: Native W^X JIT batch executor with safe forward/backward landing pads (`±120 KiB` around `code_start`), PC-relative literal pool slot inside the JIT code region for `loadlit`, an isolated, page-aligned 4 KiB RW scratch memory arena flanked by `PROT_NONE` guard pages, runtime `DCZID_EL0` probing for `DC ZVA`, `sigaltstack` + TLS-free crash diagnostics, and exact `pc_in` / `pc_out` and modified-arena-byte diff tracking.
- **`corpus.py`**: Deterministic corpus covering all 25 pure-integer/branch/system Encoding Classes (`DataProcImm`, `DataProcReg`, `FEAT_CRC32`, `Branch`, `hints`, `barriers`, `systemmove`) plus all 18 memory/atomic/cache Encoding Classes (`ldst_pos`, `ldst_unscaled`, `ldst_immpost`, `ldst_unpriv`, `ldst_immpre`, `ldst_regoff`, `loadlit`, `ldstnapair_offs`, `ldstpair_post`, `ldstpair_off`, `ldstpair_pre`, `ldxr_stxr`, `ldxp_stxp`, `ldar_stlr`, `cas`, `casp`, `ldst_memop`, `cache_maint`), a 15-instruction mixed memory/atomic snippet, and straight-line snippets scaling up to 1,000 instructions.
- **`run.py`**: Hybrid sharded `antt check -j N --no-advice` orchestrator keeping pure-integer shards on `AArch64.Proofs.Unfold.Int` (`Driver.antt`) and memory/atomic/barrier/cache shards on `AArch64.Proofs.Unfold.Mem` (`MemDriver.antt` over a flat `Contents` scratch-arena snapshot and single-PE `Option Loc` exclusive state), with zero `--step-limit` overrides, minimal `antt nf --whole` failure dumps, `antt report` kernel-step benchmarking, and both register and memory-byte `--ci` failure-injection self-checks.
- **`test_harness.py`**: Integration tests covering the native W^X JIT trampoline, isolated scratch arena and guard pages, `sigaltstack` crash reporting, `Unfold.Int`/`Unfold.Mem` separation, full harness execution, and intentional register and memory-byte failure injection.

## Usage

```bash
python3 tools/diff-harness/run.py                  # Full 43-class corpus + snippets up to 1,000 insns + antt report benchmark
python3 tools/diff-harness/run.py --ci             # CI gate: full 43-class corpus + 1,000-insn & mem snippets + failure-injection self-checks
python3 tools/diff-harness/run.py --quick          # Fast smoke run
python3 tools/diff-harness/run.py --inject-failure # Confirm failing t<id> triggers `antt nf --whole` dump and exits non-zero
python3 -m unittest discover -s tools/diff-harness -v  # Run harness unit & integration tests
```

Compiled binaries (`tools/diff-harness/.antt/`) and warm caches (`.antt-cache/diff-harness/`) are gitignored.
