# Tier 1 Native AArch64 Differential Harness

Validates `AArch64.Isa.instructionCycle` (AnTT) against real native AArch64 Linux silicon across all implemented EL0 A64 Encoding Classes and multi-instruction straight-line snippets up to 1,000 instructions.

## Architecture

- **`trampoline.S`**: Zero-reserved-GPR AArch64 assembly trampoline preserving 100% of `X0`–`X30` (via `fmov d0, x0` / `fmov x0, d0`), arbitrary `SP`, exact post-`PC` (via `d1`), `PSTATE.NZCV`, `TPIDR_EL0`, `FPCR`, and `FPSR` while saving and restoring host state, FP control/status, and TLS pointer.
- **`native_exec.c`**: Native W^X JIT batch executor with safe forward/backward landing pads (`±120 KiB` around `code_start`), `sigaltstack` + TLS-free crash diagnostics, and exact `pc_in` / `pc_out` tracking, supporting PC-relative `ADR`/`ADRP` (at arbitrary intra-page alignments), taken/not-taken branches (`B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`), indirect register branches (`BR`, `BLR`, `RET`, including `BLR X30` and `BR X0`), EL0 hints/barriers, and `MRS`/`MSR NZCV`/`TPIDR_EL0`/`FPCR`/`FPSR` (including RES0 bit-masking on silicon).
- **`corpus.py`**: Deterministic corpus covering all 25 implemented EL0 Encoding Classes (`DataProcImm`, `DataProcReg`, `FEAT_CRC32`, `Branch`, `hints`, `barriers`, `systemmove`) plus multi-instruction straight-line snippets scaling up to 1,000 instructions.
- **`run.py`**: Hybrid sharded `antt check -j N --no-advice` (`refl` over `AArch64.Proofs.Unfold.Int`) orchestrator resolving the direct native `@zeroae/antt` binary over a warm `ANTT_CACHE_DIR`, with minimal `antt nf --whole` failure dumps on any failing `t<id>` declaration and `antt report` kernel-step benchmarking.
- **`test_harness.py`**: Integration tests covering the native W^X JIT trampoline, `sigaltstack` crash reporting, full harness execution, and intentional failure injection.

## Usage

```bash
python3 tools/diff-harness/run.py                  # Full 25-class corpus + snippets up to 1,000 insns + antt report benchmark
python3 tools/diff-harness/run.py --ci             # CI gate: full 25-class corpus + 1,000-insn snippet + failure-injection self-check
python3 tools/diff-harness/run.py --quick          # Fast smoke run
python3 tools/diff-harness/run.py --inject-failure # Confirm failing t<id> triggers `antt nf --whole` dump and exits non-zero
python3 tools/diff-harness/test_harness.py -v      # Run harness integration tests
```

Compiled binaries (`tools/diff-harness/.antt/`) and warm caches (`.antt-cache/diff-harness/`) are gitignored.
