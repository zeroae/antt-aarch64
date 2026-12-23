# THROWAWAY PROTOTYPE: Tier 1 Differential Hardware Harness (#11)

This branch (`prototype/11-tier1-diff-harness`) contains a **throwaway prototype** answering Wayfinder ticket **#11** (*Validate Tier 1 differential hardware harness on local Cortex-X925/A725*):

> Execute concrete A64 integer instructions through both AnTT evaluation and native AArch64 silicon on this host to validate throughput, step limits, and register/flag comparison ergonomics.

## Run in one command

```bash
python3 tools/proto-diff-harness/run.py
```

(Pass `--quick` for a fast smoke run.)

## What is here

- `tools/proto-diff-harness/model/` — Throwaway `ProtoA64` AnTT library covering 8 A64 integer encoding classes (`AddSubImm`, `AddSubShift`, `AddSubCarry`, `LogicalShift`, `MoveWide`, `CondSelect`, `DP2Src`, `DP3Src`), flat named-field `UserRegs` (`x0..x30`, `sp`, `pc`, `flags`) with balanced 5-level binary-tree access, lightweight `RegViews` stub, and scoped `Unfold.intBundle`.
- `tools/proto-diff-harness/trampoline.S` + `native_exec.c` — Native AArch64 W^X JIT batch runner preserving 100% of `x0..x30`, arbitrary `sp`, and `NZCV` (using `fmov d0, x0` / `fmov x0, d0` so zero GPRs are reserved).
- `tools/proto-diff-harness/run.py` — Hybrid Python orchestrator benchmarking Cortex-X925 vs. Cortex-A725 execution, sharded `antt check --no-advice` (`refl`), batched `antt nf --whole`, multi-instruction snippet `antt report` step-limit scaling, and automated `antt nf` field-by-field failure triage.
