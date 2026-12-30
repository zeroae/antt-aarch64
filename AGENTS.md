# Working with `@zeroae/antt-aarch64`

AnTT formal model of EL0 AArch64 (`AArch64`), Linux 6.18 user-space processes (`AArch64User`), and a verified expression compiler (`AArch64Demo`).

## Context Pointers

- **Filing, triaging, or reviewing any issue:** read [CONTRIBUTING.md](CONTRIBUTING.md) for the mandatory primary-source citation rules.
- **Writing or naming domain concepts:** consult [GLOSSARY.md](GLOSSARY.md).
- **Checking architectural boundaries, ISA/ABI baseline, or memory-model contracts:** consult [docs/adr/](docs/adr/).

## Primary-Source Bar (Issues, Triage, and Fixes)

Verify every architectural or kernel claim against its primary source before filing an issue, accepting a ticket in triage, or changing model semantics:

- **`AArch64` ISA / encodings / FP / system regs:** cite Arm ARM (DDI 0487) section + ASL pseudocode and/or cached Arm `ISA_A64_xml` (`2026-06`, fetched via `python3 tools/a64-spec/fetch.py`).
- **`AArch64` memory model:** cite Arm ARM `B2.3` plus `herdtools7` (`aarch64.cat`) and/or `sail-arm` / `archsem`.
- **`AArch64User` Linux ABI / runtime:** cite Linux v6.18 source file + function (or UAPI header), plus Arm ARM where hardware exceptions or registers meet the kernel.
- **Triage rule:** label unsourced ISA or Linux ABI tickets `triage:needs-info` and ask for the primary reference before marking them `triage:ready-for-agent`.

## Model & Proof Invariants

- **Trusted base:** zero axioms (`"native-extensions": ["nat"]` only), zero warnings, zero holes, zero `--step-limit` overrides, and zero tracked `.xml` files in git.
- **Unfold bundles:** whenever exported definitions change, run `python3 tools/gen-unfold.py` so `--check` stays clean.
- **Verification:** run `./check.sh` (`--no-cache`, all 5 stages including `negative-control/`) on every `.antt` or tooling change; run `npm run test:npm` when packaging or library exports change; run the matching native `arm64` gates (`tools/diff-harness/run.py --ci`, `tools/a64-spec/audit.py --offline --all`, `tools/check-uapi/run.sh`, `tools/demo-compile/smoke-test.sh`) when touching their areas.
