# Contributing to `@zeroae/antt-aarch64`

## Primary-Source Requirement for Tickets

Every specification or behavioural issue filed against this repository must be backed by an authoritative primary source. Tickets filed from memory without a primary citation are labelled `triage:needs-info` until verified.

| Area | Required Primary Source |
|---|---|
| **`AArch64`** (ISA, encodings, FP/AdvSIMD, system registers, exceptions) | **Arm Architecture Reference Manual (Arm ARM, DDI 0487)** section and ASL pseudocode, and/or **Arm `ISA_A64_xml` (`2026-06`)** filename and encoding/operation text (download and verify locally with `python3 tools/a64-spec/fetch.py`). |
| **`AArch64` Memory Model** (`UMPromising`, `Armv8Mca`, barriers, exclusives, cache ops) | **Arm ARM (DDI 0487)** memory-model rules (`B2.3`) plus **`herdtools7` (`aarch64.cat`)** and/or **`sail-arm` / `rems-project/archsem`**. |
| **`AArch64User`** (Linux 6.18 syscalls, faults, signals, ELF, futex, mm, vDSO) | Upstream **Linux v6.18** source file and function (or `include/uapi/...` header), plus the relevant **Arm ARM** rule where hardware exceptions or registers meet the kernel. |
| **Proofs, `AArch64Demo`, Tooling, CI** | Concrete AnTT counterexample or failing reproduction command. |

Whenever possible, also confirm the divergence on native `linux-arm64` hardware or with an AnTT `refl` check against current `main`.

## Architectural Baseline & Trust Policy

Before opening an issue or PR, check whether the behaviour is inside our baseline:

- **Target ISA:** EL0 **ARMv8.2-A + `FEAT_LSE` + IEEE-754 FP/AdvSIMD** (see [`docs/adr/0001-003-armv82a-lse-neon-baseline.md`](docs/adr/0001-003-armv82a-lse-neon-baseline.md)).
- **Target OS ABI:** **Linux 6.18 `arm64`** with `TCR_EL1.TBI0 = 0` (see [`docs/adr/0001-008-aarch64-user-linux-abi-and-theorems.md`](docs/adr/0001-008-aarch64-user-linux-abi-and-theorems.md)).
- **Trusted base:** **Zero axioms**, `"native-extensions": ["nat"]` only, zero warnings, zero holes, zero `--step-limit` overrides, and zero tracked Arm `.xml` files.
- **Terminology:** Follow [`GLOSSARY.md`](GLOSSARY.md) for domain terms across code, proofs, and docs.

## Local Verification

Run the full uncached check suite before opening a PR:

```sh
./check.sh
npm run test:npm
```

When modifying decoder/ISA semantics, Linux UAPI/runtime, or `AArch64Demo` on an `arm64` host, also run the matching native gates:

```sh
python3 tools/diff-harness/run.py --ci
python3 tools/a64-spec/audit.py --offline --all
./tools/check-uapi/run.sh
./tools/demo-compile/smoke-test.sh
```
