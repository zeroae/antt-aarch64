# Research: Arm Official A64 XML/ASL Specs, Sail-ARM, and ArchSem

**Ticket:** [#3](https://github.com/zeroae/antt-aarch64/issues/3)  
**Feeds into:** [#8 — Decide A64 decode/encode representation and generation strategy](https://github.com/zeroae/antt-aarch64/issues/8)  
**Target scope:** EL0 **A64** baseline of ARMv8.2-A + `FEAT_LSE` + `FEAT_FP`/`FEAT_FP16`/`FEAT_AdvSIMD` (see [ADR 0001-003](../adr/0001-003-armv82a-lse-neon-baseline.md), AnTT-only per [ADR 0001-001](../adr/0001-001-antt-only-without-lean-twin.md)).

---

## Executive Summary

| Primary Source | License | Format | ARMv8.2-A + LSE + FP/AdvSIMD Coverage | Decoding | Encoding | Instruction Semantics | Suitability for `@zeroae/antt-aarch64` |
|---|---|---|---|---|---|---|---|
| **Arm `AARCHMRS_OPENSOURCE`** (`AARCHMRS_BSD`, e.g. `2026-09`, schema `2.9.6`) | **BSD 3-Clause** (explicit Arm grant) | Structured JSON (`Instructions.json`, `Features.json`, `Registers.json`) | **100%** (4,429 total A64 encodings; **1,375** in base + LSE + FP/FP16 + AdvSIMD across **80** level-2 classes and **531** `operation_id`s) | Full hierarchical 32-bit `Encodeset` bitmasks, field slices, and feature guards (`IsFeatureImplemented(...)`); omits ASL decode-body predicates (`decode: null`) | Not directly provided, but every leaf has exact bit-field positions + assembly templates, making table/test-vector extraction straightforward | **Omitted** (`"operation": "// Not specified"` in all 2,920 entries) | **Best primary source for BSD-clean decode/encode tables, bit-layout validation, and test-vector generation** |
| **Arm `ISA_A64_xml`** (`Exploration-Tools-A64-ISA`, e.g. `2026-06`) | **Proprietary / All Rights Reserved** (`notice.xml`; `LicenseRef-Arm-Proprietary` in `herdtools7`) | 2,299 XML files (`encodingindex.xml`, per-instruction XMLs, `shared_pseudocode.xml`) with embedded ASL1 pseudocode | **100%** (all A-profile revisions, including SVE/SME) | Complete hierarchical `<hierarchy>` + 634 `<iclass_sect>` bit diagrams + ASL decode bodies (`SEE` priority, `UNALLOCATED`, `CONSTRAINED UNPREDICTABLE`) | Not provided (assembly templates only) | Full authoritative ASL1 execution pseudocode | **Reference manual and local oracle only** (via `aslref` / human reading). **Cannot** redistribute raw XML/ASL or mechanically transpile copyrighted pseudocode into an open-source repo |
| **Sail-ARM** (`rems-project/sail-arm`: `arm-v8.5-a`, `arm-v9.3-a`, `arm-v9.4-a`) | **BSD 3-Clause Clear** (Arm Ltd. + REMS; no patent grant) | Sail DSL (`instrs64.sail` = 2.13 MB, 1,036 `decode_*` fns; `v8_base.sail` = 1.70 MB; `sysregs_autogen.sail` = 8.05 MB) | **100%** in both `arm-v8.5-a` and `arm-v9.4-a` (boots Linux; includes LSE, scalar FP/FP16, AdvSIMD) | **Decode-and-execute fused** (`__DecodeA64` + global mutable `SEE` counter dispatching directly into `decode_*` → `execute_*`); **no algebraic `Instr` AST** | **None** | Full EL0–EL3 imperative ASL-translated semantics (compiles to C, Isla IR, Rocq, Isabelle, Lean) | **Best open-source semantic reference** (especially for FP/AdvSIMD/LSE/`DecodeBitMasks`/decode-body edge cases) and optional C/Isla secondary oracle; **unsuitable for mechanical translation to AnTT** |
| **ArchSem** (`rems-project/archsem`) + **`sail-tiny-arm`** (`rems-project/sail-tiny-arm`) | **BSD 2-Clause** (both repos) | Rocq framework + tiny hand-written Sail ISA (`instrs-user.sail`, `instrs-sys.sail`) | **Very partial**: ~25 EL0 AST constructors (basic loads/stores, LDAR/STLR/LDXR/STXR, LSE `AtomicRMW`, basic ALU/branch/barriers); **no FP, no AdvSIMD, no mul/div, no LDP/STP, no BL/RET** | Hand-written Sail AST + `function clause decode` bit-pattern clauses | **None** | Finite interaction trees (`iMon` via `ArchSem/Interface.v`) + Arm concurrency models (`UMPromising.v`, `UMArm.v`, `VMPromising.v`, `VMSA22Arm.v`) | **No value for A64 decode/encode coverage**, but high architectural value for **Instruction Tree** / **Request** design and Arm concurrency testing (tickets #4, #9, #10) |

### Key Recommendation for Ticket #8

Do **not** mechanically translate `ISA_A64_xml` (proprietary license) or `sail-arm` (fused imperative decode-and-execute with no `Instr` AST and >11 MB of Z3-dependent Sail) into AnTT. Instead, adopt a **hybrid class-structured design** inspired by `x86-model` while taking advantage of **A64**'s fixed 32-bit regularity:

1. **Author clean, proof-friendly `AArch64.Syntax`, `AArch64.Decode`, and `AArch64.Encode` in AnTT organized by A64 encoding class** (the 5 non-SVE/SME top-level groups: `dpimm`, `control`, `ldst`, `dpreg`, `simd_dp`, spanning at most 80 level-2 encoding classes and ~531 operation families in the full baseline—and even smaller for an initial Rattle subset).
2. **Use Arm's BSD 3-Clause `AARCHMRS_OPENSOURCE` (`Instructions.json` + `Features.json`) via an offline Python generator/auditor script** to:
   - optionally emit/verify bitmask & field-extraction tables (especially for regular, high-volume classes like `simd_dp` / `ldst` / `memop` LSE atomics),
   - mechanically verify bit-pattern disjointness, encoding-mask accuracy, and feature-gate alignment (`FEAT_LSE`, `FEAT_FP`, `FEAT_FP16`, `FEAT_AdvSIMD`), and
   - generate exhaustive per-encoding bit-pattern test vectors for the **Differential Harness** (comparing our AnTT decoder/encoder against LLVM/GNU `objdump`/assembler and native AArch64 silicon).
3. **Consult BSD 3-Clause Clear `sail-arm`** (and the Arm ARM / `ISA_A64_xml` as human-read reference manuals) for subtle decode-body predicates omitted from `AARCHMRS_OPENSOURCE` (e.g., `DecodeBitMasks` reserved `N:imms` encodings, `shift == 11`, `UNALLOCATED` sub-cases, and `CONSTRAINED UNPREDICTABLE` register overlap rules parameterized via **Profile** / **Choice**).

---

## Detailed Findings by Primary Source

### 1. Arm Official A64 Exploration Tools: `ISA_A64_xml` vs `AARCHMRS_OPENSOURCE` (`AARCHMRS_BSD`)

Arm distributes two distinct machine-readable A-profile specification families via permanent CDN downloads linked from the [Arm A-Profile Architecture Exploration Tools](https://developer.arm.com/downloads/-/exploration-tools) portal. They differ sharply in **license** and **semantic content**—a distinction critical to verify directly from the archives.

#### 1.1 `ISA_A64_xml` (Proprietary XML + ASL1)

- **Primary source inspected:** `ISA_A64_xml_A_profile-2026-06.tar.gz` at `https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-A64-ISA/ISA_A64/ISA_A64_xml_A_profile-2026-06.tar.gz` (33 MB compressed; also pinned by `herd/herdtools7` in [`herd/libdir/asl-pseudocode/download.manifest`](https://github.com/herd/herdtools7/blob/master/herd/libdir/asl-pseudocode/download.manifest) and `golang/go` in [`src/simd/internal/_gen/fetch-arm64.sh`](https://github.com/golang/go/blob/master/src/simd/internal/_gen/fetch-arm64.sh)).
- **License (`notice.xml` and per-file XML headers):** **Proprietary / All Rights Reserved.** `notice.xml` explicitly states:
  > *"No part of this document may be reproduced in any form by any means without the express prior written permission of Arm Limited ('Arm'). No license, express or implied, by estoppel or otherwise to any intellectual property rights is granted by this document unless specifically stated."*  
  Consistent with this, `herd/herdtools7`'s [`herdtools7-asl-pseudocode.opam`](https://github.com/herd/herdtools7/blob/master/herdtools7-asl-pseudocode.opam) declares `license: "LicenseRef-Arm-Proprietary"`.
- **Format & contents:** 2,299 XML files in the `2026-06` directory:
  - `encodingindex.xml`: Hierarchical `<hierarchy>` tree with 9 top-level children (`reserved`, `sme`, `sve`, `UNALLOCATED_0_A64`, `dpimm`, `control`, `dpreg`, `simd_dp`, `ldst`) and 634 `<iclass_sect>` decode tables, encoding Arm's `SEE` (special encoding exception) disambiguation order and unallocated masks.
  - Per-instruction `<instructionsection>` XMLs (e.g., `add_addsub_imm.xml`, `ldadd.xml`, `fadd_float.xml`): contain `<arch_variant feature="FEAT_..." name="v8Ap..."/>`, `<regdiagram form="32">` with `<box hibit="..." width="..." name="...">` bit cells (including negative constraints like `!= 11111`), `<asmtemplate>`, `<alias_list>` with `<aliaspref>`, per-encoding decode ASL (`<ps secttype="noheading">`), and shared execution ASL (`<ps secttype="Operation">`).
  - `shared_pseudocode.xml`: shared ASL helper functions (memory accessors, `DecodeBitMasks`, IEEE-754 FP helpers, exception/trap helpers).
- **Companion ASL tooling:** Arm co-maintains **ASLRef** (`asllib` inside [`herd/herdtools7`](https://github.com/herd/herdtools7/tree/master/asllib)), an open-source OCaml parser, typechecker, and interpreter for ASL1 (the modern typed ASL specification published at [developer.arm.com/Architectures/Architecture Specification Language](https://developer.arm.com/Architectures/Architecture%20Specification%20Language)).
- **Usability for `@zeroae/antt-aarch64`:** Because `ISA_A64_xml` is proprietary and prohibits reproduction without permission, **do not vendor `ISA_A64_xml` or mechanically transpile its XML/ASL into committed AnTT files.** Treat it strictly as a human-read reference specification (analogous to Intel SDM and AMD APM in `x86-model`) and optionally as a local, non-redistributed oracle.

#### 1.2 `AARCHMRS_OPENSOURCE` (`AARCHMRS_BSD`, BSD 3-Clause JSON)

- **Primary source inspected:** `AARCHMRS_OPENSOURCE_A_profile_FAT-2026-09.tar.gz` at `https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-OS-Machine-Readable-Data/AARCHMRS_BSD/AARCHMRS_OPENSOURCE_A_profile_FAT-2026-09.tar.gz` (5.5 MB compressed; schema `2.9.6`, release `2026-09_rel`).
- **License (`docs/notice.html` and `_meta.license` in every JSON file):** **BSD 3-Clause License**, copyrighted `2010-2026 Arm Limited or its affiliates`, explicitly marked:
  > *"This document is Non-confidential and licensed under the BSD 3-clause license."*  
  This directly resolves the licensing barrier of `ISA_A64_xml` for deriving and redistributing decode/encode tables and test generators (with standard BSD 3-Clause attribution in `NOTICE`, mirroring `x86-model`'s `NOTICE` for Apache-2.0 Intel XED).
- **Format & contents:**
  - `Instructions.json` (116.7 MB uncompressed): covers `A32`, `T32`, and `A64` (`read_width: 32`) with formal JSON schemas in `schema/`. Under `A64`, there are 8 top-level `Instruction.InstructionGroup` nodes (`sve`, `sme`, `reserved`, `dpimm`, `control`, `ldst`, `dpreg`, `simd_dp`), 789 nested groups, **4,429 `Instruction.Instruction` leaves**, and **314 `Instruction.InstructionAlias` nodes**.
  - Each node carries:
    - `encoding` (`Instruction.Encodeset.Encodeset`): list of `Instruction.Encodeset.Field` and `Instruction.Encodeset.Bits` objects with exact `{start, width}`, `'0'`/`'1'`/`'x'` value bitstrings, and `should_be_mask`.
    - `condition`: structured AST (`AST.Bool`, `AST.BinaryOp`, `AST.UnaryOp`, `AST.Function` such as `IsFeatureImplemented(FEAT_LSE)`).
    - `assembly` (`Instruction.Assembly`) and `_meta.encoded_in`: symbolic assembly templates mapping assembly operands (e.g., `<Wd|WSP>`, `<imm>`, `<shift>`) back to bitfield names (`Rd`, `imm12`, `sh`).
    - `operation_id`: canonical family identifier grouping encodings that share an operation (e.g., `ADD_addsub_imm`, `LDADD`, `FADD_float`).
  - `Features.json` (1.29 MB): 430 architecture parameters/features (`FEAT_LSE`, `FEAT_FP`, `FEAT_FP16`, `FEAT_AdvSIMD`, `FEAT_RDM`, `FEAT_CRC32`, etc.) with structured implication constraints mapping features to architecture revisions (`v8Ap0`, `v8Ap1`, `v8Ap2`, ...).
  - `Registers.json` (96.7 MB): machine-readable AArch32/AArch64/MemoryMapped system register layouts and access encodings (valuable later for EL1 extension work and EL0 system registers like `TPIDR_EL0`, `NZCV`, `FPCR`, `FPSR`, `CTR_EL0`, `DCZID_EL0`).
- **What `AARCHMRS_OPENSOURCE` omits (verified directly in `Instructions.json`):**
  - **Zero ASL decode bodies:** `decode` is `null` for **all 4,429** A64 instructions (`0 / 4,429` non-null).
  - **Zero ASL execution bodies:** all 2,920 entries in the top-level `operations` map contain `"operation": "// Not specified"` and `"decode": null`.
  - As `README.md` states: *"This package contains a subset of the information provided in the packages with Arm proprietary licenses. Content that is not currently in a machine-readable format, as well as all descriptive content, is omitted."*
  - Consequently, pure bit-level decode masks and feature gates are complete, **but dynamic decode-body constraints** (such as `DecodeBitMasks(N, imms, immr)` rejecting all-1s `imms`, `shift == '11'` reserved encodings, `option<1> == '0'` width constraints, or `CONSTRAINED UNPREDICTABLE` register-overlap rules like `LDP Xt, Xt, [Xn]`) must be sourced from `sail-arm` / Arm ARM.

#### 1.3 Concrete Scope Quantification for ARMv8.2-A + LSE + FP/AdvSIMD

Walking the `A64` tree of `AARCHMRS_OPENSOURCE` `Instructions.json` (`2026-09_rel`) yields exact sizing numbers for ticket #8:

| Slice of A64 `Instructions.json` | Instruction Leaves (`Instruction.Instruction`) | Distinct `operation_id` Families | Notes |
|---|---:|---:|---|
| Full A64 (through ARMv9.x) | 4,429 | — | Includes 1,346 SVE + 842 SME encodings |
| Non-SVE / Non-SME A64 | 2,241 | — | Includes v8.3–v9.x (`FEAT_MOPS`, `FEAT_PAuth`, `FEAT_MTE`, `FEAT_CSSC`, `FEAT_LSFE`, etc.) |
| **Base v8.0 + `FEAT_LSE` (integer, branch, system, scalar ld/st, atomics)** | **469** (301 base + 168 LSE) | **203** | Covers entire integer + atomic RMW core (including some EL1 system/exception ops in `control`) |
| **Full Target Baseline: Base + `FEAT_LSE` + `FEAT_FP` + `FEAT_FP16` + `FEAT_AdvSIMD`** | **1,375** (301 base + 1,074 gated) | **531** | Plus 16 encodings if optional v8.1/v8.2 `FEAT_CRC32` + `FEAT_RDM` are included |

Breakdown of the **1,375** target-baseline encodings across Arm's 6 non-SVE/SME top-level groups and **80** level-2 encoding classes:

- `dpimm` (6 level-2 classes, **32** encodings): `addsub_imm` (8), `bitfield` (6), `extract` (2), `log_imm` (8), `movewide` (6), `pcreladdr` (2).
- `dpreg` (10 level-2 classes, **89** encodings): `addsub_carry` (8), `addsub_ext` (8), `addsub_shift` (8), `condcmp_imm` (4), `condcmp_reg` (4), `condsel` (8), `dp_1src` (11), `dp_2src` (12), `dp_3src` (10), `log_shift` (16).
- `control` (11 level-2 classes, **39** encodings): `barriers` (4), `branch_imm` (2), `branch_reg` (5), `compbranch` (4), `condbranch` (1), `exception` (8), `hints` (8), `pstate` (1), `systeminstrs` (2), `systemmove` (2), `testbranch` (2).
- `ldst` (21 level-2 classes, **537** encodings): scalar/FP load/store (`ldst_pos` 24, `ldst_unscaled` 24, `ldst_immpost` 23, `ldst_immpre` 23, `ldst_regoff` 30, `ldst_unpriv` 13, `loadlit` 7, pair ops 43), exclusives/ordered (`ldstexclr` 16, `ldstexclp` 8, `ldstord` 8), LSE atomics (`memop` 144, `comswap` 16, `comswappr` 8), AdvSIMD structure load/store (`asisdlse`/`asisdlsep`/`asisdlso`/`asisdlsop` = 150).
- `simd_dp` (31 level-2 classes, **677** encodings): scalar FP (`floatdp1`/`floatdp2`/`floatdp3`/`float2int`/`float2fix`/`floatcmp`/`floatccmp`/`floatimm`/`floatsel` = 208) and AdvSIMD vector/scalar (`asimd*` + `asisd*` = 469).
- `reserved` (1 level-2 class, **1** encoding): `perm_undef` (`UDF`).

Notice how dramatically regular this is: e.g., `memop` has 144 JSON leaves solely because `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN`/`SWP` × `{B,H,32,64}` × `{_,A,L,AL}` are enumerated individually, whereas as an orthogonal A64 encoding class they collapse to **1 bit-pattern template** (`size[31:30] 111 0 00 A[23] R[22] 1 Rs[20:16] 0 opc[14:12] 00 Rn[9:5] Rt[4:0]`).

---

### 2. Sail-ARM (`rems-project/sail-arm`)

- **Primary source inspected:** [`rems-project/sail-arm`](https://github.com/rems-project/sail-arm) (`README.md`, `LICENSE`, `arm-v8.5-a/`, `arm-v9.3-a/`, `arm-v9.4-a/`).
- **License:** **BSD 3-Clause Clear License** (copyright Arm Limited and Cambridge/Edinburgh REMS authors, verified in `arm-v8.5-a/LICENSE` and `arm-v9.4-a/LICENSE`). Permits redistribution and derivative works with copyright/disclaimer preservation; explicitly grants **no patent licenses** ("NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY THIS LICENSE").
- **Provenance & format:**
  - `arm-v8.5-a/`: translated from Arm's XML release `Arm v8.5 00bet8` (`aarch_decode.sail` 833 KB, `aarch64.sail` 1.69 MB, `aarch64_float.sail` 82 KB, `aarch64_vector.sail` 383 KB, `aarch_mem.sail` 409 KB).
  - `arm-v9.3-a/` and `arm-v9.4-a/`: automatically translated via [`rems-project/asl_to_sail`](https://github.com/rems-project/asl_to_sail) (BSD 2-Clause) from a 2023-03 plain-ASL snapshot provided by Arm, plus handwritten glue (`fetch.sail`, `mem.sail`, `interface.sail`, `devices.sail`, `impdefs.sail`, `reset.sail`). In `arm-v9.4-a/src/`:
    - `instrs64.sail`: **2.13 MB**, **1,036** `function decode_*` definitions covering base A64 + LSE + FP/FP16 + AdvSIMD + non-SVE/SME v8.3–v9.4 instructions.
    - `instrs64_sve.sail` (3.52 MB) and `instrs64_sme.sail` (1.66 MB) are separated cleanly.
    - `v8_base.sail` (1.70 MB) holds shared ASL helpers; `sysregs_autogen.sail` (8.05 MB) holds system registers.
  - Compiles via Sail to C (`make gen_c`, boots Linux), Isla IR (`make gen_ir`), Isabelle, Rocq (`make coq`), and Lean (`make lean`, noncomputable).
- **Coverage of ARMv8.2-A + LSE + FP/AdvSIMD:** **Complete (100%)** in both `arm-v8.5-a` and `arm-v9.4-a`, verified directly by inspecting `decode_*` clauses for LSE (`cas`, `casb`, `cash`, `casp`, `ldadd`, `swp`, etc.), scalar FP/FP16 (`fadd_float`, `fmul_float`, etc.), and AdvSIMD (`add_advsimd`, `fadd_advsimd`, `fmul_advsimd_*`, etc.).
- **Decoding & encoding structure (critical limitation for AnTT):**
  - **No `Instr` AST and no encoder.** Inspecting `arm-v9.4-a/src/decode_start.sail`, `decode_end.sail`, and `instrs64.sail` confirms that `__DecodeA64` dispatches on top-level opcode bits (`[28:25]`) into scattered clauses (`__DecodeA64_DataProcImm`, `__DecodeA64_BranchExcSys`, `__DecodeA64_LoadStore`, `__DecodeA64_DataProcReg`, `__DecodeA64_DataProcFPSIMD`) guarded by a global mutable `register SEE : int` priority counter:
    ```sail
    function clause __DecodeA64_DataProcReg ((pc, ([_, 1, 0, 1, 1, 0, 1, 0, ...] as __opcode)) if SEE < 1) = {
        SEE = 1;
        let Rd = Slice(__opcode, 0, 5); ...
        decode_abs_aarch64_instrs_integer_arithmetic_unary_abs(Rd, Rn, sf)
    }
    ```
  - Each `decode_*` function immediately calls `execute_*`, returning `unit` (side-effecting mutable registers, memory, and `throw(Error_Undefined())`). There is **no separated `decode : Bits 32 -> Option Instr`**, **no algebraic `Instr` type**, and **no `encode` function**.
  - Sail's dependent-type refinements (`forall 'd 'datasize, 'datasize in {32, 64}`) rely on Z3 during Sail compilation (`-memo_z3`), and its generated prover outputs target Rocq/Isabelle/Lean with Sail stdlibs—not zero-axiom AnTT.
- **How `sail-arm` *should* be used:**
  1. As an **open-source (BSD 3-Clause Clear) semantic reference** for exact decode-body guards (`UNALLOCATED`, `CONSTRAINED UNPREDICTABLE`, `DecodeBitMasks`, `AdvSIMDExpandImm`), LSE atomic semantics, and IEEE-754 FP/AdvSIMD corner cases—resolving the exact semantic gaps left blank by `AARCHMRS_OPENSOURCE`.
  2. Optionally as a **secondary executable oracle** (compiled C emulator or Isla IR) alongside native AArch64 silicon in the **Differential Harness** (e.g., to cross-check architectural vs microarchitectural edge cases).

---

### 3. ArchSem (`rems-project/archsem`) and `sail-tiny-arm` (`rems-project/sail-tiny-arm`)

- **Primary sources inspected:** [`rems-project/archsem`](https://github.com/rems-project/archsem) (`README.md`, `LICENSE`, `rocq-archsem-arm.opam`, `ArchSem/Interface.v`, `ArchSem/FromSail.v`, `ArchSemArm/ArmInst.v`, `ArchSemArm/UMPromising.v`) and [`rems-project/sail-tiny-arm`](https://github.com/rems-project/sail-tiny-arm) (`LICENSE`, `README.md`, `instrs-user.sail`, `instrs-sys.sail`).
- **License:** **BSD 2-Clause** for both `rems-project/archsem` and `rems-project/sail-tiny-arm`.
- **What ArchSem actually provides for Arm (important correction to secondary summaries):**
  - Although ArchSem's POPL 2026 paper and README describe importing Sail specifications such as `sail-arm`, inspecting [`rocq-archsem-arm.opam`](https://github.com/rems-project/archsem/blob/main/rocq-archsem-arm.opam) and [`ArchSemArm/ArmInst.v`](https://github.com/rems-project/archsem/blob/main/ArchSemArm/ArmInst.v) shows that `ArchSemArm` currently builds against **`rocq-sail-tiny-arm`** (`System.fetch_and_execute`), **not** full `sail-arm`.
  - Inspecting `rems-project/sail-tiny-arm`'s `instrs-user.sail` and `instrs-sys.sail` reveals only a minimal hand-written subset:
    - **EL0 instructions (~25 decode clauses):** basic `LDR`/`STR` (immediate & register, no sign-extending loads), `LDAR`/`STLR`, `LDAPR`, `LDXR`/`STXR`, LSE `AtomicRMW` (and `CAS`), `BitwiseLogic`, `MOVZ`, `BitfieldMove`, `AddSub` (imm/shifted/extended), `CSEL`, `DMB`/`DSB`/`ISB`/`NOP`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `B`, `B.cond`, `ADR`/`ADRP`, `BR`.
    - **System instructions (5 clauses):** `TLBI`, `SVC`, `ERET`, `MRS`/`MSR`, `MSR (immediate)`.
    - **Missing vs our baseline:** **0% FP**, **0% AdvSIMD**, no `MUL`/`DIV`/`MADD`, no `LDP`/`STP`, no `MOVK`/`MOVN`, no `BL`/`BLR`/`RET`, no `EXTR`/`REV`/`CLZ`, no `CCMP`/`ADC`/`SBC`, and **no encoder**.
- **What ArchSem *does* contribute to `@zeroae/antt-aarch64`:**
  - **Architectural pattern (for tickets #4, #9, #10):** `ArchSem/Interface.v` cleanly separates single-instruction **Instruction Trees** (free monads / finite itrees `iMon` over architecture **Requests**) from operational/axiomatic Arm concurrency models (`UMPromising.v` mixed-size user-mode promising model, `UMArm.v` axiomatic model, `VMPromising.v`, `VMSA22Arm.v`). Indeed, `x86-model/x86/README.md` explicitly cites ArchSem (Pérami et al., POPL 2026) as sharing the same interaction-tree shape.
  - **Concurrency test vectors:** `cli/tests/arm` and Isla `.litmus.toml` integration provide useful reference litmus tests for memory-model validation, though not ISA encode/decode test vectors.

---

## Comparison with `x86-model`'s Intel XED Strategy

Inspecting `/home/sodre/ghq/github.com/anthropics/rattle/x86-model/x86/` reveals how `x86-model` actually derived its decoder, encoder, and proofs—and why **A64** is both simpler and structurally different:

1. **How `x86-model` used Intel XED (Apache-2.0):**
   - Per `x86-model/x86/NOTICE` and `third_party/xed/`, `X86/Decode/Map/*.antt` (9 opcode-map files, **4,808 lines total**) and `X86/Encode/Map/*.antt` (35 per-family files, **8,977 lines total**) were *adapted* ("filtered, regrouped, extended and rewritten") from Intel XED v2024.05.20 data files—**not** dumped raw from an automated code generator.
   - `X86/Decode/Map/*.antt` uses a compact, human-readable DSL (`Line`, `Variant`, `When`, `ops`, `op`, `vector`, `DecodeM` combinators in `Decode/Line.antt` and `Decode/Decoder.antt`) that mirrors SDM opcode maps (`OneByte`, `Map0F`, `Map0F38`, `Map0F3A`, `Map4`–`Map7`, `X87Escape`).
   - `X86/Encode/Map/*.antt` defines matching `Form` lists per `Syntax` family (`forms : Instr -> List Form`) with shortest/usual selection (`encode : Dialect -> Instr -> Option (List Byte)`).
2. **Why `x86-model`'s encode/decode proof burden was 26,198 lines (`X86/Proofs/Encode/`):**
   - Variable-length 1–15 byte instructions with legacy prefixes, REX/REX2/VEX/EVEX prefix interactions, ModRM/SIB/displacement encoding modes, ambiguous multi-form aliases (`encodings`, `leastBytes`, `Form-unusual`), vendor quirks (Intel vs AMD errata), and multi-mode decoding (16/32/64-bit).
   - Every line of `X86/Decode/Map` must be proved covered (`allLines : Every (Covers forms) lines` in `Proofs/Encode/RoundTrip.antt`), and every `Form` must be proved to round-trip (`allForms : (i : Instr) -> Good i (forms i)`), yielding the top-level theorems in `X86/Theory/Theorems.antt`:
     - `EncodeDecodes`: `encode d i ≡ some bytes → decodeBytes d bytes ≡ some i`
     - `EncodeComplete`: `Instr-Encodable d i → (bytes : List Byte) × (encode d i ≡ some bytes)`
     - Plus portable/multi-encoding variants (`EncodingsDecode`, `EncodePortablyDecodes`, `EncodePortablyComplete`).
3. **Why A64 is fundamentally cleaner for AnTT:**
   - **Fixed 32-bit word (`Bits 32`):** No prefix parser (`Head.parse`), no ModRM/SIB/displacement backtracking, no `maxLength = 15` byte-stream framing, no 16/32-bit legacy modes, and no shortest-encoding heuristic (`leastBytes`).
   - **Orthogonal bit-field classes:** The top-level dispatch is a single 4-bit slice `word[28:25]` (identical to Arm's `encodingindex.xml` and `sail-arm`'s `decode_end.sail`), splitting cleanly into 5 EL0-relevant groups (`dpimm`, `control`, `ldst`, `dpreg`, `simd_dp`) plus `reserved`.
   - **Nearly bijective per class:** Within each encoding class (e.g., `addsub_imm`, `memop`, `floatdp2`), each valid `Instr` constructor maps to a **unique** 32-bit word (or a small finite set only where architectural aliases or `sf`/`imm` encodings overlap). As a result, a **bidirectional bit-field Codec / Encoding-Class specification** (or paired `decodeClass` / `encodeClass` functions over explicit fixed-width bit slices) makes `EncodeDecodes` and `EncodeComplete` vastly simpler—reducible largely to bit-slice pack/unpack round-trip lemmas (`slice_pack`) plus class-disjointness checks on fixed opcode bits!

---

## Implications & Concrete Inputs for Ticket #8

1. **Legal provenance is clean and unambiguous:**
   - Use **`AARCHMRS_OPENSOURCE` (`AARCHMRS_BSD`, BSD 3-Clause)** as the authoritative machine-readable source for bit layouts, encoding groups, feature conditions (`FEAT_LSE`, `FEAT_FP`, `FEAT_FP16`, `FEAT_AdvSIMD`), and assembly syntax templates. Record attribution in a repo `NOTICE` file just like `x86-model` does for Intel XED.
   - Use **`sail-arm` (BSD 3-Clause Clear)** as the open-source semantic reference for decode-body validity rules and instruction semantics.
   - Do **not** vendor or auto-transpile proprietary **`ISA_A64_xml`** into the repository.
2. **Recommended generation vs hand-authoring split for ticket #8:**
   - **Hand-author the `Syntax` AST, core `Decode`/`Encode` combinators (fixed-width 32-bit bit-slice codec), and core integer/control/ldst/LSE classes** (~203 operation families, ~48 level-2 classes) directly in AnTT so constructors are idiomatic for Rattle backend proofs and `EncodeDecodes`/`EncodeComplete` proofs stay small and fast in AnTT's normalizer.
   - **Build a lightweight Python offline tool consuming `AARCHMRS_OPENSOURCE` `Instructions.json` + `Features.json`** for:
     1. **Table generation / scaffolding** for the repetitive high-cardinality tables (notably `simd_dp` AdvSIMD/FP's 677 encodings and `ldst` AdvSIMD structure loads/stores' 150 encodings) if/when full AdvSIMD coverage is expanded beyond Rattle's initial baseline.
     2. **Automated cross-audit of every hand-authored decode/encode rule** against Arm's official 32-bit `Encodeset` masks and feature gates (catching swapped bits, missing feature checks, or unintended overlaps before hitting silicon).
     3. **Automated Differential Harness test-vector generation**: emitting concrete 32-bit instruction words (valid encodings, boundary immediates, `Rd/Rn = 31` SP vs ZR cases, and nearby `UNALLOCATED` bit flips for **Negative Control** / decoder-rejection tests) to cross-check AnTT's `decode`/`encode` against GNU/LLVM `aarch64` assemblers/disassemblers and real AArch64 silicon.
3. **Decode-body edge cases to handle explicitly in ticket #8:**
   - Because `AARCHMRS_OPENSOURCE` omits `decode` ASL, ticket #8 should plan explicit AnTT predicates (cross-checked against `sail-arm`) for:
     - `DecodeBitMasks(N, imms, immr)` (logical immediates `AND`/`ORR`/`EOR`/`ANDS`),
     - `AdvSIMDExpandImm` (modified immediate FP/AdvSIMD constants),
     - `UNALLOCATED` sub-bit combinations inside a class (e.g., `shift == 0b11` in `addsub_shift`, `sf == 0 && immr[5] == 1`),
     - `CONSTRAINED UNPREDICTABLE` cases (e.g., `LDP` with `Rt == Rt2`, writeback with `Rt == Rn`)—whether to reject, make `stuck`, or parameterize via a **Profile** **Choice**.

---

## Primary Sources Cited

- **Arm AARCHMRS Open Source (`AARCHMRS_BSD`, BSD 3-Clause):** `AARCHMRS_OPENSOURCE_A_profile_FAT-2026-09.tar.gz` (schema `2.9.6`, `docs/notice.html`, `README.md`, `Instructions.json`, `Features.json`, `Registers.json`) — `https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-OS-Machine-Readable-Data/AARCHMRS_BSD/AARCHMRS_OPENSOURCE_A_profile_FAT-2026-09.tar.gz`
- **Arm A64 Exploration Tools XML (`ISA_A64_xml`, Proprietary):** `ISA_A64_xml_A_profile-2026-06.tar.gz` (`notice.xml`, `encodingindex.xml`, `add_addsub_imm.xml`, `ldadd.xml`, `fadd_float.xml`) — `https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-A64-ISA/ISA_A64/ISA_A64_xml_A_profile-2026-06.tar.gz`; portal at `https://developer.arm.com/downloads/-/exploration-tools`
- **Arm ASL1 / ASLRef:** [`herd/herdtools7` `asllib/README.md`](https://github.com/herd/herdtools7/blob/master/asllib/README.md), [`herdtools7-asl-pseudocode.opam`](https://github.com/herd/herdtools7/blob/master/herdtools7-asl-pseudocode.opam), and [Arm ASL documentation](https://developer.arm.com/Architectures/Architecture%20Specification%20Language)
- **Sail-ARM (BSD 3-Clause Clear):** [`rems-project/sail-arm`](https://github.com/rems-project/sail-arm) (`README.md`, `arm-v8.5-a/LICENSE`, `arm-v8.5-a/model/aarch_decode.sail`, `arm-v9.4-a/LICENSE`, `arm-v9.4-a/Makefile`, `arm-v9.4-a/src/decode_start.sail`, `arm-v9.4-a/src/decode_end.sail`, `arm-v9.4-a/src/instrs64.sail`) and [`rems-project/asl_to_sail`](https://github.com/rems-project/asl_to_sail)
- **ArchSem & Sail-Tiny-Arm (BSD 2-Clause):** [`rems-project/archsem`](https://github.com/rems-project/archsem) (`LICENSE`, `README.md`, `rocq-archsem-arm.opam`, `ArchSem/Interface.v`, `ArchSem/FromSail.v`, `ArchSemArm/ArmInst.v`, `ArchSemArm/UMPromising.v`) and [`rems-project/sail-tiny-arm`](https://github.com/rems-project/sail-tiny-arm) (`LICENSE`, `README.md`, `instrs-user.sail`, `instrs-sys.sail`); Pérami et al., *ArchSem: Reusable Rigorous Semantics of Relaxed Architectures*, POPL 2026 (`https://doi.org/10.1145/3776650`)
- **`x86-model` Reference (Apache-2.0):** Local `anthropics/rattle` clone — `x86-model/x86/README.md`, `x86-model/x86/NOTICE`, `x86-model/x86/antt/X86/Decode/{Decoder,Line,Encodable}.antt`, `x86-model/x86/antt/X86/Decode/Map/*.antt`, `x86-model/x86/antt/X86/Encode/{Encoder,Form}.antt`, `x86-model/x86/antt/X86/Proofs/Encode/{RoundTrip,Complete}.antt`, and `x86-model/x86/antt/X86/Theory/Theorems.antt`
