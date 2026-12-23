# Hybrid ISA_A64_xml codec and canonical bitfield AST for A64

Status: Accepted

`AArch64.Syntax`, `AArch64.Decode`, and `AArch64.Encode` use a canonical encoding-class AST with raw encoded bitfields (`(N, immr, imms)`, `imm8`, typed `RegOrSp`/`RegOrZr` wrappers) and single-source 32-bit bit-slice `Codec` combinators under `AArch64/Codec/<Group>.antt`, re-exported through thin `Decode` and `Encode` facades. Core integer, branch, system, scalar load/store, and LSE classes are hand-authored in AnTT so constructors and Rattle proofs stay compact, while an offline script in `tools/a64-spec/` downloads and processes Arm's pinned `ISA_A64_xml` (`2026-06`) on demand to generate sparse FP/AdvSIMD opcode data tables, mechanically audit all 80 encoding classes' masks, negative constraints, and feature gates, and emit Differential Harness test vectors.

`decode : DecodeConfig → Bits 32 → DecodeResult` is a deterministic 3-way function (`ok Instr | undefined | unmodelled`) parameterized solely by enabled features (`DecodeConfig`), keeping `Profile` out of decode and handling `CONSTRAINED UNPREDICTABLE` overlaps in instruction execution via `Req.choice`. All 7-bit `HINT #0..#127` encodings decode uniformly as `ok (System.hint imm7)` so ARMv8.3+ NOP-compatible hints (`BTI`, `PACIASP`) do not get stuck on ARMv8.2-A and forward feature monotonicity holds unconditionally; `MRS`/`MSR` (raw 16-bit sysreg ID), `SYS`/`SYSL`, and `Instr.privileged` (`ERET`, `HVC`, `SMC`, `HLT`, `MSR (imm)`) decode generically so EL1 semantics layer on later without rewriting the decoder.

## Considered Options

- **Generate all 80 level-2 `Codec` classes from `ISA_A64_xml`**: Avoids hand-authoring core classes, but `ISA_A64_xml` enumerates instructions at flat leaf granularity (e.g., 144 leaves for LSE `memop`), producing bloated tables that hurt AnTT proof/evaluation performance unless paired with a complex XML-collapsing compiler.
- **Pure hand-authoring in AnTT (audit and test vectors only from `ISA_A64_xml`)**: Keeps every `.antt` file human-written like `x86-model`, at the cost of manually transcribing 827 sparse `(U, size, opcode)` FP/AdvSIMD table entries.
- **Use BSD `AARCHMRS_OPENSOURCE` JSON instead of `ISA_A64_xml`**: Avoids proprietary archive handling, but omits all ASL decode-body predicates (`decode: null` on all 4,429 entries) and negative bit constraints.
- **Separate `Decode/Map` and `Encode/Map` tables with 6 `x86-model` encoding theorems and `Profile`-dependent `mayReject` decode**: Duplicates bit positions and imports x86-only multi-length encoding lists (`encodings : List`) and vendor-dialect portability proofs unnecessary for fixed-width A64.
- **Expanded semantic immediates inside `Instr` (e.g., `Bits 64` bitmask for `LogicalImm`)**: Requires proving non-trivial `encodeBitMask` and `encodeFpImm` inversions inside `AArch64.Encode` and breaks exact 1-to-1 decode/encode bijection.
- **Hybrid `ISA_A64_xml` offline tooling + canonical bitfield AST + single-source `Codec` + deterministic 3-way `DecodeResult` (chosen)**: Maximizes proof simplicity, AnTT evaluation speed, and EL1/ARMv8.3+ extensibility.

## Consequences

- **Never commit or redistribute `ISA_A64_xml` files in git or publish them.** `tools/a64-spec/` (staged for `#18`/`#19` alongside LoadStore/LSE and FP/AdvSIMD codecs) stores only the Arm CDN URL and downloads, caches (gitignored), decompresses, and processes the archive locally on demand; the root `NOTICE` file records Arm's provenance, copyright, and no-implied-warranties caveats.
- **Exact headline theorem surface (`AArch64`):** `EncodeDecodes`, `EncodeComplete` (strengthened by canonical bitfields to an exact two-sided bijection: `decode cfg w ≡ ok i ↔ encode cfg i ≡ some w`), `EncodeExtendsDecodes` (feature monotonicity), and `SubsetMonotone` (staged for `#18`/`#19`/`#20` and lifted to `AArch64User.SubsetSuffices`), plus 4-byte little-endian `decodeBytes`/`encodeBytes` wrappers.
- **Scoped unfold bundles:** `AArch64/Proofs/Unfold/{Base,Int,Mem,FpSimd,All}.antt` prevent integer Differential Harness runs from loading FP/AdvSIMD modules into the AnTT session.
- **Ergonomic aliases:** Assembly mnemonics (`mov`, `cmp`, `mul`, `lsl`, `cset`, `nop`, `yield`, etc.) live as smart constructors in `AArch64/Syntax/Alias.antt` alongside an `ExecUnit` classifier for Rattle's `KeepsToSubset`.
