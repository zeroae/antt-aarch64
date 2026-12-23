# Target ARMv8.2-A with LSE atomics and FP/AdvSIMD baseline

Status: Accepted

The initial `AArch64` ISA baseline is ARMv8.2-A with Large System Extensions (`FEAT_LSE`), standard floating-point and AdvSIMD (`FEAT_FP`, `FEAT_AdvSIMD`), and standard ARMv8.1/v8.2 sub-extensions (`FEAT_CRC32`, `FEAT_RDM`), with half-precision floating point (`FEAT_FP16`) supported behind an optional `Feature.fp16` flag in `DecodeConfig`—deferring ARMv8.3+ and ARMv9.2-A features (SVE, SVE2, SME, PAC, MTE, BTI) to a follow-up effort. LSE provides single-instruction atomic read-modify-write operations (`LDADD`, `CAS`, `SWP`) that match modern Linux AArch64 servers and simplify concurrent Rattle backend proofs compared to ARMv8.0-A LL/SC loops alone, without taking on the surface area of SVE2 or pointer/memory tagging.

## Considered Options

- **Strict ARMv8.0-A (LL/SC only)**: Maximizes hardware compatibility but complicates atomic RMW semantics and compiler lowering for Rattle.
- **Full ARMv9.2-A (matching Cortex-X925 host)**: Covers every host feature immediately, but dramatically expands decoder, state, and proof scope.
- **ARMv8.2-A + LSE + FP/AdvSIMD (chosen)**: Matches the practical modern Linux AArch64 baseline while keeping initial verification scope tractable.
