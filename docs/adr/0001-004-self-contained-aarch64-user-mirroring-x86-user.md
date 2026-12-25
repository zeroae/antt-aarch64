# Self-contained AArch64User mirroring X86User Linux 6.18 interface

Status: Accepted

`AArch64User` will live self-contained inside `zeroae/antt-aarch64` and mirror the Linux 6.18 interface, module structure, and headline theorem shapes (`Correct`, `SubsetSuffices`, `FairRunExists`, `UserInterpreterExact`) of `anthropics/rattle`'s `X86User`, adapting only the architecture-specific pieces (`SVC #0` entry, AAPCS64/Linux syscall registers, AArch64 syscall numbers, `EM_AARCH64` ELF loading, vDSO, and signal frames). Because upstream `anthropics/rattle` is a read-only research preview, factoring a shared cross-architecture OS library upstream is not practical, and matching `X86User`'s interface directly minimizes friction when proving Rattle's ARM64 backend refinement.

## Considered Options

- **Extract a shared OS model between `X86User` and `AArch64User`**: Avoids duplicating Linux 6.18 syscall specifications, but requires maintaining a fork of `anthropics/rattle`'s `x86-model`.
- **Design a smaller, custom Linux model**: Faster upfront, but creates an impedance mismatch with Rattle's existing `backend/refinement/linux` proof architecture.
- **Self-contained mirror of `X86User` (chosen)**: Preserves direct compatibility with Rattle's refinement theorems while keeping `zeroae/antt-aarch64` standalone.
