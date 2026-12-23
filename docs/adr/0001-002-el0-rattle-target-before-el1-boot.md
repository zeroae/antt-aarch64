# Scope to EL0 user-space before full-system EL1 Linux boot

Status: Proposed

This effort delivers the EL0 user-space `AArch64` hardware semantics, the Linux 6.18 user-space process model (`AArch64User`), a verified expression compiler (`AArch64Demo`), and a lightweight differential hardware harness—deferring full-system EL1/EL2 hardware (MMU page walks, GIC, generic timers, devices) and booting a real Linux kernel to a follow-up effort. Scoping to EL0 first unblocks a verified Rattle ARM64 backend sooner, while `Prog`/`Req` and machine state will be designed with clean extension points so EL1 layers on later without rewriting EL0.

## Considered Options

- **Full-system EL1 + Linux boot in the first effort**: Provides the strongest end-to-end hardware validation, but blocks Rattle's ARM64 target behind MMU/GIC/device modeling and a compiled full-system executor.
- **EL0 user-space first with EL1 extension seams (chosen)**: Delivers the complete stack Rattle's backend proves refinement against while preserving the path to full-system Linux boot.
