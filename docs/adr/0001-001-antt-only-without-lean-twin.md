# Model AArch64 in AnTT only without a Lean twin

Status: Proposed

Unlike `anthropics/rattle`'s `x86-model`, which maintains Lean 4 as the source of truth and mechanically ports it to AnTT, `antt-aarch64` is authored directly in AnTT and packaged via `@zeroae/antt` on top of AnTT's bundled `std` and `native` libraries (with no Lean-compatibility `Init`/`Std` shim). Maintaining a single AnTT source of truth eliminates dual-language drift and boilerplate while remaining directly mountable by Rattle's backend.

## Considered Options

- **Lean-first with an AnTT port (as in `x86-model`)**: Enables fast native execution via Lean's compiler (`x86-run`), but doubles maintenance cost and requires a Lean-compatibility shim in AnTT.
- **AnTT-only (chosen)**: Keeps the formal model idiomatic, fast to iterate on, and aligned with `@zeroae/antt` packages such as `zeroae/antt-distributed`.

## Consequences

- Because AnTT has no native-code extractor, fast binary execution (`aarch64-run`) or full-system Linux boot cannot run directly on AnTT's normalizer; hardware validation in this effort uses a lightweight differential harness, and any future full runner will require a separate compiled executor or extractor.
