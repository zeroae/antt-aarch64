# `@zeroae/antt-aarch64`

A formal, AnTT-first small-step semantics of AArch64 processors and Linux user-space processes (**zero axioms**, `"native-extensions": ["nat"]` only), designed as a verified compilation target for Rattle and installable via [`@zeroae/antt`](https://github.com/zeroae/antt).

## Layout

| Folder | Contents |
|---|---|
| `aarch64/` | Core AArch64 (A64) hardware semantics: decoder, encoder, instructions, memory, and proofs |
| `aarch64-user/` | Linux 6.18 user-space process semantics on top of `aarch64` |
| `aarch64-demo/` | End-to-end verified mini-compiler targeting AArch64 Linux |
| `docs/` | Claims, coverage, memory model notes, and ADRs |
| `negative-control/` | Unified negative-control suite proving axioms, unimplemented features, and bad encodings are rejected |
| `tools/` | Native AArch64 differential testing / fuzzing harnesses |

## Checking

Uses [`@zeroae/antt`](https://github.com/zeroae/antt) directly—no upstream clone or `ANTT_HOME` setup required:

```sh
./check.sh
```

Or check a package directly:

```sh
(cd aarch64 && npx -y @zeroae/antt check --no-cache AArch64)
```
