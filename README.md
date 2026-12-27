# `@zeroae/antt-aarch64`

A formal, AnTT-first small-step semantics of AArch64 processors and Linux user-space processes (**zero axioms**, `"native-extensions": ["nat"]` only), designed as a verified compilation target for Rattle and installable via [`@zeroae/antt`](https://github.com/zeroae/antt).

## Published Libraries vs. Repo-Only Packages

`@zeroae/antt-aarch64` is published as a single multi-library npm package containing two libraries declared in `package.json#antt.libraries`:

| Library | Folder | Published in npm? | Contents |
|---|---|---|---|
| `AArch64` | `aarch64/` | Yes | Core AArch64 (A64) hardware semantics: decoder, encoder, instructions, memory, and proofs (`AArch64.Proofs.Proved`) |
| `AArch64User` | `aarch64-user/` | Yes | Linux 6.18 user-space process semantics on top of `AArch64` (`AArch64User.Proofs.Proved`) |
| `AArch64Demo` | `aarch64-demo/` | No (repo-only) | End-to-end verified mini-compiler targeting AArch64 Linux; excluded from npm tarballs so downstream consumers do not auto-mount it |

Repository-only support folders (`docs/`, `negative-control/`, `scripts/`, `tools/`, `.antt/`, and any locally cached Arm `ISA_A64_xml` files) are never included in published npm tarballs. Every published tarball includes `README.md`, `LICENSE`, and `NOTICE` (recording Arm architecture specification provenance).

## Installing via npm

Install `@zeroae/antt-aarch64` alongside its `@zeroae/antt` peer dependency:

```sh
npm install @zeroae/antt @zeroae/antt-aarch64
```

Mount the installed libraries in your project's `antt-project.json` directly from `node_modules` (works with read-only `node_modules` stores such as `pnpm` and requires zero writes inside `node_modules`):

```json
{
  "name": "MyProject",
  "mounts": {
    "std": "node_modules/@zeroae/antt/lib",
    "native": "node_modules/@zeroae/antt/lib/native",
    "AArch64": "node_modules/@zeroae/antt-aarch64/aarch64",
    "AArch64User": "node_modules/@zeroae/antt-aarch64/aarch64-user"
  },
  "native-extensions": ["nat"]
}
```

Then import headline theorem bundles in `.antt` modules:

```antt
from AArch64.Proofs.Proved use allProved as aarch64_proved
from AArch64User.Proofs.Proved use allProved as aarch64_user_proved
```

## Checking & Packaging

Uses [`@zeroae/antt`](https://github.com/zeroae/antt) directly—no upstream clone or `ANTT_HOME` setup required:

```sh
./check.sh
```

Or check a package directly:

```sh
(cd aarch64 && npx -y @zeroae/antt check --no-cache AArch64)
```

Stage the publishable npm package into `dist/npm/` (rewriting `.antt/lib*` mounts to `../../antt/lib*` and preserving `"AArch64": "../aarch64"`):

```sh
npm run build:npm
```

Run the end-to-end read-only (`0555`) tarball verification suite (`npm pack`, byte-for-byte `.antt` parity, zero-leakage check, Mode 1 direct `node_modules` mounts, Mode 2 `antt init` / `.antt/pkg/<name>` discovery, and `AxiomNotAccepted` refusal):

```sh
npm run test:npm
```
