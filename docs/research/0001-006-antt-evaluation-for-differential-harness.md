# Research Note: Evaluating AnTT Evaluation Mechanisms for a Tier 1 Differential Harness

- **Ticket:** `zeroae/antt-aarch64#6`
- **Serves:** Validated by a lightweight **Differential Harness** against native AArch64 silicon (informs `#11` prototype and `#9` EL0 state design)
- **Primary sources:**
  - Local checkout of `anthropics/rattle` at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`:
    - `antt/Cargo.toml`, `antt/crates/antt-cli/src/lib.rs`, `antt/crates/antt-terms/src/store/limits.rs`, `antt/crates/antt-values/src/{lib.rs,limit.rs,eval.rs,machine.rs,globals/need.rs}`, `antt/crates/antt-elab/src/{lib.rs,items.rs,values.rs,values/walk.rs,session/checked.rs,session/checks.rs,session/held.rs,ide.rs,ide/normal.rs}`, `antt/crates/antt-native/src/nat.rs`
    - `antt/docs/{slow-checks.md,slow-checks/4-long-run.md,slow-checks/7-function.md,parallelism.md,native-extensions.md,tooling.md}`
    - `rattle/bootstrap/image/Cargo.toml`, `rattle/compiler/antt-facade/src/{check.rs,compute.rs}`
    - `x86-model/x86/example/X86Example/{Add.antt,StoreBuffering.antt}`, `x86-model/x86/antt/X86/Proofs/Unfold.antt`, `x86-model/x86/antt/README.md`, `x86-model/x86-run/`
  - `@zeroae/antt@0.0.261222` (`bin/antt.js`, `package.json`, `antt-linux-arm64/bin/antt`, built from `src-88c8414d1d4292775cda482b7ee08798524a2767b96cf01a9e26ab6ed3a7e39a`)
  - Empirical benchmarks executed on the target host: Linux 6.17 (`aarch64`), 20-core NVIDIA GB10 (Cortex-X925 + Cortex-A725).

---

## Executive Summary

Because `antt-aarch64` is authored in AnTT only without a Lean 4 twin (ADR `0001-001`), it does not have a Lean-compiled executor like `x86-model/x86-run/`. A Tier 1 **Differential Harness** must therefore evaluate concrete **A64** **Instruction Trees** directly through AnTT and compare post-states against native Cortex-X925/A725 execution.

Evaluating the four candidate AnTT execution mechanisms against source code and live benchmarks on this host yields a clear conclusion:

1. **Recommended architecture for `#11` — Hybrid CLI over the resolved `@zeroae/antt` binary (sharded `antt check` `refl` batches + `antt nf --whole` failure triage):**
   - **Fast path (bulk verification):** Execute **A64** instructions natively on Cortex-X925/A725 first to capture observed post-states, emit sharded `.antt` modules of independent `refl` equality assertions (`runStep pre ≡ observedPost`), and check them in parallel with the direct `@zeroae/antt` native binary (`antt check -j N --no-advice`) over a warm persistent `ANTT_CACHE_DIR`.
   - **Why it wins:** A bare `refl` right-hand side skips elaborator evaluation and evaluates **once** in the kernel (`K` only), gives every test case its own isolated **50,000,000-step / 8 GiB** task budget, frees task memory between cases, parallelizes cleanly across CPU cores at module granularity, and requires **zero Rust crate coupling** to `anthropics/rattle`. On this 20-core Cortex-X925/A725 host, **2,000 fresh concrete A64 integer steps** across 8 shards checked in **354.3 ms (0.177 ms/case, ~5,644 cases/s)** with `-j 8` (and marginal per-instruction cost remained **~0.27 ms/case** even on the full 459-module `X86` model).
   - **Triage / exploration path (`antt nf --whole`):** Because `antt nf` unfolds **all** definitions automatically (including abstract ones, without maintaining an `unfolding` bundle) and uses by-need cache loading (`Wanted::Value`), it is ideal both for diagnosing any failing `refl` case (printing the model's exact reduced registers and flags for a structured diff) and for exploratory batches before an unfold bundle exists. On the full 459-module `X86` model, by-need `antt nf --whole` loaded roughly half as many modules as a monolithic `Unfold.all` import (246 vs. 455 modules; 242 ms vs. 473 ms warm-cache startup) and evaluated **2,000 A64 microbenchmark cases** in **717.8 ms (0.359 ms/case)** on a single core.
2. **Do not invoke `npx -y @zeroae/antt` per batch:** `npx` adds **~1.02 s** of Node.js launcher overhead per invocation, whereas resolving the platform binary (`@zeroae/antt-linux-arm64/bin/antt`, or `ANTT_BINARY`) once cuts process startup to **<5 ms**.
3. **Do not embed `antt-elab` or `antt-values` Rust crates for Tier 1:**
   - All crates in `anthropics/rattle/antt/` declare `publish = false` (`antt/Cargo.toml:15`), target Rust edition 2024, have unversioned APIs coupled to Rattle, and enforce strict workspace build invariants (`overflow-checks = true`, `package.antt-appendvec.debug-assertions = true`, `panic = "unwind"`, 1 GiB kernel stack via `antt_terms::with_large_stack`, `antt_process_sys::no_huge_pages()`, and `mimalloc` with `no_thp`).
   - `antt-elab`'s structured evaluator (`KernelItems::value -> Result<Vec<Datum>, Refusal>`) still re-runs the kernel to confirm every computed value (`confirmed_under`), so it does **not** eliminate double evaluation; its main runtime advantage (`session::Held` keeping imports resident in RAM) only saves the **~50–470 ms** fixed warm-cache import load per batch, which batching 250–2,000 cases per CLI run already amortizes to `<0.25 ms/case`.
   - `antt-values` cannot be driven directly as a standalone evaluator without re-implementing `antt-elab`'s private wire-serialization bridge (`mod values;` is non-public in `antt-elab/src/lib.rs:77`).

---

## 1. AnTT's Resource, Step-Limit, and Native Arithmetic Model

Understanding AnTT's resource accounting is essential because **Differential Harness** batch sizing, state representation, and multi-instruction snippet lengths are bounded directly by per-task limits.

### 1.1 Per-Task Limits

In AnTT, a *task* is one declaration's elaboration (with its `where` helpers), one tactic call, one kernel item's check, or one `nf` computation (`antt/docs/slow-checks.md:27`). **A task frees no heap values before it ends** (`antt/docs/slow-checks/4-long-run.md:11`), and limits apply independently to each task:

| Limit | Default | Configurable via | Primary Source |
|---|---:|---|---|
| Kernel / elab steps per task | **50,000,000** (`MOST_STEPS = 10^16`) | `--step-limit N` | `antt-terms/src/store/limits.rs:51-53`, `docs/slow-checks.md:40` |
| Task value memory | **8 GiB** | `--memory-limit SIZE` | `antt-terms/src/store/limits.rs:48`, `docs/slow-checks.md:44` |
| Memory-to-step rent | Past **512 MiB**, ~14,000 steps per further MiB | `--step-limit N` | `docs/slow-checks.md:41`, `antt-values/src/limit.rs:88` |
| Toil (copies/re-reads of large terms) | **32 × `max_steps`** rows | `--step-limit N` | `antt-terms/src/store/limits.rs:116,133`, `docs/slow-checks.md:43` |
| Thread stack (recursion depth) | **1024 MiB** reserved per worker (`with_large_stack`) | Fixed (no flag) | `docs/slow-checks.md:46`, `docs/parallelism.md:21` |
| Process resident memory | **90%** of host RAM (Linux only) | `--process-memory SIZE` | `docs/slow-checks.md:47`, `antt-cli/src/lib.rs` |
| Session term arena | **536,870,912** nodes (max 1,073,741,823) | `--arena-nodes N` | `docs/slow-checks.md:48`, `antt-terms/src/store/limits.rs:141` |
| `antt nf` output cap | **1 MiB** (`LONG_NORMAL_FORM = 1 << 20`) | `--whole` (removes cap) | `antt-cli/src/lib.rs:6273,6682` |

When any limit is hit, AnTT unwinds via `ResourceLimitExceeded` (catching panics of that payload) and the CLI exits with status **`3`** (`COULD_NOT_TELL`), cleanly distinguishing limit exhaustion from type mismatches / refusals (status **`1`**) and usage errors (status **`2`**) (`antt-cli/src/lib.rs:123-126`, `antt-terms/src/store/limits.rs:159-167`).

### 1.2 Native `nat` Fast Path and Cost Model

`zeroae/antt-aarch64` enables `"native-extensions": ["nat"]` (`aarch64/antt-project.json`). In `antt/crates/antt-native/src/nat.rs:87-102`, the `nat` extension provides **15 natively evaluated operations** on closed numerals:

- Arithmetic & order: `+`, `*`, `-` (monus), `/`, `%`, `compare`, `^`, `min`, `max`
- Bitwise & shifts: `bit_and`, `bit_or`, `bit_xor`, `shift_left`, `shift_right`, `log2`

Crucially for 64-bit **A64** semantics:
- **Machine-word fast path:** Closed numerals `< 2^64` take a direct `u64` path (`small(bytes)`) and never allocate `BigUint` (`nat.rs:10-12,239-271`).
- **Low step cost:** Each 64-bit operand is `<= 8` bytes (`m = len/8 + 1 <= 2`), so 64-bit `+`, `-`, `bit_and`, `bit_or`, `bit_xor`, `compare`, `shift_right`, `div`/`mod` by powers of two cost **1–4 steps** (`nat.rs:312-330`).
- **Caveat on huge powers:** `2 ^ k` is charged proportionally to `k / 64`, and any power whose result exceeds `2^30` bits costs `u64::MAX` and is refused under every step limit (`nat.rs:285-289,309-311`, `docs/slow-checks.md:62`). Bit-vector masks should therefore use precomputed literals or bounded shifts (`shift_left`, `shift_right`) rather than unbounded exponentiation.
- **Lazy evaluation of unused fields:** Arguments, constructor fields, and `let`-bindings are evaluated lazily on first read, so unexecuted decoder branches, unused fuel, and untouched register fields cost nothing (`docs/slow-checks/7-function.md:14-15`).

---

## 2. How `x86-model` Evaluates Concrete Instructions in AnTT

Inspecting `anthropics/rattle/x86-model/` clarifies how Anthropic evaluates concrete hardware steps in AnTT versus Lean:

1. **Concrete execution in Lean (`x86-run/`):** `x86-model` executes full Linux binaries and boots Linux via `x86-run/` (`lakefile.lean`, `X86Run.lean`, plus C shims `host.c`, `maps.c`, `confine.c`, `timers.c`) compiled by Lean 4's C backend. `x86/antt/README.md:31` explicitly notes: *"the runner uses the Lean"*. This path is intentionally absent in `antt-aarch64` (ADR `0001-001`).
2. **Concrete evaluation in AnTT (`x86/example/X86Example/`):**
   - `Add.antt` evaluates encoding (`add_encodes : encode ... add ≡ some [...] = refl`) and symbolic/concrete single-instruction execution (`add_rax`) using `unfolding X86.Proofs.Unfold.all`.
   - `StoreBuffering.antt` executes a full two-processor, 6-instruction TSO litmus test (`mov byte [ebx], 1; mov al, [ecx]; hlt`) via `Interp-run x86Isa config (schedule turn) 0 1000 start`, asserting `inOrder : result 100 ≡ (halted, [ 0, 1 ])` and `swapping : result 1 ≡ (halted, [ 0, 0 ])` by `refl` under `unfolding result start registers code config processor X86.Proofs.Unfold.all`.
3. **The `X86.Proofs.Unfold.all` pattern and its trade-off:**
   - Because AnTT definitions are **abstract** by default (they do not unfold outside their defining module unless marked `abbrev` or `unfoldable` and named on an `unfolding` line — `docs/native-extensions.md:20`), `x86-model` maintains a **5,872-line** aggregator `X86/Proofs/Unfold.antt` whose single dummy constant `unfoldable pub all : Unit {0}` transitively unfolds the entire model.
   - `x86/antt/README.md:7` notes: *"`unfolding X86.Proofs.Unfold.all` lets `refl` run the model. About 1 KB of stores reaches AnTT's step limit."*
   - **Important lesson for `AArch64`:** Importing a single monolithic `Unfold.all` pulls the **entire** transitive model (FP, SIMD, crypto, etc.) into the session even when checking a single integer instruction (455 modules in `X86`, adding ~230 ms of warm-cache load latency compared to by-need loading of 246 modules). Scoping unfold bundles by instruction family (e.g., `AArch64.Proofs.Unfold.Base`, `AArch64.Proofs.Unfold.Int`, `AArch64.Proofs.Unfold.Memory`, `AArch64.Proofs.Unfold.All`) avoids loading unrelated subsystems during Tier 1 integer tests.

---

## 3. Comparison of the Four AnTT Evaluation Mechanisms

### Option A: `antt check` with `refl` on Generated (Sharded) `.antt` Modules

The **Differential Harness** runs a batch of **A64** test cases natively on Cortex-X925/A725 first, captures each case's pre-state and observed post-state, generates one or more `.antt` modules containing independent declarations:

```antt
t0 : snapshot (runStep 0xAB010002 pre0) ≡ expectedPost0
unfolding AArch64.Proofs.Unfold.Int
t0 = refl
```

and checks them via `antt check -j N --no-advice` against a persistent `ANTT_CACHE_DIR`.

- **Single evaluation (K only):** When `refl` is the **entire right-hand side** of a top-level declaration, the elaborator skips reducing the equality and hands it directly to the kernel (`docs/slow-checks.md:95`; `docs/slow-checks/4-long-run.md:25-30`, where `E4Place` takes `E = 80, K = 32,867` as a whole RHS vs. `E = 65,635, K = 32,867` inside a `let`).
- **Isolated per-case budgets:** Each `t_i` is an independent task with its own 50M-step and 8 GiB limit, and its value heap is reclaimed when the task finishes (`docs/slow-checks/4-long-run.md:11`).
- **Multi-core scaling:** While within-file proof forking only activates after a module walk exceeds 30 ms and only for definitions taking >30 ms (`docs/parallelism.md:160`), **sharding** a batch across `M` generated modules (`S0.antt` .. `S{M-1}.antt`) imported by a tiny `All.antt` root lets `antt check -j M All.antt` parallelize immediately across all cores.
- **Caching:** Imported `AArch64` + `std` + `native` modules are read on trust from `.oantt` artifacts in `ANTT_CACHE_DIR` (`antt-cli/src/lib.rs:151-155`). Only the generated shard modules are elaborated and checked. (Note: `check.sh` still uses `--no-cache` for full CI verification of the model itself; the **Differential Harness** intentionally uses a dedicated cache dir.)
- **Mismatch ergonomics:** On a failure, AnTT reports `TypeMismatch` pinpointing the exact differing leaf value (`computed as far as they go, the two types differ only where one has X (expected) and the other has Y (found)`), though it truncates very long record/list printouts. Passing `--no-advice` skips the expensive second-elaboration advice pass when multiple assertions fail (`antt-cli/src/lib.rs:144`, `antt check --help`). For rich register/flag diffs on a failing case, the harness can invoke `antt nf` on just the failing case.
- **Requirement:** Model definitions evaluated by `refl` must be `abbrev` or `unfoldable` and listed in an unfold bundle.

### Option B: `antt nf` (`--whole`) on Generated Batched `.antt` Modules

The harness emits a generated `.antt` module defining a single `batch : List StateSnapshot` (computing `runStep` for `N` concrete inputs) and invokes `antt nf --whole FILE batch`, parsing stdout to compare against native hardware outputs.

- **Zero unfold-bundle burden:** `antt nf` unfolds **every** definition automatically, including private/abstract ones (`antt-cli/src/lib.rs`, `antt nf --help`: *"abstract definitions unfold too"*). Proofs are skipped by default unless `--proofs` is passed (`checked.rs:325`).
- **By-need import loading:** `antt nf` uses `Wanted::Value` (`antt-cli/src/lib.rs:6271`, `session/checks.rs:55-57`), loading only the cached modules and definitions reachable from `NAME`. This significantly reduces fixed startup cost on large models.
- **Double evaluation inside `antt nf`:** Unlike bare `refl`, `Checked::normal_form_up_to` and `Checked::normal_form_keeping_proofs` evaluate the term in `antt-values` (`normal_form_of`) **and then call `confirmed_under` -> `globals.holds(..., Equal { ty, a, b })`**, re-evaluating the definition inside the kernel to confirm equality (`antt-elab/src/session/checked.rs:312,1409-1467`).
- **Single-task & single-core limits:** Because `antt nf` accepts exactly **one** `NAME` per CLI invocation (`antt nf ... FILE NAME`), batching `N` cases into a `List` shares a **single** 50M-step / 8 GiB task budget across all `N` cases (with no value memory freed mid-list) and runs on a **single core**.
- **1 MiB output cap:** Without `--whole`, normal forms exceeding `LONG_NORMAL_FORM` (1 MiB, `antt-cli/src/lib.rs:6682`) truncate with exit status `3` and are not kernel-confirmed. Always pass `--whole` for batched harnesses.
- **Text parsing & representation caveat:** Stdout is AnTT surface syntax (`record { ... }` / `a ∷ b ∷ []`), which is trivial to parse for flat records of numerals and booleans, **provided** state is projected to concrete first-order data (functions like `Fin 31 → ℕ` do not reduce to printable tables unless projected).

### Option C: Embedding `antt-elab` in a Rust Harness (`KernelItems::value` / `session::Held`)

Rattle itself embeds `antt-elab` in Rust (`rattle/bootstrap/image/Cargo.toml`, `rattle/compiler/antt-facade/src/{check.rs,compute.rs}`). Two public `antt-elab` APIs are directly relevant:

1. **`antt_elab::items::KernelItems::value(&self, name: &str) -> Result<Vec<Datum>, Refusal>`** (`antt-elab/src/items.rs:187-235`):
   - Evaluates a closed data definition (unfolding all definitions, like `antt nf`) directly into a preorder `Vec<Datum>` of `Datum::Constructor { name, fields }`, `Datum::Record { labels }`, and `Datum::Literal { extension, bytes }` (little-endian `nat` bytes) — eliminating surface-syntax printing and text parsing.
   - **Important:** `items.rs:234` still calls `crate::session::confirmed(g, d, term, "its value")?`, so it **still double-evaluates** (once in `antt-values`, once in `antt-judge` kernel).
   - Rejects any value containing non-data (functions, types, paths, stuck axioms) with `ErrorKind::NotYetSupported` (`items.rs:182-186`).
2. **`antt_elab::session::Held`** (`antt-elab/src/session/held.rs:15-160`, used by `ide::Surface::holding` in `ide.rs:134`):
   - Keeps imported modules resident in memory on a dedicated worker thread across repeated checks of a changing file, using `Globals::hand_apart` so each check's items are isolated. Automatically tears down and reopens the session if arena nodes double (`nodes <= 2 * first`, `held.rs:88`).
   - Eliminates the ~50–470 ms per-invocation `.oantt` cache deserialization overhead for interactive single-case loops.

**Severe packaging and maintenance costs for `zeroae/antt-aarch64`:**
- **Not published on crates.io:** `antt/Cargo.toml:15` sets `publish = false` workspace-wide. Embedding requires pinning a git or local path dependency on `anthropics/rattle` (monorepo, Rust edition 2024).
- **Unstable API contract:** `antt/Cargo.toml:8-10` explicitly warns that public items are unversioned and coordinated tightly with Rattle maintainers.
- **Mandatory host invariants:** Any binary linking `antt-elab` must replicate AnTT's workspace profile and runtime setup (`antt/Cargo.toml:128-146`, `rattle/bootstrap/image/Cargo.toml:30-37`, `rattle/compiler/antt-facade/src/check.rs:106-119`):
  - `overflow-checks = true` in release profile
  - `package.antt-appendvec.debug-assertions = true`
  - `panic = "unwind"` (`antt-values/src/lib.rs:20` fails to compile under `panic = "abort"`)
  - `quiet_resource_limit_unwinds` panic hook
  - `antt_process_sys::no_huge_pages()` (and ideally `mimalloc` with `no_thp` to avoid Linux THP compaction pauses)
  - Running checks/evaluation on `antt_terms::with_large_stack` (1 GiB stack)
- **Divergence from `@zeroae/antt`:** `zeroae/antt-aarch64` distributes and checks via the npm package `@zeroae/antt` (`package.json`, `check.sh`). Embedding `antt-elab` forces every contributor and CI runner to maintain a matching Rust toolchain + `anthropics/rattle` source checkout and compile a ~50 MB `lto = "fat"` binary (diverging from the `@zeroae/antt` binary pinned in `package.json`).

### Option D: Embedding `antt-values` Directly (Bypassing `antt-elab`)

At first glance, linking `antt-values` directly to call `Machine::eval` in a tight Rust loop looks attractive for ultra-high throughput. Primary-source inspection shows this is **impractical**:

- `antt-values` has **zero dependency on `antt-terms`** (`antt-values/Cargo.toml:10-14` depends only on `libc` and `num-bigint`). Its `Session` / `Worker` loads items exclusively via the kernel's binary **wire format** (`Source::item(&self, table: u8, id: u32) -> &[u8]`, `antt-values/src/globals/need.rs`).
- The bridge that translates `antt_terms::Globals` into `antt-values` wire items and runs tasks (`antt-elab/src/values.rs`) is declared **private** (`mod values;` in `antt-elab/src/lib.rs:77`).
- Driving `antt-values` directly would therefore require either patching `antt-elab` to expose internals or re-implementing wire encoding, symbol holding, and native-extension registration from scratch — with zero soundness check from the kernel and maximum breakage risk on every AnTT update.

---

## 4. Empirical Benchmarks on Local Cortex-X925 / A725 Hardware

All benchmarks were executed on this host (`Linux 6.17.0-1014-nvidia aarch64`, 20-core Cortex-X925 + Cortex-A725) using `@zeroae/antt@0.0.261222` (commit `3237c149`), with isolated `ANTT_CACHE_DIR` directories and `TERM=dumb`.

### 4.1 Launcher Overhead (`npx` vs. Direct Platform Binary)

| Invocation | Wall time |
|---|---:|
| `npx -y @zeroae/antt --version` | **1,020 ms** |
| Direct `@zeroae/antt-linux-arm64/bin/antt --version` | **< 5 ms** (`real 0.00s`) |

**Takeaway:** A **Differential Harness** must resolve the native binary path once at startup (via `require.resolve('@zeroae/antt-linux-arm64/bin/antt')`, `node_modules/.bin/antt` -> native binary, or `ANTT_BINARY`) rather than spawning `npx` per batch.

### 4.2 Synthetic A64 EL0 Model (`std` + `native` `nat`, 31 GPRs + SP + PC + NZCV, 32-bit Decode + `Prog`)

A realistic 135-line A64 integer model (`ADD`, `ADDS`, `SUB`, `SUBS`, `AND`, `ORR`, `EOR`, 64-bit flag computation, 31-element `List ℕ` register file, `Prog` **Instruction Tree**) mounted on `@zeroae/antt`'s `std` + `native` libraries (`36` imported modules, `3,616` cached kernel items). Every run below used **freshly generated, unique concrete inputs** so test modules were never served from cache while the model and libraries were warm-cached.

| Mode | Batch Size (`N`) | Threads (`-j`) | Wall Time | Time / Case | Throughput | Notes |
|---|---:|---:|---:|---:|---:|---|
| `antt nf --whole` (single `List State`) | 1 | 1 | 68.7 ms | 68.73 ms | 15 /s | By-need loaded only 187 kernel items |
| `antt nf --whole` (single `List State`) | 10 | 1 | 51.3 ms | 5.13 ms | 195 /s | stdout 8.1 KiB |
| `antt nf --whole` (single `List State`) | 100 | 1 | 81.0 ms | 0.81 ms | 1,235 /s | stdout 80.8 KiB |
| `antt nf --whole` (single `List State`) | 500 | 1 | 242.9 ms | 0.49 ms | 2,058 /s | stdout 405 KiB |
| `antt nf` (default 1 MiB cap, no `--whole`) | 2,000 | 1 | 952.7 ms | — | — | **Exit 3** (truncated past 1 MiB cap) |
| `antt nf --whole` (single `List State`) | 2,000 | 1 | 717.8 ms | 0.359 ms | 2,786 /s | stdout 1.62 MiB |
| `antt check` (`refl`, 1 file) | 1 | 1 | 60.7 ms | 60.74 ms | 16 /s | 37 cached modules loaded |
| `antt check` (`refl`, 1 file) | 10 | 1 | 66.6 ms | 6.66 ms | 150 /s | |
| `antt check` (`refl`, 1 file) | 100 | 1 | 99.7 ms | 1.00 ms | 1,003 /s | `-j 8` = 114.9 ms (single file <30 ms/decl) |
| `antt check` (`refl`, 1 file) | 500 | 1 | 320.8 ms | 0.64 ms | 1,559 /s | `-j 8` = 340.9 ms (single file <30 ms/decl) |
| `antt check` (`refl`, **8 shards × 250**) | 2,000 | 1 | 1,129.5 ms | 0.565 ms | 1,771 /s | Checked via `All.antt` root |
| `antt check` (`refl`, **8 shards × 250**) | 2,000 | 4 | 463.9 ms | 0.232 ms | 4,312 /s | 2.4× speedup |
| `antt check` (`refl`, **8 shards × 250**) | 2,000 | **8** | **354.3 ms** | **0.177 ms** | **5,644 /s** | **3.2× speedup** (`-j 20` = 381.9 ms on 8 shards) |

Per-declaration telemetry from `antt report` on fresh `refl` declarations (`A64Micro`):
- **Steps:** `E = 348–360`, `K = 152–285` (**0.0006%** of the 50,000,000 default step limit)
- **Peak memory:** `E = 920 B`, `K = 14.5–35.5 KiB` (**0.0004%** of the 8 GiB default memory limit)
- **CPU time:** `elab ≈ 81–108 µs`, `kernel ≈ 135–179 µs` per declaration after the first

### 4.3 Full-Scale 459-Module ISA Model Baseline (`x86-model/x86`)

To verify how fixed session overhead and per-step cost scale to a full production ISA model (459 `.antt` modules, `X86.Proofs.Unfold.all` = 5,872 lines), we copied `x86-model/x86/{antt,example}` read-only into `/tmp` and benchmarked against `@zeroae/antt`:

| Benchmark | Modules Loaded | Wall Time | Marginal Cost / Case | `antt report` Steps & Peak K Mem |
|---|---:|---:|---:|---|
| Cold `antt check -j 16 Add.antt` | 455 (38,119 items) | 3.92 s | — | Cold build of entire reachable `X86` model |
| Warm `antt check -j 1 Add.antt` | 455 (cached) | 0.66 s | — | Cache load baseline |
| Warm `antt check -j 16 StoreBuffering.antt` (2-core 6-insn TSO) | 413 (30,795 items) | 0.93 s | — | `inOrder`: E=298, K=41,104, 4.24 MB; `swapping`: E=295, K=27,171, 3.57 MB |
| Fresh `antt nf --whole` (`N=1 / 50 / 200` concrete `add rax, rcx`, **no `Unfold.all`**) | **246** (15,414 items) | **242 / 263 / 257 ms** | **~0.1–0.4 ms** | By-need avoids loading ~209 unused modules |
| Fresh `antt check` (`N=1 / 50 / 200` `refl` + monolithic `X86.Proofs.Unfold.all`) | 455 (38,119 items) | **473 / 491 / 528 ms** | **~0.27 ms** | `t0`: E=53, K=289, peakK=34.5 KiB |

**Key finding from the full-scale baseline:** Even on a 459-module ISA model, warm-cache startup is **~240–470 ms** and marginal per-instruction evaluation is **~0.27 ms/case** (~3,700 instructions/s marginal on 1 core). Batching 200–2,000 concrete instructions per invocation completely amortizes CLI startup and cache deserialization, eliminating the primary performance argument for embedding Rust crates.

---

## 5. Summary Decision Matrix

| Criterion | `antt check` (sharded `refl`) | `antt nf --whole` (batched `List`) | Embedded `antt-elab` (`KernelItems::value` + `Held`) | Embedded `antt-values` |
|---|---|---|---|---|
| **Evaluations per case** | **1×** (kernel `K` only on bare `refl`) | 2× (`antt-values` + kernel `confirmed`) | 2× (`antt-values` + kernel `confirmed`) | 1× (unconfirmed) |
| **Warm startup overhead** | ~60 ms (small) / ~470 ms (full `Unfold.all`); lower with scoped bundles | **~50 ms (small) / ~240 ms (full, by-need)** | **~0 ms** after initial load (`session::Held`) | ~0 ms after load |
| **Throughput (batched)** | **~5,600 cases/s** (`-j 8`, 8 shards) | ~2,800 cases/s (1 core) | High, single-session RAM overhead | Highest |
| **Step/mem limit isolation** | **Per case** (50M steps / 8 GiB each; freed per task) | Shared across entire `List` batch | Per definition (`KernelItems::value`) | Manual |
| **Needs `unfolding` bundle?** | Yes (scoped bundles recommended) | **No** (unfolds abstract defs automatically) | **No** (unfolds abstract defs automatically) | No |
| **Failure diff ergonomics** | Pinpoints differing leaf; truncated for large states (pair with `antt nf` on failure) | Full printable post-state (requires simple text parser) | Native `Vec<Datum>` (zero text parsing) | Raw `Val` / wire terms |
| **Packaging & coupling** | **Zero** (`@zeroae/antt` CLI already in `package.json`) | **Zero** (`@zeroae/antt` CLI already in `package.json`) | **High** (`publish = false`, pinned `anthropics/rattle` Rust build + host invariants) | **Extreme** (private bridge `mod values;`) |

---

## 6. Concrete Recommendations for Prototype `#11` (and `#9`)

1. **Use a hybrid CLI Differential Harness over the resolved `@zeroae/antt` native binary:**
   - Resolve the platform binary once (never run `npx` in a loop) and point `ANTT_CACHE_DIR` at a dedicated harness cache directory (e.g., `.antt/diff-cache`).
   - **Step 1 (Native silicon):** Execute each concrete **A64** instruction (or short straight-line snippet) natively on Cortex-X925/A725 (via a small C/Rust/asm runner saving/restoring `x0–x30`, `sp`, `nzcv` around the instruction under test) to collect `(word, preState, observedPostState)` vectors.
   - **Step 2 (Bulk AnTT verification via sharded `antt check`):** Emit `M` generated shard modules (e.g., `M = 8` shards × 100–250 cases) with independent `t_i : snapshot (runStep w_i pre_i) ≡ post_i` declarations proved by bare `refl`, imported by a tiny `Batch.antt`, and run `antt check -j M --no-advice Batch.antt`.
   - **Step 3 (Failure triage via `antt nf --whole`):** Whenever any shard exits with status `1`, extract the failing test ID(s) from stderr/stdout and run `antt nf --whole` on those failing cases to print the model's exact reduced `StateSnapshot` and display a clean field-by-field diff (`x0..x30`, `sp`, `pc`, `N/Z/C/V`) against silicon.
   - **Exploratory / early bring-up shortcut:** Before a scoped `Proofs/Unfold` bundle is wired up, `#11` can validate the end-to-end loop immediately with batched `antt nf --whole` (since `antt nf` needs no `unfolding` line), then add the sharded `antt check` path to measure multi-core scaling.
2. **Design `AArch64` state and unfold bundles for clean evaluation (`#9`, `#11`):**
   - Provide a **concrete first-order `StateSnapshot` record** (e.g., named fields or explicit `x0..x30` + `sp` + `pc` + `nzcv : Flags`) projected from the model's EL0 register map (`Fin 31 → Bits 64` or `Table`). Named record fields make both `antt nf` parsing and `antt check` `TypeMismatch` errors immediately identify which register or flag disagreed.
   - Split `Proofs/Unfold` into **scoped bundles** (e.g., `AArch64.Proofs.Unfold.Int`, `AArch64.Proofs.Unfold.Mem`, `AArch64.Proofs.Unfold.FpSimd`, `AArch64.Proofs.Unfold.All`) so integer differential tests do not import FP/AdvSIMD modules into the session.
3. **Keep `antt-elab` Rust embedding out of scope for Tier 1:**
   - Only reconsider embedding `antt-elab` (`KernelItems::value` + `session::Held`) in a future effort if we build an interactive fuzzing loop or compiled executor where sub-10 ms single-instruction round-trips matter more than staying decoupled from `anthropics/rattle`'s unpublished Rust workspace.
