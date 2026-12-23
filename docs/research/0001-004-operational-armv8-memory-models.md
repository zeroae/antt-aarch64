# Survey of Operational Armv8-MCA Memory Models for AnTT Instruction Trees

- **Ticket**: [zeroae/antt-aarch64#4](https://github.com/zeroae/antt-aarch64/issues/4)
- **Feeds**: [#9](https://github.com/zeroae/antt-aarch64/issues/9) (`Req`/`Prog` effect signature, EL0 state, EL1 seam) and [#10](https://github.com/zeroae/antt-aarch64/issues/10) (operational Armv8-MCA memory model and headline theorems)
- **Scope**: Zero-axiom EL0 `AArch64` (ARMv8.2-A + LSE + FP/AdvSIMD) and `AArch64User` (Linux 6.18) in constructive AnTT, with an extension seam for future EL1/VMSA boot

---

## Executive Summary

1. **Adopt an ArchSem `UMPromising`-style mixed-size Promising-ARM model** as `AArch64`'s operational memory model: a 1-indexed append-only global write log (`List Msg`, with timestamp `0` as initial `Contents`) plus per-agent view state (`coh`, `vrd`, `vwr`, `vdmb`, `vdmbst`, `visb`, `vacq`, `vrel`, `vcap`, byte-level `fwdb`, `xclb`, and `prom`). It natively handles mixed-size accesses, ARMv8.2-A LSE atomic RMWs (`LDADD`, `CAS`, `SWP`), LL/SC (`LDXR`/`STXR`), `LDAR`/`STLR`, `DMB`/`DSB`/`ISB`, and extends cleanly to EL1 VMSA (as demonstrated by ArchSem's `VMPromising.v`).
2. **Do not use Flat/POP or store-buffer / promise-free models**:
   - **Flat/POP** requires an out-of-order speculative tree of in-flight instruction instances per thread with subtree restarts, conflicting fundamentally with single-active **Instruction Trees** (`Prog`), constructive `FairRunExists`, and `AArch64User`'s `Kernel` seam.
   - **Store-buffer (TSO-like) and promise-free view machines are unsound** for Armv8-MCA: store buffers forbid Load Buffering (LB), and promise-free append-only view machines forbid both LB and 2+2W.
   - **Dependency-oblivious promising** (`addr`/`data`/`ctrl` = `0`) is a sound over-approximation only for Rattle's DRF + Release-Acquire/SeqCst fragment, but permits thin-air values on `LB+data` and fails standard Armv8-MCA litmus tests; tracking views on registers costs little extra state and keeps exact Armv8-MCA fidelity.
3. **Keep register manipulation pure in `Prog`, but carry per-register `View` timestamps (for Ticket #9)**: Unlike ArchSem's `iMon` (which emits a `RegRead`/`RegWrite` **Request** on every register access), `AArch64` can keep `x86-model`'s shallow `Prog` trees by pairing register values with `View` (`Nat`) inside `Sem`/register state and passing computed dependency views (`addrView`, `dataView`, `ctrlView`) on memory and branch **Requests**. This preserves exact syntactic `addr`/`data`/`ctrl` dependencies (including false dependencies such as `EOR x1, x0, x0`) while keeping single-instruction normalization fast for AnTT and the **Differential Harness**.
4. **Separate uncertified `armMemory` from machine-level constructive `Certify` witnesses**: Put the pure memory LTS `armMemory : Profile → MemorySystem π (Memory π)` in `Machine/Memory.antt` (all in `Type 0`, shared by `AArch64` and `AArch64User`), and attach a constructive finite `Certify` trace witness (in `Type 0`) to asynchronous `promise` steps in `Machine/Step.antt` / `AArch64User/Machine/Step.antt`. Carrying `Certify` at the machine step level prevents unfulfillable promises on infinite or crashing runs and makes `FairRunExists` constructively provable in AnTT without classical choice.
5. **Replace `RunsAreEx86` / `MemoryIsEx86` / `Ex86IsTso` with a four-part Armv8-MCA theorem tower (for Ticket #10)**:
   - `RunsAreArmPromising` (replaces `RunsAreEx86`)
   - `MemoryIsArmPromising` (replaces `MemoryIsEx86`)
   - `CertifiedEquiv` + `PromiseFirstEquiv` (promising-specific constructive bridges powering `FairRunExists` and axiomatic equivalence)
   - `ArmPromisingIsArmv8Mca` (replaces `Ex86IsTso`), comparing byte-level `ArmPromising` on disjoint whole `Cells` against a constructive finite-graph `Armv8Mca` axiomatic reference (`Internal`, `External` / `ob`-acyclic, `Atomic`) — noting that the full bidirectional proof is ~3–5× larger than `Ex86IsTso` and can be cleanly split into `Armv8McaToArmPromising` (completeness / compiler-soundness half, ~1,200–1,800 LOC) and `ArmPromisingToArmv8Mca` (precision half, ~2,500–4,000 LOC).

---

## 1. Baseline: `x86-model`, Constructive AnTT, and Rattle's Concurrency Seam

### 1.1 How `x86-model` Structures Memory and Instruction Trees

In `anthropics/rattle`'s `x86-model`:

- **Instruction Trees (`Prog`) and Requests (`Req`)**: `X86/Machine/Prog.antt` defines `Prog (α : Type 0)` as a finite free monad (`ret`, `exit`, `ask (q : Req) (k : Req-Ans q → Prog α)`). `X86/Machine/Processor.antt` defines `Isa = CpuModel → Regs → EntryPoint → Prog Regs`. Register reads and writes are **pure functions** inside `Prog`; `X86/Machine/Request.antt` has no `regRead`/`regWrite` constructors, only external interactions (`any`, `choice`, `translate`, `fetch`, `load`, `store`, `rmw`, `fence`, `persist`, `changeTlb`, `readApic`, `writeApic`, `platform`, `virt`).
- **Memory System Interface**: `X86/Base/Lts.antt` defines `Lts Label State = State → Label → State → Type 0`, with untruncated inductive `Steps`, `Reachable`, `Trace`, and record `Run` (`state : Nat → σ`, `label : Nat → L`, `step : (t : Nat) → S (state t) (label t) (state (t + 1))`). `X86/Machine/Memory.antt` defines:
  ```
  MemorySystem π State = Lts (Agent π × Option MemEvent) State
  ```
  where `Agent π` is `processor i | device d`, `some e` is `Serve p m i e m'` and `none` is `Internal p m i m'`. Because `Memory π` is polymorphic in `π`, the bare-metal machine uses `Fin n` (`X86/Machine/Step.antt`) and `X86User` reuses the exact same `Memory Nat` with `Agent-thread i = processor i` (`X86User/Machine/UserMachine.antt`).
- **Per-Agent Store Buffers**: `Memory π` holds `contents : Contents` (`Table PAddr Byte`), `buffer : Table (Agent π) (List BufferEntry)` (with `plain`, `nonTemporal`, `string` writes and `sfence`/`mfence`/`endString` markers), and `prefetched : Table (Agent π) (List Prefetched)` for stale-code modeling. Non-atomic / misaligned / vector tearing is handled inside `Prog` by splitting into multiple `Req.load`/`Req.store` events governed by `Choice` and `Profile` (`x86/docs/MEMORY.md` §§A–B).
- **Headline Memory Theorems (`X86/Theory/Theorems.antt`)**:
  1. `RunsAreEx86` (`X86/Proofs/Early.antt`, 1,177 LOC): Every finite `X86Machine` run (starting with empty `ReadAhead` on `shared` bytes and no foreign writes to `shared`) can be reordered by `Reordered Label-passes` so that the byte-level reference `Ex86` (Raad et al., POPL 2022) follows its data accesses (`Ex86Follows`).
  2. `MemoryIsEx86` (`X86/Proofs/Ex86.antt`, 989 LOC): Two-way simulation between `x86Memory p` and `ex86Memory p` on `shared` bytes (the reverse direction requires `partialForwarding` and `nonTemporalStoresReorder`, which both Intel and AMD profiles admit; `x86/docs/THEOREMS.md`).
  3. `Ex86IsTso` (`X86/Proofs/Tso.antt` 574 LOC + `X86/Proofs/Words.antt` 647 LOC = 1,221 LOC): On disjoint whole `Cells` starting and ending idle, `Ex86` allows exactly the behaviors of Sewell et al.'s word-level x86-TSO machine (`X86/Theory/Tso.antt`, CACM 2010).

### 1.2 Constructive Cubical Type Theory Constraints in AnTT

From `x86-model/x86/antt/README.md` and `zeroae/antt-aarch64` standing constraints (`docs/adr/0001-001-antt-only-without-lean-twin.md`):

- **Zero axioms**: `antt-project.json` allows only `"native-extensions": ["nat"]`; no `propext`, `Classical.choice`, or `Quot.sound`.
- **Untruncated types in `Type 0`**: Every `Prop` is a `Type 0` type; `∃` is `Σ` (`(x : A) × B x`), `∨` is `⊎`, decidable predicates are `b ≡ true` with a computable `Bool` function. A `Run` carries each step as data, so step relations and simulations must stay untruncated.
- **Constructive witnesses for liveness and interpreters**:
  - `X86User`'s `FairRunExists` (`X86User/Proofs/Fair.antt`) must *constructively build* an infinite fair `Run` from any reachable state `t` — in `X86User`, it explicitly drains each thread's store buffer via `Memory.Internal.propagate` before stepping threads round-robin.
  - `InterpreterExact` / `UserInterpreterExact` (`X86/Theory/Theorems.antt`, `X86User/Theorems.antt`) requires every step `s —l→ t` to correspond to an explicit finite `Action` that `Interp.next` checks deterministically, needing `DecidableEq` on request/choice/action data.
- **Normalizer budget**: `x86-model/x86/antt/README.md` notes that evaluating `refl` hits AnTT's step limit around ~1 KB of stores; keeping `Prog` shallow and memory state compact directly governs proof ergonomics and **Differential Harness** speed.

### 1.3 Rattle's MIR Concurrency Seam

Inspecting `rattle/logic/semantics/README.md` and `rattle/logic/semantics/machine/src/History.antt` reveals two directly relevant facts for `AArch64`:

1. **Rattle MIR already uses a constructive `Type 0` view-based message history**: `History.antt` represents memory synchronization via `AccessId = ℕ`, `View = AccessId → Bool`, per-location `List Message` (each carrying `view : View` and `is_update : Bool`), and a global `fenced : View` for `SeqCst`.
2. **Rattle's atomic surface**: *"Every atomic acquires or releases, so there is no `Relaxed`, and the only fence is `SeqCst`."* Crucially, `rattle/logic/semantics/README.md` explicitly notes under *Not modeled*:
   > *"Load-linked and store-conditional loops, so aarch64 will need its LSE instructions, and RISC-V its Zabha and Zacas extensions."*

This aligns directly with ADR `0001-003` (ARMv8.2-A + LSE baseline): `LDAR`/`STLR`, LSE atomic RMWs (`LDADD`/`SWP`/`CAS` with `A`/`L`/`AL` ordering), and `DMB`/`DSB` are first-class requirements of the memory model.

### 1.4 Why `x86-model`'s Store-Buffer Architecture Fails for Armv8-MCA

In x86-TSO, loads never reorder with earlier loads or later stores, so syntactic dependencies (`addr`, `data`, `ctrl`) never affect memory order. In Armv8-MCA (Pulte et al., POPL 2018; Arm ARM B2.3; `herdtools7` `aarch64.cat`):

- **Four reorderings are allowed**: Store→Load (**SB**), Load→Load (**MP**), Store→Store (**2+2W**), and **Load→Store (LB)** (`r1 = [x]; [y] = 1 || r2 = [y]; [x] = 1` yielding `r1 = 1, r2 = 1`).
- **Multicopy-atomicity (MCA)** holds: **IRIW** is forbidden (all threads observe other threads' writes in a single coherent global order), unlike pre-2017 non-MCA Armv8 (Flowing/POP).
- **Syntactic dependencies are architecturally load-bearing**: `LDR x1, [x0]; EOR x2, x1, x1; LDR x3, [x4, x2]` carries an `addr` dependency and is ordered (`dob`), even though `x2` is semantically `0`; `LDR x1, [x0]; CBZ x1, L; STR x2, [x3]` carries a `ctrl` dependency to writes (`speculative ; [W]`), and `ctrl ; [ISB] ; po` orders subsequent reads too.
- Consequently:
  - A **store-buffer model** (FIFO or even out-of-order) **cannot exhibit LB** because a thread cannot commit `[y] = 1` before executing `r1 = [x]`. It is strictly stronger than (unsound for) Armv8-MCA.
  - A **promise-free append-only view machine** (writing only at `length log + 1` in program order) **forbids both LB and 2+2W**, because appending in program order forces `po ∩ (W × W)` to agree with timestamp order (`co`). It is also unsound for Armv8-MCA.

---

## 2. Comparative Survey of Operational Armv8-MCA Models

| Model | Primary Source | Instruction Execution | Mixed-Size | LSE RMW + LL/SC | Exact Armv8-MCA? | `Prog`/`Req` Fit | Constructive AnTT & `FairRunExists` Fit | EL1/VMSA Path |
|---|---|---|---|---|---|---|---|---|
| **Flat / POP** | Pulte et al. (POPL 2018); Flur et al. (POPL 2016/2017); `rems-project/rmem` (`b2d34639`) | Out-of-order **tree of speculative instruction instances** per thread with restarts | Yes (`flat_storage.lem` slices) | Yes (in `rmem`) | Yes (Flat = Armv8-MCA; POP is pre-MCA) | **Poor** — incompatible with single active `Prog` | **Poor** — speculative restarts complicate `FairRunExists` and `UserMachine` | Existing (`iFlat`, Simner et al. ESOP 2022), very complex |
| **Promising-ARM** | Pulte et al. (PLDI 2019); `snu-sf/promising-arm` (`10291375`) | **In-order**, 1 instruction at a time + `promise` steps | No (single-size `Loc → Val`) | LL/SC only (`exbank`), no LSE `amo` | Yes (Coq-proved `↔` to `Axiomatic.v`, `PtoPF`+`PFtoA`+`AtoP`) | **Good** (with view-annotated registers) | **Strong** — `Type 0` list + `Nat` views; `Certify` is finite inductive trace | Not included (extended in ArchSem) |
| **ArchSem `UMPromising`** | Pérami et al. (POPL 2026); `rems-project/archsem` (`59052232`) | **In-order**, 1 finite interaction tree (`iMon`) at a time + `promise` steps | **Yes** (per-byte `read_from` & `fwdb`) | **Yes** (LSE `is_atomic_rmw` + LL/SC `xclb` + `xcl_view`) | Designed to match `UMArm.v` / `aarch64.cat` (tested, equivalence not yet mechanized in `main`) | **Native** — explicitly designed for finite interaction trees | **Strong** (589 LOC in Rocq; adapts directly to AnTT `Type 0` with pure view-annotated `Regs`) | **Proven** (`VMPromising.v` builds directly on `GenPromising.v`) |
| **Sound Over-Approximations** | Various (see §2.4) | In-order + relaxed rules | Depends | Depends | **Strictly weaker** (over-approximates Armv8-MCA) | High | High, **but** watch OOTA/thin-air traps (§2.4) | Easy |

### 2.1 Flat and POP (`Pulte et al. POPL 2018`, `rems-project/rmem`)

- **POP** (Flur et al., POPL 2016) modeled pre-2017 *non-multicopy-atomic* ARMv8 using partially ordered propagation queues. When Arm revised the architecture to multicopy-atomicity (Armv8-MCA), Pulte et al. (POPL 2018) replaced POP's storage subsystem with **Flat** (`rems-project/rmem`, `src_concurrency_model/machineDefFlatStorageSubsystem.lem`): a flat global list of memory writes (`flat_ss_memory_writes`), coherence history (`flat_ss_old_writes`), and exclusive-reservation tracking (`flat_ss_exclusive_reads`).
- **Where the complexity lives**: Because Flat's storage subsystem is simple, *all* out-of-order and speculative behavior (LB, MP, 2+2W, branch speculation, load-value forwarding, coherence-driven restarts) is pushed into the **thread subsystem** (`machineDefThreadSubsystem.lem`, 3,997 lines of Lem). Each thread maintains a **tree of partially executed instruction instances** across speculative branches; reads may be satisfied out-of-order from memory or forwarded from po-earlier uncommitted writes, and an entire speculative subtree must be **restarted** whenever a coherence violation or branch misprediction occurs.
- **Why Flat is a poor fit for `AArch64` and `AArch64User`**:
  1. It breaks the `x86-model` / `X86User` invariant that each thread holds at most one active **Instruction Tree** (`Thread.running saved delayed rest`).
  2. Supporting speculative rollbacks across `AArch64User`'s `Kernel` calls, `AddressSpace` pins, and `World` I/O events adds immense state complexity with zero benefit for Rattle.
  3. Notably, even Cambridge's own **ArchSem** (Pérami et al., POPL 2026, `README.md`) explicitly bypassed microarchitectural operational models like Flat in favor of Promising (`UMPromising` / `VMPromising`).

### 2.2 Promising-ARM (`Pulte et al. PLDI 2019`, `snu-sf/promising-arm`)

Pulte et al. (PLDI 2019) showed that Armv8-MCA can be given an **in-order, single-instruction-at-a-time** operational semantics with **no branch speculation and no instruction restarts**, extensionally equivalent to the official Armv8-MCA axiomatic model:

- **Shared Memory (`Promising.v`)**: `Memory.t := list Msg.t` where `Msg.t` is `{ loc; val; tid }`. Timestamps are 1-indexed `Nat` positions in the list (`0` = initial memory). Appending a write assigns `ts = S (length mem)`.
- **Thread-Local State (`Local.t`)**:
  - `coh : Loc → View` (per-location coherence timestamp),
  - `vrn`, `vwn`, `vro`, `vwo`, `vcap`, `vrel : View` (timestamps for read/write ordering, barriers, `addr`/`ctrl` dependencies, and release writes),
  - `fwdbank : Loc → FwdItem` (records `{ ts; view; ex }` of the po-latest write to each location so forwarded reads inherit the write's *dependency* view rather than its write timestamp — enabling `rfi` not to create `ob` except for `rmw ; rfi ; [A|Q]`),
  - `exbank : option Exbank` (tracks unmatched `LDXR` `{ loc; ts; view }` for `STXR`),
  - `promises : Promises.t` (set of timestamps of messages this thread promised early and must later fulfill).
  - Every register value in `RMap.t` is annotated with its dependency `View` (`ValA.t`).
- **How LB and 2+2W work without out-of-order execution**:
  - A thread may take an asynchronous **`Local.promise`** step at any time, appending `Msg.mk loc val tid` to `Memory` at `ts = S (length mem)` and adding `ts` to its `promises`.
  - When the thread later reaches the store instruction, **`Local.fulfill`** checks `vpre < ts`, `coh[loc] < ts`, `Memory.get_msg ts mem = Some (Msg.mk loc val tid)`, and `ts ∈ promises`, then removes `ts` from `promises` and updates `coh`/`vwo`/`vrel`/`fwdbank`.
  - In **LB** (`r1 = [x]; [y] = 1 || r2 = [y]; [x] = 1`), T1 promises `y = 1` at `t = 1`, T2 reads `y = 1` at `t = 1` and promises/fulfills `x = 1` at `t = 2`, then T1 reads `x = 1` at `t = 2` (getting `vpost = 2`, which does NOT constrain `[y] = 1` since there is no dependency or barrier!) and fulfills its promise `y = 1` at `t = 1` because `vpre = 0 < 1`.
  - In **2+2W** (`[x] = 1; [y] = 2 || [y] = 1; [x] = 2`), T1 promises `y = 2` at `t = 1`, T2 promises `x = 2` at `t = 2`, then T1 fulfills `x = 1` at `t = 3` and `y = 2` at `t = 1` (`coh[y] = 0 < 1`, `vpre = 0 < 1`), and T2 fulfills `y = 1` at `t = 4` and `x = 2` at `t = 2` — leaving final memory `x = 1, y = 1`!
- **Subtlety — Certification vs. OOTA (`Certify.v`, `CertifyComplete.v`)**:
  - In **Promising-ARM** (unlike C11 Promising Semantics), even the **uncertified** model (`Machine.exec`, requiring `Machine.no_promise m` at termination) **already forbids out-of-thin-air (OOTA) values**, because timestamps in the linear `Memory` list plus `vpre < ts` and syntactic `vcap`/`addr`/`data` views rule out causal cycles! This is mechanized in `snu-sf/promising-arm`:
    - `PtoPF.promising_to_promising_pf` (`Machine.exec p m -> Machine.pf_exec p m`): all promise steps commute to the very beginning of a run!
    - `PFtoA.promising_to_axiomatic` and `AtoP`: full equivalence between uncertified `Machine.exec` (with `no_promise` at the end) and `Axiomatic.Valid.ex`.
    - `CertifyComplete.certified_exec_equivalent`: `Machine.exec p m <-> certified_exec p m`, where every step of `certified_exec` requires a finite thread-local fulfillment trace `certify tid eu2` (`∃ eu', rtc (certify_step tid) eu2 eu' ∧ eu'.promises = ∅`).
  - **Why certification still matters critically for `AArch64` and `AArch64User`**: Uncertified promising can enter **dead-end states** with unfulfillable promises (e.g., promising a write to an address it will never write, or triggering spurious UB/faults before failing to fulfill — noted explicitly in `ArchSem/GenPromising.v` lines 346–349). On **infinite runs (`Lts.Run`)** or runs terminated by `SIGKILL`/crash, an uncertified machine could emit bogus writes and spin forever without ever fulfilling them, AND `FairRunExists` would be **false** from unreachable-fulfillment states!
- **Gaps in PLDI 2019 Promising-ARM**: Single-size locations only (no mixed-size byte accesses), no ARMv8.1/8.2 LSE single-instruction RMWs (`LDADD`/`CAS`/`SWP`), and defined over a toy AST (`Lang.v`) rather than finite **Instruction Trees**.

### 2.3 ArchSem's `UMPromising` (`Pérami et al. POPL 2026`, `rems-project/archsem`)

ArchSem (`rems-project/archsem`, commit `59052232`, DOI `10.1145/3776650`) directly solves every gap of PLDI 2019 Promising-ARM and connects it to **finite interaction trees**:

- **Finite Interaction Tree Interface (`ArchSem/Interface.v`)**: Instruction semantics is a finite free monad `iMon := cMon outcome` (matching `x86-model`'s `Prog`!). Its `outcome` type includes `RegRead`, `RegWrite`, `MemRead`, `MemWriteAddrAnnounce`, `MemWrite`, `Barrier`, `CacheOp`, `TlbOp`, `TakeException`, `ReturnException`, `TranslationStart`, `TranslationEnd`, and `GenericFail`.
- **Generic Promising Infrastructure (`ArchSem/GenPromising.v`)**:
  - `Msg.t` stores `{ tid : nat; addr : address; size : N; val : bv (8 * size) }`.
  - `PromMemory.t := list ev` (1-indexed, newest at head). `read_from` / `read_all_btw` reconstructs a multi-byte read at any timestamp `tread` by collecting each byte from the latest overlapping message at or before `tread` (falling back to initial `memoryMap` at timestamp `0`), returning `(byte, twrite)` per byte.
  - `exclusive tid addr size tread twrite mem` checks that no message between `tread` and `twrite - 1` from `tid' ≠ tid` overlaps `[addr, addr + size)`.
  - Separates the core model (`Promising.Model`) from four execution wrappers: `Promising_to_Modelnc` (non-certified), `Promising_to_Modelc` (certified), and promise-first (`Promising_to_Modelc_pf`).
- **User-Mode Mixed-Size Armv8-MCA (`ArchSemArm/UMPromising.v`, 589 lines)**:
  - `TState.t` refines PLDI 2019's `Local.t` with cleaner barrier views (`vrd`, `vwr`, `vdmbst`, `vdmb`, `vcap`, `visb`, `vacq`, `vrel`), byte-indexed `coh : gmap address view`, byte-indexed `fwdb : gmap address FwdItem.t` (where `FwdItem.t` adds `byte : bv 8` and `xcl_view : option nat` to implement the 2022 Armv8 `[[R]; rmw; rfi; [A|Q]]` rule in `aob`!), `xclb : option XclItem.t`, `prom : list view`, and view-annotated registers `regs : dmap reg (reg_type reg * view)`.
  - **Intra-Instruction State (`IIS.t`)**: Holds `{ strict : view; rmw_read : option (nat * bool) }`, reset between instructions.
    - `RegRead` joins the register's view into `IIS.strict`; `RegWrite` stores `IIS.strict` on the target register (and if writing `pc_reg`, checks `no_promises_until`, updates `vcap := max vcap vreg`, and resets the PC's stored view to `0`).
    - `MemWriteAddrAnnounce` checks `no_promises_until vaddr` and updates `vcap := max vcap vaddr` before the write's data register is read, cleanly separating `addr` from `data` dependencies!
    - **LSE Atomic RMWs**: `read_mem` records `rmw_read := Some (tread, is_rel_acq macc)` when `is_atomic_rmw macc`; the paired `write_mem` enforces `Memory.exclusive tid addr size tread time mem`, clears `rmw_read`, and for Acquire-Release LSE atomics (`LDADDAL`/`CASAL`/`SWPAL`) advances `vacq` to `time` (matching `aarch64hwreqs.cat`'s `[range([A]; amo; [L])]; po; [M]` clause in `UMArm.v`!).
    - **Immediate write vs. promise fulfillment**: In `write_mem`, if `Memory.fulfill msg ts.prom mem` finds an existing promise it fulfills it; otherwise it appends a fresh message via `Memory.promise msg` at `time = length mem + 1` (immediately satisfied without leaving any pending promise in `ts.prom`!).
  - **Barriers**: `DMB SY` updates `vdmb` with `vrd ⊔ vwr`; `DMB LD` updates `vdmb` with `vrd`; `DMB ST` updates `vdmbst` with `vwr`; `DSB SY/LD/ST` updates `vdmb` (noting `DSB ST` also orders later reads in Armv8); `ISB` updates `visb` with `vcap`. All check `no_promises_until vpost ts`.
- **Proven EL1 Extension Seam (`ArchSemArm/VMPromising.v`)**: ArchSem extends `UMPromising` to EL1 VMSA-64 (48-bit paging, `TLBI`, `ETS`, `BBM`) on top of the exact same `GenPromising.PromMemory` and `TState` view architecture—giving high confidence that adopting `UMPromising` for EL0 `AArch64` will not require rewriting the memory model when EL1 is added later.

### 2.4 Sound Over-Approximations vs. Unsound Traps

For a compiler verification target (`Beh(Hardware) ⊆ Beh(Model)`), **sound** means *strictly weaker* (admits a superset of Armv8-MCA behaviors), while *strictly stronger* models are **unsound**:

1. **Unsound Traps (Avoid)**:
   - **Store-buffer / x86-TSO-like models**: Forbid **LB** (and FIFO buffers also forbid **2+2W**). Unsound against Armv8-MCA.
   - **Promise-free append-only view machines** (Promising-ARM minus `SPromise`): Forbid both **LB** and **2+2W**. Unsound against Armv8-MCA.
   - **Sequential Consistency (SC)**: Unsound for `> 1` thread (as `ArchSemArm/UMSeqArm.v` notes).
2. **Sound Over-Approximations (`Beh(Armv8-MCA) ⊆ Beh(M)`)**:
   - **Non-Certified Promising-ARM**: Exact on finite runs ending in `prom = []`, strictly weaker (allows dead-end / spurious-error prefixes) on open prefixes. *Verdict*: Useful as the pure `MemorySystem` layer (`Machine/Memory.antt`) and proof intermediate, **not** as the final `UserMachine` step relation (breaks `FairRunExists` and infinite-run safety).
   - **Dependency-Oblivious Promising-ARM** (setting `addrView = dataView = ctrlView = 0`, keeping `coh`, `vrd`, `vwr`, `vdmb`, `vdmbst`, `visb`, `vacq`, `vrel`, `fwdb`, `xclb`, `prom`): Strictly weaker than Armv8-MCA. Because Rattle's MIR has no `Relaxed` atomics and relies only on `LDAR`/`STLR`/LSE/`DMB`, it would technically be sound for Rattle's DRF + Release-Acquire/SeqCst programs. *Verdict*: **Not recommended**—dropping `addr`/`data`/`ctrl` permits thin-air values in `LB+data` (`r1 = [x]; [y] = r1 || r2 = [y]; [x] = r2` yielding `42, 42`), fails standard Armv8-MCA dependency litmus tests (`LB+data`, `LB+ctrl`, `MP+dmb+addr`), and breaks equivalence with `Armv8Mca`. Keeping per-register `View`s is inexpensive and avoids this weakness.
   - **Profile-Governed Tearing in `Prog` (Recommended)**: Just as `x86-model` decomposes misaligned, wide, or non-atomic accesses into smaller `Req.load`/`Req.store` events inside `Prog` under `Choice`/`Profile` (`x86/docs/MEMORY.md` §A), `AArch64` should keep `armMemory` events as Single-Copy-Atomic (SCA) byte slices (`Bytes`) and decompose non-SCA accesses (unaligned accesses, 16-byte `LDP`/`STP` without ARMv8.4 `FEAT_LSE2`, NEON multi-element loads/stores) into multiple SCA **Requests** in `Prog`.

---

## 3. Connecting `UMPromising` to `Prog`/`Req` and Constructive AnTT

### 3.1 How to Track `addr`/`data`/`ctrl` Dependencies in `Prog`/`Req` (Key Input for Ticket #9)

There are two clean ways to connect `UMPromising` to finite **Instruction Trees** (`Prog` over `Req`):

| Option | Design | Pros | Cons |
|---|---|---|---|
| **A. ArchSem-style `Req`** | Add `Req.regRead`, `Req.regWrite`, `Req.writeAddrAnnounce` to `Req`; store `(val, view)` per register in `Processor`/`Thread` and `IIS` in the machine step relation | 1:1 with `ArchSem/Interface.v`; impossible for an instruction body to omit a dependency | Every ALU instruction emits 3–5 `Req` steps instead of 0–1; blows up `Step` trace lengths, `AArch64User` interleavings, and AnTT normalizer cost in the **Differential Harness** |
| **B. View-Annotated `Regs` + Dependency-Tagged `Req` (Recommended)** | Keep `Isa = CpuModel → Regs → EntryPoint → Prog Regs` with pure register reads/writes inside `Sem`, **but** store per-register `View` timestamps (`RegViews`, updated purely by `Sem.readReg`/`Sem.writeReg` whenever a register is read/written) and pass explicit dependency views on memory/control **Requests** | Preserves `x86-model`'s shallow `Prog` trees (1 `Req` per memory op, 0 for pure ALU); zero interleaving blowup; tracks exact syntactic `addr`/`data`/`ctrl` (including false dependencies like `EOR x1, x0, x0` because `Sem.readReg` joins views syntactically before ALU ops!); single-thread **Differential Harness** runs with all views `0` at near-zero overhead | `Sem` must consistently thread register views (enforce by typing `SVal α = α × View` inside `Sem`, making dropped dependencies a type error!) |

Under **Option B**, the memory/concurrency subset of `Req` is compact, constructive, and EL1-ready:

```text
-- View = Nat (timestamp in the memory log; 0 = initial memory)
data MemOrder : Type 0 where
  plain acquire release acqRel : MemOrder   -- (extensible with acqPc for ARMv8.3 LDAPR)

data Barrier : Type 0 where
  dmb : ShareDomain → BarrierKind → Barrier -- SY / LD / ST × ISH / OSH / SY / NSH
  dsb : ShareDomain → BarrierKind → Barrier
  isb : Barrier

-- Memory/concurrency constructors of Req:
Req.load      : (ord : MemOrder) (excl : Bool) (loc : Loc) (addrView : View) → Req
                -- Ans: Loc-Value loc × View
Req.store     : (ord : MemOrder) (loc : Loc) (bytes : Bytes) (addrView dataView : View) → Req
                -- Ans: Unit
Req.storeExcl : (ord : MemOrder) (loc : Loc) (bytes : Bytes) (addrView dataView : View) → Req
                -- Ans: Bool   (true = succeeded, false = exclusive monitor failed)
Req.rmw       : (ord : MemOrder) (loc : Loc) (f : Loc-Value loc → Loc-Value loc)
                (addrView dataView : View) → Req
                -- Ans: Loc-Value loc × View   (single-step LSE atomic RMW!)
Req.barrier   : (b : Barrier) → Req
                -- Ans: Unit
Req.branch    : (ctrlView : View) → Req
                -- Ans: Unit   (updates vcap := max vcap ctrlView on conditional/indirect branches)
Req.fetch     : (loc : Loc) → Req
                -- Ans: Option (List Byte)     (4-byte A64 fetch; none on un-synchronized stale code)
```

*(Note on `Req.rmw` vs. ArchSem's split `MemRead`+`MemWrite` for LSE)*: In `UMPromising.v`, Sail emits two separate outcomes for an LSE atomic, so `UMPromising` needs `IIS.rmw_read` to pair them. In AnTT (like `x86-model`'s `Req.rmw`), expressing an LSE atomic (`LDADD`, `SWP`, `CAS`, `LDCLR`, `LDSET`, etc.) as a single `Req.rmw` **Request** eliminates `IIS.rmw_read` completely while enforcing exact `Memory.exclusive` atomicity and `vacq`/`vrel` updates in one step! (For `CAS` that fails without writing, `Req.rmw` can either take `f : Loc-Value loc → Option (Loc-Value loc)` so a failed `CAS` performs a read-only step with no write message, matching Armv8-A's `CAS` failure semantics.)

### 3.2 Constructive `Type 0` Representation & Two-Layer Certification in AnTT

Every piece of `UMPromising` fits natively in AnTT's zero-axiom `Type 0` cubical type theory:

```text
abbrev View : Type 0 = Nat

record Msg (π : Type 0) : Type 0 where
  tid   : Agent π
  bytes : Bytes          -- List (PAddr × Byte), finite, DecidableEq

record FwdItem : Type 0 where
  time    : View         -- timestamp of po-latest write to this byte
  view    : View         -- max dependency view (addrView ⊔ dataView) of that write
  byte    : Byte
  xclView : Option View  -- paired LDXR post-view if this write was a successful STXR

record XclItem : Type 0 where
  time : View
  loc  : Loc
  view : View

record ThreadView : Type 0 where
  coh    : Table PAddr View            -- default 0
  vrd    : View
  vwr    : View
  vdmb   : View
  vdmbst : View
  visb   : View
  vacq   : View
  vrel   : View
  vcap   : View
  fwdb   : Table PAddr (Option FwdItem)
  xclb   : Option XclItem
  prom   : List View                   -- pending promised timestamps (finite list!)

record Memory (π : Type 0) : Type 0 where
  initial    : Contents                -- timestamp 0 (Table PAddr Byte)
  log        : List (Msg π)            -- 1-indexed write log (head = timestamp `length log`)
  local      : Table (Agent π) ThreadView
  prefetched : Table (Agent π) (List Prefetched)  -- EL0/EL1 icache/DC CVAU/IC IVAU seam
```

All fields are in `Type 0`, all comparisons (`≤`, `<`, `max`, `overlap`, `exclusive`, `noPromisesUntil`) are decidable `Bool` functions on `Nat` and finite `List`s—requiring **zero classical axioms**.

#### Two-Layer Separation for Certification, `FairRunExists`, and `InterpreterExact`

Because `Certify` must show that a thread can execute future instructions (`isa`) to fulfill its own pending promises, certification depends on `isa` and `Regs` and therefore belongs at the **Machine / UserMachine step layer**, not inside `Memory.Internal`:

1. **Layer 1 — Pure Memory LTS (`Machine/Memory.antt`)**:
   `armMemory : Profile → MemorySystem π (Memory π)` defines `Serve` (loads, stores, exclusive stores, LSE RMWs, barriers, `branch`/`vcap`, fetches) and `Internal` (`promise (msg : Msg π)` appending `msg` to `log` and recording `length log + 1` in `(local i).prom`). Crucially, `Serve` for `store`/`rmw`/`storeExcl` allows **either** fulfilling an existing promise in `prom` **or** performing an immediate write at `ts = length log + 1` (which always satisfies `vpre < ts` and `coh < ts` because all views are `≤ length log`).
2. **Layer 2 — Certified Machine / UserMachine Step (`Machine/Step.antt`, `AArch64User/Machine/Step.antt`)**:
   - Every asynchronous `promise` step by processor/thread `i` carries an explicit **constructive `Type 0` certification witness**: a finite sequence of thread-local `CertifyStep` transitions (using only immediate writes and memory reads without interference from other threads) from the post-promise state to a state where `(local i).prom ≡ []`.
   - **Why this unlocks constructive `FairRunExists` in AnTT**:
     - Without certification on `Step`, a reachable state `t` could hold an unfulfillable promise, making it impossible to construct an infinite fair run fulfilling all promises.
     - With certification preserved as a step invariant (and carried in the inductive `Reachable` witness or stored as a constructive invariant `Certified`), from any reachable state `t`:
       1. For each thread `i` with non-empty `(local i).prom`, replay its carried finite `Certify` witness step-by-step (which uses only thread-local steps and immediate writes, preserving other threads' certification by `interference_certify` from `CertifyComplete.v`!) until `allPromEmpty` holds.
       2. Thereafter, schedule threads round-robin using **immediate writes only** (zero new asynchronous `promise` steps!). Every load reads at `max (coh, vpre)` (always valid) and every store appends at `length log + 1` (always satisfies `vpre < length log + 1`, leaving `prom = []`!).
     - This produces a 100% constructive, axiom-free infinite `Run` witnessing `FairRunExists`!
   - **Why this unlocks `InterpreterExact` / `UserInterpreterExact`**:
     - An `Action` for an asynchronous `promise` step includes `(msg : Msg, cert : List CertAction)`. `Interp.next` deterministically replays `cert` and checks `prom == []` in finite time—no unbounded search and no classical `Prop`!

### 3.3 EL1 / VMSA Extension Seam

Following `ArchSemArm/VMPromising.v` and `x86-model`'s `Memory.antt`:

- `MemEvent` can leave room for (or later extend with) `walkRead`, `walkUpdate`, `tlbi`, `dc`, `ic` without altering `Msg` or `PromMemory`'s 1-indexed timestamp structure.
- `Barrier` should carry `ShareDomain` (`NSH`, `ISH`, `OSH`, `SY`) from day one (treating `ISH`/`OSH`/`SY` identically in EL0 user mode and `NSH` as thread-local, matching `ArchSemArm/GenAxiomaticArm.v` lines 53–58), so EL1 device/outer-shareable ordering layers on cleanly.
- `Req.translate` stays in `Req` from day one (answered by `AddressSpace` in `AArch64User` and identity/flat map in EL0 `AArch64`, later answered by a hardware `Mmu` page-table walker in EL1).

---

## 4. Reference Memory Model and Headline Theorems (Replacing `Ex86` / `Tso`)

### 4.1 Mapping `x86-model`'s Three-Tier Tower to `AArch64`

| `x86-model` Component | Role | `AArch64` Replacement | Notes |
|---|---|---|---|
| `X86/Machine/Memory.antt` (`x86Memory`) | Full hardware memory LTS (store buffers + prefetched code + page-walk hooks + `Profile`) | `AArch64/Machine/Memory.antt` (`armMemory`) | Mixed-size `UMPromising` + icache `prefetched` + `Profile` tearing/prefetch choices |
| `X86/Theory/Ex86.antt` (`ex86Memory`) | Clean byte-level operational reference (no prefetch/walk/profile clutter) | `AArch64/Theory/ArmPromising.antt` (`armPromising`) | Clean mixed-size byte-level `UMPromising` (data + barriers + `vcap` + LSE + LL/SC only) |
| `X86/Theory/Tso.antt` (`Tso`, Sewell et al. CACM 2010) | Published word-level literature reference over disjoint whole `Cells` | `AArch64/Theory/Armv8Mca.antt` (`Armv8Mca`) | Published whole-cell Armv8-MCA **axiomatic** model (Pulte et al. POPL 2018 / `UMArm.v` / `aarch64.cat` user-mode fragment + LSE `amo`) over finite `Fin k` execution graphs |
| `RunsAreEx86` (1,177 LOC) | Full machine runs map to `Ex86` on `shared` bytes | `RunsAreArmPromising` | Connects `AArch64Machine` runs to `ArmPromising` on `shared` bytes (simpler in EL0 without `ReadAhead`; keep `Reordered` seam if EL1 adds early walks) |
| `MemoryIsEx86` (989 LOC) | Two-way simulation: `armMemory` ↔ byte-level reference | `MemoryIsArmPromising` | Two-way simulation between `armMemory p` and `armPromising` on `shared` bytes (~600–1,000 LOC) |
| *(none needed on TSO)* | Promising-specific bridges | `CertifiedEquiv` + `PromiseFirstEquiv` | Constructive AnTT ports of `CertifyComplete.certified_exec_equivalent` and `PtoPF.promising_to_promising_pf` (~400–800 LOC) |
| `Ex86IsTso` (1,221 LOC) | Byte-level reference `↔` published whole-cell reference | `ArmPromisingIsArmv8Mca` (split into `Armv8McaToArmPromising` + `ArmPromisingToArmv8Mca`) | Equivalence on disjoint whole `Cells` (starting & ending with `prom = []`) between `ArmPromising` and `Armv8Mca` |

### 4.2 Constructive Axiomatic `Armv8Mca` Reference in AnTT (`Type 0`)

Following `snu-sf/promising-arm/src/axiomatic/Axiomatic.v` and `ArchSemArm/UMArm.v`, a finite execution graph over disjoint `Cells` is completely constructive and decidable in AnTT `Type 0`:

- **Events**: A finite `List CellEvent` of length `k` (indexed by `Eid = Fin k`), where each `CellEvent` carries `(tid : Agent π, kind : Read | Write | Rmw | Barrier | Ctrl, ord, excl, cell : Nat, val : Nat)`.
- **Relations**: Decidable `Fin k → Fin k → Bool` matrices (or lists of pairs) for `po`, `addr`, `data`, `ctrl`, `rmw`, `rf`, `co` (with `fr`, `rfi`, `rfe`, `coi`, `coe`, `fri`, `fre`, `obs`, `dob`, `aob`, `bob`, `ob1` computed as finite boolean relations!).
- **Axioms** (all decidable `Bool` checks or finite inductive witnesses in `Type 0`, matching `UMArm.v` lines 155–201):
  - **Internal (SC-per-location)**: `po-loc ∪ rf ∪ co ∪ fr` acyclic (equivalently `rfi`, `coi`, `fri`, `frfi` respect `po`).
  - **External**: `ob = (obs ∪ dob ∪ aob ∪ bob)⁺` is irreflexive (transitive closure of a `Fin k` relation terminates constructively in `k` steps!).
    - `obs = rfe ∪ fre ∪ coe` (or `rfe ∪ fr ∪ co` as in `UMArm.v`)
    - `dob = addr ∪ data ∪ ((ctrl ∪ addr;po) ; [W ∪ ISB]) ∪ ((addr ∪ data) ; rfi)`
    - `aob = rmw ∪ ([range(rmw)] ; rfi ; [A])`
    - `bob = [R];po;[DMB_LD] ∪ [W];po;[DMB_ST] ∪ [DMB];po;[W] ∪ [DMB_LD];po;[R] ∪ [DSB];po;[M ∪ F] ∪ [ISB];po ∪ [L];po;[A] ∪ [A];po;[M] ∪ [M];po;[L] ∪ [range([A];amo;[L])];po;[M]`
  - **Atomic**: `rmw ∩ (fre ; coe) = ∅`.

### 4.3 Empirical Proof-Tractability Assessment (Critical Input for Ticket #10)

Empirical sizes from the primary repositories give a realistic effort picture:

- **`x86-model` (AnTT)**: `Early.antt` (1,177 LOC) + `Ex86.antt` (989 LOC) + `Tso.antt` (574 LOC) + `Words.antt` (647 LOC) = **3,387 LOC total**. `Ex86IsTso` is relatively short because both `Ex86` and `Tso` are operational store-buffer machines.
- **`snu-sf/promising-arm` (Coq)**:
  - `PtoPF.v` (6.7 KB) + `Certify.v` (6.2 KB) + `CertifyComplete.v` (6.8 KB) + `CertifySim.v` (55 KB) ≈ **75 KB**
  - `AtoP.v` (completeness: `Axiomatic → Promising`) = **64 KB**
  - `PFtoA.v` + `PFtoA1..4*.v` (precision: `Promising → Axiomatic`) = **161 KB**
- **`rems-project/archsem` (Rocq)**: `UMPromising.v` is only **589 LOC (25.6 KB)** and `UMArm.v` is **242 LOC (10 KB)**—the *definitions* are very compact, while a full mechanized `UMPromising ↔ UMArm` proof is not yet in ArchSem's `main` branch.

**Key strategic insight for Ticket #10**: The two directions of `ArmPromisingIsArmv8Mca` have very different roles and proof costs:

1. **`Armv8McaToArmPromising` (`AtoP`, completeness — ~1,200–1,800 LOC)**: Proves every valid Armv8-MCA execution is reachable in `ArmPromising` (constructively via topological sort of the finite DAG `ob ∪ co` to form the promise-first log, then running each thread in `po`). **This is the compiler-soundness-critical direction**: it guarantees `AArch64` does not miss any legal Armv8-MCA hardware behavior.
2. **`ArmPromisingToArmv8Mca` (`PtoPF` + `PFtoA`, precision — ~2,500–4,000 LOC)**: Proves `ArmPromising` never produces behaviors forbidden by Armv8-MCA (via view-timestamp monotonicity for `obs`, `dob`, `aob`, `bob` implying `ob` acyclicity). Needed to ensure our operational model is not accidentally too weak to verify concurrent programs or Rattle's backend!
3. **Optional Client Bridge (`RcscPromiseFree` / `DrfSc`)**: Proving directly that for DRF programs using only `LDAR`/`STLR`/LSE/`DMB` (Rattle's exact MIR atomic surface), `ArmPromising` matches a promise-free view history gives Rattle's future ARM64 backend refinement an immediate stepping stone to `rattle/logic/semantics/machine/src/History.antt`.

Ticket #10 should decide whether to commit to the full bidirectional `ArmPromisingIsArmv8Mca` (`AtoP` + `PFtoA`) in the initial milestone, or stage `RunsAreArmPromising` + `MemoryIsArmPromising` + `CertifiedEquiv` + `PromiseFirstEquiv` + `Armv8McaToArmPromising` first and add `ArmPromisingToArmv8Mca` as the second proof phase.

---

## 5. Concrete Recommendations for Tickets #9 and #10

### For Ticket #9 (`Req`/`Prog` Effect Signature, EL0 State, EL1 Seam)
- Adopt **Option B (View-Annotated `Regs` + Dependency-Tagged `Req`)**: keep `Prog` shallow and register ops pure inside `Sem`, track per-register `View : Nat` syntactically via `SVal α = α × View`, and pass `addrView` / `dataView` / `ctrlView` on `Req.load`, `Req.store`, `Req.storeExcl`, `Req.rmw`, and `Req.branch`.
- Model ARMv8.2-A **LSE atomics as single `Req.rmw`** requests (with `Option` write-back for failing `CAS`) and **LL/SC as `Req.load` (`excl = true`) + `Req.storeExcl`** (returning `Bool`).
- Include `ShareDomain` on `Barrier` (`DMB`/`DSB`) and keep `Req.translate` + `Req.fetch` in `Req` from day one for clean EL1/VMSA extension.

### For Ticket #10 (Operational Armv8-MCA Memory Model & Headline Theorems)
- Adopt an **ArchSem `UMPromising`-style mixed-size Promising-ARM** memory system (`armMemory` in `Machine/Memory.antt`, all `Type 0`, polymorphic in `Agent π`) with **machine-level constructive `Certify` witnesses** on asynchronous `promise` steps (enabling constructive `FairRunExists` and decidable `InterpreterExact`).
- Handle non-SCA / misaligned / 16-byte `LDP`/`STP` / NEON tearing in `Prog` via `Choice`/`Profile` (matching `x86-model`).
- Replace `RunsAreEx86`, `MemoryIsEx86`, `Ex86IsTso` with `RunsAreArmPromising`, `MemoryIsArmPromising`, `CertifiedEquiv` (+ `PromiseFirstEquiv`), and `ArmPromisingIsArmv8Mca` (over disjoint whole `Cells` against constructive finite-graph `Armv8Mca`), deciding in grilling whether both `AtoP` and `PFtoA` land in the initial milestone or are phased.
- Add **Negative Controls** verifying that forbidden Armv8-MCA litmus behaviors (e.g., `MP+dmb.sy`, `IRIW`, `LB+data`, `SB+dmb.sy`, `CoRR`) are rejected, alongside positive litmus proofs that allowed behaviors (`LB`, `2+2W`, `SB`, `MP` without barriers) are reachable.

---

## 6. Primary Sources Cited

- **Local `anthropics/rattle` (`x86-model` & `rattle`)**:
  - `x86-model/x86/antt/X86/Machine/Memory.antt`, `Request.antt`, `Prog.antt`, `Processor.antt`, `Step.antt`, `Fair.antt`
  - `x86-model/x86/antt/X86/Base/Lts.antt`
  - `x86-model/x86/antt/X86/Theory/Ex86.antt`, `Tso.antt`, `Runs.antt`, `Theorems.antt`
  - `x86-model/x86/antt/X86/Proofs/Proved.antt`, `Early.antt`, `Ex86.antt`, `Tso.antt`, `Words.antt`
  - `x86-model/x86/antt/README.md`, `x86-model/x86/README.md`, `x86-model/x86/docs/MEMORY.md`, `x86-model/x86/docs/THEOREMS.md`
  - `x86-model/x86-user/antt/X86User/Machine/UserMachine.antt`, `Step.antt`, `Theorems.antt`, `Proofs/Fair.antt`
  - `rattle/logic/semantics/README.md`, `rattle/logic/semantics/machine/src/History.antt`, `rattle/compiler/backend/refinement/DETAILS.md`
- **Promising-ARM / RISC-V (Pulte, Pichon-Pharabod, Kang, Lee, Hur — PLDI 2019)**:
  - GitHub `snu-sf/promising-arm` (commit `10291375ccd03152eadf739d280e2c59e10fa9af`): `src/promising/Promising.v`, `src/promising/PtoPF.v`, `src/lcertify/Certify.v`, `src/lcertify/CertifyComplete.v`, `src/axiomatic/Axiomatic.v`, `src/axiomatic/PFtoA.v`, `src/axiomatic/AtoP.v`
- **ArchSem (Pérami, Bauereiss, Campbell, Liu, Lauermann, Armstrong, Sewell — POPL 2026, DOI `10.1145/3776650`)**:
  - GitHub `rems-project/archsem` (commit `59052232ba4198867466cb419881a32886150511`): `README.md`, `ArchSem/Interface.v`, `ArchSem/GenPromising.v`, `ArchSemArm/UMPromising.v`, `ArchSemArm/VMPromising.v`, `ArchSemArm/GenAxiomaticArm.v`, `ArchSemArm/UMArm.v`, `ArchSemArm/VMUMEquivThm.v`
- **Flat / POP / Armv8-MCA (Pulte et al. POPL 2018; Flur et al. POPL 2016/2017; Alglave et al. TOPLAS 2021)**:
  - GitHub `rems-project/rmem` (commit `b2d346393eaa83d84c657eeec7d70b01b0656643`): `src_concurrency_model/machineDefFlatStorageSubsystem.lem`, `machineDefThreadSubsystem.lem`
  - GitHub `herd/herdtools7`: `herd/libdir/aarch64.cat`
  - Alglave, Deacon, Grisenthwaite, Hacquard, Maranget, *"Armed Cats: Formal Concurrency Modelling at Arm"*, ACM TOPLAS 2021
