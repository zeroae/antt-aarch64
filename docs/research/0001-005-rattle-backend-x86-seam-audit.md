# Research Note: Audit of Rattle's Backend and Refinement Seam Against `X86` and `X86User`

- **Ticket:** `zeroae/antt-aarch64#5`
- **Serves:** Ready for a Rattle AArch64 backend to mount and prove refinement against (informs `#8`, `#9`, `#12`)
- **Primary source:** Local checkout of `anthropics/rattle` at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` (`Initial release`), specifically `rattle/compiler/backend/`, `rattle/logic/linux/`, `rattle/logic/assembly/`, and `x86-model/`.

---

## Executive Summary

Across the entire `rattle/` tree, **527 `.antt` files** import **230 distinct modules** from `X86` and `X86User`. Within `rattle/compiler/backend/`, those dependencies are tightly stratified into five layers:

1. **ISA-independent refinement core (0 `X86`/`X86User` imports):** `refinement/behavior/`, `refinement/instances/`, `refinement/function/`, `refinement/threads/`, and the entire `codegen/baseline/` code generator and its refinement proof (`codegen/baseline/refinement/`).
2. **Trusted specification seam (`refinement/linux/specs/`, `refinement/x86/specs/Subset.antt`, `refinement/x86/specs/Instruction.antt`):** Defines `IsCompiledFrom`, `MeetsClaim`, `KeepsToSubset`, `HasRights`, `WaitsForReturn`, `MayRun`, and `Step` directly over `X86` (`x86Isa`, `instructionCycle`, `Prog`, `Req`, `decode`, `Parser`, `Regs`, `Translation`) and `X86User` (`UserMachine`, `Closed`, `Kernel`, `World`, `Allocator`, `Launch`, `Elf`, `Sysno`, `Host`, `Start`, `Defined`, `Reachable`, `Run`, `Run-Fair`).
3. **Model bridge lemmas (`refinement/model/`):** 115 files in 7 sub-libraries (`words`, `arithmetic`, `floats`, `decoding`, `execution`, `instructions`, `process`) translating `X86`/`X86User` bit-vector and small-step **Instruction Tree** semantics into Rattle's flat-memory/natural-number abstractions.
4. **Assembler & codegen backend seam (`x86/assembler/`, `x86/inst/`, `x86/encode/`, `x86/theory/`, `codegen/common/witness/`, `runtime/`, `link/`):**
   - `codegen/baseline`, `runtime`, and `abi/tables` emit exclusively through the 42-variant `x86/assembler` `Instruction` enum (`x86/assembler/src/instruction.rt`), proved against a tiny abstract machine (`x86/assembler/specs/Machine.antt`) that has **zero `X86` imports**.
   - `x86/assembler/theory/` translates those 42 variants into `x86/inst` (`Inst`), which `x86/theory/performs/` proves against `X86`.
   - `codegen/baseline/src/` uses **38 of the 42 variants** (plus `Relative` via `asm.jump`/`asm.refer`), `runtime/src/` adds **`Syscall`** plus raw `0xCC` (`int3` / `SIGTRAP`) and `0x0F 0x0B` (`ud2` / `SIGILL`), and `link/` adds 2 far-relocation instructions (`LeaWide`, `Rorx`).
   - Crucially, **`codegen/baseline/src/vector/` scalarizes all `Simd` operations** — the baseline generator emits **zero SIMD vector instructions** outside the 6 AVX2 256-bit instructions used solely inside `CopyRoutine`, `FillRoutine`, and `CompareRoutine` (`codegen/baseline/src/memory/routines.rt`).
5. **Syscall table extraction (`rattle/logic/linux/table/`):** Copies a 20-file slice (`model.lock`) of `X86` and `X86User` (`Abi.*`, `Linux.External.{Checks,Rows,Signature}`, `Machine.Interface`) as `RattleCallTable` to generate and verify the ~300-entry vetted syscall table (`calls.rt`, `Rows.antt`, `Commands.antt`, `Shapes.antt`).

### Backend Import Distribution by Area

| Backend Area | `.antt` files importing `X86`/`X86User` | Distinct `X86` modules | Distinct `X86User` modules | Role |
|---|---:|---:|---:|---|
| `refinement/behavior`, `instances`, `function`, `threads` | 0 | 0 | 0 | ISA-independent simulation & store-buffer thread layer |
| `codegen/baseline` | 0 | 0 | 0 | One-pass generator + refinement (targets `x86/assembler`) |
| `refinement/linux/specs` | 17 | 20 | 30 | **Trusted top-level theorem** (`IsCompiledFrom`, `MeetsClaim`) |
| `refinement/x86/specs` | 7 | 31 | 2 | **Trusted subset** + single-instruction `MayRun`/`Step`/`Processor` |
| `refinement/model` | 115 | 91 | 67 | Untrusted bridge (`words`, `arithmetic`, `floats`, `decoding`, `execution`, `instructions`, `process`) |
| `refinement/x86` (lemmas + tests) | 27 | 67 | 14 | Single-instruction rule (`Execute`) & `UserMachine` step refinement |
| `refinement/linux` (lemmas + tests) | 142 | 36 | 86 | Full Linux syscall, mm, futex, signal, and `AnyWorld` proofs |
| `refinement/assembly` | 23 | 50 | 1 | `asm fn` small-machine soundness (includes AVX-512) |
| `codegen/common/witness` | 3 | 23 | 5 | Live-machine witness (`plainHost`, `IsLive`, `Start`) |
| `codegen/common/interface` | 1 | 0 | 1 | `Supports` predicate for `IsVersion3` host record |
| `codegen/common/refinement` | 3 | 7 | 0 | Test witnesses for common refinement |
| `x86/{assembler,encode,inst,support,theory}` | 67 | 80+ | 1 | Backend instruction AST, encoder proofs, `performs` theorems |
| `runtime/theory` | 21 | 14 | 15 | Start code, vDSO clock lookup, stack/env/auxv proofs |
| `link/{specs,lemmas}` | 7 | 5 | 5 | ELF emission & `loadable` / `ProcessImage` proofs |
| `codegen/{quick,optimizing}` | 36 | 35+ | 0 | Register-allocating & O3 backends (beyond baseline) |
| `passes/{common,prune,recursion}` | 3 | 0 | 5 | Minor `X86User` references |

*Source:* Automated AST/import scan over all `.antt` files in `rattle/compiler/backend/` and `rattle/logic/`.

---

## 1. Exact `X86` and `X86User` Surface at the Trusted Specification Seam

The trusted base of Rattle's compiler theorem is documented in `rattle/compiler/backend/refinement/DETAILS.md` (lines 13–36) and `rattle/compiler/backend/refinement/x86/README.md`.

### 1.1 `refinement/linux/specs/` (`Executable.antt`, `Claim.antt`, `Observe.antt`, `NewMemory.antt`, `Rights.antt`, `Settings.antt`, `Subset.antt`, `Vdso.antt`)

#### Imported from `X86` (20 modules)

| Module | Exact Types, Functions, Constructors Imported | How Rattle Uses Them |
|---|---|---|
| `X86.Isa` | `x86Isa` | Passed to `Defined`, `Reachable`, `Run`, `Run-Fair`, `Closed.Step` |
| `X86.Base.Bits` | `Bits`, `Byte`, `ofNat`, `toBytes`, `toNat` | Register/word/byte conversions in `Observe`, `Executable`, `Rights`, `Settings` |
| `X86.Base.Address` | `Bytes-loc`, `Contents`, `Loc` | Page-avoidance (`NewMemory.AreOutside`, `InstructionAvoids`) and `decode_at` (`Subset`) |
| `X86.Base.Table` | `Table.get`, `Table.set` | Reading bytes from `Contents` and `FdTable` slots (`Executable.is_open`, `Subset.decode_at`) |
| `X86.Init` | `eqBits`, `◌#◌`, `◌&&&◌`, `◌==◌`, `◌|||◌`, `◌∈◌` | Signal bitmask ops (`subscription_at`), membership in `Loc`/`List` |
| `X86.Std.BitVec`, `X86.Std.Fin`, `X86.Std.List` | `BitVec.{add,ext,sub,toNat_lt,toNat_ofNat}`, `Fin`, `List.{any,length,lookup,take}`, `all`, `any`, `contains`, `countP`, `sum`, `◌∈◌` | Core selection, vDSO lookup (`List.lookup`), ledger counts (`Observe`) |
| `X86.Chip.Claim` | `Evidence` | Witness in `IsHost.is_modeled : Host.Valid host evidence` (`Executable.antt:142`) |
| `X86.Config.Feature` | `sse3`, `ssse3`, `sse41`, `sse42`, `popcnt`, `lzcnt`, `bmi1`, `bmi2`, `avx`, `avx2`, `fma` | Baseline host feature list in `IsHost.has_features` (`Executable.antt:144`) |
| `X86.Decode.Decoder`, `X86.Decode.Parser`, `X86.Syntax.Instr` | `decode`, `Parser`, `Instr` | `KeepsToSubset` decodes the instruction at `rip` from `AddressSpace` + `Contents` (`Subset.antt:34-57`) |
| `X86.Machine.Prog`, `X86.Machine.Request` | `Prog`, `Exit`, `Req` | Matching pending **Instruction Tree** nodes in `NewMemory.InstructionAvoids` and `Rights.Needs` (`Prog.ask`, `Prog.exit`, `Req.translate`, `Req.fetch`, `Req.load`, `Req.store`, `Req.rmw`) |
| `X86.State.Interrupt` | `Exception` (`Exception.pageFault`) | Matching pending page-fault exits in `NewMemory` and `Rights` |
| `X86.State.Mode`, `X86.State.Segment` | `Mode` (`Mode.long64`), `CodeSize` (`CodeSize.code64`), `codeSize` | Checking 64-bit mode in `KeepsToSubset` (`Subset.antt:51`) |
| `X86.State.Regs` | `Regs`, `UserRegs`, `Gpr`, `eqGpr`, `rax..r15` | Thread state and register inspection |
| `X86.State.Translation` | `Access`, `Access-isUser`, `AccessKind` (`read`, `write`, `execute`), `PageFaultCause`, `Translation` | `HasRights` and `IsOpened`/`AreOutside` in `Rights.antt` and `NewMemory.antt` |

#### Imported from `X86User` (30 modules)

| Module | Exact Types, Functions, Constructors Imported | How Rattle Uses Them |
|---|---|---|
| `X86User.Correct` | `Start` | Initial **User Machine** predicate `IsStart` (`Executable.antt:275`) |
| `X86User.Linux.Host` | `Host`, `Host.Valid`, `vdsoSymbol` | Host validity in `IsHost`, clock symbol offset in `Vdso.ListsClock` |
| `X86User.Linux.Kernel` | `kernel`, `linux` | `linux_with allocator = kernel (record allocator { demandPaged = false }) Scope-alone` (`Executable.antt:305`); `linux.space` in `Subset.antt` |
| `X86User.Linux.Mm.Allocator` | `Allocator`, `Allocator.any` | Universal quantification over non-demand-paged **Allocators** in `IsExecutableOf.runs` (`Executable.antt:360`) |
| `X86User.Linux.Execve.Loaded` | `Launch`, `Launch-argRoom`, `Launch-argsFit`, `Launch-loose`, `Launch-strings`, `Launch-valid`, `loadable` | Process launch parameters, `loadable file launch ≡ true` (`Executable.antt:352`), `Launch-loose` (`IsHost.is_loose`) |
| `X86User.Linux.Execve.Stack` | `cStrings` | Arg/env string layout |
| `X86User.Linux.Settings` | `Linux.Execve`, `Linux.Settings`, `Linux.usual` | Computing `largest_stack` (`Settings.antt:20`) |
| `X86User.Linux.State` | `State`, `Scope-alone`, `AllocRequest`, `FdState`, `eqFdState`, `PageRange`, `Vdso`, `Vdso-image` | **Kernel** state, `allocHistory` ledger (`Observe.antt`), open FD table (`is_open`), vDSO image |
| `X86User.Linux.Interface` | `interface`, `Arg`, `ExitStatus`, `Request`, `Request-Reply`, `WorldAction`, `allocRefused`, `answered`, `ending`, `exited`, `finished`, `input`, `killed`, `output`, `refused`, `sigaction`, `sigprocmask`, `started`, `syscall`, `threadExited`, `threadId`, `timeout`, `value`, `vdsoInterrupted` | Tracing syscalls, thread starts/exits, signal masks, allocator refusals, and exit statuses in `Observe.antt` and `Executable.outside` |
| `X86User.Linux.External.{Marshal,Signature}` | `argNat`, `forSignal`, `Param`, `Param-truncate` | Extracting syscall register args in `Executable.antt` and `Observe.antt` |
| `X86User.Linux.Monad` | `errnoOf`, `isErrno`, `negErrno`, `u64At` | Decoding iovec/sigaction bytes in `Observe.antt` |
| `X86User.Linux.Signal.Pending` | `sigismember` | Checking `SIGPIPE` / subscribed signals in `IsHost` and `Subscription` |
| `X86User.Abi.Elf` | `Elf.Elf`, `Elf.parse`, `File` | `HasNoWritableCode file` (no `W+X` segment, `executableStack ≡ false`, `Executable.antt:344-348`) and executable file type in `IsCompiledFrom` |
| `X86User.Abi.Sysno` | `Sysno`, `Sysno.number`, `clock_gettime`, `clone`, `epoll_pwait`, `epoll_pwait2`, `exit`, `exit_group`, `futex`, `getrlimit`, `madvise`, `mmap`, `mremap`, `munmap`, `ppoll`, `prlimit64`, `pselect6`, `pwritev2`, `rt_sigaction`, `rt_sigprocmask`, `sched_yield`, `socket`, `socketpair`, `sysinfo` | `IsCallFor`, `IsAlwaysNeeded`, `is_usual_use` seccomp filter rules (`Executable.antt:92-137`) and `Observe.antt` |
| `X86User.Abi.{Commands,Flags,Limits,Signal}` | `RLIMIT_STACK`, `MADV_{DONTNEED,HUGEPAGE,NOHUGEPAGE}`, `brkShift`, `stackJitter`, `stackShift`, `taskSize`, `SIG{ABRT,ILL,KILL,PIPE,QUIT,RTMIN,TRAP,XCPU,XFSZ}`, `SIG_BLOCK`, `SIG_IGN` | Stack sizing, allocation classification, panic (`SIGILL`) vs overflow (`SIGTRAP`) status observation |
| `X86User.Machine.{AddressSpace,Closed,Interface,Kernel,KernelProg,Properties,Step,UserConfig,UserMachine,World}` | `AddressSpace`, `Buffer`, `lookup`, `Closed`, `Closed.Step`, `Label`, `Event`, `OrError`, `U64`, `act`, `notice`, `reply`, `request`, `Kernel`, `KernelProg`, `KernelProg.ask`, `KernelProg.ranges`, `KernelReq`, `block`, `Defined`, `Reachable`, `Run`, `Run-Fair`, `Activity`, `Supports`, `UserConfig`, `Pin`, `Thread`, `Threads-get`, `UserMachine`, `absent`, `inKernel`, `seenBy`, `space`, `World` | The entire closed-system execution model (`Process = Closed interface State Subscription`), fairness, reachability, `Defined`, `HasRights`, and `WaitsForReturn` |

---

### 1.2 `refinement/x86/specs/` (`Instruction.antt`, `Processor.antt`, `Subset.antt`, `Internal*.antt`)

This crate bridges `X86`'s small-step **Instruction Tree** (`Prog Regs`) into Rattle's ISA-independent `RattleFunction.Processor` interface (`refinement/function/src/Processor.antt`):

- **`Registers`** (`Instruction.antt:52-59`): projects `UserRegs` down to `{ rip, gpr, flags, vec, mask, resumes }`. All other architectural registers are frozen by **`IsOrdinary`** (`Instruction.antt:73-81`: 64-bit mode, flat segments, `fs.base == 0`, `df == false`, no traps `tf`/`ac`, default `mxcsr` except raised flags, default `pkru`) and **`control_state`** (`Instruction.antt:84-103`: blanks user-modifiable state to state `KeepsControl r : control_state r ≡ control_state attempt.start`).
- **`Host`** (`Instruction.antt:108-112`): packages `config : UserConfig`, `has_baseline : Supports config [cmov, sse, sse2, syscall]`, `uses_avx512 : Bool`, and `has_avx512`.
- **`Attempt`, `Answers`, `GetsTo`, `IsAllowed`, `IsAtomic`, `IsSafe`, `Retries`, `MayRun`, `Step`** (`Instruction.antt:155-392`):
  - Runs `Sem.run instructionCycle (host.config.cfg.cpu attempt.core) attempt.start`.
  - Handles every `Req` constructor that EL0 code may issue (`Instruction.antt:200-220`, `253-270`):
    - `Req.any bound` (nondeterministic `n ≤ bound`)
    - `Req.choice choice` (guarded by `allows host.config.cfg.profile choice`)
    - `Req.translate address access` (must have `Access-isUser ≡ true`, `Access-isShadow ≡ false`, `canonical`, and granted rights — or `ReadsGate` for `int3`)
    - `Req.fetch loc` (granted `AccessKind.execute`)
    - `Req.load loc` (granted `AccessKind.read`)
    - `Req.store kind bytes` (forbids `StoreKind.nonTemporal`; granted `AccessKind.write`)
    - `Req.rmw RmwKind.lock loc f` (granted `AccessKind.write`)
    - `Req.fence fence`
    - `Req.persist f` (updates `saved` state for mid-instruction persistence)
    - `Req.changeTlb TlbOp.dropFailedWalks`
  - Every other `Req` constructor maps to `⊥` in `IsAllowed` (`Instruction.antt:270`)!
  - Under `Rights.atomic access`, `IsAtomic` requires that the **Instruction Tree** performs **exactly one** memory/fence access (`is_access request ≡ true`), matching `access` (`reads`/`writes`/`updates` on exact physical `location word`), and that for every answer `next answer ≡ Prog.ret r` (immediate retirement).
  - Under `Retries`, page faults (`Prog.exit (Exit.raise (Exception.pageFault address access _))`) restart the instruction from `now.saved` (only permitted when `attempt.may_page ≡ true`).
- **`Subset.antt`** (trusted): imports `X86.Insn.ExecUnit` (`ExecUnit`, `Instr-unit`), `X86.Syntax.{General,Instr,LaneSize,Operand,Simd,System}`, `X86.Base.Size`, `X86.Config.Feature`, and `X86User.Machine.UserConfig` (`Supports`, `UserConfig`). Defines `IsInSubset uses_avx512 instr` (excluding `enter`, masked SIMD moves, gathers/scatters, unmodelled system instructions, and restricting AVX-512 to 512-bit unmasked non-broadcast forms).
- **`Processor.antt`**: instantiates `RattleFunction.Processor` using `Registers`, `toNat registers.rip`, `MayRun host`, `Step host`, and the backend's `Abi`.

---

### 1.3 `codegen/common/witness/` and `codegen/common/interface/`

- **`codegen/common/interface/specs/Compiled.antt`**: imports `X86.Config.Feature` (x86-64-v3 feature list) and `X86User.Machine.UserConfig.Supports` to define `IsVersion3` and `X86 linked`.
- **`codegen/common/witness/lemmas/Machine.antt` & `Atomic.antt`**: proves `IsLive` (that with `may_page = false`, any state satisfying `MayRun` actually takes a `Step` and retires), and constructs a concrete `plain_machine : Host` from **`X86User.Exec.PlainHost`** (`plainHost`, `plainCpu`, `plainLeaves`, `plainModel`, `plainVendor`), **`X86.Chip.Claim.Evidence.manual`**, **`X86User.Exec.SystemRegs.UserConfig-systemRegs`**, **`X86User.Proofs.Interp.UserConfig-userMode`**, and initial register constructors (`HiddenRegs-initial`, `Mxcsr.initial`, `Tiles.initial`, `X87.initial`, `Segment.{flatCode64,flatData,null}`).
- **`codegen/common/witness/lemmas/Starting.antt`**: constructs the outermost call's `Registers` (`ofNat`, `toNat`, `Table.ofFn`, `Table.const`, `Gpr`, `Gpr-ofNumber`) using `X86.Proofs.Unfold`.

---

## 2. Exact Proof, Lemma, and Supporting Library Seam

### 2.1 Theorems Imported from `X86.Proofs.*` and `X86.Chip.*`

| Module | Imported Items | Backend Consumers |
|---|---|---|
| `X86.Chip.Claim` / `Evidence` / `Chip` | `Evidence`, `manual`, `Chip` | `refinement/linux/specs/Executable.antt`, `codegen/common/witness/lemmas/Machine.antt`, `refinement/linux/tests/lemmas/{Avx512,Run}.antt` |
| `X86.Proofs.Unfold` | `all` | Unfolding opaque model definitions across 13 files (`witness`, `refinement/linux`, `refinement/model`) |
| `X86.Proofs.Monad` | `Prog-bind_assoc`, `Prog-bind_done` | `refinement/model/execution/src/Proofs/Accesses.antt` |
| `X86.Proofs.Bytes` | `Contents-{get_write,holds_place,read_congr,read_write_place}`, `Loc-{newBytes_change,oldBytes_change,place_loc}`, `Unqueued`, `codeView_free`, `{drained_empty,empty_drained}`, `fetch_fresh`, `get_missing`, `land_{buffer,prefetched}`, `miss_nil`, `nodup`, `seenBy_{drained,eq}`, `written_outside`, `Bits-toNat_lane` | Store-buffer & memory-view proofs in `refinement/x86/lemmas/User/*`, `refinement/model/process/src/Proofs/Memory.antt`, `refinement/model/execution/`, `refinement/linux/lemmas/`, `runtime/theory/` |
| `X86.Proofs.Encode.Feed` | `Parser-feed`, `Parser-feed_bind`, `Parser-feed_unlessOmitted`, `Parser-run_iff`, `Parser-run_upTo`, `field_eq` | Byte-level decoding proofs in `refinement/model/decoding/`, `codegen/quick/emission/`, `refinement/assembly/` |
| `X86.Proofs.Encode.Select` & `Terms.Tables` | `candidates_eq`, `linesAt`, `opcodeRows`, `rowsAt`, `spans`, `tables` | Decoding-table dispatch proofs in `refinement/model/decoding/src/Proofs/{Lines,Table}.antt` |
| `X86.Proofs.Encode.Address` | `number_ofNumber`, `ofNumber_number`, `ofBytes_toBytes`, `zext_self` | Register-number & byte-encoding round trips in `refinement/model/instructions/`, `refinement/linux/lemmas/` |
| `X86.Proofs.Basics` | 18 basic list/bool/table lemmas (`by_cases`, `by_option`, `get_set_{same,other}`, `eq_of_beq`, `beq_false_of_ne`, etc.) | Widely used across 86 files in `refinement/linux`, `refinement/x86`, `refinement/model` |

*Key observation:* Rattle does **not** import `RunsAreEx86`, `MemoryIsEx86`, `Ex86IsTso`, or `ProfileMonotone` from `X86` (`x86-model/x86/docs/THEOREMS.md`). Instead, it consumes the low-level operational lemmas (`X86.Proofs.{Monad,Bytes,Encode.*,Unfold,Basics}`) and proves its own weakest-precondition instruction rules in `refinement/model/` and `x86/theory/performs/`.

### 2.2 Theorems Imported from `X86User.Proofs.*` and `X86User.Exec.*`

| Module | Imported Items | Backend Consumers |
|---|---|---|
| `X86User.Proofs.Unfold` | `all` | 65 files across `refinement/linux/lemmas/`, `runtime/theory/`, `codegen/tests/` |
| `X86User.Proofs.Plain` | `UserMode-cycle` | `refinement/x86/lemmas/User/Step.antt` (single-step user mode preservation across `instructionCycle`) |
| `X86User.Proofs.Fair` | `answerExists` | `refinement/linux/lemmas/Follows/Modeled.antt` (every enabled kernel/user step has a valid answer) |
| `X86User.Proofs.Lent` | `Step-threads`, `Thread-contest_nil`, `Threads-get_contest`, `UserMachine-undisturbed`, `fills_at`, `overlap_eq_false` | Pinning / non-interference between kernel memory copies and running user threads (`refinement/linux/lemmas/Follows/*`, `refinement/model/process/`, `refinement/x86/lemmas/User/Kernel.antt`) |
| `X86User.Proofs.Reach` | `Kernel-lookup_reach`, `MmState-reached`, `extendStack_pages` | Address-space reachability & stack growth (`refinement/linux/lemmas/Follows/{Frame,Mapping/Paging,Mapping/Claim}.antt`) |
| `X86User.Proofs.Threads` | `CanStart-free`, `Threads-get_{nil,set,set_ne,set_same}`, `Threads-length_set`, `Threads-lt_length`, `Threads-mem_flatMap` | Multi-threaded state updates (`refinement/linux/lemmas/Follows/*`, `refinement/model/process/`) |
| `X86User.Proofs.Load` | `Launch-aboveRsp_lt`, `load_loaded` | Stack top bound (`refinement/linux/lemmas/Follows/Mapping/Stack.antt`) and executable loading tests |
| `X86User.Proofs.Interp` | `UserConfig-userMode`, `userInterpreterExact` | Witness host construction (`codegen/common/witness/lemmas/Machine.antt`) and end-to-end execution tests (`refinement/linux/tests/lemmas/{Run,Streams}.antt`) |
| `X86User.Proofs.ValidHost` | `valid` | Host validity witness in tests (`refinement/linux/tests/lemmas/{Avx512,Run}.antt`) |
| `X86User.Proofs.Basics` | 36 list/membership/bitvec helper lemmas | 47 files across `refinement/linux`, `refinement/model/process`, `runtime/theory` |
| `X86User.Exec.{PlainHost,SystemRegs,Load,Interp}` | `plainHost`, `plainCpu`, `plainLeaves`, `plainModel`, `plainVendor`, `UserConfig-systemRegs`, `load`, `regs`, `UserMachineAction`, `execute`, `start`, `stutter` | Witness host construction and concrete execution tests |

### 2.3 ELF, Linker, Runtime, and Syscall-Table Seam

- **`link/` (7 files):** Heavily inspects `X86User.Abi.Elf` (`Elf`, `File`, `File-{bytes,get,ofList,uint}`, `Image`, `Image-{place,entry,start}`, `Kind`, `ProgramHeader`, `ProgramHeader-{parse,isLoad,isInterpreter,isStack}`, `Segment`, `Segment-{byte,contains,inFile,pageStart,pageEnd,valid,parts,above,below,over,isEmpty}`, `parse`, `isElf`, `phoff`, `programHeaders`, `firstAddr`, `firstSegmentOk`, `fitsWith`, `mappings`, `maxAlignment`, `needs`, `ofHeaders`, `ordered`, `skew`, `start`, `stop`, `totalSize`) plus `X86User.Linux.Execve.Loaded` (`Launch`, `Launch-valid`, `ProcessImage`, `ProcessImage-{Valid,MappedAs,machine,state}`, `EntryRegs`, `WellFormed`, `loadable`) and `X86User.Abi.Limits.taskSize`.
- **`runtime/theory/` (21 files):** Proves `_start`, env/argv parsing, and vDSO clock lookup against `X86User.Linux.Execve.Loaded` (`Launch-strings`, `ProcessImage-{HasVdso,VdsoAt,byteAt,rsp}`, `Vdso-entriesAt`), `X86User.Linux.Execve.Stack` (`ByteView`, `ByteView-Contains`, `argBlock`, `auxWords`, `cStrings`, `pointers`), `X86User.Abi.Elf` (`dynamic`, `symbols`, `findSymbol`), `X86User.Abi.ElfNumbers.AT_SYSINFO_EHDR`, `X86User.Abi.Vdso` (`vdsoNames`, `vdsoPrefix`), and `X86User.Linux.Host` (`boot`, `Vdso-valid`, `vdsoSymbol`).
- **`rattle/logic/linux/table/model.lock` (20 files):** Copies 10 base modules from `X86` (`Init`, `Init/Basic`, `Base/{Bits,Prelude}`, `Std/{BitVec,Fin,Int,List,Nat,Option}`) and 10 ABI/syscall modules from `X86User` (`Abi/{Commands,ElfNumbers,Errno,Flags,Sysno,Wait}`, `Linux/External/{Checks,Rows,Signature}`, `Machine/Interface`) as `RattleCallTable`. `rattle/logic/linux/generate.sh` evaluates `derived_rows`, `derived_shapes`, `derived_routines`, and `derived_commands` directly from `RattleCallTable.Abi.Sysno` and `RattleCallTable.Linux.External.Signature`.
- **`refinement/model/` (7 libraries, 115 files):**
  - `words` (16 `X86` mods): bridges `X86.Base.Bits`/`Std.BitVec`/`Std.Int`/`Std.List` to `compiler/lemmas`.
  - `arithmetic` (19 `X86` mods): bridges `X86.Arith.{Scalar,Lanes,Packed,Shuffle,Crypto.*}` to Rattle's arithmetic functions.
  - `floats` (18 `X86` mods): bridges `X86.Arith.{Ieee,FloatArith,FloatCompare,FloatLane,Convert}` to `RattleIeee`.
  - `decoding` (22 `X86` mods): bridges `X86.Decode.*` + `X86.Proofs.Encode.{Feed,Select,Terms.Tables}` to byte-level decoding lemmas.
  - `execution` (32 `X86` mods): weakest-precondition framework over `X86.Machine.Prog` / `X86.Sem.{Sem,Physical,Access,Segmentation,Registers,Stack,Interleave,Order}`.
  - `instructions` (62 `X86` mods): per-instruction and atomicity (`OnlyAsks-*`, `at_most_once-instructionCycle`) lemmas over `X86.Cycle` and `X86.Insn.*`.
  - `process` (13 `X86` mods, 55 `X86User` mods): store-buffer visibility (`Memory`), external syscall argument/reply/refusal lemmas (`Arguments`, `Replies`, `Refusals`), and `UserMachine` step lemmas.

---

## 3. Minimal A64 Instruction Subset Required by Rattle's `baseline` Code Generator

### 3.1 Exact Audit of `x86/assembler::Instruction` Usage

All code emitted by `codegen/baseline`, `runtime`, and `abi/tables` goes exclusively through `rattle/compiler/backend/x86/assembler/src/instruction.rt` (42 variants in `Instruction`, 4 variants in `RelativeOp`, 12 variants in `Condition`). An exhaustive scan of `codegen/baseline/src/`, `runtime/src/`, `abi/tables/`, and `link/src/` yields:

| Component | Variants Used | Notes |
|---|---|---|
| `codegen/baseline/src/` | **38 / 42** + all 4 `RelativeOp` + all 12 `Condition` | Excludes `Syscall`, `LeaWide`, `Rorx`, and direct `Relative` (emitted via `asm.jump`/`asm.refer`). All 6 wide vector ops (`LoadWide`, `StoreWide`, `EqualWide`, `SignsWide`, `SpreadWide`, `ClearHighHalves`) appear **only** in `memory/routines.rt`. |
| `codegen/baseline/src/vector/` | **12 scalar variants only** (`Alu`, `Cmov`, `Imul`, `Lea`, `Load`, `Mov`, `MovAbs`, `MulAdd`, `Shift`, `ShiftImm`, `Store`, `ZeroExtend`) | **Baseline scalarizes every `Simd` operation.** No packed SIMD instructions are required for MIR vector compilation. |
| `runtime/src/` | **16 / 42** + all 4 `RelativeOp` + 6 `Condition` | Adds **`Syscall`** (`linux.rt`) and raw **`0xCC` (`int3`)** breakpoint bytes (`lib.rt:229`, for `Runtime::Overflow` → `SIGTRAP`) alongside `Ud2` (`Runtime::Panic` → `SIGILL`). |
| `abi/tables/` | **9 / 42** + all 4 `RelativeOp` + 4 `Condition` | Subset of baseline + `Locked(CompareSwap)` via helper calls. |
| `link/` | `LeaWide`, `Rorx`, `0xCC` padding | Used solely for x86-64 >2 GiB PC-relative address-load stubs (`x86/assembler/specs/Assembler.antt:151`) and section padding (`link/src/contents.rt:33`). |

### 3.2 Complete x86-64 Baseline + Runtime Surface Mapped to Minimal A64 Instructions

Because `baseline` keeps values in the stack frame and scalarizes `Simd`, a Rattle AArch64 `baseline` + `runtime` backend requires only the following compact **A64** instruction subset (all within ARMv8.2-A + LSE + FP/AdvSIMD):

| Category | x86-64 `assembler::Instruction` Variants | Minimal **A64** Equivalent(s) | Notes for `AArch64` Model |
|---|---|---|---|
| **Moves & Constants** | `Mov(r, Reg/Mem/Imm)`, `MovAbs(r, u64)` | `MOV` (`ORR Xd, XZR, Xm`), `MOVZ`, `MOVN`, `MOVK`, `LDR` (64-bit) | 64-bit constant materialization via up to 4 `MOVZ`/`MOVK` instructions (or literal-pool `LDR` if desired). |
| **Address Arithmetic** | `Lea(r, Address)`, `LeaWide`, `Rorx` | `ADD` / `SUB` (immediate/register/extended) | A64 `ADRP` + `ADD` handles ±4 GiB PC-relative relocations directly, eliminating x86's `LeaWide` + `Rorx` stub hack. |
| **Memory Loads & Stores** | `Load(r, Bits{8,16,32,64}, addr)`, `Store(Bits{8,16,32,64}, addr, r)` | `LDRB`, `LDRH`, `LDR` (32/64), `STRB`, `STRH`, `STR` (32/64); unscaled `LDUR*`/`STUR*` for negative/unaligned frame offsets | Unsigned loads automatically zero-extend to 64 bits (`W` writes zero upper 32 bits). |
| **Zero / Sign Extension** | `ZeroExtend(r, Bits{8,16,32,64})`, `SignExtend(r, Bits{8,16,32,64})` | `UXTB`, `UXTH`, `MOV Wd, Wn` (`ORR Wd, WZR, Wn`), `SXTB`, `SXTH`, `SXTW` | All are aliases of `UBFM` / `SBFM` / `ORR`. |
| **Integer ALU & Carry/Borrow** | `Alu({Add,Sub,Adc,Sbb,And,Or,Xor,Cmp}, r, src)` | `ADD`/`ADDS`, `SUB`/`SUBS`, `ADCS`, `SBCS`, `AND`/`ANDS`, `ORR`, `EOR`, `CMP` (`SUBS XZR, ...`), `CMN` | `ADCS`/`SBCS` are used for 128-bit arithmetic (`baseline/src/long.rt`). Note A64 `SUBS`/`SBCS` uses **inverted borrow** (`C=1` means no borrow), unlike x86 `CF`. |
| **Multiply & Divide** | `Imul`, `Mul` (64×64→128), `Cqo`, `Div` (128÷64), `Idiv` (64÷64) | `MUL` (`MADD`), `UMULH`, `SMULH`, `UDIV`, `SDIV`, `MSUB` | **Important nuance:** x86 `Div` divides a **128-bit** `rdx:rax` dividend by 64-bit `r` (used in `baseline/src/long/division.rt`, `number/float.rt`, `runtime/src/{futex,thread}.rt`). A64 has 64÷64 `UDIV`/`SDIV` only, so 128÷64 unsigned division is either a small helper routine (using `CLZ` + `UDIV`/`UMULH`/`SUBS`) or emitted inline; 64÷64 signed/unsigned div/rem maps directly to `SDIV`/`UDIV` + `MSUB`. `Cqo` is unneeded (`SDIV` does not take a sign-extended high register). |
| **Shifts** | `Shift({Shl,Shr,Sar}, r)`, `ShiftImm({Shl,Shr,Sar}, r, imm)` | `LSLV`, `LSRV`, `ASRV`, `LSL` (`UBFM`), `LSR` (`UBFM`), `ASR` (`SBFM`) | Variable shifts mask count mod 64 identically to x86-64. |
| **Bit Counting** | `Bits({Lzcnt,Tzcnt,Popcnt}, r, src)` | `CLZ` (Lzcnt); `RBIT` + `CLZ` (Tzcnt); `FMOV Dd, Xn` + `CNT Vd.8B, Vn.8B` + `ADDV Bd, Vn.8B` + `UMOV Wd, Vn.B[0]` (Popcnt) | **Note:** ARMv8.2-A has no scalar integer `POPCNT` (CSSC `CNT` is v8.9). Implementing `Popcnt` via AdvSIMD `CNT` + `ADDV` requires those 2 AdvSIMD instructions in the A64 baseline model (or a 64-bit SWAR sequence using pure integer ALU). |
| **Conditions & Selects** | `Set(cond, r)`, `Cmov(cond, r, src)` across all 12 conditions (`EQ, NE, CS/HS, CC/LO, HI, LS, LT, GE, LE, GT, VS, VC`) | `CSET` (`CSINC`), `CSEL` | Float unordered/NaN check (`Parity`/`NoParity` on x86) maps to `VS`/`VC` (overflow flag `V=1` after A64 `FCMP` on NaN). |
| **Atomics & Barriers** | `Locked({Swap,Add,CompareSwap}, Bits{8,16,32,64}, addr, r)`, `AtomicLoad`, `AtomicStore`, `Fence`, `Pause` | **Acquire/Release:** `LDAR{B,H,}`, `STLR{B,H,}`<br>**LSE RMW:** `SWPAL{B,H,}`, `LDADDAL{B,H,}`, `CASAL{B,H,}`<br>**Fence:** `DMB ISH`<br>**Spin:** `YIELD` | **Critical vs x86:** x86 `intrinsic.rt` relies on x86-TSO (`Load` for `AtomicLoad`, `Store` for `AtomicStore(AcquireRelease)`, `lock add [tables], 0` for `Fence`). On A64, `baseline` must emit `LDAR*`, `STLR*`, LSE `*AL` atomics, and `DMB ISH`! Also, A64 LSE has `LDCLRAL`/`LDSETAL`/`LDEORAL`/`LDSMAXAL`/`LDUMAXAL`/`LDSMINAL`/`LDUMINAL` if desired, or `CASAL` retry loops just like x86. |
| **Scalar IEEE-754 Floats (f32 / f64)** | `ToXmm`, `FromXmm`, `Float({Add,Sub,Mul,Div,Sqrt,Round(4 modes)})`, `MulAdd`, `Ucomis`, `IntToFloat`, `FloatToInt`, `FloatToFloat` | `FMOV` (GP↔FP 32/64), `FADD`, `FSUB`, `FMUL`, `FDIV`, `FSQRT`, `FRINTN` (ties-even), `FRINTM` (−∞), `FRINTP` (+∞), `FRINTZ` (toward 0), `FMADD`, `FCMP`, `SCVTF` (i64→f32/f64), `FCVTZS` (f32/f64→i64), `FCVT` (f32↔f64) | **Subtlety on `FCVTZS`:** x86 `cvttsd2si` returns `0x8000_0000_0000_0000` (`2^63`) on NaN or out-of-range (`Machine.antt:255`). A64 `FCVTZS` saturates (`0` for NaN, `i64::MIN` / `i64::MAX` for overflow), so the backend handles NaN/range explicitly or uses `FCVTZS` directly per MIR's float-to-int spec. |
| **Bulk Memory Routines** | `LoadWide`, `StoreWide`, `EqualWide`, `SignsWide`, `SpreadWide`, `ClearHighHalves` (only in `memory/routines.rt` for `Copy`, `Fill`, `Compare`) | Either scalar 64-bit (`LDP`/`STP` pairs + `LDR`/`STR` + `CMP`) **or** 128-bit AdvSIMD (`LD1`/`ST1`/`LDR Q`/`STR Q`, `DUP Vd.2D`, `CMEQ Vd.2D`, `UMINV`/`ADDV`) | **No `ClearHighHalves` (`VZEROUPPER`) exists or is needed on A64.** Strictly speaking, scalar `LDR`/`STR` (or `LDP`/`STP`) suffices to implement `Copy`/`Fill`/`Compare` with zero AdvSIMD vector ops; 128-bit AdvSIMD is optional performance polish. |
| **Control Flow** | `Relative({Jump,JumpIf,Call,LoadAddress})`, `CallIndirect`, `JumpIndirect`, `Ret` | `B`, `B.cond`, `BL`, `ADRP`+`ADD` (or `ADR`), `BLR`, `BR`, `RET` | Note A64 `BL`/`BLR` saves return address in `X30` (`LR`) instead of pushing to `[SP]`; prologue/epilogue saves `X29`/`X30` on stack (`STP`/`LDP` or `STR`/`LDR`). |
| **Traps & Syscalls** | `Ud2` (`Panic` → `SIGILL`), `0xCC` `int3` (`Overflow` → `SIGTRAP`), `Syscall` (`runtime/src/linux.rt`) | `UDF #0` (`0x0000_0000`, raises `SIGILL`), `BRK #0` (`0xD420_0000`, raises `SIGTRAP`), `SVC #0` (`0xD400_0001`, enters Linux **Kernel**) | Must match `Observe.antt:305` (`SIGILL` → `panicked`, `SIGTRAP` → `overflowed`) and `Instruction.antt:349` (`is_kernel_entry` recognizes `SVC #0`, `UDF`, `BRK`). |

**Bottom-line minimal A64 instruction count for `baseline` + `runtime`:** ~55–65 distinct A64 mnemonics (pure integer base + LSE atomics + scalar FP f32/f64 + `SVC`/`UDF`/`BRK`/`DMB ISH`/`YIELD`, plus 2 AdvSIMD ops `CNT`/`ADDV` if hardware `Popcnt` is used instead of SWAR).

---

## 4. Concrete Design Implications for `zeroae/antt-aarch64`

### 4.1 Implications for Ticket #8 (A64 Decode/Encode Representation & Generation Strategy)

1. **Fixed-width 32-bit decode eliminates x86's `Parser` machinery, but `KeepsToSubset` and `MayRun` still need a clean decoder API:**
   - In `X86`, `Subset.antt` and `Instruction.antt` consume `decode : DecodeConfig -> Parser Instr` byte-by-byte because x86 instructions are 1–15 bytes.
   - On **A64**, every instruction is a 4-byte little-endian 32-bit word (`Bits 32`), so `decode : CpuModel -> Bits 32 -> Option Instr` (or `DecodeResult`) replaces `Parser`, and **decode/encode round-trip proofs** (`decode (encode i) ≡ some i`) become vastly simpler than `X86.Proofs.Encode.{Feed,Select,Terms.Tables}`!
   - Rattle's `refinement/model/decoding` and `x86/encode/parts/lemmas/` exist almost entirely to invert x86 prefix/ModRM/VEX/EVEX parsing tables. Providing a direct `decode_encode` theorem (or clean bitfield-extraction lemmas for `encode` and `decode`) in `AArch64.Proofs.Encode` will shrink the Rattle AArch64 decoding proof by an order of magnitude.
2. **Subset classification (`ExecUnit` / `IsInSubset`):**
   - `refinement/x86/specs/Subset.antt` relies on `Instr-unit` (`X86.Insn.ExecUnit`) and structured `Instr` constructors to state what user code may execute without enumerating opcodes. Mirroring a clean, grouped `AArch64.Syntax.Instr` AST + `ExecUnit` classifier directly serves `KeepsToSubset`.

### 4.2 Implications for Ticket #9 (`AArch64` `Req`/`Prog` Effect Signature, EL0 State, and EL1 Extension Seam)

1. **`Prog` / `Req` signature must cover Rattle's exact EL0 interaction set plus AArch64 memory ordering:**
   - Rattle's `refinement/x86/specs/Instruction.antt` pattern-matches directly on every EL0 `Req` constructor: `any`, `choice`, `translate`, `fetch`, `load`, `store`, `rmw`, `fence`, `persist`, `changeTlb`.
   - **Critical AArch64 memory-model seam:** On x86-64, `RattleThreads` (`refinement/threads/src/Buffers.antt` & `Machine.antt`) models multi-threaded execution with per-thread FIFO store buffers (x86-TSO), and `baseline/src/intrinsic.rt` relies on plain loads being acquire and plain stores being release. On AArch64, weak memory ordering requires:
     - `Req.load` carrying ordering (`plain`, `acquire`, `acquirePC`) — or separate `LoadKind` — to distinguish `LDR` from `LDAR`/`LDAPR`,
     - `Req.store` carrying ordering (`plain`, `release`) — distinguishing `STR` from `STLR`,
     - `Req.rmw` carrying LSE ordering (`relaxed`, `acquire`, `release`, `acqRel`),
     - `Req.fence` distinguishing at least `DMB ISH`, `DMB ISHLD`, `DMB ISHST`, `DSB ISH`, `ISB`.
     - *(Note for future Rattle integration: `RattleThreads` itself currently enforces `target ≡ x86_64` and uses FIFO store buffers; Rattle's ARM64 backend will either generalize `RattleThreads` to an acquire-release/weak memory abstraction or rely on `AArch64`'s `Memory` / `UserMachine` theorem relating acquire/release accesses to views.)*
2. **EL0 state projection (`UserRegs` vs `SystemRegs` vs `HiddenRegs`):**
   - `Instruction.antt` and `Machine.antt` depend on cleanly separating `Regs = { user : UserRegs, system : SystemRegs, hidden : HiddenRegs }`, with:
     - `UserRegs`: `pc : Bits 64`, `gpr : Table Gpr (Bits 64)` (`X0`–`X30`, with `SP` separate or distinct from `XZR`), `sp : Bits 64`, `nzcv : Flags` (`N, Z, C, V`), `vec : Table VReg (Bits 128)` (`V0`–`V31`), `fpcr : Fpcr`, `fpsr : Fpsr`, `tpidr_el0 : Bits 64`.
     - `IsOrdinary` analogue: EL0 (`PSTATE.EL == 0`), AArch64 execution state (`nRW == 0`), `SPSEL == 0` (`SP_EL0`), default `FPCR` (round-to-nearest-even, no trapping FP exceptions, no flush-to-zero), `TPIDR_EL0 == 0` (or fixed thread pointer if Rattle uses `TPIDR_EL0` instead of a GPR like `r14`!), no debug/single-step pending (`PSTATE.SS == 0`, `MDSCR_EL1.SS == 0`).
     - `UserMode : UserConfig -> SystemRegs -> Type 0` + `UserMode-cycle` theorem proving `instructionCycle` preserves `UserMode` (`X86User.Proofs.Plain.UserMode-cycle`).
     - `control_state : Regs -> Regs` blanking only user-modifiable fields (`pc`, `gpr`, `sp`, `nzcv`, `vec`, `fpsr` cumulative exception bits) so `KeepsControl` is trivial to state and prove.
3. **Kernel entry instructions (`SVC`, `UDF`, `BRK`):**
   - `Instruction.antt:349` uses `is_kernel_entry` to single out instructions that transfer to the **Kernel** (`syscall`, `ud2`, `int3`). On A64, `SVC #0` (syscall), `UDF #imm` (`SIGILL` / panic), and `BRK #imm` (`SIGTRAP` / overflow) must exit `instructionCycle` cleanly via `Exit.raise` (or `Exit.svc`) with `SyscallEntry` / `Exception` constructors that `AArch64User.Machine.Entry` recognizes — without x86's IDT breakpoint-gate read (`readsBreakpointGate`).

### 4.3 Implications for Ticket #12 (`AArch64User` Linux 6.18 ABI, ELF Loader, and Theorem Surface)

1. **Exact `AArch64User` module & type surface Rattle expects:**
   - **Machine layer (`AArch64User.Machine.*`):** `AddressSpace` (`AddressSpace`, `Buffer`, `Mapping`, `lookup`), `Closed` (`Closed`, `Closed.Step`, `Label`), `Interface` (`Interface`, `Event`, `OrError`, `U64`, `SampleSource`, `request`/`reply`/`notice`/`act`), `Kernel` (`Kernel`, `KernelEntry`, `Unpromised`), `KernelProg` (`KernelProg`, `KernelReq`, `KernelReq-ranges`, `ask`, `block`, `ret`), `UserMachine` (`UserMachine`, `Thread`, `Threads`, `Threads-{get,set}`, `Pin`, `Pins`, `seenBy`, `space`, `CanStart`), `Pins`, `Modelled`, `Properties` (`Defined`, `Reachable`, `Run`, `Run-Fair`, `Closed-Fair`), `Step` (`Step`, `StepLabel`, `Activity`, `UserStep`, `KernelStep`), `UserConfig` (`UserConfig`, `UserMode`, `Supports`), `World` (`World`), `Entry` (`NothingPending`, `SyscallEntry`, `syscallContext`).
   - **Linux 6.18 layer (`AArch64User.Linux.*`):** `Host` (`Host`, `Host.Valid`, `boot`, `vdsoSymbol`), `Kernel` (`kernel`, `linux`), `Settings` (`usual`), `State` (`State`, `Scope-alone`, `MmState`, `FdTable`, `FdState`, `AllocRequest`, `PageRange`, `Vdso`, `Vdso-image`, `Boot`), `Mm.Allocator` (`Allocator`, `Allocator.any`, `demandPaged` field), `Execve.Loaded` (`Launch`, `Launch-{valid,loose,strings,argRoom,argsFit}`, `ProcessImage`, `ProcessImage-{Valid,MappedAs,HasVdso,VdsoAt,byteAt,rsp,machine,state}`, `WellFormed`, `loadable`), `Execve.Stack` (`argBlock`, `auxWords`, `cStrings`, `pointers`, `ByteView`), `Interface` (`interface`, `Request`, `Request-Reply`, `Arg`, `ExitStatus`, `WorldAction`, `Notice`), `External.{Signature,Rows,Marshal,Checks}` (compatible with `rattle/logic/linux/table/call_table.bzl`!), `Signal.Pending` (`sigismember`, `Disposition`, etc.), `Futex`, `Fork`, `Exit`, `Return`, `Vdso`.
   - **ELF loader (`AArch64User.Abi.Elf`):** Must expose `File`, `Elf`, `parse`, `ProgramHeader`, `Segment`, `Image`, `Kind`, `dynamic`, `symbols`, `findSymbol`, and the exact layout predicates (`valid`, `ordered`, `fitsWith`, `mappings`, `executableStack`, `writable`, `executable`) used by `link/` (`HasNoWritableCode`, `loadable`) and `runtime/theory/` (vDSO dynamic symbol lookup). Must validate `e_machine = EM_AARCH64 (183)` and `ELFCLASS64` little-endian.
   - **Top-level entry (`AArch64User.Correct`):** `Start` predicate tying `Host`, `World`, `File`, `Launch`, and initial `Closed` state.
   - **Witness / Exec layer (`AArch64User.Exec.*`):** `PlainHost` (`plainHost`, `plainCpu`, `plainModel`), `SystemRegs` (`UserConfig-systemRegs`), `Load` (`load`), `Interp` (`execute`, `start`).
2. **AArch64 Linux 6.18 ABI divergences from x86-64 (must be handled cleanly in `AArch64User.Abi.*`):**
   - **Syscall numbering (`asm-generic/unistd.h`):** AArch64 Linux uses the generic syscall table — syscall numbers differ completely from x86-64, and legacy x86-64 syscalls **do not exist** on AArch64! Specifically, among Rattle's runtime calls (`runtime/src/linux.rt` & `Executable.antt:113-137`):
     - `getrlimit` does **not** exist on AArch64 — **`prlimit64` (nr 261)** replaces it for querying `RLIMIT_STACK`.
     - Core runtime syscalls on AArch64 Linux 6.18: `mmap` (222), `munmap` (215), `mremap` (216), `madvise` (233), `rt_sigaction` (134), `rt_sigprocmask` (135), `sched_yield` (124), `clone` (220), `exit` (93), `exit_group` (94), `futex` (98), `prlimit64` (261), `sysinfo` (179), `clock_gettime` (113), `pwritev2` (287).
     - Similarly, in `rattle/logic/linux/calls/src/Calls.antt`, legacy syscalls (`open`, `stat`, `lstat`, `dup2`, `poll`, `select`, `pipe`, `mkdir`, `rmdir`, `unlink`, `rename`, `link`, `symlink`, `mknod`, `chmod`, `chown`, `lchown`, `access`, `readlink`, `utime`, `utimes`, `futimesat`, `epoll_create`, `epoll_wait`, `eventfd`, `inotify_init`, `getdents`, `fork`) are absent on AArch64; their generic counterparts (`openat`, `newfstatat`, `dup3`, `ppoll`, `pselect6`, `pipe2`, `mkdirat`, `unlinkat`, `renameat`/`renameat2`, `linkat`, `symlinkat`, `mknodat`, `fchmodat`, `fchownat`, `faccessat`/`faccessat2`, `readlinkat`, `utimensat`, `epoll_create1`, `epoll_pwait`, `eventfd2`, `inotify_init1`, `getdents64`, `clone`) are present.
   - **Syscall calling convention:** Number in `X8`, arguments in `X0`–`X5`, return value in `X0` (unlike x86-64's `rax` / `rdi, rsi, rdx, r10, r8, r9`, and unlike x86-64, **no** argument register shuffling is needed because A64 function args `X0`–`X5` already match Linux syscall args `X0`–`X5`, and `SVC #0` does not clobber `X1`–`X7`!).
   - **vDSO symbol & ABI:** On AArch64 Linux, the vDSO exports `__kernel_clock_gettime` (instead of x86-64's `__vdso_clock_gettime`), located via `AT_SYSINFO_EHDR` in the auxiliary vector.
   - **Address space limits (`AArch64User.Abi.Limits`):** 48-bit user VA (`TASK_SIZE = 2^48`, vs x86-64's 47-bit `2^47`) under standard 4 KiB pages (`CONFIG_ARM64_VA_BITS=48`), plus `struct sigaction` / `struct stat` / `sigset_t` layouts matching Linux 6.18 `arch/arm64/include/uapi/`.
3. **Required theorem surface to export in `AArch64.Proofs.*` and `AArch64User.Proofs.*`:**
   - From **`AArch64.Proofs`**: `Unfold.all`, `Monad` (`Prog-bind_assoc`, `Prog-bind_done`), `Bytes` (contents/location/memory-view lemmas), `Encode` (instruction decode/encode round-trip & register-number bijections), `Basics`.
   - From **`AArch64User.Proofs`**: `Unfold.all`, `Plain.UserMode-cycle`, `Fair.answerExists`, `Lent` (`Step-threads`, `Thread-contest_nil`, `Threads-get_contest`, `UserMachine-undisturbed`, `fills_at`, `overlap_eq_false`), `Reach` (`Kernel-lookup_reach`, `MmState-reached`, `extendStack_pages`), `Threads` (`CanStart-free`, `Threads-get_{nil,set,set_ne,set_same}`, `Threads-length_set`, `Threads-lt_length`, `Threads-mem_flatMap`), `Load` (`Launch-aboveRsp_lt`, `load_loaded`), `Interp` (`UserConfig-userMode`, `userInterpreterExact`), `ValidHost.valid`, and `Basics`.
