# AArch64 AnTT Model

A formal small-step semantics of AArch64 processors and Linux user-space processes in AnTT, serving as a verified compilation target for Rattle.

## Language

### Architecture & Machine

**A64**:
The fixed-width 32-bit instruction set executed in the AArch64 execution state.
_Avoid_: ARM64 ISA, ARMv8 assembly

**Encoding Class**:
One of Arm's orthogonal 32-bit **A64** bit-layout families dispatched by opcode bits `[28:25]` and subclass fields.
_Avoid_: Opcode map, instruction group

**Decode Config**:
The set of enabled **A64** architectural features governing whether a 32-bit word decodes to an instruction, `undefined`, or `unmodelled`, independent of **Profile**.
_Avoid_: Dialect, ISA config, feature mask

**Instruction Tree**:
The finite interaction tree (`Prog`) denoting one **A64** instruction's execution as a sequence of **Requests** ending in updated registers, a fault, a halt, or `stuck`.
_Avoid_: Effect tree, denotation tree

**Request**:
A single atomic interaction (`Req`) an **Instruction Tree** makes with the rest of the machine, such as a memory load, store, atomic read-modify-write, barrier, translation, or nondeterministic choice.
_Avoid_: Machine event, effect op

**Dependency View**:
A logical memory-log timestamp (`View`) carried per architectural register inside machine state to propagate syntactic address, data, and control dependencies under Armv8-MCA without emitting register-access **Requests**.
_Avoid_: Register timestamp, taint tag, view clock

**Promise**:
A future memory write appended to the global write log before its issuing thread executes the store **Instruction Tree**, tracked in the thread's pending set until fulfilled.
_Avoid_: Speculative store, early write, write buffer entry

**Certification**:
A finite, thread-local execution witness (`UserCertify`) demonstrating that a thread can fulfill all of its pending **Promises** without interference from other threads.
_Avoid_: Fulfillment proof, promise check

**Joint Certification**:
A multi-thread execution witness (`SeqCertify`) interleaving user-mode steps across all threads of a **User Machine**—each step preserving thread-local **Certification**—until every thread's pending **Promise** set is empty.
_Avoid_: Global certification, machine certification

**Execution Graph**:
A finite set of whole-cell memory and barrier events with program-order, dependency, reads-from, and coherence relations defining validity under the axiomatic Armv8-MCA reference model.
_Avoid_: Litmus graph, candidate execution

**Profile**:
A configuration fixing which optional or implementation-defined processor behaviors (**Choices**) a machine never, sometimes, or always exhibits.
_Avoid_: CPU preset, hardware config

**Choice**:
A named point of architectural underspecification or microarchitectural variation parameterized by a **Profile**.
_Avoid_: Feature flag, quirk switch

**Chip Result**:
A named `IMPLEMENTATION DEFINED` or `CONSTRAINED UNPREDICTABLE` bit-pattern value computed deterministically by a specific processor model unless freed to arbitrary bits by a **Choice**.
_Avoid_: Undefined oracle, chip quirk value

### User-Space Linux Model

**User Machine**:
The multi-threaded state of one or more Linux user-space processes executing **Instruction Trees** over a shared memory system with an **Address Space** and **Kernel** in place of hardware paging and interrupts.
_Avoid_: Process VM, OS simulator

**Address Space**:
The per-process virtual-to-physical memory mapping maintained by the **Kernel** to answer translation **Requests** from threads of a **User Machine**.
_Avoid_: Page table, VMA map

**Kernel**:
The formal specification of Linux 6.18 system calls, faults, signals, and process lifecycle that handles transitions out of user code in a **User Machine**.
_Avoid_: OS layer, syscall handler

**World**:
The external I/O automaton that closes a **User Machine** by answering external system-call requests and injecting asynchronous events such as signals and timers.
_Avoid_: Environment, host OS

**Allocator**:
The parameter to the **Kernel** governing virtual address placement, mapping refusals, and demand-paging decisions.
_Avoid_: Memory manager, mmap policy

**Host**:
The configured processor array, Linux **Kernel** settings, and optional vDSO image on which a **User Machine** executes.
_Avoid_: Target machine, platform config

**Launch**:
The process startup parameters—command-line arguments, environment, auxiliary vector, signal dispositions, seccomp filter, and open descriptors—validated before loading an ELF executable into a **User Machine**.
_Avoid_: Exec args, startup config

### Validation & Verification

**Differential Harness**:
A lightweight native test runner that executes individual **A64** instructions or short snippets on both the AnTT model and real AArch64 silicon and compares resulting architectural state.
_Avoid_: Binary runner, emulator

**Negative Control**:
A deliberately invalid AnTT proof fixture that the checker must reject with a specific expected error kind, verifying that soundness boundaries actually refuse false claims.
_Avoid_: Should-fail test, broken proof
