# Audit of `X86User` for x86-64-Specific vs. Architecture-Independent Linux 6.18 Components

- **Ticket:** `zeroae/antt-aarch64#7`
- **Serves:** `zeroae/antt-aarch64#12` (*Design `AArch64User` Linux 6.18 ABI, ELF loader, and theorem surface*)
- **Context:** Per ADR `0001-004`, `AArch64User` will live self-contained inside `zeroae/antt-aarch64` mirroring `anthropics/rattle`'s `X86User` Linux 6.18 interface and theorem shapes, targeting ARMv8.2-A + LSE + FP/AdvSIMD at EL0 (ADRs `0001-002`, `0001-003`) in AnTT without a Lean twin (ADR `0001-001`).

## Executive Summary

`x86-model/x86-user/antt/X86User` contains **117 `.antt` files totaling 30,404 lines**. Nearly all of the **Kernel**'s Linux 6.18 concurrency, memory-management, descriptor-tracking, futex, signal-queuing, and **World** interaction logic is architecture-independent, while x86-64 assumptions concentrate in 15 rewrite files (7.6% of LOC) plus localized touchpoints across 44 additional files.

| Tier | Classification | Files | Lines | Share of LOC | Summary |
|---|---|---:|---:|---:|---|
| **Tier 1** | **Rewrite** (architecture-specific) | 15 | 2,311 | 7.6% | Syscall table, `rt_sigframe` & fault mapping, vDSO ABI, VA/ASLR limits, `Entry`, `UserConfig`/`UserMode`, `Modelled`, `Host`/`PlainHost`/`SystemRegs`, and their proofs |
| **Tier 2** | **Targeted Adaptation** (shared Linux 6.18 logic + arch touchpoints) | 44 | 18,730 | 61.6% | Register accessors (`x8`/`x0..x5`/`sp`/`pc`/`tpidr_el0`), removed legacy syscalls, `clone` `x3`/`x4` swap, `struct stat`/`epoll_event`/`semid64_ds` sizes, `O_DIRECT`/`SETFL_MASK`, `EM_AARCH64`, `AUDIT_ARCH_AARCH64`, VA bounds, and proofs |
| **Tier 3** | **Mechanical Port** (100% arch-independent Linux 6.18) | 58 | 9,363 | 30.8% | `AddressSpace`, `Closed`, `World`, `KernelProg`, `Pins`, `Properties`, `UserMachine`, `Descriptors`, `Futex`, `Robust`, `Rseq`, `Membarrier`, `Wait`, `Children`, `Attr`, `Bpf`, `Exit`, `Signal/Pending`, `Mm/*` core, `External/Marshal` & `FdPromises`, `Correct`, `EqUpToRest` |
| **Total** | | **117** | **30,404** | **100.0%** | |

### Highest-Risk Non-Obvious AArch64 ABI Divergences Caught by This Audit

Beyond the expected ISA swaps (`SVC #0`, `asm-generic/unistd.h`, `EM_AARCH64`, `rt_sigframe`), seven subtle Linux UAPI differences affect modules that appear architecture-independent at first glance:

1. **`clone` swaps arguments 3 and 4:** x86-64 takes `(flags, stack, parent_tid, child_tid, tls)`, whereas AArch64 (`arch/arm64/kernel/sys.c`, `CONFIG_CLONE_BACKWARDS`) takes `(flags, stack, parent_tid, tls, child_tid)` — `x3` is `tls` and `x4` is `child_tid`.
2. **`struct epoll_event` is 16 bytes unpacked, not 12 bytes packed:** `EPOLL_PACKED` in `/usr/include/linux/eventpoll.h` is only `__attribute__((packed))` on `__x86_64__`. On AArch64 `sizeof(struct epoll_event) == 16`, with `data` at **offset 8** (not offset 4). This touches `External/Rows.antt`, `External/OpenFiles.antt`, and `External/Replies.antt`.
3. **`struct stat` is 128 bytes (not 144) and `struct semid64_ds` is 88 bytes (not 104):** Verified via `/usr/include/asm-generic/stat.h` and `/usr/include/asm-generic/sembuf.h`. Affects `External/Rows.antt`.
4. **`O_DIRECT` (and therefore `SETFL_MASK`) has a different bit value:** `/usr/include/aarch64-linux-gnu/asm/fcntl.h` overrides `O_DIRECTORY = 0x4000`, `O_NOFOLLOW = 0x8000`, `O_DIRECT = 0x10000`, `O_LARGEFILE = 0x20000` (for AArch32 compat). Thus `SETFL_MASK` changes from `0x44C00` to **`0x50C00`** (`O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME`).
5. **`SA_RESTORER` is optional on AArch64:** Unlike x86-64 (where `findsRoom` fails if `SA_RESTORER` is unset), AArch64 `setup_rt_frame` defaults `X30` (LR) to the vDSO symbol `__kernel_rt_sigreturn` when `SA_RESTORER` is absent.
6. **vDSO uses `__kernel_*` symbols, exports `__kernel_rt_sigreturn`, drops `time`/`getcpu`, and takes return address in `X30` (no red zone):** Verified on live AArch64 Linux 6.17 (`readelf -WDs` on `[vdso]`).
7. **Syscall restart rewinds `pc -= 4` and restores `orig_x0` (not `rax`):** Because `x0` carries both arg0 and the return value while `x8` carries the syscall number, restarting a syscall restores `x0 = orig_x0` and only overwrites `x8 = __NR_restart_syscall (128)` for `ERESTART_RESTARTBLOCK`.

---

## Detailed Architectural Audit (x86-64 vs. AArch64 Linux 6.18)

### 1. Syscall Entry, Register Mapping, Clobbering, and Restart

| Aspect | `X86User` (x86-64) | `AArch64User` (AArch64 Linux 6.18) | Primary Sources |
|---|---|---|---|
| **Entry instruction** | `SYSCALL` (2 bytes), switches `cpl = ring0`, `rip = lstar`, saves return `rip` in `rcx` and `rflags` in `r11` (`Machine/Entry.antt:47-69`, `Machine/Step.antt:159-163`) | `SVC #0` (4 bytes, A64 fixed-width), enters EL1 via `VBAR_EL1` sync-from-EL0 vector; hardware saves `ELR_EL1 = pc + 4` and `SPSR_EL1 = PSTATE`, leaving all GPRs intact | `X86User/Machine/Entry.antt:47-69`; ARMv8-A ARM D1.10; Linux `arch/arm64/kernel/entry.S` |
| **Syscall number register** | Low 32 bits of `rax` (`Linux/Monad.antt:129-130`) | `x8` (low 32 bits / `w8` for dispatch, full `x8` saved) | `X86User/Linux/Monad.antt:129-130`; Linux `arch/arm64/kernel/syscall.c` |
| **Arguments 0–5** | `[rdi, rsi, rdx, r10, r8, r9]` (`Linux/Monad.antt:132-133`) | `[x0, x1, x2, x3, x4, x5]` | `X86User/Linux/Monad.antt:132-133`; `syscall(2)` |
| **Return register** | `rax` (`Linux/Return.antt:317`) | `x0` (overwrites arg0; negated errno `-4095..-1` identical) | `X86User/Linux/Return.antt:317`; `X86User/Abi/Errno.antt` |
| **TLS register** | `fs.base` (and `gs.base`), set via `arch_prctl(ARCH_SET_FS/GS)` or `CLONE_SETTLS` (`Linux/Prctl.antt:147-155`, `Linux/Fork.antt:497`) | `TPIDR_EL0`, directly readable/writable in EL0 (`MRS`/`MSR TPIDR_EL0`) and set on thread creation via `CLONE_SETTLS`; **no `arch_prctl` syscall exists** | `X86User/Linux/Prctl.antt:105-155`; `X86User/Linux/Fork.antt:497`; Linux `arch/arm64/kernel/process.c` |
| **Kernel return clobber** | `clobber` randomizes 896 bits: x87 `lastIp`/`lastData`/`lastOpcode`/`lastCs`/`lastDs`, `ssp`, hidden descriptors of `ss`/`ds`/`es`/`fs`/`gs`, and `RF` (`Machine/Entry.antt:71-99`) | None of those x86 hidden fields exist on AArch64; `ERET` restores `x0..x30`, `sp`, `pc`, `PSTATE` (NZCV), `v0..v31`, `fpcr`, `fpsr`, `tpidr_el0` cleanly (`clobberOnReturn` becomes identity on `UserRegs` for baseline ARMv8.2-A) | `X86User/Machine/Entry.antt:71-99`; `X86User/Linux/Return.antt:49-50`; Linux `arch/arm64/kernel/entry.S` |
| **Syscall rewind on restart** | `rip -= 2`, `rax := orig_rax` or `__NR_restart_syscall (219)` (`Linux/Return.antt:269-273`). `timedWait` checks `[poll, nanosleep, futex, clock_nanosleep]` (`Return.antt:280`) | `pc -= 4`, restore **`x0 := orig_x0`**, and for `ERESTART_RESTARTBLOCK` set **`x8 := __NR_restart_syscall (128)`** (otherwise keep `x8`). `timedWait` drops `poll` → `[nanosleep, futex, clock_nanosleep]` (`ppoll` uses `ERESTARTNOHAND`, not restartblock) | `X86User/Linux/Return.antt:269-290`; Linux `arch/arm64/kernel/signal.c` (`do_signal`), `fs/select.c` |
| **`clone` argument order** | `(arg 0=flags, arg 1=stack, arg 2=parentTid, arg 3=childTid, arg 4=tls)` (`Linux/Syscalls.antt:147-155`) | `(x0=flags, x1=stack, x2=parentTid, x3=tls, x4=childTid)` — **`tls` and `childTid` are swapped**; `clone3` struct layout is identical | `X86User/Linux/Syscalls.antt:147-155`; Linux `arch/arm64/kernel/sys.c`, `kernel/fork.c` (`CONFIG_CLONE_BACKWARDS`) |
| **`execve` / `execveat` arg regs** | `execve(rdi, rsi, rdx)`; `execveat(rdi, rsi, rdx, r10, r8)` (`Linux/Execve/Call.antt:351-360`) | `execve(x0, x1, x2)`; `execveat(x0, x1, x2, x3, x4)` (note: using `syscallArgs u` instead of direct register reads makes this arch-neutral) | `X86User/Linux/Execve/Call.antt:351-360` |
| **`sigaltstack` SP register** | Reads `Gpr.rsp` (`Linux/Syscalls.antt:180`) | Reads `sp` (`SP_EL0`) | `X86User/Linux/Syscalls.antt:180` |
| **`restart_syscall` futex timeout arg** | Reads `r10` (`Linux/Kernel.antt:114`) | Reads `x3` (4th syscall arg) | `X86User/Linux/Kernel.antt:114` |
| **User-mode `IRET` & `INT3`/`INT 3` table reads** | Emulated via `readsUserCodeEntry` / `readsBreakpointGate` in `Machine/Entry.antt:20-31`, `Machine/Modelled.antt:96-102`, `Linux/Kernel.antt:134-152,181-182` | **Dropped entirely.** AArch64 has no GDT/IDT table reads from EL0, no user `IRET`, and `BRK #imm` raises a direct synchronous exception (`EC = 0x3C`) | `X86User/Machine/Entry.antt:20-31`; `X86User/Linux/Kernel.antt:134-152` |

### 2. System Call Table (`Abi/Sysno.antt` & `Linux/Kernel.antt`)

Auditing `X86User/Abi/Sysno.antt` (320 modeled `Sysno` constructors) against `/usr/include/aarch64-linux-gnu/asm/unistd.h` + `/usr/include/asm-generic/unistd.h` (and Linux 6.18 `scripts/syscall.tbl` linked by `arch/arm64/tools/syscall_64.tbl`):

- **Unified numbering (35 calls unchanged):** Post-Linux 5.1 syscalls **424–469** (`pidfd_send_signal` through `file_setattr`, including Linux 6.10–6.18 additions `mseal` 462, `setxattrat` 463, `getxattrat` 464, `listxattrat` 465, `removexattrat` 466, `open_tree_attr` 467, `file_getattr` 468, `file_setattr` 469) share identical numbers on x86-64 and AArch64. `NR_syscalls = 470` is unchanged for Linux 6.18.
- **Renumbered (249 calls):** All syscalls below 424 use `asm-generic/unistd.h` numbering (e.g., `read = 63`, `write = 64`, `openat = 56`, `close = 57`, `mmap = 222`, `brk = 214`, `clone = 220`, `execve = 221`, `exit = 93`, `exit_group = 94`, `rt_sigaction = 134`, `rt_sigprocmask = 135`, `rt_sigreturn = 139`, `restart_syscall = 128`, `futex = 98`, `fstat = 80`, `newfstatat = 79` (`__NR3264_fstatat`), `getrlimit = 163`, `setrlimit = 164`, `renameat = 38`, `rseq = 293`, `membarrier = 283`). Note `/usr/include/aarch64-linux-gnu/asm/unistd.h` enables `__ARCH_WANT_RENAMEAT`, `__ARCH_WANT_NEW_STAT`, `__ARCH_WANT_SET_GET_RLIMIT`, `__ARCH_WANT_SYS_CLONE3`, `__ARCH_WANT_MEMFD_SECRET`.
- **Dropped legacy / x86-only syscalls (36 calls):** Not present in AArch64's table at all:
  - File/path legacy (20): `open_`, `stat`, `lstat`, `access`, `creat`, `rename`, `mkdir`, `rmdir`, `link`, `unlink`, `symlink`, `readlink`, `chmod`, `chown`, `lchown`, `utime`, `utimes`, `futimesat`, `mknod`, `getdents`.
  - Polling/descriptor legacy (9): `poll`, `select`, `pipe`, `dup2`, `epoll_create`, `epoll_wait`, `inotify_init`, `signalfd`, `eventfd`.
  - Process/signal/time/arch legacy (7): `fork`, `vfork`, `pause`, `alarm`, `getpgrp`, `time`, `arch_prctl`.
  - Total dropped: **36** of the 320 `X86User` calls → **284** `Sysno` constructors remain in `AArch64User/Abi/Sysno.antt`.
- **Unassigned/x32/probe ranges (`Linux/Kernel.antt:82-89`, `Abi/Sysno.antt:385-396`):**
  - `X32_SYSCALL_BIT` (`2^30`) and the 548 x32 range do **not** exist on AArch64.
  - `Sysno.probes` (`[335, 336]` for x86 `uretprobe`/`uprobe`) does **not** exist on AArch64 (also removes the `Sysno.probes` special case in `Linux/Seccomp.antt:109`).
  - `Sysno.unimplemented` and the gap `295..423` (vs x86's `337..423`) must be recomputed from Linux 6.18's `arch/arm64/tools/syscall_64.tbl` (the highest pre-424 generic syscall is `rseq = 293`, `kexec_file_load = 294`, plus arch-private range `244..259` where AArch64 assigns nothing in native 64-bit mode, and unimplemented generic slots like `25`/`26`/`42`/`107`–`114`? — verify exact gaps against Linux 6.18 `scripts/syscall.tbl` during #12).
- **Synthetic `select` probe in `External/Special.antt:200-205`:** `pselect6` currently emits a synthetic `external i Sysno.select ...` count probe; on AArch64 without `Sysno.select`, `Special.antt` must redirect that probe to `Sysno.pselect6` (or a dedicated count request).

### 3. ELF Loading, Virtual Address Space Limits, and Initial Stack/Registers

| Aspect | `X86User` (x86-64) | `AArch64User` (AArch64 Linux 6.18) | Primary Sources |
|---|---|---|---|
| **ELF machine (`e_machine`)** | `EM_X86_64 = 62` (`Abi/ElfNumbers.antt:14`, `Abi/Elf.antt:167`) | `EM_AARCH64 = 183` (`/usr/include/linux/elf-em.h`, `arch/arm64/include/asm/elf.h`) | `X86User/Abi/ElfNumbers.antt:13-14`; `/usr/include/linux/elf-em.h` |
| **Platform string (`AT_PLATFORM`)** | `"x86_64"` (6 bytes + NUL = 7 bytes; `randomAddr = stringsAddr / 16 * 16 - 23`, `Exec/Stack.antt:28`, `Execve/Stack.antt:67-68`, `Execve/Loaded.antt:109,165`) | `"aarch64"` (7 bytes + NUL = 8 bytes; `randomAddr = stringsAddr / 16 * 16 - 24`, `Launch-aboveRsp` constant `23 → 24`). Verified live: `AT_PLATFORM = b'aarch64'` | `X86User/Linux/Execve/Stack.antt:67-68`; `arch/arm64/include/asm/elf.h`; live `/proc/self/auxv` |
| **VA space & paging width (`Abi/Limits.antt`, `Mm/Pages.antt`)** | 4-level 47-bit (`userPages = 2^35`, `taskSize = 2^47 - 4096`) and optional 5-level `la57` 56-bit (`maxPages = 2^44`) | Standard 4 KiB-page Linux AArch64 uses **48-bit** default VA (`VA_BITS_MIN = 48`, `DEFAULT_MAP_WINDOW_64 = 2^48`, `userPages = 2^36`) and optional **52-bit** LPA2 (`VA_BITS = 52`, `maxPages = 2^40`). (39-bit configs exist for embedded kernels, not standard server Linux 6.18.) Replace `Boot.la57` with `Boot.va52` (or `vaBits`). | `X86User/Abi/Limits.antt:8-17`; `arch/arm64/include/asm/processor.h`; live `/proc/self/maps` (`0xe60e7794d000`) |
| **`ELF_ET_DYN_BASE` & `TASK_UNMAPPED_BASE`** | `ELF_ET_DYN_BASE = 0x555555554000` (`2/3` of 47-bit); `TASK_UNMAPPED_BASE = 0x2AAAAAAAB000` (`1/3` of 47-bit) (`Abi/Limits.antt:19-24`) | `ELF_ET_DYN_BASE = 2 * DEFAULT_MAP_WINDOW_64 / 3` (`0xAAAAAAAAA000` for 48-bit); **`TASK_UNMAPPED_BASE = PAGE_ALIGN(TASK_SIZE / 4)`** (`0x400000000000` for 48-bit — note **1/4**, not 1/3!) | `X86User/Abi/Limits.antt:19-24`; `arch/arm64/include/asm/elf.h`; `arch/arm64/include/asm/processor.h` |
| **ASLR bounds (`Abi/Limits.antt`)** | `ARCH_MMAP_RND_BITS_MAX = 32`; `stackShift = 0x3FFFFF * 4096` (22 bits); `stackJitter = 8192`; `brkShift = 2^30` | `ARCH_MMAP_RND_BITS_MAX = 33` (48-bit VA, 4 KiB pages, `arch/arm64/Kconfig`); `STACK_RND_MASK = 0x3FFFF` → `stackShift = 0x3FFFF * 4096` (18 bits = 1 GiB, `arch/arm64/include/asm/elf.h`); `arch_align_stack` subtracts `< PAGE_SIZE` (`stackJitter = 4096`); `arch_randomize_brk` uses `SZ_1G` (1 GiB, `brkShift = 2^30` on 64-bit) | `X86User/Abi/Limits.antt:30-49`; `arch/arm64/Kconfig`; `arch/arm64/include/asm/elf.h`; `arch/arm64/kernel/process.c` |
| **`vsyscall` page & `MAP_32BIT`** | `Mm/Pages.antt:285` exempts `page != 0xFFFFFFFFFF600`; `Mm/Mmap.antt:232-243` & `Mm/Placement.antt` handle `MAP_32BIT` (`0x40`) | **Neither exists on AArch64.** Remove `0xFFFFFFFFFF600` exemption and `MAP_32BIT` placement branch | `X86User/Linux/Mm/Pages.antt:285`; `X86User/Linux/Mm/Mmap.antt:232-243`; `/usr/include/aarch64-linux-gnu/asm/mman.h` |
| **Auxv host coupling (`Execve/Loaded.antt:119-121`)** | `Launch-auxvOn` forces bit 1 of `AT_HWCAP2` to `boot.fsgsbase`; `auxvEntries = 28` | No `fsgsbase` bit; `AT_HWCAP` / `AT_HWCAP2` reflect ARMv8.2-A + LSE + FP/AdvSIMD (`HWCAP_FP`, `HWCAP_ASIMD`, `HWCAP_ATOMICS`, etc. in `/usr/include/aarch64-linux-gnu/asm/hwcap.h`). `AT_VECTOR_SIZE_ARCH = 2` (`/usr/include/aarch64-linux-gnu/asm/auxvec.h`: `AT_SYSINFO_EHDR`, `AT_MINSIGSTKSZ`) | `X86User/Linux/Execve/Loaded.antt:119-121`; `/usr/include/aarch64-linux-gnu/asm/{auxvec,hwcap}.h` |
| **Initial `EntryRegs` (`Execve/Loaded.antt:195-209`, `Exec/Load.antt:218-237`)** | `rip = entry`, `rsp = sp`, other GPRs = 0, `flags = 0`, `systemFlags = X86_EFLAGS_IF`, `cs = USER_CS`, `ss = USER_DS`, null `ds/es/fs/gs` w/ base 0, `x87/mxcsr/vec/mask/tiles/pkru` zero/initial | `pc = entry`, `sp = sp`, `x0..x30 = 0`, `pstate = PSR_MODE_EL0t (0)` (NZCV = 0), `v0..v31 = 0`, `fpcr = 0`, `fpsr = 0`, `tpidr_el0 = 0` (`start_thread` in `arch/arm64/kernel/process.c`). Drop `USER_CS`, `USER_DS`, `X86_EFLAGS_IF` from `Abi/ElfNumbers.antt` | `X86User/Linux/Execve/Loaded.antt:195-209`; `X86User/Exec/Load.antt:218-237`; Linux `arch/arm64/kernel/process.c` |

### 4. Signal Frames, `rt_sigreturn`, and Fault-to-Signal Mapping

#### 4.1 `rt_sigframe` Layout (`Abi/Sigframe.antt`, `Abi/Signal.antt`, `Linux/Signal/Frame.antt`)

On x86-64, `rt_sigframe` begins with an 8-byte `pretcode` (`sa_restorer`), followed by `ucontext` (`gregs`, `rip`, `eflags`, `segments`, `err`, `trapno`, `oldmask`, `cr2`, `fpstate` pointer to variable-sized XSAVE area), then `siginfo_t`, with a 128-byte red zone below `rsp` (`X86User/Abi/Sigframe.antt`, `X86User/Linux/Signal/Frame.antt:200-343`).

On AArch64 (`arch/arm64/kernel/signal.c`, `/usr/include/aarch64-linux-gnu/asm/ucontext.h`, `/usr/include/aarch64-linux-gnu/asm/sigcontext.h`, all verified via `gcc` on local AArch64 headers):

- **No red zone:** AArch64 has **0-byte** red zone below `sp` (unlike x86-64's 128-byte `redZone`).
- **Frame layout (`struct rt_sigframe`, 16-byte aligned, followed by 16-byte `frame_record` `{fp, lr}`):**
  - Offset `0..127`: `struct siginfo info` (128 bytes)
  - Offset `128..4687`: `struct ucontext uc` (4,560 bytes):
    - `uc + 0`: `uc_flags` (8 bytes)
    - `uc + 8`: `uc_link` (8 bytes, `0`)
    - `uc + 16`: `uc_stack` (`stack_t`, 24 bytes: `ss_sp`, `ss_flags`, `ss_size`)
    - `uc + 40`: `uc_sigmask` (8 bytes active `sigset_t`, followed by 120 bytes `__unused` + 8 bytes alignment padding to 16-byte boundary)
    - `uc + 176`: `struct sigcontext uc_mcontext` (4,384 bytes):
      - `mcontext + 0` (`uc + 176`): `fault_address` (8 bytes; `FAR_EL1` on data/instruction aborts)
      - `mcontext + 8` (`uc + 184`): `regs[31]` (`x0..x30`, 248 bytes)
      - `mcontext + 256` (`uc + 432`): `sp` (8 bytes)
      - `mcontext + 264` (`uc + 440`): `pc` (8 bytes)
      - `mcontext + 272` (`uc + 448`): `pstate` (8 bytes; user-visible NZCV + mode/mask checks)
      - `mcontext + 288` (`uc + 464`): `__reserved[4096]` (16-byte aligned extensible record list of `struct _aarch64_ctx { u32 magic; u32 size; }`):
        - `struct fpsimd_context` (`FPSIMD_MAGIC = 0x46508001`, size `0x210` = **528 bytes**: 8B header, 4B `fpsr`, 4B `fpcr`, 512B `vregs[32]` × 128-bit)
        - Optional `struct esr_context` (`ESR_MAGIC = 0x45535201`, size `0x10` = **16 bytes**: 8B header, 8B `esr`) on synchronous faults
        - Terminator `struct _aarch64_ctx { 0, 0 }` (16 bytes reserved slot)
  - Note: Under the ARMv8.2-A baseline (ADR `0001-003`, no SVE/SME/GCS), all context records fit inside `__reserved[4096]` — **no `extra_context` or variable-size XSAVE machinery (`xsaveSize`, `savedXsave`, `tileGrant`, `FP_XSTATE_MAGIC1/2`, `fregsBytes`) is needed!**
- **Handler entry registers (`setup_rt_frame`):**
  - `sp = frame` (16-byte aligned; pointing to `rt_sigframe`, NOT shifted by a popped `pretcode`)
  - `pc = a.handler`
  - `x0 = g.signo`, `x1 = frame` (`&rt_sigframe.info`), `x2 = frame + 128` (`&rt_sigframe.uc`)
  - `x29 = frame + sizeof(rt_sigframe)` (frame record pointer)
  - **`x30` (LR) = `if has a.flags SA_RESTORER then a.restorer else vdso_rt_sigreturn`** (and `findsRoom` does NOT fail when `SA_RESTORER` is unset—unless no vDSO trampoline is mapped and `SA_RESTORER` is unset!).
  - `pstate`: NZCV cleared (or preserved per kernel `PSR_MODE_EL0t`), `SS` cleared; FP/SIMD state reset for handler (or `fpsr`/`fpcr` cleared; check Linux 6.18 `fpsimd_signal_preserve_current_state` in `arch/arm64/kernel/fpsimd.c` during #12).
- **`rt_sigreturn`:** Does NOT subtract 8 from `sp` (unlike x86-64 where `ret` popped `pretcode`); reads `rt_sigframe` directly from `sp`, restores `x0..x30`, `sp`, `pc`, `pstate` (validating EL0t mode and user address), `uc_sigmask`, `uc_stack`, and walks `__reserved` for `FPSIMD_MAGIC` to restore `fpsr`, `fpcr`, `v0..v31`.
- **`MINSIGSTKSZ`:** Changes from `2048` (`Abi/Signal.antt:209`) to **`5120`** (`/usr/include/aarch64-linux-gnu/asm/signal.h`); live `AT_MINSIGSTKSZ` for baseline FP/SIMD is **4720** bytes (verified on live kernel 6.17).

#### 4.2 Fault-to-Signal Mapping (`Linux/Kernel.antt:195-217`, `Linux/Signal/Fault.antt`)

Every constructor of `X86.State.Interrupt.Exception` is replaced by AArch64 EL0 synchronous exceptions (`ESR_EL1.EC` + `ISS` + `FAR_EL1`):

| AArch64 EL0 Exception | Linux 6.18 Signal & `si_code` | `fault_address` / `si_addr` | Notes vs. `X86User/Linux/Signal/Fault.antt` |
|---|---|---|---|
| **Data Abort / Instruction Abort** (translation, permission, access flag) | Page fault handling (`faultIn`, `faultBelowStack`, `lazyFree`, `runVdso`, or `SIGSEGV` `SEGV_MAPERR`/`SEGV_ACCERR`, or `SIGBUS` `BUS_ADRERR` past EOF) | `FAR_EL1` (`la`) | Replaces x86 `#PF` + `CR2` + PF error code (`KernelChoice.faultCode` → `esr_context` ISS/DFSC/IFSC) |
| **Alignment Fault** (`DFSC = 0x21`, e.g., unaligned atomic/exclusive or `SP` alignment fault `EC = 0x26` / `PC` alignment fault `EC = 0x22`) | `SIGBUS` / `BUS_ADRALN` | `FAR_EL1` (or `pc`/`sp`) | Replaces x86 `#AC` (`alignmentCheck`, gated on `ac` flag); on AArch64 SP alignment check (`SCTLR_EL1.SA0 = 1`) and unaligned exclusives/atomics always trap |
| **Unknown / Illegal Instruction** (`EC = 0x00`, undefined encoding, trapped system instruction / MSR / MRS / HVC / SMC) | `SIGILL` / `ILL_ILLOPC` | `pc` | Replaces x86 `#UD` (`invalidOpcode`) and `#GP` (no UMIP emulation, no segment/privilege `#GP`) |
| **`BRK #imm`** (`EC = 0x3C`) | `SIGTRAP` / `TRAP_BRKPT` (1) (unlike x86 `INT3` which advances `rip` and uses `SI_KERNEL`, AArch64 `BRK` leaves `pc` at `BRK`!) | `pc` | Replaces x86 `breakpoint` IDT gate emulation (`readsBreakpointGate`) |
| **Software Step** (`EC = 0x32`, if modeled) | `SIGTRAP` / `TRAP_TRACE` | `pc` | Replaces x86 `#DB` singleStep |
| **FP Exceptions** (`EC = 0x2C`, trapped FP) | `SIGFPE` (`FPE_FLTINV`/`DIV`/`OVF`/`UND`/`RES`) | `pc` | ARMv8.2-A standard hardware typically has untrapped FP (`FPCR` trap enable bits RAZ/WI); integer division `SDIV`/`UDIV` by zero returns 0 and **never raises `SIGFPE`/`FPE_INTDIV`**! |
| **Dropped x86-only faults** | — | — | Drop `divideError` (`#DE`), `stackFault` (`#SS`), `generalProtection` (`#GP` + `demandNotEmulated` UMIP), `x87Error` (`#MF`), `xfd` (`tileFault`) |

### 5. vDSO (`Abi/Vdso.antt`, `Linux/Vdso.antt`, `Linux/Host.antt`, `Linux/Settings.antt`)

Verified directly against live AArch64 Linux 6.17 (`readelf -WDs` on `[vdso]` and `ctypes` call to `__kernel_getrandom`) and Linux 6.18 `arch/arm64/kernel/vdso/vdso.lds.S`:

- **Symbol prefix & export list (`Abi/Vdso.antt`):**
  - Prefix is **`"__kernel_"`** (not `"__vdso_"`).
  - Exported functions (5): `__kernel_clock_gettime`, `__kernel_clock_getres`, `__kernel_gettimeofday`, **`__kernel_getrandom`**, and **`__kernel_rt_sigreturn`**.
  - **Not exported on AArch64:** `time` and `getcpu` (drop from `vdsoNames`, `vdsoBuffers`, `vdsoBody`, `demandUnfiltered`, and `Host.clocks`).
  - Note: `__kernel_rt_sigreturn` is the 8-byte trampoline (`mov x8, #139; svc #0`) used as default handler return address — unlike the other 4 vDSO functions, entering it simply invokes `rt_sigreturn` directly (no `vdsoStack`, no `vdsoInterrupted` snapshot, no AAPCS64 clobber).
- **Calling convention & stack (`Linux/Vdso.antt`):**
  - Arguments in `x0..x4` (replacing `rdi, rsi, rdx, rcx, r8`); return value in `x0` (replacing `rax`).
  - Return address is in **`x30` (LR)** — NOT pushed on the stack! `vdsoReturn` sets `pc = x30` and does **not** increment `sp` by 8 (nor does `enterVdso` read `rip` from `[rsp]`).
  - No 128-byte red zone (`vdsoSnapshot` drops `redZone`).
  - Caller-saved / clobbered registers on return: `x0..x18`, `NZCV` (no `DF` flag; drop `u.flags.df || u.systemFlags.tf || u.systemFlags.ac` check), `v0..v7`, upper 64 bits of `v8..v15`, `v16..v31`. Callee-saved (`keepCalleeSaved`): `x19..x29` (plus `x30` before return, `sp`, low 64 bits of `v8..v15`). No `apxGprs`.
  - `__kernel_getrandom`: `seedBytes = 144`, `mmap_prot = PROT_READ | PROT_WRITE (0x3)`, `mmap_flags = MAP_DROPPABLE | MAP_ANONYMOUS (0x28)` — **identical** to x86-64 (verified live on AArch64 6.17), with `opaque_state` in `x3` and `opaque_len` (`144` or `~0UL`) in `x4`, and vector clobber covering AAPCS64 caller-saved NEON registers (`v0..v7`, `v16..v31`, upper half of `v8..v15`) instead of `XMM0..XMM9`.
- **Clock dependency (`Linux/Host.antt:62-70`):** `Host.clocks` checks user access to `CNTVCT_EL0` (`CNTKCTL_EL1.EL0VCTEN` in `UserConfig`, replacing `h.rdtsc`), and without it only `getrandom` (and `rt_sigreturn`) may be listed.
- **vvar pages (`Linux/Settings.antt`):** Live AArch64 Linux maps 4 `[vvar]` pages below `[vdso]` (fits within `vvar = 6` default).

### 6. `UserConfig`, `UserMode`, `Modelled`, `Host`, and `SampleSource`

This is the core architectural seam between the EL0 **A64** **Instruction Tree** model (`AArch64`) and the **User Machine** (`AArch64User`):

- **`Machine/UserConfig.antt` (Rewrite):**
  - Replaces x86 `Config`, `CpuModel` CPUID leaves, `osxsave`, `rdtsc`, `fsgsbase`, `busLockDetect`, `la57`, `lass`, `linuxGdt`, `xcr0`, `fixedMsr` with AArch64 equivalents for ARMv8.2-A + LSE + FP/AdvSIMD (ADR `0001-003`):
    - `lastCore : Nat`, `cfg : Config (suc lastCore)` (homogeneity over EL0-visible ID registers / `MIDR_EL1` / `CTR_EL0` / `DCZID_EL0` / `ID_AA64ISAR0_EL1` etc. as exposed via Linux's emulated `MRS` trap or **Profile**).
    - `va52 : Bool` (48-bit vs 52-bit VA space, replacing `la57`).
    - `cntvct : Bool` (`CNTKCTL_EL1.EL0VCTEN`, user counter access, replacing `rdtsc`).
    - `dczvaBlockSize : Nat` (`DCZID_EL0.BS`, for `DC ZVA` if modeled in EL0).
    - `fixedSysReg` (optional pinned values for EL0-readable system registers like `CTR_EL0`, `DCZID_EL0`, `CNTFRQ_EL0`, replacing `fixedMsr`).
  - `UserMode h r`: replaces `cpl = ring3`, `CR0`, `CR4`, `EFER`, `XCR0`, `XFD`, `IDTR`, `GDTR`, `LSTAR`, `DR7`, `CET`, `FRED`, `UINTR`, `Virt` with:
    - Exception level EL0 (`PSTATE.EL = 0`, `SP_EL0` active),
    - `SCTLR_EL1` user-relevant bits (little-endian `E0E = 0`, SP alignment check `SA0 = 1`, `UCI = 1` for cache maintenance, `UCT = 1` for `CTR_EL0`, `DZE = 1` for `DC ZVA`, alignment `A = 0` for normal loads/stores),
    - `CPACR_EL1.FPEN = 0b11` (FP/AdvSIMD enabled at EL0),
    - `CNTKCTL_EL1.EL0VCTEN = h.cntvct`,
    - `TCR_EL1` VA width (`48` or `52`), `TBI0 = 0` (tagged pointers off in baseline, matching `noPointerMasking`),
    - No hardware breakpoints/watchpoints/single-step active (`MDSCR_EL1.KDE/MDE/SS = 0`).
  - Drops `ThreadMode`'s `hasTiles` parameter (and `Kernel.hasTiles` in `Machine/Kernel.antt:73` and `KernelTask.hasTiles` in `Linux/State.antt:129`).
- **`Machine/Modelled.antt` (Rewrite):**
  - `PrivilegedUnchanged`: keeps EL1 system registers unchanged and `PSTATE.EL = EL0` (replaces `cs`/`ss`/`nullDataSegments`/`vm`/`ie`/`iopl`/`fsgsbase`/`RestoreKept`).
  - `Req-Modelled`: adapts to AArch64 `Req` constructors (user translation, non-canonical / upper-half VA check replacing `Segmentation.canonical` + `pkru`, `fetch`/`store`/`rmw` permission checks, `load`/`fence`/`choice`/`any`, `platform` requests for `CNTVCT_EL0` / optional `RNDR`; drops `readApic`/`writeApic`/`virt`/`changeTlb`/`IntelMsr.featureControl`/`Access-isShadow`).
  - `CommitsInModel`: `true` → `PrivilegedUnchanged`, `false` → `SvcEntry` (replacing `SyscallEntry`, checking `SVC #0` transition with `ELR_EL1 = saved.pc + 4`).
  - Drops `Req-isEmulatedAccess` for `readsBreakpointGate` / `readsUserCodeEntry` (only `PageRange.contains x.vdso` / `lazyFree` / `triesToGrow` remain `Unpromised.emulated` in `Linux/Kernel.antt:223-233`).
- **`Machine/Interface.antt` & `Machine/Step.antt` (Targeted Adaptation):**
  - `SampleSource`: `tsc` → `counter` (`CNTVCT_EL0` / `CNTPCT_EL0`), `random` (if `FEAT_RNG` `RNDR`/`RNDRRS` is included, or kept for future extension; `SampleSource` is already abstract!).
  - `Step.antt`: `UserStep.syscall` uses `svcContext` (no `rcx`/`r11` undo needed — just `pc = saved.pc + 4`!); `KernelStep.copyOut` / `enqueueAll` / `dropPrefetched` / `Memory` interact with AArch64's memory model (**Profile** & **Choice** from `AArch64`, notably weaker than x86-TSO — `drain`, `Memory.fenced`, and `Memory.Serve` must match `AArch64`'s memory automaton!).
- **`Exec/PlainHost.antt`, `Exec/SystemRegs.antt`, `Proofs/ValidHost.antt`, `Proofs/Plain.antt` (Rewrite):**
  - `PlainHost` constructs a concrete ARMv8.2-A + LSE + FP/AdvSIMD host (no Intel/AMD vendor split, no CPUID leaves, no AMD Family 15h exclusion in `Host.Valid`).
  - `SystemRegs` constructs one valid EL0 `SystemRegs` snapshot for the interpreter.
  - `ValidHostExists` in `Theorems.antt:36-47` replaces `[avx, avx2, fma, f16c, bmi1, bmi2]` and `osxsave && xcr0.avx` with the ARMv8.2-A + LSE + FP/AdvSIMD feature set!

### 7. Subtle UAPI Constants, Struct Sizes, and `prctl` Divergences

Verified by compiling a C probe against `/usr/include/aarch64-linux-gnu/asm/` and `/usr/include/asm-generic/` on this AArch64 Linux host:

| Item | x86-64 (`X86User`) | AArch64 Linux 6.18 | Files Affected |
|---|---|---|---|
| `AUDIT_ARCH_*` | `AUDIT_ARCH_X86_64 = 0xC000003E` | `AUDIT_ARCH_AARCH64 = 0xC00000B7` (`EM_AARCH64 \| 64BIT \| LE`) | `Abi/Bpf.antt:98`, `Linux/Seccomp.antt:56,193` |
| `O_DIRECTORY` / `O_NOFOLLOW` / `O_DIRECT` / `O_LARGEFILE` | `0x10000` / `0x20000` / `0x4000` / `0x8000` | `0x4000` / `0x8000` / **`0x10000`** / `0x20000` | `Abi/Commands.antt:1264` (`O_DIRECT`) |
| `SETFL_MASK` | `0x44C00` (`O_APPEND\|O_NONBLOCK\|O_DIRECT\|O_NOATIME`) | **`0x50C00`** | `Abi/Commands.antt:1267` |
| `WILL_CREATE` (`O_CREAT \| __O_TMPFILE`) | `0x400040` | `0x400040` (**unchanged**, since `__O_TMPFILE = 0x400000`, `O_CREAT = 0x40`; note `O_TMPFILE` itself is `0x404000` vs `0x410000`) | `Abi/Flags.antt:459` (unchanged) |
| `struct stat` size | `144` bytes | **`128` bytes** (`asm-generic/stat.h`) | `Linux/External/Rows.antt:413,415` (`fstat`, `newfstatat`) |
| `struct epoll_event` size & `data` offset | `12` bytes packed, `data` @ offset `4` | **`16` bytes unpacked**, `data` @ **offset `8`** (`linux/eventpoll.h`) | `Linux/External/Rows.antt:506-517`, `External/OpenFiles.antt:255,301-303`, `External/Replies.antt:171` |
| `struct semid64_ds` size | `104` bytes | **`88` bytes** (`asm-generic/sembuf.h`) | `Linux/External/Rows.antt:980-983` (`semctl`) |
| Other UAPI struct sizes | `shmid64_ds`=112, `msqid64_ds`=120, `statfs`=120, `rusage`=144, `shminfo`=72, `shm_info`=48, `seminfo`=40, `msginfo`=32, `sysinfo`=112, `siginfo_t`=128, `flock`=32, `rlimit`=16, `timex`=208, `mq_attr`=64, `statx`=256, `sched_attr`=56, `seccomp_data`=64, `rseq`=32, `utsname`=390, `tms`=32, `pollfd`=8, `iovec`=16, `msghdr`=56, `cmsghdr`=16, `sigaction`=32, `stack_t`=24, `termios`=36, `termios2`=44 | **All identical on AArch64** (verified via `gcc` on local headers) | No size changes needed |
| `PROT_BTI` / `PROT_MTE` | N/A | `PROT_BTI = 0x10`, `PROT_MTE = 0x20` (`mprotect`/`mmap` reject or leave unmodelled on ARMv8.2-A baseline) | `Abi/Flags.antt`, `Linux/Mm/Mprotect.antt` |
| `prctl` `foreignPrctls` | Includes ARM64 options `50,51` (`PR_SVE_*`), `54,60,61` (`PR_PAC_*`), `55,56` (`PR_*_TAGGED_ADDR_CTRL`), `63,64` (`PR_SME_*`), `74,75,76` (`PR_*_SHADOW_STACK_STATUS`); allows x86 `PR_GET_TSC (25)` | Flip: **`25, 26` (`PR_GET_TSC`/`PR_SET_TSC`) become foreign** (`EINVAL`); ARM64 options `50,51,54,55,56,60,61,63,64,74,75,76` are **not** foreign (must either return `EINVAL` when hardware feature is absent or be explicitly unmodelled / routed to world) | `Abi/Commands.antt:1254-1255`, `Linux/Prctl.antt:45-50`, `Linux/External/Rows.antt:899` |
| `LEGACY_MAP_MASK` | `0x7C07F9F3` | Verify against Linux 6.18 `include/linux/mman.h` `LEGACY_MAP_MASK` (no `MAP_32BIT = 0x40` on AArch64, so bit `0x40` is absent from `LEGACY_MAP_MASK` on arm64!) | `Abi/Flags.antt:83`, `Linux/Mm/Mmap.antt` |

### 8. Theorem Surface, Proof Architecture, and `CLAIM.md`/`COVERAGE.md` Deltas

- **Headline theorems (`X86User/Correct.antt`, `X86User/EqUpToRest.antt`, `X86User/Theorems.antt`):**
  - `Correct`, `Start`, `FairRunExists`, `AnswerExists`, `UserInterpreterExact`, `StartExists`, and `SubsetSuffices` keep the **exact same statement shapes** (replacing `X86` types `Isa`, `InstrSet`, `Regs`, `Instr` with `AArch64` equivalents).
  - `ValidHostExists` (`Theorems.antt:36-47`) updates its feature-support conjunct from `[avx, avx2, fma, f16c, bmi1, bmi2]` and `osxsave && xcr0.avx` to ARMv8.2-A + LSE + FP/AdvSIMD features.
- **Proof modules (`X86User/Proofs/`, 15 files, 7,103 LOC):**
  - **Mechanical port (6 files):** `Lent.antt`, `Proved.antt`, `Reach.antt`, `Threads.antt`, `Tidy.antt`, `Lib.antt`. (`Basics.antt`, 674 LOC, is Lean-library compatibility lemmas — per ADR `0001-001` much of it is replaced by AnTT's native `std`/`native` libraries.)
  - **Targeted adaptation (6 files):** `Load.antt` (2,121 LOC — largest proof file; adapts VA/ASLR bounds, `EntryRegs`, `"aarch64"` offset `-24`, `EM_AARCH64`, drops `xsaveSize`/`fsgsbase`), `Fair.antt` (727 LOC — adapts `Memory.ordered` / AArch64 memory draining and `UserStep.syscall` / `start`), `Interp.antt` (589 LOC — adapts `UserOracle`/`UserStep` cases), `Subset.antt` (538 LOC — adapts `CommitsInModel`/`Req-Modelled`), `Stack.antt` (67 LOC — `"aarch64"` 8-byte length), `Unfold.antt` (1,489 LOC — updated symbol list for `AArch64User`).
  - **Rewrite (2 files):** `ValidHost.antt` (132 LOC — proves ARMv8.2-A `plainHost` valid) and `Plain.antt` (23 LOC — proves EL0 `UserMode` runs the plain A64 instruction cycle).
- **`CLAIM.md` / `COVERAGE.md` deltas:**
  - Replace x86 chip assumptions (L1–L7, L9–L10: CPUID, AMD page-walk reordering, INVLPGB/TLBSYNC, GDT descriptors 5/6, FRED, XSAVE/PKRU/AMX, RDTSC/RDRAND, x86-TSO non-temporal stores, `vsyscall`, UMIP, INT3/IRET) with AArch64 EL0 Linux 6.18 assumptions (ARMv8-A memory model, `ISB`/`IC IVAU`/`DC CVAU` I-cache coherence vs `membarrier(SYNC_CORE)`, `CNTVCT_EL0`, no `vsyscall`, `SVC #0` + `ERET`, `BRK`, `TPIDR_EL0`, no SVE/SME/PAC/MTE/BTI/GCS in baseline per ADR `0001-003`).

---

## Complete File-by-File Inventory (All 117 Files)

### Top-Level (`X86User/`, 4 files, 168 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Correct.antt` | 37 | T3 Mechanical | `Start` and `Correct`; rename `X86`/`X86User` imports only |
| `X86User/EqUpToRest.antt` | 25 | T3 Mechanical | `Thread-EqUpToRest`, `UserMachine-EqUpToRest`, `Closed-EqUpToRest` |
| `X86User/Lib.antt` | 10 | T3 Mechanical | Module re-exports |
| `X86User/Theorems.antt` | 96 | T2 Targeted | Update `ValidHostExists` features from AVX2/BMI2 to ARMv8.2-A + LSE + FP/AdvSIMD; all other 5 theorem shapes unchanged |

### ABI (`X86User/Abi/`, 13 files, 3,471 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Abi/Bpf.antt` | 119 | T2 Targeted | Replace `AUDIT_ARCH_X86_64 = 0xC000003E` with `AUDIT_ARCH_AARCH64 = 0xC00000B7` |
| `X86User/Abi/Commands.antt` | 1,307 | T2 Targeted | `O_DIRECT` `0x4000 → 0x10000`, `SETFL_MASK` `0x44C00 → 0x50C00`; flip `foreignPrctls` (`PR_GET_TSC`/`PR_SET_TSC` foreign; remove ARM64 `PR_SVE_*`/`PR_PAC_*`/`PR_*_TAGGED_ADDR_CTRL`/`PR_SME_*`/`PR_*_SHADOW_STACK_STATUS` from foreign list) |
| `X86User/Abi/Elf.antt` | 441 | T2 Targeted | `EM_X86_64 → EM_AARCH64` in `isElf` (`Elf.antt:167`); verify `fitsWith`/`leavesRoom`/`skew` formulas against 48-bit `taskSize` and `TASK_UNMAPPED_BASE = taskSize/4` |
| `X86User/Abi/ElfNumbers.antt` | 144 | T2 Targeted | `EM_X86_64 = 62 → EM_AARCH64 = 183`; drop `USER_CS`, `USER_DS`, `X86_EFLAGS_IF`; all `ET_*`, `PT_*`, `DT_*`, `AT_*` values unchanged |
| `X86User/Abi/Errno.antt` | 106 | T3 Mechanical | All errno numbers (`asm-generic/errno-base.h` + `errno.h`) and `ERESTART*` identical on AArch64 |
| `X86User/Abi/Flags.antt` | 502 | T2 Targeted | Drop `MAP_32BIT`, `ARCH_*`, `XFEATURE_XTILE_DATA`, `archPrctlGroups`; add `PROT_BTI`/`PROT_MTE` (if checked/rejected); update `LEGACY_MAP_MASK` (without `MAP_32BIT`). All `CLONE_*`, `FUTEX_*`, `MADV_*`, `MEMBARRIER_*`, `RSEQ_*`, `WILL_CREATE` identical |
| `X86User/Abi/Lib.antt` | 14 | T3 Mechanical | Module re-exports |
| `X86User/Abi/Limits.antt` | 84 | T1 Rewrite | 48-bit/52-bit VA (`userPages = 2^36`, `maxPages = 2^40`, `taskSize = 2^48`), `ELF_ET_DYN_BASE = 2 * 2^48 / 3`, `TASK_UNMAPPED_BASE = 2^48 / 4`, `ARCH_MMAP_RND_BITS_MAX = 33`, `stackShift = 0x3FFFF * 4096`, `stackJitter = 4096`, `brkShift = 2^30`, `NR_syscalls = 470` |
| `X86User/Abi/Sigframe.antt` | 49 | T1 Rewrite | Replace x86 `rt_sigframe` offsets with AArch64 `rt_sigframe` (`info` @ 0, `uc` @ 128, `uc_stack` @ 144, `uc_sigmask` @ 168, `uc_mcontext` @ 304: `fault_address` @ 304, `regs[31]` @ 312, `sp` @ 560, `pc` @ 568, `pstate` @ 576, `__reserved` @ 592) |
| `X86User/Abi/Signal.antt` | 222 | T2 Targeted | `MINSIGSTKSZ` `2048 → 5120`; replace `FP_XSTATE_MAGIC1`/`FP_XSTATE_MAGIC2_SIZE`/`fregsBytes` with `FPSIMD_MAGIC = 0x46508001` & `ESR_MAGIC = 0x45535201`; add `TRAP_BRKPT = 1`; all signal numbers, `SI_*`, `SA_*`, `SS_*` identical |
| `X86User/Abi/Sysno.antt` | 396 | T1 Rewrite | Replace x86-64 table with Linux 6.18 AArch64 `asm-generic/unistd.h` / `syscall_64.tbl` (284 calls; drop 36 legacy calls, `X32_SYSCALL_BIT`, `probes`; recompute `unimplemented`) |
| `X86User/Abi/Vdso.antt` | 26 | T1 Rewrite | `vdsoPrefix = "__kernel_"`; `vdsoNames` = `clock_gettime`, `clock_getres`, `gettimeofday`, `getrandom`, `rt_sigreturn` (drop `time`, `getcpu`) |
| `X86User/Abi/Wait.antt` | 61 | T3 Mechanical | `P_ALL`/`P_PID`/`WNOHANG`/etc. identical on AArch64 |

### Machine Framework (`X86User/Machine/`, 15 files, 2,045 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Machine/AddressSpace.antt` | 102 | T3 Mechanical | Virtual-to-physical `Mapping`, `AddressSpace`, `Buffer`; drop `shadowRead`/`shadowWrite` arms if `AArch64` `AccessKind` omits them |
| `X86User/Machine/Closed.antt` | 46 | T3 Mechanical | `Closed` machine + **World** composition |
| `X86User/Machine/Entry.antt` | 99 | T1 Rewrite | Replace `SyscallEntry`/`syscallContext`/`clobber`/`nullDataSegments`/`readsBreakpointGate`/`readsUserCodeEntry` with `SvcEntry`/`svcContext` (`pc = saved.pc + 4`), EL0 `NothingPending`, trivial/empty `clobber` |
| `X86User/Machine/Interface.antt` | 52 | T2 Targeted | Rename `SampleSource.tsc → counter` (for `CNTVCT_EL0`); `Interface` & `Event` unchanged |
| `X86User/Machine/Kernel.antt` | 88 | T2 Targeted | Drop `hasTiles` field (or generalize); `Kernel`, `KernelEntry`, `Unpromised`, `NewImage` unchanged |
| `X86User/Machine/KernelOps.antt` | 26 | T3 Mechanical | Helpers over `KernelProg` |
| `X86User/Machine/KernelProg.antt` | 167 | T3 Mechanical | Free monad `KernelProg` / `KernelReq` over `UserRegs` |
| `X86User/Machine/Lib.antt` | 16 | T3 Mechanical | Module re-exports |
| `X86User/Machine/Modelled.antt` | 197 | T1 Rewrite | Replace `PrivilegedUnchanged`, `Req-Modelled`, `CommitsInModel` for AArch64 EL0 `Req` and `SvcEntry`; drop `Req-isEmulatedAccess` IDT/GDT gate check and `RestoreKept`; `UserMachine-Modelled` & `Closed-Modelled` unchanged |
| `X86User/Machine/Pins.antt` | 251 | T3 Mechanical | Buffer pinning & kernel/user race detection |
| `X86User/Machine/Properties.antt` | 108 | T3 Mechanical | `Closed-Fair`, `Reachable`, `Run`, `Defined`, `Partial`, `Total`, `Closed-Simulates` |
| `X86User/Machine/Step.antt` | 520 | T2 Targeted | Adapt `UserAnswer`/`UserStep` to AArch64 `Req`/`PlatformReq` (`CNTVCT_EL0`, optional `RNDR`, `readSysReg` replacing `readMsr`), `svcContext`, and AArch64 `Memory` operations (`isCopy`/`enqueueAll`/`dropPrefetched`) |
| `X86User/Machine/UserConfig.antt` | 194 | T1 Rewrite | Replace x86 `UserConfig`/`Valid`/`UserMode` with ARMv8.2-A + LSE + FP/AdvSIMD configuration (`va52`, `cntvct`, `fixedSysReg`, EL0 `SCTLR_EL1`/`CPACR_EL1`/`CNTKCTL_EL1`/`TCR_EL1`/`MDSCR_EL1`) |
| `X86User/Machine/UserMachine.antt` | 137 | T3 Mechanical | `Thread`, `UserMachine`, `Pins`, `CanStart`, `Serves` |
| `X86User/Machine/World.antt` | 42 | T3 Mechanical | **World** I/O automaton |

### Executable Loader & Interpreter (`X86User/Exec/`, 6 files, 957 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Exec/Interp.antt` | 401 | T2 Targeted | Adapt `answer`/`answerPlatform`/`Interp-execute` to AArch64 `Req`, `PlatformReq`, `svcContext`, and `Memory` |
| `X86User/Exec/Lib.antt` | 7 | T3 Mechanical | Module re-exports |
| `X86User/Exec/Load.antt` | 295 | T2 Targeted | Adapt `regs` (AArch64 `EntryRegs`: `sp`, `pc`, `pstate = 0`, zeroed `x0..x30`/`v0..v31`/`fpcr`/`fpsr`/`tpidr_el0`), `stack` (`Launch-auxvOn` without `fsgsbase`), `processImage` (drop `xsaveSize`, 48-bit VA constants) |
| `X86User/Exec/PlainHost.antt` | 127 | T1 Rewrite | Concrete ARMv8.2-A + LSE + FP/AdvSIMD `plainHost` (no Intel/AMD vendor or CPUID leaves) |
| `X86User/Exec/Stack.antt` | 63 | T2 Targeted | `randomAddr = stringsAddr / 16 * 16 - 24` (8-byte `"aarch64\0"` instead of 7-byte `"x86_64\0"`) |
| `X86User/Exec/SystemRegs.antt` | 64 | T1 Rewrite | One valid EL0 `AArch64.State.Regs.SystemRegs` snapshot |

### Linux Core (`X86User/Linux/`, 26 files, 6,402 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Linux/Attr.antt` | 93 | T3 Mechanical | UID/GID attribute tracking |
| `X86User/Linux/Bpf.antt` | 94 | T3 Mechanical | Classic BPF evaluator for seccomp |
| `X86User/Linux/Children.antt` | 93 | T3 Mechanical | Known child process tracking |
| `X86User/Linux/Choose.antt` | 10 | T3 Mechanical | Choice wrapper |
| `X86User/Linux/Descriptors.antt` | 497 | T3 Mechanical | FD table & concurrent FD call tracking |
| `X86User/Linux/Exit.antt` | 164 | T3 Mechanical | `exit`, `exit_group`, `set_tid_address`, `releaseThreadMemory` |
| `X86User/Linux/Fork.antt` | 550 | T2 Targeted | `clone`: set `tpidr_el0 = c.tls` (not `fs.base`), `x0 = 0`, `sp = sp`, drop `tiles`; replace `noteChange Sysno.fork` with `Sysno.clone` |
| `X86User/Linux/Futex.antt` | 758 | T3 Mechanical | Futex queues, bitsets, requeue, PI locks, `futex_waitv` |
| `X86User/Linux/Host.antt` | 70 | T1 Rewrite | `Host`, `boot` (`va52`, no `xfeatures`/`fsgsbase`), `Vdso-valid`, `Host.Valid` (drop AMD Family 15h check; check `cntvct` instead of `rdtsc`) |
| `X86User/Linux/Interface.antt` | 390 | T2 Targeted | Drop `Chance.resumeFlag`; adapt `KernelChoice.faultCode` for `esr_context` (if modeled); all `Request`, `Notice`, `WorldAction` unchanged |
| `X86User/Linux/Kernel.antt` | 267 | T2 Targeted | Rewrite `unassigned` (no x32, AArch64 gaps), `dispatch` (drop `arch_prctl`), `restartSyscall` (`x3` timeout, `x8` number), `fault` (AArch64 exceptions), `unpromised` (drop IDT/GDT gate check); drop `iret` and `hasTiles` |
| `X86User/Linux/Lib.antt` | 31 | T3 Mechanical | Module re-exports |
| `X86User/Linux/Membarrier.antt` | 80 | T3 Mechanical | `membarrier` commands (`flushCode` maps cleanly to AArch64 I-cache / prefetched code drop) |
| `X86User/Linux/Monad.antt` | 249 | T2 Targeted | `callNumber` reads `x8` (not `rax`), `syscallArgs` reads `[x0, x1, x2, x3, x4, x5]` (not `[rdi, rsi, rdx, r10, r8, r9]`) |
| `X86User/Linux/Prctl.antt` | 156 | T2 Targeted | Drop entire `arch_prctl` section (`requestTiles`, `archPrctlGet`, `archPrctl`, `State-altStacksHold`); update `foreignOption` for AArch64 `prctl` options |
| `X86User/Linux/Return.antt` | 332 | T2 Targeted | `clobberOnReturn` (no 896-bit x86 clobber), `startHandler` reads `sp` (not `rsp`), `rewindSyscall` (`pc -= 4`, restore `x0`, set `x8` on `ERESTART_RESTARTBLOCK`), `timedWait` (drop `poll`), `syscallReturn` writes `x0` (not `rax`), drop `hasTiles` check |
| `X86User/Linux/Rlimit.antt` | 48 | T3 Mechanical | `getrlimit`, `setrlimit`, `prlimit64` (all 3 exist on AArch64) |
| `X86User/Linux/Robust.antt` | 144 | T3 Mechanical | Robust futex list traversal |
| `X86User/Linux/Rseq.antt` | 115 | T3 Mechanical | Restartable sequence registration & CPU update |
| `X86User/Linux/Seccomp.antt` | 239 | T2 Targeted | `AUDIT_ARCH_AARCH64`, read syscall number from `x8` and return PC from `pc` in `forceSigsys`/`killBySigsys`/`refuseSyscall`; drop `Sysno.probes` check |
| `X86User/Linux/Settings.antt` | 70 | T2 Targeted | Drop `X32_SYSCALL_BIT` upper bound and `MAP_32BIT` (`gibPages`) constraint in `valid`; adjust `vdsoStack + 8 → vdsoStack` (no pushed return address) |
| `X86User/Linux/State.antt` | 818 | T2 Targeted | `Boot` (`la57 → va52`, drop `xfeatures`/`fsgsbase`); drop `KernelTask.hasTiles`, `Signals.xsaveSize`/`savedXsave`, `ThreadGroup.tileGrant` |
| `X86User/Linux/Syscalls.antt` | 250 | T2 Targeted | Swap `clone` `arg 3` (`tls`) and `arg 4` (`childTid`); drop legacy arms (`fork`, `vfork`, `pause`, `select`, `open_`); read `sp` for `sigaltstack` |
| `X86User/Linux/Vdso.antt` | 392 | T1 Rewrite | AAPCS64 vDSO calling convention (`x0..x4`, `x30` return address, no red zone, caller/callee-saved GPRs & NEON), 4 data functions + `__kernel_rt_sigreturn` trampoline (no `time`/`getcpu`), `CNTVCT_EL0` |
| `X86User/Linux/Wait.antt` | 308 | T3 Mechanical | `wait4`, `waitid` |
| `X86User/Linux/WorldActions.antt` | 184 | T3 Mechanical | **World** actions (`signal`, `setTimer`, `fileAccess`, `truncate`, `growStack`, etc.) |

### Linux Subdirectories (`Execve/`, `External/`, `Mm/`, `Signal/`, 38 files, 10,258 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Linux/Execve/Call.antt` | 360 | T2 Targeted | `execve`/`execveat` read `x0..x4` (or `syscallArgs`); `Launch-usualAuxv` updates `Launch-minSigstackFits` for AArch64 baseline `rt_sigframe` |
| `X86User/Linux/Execve/Lib.antt` | 5 | T3 Mechanical | Module re-exports |
| `X86User/Linux/Execve/Loaded.antt` | 681 | T2 Targeted | `EntryRegs` for AArch64, `Launch-aboveRsp` (`23 → 24`), `Launch-fixedRandom` (`-23 → -24`), `Launch-auxvOn` (no `fsgsbase`), `Launch-minSigstackFits` (AArch64 `rt_sigframe` size), drop `xsaveSize`/`tileConfigEnd` |
| `X86User/Linux/Execve/Stack.antt` | 102 | T2 Targeted | `platformName = "aarch64"` (7 bytes + NUL = 8 bytes); stack layout (`argc`, `argv`, `envp`, `auxv`, 16B alignment) identical |
| `X86User/Linux/External/AttrUses.antt` | 170 | T3 Mechanical | Credential attribute rules |
| `X86User/Linux/External/Checks.antt` | 65 | T3 Mechanical | Buffer validators (`rusage` = 144B identical) |
| `X86User/Linux/External/FdPromises.antt` | 251 | T3 Mechanical | Descriptor kind/access promises |
| `X86User/Linux/External/Lib.antt` | 13 | T3 Mechanical | Module re-exports |
| `X86User/Linux/External/Marshal.antt` | 1,121 | T3 Mechanical | Generic argument/buffer marshalling & pinning |
| `X86User/Linux/External/OpenFiles.antt` | 518 | T2 Targeted | `epoll_event`: `u64At event 4 → 8`, `Answered-pieces 12 → 16`, `(part 0) (part 4) → (part 0) (part 8)`; drop `epoll_wait` arm (keep `epoll_pwait`/`epoll_pwait2`) |
| `X86User/Linux/External/Replies.antt` | 275 | T2 Targeted | `Answered-eventsFound`: `Answered-pieces 12 → 16`; drop `epoll_wait`, `poll`, `select`, `time` rules |
| `X86User/Linux/External/Rows.antt` | 1,096 | T2 Targeted | Drop rows for 32+ absent legacy syscalls & `PR_GET_TSC`; update sizes: `fstat`/`newfstatat` `144 → 128`, `epoll_ctl`/`epoll_pwait`/`epoll_pwait2` `12 → 16`, `semctl` `IPC_SET`/`IPC_STAT`/`SEM_STAT*` `104 → 88` |
| `X86User/Linux/External/SignalRecords.antt` | 98 | T3 Mechanical | `signalfd_siginfo` (128B) matching |
| `X86User/Linux/External/Signature.antt` | 377 | T3 Mechanical | External row DSL |
| `X86User/Linux/External/Sockets.antt` | 217 | T3 Mechanical | Socket message/filter marshalling |
| `X86User/Linux/External/Special.antt` | 237 | T2 Targeted | Replace synthetic `Sysno.select` count probe in `select` helper (used by `pselect6`) with `Sysno.pselect6` |
| `X86User/Linux/Mm/Allocator.antt` | 433 | T2 Targeted | Uses `userPages` (48-bit VA via `Abi/Limits`) |
| `X86User/Linux/Mm/FileMap.antt` | 202 | T3 Mechanical | Mapped file lifecycle |
| `X86User/Linux/Mm/Freed.antt` | 137 | T3 Mechanical | `MADV_FREE` lazy-free tracking |
| `X86User/Linux/Mm/Lib.antt` | 18 | T3 Mechanical | Module re-exports |
| `X86User/Linux/Mm/Madvise.antt` | 301 | T3 Mechanical | `madvise` advice & guard pages |
| `X86User/Linux/Mm/Mlock.antt` | 99 | T3 Mechanical | `mlock`, `mlock2`, `munlock`, `mlockall`, `mbind`, `mincore` |
| `X86User/Linux/Mm/Mmap.antt` | 432 | T2 Targeted | Drop `MAP_32BIT` placement branch; update `badMapFlags` for AArch64 `LEGACY_MAP_MASK` |
| `X86User/Linux/Mm/Mprotect.antt` | 161 | T2 Targeted | Explicitly reject/leave unmodelled `PROT_BTI`/`PROT_MTE` if passed on ARMv8.2-A baseline |
| `X86User/Linux/Mm/Mremap.antt` | 309 | T3 Mechanical | `mremap` (uses `taskSize` via `Pages.tooLarge`) |
| `X86User/Linux/Mm/Msync.antt` | 49 | T3 Mechanical | `msync` validation |
| `X86User/Linux/Mm/PageRange.antt` | 104 | T2 Targeted | Uses `userPages`/`maxPages` (48/52-bit via `Abi/Limits`) |
| `X86User/Linux/Mm/Pages.antt` | 472 | T2 Targeted | Replace `x.boot.la57` with `x.boot.va52`; remove x86 `vsyscall` exemption `page != 0xFFFFFFFFFF600` (`Pages.antt:285`) |
| `X86User/Linux/Mm/Placement.antt` | 199 | T2 Targeted | Remove `MAP_32BIT` (`gibPages`) branch; adjust high-hint boundary from 47/56-bit to 48/52-bit (`userPages`/`maxPages`) |
| `X86User/Linux/Mm/Remapping.antt` | 55 | T3 Mechanical | Concurrent remapping lock/in-doubt tracking |
| `X86User/Linux/Mm/Stack.antt` | 195 | T2 Targeted | Uses `maxPages` (52-bit via `Abi/Limits`) |
| `X86User/Linux/Mm/Touch.antt` | 110 | T3 Mechanical | Demand-paging & buffer touch |
| `X86User/Linux/Mm/UserCopy.antt` | 58 | T3 Mechanical | Page-split user memory copy |
| `X86User/Linux/Signal/Calls.antt` | 363 | T2 Targeted | `sigreturn`: drop `hasTiles` check; `sigaction`/`sigprocmask`/`sigaltstack`/`kill`/`tkill`/`sigqueue`/`sigtimedwait` otherwise unchanged (`pause` kept as internal helper for `rt_sigsuspend`) |
| `X86User/Linux/Signal/Fault.antt` | 115 | T1 Rewrite | Replace x86 trap vectors, PF `err`/`CR2`, `clearResume`, `INT3` `breakpoint`, `x87`/`MXCSR` `floatFault`, `tileFault`, `demandNotEmulated` (UMIP) with AArch64 `fault_address`/`esr_context`, `BRK`, alignment fault, and illegal instruction mapping |
| `X86User/Linux/Signal/Frame.antt` | 343 | T1 Rewrite | Replace x86 `rt_sigframe`/XSAVE/red-zone/`pretcode` with AArch64 `rt_sigframe` (`siginfo_t` + `ucontext` + `fpsimd_context` + `esr_context` + terminator), 0B red zone, `X30` vDSO trampoline when `SA_RESTORER` unset, direct `sp` read in `restoreSigframe` |
| `X86User/Linux/Signal/Lib.antt` | 6 | T3 Mechanical | Module re-exports |
| `X86User/Linux/Signal/Pending.antt` | 511 | T3 Mechanical | Signal queueing, picking, timer overruns, `siginfoBytes` (128B layout identical) |

### Proofs (`X86User/Proofs/`, 15 files, 7,103 lines)

| File | LOC | Tier | Adaptation Notes |
|---|---:|---|---|
| `X86User/Proofs/Basics.antt` | 674 | T3 Mechanical | Lean-compat helper lemmas (largely shrinkable/replaceable by AnTT `std`/`native` per ADR `0001-001`) |
| `X86User/Proofs/Fair.antt` | 727 | T2 Targeted | Adapts `FairRunExists` to AArch64 `UserStep`/`Memory` draining |
| `X86User/Proofs/Interp.antt` | 589 | T2 Targeted | Adapts `UserInterpreterExact` to AArch64 `UserStep`/`UserAnswer` |
| `X86User/Proofs/Lent.antt` | 340 | T3 Mechanical | Buffer pinning & memory lemmas |
| `X86User/Proofs/Lib.antt` | 16 | T3 Mechanical | Module re-exports |
| `X86User/Proofs/Load.antt` | 2,121 | T2 Targeted | Adapts `StartExists` to 48-bit VA limits, `EM_AARCH64`, `"aarch64"` `-24`, AArch64 `EntryRegs`, drops `xsaveSize`/`fsgsbase` |
| `X86User/Proofs/Plain.antt` | 23 | T1 Rewrite | Proves AArch64 EL0 `UserMode` runs plain A64 instruction cycle |
| `X86User/Proofs/Proved.antt` | 17 | T3 Mechanical | Bundles all 6 headline theorem proofs |
| `X86User/Proofs/Reach.antt` | 182 | T3 Mechanical | Kernel reachability & stack growth lemmas |
| `X86User/Proofs/Stack.antt` | 67 | T2 Targeted | Adapts `Initial` stack proof for 8-byte `"aarch64\0"` (`-24`) |
| `X86User/Proofs/Subset.antt` | 538 | T2 Targeted | Adapts `SubsetSuffices` to AArch64 `CommitsInModel`/`Req-Modelled` |
| `X86User/Proofs/Threads.antt` | 164 | T3 Mechanical | Thread-list lemmas |
| `X86User/Proofs/Tidy.antt` | 24 | T3 Mechanical | `State-promised` lemma |
| `X86User/Proofs/Unfold.antt` | 1,489 | T2 Targeted | Regenerated `unfolding` manifest for `AArch64User` |
| `X86User/Proofs/ValidHost.antt` | 132 | T1 Rewrite | Proves ARMv8.2-A `plainHost` satisfies `ValidHostExists` |

---

## Recommendations for Downstream Decision Ticket `#12`

1. **Parameterize `Boot` on 48-bit default + optional 52-bit VA (`va52`), 4 KiB pages only:** Matches standard AArch64 Linux 6.18 server kernels (64 KiB pages can be deferred alongside SVE/MTE/PAC).
2. **Design `AArch64` `Memory` / `Req` seam cleanly with `Machine/Step.antt`:** Because AArch64 is weaker than x86-TSO, `Step.antt` (`UserAnswer`, `KernelStep.copyOut`, `drain`, `Memory-ordered` in `Closed-Fair`) should consume `AArch64`'s memory automaton directly without x86 string-store / TSO assumptions (`endString`, `isCopy` string entries).
3. **Eliminate x86-only state fields early:** Removing `hasTiles`, `xsaveSize`, `savedXsave`, `tileGrant`, `fsgsbase`, `linuxGdt`, `resumeFlag`, `X32_SYSCALL_BIT`, `probes`, `MAP_32BIT`, and `vsyscall` (`0xFFFFFFFFFF600`) significantly simplifies `State`, `Host`, `Signal/Frame`, `Prctl`, `Kernel`, and `Proofs/Load`.
4. **Automate verification of UAPI constants & struct sizes against the local AArch64 toolchain:** A small C test in CI asserting `sizeof` and `offsetof` for `rt_sigframe`, `ucontext`, `sigcontext`, `fpsimd_context`, `stat`, `epoll_event`, `semid64_ds`, `O_DIRECT`/`SETFL_MASK`, `MINSIGSTKSZ`, and `Sysno` numbers against `<asm-generic/unistd.h>` and `<asm/*.h>` will catch any ABI drift immediately.

## Primary Sources Cited

- `anthropics/rattle` (`x86-model/x86-user/antt/X86User/**` — all 117 `.antt` files, 30,404 LOC; `x86-model/x86-user/docs/CLAIM.md`, `COVERAGE.md`; `x86-model/x86-user/antt/README.md`).
- Local AArch64 Linux UAPI headers (`/usr/include/asm-generic/unistd.h`, `/usr/include/asm-generic/stat.h`, `/usr/include/asm-generic/signal.h`, `/usr/include/asm-generic/sembuf.h`, `/usr/include/aarch64-linux-gnu/asm/{auxvec,fcntl,hwcap,mman,sigcontext,signal,stat,statfs,ucontext,unistd}.h`, `/usr/include/linux/{audit,elf-em,eventpoll,prctl}.h`), verified via compiled `gcc` size/offset probes on native `aarch64`.
- Live AArch64 Linux `6.17.0-1014-nvidia` host (`/proc/self/auxv`, `/proc/self/maps`, `readelf -WDs` on mapped `[vdso]`, and direct `ctypes` invocation of `__kernel_getrandom(..., ~0UL)`).
- Linux 6.18 upstream kernel sources (`scripts/syscall.tbl`, `arch/arm64/tools/syscall_64.tbl`, `arch/arm64/Kconfig`, `arch/arm64/include/asm/{elf,processor}.h`, `arch/arm64/kernel/{entry.S,process.c,signal.c,sys.c,syscall.c}`, `arch/arm64/kernel/vdso/{vdso.lds.S,sigreturn.S,vgetrandom.c}`).
