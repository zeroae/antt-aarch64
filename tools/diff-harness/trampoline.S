// Production Tier 1 Differential Harness AArch64 trampoline:
// preserves 100% of X0..X30 (zero reserved GPRs), all 32 128-bit V0..V31
// (without clobbering d0/d1), arbitrary SP, exact post-PC, PSTATE.NZCV,
// TPIDR_EL0, FPCR, and FPSR while saving/restoring full host context.
//
// Entry path:
//   run_jit_trampoline saves host x19..x30, sp, tpidr_el0, post_ptr, fpcr,
//   fpsr, and v0..v31 into `g_host_save`; loads pre->v[0..31], pre->fpcr,
//   pre->fpsr, pre->tpidr_el0, pre->nzcv, pre->sp, pre->x[1..30]; clears the
//   local exclusive monitor (`clrex`); and branches (`br x0`) to the W^X JIT
//   prologue (`ldr x0, .+8; b code_start; .quad pre->x[0]`), which loads
//   pre->x[0] and branches directly to `code_start` without touching any
//   other GPR, SIMD register, or flag.
//
// Exit path:
//   `fall_slot` / `taken_slot` execute `brk #0x5401` / `brk #0x5402`, which
//   atomically captures all 31 GPRs, SP, exact PC, PSTATE.NZCV, FPCR, FPSR,
//   and all 32 128-bit V0..V31 in Linux's `ucontext_t` (plus live TPIDR_EL0)
//   inside `sigtrap_handler` and redirects `rt_sigreturn` to `jit_epilogue`,
//   which restores full host state from `g_host_save` and returns to `main`.
//
// Layout of HostSave (`g_host_save`, 656 bytes, 16-byte aligned):
//   offset   0..95  : uint64_t x[12]      (host x19..x30)
//   offset  96      : uint64_t sp
//   offset 104      : uint64_t tpidr_el0
//   offset 112      : TestState *post_ptr
//   offset 120      : uint64_t fpcr
//   offset 128      : uint64_t fpsr
//   offset 136      : uint64_t _pad
//   offset 144..655 : __uint128_t v[32]   (host q0..q31)
//
// Layout of TestState (816 bytes, 16-byte aligned):
//   offset   0..247 : uint64_t x[31]      (x0 at 0, ..., x30 at 240)
//   offset 248      : uint64_t sp
//   offset 256      : uint64_t pc
//   offset 264      : uint64_t nzcv       (raw MRS/MSR NZCV bits [31:28])
//   offset 272      : uint64_t tpidr_el0
//   offset 280      : uint64_t fpcr
//   offset 288      : uint64_t fpsr
//   offset 296      : uint64_t _pad
//   offset 304..815 : __uint128_t v[32]   (q0 at 304, ..., q31 at 800)

    .extern g_host_save

    .text
    .balign 16
    .global run_jit_trampoline
    .type run_jit_trampoline, %function
// void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post)
//   x0 = jit_entry (prologue stub: `ldr x0, .+8; b code_start; .quad pre->x[0]`)
//   x1 = pre
//   x2 = post
run_jit_trampoline:
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save

    // Save host callee-saved GPRs, SP, TPIDR_EL0, `post` ptr, FPCR, FPSR, and all V0..V31.
    stp     x19, x20, [x9, #0]
    stp     x21, x22, [x9, #16]
    stp     x23, x24, [x9, #32]
    stp     x25, x26, [x9, #48]
    stp     x27, x28, [x9, #64]
    stp     x29, x30, [x9, #80]
    mov     x10, sp
    str     x10, [x9, #96]
    mrs     x10, tpidr_el0
    str     x10, [x9, #104]
    str     x2,  [x9, #112]
    mrs     x10, fpcr
    str     x10, [x9, #120]
    mrs     x10, fpsr
    str     x10, [x9, #128]

    stp     q0,  q1,  [x9, #144]
    stp     q2,  q3,  [x9, #176]
    stp     q4,  q5,  [x9, #208]
    stp     q6,  q7,  [x9, #240]
    stp     q8,  q9,  [x9, #272]
    stp     q10, q11, [x9, #304]
    stp     q12, q13, [x9, #336]
    stp     q14, q15, [x9, #368]
    stp     q16, q17, [x9, #400]
    stp     q18, q19, [x9, #432]
    stp     q20, q21, [x9, #464]
    stp     q22, q23, [x9, #496]
    stp     q24, q25, [x9, #528]
    stp     q26, q27, [x9, #560]
    stp     q28, q29, [x9, #592]
    stp     q30, q31, [x9, #624]

    // Load all 32 128-bit test vector registers pre->v[0..31].
    ldp     q0,  q1,  [x1, #304]
    ldp     q2,  q3,  [x1, #336]
    ldp     q4,  q5,  [x1, #368]
    ldp     q6,  q7,  [x1, #400]
    ldp     q8,  q9,  [x1, #432]
    ldp     q10, q11, [x1, #464]
    ldp     q12, q13, [x1, #496]
    ldp     q14, q15, [x1, #528]
    ldp     q16, q17, [x1, #560]
    ldp     q18, q19, [x1, #592]
    ldp     q20, q21, [x1, #624]
    ldp     q22, q23, [x1, #656]
    ldp     q24, q25, [x1, #688]
    ldp     q26, q27, [x1, #720]
    ldp     q28, q29, [x1, #752]
    ldp     q30, q31, [x1, #784]

    // Load pre->fpcr, pre->fpsr, pre->tpidr_el0, pre->nzcv, and pre->sp.
    ldr     x10, [x1, #280]
    msr     fpcr, x10
    ldr     x10, [x1, #288]
    msr     fpsr, x10
    ldr     x10, [x1, #272]
    msr     tpidr_el0, x10
    ldr     x10, [x1, #264]
    msr     nzcv, x10
    ldr     x10, [x1, #248]
    mov     sp, x10

    // Load pre->x[2..30], then pre->x[1] last (since x1 holds `pre`).
    // x0 still holds `jit_entry` until `prologue` loads `pre->x[0]` via PC-relative `ldr x0, .+8`.
    ldp     x2,  x3,  [x1, #16]
    ldp     x4,  x5,  [x1, #32]
    ldp     x6,  x7,  [x1, #48]
    ldp     x8,  x9,  [x1, #64]
    ldp     x10, x11, [x1, #80]
    ldp     x12, x13, [x1, #96]
    ldp     x14, x15, [x1, #112]
    ldp     x16, x17, [x1, #128]
    ldp     x18, x19, [x1, #144]
    ldp     x20, x21, [x1, #160]
    ldp     x22, x23, [x1, #176]
    ldp     x24, x25, [x1, #192]
    ldp     x26, x27, [x1, #208]
    ldp     x28, x29, [x1, #224]
    ldr     x30,      [x1, #240]
    ldr     x1,       [x1, #8]

    // Ensure local exclusive monitor is deterministically cleared before JIT entry.
    clrex

    // Jump into JIT prologue (`ldr x0, .+8; b code_start; .quad pre->x[0]`).
    br      x0

    .balign 16
    .global jit_epilogue
    .type jit_epilogue, %function
// Entered via `rt_sigreturn` after `sigtrap_handler` captured full `post` state
// and restored host `tpidr_el0`. Restores full host FP/SIMD/SP/callee-saved GPRs
// and returns directly to `run_jit_trampoline`'s caller.
jit_epilogue:
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save

    ldr     x10, [x9, #104]
    msr     tpidr_el0, x10
    ldr     x10, [x9, #120]
    msr     fpcr, x10
    ldr     x10, [x9, #128]
    msr     fpsr, x10

    ldp     q0,  q1,  [x9, #144]
    ldp     q2,  q3,  [x9, #176]
    ldp     q4,  q5,  [x9, #208]
    ldp     q6,  q7,  [x9, #240]
    ldp     q8,  q9,  [x9, #272]
    ldp     q10, q11, [x9, #304]
    ldp     q12, q13, [x9, #336]
    ldp     q14, q15, [x9, #368]
    ldp     q16, q17, [x9, #400]
    ldp     q18, q19, [x9, #432]
    ldp     q20, q21, [x9, #464]
    ldp     q22, q23, [x9, #496]
    ldp     q24, q25, [x9, #528]
    ldp     q26, q27, [x9, #560]
    ldp     q28, q29, [x9, #592]
    ldp     q30, q31, [x9, #624]

    ldr     x10, [x9, #96]
    mov     sp, x10
    ldp     x19, x20, [x9, #0]
    ldp     x21, x22, [x9, #16]
    ldp     x23, x24, [x9, #32]
    ldp     x25, x26, [x9, #48]
    ldp     x27, x28, [x9, #64]
    ldp     x29, x30, [x9, #80]
    ret

    .section .note.GNU-stack,"",@progbits
