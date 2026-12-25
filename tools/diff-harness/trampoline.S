// Production Tier 1 Differential Harness AArch64 trampoline:
// preserves 100% of X0..X30 (zero reserved GPRs via fmov d0, x0), arbitrary SP,
// exact post-PC (via d1), PSTATE.NZCV, TPIDR_EL0, FPCR, and FPSR while restoring
// host TLS/FP/callee-saved state.
//
// Layout of TestState (296 bytes):
//   offset   0..240 : uint64_t x[31]      (x0 at 0, ..., x30 at 240)
//   offset 248      : uint64_t sp
//   offset 256      : uint64_t pc
//   offset 264      : uint64_t nzcv       (raw MRS/MSR NZCV bits [31:28])
//   offset 272      : uint64_t tpidr_el0
//   offset 280      : uint64_t fpcr
//   offset 288      : uint64_t fpsr

    .bss
    .balign 16
g_host_save:
    .skip 160          // x19..x30 (96) + sp (8) + d0 (8) + d1 (8) + tpidr_el0 (8) + post_ptr (8) + fpcr (8) + fpsr (8) + pad (8)

    .text
    .balign 16
    .global run_jit_trampoline
    .type run_jit_trampoline, %function
// void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post)
//   x0 = jit_entry (prologue stub: `fmov x0, d0; b code_start`)
//   x1 = pre
//   x2 = post
run_jit_trampoline:
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save

    // Save host callee-saved registers, host SP, host D0/D1, host TPIDR_EL0, `post` ptr, FPCR, FPSR.
    stp     x19, x20, [x9, #0]
    stp     x21, x22, [x9, #16]
    stp     x23, x24, [x9, #32]
    stp     x25, x26, [x9, #48]
    stp     x27, x28, [x9, #64]
    stp     x29, x30, [x9, #80]
    mov     x10, sp
    str     x10, [x9, #96]
    str     d0, [x9, #104]
    str     d1, [x9, #112]
    mrs     x10, tpidr_el0
    str     x10, [x9, #120]
    str     x2, [x9, #128]
    mrs     x10, fpcr
    str     x10, [x9, #136]
    mrs     x10, fpsr
    str     x10, [x9, #144]

    // Stash pre->x[0] in d0; keep jit_entry in x0 until `br x0`.
    ldr     x10, [x1, #0]
    fmov    d0, x10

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

    // Jump into JIT prologue (`fmov x0, d0; b code_start`).
    br      x0

    .balign 16
    .global jit_epilogue
    .type jit_epilogue, %function
// Entered from JIT landing pad with post-test x0 in d0, post-test pc in d1,
// and x1..x30, sp, nzcv, tpidr_el0, fpcr, fpsr live.
jit_epilogue:
    adrp    x0, g_host_save
    add     x0, x0, :lo12:g_host_save
    ldr     x0, [x0, #128]      // x0 = post

    // Save post->x[1..30]
    str     x1,       [x0, #8]
    stp     x2,  x3,  [x0, #16]
    stp     x4,  x5,  [x0, #32]
    stp     x6,  x7,  [x0, #48]
    stp     x8,  x9,  [x0, #64]
    stp     x10, x11, [x0, #80]
    stp     x12, x13, [x0, #96]
    stp     x14, x15, [x0, #112]
    stp     x16, x17, [x0, #128]
    stp     x18, x19, [x0, #144]
    stp     x20, x21, [x0, #160]
    stp     x22, x23, [x0, #176]
    stp     x24, x25, [x0, #192]
    stp     x26, x27, [x0, #208]
    stp     x28, x29, [x0, #224]
    str     x30,      [x0, #240]

    // Save post->x[0], post->sp, post->pc, post->nzcv, post->tpidr_el0, post->fpcr, post->fpsr
    fmov    x1, d0
    str     x1, [x0, #0]
    mov     x1, sp
    str     x1, [x0, #248]
    fmov    x1, d1
    str     x1, [x0, #256]
    mrs     x1, nzcv
    str     x1, [x0, #264]
    mrs     x1, tpidr_el0
    str     x1, [x0, #272]
    mrs     x1, fpcr
    str     x1, [x0, #280]
    mrs     x1, fpsr
    str     x1, [x0, #288]

    // Restore host context (TLS pointer & FP control/status first!)
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save
    ldr     x10, [x9, #120]
    msr     tpidr_el0, x10
    ldr     x10, [x9, #136]
    msr     fpcr, x10
    ldr     x10, [x9, #144]
    msr     fpsr, x10
    ldr     d1, [x9, #112]
    ldr     d0, [x9, #104]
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
