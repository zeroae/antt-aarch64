// THROWAWAY PROTOTYPE (wayfinder ticket #11): AArch64 trampoline preserving all 31 GPRs, SP, and NZCV.
//
// Layout of TestState (264 bytes):
//   offset   0..240 : uint64_t x[31]  (x0 at 0, ..., x30 at 240)
//   offset 248      : uint64_t sp
//   offset 256      : uint64_t nzcv   (raw MRS/MSR NZCV bits [31:28])

    .bss
    .balign 16
g_host_save:
    .skip 128          // x19..x30 (96 B) + sp (8 B) + d0 (8 B) + post_ptr (8 B) + pad (8 B)

    .text
    .balign 16
    .global run_jit_trampoline
    .type run_jit_trampoline, %function
// void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post)
//   x0 = jit_entry
//   x1 = pre
//   x2 = post
run_jit_trampoline:
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save

    // Save host callee-saved registers, host SP, host D0, and `post` pointer.
    stp     x19, x20, [x9, #0]
    stp     x21, x22, [x9, #16]
    stp     x23, x24, [x9, #32]
    stp     x25, x26, [x9, #48]
    stp     x27, x28, [x9, #64]
    stp     x29, x30, [x9, #80]
    mov     x10, sp
    str     x10, [x9, #96]
    str     d0, [x9, #104]
    str     x2, [x9, #112]

    // Stash pre->x[0] in d0; keep jit_entry in x0 until `br x0` (JIT starts with `fmov x0, d0`).
    ldr     x10, [x1, #0]
    fmov    d0, x10

    // Load pre->nzcv and pre->sp.
    ldr     x10, [x1, #256]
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

    // Jump into JIT page (which begins with `fmov x0, d0` then test words).
    br      x0

    .balign 16
    .global jit_epilogue
    .type jit_epilogue, %function
// Entered from JIT tail with post-test x0 saved in d0, and x1..x30, sp, nzcv live.
jit_epilogue:
    adrp    x0, g_host_save
    add     x0, x0, :lo12:g_host_save
    ldr     x0, [x0, #112]      // x0 = post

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

    // Save post->x[0], post->sp, post->nzcv
    fmov    x1, d0
    str     x1, [x0, #0]
    mov     x1, sp
    str     x1, [x0, #248]
    mrs     x1, nzcv
    str     x1, [x0, #256]

    // Restore host context
    adrp    x9, g_host_save
    add     x9, x9, :lo12:g_host_save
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
