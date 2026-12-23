// Production Tier 1 Differential Harness native AArch64 W^X JIT batch executor.
//
// Input line format (one test case per line):
//   <N> <w0> ... <w_{N-1}> <branch_delta_dec> <patch_reg_dec> <pc_align_dec>
//   <flags_hex> <sp_hex> <tpidr_hex> <fpcr_hex> <fpsr_hex> <x0_hex> ... <x30_hex>
//
// Output line format (flags/pc/sp-first, 38 hex tokens):
//   <pc_in_hex> <flags_out_hex> <pc_out_hex> <sp_out_hex> <tpidr_out_hex>
//   <fpcr_out_hex> <fpsr_out_hex> <x0_out_hex> ... <x30_out_hex>

#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef struct {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t nzcv;
    uint64_t tpidr_el0;
    uint64_t fpcr;
    uint64_t fpsr;
} TestState;

_Static_assert(offsetof(TestState, x) == 0, "TestState.x offset mismatch");
_Static_assert(offsetof(TestState, sp) == 248, "TestState.sp offset mismatch");
_Static_assert(offsetof(TestState, pc) == 256, "TestState.pc offset mismatch");
_Static_assert(offsetof(TestState, nzcv) == 264, "TestState.nzcv offset mismatch");
_Static_assert(offsetof(TestState, tpidr_el0) == 272, "TestState.tpidr_el0 offset mismatch");
_Static_assert(offsetof(TestState, fpcr) == 280, "TestState.fpcr offset mismatch");
_Static_assert(offsetof(TestState, fpsr) == 288, "TestState.fpsr offset mismatch");

extern void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post);
extern void jit_epilogue(void);

#define MAX_INSNS 4096
#define JIT_REGION_SIZE 262144u   // 256 KiB
#define STUB_RESERVE    256u      // Prologue + fallthrough pad + taken pad live in [0, 256)
#define PAD_FALL_OFF    64u       // 8-byte aligned, 40 bytes
#define PAD_TAKEN_OFF   128u      // 8-byte aligned, 40 bytes
#define CODE_BASE_OFF   131072u   // 128 KiB (4 KiB aligned; allows +-120 KiB branch deltas)
#define JIT_MMAP_HINT   ((void *)(uintptr_t)0x0000200000000000ULL)

static volatile sig_atomic_t g_current_case = -1;
static uint8_t g_alt_stack[65536] __attribute__((aligned(16)));

// Raw TLS-free syscalls for fatal_signal_handler: during JIT execution, `tpidr_el0`
// holds the test case's `pre->tpidr_el0` (potentially 0 or unmapped), so glibc wrappers
// that touch `errno` via TLS must never be called from the signal handler.
static inline void raw_write_stderr(const char *buf, size_t len) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = STDERR_FILENO;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = SYS_write;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x8)
                     : "memory", "cc");
#else
    ssize_t unused = write(STDERR_FILENO, buf, len);
    (void)unused;
#endif
}

static inline __attribute__((noreturn)) void raw_exit_group(int status) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = status;
    register long x8 __asm__("x8") = SYS_exit_group;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8)
                     : "memory", "cc");
    __builtin_unreachable();
#else
    _exit(status);
#endif
}

#define WRITE_LIT_SAFE(s) raw_write_stderr((s), sizeof(s) - 1u)

__attribute__((no_stack_protector))
static void write_int_safe(int v) {
    char buf[32];
    int pos = 0;
    unsigned int uv;
    if (v < 0) {
        buf[pos++] = '-';
        uv = (unsigned int)(-(v + 1)) + 1u;
    } else {
        uv = (unsigned int)v;
    }
    char rev[16];
    int rlen = 0;
    do {
        rev[rlen++] = (char)('0' + (uv % 10u));
        uv /= 10u;
    } while (uv != 0u);
    while (rlen > 0) {
        buf[pos++] = rev[--rlen];
    }
    raw_write_stderr(buf, (size_t)pos);
}

__attribute__((no_stack_protector))
static void fatal_signal_handler(int sig) {
    WRITE_LIT_SAFE("native_exec: fatal signal ");
    write_int_safe(sig);
    WRITE_LIT_SAFE(" on case ");
    write_int_safe((int)g_current_case);
    WRITE_LIT_SAFE("\n");
    raw_exit_group(128 + sig);
}

static void install_signal_handlers(void) {
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_alt_stack;
    ss.ss_size = sizeof(g_alt_stack);
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0) {
        perror("sigaltstack");
        exit(1);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fatal_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_RESETHAND;
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

static uint32_t encode_b(const uint8_t *from, const uint8_t *to) {
    intptr_t diff = to - from;
    uint32_t imm26 = ((uint32_t)(diff / 4)) & 0x03ffffffu;
    return 0x14000000u | imm26;
}

static void emit_landing_pad(uint8_t *pad, uint64_t pc_val, uint64_t epilogue_addr) {
    uint32_t *w = (uint32_t *)pad;
    w[0] = 0x9e670000u; // fmov d0, x0
    w[1] = 0x580000a0u; // ldr  x0, .+20 (offset +24)
    w[2] = 0x9e670001u; // fmov d1, x0
    w[3] = 0x580000a0u; // ldr  x0, .+20 (offset +32)
    w[4] = 0xd61f0000u; // br   x0
    w[5] = 0xd503201fu; // nop  (8-byte alignment for literal pool)
    memcpy(pad + 24, &pc_val, sizeof(pc_val));
    memcpy(pad + 32, &epilogue_addr, sizeof(epilogue_addr));
}

int main(void) {
    install_signal_handlers();

    // Pass an advisory non-MAP_FIXED hint to improve PC determinism and AnTT cache hit rate.
    uint8_t *buf = (uint8_t *)mmap(JIT_MMAP_HINT, JIT_REGION_SIZE, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    uint8_t *pad_fall = buf + PAD_FALL_OFF;
    uint8_t *pad_taken = buf + PAD_TAKEN_OFF;
    uint64_t ep_addr = (uint64_t)(uintptr_t)&jit_epilogue;

    uint32_t insns[MAX_INSNS];
    TestState pre, post;
    int n = 0;
    int case_idx = 0;

    while (scanf("%d", &n) == 1) {
        if (n <= 0 || n > MAX_INSNS) {
            fprintf(stderr, "invalid instruction count: %d\n", n);
            return 2;
        }
        for (int i = 0; i < n; i++) {
            if (scanf("%" SCNx32, &insns[i]) != 1) {
                fprintf(stderr, "short read on insn %d\n", i);
                return 2;
            }
        }

        int64_t branch_delta = 0;
        int patch_reg = -1;
        int pc_align = 0;
        unsigned int flags_nib = 0;
        if (scanf("%" SCNd64 " %d %d %x %" SCNx64 " %" SCNx64 " %" SCNx64 " %" SCNx64,
                  &branch_delta, &patch_reg, &pc_align,
                  &flags_nib, &pre.sp, &pre.tpidr_el0, &pre.fpcr, &pre.fpsr) != 8) {
            fprintf(stderr, "short read on metadata/flags/sp/tpidr/fpcr/fpsr\n");
            return 2;
        }
        for (int i = 0; i < 31; i++) {
            if (scanf("%" SCNx64, &pre.x[i]) != 1) {
                fprintf(stderr, "short read on x%d\n", i);
                return 2;
            }
        }

        if (pc_align < 0 || pc_align > 4092 || (pc_align & 3) != 0) {
            fprintf(stderr, "invalid pc_align: %d\n", pc_align);
            return 2;
        }
        if ((branch_delta & 3) != 0) {
            fprintf(stderr, "unaligned branch_delta: %" PRId64 "\n", branch_delta);
            return 2;
        }
        if (patch_reg < -1 || patch_reg > 30) {
            fprintf(stderr, "invalid patch_reg: %d\n", patch_reg);
            return 2;
        }
        if (patch_reg >= 0 && branch_delta == 0) {
            fprintf(stderr, "patch_reg requires non-zero branch_delta\n");
            return 2;
        }

        uint8_t *code_start = buf + CODE_BASE_OFF + (size_t)pc_align;
        size_t code_bytes = (size_t)n * 4u;
        uint8_t *fall_slot = code_start + code_bytes;
        if (fall_slot + 4 > buf + JIT_REGION_SIZE) {
            fprintf(stderr, "code exceeds JIT region\n");
            return 2;
        }

        // Check branch_delta bounds BEFORE computing target_off / taken_pc to avoid signed overflow UB.
        int64_t min_delta = -(int64_t)(CODE_BASE_OFF + (size_t)pc_align - STUB_RESERVE);
        int64_t max_delta = (int64_t)(JIT_REGION_SIZE - 4u - CODE_BASE_OFF - (size_t)pc_align);
        if (branch_delta < min_delta || branch_delta > max_delta) {
            fprintf(stderr, "branch_delta %" PRId64 " out of JIT region bounds\n", branch_delta);
            return 2;
        }

        uint8_t *taken_slot = NULL;
        int has_separate_taken = (branch_delta != 0 && branch_delta != (int64_t)code_bytes);
        if (has_separate_taken) {
            intptr_t target_off = (intptr_t)(CODE_BASE_OFF + (size_t)pc_align) + (intptr_t)branch_delta;
            taken_slot = buf + target_off;
            if (taken_slot >= code_start && taken_slot <= fall_slot) {
                fprintf(stderr, "branch target overlaps instruction sequence\n");
                return 2;
            }
        }

        uint64_t pc_in = (uint64_t)(uintptr_t)code_start;
        uint64_t fall_pc = (uint64_t)(uintptr_t)fall_slot;
        uint64_t taken_pc = (uint64_t)((intptr_t)code_start + (intptr_t)branch_delta);

        pre.pc = pc_in;
        pre.nzcv = ((uint64_t)(flags_nib & 0xFu)) << 28;
        if (patch_reg >= 0) {
            pre.x[patch_reg] = taken_pc;
        }

        // Switch page RW, emit prologue, landing pads, test instructions, and branch slots.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            return 1;
        }

        uint32_t *prologue = (uint32_t *)buf;
        prologue[0] = 0x9e660000u; // fmov x0, d0
        prologue[1] = encode_b(buf + 4, code_start);

        emit_landing_pad(pad_fall, fall_pc, ep_addr);
        if (has_separate_taken) {
            emit_landing_pad(pad_taken, taken_pc, ep_addr);
        }

        memcpy(code_start, insns, code_bytes);
        uint32_t b_fall = encode_b(fall_slot, pad_fall);
        memcpy(fall_slot, &b_fall, sizeof(b_fall));

        if (has_separate_taken) {
            uint32_t b_taken = encode_b(taken_slot, pad_taken);
            memcpy(taken_slot, &b_taken, sizeof(b_taken));
        }

        // Switch RX and flush I-cache for every modified range.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            return 1;
        }
        __builtin___clear_cache((char *)buf, (char *)(buf + STUB_RESERVE));
        __builtin___clear_cache((char *)code_start, (char *)(fall_slot + 4));
        if (has_separate_taken) {
            __builtin___clear_cache((char *)taken_slot, (char *)(taken_slot + 4));
        }

        memset(&post, 0, sizeof(post));
        g_current_case = (sig_atomic_t)case_idx;
        run_jit_trampoline(buf, &pre, &post);
        g_current_case = -1;

        // Scrub executed words and landing slot back to UDF #0 (0x00000000) and flush I-cache.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW scrub");
            return 1;
        }
        memset(code_start, 0, code_bytes + 4);
        __builtin___clear_cache((char *)code_start, (char *)(fall_slot + 4));
        if (has_separate_taken) {
            uint32_t udf = 0u;
            memcpy(taken_slot, &udf, sizeof(udf));
            __builtin___clear_cache((char *)taken_slot, (char *)(taken_slot + 4));
        }

        unsigned int out_nib = (unsigned int)((post.nzcv >> 28) & 0xFu);
        printf("%" PRIx64 " %x %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64,
               pc_in, out_nib, post.pc, post.sp, post.tpidr_el0, post.fpcr, post.fpsr);
        for (int i = 0; i < 31; i++) {
            printf(" %" PRIx64, post.x[i]);
        }
        printf("\n");
        case_idx++;
    }

    munmap(buf, JIT_REGION_SIZE);
    return 0;
}
