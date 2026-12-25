// Production Tier 1 Differential Harness native AArch64 W^X JIT batch executor.
//
// Input line format (one test case per line):
//   <N> <w0> ... <w_{N-1}> <branch_delta_dec> <patch_reg_dec> <pc_align_dec>
//   <flags_hex> <sp_hex> <tpidr_hex> <fpcr_hex> <fpsr_hex> <x0_hex> ... <x30_hex>
//   [M <lit_delta_dec> <lit_val_hex> <n_arena_regs> (<reg_dec> <off_dec>)*
//      <n_mem_init> (<off_dec> <byte_hex>)*]
//
// Output line format (flags/pc/sp-first):
//   <pc_in_hex> <flags_out_hex> <pc_out_hex> <sp_out_hex> <tpidr_out_hex>
//   <fpcr_out_hex> <fpsr_out_hex> <x0_out_hex> ... <x30_out_hex>
//   [M <arena_base_hex> <dczid_hex> <n_diff> (<off_dec> <byte_hex>)*]

#define _GNU_SOURCE
#include <errno.h>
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

#define MAX_INSNS          4096
#define JIT_REGION_SIZE    262144u   // 256 KiB
#define STUB_RESERVE       256u      // Prologue + fallthrough pad + taken pad live in [0, 256)
#define PAD_FALL_OFF       64u       // 8-byte aligned, 40 bytes
#define PAD_TAKEN_OFF      128u      // 8-byte aligned, 40 bytes
#define CODE_BASE_OFF      131072u   // 128 KiB (4 KiB aligned; allows +-120 KiB branch/literal deltas)
#define JIT_MMAP_HINT      ((void *)(uintptr_t)0x0000200000000000ULL)

#define SCRATCH_SIZE       4096u     // Isolated, aligned 4 KiB scratch arena (flanked by PROT_NONE guards)
#define SCRATCH_MMAP_HINT  ((void *)(uintptr_t)0x0000210000000000ULL)
#define MAX_ARENA_REGS     32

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

static uint64_t read_dczid_el0(void) {
#if defined(__aarch64__)
    uint64_t val = 0;
    __asm__ volatile("mrs %0, dczid_el0" : "=r"(val));
    return val;
#else
    return 4u;
#endif
}

static inline uint8_t scratch_init_byte(size_t off) {
    return (uint8_t)((off * 37u + 165u) & 0xFFu);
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

static char *next_tok(char **cursor) {
    char *p = *cursor;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p == '\0') {
        *cursor = p;
        return NULL;
    }
    char *start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    if (*p != '\0') {
        *p++ = '\0';
    }
    *cursor = p;
    return start;
}

static int parse_i64(char **cursor, int64_t *out) {
    char *tok = next_tok(cursor);
    if (!tok) {
        return 0;
    }
    char *end = NULL;
    errno = 0;
    long long v = strtoll(tok, &end, 10);
    if (errno != 0 || end == tok || *end != '\0') {
        return 0;
    }
    *out = (int64_t)v;
    return 1;
}

static int parse_u64_hex(char **cursor, uint64_t *out) {
    char *tok = next_tok(cursor);
    if (!tok) {
        return 0;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(tok, &end, 16);
    if (errno != 0 || end == tok || *end != '\0') {
        return 0;
    }
    *out = (uint64_t)v;
    return 1;
}

int main(void) {
    install_signal_handlers();

    // Pass advisory non-MAP_FIXED hints to improve address determinism and AnTT cache hit rate.
    uint8_t *buf = (uint8_t *)mmap(JIT_MMAP_HINT, JIT_REGION_SIZE, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        perror("mmap jit");
        return 1;
    }

    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0 && (size_t)ps >= SCRATCH_SIZE) ? (size_t)ps : SCRATCH_SIZE;
    uint8_t *scratch_map = (uint8_t *)mmap(SCRATCH_MMAP_HINT, 3u * page_sz, PROT_NONE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch_map == MAP_FAILED) {
        perror("mmap scratch");
        munmap(buf, JIT_REGION_SIZE);
        return 1;
    }
    uint8_t *scratch = scratch_map + page_sz;
    if (mprotect(scratch, page_sz, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect scratch RW");
        munmap(scratch_map, 3u * page_sz);
        munmap(buf, JIT_REGION_SIZE);
        return 1;
    }
    uint64_t arena_base = (uint64_t)(uintptr_t)scratch;
    uint64_t host_dczid = read_dczid_el0();
    uint8_t scratch_pre[SCRATCH_SIZE];

    uint8_t *pad_fall = buf + PAD_FALL_OFF;
    uint8_t *pad_taken = buf + PAD_TAKEN_OFF;
    uint64_t ep_addr = (uint64_t)(uintptr_t)&jit_epilogue;

    uint32_t insns[MAX_INSNS];
    TestState pre, post;
    char *line = NULL;
    size_t line_cap = 0;
    ssize_t line_len = 0;
    int case_idx = 0;
    int rc = 0;

    while ((line_len = getline(&line, &line_cap, stdin)) != -1) {
        char *cur = line;
        int64_t n64 = 0;
        if (!parse_i64(&cur, &n64)) {
            // Skip blank/whitespace-only lines
            if (*cur == '\0') {
                continue;
            }
            fprintf(stderr, "invalid instruction count token\n");
            rc = 2;
            break;
        }
        if (n64 <= 0 || n64 > MAX_INSNS) {
            fprintf(stderr, "invalid instruction count: %" PRId64 "\n", n64);
            rc = 2;
            break;
        }
        int n = (int)n64;
        for (int i = 0; i < n; i++) {
            uint64_t w64 = 0;
            if (!parse_u64_hex(&cur, &w64) || w64 > 0xFFFFFFFFULL) {
                fprintf(stderr, "short/invalid read on insn %d\n", i);
                rc = 2;
                break;
            }
            insns[i] = (uint32_t)w64;
        }
        if (rc != 0) {
            break;
        }

        int64_t branch_delta = 0;
        int64_t patch_reg64 = -1;
        int64_t pc_align64 = 0;
        uint64_t flags_nib = 0;
        if (!parse_i64(&cur, &branch_delta) || !parse_i64(&cur, &patch_reg64) ||
            !parse_i64(&cur, &pc_align64) || !parse_u64_hex(&cur, &flags_nib) ||
            !parse_u64_hex(&cur, &pre.sp) || !parse_u64_hex(&cur, &pre.tpidr_el0) ||
            !parse_u64_hex(&cur, &pre.fpcr) || !parse_u64_hex(&cur, &pre.fpsr)) {
            fprintf(stderr, "short read on metadata/flags/sp/tpidr/fpcr/fpsr\n");
            rc = 2;
            break;
        }
        for (int i = 0; i < 31; i++) {
            if (!parse_u64_hex(&cur, &pre.x[i])) {
                fprintf(stderr, "short read on x%d\n", i);
                rc = 2;
                break;
            }
        }
        if (rc != 0) {
            break;
        }

        int mem_enabled = 0;
        int64_t lit_delta = 0;
        uint64_t lit_val = 0;
        int n_arena_regs = 0;
        int arena_reg_idx[MAX_ARENA_REGS];
        uint64_t arena_reg_off[MAX_ARENA_REGS];

        char *opt_tok = next_tok(&cur);
        if (opt_tok != NULL) {
            if (strcmp(opt_tok, "M") != 0) {
                fprintf(stderr, "unexpected trailing token: %s\n", opt_tok);
                rc = 2;
                break;
            }
            mem_enabled = 1;
            int64_t nar = 0;
            if (!parse_i64(&cur, &lit_delta) || !parse_u64_hex(&cur, &lit_val) ||
                !parse_i64(&cur, &nar)) {
                fprintf(stderr, "short read on M header\n");
                rc = 2;
                break;
            }
            if (nar < 0 || nar > MAX_ARENA_REGS) {
                fprintf(stderr, "invalid n_arena_regs: %" PRId64 "\n", nar);
                rc = 2;
                break;
            }
            n_arena_regs = (int)nar;
            for (int i = 0; i < n_arena_regs; i++) {
                int64_t ridx = 0, roff = 0;
                if (!parse_i64(&cur, &ridx) || !parse_i64(&cur, &roff)) {
                    fprintf(stderr, "short read on arena_reg %d\n", i);
                    rc = 2;
                    break;
                }
                if (ridx < 0 || ridx > 31 || roff < 0 || (uint64_t)roff > SCRATCH_SIZE) {
                    fprintf(stderr, "invalid arena_reg (%d): reg=%" PRId64 " off=%" PRId64 "\n",
                            i, ridx, roff);
                    rc = 2;
                    break;
                }
                arena_reg_idx[i] = (int)ridx;
                arena_reg_off[i] = (uint64_t)roff;
            }
            if (rc != 0) {
                break;
            }

            // Initialize scratch arena deterministically before applying per-case overrides.
            for (size_t i = 0; i < SCRATCH_SIZE; i++) {
                scratch[i] = scratch_init_byte(i);
            }

            int64_t nmi = 0;
            if (!parse_i64(&cur, &nmi) || nmi < 0 || (uint64_t)nmi > SCRATCH_SIZE) {
                fprintf(stderr, "invalid n_mem_init: %" PRId64 "\n", nmi);
                rc = 2;
                break;
            }
            for (int64_t i = 0; i < nmi; i++) {
                int64_t moff = 0;
                uint64_t mval = 0;
                if (!parse_i64(&cur, &moff) || !parse_u64_hex(&cur, &mval)) {
                    fprintf(stderr, "short read on mem_init %" PRId64 "\n", i);
                    rc = 2;
                    break;
                }
                if (moff < 0 || (uint64_t)moff >= SCRATCH_SIZE || mval > 0xFFu) {
                    fprintf(stderr, "invalid mem_init: off=%" PRId64 " val=%" PRIx64 "\n",
                            moff, mval);
                    rc = 2;
                    break;
                }
                scratch[moff] = (uint8_t)mval;
            }
            if (rc != 0) {
                break;
            }
            if (next_tok(&cur) != NULL) {
                fprintf(stderr, "unexpected trailing tokens after M section\n");
                rc = 2;
                break;
            }
            memcpy(scratch_pre, scratch, SCRATCH_SIZE);
        }

        if (pc_align64 < 0 || pc_align64 > 4092 || (pc_align64 & 3) != 0) {
            fprintf(stderr, "invalid pc_align: %" PRId64 "\n", pc_align64);
            rc = 2;
            break;
        }
        int pc_align = (int)pc_align64;
        if ((branch_delta & 3) != 0) {
            fprintf(stderr, "unaligned branch_delta: %" PRId64 "\n", branch_delta);
            rc = 2;
            break;
        }
        if (patch_reg64 < -1 || patch_reg64 > 30) {
            fprintf(stderr, "invalid patch_reg: %" PRId64 "\n", patch_reg64);
            rc = 2;
            break;
        }
        int patch_reg = (int)patch_reg64;
        if (patch_reg >= 0 && branch_delta == 0) {
            fprintf(stderr, "patch_reg requires non-zero branch_delta\n");
            rc = 2;
            break;
        }

        uint8_t *code_start = buf + CODE_BASE_OFF + (size_t)pc_align;
        size_t code_bytes = (size_t)n * 4u;
        uint8_t *fall_slot = code_start + code_bytes;
        if (fall_slot + 4 > buf + JIT_REGION_SIZE) {
            fprintf(stderr, "code exceeds JIT region\n");
            rc = 2;
            break;
        }

        // Check branch_delta bounds BEFORE computing target_off / taken_pc to avoid signed overflow UB.
        int64_t min_delta = -(int64_t)(CODE_BASE_OFF + (size_t)pc_align - STUB_RESERVE);
        int64_t max_delta = (int64_t)(JIT_REGION_SIZE - 4u - CODE_BASE_OFF - (size_t)pc_align);
        if (branch_delta < min_delta || branch_delta > max_delta) {
            fprintf(stderr, "branch_delta %" PRId64 " out of JIT region bounds\n", branch_delta);
            rc = 2;
            break;
        }

        uint8_t *taken_slot = NULL;
        int has_separate_taken = (branch_delta != 0 && branch_delta != (int64_t)code_bytes);
        if (has_separate_taken) {
            intptr_t target_off =
                (intptr_t)(CODE_BASE_OFF + (size_t)pc_align) + (intptr_t)branch_delta;
            taken_slot = buf + target_off;
            if (taken_slot >= code_start && taken_slot <= fall_slot) {
                fprintf(stderr, "branch target overlaps instruction sequence\n");
                rc = 2;
                break;
            }
        }

        uint8_t *lit_slot = NULL;
        if (mem_enabled && lit_delta != 0) {
            if ((lit_delta & 3) != 0) {
                fprintf(stderr, "unaligned lit_delta: %" PRId64 "\n", lit_delta);
                rc = 2;
                break;
            }
            int64_t min_lit = -(int64_t)(CODE_BASE_OFF + (size_t)pc_align - STUB_RESERVE);
            int64_t max_lit = (int64_t)(JIT_REGION_SIZE - 8u - CODE_BASE_OFF - (size_t)pc_align);
            if (lit_delta < min_lit || lit_delta > max_lit) {
                fprintf(stderr, "lit_delta %" PRId64 " out of JIT region bounds\n", lit_delta);
                rc = 2;
                break;
            }
            intptr_t lit_off = (intptr_t)(CODE_BASE_OFF + (size_t)pc_align) + (intptr_t)lit_delta;
            lit_slot = buf + lit_off;
            if (!(lit_slot + 8 <= code_start || lit_slot >= fall_slot + 4)) {
                fprintf(stderr, "literal pool slot overlaps instruction sequence\n");
                rc = 2;
                break;
            }
            if (has_separate_taken && !(lit_slot + 8 <= taken_slot || lit_slot >= taken_slot + 4)) {
                fprintf(stderr, "literal pool slot overlaps branch target\n");
                rc = 2;
                break;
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
        if (mem_enabled) {
            for (int i = 0; i < n_arena_regs; i++) {
                uint64_t addr = arena_base + arena_reg_off[i];
                if (arena_reg_idx[i] < 31) {
                    pre.x[arena_reg_idx[i]] = addr;
                } else {
                    pre.sp = addr;
                }
            }
        }

        // Switch page RW, emit prologue, landing pads, test instructions, literal word, and branch slots.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            rc = 1;
            break;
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
        if (lit_slot != NULL) {
            memcpy(lit_slot, &lit_val, sizeof(lit_val));
        }

        // Switch RX and flush I-cache for every modified range.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            rc = 1;
            break;
        }
        __builtin___clear_cache((char *)buf, (char *)(buf + STUB_RESERVE));
        __builtin___clear_cache((char *)code_start, (char *)(fall_slot + 4));
        if (has_separate_taken) {
            __builtin___clear_cache((char *)taken_slot, (char *)(taken_slot + 4));
        }
        if (lit_slot != NULL) {
            __builtin___clear_cache((char *)lit_slot, (char *)(lit_slot + 8));
        }

        memset(&post, 0, sizeof(post));
        g_current_case = (sig_atomic_t)case_idx;
        run_jit_trampoline(buf, &pre, &post);
        g_current_case = -1;

        // Scrub executed words, literal slot, and landing slot back to UDF #0 and flush I-cache.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW scrub");
            rc = 1;
            break;
        }
        memset(code_start, 0, code_bytes + 4);
        __builtin___clear_cache((char *)code_start, (char *)(fall_slot + 4));
        if (has_separate_taken) {
            uint32_t udf = 0u;
            memcpy(taken_slot, &udf, sizeof(udf));
            __builtin___clear_cache((char *)taken_slot, (char *)(taken_slot + 4));
        }
        if (lit_slot != NULL) {
            memset(lit_slot, 0, 8);
            __builtin___clear_cache((char *)lit_slot, (char *)(lit_slot + 8));
        }

        unsigned int out_nib = (unsigned int)((post.nzcv >> 28) & 0xFu);
        printf("%" PRIx64 " %x %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64,
               pc_in, out_nib, post.pc, post.sp, post.tpidr_el0, post.fpcr, post.fpsr);
        for (int i = 0; i < 31; i++) {
            printf(" %" PRIx64, post.x[i]);
        }
        if (mem_enabled) {
            size_t n_diff = 0;
            for (size_t i = 0; i < SCRATCH_SIZE; i++) {
                if (scratch[i] != scratch_pre[i]) {
                    n_diff++;
                }
            }
            printf(" M %" PRIx64 " %" PRIx64 " %zu", arena_base, host_dczid, n_diff);
            for (size_t i = 0; i < SCRATCH_SIZE; i++) {
                if (scratch[i] != scratch_pre[i]) {
                    printf(" %zu %02x", i, (unsigned int)scratch[i]);
                }
            }
        }
        printf("\n");
        case_idx++;
    }

    free(line);
    munmap(scratch_map, 3u * page_sz);
    munmap(buf, JIT_REGION_SIZE);
    return rc;
}
