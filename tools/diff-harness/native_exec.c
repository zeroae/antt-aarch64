// Production Tier 1 Differential Harness native AArch64 W^X JIT batch executor.
//
// Input line format (one test case per line):
//   <N> <w0> ... <w_{N-1}> <branch_delta_dec> <patch_reg_dec> <pc_align_dec>
//   <flags_hex> <sp_hex> <tpidr_hex> <fpcr_hex> <fpsr_hex> <x0_hex> ... <x30_hex>
//   [V <v0_hex> ... <v31_hex>]
//   [M <lit_delta_dec> <lit_val_hex_128> <n_arena_regs> (<reg_dec> <off_dec>)*
//      <n_mem_init> (<off_dec> <byte_hex>)*]
//
// Output line format (flags/pc/sp-first):
//   <pc_in_hex> <flags_out_hex> <pc_out_hex> <sp_out_hex> <tpidr_out_hex>
//   <fpcr_out_hex> <fpsr_out_hex> <x0_out_hex> ... <x30_out_hex>
//   [V <v0_out_hex> ... <v31_out_hex>]
//   [M <arena_base_hex> <dczid_hex> <n_diff> (<off_dec> <byte_hex>)*]

#define _GNU_SOURCE
#include <asm/sigcontext.h>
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
#include <ucontext.h>
#include <unistd.h>

typedef struct __attribute__((aligned(16))) {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t nzcv;
    uint64_t tpidr_el0;
    uint64_t fpcr;
    uint64_t fpsr;
    uint64_t _pad;
    __uint128_t v[32];
} TestState;

_Static_assert(offsetof(TestState, x) == 0, "TestState.x offset mismatch");
_Static_assert(offsetof(TestState, sp) == 248, "TestState.sp offset mismatch");
_Static_assert(offsetof(TestState, pc) == 256, "TestState.pc offset mismatch");
_Static_assert(offsetof(TestState, nzcv) == 264, "TestState.nzcv offset mismatch");
_Static_assert(offsetof(TestState, tpidr_el0) == 272, "TestState.tpidr_el0 offset mismatch");
_Static_assert(offsetof(TestState, fpcr) == 280, "TestState.fpcr offset mismatch");
_Static_assert(offsetof(TestState, fpsr) == 288, "TestState.fpsr offset mismatch");
_Static_assert(offsetof(TestState, v) == 304, "TestState.v offset mismatch");

typedef struct __attribute__((aligned(16))) {
    uint64_t x[12];
    uint64_t sp;
    uint64_t tpidr_el0;
    TestState *post_ptr;
    uint64_t fpcr;
    uint64_t fpsr;
    uint64_t _pad;
    __uint128_t v[32];
} HostSave;

_Static_assert(offsetof(HostSave, x) == 0, "HostSave.x offset mismatch");
_Static_assert(offsetof(HostSave, sp) == 96, "HostSave.sp offset mismatch");
_Static_assert(offsetof(HostSave, tpidr_el0) == 104, "HostSave.tpidr_el0 offset mismatch");
_Static_assert(offsetof(HostSave, post_ptr) == 112, "HostSave.post_ptr offset mismatch");
_Static_assert(offsetof(HostSave, fpcr) == 120, "HostSave.fpcr offset mismatch");
_Static_assert(offsetof(HostSave, fpsr) == 128, "HostSave.fpsr offset mismatch");
_Static_assert(offsetof(HostSave, v) == 144, "HostSave.v offset mismatch");

HostSave g_host_save;

extern void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post);
extern void jit_epilogue(void);

#define MAX_INSNS          4096
#define JIT_REGION_SIZE    262144u   // 256 KiB
#define STUB_RESERVE       256u      // Prologue stub lives in [0, 256)
#define CODE_BASE_OFF      131072u   // 128 KiB (4 KiB aligned; allows +-120 KiB branch/literal deltas)
#define JIT_MMAP_HINT      ((void *)(uintptr_t)0x0000200000000000ULL)

#define SCRATCH_SIZE       4096u     // Isolated, aligned 4 KiB scratch arena (flanked by PROT_NONE guards)
#define SCRATCH_MMAP_HINT  ((void *)(uintptr_t)0x0000210000000000ULL)
#define MAX_ARENA_REGS     32

#define INSN_BRK_FALL      0xD42A8020u  // brk #0x5401
#define INSN_BRK_TAKEN     0xD42A8040u  // brk #0x5402

static volatile sig_atomic_t g_current_case = -1;
static volatile uint64_t g_expected_fall_pc = 0;
static volatile uint64_t g_expected_taken_pc = 0;
static volatile int g_has_expected_taken = 0;
static uint8_t g_alt_stack[65536] __attribute__((aligned(16)));

// Raw TLS-free syscalls for signal handlers: during JIT execution, `tpidr_el0`
// holds the test case's `pre->tpidr_el0` (potentially 0 or unmapped), so glibc wrappers
// that touch `errno` via TLS must never be called before restoring host `tpidr_el0`.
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

__attribute__((no_stack_protector))
static void sigtrap_handler(int sig, siginfo_t *info, void *uctx_raw) {
    (void)info;
#if defined(__aarch64__)
    // Capture live post-test TPIDR_EL0 and immediately restore host TPIDR_EL0 before anything else.
    uint64_t post_tpidr = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(post_tpidr));
    uint64_t host_tpidr = g_host_save.tpidr_el0;
    __asm__ volatile("msr tpidr_el0, %0" :: "r"(host_tpidr));

    ucontext_t *uc = (ucontext_t *)uctx_raw;
    uint64_t trap_pc = (uint64_t)uc->uc_mcontext.pc;
    if (g_current_case < 0 ||
        (trap_pc != g_expected_fall_pc &&
         !(g_has_expected_taken && trap_pc == g_expected_taken_pc))) {
        fatal_signal_handler(sig);
    }

    TestState *post = g_host_save.post_ptr;
    for (int i = 0; i < 31; i++) {
        post->x[i] = (uint64_t)uc->uc_mcontext.regs[i];
    }
    post->sp = (uint64_t)uc->uc_mcontext.sp;
    post->pc = trap_pc;
    post->nzcv = ((uint64_t)uc->uc_mcontext.pstate) & 0xF0000000ULL;
    post->tpidr_el0 = post_tpidr;
    post->fpcr = 0;
    post->fpsr = 0;

    // Walk `uc_mcontext.__reserved` records to extract exact FPSIMD_MAGIC state (V0..V31, FPCR, FPSR).
    const uint8_t *ptr = (const uint8_t *)uc->uc_mcontext.__reserved;
    const uint8_t *end = ptr + sizeof(uc->uc_mcontext.__reserved);
    int found_fpsimd = 0;
    while (ptr + sizeof(struct _aarch64_ctx) <= end) {
        const struct _aarch64_ctx *hdr = (const struct _aarch64_ctx *)ptr;
        if (hdr->magic == 0 || hdr->size == 0) {
            break;
        }
        if (ptr + hdr->size > end) {
            break;
        }
        if (hdr->magic == FPSIMD_MAGIC && hdr->size >= sizeof(struct fpsimd_context)) {
            const struct fpsimd_context *fp = (const struct fpsimd_context *)ptr;
            post->fpcr = (uint64_t)fp->fpcr;
            post->fpsr = (uint64_t)fp->fpsr;
            for (int i = 0; i < 32; i++) {
                post->v[i] = fp->vregs[i];
            }
            found_fpsimd = 1;
            break;
        }
        ptr += hdr->size;
    }
    if (!found_fpsimd) {
        WRITE_LIT_SAFE("native_exec: missing FPSIMD_MAGIC in ucontext on case ");
        write_int_safe((int)g_current_case);
        WRITE_LIT_SAFE("\n");
        raw_exit_group(127);
    }

    // Redirect `rt_sigreturn` to `jit_epilogue` to restore full host state and return to `main`.
    uc->uc_mcontext.pc = (uint64_t)(uintptr_t)&jit_epilogue;
#else
    (void)uctx_raw;
    fatal_signal_handler(sig);
#endif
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

    struct sigaction sa_fatal;
    memset(&sa_fatal, 0, sizeof(sa_fatal));
    sa_fatal.sa_handler = fatal_signal_handler;
    sigemptyset(&sa_fatal.sa_mask);
    sa_fatal.sa_flags = SA_ONSTACK | SA_RESETHAND;
    sigaction(SIGILL, &sa_fatal, NULL);
    sigaction(SIGSEGV, &sa_fatal, NULL);
    sigaction(SIGBUS, &sa_fatal, NULL);
    sigaction(SIGFPE, &sa_fatal, NULL);
    sigaction(SIGSYS, &sa_fatal, NULL);

    struct sigaction sa_trap;
    memset(&sa_trap, 0, sizeof(sa_trap));
    sa_trap.sa_sigaction = sigtrap_handler;
    sigemptyset(&sa_trap.sa_mask);
    sa_trap.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGTRAP, &sa_trap, NULL) != 0) {
        perror("sigaction SIGTRAP");
        exit(1);
    }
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

static inline uint8_t scratch_pad_byte(size_t off) {
    return (uint8_t)(((off * 29u + 0xA5u) & 0xFEu) | 1u);
}

static uint32_t encode_b(const uint8_t *from, const uint8_t *to) {
    intptr_t diff = to - from;
    uint32_t imm26 = ((uint32_t)(diff / 4)) & 0x03ffffffu;
    return 0x14000000u | imm26;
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

static int parse_u128_hex(char **cursor, __uint128_t *out) {
    char *tok = next_tok(cursor);
    if (!tok || *tok == '\0') {
        return 0;
    }
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
        tok += 2;
        if (*tok == '\0') {
            return 0;
        }
    }
    size_t len = strlen(tok);
    if (len > 32) {
        return 0;
    }
    __uint128_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        char c = tok[i];
        unsigned int d;
        if (c >= '0' && c <= '9') {
            d = (unsigned int)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = (unsigned int)(10 + (c - 'a'));
        } else if (c >= 'A' && c <= 'F') {
            d = (unsigned int)(10 + (c - 'A'));
        } else {
            return 0;
        }
        acc = (acc << 4) | (__uint128_t)d;
    }
    *out = acc;
    return 1;
}

static void print_u128_hex(__uint128_t val) {
    uint64_t hi = (uint64_t)(val >> 64);
    uint64_t lo = (uint64_t)val;
    if (hi == 0) {
        printf("%" PRIx64, lo);
    } else {
        printf("%" PRIx64 "%016" PRIx64, hi, lo);
    }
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
    if (ps <= 0) {
        perror("sysconf _SC_PAGESIZE");
        munmap(buf, JIT_REGION_SIZE);
        return 1;
    }
    size_t host_page_sz = (size_t)ps;
    size_t page_sz = host_page_sz >= SCRATCH_SIZE ? host_page_sz : SCRATCH_SIZE;
    const char *env_ps = getenv("NATIVE_EXEC_SCRATCH_PAGE_SIZE");
    if (env_ps != NULL && env_ps[0] != '\0') {
        char *end = NULL;
        errno = 0;
        unsigned long long v = (env_ps[0] >= '0' && env_ps[0] <= '9')
                                   ? strtoull(env_ps, &end, 10)
                                   : 0ULL;
        if (end == NULL || errno != 0 || end == env_ps || *end != '\0' || v < page_sz ||
            v > 1048576ULL || (v & (v - 1ULL)) != 0 || (v % host_page_sz) != 0 ||
            (v % SCRATCH_SIZE) != 0) {
            fprintf(stderr, "invalid NATIVE_EXEC_SCRATCH_PAGE_SIZE: %s\n", env_ps);
            munmap(buf, JIT_REGION_SIZE);
            return 2;
        }
        page_sz = (size_t)v;
    }

    uint8_t *scratch_map = (uint8_t *)mmap(SCRATCH_MMAP_HINT, 3u * page_sz, PROT_NONE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch_map == MAP_FAILED) {
        perror("mmap scratch");
        munmap(buf, JIT_REGION_SIZE);
        return 1;
    }
    uint8_t *scratch_rw = scratch_map + page_sz;
    if (mprotect(scratch_rw, page_sz, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect scratch RW");
        munmap(scratch_map, 3u * page_sz);
        munmap(buf, JIT_REGION_SIZE);
        return 1;
    }
    size_t pad_sz = page_sz - SCRATCH_SIZE;
    uint8_t *pad_expected = NULL;
    if (pad_sz > 0) {
        pad_expected = (uint8_t *)malloc(pad_sz);
        if (pad_expected == NULL) {
            perror("malloc pad_expected");
            munmap(scratch_map, 3u * page_sz);
            munmap(buf, JIT_REGION_SIZE);
            return 1;
        }
        for (size_t i = 0; i < pad_sz; i++) {
            uint8_t b = scratch_pad_byte(i);
            scratch_rw[i] = b;
            pad_expected[i] = b;
        }
    }
    // Place the 4 KiB logical arena at the end of the writable page so offset
    // SCRATCH_SIZE (4096) immediately faults on the upper PROT_NONE guard page
    // on 4 KiB, 16 KiB, and 64 KiB page-size hosts alike.
    uint8_t *scratch = scratch_rw + pad_sz;
    uint64_t arena_base = (uint64_t)(uintptr_t)scratch;
    uint64_t host_dczid = read_dczid_el0();
    uint8_t scratch_pre[SCRATCH_SIZE];

    uint32_t insns[MAX_INSNS];
    TestState pre, post;
    char *line = NULL;
    size_t line_cap = 0;
    ssize_t line_len = 0;
    int case_idx = 0;
    int rc = 0;

    while ((line_len = getline(&line, &line_cap, stdin)) != -1) {
        char *cur = line;
        while (*cur == ' ' || *cur == '\t' || *cur == '\r' || *cur == '\n') {
            cur++;
        }
        if (*cur == '\0') {
            continue;
        }
        int64_t n64 = 0;
        if (!parse_i64(&cur, &n64)) {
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

        memset(&pre, 0, sizeof(pre));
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

        int vec_enabled = 0;
        int mem_enabled = 0;
        int64_t lit_delta = 0;
        __uint128_t lit_val = 0;
        int n_arena_regs = 0;
        int arena_reg_idx[MAX_ARENA_REGS];
        uint64_t arena_reg_off[MAX_ARENA_REGS];

        char *opt_tok = next_tok(&cur);
        if (opt_tok != NULL && strcmp(opt_tok, "V") == 0) {
            vec_enabled = 1;
            for (int i = 0; i < 32; i++) {
                if (!parse_u128_hex(&cur, &pre.v[i])) {
                    fprintf(stderr, "short/invalid read on v%d\n", i);
                    rc = 2;
                    break;
                }
            }
            if (rc != 0) {
                break;
            }
            opt_tok = next_tok(&cur);
        }

        if (opt_tok != NULL) {
            if (strcmp(opt_tok, "M") != 0) {
                fprintf(stderr, "unexpected trailing token: %s\n", opt_tok);
                rc = 2;
                break;
            }
            mem_enabled = 1;
            int64_t nar = 0;
            if (!parse_i64(&cur, &lit_delta) || !parse_u128_hex(&cur, &lit_val) ||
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
        size_t lit_size = vec_enabled ? 16u : 8u;
        if (mem_enabled && lit_delta != 0) {
            if ((lit_delta & 3) != 0) {
                fprintf(stderr, "unaligned lit_delta: %" PRId64 "\n", lit_delta);
                rc = 2;
                break;
            }
            int64_t min_lit = -(int64_t)(CODE_BASE_OFF + (size_t)pc_align - STUB_RESERVE);
            int64_t max_lit = (int64_t)(JIT_REGION_SIZE - lit_size - CODE_BASE_OFF - (size_t)pc_align);
            if (lit_delta < min_lit || lit_delta > max_lit) {
                fprintf(stderr, "lit_delta %" PRId64 " out of JIT region bounds\n", lit_delta);
                rc = 2;
                break;
            }
            intptr_t lit_off = (intptr_t)(CODE_BASE_OFF + (size_t)pc_align) + (intptr_t)lit_delta;
            lit_slot = buf + lit_off;
            if (!(lit_slot + lit_size <= code_start || lit_slot >= fall_slot + 4)) {
                fprintf(stderr, "literal pool slot overlaps instruction sequence\n");
                rc = 2;
                break;
            }
            if (has_separate_taken && !(lit_slot + lit_size <= taken_slot || lit_slot >= taken_slot + 4)) {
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

        // Switch page RW, emit zero-clobber prologue, test instructions, literal slot, and BRK traps.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            rc = 1;
            break;
        }

        // Prologue at buf[0..15]:
        //   0: ldr x0, .+8   (0x58000040) -> loads pre.x[0] without touching any Vreg/GPR/flag
        //   4: b code_start  -> direct PC-relative branch
        //   8: .quad pre.x[0]
        uint32_t *prologue = (uint32_t *)buf;
        prologue[0] = 0x58000040u;
        prologue[1] = encode_b(buf + 4, code_start);
        memcpy(buf + 8, &pre.x[0], sizeof(pre.x[0]));

        memcpy(code_start, insns, code_bytes);
        uint32_t brk_fall = INSN_BRK_FALL;
        memcpy(fall_slot, &brk_fall, sizeof(brk_fall));

        if (has_separate_taken) {
            uint32_t brk_taken = INSN_BRK_TAKEN;
            memcpy(taken_slot, &brk_taken, sizeof(brk_taken));
        }
        if (lit_slot != NULL) {
            uint64_t lit_lo = (uint64_t)lit_val;
            memcpy(lit_slot, &lit_lo, sizeof(lit_lo));
            if (lit_size == 16u) {
                uint64_t lit_hi = (uint64_t)(lit_val >> 64);
                memcpy(lit_slot + 8, &lit_hi, sizeof(lit_hi));
            }
        }

        // Switch RX and flush I-cache for every modified range.
        if (mprotect(buf, JIT_REGION_SIZE, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            rc = 1;
            break;
        }
        __builtin___clear_cache((char *)buf, (char *)(buf + 16));
        __builtin___clear_cache((char *)code_start, (char *)(fall_slot + 4));
        if (has_separate_taken) {
            __builtin___clear_cache((char *)taken_slot, (char *)(taken_slot + 4));
        }
        if (lit_slot != NULL) {
            __builtin___clear_cache((char *)lit_slot, (char *)(lit_slot + lit_size));
        }

        memset(&post, 0, sizeof(post));
        g_expected_fall_pc = fall_pc;
        g_expected_taken_pc = taken_pc;
        g_has_expected_taken = has_separate_taken;
        g_current_case = (sig_atomic_t)case_idx;
        run_jit_trampoline(buf, &pre, &post);
        g_current_case = -1;

        // Scrub executed words, literal slot, and trap slots back to UDF #0 and flush I-cache.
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
            memset(lit_slot, 0, lit_size);
            __builtin___clear_cache((char *)lit_slot, (char *)(lit_slot + lit_size));
        }

        if (pad_sz > 0 && memcmp(scratch_rw, pad_expected, pad_sz) != 0) {
            size_t first_off = 0;
            while (first_off < pad_sz && scratch_rw[first_off] == pad_expected[first_off]) {
                first_off++;
            }
            ptrdiff_t rel_off = (ptrdiff_t)first_off - (ptrdiff_t)pad_sz;
            fprintf(stderr,
                    "native_exec: scratch arena lower padding modified on case %d "
                    "at offset %td (expected 0x%02x, got 0x%02x)\n",
                    case_idx, rel_off,
                    (unsigned int)pad_expected[first_off],
                    (unsigned int)scratch_rw[first_off]);
            rc = 1;
            break;
        }

        unsigned int out_nib = (unsigned int)((post.nzcv >> 28) & 0xFu);
        printf("%" PRIx64 " %x %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64,
               pc_in, out_nib, post.pc, post.sp, post.tpidr_el0, post.fpcr, post.fpsr);
        for (int i = 0; i < 31; i++) {
            printf(" %" PRIx64, post.x[i]);
        }
        if (vec_enabled) {
            printf(" V");
            for (int i = 0; i < 32; i++) {
                putchar(' ');
                print_u128_hex(post.v[i]);
            }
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
    free(pad_expected);
    munmap(scratch_map, 3u * page_sz);
    munmap(buf, JIT_REGION_SIZE);
    return rc;
}
