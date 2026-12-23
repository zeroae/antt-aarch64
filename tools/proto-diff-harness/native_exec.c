// THROWAWAY PROTOTYPE (wayfinder ticket #11): Native AArch64 silicon batch executor.
//
// Reads test cases on stdin, one per line:
//   <N> <w0> ... <w_{N-1}> <x0> ... <x30> <sp> <pc> <nzcv_nibble>
// (all numbers in hex without 0x prefix, except N in decimal).
// Executes w0..w_{N-1} natively on AArch64 silicon via a W^X JIT buffer and writes:
//   <x0> ... <x30> <sp> <pc_out> <nzcv_nibble>

#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    uint64_t x[31];
    uint64_t sp;
    uint64_t nzcv;
} TestState;

extern void run_jit_trampoline(void *jit_entry, const TestState *pre, TestState *post);
extern void jit_epilogue(void);

#define MAX_INSNS 4096
#define JIT_PAGE_SIZE 65536

int main(void) {
    void *page = mmap(NULL, JIT_PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    uint32_t insns[MAX_INSNS];
    TestState pre, post;
    uint64_t pc_in = 0;
    unsigned int nzcv_nib = 0;
    int n = 0;

    while (scanf("%d", &n) == 1) {
        if (n < 0 || n > MAX_INSNS) {
            fprintf(stderr, "invalid instruction count: %d\n", n);
            return 2;
        }
        for (int i = 0; i < n; i++) {
            if (scanf("%" SCNx32, &insns[i]) != 1) {
                fprintf(stderr, "short read on insn %d\n", i);
                return 2;
            }
        }
        for (int i = 0; i < 31; i++) {
            if (scanf("%" SCNx64, &pre.x[i]) != 1) {
                fprintf(stderr, "short read on x%d\n", i);
                return 2;
            }
        }
        if (scanf("%" SCNx64 " %" SCNx64 " %x", &pre.sp, &pc_in, &nzcv_nib) != 3) {
            fprintf(stderr, "short read on sp/pc/nzcv\n");
            return 2;
        }
        pre.nzcv = ((uint64_t)(nzcv_nib & 0xFu)) << 28;

        // Switch page RW, emit JIT sequence, switch RX, flush I-cache.
        if (mprotect(page, JIT_PAGE_SIZE, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            return 1;
        }
        uint32_t *code = (uint32_t *)page;
        size_t idx = 0;
        code[idx++] = 0x9e660000u; // fmov x0, d0
        for (int i = 0; i < n; i++) {
            code[idx++] = insns[i];
        }
        code[idx++] = 0x9e670000u; // fmov d0, x0
        code[idx++] = 0x58000040u; // ldr x0, .+8
        code[idx++] = 0xd61f0000u; // br x0
        uint64_t ep = (uint64_t)(uintptr_t)&jit_epilogue;
        memcpy(&code[idx], &ep, sizeof(ep));
        idx += 2;

        if (mprotect(page, JIT_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            return 1;
        }
        __builtin___clear_cache((char *)page, (char *)(code + idx));

        memset(&post, 0, sizeof(post));
        run_jit_trampoline(page, &pre, &post);

        uint64_t pc_out = pc_in + (uint64_t)n * 4u;
        unsigned int out_nib = (unsigned int)((post.nzcv >> 28) & 0xFu);
        for (int i = 0; i < 31; i++) {
            printf("%" PRIx64 " ", post.x[i]);
        }
        printf("%" PRIx64 " %" PRIx64 " %x\n", post.sp, pc_out, out_nib);
    }

    munmap(page, JIT_PAGE_SIZE);
    return 0;
}
