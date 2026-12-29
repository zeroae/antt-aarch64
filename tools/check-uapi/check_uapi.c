/*
 * Native linux-arm64 UAPI header probe for AArch64User ABI modules.
 *
 * Parses constants and all 284 syscall numbers directly from AArch64User/Abi
 * and verifies exact equality against real Linux arm64 UAPI headers.
 */
#if !defined(__aarch64__) || !defined(__linux__)
#error "tools/check-uapi requires native linux-arm64"
#endif

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <asm/errno.h>
#include <asm/ioctls.h>
#include <asm/mman.h>
#include <asm/ptrace.h>
#include <asm/sembuf.h>
#include <asm/sigcontext.h>
#include <asm/socket.h>
#include <asm/stat.h>
#include <asm/termbits.h>
#include <linux/signal.h>
#include <asm/ucontext.h>
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/auxvec.h>
#include <linux/close_range.h>
#include <linux/elf-em.h>
#include <linux/elf.h>
#include <linux/eventpoll.h>
#include <linux/fcntl.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/futex.h>
#include <linux/ipc.h>
#include <linux/keyctl.h>
#include <linux/landlock.h>
#include <linux/limits.h>
#include <linux/membarrier.h>
#include <linux/memfd.h>
#include <linux/mman.h>
#include <linux/msg.h>
#include <linux/personality.h>
#include <linux/prctl.h>
#include <linux/random.h>
#include <linux/resource.h>
#include <linux/rseq.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/sem.h>
#include <linux/shm.h>
#include <linux/time.h>
#include <linux/wait.h>

/* Matches arch/arm64/kernel/signal.c `struct rt_sigframe`. */
struct check_rt_sigframe {
  siginfo_t info;
  struct ucontext uc;
};

#ifdef MAP_32BIT
#error "MAP_32BIT must not be defined on linux-arm64"
#endif
#ifdef MAP_ABOVE4G
#error "MAP_ABOVE4G must not be defined on linux-arm64"
#endif

#ifndef MAP_HUGE_2MB
#define MAP_HUGE_2MB 0
#endif
#ifndef MAP_HUGE_1GB
#define MAP_HUGE_1GB 0
#endif
#ifndef MAP_UNINITIALIZED
#define MAP_UNINITIALIZED 0
#endif

#define MAX_CONSTS 2048
#define MAX_SYSCALLS 512
#define MAX_FOREIGN_PRCTLS 256
#define MAX_VDSO_NAMES 16

typedef struct {
  char name[128];
  uint64_t value;
  uint64_t width; /* 0 = untyped natural, 1..64 = fixed-width bitvector */
  char file[64];
} AnttConst;

typedef struct {
  uint64_t num;
  char name[128];
} AnttSyscall;

typedef struct {
  char ctor[64];
  char symbol[64];
  size_t symbol_len;
} AnttVdsoEntry;

static AnttConst g_consts[MAX_CONSTS];
static size_t g_nconsts = 0;

static AnttSyscall g_syscalls[MAX_SYSCALLS];
static size_t g_nsyscalls = 0;

static uint64_t g_foreign_prctls[MAX_FOREIGN_PRCTLS];
static size_t g_nforeign_prctls = 0;

static char g_vdso_prefix[64];
static size_t g_vdso_prefix_len = 0;
static AnttVdsoEntry g_vdso_names[MAX_VDSO_NAMES];
static size_t g_nvdso_names = 0;

static int g_checked_consts = 0;
static int g_checked_structs = 0;
static int g_failures = 0;

static void reset_parser_state(void) {
  g_nconsts = 0;
  g_nsyscalls = 0;
  g_nforeign_prctls = 0;
  g_vdso_prefix[0] = '\0';
  g_vdso_prefix_len = 0;
  g_nvdso_names = 0;
  g_checked_consts = 0;
  g_checked_structs = 0;
  g_failures = 0;
}

static const AnttConst *find_const(const char *name) {
  for (size_t i = 0; i < g_nconsts; i++) {
    if (strcmp(g_consts[i].name, name) == 0) {
      return &g_consts[i];
    }
  }
  return NULL;
}

static const AnttConst *find_file_const(const char *file, const char *name) {
  for (size_t i = 0; i < g_nconsts; i++) {
    if (strcmp(g_consts[i].file, file) == 0 && strcmp(g_consts[i].name, name) == 0) {
      return &g_consts[i];
    }
  }
  return NULL;
}

static bool has_foreign_prctl(uint64_t opt) {
  for (size_t i = 0; i < g_nforeign_prctls; i++) {
    if (g_foreign_prctls[i] == opt) return true;
  }
  return false;
}

static char *trim(char *s) {
  while (*s && isspace((unsigned char)*s)) s++;
  size_t len = strlen(s);
  while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
  return s;
}

/* Read an entire line of arbitrary length from `fp` (dynamically resized). */
static bool read_full_line(FILE *fp, char **buf, size_t *cap) {
  if (*buf == NULL || *cap == 0) {
    *cap = 512;
    *buf = (char *)malloc(*cap);
    if (!*buf) {
      fprintf(stderr, "FAIL: out of memory allocating line buffer\n");
      g_failures++;
      return false;
    }
  }
  size_t len = 0;
  for (;;) {
    if (!fgets(*buf + len, (int)(*cap - len), fp)) {
      return len > 0;
    }
    len += strlen(*buf + len);
    if (len > 0 && (*buf)[len - 1] == '\n') {
      return true;
    }
    if (feof(fp)) {
      return true;
    }
    size_t new_cap = (*cap) * 2;
    char *grown = (char *)realloc(*buf, new_cap);
    if (!grown) {
      fprintf(stderr, "FAIL: out of memory growing line buffer\n");
      g_failures++;
      return false;
    }
    *buf = grown;
    *cap = new_cap;
  }
}

/* Parse an AnTT unsigned integer literal (decimal by default; explicit 0x/0o/0b prefixes). */
static bool parse_antt_u64(const char *s, char **end_out, uint64_t *val_out) {
  if (!isdigit((unsigned char)s[0])) return false;
  int base = 10;
  const char *p = s;
  if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
    base = 16;
    p += 2;
    if (!isxdigit((unsigned char)*p) || (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))) return false;
  } else if (p[0] == '0' && (p[1] == 'o' || p[1] == 'O')) {
    base = 8;
    p += 2;
    if (*p < '0' || *p > '7') return false;
  } else if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B')) {
    base = 2;
    p += 2;
    if (*p != '0' && *p != '1') return false;
  }
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(p, &end, base);
  if (errno != 0 || end == p) return false;
  if (end_out) *end_out = end;
  *val_out = (uint64_t)v;
  return true;
}

/* Strip AnTT line comments (`-- ...`) and nested block comments (`{- ... -}`) in place. */
static void strip_antt_comments_inplace(char *line, int *block_depth) {
  char *r = line;
  char *w = line;
  while (*r) {
    if (*block_depth > 0) {
      if (r[0] == '{' && r[1] == '-') {
        (*block_depth)++;
        r += 2;
      } else if (r[0] == '-' && r[1] == '}') {
        (*block_depth)--;
        r += 2;
        if (*block_depth == 0 && w > line && !isspace((unsigned char)w[-1])) {
          *w++ = ' ';
        }
      } else {
        r++;
      }
    } else {
      if (r[0] == '{' && r[1] == '-') {
        *block_depth = 1;
        r += 2;
      } else if (r[0] == '-' && r[1] == '-') {
        break;
      } else {
        *w++ = *r++;
      }
    }
  }
  *w = '\0';
}

static bool mask_bitwidth(uint64_t v, uint64_t w, uint64_t *out) {
  if (w == 0 || w > 64) return false;
  uint64_t mask = (w == 64) ? UINT64_MAX : ((1ULL << w) - 1ULL);
  *out = v & mask;
  return true;
}

static bool parse_u64_token_typed(const char *tok, uint64_t *out, uint64_t *out_width) {
  char buf[128];
  size_t n = strlen(tok);
  if (n == 0 || n >= sizeof(buf)) return false;
  memcpy(buf, tok, n + 1);
  char *s = trim(buf);
  if (s[0] == '\0') return false;
  if (isdigit((unsigned char)s[0])) {
    char *end = NULL;
    uint64_t v = 0;
    if (parse_antt_u64(s, &end, &v) && *end == '\0') {
      *out = v;
      if (out_width) *out_width = 0;
      return true;
    }
    return false;
  }
  const AnttConst *c = find_const(s);
  if (c != NULL) {
    *out = c->value;
    if (out_width) *out_width = c->width;
    return true;
  }
  return false;
}

static bool parse_u64_token(const char *tok, uint64_t *out) {
  return parse_u64_token_typed(tok, out, NULL);
}

static char *find_top_level_char(char *s, char target, bool find_last) {
  int depth = 0;
  char *found = NULL;
  for (char *p = s; *p; p++) {
    if (*p == '(') {
      depth++;
    } else if (*p == ')') {
      if (depth > 0) depth--;
    } else if (depth == 0 && *p == target) {
      found = p;
      if (!find_last) return found;
    }
  }
  return found;
}

static bool is_fully_parenthesized(const char *s) {
  size_t len = strlen(s);
  if (len < 2 || s[0] != '(' || s[len - 1] != ')') return false;
  int depth = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] == '(') {
      depth++;
    } else if (s[i] == ')') {
      depth--;
      if (depth == 0 && i + 1 < len) return false;
      if (depth < 0) return false;
    }
  }
  return depth == 0;
}

/* Parse simple constant RHS expressions used in AArch64User/Abi files:
 *   - decimal / hex literal: 183, 0x10000
 *   - bitvector literal:     0xC00000B7 # 32 (any width w in [1, 64])
 *   - negated bitvector:     neg (1 # 32), neg (1 # 64), neg (CONST), neg CONST
 *   - power of two:          2 ^ 48
 *   - product:               0x3FFFF * 4096, 2 ^ ARCH_MMAP_RND_BITS_MAX * 4096
 */
static bool eval_antt_expr(const char *raw, uint64_t *out, uint64_t *out_width) {
  char buf[256];
  size_t n = strlen(raw);
  if (n == 0 || n >= sizeof(buf)) return false;
  memcpy(buf, raw, n + 1);
  char *s = trim(buf);

  while (is_fully_parenthesized(s)) {
    s[strlen(s) - 1] = '\0';
    s = trim(s + 1);
  }
  if (*s == '\0') return false;

  /* A * B (split at last top-level '*') */
  char *mul = find_top_level_char(s, '*', true);
  if (mul) {
    *mul = '\0';
    uint64_t a = 0, b = 0;
    if (!eval_antt_expr(s, &a, NULL) || !eval_antt_expr(mul + 1, &b, NULL)) {
      return false;
    }
    if (a != 0 && b > UINT64_MAX / a) return false;
    *out = a * b;
    if (out_width) *out_width = 0;
    return true;
  }

  /* V # W (top-level bitvector literal with width W in [1, 64]) */
  char *hash = find_top_level_char(s, '#', false);
  if (hash) {
    *hash = '\0';
    uint64_t v = 0, w = 0;
    if (!eval_antt_expr(s, &v, NULL) || !parse_u64_token(hash + 1, &w)) return false;
    if (!mask_bitwidth(v, w, out)) return false;
    if (out_width) *out_width = w;
    return true;
  }

  /* A ^ B (top-level exponentiation) */
  char *powop = find_top_level_char(s, '^', false);
  if (powop) {
    *powop = '\0';
    uint64_t base = 0, exp = 0;
    if (!parse_u64_token(s, &base) || !parse_u64_token(powop + 1, &exp)) return false;
    if (exp == 0) {
      *out = 1;
      if (out_width) *out_width = 0;
      return true;
    }
    if (base == 0 || base == 1) {
      *out = base;
      if (out_width) *out_width = 0;
      return true;
    }
    if (base == 2) {
      if (exp >= 64) return false;
      *out = 1ULL << exp;
      if (out_width) *out_width = 0;
      return true;
    }
    uint64_t res = 1;
    for (uint64_t i = 0; i < exp; i++) {
      if (res > UINT64_MAX / base) return false;
      res *= base;
    }
    *out = res;
    if (out_width) *out_width = 0;
    return true;
  }

  /* neg (...) or neg CONST */
  if (strncmp(s, "neg", 3) == 0 && (s[3] == '(' || isspace((unsigned char)s[3]))) {
    char *inner = trim(s + 3);
    if (*inner == '\0') return false;
    if (is_fully_parenthesized(inner)) {
      inner[strlen(inner) - 1] = '\0';
      inner = trim(inner + 1);
    } else if (strpbrk(inner, " \t()") != NULL) {
      return false;
    }
    uint64_t v = 0, w = 0;
    if (!eval_antt_expr(inner, &v, &w)) return false;
    if (!mask_bitwidth(0ULL - v, w, out)) return false;
    if (out_width) *out_width = w;
    return true;
  }

  return parse_u64_token_typed(s, out, out_width);
}

static bool parse_antt_constants_file(const char *abi_dir, const char *filename) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/%s", abi_dir, filename);
  FILE *fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr, "FAIL: cannot open %s\n", path);
    g_failures++;
    return false;
  }

  char *line = NULL;
  size_t line_cap = 0;
  char pending_name[128] = {0};
  int block_depth = 0;

  while (read_full_line(fp, &line, &line_cap)) {
    strip_antt_comments_inplace(line, &block_depth);
    char *s = trim(line);
    if (*s == '\0') {
      continue;
    }

    if (strncmp(s, "unfoldable pub ", 15) == 0) {
      char *rest = s + 15;
      char *colon = strchr(rest, ':');
      if (colon) {
        /* Only capture 0-arity constants (no '→' in signature). */
        if (strstr(colon + 1, "\xE2\x86\x92") == NULL) {
          *colon = '\0';
          char *name = trim(rest);
          if (strchr(name, ' ') == NULL && strlen(name) < sizeof(pending_name)) {
            strcpy(pending_name, name);
          } else {
            pending_name[0] = '\0';
          }
        } else {
          pending_name[0] = '\0';
        }
      } else {
        pending_name[0] = '\0';
      }
      continue;
    }

    if (pending_name[0] != '\0') {
      size_t plen = strlen(pending_name);
      if (strncmp(s, pending_name, plen) == 0 && s[plen] == ' ' && s[plen + 1] == '=' &&
          s[plen + 2] == ' ') {
        uint64_t val = 0, width = 0;
        if (eval_antt_expr(s + plen + 3, &val, &width)) {
          if (g_nconsts < MAX_CONSTS) {
            strcpy(g_consts[g_nconsts].name, pending_name);
            g_consts[g_nconsts].value = val;
            g_consts[g_nconsts].width = width;
            snprintf(g_consts[g_nconsts].file, sizeof(g_consts[g_nconsts].file), "%s", filename);
            g_nconsts++;
          } else {
            fprintf(stderr, "FAIL: MAX_CONSTS (%d) exceeded while parsing %s (%s)\n", MAX_CONSTS,
                    filename, pending_name);
            g_failures++;
          }
        }
      }
      pending_name[0] = '\0';
    }
  }

  free(line);
  fclose(fp);
  return true;
}

static bool parse_sysno_file(const char *abi_dir) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/Sysno.antt", abi_dir);
  FILE *fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr, "FAIL: cannot open %s\n", path);
    g_failures++;
    return false;
  }

  enum {
    SYS_OUTSIDE = 0,
    SYS_EXPECT_NUM,
    SYS_EXPECT_COMMA,
    SYS_EXPECT_NAME,
    SYS_EXPECT_RPAREN
  } tuple_state = SYS_OUTSIDE;
  uint64_t cur_num = 0;
  char cur_name[128] = {0};

  char *line = NULL;
  size_t line_cap = 0;
  int block_depth = 0;
  bool in_numbers = false;
  while (read_full_line(fp, &line, &line_cap)) {
    strip_antt_comments_inplace(line, &block_depth);
    char *s = trim(line);
    if (*s == '\0') continue;

    if (!in_numbers) {
      if (strcmp(s, "numbers =") == 0 || strncmp(s, "numbers = [", 11) == 0) {
        in_numbers = true;
        char *lb = strchr(s, '[');
        if (!lb) continue;
        s = lb + 1;
      } else {
        continue;
      }
    }

    char *p = s;
    while (*p) {
      while (*p && isspace((unsigned char)*p)) p++;
      if (*p == '\0') break;

      if (tuple_state == SYS_OUTSIDE) {
        if (*p == ',' || *p == '[') {
          p++;
          continue;
        }
        if (*p == ']') {
          in_numbers = false;
          break;
        }
        if (*p == '(') {
          tuple_state = SYS_EXPECT_NUM;
          cur_num = 0;
          cur_name[0] = '\0';
          p++;
          continue;
        }
        fprintf(stderr, "FAIL: unexpected token in Sysno.antt numbers near `%s`\n", p);
        g_failures++;
        break;
      } else if (tuple_state == SYS_EXPECT_NUM) {
        char *end = NULL;
        if (!parse_antt_u64(p, &end, &cur_num) ||
            (*end != '\0' && !isspace((unsigned char)*end) && *end != ',')) {
          fprintf(stderr, "FAIL: malformed syscall number in Sysno.antt near `%s`\n", p);
          g_failures++;
          tuple_state = SYS_OUTSIDE;
          break;
        }
        p = end;
        tuple_state = SYS_EXPECT_COMMA;
      } else if (tuple_state == SYS_EXPECT_COMMA) {
        if (*p != ',') {
          fprintf(stderr, "FAIL: expected ',' in Sysno.antt tuple near `%s`\n", p);
          g_failures++;
          tuple_state = SYS_OUTSIDE;
          break;
        }
        p++;
        tuple_state = SYS_EXPECT_NAME;
      } else if (tuple_state == SYS_EXPECT_NAME) {
        if (strncmp(p, "Sysno.", 6) == 0) {
          p += 6;
        }
        char *name_start = p;
        while (*p && !isspace((unsigned char)*p) && *p != ')') p++;
        size_t nlen = (size_t)(p - name_start);
        if (nlen == 0 || nlen >= sizeof(cur_name)) {
          fprintf(stderr, "FAIL: invalid syscall name in Sysno.antt\n");
          g_failures++;
          tuple_state = SYS_OUTSIDE;
          break;
        }
        memcpy(cur_name, name_start, nlen);
        cur_name[nlen] = '\0';
        tuple_state = SYS_EXPECT_RPAREN;
      } else if (tuple_state == SYS_EXPECT_RPAREN) {
        if (*p != ')') {
          fprintf(stderr, "FAIL: expected ')' in Sysno.antt tuple near `%s`\n", p);
          g_failures++;
          tuple_state = SYS_OUTSIDE;
          break;
        }
        p++;
        if (g_nsyscalls < MAX_SYSCALLS) {
          g_syscalls[g_nsyscalls].num = cur_num;
          strcpy(g_syscalls[g_nsyscalls].name, cur_name);
          g_nsyscalls++;
        } else {
          fprintf(stderr, "FAIL: MAX_SYSCALLS (%d) exceeded while parsing Sysno.antt (%s)\n",
                  MAX_SYSCALLS, cur_name);
          g_failures++;
        }
        tuple_state = SYS_OUTSIDE;
      }
    }
    if (!in_numbers) break;
  }
  if (tuple_state != SYS_OUTSIDE) {
    fprintf(stderr, "FAIL: unterminated tuple in Sysno.antt\n");
    g_failures++;
  }
  free(line);
  fclose(fp);
  return true;
}

static bool parse_foreign_prctls(const char *abi_dir) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/Commands.antt", abi_dir);
  FILE *fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr, "FAIL: cannot open %s\n", path);
    g_failures++;
    return false;
  }

  char *line = NULL;
  size_t line_cap = 0;
  int block_depth = 0;
  bool in_list = false;
  while (read_full_line(fp, &line, &line_cap)) {
    strip_antt_comments_inplace(line, &block_depth);
    char *s = trim(line);
    if (*s == '\0') continue;

    if (!in_list) {
      if (strcmp(s, "foreignPrctls =") == 0 || strncmp(s, "foreignPrctls = [", 17) == 0) {
        in_list = true;
        char *lb = strchr(s, '[');
        if (!lb) continue;
        s = lb + 1;
      } else {
        continue;
      }
    }

    char *p = s;
    while (*p) {
      if (isdigit((unsigned char)*p)) {
        char *end = NULL;
        uint64_t v = 0;
        if (parse_antt_u64(p, &end, &v)) {
          if (g_nforeign_prctls < MAX_FOREIGN_PRCTLS) {
            g_foreign_prctls[g_nforeign_prctls++] = v;
          } else {
            fprintf(stderr,
                    "FAIL: MAX_FOREIGN_PRCTLS (%d) exceeded while parsing Commands.antt\n",
                    MAX_FOREIGN_PRCTLS);
            g_failures++;
          }
          p = end;
          continue;
        }
        fprintf(stderr, "FAIL: invalid or overflowing prctl literal in Commands.antt near `%s`\n",
                p);
        g_failures++;
        while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
        continue;
      }
      if (*p == ']') {
        in_list = false;
        break;
      }
      p++;
    }
    if (!in_list) break;
  }
  free(line);
  fclose(fp);
  if (g_nforeign_prctls == 0) {
    fprintf(stderr, "FAIL: failed to parse foreignPrctls from Commands.antt\n");
    g_failures++;
    return false;
  }
  return true;
}

static void append_text_chunk(char **buf, size_t *len, size_t *cap, const char *src, size_t n) {
  if (n == 0) return;
  size_t need = *len + n + 2; /* space separator + NUL */
  if (need > *cap) {
    size_t new_cap = (*cap == 0) ? 256 : *cap;
    while (new_cap < need) new_cap *= 2;
    char *grown = (char *)realloc(*buf, new_cap);
    if (!grown) {
      fprintf(stderr, "FAIL: out of memory growing vDSO byte buffer\n");
      g_failures++;
      return;
    }
    *buf = grown;
    *cap = new_cap;
  }
  if (*len > 0) {
    (*buf)[(*len)++] = ' ';
  }
  memcpy(*buf + *len, src, n);
  *len += n;
  (*buf)[*len] = '\0';
}

static size_t decode_vdso_byte_list(char *text, char *out, size_t cap) {
  size_t cur = 0;
  char *p = text;
  while (p && *p) {
    char *comma = find_top_level_char(p, ',', false);
    if (comma) *comma = '\0';
    char *item = trim(p);
    if (*item != '\0') {
      uint64_t v = 0, w = 0;
      if (!eval_antt_expr(item, &v, &w) || w != 8) {
        fprintf(stderr, "FAIL: invalid vDSO byte expression `%s` (expected 8-bit `v # 8`)\n", item);
        g_failures++;
      } else if (cur + 1 < cap) {
        out[cur++] = (char)(v & 0xFF);
        out[cur] = '\0';
      } else {
        fprintf(stderr, "FAIL: vDSO byte buffer overflow (cap %zu)\n", cap);
        g_failures++;
      }
    }
    p = comma ? (comma + 1) : NULL;
  }
  return cur;
}

static void reset_vdso_bytes(char *bytes_buf, size_t *bytes_len) {
  *bytes_len = 0;
  if (bytes_buf) bytes_buf[0] = '\0';
}

static void finish_vdso_byte_list(char *bytes_buf, size_t *bytes_len, char *out, size_t cap,
                                  size_t *out_len) {
  out[0] = '\0';
  if (bytes_buf && *bytes_len > 0) {
    *out_len = decode_vdso_byte_list(bytes_buf, out, cap);
  } else {
    *out_len = 0;
  }
  reset_vdso_bytes(bytes_buf, bytes_len);
}

static bool parse_vdso_file(const char *abi_dir) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/Vdso.antt", abi_dir);
  FILE *fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr, "FAIL: cannot open %s\n", path);
    g_failures++;
    return false;
  }

  enum {
    VDSO_OUTSIDE = 0,
    VDSO_EXPECT_CTOR,
    VDSO_EXPECT_COMMA,
    VDSO_EXPECT_LBRACKET,
    VDSO_IN_BYTES,
    VDSO_EXPECT_RPAREN
  } tuple_state = VDSO_OUTSIDE;

  char *line = NULL;
  size_t line_cap = 0;
  char *bytes_buf = NULL;
  size_t bytes_len = 0;
  size_t bytes_cap = 0;
  int block_depth = 0;
  bool in_prefix = false;
  bool prefix_opened = false;
  bool in_names = false;
  bool names_opened = false;
  bool expect_end_of_def = false;
  int cur_idx = -1;

  while (read_full_line(fp, &line, &line_cap)) {
    strip_antt_comments_inplace(line, &block_depth);
    bool indented = (line[0] == ' ' || line[0] == '\t');
    char *s = trim(line);
    if (*s == '\0') continue;

    if (expect_end_of_def) {
      if (indented) {
        fprintf(stderr, "FAIL: unexpected continuation line after vDSO definition: `%s`\n", s);
        g_failures++;
        continue;
      }
      expect_end_of_def = false;
    }

    if (!in_prefix && !in_names) {
      if (strncmp(s, "vdsoPrefix =", 12) == 0) {
        in_prefix = true;
        prefix_opened = false;
        reset_vdso_bytes(bytes_buf, &bytes_len);
        s = trim(s + 12);
        if (*s == '\0') continue;
      } else if (strncmp(s, "vdsoNames =", 11) == 0) {
        in_names = true;
        names_opened = false;
        tuple_state = VDSO_OUTSIDE;
        s = trim(s + 11);
        if (*s == '\0') continue;
      } else {
        continue;
      }
    }

    if (in_prefix) {
      if (!prefix_opened) {
        if (*s != '[') {
          fprintf(stderr, "FAIL: expected '[' for vdsoPrefix near `%s`\n", s);
          g_failures++;
          in_prefix = false;
          continue;
        }
        prefix_opened = true;
        s++;
      }
      char *rb = strchr(s, ']');
      size_t chunk_len = rb ? (size_t)(rb - s) : strlen(s);
      append_text_chunk(&bytes_buf, &bytes_len, &bytes_cap, s, chunk_len);
      if (rb) {
        finish_vdso_byte_list(bytes_buf, &bytes_len, g_vdso_prefix, sizeof(g_vdso_prefix),
                              &g_vdso_prefix_len);
        char *trail = trim(rb + 1);
        if (*trail != '\0') {
          fprintf(stderr, "FAIL: unexpected trailing tokens after vdsoPrefix: `%s`\n", trail);
          g_failures++;
        }
        in_prefix = false;
        prefix_opened = false;
        expect_end_of_def = true;
      }
      continue;
    }

    if (in_names) {
      char *p = s;
      while (*p) {
        if (tuple_state == VDSO_IN_BYTES) {
          char *rb = strchr(p, ']');
          size_t chunk_len = rb ? (size_t)(rb - p) : strlen(p);
          if (cur_idx >= 0) {
            append_text_chunk(&bytes_buf, &bytes_len, &bytes_cap, p, chunk_len);
          }
          if (rb) {
            if (cur_idx >= 0) {
              finish_vdso_byte_list(bytes_buf, &bytes_len, g_vdso_names[cur_idx].symbol,
                                    sizeof(g_vdso_names[0].symbol),
                                    &g_vdso_names[cur_idx].symbol_len);
            } else {
              reset_vdso_bytes(bytes_buf, &bytes_len);
            }
            tuple_state = VDSO_EXPECT_RPAREN;
            p = rb + 1;
          } else {
            break;
          }
          continue;
        }

        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;

        if (!names_opened) {
          if (*p != '[') {
            fprintf(stderr, "FAIL: expected '[' for vdsoNames near `%s`\n", p);
            g_failures++;
            in_names = false;
            break;
          }
          names_opened = true;
          p++;
          continue;
        }

        if (tuple_state == VDSO_OUTSIDE) {
          if (*p == ',') {
            p++;
            continue;
          }
          if (*p == ']') {
            char *trail = trim(p + 1);
            if (*trail != '\0') {
              fprintf(stderr, "FAIL: unexpected trailing tokens after vdsoNames: `%s`\n", trail);
              g_failures++;
            }
            in_names = false;
            names_opened = false;
            expect_end_of_def = true;
            break;
          }
          if (*p == '(') {
            tuple_state = VDSO_EXPECT_CTOR;
            reset_vdso_bytes(bytes_buf, &bytes_len);
            if (g_nvdso_names < MAX_VDSO_NAMES) {
              cur_idx = (int)g_nvdso_names++;
              g_vdso_names[cur_idx].ctor[0] = '\0';
              g_vdso_names[cur_idx].symbol[0] = '\0';
              g_vdso_names[cur_idx].symbol_len = 0;
            } else {
              fprintf(stderr, "FAIL: MAX_VDSO_NAMES (%d) exceeded while parsing Vdso.antt\n",
                      MAX_VDSO_NAMES);
              g_failures++;
              cur_idx = -1;
            }
            p++;
            continue;
          }
          fprintf(stderr, "FAIL: unexpected token in vdsoNames near `%s`\n", p);
          g_failures++;
          break;
        } else if (tuple_state == VDSO_EXPECT_CTOR) {
          char *start = p;
          while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != '[' && *p != ')') p++;
          size_t clen = (size_t)(p - start);
          char ctor_buf[128];
          if (clen >= sizeof(ctor_buf)) clen = sizeof(ctor_buf) - 1;
          memcpy(ctor_buf, start, clen);
          ctor_buf[clen] = '\0';
          char *ctor = ctor_buf;
          if (strncmp(ctor, "Sysno.", 6) == 0) {
            ctor += 6;
          }
          if (cur_idx >= 0) {
            size_t final_len = strlen(ctor);
            if (final_len == 0 || final_len >= sizeof(g_vdso_names[0].ctor)) {
              fprintf(stderr, "FAIL: invalid vDSO constructor `%s` in Vdso.antt\n", ctor);
              g_failures++;
            } else {
              strcpy(g_vdso_names[cur_idx].ctor, ctor);
            }
          }
          tuple_state = VDSO_EXPECT_COMMA;
        } else if (tuple_state == VDSO_EXPECT_COMMA) {
          if (*p != ',') {
            fprintf(stderr, "FAIL: expected ',' after vDSO constructor near `%s`\n", p);
            g_failures++;
            tuple_state = VDSO_OUTSIDE;
            cur_idx = -1;
            break;
          }
          tuple_state = VDSO_EXPECT_LBRACKET;
          p++;
        } else if (tuple_state == VDSO_EXPECT_LBRACKET) {
          if (*p != '[') {
            fprintf(stderr, "FAIL: expected '[' for vDSO symbol bytes near `%s`\n", p);
            g_failures++;
            tuple_state = VDSO_OUTSIDE;
            cur_idx = -1;
            break;
          }
          reset_vdso_bytes(bytes_buf, &bytes_len);
          tuple_state = VDSO_IN_BYTES;
          p++;
        } else if (tuple_state == VDSO_EXPECT_RPAREN) {
          if (*p != ')') {
            fprintf(stderr, "FAIL: expected ')' after vDSO byte list near `%s`\n", p);
            g_failures++;
            tuple_state = VDSO_OUTSIDE;
            cur_idx = -1;
            break;
          }
          tuple_state = VDSO_OUTSIDE;
          cur_idx = -1;
          p++;
        }
      }
    }
  }
  if (tuple_state != VDSO_OUTSIDE || in_prefix || in_names) {
    fprintf(stderr, "FAIL: unterminated vDSO definition in Vdso.antt\n");
    g_failures++;
  }
  free(bytes_buf);
  free(line);
  fclose(fp);
  return true;
}

static void check_const_eq(const char *name, uint64_t expected, const char *source) {
  const AnttConst *c = find_const(name);
  if (!c) {
    fprintf(stderr, "FAIL: constant `%s` not found in parsed AArch64User/Abi/*.antt\n", name);
    g_failures++;
    return;
  }
  g_checked_consts++;
  if (c->value != expected) {
    fprintf(stderr,
            "FAIL: %s (%s): AArch64User has 0x%" PRIx64 " (%" PRIu64 "), %s has 0x%" PRIx64
            " (%" PRIu64 ")\n",
            name, c->file, c->value, c->value, source, expected, expected);
    g_failures++;
  }
}

static void check_file_const_eq(const char *file, const char *name, uint64_t expected,
                                const char *source) {
  const AnttConst *c = find_file_const(file, name);
  if (!c) {
    fprintf(stderr, "FAIL: constant `%s` not found in %s\n", name, file);
    g_failures++;
    return;
  }
  g_checked_consts++;
  if (c->value != expected) {
    fprintf(stderr,
            "FAIL: %s (%s): AArch64User has 0x%" PRIx64 " (%" PRIu64 "), %s has 0x%" PRIx64
            " (%" PRIu64 ")\n",
            name, c->file, c->value, c->value, source, expected, expected);
    g_failures++;
  }
}

static bool parse_define_macro_u64(char *line, char *macro_out, size_t macro_cap, uint64_t *val_out) {
  char *s = trim(line);
  if (*s != '#') return false;
  char *p = s + 1;
  while (*p && (*p == ' ' || *p == '\t')) p++;
  if (strncmp(p, "define", 6) != 0 || !isspace((unsigned char)p[6])) return false;
  p += 6;
  while (*p && isspace((unsigned char)*p)) p++;
  char *name_start = p;
  while (*p && !isspace((unsigned char)*p)) p++;
  size_t name_len = (size_t)(p - name_start);
  if (name_len == 0 || name_len >= macro_cap || !isspace((unsigned char)*p)) return false;
  while (*p && isspace((unsigned char)*p)) p++;

  bool has_paren = false;
  if (*p == '(') {
    has_paren = true;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
  }
  if (!isdigit((unsigned char)*p)) return false;
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(p, &end, 0);
  if (errno != 0 || end == p) return false;

  /* Accept valid C11 integer suffixes: u/U optionally paired with l/L or ll/LL (matching case). */
  if (*end == 'u' || *end == 'U') {
    end++;
    if (*end == 'l' || *end == 'L') {
      char lch = *end++;
      if (*end == lch) end++;
    }
  } else if (*end == 'l' || *end == 'L') {
    char lch = *end++;
    if (*end == lch) end++;
    if (*end == 'u' || *end == 'U') end++;
  }
  if (has_paren) {
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != ')') return false;
    end++;
  }
  for (;;) {
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end == '\0') break;
    if (end[0] == '/' && end[1] == '/') break;
    if (end[0] == '/' && end[1] == '*') {
      char *close = strstr(end + 2, "*/");
      if (!close) break; /* unclosed multi-line comment starts at end of directive */
      end = close + 2;
      continue;
    }
    return false;
  }

  memcpy(macro_out, name_start, name_len);
  macro_out[name_len] = '\0';
  *val_out = (uint64_t)v;
  return true;
}

static bool lookup_kernel_define(const char *hdr_path, const char *macro, uint64_t *out) {
  if (!hdr_path || hdr_path[0] == '\0' || !macro || macro[0] == '\0') return false;
  FILE *fp = fopen(hdr_path, "r");
  if (!fp) return false;
  char *line = NULL;
  size_t line_cap = 0;
  char found_macro[160];
  bool found = false;
  while (read_full_line(fp, &line, &line_cap)) {
    uint64_t v = 0;
    if (parse_define_macro_u64(line, found_macro, sizeof(found_macro), &v) &&
        strcmp(found_macro, macro) == 0) {
      *out = v;
      found = true;
      break;
    }
  }
  free(line);
  fclose(fp);
  return found;
}

static bool find_kernel_unistd64_max_nr(const char *kernel_hdr_path, uint64_t *out_max) {
  if (!kernel_hdr_path || kernel_hdr_path[0] == '\0') return false;
  FILE *fp = fopen(kernel_hdr_path, "r");
  if (!fp) return false;
  char *line = NULL;
  size_t line_cap = 0;
  char macro[160];
  bool found = false;
  uint64_t max_nr = 0;
  while (read_full_line(fp, &line, &line_cap)) {
    uint64_t v = 0;
    if (!parse_define_macro_u64(line, macro, sizeof(macro), &v)) continue;
    if (strncmp(macro, "__NR_", 5) != 0) continue;
    if (strcmp(macro, "__NR_syscalls") == 0) continue;
    if (!found || v > max_nr) {
      max_nr = v;
      found = true;
    }
  }
  free(line);
  fclose(fp);
  if (found) *out_max = max_nr;
  return found;
}

#define CHECK_HDR(sym) check_const_eq(#sym, (uint64_t)(sym), "linux-arm64 header")
#define CHECK_HDR_U32(sym) check_const_eq(#sym, (uint64_t)(uint32_t)(sym), "linux-arm64 header")
#define CHECK_FILE_HDR(file, name, val, src) check_file_const_eq((file), (name), (uint64_t)(val), (src))
#define CHECK_STRUCT(expr, expected, desc)                                              \
  do {                                                                                  \
    g_checked_structs++;                                                                \
    size_t _got = (size_t)(expr);                                                       \
    if (_got != (size_t)(expected)) {                                                   \
      fprintf(stderr, "FAIL: %s: got %zu, expected %zu\n", (desc), _got,                \
              (size_t)(expected));                                                      \
      g_failures++;                                                                     \
    }                                                                                   \
  } while (0)

typedef struct {
  const char *name;
  bool in_libc_header;
  uint64_t nr;
} ExpectedSyscall;

#define SYS_ENTRY_HOST(name, fallback)                                                  \
  {                                                                                     \
    #name,                                                                              \
    true,                                                                               \
    (uint64_t)__NR_##name                                                               \
  }

/* Macro helpers so every syscall present in <asm/unistd.h> uses the real header value,
 * while unified Linux 6.10-6.18 syscalls (462..469) newer than Ubuntu 24.04's
 * linux-libc-dev (6.8) are explicitly flagged and cross-checked against kernel
 * unistd_64.h when installed. */
static const ExpectedSyscall g_expected_syscalls[] = {
  /* Verified directly against <asm/unistd.h> */
  { "setxattr", true, __NR_setxattr },
  { "lsetxattr", true, __NR_lsetxattr },
  { "fsetxattr", true, __NR_fsetxattr },
  { "getxattr", true, __NR_getxattr },
  { "lgetxattr", true, __NR_lgetxattr },
  { "fgetxattr", true, __NR_fgetxattr },
  { "listxattr", true, __NR_listxattr },
  { "llistxattr", true, __NR_llistxattr },
  { "flistxattr", true, __NR_flistxattr },
  { "removexattr", true, __NR_removexattr },
  { "lremovexattr", true, __NR_lremovexattr },
  { "fremovexattr", true, __NR_fremovexattr },
  { "getcwd", true, __NR_getcwd },
  { "eventfd2", true, __NR_eventfd2 },
  { "epoll_create1", true, __NR_epoll_create1 },
  { "epoll_ctl", true, __NR_epoll_ctl },
  { "epoll_pwait", true, __NR_epoll_pwait },
  { "dup", true, __NR_dup },
  { "dup3", true, __NR_dup3 },
  { "fcntl", true, __NR_fcntl },
  { "inotify_init1", true, __NR_inotify_init1 },
  { "inotify_add_watch", true, __NR_inotify_add_watch },
  { "inotify_rm_watch", true, __NR_inotify_rm_watch },
  { "ioctl", true, __NR_ioctl },
  { "ioprio_set", true, __NR_ioprio_set },
  { "ioprio_get", true, __NR_ioprio_get },
  { "flock", true, __NR_flock },
  { "mknodat", true, __NR_mknodat },
  { "mkdirat", true, __NR_mkdirat },
  { "unlinkat", true, __NR_unlinkat },
  { "symlinkat", true, __NR_symlinkat },
  { "linkat", true, __NR_linkat },
  { "renameat", true, __NR_renameat },
  { "umount2", true, __NR_umount2 },
  { "mount", true, __NR_mount },
  { "pivot_root", true, __NR_pivot_root },
  { "statfs", true, __NR_statfs },
  { "fstatfs", true, __NR_fstatfs },
  { "truncate", true, __NR_truncate },
  { "ftruncate", true, __NR_ftruncate },
  { "fallocate", true, __NR_fallocate },
  { "faccessat", true, __NR_faccessat },
  { "chdir", true, __NR_chdir },
  { "fchdir", true, __NR_fchdir },
  { "chroot", true, __NR_chroot },
  { "fchmod", true, __NR_fchmod },
  { "fchmodat", true, __NR_fchmodat },
  { "fchownat", true, __NR_fchownat },
  { "fchown", true, __NR_fchown },
  { "openat", true, __NR_openat },
  { "close", true, __NR_close },
  { "vhangup", true, __NR_vhangup },
  { "pipe2", true, __NR_pipe2 },
  { "quotactl", true, __NR_quotactl },
  { "getdents64", true, __NR_getdents64 },
  { "lseek", true, __NR_lseek },
  { "read", true, __NR_read },
  { "write", true, __NR_write },
  { "readv", true, __NR_readv },
  { "writev", true, __NR_writev },
  { "pread64", true, __NR_pread64 },
  { "pwrite64", true, __NR_pwrite64 },
  { "preadv", true, __NR_preadv },
  { "pwritev", true, __NR_pwritev },
  { "sendfile", true, __NR_sendfile },
  { "pselect6", true, __NR_pselect6 },
  { "ppoll", true, __NR_ppoll },
  { "signalfd4", true, __NR_signalfd4 },
  { "splice", true, __NR_splice },
  { "tee", true, __NR_tee },
  { "readlinkat", true, __NR_readlinkat },
  { "newfstatat", true, __NR_newfstatat },
  { "fstat", true, __NR_fstat },
  { "sync", true, __NR_sync },
  { "fsync", true, __NR_fsync },
  { "fdatasync", true, __NR_fdatasync },
  { "sync_file_range", true, __NR_sync_file_range },
  { "timerfd_create", true, __NR_timerfd_create },
  { "timerfd_settime", true, __NR_timerfd_settime },
  { "timerfd_gettime", true, __NR_timerfd_gettime },
  { "utimensat", true, __NR_utimensat },
  { "capget", true, __NR_capget },
  { "capset", true, __NR_capset },
  { "personality", true, __NR_personality },
  { "exit", true, __NR_exit },
  { "exit_group", true, __NR_exit_group },
  { "waitid", true, __NR_waitid },
  { "set_tid_address", true, __NR_set_tid_address },
  { "unshare", true, __NR_unshare },
  { "futex", true, __NR_futex },
  { "set_robust_list", true, __NR_set_robust_list },
  { "get_robust_list", true, __NR_get_robust_list },
  { "nanosleep", true, __NR_nanosleep },
  { "getitimer", true, __NR_getitimer },
  { "setitimer", true, __NR_setitimer },
  { "timer_create", true, __NR_timer_create },
  { "timer_gettime", true, __NR_timer_gettime },
  { "timer_getoverrun", true, __NR_timer_getoverrun },
  { "timer_settime", true, __NR_timer_settime },
  { "timer_delete", true, __NR_timer_delete },
  { "clock_settime", true, __NR_clock_settime },
  { "clock_gettime", true, __NR_clock_gettime },
  { "clock_getres", true, __NR_clock_getres },
  { "clock_nanosleep", true, __NR_clock_nanosleep },
  { "syslog", true, __NR_syslog },
  { "sched_setparam", true, __NR_sched_setparam },
  { "sched_setscheduler", true, __NR_sched_setscheduler },
  { "sched_getscheduler", true, __NR_sched_getscheduler },
  { "sched_getparam", true, __NR_sched_getparam },
  { "sched_setaffinity", true, __NR_sched_setaffinity },
  { "sched_getaffinity", true, __NR_sched_getaffinity },
  { "sched_yield", true, __NR_sched_yield },
  { "sched_get_priority_max", true, __NR_sched_get_priority_max },
  { "sched_get_priority_min", true, __NR_sched_get_priority_min },
  { "sched_rr_get_interval", true, __NR_sched_rr_get_interval },
  { "restart_syscall", true, __NR_restart_syscall },
  { "kill", true, __NR_kill },
  { "tkill", true, __NR_tkill },
  { "tgkill", true, __NR_tgkill },
  { "sigaltstack", true, __NR_sigaltstack },
  { "rt_sigsuspend", true, __NR_rt_sigsuspend },
  { "rt_sigaction", true, __NR_rt_sigaction },
  { "rt_sigprocmask", true, __NR_rt_sigprocmask },
  { "rt_sigpending", true, __NR_rt_sigpending },
  { "rt_sigtimedwait", true, __NR_rt_sigtimedwait },
  { "rt_sigqueueinfo", true, __NR_rt_sigqueueinfo },
  { "rt_sigreturn", true, __NR_rt_sigreturn },
  { "setpriority", true, __NR_setpriority },
  { "getpriority", true, __NR_getpriority },
  { "setregid", true, __NR_setregid },
  { "setgid", true, __NR_setgid },
  { "setreuid", true, __NR_setreuid },
  { "setuid", true, __NR_setuid },
  { "setresuid", true, __NR_setresuid },
  { "getresuid", true, __NR_getresuid },
  { "setresgid", true, __NR_setresgid },
  { "getresgid", true, __NR_getresgid },
  { "setfsuid", true, __NR_setfsuid },
  { "setfsgid", true, __NR_setfsgid },
  { "times", true, __NR_times },
  { "setpgid", true, __NR_setpgid },
  { "getpgid", true, __NR_getpgid },
  { "getsid", true, __NR_getsid },
  { "setsid", true, __NR_setsid },
  { "getgroups", true, __NR_getgroups },
  { "setgroups", true, __NR_setgroups },
  { "uname", true, __NR_uname },
  { "sethostname", true, __NR_sethostname },
  { "setdomainname", true, __NR_setdomainname },
  { "getrlimit", true, __NR_getrlimit },
  { "setrlimit", true, __NR_setrlimit },
  { "getrusage", true, __NR_getrusage },
  { "umask", true, __NR_umask },
  { "prctl", true, __NR_prctl },
  { "getcpu", true, __NR_getcpu },
  { "gettimeofday", true, __NR_gettimeofday },
  { "settimeofday", true, __NR_settimeofday },
  { "adjtimex", true, __NR_adjtimex },
  { "getpid", true, __NR_getpid },
  { "getppid", true, __NR_getppid },
  { "getuid", true, __NR_getuid },
  { "geteuid", true, __NR_geteuid },
  { "getgid", true, __NR_getgid },
  { "getegid", true, __NR_getegid },
  { "gettid", true, __NR_gettid },
  { "sysinfo", true, __NR_sysinfo },
  { "mq_open", true, __NR_mq_open },
  { "mq_unlink", true, __NR_mq_unlink },
  { "mq_timedsend", true, __NR_mq_timedsend },
  { "mq_timedreceive", true, __NR_mq_timedreceive },
  { "mq_notify", true, __NR_mq_notify },
  { "mq_getsetattr", true, __NR_mq_getsetattr },
  { "msgget", true, __NR_msgget },
  { "msgctl", true, __NR_msgctl },
  { "msgrcv", true, __NR_msgrcv },
  { "msgsnd", true, __NR_msgsnd },
  { "semget", true, __NR_semget },
  { "semctl", true, __NR_semctl },
  { "semtimedop", true, __NR_semtimedop },
  { "semop", true, __NR_semop },
  { "shmget", true, __NR_shmget },
  { "shmctl", true, __NR_shmctl },
  { "shmat", true, __NR_shmat },
  { "shmdt", true, __NR_shmdt },
  { "socket", true, __NR_socket },
  { "socketpair", true, __NR_socketpair },
  { "bind", true, __NR_bind },
  { "listen", true, __NR_listen },
  { "accept", true, __NR_accept },
  { "connect", true, __NR_connect },
  { "getsockname", true, __NR_getsockname },
  { "getpeername", true, __NR_getpeername },
  { "sendto", true, __NR_sendto },
  { "recvfrom", true, __NR_recvfrom },
  { "setsockopt", true, __NR_setsockopt },
  { "getsockopt", true, __NR_getsockopt },
  { "shutdown", true, __NR_shutdown },
  { "sendmsg", true, __NR_sendmsg },
  { "recvmsg", true, __NR_recvmsg },
  { "readahead", true, __NR_readahead },
  { "brk", true, __NR_brk },
  { "munmap", true, __NR_munmap },
  { "mremap", true, __NR_mremap },
  { "add_key", true, __NR_add_key },
  { "request_key", true, __NR_request_key },
  { "keyctl", true, __NR_keyctl },
  { "clone", true, __NR_clone },
  { "execve", true, __NR_execve },
  { "mmap", true, __NR_mmap },
  { "fadvise64", true, __NR_fadvise64 },
  { "mprotect", true, __NR_mprotect },
  { "msync", true, __NR_msync },
  { "mlock", true, __NR_mlock },
  { "munlock", true, __NR_munlock },
  { "mlockall", true, __NR_mlockall },
  { "munlockall", true, __NR_munlockall },
  { "mincore", true, __NR_mincore },
  { "madvise", true, __NR_madvise },
  { "mbind", true, __NR_mbind },
  { "get_mempolicy", true, __NR_get_mempolicy },
  { "set_mempolicy", true, __NR_set_mempolicy },
  { "rt_tgsigqueueinfo", true, __NR_rt_tgsigqueueinfo },
  { "accept4", true, __NR_accept4 },
  { "recvmmsg", true, __NR_recvmmsg },
  { "wait4", true, __NR_wait4 },
  { "prlimit64", true, __NR_prlimit64 },
  { "name_to_handle_at", true, __NR_name_to_handle_at },
  { "clock_adjtime", true, __NR_clock_adjtime },
  { "syncfs", true, __NR_syncfs },
  { "setns", true, __NR_setns },
  { "sendmmsg", true, __NR_sendmmsg },
  { "process_vm_readv", true, __NR_process_vm_readv },
  { "process_vm_writev", true, __NR_process_vm_writev },
  { "kcmp", true, __NR_kcmp },
  { "sched_setattr", true, __NR_sched_setattr },
  { "sched_getattr", true, __NR_sched_getattr },
  { "renameat2", true, __NR_renameat2 },
  { "seccomp", true, __NR_seccomp },
  { "getrandom", true, __NR_getrandom },
  { "memfd_create", true, __NR_memfd_create },
  { "execveat", true, __NR_execveat },
  { "membarrier", true, __NR_membarrier },
  { "mlock2", true, __NR_mlock2 },
  { "copy_file_range", true, __NR_copy_file_range },
  { "preadv2", true, __NR_preadv2 },
  { "pwritev2", true, __NR_pwritev2 },
  { "pkey_alloc", true, __NR_pkey_alloc },
  { "statx", true, __NR_statx },
  { "rseq", true, __NR_rseq },
  { "pidfd_send_signal", true, __NR_pidfd_send_signal },
  { "open_tree", true, __NR_open_tree },
  { "move_mount", true, __NR_move_mount },
  { "fsopen", true, __NR_fsopen },
  { "fsconfig", true, __NR_fsconfig },
  { "fsmount", true, __NR_fsmount },
  { "fspick", true, __NR_fspick },
  { "pidfd_open", true, __NR_pidfd_open },
  { "clone3", true, __NR_clone3 },
  { "close_range", true, __NR_close_range },
  { "openat2", true, __NR_openat2 },
  { "pidfd_getfd", true, __NR_pidfd_getfd },
  { "faccessat2", true, __NR_faccessat2 },
  { "epoll_pwait2", true, __NR_epoll_pwait2 },
  { "mount_setattr", true, __NR_mount_setattr },
  { "quotactl_fd", true, __NR_quotactl_fd },
  { "landlock_create_ruleset", true, __NR_landlock_create_ruleset },
  { "landlock_add_rule", true, __NR_landlock_add_rule },
  { "landlock_restrict_self", true, __NR_landlock_restrict_self },
  { "futex_waitv", true, __NR_futex_waitv },
  { "set_mempolicy_home_node", true, __NR_set_mempolicy_home_node },
  { "cachestat", true, __NR_cachestat },
  { "fchmodat2", true, __NR_fchmodat2 },
  { "statmount", true, __NR_statmount },
  { "listmount", true, __NR_listmount },
  { "lsm_get_self_attr", true, __NR_lsm_get_self_attr },
  { "lsm_list_modules", true, __NR_lsm_list_modules },
  /* Unified Linux 6.10-6.18 syscalls (462..469): use <asm/unistd.h> when present,
   * otherwise Linux 6.18 unified table (cross-checked against kernel unistd_64.h if present). */
#ifdef __NR_mseal
  { "mseal", true, __NR_mseal },
#else
  { "mseal", false, 462 },
#endif
#ifdef __NR_setxattrat
  { "setxattrat", true, __NR_setxattrat },
#else
  { "setxattrat", false, 463 },
#endif
#ifdef __NR_getxattrat
  { "getxattrat", true, __NR_getxattrat },
#else
  { "getxattrat", false, 464 },
#endif
#ifdef __NR_listxattrat
  { "listxattrat", true, __NR_listxattrat },
#else
  { "listxattrat", false, 465 },
#endif
#ifdef __NR_removexattrat
  { "removexattrat", true, __NR_removexattrat },
#else
  { "removexattrat", false, 466 },
#endif
#ifdef __NR_open_tree_attr
  { "open_tree_attr", true, __NR_open_tree_attr },
#else
  { "open_tree_attr", false, 467 },
#endif
#ifdef __NR_file_getattr
  { "file_getattr", true, __NR_file_getattr },
#else
  { "file_getattr", false, 468 },
#endif
#ifdef __NR_file_setattr
  { "file_setattr", true, __NR_file_setattr },
#else
  { "file_setattr", false, 469 },
#endif
};

static bool lookup_kernel_unistd64(const char *kernel_hdr_path, const char *name, uint64_t *out) {
  if (!name || name[0] == '\0') return false;
  char macro[160];
  int n = snprintf(macro, sizeof(macro), "__NR_%s", name);
  if (n < 0 || (size_t)n >= sizeof(macro)) return false;
  return lookup_kernel_define(kernel_hdr_path, macro, out);
}

static void verify_syscalls(const char *kernel_unistd64) {
  const size_t expected_count = sizeof(g_expected_syscalls) / sizeof(g_expected_syscalls[0]);
  if (expected_count != 284) {
    fprintf(stderr, "FAIL: internal expected syscall table has %zu entries, expected 284\n",
            expected_count);
    g_failures++;
  }
  if (g_nsyscalls != 284) {
    fprintf(stderr, "FAIL: parsed %zu syscalls from Sysno.antt, expected 284\n", g_nsyscalls);
    g_failures++;
  }

  /* Verify uniqueness and Linux 6.18 arm64 range/gap invariants. */
  for (size_t i = 0; i < g_nsyscalls; i++) {
    uint64_t num = g_syscalls[i].num;
    if (num >= 470 || num == 18 || num == 42 || (num >= 244 && num <= 259) ||
        (num >= 295 && num <= 423)) {
      fprintf(stderr, "FAIL: syscall %s has unassigned/ni_syscall number %" PRIu64 "\n",
              g_syscalls[i].name, num);
      g_failures++;
    }
    for (size_t j = i + 1; j < g_nsyscalls; j++) {
      if (g_syscalls[i].num == g_syscalls[j].num) {
        fprintf(stderr, "FAIL: duplicate syscall number %" PRIu64 " (%s vs %s)\n", num,
                g_syscalls[i].name, g_syscalls[j].name);
        g_failures++;
      }
      if (strcmp(g_syscalls[i].name, g_syscalls[j].name) == 0) {
        fprintf(stderr, "FAIL: duplicate syscall name %s\n", g_syscalls[i].name);
        g_failures++;
      }
    }
  }

  int from_libc = 0;
  int from_unified = 0;
  int confirmed_kernel_hdr = 0;

  for (size_t i = 0; i < g_nsyscalls; i++) {
    const ExpectedSyscall *exp = NULL;
    for (size_t j = 0; j < expected_count; j++) {
      if (strcmp(g_syscalls[i].name, g_expected_syscalls[j].name) == 0) {
        exp = &g_expected_syscalls[j];
        break;
      }
    }
    if (!exp) {
      fprintf(stderr, "FAIL: unexpected syscall `%s` (%" PRIu64 ") in Sysno.antt\n",
              g_syscalls[i].name, g_syscalls[i].num);
      g_failures++;
      continue;
    }
    if (g_syscalls[i].num != exp->nr) {
      fprintf(stderr, "FAIL: syscall `%s`: Sysno.antt has %" PRIu64 ", header/ABI has %" PRIu64 "\n",
              g_syscalls[i].name, g_syscalls[i].num, exp->nr);
      g_failures++;
      continue;
    }
    if (exp->in_libc_header) {
      from_libc++;
    } else {
      from_unified++;
      uint64_t kh_nr = 0;
      if (lookup_kernel_unistd64(kernel_unistd64, exp->name, &kh_nr)) {
        if (kh_nr != g_syscalls[i].num) {
          fprintf(stderr,
                  "FAIL: syscall `%s`: Sysno.antt has %" PRIu64 ", kernel unistd_64.h has %" PRIu64
                  "\n",
                  exp->name, g_syscalls[i].num, kh_nr);
          g_failures++;
        } else {
          confirmed_kernel_hdr++;
        }
      }
    }
  }

  printf("Syscalls: %zu parsed, %d verified via <asm/unistd.h>, %d verified via Linux 6.18 "
         "unified table (462..469)",
         g_nsyscalls, from_libc, from_unified);
  if (from_unified > 0 && confirmed_kernel_hdr > 0) {
    printf(" [%d/%d also confirmed in kernel unistd_64.h]", confirmed_kernel_hdr, from_unified);
  }
  printf("\n");
}

static void verify_vdso(void) {
  static const char *const expected_vdso[5] = {
    "clock_gettime", "clock_getres", "gettimeofday", "getrandom", "rt_sigreturn"
  };
  const char *expected_prefix = "__kernel_";
  const size_t expected_prefix_len = strlen(expected_prefix);
  g_checked_consts++;
  if (g_vdso_prefix_len != expected_prefix_len ||
      memcmp(g_vdso_prefix, expected_prefix, expected_prefix_len) != 0) {
    fprintf(stderr,
            "FAIL: Vdso.antt vdsoPrefix got `%.*s` (len %zu), expected `%s` (len %zu)\n",
            (int)g_vdso_prefix_len, g_vdso_prefix, g_vdso_prefix_len, expected_prefix,
            expected_prefix_len);
    g_failures++;
  }
  g_checked_consts++;
  if (g_nvdso_names != 5) {
    fprintf(stderr, "FAIL: Vdso.antt vdsoNames has %zu entries, expected 5\n", g_nvdso_names);
    g_failures++;
  } else {
    for (size_t i = 0; i < 5; i++) {
      const size_t exp_len = strlen(expected_vdso[i]);
      g_checked_consts++;
      if (strcmp(g_vdso_names[i].ctor, expected_vdso[i]) != 0 ||
          g_vdso_names[i].symbol_len != exp_len ||
          memcmp(g_vdso_names[i].symbol, expected_vdso[i], exp_len) != 0) {
        fprintf(stderr,
                "FAIL: Vdso.antt vdsoNames[%zu] got (%s, `%.*s`, len %zu), expected (%s, `%s`, "
                "len %zu)\n",
                i, g_vdso_names[i].ctor, (int)g_vdso_names[i].symbol_len, g_vdso_names[i].symbol,
                g_vdso_names[i].symbol_len, expected_vdso[i], expected_vdso[i], exp_len);
        g_failures++;
      }
    }
  }
}

static void verify_nr_syscalls(const char *kernel_unistd64) {
  const uint64_t linux618_nr_syscalls = 470; /* __NR_file_setattr (469) + 1 */
  check_const_eq("NR_syscalls", linux618_nr_syscalls, "Linux 6.18 arm64 __NR_syscalls");
  uint64_t kh_nr = 0;
  if (lookup_kernel_unistd64(kernel_unistd64, "syscalls", &kh_nr)) {
    g_checked_consts++;
    uint64_t file_setattr_nr = 0;
    uint64_t max_nr = 0;
    bool has_file_setattr =
        lookup_kernel_unistd64(kernel_unistd64, "file_setattr", &file_setattr_nr);
    bool has_max = find_kernel_unistd64_max_nr(kernel_unistd64, &max_nr);
    if (!has_max) {
      fprintf(stderr,
              "FAIL: kernel unistd_64.h defines __NR_syscalls=%" PRIu64
              " with no __NR_* syscall definitions\n",
              kh_nr);
      g_failures++;
    } else if (kh_nr <= max_nr) {
      fprintf(stderr,
              "FAIL: kernel unistd_64.h __NR_syscalls (%" PRIu64
              ") must exceed highest __NR_* (%" PRIu64 ")\n",
              kh_nr, max_nr);
      g_failures++;
    } else if (has_file_setattr && kh_nr < linux618_nr_syscalls) {
      fprintf(stderr,
              "FAIL: kernel unistd_64.h __NR_syscalls is %" PRIu64
              ", expected >= %" PRIu64 " (Linux 6.18 arm64 ABI)\n",
              kh_nr, linux618_nr_syscalls);
      g_failures++;
    } else if (!has_file_setattr && kh_nr < linux618_nr_syscalls) {
      printf("Note: host kernel unistd_64.h predates Linux 6.18 (__NR_syscalls=%" PRIu64
             ", highest __NR_*=%" PRIu64 ", __NR_file_setattr absent)\n",
             kh_nr, max_nr);
    }
  }
}

#ifndef CHECK_UAPI_NO_MAIN
int main(int argc, char **argv) {
  reset_parser_state();
  const char *abi_dir = (argc >= 2) ? argv[1] : "aarch64-user/AArch64User/Abi";
  const char *kernel_unistd64 = (argc >= 3) ? argv[2] : "";
  const char *kernel_prctl_h = (argc >= 4) ? argv[3] : "";

  parse_antt_constants_file(abi_dir, "Limits.antt");
  parse_antt_constants_file(abi_dir, "Errno.antt");
  parse_antt_constants_file(abi_dir, "Flags.antt");
  parse_antt_constants_file(abi_dir, "Commands.antt");
  parse_antt_constants_file(abi_dir, "ElfNumbers.antt");
  parse_antt_constants_file(abi_dir, "Bpf.antt");
  parse_antt_constants_file(abi_dir, "Signal.antt");
  parse_antt_constants_file(abi_dir, "Sigframe.antt");
  parse_antt_constants_file(abi_dir, "Wait.antt");
  parse_foreign_prctls(abi_dir);
  parse_vdso_file(abi_dir);
  parse_sysno_file(abi_dir);

  /* 1. All 284 Linux 6.18 AArch64 syscalls and NR_syscalls */
  verify_syscalls(kernel_unistd64);
  verify_nr_syscalls(kernel_unistd64);

  /* 2. Errnos (<asm/errno.h>) */
  CHECK_HDR(EPERM);
  CHECK_HDR(ENOENT);
  CHECK_HDR(ESRCH);
  CHECK_HDR(EINTR);
  CHECK_HDR(EIO);
  CHECK_HDR(E2BIG);
  CHECK_HDR(EBADF);
  CHECK_HDR(ECHILD);
  CHECK_HDR(EAGAIN);
  CHECK_HDR(ENOMEM);
  CHECK_HDR(EACCES);
  CHECK_HDR(EFAULT);
  CHECK_HDR(EBUSY);
  CHECK_HDR(EEXIST);
  CHECK_HDR(EINVAL);
  CHECK_HDR(ENFILE);
  CHECK_HDR(EMFILE);
  CHECK_HDR(ENOSPC);
  CHECK_HDR(ESPIPE);
  CHECK_HDR(EDEADLK);
  CHECK_HDR(ENOSYS);
  CHECK_HDR(ELOOP);
  CHECK_HDR(ENOTSOCK);
  CHECK_HDR(EOPNOTSUPP);
  CHECK_HDR(ETIMEDOUT);
  check_const_eq("MAX_ERRNO", 4095, "Linux MAX_ERRNO");

  /* 3. AArch64 open & fcntl flags (<asm/fcntl.h>, <linux/fcntl.h>) */
  CHECK_HDR(O_RDONLY);
  CHECK_HDR(O_WRONLY);
  CHECK_HDR(O_RDWR);
  CHECK_HDR(O_APPEND);
  CHECK_HDR(O_NONBLOCK);
  CHECK_HDR(O_DIRECTORY);
  CHECK_HDR(O_NOFOLLOW);
  CHECK_HDR(O_DIRECT);
  CHECK_HDR(O_LARGEFILE);
  CHECK_HDR(O_NOATIME);
  CHECK_HDR(O_CLOEXEC);
  CHECK_HDR(O_PATH);
  check_const_eq("O_DIRECT", 0x10000, "arm64 O_DIRECT literal");
  check_const_eq("SETFL_MASK", (uint64_t)(O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME),
                 "arm64 O_APPEND|O_NONBLOCK|O_DIRECT|O_NOATIME");
  check_const_eq("SETFL_MASK", 0x50C00, "arm64 SETFL_MASK literal");
  check_const_eq("WILL_CREATE", (uint64_t)(O_CREAT | __O_TMPFILE), "O_CREAT|__O_TMPFILE");
  CHECK_HDR(FD_CLOEXEC);
  CHECK_HDR_U32(AT_FDCWD);
  CHECK_HDR(AT_EMPTY_PATH);
  CHECK_HDR(F_DUPFD);
  CHECK_HDR(F_GETFD);
  CHECK_HDR(F_SETFD);
  CHECK_HDR(F_GETFL);
  CHECK_HDR(F_SETFL);
  CHECK_HDR(F_GETLK);
  CHECK_HDR(F_SETLK);
  CHECK_HDR(F_SETLKW);
  CHECK_HDR(F_SETOWN);
  CHECK_HDR(F_GETOWN);
  CHECK_HDR(F_SETSIG);
  CHECK_HDR(F_GETSIG);
  CHECK_HDR(F_SETOWN_EX);
  CHECK_HDR(F_GETOWN_EX);
  CHECK_HDR(F_OFD_GETLK);
  CHECK_HDR(F_OFD_SETLK);
  CHECK_HDR(F_OFD_SETLKW);
  CHECK_HDR(F_SETLEASE);
  CHECK_HDR(F_GETLEASE);
  CHECK_HDR(F_NOTIFY);
  CHECK_HDR(F_DUPFD_CLOEXEC);
  CHECK_HDR(F_SETPIPE_SZ);
  CHECK_HDR(F_GETPIPE_SZ);
  CHECK_HDR(F_ADD_SEALS);
  CHECK_HDR(F_GET_SEALS);
  CHECK_HDR(F_WRLCK);
  CHECK_HDR(F_UNLCK);

  /* 4. AArch64 mmap/mprotect/madvise flags (<asm/mman.h>, <linux/mman.h>) */
  CHECK_HDR(PROT_NONE);
  CHECK_HDR(PROT_READ);
  CHECK_HDR(PROT_WRITE);
  CHECK_HDR(PROT_EXEC);
  CHECK_HDR(PROT_SEM);
  CHECK_HDR(PROT_BTI);
  CHECK_HDR(PROT_MTE);
  CHECK_HDR(PROT_GROWSDOWN);
  CHECK_HDR(PROT_GROWSUP);
  CHECK_HDR(MAP_SHARED);
  CHECK_HDR(MAP_PRIVATE);
  CHECK_HDR(MAP_SHARED_VALIDATE);
  CHECK_HDR(MAP_TYPE);
  CHECK_HDR(MAP_FIXED);
  CHECK_HDR(MAP_ANONYMOUS);
  CHECK_HDR(MAP_GROWSDOWN);
  CHECK_HDR(MAP_LOCKED);
  CHECK_HDR(MAP_NORESERVE);
  CHECK_HDR(MAP_POPULATE);
  CHECK_HDR(MAP_NONBLOCK);
  CHECK_HDR(MAP_HUGETLB);
  CHECK_HDR(MAP_SYNC);
  CHECK_HDR(MAP_FIXED_NOREPLACE);
  {
    uint64_t legacy_mask = (uint64_t)(MAP_SHARED | MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS |
                                      MAP_DENYWRITE | MAP_EXECUTABLE | MAP_UNINITIALIZED |
                                      MAP_GROWSDOWN | MAP_LOCKED | MAP_NORESERVE | MAP_POPULATE |
                                      MAP_NONBLOCK | MAP_STACK | MAP_HUGETLB | MAP_HUGE_2MB |
                                      MAP_HUGE_1GB);
    check_const_eq("LEGACY_MAP_MASK", legacy_mask, "arm64 LEGACY_MAP_MASK (no MAP_32BIT/ABOVE4G)");
  }
  CHECK_HDR(MREMAP_MAYMOVE);
  CHECK_HDR(MREMAP_FIXED);
  CHECK_HDR(MREMAP_DONTUNMAP);
  CHECK_HDR(MS_ASYNC);
  CHECK_HDR(MS_INVALIDATE);
  CHECK_HDR(MS_SYNC);
  CHECK_HDR(MLOCK_ONFAULT);
  CHECK_HDR(MCL_CURRENT);
  CHECK_HDR(MCL_FUTURE);
  CHECK_HDR(MCL_ONFAULT);
  CHECK_HDR(MADV_NORMAL);
  CHECK_HDR(MADV_RANDOM);
  CHECK_HDR(MADV_SEQUENTIAL);
  CHECK_HDR(MADV_WILLNEED);
  CHECK_HDR(MADV_DONTNEED);
  CHECK_HDR(MADV_FREE);
  CHECK_HDR(MADV_REMOVE);
  CHECK_HDR(MADV_DONTFORK);
  CHECK_HDR(MADV_DOFORK);
  CHECK_HDR(MADV_MERGEABLE);
  CHECK_HDR(MADV_UNMERGEABLE);
  CHECK_HDR(MADV_HUGEPAGE);
  CHECK_HDR(MADV_NOHUGEPAGE);
  CHECK_HDR(MADV_DONTDUMP);
  CHECK_HDR(MADV_DODUMP);
  CHECK_HDR(MADV_WIPEONFORK);
  CHECK_HDR(MADV_KEEPONFORK);
  CHECK_HDR(MADV_COLD);
  CHECK_HDR(MADV_PAGEOUT);
  CHECK_HDR(MADV_POPULATE_READ);
  CHECK_HDR(MADV_POPULATE_WRITE);
  CHECK_HDR(MADV_DONTNEED_LOCKED);
  CHECK_HDR(MADV_COLLAPSE);
  CHECK_HDR(MADV_HWPOISON);
  CHECK_HDR(MADV_SOFT_OFFLINE);

  /* 5. ELF & Auxv (<linux/elf-em.h>, <linux/elf.h>, <linux/auxvec.h>) */
  CHECK_HDR(EM_AARCH64);
  check_const_eq("EM_AARCH64", 183, "EM_AARCH64 literal");
  CHECK_HDR(ET_EXEC);
  CHECK_HDR(ET_DYN);
  CHECK_HDR(PT_LOAD);
  CHECK_HDR(PT_DYNAMIC);
  CHECK_HDR(PT_INTERP);
  CHECK_HDR(PT_GNU_STACK);
  CHECK_HDR(PT_GNU_PROPERTY);
  CHECK_HDR(NT_GNU_PROPERTY_TYPE_0);
  CHECK_HDR(GNU_PROPERTY_AARCH64_FEATURE_1_AND);
  CHECK_HDR(DT_NULL);
  CHECK_HDR(DT_HASH);
  CHECK_HDR(DT_STRTAB);
  CHECK_HDR(DT_SYMTAB);
  CHECK_HDR(DT_STRSZ);
  CHECK_HDR(AT_NULL);
  CHECK_HDR(AT_EXECFD);
  CHECK_HDR(AT_PHDR);
  CHECK_HDR(AT_PHENT);
  CHECK_HDR(AT_PHNUM);
  CHECK_HDR(AT_PAGESZ);
  CHECK_HDR(AT_BASE);
  CHECK_HDR(AT_FLAGS);
  CHECK_HDR(AT_ENTRY);
  CHECK_HDR(AT_UID);
  CHECK_HDR(AT_EUID);
  CHECK_HDR(AT_GID);
  CHECK_HDR(AT_EGID);
  CHECK_HDR(AT_PLATFORM);
  CHECK_HDR(AT_HWCAP);
  CHECK_HDR(AT_CLKTCK);
  CHECK_HDR(AT_SECURE);
  CHECK_HDR(AT_RANDOM);
  CHECK_HDR(AT_HWCAP2);
  CHECK_HDR(AT_RSEQ_FEATURE_SIZE);
  CHECK_HDR(AT_RSEQ_ALIGN);
  CHECK_HDR(AT_EXECFN);
  CHECK_HDR(AT_SYSINFO_EHDR);
  CHECK_HDR(AT_MINSIGSTKSZ);
  CHECK_HDR(PATH_MAX);

  /* 6. Audit & Seccomp/BPF (<linux/audit.h>, <linux/filter.h>, <linux/seccomp.h>) */
  CHECK_HDR_U32(AUDIT_ARCH_AARCH64);
  check_const_eq("AUDIT_ARCH_AARCH64", 0xC00000B7, "AUDIT_ARCH_AARCH64 literal");
  CHECK_HDR(BPF_LD);
  CHECK_HDR(BPF_LDX);
  CHECK_HDR(BPF_ST);
  CHECK_HDR(BPF_STX);
  CHECK_HDR(BPF_ALU);
  CHECK_HDR(BPF_JMP);
  CHECK_HDR(BPF_RET);
  CHECK_HDR(BPF_IMM);
  CHECK_HDR(BPF_ABS);
  CHECK_HDR(BPF_MEM);
  CHECK_HDR(BPF_LEN);
  CHECK_HDR(BPF_ADD);
  CHECK_HDR(BPF_SUB);
  CHECK_HDR(BPF_MUL);
  CHECK_HDR(BPF_DIV);
  CHECK_HDR(BPF_OR);
  CHECK_HDR(BPF_AND);
  CHECK_HDR(BPF_LSH);
  CHECK_HDR(BPF_RSH);
  CHECK_HDR(BPF_NEG);
  CHECK_HDR(BPF_XOR);
  CHECK_HDR(BPF_JA);
  CHECK_HDR(BPF_JEQ);
  CHECK_HDR(BPF_JGT);
  CHECK_HDR(BPF_JGE);
  CHECK_HDR(BPF_JSET);
  CHECK_HDR(BPF_TXA);
  CHECK_HDR(SECCOMP_RET_KILL_PROCESS);
  CHECK_HDR(SECCOMP_RET_KILL_THREAD);
  CHECK_HDR(SECCOMP_RET_TRAP);
  CHECK_HDR(SECCOMP_RET_ERRNO);
  CHECK_HDR(SECCOMP_RET_LOG);
  CHECK_HDR(SECCOMP_RET_ALLOW);
  CHECK_HDR(SECCOMP_SET_MODE_STRICT);
  CHECK_HDR(SECCOMP_SET_MODE_FILTER);
  CHECK_HDR(SECCOMP_GET_ACTION_AVAIL);
  CHECK_HDR(SECCOMP_GET_NOTIF_SIZES);
  CHECK_HDR(SECCOMP_MODE_STRICT);
  CHECK_HDR(SECCOMP_MODE_FILTER);
  CHECK_HDR(SECCOMP_FILTER_FLAG_TSYNC);
  CHECK_HDR(SECCOMP_FILTER_FLAG_LOG);
  CHECK_HDR(SECCOMP_FILTER_FLAG_SPEC_ALLOW);
  CHECK_HDR(SECCOMP_FILTER_FLAG_TSYNC_ESRCH);

  /* 7. Signals & Sigcontext (<linux/signal.h>, <asm/signal.h>, <asm/sigcontext.h>) */
  CHECK_HDR(SIGQUIT);
  CHECK_HDR(SIGILL);
  CHECK_HDR(SIGTRAP);
  CHECK_HDR(SIGABRT);
  CHECK_HDR(SIGBUS);
  CHECK_HDR(SIGFPE);
  CHECK_HDR(SIGKILL);
  CHECK_HDR(SIGSEGV);
  CHECK_HDR(SIGPIPE);
  CHECK_HDR(SIGCHLD);
  CHECK_HDR(SIGCONT);
  CHECK_HDR(SIGSTOP);
  CHECK_HDR(SIGTSTP);
  CHECK_HDR(SIGTTIN);
  CHECK_HDR(SIGTTOU);
  CHECK_HDR(SIGURG);
  CHECK_HDR(SIGXCPU);
  CHECK_HDR(SIGXFSZ);
  CHECK_HDR(SIGWINCH);
  CHECK_HDR(SIGSYS);
  CHECK_HDR_U32(SI_USER);
  CHECK_HDR_U32(SI_QUEUE);
  CHECK_HDR_U32(SI_TIMER);
  CHECK_HDR_U32(SI_MESGQ);
  CHECK_HDR_U32(SI_ASYNCIO);
  CHECK_HDR_U32(SI_SIGIO);
  CHECK_HDR_U32(SI_TKILL);
  CHECK_HDR_U32(SI_DETHREAD);
  CHECK_HDR_U32(SI_ASYNCNL);
  CHECK_HDR_U32(SI_KERNEL);
  CHECK_HDR(ILL_ILLOPC);
  CHECK_HDR(ILL_ILLOPN);
  CHECK_HDR(FPE_INTDIV);
  CHECK_HDR(FPE_FLTDIV);
  CHECK_HDR(FPE_FLTOVF);
  CHECK_HDR(FPE_FLTUND);
  CHECK_HDR(FPE_FLTRES);
  CHECK_HDR(FPE_FLTINV);
  CHECK_HDR(FPE_FLTUNK);
  CHECK_HDR(SEGV_MAPERR);
  CHECK_HDR(SEGV_ACCERR);
  CHECK_HDR(BUS_ADRALN);
  CHECK_HDR(BUS_ADRERR);
  CHECK_HDR(BUS_OBJERR);
  CHECK_HDR(TRAP_BRKPT);
  CHECK_HDR(TRAP_TRACE);
  CHECK_HDR(SYS_SECCOMP);
  CHECK_HDR(SIG_BLOCK);
  CHECK_HDR(SIG_UNBLOCK);
  CHECK_HDR(SIG_SETMASK);
  CHECK_HDR(SA_NOCLDSTOP);
  CHECK_HDR(SA_NOCLDWAIT);
  CHECK_HDR(SA_SIGINFO);
  CHECK_HDR(SA_RESTORER);
  CHECK_HDR(SA_ONSTACK);
  CHECK_HDR(SA_RESTART);
  CHECK_HDR(SA_NODEFER);
  CHECK_HDR(SA_RESETHAND);
  CHECK_HDR(SS_ONSTACK);
  CHECK_HDR(SS_DISABLE);
  CHECK_HDR(SS_AUTODISARM);
  CHECK_HDR(MINSIGSTKSZ);
  check_const_eq("MINSIGSTKSZ", 5120, "arm64 MINSIGSTKSZ literal");
  CHECK_HDR_U32(FPSIMD_MAGIC);
  CHECK_HDR_U32(ESR_MAGIC);

  /* 8. Clone, Futex, Membarrier, Rseq, Random, Prctl, Rlimit, IPC, Ioctls */
  CHECK_HDR(CLONE_NEWTIME);
  CHECK_HDR(CLONE_VM);
  CHECK_HDR(CLONE_FS);
  CHECK_HDR(CLONE_FILES);
  CHECK_HDR(CLONE_SIGHAND);
  CHECK_HDR(CLONE_PIDFD);
  CHECK_HDR(CLONE_PTRACE);
  CHECK_HDR(CLONE_VFORK);
  CHECK_HDR(CLONE_PARENT);
  CHECK_HDR(CLONE_THREAD);
  CHECK_HDR(CLONE_NEWNS);
  CHECK_HDR(CLONE_SYSVSEM);
  CHECK_HDR(CLONE_SETTLS);
  CHECK_HDR(CLONE_PARENT_SETTID);
  CHECK_HDR(CLONE_CHILD_CLEARTID);
  CHECK_HDR(CLONE_DETACHED);
  CHECK_HDR(CLONE_UNTRACED);
  CHECK_HDR(CLONE_CHILD_SETTID);
  CHECK_HDR(CLONE_NEWCGROUP);
  CHECK_HDR(CLONE_NEWUTS);
  CHECK_HDR(CLONE_NEWIPC);
  CHECK_HDR(CLONE_NEWUSER);
  CHECK_HDR(CLONE_NEWPID);
  CHECK_HDR(CLONE_NEWNET);
  CHECK_HDR(CLONE_IO);
  CHECK_HDR(CLONE_CLEAR_SIGHAND);
  CHECK_HDR(CLONE_INTO_CGROUP);
  CHECK_HDR(CSIGNAL);
  CHECK_HDR(CLONE_ARGS_SIZE_VER0);
  CHECK_HDR(CLONE_ARGS_SIZE_VER2);
  CHECK_HDR(FUTEX_WAIT);
  CHECK_HDR(FUTEX_WAKE);
  CHECK_HDR(FUTEX_REQUEUE);
  CHECK_HDR(FUTEX_CMP_REQUEUE);
  CHECK_HDR(FUTEX_WAKE_OP);
  CHECK_HDR(FUTEX_LOCK_PI);
  CHECK_HDR(FUTEX_UNLOCK_PI);
  CHECK_HDR(FUTEX_TRYLOCK_PI);
  CHECK_HDR(FUTEX_WAIT_BITSET);
  CHECK_HDR(FUTEX_WAKE_BITSET);
  CHECK_HDR(FUTEX_WAIT_REQUEUE_PI);
  CHECK_HDR(FUTEX_CMP_REQUEUE_PI);
  CHECK_HDR(FUTEX_LOCK_PI2);
  CHECK_HDR(FUTEX_CLOCK_REALTIME);
  CHECK_HDR(FUTEX_PRIVATE_FLAG);
  CHECK_HDR_U32(FUTEX_BITSET_MATCH_ANY);
  CHECK_HDR(FUTEX_WAITV_MAX);
  CHECK_HDR(ROBUST_LIST_LIMIT);
  CHECK_HDR(MEMBARRIER_CMD_QUERY);
  CHECK_HDR(MEMBARRIER_CMD_GLOBAL);
  CHECK_HDR(MEMBARRIER_CMD_GLOBAL_EXPEDITED);
  CHECK_HDR(MEMBARRIER_CMD_PRIVATE_EXPEDITED);
  CHECK_HDR(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE);
  CHECK_HDR(MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ);
  CHECK_HDR(MEMBARRIER_CMD_GET_REGISTRATIONS);
  CHECK_HDR(MEMBARRIER_CMD_FLAG_CPU);
  CHECK_HDR(CLOCK_REALTIME);
  CHECK_HDR(CLOCK_MONOTONIC);
  CHECK_HDR(TIMER_ABSTIME);
  CHECK_HDR(GRND_NONBLOCK);
  CHECK_HDR(GRND_RANDOM);
  CHECK_HDR(GRND_INSECURE);
  CHECK_HDR(RSEQ_FLAG_UNREGISTER);
  CHECK_HDR_U32(RSEQ_CPU_ID_UNINITIALIZED);
  CHECK_HDR(PR_SET_PDEATHSIG);
  CHECK_HDR(PR_GET_PDEATHSIG);
  CHECK_HDR(PR_GET_DUMPABLE);
  CHECK_HDR(PR_SET_DUMPABLE);
  CHECK_HDR(PR_GET_KEEPCAPS);
  CHECK_HDR(PR_SET_KEEPCAPS);
  CHECK_HDR(PR_GET_TIMING);
  CHECK_HDR(PR_SET_TIMING);
  CHECK_HDR(PR_SET_NAME);
  CHECK_HDR(PR_GET_NAME);
  CHECK_HDR(PR_GET_SECCOMP);
  CHECK_HDR(PR_SET_SECCOMP);
  CHECK_HDR(PR_CAPBSET_READ);
  CHECK_HDR(PR_CAPBSET_DROP);
  CHECK_HDR(PR_GET_SECUREBITS);
  CHECK_HDR(PR_SET_SECUREBITS);
  CHECK_HDR(PR_SET_TIMERSLACK);
  CHECK_HDR(PR_GET_TIMERSLACK);
  CHECK_HDR(PR_TASK_PERF_EVENTS_DISABLE);
  CHECK_HDR(PR_TASK_PERF_EVENTS_ENABLE);
  CHECK_HDR(PR_MCE_KILL);
  CHECK_HDR(PR_MCE_KILL_GET);
  CHECK_HDR(PR_SET_MM);
  CHECK_HDR(PR_SET_MM_BRK);
  CHECK_HDR(PR_SET_MM_AUXV);
  CHECK_HDR(PR_SET_CHILD_SUBREAPER);
  CHECK_HDR(PR_GET_CHILD_SUBREAPER);
  CHECK_HDR(PR_SET_NO_NEW_PRIVS);
  CHECK_HDR(PR_GET_NO_NEW_PRIVS);
  CHECK_HDR(PR_GET_TID_ADDRESS);
  CHECK_HDR(PR_SET_THP_DISABLE);
  CHECK_HDR(PR_GET_THP_DISABLE);
  CHECK_HDR(PR_CAP_AMBIENT);
  CHECK_HDR(PR_GET_SPECULATION_CTRL);
  CHECK_HDR(PR_SET_SPECULATION_CTRL);
  CHECK_HDR(PR_SET_IO_FLUSHER);
  CHECK_HDR(PR_GET_IO_FLUSHER);
  CHECK_HDR(PR_SCHED_CORE);
  CHECK_HDR(PR_SCHED_CORE_GET);
  CHECK_HDR(PR_SET_MDWE);
  CHECK_HDR(PR_GET_MDWE);
  CHECK_HDR(PR_GET_MEMORY_MERGE);
  CHECK_HDR(PR_GET_AUXV);
  CHECK_HDR(PR_SET_VMA);
  CHECK_HDR(PR_SET_PTRACER);
  {
    uint64_t futex_hash_expected = 78;
#ifdef PR_FUTEX_HASH
    futex_hash_expected = PR_FUTEX_HASH;
#else
    uint64_t kh_val = 0;
    if (lookup_kernel_define(kernel_prctl_h, "PR_FUTEX_HASH", &kh_val)) {
      futex_hash_expected = kh_val;
    }
#endif
    check_const_eq("PR_FUTEX_HASH", futex_hash_expected, "linux-arm64 prctl.h PR_FUTEX_HASH");
  }
  /* Verify x86-foreign PR_GET_TSC / PR_SET_TSC are in `foreignPrctls` (`EINVAL`), while all 12
   * ARM64 extension prctl options remain unmodelled (absent from `foreignPrctls` and <= PR_FUTEX_HASH). */
  {
    g_checked_consts += 2;
    if (!has_foreign_prctl((uint64_t)PR_GET_TSC)) {
      fprintf(stderr, "FAIL: PR_GET_TSC (%d) must be present in foreignPrctls\n", PR_GET_TSC);
      g_failures++;
    }
    if (!has_foreign_prctl((uint64_t)PR_SET_TSC)) {
      fprintf(stderr, "FAIL: PR_SET_TSC (%d) must be present in foreignPrctls\n", PR_SET_TSC);
      g_failures++;
    }
    const struct {
      const char *name;
      uint64_t val;
      bool from_hdr;
    } arm64_ext_prctls[] = {
      { "PR_SVE_SET_VL", PR_SVE_SET_VL, true },
      { "PR_SVE_GET_VL", PR_SVE_GET_VL, true },
      { "PR_PAC_RESET_KEYS", PR_PAC_RESET_KEYS, true },
      { "PR_SET_TAGGED_ADDR_CTRL", PR_SET_TAGGED_ADDR_CTRL, true },
      { "PR_GET_TAGGED_ADDR_CTRL", PR_GET_TAGGED_ADDR_CTRL, true },
      { "PR_PAC_SET_ENABLED_KEYS", PR_PAC_SET_ENABLED_KEYS, true },
      { "PR_PAC_GET_ENABLED_KEYS", PR_PAC_GET_ENABLED_KEYS, true },
      { "PR_SME_SET_VL", PR_SME_SET_VL, true },
      { "PR_SME_GET_VL", PR_SME_GET_VL, true },
#ifdef PR_GET_SHADOW_STACK_STATUS
      { "PR_GET_SHADOW_STACK_STATUS", PR_GET_SHADOW_STACK_STATUS, true },
#else
      { "PR_GET_SHADOW_STACK_STATUS", 74, false },
#endif
#ifdef PR_SET_SHADOW_STACK_STATUS
      { "PR_SET_SHADOW_STACK_STATUS", PR_SET_SHADOW_STACK_STATUS, true },
#else
      { "PR_SET_SHADOW_STACK_STATUS", 75, false },
#endif
#ifdef PR_LOCK_SHADOW_STACK_STATUS
      { "PR_LOCK_SHADOW_STACK_STATUS", PR_LOCK_SHADOW_STACK_STATUS, true },
#else
      { "PR_LOCK_SHADOW_STACK_STATUS", 76, false },
#endif
    };
    const AnttConst *futex_hash = find_const("PR_FUTEX_HASH");
    for (size_t i = 0; i < sizeof(arm64_ext_prctls) / sizeof(arm64_ext_prctls[0]); i++) {
      uint64_t opt = arm64_ext_prctls[i].val;
      if (!arm64_ext_prctls[i].from_hdr) {
        uint64_t kh_val = 0;
        if (lookup_kernel_define(kernel_prctl_h, arm64_ext_prctls[i].name, &kh_val)) {
          if (kh_val != opt) {
            fprintf(stderr, "FAIL: %s kernel prctl.h mismatch: expected %" PRIu64 ", got %" PRIu64 "\n",
                    arm64_ext_prctls[i].name, opt, kh_val);
            g_failures++;
          }
        }
      }
      g_checked_consts++;
      if (has_foreign_prctl(opt)) {
        fprintf(stderr, "FAIL: ARM64 extension %s (%" PRIu64 ") must NOT be in foreignPrctls\n",
                arm64_ext_prctls[i].name, opt);
        g_failures++;
      }
      if (futex_hash && opt > futex_hash->value) {
        fprintf(stderr, "FAIL: ARM64 extension %s (%" PRIu64 ") exceeds PR_FUTEX_HASH (%" PRIu64 ")\n",
                arm64_ext_prctls[i].name, opt, futex_hash->value);
        g_failures++;
      }
    }
  }
  CHECK_HDR(RLIMIT_STACK);
  CHECK_HDR(RLIMIT_NOFILE);
  CHECK_HDR(RLIM_NLIMITS);
  CHECK_HDR(IPC_RMID);
  CHECK_HDR(IPC_SET);
  CHECK_HDR(IPC_STAT);
  CHECK_HDR(IPC_INFO);
  CHECK_HDR(IPC_CREAT);
  CHECK_HDR(IPC_EXCL);
  CHECK_HDR(IPC_NOWAIT);
  CHECK_HDR(TCGETS);
  CHECK_HDR(TCSETS);
  CHECK_HDR(TIOCGWINSZ);
  CHECK_HDR(FIONREAD);
  CHECK_HDR(FIONBIO);
  CHECK_HDR(FIOCLEX);
  CHECK_HDR(FIONCLEX);
  CHECK_HDR(TCGETS2);
  CHECK_HDR(TCSETS2);
  CHECK_HDR(BLKGETSIZE64);
  CHECK_HDR(SOL_SOCKET);
  CHECK_HDR(SO_ATTACH_FILTER);

  /* 9. Wait constants (`AArch64User.Abi.Wait` vs <linux/wait.h> and <asm-generic/siginfo.h>) */
  CHECK_FILE_HDR("Wait.antt", "P_ALL", P_ALL, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "P_PID", P_PID, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "P_PGID", P_PGID, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "P_PIDFD", P_PIDFD, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WNOHANG", WNOHANG, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WUNTRACED", WUNTRACED, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WSTOPPED", WSTOPPED, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WEXITED", WEXITED, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WCONTINUED", WCONTINUED, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WNOWAIT", WNOWAIT, "<linux/wait.h>");
  CHECK_FILE_HDR("Wait.antt", "WNOTHREAD", __WNOTHREAD, "<linux/wait.h> __WNOTHREAD");
  CHECK_FILE_HDR("Wait.antt", "WALL", __WALL, "<linux/wait.h> __WALL");
  CHECK_FILE_HDR("Wait.antt", "WCLONE", __WCLONE, "<linux/wait.h> __WCLONE");
  CHECK_FILE_HDR("Wait.antt", "CLD_EXITED", CLD_EXITED, "<linux/signal.h>");
  CHECK_FILE_HDR("Wait.antt", "CLD_KILLED", CLD_KILLED, "<linux/signal.h>");
  CHECK_FILE_HDR("Wait.antt", "CLD_DUMPED", CLD_DUMPED, "<linux/signal.h>");
  CHECK_FILE_HDR("Wait.antt", "CLD_TRAPPED", CLD_TRAPPED, "<linux/signal.h>");
  CHECK_FILE_HDR("Wait.antt", "CLD_STOPPED", CLD_STOPPED, "<linux/signal.h>");
  CHECK_FILE_HDR("Wait.antt", "CLD_CONTINUED", CLD_CONTINUED, "<linux/signal.h>");

  /* 10. AArch64 `rt_sigframe` / `ucontext` / `sigcontext` / `fpsimd_context` / `esr_context`
   * field offsets, sizes, and PSTATE masks (`AArch64User.Abi.Sigframe` vs UAPI headers). */
  {
    const size_t uc_off = offsetof(struct check_rt_sigframe, uc);
    const size_t mctx_in_uc = offsetof(struct ucontext, uc_mcontext);
    const size_t mctx_off = uc_off + mctx_in_uc;

    CHECK_STRUCT(sizeof(siginfo_t), 128, "sizeof(siginfo_t)");
    CHECK_STRUCT(offsetof(struct check_rt_sigframe, info), 0, "offsetof(rt_sigframe, info)");
    CHECK_STRUCT(uc_off, 128, "offsetof(rt_sigframe, uc)");
    CHECK_STRUCT(sizeof(struct ucontext), 4560, "sizeof(struct ucontext)");
    CHECK_STRUCT(offsetof(struct ucontext, uc_flags), 0, "offsetof(ucontext, uc_flags)");
    CHECK_STRUCT(offsetof(struct ucontext, uc_link), 8, "offsetof(ucontext, uc_link)");
    CHECK_STRUCT(offsetof(struct ucontext, uc_stack), 16, "offsetof(ucontext, uc_stack)");
    CHECK_STRUCT(offsetof(struct ucontext, uc_sigmask), 40, "offsetof(ucontext, uc_sigmask)");
    CHECK_STRUCT(mctx_in_uc, 176, "offsetof(struct ucontext, uc_mcontext)");
    CHECK_STRUCT(sizeof(struct sigcontext), 4384, "sizeof(struct sigcontext)");
    CHECK_STRUCT(offsetof(struct sigcontext, fault_address), 0,
                 "offsetof(sigcontext, fault_address)");
    CHECK_STRUCT(offsetof(struct sigcontext, regs), 8, "offsetof(sigcontext, regs)");
    CHECK_STRUCT(offsetof(struct sigcontext, sp), 256, "offsetof(sigcontext, sp)");
    CHECK_STRUCT(offsetof(struct sigcontext, pc), 264, "offsetof(sigcontext, pc)");
    CHECK_STRUCT(offsetof(struct sigcontext, pstate), 272, "offsetof(sigcontext, pstate)");
    CHECK_STRUCT(offsetof(struct sigcontext, __reserved), 288, "offsetof(sigcontext, __reserved)");
    CHECK_STRUCT(sizeof(((struct sigcontext *)0)->__reserved), 4096,
                 "sizeof(sigcontext.__reserved)");
    CHECK_STRUCT(sizeof(struct check_rt_sigframe), 4688, "sizeof(struct rt_sigframe)");
    CHECK_STRUCT(sizeof(struct _aarch64_ctx), 8, "sizeof(struct _aarch64_ctx)");
    CHECK_STRUCT(sizeof(struct fpsimd_context), 528, "sizeof(struct fpsimd_context)");
    CHECK_STRUCT(offsetof(struct fpsimd_context, fpsr), 8, "offsetof(fpsimd_context, fpsr)");
    CHECK_STRUCT(offsetof(struct fpsimd_context, fpcr), 12, "offsetof(fpsimd_context, fpcr)");
    CHECK_STRUCT(offsetof(struct fpsimd_context, vregs), 16, "offsetof(fpsimd_context, vregs)");
    CHECK_STRUCT(sizeof(struct esr_context), 16, "sizeof(struct esr_context)");
    CHECK_STRUCT(offsetof(struct esr_context, esr), 8, "offsetof(esr_context, esr)");

    CHECK_FILE_HDR("Sigframe.antt", "info", offsetof(struct check_rt_sigframe, info),
                   "offsetof(rt_sigframe, info)");
    CHECK_FILE_HDR("Sigframe.antt", "infoSize", sizeof(siginfo_t), "sizeof(siginfo_t)");
    CHECK_FILE_HDR("Sigframe.antt", "uc", uc_off, "offsetof(rt_sigframe, uc)");
    CHECK_FILE_HDR("Sigframe.antt", "ucontextSize", sizeof(struct ucontext),
                   "sizeof(struct ucontext)");
    CHECK_FILE_HDR("Sigframe.antt", "ucFlags", uc_off + offsetof(struct ucontext, uc_flags),
                   "rt_sigframe uc.uc_flags");
    CHECK_FILE_HDR("Sigframe.antt", "link", uc_off + offsetof(struct ucontext, uc_link),
                   "rt_sigframe uc.uc_link");
    CHECK_FILE_HDR("Sigframe.antt", "stack", uc_off + offsetof(struct ucontext, uc_stack),
                   "rt_sigframe uc.uc_stack");
    CHECK_FILE_HDR("Sigframe.antt", "sigmask", uc_off + offsetof(struct ucontext, uc_sigmask),
                   "rt_sigframe uc.uc_sigmask");
    CHECK_FILE_HDR("Sigframe.antt", "mcontext", mctx_off, "rt_sigframe uc.uc_mcontext");
    CHECK_FILE_HDR("Sigframe.antt", "sigcontextSize", sizeof(struct sigcontext),
                   "sizeof(struct sigcontext)");
    CHECK_FILE_HDR("Sigframe.antt", "faultAddress",
                   mctx_off + offsetof(struct sigcontext, fault_address),
                   "rt_sigframe uc_mcontext.fault_address");
    CHECK_FILE_HDR("Sigframe.antt", "regs", mctx_off + offsetof(struct sigcontext, regs),
                   "rt_sigframe uc_mcontext.regs");
    CHECK_FILE_HDR("Sigframe.antt", "sp", mctx_off + offsetof(struct sigcontext, sp),
                   "rt_sigframe uc_mcontext.sp");
    CHECK_FILE_HDR("Sigframe.antt", "pc", mctx_off + offsetof(struct sigcontext, pc),
                   "rt_sigframe uc_mcontext.pc");
    CHECK_FILE_HDR("Sigframe.antt", "pstate", mctx_off + offsetof(struct sigcontext, pstate),
                   "rt_sigframe uc_mcontext.pstate");
    CHECK_FILE_HDR("Sigframe.antt", "reserved", mctx_off + offsetof(struct sigcontext, __reserved),
                   "rt_sigframe uc_mcontext.__reserved");
    CHECK_FILE_HDR("Sigframe.antt", "reservedSize", sizeof(((struct sigcontext *)0)->__reserved),
                   "sizeof(sigcontext.__reserved)");
    CHECK_FILE_HDR("Sigframe.antt", "rtSigframeSize", sizeof(struct check_rt_sigframe),
                   "sizeof(rt_sigframe)");
    CHECK_FILE_HDR("Sigframe.antt", "frameRecord", sizeof(struct check_rt_sigframe),
                   "frame record above rt_sigframe");
    CHECK_FILE_HDR("Sigframe.antt", "frameRecordSize", 2 * sizeof(uint64_t), "sizeof({fp, lr})");
    CHECK_FILE_HDR("Sigframe.antt", "sigframeBytes",
                   sizeof(struct check_rt_sigframe) + 2 * sizeof(uint64_t),
                   "sizeof(rt_sigframe) + 16B frame record");
    CHECK_FILE_HDR("Sigframe.antt", "redZone", 0, "AAPCS64 0-byte red zone");
    CHECK_FILE_HDR("Sigframe.antt", "ctxHeaderSize", sizeof(struct _aarch64_ctx),
                   "sizeof(struct _aarch64_ctx)");
    CHECK_FILE_HDR("Sigframe.antt", "fpsimdSize", sizeof(struct fpsimd_context),
                   "sizeof(struct fpsimd_context)");
    CHECK_FILE_HDR("Sigframe.antt", "fpsimdFpsr", offsetof(struct fpsimd_context, fpsr),
                   "offsetof(fpsimd_context, fpsr)");
    CHECK_FILE_HDR("Sigframe.antt", "fpsimdFpcr", offsetof(struct fpsimd_context, fpcr),
                   "offsetof(fpsimd_context, fpcr)");
    CHECK_FILE_HDR("Sigframe.antt", "fpsimdVregs", offsetof(struct fpsimd_context, vregs),
                   "offsetof(fpsimd_context, vregs)");
    CHECK_FILE_HDR("Sigframe.antt", "esrSize", sizeof(struct esr_context),
                   "sizeof(struct esr_context)");
    CHECK_FILE_HDR("Sigframe.antt", "esrValue", offsetof(struct esr_context, esr),
                   "offsetof(esr_context, esr)");
    CHECK_FILE_HDR("Sigframe.antt", "terminatorSize", 16, "16B aligned terminator slot");
    CHECK_FILE_HDR("Sigframe.antt", "PSR_MODE_EL0t", PSR_MODE_EL0t, "<asm/ptrace.h>");
    CHECK_FILE_HDR("Sigframe.antt", "PSR_MODE_MASK", PSR_MODE_MASK, "<asm/ptrace.h>");
    CHECK_FILE_HDR("Sigframe.antt", "PSR_NZCV_MASK",
                   (uint64_t)(PSR_N_BIT | PSR_Z_BIT | PSR_C_BIT | PSR_V_BIT),
                   "<asm/ptrace.h> PSR_{N,Z,C,V}_BIT");
  }

  /* 11. AArch64 vDSO 5-symbol table (`AArch64User.Abi.Vdso`) */
  verify_vdso();

  /* 12. Remaining AArch64 Linux UAPI struct layout parity checks (ADR-0001-008) */
  CHECK_STRUCT(sizeof(struct stat), 128, "sizeof(struct stat)");
  CHECK_STRUCT(sizeof(struct epoll_event), 16, "sizeof(struct epoll_event)");
  CHECK_STRUCT(offsetof(struct epoll_event, events), 0, "offsetof(struct epoll_event, events)");
  CHECK_STRUCT(offsetof(struct epoll_event, data), 8, "offsetof(struct epoll_event, data)");
  check_const_eq("EP_MAX_EVENTS", (uint64_t)(INT_MAX / sizeof(struct epoll_event)),
                 "INT_MAX / sizeof(struct epoll_event)");
  CHECK_STRUCT(sizeof(struct semid64_ds), 88, "sizeof(struct semid64_ds)");
  CHECK_STRUCT(sizeof(struct seccomp_data), 64, "sizeof(struct seccomp_data)");
  CHECK_STRUCT(sizeof(struct clone_args), CLONE_ARGS_SIZE_VER2, "sizeof(struct clone_args)");

  printf("Constants: %zu parsed from AArch64User/Abi/*.antt, %d header checks run\n", g_nconsts,
         g_checked_consts);
  printf("Layouts: %d AArch64 UAPI struct size/offset checks run\n", g_checked_structs);

  if (g_failures > 0) {
    fprintf(stderr, "FAIL: %d UAPI mismatch(es) detected.\n", g_failures);
    return 1;
  }
  printf("OK: all AArch64User Linux 6.18 UAPI checks passed (0 mismatches).\n");
  return 0;
}
#endif
