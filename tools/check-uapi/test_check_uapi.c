/*
 * Regression tests for tools/check-uapi/check_uapi.c parsers and checks.
 */
#define _POSIX_C_SOURCE 200809L
#define CHECK_UAPI_NO_MAIN
#include "check_uapi.c"

#include <unistd.h>

static int g_test_failures = 0;
static int g_tests_run = 0;

static int suppress_fd_begin(int fd, FILE *stream) {
  fflush(stream);
  int saved = dup(fd);
  FILE *devnull = fopen("/dev/null", "w");
  if (devnull) {
    dup2(fileno(devnull), fd);
    fclose(devnull);
  }
  return saved;
}

static void suppress_fd_end(int fd, FILE *stream, int saved) {
  fflush(stream);
  if (saved >= 0) {
    dup2(saved, fd);
    close(saved);
  }
}

#define ASSERT_TRUE(cond, msg)                                                           \
  do {                                                                                   \
    g_tests_run++;                                                                       \
    if (!(cond)) {                                                                       \
      fprintf(stderr, "TEST FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg));             \
      g_test_failures++;                                                                 \
    }                                                                                    \
  } while (0)

#define ASSERT_EQ_U64(got, exp, msg)                                                     \
  do {                                                                                   \
    g_tests_run++;                                                                       \
    uint64_t _g = (uint64_t)(got);                                                       \
    uint64_t _e = (uint64_t)(exp);                                                       \
    if (_g != _e) {                                                                      \
      fprintf(stderr, "TEST FAIL (%s:%d): %s: got 0x%" PRIx64 " (%" PRIu64               \
                      "), expected 0x%" PRIx64 " (%" PRIu64 ")\n",                       \
              __FILE__, __LINE__, (msg), _g, _g, _e, _e);                                \
      g_test_failures++;                                                                 \
    }                                                                                    \
  } while (0)

static void write_temp_file(const char *dir, const char *name, const char *content, char *out_path,
                            size_t out_cap) {
  int n = snprintf(out_path, out_cap, "%s/%s", dir, name);
  ASSERT_TRUE(n > 0 && (size_t)n < out_cap, "temp path fits");
  FILE *fp = fopen(out_path, "w");
  ASSERT_TRUE(fp != NULL, "fopen temp file for write");
  if (!fp) return;
  fputs(content, fp);
  fclose(fp);
}

static void test_lookup_kernel_unistd64(const char *tmpdir) {
  char hdr[PATH_MAX];
  write_temp_file(
      tmpdir, "unistd_64.h",
      "#ifndef _TEST_UNISTD_64_H\n"
      "#define\t__NR_mseal\t462\n"
      "   #define   __NR_setxattrat   463\n"
      "\t#define\t__NR_file_setattr\t\t469 /* comment */\n"
      "  #  define\t__NR_syscalls\t470\n"
      "#define __NR_suffixed_u 468U\n"
      "#define __NR_suffixed_ul 469UL\n"
      "#define __NR_paren (470ULL)\n"
      "#define __NR_prefix_match 999\n"
      "#define __NR_prefix 111\n"
      "#define __NR_badnum 123abc\n"
      "#define __NR_bad_lul 469LUL\n"
      "#define __NR_bad_ll 469Ll\n"
      "#define __NR_trailing_tok 123 abc\n"
      "#define __NR_expr 469 + 1\n"
      "#define __NR_cmt_expr 469 /* base */ + 1\n"
      "#define __NR_overflow 99999999999999999999999\n"
      "#endif\n",
      hdr, sizeof(hdr));

  uint64_t v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "mseal", &v), "tab-separated #define\\t__NR_mseal\\t462");
  ASSERT_EQ_U64(v, 462, "__NR_mseal value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "setxattrat", &v),
              "leading spaces + multi-space __NR_setxattrat");
  ASSERT_EQ_U64(v, 463, "__NR_setxattrat value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "file_setattr", &v),
              "leading tab + trailing comment __NR_file_setattr");
  ASSERT_EQ_U64(v, 469, "__NR_file_setattr value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "syscalls", &v), "whitespace between # and define");
  ASSERT_EQ_U64(v, 470, "__NR_syscalls value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "suffixed_u", &v), "C U suffix accepted");
  ASSERT_EQ_U64(v, 468, "__NR_suffixed_u value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "suffixed_ul", &v), "C UL suffix accepted");
  ASSERT_EQ_U64(v, 469, "__NR_suffixed_ul value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "paren", &v), "parenthesized ULL accepted");
  ASSERT_EQ_U64(v, 470, "__NR_paren value");

  v = 0;
  ASSERT_TRUE(lookup_kernel_unistd64(hdr, "prefix", &v), "exact macro boundary match");
  ASSERT_EQ_U64(v, 111, "__NR_prefix should not match __NR_prefix_match");

  v = 0;
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "badnum", &v), "reject trailing garbage on number");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "bad_lul", &v), "reject invalid C suffix 469LUL");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "bad_ll", &v), "reject mixed-case C suffix 469Ll");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "trailing_tok", &v),
              "reject whitespace-separated trailing token");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "expr", &v), "reject compound expression 469 + 1");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "cmt_expr", &v),
              "reject expression after inline block comment");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "overflow", &v), "reject strtoull overflow");
  ASSERT_TRUE(!lookup_kernel_unistd64(hdr, "nonexistent", &v), "missing macro returns false");
}

static void test_eval_antt_expr_and_overflows(const char *tmpdir) {
  reset_parser_state();
  uint64_t v = 0;

  ASSERT_TRUE(eval_antt_expr("neg (1 # 64)", &v, NULL), "eval neg (1 # 64)");
  ASSERT_EQ_U64(v, 0xFFFFFFFFFFFFFFFFULL, "neg (1 # 64) == UINT64_MAX");

  ASSERT_TRUE(eval_antt_expr("neg (1 # 32)", &v, NULL), "eval neg (1 # 32)");
  ASSERT_EQ_U64(v, 0xFFFFFFFFULL, "neg (1 # 32) == 0xFFFFFFFF");

  ASSERT_TRUE(eval_antt_expr("neg (1 # 16)", &v, NULL), "eval neg (1 # 16)");
  ASSERT_EQ_U64(v, 0xFFFFULL, "neg (1 # 16) == 0xFFFF");

  ASSERT_TRUE(eval_antt_expr("neg (1 # 8)", &v, NULL), "eval neg (1 # 8)");
  ASSERT_EQ_U64(v, 0xFFULL, "neg (1 # 8) == 0xFF");

  ASSERT_TRUE(eval_antt_expr("neg (1 # 1)", &v, NULL), "eval neg (1 # 1)");
  ASSERT_EQ_U64(v, 0x1ULL, "neg (1 # 1) == 0x1");

  ASSERT_TRUE(eval_antt_expr("neg (5 # 12)", &v, NULL), "eval neg (5 # 12)");
  ASSERT_EQ_U64(v, 0xFFBULL, "neg (5 # 12) == 0xFFB");

  ASSERT_TRUE(eval_antt_expr("neg (0 # 64)", &v, NULL), "eval neg (0 # 64)");
  ASSERT_EQ_U64(v, 0ULL, "neg (0 # 64) == 0");

  ASSERT_TRUE(eval_antt_expr("neg (0x80000000 # 32)", &v, NULL), "eval neg (0x80000000 # 32)");
  ASSERT_EQ_U64(v, 0x80000000ULL, "neg (0x80000000 # 32) == 0x80000000");

  ASSERT_TRUE(eval_antt_expr("0x12345 # 16", &v, NULL), "eval 0x12345 # 16");
  ASSERT_EQ_U64(v, 0x2345ULL, "0x12345 # 16 masks to 16 bits");

  ASSERT_TRUE(eval_antt_expr("0xFFFFFFFFFFFFFFFF # 48", &v, NULL), "eval 48-bit mask");
  ASSERT_EQ_U64(v, 0xFFFFFFFFFFFFULL, "48-bit mask");

  ASSERT_TRUE(eval_antt_expr("0xFFFFFFFFFFFFFFFF # 64", &v, NULL), "eval 64-bit mask");
  ASSERT_EQ_U64(v, 0xFFFFFFFFFFFFFFFFULL, "64-bit mask");

  ASSERT_TRUE(eval_antt_expr("0xFF # 1", &v, NULL), "eval 1-bit mask");
  ASSERT_EQ_U64(v, 1ULL, "1-bit mask");

  /* AnTT numeral conventions: leading-zero is decimal, 0o is octal, 0b is binary */
  ASSERT_TRUE(eval_antt_expr("012", &v, NULL), "leading-zero decimal literal");
  ASSERT_EQ_U64(v, 12ULL, "012 is decimal 12, not octal 10");
  ASSERT_TRUE(eval_antt_expr("0o12", &v, NULL), "explicit 0o octal literal");
  ASSERT_EQ_U64(v, 10ULL, "0o12 == 10");
  ASSERT_TRUE(eval_antt_expr("0b1010", &v, NULL), "explicit 0b binary literal");
  ASSERT_EQ_U64(v, 10ULL, "0b1010 == 10");
  ASSERT_TRUE(!eval_antt_expr("0x0x10", &v, NULL), "doubled 0x0x prefix rejected");

  /* Exponentiation edge cases and overflow checks */
  ASSERT_TRUE(eval_antt_expr("1 ^ 1000000000000", &v, NULL), "1 ^ huge terminates immediately");
  ASSERT_EQ_U64(v, 1ULL, "1 ^ huge == 1");
  ASSERT_TRUE(eval_antt_expr("0 ^ 1000000000000", &v, NULL), "0 ^ huge terminates immediately");
  ASSERT_EQ_U64(v, 0ULL, "0 ^ huge == 0");
  ASSERT_TRUE(eval_antt_expr("0 ^ 0", &v, NULL), "0 ^ 0 == 1");
  ASSERT_EQ_U64(v, 1ULL, "0 ^ 0 == 1");
  ASSERT_TRUE(!eval_antt_expr("2 ^ 64", &v, NULL), "2 ^ 64 overflow rejected");
  ASSERT_TRUE(!eval_antt_expr("3 ^ 41", &v, NULL), "3 ^ 41 overflow rejected");
  ASSERT_TRUE(!eval_antt_expr("0x100000000 * 0x100000000", &v, NULL),
              "64-bit multiplication overflow rejected");

  ASSERT_TRUE(!eval_antt_expr("1 # 0", &v, NULL), "width 0 rejected");
  ASSERT_TRUE(!eval_antt_expr("1 # 65", &v, NULL), "width 65 rejected");
  ASSERT_TRUE(!eval_antt_expr("neg (1 # 0)", &v, NULL), "neg width 0 rejected");
  ASSERT_TRUE(!eval_antt_expr("neg (1 # 65)", &v, NULL), "neg width 65 rejected");
  ASSERT_TRUE(!eval_antt_expr("neg (1)", &v, NULL), "untyped neg rejected");

  /* Constant width propagation through both neg (CONST) and bare neg CONST */
  char p[PATH_MAX];
  write_temp_file(tmpdir, "WidthConst.antt",
                  "unfoldable pub ONE64 : Word 64\n"
                  "ONE64 = 1 # 64\n"
                  "unfoldable pub NEG_ONE64 : Word 64\n"
                  "NEG_ONE64 = neg (ONE64)\n"
                  "unfoldable pub NEG_ONE64_BARE : Word 64\n"
                  "NEG_ONE64_BARE = neg ONE64\n",
                  p, sizeof(p));
  ASSERT_TRUE(parse_antt_constants_file(tmpdir, "WidthConst.antt"), "parse WidthConst.antt");
  const AnttConst *c = find_const("NEG_ONE64");
  ASSERT_TRUE(c != NULL, "NEG_ONE64 parsed");
  if (c) ASSERT_EQ_U64(c->value, 0xFFFFFFFFFFFFFFFFULL, "NEG_ONE64 == UINT64_MAX");
  check_file_const_eq("WidthConst.antt", "NEG_ONE64", 0xFFFFFFFFFFFFFFFFULL, "test");
  check_file_const_eq("WidthConst.antt", "NEG_ONE64_BARE", 0xFFFFFFFFFFFFFFFFULL, "test");
  ASSERT_EQ_U64(g_failures, 0, "check_file_const_eq passes for NEG_ONE64 and NEG_ONE64_BARE");

  /* Static array capacity overflows must increment g_failures */
  int saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  reset_parser_state();
  g_nconsts = MAX_CONSTS;
  write_temp_file(tmpdir, "OverflowConst.antt",
                  "unfoldable pub EXTRA : ℕ\n"
                  "EXTRA = 42\n",
                  p, sizeof(p));
  parse_antt_constants_file(tmpdir, "OverflowConst.antt");
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "MAX_CONSTS overflow increments g_failures");

  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  reset_parser_state();
  g_nsyscalls = MAX_SYSCALLS;
  write_temp_file(tmpdir, "Sysno.antt",
                  "numbers = [\n"
                  "  (5, Sysno.setxattr),\n"
                  "]\n",
                  p, sizeof(p));
  parse_sysno_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "MAX_SYSCALLS overflow increments g_failures");

  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  reset_parser_state();
  g_nforeign_prctls = MAX_FOREIGN_PRCTLS;
  write_temp_file(tmpdir, "Commands.antt", "foreignPrctls = [ 25 ]\n", p, sizeof(p));
  parse_foreign_prctls(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "MAX_FOREIGN_PRCTLS overflow increments g_failures");

  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  reset_parser_state();
  g_nvdso_names = MAX_VDSO_NAMES;
  write_temp_file(tmpdir, "Vdso.antt",
                  "vdsoNames = [\n"
                  "  (clock_gettime, [ 0x63 # 8 ]),\n"
                  "]\n",
                  p, sizeof(p));
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "MAX_VDSO_NAMES overflow increments g_failures");
}

static void test_sysno_multi_tuple_and_comments(const char *tmpdir) {
  char p[PATH_MAX];
  reset_parser_state();
  write_temp_file(
      tmpdir, "Sysno.antt",
      "unfoldable pub numbers : List (ℕ × Sysno)\n"
      "numbers = [\n"
      "  (5, Sysno.setxattr), (6, Sysno.lsetxattr), (012, Sysno.llistxattr),\n"
      "  -- (99, Sysno.commented_out),\n"
      "  (8, Sysno.getxattr), -- (98, Sysno.trailing_comment)\n"
      "  {- (97, Sysno.block_commented), -}\n"
      "  (9,\n"
      "    Sysno.lgetxattr) ] -- trailing after close\n",
      p, sizeof(p));
  ASSERT_TRUE(parse_sysno_file(tmpdir), "parse multi-tuple and multi-line Sysno.antt");
  ASSERT_EQ_U64(g_failures, 0, "no failures parsing multi-tuple Sysno.antt");
  ASSERT_EQ_U64(g_nsyscalls, 5, "parsed all 5 real syscalls");
  if (g_nsyscalls == 5) {
    ASSERT_EQ_U64(g_syscalls[0].num, 5, "syscall 0 num");
    ASSERT_TRUE(strcmp(g_syscalls[0].name, "setxattr") == 0, "syscall 0 name");
    ASSERT_EQ_U64(g_syscalls[1].num, 6, "syscall 1 num");
    ASSERT_TRUE(strcmp(g_syscalls[1].name, "lsetxattr") == 0, "syscall 1 name");
    ASSERT_EQ_U64(g_syscalls[2].num, 12, "leading-zero 012 parsed as decimal 12");
    ASSERT_TRUE(strcmp(g_syscalls[2].name, "llistxattr") == 0, "syscall 2 name");
    ASSERT_EQ_U64(g_syscalls[3].num, 8, "syscall 3 num");
    ASSERT_TRUE(strcmp(g_syscalls[3].name, "getxattr") == 0, "syscall 3 name");
    ASSERT_EQ_U64(g_syscalls[4].num, 9, "multi-line tuple syscall 4 num");
    ASSERT_TRUE(strcmp(g_syscalls[4].name, "lgetxattr") == 0, "multi-line tuple syscall 4 name");
  }

  /* Long single line (> 1500 bytes, 60 tuples) must parse completely without truncation */
  reset_parser_state();
  snprintf(p, sizeof(p), "%s/Sysno.antt", tmpdir);
  FILE *fp = fopen(p, "w");
  ASSERT_TRUE(fp != NULL, "fopen long Sysno.antt");
  if (fp) {
    fputs("numbers = [ ", fp);
    for (int i = 0; i < 60; i++) {
      fprintf(fp, "(%d, Sysno.call_%02d)%s", i + 1, i, (i + 1 < 60) ? ", " : " ");
    }
    fputs("]\n", fp);
    fclose(fp);
  }
  ASSERT_TRUE(parse_sysno_file(tmpdir), "parse >1500-byte single-line Sysno.antt");
  ASSERT_EQ_U64(g_failures, 0, "no failures parsing long single-line Sysno.antt");
  ASSERT_EQ_U64(g_nsyscalls, 60, "all 60 tuples parsed from long single line");
  if (g_nsyscalls == 60) {
    ASSERT_EQ_U64(g_syscalls[59].num, 60, "60th tuple num");
    ASSERT_TRUE(strcmp(g_syscalls[59].name, "call_59") == 0, "60th tuple name");
  }
}

static void test_foreign_prctls_comments(const char *tmpdir) {
  char p[PATH_MAX];
  reset_parser_state();
  /* Include a >600-byte line comment with numbers and `]` in its tail */
  char long_padding[601];
  memset(long_padding, 'x', 600);
  long_padding[600] = '\0';
  snprintf(p, sizeof(p), "%s/Commands.antt", tmpdir);
  FILE *fp = fopen(p, "w");
  ASSERT_TRUE(fp != NULL, "fopen Commands.antt");
  if (fp) {
    fprintf(fp,
            "unfoldable pub foreignPrctls : List ℕ\n"
            "foreignPrctls =\n"
            "  [ 0, 012, -- %s 50, 51, [99]\n"
            "    -- 54, 55, 56 PAC options must not be parsed\n"
            "    {- 60, 61, 74 block comment -}\n"
            "    25, 26 ]\n",
            long_padding);
    fclose(fp);
  }
  ASSERT_TRUE(parse_foreign_prctls(tmpdir), "parse foreignPrctls with long comments");
  ASSERT_EQ_U64(g_failures, 0, "no failures parsing foreignPrctls with long comments");
  ASSERT_EQ_U64(g_nforeign_prctls, 4, "parsed exactly 4 non-comment foreign prctls");
  ASSERT_TRUE(has_foreign_prctl(0), "0 present");
  ASSERT_TRUE(has_foreign_prctl(12), "012 parsed as decimal 12");
  ASSERT_TRUE(has_foreign_prctl(25), "25 present");
  ASSERT_TRUE(has_foreign_prctl(26), "26 present");
  ASSERT_TRUE(!has_foreign_prctl(50), "50 past byte 600 in -- comment ignored");
  ASSERT_TRUE(!has_foreign_prctl(51), "51 past byte 600 in -- comment ignored");
  ASSERT_TRUE(!has_foreign_prctl(54), "54 from -- comment ignored");
  ASSERT_TRUE(!has_foreign_prctl(60), "60 from block comment ignored");
  ASSERT_TRUE(!has_foreign_prctl(99), "99 past byte 600 in -- comment ignored");

  /* Overflowing prctl literal must fail and must NOT salvage trailing digits like `25` */
  reset_parser_state();
  write_temp_file(tmpdir, "Commands.antt",
                  "foreignPrctls = [ 0, 100000000000000000025, 26 ]\n", p, sizeof(p));
  int saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_foreign_prctls(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "overflowing prctl literal increments g_failures");
  ASSERT_TRUE(!has_foreign_prctl(25), "overflowing literal must not fabricate trailing 25");
  ASSERT_TRUE(has_foreign_prctl(0) && has_foreign_prctl(26), "valid siblings still parsed");
}

static void write_vdso_fixture(const char *tmpdir, const char *ctor0, const char *ctor1,
                               bool split_ctor_comma) {
  char p[PATH_MAX];
  snprintf(p, sizeof(p), "%s/Vdso.antt", tmpdir);
  FILE *fp = fopen(p, "w");
  ASSERT_TRUE(fp != NULL, "fopen Vdso.antt fixture");
  if (!fp) return;
  fprintf(
      fp,
      "unfoldable pub vdsoPrefix : List Byte\n"
      "vdsoPrefix =\n"
      "    [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8 ] -- 0x41 ignored\n"
      "unfoldable pub vdsoNames : List (Sysno × List Byte)\n"
      "vdsoNames = [\n"
      "  (%s%s [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8,\n"
      "        0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8 ]), -- 0x41\n"
      "  (%s, [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8,\n"
      "        0x74 # 8, 0x72 # 8, 0x65 # 8, 0x73 # 8 ]),\n"
      "  (gettimeofday, [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8, 0x6F # 8,\n"
      "        0x66 # 8, 0x64 # 8, 0x61 # 8, 0x79 # 8 ]),\n"
      "  (getrandom,\n"
      "      [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x72 # 8, 0x61 # 8, 0x6E # 8, 0x64 # 8, 0x6F # 8, 0x6D # 8 ]),\n"
      "  (Sysno.rt_sigreturn, [ 0x72 # 8, 0x74 # 8, 0x5F # 8, 0x73 # 8, 0x69 # 8, 0x67 # 8, 0x72 # 8, 0x65 # 8,\n"
      "        0x74 # 8, 0x75 # 8, 0x72 # 8, 0x6E # 8 ]),\n"
      "]\n",
      ctor0, split_ctor_comma ? " -- note\n  ," : ",", ctor1);
  fclose(fp);
}

static void test_vdso_constructor_association(const char *tmpdir) {
  /* Valid Vdso.antt with comments, qualified constructor, and ctor/comma split across lines */
  reset_parser_state();
  write_vdso_fixture(tmpdir, "clock_gettime", "clock_getres", true);
  ASSERT_TRUE(parse_vdso_file(tmpdir), "parse valid Vdso.antt");
  verify_vdso();
  ASSERT_EQ_U64(g_failures, 0, "valid Vdso.antt passes verify_vdso");

  /* Swapping constructors (clock_getres paired with clock_gettime bytes, and vice versa) must FAIL */
  reset_parser_state();
  write_vdso_fixture(tmpdir, "clock_getres", "clock_gettime", false);
  ASSERT_TRUE(parse_vdso_file(tmpdir), "parse swapped Vdso.antt");
  int saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_vdso();
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "swapped vDSO constructors must fail verify_vdso");

  /* Embedded NUL + trailing bytes and decimal bytes: parser succeeds (0 errors), verifier catches all 3 */
  char p[PATH_MAX];
  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8, 0x00 # 8, 0x41 # 8 ]\n"
      "vdsoNames = [\n"
      "  (clock_gettime, [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8, 0x00 # 8, 0x41 # 8 ]),\n"
      "  (clock_getres, [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x72 # 8, 0x65 # 8, 0x73 # 8, 65 # 8 ]),\n"
      "  (gettimeofday, [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8, 0x6F # 8, 0x66 # 8, 0x64 # 8, 0x61 # 8, 0x79 # 8 ]),\n"
      "  (getrandom, [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x72 # 8, 0x61 # 8, 0x6E # 8, 0x64 # 8, 0x6F # 8, 0x6D # 8 ]),\n"
      "  (rt_sigreturn, [ 0x72 # 8, 0x74 # 8, 0x5F # 8, 0x73 # 8, 0x69 # 8, 0x67 # 8, 0x72 # 8, 0x65 # 8, 0x74 # 8, 0x75 # 8, 0x72 # 8, 0x6E # 8 ]),\n"
      "]\n",
      p, sizeof(p));
  ASSERT_TRUE(parse_vdso_file(tmpdir), "parse NUL/decimal Vdso.antt");
  ASSERT_EQ_U64(g_failures, 0, "parser accepts valid decimal and NUL byte expressions");
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_vdso();
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_EQ_U64(g_failures, 3,
                "embedded NUL in prefix/symbol and trailing decimal byte all fail verify_vdso");

  /* Valid decimal, parenthesized, modulo-2^8, wrapped `# 8`, and vdsoNames-before-vdsoPrefix pass */
  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoNames = [\n"
      "  (clock_gettime, [ 99 # 8, 0x6C #\n  8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8 ]),\n"
      "  (clock_getres, [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x72 # 8, 0x65 # 8, 0x73 # 8 ]),\n"
      "  (gettimeofday, [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8, 0x6F # 8, 0x66 # 8, 0x64 # 8, 0x61 # 8, 0x79 # 8 ]),\n"
      "  (getrandom, [ 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x72 # 8, 0x61 # 8, 0x6E # 8, 0x64 # 8, 0x6F # 8, 0x6D # 8 ]),\n"
      "  (rt_sigreturn, [ 0x72 # 8, 0x74 # 8, 0x5F # 8, 0x73 # 8, 0x69 # 8, 0x67 # 8, 0x72 # 8, 0x65 # 8, 0x74 # 8, 0x75 # 8, 0x72 # 8, 0x6E # 8 ]),\n"
      "]\n"
      "vdsoPrefix = [ (0x5F # 8), 0x15F # 8, 0x6B\n  # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 95 # 8 ]\n",
      p, sizeof(p));
  ASSERT_TRUE(parse_vdso_file(tmpdir), "parse decimal/wrapped/reordered Vdso.antt");
  verify_vdso();
  ASSERT_EQ_U64(g_failures, 0,
                "decimal, parenthesized, mod-256, wrapped `# 8`, and reordered Vdso.antt pass");

  /* Stray `[` inside vdsoPrefix and wrong `# 16` byte width must fail */
  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x41 # 8, [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8 ]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "stray `[` inside vdsoPrefix fails");

  reset_parser_state();
  write_temp_file(tmpdir, "Vdso.antt", "vdsoPrefix = [ 0x5F # 16 ]\n", p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "non-8-bit width in vdsoPrefix fails");

  /* Concatenated second byte list in vdsoNames, prefix/trailing tokens on vdsoPrefix, and empty `[]` */
  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8 ]\n"
      "vdsoNames = [\n"
      "  (clock_gettime, [ 0x58 # 8 ] ++ [ 0x63 # 8, 0x6C # 8, 0x6F # 8, 0x63 # 8, 0x6B # 8, 0x5F # 8, 0x67 # 8, 0x65 # 8, 0x74 # 8, 0x74 # 8, 0x69 # 8, 0x6D # 8, 0x65 # 8 ]),\n"
      "]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "concatenated second byte list in vdsoNames fails");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix =\n"
      "  0x41 # 8 :: [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8 ]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "unexpected tokens before vdsoPrefix '[' fail");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x5F # 8, 0x5F # 8, 0x6B # 8, 0x65 # 8, 0x72 # 8, 0x6E # 8, 0x65 # 8, 0x6C # 8, 0x5F # 8 ] ++ [ 0x58 # 8 ]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "trailing tokens after vdsoPrefix ']' fail");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x5F # 8 ]\n"
      "vdsoNames = [\n"
      "  (clock_gettime, []),\n"
      "]\n",
      p, sizeof(p));
  ASSERT_TRUE(parse_vdso_file(tmpdir), "parse empty [] byte list after non-empty prefix");
  ASSERT_EQ_U64(g_failures, 0, "empty [] byte list parses cleanly");
  ASSERT_EQ_U64(g_vdso_names[0].symbol_len, 0, "empty [] does not reuse stale bytes_buf");

  /* Continuation-line trailing tokens on vdsoPrefix/vdsoNames and unterminated vdsoNames at EOF */
  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoPrefix = [ 0x5F # 8 ]\n"
      "  ++ [ 0x58 # 8 ]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_EQ_U64(g_failures, 1, "indented continuation after vdsoPrefix ']' fails");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoNames = [ (clock_gettime, [ 0x63 # 8 ]) ] ++ [ (getpid, [ 0x58 # 8 ]) ]\n", p,
      sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_EQ_U64(g_failures, 1, "same-line trailing tokens after vdsoNames ']' fail");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoNames = [\n"
      "  (clock_gettime, [ 0x63 # 8 ]),\n"
      "]\n"
      "  ++ [ (getpid, [ 0x58 # 8 ]) ]\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_EQ_U64(g_failures, 1, "indented continuation after vdsoNames ']' fails");

  reset_parser_state();
  write_temp_file(
      tmpdir, "Vdso.antt",
      "vdsoNames = [\n"
      "  (clock_gettime, [ 0x63 # 8 ]),\n",
      p, sizeof(p));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  parse_vdso_file(tmpdir);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_EQ_U64(g_failures, 1, "unterminated vdsoNames missing outer ']' at EOF fails");
}

static void seed_nr_syscalls_const(uint64_t val) {
  reset_parser_state();
  strcpy(g_consts[0].name, "NR_syscalls");
  g_consts[0].value = val;
  g_consts[0].width = 0;
  strcpy(g_consts[0].file, "Limits.antt");
  g_nconsts = 1;
}

static void test_pre618_host_headers(const char *tmpdir) {
  char hdr[PATH_MAX];

  /* Linux 6.18 header passes */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_file_setattr 469\n"
                  "#define __NR_syscalls 470\n",
                  hdr, sizeof(hdr));
  verify_nr_syscalls(hdr);
  ASSERT_EQ_U64(g_failures, 0, "Linux 6.18 header (__NR_syscalls=470) passes");

  /* Future Linux 6.19+ header passes */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_file_setattr 469\n"
                  "#define __NR_syscalls 472\n",
                  hdr, sizeof(hdr));
  verify_nr_syscalls(hdr);
  ASSERT_EQ_U64(g_failures, 0, "Linux 6.19+ header (__NR_syscalls=472) passes");

  /* Broken Linux 6.18 header (including C U suffix) fails */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_file_setattr 469U\n"
                  "#define __NR_syscalls 469U\n",
                  hdr, sizeof(hdr));
  int saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "broken Linux 6.18 header (__NR_syscalls=469U) fails");

  /* Header with ONLY __NR_syscalls=0 or 462 and zero __NR_* definitions must FAIL */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h", "#define __NR_syscalls 0\n", hdr, sizeof(hdr));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "header with only __NR_syscalls=0 (no syscalls) fails");

  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h", "#define __NR_syscalls 462\n", hdr, sizeof(hdr));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "header with only __NR_syscalls=462 (no syscalls) fails");

  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h", "#define __NR_syscalls 470\n", hdr, sizeof(hdr));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "header with only __NR_syscalls=470 (no syscalls) fails");

  /* Ubuntu 24.04 Linux 6.8 host header (__NR_syscalls=462, no __NR_file_setattr) passes */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_lsm_list_modules 461\n"
                  "#define __NR_syscalls 462\n",
                  hdr, sizeof(hdr));
  int saved_out = suppress_fd_begin(STDOUT_FILENO, stdout);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDOUT_FILENO, stdout, saved_out);
  ASSERT_EQ_U64(g_failures, 0, "Ubuntu 24.04 Linux 6.8 header (__NR_syscalls=462) passes");

  /* Linux 6.11 host header (__NR_mseal=462, __NR_syscalls=463) passes */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_mseal 462\n"
                  "#define __NR_syscalls 463\n",
                  hdr, sizeof(hdr));
  saved_out = suppress_fd_begin(STDOUT_FILENO, stdout);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDOUT_FILENO, stdout, saved_out);
  ASSERT_EQ_U64(g_failures, 0, "Linux 6.11 header (__NR_syscalls=463) passes");

  /* Broken pre-6.18 host header (__NR_lsm_list_modules=461, __NR_syscalls=460) fails */
  seed_nr_syscalls_const(470);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_lsm_list_modules 461\n"
                  "#define __NR_syscalls 460\n",
                  hdr, sizeof(hdr));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "inconsistent pre-6.18 header (__NR_syscalls <= highest) fails");

  /* Wrong AArch64User NR_syscalls still fails even on pre-6.18 host header */
  seed_nr_syscalls_const(462);
  write_temp_file(tmpdir, "unistd_64.h",
                  "#define __NR_lsm_list_modules 461\n"
                  "#define __NR_syscalls 462\n",
                  hdr, sizeof(hdr));
  saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
  saved_out = suppress_fd_begin(STDOUT_FILENO, stdout);
  verify_nr_syscalls(hdr);
  suppress_fd_end(STDOUT_FILENO, stdout, saved_out);
  suppress_fd_end(STDERR_FILENO, stderr, saved_err);
  ASSERT_TRUE(g_failures > 0, "wrong AArch64User NR_syscalls=462 still fails");

  /* verify_syscalls detects mismatches both directly and via tab-formatted unistd_64.h */
  reset_parser_state();
  const size_t nexp = sizeof(g_expected_syscalls) / sizeof(g_expected_syscalls[0]);
  const ExpectedSyscall *fallback_entry = NULL;
  for (size_t i = 0; i < nexp; i++) {
    g_syscalls[i].num = g_expected_syscalls[i].nr;
    strcpy(g_syscalls[i].name, g_expected_syscalls[i].name);
    if (!g_expected_syscalls[i].in_libc_header) fallback_entry = &g_expected_syscalls[i];
  }
  g_nsyscalls = nexp;
  if (fallback_entry != NULL) {
    char content[256];
    snprintf(content, sizeof(content), "\t#define\t__NR_%s\t%" PRIu64 "U\n\t#define\t__NR_syscalls\t470\n",
             fallback_entry->name, fallback_entry->nr - 1);
    write_temp_file(tmpdir, "unistd_64.h", content, hdr, sizeof(hdr));
    saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
    saved_out = suppress_fd_begin(STDOUT_FILENO, stdout);
    verify_syscalls(hdr);
    suppress_fd_end(STDOUT_FILENO, stdout, saved_out);
    suppress_fd_end(STDERR_FILENO, stderr, saved_err);
    ASSERT_TRUE(g_failures > 0,
                "verify_syscalls catches tab-formatted + U-suffixed kernel unistd_64.h mismatch");
  } else {
    /* Swap two syscall numbers to preserve uniqueness while testing direct number comparison */
    uint64_t tmp = g_syscalls[0].num;
    g_syscalls[0].num = g_syscalls[1].num;
    g_syscalls[1].num = tmp;
    saved_err = suppress_fd_begin(STDERR_FILENO, stderr);
    saved_out = suppress_fd_begin(STDOUT_FILENO, stdout);
    verify_syscalls("");
    suppress_fd_end(STDOUT_FILENO, stdout, saved_out);
    suppress_fd_end(STDERR_FILENO, stderr, saved_err);
    ASSERT_EQ_U64(g_failures, 2, "verify_syscalls catches swapped syscall numbers");
  }
}

int main(void) {
  char tmpl[] = "/tmp/test_check_uapi_XXXXXX";
  char *tmpdir = mkdtemp(tmpl);
  if (!tmpdir) {
    perror("mkdtemp");
    return 1;
  }

  test_lookup_kernel_unistd64(tmpdir);
  test_eval_antt_expr_and_overflows(tmpdir);
  test_sysno_multi_tuple_and_comments(tmpdir);
  test_foreign_prctls_comments(tmpdir);
  test_vdso_constructor_association(tmpdir);
  test_pre618_host_headers(tmpdir);

  const char *tmp_files[] = {
    "unistd_64.h", "WidthConst.antt", "OverflowConst.antt",
    "Sysno.antt",  "Commands.antt",   "Vdso.antt",
  };
  char path[PATH_MAX];
  for (size_t i = 0; i < sizeof(tmp_files) / sizeof(tmp_files[0]); i++) {
    snprintf(path, sizeof(path), "%s/%s", tmpdir, tmp_files[i]);
    unlink(path);
  }
  rmdir(tmpdir);

  if (g_test_failures > 0) {
    fprintf(stderr, "FAILED: %d/%d assertions failed\n", g_test_failures, g_tests_run);
    return 1;
  }
  printf("PASS: %d/%d check_uapi unit tests passed\n", g_tests_run, g_tests_run);
  return 0;
}
