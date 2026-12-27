#!/usr/bin/env python3
"""Unit tests for tools/demo-compile (postfix parser, AnTT serializer, byte-list parser, CLI)."""

from __future__ import annotations

import errno
import io
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import demo_compile  # noqa: E402
from demo_compile import (  # noqa: E402
    INT64_MAX,
    INT64_MIN,
    BinExpr,
    CliError,
    ConstExpr,
    ExtractionError,
    ParseError,
    UnExpr,
    ensure_lib_symlink,
    format_antt_expr,
    main,
    parse_byte_list,
    parse_cli_args,
    parse_postfix,
    resolve_antt_binary,
)


class PostfixParserTests(unittest.TestCase):
    def test_canonical_negative_twenty_one(self) -> None:
        expr = parse_postfix("1 2 add 7 mul neg")
        self.assertEqual(
            expr,
            UnExpr(
                "neg",
                BinExpr("mul", BinExpr("add", ConstExpr(1), ConstExpr(2)), ConstExpr(7)),
            ),
        )
        self.assertEqual(
            format_antt_expr(expr),
            "(Expr.un UnOp.neg (Expr.bin BinOp.mul (Expr.bin BinOp.add (Expr.const (ofNat64 1)) (Expr.const (ofNat64 2))) (Expr.const (ofNat64 7))))",
        )

    def test_int64_boundaries_and_signed_encoding(self) -> None:
        self.assertEqual(parse_postfix("0"), ConstExpr(0))
        self.assertEqual(format_antt_expr(ConstExpr(0)), "(Expr.const (ofNat64 0))")

        min_expr = parse_postfix(str(INT64_MIN))
        self.assertEqual(min_expr, ConstExpr(INT64_MIN))
        self.assertEqual(
            format_antt_expr(min_expr),
            f"(Expr.const (ofNat64 {1 << 63}))",
        )

        max_expr = parse_postfix(str(INT64_MAX))
        self.assertEqual(max_expr, ConstExpr(INT64_MAX))
        self.assertEqual(
            format_antt_expr(max_expr),
            f"(Expr.const (ofNat64 {(1 << 63) - 1}))",
        )

        neg_one = parse_postfix("-1")
        self.assertEqual(neg_one, ConstExpr(-1))
        self.assertEqual(
            format_antt_expr(neg_one),
            f"(Expr.const (ofNat64 {(1 << 64) - 1}))",
        )

    def test_all_unary_and_binary_operators_and_order(self) -> None:
        self.assertEqual(parse_postfix("10 37 sub"), BinExpr("sub", ConstExpr(10), ConstExpr(37)))
        self.assertEqual(parse_postfix("255 15 and"), BinExpr("and", ConstExpr(255), ConstExpr(15)))
        self.assertEqual(parse_postfix("240 15 or"), BinExpr("or", ConstExpr(240), ConstExpr(15)))
        self.assertEqual(parse_postfix("255 15 xor"), BinExpr("xor", ConstExpr(255), ConstExpr(15)))
        self.assertEqual(parse_postfix("42 not"), UnExpr("not", ConstExpr(42)))

    def test_rejects_out_of_range_integers(self) -> None:
        for bad in (str(INT64_MIN - 1), str(INT64_MAX + 1), str(1 << 64), "9" * 5000, "-" + "9" * 5000):
            with self.subTest(bad=bad[:32]):
                with self.assertRaises(ParseError):
                    parse_postfix(bad)

    def test_huge_leading_zero_integer_and_deep_unary_nesting(self) -> None:
        self.assertEqual(parse_postfix("0" * 4400 + "1"), ConstExpr(1))
        self.assertEqual(parse_postfix("-" + "0" * 4400 + "1"), ConstExpr(-1))
        self.assertEqual(parse_postfix("0" * 4400), ConstExpr(0))

        deep_tokens = ["1"] + ["neg"] * 1200
        deep_expr = parse_postfix(deep_tokens)
        rendered = format_antt_expr(deep_expr)
        self.assertTrue(rendered.startswith("(Expr.un UnOp.neg " * 1200))
        self.assertIn("(Expr.const (ofNat64 1))", rendered)

    def test_rejects_invalid_tokens_underflow_and_leftovers(self) -> None:
        for bad in (
            "",
            "   \t\n  ",
            "foo",
            "1 2 div",
            "1_000",
            "0x10",
            "neg",
            "not",
            "add",
            "1 add",
            "1 2",
            "1 2 3 add",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ParseError):
                    parse_postfix(bad)


def _format_nf_bytes(bs: bytes) -> str:
    """Format raw bytes in the exact normalized syntax produced by `antt nf --whole`."""
    if not bs:
        return "std.List.[]"
    parts: list[str] = []
    for idx, b in enumerate(bs):
        prefix = "(" if idx > 0 else ""
        parts.append(f"{prefix}std.List.◌∷◌ record {{val = {b}; isLt = record {{}}}} ")
    parts.append("std.List.[]")
    parts.append(")" * (len(bs) - 1))
    return "".join(parts)


class ByteListParserTests(unittest.TestCase):
    def test_empty_list(self) -> None:
        self.assertEqual(parse_byte_list("std.List.[]\n"), b"")

    def test_elf_magic_and_exact_antt_nf_format(self) -> None:
        nf = (
            "std.List.◌∷◌ record {val = 127; isLt = record {}} "
            "(std.List.◌∷◌ record {val = 69; isLt = record {}} "
            "(std.List.◌∷◌ record {val = 76; isLt = record {}} "
            "(std.List.◌∷◌ record {val = 70; isLt = record {}} std.List.[])))\n"
        )
        self.assertEqual(parse_byte_list(nf), b"\x7fELF")

    def test_whitespace_parenthesized_head_and_field_order(self) -> None:
        nf = (
            "  std.List.◌∷◌ (record { isLt = (record {}); val = 0 }) (\n"
            "    std.List.◌∷◌ record { val = 255; isLt = Proof.of {a = 1} } std.List.[]\n"
            "  )\n"
        )
        self.assertEqual(parse_byte_list(nf), bytes([0, 255]))

    def test_large_list_beyond_recursion_limit(self) -> None:
        payload = bytes(i & 0xFF for i in range(2500))
        self.assertEqual(parse_byte_list(_format_nf_bytes(payload)), payload)

    def test_huge_val_digits_guarded_against_value_error(self) -> None:
        huge = "9" * 5000
        with self.assertRaises(ExtractionError):
            parse_byte_list(f"std.List.◌∷◌ record {{val = {huge}; isLt = record {{}}}} std.List.[]")

        leading_zeros = "0" * 5000 + "42"
        self.assertEqual(
            parse_byte_list(f"std.List.◌∷◌ record {{val = {leading_zeros}; isLt = record {{}}}} std.List.[]"),
            bytes([42]),
        )
        all_zeros = "0" * 5000
        self.assertEqual(
            parse_byte_list(f"std.List.◌∷◌ record {{val = {all_zeros}; isLt = record {{}}}} std.List.[]"),
            bytes([0]),
        )

    def test_rejects_malformed_or_unreduced_output(self) -> None:
        bad_inputs = [
            "",
            "AArch64Demo.Compiler.executable (Expr.const (ofNat64 0))",
            "std.List.◌∷◌ record {val = 256; isLt = record {}} std.List.[]",
            "std.List.◌∷◌ record {val = -1; isLt = record {}} std.List.[]",
            "std.List.◌∷◌ record {val = 1} std.List.[]",
            "std.List.◌∷◌ record {isLt = record {}} std.List.[]",
            "std.List.◌∷◌ record {val = 1; isLt = record {}} (std.List.[]",
            "std.List.[] extra",
            "std.List.◌∷◌ record {val = 1; isLt = record {}} std.List.[])",
            "std.List.◌∷◌ record {val = 1; val = 2; isLt = record {}} std.List.[]",
            "std.List.◌∷◌ record {val = 1; isLt = record {}; isLt = record {}} std.List.[]",
            "std.List.◌∷◌ record {val = 1; isLt = (}{)} std.List.[]",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ExtractionError):
                    parse_byte_list(bad)


class CliArgParserTests(unittest.TestCase):
    def test_single_string_and_multi_token_expressions(self) -> None:
        opts = parse_cli_args(["1 2 add 7 mul neg"])
        self.assertIsNone(opts.output)
        self.assertEqual(opts.tokens, ["1 2 add 7 mul neg"])

        opts2 = parse_cli_args(["1", "2", "add", "7", "mul", "neg"])
        self.assertIsNone(opts2.output)
        self.assertEqual(opts2.tokens, ["1", "2", "add", "7", "mul", "neg"])

    def test_negative_integer_literal_not_misread_as_option(self) -> None:
        opts = parse_cli_args(["-9223372036854775808"])
        self.assertIsNone(opts.output)
        self.assertEqual(opts.tokens, ["-9223372036854775808"])
        self.assertEqual(parse_postfix(opts.tokens), ConstExpr(INT64_MIN))

        opts2 = parse_cli_args(["-o", "out.elf", "-9223372036854775808", "neg"])
        self.assertEqual(opts2.output, Path("out.elf"))
        self.assertEqual(opts2.tokens, ["-9223372036854775808", "neg"])

        opts3 = parse_cli_args(["-9223372036854775808 neg"])
        self.assertIsNone(opts3.output)
        self.assertEqual(opts3.tokens, ["-9223372036854775808 neg"])
        self.assertEqual(parse_postfix(opts3.tokens), UnExpr("neg", ConstExpr(INT64_MIN)))

    def test_output_flag_variants_and_double_dash(self) -> None:
        opts = parse_cli_args(["--output=a.elf", "--", "-1", "2", "add"])
        self.assertEqual(opts.output, Path("a.elf"))
        self.assertEqual(opts.tokens, ["-1", "2", "add"])

        opts2 = parse_cli_args(["--output", "b.elf", "0"])
        self.assertEqual(opts2.output, Path("b.elf"))
        self.assertEqual(opts2.tokens, ["0"])

    def test_rejects_unknown_options_and_missing_output_value(self) -> None:
        for bad in (["--bogus"], ["-x"], ["-o"], ["--output"], ["-o", ""], ["--output", ""], ["--output="]):
            with self.subTest(bad=bad):
                with self.assertRaises(CliError):
                    parse_cli_args(bad)


class RuntimeRobustnessTests(unittest.TestCase):
    def test_unwritable_output_path_returns_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "missing-dir" / "out.elf"
            stderr = io.StringIO()
            with (
                mock.patch.object(demo_compile, "compile_expr_to_elf", return_value=b"\x7fELF"),
                mock.patch.object(sys, "stderr", stderr),
            ):
                rc = main(["-o", str(bad_path), "0"])
            self.assertEqual(rc, 1)
            self.assertIn("demo-compile:", stderr.getvalue())

    def test_non_utf8_stdin_returns_parse_error(self) -> None:
        fake_stdin = mock.MagicMock()
        fake_stdin.isatty.return_value = False
        fake_stdin.buffer = io.BytesIO(b"\xff\xfe\xfd")
        stderr = io.StringIO()
        with mock.patch.object(sys, "stdin", fake_stdin), mock.patch.object(sys, "stderr", stderr):
            rc = main([])
        self.assertEqual(rc, 2)
        self.assertIn("UTF-8", stderr.getvalue())

    def test_antt_bin_empty_falls_back_and_bare_name_uses_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "antt"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
            fake_lib = tmp_path / "lib"
            fake_lib.mkdir()

            with (
                mock.patch.dict(os.environ, {"ANTT_BIN": "antt", "PATH": str(tmp_path)}),
                mock.patch.object(demo_compile, "_workspace_lib_dir", return_value=fake_lib),
            ):
                resolved_bin, resolved_lib = resolve_antt_binary()
            self.assertEqual(resolved_bin, fake_bin.resolve())
            self.assertEqual(resolved_lib, fake_lib)

            with (
                mock.patch.dict(os.environ, {"ANTT_BIN": "", "PATH": str(tmp_path)}),
                mock.patch.object(demo_compile, "AARCH64_DEMO_DIR", tmp_path / "nope1"),
                mock.patch.object(demo_compile, "AARCH64_DIR", tmp_path / "nope2"),
                mock.patch.object(demo_compile, "AARCH64_USER_DIR", tmp_path / "nope3"),
                mock.patch.object(demo_compile, "_workspace_lib_dir", return_value=fake_lib),
            ):
                resolved_bin2, resolved_lib2 = resolve_antt_binary()
            self.assertEqual(resolved_bin2, fake_bin.resolve())
            self.assertEqual(resolved_lib2, fake_lib)

    def test_ensure_lib_symlink_rejects_real_directory_and_real_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            target = Path(tmp) / "target_lib"
            target.mkdir()
            (proj / ".antt" / "lib").mkdir(parents=True)
            with self.assertRaises(ExtractionError):
                ensure_lib_symlink(proj, target)

            proj2 = Path(tmp) / "proj2"
            (proj2 / ".antt").mkdir(parents=True)
            (proj2 / ".antt" / "lib").write_text("real file", encoding="utf-8")
            with self.assertRaises(ExtractionError):
                ensure_lib_symlink(proj2, target)
            self.assertEqual((proj2 / ".antt" / "lib").read_text(encoding="utf-8"), "real file")

    def test_ensure_lib_symlink_replaces_dangling_and_stale_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            target = Path(tmp) / "target_lib"
            old_target = Path(tmp) / "old_lib"
            target.mkdir()
            old_target.mkdir()
            dot_antt = proj / ".antt"
            dot_antt.mkdir(parents=True)
            link = dot_antt / "lib"

            # Dangling symlink must be replaced atomically without unlinking `link` first.
            os.symlink(Path(tmp) / "nonexistent_lib", link)
            orig_unlink = Path.unlink
            unlinked_paths: list[Path] = []

            def tracking_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
                unlinked_paths.append(self_path)
                orig_unlink(self_path, *args, **kwargs)

            with mock.patch.object(Path, "unlink", tracking_unlink):
                ensure_lib_symlink(proj, target)

            self.assertNotIn(link, unlinked_paths)
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), target.resolve())
            self.assertEqual(sorted(p.name for p in dot_antt.iterdir()), ["lib"])

            # Stale symlink pointing to a different existing directory is also replaced atomically.
            ensure_lib_symlink(proj, old_target)
            self.assertEqual(link.resolve(), old_target.resolve())

            # Failed os.replace must clean up its temporary symlink.
            with mock.patch.object(os, "replace", side_effect=OSError(errno.EACCES, "denied")):
                with self.assertRaises(OSError):
                    ensure_lib_symlink(proj, target)
            self.assertEqual(sorted(p.name for p in dot_antt.iterdir()), ["lib"])
            self.assertEqual(link.resolve(), old_target.resolve())

    def test_ensure_lib_symlink_concurrent_repair_never_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            target_a = Path(tmp) / "lib_a"
            target_b = Path(tmp) / "lib_b"
            target_a.mkdir()
            target_b.mkdir()
            dot_antt = proj / ".antt"
            dot_antt.mkdir(parents=True)
            link = dot_antt / "lib"
            os.symlink(Path(tmp) / "dangling", link)

            stop = threading.Event()
            missing_seen: list[str] = []
            errors: list[BaseException] = []

            def observer() -> None:
                while not stop.is_set():
                    try:
                        st = os.lstat(link)
                        if not stat.S_ISLNK(st.st_mode):
                            missing_seen.append("not a symlink")
                    except FileNotFoundError:
                        missing_seen.append("missing")
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)
                        return

            def worker(t: Path) -> None:
                try:
                    for _ in range(100):
                        ensure_lib_symlink(proj, t)
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            obs = threading.Thread(target=observer)
            workers = [
                threading.Thread(target=worker, args=(target_a if i % 2 == 0 else target_b,))
                for i in range(4)
            ]
            obs.start()
            for w in workers:
                w.start()
            for w in workers:
                w.join()
            stop.set()
            obs.join()

            self.assertEqual(errors, [])
            self.assertEqual(missing_seen, [])
            ensure_lib_symlink(proj, target_a)
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), target_a.resolve())
            self.assertEqual(sorted(p.name for p in dot_antt.iterdir()), ["lib"])

    def test_ensure_lib_symlink_concurrent_first_creation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target_lib"
            target.mkdir()

            # Concurrent first-time creation from scratch must never raise ExtractionError.
            n_threads = 8
            for round_idx in range(30):
                proj = Path(tmp) / f"proj_{round_idx}"
                barrier = threading.Barrier(n_threads)
                errors: list[BaseException] = []

                def worker() -> None:
                    try:
                        barrier.wait()
                        ensure_lib_symlink(proj, target)
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                threads = [threading.Thread(target=worker) for _ in range(n_threads)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                link = proj / ".antt" / "lib"
                self.assertEqual(errors, [])
                self.assertTrue(link.is_symlink())
                self.assertEqual(link.resolve(), target.resolve())
                self.assertEqual(sorted(p.name for p in (proj / ".antt").iterdir()), ["lib"])

            # Racing first-time creation against a concurrently created regular file must
            # raise ExtractionError without overwriting the regular file.
            proj_race = Path(tmp) / "proj_race"
            link_race = proj_race / ".antt" / "lib"
            real_symlink = os.symlink
            raced = False

            def racing_symlink(src: object, dst: object, *args: object, **kwargs: object) -> None:
                nonlocal raced
                if not raced and Path(os.fspath(dst)) == link_race:
                    raced = True
                    link_race.write_text("concurrent regular file", encoding="utf-8")
                real_symlink(src, dst, *args, **kwargs)

            with mock.patch.object(os, "symlink", racing_symlink):
                with self.assertRaises(ExtractionError):
                    ensure_lib_symlink(proj_race, target)

            self.assertTrue(raced)
            self.assertFalse(link_race.is_symlink())
            self.assertEqual(link_race.read_text(encoding="utf-8"), "concurrent regular file")
            self.assertEqual(sorted(p.name for p in (proj_race / ".antt").iterdir()), ["lib"])

    def test_stdout_write_oserror_returns_1_cleanly(self) -> None:
        class FailingBuffer:
            def fileno(self) -> int:
                raise io.UnsupportedOperation("no fd")

            def write(self, _data: bytes) -> int:
                raise OSError(errno.ENOSPC, "No space left on device")

            def flush(self) -> None:
                raise OSError(errno.ENOSPC, "No space left on device")

        fake_stdout = mock.MagicMock()
        fake_stdout.buffer = FailingBuffer()
        stderr = io.StringIO()
        with (
            mock.patch.object(demo_compile, "compile_expr_to_elf", return_value=b"\x7fELF"),
            mock.patch.object(sys, "stdout", fake_stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            rc = main(["1"])
        self.assertEqual(rc, 1)
        self.assertIn("demo-compile:", stderr.getvalue())

        stderr_none = io.StringIO()
        with mock.patch.object(sys, "stdout", None), mock.patch.object(sys, "stderr", stderr_none):
            rc_help = main(["--help"])
        self.assertEqual(rc_help, 1)
        self.assertIn("demo-compile:", stderr_none.getvalue())

    def test_stdout_dev_full_exits_1_without_shutdown_noise(self) -> None:
        dev_full = Path("/dev/full")
        if not dev_full.exists():
            self.skipTest("/dev/full not available on this platform")

        script = (
            "import sys\n"
            f"sys.path.insert(0, {str(HERE)!r})\n"
            "import demo_compile\n"
            "demo_compile.compile_expr_to_elf = lambda _expr: b'\\x7fELF' * 4096\n"
            "raise SystemExit(demo_compile.main(['1']))\n"
        )
        with dev_full.open("wb") as full_out:
            res = subprocess.run(
                [sys.executable, "-c", script],
                stdout=full_out,
                stderr=subprocess.PIPE,
            )
        stderr_text = res.stderr.decode("utf-8", errors="replace")
        self.assertEqual(res.returncode, 1, msg=f"unexpected exit {res.returncode}, stderr={stderr_text!r}")
        self.assertIn("demo-compile:", stderr_text)
        self.assertNotIn("Exception ignored", stderr_text)

        help_script = (
            "import sys\n"
            f"sys.path.insert(0, {str(HERE)!r})\n"
            "import demo_compile\n"
            "raise SystemExit(demo_compile.main(['--help']))\n"
        )
        with dev_full.open("wb") as full_out:
            help_res = subprocess.run(
                [sys.executable, "-c", help_script],
                stdout=full_out,
                stderr=subprocess.PIPE,
            )
        help_stderr = help_res.stderr.decode("utf-8", errors="replace")
        self.assertEqual(help_res.returncode, 1, msg=f"unexpected exit {help_res.returncode}, stderr={help_stderr!r}")
        self.assertIn("demo-compile:", help_stderr)
        self.assertNotIn("Exception ignored", help_stderr)


if __name__ == "__main__":
    unittest.main()
