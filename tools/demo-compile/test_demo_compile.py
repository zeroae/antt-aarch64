#!/usr/bin/env python3
"""Unit tests for tools/demo-compile (postfix parser, AnTT serializer, byte-list parser, CLI)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from demo_compile import (  # noqa: E402
    INT64_MAX,
    INT64_MIN,
    BinExpr,
    CliError,
    ConstExpr,
    ExtractionError,
    ParseError,
    UnExpr,
    format_antt_expr,
    parse_byte_list,
    parse_cli_args,
    parse_postfix,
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
        for bad in (str(INT64_MIN - 1), str(INT64_MAX + 1), str(1 << 64)):
            with self.subTest(bad=bad):
                with self.assertRaises(ParseError):
                    parse_postfix(bad)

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
        for bad in (["--bogus"], ["-x"], ["-o"], ["--output"]):
            with self.subTest(bad=bad):
                with self.assertRaises(CliError):
                    parse_cli_args(bad)


if __name__ == "__main__":
    unittest.main()
