"""Untrusted CLI extractor for AArch64Demo.Compiler.executable via `antt nf --whole`."""

from __future__ import annotations

import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence, Union

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
AARCH64_DIR = REPO_ROOT / "aarch64"
AARCH64_USER_DIR = REPO_ROOT / "aarch64-user"
AARCH64_DEMO_DIR = REPO_ROOT / "aarch64-demo"
DEFAULT_CACHE_DIR = REPO_ROOT / ".antt-cache" / "demo-compile"

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
MASK64 = (1 << 64) - 1

UNARY_OPS = frozenset({"neg", "not"})
BINARY_OPS = frozenset({"add", "sub", "mul", "and", "or", "xor"})
_INT_RE = re.compile(r"^[+-]?[0-9]+$")


class CliError(ValueError):
    """Raised when CLI arguments are invalid."""


class ParseError(ValueError):
    """Raised when a postfix expression is syntactically or semantically invalid."""


class ExtractionError(RuntimeError):
    """Raised when AnTT evaluation or byte-list extraction fails."""


@dataclass(frozen=True)
class ConstExpr:
    value: int


@dataclass(frozen=True)
class UnExpr:
    op: str
    expr: Expr


@dataclass(frozen=True)
class BinExpr:
    op: str
    left: Expr
    right: Expr


Expr = Union[ConstExpr, UnExpr, BinExpr]


@dataclass(frozen=True)
class CliOptions:
    output: Path | None
    tokens: list[str]
    show_help: bool = False


USAGE = """\
usage: demo-compile [-o FILE] [--] EXPR [EXPR ...]

Compile a postfix 64-bit signed expression via AArch64Demo.Compiler.executable
(`antt nf --whole`) and write the raw EM_AARCH64 ELF64 binary to stdout
(or FILE when -o/--output is given).

Postfix tokens:
  <int>   signed 64-bit decimal integer in [-9223372036854775808, 9223372036854775807]
  neg     unary two's-complement negation
  not     unary bitwise NOT
  add     binary wrapping addition
  sub     binary wrapping subtraction (l r sub => l - r)
  mul     binary wrapping multiplication
  and     binary bitwise AND
  or      binary bitwise OR
  xor     binary bitwise XOR

Example:
  demo-compile "1 2 add 7 mul neg" > prog && chmod +x prog && ./prog
"""


def parse_cli_args(argv: Sequence[str]) -> CliOptions:
    """Parse CLI arguments without misreading negative integer literals as options."""
    output: Path | None = None
    tokens: list[str] = []
    after_double_dash = False
    i = 0
    n = len(argv)

    while i < n:
        arg = argv[i]
        if after_double_dash:
            tokens.append(arg)
            i += 1
            continue
        if arg == "--":
            after_double_dash = True
            i += 1
            continue
        if arg in ("-h", "--help"):
            return CliOptions(output=output, tokens=tokens, show_help=True)
        if arg in ("-o", "--output"):
            if i + 1 >= n:
                raise CliError(f"option {arg} requires an output path")
            val = argv[i + 1]
            if not val:
                raise CliError(f"option {arg} requires a non-empty path")
            output = Path(val)
            i += 2
            continue
        if arg.startswith("--output="):
            val = arg[len("--output=") :]
            if not val:
                raise CliError("option --output= requires a non-empty path")
            output = Path(val)
            i += 1
            continue
        if arg.startswith("-"):
            parts = arg.split()
            if not (parts and _INT_RE.fullmatch(parts[0])):
                raise CliError(f"unknown option: {arg!r}")
        tokens.append(arg)
        i += 1

    return CliOptions(output=output, tokens=tokens, show_help=False)


def _parse_int64(tok: str) -> int:
    sign = ""
    digits = tok
    if digits[0] in ("+", "-"):
        sign = digits[0]
        digits = digits[1:]
    stripped = digits.lstrip("0") or "0"
    if len(stripped) > 20:
        raise ParseError(
            f"integer literal out of signed 64-bit range [{INT64_MIN}, {INT64_MAX}]"
        )
    val = int(f"{sign}{stripped}", 10)
    if val < INT64_MIN or val > INT64_MAX:
        raise ParseError(
            f"integer literal {tok!r} out of signed 64-bit range "
            f"[{INT64_MIN}, {INT64_MAX}]"
        )
    return val


def parse_postfix(source: str | Sequence[str]) -> Expr:
    """Parse a postfix expression string or token sequence into an `Expr` AST."""
    if isinstance(source, str):
        tokens = source.split()
    else:
        tokens = []
        for item in source:
            tokens.extend(item.split())

    if not tokens:
        raise ParseError("empty expression")

    stack: list[Expr] = []
    for idx, tok in enumerate(tokens):
        if tok in UNARY_OPS:
            if not stack:
                raise ParseError(f"stack underflow for unary operator {tok!r} at token {idx}")
            operand = stack.pop()
            stack.append(UnExpr(tok, operand))
        elif tok in BINARY_OPS:
            if len(stack) < 2:
                raise ParseError(f"stack underflow for binary operator {tok!r} at token {idx}")
            right = stack.pop()
            left = stack.pop()
            stack.append(BinExpr(tok, left, right))
        elif _INT_RE.fullmatch(tok):
            stack.append(ConstExpr(_parse_int64(tok)))
        else:
            raise ParseError(f"invalid token {tok!r} at position {idx}")

    if len(stack) != 1:
        raise ParseError(
            f"expression left {len(stack)} values on stack (expected exactly 1)"
        )
    return stack[0]


def format_antt_expr(expr: Expr) -> str:
    """Serialize an `Expr` AST to an `AArch64Demo.Compiler.Expr` AnTT term."""
    out: list[str] = []
    stack: list[Expr | str] = [expr]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, ConstExpr):
            out.append(f"(Expr.const (ofNat64 {item.value & MASK64}))")
        elif isinstance(item, UnExpr):
            out.append(f"(Expr.un UnOp.{item.op} ")
            stack.append(")")
            stack.append(item.expr)
        elif isinstance(item, BinExpr):
            out.append(f"(Expr.bin BinOp.{item.op} ")
            stack.append(")")
            stack.append(item.right)
            stack.append(" ")
            stack.append(item.left)
        else:
            raise TypeError(f"unexpected Expr node: {item!r}")
    return "".join(out)


def _collect_compiler_imports(expr: Expr) -> list[str]:
    names = {"Expr", "executable"}
    work = [expr]
    while work:
        cur = work.pop()
        if isinstance(cur, UnExpr):
            names.add("UnOp")
            work.append(cur.expr)
        elif isinstance(cur, BinExpr):
            names.add("BinOp")
            work.append(cur.left)
            work.append(cur.right)
    return sorted(names)


_LIST_NIL = "std.List.[]"
_LIST_CONS = "std.List.◌∷◌"
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_UINT_RE = re.compile(r"[0-9]+")


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    return pos


def _parse_byte_record(text: str, pos: int) -> tuple[int, int]:
    """Parse one normalized `Byte` (`Bits 8`) record starting at `pos`, returning `(byte_val, next_pos)`."""
    n = len(text)
    pos = _skip_ws(text, pos)
    wrapped = 0
    while pos < n and text[pos] == "(":
        wrapped += 1
        pos = _skip_ws(text, pos + 1)

    if not text.startswith("record", pos):
        raise ExtractionError(f"expected `record` at offset {pos}: {text[pos:pos + 40]!r}")
    pos += len("record")
    if pos < n and (text[pos].isalnum() or text[pos] == "_"):
        raise ExtractionError(f"unexpected identifier at offset {pos - 6}: {text[pos - 6:pos + 34]!r}")

    pos = _skip_ws(text, pos)
    if pos >= n or text[pos] != "{":
        raise ExtractionError(f"expected `{{` after `record` at offset {pos}")
    pos = _skip_ws(text, pos + 1)

    val: int | None = None
    has_is_lt = False

    while pos < n and text[pos] != "}":
        m_field = _IDENT_RE.match(text, pos)
        if m_field is None:
            raise ExtractionError(f"expected record field name at offset {pos}: {text[pos:pos + 40]!r}")
        field = m_field.group(0)
        pos = _skip_ws(text, m_field.end())
        if pos >= n or text[pos] != "=":
            raise ExtractionError(f"expected `=` after field {field!r} at offset {pos}")
        pos = _skip_ws(text, pos + 1)

        if field == "val":
            if val is not None:
                raise ExtractionError(f"duplicate `val` field at offset {pos}")
            m_num = _UINT_RE.match(text, pos)
            if m_num is None:
                raise ExtractionError(f"expected non-negative integer for `val` at offset {pos}: {text[pos:pos + 40]!r}")
            digits = m_num.group(0).lstrip("0") or "0"
            if len(digits) > 3:
                raise ExtractionError(f"byte value out of range 0..255 at offset {pos}")
            val = int(digits, 10)
            if val < 0 or val > 255:
                raise ExtractionError(f"byte value {val} out of range 0..255 at offset {pos}")
            pos = m_num.end()
        else:
            if field == "isLt":
                if has_is_lt:
                    raise ExtractionError(f"duplicate `isLt` field at offset {pos}")
                has_is_lt = True
            brace_depth = 0
            paren_depth = 0
            start = pos
            while pos < n:
                ch = text[pos]
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    if brace_depth == 0:
                        if paren_depth == 0:
                            break
                        raise ExtractionError(f"unmatched `}}` in field {field!r} at offset {pos}")
                    brace_depth -= 1
                elif ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    if paren_depth == 0:
                        raise ExtractionError(f"unmatched `)` in field {field!r} at offset {pos}")
                    paren_depth -= 1
                elif ch == ";" and brace_depth == 0 and paren_depth == 0:
                    break
                pos += 1
            if brace_depth != 0 or paren_depth != 0 or pos == start:
                raise ExtractionError(f"malformed value for field {field!r} at offset {start}")

        pos = _skip_ws(text, pos)
        if pos < n and text[pos] == ";":
            pos = _skip_ws(text, pos + 1)
        elif pos < n and text[pos] != "}":
            raise ExtractionError(f"expected `;` or `}}` at offset {pos}: {text[pos:pos + 40]!r}")

    if pos >= n or text[pos] != "}":
        raise ExtractionError(f"unterminated `record` at offset {pos}")
    pos += 1

    for _ in range(wrapped):
        pos = _skip_ws(text, pos)
        if pos >= n or text[pos] != ")":
            raise ExtractionError(f"missing closing `)` for parenthesized byte record at offset {pos}")
        pos += 1

    if val is None or not has_is_lt:
        raise ExtractionError(
            f"incomplete `Byte` record (val={val!r}, has_is_lt={has_is_lt}) ending at offset {pos}"
        )
    return val, pos


def parse_byte_list(text: str) -> bytes:
    """Parse normalized `List Byte` (`List (Bits 8)`) output from `antt nf --whole`."""
    n = len(text)
    pos = _skip_ws(text, 0)
    if pos >= n:
        raise ExtractionError("empty `antt nf` output")

    out = bytearray()
    open_parens = 0

    while True:
        pos = _skip_ws(text, pos)
        if text.startswith(_LIST_NIL, pos):
            pos += len(_LIST_NIL)
            for _ in range(open_parens):
                pos = _skip_ws(text, pos)
                if pos >= n or text[pos] != ")":
                    raise ExtractionError(f"missing closing `)` at offset {pos}")
                pos += 1
            pos = _skip_ws(text, pos)
            if pos != n:
                raise ExtractionError(
                    f"unexpected trailing output at offset {pos}: {text[pos:pos + 40]!r}"
                )
            return bytes(out)

        if not text.startswith(_LIST_CONS, pos):
            raise ExtractionError(
                f"expected `{_LIST_CONS}` or `{_LIST_NIL}` at offset {pos}: {text[pos:pos + 60]!r}"
            )
        pos += len(_LIST_CONS)
        if pos >= n or (not text[pos].isspace() and text[pos] != "("):
            raise ExtractionError(f"unexpected character after `{_LIST_CONS}` at offset {pos}")

        byte_val, pos = _parse_byte_record(text, pos)
        out.append(byte_val)

        pos = _skip_ws(text, pos)
        if pos < n and text[pos] == "(":
            open_parens += 1
            pos += 1
        elif text.startswith(_LIST_NIL, pos):
            continue
        else:
            raise ExtractionError(
                f"expected `(` or `{_LIST_NIL}` for list tail at offset {pos}: {text[pos:pos + 40]!r}"
            )


def _platform_pkg_name() -> str:
    os_name = "darwin" if sys.platform == "darwin" else "linux"
    mach = platform.machine().lower()
    arch = "arm64" if mach in ("aarch64", "arm64") else "x64"
    return f"antt-{os_name}-{arch}"


def _workspace_lib_dir() -> Path | None:
    """Return the existing resolved `.antt/lib` directory from workspace packages, if present."""
    for pkg_dir in (AARCH64_DEMO_DIR, AARCH64_DIR, AARCH64_USER_DIR):
        link = pkg_dir / ".antt" / "lib"
        if link.is_dir():
            return link.resolve()
    return None


def _resolve_lib_for_bin(antt_bin: Path) -> Path | None:
    try:
        home_out = subprocess.check_output(
            [str(antt_bin), "home"],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
        ).strip()
        if home_out:
            home_lib = Path(home_out).resolve() / "lib"
            if home_lib.is_dir():
                return home_lib
    except (subprocess.SubprocessError, OSError):
        pass
    for cand in (
        antt_bin.parent.parent.parent / "antt" / "lib",
        AARCH64_DEMO_DIR / ".antt" / "lib",
        AARCH64_DIR / ".antt" / "lib",
        AARCH64_USER_DIR / ".antt" / "lib",
    ):
        if cand.is_dir():
            return cand.resolve()
    return None


def resolve_antt_binary() -> tuple[Path, Path]:
    """Resolve the direct native `@zeroae/antt` binary and its std/native lib directory."""
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin:
        if os.sep in env_bin or (os.altsep and os.altsep in env_bin):
            p = Path(env_bin)
        else:
            found = shutil.which(env_bin)
            p = Path(found) if found is not None else Path(env_bin)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise ExtractionError(
                f"ANTT_BIN={env_bin!r} does not exist or is not executable"
            )
        antt_bin = p.resolve()
        lib_dir = _workspace_lib_dir() or _resolve_lib_for_bin(antt_bin)
        if lib_dir is None:
            raise ExtractionError(
                f"could not locate AnTT std/native lib directory for ANTT_BIN={antt_bin}"
            )
        return antt_bin, lib_dir

    pkg_name = _platform_pkg_name()
    for sym in (
        AARCH64_DEMO_DIR / ".antt" / "lib",
        AARCH64_DIR / ".antt" / "lib",
        AARCH64_USER_DIR / ".antt" / "lib",
    ):
        if sym.is_symlink() or sym.is_dir():
            lib_dir = sym.resolve()
            bin_candidate = lib_dir.parent.parent / pkg_name / "bin" / "antt"
            if bin_candidate.is_file() and os.access(bin_candidate, os.X_OK):
                return bin_candidate, lib_dir

    which_bin = shutil.which("antt")
    if which_bin is not None:
        antt_bin = Path(which_bin).resolve()
        lib_dir = _workspace_lib_dir() or _resolve_lib_for_bin(antt_bin)
        if lib_dir is not None:
            return antt_bin, lib_dir

    try:
        out = subprocess.check_output(
            ["npx", "-y", "@zeroae/antt", "home"],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
        ).strip()
    except (subprocess.SubprocessError, OSError) as exc:
        raise ExtractionError(f"failed to resolve `@zeroae/antt` via npx: {exc}") from exc

    antt_home = Path(out).resolve()
    antt_bin = antt_home.parent / pkg_name / "bin" / "antt"
    if not antt_bin.is_file() or not os.access(antt_bin, os.X_OK):
        raise ExtractionError(f"could not locate native antt binary at {antt_bin}")
    return antt_bin, _workspace_lib_dir() or (antt_home / "lib")


def ensure_lib_symlink(proj_dir: Path, lib_dir: Path) -> None:
    """Ensure `<proj_dir>/.antt/lib` points at `lib_dir` atomically."""
    link = proj_dir / ".antt" / "lib"
    target = lib_dir.resolve()
    link.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(4):
        try:
            st = os.lstat(link)
        except FileNotFoundError:
            try:
                os.symlink(target, link)
                return
            except FileExistsError:
                continue  # Another process created it first; re-inspect via lstat.
        if not stat.S_ISLNK(st.st_mode):
            raise ExtractionError(
                f"{link} exists and is not a symlink (expected symlink to {target})"
            )
        if link.exists():
            try:
                if link.resolve() == target:
                    return
            except OSError:
                pass
        # Existing symlink is dangling or points elsewhere: atomically swap via os.replace.
        tmp_link = link.parent / f".lib.{os.getpid()}.{uuid.uuid4().hex}"
        try:
            os.symlink(target, tmp_link)
            os.replace(tmp_link, link)
        except BaseException:
            try:
                tmp_link.unlink()
            except OSError:
                pass
            raise
        return
    raise ExtractionError(f"concurrent modification prevented creating symlink {link}")


def resolve_cache_dir() -> Path:
    """Resolve and create the warm `ANTT_CACHE_DIR` for demo-compile."""
    env_cache = os.environ.get("ANTT_CACHE_DIR")
    p = Path(env_cache).resolve() if env_cache else DEFAULT_CACHE_DIR.resolve()
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ExtractionError(f"cannot create cache directory {p}: {exc}") from exc
    return p


def antt_env(cache_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["ANTT_CACHE_DIR"] = str(cache_dir)
    env["TERM"] = "dumb"
    return env


def compile_expr_to_elf(expr: Expr) -> bytes:
    """Evaluate `AArch64Demo.Compiler.executable` on `expr` via `antt nf --whole`."""
    antt_bin, discovered_lib_dir = resolve_antt_binary()
    lib_dir = _workspace_lib_dir() or discovered_lib_dir
    cache_dir = resolve_cache_dir()

    for pkg_dir in (AARCH64_DIR, AARCH64_USER_DIR, AARCH64_DEMO_DIR):
        link = pkg_dir / ".antt" / "lib"
        if not link.exists():
            try:
                ensure_lib_symlink(pkg_dir, lib_dir)
            except OSError as exc:
                raise ExtractionError(
                    f"missing {link} and could not create symlink: {exc}"
                ) from exc

    compiler_imports = ", ".join(_collect_compiler_imports(expr))
    antt_expr = format_antt_expr(expr)
    lib_source = (
        "from AArch64.Base.Bits use Byte, ofNat64\n"
        f"from AArch64Demo.Compiler use {compiler_imports}\n"
        "from std.List use List\n\n"
        "pub out : List Byte\n"
        f"out = executable {antt_expr}\n"
    )

    with tempfile.TemporaryDirectory(prefix="antt-demo-compile-") as tmp:
        proj_dir = Path(tmp)
        ensure_lib_symlink(proj_dir, lib_dir)
        proj = {
            "name": "DemoCompileRun",
            "src": "src",
            "mounts": {
                "std": ".antt/lib",
                "native": ".antt/lib/native",
                "AArch64": str(AARCH64_DIR),
                "AArch64User": str(AARCH64_USER_DIR),
                "AArch64Demo": str(AARCH64_DEMO_DIR),
            },
            "native-extensions": ["nat"],
        }
        (proj_dir / "antt-project.json").write_text(
            json.dumps(proj, indent=2) + "\n", encoding="utf-8"
        )
        src_dir = proj_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "Lib.antt").write_text(lib_source, encoding="utf-8")

        res = subprocess.run(
            [str(antt_bin), "nf", "--whole", "src/Lib.antt", "out"],
            cwd=proj_dir,
            env=antt_env(cache_dir),
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
        )
        if res.returncode != 0:
            detail = res.stderr.strip() or res.stdout.strip()
            raise ExtractionError(
                f"`antt nf --whole` failed with exit code {res.returncode}: {detail}"
            )
        return parse_byte_list(res.stdout)


def _read_stdin_utf8() -> str:
    raw_stdin = getattr(sys.stdin, "buffer", None)
    try:
        if raw_stdin is not None:
            return raw_stdin.read().decode("utf-8")
        return sys.stdin.read()
    except UnicodeDecodeError as exc:
        raise ParseError(f"stdin is not valid UTF-8: {exc}") from exc


def _write_stdout_bytes(data: bytes) -> None:
    """Write raw bytes to stdout without leaving buffered data on write error."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        try:
            fd = buf.fileno()
        except (AttributeError, OSError, io.UnsupportedOperation):
            fd = None
        if isinstance(fd, int) and not isinstance(fd, bool) and fd >= 0:
            sys.stdout.flush()
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write to stdout")
                written += n
            return
        buf.write(data)
        buf.flush()
        return
    raise ExtractionError("sys.stdout has no binary buffer")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        opts = parse_cli_args(sys.argv[1:] if argv is None else argv)
        if opts.show_help:
            if sys.stdout is None:
                raise OSError("stdout is closed")
            if getattr(sys.stdout, "buffer", None) is not None:
                _write_stdout_bytes(USAGE.encode("utf-8"))
            else:
                sys.stdout.write(USAGE)
                sys.stdout.flush()
            return 0

        if opts.tokens:
            expr = parse_postfix(opts.tokens)
        elif not sys.stdin.isatty():
            expr = parse_postfix(_read_stdin_utf8())
        else:
            raise CliError("missing postfix expression (see --help)")

        elf_bytes = compile_expr_to_elf(expr)
        if opts.output is not None:
            opts.output.write_bytes(elf_bytes)
        else:
            _write_stdout_bytes(elf_bytes)
        return 0
    except (CliError, ParseError) as exc:
        sys.stderr.write(f"demo-compile: {exc}\n")
        return 2
    except (ExtractionError, OSError) as exc:
        sys.stderr.write(f"demo-compile: {exc}\n")
        return 1
