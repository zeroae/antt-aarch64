#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO_COMPILE="$SCRIPT_DIR/demo-compile"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "aarch64" ]; then
  echo "FAIL: tools/demo-compile/smoke-test.sh must run on native linux-arm64 (got $(uname -sm))" >&2
  exit 1
fi

if [ ! -x "$DEMO_COMPILE" ]; then
  echo "FAIL: $DEMO_COMPILE is missing or not executable" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Unit tests: tools/demo-compile/test_demo_compile.py ==="
(cd "$SCRIPT_DIR" && python3 -m unittest -v test_demo_compile.py)

echo "=== Native linux-arm64 ELF smoke tests ==="
case_idx=0

run_case() {
  local label="$1"
  local expr="$2"
  local expected="$3"
  case_idx=$((case_idx + 1))

  local elf_path="$TMP_DIR/case_${case_idx}.elf"
  local out_path="$TMP_DIR/case_${case_idx}.out"
  local err_path="$TMP_DIR/case_${case_idx}.err"
  local exp_path="$TMP_DIR/case_${case_idx}.exp"

  "$DEMO_COMPILE" "$expr" > "$elf_path"
  if [ ! -s "$elf_path" ]; then
    echo "FAIL [$label]: demo-compile emitted empty output for '$expr'" >&2
    exit 1
  fi

  # Verify ELF64 little-endian ET_EXEC EM_AARCH64 (183 = 0x00b7) header bytes.
  python3 - "$elf_path" "$label" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
label = sys.argv[2]
if len(data) < 64 or data[:4] != b"\x7fELF":
    sys.exit(f"FAIL [{label}]: missing ELF magic (len={len(data)})")
ei_class, ei_data, ei_ver = data[4], data[5], data[6]
e_type, e_machine = struct.unpack_from("<HH", data, 16)
if (ei_class, ei_data, ei_ver, e_type, e_machine) != (2, 1, 1, 2, 183):
    sys.exit(
        f"FAIL [{label}]: unexpected ELF header "
        f"(class={ei_class}, data={ei_data}, ver={ei_ver}, type={e_type}, machine={e_machine})"
    )
PY

  chmod +x "$elf_path"

  local status=0
  "$elf_path" > "$out_path" 2> "$err_path" || status=$?
  if [ "$status" -ne 0 ]; then
    echo "FAIL [$label]: '$expr' exited with status $status (expected 0)" >&2
    if [ -s "$err_path" ]; then
      cat "$err_path" >&2
    fi
    exit 1
  fi

  if [ -s "$err_path" ]; then
    echo "FAIL [$label]: '$expr' wrote unexpected stderr:" >&2
    cat "$err_path" >&2
    exit 1
  fi

  printf '%s\n' "$expected" > "$exp_path"
  if ! cmp -s "$exp_path" "$out_path"; then
    echo "FAIL [$label]: stdout mismatch for '$expr'" >&2
    echo "  expected (hex): $(od -An -tx1 "$exp_path" | tr -d '\n')" >&2
    echo "  actual   (hex): $(od -An -tx1 "$out_path" | tr -d '\n')" >&2
    exit 1
  fi

  local size
  size="$(wc -c < "$elf_path")"
  echo "PASS [$label]: '$expr' -> '${expected}\n' (exit 0, ${size} bytes)"
}

run_case "canonical -21"     "1 2 add 7 mul neg"          "-21"
run_case "zero"              "0"                          "0"
run_case "INT64_MIN"         "-9223372036854775808"       "-9223372036854775808"
run_case "INT64_MAX"         "9223372036854775807"        "9223372036854775807"
run_case "bitwise and"       "65535 240 and"              "240"
run_case "bitwise or"        "240 15 or"                  "255"
run_case "bitwise xor"       "255 15 xor"                 "240"
run_case "bitwise not"       "42 not"                     "-43"
run_case "sub order"         "10 37 sub"                  "-27"
run_case "overflow to MIN"   "9223372036854775807 1 add"  "-9223372036854775808"
run_case "neg INT64_MIN"     "-9223372036854775808 neg"   "-9223372036854775808"

echo "=== All ${case_idx} native linux-arm64 ELF smoke tests passed ==="
