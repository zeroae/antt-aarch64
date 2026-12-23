#!/usr/bin/env bash
set -euo pipefail

ANTT="${ANTT_BIN:-npx -y @zeroae/antt}"

warnings_and_axioms() {
  grep -E '^([^ ].*:[0-9]+:[0-9]+|antt): warning: |^[^ ].*: axiom: ' <<<"$1"
}

check_project() {
  local dir="$1"
  local target="$2"
  local out status=0
  out="$(cd "$dir" && $ANTT check --no-cache "$target" 2>&1)" || status=$?
  printf '%s\n' "$out"
  if [ "$status" -ne 0 ]; then
    return "$status"
  fi
  if warnings_and_axioms "$out" >&2; then
    echo "FAIL: the checker admitted $dir/$target with the warnings or axioms above" >&2
    return 1
  fi
}

echo "=== Checking AArch64 (full kernel check, --no-cache, zero axioms, zero warnings) ==="
check_project "aarch64" "AArch64"

echo "=== All checks passed ==="
