#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

ANTT="${ANTT_BIN:-npx -y @zeroae/antt}"
JOBS="${ANTT_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

warnings_only() {
  grep -E '^([^ ].*(:[0-9]+:[0-9]+|\.antt)|antt): warning: ' <<<"$1"
}

axioms_only() {
  grep -E '^[^ ].*: axiom: ' <<<"$1"
}

warnings_and_axioms() {
  grep -E '^([^ ].*(:[0-9]+:[0-9]+|\.antt)|antt): warning: |^[^ ].*: axiom: ' <<<"$1"
}

check_fmt_dir() {
  local dir="$1"
  local target="$2"
  local files=()
  while IFS= read -r f; do
    files+=("$f")
  done < <(cd "$dir" && find "$target" -name '*.antt' | sort)
  if [ "${#files[@]}" -eq 0 ]; then
    return 0
  fi
  (cd "$dir" && $ANTT fmt --check "${files[@]}")
}

check_project() {
  local dir="$1"
  local target="$2"
  local proved_mod="$3"
  local lib_file="$dir/$target/Lib.antt"
  local proved_file="$target/Proofs/Proved.antt"

  if [ ! -f "$dir/$proved_file" ]; then
    echo "FAIL: missing $dir/$proved_file" >&2
    return 1
  fi
  if ! grep -Eq "^(pub )?(from ${proved_mod} use |use ${proved_mod}\b)" "$lib_file"; then
    echo "FAIL: $lib_file does not import $proved_mod" >&2
    return 1
  fi

  local out status=0
  out="$(cd "$dir" && $ANTT check --no-cache -j "$JOBS" "$target" 2>&1)" || status=$?
  printf '%s\n' "$out"
  if [ "$status" -ne 0 ]; then
    return "$status"
  fi
  if warnings_and_axioms "$out" >&2; then
    echo "FAIL: the checker admitted $dir/$target with the warnings or axioms above" >&2
    return 1
  fi
  if ! grep -Fq "${proved_file}:" <<<"$out"; then
    echo "FAIL: $proved_file was not checked as part of $dir/$target" >&2
    return 1
  fi
  if grep -Eq ', [1-9][0-9]* with holes' <<<"$out"; then
    echo "FAIL: $dir/$target contains open holes" >&2
    return 1
  fi
}

check_negative_controls() {
  local nc_dir="negative-control"
  local fixtures=()
  while IFS= read -r f; do
    fixtures+=("$f")
  done < <(find "$nc_dir/src" -maxdepth 1 -name '*.antt' ! -name 'Lib.antt' | sort)

  if [ "${#fixtures[@]}" -eq 0 ]; then
    echo "FAIL: no negative-control/src/*.antt fixtures found" >&2
    return 1
  fi

  local fixture base header kind decl out status err_lines line matched
  for fixture in "${fixtures[@]}"; do
    base="$(basename "$fixture")"
    header="$(head -n 1 "$fixture")"
    if [[ ! "$header" =~ ^--\ expect:\ reject\ \[([^]]+)\]\ (.+)$ ]]; then
      echo "FAIL: $fixture line 1 must match '-- expect: reject [<Kind>] <declaration>', got: $header" >&2
      return 1
    fi
    kind="${BASH_REMATCH[1]}"
    decl="${BASH_REMATCH[2]}"

    status=0
    out="$(cd "$nc_dir" && $ANTT check --no-cache "src/$base" 2>&1)" || status=$?
    if [ "$status" -ne 1 ]; then
      printf '%s\n' "$out" >&2
      echo "FAIL: $fixture expected exit 1, got exit $status" >&2
      return 1
    fi
    if warnings_only "$out" >&2; then
      printf '%s\n' "$out" >&2
      echo "FAIL: $fixture emitted warnings" >&2
      return 1
    fi

    if [ "$kind" = "AxiomNotAccepted" ]; then
      if ! axioms_only "$out" >/dev/null; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture expected an axiom refusal line" >&2
        return 1
      fi
      if ! grep -Eq "^src/${base}: [0-9]+ declaration\(s\) admitted, 0 rejected, 0 with holes(, [1-9][0-9]* axiom)?(; native code enabled.*)?$" <<<"$out"; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture verdict line did not match AxiomNotAccepted contract" >&2
        return 1
      fi
    else
      if axioms_only "$out" >&2; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture unexpectedly referenced an axiom" >&2
        return 1
      fi
      if ! grep -Eq "^src/${base}: [0-9]+ declaration\(s\) admitted, [1-9][0-9]* rejected, 0 with holes(; native code enabled.*)?$" <<<"$out"; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture verdict line did not match non-zero rejected contract" >&2
        return 1
      fi
    fi

    err_lines="$(grep -E '^[^ ].*:[0-9]+:[0-9]+: [A-Za-z][A-Za-z0-9_]*: ' <<<"$out" | grep -vE '^[^ ].*:[0-9]+:[0-9]+: note: ' || true)"
    if [ -z "$err_lines" ]; then
      printf '%s\n' "$out" >&2
      echo "FAIL: $fixture produced no diagnostic error line" >&2
      return 1
    fi

    matched=0
    while IFS= read -r line; do
      [ -z "$line" ] && continue
      if [[ ! "$line" =~ ^src/${base}:[0-9]+:[0-9]+:\ ([A-Za-z][A-Za-z0-9_]*):\  ]]; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture reported error outside src/$base: $line" >&2
        return 1
      fi
      if [ "${BASH_REMATCH[1]}" != "$kind" ]; then
        printf '%s\n' "$out" >&2
        echo "FAIL: $fixture expected kind [$kind], got [${BASH_REMATCH[1]}]: $line" >&2
        return 1
      fi
      if [ "$kind" = "AxiomNotAccepted" ]; then
        if [[ "$line" != *"\`${decl}\`"* ]]; then
          printf '%s\n' "$out" >&2
          echo "FAIL: $fixture expected declaration \`$decl\` in: $line" >&2
          return 1
        fi
      else
        if [[ "$line" != *"(in \`${decl}\`)"* && "$line" != *"in \`${decl}\`:"* ]]; then
          printf '%s\n' "$out" >&2
          echo "FAIL: $fixture expected declaration \`$decl\` in: $line" >&2
          return 1
        fi
      fi
      matched=$((matched + 1))
    done <<<"$err_lines"

    if [ "$matched" -eq 0 ]; then
      echo "FAIL: $fixture had zero matching error lines" >&2
      return 1
    fi
    echo "PASS: negative-control/src/$base rejected with [$kind] ($decl)"
  done
}

echo "=== Stage 1: Hygiene, formatting, unfold drift, and repo guards ==="
for legal in LICENSE NOTICE; do
  if [ ! -s "$legal" ]; then
    echo "FAIL: missing or empty root legal file $legal" >&2
    exit 1
  fi
done

check_fmt_dir "aarch64" "AArch64"
check_fmt_dir "negative-control" "src"
if [ -d "aarch64-user/AArch64User" ]; then
  check_fmt_dir "aarch64-user" "AArch64User"
fi
if [ -d "aarch64-demo/AArch64Demo" ]; then
  check_fmt_dir "aarch64-demo" "AArch64Demo"
fi
echo "OK: all .antt files match antt fmt"

python3 tools/gen-unfold.py --check

step_limit_flag="--step""-limit"
scan_files=()
while IFS= read -r f; do
  case "$f" in
    *.md) continue ;;
    check.sh|package.json|tools/*|scripts/*|.github/*)
      scan_files+=("$f")
      ;;
  esac
done < <(git ls-files)
if [ "${#scan_files[@]}" -gt 0 ] && grep -rnF -- "$step_limit_flag" "${scan_files[@]}" >&2; then
  echo "FAIL: forbidden ${step_limit_flag} override found in scripts or workflows" >&2
  exit 1
fi
echo "OK: zero ${step_limit_flag} overrides"

tracked_xml="$(git ls-files '*.xml' '**/*.xml')"
if [ -n "$tracked_xml" ]; then
  printf '%s\n' "$tracked_xml" >&2
  echo "FAIL: tracked .xml files are forbidden (Arm ISA_A64_xml non-redistribution)" >&2
  exit 1
fi
echo "OK: zero tracked .xml files"

echo "=== Stage 2: Checking AArch64 (full kernel check, --no-cache, zero axioms, zero warnings) ==="
check_project "aarch64" "AArch64" "AArch64.Proofs.Proved"

if [ -f "aarch64-user/AArch64User/Lib.antt" ]; then
  echo "=== Stage 3: Checking AArch64User (full kernel check, --no-cache) ==="
  check_project "aarch64-user" "AArch64User" "AArch64User.Proofs.Proved"
fi

if [ -f "aarch64-demo/AArch64Demo/Lib.antt" ]; then
  echo "=== Stage 4: Checking AArch64Demo (full kernel check, --no-cache) ==="
  check_project "aarch64-demo" "AArch64Demo" "AArch64Demo.Proofs.Proved"
fi

echo "=== Stage 5: Checking unified root negative-control suite ==="
check_negative_controls

echo "=== All checks passed ==="
