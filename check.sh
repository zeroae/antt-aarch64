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
  if [ ! -d "$dir/$target" ]; then
    echo "FAIL: missing directory $dir/$target" >&2
    return 1
  fi
  local files=()
  while IFS= read -r f; do
    files+=("$f")
  done < <(cd "$dir" && find "$target" -name '*.antt' | sort)
  if [ "${#files[@]}" -eq 0 ]; then
    echo "FAIL: no .antt files found under $dir/$target" >&2
    return 1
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
  if ! grep -Eq "^(pub )?(from ${proved_mod} use\b|use ${proved_mod}\b)" "$lib_file"; then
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
  local lib_file="$nc_dir/src/Lib.antt"
  if [ ! -f "$lib_file" ]; then
    echo "FAIL: missing $lib_file" >&2
    return 1
  fi

  local fixtures=()
  local fixture_mods=()
  while IFS= read -r f; do
    fixtures+=("$f")
    local base_name
    base_name="$(basename "$f" .antt)"
    if [[ "$base_name" != False* ]]; then
      echo "FAIL: unexpected non-False fixture in $nc_dir/src: $f" >&2
      return 1
    fi
    fixture_mods+=("$base_name")
  done < <(find "$nc_dir/src" -maxdepth 1 -name '*.antt' ! -name 'Lib.antt' | sort)

  if [ "${#fixtures[@]}" -eq 0 ]; then
    echo "FAIL: no negative-control/src/False*.antt fixtures found" >&2
    return 1
  fi

  # Verify exact 1:1 registration between negative-control/src/False*.antt and Lib.antt `pub mod`.
  local lib_mods_raw lib_mods_sorted lib_mods_uniq file_mods_sorted
  lib_mods_raw="$(sed -nE 's/^pub mod ([A-Za-z0-9_]+)[[:space:]]*$/\1/p' "$lib_file")"
  if [ -z "$lib_mods_raw" ]; then
    echo "FAIL: $lib_file declares no 'pub mod' fixtures" >&2
    return 1
  fi
  lib_mods_sorted="$(printf '%s\n' "$lib_mods_raw" | sort)"
  lib_mods_uniq="$(printf '%s\n' "$lib_mods_sorted" | uniq)"
  if [ "$lib_mods_sorted" != "$lib_mods_uniq" ]; then
    echo "FAIL: duplicate 'pub mod' declarations in $lib_file" >&2
    return 1
  fi
  file_mods_sorted="$(printf '%s\n' "${fixture_mods[@]}" | sort)"
  if [ "$lib_mods_sorted" != "$file_mods_sorted" ]; then
    echo "FAIL: mismatch between negative-control/src/False*.antt files and $lib_file declarations:" >&2
    diff -u <(printf '%s\n' "$lib_mods_sorted") <(printf '%s\n' "$file_mods_sorted") >&2 || true
    return 1
  fi

  # Enforce mandatory 5-subsystem + AxiomNotAccepted fixture matrix (ADR 0001-012):
  #   - AxiomNotAccepted: FalseAxiomLem
  #   - Decode/Encode:    FalseDecodeFp16Baseline, FalseEncodeNonCanonical
  #   - UMPromising Mem:  FalseMemCoRR, FalseMemUncertifiedPromise
  #   - FP/NaN/Trap:      FalseFpArmNanAndFz, FalseFpTrapOnPlainHost
  #   - AArch64User:      FalseUserDirtyPromiseKernel, FalseUserUnmodelledPrctl
  #   - AArch64Demo:      FalseDemoWrongOutput
  local mandatory_fixtures=(
    FalseAxiomLem
    FalseDecodeFp16Baseline
    FalseEncodeNonCanonical
    FalseMemCoRR
    FalseMemUncertifiedPromise
    FalseFpArmNanAndFz
    FalseFpTrapOnPlainHost
    FalseUserDirtyPromiseKernel
    FalseUserUnmodelledPrctl
    FalseDemoWrongOutput
  )
  local req_mod
  for req_mod in "${mandatory_fixtures[@]}"; do
    if [ ! -f "$nc_dir/src/${req_mod}.antt" ]; then
      echo "FAIL: missing mandatory negative-control fixture $nc_dir/src/${req_mod}.antt" >&2
      return 1
    fi
  done
  echo "OK: negative-control/src/Lib.antt matches all ${#fixtures[@]} False*.antt fixtures (5 subsystems + AxiomNotAccepted covered)"

  local fixture base header kind decl out status err_lines line matched axiom_checked=0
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
      axiom_checked=$((axiom_checked + 1))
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

  if [ "$axiom_checked" -eq 0 ]; then
    echo "FAIL: no AxiomNotAccepted negative-control fixture was verified" >&2
    return 1
  fi
}

echo "=== Stage 1: Hygiene, formatting, unfold drift, and repo guards ==="
for legal in LICENSE NOTICE; do
  if [ ! -s "$legal" ]; then
    echo "FAIL: missing or empty root legal file $legal" >&2
    exit 1
  fi
done

check_fmt_dir "aarch64" "AArch64"
check_fmt_dir "aarch64-user" "AArch64User"
check_fmt_dir "aarch64-demo" "AArch64Demo"
check_fmt_dir "negative-control" "src"
echo "OK: all .antt files match antt fmt"

python3 tools/gen-unfold.py --check

step_limit_flag="--step""-limit"
scan_files=()
while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$f" in
    *.md) continue ;;
    check.sh|package.json|tools/*|scripts/*|.github/*)
      scan_files+=("$f")
      ;;
  esac
done < <(git ls-files --cached --others --exclude-standard)
if [ "${#scan_files[@]}" -gt 0 ] && grep -rnIF -- "$step_limit_flag" "${scan_files[@]}" >&2; then
  echo "FAIL: forbidden ${step_limit_flag} override found in scripts or workflows" >&2
  exit 1
fi
echo "OK: zero ${step_limit_flag} overrides (scanned ${#scan_files[@]} files)"

tracked_xml="$(git ls-files '*.xml' '**/*.xml')"
if [ -n "$tracked_xml" ]; then
  printf '%s\n' "$tracked_xml" >&2
  echo "FAIL: tracked .xml files are forbidden (Arm ISA_A64_xml non-redistribution)" >&2
  exit 1
fi
echo "OK: zero tracked .xml files"

echo "=== Stage 2: Checking AArch64 (full kernel check, --no-cache, zero axioms, zero warnings) ==="
check_project "aarch64" "AArch64" "AArch64.Proofs.Proved"

echo "=== Stage 3: Checking AArch64User (full kernel check, --no-cache) ==="
check_project "aarch64-user" "AArch64User" "AArch64User.Proofs.Proved"

echo "=== Stage 4: Checking AArch64Demo (full kernel check, --no-cache) ==="
for req_import in "AArch64.Proofs.Proved" "AArch64User.Proofs.Proved" "AArch64Demo.Proofs.Correct"; do
  if ! grep -Eq "^(pub )?(from ${req_import} use\b|use ${req_import}\b)" "aarch64-demo/AArch64Demo/Proofs/Proved.antt"; then
    echo "FAIL: aarch64-demo/AArch64Demo/Proofs/Proved.antt does not import ${req_import}" >&2
    exit 1
  fi
done
check_project "aarch64-demo" "AArch64Demo" "AArch64Demo.Proofs.Proved"

echo "=== Stage 5: Checking unified root negative-control suite ==="
check_negative_controls

echo "=== All checks passed ==="
