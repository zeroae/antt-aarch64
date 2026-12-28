#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ABI_DIR="${1:-$REPO_ROOT/aarch64-user/AArch64User/Abi}"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "aarch64" ]; then
  echo "FAIL: tools/check-uapi/run.sh must run on native linux-arm64 (got $(uname -sm))" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CC="${CC:-gcc}"
"$CC" -Wall -Wextra -Werror -std=c11 -O2 \
  "$SCRIPT_DIR/test_check_uapi.c" \
  -o "$TMP_DIR/test_check_uapi"
"$TMP_DIR/test_check_uapi"

"$CC" -Wall -Wextra -Werror -std=c11 -O2 \
  "$SCRIPT_DIR/check_uapi.c" \
  -o "$TMP_DIR/check_uapi"

KERNEL_UNISTD64="/usr/src/linux-headers-$(uname -r)/arch/arm64/include/generated/uapi/asm/unistd_64.h"
if [ ! -f "$KERNEL_UNISTD64" ]; then
  KERNEL_UNISTD64=""
fi

KERNEL_PRCTL_H="/usr/src/linux-headers-$(uname -r)/include/uapi/linux/prctl.h"
if [ ! -f "$KERNEL_PRCTL_H" ]; then
  KERNEL_PRCTL_H=""
fi

"$TMP_DIR/check_uapi" "$ABI_DIR" "$KERNEL_UNISTD64" "$KERNEL_PRCTL_H"
