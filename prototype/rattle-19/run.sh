#!/bin/sh
# Checks the prototype from nothing (--no-cache), on copies. Nothing in this checkout changes.
#
#   ./run.sh                          The runs, the meaning and the use of the clause.
#   ./run.sh --with-blocker-b PATCH   The same with Rattle's 0001-018-sync-views.patch applied too,
#                                     and the whole user and demo libraries with both changes.
#
# ANTT names the checker, if it isn't `antt`.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
antt=${ANTT:-antt}
patch=
case "${1:-}" in
"") ;;
--with-blocker-b)
    [ -f "${2:-}" ] || { echo "usage: $0 --with-blocker-b PATCH" >&2; exit 2; }
    patch=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
    ;;
*) echo "usage: $0 [--with-blocker-b PATCH]" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# accepted FOLDER TARGET: no error, hole, warning or axiom. It prints the last line.
accepted() {
    if ! (cd "$work/$1" && "$antt" check --no-cache "$2") >"$work/log" 2>&1 \
        || grep -E ': (warning|axiom): |[1-9][0-9]* with holes' "$work/log"; then
        cat "$work/log"
        echo "FAIL: $1/$2" >&2
        exit 1
    fi
    tail -1 "$work/log"
}

mkdir "$work/prototype"
cp -R "$root/aarch64" "$root/aarch64-user" "$root/aarch64-demo" "$work/"
cp -R "$here" "$work/prototype/rattle-19"
cd "$work"
if [ -n "$patch" ]; then
    patch -s -p1 <"$patch"
    patch -s -p1 <"$here/with-blocker-b.patch"
    accepted aarch64-user AArch64User
    accepted aarch64-demo AArch64Demo
fi
accepted prototype/rattle-19 src
