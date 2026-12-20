#!/usr/bin/env bash
# Build every stop/continue matrix fixture as a static Linux ELF.
# Usage: ./build.sh [x86_64|aarch64] [output-dir]
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ARCH="${1:-$(uname -m)}"
if [ $# -ge 2 ]; then
  OUT="$2"
else
  OUT="$(mktemp -d "${TMPDIR:-/var/tmp}/scm-build-${ARCH}.XXXXXX")"
fi

case "$ARCH" in
  x86_64|amd64)
    CC="${CC:-gcc}"
    ;;
  aarch64|arm64)
    CC="${CC:-aarch64-linux-gnu-gcc}"
    ;;
  *)
    echo "unsupported arch: $ARCH (expected x86_64 or aarch64)" >&2
    exit 2
    ;;
esac

mkdir -p "$OUT"
count=0
for src in "$DIR"/src/*.c; do
  name="$(basename "$src" .c)"
  "$CC" -O2 -static -pthread -Wall -Wextra -Werror -I"$DIR/src" "$src" -o "$OUT/$name"
  count=$((count + 1))
done
echo "built $count static $ARCH fixtures into $OUT ($($CC --version | head -n 1))"
