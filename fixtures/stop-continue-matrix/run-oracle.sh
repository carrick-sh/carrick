#!/usr/bin/env bash
# Run every stop/continue matrix fixture inside the Docker oracle and write
# source-hash-validated outputs plus PROVENANCE.json.
#
# NEVER run while any Carrick guest is alive (AGENTS.md non-negotiable #5).
#
# Usage:
#   ./run-oracle.sh [--platform linux/arm64|linux/amd64] [--lane NAME] [--image IMAGE] [--build-dir DIR] [--keep-build] [--provisional|--authoritative] [--jobs N]
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PLATFORM="linux/amd64"
LANE="amd64-docker-provisional"
IMAGE="debian:bookworm-slim"
PROVISIONAL="true"
JOBS=4
BUILD_DIR=""
KEEP_BUILD="false"

while [ $# -gt 0 ]; do
  case "$1" in
    --platform) PLATFORM="$2"; shift 2 ;;
    --lane) LANE="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --keep-build) KEEP_BUILD="true"; shift ;;
    --provisional) PROVISIONAL="true"; shift ;;
    --authoritative) PROVISIONAL="false"; shift ;;
    --jobs) JOBS="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

case "$PLATFORM" in
  linux/amd64) ARCH="x86_64" ;;
  linux/arm64) ARCH="aarch64" ;;
  *) echo "unsupported platform: $PLATFORM" >&2; exit 2 ;;
esac

# Fail closed if a carrick process is visible on this host.
if pgrep -x carrick >/dev/null 2>&1; then
  echo "refusing to run Docker oracle while carrick is running" >&2
  exit 1
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/var/tmp}/scm-oracle-${LANE}.XXXXXX")"
cleanup() {
  rm -rf "$WORK_TMP"
  if [ "$KEEP_BUILD" != "true" ] && [ -n "$BUILD_DIR_OWNED" ]; then
    rm -rf "$BUILD_DIR_OWNED"
  fi
}
BUILD_DIR_OWNED=""
trap cleanup EXIT

if [ -z "$BUILD_DIR" ]; then
  BUILD_DIR="$(mktemp -d "${TMPDIR:-/var/tmp}/scm-build-${ARCH}.XXXXXX")"
  BUILD_DIR_OWNED="$BUILD_DIR"
else
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
fi
ORACLE_DIR="$DIR/oracle/$LANE"
"$DIR/build.sh" "$ARCH" "$BUILD_DIR"

mkdir -p "$ORACLE_DIR"
# Remove stale oracle entries whose fixture source no longer exists.
for old in "$ORACLE_DIR"/*; do
  [ -f "$old" ] || continue
  base="$(basename "$old")"
  [ "$base" = "PROVENANCE.json" ] && continue
  if [ ! -f "$DIR/src/$base.c" ]; then
    rm -f "$old"
  fi
done

IMAGE_DIGEST="$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" 2>/dev/null || true)"
if [ -z "$IMAGE_DIGEST" ]; then
  IMAGE_DIGEST="$(docker image inspect --format '{{.Id}}' "$IMAGE")"
fi
KERNEL_RELEASE="$(docker run --rm --platform "$PLATFORM" "$IMAGE" uname -r)"
HOST_ARCH="$(uname -m)"
if [ "$ARCH" = "x86_64" ]; then
  CC_VER="$(${CC:-gcc} --version | head -n 1)"
else
  CC_VER="$(${CC:-aarch64-linux-gnu-gcc} --version | head -n 1)"
fi

HASH_JSON="$(python3 "$DIR/verify-oracle.py" --print-hashes)"
BIN_HASH_JSON="$(BUILD_DIR="$BUILD_DIR" python3 - <<'PY'
import hashlib, json, os
from pathlib import Path

bdir = Path(os.environ["BUILD_DIR"])
out = {}
for p in sorted(bdir.iterdir()):
    if p.is_file():
        out[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
print(json.dumps(out, sort_keys=True))
PY
)"
RUN_LOG="${TMPDIR:-/var/tmp}/scm-oracle-${LANE}.log"
: > "$RUN_LOG"

export DIR BUILD_DIR ORACLE_DIR PLATFORM IMAGE HASH_JSON RUN_LOG WORK_TMP

run_one() {
  local name="$1"
  local hash
  hash="$(HASH_JSON="$HASH_JSON" NAME="$name" python3 -c 'import json, os; print(json.loads(os.environ["HASH_JSON"])[os.environ["NAME"]])')"
  local tmp="$WORK_TMP/scm-row-${name}.out"
  local cname="scm-oracle-${LANE}-${name}-$$"
  local status=0
  timeout 20 docker run --rm --name "$cname" --platform "$PLATFORM" \
    --security-opt seccomp=unconfined \
    -v "$BUILD_DIR/$name:/p:ro" \
    "$IMAGE" /p >"$tmp" 2>&1 || status=$?
  if [ "$status" -ne 0 ]; then
    docker rm -f "$cname" >/dev/null 2>&1 || true
  fi
  {
    printf '%s\n' "$hash"
    cat "$tmp"
  } > "$ORACLE_DIR/$name"
  rm -f "$tmp"
  echo "$name exit=$status" >> "$RUN_LOG"
  if [ "$status" -ne 0 ]; then
    echo "FAIL $name (exit=$status)" >&2
    cat "$ORACLE_DIR/$name" >&2
    return 1
  fi
}
export -f run_one

names=()
for src in "$DIR"/src/*.c; do
  names+=("$(basename "$src" .c)")
done

printf '%s\n' "${names[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_one "$@"' _ {}

DIR="$DIR" ORACLE_DIR="$ORACLE_DIR" LANE="$LANE" PLATFORM="$PLATFORM" IMAGE="$IMAGE" \
  IMAGE_DIGEST="$IMAGE_DIGEST" KERNEL_RELEASE="$KERNEL_RELEASE" HOST_ARCH="$HOST_ARCH" \
  ARCH="$ARCH" CC_VER="$CC_VER" PROVISIONAL="$PROVISIONAL" ROW_COUNT="${#names[@]}" \
  BIN_HASH_JSON="$BIN_HASH_JSON" \
  python3 - <<'PY'
import json, os
from pathlib import Path

prov = {
    "schema": "carrick.stop-continue-matrix.oracle.v1",
    "lane": os.environ["LANE"],
    "docker_platform": os.environ["PLATFORM"],
    "host_arch": os.environ["HOST_ARCH"],
    "build_arch": os.environ["ARCH"],
    "build_flags": "-O2 -static -pthread -Wall -Wextra -Werror",
    "image": os.environ["IMAGE"],
    "image_digest": os.environ["IMAGE_DIGEST"],
    "kernel_release": os.environ["KERNEL_RELEASE"],
    "compiler": os.environ["CC_VER"],
    "seccomp": "unconfined",
    "hash_scheme": "sha256-sorted-headers-and-source-v1",
    "binary_hash_scheme": "sha256-elf-v1",
    "binary_sha256": json.loads(os.environ["BIN_HASH_JSON"]),
    "provisional": os.environ["PROVISIONAL"] == "true",
    "row_count": int(os.environ["ROW_COUNT"]),
    "note": (
        "Provisional x86_64 Docker oracle; native arm64 oracle rerun pending (director)."
        if os.environ["PROVISIONAL"] == "true"
        else "Authoritative native arm64 Docker oracle."
    ),
}
Path(os.environ["ORACLE_DIR"], "PROVENANCE.json").write_text(
    json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
PY

python3 "$DIR/verify-oracle.py" --lane "$LANE" --check-binaries "$BUILD_DIR"
echo "oracle run log: $RUN_LOG"
if [ "$KEEP_BUILD" = "true" ] || [ -z "$BUILD_DIR_OWNED" ]; then
  echo "oracle build dir: $BUILD_DIR"
fi
