#!/usr/bin/env bash
# Temporary read-only stall-report probe for the two post-#4119 soft-a64
# regressions (`go-crypto_internal_boring_bcache`, `cpython-_xxinterpchannels`)
# on main, to confirm whether they match single-seat starvation (#4141).
# Does NOT modify any repository files.
set -euo pipefail

LOG_DIR="${LOG_DIR:-$PWD/soft-aarch64-logs/mutants}"
mkdir -p "$LOG_DIR"

echo "=== Stall-report diagnostic probe (Part of #4141 / #4078) ==="
echo "HEAD: $(git rev-parse HEAD)"
echo "HOST: $(uname -a)"

# Build the exact release `carrick` + production EL1 ELF used by soft-a64-suites.yml.
echo "--- Building carrick (release) and carrick-el1-image ---"
cargo build --locked --release -p carrick-cli --no-default-features --features carrick-cli/platform-linux
cargo build --locked -p carrick-el1-image

CARRICK="$PWD/target/release/carrick"
EL1_ELF=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
[ -n "$EL1_ELF" ] || { echo "production EL1 ELF not found" >&2; exit 1; }
echo "CARRICK=$CARRICK ($(sha256sum "$CARRICK" | awk '{print $1}'))"
echo "EL1_ELF=$EL1_ELF ($(sha256sum "$EL1_ELF" | awk '{print $1}'))"

WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stall-diag-4141.XXXXXX")
cleanup() {
    docker rm -f "stall-diag-go-$$" "stall-diag-py-$$" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Phase 1: Docker-only rootfs preparation (AGENTS.md: never run carrick and
# Docker at the same time).
# ---------------------------------------------------------------------------
echo "--- Phase 1: Docker-only rootfs preparation ---"

# 1a. Build only `/conformance/crypto_internal_boring_bcache.test` inside
# `golang:1.24-bookworm` using the exact flags from `docker/go-conformance/Dockerfile`.
docker pull --platform linux/arm64 golang:1.24-bookworm
docker run --name "stall-diag-go-$$" --platform linux/arm64 golang:1.24-bookworm \
    bash -c 'set -eux; mkdir -p /conformance; cd /usr/local/go/src; CGO_ENABLED=1 GOOS=linux GOARCH=arm64 go test -c -buildmode=pie -ldflags "-linkmode external -extldflags -static-pie" -o /conformance/crypto_internal_boring_bcache.test ./crypto/internal/boring/bcache; ls -la /conformance'
mkdir -p "$WORK/go-rootfs"
docker export "stall-diag-go-$$" | tar --extract --no-same-owner --directory "$WORK/go-rootfs"
docker rm -f "stall-diag-go-$$"

# 1b. Build `docker/cpython-test` for linux/arm64 (exact image from soft-a64-suites.yml).
docker build --platform linux/arm64 -t "stall-diag-cpython:$$" docker/cpython-test
docker create --name "stall-diag-py-$$" --platform linux/arm64 "stall-diag-cpython:$$" /bin/true
mkdir -p "$WORK/cpython-rootfs"
docker export "stall-diag-py-$$" | tar --extract --no-same-owner --directory "$WORK/cpython-rootfs"
docker rm -f "stall-diag-py-$$"

running_docker=$(docker ps -q || true)
if [ -n "$running_docker" ]; then
    echo "ERROR: Docker containers still running before carrick phase: $running_docker" >&2
    exit 1
fi
echo "Phase 1 complete: zero Docker containers running."

# ---------------------------------------------------------------------------
# Phase 2: Carrick-only sequential runs with `--stall-report`.
# ---------------------------------------------------------------------------
run_probe() {
    local name="$1"
    local timeout_s="$2"
    shift 2

    local out_file="$LOG_DIR/${name}.stdout"
    local err_file="$LOG_DIR/${name}.stderr"
    local stall_file="$LOG_DIR/${name}.stall.txt"
    local stall_mid="$LOG_DIR/${name}.stall-mid.txt"
    local threads_file="$LOG_DIR/${name}.threads.txt"
    local run_id="diag-4141-${name}-$$"

    rm -f "$out_file" "$err_file" "$stall_file" "$stall_mid" "$threads_file"
    echo ""
    echo "================================================================"
    echo "PROBE: $name (timeout=${timeout_s}s, CARRICK_RUN_ID=$run_id)"
    echo "================================================================"

    CARRICK_RUN_ID="$run_id" "$@" </dev/null >"$out_file" 2>"$err_file" &
    local pid=$!

    local elapsed=0
    local mid=$((timeout_s / 2))
    local exited=0
    local rc=0

    while [ "$elapsed" -lt "$timeout_s" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" || rc=$?
            exited=1
            break
        fi
        if [ "$elapsed" -eq "$mid" ] && [ -s "$stall_file" ]; then
            cp "$stall_file" "$stall_mid"
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done

    if [ "$exited" -eq 0 ]; then
        echo "RESULT: $name STILL RUNNING after ${timeout_s}s — capturing threads & stall report before SIGTERM"
        {
            for t in /proc/"$pid"/task/*; do
                [ -d "$t" ] || continue
                tid=$(basename "$t")
                comm=$(cat "$t/comm" 2>/dev/null || echo "?")
                stat=$(cat "$t/stat" 2>/dev/null || echo "?")
                wchan=$(cat "$t/wchan" 2>/dev/null || echo "?")
                sysc=$(cat "$t/syscall" 2>/dev/null || echo "?")
                printf 'tid=%s comm=%s wchan=%s syscall=[%s] stat=%s\n' "$tid" "$comm" "$wchan" "$sysc" "$stat"
            done
        } > "$threads_file"
        kill -TERM "$pid" 2>/dev/null || true
        local term_wait=0
        while [ "$term_wait" -lt 10 ]; do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 1
            term_wait=$((term_wait + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" || rc=$?
        echo "POST-SIGTERM exit code: $rc"
    else
        echo "RESULT: $name EXITED in ${elapsed}s with rc=$rc"
    fi

    echo "--- $name stdout ($(wc -c < "$out_file") bytes) ---"
    tail -n 60 "$out_file" || true
    echo "--- $name stderr ($(wc -c < "$err_file") bytes) ---"
    tail -n 60 "$err_file" || true
    if [ -s "$threads_file" ]; then
        echo "--- $name host threads at ${timeout_s}s ---"
        cat "$threads_file"
    fi
    if [ -s "$stall_mid" ]; then
        echo "--- $name stall report @ ${mid}s ---"
        cat "$stall_mid"
    fi
    if [ -s "$stall_file" ]; then
        echo "--- $name stall report (final) ---"
        cat "$stall_file"
    else
        echo "--- $name stall report: (not written) ---"
    fi

    return "$exited"
}

# 2a. Go regression: `go-crypto_internal_boring_bcache` (run up to 3 attempts if it passes quickly,
# stopping on the first stall so a race-sensitive stall is caught cleanly).
go_stalled=0
for attempt in 1 2 3; do
    if run_probe "go_bcache_try${attempt}" 90 \
        "$CARRICK" debug soft-run \
        --rootfs "$WORK/go-rootfs" \
        --el1-elf "$EL1_ELF" \
        --max-syscalls 18446744073709551615 \
        --stall-report "$LOG_DIR/go_bcache_try${attempt}.stall.txt" \
        --summary-out "$LOG_DIR/go_bcache_try${attempt}.summary.json" \
        --workdir /usr/local/go/src/crypto/internal/boring/bcache \
        --env PATH=/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        --env GOLANG_VERSION=1.24.13 \
        --env GOTOOLCHAIN=local \
        --env GOPATH=/go \
        --env CGO_ENABLED=1 \
        --env GOOS=linux \
        --env GOARCH=arm64 \
        -- /conformance/crypto_internal_boring_bcache.test -test.v -test.run Test -test.short
    then
        go_stalled=1
        break
    fi
done
echo "go_bcache stalled=${go_stalled}"

# 2b. CPython regression: `cpython-_xxinterpchannels`
# First run the exact test method where run 49562346165 stalled (`test_send_recv_different_threads`),
# up to 90s; if that exits cleanly, also run the full unfiltered `test__xxinterpchannels` up to 240s.
filtered_stalled=0
for attempt in 1 2; do
    if run_probe "cpython_xxinterpchannels_filtered_try${attempt}" 90 \
        "$CARRICK" debug soft-run \
        --rootfs "$WORK/cpython-rootfs" \
        --el1-elf "$EL1_ELF" \
        --max-syscalls 18446744073709551615 \
        --stall-report "$LOG_DIR/cpython_xxinterpchannels_filtered_try${attempt}.stall.txt" \
        --summary-out "$LOG_DIR/cpython_xxinterpchannels_filtered_try${attempt}.summary.json" \
        --env PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        --env LANG=C.UTF-8 \
        --env GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305 \
        --env PYTHON_VERSION=3.12.13 \
        --env PYTHON_SHA256=c08bc65a81971c1dd5783182826503369466c7e67374d1646519adf05207b684 \
        -- /usr/local/bin/python3 -m test -v --randseed 0 --match '*test_send_recv_different_threads*' test__xxinterpchannels
    then
        filtered_stalled=1
        break
    fi
done

if [ "$filtered_stalled" -eq 0 ]; then
    echo "Filtered CPython run exited before 90s; running full unfiltered test__xxinterpchannels (timeout=240s)..."
    run_probe cpython_xxinterpchannels_full 240 \
        "$CARRICK" debug soft-run \
        --rootfs "$WORK/cpython-rootfs" \
        --el1-elf "$EL1_ELF" \
        --max-syscalls 18446744073709551615 \
        --stall-report "$LOG_DIR/cpython_xxinterpchannels_full.stall.txt" \
        --summary-out "$LOG_DIR/cpython_xxinterpchannels_full.summary.json" \
        --env PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        --env LANG=C.UTF-8 \
        --env GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305 \
        --env PYTHON_VERSION=3.12.13 \
        --env PYTHON_SHA256=c08bc65a81971c1dd5783182826503369466c7e67374d1646519adf05207b684 \
        -- /usr/local/bin/python3 -m test -v --randseed 0 test__xxinterpchannels || true
fi

echo "=== Stall-report diagnostic probe complete ==="
