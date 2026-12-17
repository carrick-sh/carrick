#!/usr/bin/env bash
# Paired, interleaved A/B of #4171's chained-launch bound on ONE host: the
# head's production dispatch against the parent's bound (mutant M1 of
# 4171-a64-chain-launch-bound.sh: every launch capped at CHAIN_QUANTUM
# again, the only production difference from the merge-base). Both test
# binaries are built from this checkout before any timed run; the runs then
# alternate which side goes first.
#
# Workloads: a hot native loop through production `run_controlled`
# (`closed_monitor_chain_throughput`, 2^28 blocks), the ignored
# production-dispatch CPython witness in boot_probe
# (`CARRICK_A64_PYTHON_ROOT`), and the dynamic glibc hello
# (`CARRICK_A64_DYN_ROOT`) as a short control; the soft-a64-dispatch workflow
# sets both.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
dispatch=crates/carrick-softcpu-aarch64/src/dispatch.rs
logs=${LOG_DIR:-$(mktemp -d)}
pairs=${AB_PAIRS:-6}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$dispatch")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$dispatch"; }
trap restore EXIT

: "${CARRICK_A64_PYTHON_ROOT:?set CARRICK_A64_PYTHON_ROOT}"
: "${CARRICK_A64_DYN_ROOT:?set CARRICK_A64_DYN_ROOT}"
el1_elf() {
    find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit 2>/dev/null
}
elf=$(el1_elf)
if [ -z "$elf" ]; then
    cargo build --locked -p carrick-el1-image > "$logs/el1-build.log" 2>&1
    elf=$(el1_elf)
fi
[ -n "$elf" ] || { echo "production EL1 ELF not found" >&2; exit 1; }
export CARRICK_A64_ELF="$PWD/$elf"

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

build() {
    cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe --no-run \
        --message-format=json 2> "$logs/build-$1.err" |
        python3 -c 'import json,sys
for line in sys.stdin:
    try: m = json.loads(line)
    except ValueError: continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["target"]["name"] == "boot_probe":
        print(m["executable"])' | tail -1
}

head_bin=$(build head)
cp "$head_bin" "$logs/boot_probe-head"
replace '    if monitor_open && CHAIN_QUANTUM < run {' '    if CHAIN_QUANTUM < run {' "$dispatch"
base_bin=$(build base)
cp "$base_bin" "$logs/boot_probe-base"
restore
cmp -s "$logs/boot_probe-head" "$logs/boot_probe-base" && { echo "head and base binaries are identical" >&2; exit 1; }

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD); pairs $pairs"
run_one() {
    local side=$1 test=$2 i=$3 log start end
    log="$logs/$side-$test-$i.log"
    start=$(date +%s%N)
    "$logs/boot_probe-$side" --exact "$test" --ignored --nocapture --test-threads=1 > "$log" 2>&1 || {
        echo "FAILED $side $test run $i (log: $log)"; tail -30 "$log"; exit 1
    }
    end=$(date +%s%N)
    grep -F -q "test result: ok. 1 passed" "$log" || { echo "RAN-NOTHING $side $test"; tail -30 "$log"; exit 1; }
    echo "$test $side $i $(( (end - start) / 1000000 ))" | tee -a "$logs/ab.tsv"
    grep -h "CHAIN_BENCH" "$log" | sed "s/^/  $side: /" || true
}

: > "$logs/ab.tsv"
for test in closed_monitor_chain_throughput \
    soft_cpu_runs_dynamic_cpython_through_production_dispatch \
    soft_cpu_runs_dynamic_glibc_hello_through_production_dispatch; do
    for i in $(seq 1 "$pairs"); do
        if [ $((i % 2)) -eq 1 ]; then
            run_one head "$test" "$i"; run_one base "$test" "$i"
        else
            run_one base "$test" "$i"; run_one head "$test" "$i"
        fi
    done
done

python3 - "$logs/ab.tsv" <<'EOF'
import statistics, sys
rows = [line.split() for line in open(sys.argv[1]) if line.strip()]
for test in dict.fromkeys(r[0] for r in rows):
    side = {s: [int(r[3]) for r in rows if r[0] == test and r[1] == s] for s in ("base", "head")}
    pairs = list(zip(side["base"], side["head"]))
    ratios = sorted(h / b for b, h in pairs)
    print(f"AB {test}: base ms {side['base']} median {statistics.median(side['base'])}; "
          f"head ms {side['head']} median {statistics.median(side['head'])}; "
          f"per-pair head/base {[round(r, 3) for r in ratios]} median {statistics.median(ratios):.3f}")
EOF
