#!/usr/bin/env bash
# Arm64 site mutant for #3710: the soft AArch64 host runner publishes every
# translated block through the shared `carrick_host_jit::CodeArena`
# (`HostBlockRunner::prepare`). This runner restores main's path at that one
# site (one `JitCodeBuffer` mapping per block) and requires the arm64
# witnesses to go red for that reason:
#
#   A1  boot_probe.rs::translating_blocks_makes_no_mapping_call_per_block
#   A1  boot_probe.rs::resident_loop_translates_only_two_blocks
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host): the
# witnesses are compiled out everywhere else, and a run that executes no test
# is refused here rather than read as a pass.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3710-arm64-arena-site}"
mkdir -p "$LOG_DIR"
SITE=crates/carrick-softcpu-aarch64-host/src/lib.rs
trap 'git checkout HEAD -- "$SITE"' EXIT

COST=translating_blocks_makes_no_mapping_call_per_block
LOOP=resident_loop_translates_only_two_blocks

echo "host: $(uname -s)/$(uname -m); head $(git rev-parse HEAD)"

witness() {
    cargo test --locked -p carrick-softcpu-aarch64-host --test boot_probe -- --exact "$1"
}

for t in "$COST" "$LOOP"; do
    log="$LOG_DIR/baseline-$t.log"
    witness "$t" > "$log" 2>&1 || {
        echo "BASELINE-FAILED $t (log: $log)" >&2
        tail -30 "$log" >&2
        exit 1
    }
    # A cfg-disabled binary or an unmatched filter runs no test and exits 0.
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)" >&2
        exit 1
    }
    echo "PASS baseline $t"
done

# A1: main's publish path at the arm64 site, and nothing else.
python3 - "$SITE" <<'PY'
import sys

path = sys.argv[1]
source = open(path).read()


def swap(old, new):
    global source
    if source.count(old) != 1:
        sys.exit(f"mutant A1 does not apply: expected exactly one {old!r}")
    source = source.replace(old, new)


swap("    _mapping: carrick_host_jit::ArenaCode,", "    _mapping: carrick_host_jit::JitCodeBuffer,")
swap("CodeBytes::new(self._mapping.slot_bytes())", "CodeBytes::new(self._mapping.mapped_bytes())")
swap(
    """        let mapping = self.arena.publish(bytes).map_err(|refused| match refused {
            carrick_host_jit::ArenaError::Publish => HostError::Publish,
            carrick_host_jit::ArenaError::Size | carrick_host_jit::ArenaError::Allocate => {
                HostError::Allocate
            }
        })?;
        self.publication.publications += 1;
        self.publication.icache_syncs += 1;
        let entry = mapping.entry() as usize;
""",
    """        let mut mapping =
            carrick_host_jit::JitCodeBuffer::new(bytes.len()).ok_or(HostError::Allocate)?;
        let entry = mapping.publish(bytes);
        let work = mapping.publication_work();
        self.publication.publications += work.publications;
        self.publication.mprotect_calls += work.mprotect_calls;
        self.publication.icache_syncs += work.icache_syncs;
        let entry = entry.ok_or(HostError::Publish)? as usize;
""",
)
open(path, "w").write(source)
PY

status=0
expect_red() {
    local test="$1" expected="$2" log="$LOG_DIR/A1-$1.log" rc=0
    witness "$test" > "$log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED A1 ($test passed; log: $log)"
        status=1
    elif ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON A1 ($test exited $rc without '$expected'; log: $log)"
        tail -30 "$log"
        status=1
    else
        echo "KILLED A1 by $test (exit $rc):"
        grep -h -E 'panicked at|left:|right:' "$log" | head -4
    fi
}

# 1,025 publications at the first scale point, one `mprotect` each.
expect_red "$COST" "left: (1025, 1025)"
# Two publications, two `mprotect` calls, where the arena makes none.
expect_red "$LOOP" "(2, 2, 2, 2, 2)"
exit "$status"
