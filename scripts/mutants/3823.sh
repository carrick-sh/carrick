#!/usr/bin/env bash
# Run in a disposable checkout. Save the command and its output as evidence.
set -euo pipefail

case "${1:?expected CPL0-DUAL, CPL0-EMPTY, CPL0-DEVICE, CPL0-ENOENT, CPL0-SPLIT or CPL0-RETIRE}" in
    CPL0-DUAL)
        # Run on the pre-fix tree with both backend build scripts including
        # the same input module. Expect the live census to reject the span.
        exec just xtask authority-debt
        ;;
    CPL0-EMPTY)
        # Keep the watch list valid JSON so the test fails at its comparison,
        # after Cargo has run the production input publisher.
        publisher=crates/carrick-cpl0-build-inputs/build.rs
        git diff --quiet HEAD -- "$publisher"
        trap 'git restore --source=HEAD --worktree -- "$publisher"' EXIT
        python3 - "$publisher" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
original = 'serde_json::to_string(&paths)?'
assert source.count(original) == 1
path.write_text(source.replace(original, 'serde_json::to_string(&paths[..0])?'))
PY
        cargo test --locked -p carrick-cpl0-build-inputs --test cpl0_watch_list \
            shared_build_dependency_publishes_the_derived_watch_list -- --exact
        ;;
    CPL0-DEVICE)
        # Restore a second compiler-visible metadata owner in the KVM backend.
        file=crates/carrick-vmm-kvm/src/lib.rs
        git diff --quiet HEAD -- "$file"
        trap 'git restore --source=HEAD --worktree -- "$file"' EXIT
        python3 - "$file" <<'PYTHON'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
old = '''carrick_host::host_facts::linux_metadata(carrick_host::host_facts::LinuxMetadataTarget::Device(
        "/dev/kvm",
    ))'''
assert source.count(old) == 1
path.write_text(source.replace(old, 'std::fs::metadata("/dev/kvm")'))
PYTHON
        just xtask authority-debt
        ;;
    CPL0-ENOENT)
        # Mutate the single production ENOENT-only predicate (#1486) to accept
        # any error (e.g. EACCES/EBUSY) as absent, and prove the existing
        # backend-selection tests go red.
        file=crates/carrick-kernel/src/page_profile.rs
        git diff --quiet HEAD -- "$file"
        trap 'git restore --source=HEAD --worktree -- "$file"' EXIT
        python3 - "$file" <<'PYTHON'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
old = '!matches!(metadata, Err(error) if error.kind() == std::io::ErrorKind::NotFound)'
assert source.count(old) == 1
path.write_text(source.replace(old, 'metadata.is_ok()'))
PYTHON
        cargo test --locked -p carrick-kernel --lib page_profile::tests::
        ;;
    CPL0-SPLIT|CPL0-RETIRE)
        base=${2:?expected the pre-consolidation commit}
        file=crates/carrick-vmm-soft/src/memory.rs
        git diff --quiet HEAD -- "$file"
        trap 'git restore --source=HEAD --worktree -- "$file"' EXIT
        python3 - "$1" "$base" "$file" <<'PYTHON'
from pathlib import Path
import subprocess
import sys

mutant, base, filename = sys.argv[1:]
old = subprocess.check_output(["git", "show", f"{base}:{filename}"], text=True)
path = Path(filename)
head = path.read_text()
anchors = {
    "CPL0-SPLIT": ("    fn acquire_split_lock(", "    fn release_split_lock("),
    "CPL0-RETIRE": ("            if let Some(retirement) = retirement {",
                    "                let mut extents = self.extents.write()"),
}
begin, end = anchors[mutant]

def bounds(source):
    start = source.index(begin)
    return start, source.index(end, start)

old_start, old_end = bounds(old)
head_start, head_end = bounds(head)
assert old[old_start:old_end] != head[head_start:head_end]
path.write_text(head[:head_start] + old[old_start:old_end] + head[head_end:])
PYTHON
        just xtask authority-debt
        ;;
    *)
        echo "unknown mutant: $1" >&2
        exit 2
        ;;
esac
