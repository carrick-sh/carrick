#!/usr/bin/env bash
# Read-only diagnostic split of the CPython startup regression on soft A64.
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]]
[[ "$(uname -s)/$(uname -m)" == Linux/aarch64 ]]

facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
stock=crates/carrick-hal/src/fork_stock.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4182-cpython.XXXXXX)}
mkdir -p "$log_dir"
trap 'git restore --source=HEAD -- "$facade" "$stock"' EXIT

run_case() {
    local name=$1 rc=0
    CARRICK_RUN_ID="4182-cpython-$name-$$" \
        CARRICK_SOFT_A64_TESTS=a64_soft_run \
        CARRICK_SOFT_A64_LOG_DIR="$log_dir/$name" \
        just test-soft-a64-runtime soft_run_cpython_import_startup \
        > "$log_dir/$name.log" 2>&1 || rc=$?
    printf '%s exit=%s\n' "$name" "$rc"
    grep -E 'test soft_run_cpython_import_startup|CPython import startup:' "$log_dir/$name.log" | cut -c 1-400 || true
}

# First remove only the profile flip. The root registration and authenticator
# remain as on the PR head, so a change in outcome belongs to the capability.
sed -i 's/process_fork: carrick_guest_arch::carrier_capabilities::ProcessFork::Native,/process_fork: carrick_guest_arch::carrier_capabilities::ProcessFork::Refused,/' "$facade"
git diff --quiet -- "$facade" && exit 2
run_case profile_refused
git restore --source=HEAD -- "$facade"

# Then remove the new exact-generation guard only. If this changes startup,
# investigate the registered root and stopped execution identities before any
# proposed fix. This mutation is never retained in the branch.
python3 - <<'PY'
from pathlib import Path
path = Path('crates/carrick-hal/src/fork_stock.rs')
source = path.read_text()
needle = '''            && self.roots.get(&key)
                == Some(&(owner, execution.context.root, execution.context.generation))'''
replacement = '''            && self.is_live_registered_root(owner, execution.context.root)'''
if source.count(needle) != 1:
    raise SystemExit('root authentication site changed')
path.write_text(source.replace(needle, replacement))
PY
git diff --quiet -- "$stock" && exit 2
run_case generation_guard_removed
