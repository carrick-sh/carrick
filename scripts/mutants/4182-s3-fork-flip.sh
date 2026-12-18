#!/usr/bin/env bash
# Run the four soft A64 fork witnesses, their carrier mutants, and the load sample.
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]]
[[ "$(uname -s)/$(uname -m)" == "Linux/aarch64" ]]

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4182-fork.XXXXXX)}
mkdir -p "$log_dir"
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
evidence=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
routing=crates/carrick-kernel/src/dispatch/routing.rs
mmap=crates/carrick-kernel/src/dispatch/mem/mmap.rs
hogs=()

restore() {
    git restore --source=HEAD -- "$facade" "$evidence" "$routing" "$mmap"
}

cleanup() {
    if (( ${#hogs[@]} )); then
        kill "${hogs[@]}" 2>/dev/null || true
        wait "${hogs[@]}" 2>/dev/null || true
    fi
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_fork() {
    local name=$1 filter=$2 rc=0
    CARRICK_RUN_ID="4182-$name-$$" CARRICK_SOFT_A64_TESTS=a64_soft_run \
        CARRICK_SOFT_A64_LOG_DIR="$log_dir/$name" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$name.log" 2>&1 || rc=$?
    printf '%s exit=%s\n' "$name" "$rc"
    sed -n '/^test soft_run_.*\.\.\. \(ok\|FAILED\)$/p' "$log_dir/$name.log"
    return "$rc"
}

expect_red() {
    local name=$1 filter=$2 witness=$3 assertion=$4 rc=0
    run_fork "$name" "$filter" || rc=$?
    [[ "$rc" == 1 ]]
    grep -Fq "test $witness ... FAILED" "$log_dir/$name.log"
    grep -Fm1 -- "$assertion" "$log_dir/$name.log"
}

run_fork head fork
grep -Fq 'test result: ok. 4 passed;' "$log_dir/head.log"

sed -i 's/process_fork: carrick_guest_arch::carrier_capabilities::ProcessFork::Native,/process_fork: carrick_guest_arch::carrier_capabilities::ProcessFork::Refused,/' "$facade"
if git diff --quiet -- "$facade"; then exit 2; fi
expect_red m1 fork soft_run_vfork_exec_wait_libregrtest_shape '220(clone)'
grep -Fq 'test result: FAILED. 0 passed; 4 failed;' "$log_dir/m1.log"
restore

# The deleted borrower exception had no live ARM caller. Deny committed child
# sources at the real HostFile entry instead to witness the surviving path.
sed -i 's/if !is_descendant {/if is_descendant {/' "$facade"
if git diff --quiet -- "$facade"; then exit 2; fi
expect_red m5 soft_run_vfork_exec_wait_libregrtest_shape soft_run_vfork_exec_wait_libregrtest_shape '56(openat)x1'
restore

sed -i '/Some(carrick_abi::syscall::nr::WAIT4) => RootReadWaitEvidence::ZoneParkedChildWait,/d' "$evidence"
if git diff --quiet -- "$evidence"; then exit 2; fi
expect_red m7 fork_child soft_run_fork_child_writes_cow_and_parent_waits 'observed_wait=false'
grep -Fq 'test soft_run_fork_child_execs_helper_and_parent_waits ... FAILED' "$log_dir/m7.log"
restore

# A parent's munmap of a MAP_SHARED file its child inherited must leave the
# window reachable for the child (#4182, run 50110857295).
sed -i 's/Some(inheritors) if inheritors.extent == extent => {/Some(inheritors) if false \&\& inheritors.extent == extent => {/' "$facade"
if git diff --quiet -- "$facade"; then exit 2; fi
expect_red m8 soft_run_non_last_thread_raw_exit_during_fork soft_run_non_last_thread_raw_exit_during_fork 'reason: Unmapped'
restore

# A host mapping syscall settles its EL1 root's owed returns inside its
# captured scope (#4182, run 50136800679). Dropping the scope must turn the
# production-entry witness red at the escaping site.
scope_witness=delegated_owed_return_settlement_stays_in_the_syscall_scope
rc=0
cargo test --locked -p carrick-kernel --lib "$scope_witness" > "$log_dir/m9-head.log" 2>&1 || rc=$?
printf 'm9-head exit=%s\n' "$rc"
[[ "$rc" == 0 ]]
perl -0pi -e 's/Some\(resources::with_captured_resources\(kernel, \|\| \{\n\s*self\.dispatch_mutation_in_scope\(handler, &mut ctx\)\n\s*\}\)\)/{ let _ = kernel; Some(self.dispatch_mutation_in_scope(handler, &mut ctx)) }/' "$routing"
if git diff --quiet -- "$routing"; then exit 2; fi
rc=0
cargo test --locked -p carrick-kernel --lib "$scope_witness" > "$log_dir/m9.log" 2>&1 || rc=$?
printf 'm9 exit=%s\n' "$rc"
[[ "$rc" == 101 ]]
grep -Fm1 'dispatch/mem/backing.rs:1493' "$log_dir/m9.log"
restore

# The host's eager file venue retires what a mapping replaces, and arms
# its new-mapping publication before the content-loading edit (#4182
# cpython-hashlib, run 50220456930). Dropping either must turn both
# production-entry witnesses red.
file_witness=eager_file_fixed_mapping_retires_
rc=0
cargo test --locked -p carrick-kernel --lib "$file_witness" > "$log_dir/m10-head.log" 2>&1 || rc=$?
printf 'm10-head exit=%s\n' "$rc"
[[ "$rc" == 0 ]]
grep -Fq 'test result: ok. 2 passed;' "$log_dir/m10-head.log"
perl -0pi -e 's/            if !owner_file_backed\n                && let Err\(error\) = retire_mapping_predecessor\(/            if false && !owner_file_backed\n                && let Err(error) = retire_mapping_predecessor(/' "$mmap"
if git diff --quiet -- "$mmap"; then exit 2; fi
rc=0
cargo test --locked -p carrick-kernel --lib "$file_witness" > "$log_dir/m10.log" 2>&1 || rc=$?
printf 'm10 exit=%s\n' "$rc"
[[ "$rc" == 101 ]]
grep -Fq '0 passed; 2 failed' "$log_dir/m10.log"
restore
# m11: arm the new-mapping publication after the content load instead.
python3 - "$mmap" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
blk = """            if !owner_file_backed {
                memory.set_mapping_protection_and_sharing(
                    address,
                    length_usize,
                    prot_none,
                    !prot_none && !prot_flags.contains(LinuxProtFlags::WRITE),
                    map_sharing.guest_mapping_sharing(),
                );
            }
"""
anchor = """            // Make the requested protection guest-visible (also restores RW for
            // a reused range)."""
assert s.count(blk) == 1 and s.count(anchor) == 1
s = s.replace(blk, blk.replace("if !owner_file_backed {", "if !owner_file_backed && bytes.is_empty() {"))
s = s.replace(anchor, blk.replace("if !owner_file_backed {", "if !owner_file_backed && !bytes.is_empty() {") + anchor)
open(path, "w").write(s)
PY
if git diff --quiet -- "$mmap"; then exit 2; fi
rc=0
cargo test --locked -p carrick-kernel --lib "$file_witness" > "$log_dir/m11.log" 2>&1 || rc=$?
printf 'm11 exit=%s\n' "$rc"
[[ "$rc" == 101 ]]
grep -Fq '0 passed; 2 failed' "$log_dir/m11.log"
restore

export CARRICK_ALLOW_LOAD=1
for _ in $(seq "$(nproc)"); do
    timeout 900 sh -c 'while :; do :; done' &
    hogs+=("$!")
done
for sample in $(seq 10); do
    run_fork "load-$sample" fork
    grep -Fq 'test result: ok. 4 passed;' "$log_dir/load-$sample.log"
done
printf 'load: 10/10 samples of four fork witnesses\n'
