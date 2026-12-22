#!/bin/bash
# #2955: each mutant undoes one claim of "teardown never waits for a lock a
# stopped vCPU holds" and is KILLED only when its named witness fails with the
# expected message, while the same binary passes it with no mutant selected.
# Anything else is SURVIVED-or-INVALID.
#
# A carrick-kernel test build takes minutes and gigabytes, so all mutants go
# into one build (with line tables only) and MUTANT picks one at run time. The
# script edits the sources of the worktree it runs in and restores them when it
# ends.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "commit first"; exit 2; }
D=${MUTANT_DIR:-${TMPDIR:-/tmp}/2955-mutants}; rm -rf "$D"; mkdir -p "$D"; S=$D/summary
FILES="crates/carrick-el1-abi/src/ipc.rs crates/carrick-fd-core/src/lib.rs
  crates/carrick-kernel/src/el1_ipc.rs crates/carrick-kernel/src/el1_zone.rs
  crates/carrick-kernel/src/kernel/objects/ipc.rs
  crates/carrick-kernel/src/kernel/registry.rs
  crates/carrick-runtime/src/vcpu_loop/executor/pool.rs"
# shellcheck disable=SC2086
trap 'git checkout -q -- $FILES' EXIT
python3 - <<'PY' || { echo "MUTANTS FAIL: a source no longer matches"; exit 1; }
A, C = "crates/carrick-el1-abi/src/ipc.rs", "crates/carrick-fd-core/src/lib.rs"
K, Z = "crates/carrick-kernel/src/el1_ipc.rs", "crates/carrick-kernel/src/el1_zone.rs"
B = "crates/carrick-kernel/src/kernel/objects/ipc.rs"
R = "crates/carrick-kernel/src/kernel/registry.rs"
P = "crates/carrick-runtime/src/vcpu_loop/executor/pool.rs"
M = "carrick_fd_core::mutant"
def edit(path, old, new):
    text = open(path).read()
    assert text.count(old) == 1, (path, old)
    open(path, "w").write(text.replace(old, new))
# The switch itself, set from MUTANT wherever a test makes its IPC region.
open(C, "a").write("""
#[doc(hidden)]
pub static MUTANT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[doc(hidden)]
pub fn mutant(id: u32) -> bool {
    MUTANT.load(Ordering::Relaxed) == id
}
""")
SET = """        carrick_fd_core::MUTANT.store(
            std::env::var("MUTANT").map_or(0, |id| id.parse().unwrap()),
            std::sync::atomic::Ordering::Relaxed,
        );
"""
NEW = "        Self::with_limits(pool_bytes, IpcLimits::ZONE)\n"
edit(K, NEW, SET + NEW)
# 1, 4: whose object lock is refused.
edit(A, """        matches!(
            IpcLockHolder::from_word(word),
            Some(IpcLockHolder::El1 { .. })
        ) && self.guest_stopped()""", f"""        (matches!(
            IpcLockHolder::from_word(word),
            Some(IpcLockHolder::El1 {{ .. }})
        ) || {M}(4)) && !{M}(1) && self.guest_stopped()""")
edit(C, "self.backing.lock_holders_run() && self.wait.wait(attempt)",
     "(mutant(2) || self.backing.lock_holders_run()) && self.wait.wait(attempt)")
edit(A, "self.state.load(Ordering::Acquire) != IPC_GUEST_STOPPED && self.wait.wait(attempt)",
     f"({M}(3) || self.state.load(Ordering::Acquire) != IPC_GUEST_STOPPED) && self.wait.wait(attempt)")
edit(K, "            )) if self.region().guest_stopped() => {",
     f"            )) if !{M}(5) && self.region().guest_stopped() => {{")
edit(B, "        if !self.owner.region().guest_stopped() {",
     f"        if {M}(6) || !self.owner.region().guest_stopped() {{")
edit(Z, "        if *guest_stopped {", f"        if !{M}(7) && *guest_stopped {{")
edit(K, "        if self.region().guest_stopped() {\n            // No waiter",
     f"        if !{M}(8) && self.region().guest_stopped() {{\n            // No waiter")
edit(R, "&|| !self.guest_stopped.load(Ordering::Acquire),",
     '&|| std::env::var("MUTANT").as_deref() == Ok("11")\n                    || !self.guest_stopped.load(Ordering::Acquire),')
# 12: a stopped guest's id table is never touched again, held or not.
edit(R, "    ) -> Result<R, IdError> {\n        let mut result = None;",
     """    ) -> Result<R, IdError> {
        if std::env::var("MUTANT").as_deref() == Ok("12")
            && self.guest_stopped.load(Ordering::Acquire)
        {
            return Err(IdError::AuthorityTransferred);
        }
        let mut result = None;""")
STOP = "        self.scheduler.kernel().stop_guest_execution();"
ON = 'std::env::var("MUTANT").as_deref()'
edit(P, STOP, f'        if {ON} != Ok("9") {{\n    {STOP}\n        }}')
JOINS = """        self.scheduler.close_and_retire_unused_birth_capacity();
        let mut failures = Vec::new();"""
edit(P, JOINS, JOINS + f'\n        if {ON} == Ok("10") {{\n    {STOP}\n        }}')
PY
git diff > "$D/mutants.patch"
build() { # crate name, cargo arguments: print the test binary
  local name=$1; shift
  cargo test --locked --config 'profile.dev.package.carrick-kernel.debug="line-tables-only"' \
    --config 'profile.test.package.carrick-kernel.debug="line-tables-only"' "$@" --lib --no-run --message-format=json 2> "$D/build-$name.log" \
    | python3 -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("executable") and m["target"]["name"] == sys.argv[1]: print(m["executable"])' "$name"
}
KT=$(build carrick_kernel -p carrick-kernel)
RT=$(build carrick_runtime -p carrick-runtime --no-default-features --features platform-linux)
{ [ -x "$KT" ] && [ -x "$RT" ]; } || { echo "MUTANTS FAIL: build"; exit 1; }
mutant() { # name, id, test binary, named witness, expected message (grep -E)
  local log=$D/mutant-$1.log
  if ! MUTANT=0 "$3" --exact "$4" > "$D/clean-$1.log" 2>&1 || ! grep -q "^test result: ok. 1 passed" "$D/clean-$1.log"; then
    echo "mutant $1 SURVIVED-or-INVALID (its witness fails without it)" >> "$S"
  elif MUTANT=$2 "$3" --exact "$4" > "$log" 2>&1; then
    echo "mutant $1 SURVIVED-or-INVALID" >> "$S"
  elif grep -Eq "$5" "$log"; then
    echo "mutant $1 KILLED by $4: $(grep -Em1 "$5" "$log" | cut -c1-160)" >> "$S"
  else
    echo "mutant $1 SURVIVED-or-INVALID (another failure)" >> "$S"
  fi
}
W=el1_ipc::stopped_guest_tests
V=el1_ipc::tests::carrier_zone_release
X=vcpu_loop::executor::tests::shutdown_records_the_guest_stop_between_the_joins_and_the_last_teardown
# Each lock's guest holder is refused once the guest stopped.
mutant ObjectHolderIsWaitedFor 1 "$KT" $W::a_description_close_leaves_an_object_lock_a_stopped_vcpu_holds "waits for the eventfd's lock"
mutant TableHolderIsWaitedFor 2 "$KT" $W::a_table_drop_leaves_a_table_lock_a_stopped_vcpu_holds "waits for the table lock"
mutant StorageHolderIsWaitedFor 3 "$KT" $W::a_table_drop_leaves_descriptor_storage_a_stopped_vcpu_holds "waits for the descriptor storage lock"
# A live host holder is not mistaken for one of them.
mutant HostHolderIsRefused 4 "$KT" $W::a_host_holder_is_still_waited_for_after_the_stop "the contender waits for a live holder"
# A refused teardown step is settled, not a broken invariant.
mutant RefusalIsFatal 5 "$KT" $W::a_table_drop_leaves_a_table_lock_a_stopped_vcpu_holds "invalid owned table retirement"
# Teardown leaves alone what only a running guest needs.
mutant MapIsEditedAfterTheStop 6 "$KT" $W::a_file_table_drop_leaves_a_table_map_a_stopped_vcpu_writes "waits for the table map's writer lock"
mutant WaitersAreWokenAfterTheStop 7 "$KT" $V::release_after_the_stop_leaves_a_lane_a_stopped_vcpu_holds "waits for a lane a stopped vCPU holds"
mutant UnlockPublishesAfterTheStop 8 "$KT" $V::unlock_after_the_stop_leaves_a_run_queue_a_stopped_vcpu_holds "waits for a run queue a stopped vCPU holds"
# The guest's id table: refused while held, still used while free.
I=kernel::registry::tests
mutant IdTableHolderIsWaitedFor 11 "$KT" $I::a_kernel_drop_leaves_an_id_table_a_stopped_vcpu_holds "waits for an id table a stopped vCPU holds"
mutant FreeIdTableIsAbandoned 12 "$KT" $I::a_kernel_drop_after_the_stop_returns_its_ids_to_a_free_table "left: 1"
# The pool records the stop, after the joins and before the last teardown.
mutant StopIsNotRecorded 9 "$RT" $X "assertion failed: ipc.region\(\).guest_stopped\(\)"
mutant StopIsRecordedBeforeTheJoins 10 "$RT" $X "left: \[true, true\]"
cat "$S"
[ "$(grep -c " KILLED " "$S")" = 12 ] || { echo "MUTANTS FAIL"; exit 1; }
echo "MUTANTS PASS"
