#!/bin/bash
# #4386: each mutant undoes one claim of "an exit waits for a relative's fork
# reservation" and is KILLED only when its named witness fails with the
# expected message. Anything else is SURVIVED-or-INVALID. It edits the sources
# of the worktree it runs in. Name mutants as arguments to run only those, one
# worktree and one MUTANT_DIR per shard.
set -u
ONLY=" $* "; RAN=0
cd "$(git rev-parse --show-toplevel)" || exit 2
D=${MUTANT_DIR:-${TMPDIR:-/tmp}/4386-mutants}; rm -rf "$D"; mkdir -p "$D"; S=$D/summary
R=crates/carrick-el1-linux/src/native_process_runtime.rs
T=crates/carrick-el1-linux/src/native_process_runtime/reservation_wait.rs
W=native_process_runtime::host_test_support::exit_beside_fork_tests
U=native_process_runtime::reservation_wait::tests
mutant() { # name, file, from, to, named witness, expected message (grep -E)
  [ "$ONLY" = "  " ] || [[ $ONLY == *" $1 "* ]] || return 0
  RAN=$((RAN + 1))
  cp "$2" "$D/backup"
  python3 - "$2" "$3" "$4" <<'EOF' || { echo "mutant $1 SURVIVED-or-INVALID (no unique match)" >> "$S"; return; }
import sys
p, a, b = sys.argv[1:]
s = open(p).read(); assert s.count(a) == 1, a; open(p, "w").write(s.replace(a, b))
EOF
  cargo test --locked -p carrick-el1-linux --lib -- --exact "$5" > "$D/mutant-$1.log" 2>&1
  rc=$?
  cp "$D/backup" "$2"
  if [ $rc -ne 0 ] && grep -q "^---- $5 stdout ----" "$D/mutant-$1.log" \
    && grep -Eq "$6" "$D/mutant-$1.log"; then
    echo "mutant $1 KILLED by $5: $(grep -Em1 "$6" "$D/mutant-$1.log" | cut -c1-160)" >> "$S"
  else
    echo "mutant $1 SURVIVED-or-INVALID rc=$rc" >> "$S"
  fi
}
cargo test --locked -p carrick-el1-linux --lib -- "$W" "$U" > "$D/clean.log" 2>&1; echo "clean $?" >> "$S"
grep "test result" "$D/clean.log" >> "$S"

# A reserved relative is "not now", never a broken invariant.
mutant ReservedIsFatal $R \
  "Err(GuestProcessError::Exit(ExitError::Busy(id))) => {" \
  "Err(GuestProcessError::Exit(ExitError::Busy(id))) if id.raw() < 0 => {" \
  $W::exit_waits_for_a_forking_child_x86 "must wait, never end the run"
# A blocked exit has done nothing it can't undo.
mutant IpcTeardownBeforeAdmission $R \
  "            match self.try_publish_exit(page, &channel, wait_status, ipc_retired)? {" \
  "            let pid = self.runtime.graph.lock().owner.task(self.key).unwrap().metadata().namespace_pid;
            let _ = self.runtime.graph.lock().ipc.clone().lock().exit_process(pid);
            match self.try_publish_exit(page, &channel, wait_status, ipc_retired)? {" \
  $W::exit_waits_for_a_forking_adopter_aarch64 "has not torn its SysV IPC state down"
# Its semaphores are undone before its children see their new parent.
mutant PublishBeforeIpcTeardown $R \
  "        if !ipc_retired {" \
  "        if false && !ipc_retired {" \
  $W::semaphores_are_undone_before_the_children_are_reparented_x86 "the semaphore its old one gave back"
# The first process adopts orphans, so its waiting exit holds back every fork.
mutant InitClaimsOneProcess $R \
  "                let holds_back = if self.key == graph.root_key {" \
  "                let holds_back = if false && self.key == graph.root_key {" \
  $W::waiting_init_exit_holds_back_every_fork_aarch64 "no process forks while the first process waits"
mutant InitKeepsItsClaim $T \
  "        let init_ended = self.closing_init.take_if(|init| init == exiting).is_some();" \
  "        let init_ended = self.closing_init.is_some_and(|init| init == *exiting);" \
  $W::waiting_init_exit_holds_back_every_fork_x86 "no fork stays held back by an exit that has ended"
# The fork that reserved the relative wakes the exit.
mutant ForkForgetsTheRelease $R \
  "        self.release_reservation_waiters(self.key)?;
        forked" \
  "        forked" \
  $W::exit_waits_for_a_forking_autoreaping_parent_x86 "the release wakes it"
# A release between enrolment and park is not lost.
mutant ParkIgnoresTheRelease $R \
  "        if wait.channel.generation.generation() != wait.observed {" \
  "        if false && wait.channel.generation.generation() != wait.observed {" \
  $W::release_before_the_park_reruns_the_exit_aarch64 "whose release already happened must not park"
# The waiting exit goes before the relative's next fork.
mutant ForkOvertakesTheExit $R \
  "            if graph.reservation_waiters.claimed(&self.key) {" \
  "            if false && graph.reservation_waiters.claimed(&self.key) {" \
  $W::waiting_exit_holds_back_its_autoreaping_parents_next_fork_x86 "take_handoff_receipt|the fork waits for the exit"
# The claim holds back forks, not the claimed process's wait4.
mutant ClaimBlocksWait4 $R \
  "                    Some(selected) => Ok(selected),
                    None => native_process_entry::scan_wait(&graph.owner, self.key, query)," \
  "                    _ if graph.reservation_waiters.claimed(&self.key) => {
                        return Err(NativeFailure::Stale);
                    }
                    Some(selected) => Ok(selected),
                    None => native_process_entry::scan_wait(&graph.owner, self.key, query)," \
  $W::waiting_exit_holds_back_its_adopters_next_fork_aarch64 "a waiting exit holds back forks only"
# The end of the exit lets the held-back fork go.
mutant ExitKeepsItsClaims $R \
  "        self.publish_released_waiters(released)?;
        if root_exit {" \
  "        let _ = released;
        if root_exit {" \
  $W::waiting_exit_holds_back_its_childs_next_fork_x86 "the end of the exit wakes the fork it held back"
# With several claimants, only the last one lets it go.
mutant FirstClaimantReleasesTheFork $T \
  "            if ended && row.claims.is_empty() && !init_waits {" \
  "            if ended && !init_waits {" \
  $U::a_held_back_fork_waits_for_every_claimant "left: 1"
# A release ends the wait, not the claim.
mutant ReleaseDropsClaims $T \
  "        let waiters = core::mem::take(&mut row.waiters);" \
  "        row.claims.clear();
        let waiters = core::mem::take(&mut row.waiters);" \
  $U::a_held_back_fork_waits_for_every_claimant "a release ends no claim"
# A waiting exit keeps no room for members it doesn't have.
mutant CloseKeepsRoomForEveryThread $R \
  "                let mut outstanding = Vec::new();
                let mut pool = Vec::new();" \
  "                let mut outstanding = Vec::with_capacity(carrick_el1_abi::THREAD_POOL_ENTRIES);
                let mut pool = Vec::new();" \
  $W::exit_waits_for_a_forking_child_aarch64 "keeps no room for members"

git diff --stat >> "$S"
cat "$S"
[ "$ONLY" = "  " ] || [ $RAN -eq $# ] || { echo "MUTANTS FAIL: unknown name"; exit 1; }
if grep -q "SURVIVED\|^clean [1-9]" "$S"; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
