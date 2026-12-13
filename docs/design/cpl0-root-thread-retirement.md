# CPL0 root-thread retirement beside a live sibling

Part of #3958 (program #3948, split out of L1 / #3951). Status: **R
approved by the director on #3958 and implemented** on PR #3965. §8 lists
where the implementation differs from §5.

## 1. What goes wrong, read from real values

The witness is `crates/carrick-cli/tests/fixtures/x86_root_raw_exit_sibling.S`,
driven by
`crates/carrick-cli/tests/x86_kvm_run.rs::mounted_static_x86_root_raw_exit_leaves_sibling_running`.
The run root clones a `CLONE_THREAD` sibling, wakes it, then calls raw
`exit(5)`. The sibling writes `S\n` and calls `exit_group(7)`. The native
oracle prints `S\n` and exits 7. Carrick on x86 CPL0 (KVM) prints nothing and
exits 5.

On this branch (#3959's head `82e24babfb`, KVM, debug build), I measured three
facts. Raw output is in the PR evidence comment.

1. **The host decides that the process ended. It does not retire a thread.**
   A `uretprobe` on `carrick_core::lifecycle::Lifecycle::live_is_sole_uncontested`
   during the run fired once, from the dispatcher's `sys_exit`
   (`crates/carrick-kernel/src/dispatch/proc.rs`, about line 3826), and
   returned **1** (sole). So `sys_exit` returns `DispatchOutcome::Exit`, not
   `ThreadExit`. The run exit is published by the
   `ForwardAction::EndProcess(GuestTerminal::Exited(_))` half of the combined
   arm in `cpl0.rs` `service_syscall_trap`. It is not the `RetireThread` half:
   a prototype that changed only the `RetireThread` arm still exited 5, and
   that arm never ran.
   *Correction to #3958's text:* the issue said the dispatcher returns
   `ThreadExit` there. It returns `Exit`. The `ustack` site is the same.
2. **The host's lifecycle page is not the ring's page.**
   - The probe's `self` was `0x7f100f380000`. In the carrier's
     `/proc/<pid>/maps`, that address is in private anonymous memory. It is
     not in the guest-RAM shared mapping (`/dev/zero (deleted)`, `rw-s`,
     512 MiB).
   - The x86 ring's `ThreadLifecyclePage` is in guest metadata RAM
     (`METADATA_VA`; `cpl0_boot.rs`, around `publish_root_identity` and the
     `X86_CPL0_ROOT_THREAD_CONTROLS_OFFSET` window). That is the page the ring
     counted the sibling on.
   - The ring itself saw more than one live member. It routed the exit to
     the host with `RetireThreadOnHost` (§2.1) instead of serving it as a
     process exit at the floor.
3. **The host Kernel graph does not hold the sibling.** A second prototype
   forced the ARM-style host retirement (`context.kernel().exit_thread(&root,
   None)`) for this exit. It failed with
   `LastThreadRequiresTaskExit(LinuxTid(..))`: on CPL0 the host graph has one
   thread, the root's lease, and every ring-born member lives only in the
   ring.

**Conclusion.** The host cannot retire the CPL0 root's thread:
- it does not own the membership (fact 3);
- it reads a copy of the page that the ring never updates (fact 2);
- its synchronous forward hands the CPU back to the same ring record (§2.2).

The retirement has to happen in the ring, on the ring's page, by the ring's
lifecycle owner. That is the decision #3368 already modelled for the
ring-owned root.

## 2. Existing-mechanism inventory

### 2.1 The shared ring path (both ISAs)

| Step | Code | What it does |
|---|---|---|
| Raw `exit` enters the lifecycle owner | `carrick-personality-linux/src/lifecycle.rs` `LifecycleCall::Exit` (about line 1173) | Runs `serve_exit` in a loop. On `Floor`, uses the `await_exit_reservation` / `ProbeOnce` re-decision (`retire_sole_surviving_raw_exit`, `raw_exit_is_process` → `process_exit_group`). |
| A member's in-ring exit | same file, `serve_exit` (about 1806–1995) | Needs the caller's pool **entry**. In order: `reserve_member` (non-final membership), `page.begin_exit(entry)`, clear-tid `copy_out` (with "not now" → `wait_guest_copy`), `wake_child_tid`, `mark_child_tid_cleared_in_zone`, `zone_retirement`, `release_current`, `commit_with_member`, `thread_exited(verdict)`, `run_next`. |
| The leader has no entry | `serve_exit` start: `slot.entry()` is `None`, so it records `ExitNoEntry` | Above the floor this is `ServeExitDecline::Other`, so the loop breaks. |
| Route to host | `LifecycleCall::Exit` tail: `TerminalCustody::…begin().route_to_host()` → `RetirementVerdict::RetireThreadOnHost` | `carrick-el1-linux/src/native_process_runtime.rs` `route_host_thread_exit` (about 13109) calls `control.request_host_exit()`, which yields `LifecycleOutcome::HostCustody`. |
| Model | `carrick-model/src/ring_root_lifecycle.rs` (#3368) | `RawExit(leader)` with a live worker becomes `Member::Zombie`: it holds the group identity, runs and maps nothing, and releases its CPU. The model also has the `EntrylessToHost` mutant ("ARM `EntrylessRetirement::HostThread` (D7)"), the `ExtraLeaderCount` mutant ("x86 bootstrap's extra leader count (D15)"), and a **status rule** (a group exit's code wins; with no group exit, the leader's own raw status) that the native oracle contradicts (§4). |

### 2.2 What each ISA does with `HostCustody`

| | ARM (HVF, soft A64) | x86 CPL0 (KVM, soft x86) |
|---|---|---|
| Ring side | `carrick-el1/src/sched.rs` `Action::HostCustody` (about 1514): `cpu_leave_slot`, then the vCPU leaves EL1. The record is no longer current. | `carrick-x86-cpl0/src/linux_personality.rs` (about 2357): `CompletionRoute::Forward \| HostCustody => forward_crossing(..)`. This is **synchronous**: `carrick-x86-carrier/src/entry.rs` `forward_to_host` re-enters the **same** record (`cpu_enter_ring(slot, current_record_ref(slot))`) and returns to user with `rax`. |
| Who holds membership | The host graph: every ARM thread is a host Kernel thread with its own lease and binding (`SoftA64TaskBinding`, HVF `HvpatchTaskBinding`). | The ring only. Members run on the root's lane as `ForwardSubject::Member` / `StoppedSubject::Member` (`cpl0_boot.rs` `ForwardSubject`, `cpl0.rs` `stopped_subject`). The host graph holds the root alone (fact 3). |
| Host retirement | Soft A64 `settle_thread_exit` (`carrier/soft_a64.rs` about 1526): `exit_thread`, then `clear_and_wake_child_tid`, `discard_terminal_syscall_continuation`, `threads::publish_host_thread_retirement`. `LastThreadRequiresTaskExit` publishes the run exit. `TaskBusy` calls `subscribe_thread_exit_retry` and parks in `Blocked(ChildState)`, retried in `resume_pending_retry`. HVF: `threads.rs` `handle_persistent_thread_exit` (about 1418) and `binding.rs` `settle_persistent_thread_exit` (about 1826), using the same shared `publish_host_thread_retirement` and `subscribe_thread_exit_retry`. | None. `cpl0.rs` `service_syscall_trap` arm `ForwardAction::RetireThread(_) \| EndProcess(Exited(_))` publishes the run exit (`lane.publish_exit(InitialProcessExit::Exited{..})`). The carrier trait's `resume_pending_retry` keeps its `Ok(None)` default. |
| The page the host reads | The Kernel page **is** the page EL1 maps, so `publish_exact_host_retirement` is seen in ring. | A host-private copy (fact 2). The ring's page is in guest metadata RAM. |
| Process end | The ring's close publishes `NativeRootExit`. Soft A64 calls `publish_native_root_exit` → `lane.publish_exit` (soft_a64.rs about 1438). | The ring's `complete_root_exit` writes `NATIVE_ROOT_EXIT_PORT` (`linux_personality.rs` about 452). The host runs `service_root_exit` (`cpl0_boot.rs`), which becomes `PhysicalProcessExit`, then `initial_process_exit` → `lane.publish_exit`. This happens in `cpl0.rs` `service_loaded_stop` (`PhysicalDoorbell`) or `service_idle_stop`. **This path already exists and is correct for a member's `exit_group`.** |

### 2.3 What CPL0 lacks

**An in-ring leader raw exit.** That means retiring the leader's ring thread
as a zombie: membership released on the ring's page, clear-tid done, the CPU
handed to the ring scheduler, the leader's identity kept. The ARM host
mechanism can't be moved to x86: it needs host-graph membership and a shared
page, and CPL0 has neither. Porting it would mean mirroring every ring member
into the host graph and aliasing the page. That is the `EntrylessToHost`
shape #3368 rejected.

## 3. Decision

**Chosen: R (ring-owned leader raw exit).** The shared lifecycle owner serves
a non-last leader's raw exit in ring as `RawExit(leader) → Zombie`. It does
this for every process whose membership the ring owns: today the x86 run
root and every fork child.

ARM's run root keeps `RetireThreadOnHost` while its membership is host-owned
(HVF and soft A64 host graphs). It moves to R when its root becomes
ring-owned (#3368's direction). That is a `seam` on this track.

**Alternative: H (host retirement, as on ARM).** It needs all of the
following:
- mirroring ring births into the host graph;
- aliasing the Kernel's `ThreadLifecyclePage` onto the ring's metadata page;
- a CPL0 `HostCustody` that leaves the slot;
- an idle-capable CPU 0.

Every one of these moves an ownership the codebase is retiring.

**Escalated** on #3958: this fixes which owner retires a ring leader on x86.
That is ownership of a mechanism (AGENTS.md "Decisions").

## 4. State machine

Leader `L` of a ring-owned process. The page is the ring's `ThreadLifecyclePage`.
Each transition has one owner. No status is fabricated: the run's status
comes from the group exit (its code or its fatal signal), or, with no group
exit, from the raw code of the **last** thread to leave.

That last-thread rule is measured, not assumed. On this VM's native x86
Linux, a leader raw `exit(3)` followed by a worker raw `exit(5)` gives `$?`
= 5 (3 of 3 runs). The reverse order gives 3 (2 of 2 runs). The fixtures
are in the PR evidence comment.

**This contradicts the #3368 model's status rule** ("the leader's own raw
status, even when a worker leaves last"). `ring_root_lifecycle.rs` needs
correcting; that is filed as #3966.

```
Live(on CPU, record current)
  -RawExit, page.live() == 1 (floor)-> ProcessExit     [existing: raw_exit_is_process → process_exit_group(L.code)]
  -RawExit, refundable peer reservation-> ParkedOnReservation -release-> Live (re-decide)   [existing await_exit_reservation / ProbeOnce]
  -RawExit, live > 1, gate Open-> LeaderExitReserved
LeaderExitReserved                (non-final membership held, refundable; L still current)
  -clear_child_tid == 0 or (copy_out Done and wake ok)-> LeaderZombieCommitting
  -copy_out NotYet-> Live + parked on the word's owner (membership rolled back; rerun in ring)   ["not now", #2359]
  -copy_out Fault / wake refused-> Live (membership rolled back) -> RunFailure(typed)   [never HostCustody on a ring-owned process]
  -gate closed (a sibling's exit_group won)-> ClosingCheckpoint (existing retire_closing_thread_exit)
LeaderZombieCommitting
  -release_current(record) ok; commit leader departure on the page-> Zombie, CPU -> run_next (sibling or idle)
  -release_current refused-> Live (rollback, ServeExitDecline::Other) -> rerun
Zombie                            (holds tgid/pid identity; maps nothing, runs nothing, not counted live)
  -sibling exit_group / fatal signal-> Close: closing owner does NOT wait for a Zombie; RootExit(group status)
  -last worker raw exit(c)-> Close: RootExit(c)                                     [native oracle: last thread's code]
  -exec by a sibling-> sibling adopts the leader identity; Zombie retired by the exec drain
```

| Transition | Owner | Invariant |
|---|---|---|
| Floor and reservation re-decision | `carrick-personality-linux` `LifecycleCall::Exit` (existing) | Unchanged. |
| `Live → LeaderExitReserved` | `carrick-core::terminal` `reserve_thread_exit_membership(page)` (existing, already "a host member and an in-zone member obey the same floor") | One refundable non-final unit, taken before any copy or wake. |
| Clear-tid copy and wake | `LifecycleNative::copy_out`, `wake_child_tid` (existing, ring) | Runs only after the reservation. `NotYet` rolls back and parks ("not now"), and is never an errno. |
| `→ Zombie` | the ring lifecycle owner: one new `TerminalCustody<Thread, Exiting>` method that yields a typed leader-zombie verdict | Membership is committed exactly once. The leader's identity row stays. `thread_exited(verdict)` records the zombie in the native graph. |
| CPU hand-off | the ring scheduler `release_current` plus `run_next` (existing, x86 and ARM) | The record is not current before `run_next`. CPU 0 keeps its host lease and runs the sibling as a `Member` subject, which already works on CPL0. |
| Close and RootExit | `native_process_runtime` `exit_with_status` / `begin_closing` and the close wait (existing) | A Zombie is neither waited for nor counted twice (`ExtraLeaderCount` mutant). There is exactly one `RootExit`. |
| Run publication | carrier `cpl0.rs` `PhysicalDoorbell` → `initial_process_exit` → `publish_exit` (existing) | The carrier only applies the ring's verdict. |
| Host `ForwardAction::RetireThread` on CPL0 | carrier | Becomes unreachable: a counted, typed invariant refusal. CPL0 never retires a host thread. |

### 4.1 The leader is its slot's home record

On CPL0, the root's ring record is the record bound to the host lease on
CPU 0: the slot's `host_record()`. `serve_exit` declines a home record
(`ExitHome`, `carrick-el1-linux/src/lifecycle.rs` `exit_record`).

R therefore needs one more owned transition, `HomeRecord(L) → Zombie`:
- The slot's host record becomes empty. The lease stays loaded as the
  process's carrier lease.
- The ring runs members on CPU 0 under that lease as `Member` subjects,
  which already works today.
- `can_save_loaded_leader` (`cpl0_boot.rs`) then never authorises a save,
  because the CPU never again stands on the leader's issued binding. A
  reschedule stays owed, exactly as it does today for a member on the root
  (#2962). That stays correct only while CPL0 runs one host lease per
  carrier; the implementation must witness a preemption tick after the
  leader's zombie (fixture 5 with a spinning sibling).
- The transition is owned by the ring scheduler's slot binding (the same
  owner that sets `host_record`). It is undone only by the process's close.

## 5. Production change, by file and function

All logic stays in the shared crates. x86 needs no ISA-mechanics change
because `release_current` and `run_next` already run on CPL0 for members.

1. **`crates/carrick-core/src/terminal.rs`.** Add `TerminalCustody<Thread, Exiting>::leader_zombie(..)`:
   - it consumes the `NonfinalExitMembership` from `reserve_thread_exit_membership`;
   - it returns `RetirementVerdict::RetireLeader { identity }`;
   - it is sealed like the other custody steps, and its only constructor takes the reserved membership.
2. **`crates/carrick-core/src/lifecycle.rs`** and the page in **`carrick-el1-abi`**:
   - **Leader departure.** Release the leader's live unit through the existing membership commit, and record the departure in the leader's own control slot (`head[0]`, the "slot zero is the leader's" control in `ThreadLifecyclePage::pool_control`). `has_other_live_member` already documents that "a raw-exited leader no longer counts".
   - **Layout.** The live word has no spare bit: `carrick-core/src/lifecycle.rs` uses bits 0–31 for the live count, 32–61 for refundable exits, and 62–63 for the reservation wake and waiter flags.
     - The marker therefore goes in the leader's control slot, as a state of an existing atomic if one can encode it.
     - Otherwise it is a new field. That is an ABI layout change, pinned with literal offsets on both images, and it is escalated with this design.
3. **`crates/carrick-personality-linux/src/lifecycle.rs`.**
   - **Venue query.** Add `LifecycleNative::leader_exit_venue() -> LeaderExitVenue { Ring, Host }`.
   - **Exit routing.** In `LifecycleCall::Exit`, take the `ExitNoEntry` decline above the floor with `Ring` to a new `serve_leader_exit`.
   - **Shared tail.** Its tail (clear-tid copy and wake, `release_current`, `thread_exited`, `run_next`) is factored out of `serve_exit` into one shared function used by both. It is moved, not copied.
   - **`Host` keeps today's `route_to_host`**, for the ARM root.
4. **`crates/carrick-el1-linux/src/native_process_runtime.rs`.**
   - **`leader_exit_venue`** returns `Ring` exactly when the process's membership is ring-owned: the x86 run root and every fork child.
   - **`retire_thread_verdict` / `thread_exited`** handle `RetireLeader` by keeping the leader's identity row as a zombie.
   - **Close** treats the zombie as departed, and the status rule reads the last thread's raw code when no group status exists.
   - **`route_host_thread_exit`** refuses (`NativeStale`) any ring-owned process, so the host route cannot return on x86.
5. **`crates/carrick-runtime/src/vcpu_loop/executor/cpl0.rs` `service_syscall_trap`.**
   - Split the combined arm. `ForwardAction::RetireThread` becomes `refuse(ForwardAuthorityRefusal::…)`: a new typed, counted invariant refusal, because a ring-owned leader never reaches it.
   - `EndProcess(Exited)` keeps publishing the floor exit.
6. **Follow-up (separate issue).** The dispatcher's `sys_exit` sole check reads the host-private page on CPL0 (fact 2). After step 5 nothing on CPL0 depends on it. Filed as #3967, to give CPL0 one page.

**What this retires:** the x86 half of the `EntrylessToHost` (D7) shape, and
the publication of a thread's code as a run's status.

**Backends reached:**
- KVM x86 and soft x86 (same ring image, same carrier service).
- HVF and soft A64 are unchanged: their root is `Host` venue until the ARM
  ring-owned-root seam lands.

## 6. Witnesses and mutants

**Witness 1** (acceptance, the production CLI entry):
- `x86_kvm_run.rs::mounted_static_x86_root_raw_exit_leaves_sibling_running`, with fixture `x86_root_raw_exit_sibling.S`.
- **Oracle:** native x86 Linux, stdout `S\n`, status 7, compared by `compare_mounted_assembly_with_native`. Under `CARRICK_VCPU=soft` the same row is the soft x86 lane.
- **Red today:** status 5 (recorded in #3959 cdbf0ff4bd and again here).
- **The fixture is being strengthened on the lower layer.** #3958's comment of 2026-12-12 describes it, at a #3959 head (`1dd3ebf56b`) not yet on GitHub when this was written:
  - the root registers a nonzero clear-tid word before cloning, and only the kernel clears it;
  - the sibling waits for zero before it prints `S\n` and calls `exit_group(7)`.

  That ordering makes witness 1 also cover the leader's clear-tid copy and wake (witness 2 below, and the "skip clear-tid" mutant). It was red 10 of 10 under `CARRICK_ALLOW_LOAD=1`, with status 5 each time.

**Further witnesses** (new fixtures, each checked against the native oracle):

| # | Fixture | Claim | Oracle |
|---|---|---|---|
| 2 | Leader `set_tid_address(&w)`, clone, raw `exit`; the sibling futex-waits on `w`, then `exit_group(7)` | The leader's clear-tid word is cleared and woken in ring | `S\n`, 7 |
| 3 | Leader raw `exit(3)`, then the worker raw `exit(5)` last | Status rule: the last thread's raw code | native `$?` = 5 (measured) |
| 4 | Leader raw exit; the sibling calls `getpid`/`gettid` and writes both | Zombie keeps the tgid | native comparison |
| 5 | Two siblings; leader raw exit while one sibling holds an exit reservation | "Busy once, then success" through `ProbeOnce` | `S\n`, 7 |
| 6 | Unit: `carrick-el1-linux` lifecycle tests (`src/lifecycle/tests.rs` harness, beside `born_thread_exit_is_served_in_zone`) drive `LifecycleCall::Exit` for an entryless leader above the floor | Verdict is `RetireLeader`; page live decreases by exactly 1; record released; `run_next` is called | n/a |
| 7 | Model: `ring_root_lifecycle.rs` already covers `RawExit(leader)`; add a mutant `LeaderExitToHost` (the x86 route today) | dies on `run-ends-last` / `status-exact` | n/a |

**Mutants.** Each runs against the production entry and must go red.

| Mutant | Expected red |
|---|---|
| Restore `route_to_host` for `Ring` venue | Witness 1: status 5 |
| `leader_zombie` does not release the live unit | Witness 1: the sibling's close waits for the leader, and the run times out |
| Close waits for the Zombie | Witness 1: timeout |
| Skip `run_next` after `release_current` | Witness 1: CPU 0 stops, and the run times out or fails |
| Skip clear-tid on the leader path | Witness 2: the sibling never wakes |
| Status rule reads the zombie leader's code (the #3368 model's rule) | Witness 3: 3 instead of 5 |
| `leader_exit_venue` returns `Ring` for the ARM host-owned root | `a64_soft_run.rs` threaded rows (hosted arm64 dispatch) |
| CPL0 `RetireThread` arm publishes again instead of refusing | Unit witness: the counted refusal is not recorded |

**ISA witnesses for the implementation PR.**
- x86: witness 1 on KVM and on soft x86.
- arm: the unit witness 6 (the shared lifecycle path, run for both images), plus `a64_soft_run.rs::soft_run_non_last_thread_raw_exit_leaves_its_siblings_running` unchanged.
- An ARM root raw-exit fixture (`a64_root_raw_exit_sibling.S`) is added with the ARM seam.

## 7. Open questions

1. **Ownership (escalated).** Is R the right owner for x86 now, with ARM following as a seam? The alternative is H.
2. **Status rule (answered by the oracle).** Native Linux reports the last thread's raw code: 5 for leader `exit(3)` then worker `exit(5)`, and 3 for the reverse order. The #3368 model (`ring_root_lifecycle.rs`, `CrossWithMemberStatus` / "the leader's own raw status") encodes the opposite, so it needs correcting before the implementation relies on it (#3966).
3. **Page layout.** The live word is full (§5.2). Can the leader's control slot encode "departed" in an existing atomic? If not, R adds a field, which is an ABI change.
4. **Home record (§4.1).** Is clearing a slot's host record while its lease stays loaded acceptable as the CPL0 interim, until #3948's seat machine (L4) gives the lease a `MaintenanceRoot` subject? Or must R wait for L4?

## 8. As implemented (PR #3965)

The implementation reused existing mechanisms where §5 planned new ones:

- **Venue.** `LeaderExitVenue { Ring, Host }` is read from the existing
  `EntrylessRetirement` service answer, which x86 CPL0 already reports as
  `Ring` and ARM as `HostThread`. No new per-backend answer exists.
- **No new custody method.** The leader runs through the existing
  `serve_exit` with no pool entry: `reserve_member` (already entry-agnostic,
  used by the closing path's entryless retirement), the clear-tid copy and
  wake, `zone_retirement` with no ABI admission, `release_current`, and
  `into_verdict`, which `retire_thread_verdict` accepts for an entryless
  identity on a `Ring` venue. The `serve_exit` tail is shared by moving the
  leader into it, not by copying it.
- **Departure marker.** The member exit-custody word on the leader's own
  control slot (`claim_member_exit`, then `commit_zone_terminal`), an
  existing atomic. No `ThreadLifecyclePage` layout change.
- **Home record.** The host-loaded root has no switched-in record on its
  slot, so `exit_record` falls back to the slot's `host_record` (claim
  `Free`, homed on the slot). The existing `release_host_home_with` releases
  it and empties `host_record`. The interim is named once as
  `carrick_sched_core::seat::RingLeaderHome` (delete at L4; noted on #3948).
  Review round 1 made it govern the release: `Vacate` (the loaded home,
  nothing switched in) or `Switched` (the leader switched in) is bound to the
  `ZoneRetirement` by `for_ring_leader`, and `entry::retire_current_with`
  runs `release_host_home_with` or `release_current_with` from it, refusing
  a slot that disagrees with no state change.
- **Status rule.** No code reads a leader status: the last thread's raw exit
  meets the floor and runs `process_exit_group` with its own code.
- **Host route.** `route_host_thread_exit` refuses an entryless identity on a
  `Ring` venue (`NativeStale`), and the CPL0 `ForwardAction::RetireThread`
  arm is the counted `ForwardAuthorityRefusal::HostThreadRetirement`.

### 8.1 Review round 1 fixes

- **Faulting clear-tid word.** A permanent fault on the leader's word skips
  the store and the wake and the leader still retires, as Linux does
  (set_tid_address(2)). `CopyOutcome::Fault` skips the wake in place; a
  `NotYet` whose owner then finds a real fault drops the word and runs the
  exit once more, as a second sequential pass of `serve_exit` (no recursion
  on the small EL1/CPL0 stacks). `NotYet` keeps its owner wait.
- **Survivor fork identity.** `fork_reserve` reads the caller from the
  leader's record only while its retained incarnation holds; after the
  ring-owned leader retired, it reads the surviving caller's own switched-in
  record and pairs the `BornRecord` caller task with that record's tid.
- **Pending signal (#3981).** The ring still declines a leader's raw exit
  with a pending signal (`ExitPending`), and the `Ring` venue fails the run.
  The run census now publishes `lifecycle_declines` by name, and a CLI
  witness asserts the visible failure and the count of exactly one.
- **Fork children (claim narrowed).** `leader_exit_venue` answers `Ring` for
  a fork child too, but the entryless leader path never runs there: a fork
  child's first thread is born with a pool entry (`fork_publish` claims and
  `record_born`s it on the child's page), so its raw exit is an ordinary
  member exit with ABI admission. The entryless path serves only the run
  root. `mounted_static_x86_fork_child_leader_raw_exit_reports_last_thread_code`
  guards the fork child's end-to-end result (the parent's `wait4` sees the
  last thread's code); removing the entryless `Ring` arm leaves it green,
  which is the evidence for the narrowing.

### 8.2 Close racing the leader's in-ring raw exit (#3984)

A loaded KVM loop exposed a hang in `mounted_static_x86_root_raw_exit_leaves_sibling_running`:
after the leader's clear-tid wake, the woken sibling's `exit_group(7)` entered
`begin_closing` before `retire_thread_identity` unregistered the leader from
`NativeProcessRegistry`, snapshotted the entryless leader in `adopted_members`
as `OutstandingExitReceipt::Adopted`, and parked on the process exit wait
(`WaitChannel::address`, an even heap address) forever in
`ReadinessFailure::Adopted` (the host `Thread`'s `lifecycle_diagnostic` still
read `gate=Open, live=1, exit_wait=None` only because CPL0 uses the ring's
`METADATA_VA` page, §1 fact 2).

The entryless leader now takes the same two-sided admission/receipt contract as
a pool member:

- **Admission (`Lifecycle::begin_entryless_exit`, owner: `carrick-core`).**
  Acquires an `ExitAdmission` backed by `ProcessExitCustody::external_work`
  (counted in `claimed_count`) before rechecking `GateState::Open` (`SeqCst`).
  If a close already shut the gate, the claim and nonfinal membership roll back
  and `LifecycleCall::Exit` retires through `retire_closing_thread_exit`. While
  admitted, `claimed_count` keeps a concurrent `exit_group` or `execve` close
  from settling before the leader either rolls back or commits.
- **Receipt before claim release (`ExitAdmission::commit_entryless`, owner:
  `carrick-core` + `ThreadLifecyclePage`).** After `release_current` commits
  the leader's scheduler release, `commit_entryless` publishes
  `publish_exact_host_retirement` for the leader's `host_birth_identity` on its
  control slot and verifies the receipt before decrementing `external_work`
  (`SeqCst`). Any close that snapshotted `Adopted(leader)` either observes the
  completed receipt in `observe_members_verdict` or folds it in
  `fold_host_receipts`.
- **Close wake (`retire_thread_verdict`, owner: `native_process_runtime`).**
  After `into_verdict` (`live == 0 && claimed_count == 0`, waking a parked
  `exit_group`) and `retire_thread_identity`, `retire_thread_verdict` runs
  `lifecycle_admission_settled` so a draining `execve` (which keeps its caller
  live at `live == 1`) is woken too.
