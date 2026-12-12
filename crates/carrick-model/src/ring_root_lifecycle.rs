//! The ring-owned run root's start and exit (#3368, the owner's decision of
//! 2026-11-29: the ARM root becomes ring-owned, as x86's root and every fork
//! child already are). The shared runtime owns the root from boot to its one
//! terminal crossing. No host thread retires a member, nothing forwards the
//! root's exec to the host, and the run ends only after its last member and
//! its last child process have left.
//!
//! Round 2 (the design check of 2026-11-29, P0-5) widens the model to the
//! shapes R1 to R4 change: the leader's raw exit with a live worker, a
//! parked leader, exec with siblings and exec racing `exit_group`, a fork
//! child alive at the root's exit, a member in a service park at the close,
//! a single-executor carrier (#3352), a fatal signal's group exit, and
//! `RunFailure`. Every known bad construction is now a change of mechanism
//! whose harm needs an interleaving to show; no invariant reads a mutant's
//! flag or a field only the mutant writes.
//!
//! The protocol, with the production call each op stands for:
//!
//! - **`Boot`** (carrier, before the first vCPU entry; today x86
//!   `native_process.rs` `admit_root`): admits the root once, with its
//!   thread stock and a live count of exactly one leader.
//! - **`Clone(t)`** (`lifecycle::prepare_thread_birth`): a member stocks one
//!   sibling, born entryless. Without stock it waits on the stock's release.
//! - **`Enter(t)`**: the scheduler's first switch-in of the born member.
//! - **`Block(t)`, then `Wait(t)`**: a futex wait that only a close, an exec
//!   drain or a run failure ends. Either member may block (the leader too),
//!   while its sibling runs.
//! - **`ServicePark(t)`, then `ServiceWait(t)`** (#3247's link-only service
//!   park): the member parks on a host service request. `ServiceDone(t)`
//!   (the host) completes it; a close or a drain withdraws it
//!   (`consume_service_park`) before the member leaves.
//! - **`RawExit(t)`** (`retire_thread_verdict`): a non-last leader stays a
//!   zombie holding the thread group's identity; a non-last worker leaves;
//!   the last thread out goes through `Close` with its own raw status.
//! - **`ExitGroup(t)`** (`exit_with_status` → `begin_closing`) and
//!   **`TakeSignal(t)`** (a fatal signal taken at the member's boundary):
//!   the caller becomes the closing owner, sets the group status once, kicks
//!   its sibling's own wait and the members' release, and releases its
//!   executor (`park_pending_exit` returns an owned continuation).
//! - **`Checkpoint(t)`** (`retire_closing_member`): a running member under a
//!   close or a sibling's exec drain retires itself.
//! - **`Close(t)`**: the closing (or raw-last) owner waits for its siblings,
//!   retires an entryless sibling itself (`EntrylessRetirement::Ring`),
//!   kills a live child process and waits for it (a pid-namespace init's
//!   exit), then publishes the root's status and owes the crossing.
//! - **`Cross(t)`**, **`CarrierCross`** (`take_root_exit`, then
//!   `cross(CarrierCrossing::RootExit)`): whichever boundary takes the owed
//!   status first makes the run's one `RootExit`; the carrier's teardown
//!   retires the root's address space.
//! - **`ExecBegin(t)`, `ExecAdopt(t)`** (the native exec service): the
//!   caller drains its siblings (a running one checkpoints, a parked one is
//!   kicked, an entryless one the caller retires), then adopts the successor
//!   alone: the old space retires once, the registry names the new one, and
//!   the caller takes the thread group's identity. An `exit_group` or a
//!   fatal signal that starts first wins (main's rule, tested by
//!   `exit_group_wins_over_an_in_progress_native_exec_drain`): the exec
//!   caller retires instead.
//! - **`Fork(t)`, `ChildExit`**: a child process from the fork stock, with
//!   its own space, retired on its own exit path.
//! - **`Fail(t)`** (`cross_terminal(RunFailure)`): a broken invariant ends
//!   the run at once. It kicks every wait a member can be parked on, and
//!   each parked member's rerun abandons. No `RootExit` follows.
//! - **`RunEnd`** (the host's run loop): waits for the one terminal
//!   crossing.
//! - **Single executor** (an instance setting; soft A64 today, #3352): one
//!   vCPU serves every member. A member's running ops need it; a wait or a
//!   close releases it.
//!
//! **The status rule.** With a group exit, the run's status is the first
//! closer's (`exit_group`'s code, or the fatal signal). With none, it is the
//! raw exit status of the **last** thread to leave, even when the thread
//! group leader raw-exited earlier as a zombie. The native x86 oracle
//! measured it (#3958, #3966): a leader `SYS_exit(3)` then a worker
//! `SYS_exit(5)` last gives `$?` = 5, and the reverse order gives 3. The
//! earlier reading of `wait(2)` (the leader's own status) was wrong; it is
//! kept as the `CrossWithLeaderStatus` mutant.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! | Mutant | Production it stands for | Dies on |
//! |---|---|---|
//! | `RootExitEndsRun` | ARM `root_exit_ends_run() == true` (D6) | `run-ends-last` |
//! | `EntrylessToHost` | ARM `EntrylessRetirement::HostThread` (D7) | I4 |
//! | `ExtraLeaderCount` | x86 bootstrap's extra leader count (D15) | I4 |
//! | `AdmitWithoutStock` | ARM lazy admission (D9) | I4 |
//! | `HostForwardExec` | `RootExecServer::HostForward` (D5): the host rebuilds the space, the ring registry keeps the old one, so a later clone runs on the space the host retired | `live-mm` |
//! | `CloseMissesParkedMember` | a close that kicks only running members | I1 |
//! | `RootTakesChildExit` | the root leaving through a child's exit path (`retire_mm`) | `root-mm-once` |
//! | `CrossPeekThenTake` | a boundary that reads `root_exit`, crosses, then clears it | `cross-once` |
//! | `CrossWithMemberStatus` | a group exit's crossing carrying the last member's own status | `status-exact` |
//! | `CrossWithLeaderStatus` | a raw-last crossing carrying the zombie leader's raw status (#3368's first rule, #3966) | `status-exact` |
//! | `ExecAdoptsUnderClose` | exec adoption that ignores a started close | I4 |
//! | `ExecLeavesEntryless` | an exec drain that counts only entered siblings | `live-mm` |
//! | `RootExitStrandsChild` | pid 1's exit that ignores its child processes | `run-ends-last` |
//! | `RetireWithoutConsume` | a service-parked member retiring without withdrawing its request | `no-late-completion` |
//! | `CloseHoldsExecutor` | a closing owner spinning on its vCPU (#3352) | I4 |
//! | `SignalOverwritesGroupStatus` | a second closer rewriting the group status | `status-exact` |
//! | `RunFailureWaitsMembers` | a run failure that drains siblings first | I4 |
//! | `RunFailureThenRootExit` | a parked close that runs on after a run failure | `one-terminal` |

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effect, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    RootExitEndsRun,
    EntrylessToHost,
    ExtraLeaderCount,
    AdmitWithoutStock,
    HostForwardExec,
    CloseMissesParkedMember,
    RootTakesChildExit,
    CrossPeekThenTake,
    CrossWithMemberStatus,
    CrossWithLeaderStatus,
    ExecAdoptsUnderClose,
    ExecLeavesEntryless,
    RootExitStrandsChild,
    RetireWithoutConsume,
    CloseHoldsExecutor,
    SignalOverwritesGroupStatus,
    RunFailureWaitsMembers,
    RunFailureThenRootExit,
}
crate::mutants!(Mutant {
    RootExitEndsRun,
    EntrylessToHost,
    ExtraLeaderCount,
    AdmitWithoutStock,
    HostForwardExec,
    CloseMissesParkedMember,
    RootTakesChildExit,
    CrossPeekThenTake,
    CrossWithMemberStatus,
    CrossWithLeaderStatus,
    ExecAdoptsUnderClose,
    ExecLeavesEntryless,
    RootExitStrandsChild,
    RetireWithoutConsume,
    CloseHoldsExecutor,
    SignalOverwritesGroupStatus,
    RunFailureWaitsMembers,
    RunFailureThenRootExit,
});
use crate::Mutant as _;

/// The members' release: a member leaving (or changing what a closing or
/// exec-draining owner waits for) publishes it.
const MEMBERS: WaitId = WaitId::software(1);
/// The run's end: the terminal crossing publishes it.
const RUN_END: WaitId = WaitId::software(2);
/// The thread stock's release (nobody publishes it in a correct run: the
/// root is admitted with its stock).
const STOCK: WaitId = WaitId::software(3);
/// The child processes' release: a child's exit publishes it.
const CHILDREN: WaitId = WaitId::software(4);
/// Member `t`'s own wait (its futex or service park): its kick.
const fn kick(t: usize) -> WaitId {
    WaitId::software(5 + t as u64)
}

const THREADS: usize = 2;
const CHILD: usize = THREADS;
const CARRIER: usize = THREADS + 1;
/// The host's run loop.
const HOST: usize = THREADS + 2;
/// The host service that completes a service park's request.
const SERVICER: usize = THREADS + 3;
/// Whoever sends the fatal signal.
const SIGNALER: usize = THREADS + 4;
/// The host's exec rebuild (`HostForwardExec` only).
const HOST_EXEC: usize = THREADS + 5;

const GROUP_STATUS: u8 = 7;
const SIGNAL_STATUS: u8 = 9;
const LEADER_RAW: u8 = 3;
const WORKER_RAW: u8 = 5;
/// A closing owner's own status (what a wrong crossing would carry).
const CLOSER_OWN: u8 = 0;

/// Address-space generations: 1 the boot root, then exec successors and
/// child spaces from `next_gen`.
const GENS: usize = 5;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Member {
    Unborn,
    /// In stock, never entered (an entryless member).
    Born,
    Running,
    /// Parked in its futex wait.
    Parked,
    /// Parked on a host service request (#3247).
    ServiceParked,
    /// The closing (or raw-last) owner, waiting for its siblings.
    Closing,
    /// The exec caller, draining its siblings.
    ExecDraining,
    /// A leader that raw-exited with a live worker: it holds the group's
    /// identity, runs nothing and maps nothing.
    Zombie,
    /// Alone and retired; its crossing is owed.
    Owing,
    Retired,
    /// Handed to a host thread (the `EntrylessToHost` mutant only).
    HostOwed,
    /// Stopped by a run failure.
    Abandoned,
}

impl Member {
    /// Whether the member still runs, or can run, guest code on its space.
    const fn alive(self) -> bool {
        matches!(
            self,
            Member::Born
                | Member::Running
                | Member::Parked
                | Member::ServiceParked
                | Member::Closing
                | Member::ExecDraining
                | Member::HostOwed
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Child {
    None,
    Live,
    /// Sent the namespace init's kill; not yet exited.
    Killed,
    Exited,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Service {
    Idle,
    Pending,
    Completed,
}

// Coverage bits (ghost state: no op reads them).
const SEEN_LEADER_EXIT_GROUP: u32 = 1 << 0;
const SEEN_WORKER_EXIT_GROUP: u32 = 1 << 1;
const SEEN_CLOSE_RUNNING: u32 = 1 << 2;
const SEEN_CLOSE_PARKED: u32 = 1 << 3;
const SEEN_CLOSE_ENTRYLESS: u32 = 1 << 4;
const SEEN_RAW_THEN_GROUP: u32 = 1 << 5;
const SEEN_LEADER_ZOMBIE: u32 = 1 << 6;
const SEEN_WORKER_LAST_RAW: u32 = 1 << 7;
const SEEN_PARKED_LEADER_CLOSED: u32 = 1 << 8;
const SEEN_EXEC_ALONE: u32 = 1 << 9;
const SEEN_EXEC_DRAINS_RUNNING: u32 = 1 << 10;
const SEEN_EXEC_DRAINS_PARKED: u32 = 1 << 11;
const SEEN_EXEC_DRAINS_ENTRYLESS: u32 = 1 << 12;
const SEEN_GROUP_BEATS_EXEC: u32 = 1 << 13;
const SEEN_SIGNAL_BEATS_EXEC: u32 = 1 << 14;
const SEEN_SIGNAL_GROUP_EXIT: u32 = 1 << 15;
const SEEN_GROUP_BEATS_SIGNAL: u32 = 1 << 16;
const SEEN_CHILD_KILLED: u32 = 1 << 17;
const SEEN_SERVICE_AT_CLOSE: u32 = 1 << 18;
const SEEN_SERVICE_DONE: u32 = 1 << 19;
const SEEN_SINGLE_EXECUTOR: u32 = 1 << 20;
const SEEN_FAILURE_ABANDONS_PARKED: u32 = 1 << 21;
const SEEN_CARRIER_CROSSES: u32 = 1 << 22;
const SEEN_WORKER_EXECS: u32 = 1 << 23;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    admitted: u8,
    stock: bool,
    alive_count: u8,
    members: [Member; THREADS],
    /// The thread holding the thread group's identity.
    leader: usize,
    /// The address space each member runs on.
    mm: [u8; THREADS],
    closing: bool,
    group_status: Option<u8>,
    /// The leader's own raw status, once it raw-exits (read only by the
    /// `CrossWithLeaderStatus` mutant).
    leader_raw: Option<u8>,
    /// A raw-last owner's own status.
    own: [Option<u8>; THREADS],
    exec_owner: Option<usize>,
    execs: u8,
    /// A fatal signal waiting at member `t`'s boundary.
    pending_kill: Option<usize>,
    killed: bool,
    failed: bool,
    failures: u8,
    root_exit: Option<u8>,
    /// Statuses read by a boundary that has not crossed yet (the
    /// `CrossPeekThenTake` mutant only): member, carrier.
    peeked: [Option<u8>; 2],
    crossings: u8,
    crossed_status: Option<u8>,
    /// The ring registry's root space.
    registry_mm: u8,
    next_gen: u8,
    retired: [u8; GENS],
    /// A host-side rebuild in flight (`HostForwardExec` only): the old
    /// space it retires.
    host_rebuild: Option<u8>,
    child: Child,
    child_mm: u8,
    service: [Service; THREADS],
    services_used: [bool; THREADS],
    late_completions: u8,
    /// The single executor's holder (single-executor instances only).
    cpu: Option<usize>,
    run_ended: bool,
    revision: [u64; 4],
    kick_revision: [u64; THREADS],
    /// Ghosts, for the checker: the first closer's status, set however the
    /// protocol records it.
    first_status: Option<u8>,
    /// Ghost, for the checker: the raw status of the last thread out on a
    /// raw-last exit, set however the protocol records it.
    last_raw: Option<u8>,
    seen: u32,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Boot,
    Clone(usize),
    Enter(usize),
    Block(usize),
    Wait(usize),
    ServicePark(usize),
    ServiceWait(usize),
    ServiceDone(usize),
    RawExit(usize),
    ExitGroup(usize),
    Kill(usize),
    TakeSignal(usize),
    Checkpoint(usize),
    Close(usize),
    Cross(usize),
    CarrierCross,
    /// `CrossPeekThenTake` only: a boundary's read, then its crossing.
    Peek(usize),
    CommitCross(usize),
    ExecBegin(usize),
    ExecAdopt(usize),
    HostRebuild,
    Fork(usize),
    ChildExit,
    Fail(usize),
    RunEnd,
}

#[derive(Debug)]
pub(super) enum Violation {
    RunEndedWithLiveMember,
    MmRetiredTwice,
    MmInUseRetired,
    CrossedTwice,
    TwoTerminals,
    WrongStatus,
    TwoAdmissions,
    LateCompletion,
    RevisionOverflow,
}

/// Which shapes an instance explores. Each is bounded on its own, so the
/// state counts stay closed and small.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RingRoot {
    exec: bool,
    fork: bool,
    service: bool,
    signal: bool,
    fail: bool,
    single: bool,
}

fn bump(slot: &mut u64, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
    let next = slot.checked_add(1).ok_or(Violation::RevisionOverflow)?;
    *slot = next;
    ledger.advance_to(wait, next);
    ledger.wake(wait);
    Ok(())
}

fn members(s: &mut World, ledger: &mut WaitLedger) -> Result<(), Violation> {
    bump(&mut s.revision[0], MEMBERS, ledger)
}

fn kick_member(s: &mut World, t: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
    bump(&mut s.kick_revision[t], kick(t), ledger)
}

/// One step's publications.
fn publishes(waits: &[WaitId]) -> Effects {
    waits.iter().fold(Effects::NONE, |effects, &wait| {
        effects
            .try_push(Effect::Publish(wait))
            .expect("at most four effects per step")
    })
}

const fn other(t: usize) -> usize {
    1 - t
}

impl RingRoot {
    fn others_alive(s: &World, me: usize) -> bool {
        (0..THREADS).any(|t| t != me && s.members[t].alive())
    }

    /// A drain started by the sibling.
    fn drained(s: &World, t: usize) -> bool {
        s.exec_owner.is_some_and(|owner| owner != t)
    }

    fn retire(s: &mut World, space: u8) {
        s.retired[space as usize] = s.retired[space as usize].saturating_add(1);
    }

    fn release_cpu(&self, s: &mut World, t: usize) {
        if self.single && s.cpu == Some(t) {
            s.cpu = None;
        }
    }

    fn hold_cpu(&self, s: &mut World, t: usize) {
        if self.single {
            s.cpu = Some(t);
        }
    }

    fn cpu_free_for(&self, s: &World, t: usize) -> bool {
        !self.single || s.cpu.is_none_or(|holder| holder == t)
    }

    fn leave(&self, s: &mut World, t: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.members[t] = Member::Retired;
        s.alive_count = s.alive_count.saturating_sub(1);
        self.release_cpu(s, t);
        members(s, ledger)
    }

    fn abandon(&self, s: &mut World, t: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.members[t] = Member::Abandoned;
        s.alive_count = s.alive_count.saturating_sub(1);
        self.release_cpu(s, t);
        members(s, ledger)
    }

    /// A parked service member's withdrawal (`consume_service_park`).
    fn withdraw(s: &mut World, t: usize) {
        if !mutant::is(Mutant::RetireWithoutConsume) {
            s.service[t] = Service::Idle;
        }
    }

    /// Become the closing owner (`begin_closing`) with `status`.
    fn begin_closing(
        &self,
        s: &mut World,
        t: usize,
        status: u8,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        s.closing = true;
        s.group_status = Some(status);
        s.first_status.get_or_insert(status);
        s.members[t] = Member::Closing;
        match s.members[other(t)] {
            Member::Born => s.seen |= SEEN_CLOSE_ENTRYLESS,
            Member::Parked | Member::ServiceParked => {
                s.seen |= SEEN_CLOSE_PARKED;
                if other(t) == s.leader {
                    s.seen |= SEEN_PARKED_LEADER_CLOSED;
                }
                if s.members[other(t)] == Member::ServiceParked {
                    s.seen |= SEEN_SERVICE_AT_CLOSE;
                }
            }
            Member::Running => s.seen |= SEEN_CLOSE_RUNNING,
            Member::ExecDraining => {
                s.seen |= if status == SIGNAL_STATUS {
                    SEEN_SIGNAL_BEATS_EXEC
                } else {
                    SEEN_GROUP_BEATS_EXEC
                }
            }
            _ => {}
        }
        if !mutant::is(Mutant::CloseHoldsExecutor) {
            self.release_cpu(s, t);
        }
        if !mutant::is(Mutant::CloseMissesParkedMember) {
            kick_member(s, other(t), ledger)?;
        }
        members(s, ledger)
    }

    /// The last member out publishes the root's status and owes the crossing.
    fn last_out(s: &mut World, t: usize) {
        s.alive_count = s.alive_count.saturating_sub(1);
        if mutant::is(Mutant::RootTakesChildExit) {
            // A child's exit path retires its own space; the root's is the
            // carrier's to retire at `RootExit`.
            let space = s.registry_mm;
            Self::retire(s, space);
        }
        let own = s.own[t].unwrap_or(CLOSER_OWN);
        s.root_exit = Some(if mutant::is(Mutant::CrossWithMemberStatus) {
            own
        } else if s.closing {
            s.group_status.unwrap_or(own)
        } else if mutant::is(Mutant::CrossWithLeaderStatus) {
            s.leader_raw.unwrap_or(own)
        } else {
            // The last thread's own raw status (the native oracle).
            own
        });
        for m in 0..THREADS {
            if s.members[m] == Member::Zombie {
                s.members[m] = Member::Retired;
            }
        }
        s.members[t] = Member::Owing;
    }

    fn cross(s: &mut World, status: Option<u8>, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.crossings += 1;
        s.crossed_status = status;
        // The carrier's `RootExit` teardown retires the root's space.
        let space = s.registry_mm;
        Self::retire(s, space);
        bump(&mut s.revision[1], RUN_END, ledger)
    }

    fn running_ops(&self, s: &World, t: usize, out: &mut Vec<Op>) {
        if !self.cpu_free_for(s, t) {
            return;
        }
        if self.fail {
            out.push(Op::Fail(t));
        }
        if s.pending_kill == Some(t) {
            out.push(Op::TakeSignal(t));
            return;
        }
        if s.closing || Self::drained(s, t) {
            out.push(Op::Checkpoint(t));
            if !s.closing {
                // `exit_group` racing the sibling's exec drain.
                out.push(Op::ExitGroup(t));
            }
            return;
        }
        let sibling = s.members[other(t)];
        if sibling == Member::Unborn {
            out.push(Op::Clone(t));
        }
        // A member blocks only while its sibling runs (a guest that blocks
        // every thread forever is the guest's hang), and raw-exits only
        // when no sibling is left blocked on it.
        if sibling == Member::Running {
            out.push(Op::Block(t));
        }
        if sibling != Member::Parked {
            out.push(Op::RawExit(t));
        }
        out.push(Op::ExitGroup(t));
        if self.exec && s.execs == 0 && s.exec_owner.is_none() {
            out.push(Op::ExecBegin(t));
        }
        if self.fork && s.child == Child::None {
            out.push(Op::Fork(t));
        }
        if self.service && !s.services_used[t] {
            out.push(Op::ServicePark(t));
        }
    }
}

impl Protocol for RingRoot {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "ring-root-lifecycle";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            admitted: 0,
            stock: false,
            alive_count: 0,
            members: [Member::Unborn; THREADS],
            leader: 0,
            mm: [0; THREADS],
            closing: false,
            group_status: None,
            leader_raw: None,
            last_raw: None,
            own: [None; THREADS],
            exec_owner: None,
            execs: 0,
            pending_kill: None,
            killed: false,
            failed: false,
            failures: 0,
            root_exit: None,
            peeked: [None; 2],
            crossings: 0,
            crossed_status: None,
            registry_mm: 1,
            next_gen: 2,
            retired: [0; GENS],
            host_rebuild: None,
            child: Child::None,
            child_mm: 0,
            service: [Service::Idle; THREADS],
            services_used: [false; THREADS],
            late_completions: 0,
            cpu: None,
            run_ended: false,
            revision: [0; 4],
            kick_revision: [0; THREADS],
            first_status: None,
            seen: 0,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if s.admitted == 0 {
            out.push(Op::Boot);
            return;
        }
        if !s.run_ended {
            out.push(Op::RunEnd);
        }
        for t in 0..THREADS {
            match s.members[t] {
                Member::Running if !s.failed => self.running_ops(s, t, out),
                Member::Born if !s.failed && !s.closing && !Self::drained(s, t) => {
                    if self.cpu_free_for(s, t) {
                        out.push(Op::Enter(t));
                    }
                }
                Member::Parked => out.push(Op::Wait(t)),
                Member::ServiceParked => out.push(Op::ServiceWait(t)),
                Member::Closing => out.push(Op::Close(t)),
                Member::ExecDraining => out.push(Op::ExecAdopt(t)),
                Member::Owing if s.root_exit.is_some() => {
                    if mutant::is(Mutant::CrossPeekThenTake) {
                        if s.peeked[0].is_none() {
                            out.push(Op::Peek(t));
                        }
                    } else {
                        out.push(Op::Cross(t));
                    }
                }
                _ => {}
            }
            if s.members[t] == Member::Owing && s.peeked[0].is_some() {
                out.push(Op::CommitCross(t));
            }
            if s.service[t] == Service::Pending {
                out.push(Op::ServiceDone(t));
            }
        }
        if s.root_exit.is_some() {
            if mutant::is(Mutant::CrossPeekThenTake) {
                if s.peeked[1].is_none() {
                    out.push(Op::Peek(CARRIER));
                }
            } else {
                out.push(Op::CarrierCross);
            }
        }
        if s.peeked[1].is_some() {
            out.push(Op::CommitCross(CARRIER));
        }
        if s.host_rebuild.is_some() {
            out.push(Op::HostRebuild);
        }
        if matches!(s.child, Child::Live | Child::Killed) && !s.failed {
            out.push(Op::ChildExit);
        }
        if self.signal && !s.killed && !s.closing && !s.failed {
            for t in 0..THREADS {
                if s.members[t] == Member::Running {
                    out.push(Op::Kill(t));
                }
            }
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Boot | Op::CarrierCross => CARRIER,
            Op::RunEnd => HOST,
            Op::ServiceDone(_) => SERVICER,
            Op::Kill(_) => SIGNALER,
            Op::HostRebuild => HOST_EXEC,
            Op::ChildExit => CHILD,
            Op::Peek(a) | Op::CommitCross(a) => a,
            Op::Clone(t)
            | Op::Enter(t)
            | Op::Block(t)
            | Op::Wait(t)
            | Op::ServicePark(t)
            | Op::ServiceWait(t)
            | Op::RawExit(t)
            | Op::ExitGroup(t)
            | Op::TakeSignal(t)
            | Op::Checkpoint(t)
            | Op::Close(t)
            | Op::Cross(t)
            | Op::ExecBegin(t)
            | Op::ExecAdopt(t)
            | Op::Fork(t)
            | Op::Fail(t) => t,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Boot
            | Op::Clone(_)
            | Op::Enter(_)
            | Op::Block(_)
            | Op::ServicePark(_)
            | Op::Kill(_)
            | Op::Peek(_)
            | Op::HostRebuild
            | Op::Fork(_)
            | Op::RunEnd => OpKind::Begin,
            Op::Wait(_)
            | Op::ServiceWait(_)
            | Op::RawExit(_)
            | Op::Checkpoint(_)
            | Op::Close(_)
            | Op::ExecAdopt(_) => OpKind::Commit(Effects::publish(MEMBERS)),
            Op::ServiceDone(t) => OpKind::Commit(Effects::publish(kick(t))),
            Op::ExitGroup(_) | Op::TakeSignal(_) if mutant::is(Mutant::CloseMissesParkedMember) => {
                OpKind::Commit(Effects::publish(MEMBERS))
            }
            Op::ExitGroup(t) | Op::TakeSignal(t) => {
                OpKind::Commit(publishes(&[kick(other(t)), MEMBERS]))
            }
            Op::ExecBegin(t) => OpKind::Commit(Effects::publish(kick(other(t)))),
            Op::Cross(_) | Op::CarrierCross | Op::CommitCross(_) => {
                OpKind::Commit(Effects::publish(RUN_END))
            }
            Op::ChildExit => OpKind::Commit(Effects::publish(CHILDREN)),
            Op::Fail(t) => OpKind::Commit(publishes(&[kick(other(t)), MEMBERS, RUN_END])),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Boot => {
                s.admitted += 1;
                s.stock = !mutant::is(Mutant::AdmitWithoutStock);
                s.alive_count = if mutant::is(Mutant::ExtraLeaderCount) {
                    2
                } else {
                    1
                };
                s.members[0] = Member::Running;
                s.mm[0] = s.registry_mm;
                if self.single {
                    s.seen |= SEEN_SINGLE_EXECUTOR;
                }
                Class::Done
            }
            Op::Clone(t) => {
                if !s.stock {
                    return Ok(Class::NotNow(STOCK.at(ledger.epoch(STOCK))));
                }
                s.members[other(t)] = Member::Born;
                s.mm[other(t)] = s.registry_mm;
                s.alive_count += 1;
                self.hold_cpu(s, t);
                Class::Done
            }
            Op::Enter(t) => {
                s.members[t] = Member::Running;
                self.hold_cpu(s, t);
                Class::Done
            }
            Op::Block(t) => {
                s.members[t] = Member::Parked;
                self.release_cpu(s, t);
                Class::Done
            }
            Op::Wait(t) => {
                let observed = ledger.epoch(kick(t));
                if s.failed {
                    s.seen |= SEEN_FAILURE_ABANDONS_PARKED;
                    self.abandon(s, t, ledger)?;
                    Class::Done
                } else if s.closing || Self::drained(s, t) {
                    if Self::drained(s, t) && !s.closing {
                        s.seen |= SEEN_EXEC_DRAINS_PARKED;
                    }
                    self.leave(s, t, ledger)?;
                    Class::Done
                } else {
                    Class::NotNow(kick(t).at(observed))
                }
            }
            Op::ServicePark(t) => {
                s.members[t] = Member::ServiceParked;
                s.service[t] = Service::Pending;
                s.services_used[t] = true;
                self.release_cpu(s, t);
                Class::Done
            }
            Op::ServiceWait(t) => {
                let observed = ledger.epoch(kick(t));
                if s.failed {
                    Self::withdraw(s, t);
                    s.seen |= SEEN_FAILURE_ABANDONS_PARKED;
                    self.abandon(s, t, ledger)?;
                    Class::Done
                } else if s.closing || Self::drained(s, t) {
                    Self::withdraw(s, t);
                    self.leave(s, t, ledger)?;
                    Class::Done
                } else if s.service[t] == Service::Completed {
                    s.service[t] = Service::Idle;
                    s.members[t] = Member::Running;
                    s.seen |= SEEN_SERVICE_DONE;
                    members(s, ledger)?;
                    Class::Done
                } else {
                    Class::NotNow(kick(t).at(observed))
                }
            }
            Op::ServiceDone(t) => {
                if matches!(s.members[t], Member::Retired | Member::Abandoned) {
                    s.late_completions += 1;
                }
                s.service[t] = Service::Completed;
                kick_member(s, t, ledger)?;
                Class::Done
            }
            Op::RawExit(t) => {
                let raw = if t == s.leader {
                    LEADER_RAW
                } else {
                    WORKER_RAW
                };
                if t == s.leader {
                    s.leader_raw = Some(raw);
                }
                if Self::others_alive(s, t) {
                    if t == s.leader {
                        s.members[t] = Member::Zombie;
                        s.alive_count = s.alive_count.saturating_sub(1);
                        s.seen |= SEEN_LEADER_ZOMBIE;
                        self.release_cpu(s, t);
                        members(s, ledger)?;
                    } else {
                        s.seen |= SEEN_RAW_THEN_GROUP;
                        self.leave(s, t, ledger)?;
                    }
                } else {
                    if t != s.leader {
                        s.seen |= SEEN_WORKER_LAST_RAW;
                    }
                    s.own[t] = Some(raw);
                    s.last_raw.get_or_insert(raw);
                    s.members[t] = Member::Closing;
                    self.release_cpu(s, t);
                    members(s, ledger)?;
                }
                Class::Done
            }
            Op::ExitGroup(t) => {
                s.seen |= if t == s.leader {
                    SEEN_LEADER_EXIT_GROUP
                } else {
                    SEEN_WORKER_EXIT_GROUP
                };
                self.begin_closing(s, t, GROUP_STATUS, ledger)?;
                Class::Done
            }
            Op::Kill(t) => {
                s.killed = true;
                s.pending_kill = Some(t);
                Class::Done
            }
            Op::TakeSignal(t) => {
                s.pending_kill = None;
                if !s.closing {
                    s.seen |= SEEN_SIGNAL_GROUP_EXIT;
                    self.begin_closing(s, t, SIGNAL_STATUS, ledger)?;
                } else {
                    s.seen |= SEEN_GROUP_BEATS_SIGNAL;
                    if mutant::is(Mutant::SignalOverwritesGroupStatus) {
                        s.group_status = Some(SIGNAL_STATUS);
                    }
                    if !mutant::is(Mutant::CloseMissesParkedMember) {
                        kick_member(s, other(t), ledger)?;
                    }
                    self.leave(s, t, ledger)?;
                }
                Class::Done
            }
            Op::Checkpoint(t) => {
                if Self::drained(s, t) && !s.closing {
                    s.seen |= SEEN_EXEC_DRAINS_RUNNING;
                }
                self.leave(s, t, ledger)?;
                Class::Done
            }
            Op::Close(t) => {
                let observed = ledger.epoch(MEMBERS);
                if s.failed && !mutant::is(Mutant::RunFailureThenRootExit) {
                    s.seen |= SEEN_FAILURE_ABANDONS_PARKED;
                    self.abandon(s, t, ledger)?;
                    return Ok(Class::Done);
                }
                // An entryless sibling has no boundary of its own: the
                // closing owner retires it (the `Ring` arm), or the mutant
                // hands it to a host thread nobody runs.
                let entryless = (0..THREADS).find(|&o| o != t && s.members[o] == Member::Born);
                if let Some(o) = entryless {
                    if mutant::is(Mutant::EntrylessToHost) {
                        s.members[o] = Member::HostOwed;
                        members(s, ledger)?;
                    } else {
                        self.leave(s, o, ledger)?;
                    }
                    return Ok(Class::Done);
                }
                let alone = s.alive_count == 1 && !Self::others_alive(s, t);
                if !(alone || mutant::is(Mutant::RootExitEndsRun)) {
                    return Ok(Class::NotNow(MEMBERS.at(observed)));
                }
                if !mutant::is(Mutant::RootExitStrandsChild) {
                    match s.child {
                        Child::Live => {
                            // A pid-namespace init's exit kills the rest.
                            s.child = Child::Killed;
                            s.seen |= SEEN_CHILD_KILLED;
                            members(s, ledger)?;
                            return Ok(Class::Done);
                        }
                        Child::Killed => {
                            return Ok(Class::NotNow(CHILDREN.at(ledger.epoch(CHILDREN))));
                        }
                        Child::None | Child::Exited => {}
                    }
                }
                Self::last_out(s, t);
                if mutant::is(Mutant::RootExitEndsRun) {
                    s.alive_count = 0;
                }
                members(s, ledger)?;
                Class::Done
            }
            Op::Cross(t) => {
                let status = s.root_exit.take();
                s.members[t] = Member::Retired;
                Self::cross(s, status, ledger)?;
                Class::Done
            }
            Op::CarrierCross => {
                let status = s.root_exit.take();
                s.seen |= SEEN_CARRIER_CROSSES;
                Self::cross(s, status, ledger)?;
                Class::Done
            }
            Op::Peek(a) => {
                s.peeked[usize::from(a == CARRIER)] = s.root_exit;
                Class::Done
            }
            Op::CommitCross(a) => {
                let status = s.peeked[usize::from(a == CARRIER)].take();
                s.root_exit = None;
                if a != CARRIER {
                    s.members[a] = Member::Retired;
                }
                Self::cross(s, status, ledger)?;
                Class::Done
            }
            Op::ExecBegin(t) => {
                s.exec_owner = Some(t);
                s.members[t] = Member::ExecDraining;
                if t != s.leader {
                    s.seen |= SEEN_WORKER_EXECS;
                }
                self.release_cpu(s, t);
                kick_member(s, other(t), ledger)?;
                Class::Done
            }
            Op::ExecAdopt(t) => {
                let observed = ledger.epoch(MEMBERS);
                if s.failed {
                    s.exec_owner = None;
                    self.abandon(s, t, ledger)?;
                    return Ok(Class::Done);
                }
                if s.closing && !mutant::is(Mutant::ExecAdoptsUnderClose) {
                    // The close started first and wins: the exec caller
                    // retires like any member.
                    s.exec_owner = None;
                    self.leave(s, t, ledger)?;
                    return Ok(Class::Done);
                }
                let o = other(t);
                if s.members[o] == Member::Born && !mutant::is(Mutant::ExecLeavesEntryless) {
                    s.seen |= SEEN_EXEC_DRAINS_ENTRYLESS;
                    self.leave(s, o, ledger)?;
                    return Ok(Class::Done);
                }
                let blocking = s.members[o].alive()
                    && !(s.members[o] == Member::Born && mutant::is(Mutant::ExecLeavesEntryless));
                if blocking {
                    return Ok(Class::NotNow(MEMBERS.at(observed)));
                }
                if !Self::others_alive(s, t) && s.members[o] != Member::Zombie {
                    s.seen |= SEEN_EXEC_ALONE;
                }
                let space = s.next_gen;
                s.next_gen += 1;
                let old = s.registry_mm;
                if mutant::is(Mutant::HostForwardExec) {
                    // The host rebuilds the space and retires the old one;
                    // the ring registry is never told.
                    s.host_rebuild = Some(old);
                } else {
                    Self::retire(s, old);
                    s.registry_mm = space;
                }
                s.mm[t] = space;
                // The caller takes the thread group's identity; a zombie
                // leader is released.
                if s.members[o] == Member::Zombie {
                    s.members[o] = Member::Retired;
                }
                s.leader = t;
                s.members[t] = Member::Running;
                s.exec_owner = None;
                s.execs += 1;
                self.hold_cpu(s, t);
                members(s, ledger)?;
                Class::Done
            }
            Op::HostRebuild => {
                if let Some(old) = s.host_rebuild.take() {
                    Self::retire(s, old);
                }
                Class::Done
            }
            Op::Fork(t) => {
                s.child = Child::Live;
                s.child_mm = s.next_gen;
                s.next_gen += 1;
                self.hold_cpu(s, t);
                Class::Done
            }
            Op::ChildExit => {
                s.child = Child::Exited;
                // A child leaves through its own exit path, which retires
                // its own space (`retire_mm`).
                let space = s.child_mm;
                Self::retire(s, space);
                bump(&mut s.revision[2], CHILDREN, ledger)?;
                Class::Done
            }
            Op::Fail(t) => {
                if mutant::is(Mutant::RunFailureWaitsMembers) && Self::others_alive(s, t) {
                    return Ok(Class::NotNow(MEMBERS.at(ledger.epoch(MEMBERS))));
                }
                s.failed = true;
                s.failures += 1;
                s.members[t] = Member::Abandoned;
                s.alive_count = s.alive_count.saturating_sub(1);
                self.release_cpu(s, t);
                kick_member(s, other(t), ledger)?;
                members(s, ledger)?;
                bump(&mut s.revision[1], RUN_END, ledger)?;
                Class::Done
            }
            Op::RunEnd => {
                let observed = ledger.epoch(RUN_END);
                if s.crossings > 0 || s.failures > 0 {
                    s.run_ended = true;
                    Class::Done
                } else {
                    Class::NotNow(RUN_END.at(observed))
                }
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.admitted > 1 {
            return Err(Violation::TwoAdmissions);
        }
        // The crossing is judged before the address space: a second
        // crossing also retires it again, and that is the crossing's fault.
        if s.crossings > 1 {
            return Err(Violation::CrossedTwice);
        }
        if s.crossings + s.failures > 1 {
            return Err(Violation::TwoTerminals);
        }
        if s.retired.iter().any(|&n| n > 1) {
            return Err(Violation::MmRetiredTwice);
        }
        if s.late_completions > 0 {
            return Err(Violation::LateCompletion);
        }
        if s.crossings > 0
            && (s.members.iter().any(|m| m.alive())
                || matches!(s.child, Child::Live | Child::Killed))
        {
            return Err(Violation::RunEndedWithLiveMember);
        }
        if (0..THREADS).any(|t| s.members[t].alive() && s.retired[s.mm[t] as usize] > 0) {
            return Err(Violation::MmInUseRetired);
        }
        if s.crossings > 0 {
            // The first closer's status, else the last thread's own raw
            // status (the native oracle, #3966).
            let expected = s.first_status.or(s.last_raw);
            if expected.is_none() || s.crossed_status != expected {
                return Err(Violation::WrongStatus);
            }
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::RunEndedWithLiveMember => "run-ends-last",
            Violation::MmRetiredTwice => "root-mm-once",
            Violation::MmInUseRetired => "live-mm",
            Violation::CrossedTwice => "cross-once",
            Violation::TwoTerminals => "one-terminal",
            Violation::WrongStatus => "status-exact",
            Violation::TwoAdmissions => "one-admission",
            Violation::LateCompletion => "no-late-completion",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _ledger: &WaitLedger, coverage: &mut Coverage) {
        if !s.run_ended {
            return;
        }
        for (bit, shape) in SHAPES {
            if s.seen & bit != 0 {
                coverage.note(shape);
            }
        }
    }
}

const SHAPES: [(u32, &str); 24] = [
    (
        SEEN_LEADER_EXIT_GROUP,
        "the leader's exit_group ends the run",
    ),
    (SEEN_WORKER_EXIT_GROUP, "a worker's exit_group ends the run"),
    (SEEN_CLOSE_RUNNING, "exit_group with a running sibling"),
    (SEEN_CLOSE_PARKED, "exit_group with a parked sibling"),
    (SEEN_CLOSE_ENTRYLESS, "exit_group with an entryless sibling"),
    (SEEN_RAW_THEN_GROUP, "a non-last worker's raw exit"),
    (
        SEEN_LEADER_ZOMBIE,
        "the leader's raw exit with a live worker",
    ),
    (
        SEEN_WORKER_LAST_RAW,
        "a worker's raw exit is the last; the status is the worker's",
    ),
    (
        SEEN_PARKED_LEADER_CLOSED,
        "a parked leader woken by the close",
    ),
    (SEEN_EXEC_ALONE, "the root execs alone, then exits"),
    (SEEN_EXEC_DRAINS_RUNNING, "exec drains a running sibling"),
    (SEEN_EXEC_DRAINS_PARKED, "exec drains a parked sibling"),
    (
        SEEN_EXEC_DRAINS_ENTRYLESS,
        "exec retires an entryless sibling",
    ),
    (SEEN_GROUP_BEATS_EXEC, "exit_group wins over an exec drain"),
    (
        SEEN_SIGNAL_BEATS_EXEC,
        "a fatal signal wins over an exec drain",
    ),
    (SEEN_SIGNAL_GROUP_EXIT, "a fatal signal's group exit"),
    (
        SEEN_GROUP_BEATS_SIGNAL,
        "exit_group wins a race with a fatal signal",
    ),
    (
        SEEN_CHILD_KILLED,
        "pid 1 exits with a live child: killed and gone first",
    ),
    (
        SEEN_SERVICE_AT_CLOSE,
        "a member in a service park at the close",
    ),
    (
        SEEN_SERVICE_DONE,
        "a service completes, then the member runs on",
    ),
    (SEEN_SINGLE_EXECUTOR, "one executor serves every member"),
    (
        SEEN_FAILURE_ABANDONS_PARKED,
        "a run failure abandons a parked member",
    ),
    (
        SEEN_CARRIER_CROSSES,
        "the carrier's boundary takes the crossing",
    ),
    (
        SEEN_WORKER_EXECS,
        "a worker execs and takes the group's identity",
    ),
];

const fn instance(
    exec: bool,
    fork: bool,
    service: bool,
    signal: bool,
    fail: bool,
    single: bool,
) -> RingRoot {
    RingRoot {
        exec,
        fork,
        service,
        signal,
        fail,
        single,
    }
}

const BASE: RingRoot = instance(false, false, false, false, false, false);
const EXEC: RingRoot = instance(true, false, false, false, false, false);
const FORK: RingRoot = instance(false, true, false, false, false, false);
const SERVICE: RingRoot = instance(false, false, true, false, false, false);
const SIGNAL: RingRoot = instance(false, false, false, true, false, false);
const FAIL: RingRoot = instance(false, false, false, false, true, false);
const SINGLE: RingRoot = instance(false, false, true, false, false, true);
const EXEC_SIGNAL: RingRoot = instance(true, false, false, true, false, false);
const EXEC_SINGLE: RingRoot = instance(true, false, false, false, false, true);

const INSTANCES: [RingRoot; 9] = [
    BASE,
    EXEC,
    FORK,
    SERVICE,
    SIGNAL,
    FAIL,
    SINGLE,
    EXEC_SIGNAL,
    EXEC_SINGLE,
];

/// Past the longest trace in every instance (each run below asserts it
/// closed: `liveness_judged`).
const DEPTH: usize = 64;

/// The correct protocol's distinct states per instance, closed. A pin: a
/// change that moves it must say why.
const STATES: [usize; 9] = [165, 573, 581, 1123, 331, 219, 723, 1037, 173];

#[test]
fn the_ring_root_lifecycle_is_live_and_ends_the_run_last() {
    let mut states = Vec::new();
    let mut seen = Coverage::default();
    for instance in INSTANCES {
        let report = explore(&instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "ring-root-lifecycle {instance:?}: {} states, {} transitions, {} quiescent",
            report.states,
            report.transitions,
            report.quiescent,
        );
        assert!(report.liveness_judged(), "{instance:?}: {report:?}");
        for shape in report.coverage.shapes() {
            seen.note(shape);
        }
        states.push(report.states);
    }
    for (_, shape) in SHAPES {
        assert!(seen.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, STATES, "the known answer moved");
}

#[test]
fn each_ring_root_mutant_dies_on_its_invariant() {
    use InvariantId::{I1, I4, Protocol as P};
    let cases = [
        (Mutant::RootExitEndsRun, BASE, P("run-ends-last")),
        (Mutant::EntrylessToHost, BASE, I4),
        (Mutant::ExtraLeaderCount, BASE, I4),
        (Mutant::AdmitWithoutStock, BASE, I4),
        (Mutant::HostForwardExec, EXEC, P("live-mm")),
        (Mutant::CloseMissesParkedMember, BASE, I1),
        (Mutant::RootTakesChildExit, BASE, P("root-mm-once")),
        (Mutant::CrossPeekThenTake, BASE, P("cross-once")),
        (Mutant::CrossWithMemberStatus, BASE, P("status-exact")),
        (Mutant::CrossWithLeaderStatus, BASE, P("status-exact")),
        (Mutant::ExecAdoptsUnderClose, EXEC, I4),
        (Mutant::ExecLeavesEntryless, EXEC, P("live-mm")),
        (Mutant::RootExitStrandsChild, FORK, P("run-ends-last")),
        (
            Mutant::RetireWithoutConsume,
            SERVICE,
            P("no-late-completion"),
        ),
        (Mutant::CloseHoldsExecutor, SINGLE, I4),
        (
            Mutant::SignalOverwritesGroupStatus,
            SIGNAL,
            P("status-exact"),
        ),
        (Mutant::RunFailureWaitsMembers, FAIL, I4),
        (Mutant::RunFailureThenRootExit, FAIL, P("one-terminal")),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let named: Vec<_> = cases
        .iter()
        .map(|&(which, _, invariant)| (which, which.name(), invariant))
        .collect();
    let found = mutants_killed(&named, |which| {
        let on = cases
            .iter()
            .find(|(m, _, _)| *m == which)
            .map(|&(_, on, _)| on)
            .unwrap_or(BASE);
        mutant::with(which, || explore(&on, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
