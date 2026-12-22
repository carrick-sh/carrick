#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
extern crate std;
use carrick_el1_abi::Action;
use carrick_el1_abi::Lifecycle;

use super::*;
use carrick_el1_abi::{
    Aarch64ParkedContext, AltStack, BlockedMask, BornInZoneSource, BornRecord, Counters,
    CurrentTask, El1TaskId, EntryState, ThreadIdentity, TrapFrame,
};
use core::sync::atomic::Ordering;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SYSVSEM: u64 = 0x0004_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const UNBLOCKABLE: u64 = 0x0004_0100;

const SS_DISABLE: u32 = 2;
const SS_ONSTACK: u32 = 1;

use crate::dispatch::{Zone, dispatch_syscall_with_lifecycle};
use crate::sched::{FakeCpu, HardwareUserWord, SYS_FUTEX};
use carrick_el1_abi::{
    EntryRef, InotifyNameCache, LifecycleHatches, PendingSignals, SlotId, ThreadControlSlot,
    ThreadLifecyclePage, ZoneTables,
};
use carrick_personality_linux::dispatch::CompletionRoute;
use carrick_sched_core::ExecutionSlot;
use carrick_test_support::{GuestUserValue, assert_guest_args};
use std::boxed::Box;
use std::sync::Barrier;
use std::vec::Vec;

const MM: u64 = 7;
const SLOT_IDX: usize = 3;
const SLOT: SlotId = SlotId::new(SLOT_IDX as u8);
const PARENT_TID: u64 = 40;
const CHILD_TID: u32 = 50;
const CHILD_VISIBLE: u32 = 7;
const CHILD_SERIAL: u64 = 5050;
const CLONE_PC: u64 = 0x4000;
const CHILD_STACK: u64 = 0xdead_0000;
const CHILD_TLS: u64 = 0x7777_0000;

/// glibc `pthread_create`.
const GLIBC_FLAGS: u64 = 0x003d_0f00;
/// musl `pthread_create` (glibc's set plus `CLONE_DETACHED`).
const MUSL_FLAGS: u64 = 0x007d_0f00;
/// Go `newosproc`.
const GO_FLAGS: u64 = 0x0005_0f00;

fn zone() -> carrick_zeroed_pages::ZeroedBox<ZoneTables> {
    // SAFETY: all-zero is the valid empty zone.
    unsafe { carrick_zeroed_pages::ZeroedBox::<ZoneTables>::new_zeroed() }
}

/// A process's lifecycle state as the host would publish it: the page, the
/// leader's control slot (0) and one slot per pool entry (1..).
struct Venue {
    page: ThreadLifecyclePage,
    leader: u64,
    slots: [ThreadControlSlot; 9],
}

impl Venue {
    fn new(hatches: LifecycleHatches) -> Box<Self> {
        Box::new(Self {
            page: ThreadLifecyclePage::with_hatches(hatches),
            leader: PARENT_TID,
            slots: core::array::from_fn(|_| ThreadControlSlot::new()),
        })
    }

    fn stock(&self, index: usize, tid: u32, visible: u32) -> EntryRef {
        self.page
            .stock(
                index,
                carrick_el1_abi::EntryIdentity {
                    tid,
                    visible_tid: visible,
                    thread_serial: CHILD_SERIAL + index as u64,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap()
    }

    fn leader_slot(&self) -> &ThreadControlSlot {
        &self.slots[0]
    }

    fn child_slot(&self, entry: usize) -> &ThreadControlSlot {
        &self.slots[entry + 1]
    }
}

impl LifecycleVenue for Venue {
    fn thread<'a>(&'a self, task: &'a CurrentTask) -> Option<LifecycleThread<'a>> {
        let tid = task.execution.task.load(Ordering::Relaxed);
        let slot = if tid == self.leader {
            &self.slots[0]
        } else {
            self.slots[1..].iter().find(|slot| {
                slot.entry()
                    .and_then(|entry| self.page.identity(entry))
                    .is_some_and(|identity| u64::from(identity.tid) == tid)
            })?
        };
        Some(LifecycleThread {
            page: &self.page,
            slot,
        })
    }

    fn born_slot(&self, page: &ThreadLifecyclePage, entry: EntryRef) -> Option<&ThreadControlSlot> {
        core::ptr::eq(page, &self.page)
            .then(|| self.slots.get(entry.index() + 1))
            .flatten()
    }
}

/// One vCPU slot running the process's leader, loaded by its executor.
struct World {
    zone: carrick_zeroed_pages::ZeroedBox<ZoneTables>,
    tasks: [CurrentTask; 4],
    cpu: FakeCpu,
    counters: Box<Counters>,
    venue: Box<Venue>,
}

impl World {
    fn new(hatches: LifecycleHatches) -> Self {
        let world = Self::new_unstamped(hatches);
        world
            .page()
            .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
        world
    }

    fn new_unstamped(hatches: LifecycleHatches) -> Self {
        let zone = zone();
        // The executor loads the leader and publishes the slot.
        zone.drive(
            SLOT,
            u64::from(SLOT.raw()) + 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.publish_slot(SLOT, MM, None, 0, &carrick_sched_core::OwedPasses::new());
        let here = ExecutionSlot::zone(SLOT);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, MM));
        let tasks: [CurrentTask; 4] = core::array::from_fn(|_| CurrentTask::new());
        let task = &tasks[SLOT_IDX];
        task.set(
            El1TaskId::from_linux_tid(PARENT_TID as i32),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        task.mm
            .thread_generation
            .store(PARENT_TID + 1000, Ordering::Relaxed);
        let mut cpu = FakeCpu::default();
        cpu.regs.sp_el0 = 0x2222_0000;
        cpu.regs.tpidr_el0 = 0x1111_0000;
        // The host stamps the gettid word and TPIDRRO_EL0 (pid << 32 | tid).
        cpu.regs.contextidr_el1 = PARENT_TID;
        cpu.regs.tpidrro_el0 = (PARENT_TID << 32) | PARENT_TID;
        cpu.regs.v[3] = 0xfeed;
        let venue = Venue::new(hatches);
        venue
            .leader_slot()
            .set_affinity(carrick_core::affinity::CpuAffinity::single(SLOT_IDX as u32))
            .unwrap();
        Self {
            zone,
            tasks,
            cpu,
            counters: Box::new(Counters::default()),
            venue,
        }
    }

    fn task(&self) -> &CurrentTask {
        &self.tasks[SLOT_IDX]
    }

    fn page(&self) -> &ThreadLifecyclePage {
        &self.venue.page
    }

    /// Issue syscall `nr` from the running thread through the production
    /// dispatcher. `frame` carries the running thread across switches.
    fn call(&mut self, frame: &mut TrapFrame, nr: usize, args: &[u64]) -> Action {
        assert_guest_args(args);
        frame.x[..args.len()].copy_from_slice(args);
        frame.x[8] = nr as u64;
        frame.slot = SLOT_IDX as u64;
        frame.esr = 0x5600_0000;
        {
            let completed = dispatch_syscall_with_lifecycle(
                frame,
                &self.counters,
                &self.tasks,
                &[],
                &[],
                &[],
                &[],
                &InotifyNameCache::new(),
                Some(crate::dispatch::Zone {
                    tables: &self.zone,
                    cpu: &mut self.cpu,
                    user: &HardwareUserWord,
                }),
                None,
                Some(&*self.venue),
                None,
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_switch(
                frame,
                &self.counters,
                &self.tasks,
                crate::dispatch::Zone {
                    tables: &self.zone,
                    cpu: &mut self.cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        }
    }

    /// glibc's `pthread_join` wait on the CLEARTID `word` (shared
    /// `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME`, op 265, as the Docker
    /// oracle traced it, #2124), served with the admitted process's
    /// shared-private authority. The exit's wake is a shared wake: Linux
    /// never releases a PRIVATE waiter with it.
    fn join(&mut self, frame: &mut TrapFrame, word: &GuestUserValue<u32>, tid: u32) -> Action {
        let args = [word.arg(), 265, u64::from(tid), 0, 0, 0xffff_ffff];
        assert_guest_args(&args);
        frame.x[..6].copy_from_slice(&args);
        frame.x[8] = SYS_FUTEX as u64;
        frame.slot = SLOT_IDX as u64;
        frame.esr = 0x5600_0000;
        let mut owner = IdentityOwner(crate::common_entry::execution_binding(self.task()));
        let names = InotifyNameCache::new();
        let completed = crate::dispatch::dispatch_syscall_with_native::<
            _,
            FakeCpu,
            HardwareUserWord,
            _,
            carrick_sched_core::Aarch64ParkedContext,
        >(
            frame,
            &self.counters,
            &self.tasks,
            &[],
            &[],
            &[],
            &[],
            &names,
            Some(Zone {
                tables: &self.zone,
                cpu: &mut self.cpu,
                user: &HardwareUserWord,
            }),
            None,
            Some(&*self.venue),
            Some(&mut owner),
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        match crate::dispatch::run_owed_entry_route(
            frame,
            &self.counters,
            &self.tasks,
            Zone {
                tables: &self.zone,
                cpu: &mut self.cpu,
                user: &HardwareUserWord,
            },
            completed,
        ) {
            CompletionRoute::Served => Action::Served,
            route => panic!("join was not served in ring: {route:?}"),
        }
    }

    fn call_native(&mut self, frame: &mut TrapFrame, nr: usize, args: &[u64]) -> Action {
        assert_guest_args(args);
        frame.x[..args.len()].copy_from_slice(args);
        frame.x[8] = nr as u64;
        frame.slot = SLOT_IDX as u64;
        frame.esr = 0x5600_0000;
        let source = BornInZoneSource {
            zone: &*self.zone,
            slot: SLOT,
        };
        let completed =
            crate::dispatch::dispatch_syscall_with_native::<_, _, _, _, Aarch64ParkedContext>(
                frame,
                &self.counters,
                &self.tasks,
                &[],
                &[],
                &[],
                &[],
                &InotifyNameCache::new(),
                Some(Zone {
                    tables: &self.zone,
                    cpu: &mut self.cpu,
                    user: &HardwareUserWord,
                }),
                None,
                Some(&*self.venue),
                None,
                Some(source),
                None,
                |_| core::ptr::null_mut(),
            );
        // The entry runs the switch a park owed it (#3093).
        match crate::dispatch::run_owed_entry_route(
            frame,
            &self.counters,
            &self.tasks,
            Zone {
                tables: &self.zone,
                cpu: &mut self.cpu,
                user: &HardwareUserWord,
            },
            completed,
        ) {
            CompletionRoute::Served => Action::Served,
            CompletionRoute::WithWork => Action::ServedWithWork,
            CompletionRoute::Suspended => Action::Idle,
            CompletionRoute::Forward => Action::Forward,
            CompletionRoute::NativeService => Action::Forward,
            CompletionRoute::InvalidCompletion => panic!("stale native completion"),
            CompletionRoute::HostCustody => Action::HostCustody,
        }
    }

    fn syscall(&mut self, nr: usize, args: &[u64]) -> (Action, TrapFrame) {
        let mut frame = TrapFrame {
            elr: CLONE_PC,
            ..TrapFrame::default()
        };
        let action = self.call(&mut frame, nr, args);
        (action, frame)
    }

    fn served(&self, nr: usize) -> u64 {
        self.counters.served[nr].load(Ordering::Relaxed)
    }

    fn forwarded(&self, nr: usize) -> u64 {
        self.counters.forwarded[nr].load(Ordering::Relaxed)
    }
}

#[test]
fn gettid_uses_each_live_process_immutable_projection() {
    let mut first = World::new(LifecycleHatches::ON);
    let mut second = World::new(LifecycleHatches::ON);
    assert!(first.venue.leader_slot().publish_visible_tid(41));
    assert!(second.venue.leader_slot().publish_visible_tid(73));
    for (world, expected) in [(&mut first, 41), (&mut second, 73)] {
        let (action, frame) = world.syscall(178, &[]);
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0], expected);
        assert_eq!(world.forwarded(178), 0);
    }
}

#[test]
fn getpid_uses_each_live_process_owner_published_projection() {
    let mut first = World::new(LifecycleHatches::ON);
    let mut second = World::new(LifecycleHatches::ON);
    first.task().publish_visible_pid(41);
    second.task().publish_visible_pid(73);
    for (world, expected) in [(&mut first, 41), (&mut second, 73)] {
        let (action, frame) = world.syscall(172, &[]);
        assert_eq!(action, Action::ServedWithWork);
        assert_eq!(frame.x[0], expected);
        assert_eq!(world.forwarded(172), 0);
        assert_eq!(
            world.task().linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::Completed)
        );
        assert_eq!(world.task().linux.take_served_boundary(), None);
    }
}

#[test]
fn exit_decline_census_names_the_authority_without_changing_it() {
    let mut world = World::new(LifecycleHatches::ON);
    let (action, _) = world.syscall(SYS_EXIT, &[0]);
    assert_eq!(action, Action::Forward);
    assert_eq!(
        world.counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ExitNoEntry as usize]
            .load(Ordering::Relaxed),
        1
    );
}

/// Host-memory user copies that fail on chosen addresses (a fault EL1 cannot
/// serve through).
#[derive(Default)]
struct FaultingUser {
    deny_in: Vec<u64>,
    deny_out: Vec<u64>,
}

impl crate::file::UserCopy for FaultingUser {
    fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
        if self.deny_out.contains(&dst_va) {
            return false;
        }
        // SAFETY: tests pass live guest user buffers, mapped in this process.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst_va as *mut u8, src.len()) };
        true
    }

    fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
        if self.deny_in.contains(&src_va) {
            return false;
        }
        // SAFETY: tests pass live guest user buffers, mapped in this process.
        unsafe { core::ptr::copy_nonoverlapping(src_va as *const u8, dst.as_mut_ptr(), dst.len()) };
        true
    }
}

fn serve_directly(w: &mut World, frame: &mut TrapFrame, user: &mut FaultingUser) -> Option<Action> {
    let task = &w.tasks[SLOT_IDX];
    let name_cache = InotifyNameCache::new();
    let ordinal = frame.x[8];
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &name_cache,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: None::<&mut dyn carrick_personality_linux::lifecycle::ProcessNative>,
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
        lifecycle_user: Some(user),
    };
    let carrick_personality_linux::dispatch::Family::Lifecycle(call) =
        carrick_personality_linux::dispatch::route_aarch64(ordinal, u64::MAX)
    else {
        return None;
    };
    let outcome = invoke(call, &mut native);
    let result = outcome.as_ref().map_or(
        carrick_personality_linux::dispatch::FamilyCompletion::Forward,
        lifecycle_effect,
    );
    if let Some(LifecycleOutcome::Returned { result, .. }) = outcome {
        native.frame.x[0] = result.raw() as u64;
    }
    (result != carrick_personality_linux::dispatch::FamilyCompletion::Forward).then(|| {
        use carrick_personality_linux::dispatch::{CompletionRoute, completion_route};
        match completion_route(result, task.linux.has_pending_host_work()) {
            CompletionRoute::HostCustody => Action::HostCustody,
            CompletionRoute::Served => Action::Served,
            CompletionRoute::WithWork => Action::ServedWithWork,
            CompletionRoute::Suspended => Action::Idle,
            CompletionRoute::Forward => Action::Forward,
            CompletionRoute::NativeService => Action::Forward,
            CompletionRoute::InvalidCompletion => panic!("stale entry completion"),
        }
    })
}

fn serve_directly_with_process<P: for<'ipc> ProcessNative<'ipc>>(
    w: &mut World,
    frame: &mut TrapFrame,
    user: &mut FaultingUser,
    process: &mut P,
) -> Option<Action> {
    let task = &w.tasks[SLOT_IDX];
    let name_cache = InotifyNameCache::new();
    let ordinal = frame.x[8];
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &name_cache,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(process),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
        lifecycle_user: Some(user),
    };
    let carrick_personality_linux::dispatch::Family::Lifecycle(call) =
        carrick_personality_linux::dispatch::route_aarch64(ordinal, u64::MAX)
    else {
        return None;
    };
    let outcome = invoke(call, &mut native);
    let result = outcome.as_ref().map_or(
        carrick_personality_linux::dispatch::FamilyCompletion::Forward,
        lifecycle_effect,
    );
    if let Some(LifecycleOutcome::Returned { result, .. }) = outcome {
        native.frame.x[0] = result.raw() as u64;
    }
    (result != carrick_personality_linux::dispatch::FamilyCompletion::Forward).then(|| {
        use carrick_personality_linux::dispatch::{CompletionRoute, completion_route};
        match completion_route(result, task.linux.has_pending_host_work()) {
            CompletionRoute::HostCustody => Action::HostCustody,
            CompletionRoute::Served => Action::Served,
            CompletionRoute::WithWork => Action::ServedWithWork,
            CompletionRoute::Suspended => Action::Idle,
            CompletionRoute::Forward => Action::Forward,
            CompletionRoute::NativeService => Action::Forward,
            CompletionRoute::InvalidCompletion => panic!("stale entry completion"),
        }
    })
}

fn clone_args(flags: u64, parent_tid: u64, child_tid: u64) -> [u64; 5] {
    [flags, CHILD_STACK, parent_tid, CHILD_TLS, child_tid]
}

// ---- clone ----

#[test]
fn sched_yield_without_a_sibling_completes_in_ring() {
    const SYS_SCHED_YIELD: usize = 124;
    let mut w = World::new(LifecycleHatches::ON);
    let mut frame = TrapFrame {
        elr: CLONE_PC,
        ..TrapFrame::default()
    };
    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::Served
    );
    assert_eq!(frame.x[0], 0);
    assert_eq!(w.served(SYS_SCHED_YIELD), 1);
    assert_eq!(w.forwarded(SYS_SCHED_YIELD), 0);
}

#[test]
fn sched_yield_with_pending_host_work_completes_before_handback() {
    const SYS_SCHED_YIELD: usize = 124;
    let mut w = World::new(LifecycleHatches::ON);
    w.task().linux.mark_pending_host_work();
    let mut frame = TrapFrame {
        elr: CLONE_PC,
        ..TrapFrame::default()
    };
    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::ServedWithWork
    );
    assert_eq!(frame.x[0], 0);
    assert_eq!(w.served(SYS_SCHED_YIELD), 1);
    assert_eq!(w.forwarded(SYS_SCHED_YIELD), 0);
}

#[test]
fn raw_clone_sibling_runs_when_parent_only_sched_yields() {
    // The scheduler_preemption fixture uses clone without libc's TLS and
    // clear-tid flags, then makes no call except sched_yield while waiting
    // for the child to publish its first shared-memory store.
    const RAW_THREAD_FLAGS: u64 = 0x0005_0f00;
    const SYS_SCHED_YIELD: usize = 124;
    let mut w = World::new(LifecycleHatches::ON);
    w.venue.stock(2, CHILD_TID, CHILD_VISIBLE);
    let (action, mut frame) = w.syscall(SYS_CLONE, &clone_args(RAW_THREAD_FLAGS, 0, 0));
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE));
    assert_eq!(w.zone.slot(SLOT).queued(), 1);

    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::Served
    );
    assert_eq!(
        w.task().execution.task.load(Ordering::Acquire),
        u64::from(CHILD_TID)
    );
    assert_eq!(frame.x[0], 0, "the child returns from raw clone");
    assert_eq!(frame.elr, CLONE_PC);
    assert_eq!(w.forwarded(SYS_SCHED_YIELD), 0);

    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::Served
    );
    assert_eq!(w.task().execution.task.load(Ordering::Acquire), PARENT_TID);
    assert_eq!(frame.x[0], 0, "the parent resumes its successful yield");
    assert_eq!(w.zone.slot(SLOT).queued(), 1);
}

/// #4078 C2: a host-loaded thread (`slot.current() == None`) calling
/// `sched_yield` when the run queue head needs its host executor
/// (`Handback::Service`) must requeue itself with `x0 = 0`, publish its
/// handoff receipt, and suspend (`Action::Idle`) so the executor adopts the
/// service head — never claim `Switched` without a receipt (`InvalidCompletion`
/// -> `EntryBinding` at `dispatch.rs:804:13`).
#[test]
fn host_loaded_sched_yield_behind_needs_host_head_requeues_and_suspends() {
    const SYS_SCHED_YIELD: usize = 124;
    let mut w = World::new(LifecycleHatches::ON);
    w.zone.enter_guest(SLOT);
    let service_head = w
        .zone
        .alloc_host_runnable(ThreadIdentity {
            tid: u64::from(CHILD_TID),
            generation: 99,
            mm: MM,
            serial: CHILD_SERIAL,
            affinity: 1u64 << SLOT_IDX,
            ..Default::default()
        })
        .unwrap();
    let passes = carrick_sched_core::OwedPasses::new();
    assert!(w.zone.place_from_host(service_head, &passes).is_some());
    assert_eq!(w.zone.runnable_head(SLOT), Some(service_head));
    assert!(w.zone.head_needs_host(SLOT));
    assert_eq!(w.zone.slot(SLOT).current(), None);

    let mut frame = TrapFrame {
        elr: CLONE_PC,
        ..TrapFrame::default()
    };
    frame.x[0] = 0xfeed_face_cafe_beef;
    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::Idle,
        "host-loaded sched_yield behind a needs_host head must requeue and suspend"
    );
    assert_eq!(w.zone.slot(SLOT).current(), None);
    let own = w
        .zone
        .slot(SLOT)
        .host_record()
        .expect("yielding host-loaded caller keeps its requeued home record");
    assert!(
        matches!(
            w.zone.record(own).claim(),
            carrick_sched_core::Claim::Queued { slot, .. } if slot == SLOT
        ),
        "caller home record must be Queued on SLOT, got {:?}",
        w.zone.record(own).claim()
    );
    // SAFETY: `own` is queued with no running owner while this test inspects it.
    let saved_x0 = unsafe { w.zone.record(own).ctx_mut().native.x[0] };
    assert_eq!(
        saved_x0, 0,
        "requeued caller must resume with yield result 0"
    );
    assert_eq!(
        w.zone.runnable_head(SLOT),
        Some(service_head),
        "the needs_host sibling stays at the head of SLOT's run queue for host adoption"
    );
    assert_eq!(w.zone.slot(SLOT).queued(), 2);
    let adopted = w
        .zone
        .take_service_head(SLOT, &passes)
        .expect("executor adopts service_head from SLOT");
    assert_eq!(adopted.id, service_head);
    assert_eq!(
        w.zone.runnable_head(SLOT),
        Some(own),
        "the yielding caller must be queued directly behind service_head"
    );
}

/// #4078 C2: a switched-in thread (`slot.current() == Some(rec)`) calling
/// `sched_yield` when the run queue head needs its host executor
/// (`Handback::Service`) must also requeue behind it and suspend (`Action::Idle`)
/// rather than keeping the CPU and starving the host-runnable sibling.
#[test]
fn switched_in_sched_yield_behind_needs_host_head_requeues_and_suspends() {
    const SYS_SCHED_YIELD: usize = 124;
    let mut w = World::new(LifecycleHatches::ON);
    w.zone.enter_guest(SLOT);
    let passes = carrick_sched_core::OwedPasses::new();
    let switched = w
        .zone
        .alloc_record(ThreadIdentity {
            tid: PARENT_TID,
            generation: 1,
            mm: MM,
            serial: PARENT_TID + 1000,
            file_table: 5,
            affinity: 1u64 << SLOT_IDX,
            ..Default::default()
        })
        .unwrap();
    assert!(
        w.zone
            .requeue_preempted(SLOT, switched, &passes)
            .is_queued()
    );
    assert_eq!(w.zone.switch_in(SLOT, &passes), Some(switched));
    assert_eq!(w.zone.slot(SLOT).current(), Some(switched));

    let service_head = w
        .zone
        .alloc_host_runnable(ThreadIdentity {
            tid: u64::from(CHILD_TID),
            generation: 99,
            mm: MM,
            serial: CHILD_SERIAL,
            affinity: 1u64 << SLOT_IDX,
            ..Default::default()
        })
        .unwrap();
    assert!(w.zone.place_from_host(service_head, &passes).is_some());
    assert_eq!(w.zone.runnable_head(SLOT), Some(service_head));
    assert!(w.zone.head_needs_host(SLOT));

    let mut frame = TrapFrame {
        elr: CLONE_PC,
        ..TrapFrame::default()
    };
    frame.x[0] = 0xdead_beef_1234_5678;
    assert_eq!(
        w.call_native(&mut frame, SYS_SCHED_YIELD, &[]),
        Action::Idle,
        "switched-in sched_yield behind a needs_host head must requeue and suspend"
    );
    assert_eq!(w.zone.slot(SLOT).current(), None);
    assert!(
        matches!(
            w.zone.record(switched).claim(),
            carrick_sched_core::Claim::Queued { slot, .. } if slot == SLOT
        ),
        "switched-in caller must be Queued on SLOT, got {:?}",
        w.zone.record(switched).claim()
    );
    // SAFETY: `switched` is queued with no running owner while this test inspects it.
    let saved_x0 = unsafe { w.zone.record(switched).ctx_mut().native.x[0] };
    assert_eq!(
        saved_x0, 0,
        "requeued switched-in caller must resume with 0"
    );
    assert_eq!(w.zone.runnable_head(SLOT), Some(service_head));
    assert_eq!(w.zone.slot(SLOT).queued(), 2);
    let adopted = w
        .zone
        .take_service_head(SLOT, &passes)
        .expect("executor adopts service_head from SLOT");
    assert_eq!(adopted.id, service_head);
    assert_eq!(
        w.zone.runnable_head(SLOT),
        Some(switched),
        "switched-in caller must be queued directly behind service_head"
    );
}

/// #4078 C2 negative witness: when `yield_queued` cannot authenticate the
/// host-loaded caller's entry binding (`prepare_handoff` refuses), it must
/// refuse (`None`) and discard the fresh unpublished home record instead of
/// leaking `slot.host_record`.
#[test]
fn host_loaded_yield_queued_refusal_discards_unpublished_home_record() {
    let mut w = World::new(LifecycleHatches::ON);
    w.zone.enter_guest(SLOT);
    let passes = carrick_sched_core::OwedPasses::new();
    let sibling = w
        .zone
        .alloc_host_runnable(ThreadIdentity {
            tid: u64::from(CHILD_TID),
            generation: 99,
            mm: MM,
            serial: CHILD_SERIAL,
            affinity: 1u64 << SLOT_IDX,
            ..Default::default()
        })
        .unwrap();
    assert!(w.zone.place_from_host(sibling, &passes).is_some());
    // Mismatch the slot's installed space against `task.mm.key` so
    // `prepare_handoff` refuses after `current_record` allocates a fresh home
    // record.
    assert!(
        w.zone
            .occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(SLOT), MM, MM + 1,)
    );
    let mut handoff = None;
    let mut sched = crate::sched::Sched {
        zone: &w.zone,
        slot: SLOT,
        task: &w.tasks[SLOT_IDX],
        cpu: &mut w.cpu,
        user: &HardwareUserWord,
        counters: &w.counters,
        handoff: Some(&mut handoff),
    };
    let mut frame = TrapFrame {
        elr: CLONE_PC,
        ..TrapFrame::default()
    };
    assert_eq!(sched.yield_queued(&mut frame), None);
    assert!(handoff.is_none());
    assert_eq!(
        w.zone.slot(SLOT).host_record(),
        None,
        "refused yield_queued must discard its fresh unpublished home record"
    );
}

/// #4078 C2 race witness: a host-loaded thread calls `sched_yield` while an
/// in-ring runnable sibling is queued (`head_needs_host == false`), and an
/// eligible second slot (`THIEF`) legally steals that sibling via production
/// `ZoneTables::steal` before `preempt_record`'s `switch_in_full`.
/// `preempt_record` discards the fresh home record and returns
/// `Requeue::Refused`; `yield_queued` must keep the caller running
/// (`CompletionRoute::Served`, `x0 = 0`, no leaked home record) rather than
/// missing `slot.current() == Some(record)` and claiming `Switched` without a
/// receipt, while `THIEF` holds legal `OnCpu` ownership of the stolen sibling.
#[test]
fn host_loaded_sched_yield_stolen_head_race_keeps_caller_without_invalid_completion() {
    use crate::sched::ThreadCpu;

    struct StealingCpu<'a> {
        inner: FakeCpu,
        zone: &'a ZoneTables,
        thief: SlotId,
        steal_once: Option<carrick_el1_abi::RecordId>,
    }

    impl ThreadCpu for StealingCpu<'_> {
        fn save(&mut self, frame: &TrapFrame, ctx: &mut Aarch64ParkedContext) {
            self.inner.save(frame, ctx);
            if let Some(target) = self.steal_once.take() {
                let passes = carrick_sched_core::OwedPasses::new();
                // Real concurrent work-stealing by an eligible sibling vCPU
                // (`THIEF`) right before `switch_in_full` locks `SLOT`.
                let stolen = self.zone.steal(self.thief, &passes).expect(
                    "eligible THIEF slot must legally steal queued sibling via ZoneTables::steal",
                );
                assert_eq!(
                    stolen.record(),
                    target,
                    "THIEF must steal the exact sibling queued on SLOT"
                );
            }
        }
        fn load(&mut self, frame: &mut TrapFrame, ctx: &Aarch64ParkedContext) {
            self.inner.load(frame, ctx);
        }
        fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
            self.inner.publish_user_sp(sp);
        }
        fn set_translation(&mut self, ttbr0: u64, ttbr1: u64) {
            self.inner.set_translation(ttbr0, ttbr1);
        }
        fn live_ttbr0(&self) -> Option<u64> {
            self.inner.live_ttbr0()
        }
        fn invalidate_asid(&mut self, ttbr0: u64) {
            self.inner.invalidate_asid(ttbr0);
        }
        fn now(&self) -> u64 {
            self.inner.now()
        }
        fn freq(&self) -> u64 {
            self.inner.freq()
        }
        fn set_timer(&mut self, cval: Option<u64>) {
            self.inner.set_timer(cval);
        }
        fn send_sgi(&mut self, sgi1r: u64) {
            self.inner.send_sgi(sgi1r);
        }
        fn ack_irq(&mut self) -> u32 {
            self.inner.ack_irq()
        }
        fn end_irq(&mut self, intid: u32) {
            self.inner.end_irq(intid);
        }
        fn wait_for_interrupt(&mut self) {
            self.inner.wait_for_interrupt();
        }
        fn spin(&mut self) {
            self.inner.spin();
        }
        fn own_sgi_target(&self) -> u64 {
            self.inner.own_sgi_target()
        }
    }

    const SYS_SCHED_YIELD: usize = 124;
    const THIEF_IDX: usize = 2;
    const THIEF: SlotId = SlotId::new(THIEF_IDX as u8);
    let w = World::new(LifecycleHatches::ON);
    let passes = carrick_sched_core::OwedPasses::new();
    // Publish a second live in-guest vCPU slot (`THIEF`) running the same MM
    // so `ZoneTables::steal(THIEF, ...)` can legally take the queued sibling.
    w.zone.drive(THIEF, u64::from(THIEF.raw()) + 1, &passes);
    w.zone.publish_slot(THIEF, MM, None, 0, &passes);
    let thief_slot = ExecutionSlot::zone(THIEF);
    w.zone.occupancy.vacate_any(thief_slot);
    assert!(w.zone.occupancy.replace(thief_slot, 0, MM));
    w.zone.enter_guest(THIEF);
    assert_eq!(w.zone.installed_space(THIEF), MM);
    assert_eq!(w.zone.slot(THIEF).current(), None);

    w.zone.enter_guest(SLOT);
    let runnable_sibling = w
        .zone
        .alloc_record(ThreadIdentity {
            tid: u64::from(CHILD_TID),
            generation: 99,
            mm: MM,
            serial: CHILD_SERIAL,
            file_table: 5,
            affinity: (1u64 << SLOT_IDX) | (1u64 << THIEF_IDX),
            ..Default::default()
        })
        .unwrap();
    assert!(
        w.zone
            .requeue_preempted(SLOT, runnable_sibling, &passes)
            .is_queued()
    );
    assert!(!w.zone.head_needs_host(SLOT));
    assert_eq!(w.zone.slot(SLOT).current(), None);

    let mut cpu = StealingCpu {
        inner: w.cpu,
        zone: &w.zone,
        thief: THIEF,
        steal_once: Some(runnable_sibling),
    };
    let mut frame = TrapFrame {
        elr: CLONE_PC,
        slot: SLOT_IDX as u64,
        esr: 0x5600_0000,
        ..TrapFrame::default()
    };
    frame.x[0] = 0xbaad_f00d_dead_beef;
    frame.x[8] = SYS_SCHED_YIELD as u64;
    let source = BornInZoneSource {
        zone: &w.zone,
        slot: SLOT,
    };
    let route = crate::dispatch::dispatch_syscall_with_native::<_, _, _, _, Aarch64ParkedContext>(
        &mut frame,
        &w.counters,
        &w.tasks,
        &[],
        &[],
        &[],
        &[],
        &InotifyNameCache::new(),
        Some(Zone {
            tables: &w.zone,
            cpu: &mut cpu,
            user: &HardwareUserWord,
        }),
        None,
        Some(&*w.venue),
        None,
        Some(source),
        None,
        |_| core::ptr::null_mut(),
    );
    assert_eq!(
        route,
        CompletionRoute::Served,
        "stolen-head race during host-loaded sched_yield must keep caller running, never switch without a receipt"
    );
    assert_eq!(frame.x[0], 0);
    assert_eq!(w.zone.slot(SLOT).current(), None);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
    assert_eq!(
        w.zone.slot(SLOT).host_record(),
        None,
        "discarded fresh home record must not linger on SLOT"
    );
    assert_eq!(
        w.zone.slot(THIEF).current(),
        Some(runnable_sibling),
        "THIEF must hold current ownership of the stolen sibling"
    );
    assert!(
        matches!(
            w.zone.record(runnable_sibling).claim(),
            carrick_sched_core::Claim::OnCpu { slot, .. } if slot == THIEF
        ),
        "stolen sibling must be OnCpu on THIEF, got {:?}",
        w.zone.record(runnable_sibling).claim()
    );
}

#[test]
fn clone_serves_libc_and_go_thread_flag_sets_and_queues_the_child() {
    for flags in [GLIBC_FLAGS, MUSL_FLAGS, GO_FLAGS] {
        let mut w = World::new(LifecycleHatches::ON);
        let entry = w.venue.stock(2, CHILD_TID, CHILD_VISIBLE);
        w.venue.leader_slot().init_blocked(BlockedMask(0x1234));
        let parent_word = GuestUserValue::new(0xaaaa_u32);
        let child_word = GuestUserValue::new(0xbbbb_u32);
        let (action, frame) = w.syscall(
            SYS_CLONE,
            &clone_args(flags, parent_word.arg(), child_word.arg()),
        );
        assert_eq!(action, Action::Served, "flags {flags:#x}");
        assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE));
        assert_eq!(w.served(SYS_CLONE), 1);
        assert_eq!(w.forwarded(SYS_CLONE), 0);
        let libc = flags & CLONE_PARENT_SETTID != 0;
        assert_eq!(parent_word.get(), if libc { CHILD_VISIBLE } else { 0xaaaa });
        // No CLONE_CHILD_SETTID in any of these sets: the child word is
        // only the CLEARTID target.
        assert_eq!(child_word.get(), 0xbbbb);

        // Born, with the mask captured at the claim; one more live thread.
        let page = w.page();
        assert_eq!(
            page.state(2).unwrap(),
            (entry.generation(), EntryState::Born)
        );
        let clear = if libc { child_word.arg() } else { 0 };
        assert_eq!(
            page.born_record(entry),
            Some(BornRecord {
                caller_task: PARENT_TID,
                caller_serial: PARENT_TID + 1000,
                clone_flags: flags,
                clear_child_tid: clear,
                blocked: BlockedMask(0x1234),
            })
        );
        assert_eq!(page.live(), 2);
        let child_slot = w.venue.child_slot(2);
        assert_eq!(child_slot.entry(), Some(entry));
        assert_eq!(child_slot.blocked(), BlockedMask(0x1234));
        assert_eq!(child_slot.clear_child_tid(), clear);
        assert!(child_slot.read_altstack().is_disabled());
        assert_eq!(child_slot.robust_list(), (0, 0));

        // Queued on this vCPU with the parent's frame: clone returns 0 on
        // its own stack and TLS, and gettid names the child.
        assert_eq!(w.zone.slot(SLOT).queued(), 1);
        let record = w.zone.runnable_head(SLOT).expect("child queued");
        let rec = w.zone.record(record);
        assert_eq!(rec.identity().tid, u64::from(CHILD_TID));
        assert_eq!(rec.identity().serial, CHILD_SERIAL + 2);
        assert_eq!(rec.identity().mm, MM);
        assert_eq!(rec.identity().file_table, 5);
        assert_eq!(rec.home(), None);
        // SAFETY: queued, owned by this vCPU; the test only reads.
        let ctx = unsafe { *rec.ctx_mut() };
        let ctx = ctx.native;
        assert_eq!(ctx.x[0], 0);
        assert_eq!(&ctx.x[1..5], &frame.x[1..5]);
        assert_eq!(ctx.pc, CLONE_PC);
        assert_eq!(ctx.sp_el0, CHILD_STACK);
        let settls = flags & CLONE_SETTLS != 0;
        assert_eq!(ctx.tpidr_el0, if settls { CHILD_TLS } else { 0x1111_0000 });
        assert_eq!(ctx.contextidr_el1, PARENT_TID);
        assert_eq!(w.venue.child_slot(2).visible_tid(), Some(CHILD_VISIBLE));
        assert_eq!(
            ctx.tpidrro_el0,
            (PARENT_TID << 32) | u64::from(CHILD_VISIBLE)
        );
        assert_eq!(ctx.v[3], 0xfeed);
    }
}

#[test]
fn clone_forwards_every_other_flag_set_without_effects() {
    let fork = 0x11; // SIGCHLD
    let cases = [
        fork,
        CLONE_VM | 0x4000 | fork,                  // vfork, no process venue
        GLIBC_FLAGS | 0x8000,                      // CLONE_PARENT
        GLIBC_FLAGS | fork,                        // an exit signal
        GLIBC_FLAGS & !CLONE_SYSVSEM,              // not a libc set
        GLIBC_FLAGS | 0x1000,                      // CLONE_PIDFD
        GLIBC_FLAGS | 0x0200_0000,                 // CLONE_UNTRACED
        GLIBC_FLAGS | CLONE_CHILD_SETTID | 0x2000, // CLONE_PTRACE
    ];
    for flags in cases {
        let mut w = World::new(LifecycleHatches::ON);
        let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
        let word = GuestUserValue::new(0xaaaa_u32);
        let args = clone_args(flags, word.arg(), word.arg());
        let (action, frame) = w.syscall(SYS_CLONE, &args);
        assert_eq!(action, Action::Forward, "flags {flags:#x}");
        assert_eq!(&frame.x[..5], &args, "forwarding cannot consume arguments");
        assert_eq!(word.get(), 0xaaaa);
        assert_eq!(
            w.page().state(0).unwrap(),
            (entry.generation(), EntryState::Reserved)
        );
        assert_eq!(w.page().live(), 1);
        assert_eq!(w.zone.slot(SLOT).queued(), 0);
        assert_eq!(w.forwarded(SYS_CLONE), 1);
    }
    // A child on the parent's stack keeps its family fallback; unported clone3
    // is refused by the unconfigured strict aperture.
    let mut w = World::new(LifecycleHatches::ON);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let (action, _) = w.syscall(SYS_CLONE, &[GLIBC_FLAGS, 0, 0, 0, 0]);
    assert_eq!(action, Action::Forward);
    let (action, frame) = w.syscall(435, &[0x1000, 88]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, -38);
    assert_eq!(w.counters.refused[435].load(Ordering::Relaxed), 1);
    assert_eq!(w.page().state(0).unwrap().1, EntryState::Reserved);
}

#[test]
fn clone_closed_gate_returns_eagain_and_threads_hatch_forwards() {
    let run = |w: &mut World, expected: Action| {
        let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
        let word = GuestUserValue::new(0xaaaa_u32);
        let (action, frame) =
            w.syscall(SYS_CLONE, &clone_args(GLIBC_FLAGS, word.arg(), word.arg()));
        assert_eq!(action, expected);
        if expected == Action::Served {
            assert_eq!(frame.x[0] as i64, -11);
        }
        assert_eq!(word.get(), 0xaaaa);
        assert_eq!(
            w.page().state(0).unwrap(),
            (entry.generation(), EntryState::Reserved)
        );
        assert_eq!(w.page().claimed_count(), 0);
        assert_eq!(w.zone.slot(SLOT).queued(), 0);
    };
    // A terminal close never reopens: the dying process's clone is refused.
    // `ForkClosing` and `AwaitingExecBinding` reopen; they are contention
    // (`clone_on_a_reopening_gate_is_not_now_then_served`).
    let mut w = World::new(LifecycleHatches::ON);
    w.page().close();
    run(&mut w, Action::Served);
    // CARRICK_EL1_THREADS=0.
    let mut w = World::new(LifecycleHatches {
        threads: false,
        sigmask: true,
    });
    run(&mut w, Action::Forward);
}

/// #3931: a gate another owner holds only for a moment (a host fork, exec or
/// tracer transaction, `ForkClosing`; an exec successor not yet bound,
/// `AwaitingExecBinding`) is contention, never `EAGAIN`. On a host-stocked
/// page the clone goes to the host's clone admission, which is the holder's
/// own queue, with no effect in ring (no tid output, no claim, nothing
/// queued, no decline). Once the holder reopens the gate, the same clone is
/// served in ring: Busy once, then success.
#[test]
fn clone_on_a_reopening_gate_is_not_now_then_served() {
    let declines = |w: &World| -> u64 {
        w.counters
            .lifecycle_declines
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum()
    };
    let hold = |w: &World, gate: carrick_el1_abi::GateState| {
        w.page().close_for_fork().unwrap();
        if gate == carrick_el1_abi::GateState::AwaitingExecBinding {
            w.page().await_exec_binding().unwrap();
        }
        assert_eq!(w.page().gate(), gate);
    };
    let release = |w: &World, gate: carrick_el1_abi::GateState| {
        if gate == carrick_el1_abi::GateState::AwaitingExecBinding {
            w.page().reopen_after_exec_binding().unwrap();
        } else {
            w.page().reopen_after_fork().unwrap();
        }
        assert_eq!(w.page().gate(), carrick_el1_abi::GateState::Open);
    };
    for gate in [
        carrick_el1_abi::GateState::ForkClosing,
        carrick_el1_abi::GateState::AwaitingExecBinding,
    ] {
        for flags in [GLIBC_FLAGS, MUSL_FLAGS, GO_FLAGS] {
            let mut w = World::new(LifecycleHatches::ON);
            let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
            hold(&w, gate);
            let word = GuestUserValue::new(0xaaaa_u32);
            let (action, frame) = w.syscall(SYS_CLONE, &clone_args(flags, word.arg(), word.arg()));
            assert_eq!(action, Action::Forward, "{gate:?} {flags:#x}: not now");
            assert_ne!(frame.x[0] as i64, -11, "{gate:?} {flags:#x}: never EAGAIN");
            assert_eq!(word.get(), 0xaaaa, "{gate:?} {flags:#x}: no tid output");
            assert_eq!(
                w.page().state(0).unwrap(),
                (entry.generation(), EntryState::Reserved),
                "{gate:?} {flags:#x}: the identity stays stocked"
            );
            assert_eq!(w.page().claimed_count(), 0);
            assert_eq!(w.page().live(), 1);
            assert_eq!(w.zone.slot(SLOT).queued(), 0, "{gate:?} {flags:#x}");
            assert_eq!(w.page().gate(), gate, "the holder keeps its gate");
            assert_eq!(declines(&w), 0, "{gate:?} {flags:#x}: not a refusal");

            release(&w, gate);
            let word = GuestUserValue::new(0xaaaa_u32);
            let (action, frame) = w.syscall(SYS_CLONE, &clone_args(flags, word.arg(), word.arg()));
            assert_eq!(action, Action::Served, "{gate:?} {flags:#x}: rerun");
            assert_eq!(
                frame.x[0],
                u64::from(CHILD_VISIBLE),
                "{gate:?} {flags:#x}: the thread is born after the release"
            );
            assert_eq!(w.zone.slot(SLOT).queued(), 1);
            assert_eq!(declines(&w), 0);
        }
    }
}

/// #3352: on a page whose carrier runs only the root's executor, every libc
/// and Go thread clone is served in ring as a counted `EAGAIN` before any
/// output, pool claim or queueing; a non-thread clone still forwards; and the
/// same page restamped `Siblings` serves the thread.
#[test]
fn clone_on_a_root_only_carrier_returns_counted_eagain_before_any_effect() {
    let mut w = World::new(LifecycleHatches::ON);
    w.page()
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::RootOnly);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let refusals = |w: &World| {
        w.counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::CloneNoExecutor as usize]
            .load(Ordering::Relaxed)
    };
    for (round, flags) in [GLIBC_FLAGS, MUSL_FLAGS, GO_FLAGS].into_iter().enumerate() {
        let word = GuestUserValue::new(0xaaaa_u32);
        let (action, frame) = w.syscall(SYS_CLONE, &clone_args(flags, word.arg(), word.arg()));
        assert_eq!(action, Action::Served, "{flags:#x}");
        assert_eq!(frame.x[0] as i64, -11, "{flags:#x}: EAGAIN");
        assert_eq!(refusals(&w), round as u64 + 1, "{flags:#x}: counted once");
        assert_eq!(word.get(), 0xaaaa, "{flags:#x}: no tid output");
        assert_eq!(
            w.page().state(0).unwrap(),
            (entry.generation(), EntryState::Reserved),
            "{flags:#x}: no pool claim"
        );
        assert_eq!(w.page().claimed_count(), 0);
        assert_eq!(w.page().live(), 1);
        assert_eq!(w.zone.slot(SLOT).queued(), 0, "{flags:#x}: nothing queued");
    }
    // A process clone (SIGCHLD) is not a thread: unchanged, it forwards.
    let (action, _) = w.syscall(SYS_CLONE, &[17, 0, 0, 0, 0]);
    assert_eq!(action, Action::Forward);
    assert_eq!(refusals(&w), 3);
    // Restamped by a carrier with siblings, the same page serves the thread.
    w.page()
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
    let word = GuestUserValue::new(0xaaaa_u32);
    let (action, frame) = w.syscall(SYS_CLONE, &clone_args(GLIBC_FLAGS, word.arg(), word.arg()));
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE), "the thread is born");
    assert_eq!(refusals(&w), 3);
    assert_eq!(w.zone.slot(SLOT).queued(), 1);
}

#[test]
fn clone_on_an_unstamped_carrier_returns_counted_eagain_before_any_effect() {
    let mut w = World::new_unstamped(LifecycleHatches::ON);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let word = GuestUserValue::new(0xaaaa_u32);
    let (action, frame) = w.syscall(SYS_CLONE, &clone_args(GLIBC_FLAGS, word.arg(), word.arg()));
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, -11, "unstamped carrier: EAGAIN");
    assert_eq!(
        w.counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::CloneNoExecutor as usize]
            .load(Ordering::Relaxed),
        1,
    );
    assert_eq!(word.get(), 0xaaaa);
    assert_eq!(
        w.page().state(0),
        Some((entry.generation(), EntryState::Reserved))
    );
    assert_eq!(w.page().claimed_count(), 0);
    assert_eq!(w.page().live(), 1);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}

#[test]
fn clone_with_an_empty_pool_forwards() {
    let mut w = World::new(LifecycleHatches::ON);
    let (action, _) = w.syscall(SYS_CLONE, &clone_args(GO_FLAGS, 0, 0));
    assert_eq!(action, Action::Forward);
    assert_eq!(w.page().live(), 1);
}

#[test]
fn clone_on_exhausted_zone_records_returns_the_entry_and_forwards() {
    let mut w = World::new(LifecycleHatches::ON);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let mut taken = Vec::new();
    while let Ok(record) = w.zone.alloc_record(ThreadIdentity::default()) {
        taken.push(record);
    }
    let word = GuestUserValue::new(0xaaaa_u32);
    let args = clone_args(GLIBC_FLAGS, word.arg(), word.arg());
    let (action, _) = w.syscall(SYS_CLONE, &args);
    assert_eq!(action, Action::Forward);
    assert_eq!(word.get(), 0xaaaa, "no tid output before the child exists");
    assert_eq!(
        w.page().state(0).unwrap(),
        (entry.generation(), EntryState::Reserved)
    );
    assert_eq!(w.page().live(), 1);
    // The same identity serves the next clone once a record is free.
    w.zone.free_record(taken.pop().unwrap());
    let (action, frame) = w.syscall(SYS_CLONE, &args);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE));
    assert_eq!(
        w.page().state(0).unwrap(),
        (entry.generation(), EntryState::Born)
    );
}

#[test]
fn clone_tid_copy_faults_restore_the_preimages_and_forward() {
    let flags = GLIBC_FLAGS | CLONE_CHILD_SETTID;
    // An unreadable output word: nothing is claimed or written.
    let mut w = World::new(LifecycleHatches::ON);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let parent_word = GuestUserValue::new(0xaaaa_u32);
    let child_word = GuestUserValue::new(0xbbbb_u32);
    let args = clone_args(flags, parent_word.arg(), child_word.arg());
    let mut frame = TrapFrame::default();
    frame.x[..5].copy_from_slice(&args);
    frame.x[8] = SYS_CLONE as u64;
    let mut user = FaultingUser {
        deny_in: std::vec![child_word.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(serve_directly(&mut w, &mut frame, &mut user), None);
    assert_eq!(w.page().state(0).unwrap().1, EntryState::Reserved);

    // The child copyout faults after the parent's landed: the parent word
    // gets its preimage back, the entry returns to the pool, the record is
    // freed, and the host lane answers the forwarded clone (EFAULT).
    let mut w = World::new(LifecycleHatches::ON);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let mut frame = TrapFrame::default();
    frame.x[..5].copy_from_slice(&args);
    frame.x[8] = SYS_CLONE as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![child_word.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(serve_directly(&mut w, &mut frame, &mut user), None);
    assert_eq!(parent_word.get(), 0xaaaa);
    assert_eq!(child_word.get(), 0xbbbb);
    assert_eq!(&frame.x[..5], &args);
    assert_eq!(
        w.page().state(0).unwrap(),
        (entry.generation(), EntryState::Reserved)
    );
    assert_eq!(w.page().live(), 1);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
    assert_eq!(w.venue.child_slot(0).entry(), None);
    // Every zone record is free again.
    let mut free = 0;
    while w.zone.alloc_record(ThreadIdentity::default()).is_ok() {
        free += 1;
    }
    assert_eq!(free, carrick_sched_core::ZONE_RECORDS - 1);
}

// ---- rt_sigprocmask ----

const SIGUSR1_BIT: u64 = 1 << 9; // signal 10

/// A thread's id is the ring's to answer. Under owed host work the call is
/// rerun, however often work arrives, and the first run without any answers.
#[test]
fn pending_host_work_gettid_reruns_until_the_ring_answers() {
    for scale in [1, 2, 8] {
        let mut w = World::new(LifecycleHatches::ON);
        assert!(w.venue.leader_slot().publish_visible_tid(41));
        for _ in 0..scale {
            w.task().linux.mark_pending_host_work();
            let (action, frame) = w.syscall(SYS_GETTID, &[0xfeed]);
            assert_eq!(action, Action::ServedWithWork);
            assert_eq!(frame.x[0], 0xfeed);
            assert_eq!(
                frame.syscall_position.get(),
                Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
            );
            assert_eq!(
                w.task().linux.take_served_boundary(),
                Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: 0xfeed })
            );
            assert!(w.task().linux.take_host_work_doorbell().is_some());
        }
        assert_eq!(w.served(SYS_GETTID), 0);
        let (action, frame) = w.syscall(SYS_GETTID, &[0xfeed]);
        assert_eq!((action, frame.x[0]), (Action::Served, 41));
        assert_eq!(w.served(SYS_GETTID), 1);
        assert_eq!(w.forwarded(SYS_GETTID), 0);
    }
}

#[test]
fn lifecycle_setup_completes_once_before_pending_host_work() {
    for nr in [SYS_RT_SIGPROCMASK, SYS_SIGALTSTACK, SYS_SET_ROBUST_LIST] {
        let mut w = World::new(LifecycleHatches::ON);
        w.task().linux.mark_pending_host_work();
        let args: &[u64] = match nr {
            SYS_RT_SIGPROCMASK => &[0, 0, 0, 8],
            SYS_SIGALTSTACK => &[0, 0],
            _ => &[0x1234, 24],
        };
        let (action, _) = w.syscall(nr, args);
        assert_eq!(action, Action::ServedWithWork, "syscall {nr}");
        assert_eq!(w.served(nr), 1);
        assert_eq!(w.forwarded(nr), 0);
    }
}

#[test]
fn sigprocmask_unblocking_a_pending_signal_serves_with_work() {
    let mut w = World::new(LifecycleHatches::ON);
    let slot = w.venue.leader_slot();
    slot.init_blocked(BlockedMask(SIGUSR1_BIT | 1));
    // A sender posted SIGUSR1 and saw it blocked: it left it pending.
    let seen = w
        .venue
        .leader_slot()
        .carrier_pending()
        .post_then_read_blocked(PendingSignals(SIGUSR1_BIT), slot);
    assert_ne!(seen.0 & SIGUSR1_BIT, 0);
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(0_u64);
    let (action, frame) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_UNBLOCK, set.arg(), old.arg(), 8]);
    assert_eq!(action, Action::ServedWithWork);
    assert_eq!(frame.x[0], 0);
    assert_eq!(old.get(), SIGUSR1_BIT | 1);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(1));
    assert_eq!(w.task().linux.served_word(), 1);
    assert_eq!(w.served(SYS_RT_SIGPROCMASK), 1);
}

#[test]
fn sigprocmask_unblocking_a_process_pending_signal_serves_with_work() {
    let mut w = World::new(LifecycleHatches::ON);
    let slot = w.venue.leader_slot();
    slot.init_blocked(BlockedMask(SIGUSR1_BIT | 1));
    // A sender posted SIGUSR1 and saw it blocked: it left it pending.
    let seen = w
        .venue
        .page
        .pending()
        .post_then_read_blocked(PendingSignals(SIGUSR1_BIT), slot);
    assert_ne!(seen.0 & SIGUSR1_BIT, 0);
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(0_u64);
    let (action, frame) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_UNBLOCK, set.arg(), old.arg(), 8]);
    assert_eq!(action, Action::ServedWithWork);
    assert_eq!(frame.x[0], 0);
    assert_eq!(old.get(), SIGUSR1_BIT | 1);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(1));
    assert_eq!(w.task().linux.served_word(), 1);
    assert_eq!(w.served(SYS_RT_SIGPROCMASK), 1);
}

#[test]
fn sigprocmask_serves_block_setmask_and_query() {
    let mut w = World::new(LifecycleHatches::ON);
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(u64::MAX);
    let (action, _) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_BLOCK, set.arg(), old.arg(), 8]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), 0);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(SIGUSR1_BIT));
    // SIGKILL and SIGSTOP never enter a mask.
    let all = GuestUserValue::new(u64::MAX);
    let (action, _) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_SETMASK, all.arg(), 0, 8]);
    assert_eq!(action, Action::Served);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(!UNBLOCKABLE));
    // A query ignores `how`, as the host lane does.
    let (action, frame) = w.syscall(SYS_RT_SIGPROCMASK, &[99, 0, old.arg(), 8]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], 0);
    assert_eq!(old.get(), !UNBLOCKABLE);
    // Blocking a pending signal re-targets it: the host must look.
    let mut w = World::new(LifecycleHatches::ON);
    let _ = w
        .venue
        .leader_slot()
        .carrier_pending()
        .post_then_read_blocked(PendingSignals(SIGUSR1_BIT), w.venue.leader_slot());
    let (action, _) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_BLOCK, set.arg(), 0, 8]);
    assert_eq!(action, Action::ServedWithWork);
}

/// sigprocmask(2): an oldset EFAULT is reported after the new mask is
/// installed. The return fault cannot roll back the caller's mask.
#[test]
fn sigprocmask_oldset_fault_keeps_new_mask() {
    let mut w = World::new(LifecycleHatches::ON);
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(0x55_u64);
    let mut frame = TrapFrame::default();
    frame.x[..4].copy_from_slice(&[SIG_BLOCK, set.arg(), old.arg(), 8]);
    frame.x[8] = SYS_RT_SIGPROCMASK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![old.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(old.get(), 0x55);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(SIGUSR1_BIT));
}

/// sigprocmask(2): the oldset fault does not suppress work newly owed by
/// unblocking an already pending signal.
#[test]
fn sigprocmask_oldset_fault_preserves_pending_signal_work() {
    let mut w = World::new(LifecycleHatches::ON);
    let slot = w.venue.leader_slot();
    slot.init_blocked(BlockedMask(SIGUSR1_BIT));
    let seen = slot
        .carrier_pending()
        .post_then_read_blocked(PendingSignals(SIGUSR1_BIT), slot);
    assert_ne!(seen.0 & SIGUSR1_BIT, 0);
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(0x55_u64);
    let mut frame = TrapFrame::default();
    frame.x[..4].copy_from_slice(&[SIG_UNBLOCK, set.arg(), old.arg(), 8]);
    frame.x[8] = SYS_RT_SIGPROCMASK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![old.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::ServedWithWork)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(0));
}

#[test]
fn sigprocmask_serves_errors_aliases_and_refuses_closed_services() {
    let mut set = GuestUserValue::new(SIGUSR1_BIT);
    let old = GuestUserValue::new(0x55_u64);
    let cases: [(LifecycleHatches, [u64; 4], bool); 5] = [
        (
            LifecycleHatches::ON,
            [SIG_BLOCK, set.arg(), old.arg(), 16],
            false,
        ),
        (
            LifecycleHatches::ON,
            [SIG_BLOCK, set.arg(), set.arg(), 8],
            false,
        ),
        (LifecycleHatches::ON, [7, set.arg(), old.arg(), 8], false),
        (
            LifecycleHatches {
                threads: true,
                sigmask: false,
            },
            [SIG_BLOCK, set.arg(), old.arg(), 8],
            false,
        ),
        (
            LifecycleHatches::ON,
            [SIG_BLOCK, set.arg(), old.arg(), 8],
            true,
        ),
    ];
    for (hatches, args, close) in cases {
        set.set(SIGUSR1_BIT);
        let mut w = World::new(hatches);
        if close {
            w.page().close();
        }
        let (action, frame) = w.syscall(SYS_RT_SIGPROCMASK, &args);
        if hatches.sigmask && !close {
            assert_eq!(action, Action::Served, "{args:x?}");
            assert_eq!(
                frame.x[0] as i64,
                if args[3] != 8 || args[0] == 7 { -22 } else { 0 }
            );
        } else {
            assert_eq!(action, Action::Forward, "{args:x?}");
            assert_eq!(&frame.x[..4], &args);
        }
        assert_eq!(
            w.venue.leader_slot().blocked(),
            BlockedMask(if args[1] == args[2] && action == Action::Served {
                SIGUSR1_BIT
            } else {
                0
            })
        );
        assert_eq!(old.get(), 0x55);
        assert_eq!(
            set.get(),
            if args[1] == args[2] && action == Action::Served {
                0
            } else {
                SIGUSR1_BIT
            }
        );
    }
    // A set EL1 cannot read: the host answers (EFAULT or the fault-in).
    let mut w = World::new(LifecycleHatches::ON);
    let mut frame = TrapFrame::default();
    frame.x[..4].copy_from_slice(&[SIG_BLOCK, set.arg(), old.arg(), 8]);
    frame.x[8] = SYS_RT_SIGPROCMASK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_in: std::vec![set.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(old.get(), 0x55);
}

/// The Dekker pair through the served call: a sender posting a signal and a
/// thread unblocking it never both miss each other.
#[test]
fn sigprocmask_dekker_storm_loses_no_signal() {
    run_sigprocmask_dekker_storm(false);
}

#[test]
fn sigprocmask_process_dekker_storm_loses_no_signal() {
    run_sigprocmask_dekker_storm(true);
}

fn run_sigprocmask_dekker_storm(process: bool) {
    const ROUNDS: usize = 20_000;
    let venue = Venue::new(LifecycleHatches::ON);
    let summary = if process {
        venue.page.pending()
    } else {
        venue.leader_slot().carrier_pending()
    };
    let (start, end) = (Barrier::new(2), Barrier::new(2));
    let (saw_blocked, works) = std::thread::scope(|scope| {
        let sender = scope.spawn(|| {
            let mut saw_blocked = Vec::with_capacity(ROUNDS);
            for _ in 0..ROUNDS {
                venue.leader_slot().init_blocked(BlockedMask(SIGUSR1_BIT));
                start.wait();
                let blocked = if process {
                    summary.replace_from_locked_queue(PendingSignals(SIGUSR1_BIT));
                    venue.leader_slot().blocked_after_pending_publication()
                } else {
                    summary.post_then_read_blocked(PendingSignals(SIGUSR1_BIT), venue.leader_slot())
                };
                saw_blocked.push(blocked.0 & SIGUSR1_BIT != 0);
                end.wait();
                end.wait();
                summary.clear(PendingSignals(SIGUSR1_BIT));
            }
            saw_blocked
        });
        let set = GuestUserValue::new(SIGUSR1_BIT);
        let mut frame = TrapFrame::default();
        let mut works = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            start.wait();
            frame.x[..4].copy_from_slice(&[SIG_UNBLOCK, set.arg(), 0, 8]);
            let thread = LifecycleThread {
                page: &venue.page,
                slot: venue.leader_slot(),
            };
            works.push(
                serve_sigprocmask(
                    frame.x[..6].try_into().unwrap(),
                    thread,
                    &mut FaultingUser::default(),
                )
                .unwrap()
                .unwrap(),
            );
            end.wait();
            end.wait();
        }
        (sender.join().unwrap(), works)
    });
    let lost = saw_blocked
        .iter()
        .zip(&works)
        .filter(|(blocked, work)| **blocked && !**work)
        .count();
    assert_eq!(lost, 0, "a signal left pending with nobody to deliver it");
}

// ---- sigaltstack / set_robust_list ----

/// arm64 `stack_t`: `ss_sp`, `ss_flags` + 4 bytes of pad, `ss_size`.
fn stack_t(sp: u64, flags: u32, size: u64) -> [u8; 24] {
    let mut bytes = [0u8; 24];
    let (sp_bytes, rest) = bytes.split_at_mut(8);
    let (flag_bytes, size_bytes) = rest.split_at_mut(8);
    sp_bytes.copy_from_slice(&sp.to_le_bytes());
    flag_bytes[..4].copy_from_slice(&flags.to_le_bytes());
    size_bytes.copy_from_slice(&size.to_le_bytes());
    bytes
}

#[test]
fn sigaltstack_serves_off_the_alternate_stack() {
    let mut w = World::new(LifecycleHatches::ON);
    let old = GuestUserValue::new([0xffu8; 24]);
    // Query: none installed.
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), stack_t(0, SS_DISABLE, 0));
    // Install.
    let new = GuestUserValue::new(stack_t(0x10_0000, 0, 0x4000));
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[new.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(
        w.venue.leader_slot().read_altstack(),
        AltStack {
            sp: 0x10_0000,
            size: 0x4000,
            flags: 0
        }
    );
    // Query from the thread's own stack.
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), stack_t(0x10_0000, 0, 0x4000));
    // Running on it (a handler): the retained slot reports SS_ONSTACK and
    // refuses replacement with EPERM.
    w.cpu.regs.sp_el0 = 0x10_2000;
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), stack_t(0x10_0000, 1, 0x4000));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[new.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, -1);
    for change in [
        stack_t(0x20_0000, 0, 0x4000),
        stack_t(0x20_0000, 1, 1024),
        stack_t(0x20_0000, 0, 1024),
        stack_t(0, SS_DISABLE, 0),
    ] {
        let change = GuestUserValue::new(change);
        let bad_old = GuestUserValue::new([0x55u8; 24]);
        let mut frame = TrapFrame::default();
        frame.x[..2].copy_from_slice(&[change.arg(), bad_old.arg()]);
        frame.x[8] = SYS_SIGALTSTACK as u64;
        frame.slot = SLOT_IDX as u64;
        let mut user = FaultingUser {
            deny_out: std::vec![bad_old.arg()],
            ..FaultingUser::default()
        };
        assert_eq!(
            serve_directly(&mut w, &mut frame, &mut user),
            Some(Action::Served)
        );
        assert_eq!(
            frame.x[0] as i64, -1,
            "active stack change precedes flags, size and output fault"
        );
        assert_eq!(bad_old.get(), [0x55u8; 24]);
    }
    // On the active alternate stack, an unreadable ss pointer faults with
    // EFAULT (-14) before the on-stack EPERM (-1) check.
    w.cpu.regs.sp_el0 = 0x10_2000;
    let bad_in = GuestUserValue::new(stack_t(0x20_0000, 0, 0x4000));
    let mut frame = TrapFrame::default();
    frame.x[..2].copy_from_slice(&[bad_in.arg(), 0]);
    frame.x[8] = SYS_SIGALTSTACK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_in: std::vec![bad_in.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(
        frame.x[0] as i64, -14,
        "input copy-in precedes active-stack EPERM"
    );
    w.cpu.regs.sp_el0 = 0x2222_0000;
    // Linux error numbers stay in ring.
    for (bad, errno) in [
        (stack_t(0x20_0000, 0, 1024), -12),
        (stack_t(0x20_0000, 4, 0x4000), -22),
        (stack_t(0x20_0000, 4, 1024), -22),
    ] {
        let bad = GuestUserValue::new(bad);
        let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[bad.arg(), 0]);
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0] as i64, errno);
    }
    let invalid = GuestUserValue::new(stack_t(0x20_0000, 4, 1024));
    let bad_old = GuestUserValue::new([0x55u8; 24]);
    let mut frame = TrapFrame::default();
    frame.x[..2].copy_from_slice(&[invalid.arg(), bad_old.arg()]);
    frame.x[8] = SYS_SIGALTSTACK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![bad_old.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -22);
    assert_eq!(bad_old.get(), [0x55u8; 24]);
    for (ss, old_ss, deny_in, deny_out) in
        [(new.arg(), 0, true, false), (0, bad_old.arg(), false, true)]
    {
        let mut frame = TrapFrame::default();
        frame.x[..2].copy_from_slice(&[ss, old_ss]);
        frame.x[8] = SYS_SIGALTSTACK as u64;
        frame.slot = SLOT_IDX as u64;
        let mut user = FaultingUser {
            deny_in: if deny_in { std::vec![ss] } else { Vec::new() },
            deny_out: if deny_out {
                std::vec![old_ss]
            } else {
                Vec::new()
            },
        };
        assert_eq!(
            serve_directly(&mut w, &mut frame, &mut user),
            Some(Action::Served)
        );
        assert_eq!(frame.x[0] as i64, -14);
    }
    let alias = GuestUserValue::new(stack_t(0x30_0000, 0, 0x4000));
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[alias.arg(), alias.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(alias.get(), stack_t(0x10_0000, 0, 0x4000));
    assert_eq!(w.venue.leader_slot().read_altstack().sp, 0x30_0000);
    // Disable, returning the old one.
    let off = GuestUserValue::new(stack_t(0, SS_DISABLE, 1024));
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[off.arg(), old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), stack_t(0x30_0000, 0, 0x4000));
    assert!(w.venue.leader_slot().read_altstack().is_disabled());
    let autodisarm = GuestUserValue::new(stack_t(
        0x40_0000,
        carrick_syscall_abi::LINUX_SS_AUTODISARM as u32,
        0x4000,
    ));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[autodisarm.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], 0);
    assert_eq!(
        w.venue.leader_slot().read_altstack().flags,
        carrick_syscall_abi::LINUX_SS_AUTODISARM as u32
    );
    let (action, _) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(old.get(), autodisarm.get());
    assert_eq!(w.served(SYS_SIGALTSTACK), 12);
}

/// sigaltstack(2): native Linux commits a valid replacement (including
/// SS_DISABLE) before copying old_ss out, so a faulting old_ss returns EFAULT
/// while retaining the new stack state; when executing on the active alternate
/// stack, ss copy-in precedes the on-stack EPERM check.
#[test]
fn sigaltstack_old_fault_keeps_replacement_and_onstack_fault_precedes_eperm() {
    let mut w = World::new(LifecycleHatches::ON);
    let first = GuestUserValue::new(stack_t(0x10_0000, 0, 0x4000));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[first.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert_eq!(
        w.venue.leader_slot().read_altstack(),
        AltStack {
            sp: 0x10_0000,
            size: 0x4000,
            flags: 0,
        }
    );

    // Valid replacement with faulting old_ss: returns EFAULT (-14) and keeps
    // the second stack committed.
    let second = GuestUserValue::new(stack_t(0x20_0000, 0, 0x4000));
    let bad_old = GuestUserValue::new([0x55u8; 24]);
    let mut frame = TrapFrame::default();
    frame.x[..2].copy_from_slice(&[second.arg(), bad_old.arg()]);
    frame.x[8] = SYS_SIGALTSTACK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![bad_old.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(bad_old.get(), [0x55u8; 24]);
    assert_eq!(
        w.venue.leader_slot().read_altstack(),
        AltStack {
            sp: 0x20_0000,
            size: 0x4000,
            flags: 0,
        }
    );

    // Aliased ss == old_ss: writes captured previous stack to old_ss and
    // commits the replacement.
    let alias = GuestUserValue::new(stack_t(0x30_0000, 0, 0x4000));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[alias.arg(), alias.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert_eq!(alias.get(), stack_t(0x20_0000, 0, 0x4000));
    assert_eq!(
        w.venue.leader_slot().read_altstack(),
        AltStack {
            sp: 0x30_0000,
            size: 0x4000,
            flags: 0,
        }
    );

    // While on the active alternate stack, an unreadable ss faults with EFAULT
    // (-14) before the on-stack EPERM (-1) check, and leaves the active stack
    // untouched.
    w.cpu.regs.sp_el0 = 0x30_2000;
    let bad_in = GuestUserValue::new(stack_t(0x40_0000, 0, 0x4000));
    let mut frame = TrapFrame::default();
    frame.x[..2].copy_from_slice(&[bad_in.arg(), 0]);
    frame.x[8] = SYS_SIGALTSTACK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_in: std::vec![bad_in.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(
        w.venue.leader_slot().read_altstack(),
        AltStack {
            sp: 0x30_0000,
            size: 0x4000,
            flags: 0,
        }
    );

    // Off-stack SS_DISABLE with faulting old_ss: returns EFAULT (-14) and
    // commits the disabled stack state.
    w.cpu.regs.sp_el0 = 0x2222_0000;
    let disable = GuestUserValue::new(stack_t(0, SS_DISABLE, 0));
    let mut frame = TrapFrame::default();
    frame.x[..2].copy_from_slice(&[disable.arg(), bad_old.arg()]);
    frame.x[8] = SYS_SIGALTSTACK as u64;
    frame.slot = SLOT_IDX as u64;
    let mut user = FaultingUser {
        deny_out: std::vec![bad_old.arg()],
        ..FaultingUser::default()
    };
    assert_eq!(
        serve_directly(&mut w, &mut frame, &mut user),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(bad_old.get(), [0x55u8; 24]);
    assert!(w.venue.leader_slot().read_altstack().is_disabled());
}

/// sigaltstack(2), LTP sigaltstack02: arm64 requires 5120 bytes and returns
/// ENOMEM one byte below the UAPI minimum.
#[test]
fn arm_sigaltstack_minimum_is_5120() {
    let mut w = World::new(LifecycleHatches::ON);
    for (size, expected) in [(5119, -12), (5120, 0)] {
        let stack = GuestUserValue::new(stack_t(0x10_0000, 0, size));
        let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[stack.arg(), 0]);
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0] as i64, expected, "size={size}");
    }
    assert_eq!(w.venue.leader_slot().read_altstack().size, 5120);
}

/// sigaltstack(2): Linux treats input SS_ONSTACK as zero, accepts
/// SS_DISABLE with SS_AUTODISARM, and rejects unknown bits.
#[test]
fn arm_sigaltstack_accepts_reported_and_disable_autodisarm_flags() {
    let mut w = World::new(LifecycleHatches::ON);
    let onstack = GuestUserValue::new(stack_t(0x10_0000, 1, 5120));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[onstack.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert_eq!(w.venue.leader_slot().read_altstack().flags, 0);
    let disabled = GuestUserValue::new(stack_t(
        0,
        SS_DISABLE | carrick_syscall_abi::LINUX_SS_AUTODISARM as u32,
        0,
    ));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[disabled.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert!(w.venue.leader_slot().read_altstack().is_disabled());
    let invalid = GuestUserValue::new(stack_t(0, SS_DISABLE | 0x8, 0));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[invalid.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, -22);
    assert!(w.venue.leader_slot().read_altstack().is_disabled());
    let contradictory = GuestUserValue::new(stack_t(0, SS_DISABLE | SS_ONSTACK, 0));
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[contradictory.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, -22);
    assert!(w.venue.leader_slot().read_altstack().is_disabled());
}

/// sigaltstack(2): the downward-growing stack includes its initial top SP,
/// while its base is already below the active stack.
#[test]
fn arm_sigaltstack_onstack_boundaries_use_open_base_closed_top() {
    let mut w = World::new(LifecycleHatches::ON);
    let stack = GuestUserValue::new(stack_t(0x10_0000, 0, 5120));
    let old = GuestUserValue::new([0u8; 24]);
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[stack.arg(), 0]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    w.cpu.regs.sp_el0 = 0x10_0000;
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert_eq!(old.get(), stack_t(0x10_0000, 0, 5120));
    w.cpu.regs.sp_el0 = 0x10_0000 + 5120;
    let (action, frame) = w.syscall(SYS_SIGALTSTACK, &[0, old.arg()]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0] as i64, 0);
    assert_eq!(old.get(), stack_t(0x10_0000, 1, 5120));
}

#[test]
fn set_robust_list_stores_the_head_or_returns_einval() {
    let mut w = World::new(LifecycleHatches::ON);
    let (action, frame) = w.syscall(SYS_SET_ROBUST_LIST, &[0x9000, 24]);
    assert_eq!(action, Action::Served);
    assert_eq!(frame.x[0], 0);
    assert_eq!(w.venue.leader_slot().robust_list(), (0x9000, 24));
    // A wrong length is EINVAL from the shared body, served here, with the
    // stored head untouched.
    for len in [0, 23, 25, u64::MAX] {
        let (action, frame) = w.syscall(SYS_SET_ROBUST_LIST, &[0xa000, len]);
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0] as i64, -22);
        assert_eq!(w.venue.leader_slot().robust_list(), (0x9000, 24));
    }
    assert_eq!(w.served(SYS_SET_ROBUST_LIST), 5);
    let mut w = World::new(LifecycleHatches {
        threads: true,
        sigmask: false,
    });
    let (action, _) = w.syscall(SYS_SET_ROBUST_LIST, &[0x9000, 24]);
    assert_eq!(action, Action::Forward);
    let (action, _) = w.syscall(SYS_SET_ROBUST_LIST, &[0x9000, 23]);
    assert_eq!(action, Action::Forward);
    assert_eq!(w.venue.leader_slot().robust_list(), (0, 0));
}

#[test]
fn host_only_setup_sigprocmask_declines_to_host() {
    let mut w = World::new(LifecycleHatches::ON);
    w.page().decline_to_host();
    let set = GuestUserValue::new(SIGUSR1_BIT);
    let (action, _) = w.syscall(SYS_RT_SIGPROCMASK, &[SIG_BLOCK, set.arg(), 0, 8]);
    assert_eq!(
        action,
        Action::Forward,
        "HostOnly must preserve host signal-mask authority"
    );
    assert_eq!(w.venue.leader_slot().blocked(), BlockedMask(0));
}

#[test]
fn host_only_setup_robust_list_declines_to_host() {
    let mut w = World::new(LifecycleHatches::ON);
    w.page().decline_to_host();
    let (action, _) = w.syscall(SYS_SET_ROBUST_LIST, &[0x9000, 24]);
    assert_eq!(
        action,
        Action::Forward,
        "HostOnly must preserve host registration authority"
    );
    assert_eq!(w.venue.leader_slot().robust_list(), (0, 0));
}

// ---- exit ----

/// The leader clones a glibc thread whose tid word is `word`, then joins
/// it (futex wait on the word): the child is switched in. Returns the
/// running (child's) frame.
fn clone_then_join(w: &mut World, word: &GuestUserValue<u32>) -> TrapFrame {
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let (action, _) = w.syscall(SYS_CLONE, &clone_args(GLIBC_FLAGS, word.arg(), word.arg()));
    assert_eq!(action, Action::Served);
    assert_eq!(word.get(), CHILD_VISIBLE);
    let mut frame = TrapFrame {
        elr: 0x5000,
        ..TrapFrame::default()
    };
    let action = w.join(&mut frame, word, CHILD_VISIBLE);
    assert_eq!(action, Action::Served);
    assert_eq!(
        w.task().execution.task.load(Ordering::Relaxed),
        u64::from(CHILD_TID)
    );
    assert_eq!(frame.elr, CLONE_PC);
    assert_eq!(frame.x[0], 0, "clone returns 0 in the child");
    assert_eq!(w.cpu.regs.sp_el0, CHILD_STACK);
    assert_eq!(w.cpu.regs.tpidr_el0, CHILD_TLS);
    frame
}

#[test]
fn exit_of_a_born_thread_clears_cleartid_wakes_the_joiner_and_runs_it() {
    born_thread_exit_is_served_in_zone(false);
}

/// glibc registers a robust list for every thread. No lane walks it yet, so
/// it is no reason to leave the zone: a ring-born thread has no host lane to
/// leave to (#2109).
#[test]
fn exit_of_a_born_thread_with_a_robust_list_is_served_in_zone() {
    born_thread_exit_is_served_in_zone(true);
}

fn born_thread_exit_is_served_in_zone(robust: bool) {
    let mut w = World::new(LifecycleHatches::ON);
    let word = GuestUserValue::new(0_u32);
    let mut frame = clone_then_join(&mut w, &word);
    if robust {
        w.venue.child_slot(0).set_robust_list(0x9000, 24);
    }
    let action = w.call(&mut frame, SYS_EXIT, &[0]);
    assert_eq!(action, Action::Served);
    assert_eq!(word.get(), 0, "CLEARTID cleared");
    let page = w.page();
    assert_eq!(page.state(0).unwrap().1, EntryState::ExitedInZone);
    assert_eq!(page.live(), 1);
    assert_eq!(w.served(SYS_EXIT), 1);
    assert_eq!(w.forwarded(SYS_EXIT), 0);
    // The joiner resumes after its futex wait, which returned 0.
    assert_eq!(w.task().execution.task.load(Ordering::Relaxed), PARENT_TID);
    assert_eq!(frame.elr, 0x5000);
    assert_eq!(frame.x[0], 0);
    let s = w.zone.slot(SLOT);
    assert_eq!(s.current(), s.host_record());
    assert_eq!(s.queued(), 0);
}

#[test]
fn exit_keeps_a_migrated_host_job_while_the_other_process_exits_in_zone() {
    let mut hosted = World::new(LifecycleHatches::ON);
    let mut peer = World::new(LifecycleHatches::ON);
    let hosted_word = GuestUserValue::new(0_u32);
    let peer_word = GuestUserValue::new(0_u32);
    let mut hosted_frame = clone_then_join(&mut hosted, &hosted_word);
    let mut peer_frame = clone_then_join(&mut peer, &peer_word);
    let entry = hosted.venue.child_slot(0).entry().unwrap();
    hosted.page().publish(entry).unwrap();
    let record = hosted.zone.slot(SLOT).current().unwrap();
    assert_ne!(Some(record), hosted.zone.slot(SLOT).host_record());
    let mut identity = hosted.zone.record(record).identity();
    identity.generation = 2;
    assert_eq!(
        hosted.zone.release_current(
            SLOT,
            record,
            &carrick_sched_core::BoundedSpin(carrick_el1_abi::EL1_GUEST_LOCK_SPINS),
            &carrick_sched_core::OwedPasses::new(),
        ),
        carrick_sched_core::CurrentRelease::Released,
    );
    let record = hosted.zone.alloc_record(identity).unwrap();
    assert!(
        hosted
            .zone
            .requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        hosted
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    hosted.task().execution.generation.store(
        carrick_el1_abi::SnapshotGeneration::from_raw(identity.generation),
        Ordering::Release,
    );
    assert_eq!(hosted.page().live(), 2);
    assert_eq!(peer.page().live(), 2);

    assert_eq!(
        hosted.call(&mut hosted_frame, SYS_EXIT, &[0]),
        Action::Forward
    );
    assert_eq!(
        hosted.page().state(entry.index()).unwrap().1,
        EntryState::Published
    );
    assert_eq!(hosted.page().live(), 2);
    assert_eq!(
        hosted_word.get(),
        CHILD_VISIBLE,
        "host retirement still owns CLEARTID"
    );
    assert_eq!(hosted.zone.slot(SLOT).current(), Some(record));
    assert_eq!(
        hosted.counters.lifecycle_declines
            [carrick_el1_abi::LifecycleDecline::ExitHostAdopted as usize]
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(peer.call(&mut peer_frame, SYS_EXIT, &[0]), Action::Served);
    assert_eq!(peer.page().live(), 1);
    assert_eq!(peer_word.get(), 0);
}

#[test]
fn exit_forwards_unless_a_switched_in_non_last_thread_may_leave() {
    // (label, setup applied after the child is switched in)
    type Setup = fn(&World);
    let cases: [(&str, Setup); 4] = [
        ("last thread (n == 1)", |w| {
            w.page().try_exit().unwrap();
        }),
        ("pending signal", |w| {
            let _ = w
                .page()
                .pending()
                .post_then_read_blocked(PendingSignals(SIGUSR1_BIT), w.venue.child_slot(0));
        }),
        ("gate closing for a fork", |w| {
            w.page().close_for_fork().unwrap();
        }),
        ("host work pending", |w| {
            w.task().linux.mark_pending_host_work();
        }),
    ];
    for (label, setup) in cases {
        let mut w = World::new(LifecycleHatches::ON);
        let word = GuestUserValue::new(0_u32);
        let mut frame = clone_then_join(&mut w, &word);
        setup(&w);
        let live = w.page().live();
        let action = w.call(&mut frame, SYS_EXIT, &[3]);
        assert_eq!(
            action,
            if label == "host work pending" {
                Action::ServedWithWork
            } else {
                Action::Forward
            },
            "{label}"
        );
        assert_eq!(
            w.counters
                .lifecycle_declines
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .sum::<u64>(),
            1,
            "{label}: exactly one decline reason"
        );
        assert_eq!(frame.x[0], 3, "{label}: the host exits with the status");
        assert_eq!(word.get(), CHILD_VISIBLE, "{label}: CLEARTID untouched");
        assert_eq!(w.page().state(0).unwrap().1, EntryState::Born, "{label}");
        assert_eq!(w.page().live(), live, "{label}");
        assert_eq!(
            w.task().execution.task.load(Ordering::Relaxed),
            u64::from(CHILD_TID)
        );
        assert!(w.zone.slot(SLOT).current().is_some(), "{label}");
    }

    // The leader, and a thread its executor loaded, exit on the host.
    let mut w = World::new(LifecycleHatches::ON);
    let (action, _) = w.syscall(SYS_EXIT, &[0]);
    assert_eq!(action, Action::Forward);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let word = GuestUserValue::new(9_u32);
    w.venue
        .child_slot(0)
        .reset_for_birth(BlockedMask(0), word.arg(), entry)
        .unwrap();
    w.page().thread_born().unwrap();
    w.task().set(
        El1TaskId::from_linux_tid(CHILD_TID as i32),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    let (action, _) = w.syscall(SYS_EXIT, &[0]);
    assert_eq!(action, Action::Forward);
    assert_eq!(word.get(), 9);
    assert_eq!(w.page().live(), 2);
}

impl UserCopy for FaultingUser {
    fn copy_in(&mut self, dst: &mut [u8], src: UserVa) -> carrick_core::user_copy::CopyOutcome {
        carrick_core::user_copy::CopyOutcome::from_completed(crate::file::UserCopy::copy_in(
            self,
            dst,
            src.raw(),
        ))
    }
    fn copy_out(&mut self, dst: UserVa, src: &[u8]) -> carrick_core::user_copy::CopyOutcome {
        carrick_core::user_copy::CopyOutcome::from_completed(crate::file::UserCopy::copy_out(
            self,
            dst.raw(),
            src,
        ))
    }
}

#[test]
fn process_native_hooks_require_every_execution_identity_component() {
    struct Probe {
        binding: carrick_el1_abi::ExecutionBinding,
        calls: usize,
    }
    impl ProcessNative<'_> for Probe {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            self.calls += 1;
            LifecycleOutcome::Returned {
                result: SyscallResult::new(43),
                work: false,
            }
        }
        fn wait4(
            &mut self,
            pid: ProcessWaitPid,
            status: UserVa,
            options: LinuxWaitOptions,
            rusage: UserVa,
        ) -> LifecycleOutcome {
            assert_eq!(pid.raw(), -1);
            assert_eq!(status, UserVa::new(0x1000));
            assert_eq!(options, LinuxWaitOptions::WNOHANG);
            assert_eq!(rusage.raw(), 0);
            self.calls += 1;
            LifecycleOutcome::Returned {
                result: SyscallResult::new(44),
                work: false,
            }
        }
        fn exit_group(&mut self, status: u8) -> LifecycleOutcome {
            assert_eq!(status, 23);
            self.calls += 1;
            LifecycleOutcome::Returned {
                result: SyscallResult::new(45),
                work: false,
            }
        }
    }
    let mut world = World::new(LifecycleHatches::ON);
    let expected = crate::common_entry::execution_binding(world.task());
    assert!(world.venue.leader_slot().publish_visible_tid(41));
    let mut bindings = [expected; 5];
    bindings[1].task = carrick_el1_abi::EntryTaskKey::from_raw(99);
    bindings[2].generation = carrick_el1_abi::SnapshotGeneration::from_raw(99);
    bindings[3].mm = carrick_el1_abi::EntryMmKey::from_raw(99);
    bindings[4].thread_generation = carrick_el1_abi::EntryThreadGeneration::from_raw(99);
    for (index, binding) in bindings.into_iter().enumerate() {
        let mut probe = Probe { binding, calls: 0 };
        let mut frame = TrapFrame {
            slot: SLOT_IDX as u64,
            ..Default::default()
        };
        let names = InotifyNameCache::new();
        let mut native = super::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame,
            counters: &world.counters,
            current_tasks: &world.tasks,
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names,
            zone: Some(Zone {
                tables: &world.zone,
                cpu: &mut world.cpu,
                user: &HardwareUserWord,
            }),
            ipc: None,
            lifecycle: Some(&*world.venue),
            process: Some(&mut probe),
            source: None,
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        assert_eq!(
            LifecycleNative::visible_tid(&native),
            if index == 0 { Some(41) } else { None },
            "native process identity requires the exact execution binding"
        );
        // CLONE_FILES without CLONE_VM must never enter the native process
        // fork hook: that hook copies the descriptor table for plain fork.
        native.frame.x[0] = CLONE_FILES | 0x11;
        assert!(
            carrick_personality_linux::lifecycle::invoke(
                carrick_personality_linux::lifecycle::LifecycleCall::Clone,
                &mut native,
            )
            .is_none()
        );
        native.frame.x[0] = 0;
        let results = [
            LifecycleNative::process_fork(&mut native, ProcessForkChildTid::NONE),
            LifecycleNative::process_wait4(
                &mut native,
                ProcessWaitPid::from_syscall_argument(u64::MAX),
                UserVa::new(0x1000),
                LinuxWaitOptions::WNOHANG,
                UserVa::new(0),
            ),
            LifecycleNative::process_exit_group(&mut native, 23),
        ];
        for (operation, result) in results.into_iter().enumerate() {
            if index == 0 {
                assert!(
                    matches!(result, Some(LifecycleOutcome::Returned { result, work: false }) if result.raw() == 43 + operation as i64),
                    "exact execution must reach its admitted process native venue"
                );
            } else {
                assert!(
                    result.is_none(),
                    "a foreign execution must not reach process effects"
                );
            }
        }
        assert_eq!(probe.calls, if index == 0 { 3 } else { 0 });
        assert_eq!(
            crate::common_entry::execution_binding(world.task()),
            expected
        );
    }
}

/// #3326 review: a wait whose output page needed supply prepares it and
/// may find it ready at once (a sibling supplied it meanwhile). Its answer
/// is then `Redispatch`: nothing was reaped, so the call reruns. The
/// lifecycle must put the frame back on the syscall instruction, as clone
/// and clear-child-tid do. Left past the SVC with x0 still holding the pid
/// argument, wait4 would "return" that pid with the status unwritten and
/// the child unreaped.
#[test]
fn a_wait_answered_redispatch_reruns_its_syscall() {
    use carrick_personality_linux::lifecycle::ProcessWaitId;
    struct Rerun {
        binding: carrick_el1_abi::ExecutionBinding,
        calls: usize,
    }
    impl ProcessNative<'_> for Rerun {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }
        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            self.calls += 1;
            LifecycleOutcome::Redispatch
        }
        fn waitid(&mut self, _: ProcessWaitId, _: UserVa, _: LinuxWaitOptions) -> LifecycleOutcome {
            self.calls += 1;
            LifecycleOutcome::Redispatch
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
    }
    const SVC_PC: u64 = 0x5000;
    const CHILD: u64 = 77;
    let mut world = World::new(LifecycleHatches::ON);
    let binding = crate::common_entry::execution_binding(world.task());
    for waitid in [false, true] {
        let mut rerun = Rerun { binding, calls: 0 };
        let mut frame = TrapFrame {
            slot: SLOT_IDX as u64,
            elr: SVC_PC + 4,
            ..Default::default()
        };
        frame.x[0] = CHILD;
        let names = InotifyNameCache::new();
        let mut native = crate::dispatch::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame,
            counters: &world.counters,
            current_tasks: &world.tasks,
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names,
            zone: Some(Zone {
                tables: &world.zone,
                cpu: &mut world.cpu,
                user: &HardwareUserWord,
            }),
            ipc: None,
            lifecycle: Some(&*world.venue),
            process: Some(&mut rerun),
            source: None,
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        let outcome = if waitid {
            LifecycleNative::process_waitid(
                &mut native,
                ProcessWaitId::Pid(CHILD as u32),
                UserVa::new(0x1000),
                LinuxWaitOptions::WEXITED,
            )
        } else {
            LifecycleNative::process_wait4(
                &mut native,
                ProcessWaitPid::from_syscall_argument(CHILD),
                UserVa::new(0x1000),
                LinuxWaitOptions::empty(),
                UserVa::new(0),
            )
        };
        assert!(matches!(outcome, Some(LifecycleOutcome::Redispatch)));
        assert_eq!(rerun.calls, 1);
        assert_eq!(
            frame.elr, SVC_PC,
            "a rerun wait (waitid={waitid}) re-enters its syscall instruction"
        );
        assert_eq!(frame.x[0], CHILD, "the rerun keeps its arguments");
    }
}

#[test]
fn x86_split_result_does_not_read_argument_zero() {
    use crate::dispatch::{El1PendingFamilies, GuestDispatchFrame};
    use carrick_guest_arch::NativeReturnWord;
    use carrick_personality_linux::dispatch::SyscallFrame;
    use carrick_syscall_abi::CanonicalNr;
    use core::sync::atomic::AtomicU64;

    struct SplitFrame {
        argument: u64,
        result: u64,
    }
    impl SyscallFrame for SplitFrame {
        fn canonical_ordinal(&self) -> CanonicalNr {
            CanonicalNr::new(93)
        }
        fn argument(&self, _: usize) -> Option<u64> {
            Some(self.argument)
        }
        fn result(&self) -> NativeReturnWord {
            NativeReturnWord(self.result)
        }
        fn set_result(&mut self, result: NativeReturnWord) {
            self.result = result.0;
        }
        fn slot(&self) -> Option<SlotId> {
            Some(SlotId::new(0))
        }
        fn user_sp(&self) -> Option<UserVa> {
            Some(UserVa::new(0x7000))
        }
    }
    impl GuestDispatchFrame for SplitFrame {
        fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
            carrick_guest_arch::NativeOrdinal::new(93)
        }
        fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64
        }

        fn arm_frame(&mut self) -> Option<&mut TrapFrame> {
            None
        }
        fn arm_frame_ref(&self) -> Option<&TrapFrame> {
            None
        }
        fn arm_scheduler(&self) -> bool {
            false
        }
        fn robust_publications(&self) -> Option<&AtomicU64> {
            None
        }
    }
    let mut frame = SplitFrame {
        argument: 0xdead,
        result: 0x1234,
    };
    let counters = Counters::new();
    let tasks = [CurrentTask::new()];
    let cache = InotifyNameCache::new();
    let pending = El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &counters,
        current_tasks: &tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &cache,
        zone: None::<Zone<'_, FakeCpu, HardwareUserWord>>,
        ipc: None,
        lifecycle: None,
        process: None::<&mut dyn carrick_personality_linux::lifecycle::ProcessNative>,
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert_eq!(LifecycleNative::result(&pending).raw(), 0x1234);
    assert!(!LifecycleNative::can_prepare_child(
        &pending,
        UserVa::new(0),
        None
    ));
}

#[test]
fn arm_frame_rejects_slot_outside_mailbox_capacity() {
    use carrick_personality_linux::dispatch::SyscallFrame;
    let frame = TrapFrame {
        slot: 256,
        ..Default::default()
    };
    assert_eq!(frame.slot(), None);
}

#[test]
fn clone_uses_the_exact_stamped_dispatch_identity() {
    struct BirthProbe {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for BirthProbe {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            if caller != 41 {
                return Err(-3);
            }
            assert_eq!(child, CHILD_VISIBLE);
            publish()
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    w.task().publish_visible_pid(41);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    assert!(w.venue.leader_slot().publish_visible_tid(41));
    let mut probe = BirthProbe {
        binding: crate::common_entry::execution_binding(w.task()),
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut probe),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone, &mut native), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == i64::from(CHILD_VISIBLE))
    );
    assert_eq!(w.page().live(), 2);
    assert_eq!(w.zone.slot(SLOT).queued(), 1);
}

#[test]
fn clone_refuses_missing_dispatch_identity_without_registering() {
    struct BirthProbe {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for BirthProbe {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(caller, PARENT_TID as u32);
            assert_eq!(child, CHILD_VISIBLE);
            publish()
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    assert_eq!(w.venue.leader_slot().visible_tid(), None);
    let mut probe = BirthProbe {
        binding: crate::common_entry::execution_binding(w.task()),
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut probe),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone, &mut native), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == carrick_personality_linux::identity::ESRCH)
    );
    assert_eq!(w.page().live(), 1);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}

#[test]
fn clone_missing_nonleader_identity_cannot_inherit_leader() {
    struct BirthProbe {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for BirthProbe {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(
                caller, 42,
                "a nonleader child must inherit the calling thread"
            );
            assert_eq!(child, CHILD_VISIBLE);
            publish()
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    w.task().publish_visible_pid(41);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let running = w.venue.stock(1, 70, 42);
    w.venue
        .child_slot(1)
        .reset_for_birth(BlockedMask(0), 0, running)
        .unwrap();
    w.task().set(
        El1TaskId::from_linux_tid(70),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    assert_eq!(w.venue.child_slot(1).visible_tid(), None);
    let mut probe = BirthProbe {
        binding: crate::common_entry::execution_binding(w.task()),
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut probe),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone, &mut native), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == carrick_personality_linux::identity::ESRCH)
    );
    assert_eq!(w.page().live(), 1);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}

#[test]
fn clone_stamped_nonleader_inherits_the_calling_thread() {
    struct BirthProbe {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for BirthProbe {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(
                caller, 42,
                "a nonleader child must inherit the calling thread"
            );
            assert_eq!(child, CHILD_VISIBLE);
            publish()
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    w.task().publish_visible_pid(41);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let running = w.venue.stock(1, 70, 42);
    w.venue
        .child_slot(1)
        .reset_for_birth(BlockedMask(0), 0, running)
        .unwrap();
    w.venue
        .child_slot(1)
        .set_affinity(carrick_core::affinity::CpuAffinity::single(SLOT_IDX as u32))
        .unwrap();
    w.task().set(
        El1TaskId::from_linux_tid(70),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    assert!(w.venue.child_slot(1).publish_visible_tid(42));
    let mut probe = BirthProbe {
        binding: crate::common_entry::execution_binding(w.task()),
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut probe),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone, &mut native), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == i64::from(CHILD_VISIBLE))
    );
    assert_eq!(w.venue.child_slot(0).affinity().words()[0], 1 << SLOT_IDX);
    assert_eq!(w.page().live(), 2);
    assert_eq!(w.zone.slot(SLOT).queued(), 1);
}
struct IdentityOwner(carrick_el1_abi::ExecutionBinding);
impl<C: carrick_el1_abi::EntryContext> ProcessNative<'_, C> for IdentityOwner {
    fn wait_guest_copy(
        &mut self,
        _: carrick_core::user_copy::GuestCopyRequest,
    ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
        panic!("eager test venue cannot suspend guest memory")
    }

    fn is_root_process(&self) -> bool {
        true
    }
    fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
        self.0
    }
    /// Test guest user buffers stand in for private anonymous memory.
    fn futex_shared_mapping(
        &mut self,
        _: UserVa,
        _: Option<carrick_personality_linux::sched::RelativeFutexWait>,
    ) -> Result<Option<carrick_personality_linux::sched::SharedFutexClass>, LifecycleOutcome> {
        Ok(Some(
            carrick_personality_linux::sched::SharedFutexClass::SharedPrivate,
        ))
    }
    fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
        panic!("unexpected fork")
    }
    fn wait4(
        &mut self,
        _: ProcessWaitPid,
        _: UserVa,
        _: LinuxWaitOptions,
        _: UserVa,
    ) -> LifecycleOutcome {
        panic!("unexpected wait")
    }
    fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
        panic!("unexpected exit")
    }
}
/// Host-test frame with the production CPL0 scheduler capability boundary.
pub(crate) struct Cpl0IdentityFrame(pub(crate) TrapFrame);
impl carrick_personality_linux::dispatch::SyscallFrame for Cpl0IdentityFrame {
    fn canonical_ordinal(&self) -> carrick_syscall_abi::CanonicalNr {
        carrick_personality_linux::dispatch::SyscallFrame::canonical_ordinal(&self.0)
    }
    fn argument(&self, index: usize) -> Option<u64> {
        carrick_personality_linux::dispatch::SyscallFrame::argument(&self.0, index)
    }
    fn result(&self) -> carrick_guest_arch::NativeReturnWord {
        carrick_personality_linux::dispatch::SyscallFrame::result(&self.0)
    }
    fn set_result(&mut self, result: carrick_guest_arch::NativeReturnWord) {
        carrick_personality_linux::dispatch::SyscallFrame::set_result(&mut self.0, result);
    }
    fn slot(&self) -> Option<carrick_guest_arch::SlotId> {
        carrick_personality_linux::dispatch::SyscallFrame::slot(&self.0)
    }
    fn user_sp(&self) -> Option<UserVa> {
        carrick_personality_linux::dispatch::SyscallFrame::user_sp(&self.0)
    }
}
impl crate::dispatch::GuestDispatchFrame for Cpl0IdentityFrame {
    fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
        carrick_guest_arch::NativeOrdinal::new(218)
    }
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        carrick_personality_linux::crossing::HostCrossingSet::X86
    }
    fn arm_frame(&mut self) -> Option<&mut TrapFrame> {
        None
    }
    fn arm_frame_ref(&self) -> Option<&TrapFrame> {
        None
    }
    fn arm_scheduler(&self) -> bool {
        false
    }
    fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64> {
        None
    }
}

#[test]
fn set_tid_address_cpl0_records_word_and_returns_the_exact_tid() {
    for work in [false, true] {
        let w = World::new(LifecycleHatches::ON);
        if work {
            w.task().linux.mark_pending_host_work();
        }
        assert!(w.venue.leader_slot().publish_visible_tid(40));
        w.venue.leader_slot().set_clear_child_tid(0x6000);
        let mut owner = IdentityOwner(crate::common_entry::execution_binding(w.task()));
        let mut frame = Cpl0IdentityFrame(TrapFrame {
            slot: SLOT_IDX as u64,
            ..Default::default()
        });
        frame.0.x[0] = 0x7000;
        frame.0.x[8] = carrick_syscall_abi::nr::SET_TID_ADDRESS.raw();
        let names = InotifyNameCache::new();
        let route = crate::dispatch::dispatch_syscall_with_native::<
            _,
            FakeCpu,
            HardwareUserWord,
            _,
            carrick_sched_core::Aarch64ParkedContext,
        >(
            &mut frame,
            &w.counters,
            &w.tasks,
            &[],
            &[],
            &[],
            &[],
            &names,
            None,
            None,
            Some(&*w.venue),
            Some(&mut owner),
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        assert_eq!(
            route,
            if work {
                carrick_personality_linux::dispatch::CompletionRoute::WithWork
            } else {
                carrick_personality_linux::dispatch::CompletionRoute::Served
            }
        );
        assert_eq!(frame.0.x[0], 40);
        assert_eq!(w.venue.leader_slot().clear_child_tid(), 0x7000);
    }
}

#[test]
fn set_tid_address_arm_child_registers_the_word_that_exit_clears_and_wakes() {
    let mut w = World::new(LifecycleHatches::ON);
    let word = GuestUserValue::new(CHILD_VISIBLE);
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let (action, _) = w.syscall(SYS_CLONE, &clone_args(GO_FLAGS, 0, 0));
    assert_eq!(action, Action::Served);
    let mut frame = TrapFrame {
        elr: 0x5000,
        ..Default::default()
    };
    assert_eq!(w.join(&mut frame, &word, CHILD_VISIBLE), Action::Served);
    assert_eq!(
        w.task().execution.task.load(Ordering::Relaxed),
        u64::from(CHILD_TID)
    );
    assert_eq!(w.venue.child_slot(0).clear_child_tid(), 0);
    let mut owner = IdentityOwner(crate::common_entry::execution_binding(w.task()));
    frame.slot = SLOT_IDX as u64;
    frame.x[0] = word.arg();
    frame.x[8] = carrick_syscall_abi::nr::SET_TID_ADDRESS.raw();
    let names = InotifyNameCache::new();
    let route = crate::dispatch::dispatch_syscall_with_native::<
        _,
        FakeCpu,
        HardwareUserWord,
        _,
        carrick_sched_core::Aarch64ParkedContext,
    >(
        &mut frame,
        &w.counters,
        &w.tasks,
        &[],
        &[],
        &[],
        &[],
        &names,
        Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        None,
        Some(&*w.venue),
        Some(&mut owner),
        None,
        None,
        |_| core::ptr::null_mut(),
    );
    assert!(matches!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE));
    assert_eq!(
        w.task().linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::Completed)
    );
    assert_eq!(w.task().linux.take_served_boundary(), None);
    assert_eq!(w.venue.child_slot(0).clear_child_tid(), word.arg());
    assert_eq!(w.call(&mut frame, SYS_EXIT, &[0]), Action::Served);
    assert_eq!(word.get(), 0);
    assert_eq!(w.task().execution.task.load(Ordering::Relaxed), PARENT_TID);
    assert_eq!(frame.x[0], 0);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}
struct QueueLockProbeCpu<'a> {
    inner: FakeCpu,
    probe: &'a dyn Fn(),
}
impl crate::sched::ThreadCpu for QueueLockProbeCpu<'_> {
    fn save(&mut self, f: &TrapFrame, c: &mut carrick_sched_core::Aarch64ParkedContext) {
        self.inner.save(f, c);
    }
    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        self.inner.publish_user_sp(sp);
    }
    fn load(&mut self, f: &mut TrapFrame, c: &carrick_sched_core::Aarch64ParkedContext) {
        self.inner.load(f, c);
    }
    fn set_translation(&mut self, a: u64, b: u64) {
        self.inner.set_translation(a, b);
    }
    fn live_ttbr0(&self) -> Option<u64> {
        self.inner.live_ttbr0()
    }
    fn invalidate_asid(&mut self, a: u64) {
        self.inner.invalidate_asid(a);
    }
    fn now(&self) -> u64 {
        (self.probe)();
        self.inner.now()
    }
    fn freq(&self) -> u64 {
        self.inner.freq()
    }
    fn set_timer(&mut self, t: Option<u64>) {
        self.inner.set_timer(t);
    }
    fn send_sgi(&mut self, s: u64) {
        self.inner.send_sgi(s);
    }
    fn ack_irq(&mut self) -> u32 {
        self.inner.ack_irq()
    }
    fn end_irq(&mut self, i: u32) {
        self.inner.end_irq(i);
    }
    fn wait_for_interrupt(&mut self) {
        self.inner.wait_for_interrupt();
    }
    fn spin(&mut self) {
        self.inner.spin();
    }
    fn own_sgi_target(&self) -> u64 {
        self.inner.own_sgi_target()
    }
}

#[test]
fn clone_terminal_close_rolls_back_before_owned_exit_settlement() {
    // ProcessNative's Born callback is under its graph guard. The real queue
    // and timer path must run after that guard, even if it reenters the graph.
    struct GraphOwner<'a> {
        binding: carrick_el1_abi::ExecutionBinding,
        graph: &'a carrick_el1::lock::SpinLock<()>,
        page: &'a ThreadLifecyclePage,
        zone: &'a ZoneTables,
        settlements: &'a core::cell::Cell<u32>,
        refuse_birth: bool,
    }
    impl ProcessNative<'_> for GraphOwner<'_> {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn lifecycle_admission_settled(&mut self) -> Result<(), i64> {
            let _guard = self
                .graph
                .try_lock()
                .expect("settlement retains graph guard");
            assert_eq!(self.page.claimed_count(), 0);
            if self.refuse_birth {
                assert_eq!(self.page.live(), 1, "wake preceded live rollback");
                assert_eq!(self.zone.slot(SLOT).queued(), 0);
            } else {
                assert_eq!(self.page.live(), 2);
                assert_eq!(
                    self.zone.slot(SLOT).queued(),
                    1,
                    "wake preceded Born enqueue"
                );
            }
            self.settlements.set(self.settlements.get() + 1);
            Ok(())
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(caller, PARENT_TID as u32);
            assert_eq!(child, CHILD_VISIBLE);
            let _guard = self.graph.lock();
            if self.refuse_birth {
                assert_eq!(self.page.claimed_count(), 1);
                assert_eq!(self.page.live(), 2);
                self.page.close();
                return Err(-11);
            }
            publish()
        }
    }
    let settlements = core::cell::Cell::new(0);
    let w = World::new(LifecycleHatches::ON);
    assert!(w.venue.leader_slot().publish_visible_tid(PARENT_TID as u32));
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let graph = carrick_el1::lock::SpinLock::new(());
    let checks = core::cell::Cell::new(0_u32);
    let probe = || {
        if w.zone.slot(SLOT).queued() != 0 {
            let _guard = graph
                .try_lock()
                .expect("scheduler publication retained the process graph lock");
            checks.set(checks.get() + 1);
        }
    };
    let mut cpu = QueueLockProbeCpu {
        inner: w.cpu.clone(),
        probe: &probe,
    };
    let mut owner = GraphOwner {
        binding: crate::common_entry::execution_binding(w.task()),
        graph: &graph,
        page: w.page(),
        zone: &w.zone,
        settlements: &settlements,
        refuse_birth: true,
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut owner),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone,&mut native),Some(LifecycleOutcome::Returned {result,..}) if result.raw()==-11)
    );
    assert_eq!(checks.get(), 0);
    assert_eq!(settlements.get(), 1);
    assert_eq!(w.page().live(), 1);
    assert_eq!(w.page().claimed_count(), 0);
    assert_eq!(w.page().gate(), carrick_el1_abi::GateState::Closed);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}

#[test]
fn clone_queue_publication_can_reenter_the_process_graph_after_unlock() {
    // ProcessNative's Born callback is under its graph guard. The real queue
    // and timer path must run after that guard, even if it reenters the graph.
    struct GraphOwner<'a> {
        binding: carrick_el1_abi::ExecutionBinding,
        graph: &'a carrick_el1::lock::SpinLock<()>,
        page: &'a ThreadLifecyclePage,
        zone: &'a ZoneTables,
        settlements: &'a core::cell::Cell<u32>,
        refuse_birth: bool,
    }
    impl ProcessNative<'_> for GraphOwner<'_> {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn lifecycle_admission_settled(&mut self) -> Result<(), i64> {
            let _guard = self
                .graph
                .try_lock()
                .expect("settlement retains graph guard");
            assert_eq!(self.page.claimed_count(), 0);
            if self.refuse_birth {
                assert_eq!(self.page.live(), 1, "wake preceded live rollback");
                assert_eq!(self.zone.slot(SLOT).queued(), 0);
            } else {
                assert_eq!(self.page.live(), 2);
                assert_eq!(
                    self.zone.slot(SLOT).queued(),
                    1,
                    "wake preceded Born enqueue"
                );
            }
            self.settlements.set(self.settlements.get() + 1);
            Ok(())
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(caller, PARENT_TID as u32);
            assert_eq!(child, CHILD_VISIBLE);
            let _guard = self.graph.lock();
            if self.refuse_birth {
                assert_eq!(self.page.claimed_count(), 1);
                assert_eq!(self.page.live(), 2);
                self.page.close();
                return Err(-11);
            }
            publish()
        }
    }
    let settlements = core::cell::Cell::new(0);
    let w = World::new(LifecycleHatches::ON);
    assert!(w.venue.leader_slot().publish_visible_tid(PARENT_TID as u32));
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let graph = carrick_el1::lock::SpinLock::new(());
    let checks = core::cell::Cell::new(0_u32);
    let probe = || {
        if w.zone.slot(SLOT).queued() != 0 {
            let _guard = graph
                .try_lock()
                .expect("scheduler publication retained the process graph lock");
            checks.set(checks.get() + 1);
        }
    };
    let mut cpu = QueueLockProbeCpu {
        inner: w.cpu.clone(),
        probe: &probe,
    };
    let mut owner = GraphOwner {
        binding: crate::common_entry::execution_binding(w.task()),
        graph: &graph,
        page: w.page(),
        zone: &w.zone,
        settlements: &settlements,
        refuse_birth: false,
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut owner),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert!(
        matches!(invoke(LifecycleCall::Clone,&mut native),Some(LifecycleOutcome::Returned {result,..}) if result.raw()==i64::from(CHILD_VISIBLE))
    );
    assert!(
        checks.get() > 0,
        "queue publication must exercise the graph reentry witness"
    );
    assert_eq!(w.zone.slot(SLOT).queued(), 1);
    assert_eq!(settlements.get(), 1);
}

#[test]
fn birth_record_refusal_retains_the_claim_for_rollback() {
    let mut w = World::new(LifecycleHatches::ON);
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let mut claim = Some(w.page().claim(entry).unwrap());
    // A refused destination page must not eat the caller's owned claim.
    let refused = ThreadLifecyclePage::new();
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    let names = InotifyNameCache::new();
    let mut native: super::El1PendingFamilies<'_, '_, _, FakeCpu, HardwareUserWord> =
        super::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame,
            counters: &w.counters,
            current_tasks: &w.tasks,
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names,
            zone: Some(Zone {
                tables: &w.zone,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
            }),
            ipc: None,
            lifecycle: Some(&*w.venue),
            process: None,
            source: None,
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
    let result = LifecycleNative::publish_born(
        &mut native,
        ThreadBirth {
            page: &refused,
            claim: &mut claim,
            born: BornRecord {
                caller_task: PARENT_TID,
                caller_serial: 1040,
                clone_flags: GO_FLAGS,
                clear_child_tid: 0,
                blocked: BlockedMask(0),
            },
            record: carrick_sched_core::RecordRef::PLACEHOLDER,
            caller_tid: Some(PARENT_TID as u32),
            child_tid: CHILD_VISIBLE,
        },
    );
    assert_eq!(result, Err(carrick_personality_linux::identity::EINVAL));
    assert!(
        claim.is_some(),
        "record_born refusal lost the consumed claim"
    );
    assert_eq!(w.page().unclaim(claim.take().unwrap()), Ok(entry));
    assert_eq!(w.page().claimed_count(), 0);
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
}

fn clone_terminal_failure_witness(mode: u8) {
    // ProcessNative's Born callback is under its graph guard. The real queue
    // and timer path must run after that guard, even if it reenters the graph.
    struct GraphOwner<'a> {
        binding: carrick_el1_abi::ExecutionBinding,
        graph: &'a carrick_el1::lock::SpinLock<()>,
        page: &'a ThreadLifecyclePage,
        zone: &'a ZoneTables,
        settlements: &'a core::cell::Cell<u32>,
        refuse_birth: bool,
        mode: u8,
    }
    impl ProcessNative<'_> for GraphOwner<'_> {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn lifecycle_admission_settled(&mut self) -> Result<(), i64> {
            let _guard = self
                .graph
                .try_lock()
                .expect("settlement retains graph guard");
            assert_eq!(self.page.claimed_count(), 0);
            if self.refuse_birth {
                assert_eq!(self.page.live(), 1, "wake preceded live rollback");
                assert_eq!(self.zone.slot(SLOT).queued(), 0);
            } else {
                assert_eq!(self.page.live(), 2);
                assert_eq!(
                    self.zone.slot(SLOT).queued(),
                    1,
                    "wake preceded Born enqueue"
                );
            }
            self.settlements.set(self.settlements.get() + 1);
            Err(-5)
        }
        fn thread_spawned(
            &mut self,
            caller: u32,
            child: u32,
            publish: &mut dyn FnMut() -> Result<(), i64>,
        ) -> Result<(), i64> {
            assert_eq!(caller, PARENT_TID as u32);
            assert_eq!(child, CHILD_VISIBLE);
            let _guard = self.graph.lock();
            if self.refuse_birth {
                assert_eq!(self.page.claimed_count(), 1);
                assert_eq!(self.page.live(), 2);
                self.page.close();
                if self.mode == 1 {
                    let entry = self.page.entry_ref_for_visible_tid(CHILD_VISIBLE).unwrap();
                    self.page
                        .transition(
                            entry,
                            &[EntryState::Claimed],
                            EntryState::Born,
                            Ordering::SeqCst,
                        )
                        .unwrap();
                }
                return Err(-11);
            }
            publish()
        }
    }
    let settlements = core::cell::Cell::new(0);
    let w = World::new(LifecycleHatches::ON);
    assert!(w.venue.leader_slot().publish_visible_tid(PARENT_TID as u32));
    w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    // An exiting sibling is already parked when rollback loses its claim.
    // The injected native owner below runs through the real serve_clone path.
    let parked_exit = if mode == 1 {
        let record = w
            .zone
            .alloc_record(ThreadIdentity {
                tid: 99,
                serial: 1099,
                mm: MM,
                file_table: 5,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << SLOT_IDX,
                lifecycle_page: w.page() as *const _ as u64,
                control_slot: w.venue.leader_slot() as *const _ as u64,
            })
            .unwrap();
        let guard = w
            .zone
            .lock(
                ZoneTables::bucket_of_with_context(MM, 0xfe00),
                &carrick_sched_core::BoundedSpin(100),
            )
            .unwrap();
        let sequence = w.zone.next_seq(record);
        w.zone
            .enqueue(&guard, record, sequence, MM, 0xfe00, u32::MAX, 0)
            .unwrap();
        w.zone.publish_park(record, sequence);
        Some(record)
    } else {
        None
    };
    let graph = carrick_el1::lock::SpinLock::new(());
    let checks = core::cell::Cell::new(0_u32);
    let probe = || {
        if w.zone.slot(SLOT).queued() != 0 {
            let _guard = graph
                .try_lock()
                .expect("scheduler publication retained the process graph lock");
            checks.set(checks.get() + 1);
        }
    };
    let mut cpu = QueueLockProbeCpu {
        inner: w.cpu.clone(),
        probe: &probe,
    };
    let mut owner = GraphOwner {
        binding: crate::common_entry::execution_binding(w.task()),
        graph: &graph,
        page: w.page(),
        zone: &w.zone,
        settlements: &settlements,
        refuse_birth: mode == 1,
        mode,
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&clone_args(GO_FLAGS, 0, 0));
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut owner),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        invoke(LifecycleCall::Clone, &mut native)
    }));
    let payload = stopped
        .err()
        .expect("clone must stop the run rather than return an errno");
    let failure = payload
        .downcast::<crate::native_run_failure::NativeRunFailurePanic>()
        .expect("typed terminal cause");
    assert_eq!(failure.binding, owner.binding);
    assert_eq!(
        failure.reason,
        if mode == 0 {
            carrick_core_abi::NativeRunFailureReason::BirthSettlement
        } else {
            carrick_core_abi::NativeRunFailureReason::ClaimRollback
        }
    );
    assert_eq!(w.zone.slot(SLOT).queued(), if mode == 0 { 1 } else { 0 });
    if let Some(record) = parked_exit {
        assert!(matches!(
            w.zone.record(record).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
    }
}

#[test]
fn clone_settlement_failure_after_born_never_returns_errno() {
    clone_terminal_failure_witness(0);
}

#[test]
fn clone_unclaim_failure_never_leaves_exit_waiting() {
    clone_terminal_failure_witness(1);
}

#[test]
fn native_exit_group_leaves_the_woken_successor_to_the_scheduler() {
    struct Exiting {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for Exiting {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            }
        }
    }

    let mut w = World::new(LifecycleHatches::ON);
    let record = w
        .zone
        .alloc_record(ThreadIdentity {
            tid: 77,
            serial: 1077,
            mm: MM,
            file_table: 5,
            generation: 2,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1 << SLOT_IDX,
            lifecycle_page: w.page() as *const _ as u64,
            control_slot: w.venue.leader_slot() as *const _ as u64,
        })
        .unwrap();
    assert!(w.zone.mark_native_owned(record));
    assert!(
        w.zone
            .requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let mut owner = Exiting {
        binding: crate::common_entry::execution_binding(w.task()),
    };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    let names = InotifyNameCache::new();
    let mut native = super::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &w.counters,
        current_tasks: &w.tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: Some(Zone {
            tables: &w.zone,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
        }),
        ipc: None,
        lifecycle: Some(&*w.venue),
        process: Some(&mut owner),
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    // An exiting member with live siblings suspends. The woken successor's
    // retained wait continuation is resumed by the scheduler's idle entry,
    // not switched in under the exiting member's completion route.
    assert!(matches!(
        LifecycleNative::process_exit_group(&mut native, 0),
        Some(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            ..
        })
    ));
    assert_eq!(w.zone.slot(SLOT).current(), None);
}

#[test]
fn arm_dispatch_consumes_native_run_failure_before_return() {
    struct Failed {
        binding: carrick_el1_abi::ExecutionBinding,
    }
    impl ProcessNative<'_> for Failed {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            true
        }
        fn take_run_failure(&mut self) -> Option<carrick_core_abi::NativeRunFailureCause> {
            Some(carrick_core_abi::NativeRunFailureReason::X86GroupExitCustody.at_caller())
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            }
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    let binding = crate::common_entry::execution_binding(w.task());
    let mut failed = Failed { binding };
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[8] = 94;
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        {
            let completed = crate::dispatch::dispatch_syscall_with_native(
                &mut frame,
                &w.counters,
                &w.tasks,
                &[],
                &[],
                &[],
                &[],
                &InotifyNameCache::new(),
                Some(crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut w.cpu,
                    user: &HardwareUserWord,
                }),
                None,
                Some(&*w.venue),
                Some(&mut failed),
                None,
                None,
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_route(
                &mut frame,
                &w.counters,
                &w.tasks,
                crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut w.cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        }
    }));
    let payload = stopped.expect_err("ARM must consume the terminal failure before returning Idle");
    let failure = payload
        .downcast::<crate::native_run_failure::NativeRunFailurePanic>()
        .expect("typed ARM completion cause");
    assert_eq!(failure.binding, binding);
    assert_eq!(
        failure.reason,
        carrick_core_abi::NativeRunFailureReason::X86GroupExitCustody
    );
}

#[test]
fn managed_clone_copyout_fault_unbinds_birth_before_retry() {
    struct Owner {
        binding: carrick_el1_abi::ExecutionBinding,
        record: Option<carrick_el1_abi::RecordRef>,
        zone: *const ZoneTables,
    }
    impl ProcessNative<'_> for Owner {
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }

        fn is_root_process(&self) -> bool {
            false
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn fork(&mut self, _: ProcessForkChildTid) -> LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: ProcessWaitPid,
            _: UserVa,
            _: LinuxWaitOptions,
            _: UserVa,
        ) -> LifecycleOutcome {
            panic!("unexpected wait")
        }
        fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
            panic!("unexpected exit")
        }
        fn prepare_thread_birth(&mut self) -> ThreadBirthAdmission {
            ThreadBirthAdmission::Ready
        }
        // The native owner queues its own birth (#1958); this venue owns
        // no registry, so it publishes the record's run queue entry only.
        fn enqueue_thread(
            &mut self,
            record: carrick_el1_abi::RecordRef,
        ) -> carrick_personality_linux::lifecycle::BornEnqueue {
            // SAFETY: World retains this scheduler for the whole witness.
            unsafe { &*self.zone }
                .requeue_preempted(SLOT, record.id, &carrick_sched_core::OwedPasses::new())
                .into()
        }
        fn bind_thread_birth(
            &mut self,
            record: carrick_el1_abi::RecordRef,
            control: &ThreadControlSlot,
        ) -> Result<(), i64> {
            self.record = Some(record);
            // SAFETY: World retains this scheduler for the whole witness.
            unsafe { &*self.zone }
                .bind_object_wait(
                    carrick_sched_core::object_wait::ObjectWaitKey::native_service(record).unwrap(),
                    &carrick_sched_core::ShortLockSpin,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                )
                .unwrap();
            control.bind_zone_record(record);
            // SAFETY: this fixture owns the never-reused synthetic MM.
            let mm = unsafe {
                carrick_core_abi::El1MmHandle::from_admitted_owner(
                    core::num::NonZeroU64::MIN,
                    carrick_core_abi::ReservationMm::new(MM).unwrap(),
                    core::num::NonZeroU64::MIN,
                )
            };
            control
                .service
                .bind(carrick_core_abi::service::ServiceBirth {
                    origin: carrick_core_abi::service::ServiceOrigin::Descendant,
                    process: carrick_sched_core::process::TaskKey {
                        id: carrick_sched_core::process::TaskId::from_registry_allocation(
                            core::num::NonZeroI32::new(PARENT_TID as i32).unwrap(),
                        ),
                        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    },
                    thread: carrick_core_abi::EntryThreadGeneration::from_raw(CHILD_SERIAL),
                    record,
                    mm,
                })
                .map_err(|_| -5)
        }
    }
    let mut w = World::new(LifecycleHatches::ON);
    assert!(w.venue.leader_slot().publish_visible_tid(PARENT_TID as u32));
    let entry = w.venue.stock(0, CHILD_TID, CHILD_VISIBLE);
    let mut owner = Owner {
        binding: crate::common_entry::execution_binding(w.task()),
        record: None,
        zone: &*w.zone,
    };
    let parent_word = GuestUserValue::new(0xaaaa_u32);
    let mut user = FaultingUser {
        deny_out: std::vec![parent_word.arg()],
        ..Default::default()
    };
    let args = clone_args(GLIBC_FLAGS, parent_word.arg(), 0);
    let mut frame = TrapFrame {
        slot: SLOT_IDX as u64,
        ..Default::default()
    };
    frame.x[..5].copy_from_slice(&args);
    frame.x[8] = SYS_CLONE as u64;
    let action = serve_directly_with_process(&mut w, &mut frame, &mut user, &mut owner);
    assert!(
        owner.record.is_some(),
        "witness must reach managed retained birth before copyout refusal"
    );
    assert_eq!(action, Some(Action::Served));
    assert_eq!(frame.x[0] as i64, -14);
    assert_eq!(
        w.page().state(0),
        Some((entry.generation(), EntryState::Reserved))
    );
    assert_eq!(w.venue.child_slot(0).zone_record(), None);
    let old_key =
        carrick_sched_core::object_wait::ObjectWaitKey::native_service(owner.record.unwrap())
            .unwrap();
    assert!(matches!(
        w.zone
            .object_wait(old_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            }),
        Err(carrick_sched_core::object_wait::ObjectWaitError::Stale)
    ));
    assert_eq!(w.zone.slot(SLOT).queued(), 0);
    assert_eq!(w.page().live(), 1);
    user.deny_out.clear();
    frame.x[..5].copy_from_slice(&args);
    assert_eq!(
        serve_directly_with_process(&mut w, &mut frame, &mut user, &mut owner),
        Some(Action::Served)
    );
    assert_eq!(frame.x[0], u64::from(CHILD_VISIBLE));
    assert_eq!(parent_word.get(), CHILD_VISIBLE);
    assert_eq!(w.page().live(), 2);
}

#[test]
fn native_cross_page_copy_without_owner_returns_fault() {
    let mut frame = Cpl0IdentityFrame(TrapFrame::default());
    let counters = Counters::new();
    let tasks = [CurrentTask::new()];
    let cache = InotifyNameCache::new();
    let mut pending = El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &counters,
        current_tasks: &tasks,
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &cache,
        zone: None::<Zone<'_, FakeCpu, HardwareUserWord>>,
        ipc: None,
        lifecycle: None,
        process: None::<&mut dyn carrick_personality_linux::lifecycle::ProcessNative>,
        source: None,
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    assert_eq!(
        UserCopy::copy_out(
            &mut pending,
            UserVa::new(carrick_guest_arch::USER_CEILING - 3),
            &[0; 8]
        ),
        CopyOutcome::Fault,
        "a lane without an owner cannot retain a cross-page output"
    );
}

/// A process venue that only counts the forks it is asked for.
struct ForkCountingOwner {
    binding: carrick_el1_abi::ExecutionBinding,
    forks: usize,
}
impl<C: carrick_el1_abi::EntryContext> ProcessNative<'_, C> for ForkCountingOwner {
    fn wait_guest_copy(
        &mut self,
        _: carrick_core::user_copy::GuestCopyRequest,
    ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
        panic!("eager test venue cannot suspend guest memory")
    }
    fn is_root_process(&self) -> bool {
        true
    }
    fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
        self.binding
    }
    fn fork(&mut self, _child_tid: ProcessForkChildTid) -> LifecycleOutcome {
        self.forks += 1;
        LifecycleOutcome::Returned {
            result: SyscallResult::new(0x5a),
            work: false,
        }
    }
    fn wait4(
        &mut self,
        _: ProcessWaitPid,
        _: UserVa,
        _: LinuxWaitOptions,
        _: UserVa,
    ) -> LifecycleOutcome {
        panic!("unexpected wait4")
    }
    fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
        panic!("unexpected exit_group")
    }
}

fn publish_process_fork(
    zone: &ZoneTables,
    process_fork: carrick_core_abi::carrier_capabilities::ProcessFork,
) {
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    // SAFETY: a fresh test zone, published once before any entry reads it.
    assert!(unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(CarrierCapabilities::from_parts_unchecked(
                CarrierCapabilitiesInit {
                    executors: ThreadExecutors::Siblings,
                    cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                    vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                    counter_frequency: carrick_guest_arch::CounterFrequency::new(
                        core::num::NonZeroU64::MIN,
                    ),
                    process_fork,
                    exec_venue: ExecVenue::NativeSuccessor,
                    signal_delivery: SignalDelivery::Full,
                    timer_delivery: TimerDelivery::Full,
                    job_control: JobControl::Served,
                    cow_supply: CowSupply::GuestGrant,
                    private_file_venue: PrivateFileVenue::OwnerGrant,
                    host_thread_birth:
                        carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
                },
            ))
    });
}

/// #3675 slice 1, x86 CPL0's dispatch shape: the CPL0 personality enters
/// `dispatch_syscall_with_native` with no dispatch zone and the process's
/// born-in zone as its source (`carrick-x86-cpl0/src/linux_personality.rs`).
/// The carrier record read through that source gates process creation: a
/// refusing record leaves every fork shape (plain, glibc's CHILD_SETTID |
/// CHILD_CLEARTID, vfork) unserved, the venue is never asked, and the
/// unrouted clone is a counted ENOSYS; a serving record reaches the venue.
#[test]
fn x86_cpl0_carrier_refused_fork_never_reaches_the_process_venue() {
    use carrick_core_abi::carrier_capabilities::ProcessFork;
    const SIGCHLD: u64 = 17;
    let shapes: [[u64; 6]; 3] = [
        [
            SIGCHLD,
            0,
            0xdead_beef_0000_0002,
            0x8000_0000_0000_0003,
            0x1234,
            0x5678,
        ],
        [0x0120_0000 | SIGCHLD, 0, 0, 0, 0x9000_0000_0000_6000, 0],
        [0x4000 | 0x100 | SIGCHLD, 0x7fff_0000_1000, 0, 0, 0, 0],
    ];
    for (process_fork, expected_forks) in [(ProcessFork::Refused, 0), (ProcessFork::Native, 1)] {
        for args in shapes {
            let w = World::new(LifecycleHatches::ON);
            publish_process_fork(&w.zone, process_fork);
            let mut owner = ForkCountingOwner {
                binding: crate::common_entry::execution_binding(w.task()),
                forks: 0,
            };
            let mut frame = Cpl0IdentityFrame(TrapFrame {
                slot: SLOT_IDX as u64,
                ..Default::default()
            });
            frame.0.x[..6].copy_from_slice(&args);
            frame.0.x[8] = carrick_syscall_abi::nr::CLONE.raw();
            let names = InotifyNameCache::new();
            let route = crate::dispatch::dispatch_syscall_with_native::<
                _,
                FakeCpu,
                HardwareUserWord,
                _,
                carrick_sched_core::Aarch64ParkedContext,
            >(
                &mut frame,
                &w.counters,
                &w.tasks,
                &[],
                &[],
                &[],
                &[],
                &names,
                None,
                None,
                Some(&*w.venue),
                Some(&mut owner),
                Some(carrick_el1_abi::BornInZoneSource {
                    zone: &w.zone,
                    slot: carrick_guest_arch::SlotId::from_index(SLOT_IDX).unwrap(),
                }),
                None,
                |_| core::ptr::null_mut(),
            );
            assert_eq!(owner.forks, expected_forks, "{process_fork:?} {args:#x?}");
            if expected_forks == 0 {
                let refused: u64 = (0..w.counters.refused.len())
                    .map(|nr| {
                        w.counters.refused[nr].load(Ordering::Relaxed)
                            + w.counters.venue_refused[nr].load(Ordering::Relaxed)
                    })
                    .sum();
                // x86 has no host crossing for clone: the unserved fork is
                // the ring's own counted ENOSYS (an unrouted call).
                assert_eq!(route, CompletionRoute::Served, "{args:#x?}");
                assert_eq!(
                    frame.0.x[0],
                    carrick_syscall_abi::LINUX_ENOSYS.guest_retval() as u64,
                    "{args:#x?}"
                );
                assert_eq!(refused, 1, "the refusal is counted once: {args:#x?}");
                assert_eq!(frame.0.x[1..6], args[1..], "{args:#x?}");
            } else {
                assert_eq!(frame.0.x[0], 0x5a, "{args:#x?}");
            }
        }
    }
}
