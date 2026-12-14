#![allow(clippy::unwrap_used, clippy::expect_used)]
//! VM-free native context hooks for the actual Linux clone/exit policy.
use carrick_core::lifecycle::Lifecycle;
use carrick_core_abi::{
    BornInZoneSource, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
    SnapshotGeneration,
};
use carrick_el1_abi::TrapFrame;
use carrick_personality_linux::{
    abi::{entry::LinuxTaskState, thread::*},
    dispatch::{self, PendingFamilies},
    lifecycle::{BornEnqueue, ChildContext, ExitRecord, LifecycleNative, UserCopy},
    thread::LifecycleThread,
};
use carrick_sched_core::{RecordRef, SlotId, ThreadIdentity, ZoneTables};
use carrick_x86::cpl0_entry::NativeFrame;
use std::sync::atomic::{AtomicU64, Ordering};

const SLOT: SlotId = SlotId::new(0);
const FLAGS: u64 = 0x003d_0f00 | 0x0100_0000;
#[derive(Clone)]
enum Context {
    Arm(TrapFrame, u64, u64),
    X86(NativeFrame, u64),
}
impl Context {
    fn new(x86: bool) -> Self {
        if x86 {
            Self::X86(
                NativeFrame {
                    rbx: 0xfeed,
                    ..Default::default()
                },
                0x1111,
            )
        } else {
            let mut f = TrapFrame::default();
            f.x[19] = 0xfeed;
            Self::Arm(f, 0x2222, 0x1111)
        }
    }
    fn result(&self) -> i64 {
        match self {
            Self::Arm(f, ..) => f.x[0] as i64,
            Self::X86(f, _) => f.rax as i64,
        }
    }
    fn set_result(&mut self, result: i64) {
        match self {
            Self::Arm(f, ..) => f.x[0] = result as u64,
            Self::X86(f, _) => f.rax = result as u64,
        }
    }
    fn child(&mut self, context: ChildContext) {
        self.set_result(context.result.raw());
        match self {
            Self::Arm(f, sp, tls) => {
                *sp = context.stack.raw();
                if let Some(value) = context.tls {
                    *tls = value.raw();
                }
                assert_eq!(f.x[19], 0xfeed);
            }
            Self::X86(f, fs) => {
                f.rsp = context.stack.raw();
                if let Some(value) = context.tls {
                    *fs = value.raw();
                }
                assert_eq!(f.rbx, 0xfeed);
            }
        }
    }
}
struct Process {
    page: ThreadLifecyclePage,
    slots: [ThreadControlSlot; 9],
    state: LinuxTaskState,
    zone: Box<ZoneTables>,
    mm: u64,
    served: AtomicU64,
    refused: AtomicU64,
    no_executor: AtomicU64,
}
impl Process {
    fn new(mm: u64) -> Self {
        let process = Self::new_unstamped(mm);
        process
            .page
            .publish_thread_executors(ThreadExecutors::Siblings);
        process
    }

    fn new_unstamped(mm: u64) -> Self {
        // SAFETY: the shared zone's documented empty representation is zero;
        // allocation is aligned, uniquely owned and retained by this fixture.
        let zone = unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>())
                .cast::<ZoneTables>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        };
        zone.drive(SLOT, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(SLOT, mm, Some(0), 0, &carrick_sched_core::OwedPasses::new());
        let space = zone.spaces.publish_closed(mm, mm << 12, 0).unwrap();
        zone.spaces.open(space);
        zone.enter_guest(SLOT);
        Self {
            page: ThreadLifecyclePage::new(),
            slots: std::array::from_fn(|_| ThreadControlSlot::new()),
            state: LinuxTaskState::new(),
            zone,
            mm,
            served: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            no_executor: AtomicU64::new(0),
        }
    }
}
struct Turn<'a> {
    handoff: Option<carrick_core_abi::EntryHandoffReceipt>,
    process: &'a Process,
    binding: ExecutionBinding,
    args: [u64; 6],
    context: Context,
    child: Option<(RecordRef, Context)>,
    current: Option<RecordRef>,
    words: [u32; 2],
    fail_copy: Option<u64>,
    /// The next copy at this address and access is refused "not now" once.
    not_yet: Option<(u64, carrick_guest_arch::Access)>,
    /// Guest-copy waits the policy asked the memory owner for.
    waited: Vec<carrick_core::user_copy::GuestCopyRequest>,
    wakes: u64,
    fail_release: bool,
    /// The exiting record is released and reborn between the exit's record
    /// read and its release: the proof minted for it is stale.
    stale_release: bool,
    replace_clear_on_wake: bool,
    replaced_clear: bool,
    clears: u64,
}
use carrick_guest_arch::UserVa;
use carrick_personality_linux::abi::entry::SyscallResult;

impl<'a> Turn<'a> {
    fn new(process: &'a Process, x86: bool) -> Self {
        Self {
            process,
            handoff: None,
            binding: ExecutionBinding {
                task: EntryTaskKey::from_raw(40),
                generation: SnapshotGeneration::from_raw(1),
                mm: EntryMmKey::from_raw(process.mm),
                thread_generation: EntryThreadGeneration::from_raw(1000),
            },
            args: [0; 6],
            context: Context::new(x86),
            child: None,
            current: None,
            words: [71, 72],
            fail_copy: None,
            not_yet: None,
            waited: Vec::new(),
            wakes: 0,
            fail_release: false,
            stale_release: false,
            replace_clear_on_wake: false,
            replaced_clear: false,
            clears: 0,
        }
    }
    fn syscall(&mut self, ordinal: u64, args: [u64; 6]) -> dispatch::CompletionRoute {
        self.args = args;
        dispatch::dispatch(ordinal, u64::MAX, self)
    }
    fn enter_child(&mut self) {
        let id = self
            .process
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        self.process
            .zone
            .install_space(SLOT, self.process.mm)
            .unwrap();
        let (record, context) = self.child.as_ref().unwrap();
        assert_eq!(id, record.id);
        let identity = self.process.zone.record(id).identity();
        self.current = Some(*record);
        self.context = context.clone();
        self.binding.task = EntryTaskKey::from_raw(identity.tid);
        self.binding.thread_generation = EntryThreadGeneration::from_raw(identity.serial);
        self.binding.generation = SnapshotGeneration::from_raw(0);
    }
}
impl UserCopy for Turn<'_> {
    fn copy_in(&mut self, dst: &mut [u8], address: UserVa) -> carrick_core::user_copy::CopyOutcome {
        if self.not_yet == Some((address.raw(), carrick_guest_arch::Access::Read)) {
            self.not_yet = None;
            return carrick_core::user_copy::CopyOutcome::NotYet(
                carrick_core::user_copy::GuestCopyRequest {
                    address,
                    len: carrick_guest_arch::GuestLen::new(dst.len() as u64),
                    access: carrick_guest_arch::Access::Read,
                },
            );
        }
        let index = match address.raw() {
            0x1000 => 0,
            0x1004 => 1,
            _ => return carrick_core::user_copy::CopyOutcome::Fault,
        };
        if dst.len() != 4 {
            return carrick_core::user_copy::CopyOutcome::Fault;
        }
        dst.copy_from_slice(&self.words[index].to_le_bytes());
        carrick_core::user_copy::CopyOutcome::Done
    }
    fn copy_out(&mut self, address: UserVa, src: &[u8]) -> carrick_core::user_copy::CopyOutcome {
        if self.fail_copy == Some(address.raw()) {
            self.fail_copy = None;
            return carrick_core::user_copy::CopyOutcome::Fault;
        }
        if self.not_yet == Some((address.raw(), carrick_guest_arch::Access::Write)) {
            self.not_yet = None;
            return carrick_core::user_copy::CopyOutcome::NotYet(
                carrick_core::user_copy::GuestCopyRequest {
                    address,
                    len: carrick_guest_arch::GuestLen::new(src.len() as u64),
                    access: carrick_guest_arch::Access::Write,
                },
            );
        }
        let index = match address.raw() {
            0x1000 => 0,
            0x1004 => 1,
            _ => return carrick_core::user_copy::CopyOutcome::Fault,
        };
        if src.len() != 4 {
            return carrick_core::user_copy::CopyOutcome::Fault;
        }
        self.words[index] = u32::from_le_bytes(src.try_into().unwrap());
        self.clears += u64::from(index == 1);
        carrick_core::user_copy::CopyOutcome::Done
    }
}
impl<'a> LifecycleNative<'a> for Turn<'a> {
    /// The owner supplies the word at once: the call reruns.
    fn wait_guest_copy(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
        self.waited.push(request);
        carrick_personality_linux::lifecycle::LifecycleOutcome::Redispatch
    }
    #[allow(clippy::panic)]
    fn finish_signal_output(
        &mut self,
        address: carrick_guest_arch::UserVa,
        bytes: Vec<u8>,
        work: bool,
    ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
        let _ = (address, bytes, work);
        panic!("eager test venue cannot retain an unavailable output")
    }

    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        carrick_guest_arch::GuestIsa::X86_64
    }

    #[allow(clippy::panic)]
    fn fail_lifecycle(&mut self, reason: carrick_core_abi::NativeRunFailureReason) -> ! {
        std::panic::panic_any(reason)
    }

    fn arguments(&self) -> [u64; 6] {
        self.args
    }
    fn binding(&self) -> Option<ExecutionBinding> {
        Some(self.binding)
    }
    fn task_state(&self) -> Option<&'a LinuxTaskState> {
        Some(&self.process.state)
    }
    fn thread(&self) -> Option<LifecycleThread<'a>> {
        Some(LifecycleThread {
            page: &self.process.page,
            slot: &self.process.slots[usize::from(self.current.is_some())],
        })
    }
    fn born_slot(
        &self,
        page: &ThreadLifecyclePage,
        entry: EntryRef,
    ) -> Option<&'a ThreadControlSlot> {
        core::ptr::eq(page, &self.process.page)
            .then(|| self.process.slots.get(entry.index() + 1))
            .flatten()
    }
    fn carrier_capabilities(
        &self,
    ) -> Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities> {
        None
    }
    fn record_decline(&self, reason: LifecycleDecline) {
        if reason == LifecycleDecline::CloneNoExecutor {
            self.process.no_executor.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn has_scheduler(&self) -> bool {
        true
    }
    fn user_sp(&mut self) -> Option<UserVa> {
        Some(UserVa::new(0x2222))
    }
    fn affinity(&self) -> Option<u64> {
        Some(1)
    }
    fn allocate_record(
        &mut self,
        identity: ThreadIdentity,
    ) -> Result<RecordRef, carrick_sched_core::Exhausted> {
        self.process
            .zone
            .alloc_record(identity)
            .map(|id| self.process.zone.record_ref(id))
    }
    fn free_record(&mut self, record: RecordRef) {
        assert_eq!(
            self.process.zone.record(record.id).incarnation(),
            record.incarnation
        );
        self.process.zone.free_record(record.id);
    }
    fn can_prepare_child(&self, stack: UserVa, tls: Option<UserVa>) -> bool {
        !matches!(self.context, Context::X86(..))
            || carrick_x86::cpl0_lifecycle::child_context_supported(stack, tls)
    }
    fn prepare_child(&mut self, record: RecordRef, context: ChildContext) {
        let mut child = self.context.clone();
        child.child(context);
        self.child = Some((record, child));
    }
    fn enqueue_born(&mut self, record: RecordRef) -> BornEnqueue {
        self.process
            .zone
            .requeue_preempted(SLOT, record.id, &carrick_sched_core::OwedPasses::new())
            .into()
    }
    fn exit_record(&self) -> Result<ExitRecord, carrick_sched_core::seat::ExitReleaseRefusal> {
        let reference = self
            .current
            .ok_or(carrick_sched_core::seat::ExitReleaseRefusal::NoRecord)?;
        assert_eq!(self.process.zone.current_record_ref(SLOT), Some(reference));
        ExitRecord::on(&self.process.zone, SLOT)
    }
    fn wake_child_tid(&mut self, mm: EntryMmKey, address: UserVa) -> bool {
        assert_eq!(mm.raw(), self.process.mm);
        assert_eq!(address.raw(), 0x1004);
        assert_eq!(self.words[1], 0, "clear before wake");
        self.wakes += 1;
        if std::mem::take(&mut self.replace_clear_on_wake) {
            self.thread().unwrap().slot.set_clear_child_tid(0x2000);
            self.replaced_clear = true;
        }
        true
    }
    fn release_current(
        &mut self,
        record: RecordRef,
        retirement: carrick_core::terminal::ZoneRetirement<'_, '_>,
    ) -> bool {
        assert_eq!(self.current, Some(record));
        assert_eq!(self.words[1], 0, "clear before retirement");
        if std::mem::take(&mut self.stale_release) {
            // The thread's record is released at a host boundary and a new
            // incarnation of the same thread is switched in on the slot.
            // The slot again runs this binding's thread, but the proof the
            // exit minted names the earlier incarnation.
            let zone = &self.process.zone;
            let passes = carrick_sched_core::OwedPasses::new();
            let identity = zone.record(record.id).identity();
            assert_eq!(
                zone.release_current(
                    SLOT,
                    record.id,
                    &carrick_sched_core::BoundedSpin(1024),
                    &passes
                ),
                carrick_sched_core::CurrentRelease::Released
            );
            let again = zone.alloc_record(identity).unwrap();
            assert!(zone.requeue_preempted(SLOT, again, &passes).is_queued());
            assert_eq!(zone.switch_in(SLOT, &passes), Some(again));
            let reborn = zone.record_ref(again);
            assert_ne!(reborn, record);
            self.current = Some(reborn);
            let refused = retirement.retire_current(
                self.binding,
                BornInZoneSource { zone, slot: SLOT },
                again,
                &passes,
            );
            assert!(
                refused.is_err(),
                "a proof for an earlier incarnation released the reborn record"
            );
            assert_eq!(zone.slot(SLOT).current(), Some(again));
            assert_eq!(
                zone.record_ref(again),
                reborn,
                "the reborn record is untouched"
            );
            return false;
        }
        if std::mem::take(&mut self.fail_release) {
            // Inject a pending operation after exit_record's earlier snapshot,
            // then use the real scheduler requeue seam with actual exit tokens.
            use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
            use carrick_sched_core::{BoundedSpin, Claim, WakeEffects};
            let zone = &self.process.zone;
            let wait = BoundedSpin(1024);
            let key = ObjectWaitKey::new(45, 1).unwrap();
            zone.bind_object_wait(key, &wait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            {
                let guard = zone
                    .object_wait(key, &wait, &|owned| {
                        let _ = owned.into_parts();
                    })
                    .unwrap();
                guard
                    .park(
                        guard.snapshot(),
                        record.id,
                        OperationToken::new(45, 1).unwrap(),
                    )
                    .unwrap();
            }
            zone.clear_current(SLOT);
            {
                let guard = zone
                    .object_wait(key, &wait, &|owned| {
                        let _ = owned.into_parts();
                    })
                    .unwrap();
                assert_eq!(
                    guard
                        .notify_object(SLOT, &mut WakeEffects::default())
                        .unwrap()
                        .queued,
                    1
                );
            }
            assert_eq!(
                zone.switch_in(SLOT, &carrick_sched_core::OwedPasses::new()),
                Some(record.id)
            );
            assert!(
                retirement
                    .retire_current(
                        self.binding,
                        BornInZoneSource { zone, slot: SLOT },
                        record.id,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_err()
            );
            let process = self.process;
            let replaced = self.replaced_clear;
            let counts = (self.words[1], self.wakes);
            std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        let passes = carrick_sched_core::OwedPasses::new();
                        let guard = process
                            .zone
                            .slot_lock(SLOT, &BoundedSpin(1024), &passes)
                            .unwrap();
                        assert!(matches!(
                            process.zone.record(record.id).claim(),
                            Claim::Queued { .. }
                        ));
                        assert_eq!(
                            counts,
                            (0, 1),
                            "clear and wake must finish exactly once before requeue visibility"
                        );
                        assert_eq!(
                            process.page.live(),
                            2,
                            "peer and exiting member remain live after rollback"
                        );
                        if replaced {
                            assert_eq!(
                                process.slots[1].clear_child_tid(),
                                0x2000,
                                "old clear marker overwrote newer set_tid_address"
                            );
                            assert!(!process.slots[1].child_tid_cleared_in_zone_at(0x1004));
                        } else {
                            assert!(
                                process.slots[1].child_tid_cleared_in_zone_at(0x1004),
                                "requeued record became visible before its clear/wake marker"
                            );
                        }
                        drop(guard);
                        passes.deliver(|slot| {
                            panic!("no idle scan runs here, yet {slot:?} was owed a pass")
                        });
                    })
                    .join()
                    .unwrap();
            });
            // Resume and consume the completed fixture operation through its
            // exclusive OnCpu owner before the next exit attempt.
            assert_eq!(
                zone.switch_in(SLOT, &carrick_sched_core::OwedPasses::new()),
                Some(record.id)
            );
            // SAFETY: this fixture now owns the switched-in record exclusively.
            assert!(unsafe { zone.record(record.id).take_object_operation() }.is_some());
            return false;
        }
        self.handoff = retirement
            .retire_current(
                self.binding,
                BornInZoneSource {
                    zone: &self.process.zone,
                    slot: SLOT,
                },
                record.id,
                &carrick_sched_core::OwedPasses::new(),
            )
            .ok();
        if self.handoff.is_some() {
            let slot = self.thread().unwrap().slot;
            let cleanup = carrick_core::terminal::reserve_host_thread_exit_membership(
                &self.process.page,
                slot,
            )
            .expect("released record must retain exact native terminal membership");
            cleanup.publish();
            assert_eq!(self.process.page.live(), 1);
        }
        self.handoff.is_some()
    }
    fn run_next(&mut self, _: SyscallResult) -> (carrick_core::Served, SyscallResult) {
        self.current = None;
        self.binding.task = EntryTaskKey::from_raw(40);
        self.binding.generation = SnapshotGeneration::from_raw(1);
        self.binding.thread_generation = EntryThreadGeneration::from_raw(1000);
        self.context.set_result(0);
        (
            carrick_core::Served::Returned { switched: true },
            SyscallResult::new(0),
        )
    }
    fn result(&self) -> SyscallResult {
        SyscallResult::new(self.context.result())
    }
    fn set_result(&mut self, result: SyscallResult) {
        self.context.set_result(result.raw());
    }
}
impl<'a> PendingFamilies<'a> for Turn<'a> {
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        carrick_personality_linux::crossing::HostCrossingSet::X86
    }
    fn take_handoff_receipt(&mut self) -> Option<carrick_core_abi::EntryHandoffReceipt> {
        self.handoff.take()
    }
    fn original_argument0(&self) -> u64 {
        self.args[0]
    }
    fn install_result(&mut self, result: SyscallResult) {
        self.context.set_result(result.raw());
    }
    fn binding(&self) -> Option<ExecutionBinding> {
        Some(self.binding)
    }
    fn record_source(&self) -> Option<BornInZoneSource<'a>> {
        Some(BornInZoneSource {
            zone: &self.process.zone,
            slot: SLOT,
        })
    }
    fn task_state(&self) -> Option<&LinuxTaskState> {
        Some(&self.process.state)
    }
    fn lifecycle_native(&mut self) -> Option<&mut dyn LifecycleNative<'a>> {
        Some(self)
    }
    fn lifecycle_available(&self) -> bool {
        true
    }
    fn record_served(&self, _: u64) {
        self.process.served.fetch_add(1, Ordering::Relaxed);
    }
    fn record_forwarded(&self, _: u64) {
        self.process.refused.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn x5_linux_clone_exit() {
    // The production x86 context qualifier must refuse unavailable native
    // stack/TLS states before any visible output, identity claim or allocation.
    for (stack, tls) in [(1u64 << 47, 0x77770000), (0xdead0000, u64::MAX)] {
        let process = Process::new(9);
        let mut turn = Turn::new(&process, true);
        let entry = process
            .page
            .stock(
                0,
                EntryIdentity {
                    tid: 50,
                    visible_tid: 7,
                    thread_serial: 5050,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap();
        assert_eq!(
            turn.syscall(220, [FLAGS, stack, 0x1000, tls, 0x1004, 0]),
            dispatch::CompletionRoute::Forward
        );
        assert_eq!(turn.words, [71, 72]);
        assert_eq!(process.page.live(), 1);
        assert_eq!(
            process.page.state(0),
            Some((entry.generation(), EntryState::Reserved))
        );
        assert!(turn.child.is_none());
    }
    for x86 in [false, true] {
        for births in [16, 64, 256] {
            let a = Process::new(7);
            let b = Process::new(8);
            let mut peer = Turn::new(&b, x86);
            for round in 0..births {
                let mut turn = Turn::new(&a, x86);
                let entry = a
                    .page
                    .stock(
                        0,
                        EntryIdentity {
                            tid: 50,
                            visible_tid: 7,
                            thread_serial: 5050,
                            birth: carrick_core_abi::entry::BirthSerial::of_task(
                                carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                            ),
                            uid_credit: 1,
                        },
                    )
                    .unwrap();
                a.slots[1].reset_for_host_birth(BlockedMask(0)).unwrap();
                let args = [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0];
                turn.fail_copy = Some(0x1004);
                assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Forward);
                assert_eq!(turn.words, [71, 72]);
                assert_eq!(
                    a.page.state(0),
                    Some((entry.generation(), EntryState::Reserved))
                );
                assert_eq!(a.page.live(), 1);
                assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
                assert_eq!(turn.words, [7, 7]);
                // A genuinely host-adopted record (generation != 0, not
                // native-owned) on the slot declines with ExitHostAdopted
                // before any clear/wake, without mutating ExitRecord.
                let passes = carrick_sched_core::OwedPasses::new();
                let child_id = turn.child.as_ref().unwrap().0.id;
                let adopted_identity = carrick_sched_core::ThreadIdentity {
                    generation: 1,
                    ..a.zone.record(child_id).identity()
                };
                let adopted_id = a.zone.alloc_record(adopted_identity).unwrap();
                assert!(
                    !a.zone.record(adopted_id).is_unadopted_birth()
                        && !a.zone.record(adopted_id).has_native_execution_owner()
                );
                assert!(
                    a.zone
                        .requeue_checkpoint_head(SLOT, adopted_id, &passes)
                        .is_queued()
                );
                assert_eq!(a.zone.switch_in(SLOT, &passes), Some(adopted_id));
                a.zone.install_space(SLOT, a.mm).unwrap();
                turn.current = Some(a.zone.record_ref(adopted_id));
                turn.binding.task = EntryTaskKey::from_raw(adopted_identity.tid);
                turn.binding.thread_generation =
                    EntryThreadGeneration::from_raw(adopted_identity.serial);
                turn.binding.generation = SnapshotGeneration::from_raw(1);
                assert_eq!(turn.syscall(93, [0; 6]), dispatch::CompletionRoute::Forward);
                assert_eq!(turn.words[1], 7);
                assert_eq!(turn.wakes, 0);
                assert_eq!(
                    a.zone.release_current(
                        SLOT,
                        adopted_id,
                        &carrick_sched_core::BoundedSpin(1024),
                        &passes
                    ),
                    carrick_sched_core::CurrentRelease::Released
                );
                turn.enter_child();
                assert_eq!(turn.context.result(), 0);
                assert_eq!(turn.syscall(93, [0; 6]), dispatch::CompletionRoute::Served);
                assert_eq!(turn.words, [7, 0]);
                assert_eq!(turn.wakes, 1);
                assert_eq!(a.page.live(), 1);
                assert_eq!(peer.words, [71, 72]);
                assert_eq!(b.page.live(), 1);
                assert_eq!(a.served.load(Ordering::Relaxed), 2 * (round + 1));
                assert_eq!(a.refused.load(Ordering::Relaxed), 2 * (round + 1));
                assert_eq!(b.served.load(Ordering::Relaxed), 0);
                assert_eq!(b.refused.load(Ordering::Relaxed), 0);
                a.page.reap(entry).unwrap();
                assert!(a.zone.live(turn.child.as_ref().unwrap().0).is_none());
            }
            assert_eq!(
                peer.syscall(220, [FLAGS & !0x100, 0xdead0000, 0, 0, 0, 0]),
                dispatch::CompletionRoute::Forward
            );
            assert_eq!(peer.words, [71, 72]);
        }
    }
}

/// #3352, both ISAs' production policy: on a page whose carrier runs only
/// the root's executor, a valid thread clone is served as `EAGAIN` before any
/// tid output, pool claim or birth; restamped `Siblings`, it is born.
pub fn x5_clone_on_a_root_only_carrier_is_eagain() {
    for x86 in [false, true] {
        let process = Process::new(9);
        process.page.publish_thread_executors(
            carrick_personality_linux::abi::thread::ThreadExecutors::RootOnly,
        );
        let entry = process
            .page
            .stock(
                0,
                EntryIdentity {
                    tid: 50,
                    visible_tid: 7,
                    thread_serial: 5050,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap();
        process.slots[1]
            .reset_for_host_birth(BlockedMask(0))
            .unwrap();
        let args = [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0];
        let mut turn = Turn::new(&process, x86);
        assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
        assert_eq!(turn.context.result(), -11, "x86={x86}: EAGAIN");
        assert_eq!(process.no_executor.load(Ordering::Relaxed), 1);
        assert_eq!(turn.words, [71, 72], "x86={x86}: no tid output");
        assert_eq!(process.page.live(), 1);
        assert_eq!(
            process.page.state(0),
            Some((entry.generation(), EntryState::Reserved)),
            "x86={x86}: no pool claim"
        );
        assert!(turn.child.is_none(), "x86={x86}: no birth");
        process.page.publish_thread_executors(
            carrick_personality_linux::abi::thread::ThreadExecutors::Siblings,
        );
        let mut turn = Turn::new(&process, x86);
        assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
        assert_eq!(turn.words, [7, 7], "x86={x86}: born with siblings");
        assert!(turn.child.is_some());
    }
}

pub fn x5_clone_on_an_unstamped_carrier_is_eagain() {
    for x86 in [false, true] {
        let process = Process::new_unstamped(9);
        let entry = process
            .page
            .stock(
                0,
                EntryIdentity {
                    tid: 50,
                    visible_tid: 7,
                    thread_serial: 5050,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap();
        process.slots[1]
            .reset_for_host_birth(BlockedMask(0))
            .unwrap();
        let mut turn = Turn::new(&process, x86);
        assert_eq!(
            turn.syscall(220, [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0]),
            dispatch::CompletionRoute::Served
        );
        assert_eq!(turn.context.result(), -11, "x86={x86}: EAGAIN");
        assert_eq!(process.no_executor.load(Ordering::Relaxed), 1);
        assert_eq!(turn.words, [71, 72], "x86={x86}: no tid output");
        assert_eq!(process.page.live(), 1);
        assert_eq!(
            process.page.state(0),
            Some((entry.generation(), EntryState::Reserved)),
        );
        assert!(turn.child.is_none(), "x86={x86}: no birth");
    }
}

/// #3948 L4d: the exit's release is bound to the proof its slot owner minted
/// when the exit read its record. If that record is released and a new
/// incarnation of the same thread runs on the slot before the release, the
/// real exit policy refuses: nothing is retired, the member stays live, and
/// a fresh exit (a fresh proof) then retires the reborn record.
pub fn x5_exit_refuses_a_release_proof_from_an_earlier_incarnation() {
    for x86 in [false, true] {
        let a = Process::new(7);
        let mut turn = Turn::new(&a, x86);
        let entry = a
            .page
            .stock(
                0,
                EntryIdentity {
                    tid: 50,
                    visible_tid: 7,
                    thread_serial: 5050,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap();
        a.slots[1].reset_for_host_birth(BlockedMask(0)).unwrap();
        let args = [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0];
        assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
        turn.enter_child();
        let first = turn.current.unwrap();
        turn.stale_release = true;
        turn.args = [0; 6];
        assert!(
            carrick_personality_linux::lifecycle::invoke(
                carrick_personality_linux::lifecycle::LifecycleCall::Exit,
                &mut turn,
            )
            .is_none(),
            "x86={x86}: a stale proof retired the thread"
        );
        assert!(!turn.stale_release, "x86={x86}: the release was reached");
        assert!(turn.handoff.is_none(), "x86={x86}: no handoff receipt");
        assert_eq!(a.page.live(), 2, "x86={x86}: the member is still live");
        assert_eq!(
            a.page.state(entry.index()),
            Some((entry.generation(), EntryState::Born)),
            "x86={x86}: no exit admission was committed"
        );
        let reborn = turn.current.unwrap();
        assert_ne!(reborn, first);
        assert!(a.zone.live(reborn).is_some(), "x86={x86}");
        // A fresh exit mints a fresh proof for the reborn record.
        let parent = a
            .zone
            .alloc_record(ThreadIdentity {
                tid: 40,
                serial: 1000,
                mm: a.mm,
                generation: 1,
                ..a.zone.record(reborn.id).identity()
            })
            .unwrap();
        assert!(
            a.zone
                .requeue_preempted(
                    SlotId::new(1),
                    parent,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(turn.syscall(93, [0; 6]), dispatch::CompletionRoute::Served);
        assert!(a.zone.live(reborn).is_none(), "x86={x86}: retired");
        assert_eq!(a.page.live(), 1, "x86={x86}");
    }
}

/// #685: an in-zone exit that cleared and woke the CLEARTID word, then lost
/// `release_current` to a host claim, declines the rest of the exit. The
/// re-run exit (in the zone or on the host lane) must not clear and wake a
/// second time: the control slot records the clear.
pub fn x5_exit_requeued_after_wake_wakes_once() {
    for (x86, replace_clear) in [(false, false), (true, false), (false, true), (true, true)] {
        let a = Process::new(7);
        let mut turn = Turn::new(&a, x86);
        let entry = a
            .page
            .stock(
                0,
                EntryIdentity {
                    tid: 50,
                    visible_tid: 7,
                    thread_serial: 5050,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                    ),
                    uid_credit: 1,
                },
            )
            .unwrap();
        a.slots[1].reset_for_host_birth(BlockedMask(0)).unwrap();
        let args = [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0];
        assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
        assert_eq!(turn.words, [7, 7]);
        turn.enter_child();
        assert_eq!(a.slots[1].clear_child_tid(), 0x1004);
        let parent = a
            .zone
            .alloc_record(ThreadIdentity {
                tid: 40,
                serial: 1000,
                mm: a.mm,
                generation: 1,
                ..a.zone.record(turn.current.unwrap().id).identity()
            })
            .unwrap();
        assert!(
            a.zone
                .requeue_preempted(
                    SlotId::new(1),
                    parent,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        let before_clear = turn.clears;
        turn.replace_clear_on_wake = replace_clear;
        turn.fail_release = true;
        // Drive the real Linux exit policy directly: the injected object
        // park creates a new scheduler generation, so an entry token captured
        // before that deliberately injected park must not authorize its return.
        // The subsequent retry below uses a fresh authenticated dispatch turn.
        turn.args = [0; 6];
        assert!(
            carrick_personality_linux::lifecycle::invoke(
                carrick_personality_linux::lifecycle::LifecycleCall::Exit,
                &mut turn,
            )
            .is_none()
        );
        assert_eq!((turn.words[1], turn.wakes), (0, 1));
        assert_eq!(turn.clears - before_clear, 1);
        assert!(a.zone.live(a.zone.record_ref(parent)).is_some());
        if replace_clear {
            assert_eq!(a.slots[1].clear_child_tid(), 0x2000);
            assert!(!a.slots[1].child_tid_cleared_in_zone_at(0x1004));
            continue;
        }
        assert_eq!(a.slots[1].clear_child_tid(), 0, "no clear left pending");
        assert!(
            a.slots[1].child_tid_cleared_in_zone_at(0x1004),
            "the host lane sees the in-zone clear"
        );
        assert!(!a.slots[1].child_tid_cleared_in_zone_at(0x1000));
        let clears = turn.clears;
        // The exit re-runs in the zone: it retires without a second clear
        // or wake.
        assert_eq!(turn.syscall(93, [0; 6]), dispatch::CompletionRoute::Served);
        assert_eq!(
            (turn.clears - clears, turn.wakes),
            (0, 1),
            "a second clear or wake reached the joiner's word"
        );
        a.page.reap(entry).unwrap();
        // A newer address from set_tid_address replaces the record.
        a.slots[1].set_clear_child_tid(0x2000);
        assert_eq!(a.slots[1].clear_child_tid(), 0x2000);
        assert!(!a.slots[1].child_tid_cleared_in_zone_at(0x1004));
    }
}

/// #2359 round 4: a thread clone whose tid copyout is refused "not now"
/// (the word's memory owner is busy, as when a sibling's exit holds the MM
/// editor) keeps its call. The clone backs out (nothing claimed, every
/// written word restored), waits for the word's owner and reruns, and the
/// rerun publishes both words. Before, the refusal answered EFAULT (or
/// forwarded) from a clone that created no thread. A refused preimage read
/// still forwards, as `arm_clone_tid_output_waits_for_sibling_in_flight_grant_publication`
/// requires.
pub fn x5_clone_tid_copy_not_yet_reruns() {
    for x86 in [false, true] {
        // The parent word's copyout, and the child word's copyout after the
        // parent word was written.
        for (address, access) in [
            (0x1000, carrick_guest_arch::Access::Write),
            (0x1004, carrick_guest_arch::Access::Write),
        ] {
            let a = Process::new(7);
            let mut turn = Turn::new(&a, x86);
            let entry = a
                .page
                .stock(
                    0,
                    EntryIdentity {
                        tid: 50,
                        visible_tid: 7,
                        thread_serial: 5050,
                        birth: carrick_core_abi::entry::BirthSerial::of_task(
                            carrick_sched_core::process::TaskSerial::from_raw_u64(1).unwrap(),
                        ),
                        uid_credit: 1,
                    },
                )
                .unwrap();
            let args = [FLAGS, 0xdead0000, 0x1000, 0x77770000, 0x1004, 0];
            turn.not_yet = Some((address, access));
            let route = turn.syscall(220, args);
            assert_ne!(
                route,
                dispatch::CompletionRoute::Forward,
                "a refused tid copy is not now, never the host's clone"
            );
            assert_eq!(
                turn.waited
                    .iter()
                    .map(|request| (request.address.raw(), request.access))
                    .collect::<Vec<_>>(),
                [(address, access)],
                "the clone waited for the refused word's owner"
            );
            assert_eq!(turn.words, [71, 72], "nothing written or restored");
            assert!(turn.child.is_none(), "no thread was born");
            assert_eq!(a.page.live(), 1);
            assert_eq!(
                a.page.state(0),
                Some((entry.generation(), EntryState::Reserved))
            );
            // The rerun finds the word ready and the thread is born in ring.
            assert_eq!(turn.syscall(220, args), dispatch::CompletionRoute::Served);
            assert_eq!(turn.words, [7, 7]);
            assert!(turn.child.is_some());
            assert_eq!(turn.waited.len(), 1);
        }
    }
}
