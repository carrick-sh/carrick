//! Context switching, wait enrollment, timer expiration and CPU hardware.
use carrick_el1_abi::{
    Aarch64ParkedContext, Counters, CurrentTask, El1ExitReason, GIC_KICK_INTID, GIC_RESCHED_INTID,
    GIC_SPURIOUS_INTID, GIC_VTIMER_INTID, RecordId, SlotId, ThreadIdentity, TrapFrame, ZoneTables,
};
use carrick_sched_core::{
    IDLE_SPIN_NS, IdleVenue, OwedPasses, PREEMPT_SLICE_NS, SwitchedIn, WakeEffects, WakeMechanics,
    WakerQueue, YieldTurn,
};
use core::sync::atomic::Ordering;

/// The earliest the virtual timer is armed from now: a deadline that could
/// not be served (a busy lock, a full run queue) is retried after this.
const TIMER_RETRY_NS: u64 = 50_000;

/// The ARM mechanics of one neutral idle pass ([`carrick_sched_core::idle_pass`]).
struct ArmIdle<'s, 'a, C: ThreadCpu, U: UserWord> {
    sched: &'s mut Sched<'a, C, U>,
    /// The counter value until which the idle CPU polls before WFI.
    spin_until: u64,
    /// The counter value this pass read its timers at.
    now: u64,
    timeout_result: u64,
}

impl<C: ThreadCpu, U: UserWord> IdleVenue for ArmIdle<'_, '_, C, U> {
    fn drain(&mut self) {
        self.sched.take_irqs();
    }

    fn leaves_for_host(&mut self) -> bool {
        let sched = &mut *self.sched;
        // A claimed process alarm (#3821) is raised by the personality's
        // ingress drain, which runs when this vCPU leaves idle.
        let leaves = sched.task.linux.has_pending_host_work()
            || sched.zone.process_alarm_pending()
            || sched.zone.slot(sched.slot).affinity_excludes_cpu();
        if leaves {
            sched.counters.exit_reasons[El1ExitReason::IdleHostWork as usize]
                .fetch_add(1, Ordering::Relaxed);
        }
        leaves
    }

    fn expire_timers(&mut self) {
        let now = self.sched.cpu.now();
        self.now = now;
        self.sched.expire_slot_timer(now, self.timeout_result);
    }

    fn deliver(&mut self, passes: OwedPasses) {
        self.sched.send_owed_passes(passes);
    }

    fn leaves_for_executor(&self) -> bool {
        true
    }

    fn keep_polling(&mut self) -> bool {
        if self.now < self.spin_until {
            self.sched.cpu.spin();
            return true;
        }
        false
    }

    fn prepare_sleep(&mut self) {
        // Park on the maintenance root: a vCPU in WFI holds no process's
        // translations, so no pause or retirement of that process has to
        // wake it (the next thread it runs installs its own space).
        self.sched.leave_space();
    }

    fn sleep_published(&mut self) {
        self.sched.program_timer(false);
    }

    fn recheck_refuses(&mut self) -> bool {
        // An affinity that excludes this CPU is ARM's own exit reason: the
        // next pass leaves, and its host executor moves the thread.
        self.sched
            .zone
            .slot(self.sched.slot)
            .affinity_excludes_cpu()
    }

    fn host_work_pending(&self) -> bool {
        // A process alarm this pass's expiry claimed never sleeps in WFI:
        // the next pass leaves for its drain (#3821).
        self.sched.task.linux.has_pending_host_work() || self.sched.zone.process_alarm_pending()
    }

    fn owed_kicks_sent(&mut self) -> bool {
        // An SGI is never owed: its send does not wait on a busy port.
        true
    }

    fn halt(&mut self) {
        self.sched
            .zone
            .counters
            .el1_wfi_entries
            .fetch_add(1, Ordering::Relaxed);
        self.sched.cpu.wait_for_interrupt();
    }

    fn rejoin(&mut self) {
        let (zone, slot) = (self.sched.zone, self.sched.slot);
        self.sched
            .owing(|passes| zone.enter_idle(slot, false, passes));
    }

    fn end_pass(&mut self) {}

    fn stop(&mut self, point: carrick_sched_core::IdleStop) {
        #[cfg(any(test, feature = "host-test"))]
        if point == carrick_sched_core::IdleStop::IdlePublished {
            self.sched.cpu.before_idle_wfi();
        }
        let _ = point;
    }
}

#[path = "sched/object_wait.rs"]
pub mod object_wait;

#[path = "sched/entry_switch.rs"]
pub mod entry_switch;

/// Per-slot latch recording that this EL1 entry started a fresh preemption
/// slice (via a thread switch or first runnable publication) whose hardware
/// timer must be re-anchored at [`El1Exit::seal`] right before `eret`, after
/// return preparation (`arm_signal_user_return`, descriptor drain, and
/// `cpu_enter_user`), matching x86 CPL0's `arm_slice` before `iretq`.
mod slice_start {
    use carrick_el1_abi::SlotId;

    #[cfg(target_os = "none")]
    mod cell {
        use carrick_el1_abi::SlotId;
        use core::sync::atomic::{AtomicBool, Ordering};

        static OWED: [AtomicBool; carrick_sched_core::ZONE_SLOTS] =
            [const { AtomicBool::new(false) }; carrick_sched_core::ZONE_SLOTS];

        pub(super) fn swap(slot: SlotId, value: bool) -> bool {
            OWED[usize::from(slot.raw())].swap(value, Ordering::Relaxed)
        }
    }

    #[cfg(not(target_os = "none"))]
    mod cell {
        use carrick_el1_abi::SlotId;

        std::thread_local! {
            static OWED: [core::cell::Cell<bool>; carrick_sched_core::ZONE_SLOTS] =
                const { [const { core::cell::Cell::new(false) }; carrick_sched_core::ZONE_SLOTS] };
        }

        pub(super) fn swap(slot: SlotId, value: bool) -> bool {
            OWED.with(|owed| owed[usize::from(slot.raw())].replace(value))
        }
    }

    pub(super) fn owe(slot: SlotId) {
        let _ = cell::swap(slot, true);
    }

    pub(super) fn take(slot: SlotId) -> bool {
        cell::swap(slot, false)
    }
}

/// Owe a slice-timer refresh at [`El1Exit::seal`] for `slot` when an EL1
/// signal-frame transition (caught-signal delivery or `rt_sigreturn`) spent
/// time in EL1 and is about to resume EL0 on a handler or restored PC.
pub fn owe_slice_refresh(slot: SlotId) {
    slice_start::owe(slot);
}

fn ns_to_ticks(ns: u64, freq: u64) -> u64 {
    (u128::from(ns) * u128::from(freq) / 1_000_000_000) as u64
}

/// The execution venue that owns an EL1 exit for the loaded slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeEntryVenue {
    /// Host carrier / executor owns the exit.
    Host,
    /// Host-loaded execution whose signal table and synchronous permission-fault
    /// delivery belong to the native process owner, while IRQ host work,
    /// first-touch supply and forwarded syscalls remain on the host path.
    SignalOwner,
    /// Native process execution record owns the exit.
    NativeProcess(RecordId),
}

impl NativeEntryVenue {
    /// Select the execution venue for the loaded slot using explicit lifecycle
    /// and control references (used by EL1 entry points and host-memory tests).
    pub fn select_with_lifecycle(
        zone: &ZoneTables,
        slot: SlotId,
        task: &CurrentTask,
        page: &carrick_el1_abi::ThreadLifecyclePage,
        control: &carrick_el1_abi::ThreadControlSlot,
    ) -> Self {
        Self::select_for_slot(
            zone,
            slot,
            task,
            zone.slot(slot).current(),
            Some((page, control)),
        )
    }

    /// Select the execution venue from the published task metadata.
    pub fn select(zone: &ZoneTables, slot: SlotId, task: &CurrentTask) -> Self {
        Self::select_for_slot(
            zone,
            slot,
            task,
            zone.slot(slot).current(),
            task.lifecycle_refs(),
        )
    }

    /// Select the venue of a user fault on `slot`. A registered home is
    /// switched in for its whole load (#4258, M4), so the current record
    /// decides for it like for any other ring thread. A fault that finds one
    /// at rest is refused, and counted: the host's mailbox would supply a
    /// thread the ring owns.
    pub fn select_fault(
        zone: &ZoneTables,
        slot: SlotId,
        task: &CurrentTask,
    ) -> Result<Self, carrick_sched_core::RetainedHomeRefusal> {
        match zone.unswitched_home(slot) {
            Some(refusal) => Err(refusal),
            None => Ok(Self::select(zone, slot, task)),
        }
    }

    /// Native service exit may resume a retained host home before switching it
    /// into the scheduler. IRQ and fault entry must use only the current record.
    pub fn select_service_with_lifecycle(
        zone: &ZoneTables,
        slot: SlotId,
        task: &CurrentTask,
        page: &carrick_el1_abi::ThreadLifecyclePage,
        control: &carrick_el1_abi::ThreadControlSlot,
    ) -> Self {
        Self::select_for_slot(
            zone,
            slot,
            task,
            zone.slot(slot)
                .current()
                .or_else(|| zone.slot(slot).host_record()),
            Some((page, control)),
        )
    }

    fn select_for_slot(
        zone: &ZoneTables,
        slot: SlotId,
        task: &CurrentTask,
        record: Option<RecordId>,
        lifecycle: Option<(
            &carrick_el1_abi::ThreadLifecyclePage,
            &carrick_el1_abi::ThreadControlSlot,
        )>,
    ) -> Self {
        // Execution custody survives exec/group-exit admission closing. These
        // records have no loaded host task to receive a forwarded exception.
        if let Some(record) = record.filter(|record| zone.record(*record).is_native_owned()) {
            return Self::NativeProcess(record);
        }
        let Some((page, control)) = lifecycle else {
            return Self::Host;
        };
        if !task.owns_lifecycle_page(page)
            || !task.owns_control_slot(control)
            || !carrick_el1_abi::Lifecycle::gate(page).serves_ring()
        {
            return Self::Host;
        }
        let mm = task.mm.key.load(Ordering::Acquire);
        if mm != 0 && zone.installed_space(slot) == mm && control.native_signal_owner() {
            return Self::SignalOwner;
        }
        Self::Host
    }
}

/// The CPU state and the per-vCPU hardware the in-guest scheduler uses.
pub trait ThreadCpu {
    /// Save the running thread's `frame` and live state into `ctx`, with
    /// the syscall position the frame carries (#2900).
    fn save(&mut self, frame: &TrapFrame, ctx: &mut Aarch64ParkedContext);
    /// Make `ctx` the running thread: fill `frame` and load live state.
    fn load(&mut self, frame: &mut TrapFrame, ctx: &Aarch64ParkedContext);
    /// Publish the running thread's EL0 stack pointer (`SP_EL0`), which a
    /// handler entry resumes on (#2900).
    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa);
    /// ISA entry after a selected record is installed, before ERET.
    fn resume_lifecycle(
        &mut self,
        _zone: &ZoneTables,
        _task: &CurrentTask,
        _slot: SlotId,
        _record: RecordId,
    ) -> ResumeAction {
        ResumeAction::NoPending
    }
    /// Settle a pending host-work boundary while the exact switched record is
    /// still current. Personality owners may park the record and publish its
    /// handoff; host-owned records retain the default direct host boundary.
    fn host_work_boundary(
        &mut self,
        _zone: &ZoneTables,
        _task: &CurrentTask,
        _slot: SlotId,
        _record: RecordId,
        _frame: &mut TrapFrame,
        _counters: &Counters,
    ) -> carrick_el1_abi::Action {
        carrick_el1_abi::Action::Forward
    }
    /// Install translation roots (`TTBR0_EL1`, `TTBR1_EL1`), effective for
    /// everything after the call.
    fn set_translation(&mut self, ttbr0: u64, ttbr1: u64);
    /// The live `TTBR0_EL1`, which authenticates a switch-in that keeps the
    /// installed address space (#1100). `None`: this CPU cannot report it (a
    /// test stand-in that never installed a root, or an ISA whose switch
    /// does not run this path); switch-in must install through the gate
    /// rather than keeping an unauthenticated root.
    fn live_ttbr0(&self) -> Option<u64>;
    /// Invalidate, on every PE, the stage-1 translations of the ASID in
    /// `ttbr0` (`TLBI ASIDE1IS`), complete before the call returns.
    fn invalidate_asid(&mut self, ttbr0: u64);
    /// The virtual counter (`CNTVCT_EL0`).
    fn now(&self) -> u64;
    /// The counter frequency (`CNTFRQ_EL0`), in Hz.
    fn freq(&self) -> u64;
    /// Arm the EL1 virtual timer at `cval` (`None`: disarm it).
    fn set_timer(&mut self, cval: Option<u64>);
    /// Write `ICC_SGI1R_EL1` (after making prior stores visible).
    fn send_sgi(&mut self, sgi1r: u64);
    /// Publish a scheduler reschedule to one issued CPU slot. `target` is the
    /// architecture's stored route; ARM retains its exact SGI encoding.
    fn send_resched(&mut self, slot: SlotId, target: u64) {
        if target == carrick_sched_core::HOST_RESCHEDULE_TARGET {
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            if crate::isa::aarch64::cross_hvc_residency_kick(slot).is_err() {
                hw::fatal_entry_binding(
                    carrick_el1_abi::EntryBindingFatalReason::HostRescheduleKick,
                );
            }
            #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
            {
                let _ = slot;
                self.send_sgi(target);
            }
            return;
        }
        self.send_sgi(target | (u64::from(GIC_RESCHED_INTID) << 24));
    }
    /// Acknowledge the highest-priority pending interrupt (`ICC_IAR1_EL1`);
    /// [`GIC_SPURIOUS_INTID`] when none is pending.
    fn ack_irq(&mut self) -> u32;
    /// Complete `intid` (`ICC_EOIR1_EL1`).
    fn end_irq(&mut self, intid: u32);
    /// Wait for an interrupt (`WFI`), with IRQs masked at EL1: a pending
    /// interrupt ends the wait, and it may also end early.
    fn wait_for_interrupt(&mut self);
    /// Host-test rendezvous at the last idle boundary before WFI.
    #[cfg(any(test, feature = "host-test"))]
    fn before_idle_wfi(&mut self) {}
    /// Host-test rendezvous after futex enrollment, while its bucket is held.
    #[cfg(any(test, feature = "host-test"))]
    fn after_wait_enqueue(&mut self) {}
    /// One iteration of an idle poll.
    fn spin(&mut self);
    /// One step of a wait this CPU spins through with interrupts masked
    /// ([`crate::lock::masked_wait_relax`]). A CPU that owes its peers an
    /// acknowledgement only it can give serves it here; one that owes none
    /// only spins.
    fn masked_wait_relax(&mut self) {
        core::hint::spin_loop();
    }
    /// This vCPU's `ICC_SGI1R_EL1` routing bits, from `MPIDR_EL1`.
    fn own_sgi_target(&self) -> u64;
}

/// A loaded frame whose saved position is corrupt, or whose rewind would
/// underflow, names no instruction to rerun: a broken invariant.
#[track_caller]
fn corrupt_frame_position() -> ! {
    crate::substrate::ring_fatal!(
        carrick_el1_abi::EntryBindingFatalReason::EntryBinding,
        "el1::sched",
        "loaded frame has no syscall instruction to rerun (#2900)"
    )
}

/// Scheduler effect of the native owner resume checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeAction {
    NoPending,
    /// Retry from a checkpoint whose saved PC already names the syscall.
    RetrySavedSyscall,
    RetrySyscall,
    Returned(carrick_guest_arch::NativeReturnWord),
    Left,
}

enum LoadResult {
    Running,
    NeedsHost,
    Left,
}

/// Reads guest user memory.
pub trait UserWord {
    /// The 32-bit word at `uaddr`, or `None` if EL0 cannot read it.
    fn read_u32(&self, task: &CurrentTask, uaddr: u64) -> Option<u32>;
    /// The 64-bit word at `uaddr`, or `None` if EL0 cannot read it.
    fn read_u64(&self, task: &CurrentTask, uaddr: u64) -> Option<u64>;
}

pub use carrick_guest_arch::sgi_target_of;

/// The running thread's identity, as the host published it (for the
/// host-loaded thread) or EL1 did after a switch.
pub fn identity_of(task: &CurrentTask, affinity: u64) -> ThreadIdentity {
    ThreadIdentity {
        tid: task.execution.task.load(Ordering::Relaxed),
        serial: task.mm.thread_generation.load(Ordering::Relaxed),
        mm: task.mm.key.load(Ordering::Relaxed),
        file_table: task.linux.file_table.load(Ordering::Relaxed),
        generation: task.execution.generation.load(Ordering::Relaxed).raw(),
        affinity_source: task.lifecycle_refs().map_or(
            carrick_sched_core::AffinitySource::UNBOUND,
            |(_, control)| control.affinity_source(),
        ),
        affinity,
        lifecycle_page: task.metadata.lifecycle_page.load(Ordering::Acquire),
        control_slot: task.metadata.control_slot.load(Ordering::Acquire),
    }
}

/// Publish the switched-in thread as the slot's running task (its process
/// too: EL1 may have switched the vCPU to another address space).
fn publish_identity(task: &CurrentTask, id: ThreadIdentity) {
    task.execution.task.store(id.tid, Ordering::Relaxed);
    task.mm
        .thread_generation
        .store(id.serial, Ordering::Relaxed);
    task.linux
        .file_table
        .store(id.file_table, Ordering::Relaxed);
    task.mm.key.store(id.mm, Ordering::Relaxed);
    task.publish_lifecycle(id.lifecycle_page, id.control_slot);
    task.execution.generation.store(
        carrick_el1_abi::SnapshotGeneration::from_raw(id.generation),
        Ordering::Release,
    );
}

/// How a futex syscall EL1 served ended.
pub use carrick_core::Served;

/// What the in-guest scheduler works with on one vCPU slot.
pub struct Sched<'a, C: ThreadCpu, U: UserWord> {
    pub zone: &'a ZoneTables,
    pub slot: SlotId,
    pub task: &'a CurrentTask,
    pub cpu: &'a mut C,
    pub user: &'a U,
    pub counters: &'a Counters,
    pub handoff: Option<&'a mut Option<carrick_el1_abi::EntryHandoffReceipt<Aarch64ParkedContext>>>,
}

/// What [`Sched::take_irqs`] acknowledged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IrqsTaken {
    pub kick: bool,
    pub timer: bool,
    pub resched: bool,
}

impl<C: ThreadCpu, U: UserWord> Sched<'_, C, U> {
    pub(crate) fn record_handoff(
        &mut self,
        receipt: Option<carrick_el1_abi::EntryHandoffReceipt<Aarch64ParkedContext>>,
    ) {
        if let Some(destination) = self.handoff.as_deref_mut() {
            *destination = receipt;
        }
    }
    fn current_record(&self) -> Result<carrick_el1_abi::RecordId, carrick_sched_core::Exhausted> {
        let record = self.zone.current_or_new(
            self.slot,
            identity_of(self.task, self.zone.slot(self.slot).affinity()),
        )?;
        #[cfg(target_os = "none")]
        if let Some((_, slot)) = self.task.lifecycle_refs() {
            slot.bind_zone_record(self.zone.record_ref(record));
        }
        Ok(record)
    }
    pub fn ticks(&self, ns: u64) -> u64 {
        ns_to_ticks(ns, self.cpu.freq())
    }

    /// Serve a futex wake in the ring. It always finishes here (#1941): a
    /// waiter no slot may take now is queued on this slot for the host to
    /// relocate, and a `futex_waitv` waiter goes to its host continuation
    /// through the completion chain; both owe the host boundary this
    /// slot's exit gives. A forwarded wake has no server in a ring-owned
    /// fork child (its answer was ENOSYS, and the waiter slept forever).
    pub fn wake_word(
        &mut self,
        frame: &mut TrapFrame,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        count: u32,
    ) -> Served {
        self.wake_word_for(
            frame,
            carrick_sched_core::FutexQueueKey::Mm { mm, uaddr },
            bitset,
            count,
        )
    }

    pub fn wake_word_for(
        &mut self,
        frame: &mut TrapFrame,
        key: carrick_sched_core::FutexQueueKey,
        bitset: u32,
        count: u32,
    ) -> Served {
        let (zone, slot) = (self.zone, self.slot);
        let before = WakerQueue::observe(zone, slot);
        let Some(guard) = zone.futex_bucket_for(key) else {
            frame.x[0] = 0;
            return Served::Returned { switched: false };
        };
        let mut effects = WakeEffects::default();
        let n = zone.wake_placed_for(guard, key, bitset, count, slot, &mut effects);
        effects.apply(zone, slot, before, self);
        frame.x[0] = u64::from(n);
        Served::Returned { switched: false }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wait_word(
        &mut self,
        frame: &mut TrapFrame,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        expected: u32,
        deadline: Option<u64>,
        mismatch_result: u64,
        timeout_result: u64,
        interrupt: impl FnOnce(
            carrick_sched_core::RecordRef,
        ) -> Option<carrick_guest_arch::NativeReturnWord>,
    ) -> Option<Served> {
        self.wait_word_with(
            frame,
            mm,
            uaddr,
            bitset,
            expected,
            deadline,
            mismatch_result,
            timeout_result,
            interrupt,
            |user, task, address| {
                user.read_u32(task, address)
                    .ok_or(carrick_core::user_copy::atomic_word_refusal(
                        carrick_guest_arch::UserVa::new(address),
                        carrick_guest_arch::Access::Read,
                    ))
            },
        )
        .ok()
        .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wait_word_with(
        &mut self,
        frame: &mut TrapFrame,
        mm: u64,
        uaddr: u64,
        bitset: u32,
        expected: u32,
        deadline: Option<u64>,
        mismatch_result: u64,
        timeout_result: u64,
        interrupt: impl FnOnce(
            carrick_sched_core::RecordRef,
        ) -> Option<carrick_guest_arch::NativeReturnWord>,
        read_word: impl FnOnce(
            &U,
            &CurrentTask,
            u64,
        ) -> Result<u32, carrick_core::user_copy::CopyOutcome>,
    ) -> Result<Option<Served>, carrick_core::user_copy::CopyOutcome> {
        self.wait_word_with_key(
            frame,
            mm,
            carrick_sched_core::FutexQueueKey::Mm { mm, uaddr },
            carrick_guest_arch::UserVa::new(uaddr & !3),
            bitset,
            expected,
            deadline,
            mismatch_result,
            timeout_result,
            interrupt,
            read_word,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wait_word_with_key(
        &mut self,
        frame: &mut TrapFrame,
        mm: u64,
        key: carrick_sched_core::FutexQueueKey,
        user_address: carrick_guest_arch::UserVa,
        bitset: u32,
        expected: u32,
        deadline: Option<u64>,
        mismatch_result: u64,
        timeout_result: u64,
        interrupt: impl FnOnce(
            carrick_sched_core::RecordRef,
        ) -> Option<carrick_guest_arch::NativeReturnWord>,
        read_word: impl FnOnce(
            &U,
            &CurrentTask,
            u64,
        ) -> Result<u32, carrick_core::user_copy::CopyOutcome>,
    ) -> Result<Option<Served>, carrick_core::user_copy::CopyOutcome> {
        let (zone, slot) = (self.zone, self.slot);
        let Some(guard) = zone.futex_bucket_for(key) else {
            return Ok(None);
        };
        let word = match read_word(self.user, self.task, user_address.raw()) {
            Ok(word) => word,
            Err(refusal) => {
                drop(guard);
                return Err(refusal);
            }
        };
        if word != expected {
            drop(guard);
            frame.x[0] = mismatch_result;
            return Ok(Some(Served::Returned { switched: false }));
        }
        // An expired deadline (the zone timer's rule: at or before the
        // counter) answers before any park is published, so neither a
        // pending signal nor a racing wake can claim it (#3174).
        if deadline.is_some_and(|deadline| deadline <= self.cpu.now()) {
            drop(guard);
            frame.x[0] = timeout_result;
            return Ok(Some(Served::Returned { switched: false }));
        }
        let fresh = zone.slot(slot).current().is_none();
        let Ok(record) = self.current_record() else {
            return Ok(None);
        };
        let Some(start) = carrick_core::entry::prepare_handoff(
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
            carrick_el1_abi::BornInZoneSource { zone, slot },
            record,
        ) else {
            drop(guard);
            if fresh {
                zone.discard_unpublished(slot, record);
            }
            return Ok(None);
        };
        // SAFETY: this vCPU runs the thread `record` holds (a fresh home
        // record, or the switched-in `OnCpu` one); nobody else may touch it
        // until the park below is published.
        self.cpu
            .save(frame, unsafe { zone.record(record).ctx_mut() });
        let seq = zone.next_seq(record);
        // Reserve one exact record lease before publishing its timed park.
        if deadline.is_some()
            && zone
                .arm_timer_result(
                    slot,
                    record,
                    seq,
                    carrick_guest_arch::NativeReturnWord(timeout_result),
                )
                .is_err()
        {
            drop(guard);
            if fresh {
                zone.discard_unpublished(slot, record);
            }
            return Ok(None);
        }
        let address = carrick_guest_arch::UserVa::new(user_address.raw() & !3);
        let enrollment = carrick_sched_core::FutexEnrollment {
            address,
            expected,
            observed: word,
            frame: carrick_el1_abi::ReservationMm::new(mm)
                .and_then(|mm| crate::isa::futex_grant_observation(mm, address)),
        };
        if zone
            .enqueue_observed_for(&guard, record, seq, key, bitset, 0, Some(enrollment))
            .is_err()
        {
            zone.cancel_timer_admission(zone.record_ref(record));
            drop(guard);
            if fresh {
                zone.discard_unpublished(slot, record);
            }
            return Ok(None);
        }
        #[cfg(any(test, feature = "host-test"))]
        self.cpu.after_wait_enqueue();
        // Probe once after enrollment under the same bucket that serializes
        // signal interruption with park publication. Never consume the signal.
        if let Some(result) = interrupt(zone.record_ref(record)) {
            zone.withdraw_guest_park(&guard, record);
            drop(guard);
            frame.x[0] = result.0;
            return Ok(Some(Served::Returned { switched: false }));
        }
        zone.set_deadline(record, deadline.unwrap_or(0));
        let receipt = self.owing(|passes| {
            carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(seq),
                passes,
            )
        });
        if receipt.is_none() {
            drop(guard);
            if fresh {
                zone.discard_unpublished(slot, record);
            }
            return Ok(None);
        }
        drop(guard);
        self.record_handoff(receipt);
        zone.clear_current(slot);
        zone.counters.el1_parks.fetch_add(1, Ordering::Relaxed);
        // The next thread runs from the entry, never under this park (#3093).
        Ok(Some(self.defer_run_next(timeout_result)))
    }

    /// The running thread parked (or exited in the zone): run the next
    /// runnable thread, or leave for the host when that thread needs its
    /// executor, or idle.
    pub fn run_next(&mut self, frame: &mut TrapFrame, timeout_result: u64) -> Served {
        match self.run_ready(frame) {
            Some(progress) => progress,
            None => self.idle(frame, timeout_result),
        }
    }

    /// Consume already-ready zone work after an owned native park. No work
    /// leaves the caller's host handoff intact, so its execution capacity can
    /// be released without sending a native child to a host-task adopter.
    pub fn run_ready(&mut self, frame: &mut TrapFrame) -> Option<Served> {
        if let Some(served) = self.enforce_affinity(frame) {
            return Some(served);
        }
        loop {
            let (zone, slot) = (self.zone, self.slot);
            if let Some(switched) = self.owing(|passes| zone.switch_in_full(slot, passes)) {
                match self.load(frame, switched) {
                    LoadResult::Running => return Some(Served::Returned { switched: true }),
                    LoadResult::NeedsHost => return Some(self.service_exit()),
                    LoadResult::Left => continue,
                }
            }
            break;
        }
        if self.zone.head_needs_host(self.slot) {
            return Some(self.service_exit());
        }
        None
    }

    /// Enforce the current record's placement at an IRQ or completed-entry
    /// boundary. Syscall callers consume completion authority first, so the
    /// saved frame contains the completed result before publication.
    pub fn enforce_affinity(&mut self, frame: &mut TrapFrame) -> Option<Served> {
        if !self.zone.current_affinity_excludes_cpu(self.slot) || !self.park_preempted(frame) {
            return None;
        }
        let mut effects = WakeEffects::default();
        self.zone.migrate_queued(self.slot, &mut effects);
        self.send_sgis(&effects);
        Some(self.service_exit())
    }

    /// A thread EL1 just created (`clone`), unpublished and with the context
    /// its creator wrote, joins this vCPU's run queue: it runs when the
    /// running thread parks, when an idle vCPU steals it, or when the slice
    /// ends (the tick migrates it to an idle vCPU first).
    ///
    /// A refusal (the record's claim moved before publication) is returned
    /// to the birth owner, which fails closed: a born thread on no run queue
    /// would never run (#1100).
    pub fn enqueue_born(&mut self, record: carrick_el1_abi::RecordId) -> carrick_el1_abi::Requeue {
        let (zone, slot) = (self.zone, self.slot);
        let queued = self.owing(|passes| zone.requeue_preempted(slot, record, passes));
        if queued.is_queued() {
            self.arm_published_runnable();
        }
        queued
    }

    /// A native process fork publishes its child only after physical MM
    /// settlement. That publication has already queued the record; retain
    /// the same first-entry timer obligation as an EL1 thread birth.
    pub fn arm_published_runnable(&mut self) {
        let slot = self.slot;
        if self.zone.slot(slot).queued() == 0 {
            return;
        }
        if self.zone.slot(slot).queued_since() == 0 {
            self.zone.note_queued_since(slot, self.cpu.now());
            slice_start::owe(slot);
        }
        self.program_timer(true);
    }

    /// A guest yield is a fairness boundary for runnable work already owned
    /// by this EL1 zone. Save the caller's zero result before switching: the
    /// frame after the switch belongs to the sibling's suspended syscall.
    pub fn yield_queued(&mut self, frame: &mut TrapFrame) -> Option<Served> {
        if self.zone.yield_turn(self.slot) == YieldTurn::Keep
            || self.task.linux.has_pending_host_work()
            || self.task.lifecycle_refs().is_some_and(|(page, control)| {
                page.pending().load().0 != 0 || control.pending().load().0 != 0
            })
        {
            return None;
        }
        let fresh = self.zone.slot(self.slot).current().is_none();
        let record = self.current_record().ok()?;
        let Some(start) = carrick_core::entry::prepare_handoff(
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
            carrick_el1_abi::BornInZoneSource {
                zone: self.zone,
                slot: self.slot,
            },
            record,
        ) else {
            if fresh {
                self.zone.discard_unpublished(self.slot, record);
            }
            return None;
        };
        frame.x[0] = 0;
        let (loaded, requeue) = self.preempt_record(frame, record);
        if !requeue.is_queued() {
            return loaded.then_some(Served::Returned { switched: false });
        }
        let receipt = carrick_core::entry::publish_handoff_yield(start, requeue)?;
        self.record_handoff(Some(receipt));
        if loaded {
            self.program_timer(true);
            Some(Served::Returned { switched: true })
        } else {
            Some(self.service_exit())
        }
    }

    /// The next thread on this vCPU needs its executor: leave for the host
    /// with no thread on the vCPU; the executor takes it from the run queue.
    fn service_exit(&mut self) -> Served {
        self.counters.exit_reasons[El1ExitReason::Service as usize].fetch_add(1, Ordering::Relaxed);
        self.zone
            .counters
            .el1_service_exits
            .fetch_add(1, Ordering::Relaxed);
        Served::Idle
    }

    /// Make the switched-in thread the running one, in its address space.
    /// `NeedsHost`: EL1 may not install that address space now (a pause of it is
    /// raised, or it is unpublished or retiring); the thread went back to
    /// the head of the run queue and the vCPU must leave for its executor
    /// ([`Self::service_exit`]), which loads it.
    fn load(&mut self, frame: &mut TrapFrame, switched: SwitchedIn) -> LoadResult {
        let (zone, slot) = (self.zone, self.slot);
        let rec = zone.record(switched.record());
        // Paired with the affinity writer's claim inspection: no admission
        // may miss both the narrowed mask and the exact running-slot prompt.
        core::sync::atomic::fence(Ordering::SeqCst);
        if zone.current_affinity_excludes_cpu(slot) {
            // The frame still belongs to the previous task. Requeue the
            // target's saved context without saving these old registers.
            self.owing(|passes| zone.unswitch_refused(slot, switched, passes));
            let mut effects = WakeEffects::default();
            zone.migrate_queued(slot, &mut effects);
            self.send_sgis(&effects);
            return LoadResult::NeedsHost;
        }
        if !self.enter_space(rec.identity().mm, rec.has_native_execution_owner()) {
            self.owing(|passes| zone.unswitch_refused(slot, switched, passes));
            return LoadResult::NeedsHost;
        }
        zone.cpu_bind_record(
            slot,
            zone.record_ref(switched.record()),
            carrick_sched_core::CounterTick::new(self.cpu.now()),
        );
        // SAFETY: switch_in_full made the record OnCpu on this slot.
        let ctx = unsafe { rec.ctx_mut() };
        publish_identity(self.task, rec.identity());
        if switched.home {
            // The record identity names the thread; its namespace PID and
            // root incarnation are the host's binding, which another
            // process's record may have overwritten on this slot (#1958).
            // A registered owner's resume below republishes its own.
            self.task.restore_host_loaded();
        }
        let record = switched.record();
        let selected_result = zone.commit_switch_in(slot, switched);
        let resumed = self.cpu.resume_lifecycle(zone, self.task, slot, record);
        let retry_syscall = resumed == ResumeAction::RetrySyscall;
        let result = match resumed {
            ResumeAction::Returned(result) => Some(result.0),
            ResumeAction::NoPending => selected_result,
            // The wake only says that physical supply completed. Replaying
            // the SVC must preserve all original syscall arguments, including
            // x0, rather than installing the scheduler's wake result.
            ResumeAction::RetrySavedSyscall | ResumeAction::RetrySyscall => None,
            ResumeAction::Left => {
                // A resumed thread that parked again owed its switch to an
                // entry; the loop that loaded it chooses again instead.
                entry_switch::discharge(slot);
                zone.cpu_leave_slot(slot, carrick_sched_core::CounterTick::new(self.cpu.now()));
                self.leave_space();
                return LoadResult::Left;
            }
        };
        self.cpu.load(frame, ctx);
        // The loaded frame carries the context's position: a call already
        // at its `SVC` is never rewound again (#2900).
        if retry_syscall
            && carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(frame).is_none()
        {
            corrupt_frame_position()
        }
        self.counters.record_syscall_frame(
            if rec.has_object_operation() {
                carrick_el1_abi::SyscallFrameSource::SchedulerObjectReplay
            } else {
                match resumed {
                    ResumeAction::RetrySyscall => {
                        carrick_el1_abi::SyscallFrameSource::SchedulerOwnerReplay
                    }
                    ResumeAction::RetrySavedSyscall => {
                        carrick_el1_abi::SyscallFrameSource::SchedulerSavedReplay
                    }
                    _ => carrick_el1_abi::SyscallFrameSource::SchedulerSavedReturn,
                }
            },
            frame,
            carrick_core::entry::binding(&self.task.execution, &self.task.mm),
        );
        self.task
            .linux
            .orig_arg0
            .store(ctx.native.x[0], Ordering::Relaxed);
        if let Some(result) = result {
            frame.x[0] = result;
        }
        if zone.slot(slot).queued() != 0 {
            zone.slot(slot).restart_slice(self.cpu.now());
            slice_start::owe(slot);
        }
        self.program_timer(true);
        LoadResult::Running
    }

    /// Run address space `mm` on this vCPU. Nothing to do when it is the one
    /// installed. Otherwise the vCPU goes to the maintenance root first (so
    /// the slot's occupancy word never names a space other than the one its
    /// root translates), then publishes `mm` in the slot and reads `mm`'s
    /// gate ([`ZoneTables::install_space`], the installer's half of the
    /// Dekker pair with a page-table pause or ASID retirement), and only
    /// then installs `mm`'s roots, after invalidating its ASID if a
    /// foreign-COW publication is not yet covered.
    fn enter_space(&mut self, mm: u64, native_owned: bool) -> bool {
        let (zone, slot) = (self.zone, self.slot);
        // The word is half of "this vCPU runs `mm`" (#1100). A kept word runs
        // only with `mm`'s open grant (gate, key, no owed invalidation) and
        // with the live root being the grant's root. Every exit to the host
        // vacates the word ([`El1Exit::Idle`]), so a kept word over another
        // root is a broken invariant, never a reason to run; a refused or
        // owing grant reinstalls below, through the gate.
        if mm != 0
            && zone.installed_space(slot) == mm
            && keeps_installed_root(zone, slot, mm, self.cpu.live_ttbr0())
        {
            return true;
        }
        // A native owner has no host thread for the idle executor to load;
        // its queued record is the authority to install its published MM.
        if mm == 0
            || zone.spaces.idle_ttbr() == 0
            || (!zone.executor_has_task(slot) && !native_owned)
        {
            return false;
        }
        // Only away from a published space (one root for both halves, the
        // default memory model: nothing an EL1 switch leaves behind), so a
        // host-loaded thread can still be settled against its own roots.
        let installed = zone.installed_space(slot);
        if installed != 0 && zone.spaces.find(installed).is_none() {
            return false;
        }
        self.leave_space();
        let Some(grant) = zone.install_space(slot, mm) else {
            return false;
        };
        if let Some(published) = grant.cow_owed {
            self.cpu.invalidate_asid(grant.ttbr0);
            zone.spaces.cover_cow(grant.index, published);
            zone.counters
                .el1_cow_invalidations
                .fetch_add(1, Ordering::Relaxed);
        }
        self.cpu.set_translation(grant.ttbr0, grant.ttbr1);
        true
    }

    /// Run no address space on this vCPU: the maintenance root first, then
    /// the slot's occupancy word. A vCPU that idles in WFI holds no process's
    /// translations, so no pause of that process kicks it, and it walks no
    /// page table a retiring address space frees.
    fn leave_space(&mut self) {
        let _vacated = leave_space(self.zone, self.slot, self.cpu);
    }

    /// Nothing is runnable on this vCPU: poll, then park in WFI, until a
    /// thread is queued here (by another vCPU, or this vCPU's timer ending
    /// its timed park) or host work arrives.
    pub fn idle(&mut self, frame: &mut TrapFrame, timeout_result: u64) -> Served {
        let (zone, slot) = (self.zone, self.slot);
        zone.counters
            .el1_idle_entries
            .fetch_add(1, Ordering::Relaxed);
        zone.cpu_leave_slot(slot, carrick_sched_core::CounterTick::new(self.cpu.now()));
        zone.slot(slot).set_sgi_target(self.cpu.own_sgi_target());
        self.owing(|passes| zone.enter_idle(slot, false, passes));
        let spin_until = self.cpu.now().saturating_add(self.ticks(IDLE_SPIN_NS));
        loop {
            let pass = carrick_sched_core::idle_pass(
                zone,
                slot,
                &mut ArmIdle {
                    sched: self,
                    spin_until,
                    now: 0,
                    timeout_result,
                },
            );
            match pass {
                carrick_sched_core::IdlePass::Took(switched) => match self.load(frame, switched) {
                    LoadResult::Running => return Served::Returned { switched: true },
                    LoadResult::NeedsHost => return self.service_exit(),
                    LoadResult::Left => {
                        self.owing(|passes| zone.enter_idle(slot, false, passes));
                    }
                },
                carrick_sched_core::IdlePass::Leave(carrick_sched_core::IdleLeave::Venue) => {
                    zone.counters.el1_idle_exits.fetch_add(1, Ordering::Relaxed);
                    return Served::Idle;
                }
                carrick_sched_core::IdlePass::Leave(
                    carrick_sched_core::IdleLeave::HeadNeedsHost,
                ) => return self.service_exit(),
                carrick_sched_core::IdlePass::Again => {}
            }
        }
    }

    /// Acknowledge and complete every pending interrupt: the host kick SGI
    /// becomes pending host work, the virtual timer is disarmed (whoever
    /// needs it re-arms it), a reschedule SGI only ends a wait.
    pub fn take_irqs(&mut self) -> IrqsTaken {
        let mut taken = IrqsTaken::default();
        loop {
            let intid = self.cpu.ack_irq();
            if intid == GIC_SPURIOUS_INTID {
                return taken;
            }
            if let Some(counter) = self.counters.irq_taken.get(intid as usize) {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            match intid {
                GIC_KICK_INTID => {
                    self.task.linux.mark_pending_host_work();
                    taken.kick = true;
                }
                GIC_VTIMER_INTID => {
                    self.cpu.set_timer(None);
                    self.zone.slot(self.slot).set_timer_cval(0);
                    taken.timer = true;
                }
                GIC_RESCHED_INTID => taken.resched = true,
                _ => {}
            }
            self.cpu.end_irq(intid);
        }
    }

    /// An interrupt taken while EL0 ran on this vCPU. `Forward`: host work
    /// is pending, the vCPU leaves through the host at this EL0 boundary.
    pub fn interrupt(
        &mut self,
        frame: &mut TrapFrame,
        timeout_result: u64,
    ) -> carrick_el1_abi::Action {
        self.take_irqs();
        let action = self.interrupt_decision(frame, timeout_result);
        self.finish_interrupt(frame, action)
    }

    /// Commit the IRQ state-machine decision at its one neutral return
    /// boundary. The vector checks once more after this function returns, so
    /// work published before this check is settled here and work published
    /// after it re-enters through another IRQ frame.
    fn finish_interrupt(
        &mut self,
        frame: &mut TrapFrame,
        action: carrick_el1_abi::Action,
    ) -> carrick_el1_abi::Action {
        // `Idle` already parked the running thread (an affinity park, a
        // preemption park or a failed preempt): the vCPU leaves through the
        // service exit with no thread loaded, and pending host work rides
        // that exit. Rewriting it to `Forward` would leave at EL0 with no
        // host task loaded and retire the executor.
        if action == carrick_el1_abi::Action::Idle {
            return action;
        }
        if !self.task.linux.has_pending_host_work() {
            if action == carrick_el1_abi::Action::Forward {
                self.counters.exit_reasons[El1ExitReason::InterruptHostWork as usize]
                    .fetch_add(1, Ordering::Relaxed);
            }
            return action;
        }
        self.counters.exit_reasons[El1ExitReason::InterruptHostWork as usize]
            .fetch_add(1, Ordering::Relaxed);
        if let NativeEntryVenue::NativeProcess(record) =
            NativeEntryVenue::select(self.zone, self.slot, self.task)
        {
            let action = self.cpu.host_work_boundary(
                self.zone,
                self.task,
                self.slot,
                record,
                frame,
                self.counters,
            );
            #[cfg(target_os = "none")]
            if action == carrick_el1_abi::Action::Forward {
                hw::fatal_entry_binding(carrick_el1_abi::EntryBindingFatalReason::HostWorkForward);
            }
            return action;
        }
        carrick_el1_abi::Action::Forward
    }

    fn interrupt_decision(
        &mut self,
        frame: &mut TrapFrame,
        timeout_result: u64,
    ) -> carrick_el1_abi::Action {
        // A RESCHED receipt is only a prompt to inspect the CURRENT loaded
        // authority. A stale SGI cannot mark an allowed successor as owing work.
        if self.zone.slot(self.slot).affinity_excludes_cpu() {
            return carrick_el1_abi::Action::Forward;
        }
        if self.enforce_affinity(frame).is_some() {
            return carrick_el1_abi::Action::Idle;
        }
        if self.task.linux.has_pending_host_work() {
            return carrick_el1_abi::Action::Forward;
        }
        if self.task.mm.key.load(Ordering::Acquire) == 0 {
            return carrick_el1_abi::Action::Served;
        }
        let (zone, slot) = (self.zone, self.slot);
        let now = self.cpu.now();
        self.expire_slot_timer(now, timeout_result);
        if self.task.linux.has_pending_host_work() {
            return carrick_el1_abi::Action::Forward;
        }
        if zone.slot(slot).queued() != 0 && !zone.slot_host_loaded_on_scheduler(slot) {
            let mut since = zone.slot(slot).queued_since();
            if since == 0 {
                // Queued from another vCPU: the slice starts now.
                zone.slot(slot).restart_slice(now);
                slice_start::owe(slot);
                since = now;
            }
            if now >= since.saturating_add(self.ticks(PREEMPT_SLICE_NS)) {
                let mut effects = WakeEffects::default();
                zone.migrate_queued(slot, &mut effects);
                self.send_sgis(&effects);
                if zone.head_needs_host(slot) {
                    // The next thread needs its executor: the running one
                    // goes to the tail of the run queue with its registers,
                    // and the vCPU leaves for the host with no thread on it.
                    if self.park_preempted(frame) {
                        self.service_exit();
                        return carrick_el1_abi::Action::Idle;
                    }
                } else if zone.slot(slot).queued() != 0 {
                    if !self.preempt(frame) {
                        // The head's address space could not be installed:
                        // the preempted thread is queued behind it and the
                        // vCPU leaves for the executor, which loads the head.
                        self.service_exit();
                        return carrick_el1_abi::Action::Idle;
                    }
                } else {
                    zone.slot(slot).restart_slice(now);
                }
            }
        }
        self.program_timer(true);
        carrick_el1_abi::Action::Served
    }

    #[cfg(feature = "host-test")]
    pub fn interrupt_decision_for_test(
        &mut self,
        frame: &mut TrapFrame,
        timeout_result: u64,
    ) -> carrick_el1_abi::Action {
        self.interrupt_decision(frame, timeout_result)
    }

    #[cfg(feature = "host-test")]
    pub fn finish_interrupt_for_test(
        &mut self,
        frame: &mut TrapFrame,
        action: carrick_el1_abi::Action,
    ) -> carrick_el1_abi::Action {
        self.finish_interrupt(frame, action)
    }

    /// The idle entry (EL1 plan 1d): the executor of this vCPU has no thread
    /// to load and started the vCPU in the scheduler. Run a queued thread
    /// (`Served`: the frame is now that thread's), or leave for the host
    /// (`Idle`): host work arrived, or the next thread needs its executor.
    pub fn idle_entry(
        &mut self,
        frame: &mut TrapFrame,
        timeout_result: u64,
    ) -> carrick_el1_abi::Action {
        self.take_irqs();
        if self.task.linux.has_pending_host_work()
            || self.zone.slot(self.slot).affinity_excludes_cpu()
        {
            self.counters.exit_reasons[El1ExitReason::IdleEntryHostWork as usize]
                .fetch_add(1, Ordering::Relaxed);
            return carrick_el1_abi::Action::Idle;
        }
        match self.idle(frame, timeout_result) {
            Served::Returned { .. } => carrick_el1_abi::Action::Served,
            Served::Idle => carrick_el1_abi::Action::Idle,
        }
    }

    /// Preempt the running thread into its record at the tail of this
    /// vCPU's run queue, with nothing switched in (the next thread needs its
    /// executor). False if it could not be parked; it keeps running.
    fn park_preempted(&mut self, frame: &TrapFrame) -> bool {
        let (zone, slot) = (self.zone, self.slot);
        let Ok(prev) = self.current_record() else {
            return false;
        };
        // SAFETY: `prev` holds the running thread (a fresh home record, or
        // the switched-in OnCpu one): this vCPU is its only owner.
        self.cpu.save(frame, unsafe { zone.record(prev).ctx_mut() });
        self.owing(|passes| requeue_owned(zone, slot, prev, passes))
    }

    /// Preempt the running thread: it goes to the tail of this vCPU's run
    /// queue with its registers, and the head runs. False: the head's
    /// address space could not be installed; the vCPU must leave for its
    /// executor (both threads are queued).
    fn preempt(&mut self, frame: &mut TrapFrame) -> bool {
        if self.zone.runnable_head(self.slot).is_none() {
            return true;
        }
        let Ok(prev) = self.current_record() else {
            return true;
        };
        self.preempt_record(frame, prev).0
    }

    /// Switch `prev` out for the run queue's head. Returns whether a thread
    /// is loaded, and the exact requeue of `prev` that licenses its receipt.
    fn preempt_record(
        &mut self,
        frame: &mut TrapFrame,
        prev: carrick_el1_abi::RecordId,
    ) -> (bool, carrick_sched_core::Requeue) {
        let (zone, slot) = (self.zone, self.slot);
        let fresh = zone.slot(slot).current().is_none();
        // SAFETY: `prev` holds the running thread (a fresh home record, or
        // the switched-in OnCpu one): this vCPU is its only owner.
        self.cpu.save(frame, unsafe { zone.record(prev).ctx_mut() });
        match self.owing(|passes| zone.switch_in_full(slot, passes)) {
            Some(switched) => {
                if !self.owing(|passes| requeue_owned(zone, slot, prev, passes)) {
                    // Hosted builds only: the target build failed closed.
                    return (
                        false,
                        carrick_sched_core::Requeue::Refused(zone.record(prev).claim()),
                    );
                }
                let loaded = match self.load(frame, switched) {
                    LoadResult::Running => true,
                    LoadResult::NeedsHost => false,
                    LoadResult::Left => {
                        matches!(self.run_next(frame, 0), Served::Returned { switched: true })
                    }
                };
                (loaded, carrick_sched_core::Requeue::Queued)
            }
            None => {
                // `switch_in_full` declines when the head needs its host
                // executor (`Handback::Service` or another MM), or when a
                // concurrent steal emptied the queue. Requeue `prev` behind a
                // host-needing head so this vCPU leaves for its executor;
                // otherwise discard any fresh unpublished home record and keep
                // running `prev`.
                if zone.head_needs_host(slot)
                    && self.owing(|passes| requeue_owned(zone, slot, prev, passes))
                {
                    return (false, carrick_sched_core::Requeue::Queued);
                }
                if fresh {
                    zone.discard_unpublished(slot, prev);
                }
                (
                    true,
                    carrick_sched_core::Requeue::Refused(zone.record(prev).claim()),
                )
            }
        }
    }

    /// Arm this vCPU's virtual timer for what it must next do: end this
    /// vCPU's timed park, and (while a thread `running` here has others
    /// queued behind it) end its slice.
    fn program_timer(&mut self, running: bool) {
        let (zone, slot) = (self.zone, self.slot);
        let s = zone.slot(slot);
        let mut want = zone.hardware_deadline(slot);
        if running
            && let Some(slice_end) =
                zone.slice_end(slot, self.cpu.now(), self.ticks(PREEMPT_SLICE_NS))
        {
            want = Some(want.map_or(slice_end, |deadline| deadline.min(slice_end)));
        }
        // Nothing to time: a timer still armed fires once, finds nothing to
        // do and is disarmed then (`take_irqs`), which is cheaper than a
        // disarm on every switch.
        let Some(mut cval) = want else {
            return;
        };
        // A deadline already past means the timeout could not be taken yet
        // (a busy bucket lock, a full run queue): retry shortly rather than
        // take the interrupt again at once.
        let now = self.cpu.now();
        if cval <= now {
            cval = now.saturating_add(self.ticks(TIMER_RETRY_NS));
        }
        // An armed timer due earlier re-programs this one when it fires.
        let armed = s.timer_cval();
        if armed == 0 || cval < armed {
            self.cpu.set_timer(Some(cval));
            s.set_timer_cval(cval);
        }
    }

    /// End this slot's due timed park ([`ZoneTables::expire_timer`]) and
    /// apply what the expiry owes: the idle-scan passes its run-queue lock
    /// owes, and the host boundary for a thread a host claim overtook,
    /// which went to the host (#3191). A busy bucket retries at the next
    /// timer check.
    #[inline(never)]
    fn expire_slot_timer(&mut self, now: u64, timeout_result: u64) {
        let (zone, slot) = (self.zone, self.slot);
        let mut effects = WakeEffects::default();
        let _ = self.owing(|passes| {
            zone.expire_timer(
                slot,
                now,
                timeout_result,
                &|owned| {
                    crate::substrate::sched::object_wait::deliver_host_completion(
                        owned.zone(),
                        owned,
                    )
                },
                passes,
                &mut effects,
            )
        });
        effects.apply(zone, slot, WakerQueue::Unobserved, self);
    }

    // Out of line: the interrupt frame is charged on every EL1 resume chain.
    #[inline(never)]
    fn send_sgis(&mut self, effects: &WakeEffects) {
        effects.send_kicks(self.zone, self);
    }

    /// Run one lock-taking zone operation and send the idle-scan passes its
    /// releases owe (#3083) through this vCPU's SGI route, before anything
    /// else (a WFI above all) can follow.
    fn owing<R>(&mut self, op: impl FnOnce(&OwedPasses) -> R) -> R {
        let passes = OwedPasses::new();
        let result = op(&passes);
        self.send_owed_passes(passes);
        result
    }

    /// Send the idle-scan passes `passes` owes (#3083) through this vCPU's
    /// SGI route.
    pub fn send_owed_passes(&mut self, passes: OwedPasses) {
        if passes.is_empty() {
            passes.fold_into(&mut WakeEffects::default());
            return;
        }
        let mut effects = WakeEffects::default();
        passes.fold_into(&mut effects);
        self.send_sgis(&effects);
    }
}

/// ARM's mechanics for the one shared wake-effect applier
/// ([`WakeEffects::apply`]): SGIs through the slot's published route, the
/// virtual counter, the slice timer and the task's host-work doorbell.
impl<C: ThreadCpu, U: UserWord> WakeMechanics for Sched<'_, C, U> {
    fn send_resched(&mut self, slot: SlotId) -> bool {
        let target = self.zone.slot(slot).sgi_target();
        if target == 0 {
            return false;
        }
        self.cpu.send_resched(slot, target);
        true
    }
    fn queue_tick(&self) -> u64 {
        self.cpu.now()
    }
    fn arm_slice_timer(&mut self) {
        let s = self.zone.slot(self.slot);
        if !self.zone.slot_host_loaded_on_scheduler(self.slot)
            && s.timer_cval() == 0
            && s.queued() != 0
        {
            slice_start::owe(self.slot);
        }
        self.program_timer(true);
    }
    fn mark_pending_host_work(&mut self) {
        self.task.linux.mark_pending_host_work();
    }
}

#[path = "sched/hw.rs"]
pub mod hw;

/// Requeue this vCPU's own record: its running thread, or the fresh home
/// record it just allocated. Only this vCPU moves that record, so a refusal
/// is a broken invariant, never contention. The target fails closed rather
/// than leave the thread on no run queue (#1100); hosted builds report it.
#[track_caller]
fn requeue_owned(
    zone: &ZoneTables,
    slot: SlotId,
    record: carrick_el1_abi::RecordId,
    passes: &OwedPasses,
) -> bool {
    match zone.requeue_preempted(slot, record, passes) {
        carrick_el1_abi::Requeue::Queued => true,
        carrick_el1_abi::Requeue::Refused(_) => {
            #[cfg(target_os = "none")]
            hw::fatal_entry_binding(carrick_el1_abi::EntryBindingFatalReason::RequeueRefused);
            #[cfg(not(target_os = "none"))]
            false
        }
    }
}
#[cfg(target_os = "none")]
pub use hw::HardwareCpu;
pub use hw::HardwareUserWord;

/// The live system and FP/SIMD registers a switch moves, as plain fields.
#[cfg(any(test, feature = "host-test"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FakeRegs {
    pub sp_el0: u64,
    pub tpidr_el0: u64,
    pub tpidrro_el0: u64,
    pub contextidr_el1: u64,
    pub v: [u128; 32],
    pub fpsr: u64,
    pub fpcr: u64,
}

#[path = "sched/vacate.rs"]
mod vacate;
pub use vacate::{VacatedSlot, leave_space};

/// The one way an EL1 entry leaves for the vector. An idle exit (`hvc #5`:
/// the vCPU leaves for the host with no thread on it) carries proof that EL1
/// relinquished its installed space. See [`VacatedSlot`] for the host-owned
/// initialization cases; this does not attest an unconditional hardware read.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum El1Exit {
    Served,
    Forward,
    ServedWithWork,
    Idle(VacatedSlot),
    /// Raw thread-exit custody for the host retirement lane: the vector
    /// captures the syscall with the thread (and its space) still loaded,
    /// like a forward.
    HostCustody,
}

impl El1Exit {
    /// The vector's return word. The only constructor of [`ExitWord`].
    pub fn encode(self) -> ExitWord {
        use carrick_el1_abi::Action;
        ExitWord(match self {
            Self::Served => Action::Served,
            Self::Forward => Action::Forward,
            Self::ServedWithWork => Action::ServedWithWork,
            Self::Idle(_) => Action::Idle,
            Self::HostCustody => Action::HostCustody,
        } as u64)
    }

    /// Seal a dispatch decision at the entry's final boundary. An idle exit
    /// leaves the slot's space here, after every producer (scheduler arms,
    /// dispatch routes, personality `Served::Idle` returns) has decided, so
    /// none can be missed. `slot` is the entry's zone slot; an idle exit
    /// without one is a broken entry binding.
    pub fn seal(
        action: carrick_el1_abi::Action,
        zone: &ZoneTables,
        slot: Option<SlotId>,
        cpu: &mut impl ThreadCpu,
    ) -> Self {
        use carrick_el1_abi::Action;
        match action {
            Action::Served => {
                if let Some(slot) = slot {
                    zone.cpu_enter_user(
                        slot,
                        zone.current_record_ref(slot),
                        carrick_sched_core::CounterTick::new(cpu.now()),
                    );
                    if slice_start::take(slot) {
                        refresh_started_slice(zone, slot, cpu);
                    }
                }
                Self::Served
            }
            Action::Forward => {
                if let Some(slot) = slot {
                    let _ = slice_start::take(slot);
                    zone.cpu_leave_slot(slot, carrick_sched_core::CounterTick::new(cpu.now()));
                }
                Self::Forward
            }
            Action::ServedWithWork => {
                if let Some(slot) = slot {
                    zone.cpu_enter_user(
                        slot,
                        zone.current_record_ref(slot),
                        carrick_sched_core::CounterTick::new(cpu.now()),
                    );
                    if slice_start::take(slot) {
                        refresh_started_slice(zone, slot, cpu);
                    }
                }
                Self::ServedWithWork
            }
            Action::HostCustody => {
                if let Some(slot) = slot {
                    let _ = slice_start::take(slot);
                    zone.cpu_leave_slot(slot, carrick_sched_core::CounterTick::new(cpu.now()));
                }
                Self::HostCustody
            }
            Action::Idle => match slot {
                Some(slot) => {
                    let _ = slice_start::take(slot);
                    zone.cpu_leave_slot(slot, carrick_sched_core::CounterTick::new(cpu.now()));
                    Self::Idle(leave_space(zone, slot, cpu))
                }
                None => idle_exit_without_slot(),
            },
        }
    }
}

/// Re-anchor a preemption slice started earlier in this EL1 entry at the
/// final user-return boundary (after `arm_signal_user_return`, descriptor
/// drains, and `cpu_enter_user`), matching x86 CPL0's `arm_slice` before
/// `iretq`. Without this, an EL1 epilogue slower than `PREEMPT_SLICE_NS`
/// returns to EL0 with the virtual timer already expired, preempting before
/// a single EL0 instruction retires.
fn refresh_started_slice(zone: &ZoneTables, slot: SlotId, cpu: &mut impl ThreadCpu) {
    let s = zone.slot(slot);
    if zone.slot_host_loaded_on_scheduler(slot) {
        zone.owe_host_slice_refresh(slot);
        return;
    }
    if s.queued() == 0 {
        return;
    }
    let now = cpu.now();
    s.restart_slice(now);
    let freq = cpu.freq();
    let slice_end = now.saturating_add(ns_to_ticks(PREEMPT_SLICE_NS, freq));
    let mut cval = zone
        .hardware_deadline(slot)
        .map_or(slice_end, |deadline| deadline.min(slice_end));
    if cval <= now {
        cval = now.saturating_add(ns_to_ticks(TIMER_RETRY_NS, freq));
    }
    cpu.set_timer(Some(cval));
    s.set_timer_cval(cval);
}

/// The word `carrick_el1_syscall` returns to the vector: an encoded
/// [`carrick_el1_abi::Action`]. `repr(transparent)` over `u64`, so it is the
/// same register the vector reads; the field is private, so only
/// [`El1Exit::encode`] builds one and `Action::Idle as u64` cannot be
/// returned by the entry.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitWord(u64);

impl ExitWord {
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[cold]
#[inline(never)]
#[track_caller]
fn idle_exit_without_slot() -> ! {
    crate::substrate::ring_fatal!(
        carrick_el1_abi::EntryBindingFatalReason::EntryBinding,
        "el1::sched",
        "an idle exit names no zone slot to vacate"
    )
}

/// Whether a switch-in may keep the installed `mm`: the shared
/// [`carrick_sched_core::switch_in_root`] on the word, the live TTBR0 and
/// `mm`'s [`carrick_sched_core::KeptAuthority`] (a word for an unpublished
/// space is a host installer's and keeps, as before #1100). The table base address is compared (the ASID and CnP
/// bits do not name another table). A stale root is fatal; `false` sends
/// the switch-in through the installer protocol.
#[inline(never)]
fn keeps_installed_root(zone: &ZoneTables, slot: SlotId, mm: u64, live: Option<u64>) -> bool {
    const TTBR_BADDR: u64 = 0x0000_ffff_ffff_fffe;
    let published = zone.spaces.kept_authority(mm);
    let authority = match published {
        carrick_sched_core::KeptAuthority::Open(grant) => {
            carrick_sched_core::KeptAuthority::Open(carrick_sched_core::KeptGrant {
                root: grant.root & TTBR_BADDR,
                ..grant
            })
        }
        other => other,
    };
    let plan = carrick_sched_core::switch_in_root(
        mm,
        mm,
        live.map(|root| root & TTBR_BADDR),
        authority,
        zone.spaces.idle_ttbr() & TTBR_BADDR,
    );
    match (plan, live, published) {
        (carrick_sched_core::SwitchInRoot::Keep, _, _) => true,
        (
            carrick_sched_core::SwitchInRoot::StaleWord,
            Some(live),
            carrick_sched_core::KeptAuthority::Open(grant),
        ) => stale_root(slot, mm, live, grant.root),
        _ => false,
    }
}

/// A switch-in would run `mm`'s thread on another table.
#[cold]
#[inline(never)]
#[track_caller]
fn stale_root(slot: SlotId, mm: u64, live: u64, expected: u64) -> ! {
    crate::substrate::ring_fatal!(
        carrick_el1_abi::EntryBindingFatalReason::SwitchInStaleRoot,
        "el1::sched",
        "switch-in on a stale root: slot={} mm={mm} live={live:#x} expected={expected:#x}",
        slot.raw()
    )
}

/// A host-test stand-in for the CPU: the registers a switch moves, plus a
/// model of the counter, the virtual timer and the GIC CPU interface.
#[cfg(any(test, feature = "host-test"))]
#[derive(Clone, Debug)]
pub struct FakeCpu {
    pub after_wait_enqueue: Option<fn()>,
    /// Host-test rendezvous at the next `set_translation` (once): a switch-in
    /// moves to the maintenance root right before its install, so a test
    /// can pause the incoming space between the placement hint and the
    /// install (#3519).
    pub on_set_translation: Option<fn(u64)>,
    pub resume_once: Option<ResumeAction>,
    pub host_work_once: Option<carrick_el1_abi::Action>,
    pub host_work_boundaries: std::vec::Vec<RecordId>,
    pub regs: FakeRegs,
    pub now: u64,
    pub freq: u64,
    /// Counter ticks one idle poll takes.
    pub spin_ticks: u64,
    /// The armed virtual timer.
    pub timer: Option<u64>,
    /// Interrupts pending besides the timer, in acknowledge order.
    pub pending: std::collections::VecDeque<u32>,
    pub sgis: std::vec::Vec<u64>,
    /// WFIs executed; a `WFI` with nothing to end it fails the test
    /// instead of hanging.
    pub wfis: u64,
    /// Idle polls executed ([`ThreadCpu::spin`]).
    pub spins: u64,
    /// Coordinate a host publication after the idle slot entered WFI state.
    pub idle_gate: Option<std::sync::Arc<std::sync::Barrier>>,
    pub mpidr: u64,
    /// Negative control: a switch that forgets FP/SIMD.
    pub skip_fpsimd: bool,
    /// The installed translation roots (`TTBR0_EL1`, `TTBR1_EL1`).
    pub ttbr: (u64, u64),
    /// Every `set_translation`, in order.
    pub translations: std::vec::Vec<(u64, u64)>,
    /// Every `TLBI ASIDE1IS` operand (the TTBR0 value), in order.
    pub asid_invalidations: std::vec::Vec<u64>,
}

#[cfg(any(test, feature = "host-test"))]
impl Default for FakeCpu {
    fn default() -> Self {
        Self {
            after_wait_enqueue: None,
            on_set_translation: None,
            resume_once: None,
            host_work_once: None,
            host_work_boundaries: std::vec::Vec::new(),
            regs: FakeRegs::default(),
            now: 1_000_000,
            freq: 24_000_000,
            spin_ticks: 24,
            timer: None,
            pending: std::collections::VecDeque::new(),
            sgis: std::vec::Vec::new(),
            wfis: 0,
            spins: 0,
            idle_gate: None,
            mpidr: 0x8000_0003,
            skip_fpsimd: false,
            ttbr: (0, 0),
            translations: std::vec::Vec::new(),
            asid_invalidations: std::vec::Vec::new(),
        }
    }
}

#[cfg(any(test, feature = "host-test"))]
impl ThreadCpu for FakeCpu {
    fn after_wait_enqueue(&mut self) {
        if let Some(hook) = self.after_wait_enqueue.take() {
            hook();
        }
    }
    fn before_idle_wfi(&mut self) {
        if let Some(gate) = self.idle_gate.take() {
            gate.wait();
            gate.wait();
        }
    }
    fn resume_lifecycle(
        &mut self,
        zone: &ZoneTables,
        _: &CurrentTask,
        slot: SlotId,
        _: RecordId,
    ) -> ResumeAction {
        let action = self.resume_once.take().unwrap_or(ResumeAction::NoPending);
        if matches!(action, ResumeAction::Left) {
            zone.clear_current(slot);
        }
        action
    }
    fn host_work_boundary(
        &mut self,
        _: &ZoneTables,
        _: &CurrentTask,
        _: SlotId,
        record: RecordId,
        _: &mut TrapFrame,
        _: &Counters,
    ) -> carrick_el1_abi::Action {
        self.host_work_boundaries.push(record);
        self.host_work_once
            .take()
            .unwrap_or(carrick_el1_abi::Action::Forward)
    }
    fn save(&mut self, frame: &TrapFrame, ctx: &mut Aarch64ParkedContext) {
        hw::save_frame(frame, &mut ctx.native);
        ctx.native.sp_el0 = self.regs.sp_el0;
        ctx.native.tpidr_el0 = self.regs.tpidr_el0;
        ctx.native.tpidrro_el0 = self.regs.tpidrro_el0;
        ctx.native.contextidr_el1 = self.regs.contextidr_el1;
        if !self.skip_fpsimd {
            ctx.native.v = self.regs.v;
            ctx.native.fpsr = self.regs.fpsr;
            ctx.native.fpcr = self.regs.fpcr;
        }
        hw::save_position(frame, ctx);
    }

    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        self.regs.sp_el0 = sp.raw();
    }
    fn load(&mut self, frame: &mut TrapFrame, ctx: &Aarch64ParkedContext) {
        hw::load_position(frame, ctx);
        let ctx = &ctx.native;
        hw::load_frame(frame, ctx);
        self.regs.sp_el0 = ctx.sp_el0;
        self.regs.tpidr_el0 = ctx.tpidr_el0;
        self.regs.tpidrro_el0 = ctx.tpidrro_el0;
        self.regs.contextidr_el1 = ctx.contextidr_el1;
        if !self.skip_fpsimd {
            self.regs.v = ctx.v;
            self.regs.fpsr = ctx.fpsr;
            self.regs.fpcr = ctx.fpcr;
        }
    }

    fn set_translation(&mut self, ttbr0: u64, ttbr1: u64) {
        self.ttbr = (ttbr0, ttbr1);
        self.translations.push((ttbr0, ttbr1));
        if let Some(hook) = self.on_set_translation.take() {
            hook(ttbr0);
        }
    }

    /// A stand-in that never installed a root reports none.
    fn live_ttbr0(&self) -> Option<u64> {
        (self.ttbr.0 != 0).then_some(self.ttbr.0)
    }

    fn invalidate_asid(&mut self, ttbr0: u64) {
        self.asid_invalidations.push(ttbr0);
    }

    fn now(&self) -> u64 {
        self.now
    }

    fn freq(&self) -> u64 {
        self.freq
    }

    fn set_timer(&mut self, cval: Option<u64>) {
        self.timer = cval;
    }

    fn send_sgi(&mut self, sgi1r: u64) {
        self.sgis.push(sgi1r);
    }

    fn ack_irq(&mut self) -> u32 {
        if self.timer.is_some_and(|cval| self.now >= cval) {
            return GIC_VTIMER_INTID;
        }
        self.pending.pop_front().unwrap_or(GIC_SPURIOUS_INTID)
    }

    fn end_irq(&mut self, _intid: u32) {}

    fn wait_for_interrupt(&mut self) {
        self.wfis += 1;
        if !self.pending.is_empty() {
            return;
        }
        match self.timer {
            Some(cval) => self.now = self.now.max(cval),
            #[expect(
                clippy::panic,
                reason = "host-test FakeCpu double fails fast on deadlock instead of hanging the test runner"
            )]
            None => panic!("WFI with no timer and no interrupt: the vCPU would sleep forever"),
        }
    }

    fn spin(&mut self) {
        self.spins += 1;
        self.now += self.spin_ticks;
    }

    fn own_sgi_target(&self) -> u64 {
        sgi_target_of(self.mpidr)
    }
}
