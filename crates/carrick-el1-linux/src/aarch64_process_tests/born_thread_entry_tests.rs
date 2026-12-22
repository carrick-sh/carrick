//! A clone-born thread's first entry on a vCPU another process last used
//! (#1958). The scheduler switch-in publishes only the record's thread
//! identity; the namespace PID and root incarnation belong to the process
//! owner's resume checkpoint, which the birth must reach before any CPU can
//! select it.
use super::*;

/// Production ARM CPU for the switch-in: registered vs unregistered resume is
/// chosen by `resume_production_with`, exactly as `HardwareCpu` chooses it.
struct ProductionResumeCpu<'a, X: ForkStockCrossing = TestStockCrossing> {
    inner: crate::sched::FakeCpu,
    service: &'a mut Aarch64NativeProcessService<'static, X>,
}

impl<X: ForkStockCrossing> crate::sched::ThreadCpu for ProductionResumeCpu<'_, X> {
    fn save(&mut self, frame: &carrick_el1_abi::TrapFrame, ctx: &mut Aarch64ParkedContext) {
        self.inner.save(frame, ctx);
    }
    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        self.inner.publish_user_sp(sp);
    }
    fn load(&mut self, frame: &mut carrick_el1_abi::TrapFrame, ctx: &Aarch64ParkedContext) {
        self.inner.load(frame, ctx);
    }
    fn resume_lifecycle(
        &mut self,
        zone: &ZoneTables<Aarch64ParkedContext>,
        task: &CurrentTask,
        slot: SlotId,
        record: RecordId,
    ) -> crate::sched::ResumeAction {
        // SAFETY: the fixture leaks its zone and this slot's task for the
        // life of the test process, as the EL1 image retains both.
        let zone = unsafe { &*(zone as *const ZoneTables<Aarch64ParkedContext>) };
        let task = unsafe { &*(task as *const CurrentTask) };
        super::super::aarch64_process::resume_production_with_service(
            zone,
            task,
            slot,
            record,
            self.service,
        )
    }
    fn set_translation(&mut self, a: u64, b: u64) {
        self.inner.set_translation(a, b);
    }
    fn live_ttbr0(&self) -> Option<u64> {
        self.inner.live_ttbr0()
    }
    fn invalidate_asid(&mut self, root: u64) {
        self.inner.invalidate_asid(root);
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
    fn freq(&self) -> u64 {
        self.inner.freq()
    }
    fn set_timer(&mut self, deadline: Option<u64>) {
        self.inner.set_timer(deadline);
    }
    fn send_sgi(&mut self, route: u64) {
        self.inner.send_sgi(route);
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

/// glibc/musl `pthread_create` clone flags.
const THREAD_FLAGS: u64 = 0x003d_0f00;

/// Lifecycle venue that follows the loaded task's published references, as
/// the EL1 image's venue does for a native child's own page.
struct LoadedVenue;

impl crate::thread_setup::LifecycleVenue for LoadedVenue {
    fn thread<'b>(
        &'b self,
        task: &'b CurrentTask,
    ) -> Option<crate::thread_setup::LifecycleThread<'b>> {
        let page = task.metadata.lifecycle_page.load(Ordering::Acquire);
        let slot = task.metadata.control_slot.load(Ordering::Acquire);
        (page != 0 && slot != 0).then(|| {
            // SAFETY: the native owner retains both published allocations.
            unsafe {
                crate::thread_setup::LifecycleThread {
                    page: &*(page as *const ThreadLifecyclePage),
                    slot: &*(slot as *const ThreadControlSlot),
                }
            }
        })
    }
    fn born_slot(
        &self,
        page: &ThreadLifecyclePage,
        entry: carrick_el1_abi::EntryRef,
    ) -> Option<&ThreadControlSlot> {
        let address = page.control_address(entry)?;
        // SAFETY: the production native stock retains the control allocation.
        (address != 0).then(|| unsafe { &*(address as *const ThreadControlSlot) })
    }
}

/// One syscall through the exact ARM adapter the vector uses, for the task
/// currently loaded on `fixture.slot`.
#[allow(clippy::too_many_arguments)]
fn loaded_call(
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
    service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
) -> Result<carrick_personality_linux::dispatch::CompletionRoute, NativeProcessError> {
    let counters = Box::new(carrick_el1_abi::Counters::new());
    let cache = Box::new(carrick_el1_abi::InotifyNameCache::new());
    let current = fixture.zone.slot(fixture.slot).current().unwrap();
    // SAFETY: the scheduler selected this exact record on this slot.
    let saved = unsafe { *fixture.zone.record(current).ctx_mut() };
    let ttbr0 = cpu.ttbr.0;
    {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            frame,
            &counters,
            core::slice::from_ref(task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut *cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(&LoadedVenue),
            page,
            control,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            frame,
            &counters,
            core::slice::from_ref(task),
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
}

/// Run the production scheduler's switch-in on `fixture.slot`.
pub(super) fn switch_in(
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    cpu: &mut crate::sched::FakeCpu,
    frame: &mut carrick_el1_abi::TrapFrame,
) -> carrick_el1_abi::Action {
    let mut service = Aarch64NativeProcessService::with_crossing(
        task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[]),
    );
    let mut switch = ProductionResumeCpu {
        inner: core::mem::take(cpu),
        service: &mut service,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut switch,
        user: &crate::sched::HardwareUserWord,
    };
    let action = super::super::dispatch::native_scheduler(
        &mut zone,
        task,
        &counters,
        fixture.slot,
        &mut handoff,
    )
    .idle_entry(frame, 0);
    *cpu = core::mem::take(&mut switch.inner);
    action
}

/// Witness for #1958. A native fork child (the shape of #1900's exec'd
/// holders and of `el1_sched_two_processes_share_vcpus`'s child) clones a
/// thread through the production ARM adapter. The child is preempted, and
/// the vCPU's executor now holds a task of another process (`stale_pid`:
/// the root, PID 41) or none (`None`: an executor whose host task was
/// detached). The production scheduler switch-in selects the birth, and its
/// first syscall (`FUTEX_WAKE`) must admit through its process owner.
///
/// On main the ARM birth bypassed the owner's `enqueue_thread`, so it was
/// unregistered: the switch-in took `resume_unregistered`, which publishes
/// no namespace PID, and admission's `group_address` lookup with the stale
/// PID refused the thread as `Stale`. The vector's `dispatch_syscall` then
/// served the call through the owner-free pipeline, and the final signal
/// checkpoint (`arm_signal_user_return`) ran the same admission and aborted
/// the carrier with `entry_binding`.
fn born_thread_first_entry_after_foreign_occupant(stale_pid: Option<u32>) {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[
            0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
        ]),
    )
    .with_words(words);
    let mut cpu = crate::sched::FakeCpu::default();
    // The root forks a native child (SIGCHLD).
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert!(frame.x[0] as i64 > 0, "fork result {}", frame.x[0] as i64);
    let child = fixture.zone.runnable_head(fixture.slot).unwrap();
    let child_identity = fixture.zone.record(child).identity();
    // SAFETY: the child owner retains its lifecycle and control.
    let child_page = unsafe { &*(child_identity.lifecycle_page as *const ThreadLifecyclePage) };
    let child_control = unsafe { &*(child_identity.control_slot as *const ThreadControlSlot) };

    // The root's executor blocked on the host; the child runs on this vCPU.
    let task: &'static CurrentTask = &fixture.task;
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    task.mm.key.store(0, Ordering::Release);
    assert_eq!(
        switch_in(fixture, task, &mut cpu, &mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    let child_pid = task
        .visible_pid()
        .expect("the child's owner published its PID");
    assert_ne!(child_pid, fixture.leader.tid as u32);

    // The child clones a thread.
    service.task = task;
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let mut clone = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    clone.x[8] = 220;
    clone.x[..5].copy_from_slice(&[
        THREAD_FLAGS,
        stack.arg() + 8192,
        stack.arg(),
        stack.arg() + 128,
        stack.arg() + 4,
    ]);
    let route = loaded_call(
        fixture,
        task,
        child_page,
        child_control,
        &mut service,
        &mut clone,
        &mut cpu,
    );
    let tid = clone.x[0] as i64;
    assert!(
        tid > 0 && clone.x[0] != THREAD_FLAGS,
        "child thread clone route {route:?} result {tid}"
    );
    let born = fixture
        .zone
        .runnable_head(fixture.slot)
        .expect("the birth is queued on the clone caller's slot");
    assert_ne!(born, child);
    let born_identity = fixture.zone.record(born).identity();
    assert_eq!(born_identity.mm, child_identity.mm);
    // SAFETY: the published birth retains its control slot.
    let born_control = unsafe { &*(born_identity.control_slot as *const ThreadControlSlot) };
    if let Some(work) = task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = task.linux.take_served_boundary();

    // The child is preempted behind its birth, and this vCPU's executor now
    // holds another process's task, or none.
    assert!(
        fixture
            .zone
            .requeue_preempted(fixture.slot, child, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let slot_task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
    if let Some(pid) = stale_pid {
        slot_task.publish_visible_pid(pid);
    }
    assert_eq!(
        switch_in(fixture, slot_task, &mut cpu, &mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(born));
    assert_eq!(
        slot_task.visible_pid(),
        Some(child_pid),
        "the switched-in birth runs with its own process's namespace PID loaded"
    );

    // The born thread's first syscall: FUTEX_WAKE with no waiter.
    let word = carrick_test_support::GuestUserBuffer::from_value(0u32);
    let mut call = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    call.x[8] = crate::sched::SYS_FUTEX as u64;
    call.x[0] = word.arg();
    call.x[1] = crate::sched::FUTEX_WAKE_PRIVATE;
    call.x[2] = 1;
    let mut born_service = Aarch64NativeProcessService::with_crossing(
        slot_task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[]),
    );
    let admitted = loaded_call(
        fixture,
        slot_task,
        child_page,
        born_control,
        &mut born_service,
        &mut call,
        &mut cpu,
    );
    assert!(
        admitted.is_ok(),
        "born thread {tid}'s first entry on a vCPU last loaded with PID {stale_pid:?} \
         was refused by its process owner: {admitted:?}"
    );
    assert_eq!(call.x[0], 0, "FUTEX_WAKE with no waiter wakes none");
}

#[test]
fn arm_born_thread_first_entry_after_another_process_on_the_vcpu() {
    born_thread_first_entry_after_foreign_occupant(Some(41));
}

#[test]
fn arm_born_thread_first_entry_on_a_detached_executor() {
    born_thread_first_entry_after_foreign_occupant(None);
}

/// Run the production scheduler's `sched_yield` boundary on `fixture.slot`
/// for the thread `task` names, switching in the next queued record.
fn yield_on(
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    cpu: &mut crate::sched::FakeCpu,
    frame: &mut carrick_el1_abi::TrapFrame,
) -> Option<crate::sched::Served> {
    if let Some(work) = task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = task.linux.take_served_boundary();
    let mut service = Aarch64NativeProcessService::with_crossing(
        task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[]),
    );
    let mut switch = ProductionResumeCpu {
        inner: core::mem::take(cpu),
        service: &mut service,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut switch,
        user: &crate::sched::HardwareUserWord,
    };
    let served = super::super::dispatch::native_scheduler(
        &mut zone,
        task,
        &counters,
        fixture.slot,
        &mut handoff,
    )
    .yield_queued(frame);
    *cpu = core::mem::take(&mut switch.inner);
    served
}

/// The real ARM signal checkpoint's admission and delivery for the task
/// loaded on `fixture.slot` (`arm_signal_user_return` past its vector
/// reads), counting each signal frame it writes.
fn signal_checkpoint(
    fixture: &'static Fixture,
    frame: &mut carrick_el1_abi::TrapFrame,
    stack: &carrick_test_support::GuestUserBuffer,
    delivered: &mut usize,
) -> Result<carrick_el1_abi::Action, NativeProcessError> {
    // The host served the forwarded call, settling its boundary's work.
    let task: &'static CurrentTask = &fixture.task;
    if let Some(work) = task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = task.linux.take_served_boundary();
    let mut service = fixture.process_service();
    let ttbr0 = fixture_ttbr0(fixture);
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut crate::sched::FakeCpu::default(), frame, &mut saved);
    super::super::dispatch::arm_signal_user_return_entry(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        task,
        Aarch64EntryContext::saved(&saved),
        ttbr0,
        fixture.page,
        fixture.control,
        (frame.esr, frame.x[0]),
        true,
        &mut service,
        |process| {
            super::super::arm_signal::deliver_on_user_return_at(
                task,
                fixture.control,
                process,
                frame,
                |_, _| {
                    *delivered += 1;
                    stack.va_at(stack.len())
                },
            )
        },
    )
}

/// Witness for #1958's `entry_binding` at the signal user-return checkpoint
/// (`dispatch.rs` `arm_signal_user_return`, fatal at 2146:25 on `927df2a8a`).
///
/// `el1_sched_two_processes_share_vcpus`: the host-loaded root (a registered
/// native signal owner, host-managed: no zone record) shares its vCPU with
/// its native fork child. EL1 preempts the root into its slot's home record
/// and runs the child, whose owner publishes the child's namespace PID and
/// root incarnation into the slot's `CurrentTask`. Switching the home record
/// back in frees it (`record=none`) and resumes the root through
/// `resume_unregistered`, which restores only the record's thread identity:
/// the root runs on with the child's PID and root incarnation.
///
/// Its next syscall (`FUTEX_WAKE`) then fails admission (`Stale`) and is
/// served owner-free, and the host's signal checkpoint for any forwarded
/// call (esr 0xfffe) runs the same admission and aborts the carrier.
fn host_loaded_root_returns_after_foreign_occupant(pending_signal: bool) {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[
            0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
        ]),
    )
    .with_words(words);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    };
    let task: &'static CurrentTask = &fixture.task;
    let root_pid = fixture.leader.tid as u32;
    let root_generation = task.root_generation();
    assert!(root_generation.is_some());

    if pending_signal {
        // SIGUSR1 has a handler, then the root signals itself. Both calls
        // go through the root's process owner, which leaves SIGUSR1 pending
        // for the next user-return checkpoint.
        let action = carrick_test_support::GuestUserBuffer::from_values(&[
            0x70_0000_u64,
            0x0400_0000,
            0x71_0000,
            0,
        ]);
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 134;
        frame.x[0] = 10;
        frame.x[1] = action.arg();
        frame.x[3] = 8;
        arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
        assert_eq!(frame.x[0], 0, "rt_sigaction(SIGUSR1)");
    }

    // The root forks a native child (SIGCHLD); the child is queued here.
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert!(frame.x[0] as i64 > 0, "fork result {}", frame.x[0] as i64);
    let child = fixture.zone.runnable_head(fixture.slot).unwrap();
    assert!(fixture.zone.slot(fixture.slot).current().is_none());

    // The root yields: EL1 parks it in the slot's home record and runs the
    // child, whose owner publishes the child's PID into this slot.
    let mut yielded = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    yielded.x[8] = 124;
    assert!(yield_on(fixture, task, &mut cpu, &mut yielded).is_some());
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    let home = fixture
        .zone
        .slot(fixture.slot)
        .host_record()
        .expect("the host-loaded root parked in its home record");
    let child_pid = task
        .visible_pid()
        .expect("the child's owner published its PID");
    assert_ne!(child_pid, root_pid);

    // The child yields back: the root's home record is switched in.
    assert!(yield_on(fixture, task, &mut cpu, &mut yielded).is_some());
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(home));
    assert_eq!(
        task.execution.task.load(Ordering::Acquire),
        fixture.leader.tid,
        "the home switch-in restores the root's thread identity"
    );
    assert_eq!(
        (task.visible_pid(), task.root_generation()),
        (Some(root_pid), root_generation),
        "the host-loaded root resumes with its own namespace PID and root incarnation"
    );

    // The root's next syscall: FUTEX_WAKE with no waiter, through its owner.
    let word = carrick_test_support::GuestUserBuffer::from_value(0u32);
    let mut call = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    call.x[8] = crate::sched::SYS_FUTEX as u64;
    call.x[0] = word.arg();
    call.x[1] = crate::sched::FUTEX_WAKE_PRIVATE;
    call.x[2] = 1;
    let admitted = arm_call_with_cpu(fixture, fixture.control, &mut service, &mut call, &mut cpu);
    assert!(
        admitted.is_ok(),
        "the root's FUTEX_WAKE was refused by its process owner: {admitted:?}"
    );
    assert_eq!(call.x[0], 0, "FUTEX_WAKE with no waiter wakes none");

    if pending_signal {
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 131;
        frame.x[..3].copy_from_slice(&[u64::from(root_pid), u64::from(root_pid), 10]);
        arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
        assert_eq!(frame.x[0], 0, "tgkill(self, SIGUSR1)");
    }

    // The host completed a forwarded call (FUTEX_WAKE woke one) and entered
    // the native signal checkpoint (esr 0xfffe), as in the fatal runs.
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut checkpoint = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        slot: u64::from(fixture.slot.raw()),
        elr: 0x40_0004,
        far: word.arg(),
        ..Default::default()
    };
    checkpoint.x[0] = 1;
    checkpoint.x[1] = crate::sched::FUTEX_WAKE_PRIVATE;
    checkpoint.x[8] = crate::sched::SYS_FUTEX as u64;
    let mut delivered = 0;
    let outcome = signal_checkpoint(fixture, &mut checkpoint, &stack, &mut delivered);
    assert_eq!(
        outcome,
        Ok(carrick_el1_abi::Action::Served),
        "the signal checkpoint refused the host-loaded root (vector: entry_binding)"
    );
    if pending_signal {
        assert_eq!(delivered, 1, "SIGUSR1 is delivered at this checkpoint");
        assert_eq!(checkpoint.elr, 0x70_0000, "the handler runs next");
        assert_eq!(checkpoint.x[0], 10);
    } else {
        assert_eq!(delivered, 0, "no signal is owed");
        assert_eq!(checkpoint.x[0], 1, "the call's result is preserved");
    }
    // A second checkpoint owes nothing: the signal is delivered once.
    let mut again = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        slot: u64::from(fixture.slot.raw()),
        elr: checkpoint.elr,
        ..Default::default()
    };
    again.x[0] = 2;
    assert_eq!(
        signal_checkpoint(fixture, &mut again, &stack, &mut delivered),
        Ok(carrick_el1_abi::Action::Served)
    );
    assert_eq!(delivered, usize::from(pending_signal));
    assert_eq!(again.x[0], 2);
}

#[test]
fn arm_host_loaded_root_signal_checkpoint_after_another_process_on_the_vcpu() {
    host_loaded_root_returns_after_foreign_occupant(false);
}

#[test]
fn arm_host_loaded_root_delivers_pending_signal_once_after_another_process_on_the_vcpu() {
    host_loaded_root_returns_after_foreign_occupant(true);
}

/// The signal checkpoint's refusal is returned, never served (#1958 review).
/// A recorded host-loaded root has SIGUSR1 pending when its slot carries a
/// foreign namespace PID: admission refuses the binding as `Stale`, and
/// `arm_signal_user_return_entry` must hand that refusal to the vector
/// (`entry_binding`) without delivering the signal or touching the frame.
/// With its own PID back, the same checkpoint delivers SIGUSR1 once.
#[test]
fn arm_signal_checkpoint_returns_a_stale_admission_refusal() {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let mut service = fixture.process_service();
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    };
    let task: &'static CurrentTask = &fixture.task;
    let root_pid = fixture.leader.tid as u32;
    let action = carrick_test_support::GuestUserBuffer::from_values(&[
        0x70_0000_u64,
        0x0400_0000,
        0x71_0000,
        0,
    ]);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 134;
    frame.x[0] = 10;
    frame.x[1] = action.arg();
    frame.x[3] = 8;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert_eq!(frame.x[0], 0, "rt_sigaction(SIGUSR1)");
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 131;
    frame.x[..3].copy_from_slice(&[u64::from(root_pid), u64::from(root_pid), 10]);
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert_eq!(frame.x[0], 0, "tgkill(self, SIGUSR1)");
    assert!(
        fixture.control.zone_record().is_some(),
        "the root's admission recorded it in the zone"
    );

    // Another process's PID and root incarnation are live on the slot: the
    // binding is stale.
    let root_generation = task.root_generation().unwrap();
    task.publish_visible_pid(41);
    task.publish_root_generation(ContextGeneration::new(NonZeroU64::new(202).unwrap()));
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut checkpoint = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        slot: u64::from(fixture.slot.raw()),
        elr: 0x40_0004,
        ..Default::default()
    };
    checkpoint.x[0] = 3;
    checkpoint.x[8] = 63;
    let before = checkpoint;
    let mut delivered = 0;
    assert_eq!(
        signal_checkpoint(fixture, &mut checkpoint, &stack, &mut delivered),
        Err(NativeProcessError::Stale),
        "a stale admission is returned to the vector, never served"
    );
    assert_eq!(delivered, 0, "a refused admission delivers no signal");
    assert_eq!(checkpoint, before, "a refused admission leaves the frame");

    // Its own binding restored, the same checkpoint delivers SIGUSR1 once.
    task.publish_visible_pid(root_pid);
    task.publish_root_generation(root_generation);
    assert_eq!(
        signal_checkpoint(fixture, &mut checkpoint, &stack, &mut delivered),
        Ok(carrick_el1_abi::Action::Served)
    );
    assert_eq!(delivered, 1);
    assert_eq!(checkpoint.elr, 0x70_0000, "the handler runs next");
    assert_eq!(checkpoint.x[0], 10);
}

/// `Quarantined` cannot be forced through the signal checkpoint's admission:
/// for a registered entry every refusal there is `Stale`
/// (`admit_entry_runtime`, `authenticate_registered`), and its delivery
/// closure returns a route, not an error. The nearest production seam over
/// the same admitted delivery that raises it is the declined-fault entry
/// (`deliver_declined_fault_signal_with`): an unexpected completion route is
/// `Quarantined`, and the vector's adapter returns it rather than serving.
#[test]
fn arm_declined_fault_returns_a_quarantined_delivery_refusal() {
    use carrick_signal_core::policy::{Action, Disposition, Signal};

    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let mut service = fixture.process_service();
    let ignore = Action {
        disposition: Disposition::Ignore,
        ..Default::default()
    };
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |process| {
                process
                    .signal_venue()
                    .unwrap()
                    .rt_sigaction(Signal::PIPE, Some(ignore))
                    .unwrap();
            },
        )
        .unwrap();
    let mut frame = carrick_el1_abi::TrapFrame {
        slot: u64::from(fixture.slot.raw()),
        esr: 0x9200_004f,
        far: crate::mm_portal::test_support::VA,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    let before = frame;
    let mut owner_wait = None;
    assert_eq!(
        super::super::dispatch::arm_deliver_declined_fault_signal_with(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            &fixture.task,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            fixture_ttbr0(fixture),
            fixture.page,
            fixture.control,
            &mut service,
            &mut frame,
            Some(carrick_guest_arch::SegvCause::Access),
            &mut owner_wait,
            |_, _| Some(carrick_personality_linux::dispatch::CompletionRoute::Forward),
        ),
        Err(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::SignalCompletionRoute,
        )),
        "an unexpected delivery route is returned as Quarantined, never served"
    );
    assert!(owner_wait.is_none());
    assert_eq!(frame, before, "a refused delivery leaves the frame");
}

/// Dispatch a syscall for the record currently loaded on `slot` through the
/// production ARM vector adapter with `ProductionResumeCpu`, so a parked call
/// switches in and resumes the slot's next runnable record.
pub(super) fn call_on_slot(
    fixture: &'static Fixture,
    slot: SlotId,
    tasks: &'static [CurrentTask],
    dispatch_service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    resume_service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
) -> carrick_personality_linux::dispatch::CompletionRoute {
    let current = fixture.zone.slot(slot).current().unwrap();
    let identity = fixture.zone.record(current).identity();
    // SAFETY: the native owner retains its lifecycle page and control slot.
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    // SAFETY: see above.
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    // SAFETY: `current` is the slot's active record.
    let saved = unsafe { *fixture.zone.record(current).ctx_mut() };
    let ttbr0 = saved
        .address_context()
        .expect("native record address context")
        .root
        .address()
        .raw();
    cpu.ttbr.0 = ttbr0;
    frame.esr = 0x15 << 26;
    frame.slot = u64::from(slot.raw());
    let mut resume_cpu = ProductionResumeCpu {
        inner: core::mem::take(cpu),
        service: resume_service,
    };
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            frame,
            &counters,
            tasks,
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut resume_cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(&LoadedVenue),
            page,
            control,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            dispatch_service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            frame,
            &counters,
            tasks,
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut resume_cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .expect("production ARM native process dispatch");
    *cpu = core::mem::take(&mut resume_cpu.inner);
    route
}

/// Run the production scheduler's idle entry on `slot` for `task`.
fn switch_on_slot(
    fixture: &'static Fixture,
    slot: SlotId,
    task: &'static CurrentTask,
    resume_service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    cpu: &mut crate::sched::FakeCpu,
    frame: &mut carrick_el1_abi::TrapFrame,
) -> carrick_el1_abi::Action {
    let mut switch = ProductionResumeCpu {
        inner: core::mem::take(cpu),
        service: resume_service,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut switch,
        user: &crate::sched::HardwareUserWord,
    };
    let action =
        super::super::dispatch::native_scheduler(&mut zone, task, &counters, slot, &mut handoff)
            .idle_entry(frame, 0);
    *cpu = core::mem::take(&mut switch.inner);
    action
}

struct ProductionProcessHarness {
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    dispatch_service: Aarch64NativeProcessService<'static, TestStockCrossing>,
    resume_service: Aarch64NativeProcessService<'static, TestStockCrossing>,
    parent_record: RecordId,
    _parent_page: &'static ThreadLifecyclePage,
    _parent_control: &'static ThreadControlSlot,
    _parent_pid: u32,
}

impl ProductionProcessHarness {
    fn new() -> Self {
        let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
        fixture.zone.spaces.set_idle_ttbr(0x30000);
        let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
        let spare_pages: Vec<u64> = (0..28).map(|i| 0x14000 + i * 0x1000).collect();
        let mut dispatch_service = Aarch64NativeProcessService::with_crossing(
            &fixture.task,
            fixture.slot,
            fixture.zone,
            fixture.region.table(),
            NonZeroU64::MIN,
            TestStockCrossing::new(&spare_pages),
        )
        .with_words(words);
        let resume_service = Aarch64NativeProcessService::with_crossing(
            &fixture.task,
            fixture.slot,
            fixture.zone,
            fixture.region.table(),
            NonZeroU64::MIN,
            TestStockCrossing::new(&[]),
        )
        .with_words(words);
        let mut cpu = crate::sched::FakeCpu::default();
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 220;
        frame.x[0] = 17;
        arm_call_with_cpu(
            fixture,
            fixture.control,
            &mut dispatch_service,
            &mut frame,
            &mut cpu,
        )
        .unwrap();
        assert!(frame.x[0] as i64 > 0, "fork result {}", frame.x[0] as i64);
        let parent_record = fixture.zone.runnable_head(fixture.slot).unwrap();
        let parent_identity = fixture.zone.record(parent_record).identity();
        // SAFETY: the native owner retains its lifecycle page and control slot.
        let parent_page =
            unsafe { &*(parent_identity.lifecycle_page as *const ThreadLifecyclePage) };
        // SAFETY: see above.
        let parent_control =
            unsafe { &*(parent_identity.control_slot as *const ThreadControlSlot) };
        let task: &'static CurrentTask = &fixture.task;
        fixture.zone.publish_slot(
            fixture.slot,
            0,
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        task.mm.key.store(0, Ordering::Release);
        assert_eq!(
            switch_in(fixture, task, &mut cpu, &mut frame),
            carrick_el1_abi::Action::Served
        );
        assert_eq!(
            fixture.zone.slot(fixture.slot).current(),
            Some(parent_record)
        );
        let parent_pid = task.visible_pid().expect("published parent pid");
        dispatch_service.task = task;
        Self {
            fixture,
            task,
            dispatch_service,
            resume_service,
            parent_record,
            _parent_page: parent_page,
            _parent_control: parent_control,
            _parent_pid: parent_pid,
        }
    }

    fn settle_doorbells(&self) {
        if let Some(work) = self.task.linux.take_host_work_doorbell() {
            work.settled();
        }
        let _ = self.task.linux.take_served_boundary();
    }

    fn find_record_by_tid(&self, tid: u64) -> Option<RecordId> {
        (0..carrick_sched_core::ZONE_RECORDS as u32)
            .filter_map(RecordId::from_raw)
            .find(|&r| self.fixture.zone.record(r).identity().tid == tid)
    }

    /// Dispatch a syscall for the currently loaded record on `fixture.slot`
    /// through the production ARM vector adapter with `ProductionResumeCpu` so
    /// a parked call switches in and resumes the next runnable record.
    fn call_current(
        &mut self,
        frame: &mut carrick_el1_abi::TrapFrame,
        cpu: &mut crate::sched::FakeCpu,
    ) -> carrick_personality_linux::dispatch::CompletionRoute {
        self.settle_doorbells();
        let route = call_on_slot(
            self.fixture,
            self.fixture.slot,
            core::slice::from_ref(self.task),
            &mut self.dispatch_service,
            &mut self.resume_service,
            frame,
            cpu,
        );
        self.settle_doorbells();
        route
    }

    fn switch_next(
        &mut self,
        cpu: &mut crate::sched::FakeCpu,
        frame: &mut carrick_el1_abi::TrapFrame,
    ) -> carrick_el1_abi::Action {
        self.settle_doorbells();
        let action = switch_on_slot(
            self.fixture,
            self.fixture.slot,
            self.task,
            &mut self.resume_service,
            cpu,
            frame,
        );
        self.settle_doorbells();
        action
    }

    fn spawn_thread(
        &mut self,
        stack: &carrick_test_support::GuestUserBuffer,
        cpu: &mut crate::sched::FakeCpu,
    ) -> (u32, RecordId) {
        let mut clone = carrick_el1_abi::TrapFrame::default();
        clone.x[8] = 220;
        clone.x[..5].copy_from_slice(&[
            THREAD_FLAGS,
            stack.arg() + 4096,
            stack.arg(),
            stack.arg() + 128,
            stack.arg() + 4,
        ]);
        self.call_current(&mut clone, cpu);
        let tid = clone.x[0] as i64;
        assert!(tid > 0, "thread clone failed: {tid}");
        let record = self
            .find_record_by_tid(tid as u64)
            .expect("queued thread record");
        (tid as u32, record)
    }

    fn fork_child(&mut self, cpu: &mut crate::sched::FakeCpu) -> (u32, RecordId) {
        let mut fork = carrick_el1_abi::TrapFrame::default();
        fork.x[8] = 220;
        fork.x[0] = 17;
        self.call_current(&mut fork, cpu);
        let pid = fork.x[0] as i64;
        assert!(pid > 0, "fork failed: {pid}");
        let record = self
            .find_record_by_tid(pid as u64)
            .expect("queued child record");
        (pid as u32, record)
    }

    fn exit_current_child(
        &mut self,
        code: u8,
        cpu: &mut crate::sched::FakeCpu,
        frame: &mut carrick_el1_abi::TrapFrame,
    ) {
        let current = self.fixture.zone.slot(self.fixture.slot).current().unwrap();
        // SAFETY: `current` is the slot's active child record.
        let address = unsafe { *self.fixture.zone.record(current).ctx_mut() }
            .address_context()
            .expect("child address context");
        *self.dispatch_service.crossing.zone.lock().unwrap() = Some(self.fixture.zone);
        *self.dispatch_service.crossing.child.lock().unwrap() = Some((
            super::super::common_entry::execution_binding(self.task),
            address,
        ));
        *frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 94;
        frame.x[0] = u64::from(code);
        self.call_current(frame, cpu);
        if self
            .fixture
            .zone
            .slot(self.fixture.slot)
            .current()
            .is_none()
        {
            assert_eq!(
                self.switch_next(cpu, frame),
                carrick_el1_abi::Action::Served
            );
        }
    }

    fn with_current_entry<R>(
        &mut self,
        cpu: &mut crate::sched::FakeCpu,
        run: impl FnOnce(&mut dyn carrick_personality_linux::ipc::ProcessIpcVenue) -> R,
    ) -> R {
        self.settle_doorbells();
        let current = self.fixture.zone.slot(self.fixture.slot).current().unwrap();
        let identity = self.fixture.zone.record(current).identity();
        // SAFETY: the native owner retains its lifecycle page and control slot.
        let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
        // SAFETY: see above.
        let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        // SAFETY: `current` is the slot's active record.
        let saved = unsafe { *self.fixture.zone.record(current).ctx_mut() };
        let ttbr0 = saved
            .address_context()
            .expect("native record address context")
            .root
            .address()
            .raw();
        cpu.ttbr.0 = ttbr0;
        let source = BornInZoneSource {
            zone: self.fixture.zone,
            slot: self.fixture.slot,
        };
        let out = super::super::aarch64_process::with_admitted_process(
            source,
            self.task,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            page,
            control,
            &mut self.dispatch_service,
            |entry| run(entry),
        )
        .expect("with_process_entry");
        self.settle_doorbells();
        out
    }

    fn msgget_current(&mut self, key: i32, msgflg: i32, cpu: &mut crate::sched::FakeCpu) -> i32 {
        self.with_current_entry(cpu, |venue| venue.msgget(key, msgflg).expect("msgget"))
    }

    fn msgrcv_current(
        &mut self,
        msqid: i32,
        msgp: u64,
        msgsz: usize,
        msgtyp: i64,
        msgflg: i32,
        cpu: &mut crate::sched::FakeCpu,
    ) -> Result<carrick_personality_linux::ipc::IpcOutcome, i64> {
        let result = self.with_current_entry(cpu, |venue| {
            venue
                .msgrcv(msqid, UserVa::new(msgp), msgtyp, msgflg, msgsz)
                .map(|(outcome, _)| outcome)
        });
        if matches!(
            result,
            Ok(carrick_personality_linux::ipc::IpcOutcome::Suspended)
        ) && self
            .fixture
            .zone
            .slot(self.fixture.slot)
            .current()
            .is_none()
        {
            let mut switched_frame = carrick_el1_abi::TrapFrame::default();
            assert_eq!(
                self.switch_next(cpu, &mut switched_frame),
                carrick_el1_abi::Action::Served
            );
        }
        result
    }

    fn msgsnd_current(
        &mut self,
        msqid: i32,
        mtype: i64,
        mtext: &[u8],
        msgflg: i32,
        cpu: &mut crate::sched::FakeCpu,
    ) -> Result<carrick_personality_linux::ipc::IpcOutcome, i64> {
        self.with_current_entry(cpu, |venue| venue.msgsnd(msqid, mtype, mtext, msgflg))
    }
}

/// #2071 witness 1: two members of one native process call blocking `wait4` on
/// different children through the production ARM dispatch entry. Both park (the
/// second never receives `-11` / `-EAGAIN`), a first child exit wakes both so
/// the non-matching waiter rescans and stays parked, and each reaps its own
/// child with exact exit status.
#[test]
fn arm_two_threads_blocking_wait4_reap_distinct_children() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    let (child_a_pid, child_a) = harness.fork_child(&mut cpu);
    let (child_b_pid, child_b) = harness.fork_child(&mut cpu);
    let status_a = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let status_b = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // Leader calls blocking wait4(child_a): parks and switches to `sibling`.
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 260;
    frame.x[0] = u64::from(child_a_pid);
    frame.x[1] = status_a.arg();
    harness.call_current(&mut frame, &mut cpu);
    assert!(matches!(
        harness.fixture.zone.record(harness.parent_record).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );

    // Sibling calls blocking wait4(child_b): must park too, never return -11.
    let mut sibling_frame = carrick_el1_abi::TrapFrame::default();
    sibling_frame.x[8] = 260;
    sibling_frame.x[0] = u64::from(child_b_pid);
    sibling_frame.x[1] = status_b.arg();
    harness.call_current(&mut sibling_frame, &mut cpu);
    assert!(
        matches!(
            harness.fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "second thread wait4 failed to park (x0 = {})",
        sibling_frame.x[0] as i64
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_a)
    );

    // child_a exits with status 11, waking both waiters onto the run queue
    // behind child_b. Preempt child_b so both waiters run while child_b lives.
    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(11, &mut cpu, &mut exit_frame);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                child_b,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );

    // Leader switches in and completes wait4(child_a) -> child_a_pid.
    let mut resumed_leader = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut resumed_leader),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(harness.parent_record)
    );
    assert_eq!(resumed_leader.x[0], u64::from(child_a_pid));
    assert_eq!(
        status_a.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(11 << 8).raw()
    );

    // Preempt leader so sibling runs next: child_b is still running, so
    // sibling's resume rescans, re-parks, and switches to child_b!
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                harness.parent_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut resumed_sibling = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut resumed_sibling),
        carrick_el1_abi::Action::Served
    );
    assert!(matches!(
        harness.fixture.zone.record(sibling).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );

    // child_b exits with status 22, waking sibling.
    harness.exit_current_child(22, &mut cpu, &mut exit_frame);
    if harness.fixture.zone.slot(harness.fixture.slot).current() == Some(harness.parent_record) {
        assert!(
            harness
                .fixture
                .zone
                .requeue_preempted(
                    harness.fixture.slot,
                    harness.parent_record,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut resumed_sibling),
            carrick_el1_abi::Action::Served
        );
    } else {
        resumed_sibling = exit_frame;
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );
    assert_eq!(resumed_sibling.x[0], u64::from(child_b_pid));
    assert_eq!(
        status_b.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(22 << 8).raw()
    );
}

/// #2071 witness 2: two members both call `wait4(-1)`; when one child exits
/// while another remains, exactly one waiter reaps and the other stays parked;
/// when the final child exits with both waiters parked in `wait4(-1)`, one
/// reaps and the other gets `-ECHILD` (`-10`).
#[test]
fn arm_two_threads_blocking_wait4_any_one_reaps_other_blocks_then_echild() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    let (child_a_pid, child_a) = harness.fork_child(&mut cpu);
    let (child_b_pid, child_b) = harness.fork_child(&mut cpu);
    let status_leader = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let status_sibling = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // Both leader and sibling call blocking wait4(-1).
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 260;
    frame.x[0] = u64::MAX;
    frame.x[1] = status_leader.arg();
    harness.call_current(&mut frame, &mut cpu);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );

    let mut sibling_frame = carrick_el1_abi::TrapFrame::default();
    sibling_frame.x[8] = 260;
    sibling_frame.x[0] = u64::MAX;
    sibling_frame.x[1] = status_sibling.arg();
    harness.call_current(&mut sibling_frame, &mut cpu);
    assert!(
        matches!(
            harness.fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "second wait4(-1) failed to park (x0 = {})",
        sibling_frame.x[0] as i64
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_a)
    );

    // child_a exits(13) while child_b is still alive.
    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(13, &mut cpu, &mut exit_frame);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                child_b,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );

    // First woken waiter reaps child_a; second woken waiter rescans, sees
    // child_b still running, and stays parked!
    let mut resumed_first = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut resumed_first),
        carrick_el1_abi::Action::Served
    );
    let first_waiter = harness
        .fixture
        .zone
        .slot(harness.fixture.slot)
        .current()
        .unwrap();
    assert_eq!(resumed_first.x[0], u64::from(child_a_pid));

    // Re-enter wait4(-1) on the first waiter so BOTH waiters are parked when
    // the last child (child_b) exits: switching away runs the second waiter's
    // woken resume, which re-parks on child_b and switches to child_b!
    let mut rewait = carrick_el1_abi::TrapFrame::default();
    rewait.x[8] = 260;
    rewait.x[0] = u64::MAX;
    rewait.x[1] = if first_waiter == harness.parent_record {
        status_leader.arg()
    } else {
        status_sibling.arg()
    };
    harness.call_current(&mut rewait, &mut cpu);
    assert!(matches!(
        harness.fixture.zone.record(harness.parent_record).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert!(matches!(
        harness.fixture.zone.record(sibling).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );

    // Now the last child (child_b) exits(19): one waiter reaps child_b_pid,
    // and the remaining waiter gets -ECHILD (-10).
    harness.exit_current_child(19, &mut cpu, &mut exit_frame);
    let winner_result = exit_frame.x[0] as i64;
    assert_eq!(winner_result, i64::from(child_b_pid));

    let winner = harness
        .fixture
        .zone
        .slot(harness.fixture.slot)
        .current()
        .unwrap();
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                winner,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut loser_frame = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut loser_frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        loser_frame.x[0] as i64, -10,
        "remaining wait4(-1) waiter with no children left must return -ECHILD (-10)"
    );
}

/// #2071 witness 3: `vfork` (`CLONE_VM | CLONE_VFORK | SIGCHLD`) from one
/// thread while a sibling is parked in a blocking `wait4` must suspend the
/// `vfork` caller until its child execs or exits (never return unsuspended on
/// `Busy`).
#[test]
fn arm_vfork_while_sibling_parked_in_wait4_suspends_parent_until_release() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let vfork_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);
    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    let (child_a_pid, child_a) = harness.fork_child(&mut cpu);
    let status_a = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let status_vfork = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // Leader parks in blocking wait4(child_a), switching to sibling.
    let mut wait_frame = carrick_el1_abi::TrapFrame::default();
    wait_frame.x[8] = 260;
    wait_frame.x[0] = u64::from(child_a_pid);
    wait_frame.x[1] = status_a.arg();
    harness.call_current(&mut wait_frame, &mut cpu);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );

    // Sibling calls clone(CLONE_VM | CLONE_VFORK | SIGCHLD = 0x4111): must
    // park (suspend) until vfork_child releases it, NOT return unsuspended!
    let mut vfork_frame = carrick_el1_abi::TrapFrame::default();
    vfork_frame.x[8] = 220;
    vfork_frame.x[0] = 0x4111;
    vfork_frame.x[1] = vfork_stack.arg() + 4096;
    harness.call_current(&mut vfork_frame, &mut cpu);
    assert!(
        matches!(
            harness.fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "vfork caller returned unsuspended while sibling was parked in wait4 (x0 = {})",
        vfork_frame.x[0] as i64
    );

    // Preempt child_a to run the queued vfork_child, which exits(31) and
    // releases sibling's vfork suspension while leader stays parked on child_a.
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_a)
    );
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                child_a,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut switched = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut switched),
        carrick_el1_abi::Action::Served
    );
    let vfork_child = harness
        .fixture
        .zone
        .slot(harness.fixture.slot)
        .current()
        .unwrap();
    let vfork_child_pid = harness.fixture.zone.record(vfork_child).identity().tid as u32;
    assert_ne!(vfork_child, child_a);
    assert_ne!(vfork_child, sibling);

    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(31, &mut cpu, &mut exit_frame);
    if harness.fixture.zone.slot(harness.fixture.slot).current() == Some(child_a) {
        assert!(
            harness
                .fixture
                .zone
                .requeue_preempted(
                    harness.fixture.slot,
                    child_a,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut switched),
            carrick_el1_abi::Action::Served
        );
    } else {
        switched = exit_frame;
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );
    assert_eq!(switched.x[0], u64::from(vfork_child_pid));
    assert!(
        matches!(
            harness.fixture.zone.record(harness.parent_record).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "leader waiting for child_a must remain parked when vfork_child exits"
    );

    // Sibling reaps vfork_child, then child_a exits and leader reaps child_a.
    let mut reap_vfork = carrick_el1_abi::TrapFrame::default();
    reap_vfork.x[8] = 260;
    reap_vfork.x[0] = u64::from(vfork_child_pid);
    reap_vfork.x[1] = status_vfork.arg();
    harness.call_current(&mut reap_vfork, &mut cpu);
    assert_eq!(reap_vfork.x[0], u64::from(vfork_child_pid));
    assert_eq!(
        status_vfork.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(31 << 8).raw()
    );

    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                sibling,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        harness.switch_next(&mut cpu, &mut switched),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_a)
    );
    harness.exit_current_child(17, &mut cpu, &mut exit_frame);
    if harness.fixture.zone.slot(harness.fixture.slot).current() == Some(sibling) {
        assert!(
            harness
                .fixture
                .zone
                .requeue_preempted(
                    harness.fixture.slot,
                    sibling,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut exit_frame),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(harness.parent_record)
    );
    assert_eq!(exit_frame.x[0], u64::from(child_a_pid));
    assert_eq!(
        status_a.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(17 << 8).raw()
    );
}

/// #3799 ruling 5 (vfork(2)): a non-fatal signal to a suspended vfork
/// parent stays pending until its child releases it. A native child of the
/// root, with a SIGUSR1 handler, vforks; its vfork child sends it SIGUSR1
/// and yields. The woken parent re-checks its loan, finds it live and parks
/// again: it never returns from its clone on the child's MM. The child's
/// exit then releases it with the child's pid.
#[test]
fn arm_vfork_parent_keeps_a_non_fatal_signal_pending_until_release() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let vfork_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);
    let (parent_pid, parent) = harness.fork_child(&mut cpu);
    let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // The root parks in wait4(parent), switching to the native parent.
    let mut wait_frame = carrick_el1_abi::TrapFrame::default();
    wait_frame.x[8] = 260;
    wait_frame.x[0] = u64::from(parent_pid);
    wait_frame.x[1] = status.arg();
    harness.call_current(&mut wait_frame, &mut cpu);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(parent)
    );

    // rt_sigaction(SIGUSR1, handler) in the parent.
    let action = carrick_test_support::GuestUserBuffer::from_values(&[
        0x70_0000_u64,
        0x0400_0000,
        0x71_0000,
        0,
    ]);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 134;
    frame.x[0] = 10;
    frame.x[1] = action.arg();
    frame.x[3] = 8;
    harness.call_current(&mut frame, &mut cpu);
    assert_eq!(frame.x[0], 0, "rt_sigaction(SIGUSR1)");

    // clone(CLONE_VM | CLONE_VFORK | SIGCHLD): the parent parks.
    let mut vfork_frame = carrick_el1_abi::TrapFrame::default();
    vfork_frame.x[8] = 220;
    vfork_frame.x[0] = 0x4111;
    vfork_frame.x[1] = vfork_stack.arg() + 4096;
    harness.call_current(&mut vfork_frame, &mut cpu);
    assert!(
        matches!(
            harness.fixture.zone.record(parent).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "vfork caller returned unsuspended (x0 = {})",
        vfork_frame.x[0] as i64
    );
    let vfork_child = harness
        .fixture
        .zone
        .slot(harness.fixture.slot)
        .current()
        .expect("the vfork child runs");
    assert_ne!(vfork_child, parent);
    let vfork_child_pid = harness.fixture.zone.record(vfork_child).identity().tid as u32;

    // The child sends kill(parent, SIGUSR1), which wakes the parent, and
    // yields to it.
    let mut kill_frame = carrick_el1_abi::TrapFrame::default();
    kill_frame.x[8] = 129;
    kill_frame.x[0] = u64::from(parent_pid);
    kill_frame.x[1] = 10;
    harness.call_current(&mut kill_frame, &mut cpu);
    assert_eq!(kill_frame.x[0], 0, "kill(parent, SIGUSR1)");
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(vfork_child)
    );
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                vfork_child,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut switched = carrick_el1_abi::TrapFrame::default();
    harness.switch_next(&mut cpu, &mut switched);
    // The signal kept the parent suspended: it re-parked on its live loan
    // and the child runs again, never the parent on the child's MM.
    assert!(
        matches!(
            harness.fixture.zone.record(parent).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "a non-fatal signal released the suspended vfork parent (x0 = {})",
        switched.x[0] as i64
    );
    if harness.fixture.zone.slot(harness.fixture.slot).current() != Some(vfork_child) {
        assert_eq!(
            harness.switch_next(&mut cpu, &mut switched),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(vfork_child)
    );

    // The child's exit releases the parent with the child's pid.
    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(31, &mut cpu, &mut exit_frame);
    if harness.fixture.zone.slot(harness.fixture.slot).current() != Some(parent) {
        assert_eq!(
            harness.switch_next(&mut cpu, &mut switched),
            carrick_el1_abi::Action::Served
        );
    } else {
        switched = exit_frame;
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(parent)
    );
    assert_eq!(switched.x[0], u64::from(vfork_child_pid));
}

/// #3837 review P0-1, through the production ARM vector adapter: a vfork
/// child that vforks again lends its nested borrower the MM it borrowed, so
/// both hold the vfork parent's MM (clone 220 with 0x4111 twice). Each
/// borrower's exit (94) returns one holder. The x86 runtime witness drives
/// the middle child's death by SIGKILL under a live nested borrower.
#[test]
fn arm_nested_vfork_holds_its_mm_owner_mm_until_each_borrower_exits() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let first_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);
    let nested_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);
    let (parent_pid, parent) = harness.fork_child(&mut cpu);
    let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let zone = harness.fixture.zone;
    let holders = || {
        registry()
            .vfork_holders_for_test(zone, zone.record_ref(parent))
            .expect("the vfork parent is registered and live")
    };

    // The root parks in wait4(parent), switching to the native parent.
    let mut wait_frame = carrick_el1_abi::TrapFrame::default();
    wait_frame.x[8] = 260;
    wait_frame.x[0] = u64::from(parent_pid);
    wait_frame.x[1] = status.arg();
    harness.call_current(&mut wait_frame, &mut cpu);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(parent)
    );

    let vfork = |harness: &mut ProductionProcessHarness,
                 cpu: &mut crate::sched::FakeCpu,
                 caller: RecordId,
                 stack: &carrick_test_support::GuestUserBuffer| {
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 220;
        frame.x[0] = 0x4111;
        frame.x[1] = stack.arg() + 4096;
        harness.call_current(&mut frame, cpu);
        assert!(
            matches!(
                harness.fixture.zone.record(caller).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ),
            "vfork caller returned unsuspended (x0 = {})",
            frame.x[0] as i64
        );
        let child = harness
            .fixture
            .zone
            .slot(harness.fixture.slot)
            .current()
            .expect("the vfork child runs");
        assert_ne!(child, caller);
        child
    };
    // #3799 steps 4-6 and 9 through the ARM vector adapter: each vfork
    // crosses once for a lifecycle record and takes no fork-stock loan, and
    // each borrower's exit returns exactly its own record.
    let stock_loans = || super::VFORK_LIFECYCLES.with(|l| l.borrow().stock_loans);
    let loans_before = stock_loans();
    let lifecycles = || {
        super::VFORK_LIFECYCLES.with(|l| {
            let l = l.borrow();
            (l.lends.clone(), l.returns.clone(), l.live.len())
        })
    };
    let (lends_before, returns_before, _) = lifecycles();
    let first = vfork(&mut harness, &mut cpu, parent, &first_stack);
    assert_eq!(holders(), 1);
    assert_eq!(
        stock_loans(),
        loans_before,
        "a vfork takes no fork-stock loan: its child runs on the lender's MM"
    );
    assert_eq!(lifecycles().0.len(), lends_before.len() + 1);
    assert_eq!(
        harness.fixture.zone.record(first).identity().mm,
        harness.fixture.zone.record(parent).identity().mm,
        "the vfork child's record names its lender's MM"
    );
    let nested = vfork(&mut harness, &mut cpu, first, &nested_stack);
    assert_eq!(
        holders(),
        2,
        "a nested vfork holds its lender's MM owner's MM"
    );

    // The nested borrower's exit ends its loan and releases the middle
    // child, which runs on the parent's MM again: one holder left.
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(nested)
    );
    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(37, &mut cpu, &mut exit_frame);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(first)
    );
    assert_eq!(
        holders(),
        1,
        "the nested borrower's end must leave the parent's MM lent to the \
         middle child"
    );
    {
        let (lends, returns, live) = lifecycles();
        assert_eq!(
            returns[returns_before.len()..],
            lends[lends_before.len() + 1..],
            "the nested borrower's exit returned its own record, not the              middle child's"
        );
        assert_eq!(live, 1, "the middle child still holds its record");
    }
    // The middle child's exit ends the last loan.
    harness.exit_current_child(38, &mut cpu, &mut exit_frame);
    assert_eq!(holders(), 0, "the last holder's exit returns the MM");
    let (lends, returns, live) = lifecycles();
    assert_eq!(lends.len(), lends_before.len() + 2);
    assert_eq!(
        returns[returns_before.len()..],
        [lends[lends_before.len() + 1], lends[lends_before.len()]],
        "each borrower returned its own lifecycle record, nested first"
    );
    assert_eq!(live, 0, "no lifecycle loan outlives its borrower");
    assert_eq!(
        stock_loans(),
        loans_before,
        "no vfork round took fork stock"
    );
}

/// #2276: a host-loaded root's zero-stack vfork leaves a child live while a
/// host-born sibling crosses for `clock_gettime` into the root's armed
/// private L2 block.  The real owner-copyout path must resolve that COW, its
/// repoint splitting the block with the grant's one table, and commit the
/// sibling's timespec instead of returning EFAULT.  This joins the production
/// ARM entry to the production reservation and descriptor owners; no
/// validator projection stands in for the live page tables.
#[test]
fn arm_host_root_vfork_child_keeps_sibling_block_copyout_completable() {
    use carrick_core::mm::transaction::{SelectionVenues, UserWriteRequest, UserWriteVenue};
    use carrick_core::mm::transfer::ValidatedChunk;
    use carrick_el1::fault::{CowResolution, CowResolver, NoopPreparedResolver};
    use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;

    const BLOCK_LEN: u64 = 2 * 1024 * 1024;
    const OUTPUT: u64 = VA + 0x2d_ed0;
    let fixture = Box::leak(Box::new(Fixture::with_private_anonymous(
        0x10000,
        asid(1),
        carrick_el1_abi::ReservationRange::new(VA + 8192, VA + BLOCK_LEN).unwrap(),
    )));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    fixture.tables.words[1024].store(
        (crate::mm_portal::test_support::IPA & !0x1f_ffff)
            | (crate::mm_portal::test_support::RW & !2),
        Ordering::Release,
    );
    let copy_base = carrick_el1_abi::EL1_COW_COPY_BASE;
    let copy_indices = carrick_mmu_core::aarch64::indices(copy_base);
    fixture.tables.words[512 + copy_indices[1]].store(0x14000 | 3, Ordering::Release);
    fixture.tables.words[2048 + copy_indices[2]].store(0x15000 | 3, Ordering::Release);
    for page in 0..2 {
        fixture.tables.words[2560 + copy_indices[3] + page]
            .store(copy_base + page as u64 * 4096, Ordering::Release);
    }
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[
            0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
        ]),
    )
    .with_words(words);
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let mut cpu = crate::sched::FakeCpu::default();
    let mut vfork = carrick_el1_abi::TrapFrame::default();
    vfork.x[8] = 220;
    vfork.x[0] = 0x4111;
    let route = arm_call_with_cpu(fixture, fixture.control, &mut service, &mut vfork, &mut cpu)
        .expect("host-loaded root vfork enters through the production adapter");
    let child_pid = vfork.x[0] as i64;
    assert!(child_pid > 0, "vfork failed through {route:?}: {child_pid}");
    let child_record = (0..carrick_sched_core::ZONE_RECORDS as u32)
        .filter_map(RecordId::from_raw)
        .find(|&record| fixture.zone.record(record).identity().tid == child_pid as u64)
        .expect("the vfork child remains represented in the kernel graph");

    let sibling = host_born_sibling(fixture, 52);
    let mut first = carrick_el1_abi::TrapFrame::default();
    first.x[8] = 178;
    arm_call_with_cpu(fixture, sibling, &mut service, &mut first, &mut cpu).unwrap();
    assert_eq!(first.x[0], 52);
    assert!(
        !fixture
            .zone
            .record(sibling.zone_record().unwrap().id)
            .is_native_owned(),
        "the sibling is a host-loaded root thread"
    );
    let mut clock = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    clock.x[8] = carrick_abi::syscall::nr::CLOCK_GETTIME.raw();
    clock.x[0] = 1;
    clock.x[1] = OUTPUT;
    assert_eq!(
        arm_call_with_cpu(fixture, sibling, &mut service, &mut clock, &mut cpu).unwrap(),
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "the host-loaded sibling reaches the real host crossing"
    );

    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .expect("the sibling retains its admitted MM");
    let portal = crate::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    );
    let pool = carrick_el1_abi::CowGrantPool::new();
    let replacement_ipa = crate::mm_portal::test_support::IPA + 0x400000;
    let nz = |value| NonZeroU64::new(value).unwrap();
    // The host supplies the grant the first write into an armed block
    // needs: one replacement compound and one table for the block's split.
    pool.publish_with_tables(
        handle.mm().raw(),
        replacement_ipa,
        BackingIdentity {
            frame_id: nz(71),
            mapping_id: nz(72),
            owner_generation: nz(73),
            inventory_revision: nz(74),
        },
        carrick_el1_abi::CowSplitTables::new(&[0x2c000]).unwrap(),
    )
    .unwrap();
    let residency = crate::mm_portal::test_support::residency();

    struct ResolveBlockCow<'a, W> {
        words: &'a W,
        root: u64,
        pool: &'a carrick_el1_abi::CowGrantPool,
        residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
    }
    impl<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords> CowResolver
        for ResolveBlockCow<'_, W>
    {
        fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
            panic!("the owner must consume the typed COW result")
        }
        fn resolve_cow_outcome(&mut self, root: u64, mm: u64, address: u64) -> CowResolution {
            assert_eq!(
                root & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
                self.root
            );
            let outcome = carrick_el1::cow::resolve_guest_cow(
                &carrick_el1::cow::GuestCowVenue {
                    words: self.words,
                    root: carrick_mmu_core::aarch64::SubstrateGpa(self.root),
                    pool: self.pool,
                    residency: self.residency,
                    copy_window: carrick_el1::cow::CowCopyWindow::target(
                        self.words,
                        carrick_mmu_core::aarch64::SubstrateGpa(self.root),
                    ),
                    publish_executable: None,
                },
                mm,
                address,
                |_, _| {},
                || {},
            );
            carrick_el1::fault::handle_cow_outcome(outcome, &mut None)
        }
    }
    struct ClockOutput<'a, W> {
        cow: ResolveBlockCow<'a, W>,
        prepared: NoopPreparedResolver,
        handle: carrick_el1_abi::El1MmHandle,
        copied: [u8; 16],
    }
    impl<'a, W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>
        UserWriteVenue<carrick_el1_abi::Aarch64ParkedContext> for ClockOutput<'a, W>
    {
        type Prepared = NoopPreparedResolver;
        type Cow = ResolveBlockCow<'a, W>;
        type Error = ();
        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            let residency = self.cow.residency;
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency,
                slot: 0,
            }
        }
        fn settle_completions(
            &mut self,
            _: &UserWriteRequest<'_>,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            Ok(())
        }
        fn supply_cow(
            &mut self,
            _: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            panic!("the exact replacement grant was published before the crossing")
        }
        fn copy(
            &mut self,
            fence: &ValidatedChunk<'_, carrick_el1_abi::Aarch64ParkedContext>,
            bytes: &[u8],
        ) -> bool {
            assert_eq!(fence.selected().handle(), self.handle);
            self.copied[..bytes.len()].copy_from_slice(bytes);
            true
        }
    }
    let timespec = [0x5a; 16];
    let mut output = ClockOutput {
        cow: ResolveBlockCow {
            words,
            root: fixture.address.root.address().raw(),
            pool: &pool,
            residency: &residency,
        },
        prepared: NoopPreparedResolver,
        handle,
        copied: [0; 16],
    };
    let result = portal
        .write_user_bytes(
            UserWriteRequest {
                handle,
                address: carrick_guest_arch::UserVa::new(OUTPUT),
                bytes: &timespec,
                slot: carrick_guest_arch::SlotId::new(0),
            },
            words,
            &mut output,
        )
        .map(|()| 0i64)
        .unwrap_or(-14);
    assert_eq!(
        result, 0,
        "clock copyout must not become -EFAULT or -ENOSYS"
    );
    assert_eq!(output.copied, timespec);
    assert_eq!(
        fixture.zone.record(child_record).identity().tid,
        child_pid as u64,
        "the vfork child stays live throughout the sibling crossing"
    );
}

/// #2071 witness 5: a child exits between the first waiter parking and the
/// second waiter parking (while the first waiter's continuation row is still
/// retained before its resume checkpoint runs, and across channel generation
/// advancement); both waiters must re-scan and complete without `-EAGAIN` or
/// lost wakeups.
#[test]
fn arm_wait4_child_exits_between_two_waiters_parking_rescans_without_lost_wake() {
    let mut harness = ProductionProcessHarness::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    let (child_a_pid, child_a) = harness.fork_child(&mut cpu);
    let (child_b_pid, child_b) = harness.fork_child(&mut cpu);
    let status_a = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let status_b = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // Waiter 1 (leader) parks in wait4(child_a); slot switches to sibling.
    let mut wait_a = carrick_el1_abi::TrapFrame::default();
    wait_a.x[8] = 260;
    wait_a.x[0] = u64::from(child_a_pid);
    wait_a.x[1] = status_a.arg();
    harness.call_current(&mut wait_a, &mut cpu);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );

    // Before Waiter 2 (sibling) parks, child_a runs and exits(29)! That wakes
    // Waiter 1 from Parked to Queued while Waiter 1's continuation row is
    // STILL retained in PendingTable, and advances the process channel
    // generation before Waiter 2 parks.
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                sibling,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut switched = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut switched),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_a)
    );
    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
    harness.exit_current_child(29, &mut cpu, &mut exit_frame);
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );
    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                child_b,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        harness.switch_next(&mut cpu, &mut switched),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );
    assert!(matches!(
        harness.fixture.zone.record(harness.parent_record).claim(),
        carrick_sched_core::Claim::Queued { .. }
    ));

    let mut wait_b = carrick_el1_abi::TrapFrame::default();
    wait_b.x[8] = 260;
    wait_b.x[0] = u64::from(child_b_pid);
    wait_b.x[1] = status_b.arg();
    harness.call_current(&mut wait_b, &mut cpu);
    assert!(
        matches!(
            harness.fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "second waiter failed to park after child_a exited between parks (x0 = {})",
        wait_b.x[0] as i64
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(harness.parent_record)
    );
    assert_eq!(wait_b.x[0], u64::from(child_a_pid));
    assert_eq!(
        status_a.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(29 << 8).raw()
    );

    assert!(
        harness
            .fixture
            .zone
            .requeue_preempted(
                harness.fixture.slot,
                harness.parent_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        harness.switch_next(&mut cpu, &mut switched),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(child_b)
    );
    harness.exit_current_child(37, &mut cpu, &mut exit_frame);
    if harness.fixture.zone.slot(harness.fixture.slot).current() == Some(harness.parent_record) {
        assert!(
            harness
                .fixture
                .zone
                .requeue_preempted(
                    harness.fixture.slot,
                    harness.parent_record,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut exit_frame),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        harness.fixture.zone.slot(harness.fixture.slot).current(),
        Some(sibling)
    );
    assert_eq!(exit_frame.x[0], u64::from(child_b_pid));
    assert_eq!(
        status_b.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(37 << 8).raw()
    );
}

/// #2071 cross-operation witness: a thread parked in SysV `msgrcv` must not
/// cause a sibling's blocking `wait4` to fail with `-EAGAIN`, nor vice versa.
#[test]
fn arm_msgrcv_and_sibling_wait4_do_not_block_each_other() {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MsgBuf {
        mtype: i64,
        mtext: [u8; 8],
    }

    for msgrcv_first in [true, false] {
        let mut harness = ProductionProcessHarness::new();
        let mut cpu = crate::sched::FakeCpu::default();
        let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
        let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
        let (child_pid, child) = harness.fork_child(&mut cpu);
        let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);
        let rx_buf = carrick_test_support::GuestUserBuffer::from_value(MsgBuf {
            mtype: 0,
            mtext: [0; 8],
        });
        let qid = harness.msgget_current(0, 0o1600, &mut cpu);

        if msgrcv_first {
            // Leader parks in blocking msgrcv(qid, rx_buf, 8, 0, 0).
            let rcv = harness.msgrcv_current(qid, rx_buf.arg(), 8, 0, 0, &mut cpu);
            assert!(
                matches!(
                    rcv,
                    Ok(carrick_personality_linux::ipc::IpcOutcome::Suspended)
                ),
                "leader msgrcv must suspend: {rcv:?}"
            );
            assert!(matches!(
                harness.fixture.zone.record(harness.parent_record).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(sibling)
            );

            // Sibling calls blocking wait4(child_pid): must park, NOT -11!
            let mut wait = carrick_el1_abi::TrapFrame::default();
            wait.x[8] = 260;
            wait.x[0] = u64::from(child_pid);
            wait.x[1] = status.arg();
            harness.call_current(&mut wait, &mut cpu);
            assert!(
                matches!(
                    harness.fixture.zone.record(sibling).claim(),
                    carrick_sched_core::Claim::Parked { .. }
                ),
                "sibling wait4 blocked by parked msgrcv (x0 = {})",
                wait.x[0] as i64
            );
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(child)
            );

            // Child exits(41) -> wakes sibling's wait4, leaving leader parked in msgrcv.
            let mut exit_frame = carrick_el1_abi::TrapFrame::default();
            harness.exit_current_child(41, &mut cpu, &mut exit_frame);
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(sibling)
            );
            assert_eq!(exit_frame.x[0], u64::from(child_pid));
            assert!(matches!(
                harness.fixture.zone.record(harness.parent_record).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));

            // Sibling sends message -> wakes leader's msgrcv.
            assert!(matches!(
                harness.msgsnd_current(qid, 1, b"carrick!", 0, &mut cpu),
                Ok(carrick_personality_linux::ipc::IpcOutcome::Returned(_))
            ));
            assert!(
                harness
                    .fixture
                    .zone
                    .requeue_preempted(
                        harness.fixture.slot,
                        sibling,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
            );
            let mut resumed = carrick_el1_abi::TrapFrame::default();
            assert_eq!(
                harness.switch_next(&mut cpu, &mut resumed),
                carrick_el1_abi::Action::Served
            );
            assert_eq!(resumed.x[0], 8);
            assert_eq!(rx_buf.get::<MsgBuf>(0).mtext, *b"carrick!");
        } else {
            // Leader parks in blocking wait4(child_pid) first.
            let mut wait = carrick_el1_abi::TrapFrame::default();
            wait.x[8] = 260;
            wait.x[0] = u64::from(child_pid);
            wait.x[1] = status.arg();
            harness.call_current(&mut wait, &mut cpu);
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(sibling)
            );

            // Sibling calls blocking msgrcv: must park, NOT -11!
            let rcv = harness.msgrcv_current(qid, rx_buf.arg(), 8, 0, 0, &mut cpu);
            assert!(
                matches!(
                    rcv,
                    Ok(carrick_personality_linux::ipc::IpcOutcome::Suspended)
                ),
                "sibling msgrcv blocked by parked wait4: {rcv:?}"
            );
            assert!(matches!(
                harness.fixture.zone.record(sibling).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(child)
            );

            // Child exits(43) -> wakes leader's wait4, leaving sibling parked in msgrcv.
            let mut exit_frame = carrick_el1_abi::TrapFrame::default();
            harness.exit_current_child(43, &mut cpu, &mut exit_frame);
            assert_eq!(
                harness.fixture.zone.slot(harness.fixture.slot).current(),
                Some(harness.parent_record)
            );
            assert_eq!(exit_frame.x[0], u64::from(child_pid));
            assert!(matches!(
                harness.fixture.zone.record(sibling).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));

            // Leader sends message -> wakes sibling's msgrcv.
            assert!(matches!(
                harness.msgsnd_current(qid, 1, b"carrick!", 0, &mut cpu),
                Ok(carrick_personality_linux::ipc::IpcOutcome::Returned(_))
            ));
            assert!(
                harness
                    .fixture
                    .zone
                    .requeue_preempted(
                        harness.fixture.slot,
                        harness.parent_record,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
            );
            let mut resumed = carrick_el1_abi::TrapFrame::default();
            assert_eq!(
                harness.switch_next(&mut cpu, &mut resumed),
                carrick_el1_abi::Action::Served
            );
            assert_eq!(resumed.x[0], 8);
            assert_eq!(rx_buf.get::<MsgBuf>(0).mtext, *b"carrick!");
        }
    }
}

/// Exact `raw_clone_thread` flags from `fixtures/embed-el1-sched/src/threads.rs`
/// (`tgkill_after_clone`): `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
/// CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`.
const TGKILL_AFTER_CLONE_FLAGS: u64 = 0x0035_0f00;
const SIGUSR1_NUM: u64 = 10;
const SIGUSR2_NUM: u64 = 12;

#[derive(Clone, Copy)]
struct MultiSlotEnv {
    fixture: &'static Fixture,
    tasks: &'static [CurrentTask; 4],
    crossing: &'static TestStockCrossing,
}

impl MultiSlotEnv {
    fn new() -> Self {
        let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
        fixture.zone.spaces.set_idle_ttbr(0x30000);
        let tasks = Box::leak(Box::new(core::array::from_fn(|_| CurrentTask::new())));
        let stock_pages: Vec<u64> = (0..24).map(|i| 0x20000 + i * 0x1000).collect();
        let crossing = Box::leak(Box::new(TestStockCrossing::new(&stock_pages)));
        Self {
            fixture,
            tasks,
            crossing,
        }
    }

    fn service_for(
        self,
        task: &'static CurrentTask,
        slot: SlotId,
    ) -> Aarch64NativeProcessService<'static, &'static TestStockCrossing> {
        let words = Box::leak(Box::new(
            self.fixture.tables.live(&self.fixture.maintenance),
        ));
        Aarch64NativeProcessService::with_crossing(
            task,
            slot,
            self.fixture.zone,
            self.fixture.region.table(),
            NonZeroU64::MIN,
            self.crossing,
        )
        .with_words(words)
    }

    fn service(
        self,
        slot: SlotId,
    ) -> Aarch64NativeProcessService<'static, &'static TestStockCrossing> {
        self.service_for(&self.tasks[slot.index()], slot)
    }

    fn init_guest_slot(self, slot: SlotId) {
        self.fixture
            .zone
            .drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        self.fixture
            .zone
            .publish_slot(slot, 0, None, 0, &carrick_sched_core::OwedPasses::new());
        self.fixture.zone.enter_guest(slot);
    }

    fn switch_in(self, slot: SlotId, cpu: &mut crate::sched::FakeCpu) -> carrick_el1_abi::Action {
        let task = &self.tasks[slot.index()];
        let mut service = Aarch64NativeProcessService::with_crossing(
            task,
            slot,
            self.fixture.zone,
            self.fixture.region.table(),
            NonZeroU64::MIN,
            TestStockCrossing::new(&[]),
        );
        self.switch_in_with(slot, cpu, &mut service)
    }

    /// [`Self::switch_in`] through a caller's service, whose crossing
    /// observes the selected record's host crossings.
    fn switch_in_with<X: ForkStockCrossing>(
        self,
        slot: SlotId,
        cpu: &mut crate::sched::FakeCpu,
        service: &mut Aarch64NativeProcessService<'static, X>,
    ) -> carrick_el1_abi::Action {
        let task = &self.tasks[slot.index()];
        let mut switch = ProductionResumeCpu {
            inner: core::mem::take(cpu),
            service,
        };
        let counters = carrick_el1_abi::Counters::new();
        let mut handoff = None;
        let mut dummy = carrick_el1_abi::TrapFrame::default();
        let mut zone = crate::dispatch::Zone {
            tables: self.fixture.zone,
            cpu: &mut switch,
            user: &crate::sched::HardwareUserWord,
        };
        let action = super::super::dispatch::native_scheduler(
            &mut zone,
            task,
            &counters,
            slot,
            &mut handoff,
        )
        .idle_entry(&mut dummy, 0);
        *cpu = core::mem::take(&mut switch.inner);
        action
    }

    fn call(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        counters: &carrick_el1_abi::Counters,
        frame: &mut carrick_el1_abi::TrapFrame,
        cpu: &mut crate::sched::FakeCpu,
    ) -> carrick_personality_linux::dispatch::CompletionRoute {
        let cache = Box::new(carrick_el1_abi::InotifyNameCache::new());
        let ttbr0 = cpu.ttbr.0;
        frame.slot = u64::from(slot.raw());
        frame.esr = 0x15 << 26;
        // The vector admits the trapped thread's own registers, as the
        // production entry does: a call that parks reruns from them.
        let mut saved = Box::new(Aarch64ParkedContext::ZERO);
        crate::sched::ThreadCpu::save(cpu, frame, &mut saved);
        let saved_native = saved.native;
        let mut service = self.service(slot);
        {
            let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
                frame,
                counters,
                self.tasks,
                &[],
                &[],
                &[],
                &[],
                &cache,
                Some(crate::dispatch::Zone {
                    tables: self.fixture.zone,
                    cpu: &mut *cpu,
                    user: &crate::sched::HardwareUserWord,
                }),
                None,
                Some(&LoadedVenue),
                page,
                control,
                Aarch64EntryContext::saved(&after_svc(saved_native)),
                ttbr0,
                &mut service,
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_result(
                frame,
                counters,
                self.tasks,
                crate::dispatch::Zone {
                    tables: self.fixture.zone,
                    cpu,
                    user: &crate::sched::HardwareUserWord,
                },
                completed,
            )
        }
        .expect("syscall must dispatch cleanly")
    }

    fn tgkill(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        cpu: &mut crate::sched::FakeCpu,
        (tgid, tid): (u32, u32),
        sig: u64,
    ) -> i64 {
        let counters = carrick_el1_abi::Counters::new();
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 131; // SYS_tgkill
        frame.x[..3].copy_from_slice(&[u64::from(tgid), u64::from(tid), sig]);
        self.call(slot, page, control, &counters, &mut frame, cpu);
        frame.x[0] as i64
    }

    fn peer_kill(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        cpu: &mut crate::sched::FakeCpu,
        pid_or_tid: u32,
        sig: u64,
    ) -> i64 {
        let counters = carrick_el1_abi::Counters::new();
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 129; // SYS_kill
        frame.x[..2].copy_from_slice(&[u64::from(pid_or_tid), sig]);
        self.call(slot, page, control, &counters, &mut frame, cpu);
        frame.x[0] as i64
    }

    fn deliver_user_return(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        cpu: &crate::sched::FakeCpu,
        user_sp: u64,
        frame: &mut carrick_el1_abi::TrapFrame,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute> {
        use zerocopy::IntoBytes;
        struct FirstEntryArmMachine {
            backend: crate::arm_signal::LinuxAarch64Backend,
            user_sp: carrick_guest_arch::UserVa,
        }
        impl crate::signal_delivery::SignalMachine<Aarch64ParkedContext> for FirstEntryArmMachine {
            type Backend = crate::arm_signal::LinuxAarch64Backend;
            fn backend(&mut self) -> &mut Self::Backend {
                &mut self.backend
            }
            fn user_sp(&self, _: &carrick_el1_abi::TrapFrame) -> carrick_guest_arch::UserVa {
                self.user_sp
            }
            fn restart(
                &mut self,
                _: &mut carrick_el1_abi::TrapFrame,
                _: &Aarch64ParkedContext,
            ) -> bool {
                false
            }
            fn group_exit_custody(
                &self,
                _: &CurrentTask,
            ) -> crate::signal_delivery::SignalReturnRoute {
                crate::signal_delivery::SignalReturnRoute::Refused(
                    crate::signal_delivery::SignalReturnRefusal::GroupExitCustody,
                )
            }
            fn published_stack(&mut self, sp: carrick_guest_arch::UserVa) {
                self.user_sp = sp;
            }
        }
        let task = &self.tasks[slot.index()];
        let mut service = self.service(slot);
        let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
        let mut machine = FirstEntryArmMachine {
            backend: crate::arm_signal::LinuxAarch64Backend::on_stack(
                carrick_guest_arch::UserVa::new(user_sp),
            ),
            user_sp: carrick_guest_arch::UserVa::new(user_sp),
        };
        with_admitted_process(
            BornInZoneSource {
                zone: self.fixture.zone,
                slot,
            },
            task,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            cpu.ttbr.0,
            page,
            control,
            &mut service,
            |process| {
                crate::arm_signal::deliver_on_user_return_with(
                    task,
                    control,
                    process,
                    frame,
                    fp.as_bytes(),
                    &mut machine,
                )
            },
        )
        .expect("first-entry user-return checkpoint must admit")
    }

    fn poll_sig(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        cpu: &mut crate::sched::FakeCpu,
        sig: u64,
    ) -> i64 {
        let sigset = carrick_test_support::GuestUserBuffer::from_value(1u64 << (sig - 1));
        let zero_ts = carrick_test_support::GuestUserBuffer::from_value([0i64, 0i64]);
        let counters = carrick_el1_abi::Counters::new();
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 137; // SYS_rt_sigtimedwait
        frame.x[..4].copy_from_slice(&[sigset.arg(), 0, zero_ts.arg(), 8]);
        self.call(slot, page, control, &counters, &mut frame, cpu);
        frame.x[0] as i64
    }

    fn install_handler(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        cpu: &mut crate::sched::FakeCpu,
        sig: u64,
    ) {
        let act = carrick_test_support::GuestUserBuffer::from_value([0x40_1000u64, 0u64, 0u64]);
        let counters = carrick_el1_abi::Counters::new();
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 134; // SYS_rt_sigaction
        frame.x[..4].copy_from_slice(&[sig, act.arg(), 0, 8]);
        self.call(slot, page, control, &counters, &mut frame, cpu);
        assert_eq!(frame.x[0] as i64, 0);
    }

    fn clone_thread(
        self,
        slot: SlotId,
        page: &'static ThreadLifecyclePage,
        control: &'static ThreadControlSlot,
        counters: &carrick_el1_abi::Counters,
        cpu: &mut crate::sched::FakeCpu,
    ) -> (
        carrick_personality_linux::dispatch::CompletionRoute,
        i64,
        u32,
    ) {
        let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
        let ptid = carrick_test_support::GuestUserBuffer::from_value(0u32);
        let ctid = carrick_test_support::GuestUserBuffer::from_value(0xffffu32);
        // A real `SVC` trap returns after its instruction, so a parked clone
        // reruns by rewinding onto the `SVC` (#2900).
        let mut clone = carrick_el1_abi::TrapFrame {
            elr: 0x40_0204,
            ..Default::default()
        };
        clone.x[8] = 220; // SYS_clone
        clone.x[..5].copy_from_slice(&[
            TGKILL_AFTER_CLONE_FLAGS,
            stack.arg() + 8192,
            ptid.arg(),
            0,
            ctid.arg(),
        ]);
        let route = self.call(slot, page, control, counters, &mut clone, cpu);
        (route, clone.x[0] as i64, ptid.get::<u32>(0))
    }
}

struct NativeOwnedTwoThreadHarness {
    env: MultiSlotEnv,
    target_pid: u32,
    target_page: &'static ThreadLifecyclePage,
    leader_control: &'static ThreadControlSlot,
    leader_cpu: crate::sched::FakeCpu,
    sibling_control: &'static ThreadControlSlot,
    sibling_cpu: crate::sched::FakeCpu,
    born_record: RecordId,
    born_tid: u32,
    born_control: &'static ThreadControlSlot,
    peer_page: &'static ThreadLifecyclePage,
    peer_control: &'static ThreadControlSlot,
    peer_cpu: crate::sched::FakeCpu,
}

fn setup_native_owned_ring_birth_before_first_entry() -> NativeOwnedTwoThreadHarness {
    let env = MultiSlotEnv::new();
    let mut boot_service = env.service_for(&env.fixture.task, env.fixture.slot);
    let mut boot_cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(env.fixture), fixture_ttbr0(env.fixture)),
        ..Default::default()
    };
    let mut fork = carrick_el1_abi::TrapFrame::default();
    fork.x[8] = 220;
    fork.x[0] = 17;
    arm_call_with_cpu(
        env.fixture,
        env.fixture.control,
        &mut boot_service,
        &mut fork,
        &mut boot_cpu,
    )
    .unwrap();
    let target_leader = env.fixture.zone.runnable_head(env.fixture.slot).unwrap();
    let target_id = env.fixture.zone.record(target_leader).identity();
    let target_page = unsafe { &*(target_id.lifecycle_page as *const ThreadLifecyclePage) };
    let leader_control = unsafe { &*(target_id.control_slot as *const ThreadControlSlot) };

    let mut fork_peer = carrick_el1_abi::TrapFrame::default();
    fork_peer.x[8] = 220;
    fork_peer.x[0] = 17;
    arm_call_with_cpu(
        env.fixture,
        env.fixture.control,
        &mut boot_service,
        &mut fork_peer,
        &mut boot_cpu,
    )
    .unwrap();

    let mut leader_cpu = crate::sched::FakeCpu::default();
    env.fixture.zone.publish_slot(
        SlotId::new(0),
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert_eq!(
        env.switch_in(SlotId::new(0), &mut leader_cpu),
        carrick_el1_abi::Action::Served
    );
    let target_pid = env.tasks[0].visible_pid().unwrap();

    env.init_guest_slot(SlotId::new(2));
    let mut peer_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        env.switch_in(SlotId::new(2), &mut peer_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_ne!(env.tasks[2].visible_pid().unwrap(), target_pid);
    let peer_rec = env.fixture.zone.slot(SlotId::new(2)).current().unwrap();
    let peer_id = env.fixture.zone.record(peer_rec).identity();
    let peer_page = unsafe { &*(peer_id.lifecycle_page as *const ThreadLifecyclePage) };
    let peer_control = unsafe { &*(peer_id.control_slot as *const ThreadControlSlot) };

    for sig in [SIGUSR1_NUM, SIGUSR2_NUM] {
        env.install_handler(
            SlotId::new(0),
            target_page,
            leader_control,
            &mut leader_cpu,
            sig,
        );
    }

    let counters = carrick_el1_abi::Counters::new();
    let (_, sib1_tid, _) = env.clone_thread(
        SlotId::new(0),
        target_page,
        leader_control,
        &counters,
        &mut leader_cpu,
    );
    let sib1_rec = env.fixture.zone.runnable_head(SlotId::new(0)).unwrap();
    let sibling_control = unsafe {
        &*(env.fixture.zone.record(sib1_rec).identity().control_slot as *const ThreadControlSlot)
    };

    env.init_guest_slot(SlotId::new(1));
    let mut sibling_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        env.switch_in(SlotId::new(1), &mut sibling_cpu),
        carrick_el1_abi::Action::Served
    );
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    env.call(
        SlotId::new(1),
        target_page,
        sibling_control,
        &counters,
        &mut gettid,
        &mut sibling_cpu,
    );
    assert_eq!(gettid.x[0] as i64, sib1_tid);

    let (_, born_tid, born_ptid) = env.clone_thread(
        SlotId::new(0),
        target_page,
        leader_control,
        &counters,
        &mut leader_cpu,
    );
    assert!(born_tid > sib1_tid);
    assert_eq!(born_ptid, born_tid as u32);
    let born_record = env.fixture.zone.runnable_head(SlotId::new(0)).unwrap();
    let born_control = unsafe {
        &*(env.fixture.zone.record(born_record).identity().control_slot as *const ThreadControlSlot)
    };
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
        0
    );

    NativeOwnedTwoThreadHarness {
        env,
        target_pid,
        target_page,
        leader_control,
        leader_cpu,
        sibling_control,
        sibling_cpu,
        born_record,
        born_tid: born_tid as u32,
        born_control,
        peer_page,
        peer_control,
        peer_cpu,
    }
}

/// A native fork child's leader calls `exit_group(5)` while two ring-born
/// siblings run at EL0 on other vCPUs. Each sibling's interrupted user return
/// reaches the terminal owner through the vector's gate and delivery and
/// retires in ring. The last retirement wakes the leader, whose resume
/// completes the group's exit, and the parent's `wait4` reaps status 5.
#[test]
fn arm_ring_born_sibling_returns_through_closed_group_checkpoint() {
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    let slot = SlotId::new(3);
    h.env.init_guest_slot(slot);
    let mut born_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(slot, &mut born_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(h.env.fixture.zone.slot(slot).current(), Some(h.born_record));
    assert!(h.env.fixture.zone.record(h.born_record).is_native_owned());
    let counters = carrick_el1_abi::Counters::new();
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    h.env.call(
        slot,
        h.target_page,
        h.born_control,
        &counters,
        &mut gettid,
        &mut born_cpu,
    );
    assert_eq!(gettid.x[0] as u32, h.born_tid);

    let mut exit = carrick_el1_abi::TrapFrame::default();
    exit.x[8] = 94;
    exit.x[0] = 5;
    assert_eq!(
        h.env.call(
            SlotId::new(0),
            h.target_page,
            h.leader_control,
            &counters,
            &mut exit,
            &mut h.leader_cpu,
        ),
        carrick_personality_linux::dispatch::CompletionRoute::Suspended
    );
    assert_eq!(h.env.fixture.zone.slot(slot).current(), Some(h.born_record));
    // Both running members reach the terminal owner at their interrupted
    // user return through the vector's shared gate and delivery.
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    for (member_slot, control, cpu) in [
        (slot, h.born_control, &mut born_cpu),
        (SlotId::new(1), h.sibling_control, &mut h.sibling_cpu),
    ] {
        let task: &'static CurrentTask = &h.env.tasks[member_slot.index()];
        let source = BornInZoneSource {
            zone: h.env.fixture.zone,
            slot: member_slot,
        };
        let record = h.env.fixture.zone.slot(member_slot).current().unwrap();
        assert!(h.env.fixture.zone.record(record).is_native_owned());
        assert_eq!(
            crate::dispatch::arm_signal_return_gate(
                source,
                task,
                h.target_page,
                control,
                0,
                0,
                true,
            ),
            Some(true),
        );
        settle_boundary(task);
        let mut service = h.env.service(member_slot);
        let mut frame = carrick_el1_abi::TrapFrame {
            slot: u64::from(member_slot.raw()),
            elr: 0x40_1000,
            ..Default::default()
        };
        // SAFETY: `member_slot` exclusively owns its OnCpu record.
        let native = unsafe { h.env.fixture.zone.record(record).ctx_mut().native };
        let action = crate::dispatch::arm_signal_user_return_entry(
            source,
            task,
            Aarch64EntryContext::saved(&after_svc(native)),
            cpu.ttbr.0,
            h.target_page,
            control,
            (0, 0),
            true,
            &mut service,
            |process| {
                crate::arm_signal::deliver_on_user_return_at(
                    task,
                    control,
                    process,
                    &mut frame,
                    |_, _| stack.va_at(stack.len()),
                )
            },
        )
        .unwrap_or_else(|error| panic!("ring-born terminal return refused: {error:?}"));
        assert_eq!(action, carrick_el1_abi::Action::Idle);
        assert_eq!(h.env.fixture.zone.slot(member_slot).current(), None);
        assert!(
            h.env
                .fixture
                .zone
                .live(h.env.fixture.zone.record_ref(record))
                .is_none()
        );
        crate::dispatch::native_service_idle(h.env.fixture.zone, member_slot, cpu);
    }
    assert_eq!(carrick_el1_abi::Lifecycle::live(h.target_page), 0);
    // The last member's retirement woke the closing leader on a sibling vCPU;
    // its resume completes the group's exit and leaves no thread loaded.
    let woken_on = SlotId::new(1);
    assert_eq!(h.env.fixture.zone.slot(woken_on).queued(), 1);
    // That vCPU first settles the retired sibling's host-work boundary.
    settle_boundary(&h.env.tasks[woken_on.index()]);
    // The host's child-retire crossing authenticates the exact leader.
    let leader_record = h.env.fixture.zone.runnable_head(woken_on).unwrap();
    // SAFETY: the queued leader record retains its saved process context.
    let leader_address = unsafe { *h.env.fixture.zone.record(leader_record).ctx_mut() }
        .address_context()
        .expect("leader address context");
    *h.env.crossing.zone.lock().unwrap() = Some(h.env.fixture.zone);
    *h.env.crossing.child.lock().unwrap() = Some((
        super::super::common_entry::execution_binding(&h.env.tasks[0]),
        leader_address,
    ));
    let mut leader_service = h.env.service(woken_on);
    assert_eq!(
        h.env
            .switch_in_with(woken_on, &mut h.sibling_cpu, &mut leader_service),
        carrick_el1_abi::Action::Idle
    );
    assert_eq!(h.env.fixture.zone.slot(woken_on).current(), None);
    // The parent's wait4 reaps the group with its exact exit status.
    let f = h.env.fixture;
    let root_slot = slot;
    let root_cpu = host_load(
        h.env,
        root_slot,
        f.leader.tid,
        f.leader.generation,
        f.leader.serial,
        f.control,
        1,
    );
    let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let mut root_service = h.env.service(root_slot);
    let reaped = super::super::aarch64_process::with_admitted_process(
        BornInZoneSource {
            zone: f.zone,
            slot: root_slot,
        },
        &h.env.tasks[root_slot.index()],
        Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
        root_cpu.ttbr.0,
        f.page,
        f.control,
        &mut root_service,
        |process| {
            process.wait4(
                ProcessWaitPid::from_syscall_argument(u64::from(h.target_pid)),
                status.va(),
                LinuxWaitOptions::WNOHANG,
                UserVa::new(0),
            )
        },
    )
    .unwrap();
    let LifecycleOutcome::Returned { result, .. } = reaped else {
        panic!("WNOHANG wait4 of an exited group must not park");
    };
    assert_eq!(result.raw(), i64::from(h.target_pid));
    assert_eq!(
        status.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(5 << 8).raw()
    );
}

fn publish_host_born_sibling_only(
    fixture: &'static Fixture,
    visible_tid: u32,
) -> &'static ThreadControlSlot {
    let mut binding_tid = 0;
    for _ in 0..64 {
        let (issued_tid, reservation) = fixture.host_ids.reserve_thread().unwrap();
        fixture
            .host_threads
            .lock()
            .unwrap()
            .push(reservation.commit());
        binding_tid = issued_tid.raw() as u32;
        if binding_tid >= visible_tid {
            break;
        }
    }
    assert!(binding_tid >= visible_tid);
    let generation = u64::from(binding_tid - 30);
    let thread_generation = u64::from(binding_tid + 60);
    fixture
        .zone
        .namespace()
        .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
            use carrick_sched_core::process::identity_allocator::{
                ClaimKind, VisibleIdentity, VisibleNamespace,
            };
            let raw_tid = binding_tid as i32;
            if !ns.is_reserved_number(raw_tid) {
                ns.reserve_exact(raw_tid, ClaimKind::Thread).unwrap();
            }
            let domain = VisibleNamespace::new(NonZeroU32::MIN, NonZeroU32::MIN);
            let _ = ns.bind_visible_domain(raw_tid, domain);
            ns.advance_visible_past(
                domain,
                VisibleIdentity::from_existing_member(NonZeroU32::new(visible_tid).unwrap()),
            )
            .unwrap();
        });
    let control = Box::leak(Box::new(ThreadControlSlot::new()));
    control
        .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
        .unwrap();
    assert!(control.publish_visible_tid(visible_tid));
    control.publish_host_birth_identity(
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_el1_abi::EntryTaskKey::from_raw(u64::from(binding_tid)),
            carrick_core_abi::entry::BirthSerial::of_task(
                TaskSerial::from_raw_u64(generation).unwrap(),
            ),
            carrick_el1_abi::EntryThreadGeneration::from_raw(thread_generation),
        )
        .unwrap(),
    );
    let birth_slot = fixture.page.reserve_host_birth().expect("host birth slot");
    carrick_el1_abi::Lifecycle::thread_born(fixture.page).unwrap();
    assert!(
        fixture
            .page
            .publish_host_birth(birth_slot, control.host_birth_identity().unwrap())
    );
    control
}

fn adopt_host_sibling_on_slot(
    env: MultiSlotEnv,
    slot: SlotId,
    sib_control: &'static ThreadControlSlot,
    keep_on_cpu: bool,
) -> (RecordId, crate::sched::FakeCpu) {
    let fixture = env.fixture;
    let birth = sib_control.host_birth_identity().unwrap();
    let task = &env.tasks[slot.index()];
    task.set(
        El1TaskId::from_linux_tid(birth.task().raw() as i32),
        carrick_el1_abi::SnapshotGeneration::from_raw(birth.birth().raw()),
        fixture.leader.file_table,
    );
    task.mm.key.store(fixture.leader.mm, Ordering::Release);
    task.mm
        .thread_generation
        .store(birth.thread().raw(), Ordering::Release);
    task.publish_visible_pid(41);
    task.publish_root_generation(fixture.address.generation);
    task.publish_lifecycle(
        fixture.page as *const _ as u64,
        sib_control as *const _ as u64,
    );

    fixture.zone.drive(
        slot,
        fixture.leader.mm,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.publish_slot(
        slot,
        fixture.leader.mm,
        Some(0),
        1,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(slot);
    fixture.zone.install_space(slot, fixture.leader.mm).unwrap();
    let sib_record = fixture
        .zone
        .current_or_new(
            slot,
            ThreadIdentity {
                tid: birth.task().raw(),
                serial: birth.thread().raw(),
                mm: fixture.leader.mm,
                file_table: fixture.leader.file_table,
                generation: birth.birth().raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: fixture.page as *const _ as u64,
                control_slot: sib_control as *const _ as u64,
            },
        )
        .unwrap();
    sib_control.bind_zone_record(fixture.zone.record_ref(sib_record));
    unsafe {
        *fixture.zone.record(sib_record).ctx_mut() = Aarch64ParkedContext::from_register(
            ThreadCtx::ZERO,
            fixture_ttbr0(fixture),
            fixture.address.mm.raw().get(),
            fixture.address.generation.raw().get(),
        );
    }
    let mut sib_cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    };
    if keep_on_cpu {
        assert!(
            fixture
                .zone
                .requeue_preempted(slot, sib_record, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            fixture
                .zone
                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            sib_record
        );
        let counters = carrick_el1_abi::Counters::new();
        let mut gettid = carrick_el1_abi::TrapFrame::default();
        gettid.x[8] = 178;
        env.call(
            slot,
            fixture.page,
            sib_control,
            &counters,
            &mut gettid,
            &mut sib_cpu,
        );
        assert_eq!(gettid.x[0] as u32, sib_control.visible_tid().unwrap());
    } else {
        let mut sib_service = env.service(slot);
        with_admitted_process(
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            task,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            sib_cpu.ttbr.0,
            fixture.page,
            sib_control,
            &mut sib_service,
            |_| {
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(slot, sib_record, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            },
        )
        .unwrap();
        assert_eq!(fixture.zone.slot(slot).current(), None);
        assert_eq!(fixture.zone.slot(slot).queued(), 1);
    }
    (sib_record, sib_cpu)
}

fn stock_arm_root_pool_identity(
    fixture: &'static Fixture,
    visible_tid: u32,
    serial: u64,
) -> &'static ThreadControlSlot {
    fixture
        .zone
        .namespace()
        .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
            use carrick_sched_core::process::identity_allocator::*;
            let raw_tid = visible_tid as i32;
            if !ns.is_reserved_number(raw_tid) {
                ns.reserve_exact(raw_tid, ClaimKind::Thread).unwrap();
            }
            let domain = VisibleNamespace::new(NonZeroU32::MIN, NonZeroU32::MIN);
            let _ = ns.bind_visible_domain(raw_tid, domain);
            ns.advance_visible_past(
                domain,
                VisibleIdentity::from_existing_member(NonZeroU32::new(visible_tid).unwrap()),
            )
            .unwrap();
        });
    let control = Box::leak(Box::new(ThreadControlSlot::new()));
    // Serial `n` stocks pool entry `n - 1`.
    let entry = fixture
        .page
        .stock(
            serial as usize - 1,
            carrick_el1_abi::EntryIdentity {
                tid: visible_tid,
                visible_tid,
                thread_serial: 200 + serial,
                birth: carrick_core_abi::entry::BirthSerial::of_task(
                    TaskSerial::from_raw_u64(50 + serial).unwrap(),
                ),
                uid_credit: 0,
            },
        )
        .unwrap();
    fixture
        .page
        .bind_control_address(entry, control as *const _ as u64)
        .unwrap();
    control
}

struct ArmRootTwoThreadHarness {
    env: MultiSlotEnv,
    root_cpu: crate::sched::FakeCpu,
    sib_control: &'static ThreadControlSlot,
    sib_cpu: crate::sched::FakeCpu,
    peer_page: &'static ThreadLifecyclePage,
    peer_control: &'static ThreadControlSlot,
    peer_cpu: crate::sched::FakeCpu,
}

fn setup_arm_root_two_live_threads_and_peer() -> ArmRootTwoThreadHarness {
    let env = MultiSlotEnv::new();
    let fixture = env.fixture;
    env.tasks[0].set(
        El1TaskId::from_linux_tid(fixture.leader.tid as i32),
        carrick_el1_abi::SnapshotGeneration::from_raw(fixture.leader.generation),
        fixture.leader.file_table,
    );
    env.tasks[0]
        .mm
        .key
        .store(fixture.leader.mm, Ordering::Release);
    env.tasks[0]
        .mm
        .thread_generation
        .store(fixture.leader.serial, Ordering::Release);
    env.tasks[0].publish_visible_pid(41);
    env.tasks[0].publish_root_generation(fixture.address.generation);
    env.tasks[0].publish_lifecycle(
        fixture.page as *const _ as u64,
        fixture.control as *const _ as u64,
    );

    let root_record = fixture
        .zone
        .current_or_new(SlotId::new(0), fixture.leader)
        .unwrap();
    fixture
        .control
        .bind_zone_record(fixture.zone.record_ref(root_record));
    unsafe {
        *fixture.zone.record(root_record).ctx_mut() = Aarch64ParkedContext::from_register(
            ThreadCtx::ZERO,
            fixture_ttbr0(fixture),
            fixture.address.mm.raw().get(),
            fixture.address.generation.raw().get(),
        );
    }
    assert!(
        fixture
            .zone
            .requeue_preempted(
                SlotId::new(0),
                root_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(SlotId::new(0), &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        root_record
    );

    let mut root_cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut fork_frame = carrick_el1_abi::TrapFrame::default();
    fork_frame.x[8] = 220;
    fork_frame.x[0] = 17;
    env.call(
        SlotId::new(0),
        fixture.page,
        fixture.control,
        &counters,
        &mut fork_frame,
        &mut root_cpu,
    );
    assert!(fork_frame.x[0] as i64 > 41);
    let peer_record = fixture.zone.runnable_head(SlotId::new(0)).unwrap();
    let peer_id = fixture.zone.record(peer_record).identity();
    let peer_page = unsafe { &*(peer_id.lifecycle_page as *const ThreadLifecyclePage) };
    let peer_control = unsafe { &*(peer_id.control_slot as *const ThreadControlSlot) };

    env.init_guest_slot(SlotId::new(2));
    let mut peer_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        env.switch_in(SlotId::new(2), &mut peer_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        fixture.zone.slot(SlotId::new(2)).current(),
        Some(peer_record)
    );

    let sib_control = publish_host_born_sibling_only(fixture, 43);
    let (_, sib_cpu) = adopt_host_sibling_on_slot(env, SlotId::new(1), sib_control, true);

    for sig in [SIGUSR1_NUM, SIGUSR2_NUM] {
        env.install_handler(
            SlotId::new(0),
            fixture.page,
            fixture.control,
            &mut root_cpu,
            sig,
        );
    }
    assert_eq!(
        fixture.zone.slot(SlotId::new(0)).current(),
        Some(root_record)
    );

    ArmRootTwoThreadHarness {
        env,
        root_cpu,
        sib_control,
        sib_cpu,
        peer_page,
        peer_control,
        peer_cpu,
    }
}

/// Passing CONTROL: in the ARM root two-live-thread harness, a sibling that is
/// registered with the process owner and parked in `Claim::Queued` on its own
/// slot (`SlotId(3)`) accepts `tgkill(41, 44, SIGUSR1) == 0` and observes
/// `SIGUSR1` pending once when selected.
#[test]
fn arm_registered_queued_sibling_tgkill_control() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let queued_control = publish_host_born_sibling_only(f, 44);
    let (queued_rec, mut queued_cpu) =
        adopt_host_sibling_on_slot(h.env, SlotId::new(3), queued_control, false);

    assert_eq!(
        h.env.tgkill(
            SlotId::new(0),
            f.page,
            f.control,
            &mut h.root_cpu,
            (41, 44),
            SIGUSR1_NUM
        ),
        0,
        "registered queued sibling control must accept tgkill"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            f.control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(1),
            f.page,
            h.sib_control,
            &mut h.sib_cpu,
            SIGUSR1_NUM
        ),
        -11
    );

    assert_eq!(
        h.env.switch_in(SlotId::new(3), &mut queued_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(f.zone.slot(SlotId::new(3)).current(), Some(queued_rec));
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(3),
            f.page,
            queued_control,
            &mut queued_cpu,
            SIGUSR1_NUM
        ),
        SIGUSR1_NUM as i64
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(3),
            f.page,
            queued_control,
            &mut queued_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
}

#[test]
fn arm_native_owned_ring_born_tgkill_before_first_entry_queues_signal_once() {
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    assert_eq!(
        h.env.tgkill(
            SlotId::new(0),
            h.target_page,
            h.leader_control,
            &mut h.leader_cpu,
            (h.target_pid, h.born_tid),
            SIGUSR1_NUM,
        ),
        0,
        "native-owned ring-born tgkill before first entry must return 0"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            h.target_page,
            h.leader_control,
            &mut h.leader_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(1),
            h.target_page,
            h.sibling_control,
            &mut h.sibling_cpu,
            SIGUSR1_NUM
        ),
        -11
    );

    h.env.init_guest_slot(SlotId::new(3));
    let mut born_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(SlotId::new(3), &mut born_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        h.env.fixture.zone.slot(SlotId::new(3)).current(),
        Some(h.born_record)
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(3),
            h.target_page,
            h.born_control,
            &mut born_cpu,
            SIGUSR1_NUM
        ),
        SIGUSR1_NUM as i64
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(3),
            h.target_page,
            h.born_control,
            &mut born_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
}

#[test]
#[ignore = "red on main: kill(nonleader) is #1994 (assert_eq! at born_thread_entry_tests.rs:1320)"]
fn arm_native_owned_ring_born_peer_kill_before_first_entry() {
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    assert_eq!(
        h.env.tgkill(
            SlotId::new(0),
            h.target_page,
            h.leader_control,
            &mut h.leader_cpu,
            (h.target_pid, h.born_tid),
            SIGUSR1_NUM,
        ),
        0
    );
    let peer_kill_rc = h.env.peer_kill(
        SlotId::new(2),
        h.peer_page,
        h.peer_control,
        &mut h.peer_cpu,
        h.born_tid,
        SIGUSR2_NUM,
    );
    assert_eq!(
        peer_kill_rc, 0,
        "peer kill(born_tid, SIGUSR2) before first entry must return 0"
    );
}

#[test]
fn arm_root_ring_born_tgkill_before_first_entry_queues_signal_once() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let born_control = stock_arm_root_pool_identity(f, 44, 1);
    let counters = carrick_el1_abi::Counters::new();
    let (_, clone_rc, ptid) = h.env.clone_thread(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut h.root_cpu,
    );
    assert_eq!(clone_rc, 44, "clone served in ring on ARM root");
    assert_eq!(ptid, 44);
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
        0
    );
    let born_record = f.zone.runnable_head(SlotId::new(0)).unwrap();

    let tgkill_rc = h.env.tgkill(
        SlotId::new(0),
        f.page,
        f.control,
        &mut h.root_cpu,
        (41, 44),
        SIGUSR1_NUM,
    );
    assert_eq!(
        tgkill_rc, 0,
        "ARM root unmanaged ring-born thread before first entry must accept tgkill"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            f.control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(1),
            f.page,
            h.sib_control,
            &mut h.sib_cpu,
            SIGUSR1_NUM
        ),
        -11
    );

    // Switch the unmanaged ring-born child in on its home vCPU (`SlotId(0)`,
    // matching `f.leader.affinity == 1`) after settling the host-birth doorbell
    // and parking the leader behind it, then verify lazy `register_thread` +
    // `project_member` delivers SIGUSR1 once on its first guest syscall.
    let root_record = f.zone.slot(SlotId::new(0)).current().unwrap();
    let _ = h.env.tasks[0].linux.take_host_work_doorbell();
    assert!(
        f.zone
            .requeue_preempted(
                SlotId::new(0),
                root_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        h.env.switch_in(SlotId::new(0), &mut h.root_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(f.zone.slot(SlotId::new(0)).current(), Some(born_record));
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            born_control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        SIGUSR1_NUM as i64
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            born_control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        -11
    );
}

/// How the carrier learns that a `CarrierWork` request owes thread stock:
/// from the exact request it claimed, never from a shared slot word.
fn carrier_stock_demand(
    _env: MultiSlotEnv,
    _slot: SlotId,
    request: &carrick_core_abi::service::ServiceRequest,
) -> bool {
    matches!(
        request.operation,
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            demand: carrick_core_abi::service::CarrierDemand::ThreadStock,
            ..
        }
    )
}

/// The host side of an empty-pool clone's "not now" (#1974 slice 2b): the
/// carrier claims the parked caller's exact `CarrierWork` notice, settles
/// the stock it owes (`stock`: the host ledger's replenish, emulated here by
/// stocking the page the way the ledger does), then acknowledges the exact
/// service ticket and notifies the member's service queue.
fn answer_clone_carrier_work(
    env: MultiSlotEnv,
    slot: SlotId,
    control: &'static ThreadControlSlot,
    record: RecordId,
    stock: impl FnOnce(),
) {
    let zone = env.fixture.zone;
    let reference = zone.record_ref(record);
    let notice = env.tasks[slot.index()]
        .service_notice
        .take()
        .expect("readable service notice")
        .expect("the parked clone published its carrier work");
    assert_eq!(notice.record, reference, "the clone caller's own notice");
    let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(reference).unwrap();
    let complete: &dyn Fn(
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Aarch64ParkedContext>,
    ) = &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned);
    let queue = zone
        .object_wait(key, &carrick_sched_core::ShortLockSpin, complete)
        .unwrap();
    // SAFETY: the fixture retains this exact record and authenticates its
    // notice while holding the same service queue as production intake.
    let ticket = unsafe {
        carrick_core_abi::service::ServiceCell::claim_notice(
            &control.service,
            notice,
            NonZeroU64::MIN,
            zone.record(record).identity(),
        )
    }
    .unwrap();
    drop(queue);
    assert!(
        carrier_stock_demand(env, slot, &ticket.request()),
        "the carrier sees the clone's stock demand"
    );
    stock();
    // The host's answer rule (`carrick_kernel::el1_delegation::settle_carrier_work`):
    // stocked iff the page holds claimable stock after its replenish.
    let reply = if carrick_core::lifecycle::stock::claimable(env.fixture.page) {
        carrick_core_abi::service::CarrierWorkReply::Stocked
    } else {
        carrick_core_abi::service::CarrierWorkReply::Unstockable
    };
    ticket
        .complete(
            reply
                .supplied_for(carrick_core_abi::service::CarrierDemand::ThreadStock)
                .unwrap(),
        )
        .unwrap_or_else(|_| panic!("clone carrier-work ticket was cancelled"));
    zone.object_wait(key, &carrick_sched_core::ShortLockSpin, complete)
        .unwrap()
        .notify_object(slot, &mut Default::default())
        .unwrap();
}

/// A thread of the ARM root clones on an empty ring pool and parks: no
/// `ClonePoolEmpty` decline, no host-issued Forward, the caller's execution
/// lease released and the host asked for stock. Returns its record.
fn clone_parks_on_empty_pool(
    env: MultiSlotEnv,
    slot: SlotId,
    control: &'static ThreadControlSlot,
    cpu: &mut crate::sched::FakeCpu,
) -> RecordId {
    let f = env.fixture;
    let caller = f.zone.slot(slot).current().unwrap();
    let counters = carrick_el1_abi::Counters::new();
    let (route, _, _) = env.clone_thread(slot, f.page, control, &counters, cpu);
    assert_ne!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "an empty ring pool is \"not now\", never a host-issued birth"
    );
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
        0
    );
    assert_ne!(
        f.zone.slot(slot).current(),
        Some(caller),
        "the waiting clone released its execution lease"
    );
    caller
}

fn clone_on_empty_pool_parks(h: &mut ArmRootTwoThreadHarness) -> RecordId {
    let control = h.env.fixture.control;
    clone_parks_on_empty_pool(h.env, SlotId::new(0), control, &mut h.root_cpu)
}

/// The parked caller is selected again and reruns its exact clone. Returns
/// `(route, clone result, PARENT_SETTID word, ClonePoolEmpty declines)`.
fn rerun_clone(
    env: MultiSlotEnv,
    slot: SlotId,
    caller: RecordId,
    control: &'static ThreadControlSlot,
    cpu: &mut crate::sched::FakeCpu,
) -> (
    carrick_personality_linux::dispatch::CompletionRoute,
    i64,
    u32,
    u64,
) {
    let f = env.fixture;
    assert!(
        f.zone.slot(slot).current() == Some(caller)
            || env.switch_in(slot, cpu) == carrick_el1_abi::Action::Served
    );
    assert_eq!(
        f.zone.slot(slot).current(),
        Some(caller),
        "the woken clone caller is selected again"
    );
    let counters = carrick_el1_abi::Counters::new();
    let (route, clone_rc, ptid) = env.clone_thread(slot, f.page, control, &counters, cpu);
    (
        route,
        clone_rc,
        ptid,
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
    )
}

/// The parked caller reruns its exact clone and completes it in ring.
/// Returns `(clone result, PARENT_SETTID word, born record)`.
fn rerun_clone_in_ring(
    h: &mut ArmRootTwoThreadHarness,
    root_record: RecordId,
) -> (i64, u32, RecordId) {
    let f = h.env.fixture;
    let (route, clone_rc, ptid, declines) = rerun_clone(
        h.env,
        SlotId::new(0),
        root_record,
        f.control,
        &mut h.root_cpu,
    );
    assert_ne!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward
    );
    assert_eq!(declines, 0);
    (
        clone_rc,
        ptid,
        f.zone.runnable_head(SlotId::new(0)).unwrap(),
    )
}

/// The #1974 window: the first ARM root clone finds the ring pool empty. It
/// waits for the host to stock the pool instead of becoming a host-issued
/// birth, then completes in ring; `tgkill` on the just-cloned thread succeeds
/// before its first entry and the signal is delivered exactly once. A peer
/// process's `kill(tid)` gets the same answer as for an adopted, registered
/// nonleader sibling (nonleader `kill` itself is #1994).
#[test]
fn arm_empty_pool_clone_waits_for_stock_then_child_accepts_tgkill() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 44, 1));
    });
    let born_control = born_control.unwrap();
    let (clone_rc, ptid, born_record) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!((clone_rc, ptid), (44, 44), "clone completes in ring");

    let tgkill_rc = h.env.tgkill(
        SlotId::new(0),
        f.page,
        f.control,
        &mut h.root_cpu,
        (41, 44),
        SIGUSR1_NUM,
    );
    assert_eq!(
        tgkill_rc, 0,
        "the ring-born child before first entry accepts tgkill"
    );
    let peer_kill_child = h.env.peer_kill(
        SlotId::new(2),
        h.peer_page,
        h.peer_control,
        &mut h.peer_cpu,
        44,
        0,
    );
    let peer_kill_sibling = h.env.peer_kill(
        SlotId::new(2),
        h.peer_page,
        h.peer_control,
        &mut h.peer_cpu,
        43,
        0,
    );
    assert_eq!(
        peer_kill_child, peer_kill_sibling,
        "peer kill(tid) treats the ring-born child as a registered nonleader"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(1),
            f.page,
            h.sib_control,
            &mut h.sib_cpu,
            SIGUSR1_NUM
        ),
        -11,
        "a thread-directed signal is not the sibling's"
    );
    let _ = h.env.tasks[0].linux.take_host_work_doorbell();
    assert!(
        f.zone
            .requeue_preempted(
                SlotId::new(0),
                root_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        h.env.switch_in(SlotId::new(0), &mut h.root_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(f.zone.slot(SlotId::new(0)).current(), Some(born_record));
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            born_control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        SIGUSR1_NUM as i64,
        "SIGUSR1 delivered to the child"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            f.page,
            born_control,
            &mut h.root_cpu,
            SIGUSR1_NUM
        ),
        -11,
        "standard signals coalesce: delivered exactly once"
    );
}

/// The peer half of the #1974 window: after the empty-pool wait, a peer
/// process's `kill(tid)` reaches the ring-born child before its first entry.
#[test]
#[ignore = "red until #1994 (kill of a nonleader tid): returns -3 for any nonleader, including the adopted sibling control"]
fn arm_empty_pool_clone_child_accepts_peer_kill_before_first_entry() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        stock_arm_root_pool_identity(f, 44, 1);
    });
    let (clone_rc, _, _) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!(clone_rc, 44);
    let tgkill_rc = h.env.tgkill(
        SlotId::new(0),
        f.page,
        f.control,
        &mut h.root_cpu,
        (41, 44),
        SIGUSR1_NUM,
    );
    let peer_kill_rc = h.env.peer_kill(
        SlotId::new(2),
        h.peer_page,
        h.peer_control,
        &mut h.peer_cpu,
        44,
        SIGUSR2_NUM,
    );
    assert_eq!((tgkill_rc, peer_kill_rc), (0, 0));
}

/// "Busy once, then success": the pool is empty once, the host stocks it, and
/// the same clone completes in ring with a ring-born child (a zone record
/// bound to the stocked control), never a `ClonePoolEmpty` Forward.
#[test]
fn arm_empty_pool_clone_busy_once_then_ring_born() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 44, 1));
    });
    let born_control = born_control.unwrap();
    let (clone_rc, _, born_record) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!(clone_rc, 44);
    assert_ne!(born_record, root_record);
    assert_eq!(
        born_control.zone_record(),
        Some(f.zone.record_ref(born_record)),
        "the child is ring-born: its control names its zone record"
    );
    assert_eq!(
        f.zone.record(born_record).identity().control_slot,
        born_control as *const _ as u64
    );
}

/// Two live threads: while the clone caller waits for stock, its vCPU is free
/// and a sibling on another vCPU keeps making progress.
#[test]
fn arm_empty_pool_clone_wait_leaves_sibling_running() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    assert_eq!(
        f.zone.slot(SlotId::new(0)).current(),
        None,
        "no execution lease is held by the waiting clone"
    );
    for _ in 0..3 {
        let counters = carrick_el1_abi::Counters::new();
        let mut gettid = carrick_el1_abi::TrapFrame::default();
        gettid.x[8] = 178;
        h.env.call(
            SlotId::new(1),
            f.page,
            h.sib_control,
            &counters,
            &mut gettid,
            &mut h.sib_cpu,
        );
        assert_eq!(gettid.x[0], 43, "the sibling keeps running");
    }
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 44, 1));
    });
    let (clone_rc, _, _) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!(clone_rc, 44);
}

/// Lost wakeup: stock that lands after the clone observed the empty pool but
/// before the host consumed its request is not missed; the rerun after the
/// carrier's reply probes the pool again.
#[test]
fn arm_empty_pool_clone_sees_stock_published_before_its_request_is_served() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    // The stock lands first; the carrier then finds nothing left to stock.
    let born_control = stock_arm_root_pool_identity(f, 44, 1);
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {});
    let (clone_rc, _, born_record) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!(clone_rc, 44);
    assert_eq!(
        born_control.zone_record(),
        Some(f.zone.record_ref(born_record))
    );
}

/// No infinite wait: when the host answers without stocking (`RLIMIT_NPROC`,
/// tid exhaustion), the rerun keeps today's host-issued answer for that call.
#[test]
fn arm_empty_pool_clone_unstocked_answer_falls_back_to_host_once() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {});
    if f.zone.slot(SlotId::new(0)).current() != Some(root_record) {
        assert_eq!(
            h.env.switch_in(SlotId::new(0), &mut h.root_cpu),
            carrick_el1_abi::Action::Served
        );
    }
    let counters = carrick_el1_abi::Counters::new();
    let (route, _, _) = h.env.clone_thread(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut h.root_cpu,
    );
    assert_eq!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "a host that could not stock answers this clone itself"
    );
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
        1
    );
}

/// The host answered the root's empty-pool clone `Unstockable` and the root
/// is selected again with that answer retained for its exact rerun.
fn root_holds_unstockable_answer(h: &mut ArmRootTwoThreadHarness) -> RecordId {
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(h);
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {});
    if f.zone.slot(SlotId::new(0)).current() != Some(root_record) {
        assert_eq!(
            h.env.switch_in(SlotId::new(0), &mut h.root_cpu),
            carrick_el1_abi::Action::Served
        );
    }
    root_record
}

/// The root's next thread clone, on an empty pool the host can now stock, is
/// "not now" (no host-issued birth) and completes ring-born once stocked.
fn later_clone_waits_for_stock(h: &mut ArmRootTwoThreadHarness, root_record: RecordId) {
    let f = h.env.fixture;
    let counters = carrick_el1_abi::Counters::new();
    let (route, _, _) = h.env.clone_thread(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut h.root_cpu,
    );
    assert_ne!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "a stale `Unstockable` answer must not make a later clone host-issued"
    );
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
            .load(Ordering::Relaxed),
        0
    );
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 44, 1));
    });
    let (clone_rc, _, born_record) = rerun_clone_in_ring(h, root_record);
    assert_eq!(clone_rc, 44, "the later clone completes in ring");
    assert_eq!(
        born_control.unwrap().zone_record(),
        Some(f.zone.record_ref(born_record))
    );
}

/// #1974 round 4: a caught signal is delivered between the `Unstockable`
/// carrier-work completion and the clone's rerun. The handler's own thread
/// clone runs on a pool the host can stock by then; the retained answer
/// belonged to the interrupted clone, so the handler's clone is "not now"
/// and gets stocked, never a host-issued birth.
#[test]
fn arm_empty_pool_clone_answer_does_not_cross_signal_delivery() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = root_holds_unstockable_answer(&mut h);
    assert_eq!(
        h.env.tgkill(
            SlotId::new(1),
            f.page,
            h.sib_control,
            &mut h.sib_cpu,
            (41, 41),
            SIGUSR1_NUM,
        ),
        0,
        "the sibling directs SIGUSR1 at the waiting root"
    );
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut frame = carrick_el1_abi::TrapFrame {
        slot: 0,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(0),
            f.page,
            f.control,
            &h.root_cpu,
            stack.arg() + 16384,
            &mut frame,
        ),
        None
    );
    assert_eq!(frame.elr, 0x40_1000, "the root enters its SIGUSR1 handler");
    later_clone_waits_for_stock(&mut h, root_record);
}

/// #1974 round 4: the retained answer is spent by the very next syscall,
/// whatever it is. After an ordinary syscall, a later clone is "not now".
#[test]
fn arm_empty_pool_clone_answer_does_not_cross_another_syscall() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = root_holds_unstockable_answer(&mut h);
    let counters = carrick_el1_abi::Counters::new();
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    h.env.call(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut gettid,
        &mut h.root_cpu,
    );
    assert_eq!(gettid.x[0], 41);
    later_clone_waits_for_stock(&mut h, root_record);
}

/// #1974 round 4: a clone that `serve_clone` turns away before the pool
/// probe (here a thread clone without a stack) also spends the answer.
#[test]
fn arm_empty_pool_clone_answer_does_not_cross_an_early_clone_exit() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = root_holds_unstockable_answer(&mut h);
    let counters = carrick_el1_abi::Counters::new();
    let mut clone = carrick_el1_abi::TrapFrame::default();
    clone.x[8] = 220; // SYS_clone
    clone.x[0] = TGKILL_AFTER_CLONE_FLAGS;
    let _ = h.env.call(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut clone,
        &mut h.root_cpu,
    );
    assert_eq!(
        f.zone.slot(SlotId::new(0)).current(),
        Some(root_record),
        "the stackless clone never waited"
    );
    later_clone_waits_for_stock(&mut h, root_record);
}

fn register_arm_claim_free_birth(
    h: &NativeOwnedTwoThreadHarness,
    template_id: ThreadIdentity,
    template_ctx: Aarch64ParkedContext,
    blocked: carrick_el1_abi::BlockedMask,
) -> (
    carrick_sched_core::RecordRef,
    u32,
    &'static ThreadControlSlot,
) {
    use carrick_el1_abi::Lifecycle;
    use carrick_personality_linux::lifecycle::ProcessNative;
    let mut leader_service = h.env.service(SlotId::new(0));
    with_admitted_process(
        BornInZoneSource {
            zone: h.env.fixture.zone,
            slot: SlotId::new(0),
        },
        &h.env.tasks[0],
        Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
        h.leader_cpu.ttbr.0,
        h.target_page,
        h.leader_control,
        &mut leader_service,
        |process| {
            assert!(matches!(
                process.prepare_thread_birth(),
                carrick_personality_linux::lifecycle::ThreadBirthAdmission::Ready
            ));
            let mut claimed = Some(h.target_page.claim_any().expect("native stock entry"));
            let entry = claimed.as_ref().unwrap().entry();
            let identity = h.target_page.identity(entry).unwrap();
            let address = h.target_page.control_address(entry).unwrap();
            let child_slot = unsafe { &*(address as *const ThreadControlSlot) };
            assert!(child_slot.publish_visible_tid(identity.visible_tid));
            let record_id = h
                .env
                .fixture
                .zone
                .alloc_record(ThreadIdentity {
                    tid: u64::from(identity.tid),
                    serial: identity.thread_serial,
                    mm: template_id.mm,
                    file_table: 0,
                    generation: 0,
                    affinity_source: template_id.affinity_source,
                    affinity: template_id.affinity,
                    lifecycle_page: h.target_page as *const _ as u64,
                    control_slot: address,
                })
                .unwrap();
            let record = h.env.fixture.zone.record_ref(record_id);
            child_slot.reset_for_birth(blocked, 0, entry).unwrap();
            process.bind_thread_birth(record, child_slot).unwrap();
            assert!(h.env.fixture.zone.issue_native_birth(record_id));
            unsafe {
                *h.env.fixture.zone.record(record_id).ctx_mut() = template_ctx;
            }
            process
                .thread_spawned(h.target_pid, identity.visible_tid, &mut || {
                    Lifecycle::thread_born(h.target_page).ok_or(-11)?;
                    h.target_page
                        .record_born(
                            claimed.take().unwrap(),
                            carrick_el1_abi::BornRecord {
                                caller_task: 0,
                                caller_serial: 0,
                                clone_flags: TGKILL_AFTER_CLONE_FLAGS,
                                clear_child_tid: 0,
                                blocked,
                            },
                        )
                        .map_err(|_| -11)?;
                    Ok(())
                })
                .unwrap();
            process.lifecycle_admission_settled().unwrap();
            assert!(
                !process
                    .register_born_before_requeue_for_test(record)
                    .unwrap()
            );
            assert_eq!(
                h.env.fixture.zone.record(record_id).claim(),
                carrick_sched_core::Claim::Free
            );
            assert_eq!(h.env.fixture.zone.record(record_id).home(), None);
            (record, identity.visible_tid, child_slot)
        },
    )
    .unwrap()
}

#[test]
fn arm_registered_claim_free_birth_before_requeue_sibling_tgkill() {
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    let template_id = h.env.fixture.zone.record(h.born_record).identity();
    let template_ctx = unsafe { *h.env.fixture.zone.record(h.born_record).ctx_mut() };

    // Drain the earlier queued `h.born_record` first so SlotId(3) selects our
    // registered-but-unqueued births directly when we requeue them.
    h.env.init_guest_slot(SlotId::new(3));
    let mut drain_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(SlotId::new(3), &mut drain_cpu),
        carrick_el1_abi::Action::Served
    );
    let _ = h.env.fixture.zone.release_current(
        SlotId::new(3),
        h.born_record,
        &carrick_sched_core::ShortLockSpin,
        &carrick_sched_core::OwedPasses::new(),
    );

    // Case A: unmasked at clone (`BlockedMask(0)`). `tgkill` while registered
    // in `Claim::Free` (`home == None`) holds SIGUSR1 on the child, delivers
    // it to the handler at the child's first entry, and does not double it.
    let (unmasked_record, unmasked_tid, unmasked_control) = register_arm_claim_free_birth(
        &h,
        template_id,
        template_ctx,
        carrick_el1_abi::BlockedMask(0),
    );
    let tgkill_rc = h.env.tgkill(
        SlotId::new(1),
        h.target_page,
        h.sibling_control,
        &mut h.sibling_cpu,
        (h.target_pid, unmasked_tid),
        SIGUSR1_NUM,
    );
    assert_eq!(
        tgkill_rc, 0,
        "sibling tgkill during pre-requeue Claim::Free window must resolve"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(0),
            h.target_page,
            h.leader_control,
            &mut h.leader_cpu,
            SIGUSR1_NUM
        ),
        -11,
        "leader must not steal child's thread-directed signal"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(1),
            h.target_page,
            h.sibling_control,
            &mut h.sibling_cpu,
            SIGUSR1_NUM
        ),
        -11,
        "sending sibling must not steal child's thread-directed signal"
    );

    assert!(
        h.env
            .fixture
            .zone
            .requeue_preempted(
                SlotId::new(0),
                unmasked_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut child_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(SlotId::new(3), &mut child_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        h.env.fixture.zone.slot(SlotId::new(3)).current(),
        Some(unmasked_record.id)
    );
    let child_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut entry_frame = carrick_el1_abi::TrapFrame {
        slot: 3,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(3),
            h.target_page,
            unmasked_control,
            &child_cpu,
            child_stack.arg() + 16384,
            &mut entry_frame,
        ),
        None,
        "handler setup completes in-place for user return"
    );
    assert_eq!(
        entry_frame.elr, 0x40_1000,
        "first entry must redirect ELR to the installed SIGUSR1 handler"
    );
    assert_eq!(entry_frame.x[0], SIGUSR1_NUM);

    // Second checkpoint: signal was consumed once (not doubled).
    let mut second_frame = carrick_el1_abi::TrapFrame {
        slot: 3,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(3),
            h.target_page,
            unmasked_control,
            &child_cpu,
            child_stack.arg() + 16384,
            &mut second_frame,
        ),
        None
    );
    assert_eq!(
        second_frame.elr, 0x40_0200,
        "SIGUSR1 must not deliver a second time"
    );
    assert_eq!(
        h.env.poll_sig(
            SlotId::new(3),
            h.target_page,
            unmasked_control,
            &mut child_cpu,
            SIGUSR1_NUM
        ),
        -11
    );

    // Negative control: once `free_record` advances the record incarnation,
    // `tgkill` must return `-ESRCH` (`-3`).
    let _ = h.env.fixture.zone.release_current(
        SlotId::new(3),
        unmasked_record.id,
        &carrick_sched_core::ShortLockSpin,
        &carrick_sched_core::OwedPasses::new(),
    );
    h.env.fixture.zone.free_record(unmasked_record.id);
    assert_eq!(
        h.env.tgkill(
            SlotId::new(1),
            h.target_page,
            h.sibling_control,
            &mut h.sibling_cpu,
            (h.target_pid, unmasked_tid),
            0,
        ),
        -3,
        "freed record incarnation must never resolve as live"
    );

    // Case B: SIGUSR1 blocked in the inherited clone mask (`BlockedMask(1 << 9)`).
    // `tgkill` while registered-but-unqueued succeeds, first entry keeps ELR at
    // the child's entry PC (`0x40_0200`), and SIGUSR1 stays pending until unmasked.
    let sigusr1_bit = 1u64 << (SIGUSR1_NUM - 1);
    let (masked_record, masked_tid, masked_control) = register_arm_claim_free_birth(
        &h,
        template_id,
        template_ctx,
        carrick_el1_abi::BlockedMask(sigusr1_bit),
    );
    assert_eq!(
        h.env.tgkill(
            SlotId::new(1),
            h.target_page,
            h.sibling_control,
            &mut h.sibling_cpu,
            (h.target_pid, masked_tid),
            SIGUSR1_NUM,
        ),
        0,
        "blocked-at-clone Claim::Free birth must accept tgkill"
    );
    assert!(
        h.env
            .fixture
            .zone
            .requeue_preempted(
                SlotId::new(0),
                masked_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut masked_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(SlotId::new(3), &mut masked_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        h.env.fixture.zone.slot(SlotId::new(3)).current(),
        Some(masked_record.id)
    );
    let masked_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut masked_frame = carrick_el1_abi::TrapFrame {
        slot: 3,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(3),
            h.target_page,
            masked_control,
            &masked_cpu,
            masked_stack.arg() + 16384,
            &mut masked_frame,
        ),
        None
    );
    assert_eq!(
        masked_frame.elr, 0x40_0200,
        "blocked-at-clone SIGUSR1 must stay pending across first entry"
    );

    // Unmasking SIGUSR1 on the child then delivers the held signal once.
    masked_control.init_blocked(carrick_el1_abi::BlockedMask(0));
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(3),
            h.target_page,
            masked_control,
            &masked_cpu,
            masked_stack.arg() + 16384,
            &mut masked_frame,
        ),
        None
    );
    assert_eq!(
        masked_frame.elr, 0x40_1000,
        "unmasking must deliver the pending SIGUSR1 once"
    );
    let mut after_unmask = carrick_el1_abi::TrapFrame {
        slot: 3,
        elr: 0x40_0200,
        spsr: 0x3c0,
        ..Default::default()
    };
    assert_eq!(
        h.env.deliver_user_return(
            SlotId::new(3),
            h.target_page,
            masked_control,
            &masked_cpu,
            masked_stack.arg() + 16384,
            &mut after_unmask,
        ),
        None
    );
    assert_eq!(after_unmask.elr, 0x40_0200);
}

/// Out of scope stays as it was: a HostOnly page (seccomp/ptrace authority)
/// has no Reserved entry, so its claim also reports an empty pool, but the
/// host will never stock it. Its clone stays host-issued at once, with no
/// carrier round trip and no stock demand.
#[test]
fn arm_host_only_empty_pool_clone_stays_host_issued() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    carrick_el1_abi::Lifecycle::decline_to_host(f.page);
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(f.page),
        carrick_el1_abi::GateState::HostOnly
    );
    let root_record = f.zone.slot(SlotId::new(0)).current().unwrap();
    let counters = carrick_el1_abi::Counters::new();
    let (route, _, _) = h.env.clone_thread(
        SlotId::new(0),
        f.page,
        f.control,
        &counters,
        &mut h.root_cpu,
    );
    assert_eq!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "a HostOnly clone is the host's"
    );
    assert_eq!(
        f.zone.slot(SlotId::new(0)).current(),
        Some(root_record),
        "no wait: the caller keeps its lease"
    );
    assert!(
        h.env.tasks[0]
            .service_notice
            .take()
            .expect("readable service notice")
            .is_none(),
        "no carrier work, so no stock demand, for a page the host never stocks"
    );
}

/// #1974 round 2: the stock demand belongs to the clone's own `CarrierWork`
/// request, never to its slot's shared host-work word. Another boundary on
/// the same slot (the ring ran a sibling there, and a settle path swapped
/// the word) consumes that word before the carrier serves this request. The
/// carrier still stocks for it and the clone completes in ring.
#[test]
fn arm_empty_pool_clone_demand_survives_another_settle_of_its_slot_word() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    if let Some(doorbell) = h.env.tasks[0].linux.take_host_work_doorbell() {
        doorbell.settled();
    }
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 44, 1));
    });
    let (clone_rc, _, born_record) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!(clone_rc, 44, "the clone completes in ring");
    assert_eq!(
        born_control.unwrap().zone_record(),
        Some(f.zone.record_ref(born_record))
    );
}

/// #1974 round 2: two threads clone on one empty pool. The root waits and
/// the host stocks one entry for it, but before the root reruns, its
/// running sibling's own clone takes that entry in ring. The root's rerun
/// finds the pool empty again; the host did stock, so this is "not now"
/// again, never a host-issued birth. It waits once more and completes
/// ring-born.
#[test]
fn arm_empty_pool_clone_loser_of_the_stock_race_waits_again() {
    let mut h = setup_arm_root_two_live_threads_and_peer();
    let f = h.env.fixture;
    let root_record = clone_on_empty_pool_parks(&mut h);
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        stock_arm_root_pool_identity(f, 44, 1);
    });
    let counters = carrick_el1_abi::Counters::new();
    let (route, sibling_rc, _) = h.env.clone_thread(
        SlotId::new(1),
        f.page,
        h.sib_control,
        &counters,
        &mut h.sib_cpu,
    );
    assert_ne!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward
    );
    assert_eq!(
        sibling_rc, 44,
        "the sibling's clone takes the stock in ring"
    );

    let (route, _, _, declines) = rerun_clone(
        h.env,
        SlotId::new(0),
        root_record,
        f.control,
        &mut h.root_cpu,
    );
    assert_ne!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "a stocked pool a sibling emptied is \"not now\", never a host birth"
    );
    assert_eq!(declines, 0);
    assert_ne!(
        f.zone.slot(SlotId::new(0)).current(),
        Some(root_record),
        "the loser waits again without its execution lease"
    );
    let mut born_control = None;
    answer_clone_carrier_work(h.env, SlotId::new(0), f.control, root_record, || {
        born_control = Some(stock_arm_root_pool_identity(f, 45, 2));
    });
    let (clone_rc, ptid, born_record) = rerun_clone_in_ring(&mut h, root_record);
    assert_eq!((clone_rc, ptid), (45, 45), "ring-born after waiting again");
    assert_eq!(
        born_control.unwrap().zone_record(),
        Some(f.zone.record_ref(born_record))
    );
}

/// The production `sched_yield` boundary on `slot` for whatever thread runs
/// there, switching in the next queued record through the production resume.
fn env_yield(
    env: MultiSlotEnv,
    slot: SlotId,
    cpu: &mut crate::sched::FakeCpu,
) -> Option<crate::sched::Served> {
    let task = &env.tasks[slot.index()];
    settle_boundary(task);
    let mut service = Aarch64NativeProcessService::with_crossing(
        task,
        slot,
        env.fixture.zone,
        env.fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&[]),
    );
    let mut switch = ProductionResumeCpu {
        inner: core::mem::take(cpu),
        service: &mut service,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(slot.raw()),
        ..Default::default()
    };
    frame.x[8] = 124;
    let mut zone = crate::dispatch::Zone {
        tables: env.fixture.zone,
        cpu: &mut switch,
        user: &crate::sched::HardwareUserWord,
    };
    let served =
        super::super::dispatch::native_scheduler(&mut zone, task, &counters, slot, &mut handoff)
            .yield_queued(&mut frame);
    *cpu = core::mem::take(&mut switch.inner);
    served
}

/// The host served the boundary's work before the next entry.
fn settle_boundary(task: &CurrentTask) {
    if let Some(work) = task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = task.linux.take_served_boundary();
}

/// Publish a host load of `tid` on `slot`, as `publish_current_task` and the
/// executor's zone-slot publication do, with no zone record.
fn host_load(
    env: MultiSlotEnv,
    slot: SlotId,
    tid: u64,
    birth: u64,
    serial: u64,
    control: &'static ThreadControlSlot,
    driver: u64,
) -> crate::sched::FakeCpu {
    let fixture = env.fixture;
    let task = &env.tasks[slot.index()];
    task.set(
        El1TaskId::from_linux_tid(tid as i32),
        carrick_el1_abi::SnapshotGeneration::from_raw(birth),
        fixture.leader.file_table,
    );
    task.mm.key.store(fixture.leader.mm, Ordering::Release);
    task.mm.thread_generation.store(serial, Ordering::Release);
    task.publish_host_loaded(fixture.leader.tid as u32, fixture.address.generation);
    task.publish_lifecycle(fixture.page as *const _ as u64, control as *const _ as u64);
    if slot != fixture.slot {
        fixture
            .zone
            .drive(slot, driver, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            slot,
            fixture.leader.mm,
            Some(0),
            1,
            &carrick_sched_core::OwedPasses::new(),
        );
        fixture.zone.enter_guest(slot);
        fixture.zone.install_space(slot, fixture.leader.mm).unwrap();
    }
    crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    }
}

/// The real ARM signal checkpoint's admission and delivery for the thread
/// running on `slot` (`arm_signal_user_return` past its vector reads),
/// counting each signal frame it writes.
fn env_signal_checkpoint(
    env: MultiSlotEnv,
    slot: SlotId,
    control: &'static ThreadControlSlot,
    cpu: &crate::sched::FakeCpu,
    frame: &mut carrick_el1_abi::TrapFrame,
    stack: &carrick_test_support::GuestUserBuffer,
    delivered: &mut usize,
) -> Result<carrick_el1_abi::Action, NativeProcessError> {
    let task: &'static CurrentTask = &env.tasks[slot.index()];
    settle_boundary(task);
    let mut service = env.service(slot);
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut crate::sched::FakeCpu::default(), frame, &mut saved);
    super::super::dispatch::arm_signal_user_return_entry(
        BornInZoneSource {
            zone: env.fixture.zone,
            slot,
        },
        task,
        Aarch64EntryContext::saved(&saved),
        cpu.ttbr.0,
        env.fixture.page,
        control,
        (frame.esr, frame.x[0]),
        true,
        &mut service,
        |process| {
            super::super::arm_signal::deliver_on_user_return_at(
                task,
                control,
                process,
                frame,
                |_, _| {
                    *delivered += 1;
                    stack.va_at(stack.len())
                },
            )
        },
    )
}

/// Witness for #1958's `entry_binding` at the signal user-return checkpoint
/// after #2044, on the path #2044's home-record restore does not cover.
///
/// A host-loaded thread of the root (host-born sibling 43 of PID 41) parks on
/// a futex in EL1. Its vCPU has nothing else to run, so it leaves EL1 idle and
/// the executor settles the thread into a host zone wait: the record stops
/// being the slot's home (`unhome`, carrick-runtime `vcpu_loop/zone.rs`) and
/// the executor steps away. The root's `FUTEX_WAKE` on another vCPU places
/// the record on that vCPU's queue, behind the root's native fork child (PID
/// 42). The child runs first, and its owner publishes PID 42 and its root
/// incarnation into the slot. The woken record is then switched in: it is
/// neither home (no #2044 restore) nor registered (its park record is not the
/// owner's), so `resume_unregistered` published no process binding and the
/// thread ran with the child's. Its return checkpoint's admission was refused
/// (`Invalid`) and the vector aborted the carrier with `entry_binding`.
fn unhomed_host_thread_after_another_process(pending_signal: bool) {
    let env = MultiSlotEnv::new();
    let fixture = env.fixture;
    let (slot0, slot1) = (SlotId::new(0), SlotId::new(1));
    let root_pid = fixture.leader.tid as u32;
    let mut root_cpu = host_load(
        env,
        slot0,
        fixture.leader.tid,
        fixture.leader.generation,
        fixture.leader.serial,
        fixture.control,
        1,
    );
    let counters = carrick_el1_abi::Counters::new();
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    env.call(
        slot0,
        fixture.page,
        fixture.control,
        &counters,
        &mut gettid,
        &mut root_cpu,
    );
    assert_eq!(gettid.x[0], u64::from(root_pid));
    settle_boundary(&env.tasks[0]);
    if pending_signal {
        env.install_handler(
            slot0,
            fixture.page,
            fixture.control,
            &mut root_cpu,
            SIGUSR1_NUM,
        );
    }
    // The root forks a native child, queued on the root's vCPU.
    let mut fork = carrick_el1_abi::TrapFrame::default();
    fork.x[8] = 220;
    fork.x[0] = 17;
    env.call(
        slot0,
        fixture.page,
        fixture.control,
        &counters,
        &mut fork,
        &mut root_cpu,
    );
    settle_boundary(&env.tasks[0]);
    let child_pid = fork.x[0] as u32;
    assert!(child_pid > root_pid, "fork result {}", fork.x[0] as i64);
    let child = fixture.zone.runnable_head(slot0).unwrap();

    // A host-born sibling of the root runs host-loaded on its own vCPU.
    let sib_control = publish_host_born_sibling_only(fixture, 43);
    let birth = sib_control.host_birth_identity().unwrap();
    let mut sib_cpu = host_load(
        env,
        slot1,
        birth.task().raw(),
        birth.birth().raw(),
        birth.thread().raw(),
        sib_control,
        7,
    );
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    env.call(
        slot1,
        fixture.page,
        sib_control,
        &counters,
        &mut gettid,
        &mut sib_cpu,
    );
    assert_eq!(gettid.x[0], 43);
    settle_boundary(&env.tasks[1]);
    assert!(sib_control.native_signal_owner());

    // The sibling waits on a futex: EL1 parks it in its home record, and its
    // vCPU, with nothing else to run, leaves EL1 idle.
    let word = carrick_test_support::GuestUserBuffer::from_value(0u32);
    let mut wait = carrick_el1_abi::TrapFrame {
        elr: 0x40_0004,
        ..Default::default()
    };
    wait.x[8] = crate::sched::SYS_FUTEX as u64;
    wait.x[0] = word.arg();
    wait.x[1] = crate::sched::FUTEX_WAIT_PRIVATE;
    sib_cpu.pending.push_back(carrick_el1_abi::GIC_KICK_INTID);
    assert_eq!(
        env.call(
            slot1,
            fixture.page,
            sib_control,
            &counters,
            &mut wait,
            &mut sib_cpu
        ),
        carrick_personality_linux::dispatch::CompletionRoute::Suspended
    );
    settle_boundary(&env.tasks[1]);
    let parked = fixture.zone.slot(slot1).host_record().unwrap();
    assert!(matches!(
        fixture.zone.record(parked).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    // Its executor settles it into a host zone wait and steps away.
    fixture.zone.unhome(slot1, parked, 1);
    fixture.zone.leave_guest(
        slot1,
        &carrick_sched_core::ShortLockSpin,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(fixture.zone.step_away(
        slot1,
        7,
        &mut |_| {},
        &mut |_| {},
        &carrick_sched_core::OwedPasses::new()
    ));

    // The root's FUTEX_WAKE places the woken record on the root's vCPU.
    let mut wake = carrick_el1_abi::TrapFrame::default();
    wake.x[8] = crate::sched::SYS_FUTEX as u64;
    wake.x[0] = word.arg();
    wake.x[1] = crate::sched::FUTEX_WAKE_PRIVATE;
    wake.x[2] = 1;
    env.call(
        slot0,
        fixture.page,
        fixture.control,
        &counters,
        &mut wake,
        &mut root_cpu,
    );
    settle_boundary(&env.tasks[0]);
    assert_eq!(wake.x[0], 1, "FUTEX_WAKE woke the sibling");
    assert!(matches!(
        fixture.zone.record(parked).claim(),
        carrick_sched_core::Claim::Queued { slot, .. } if slot == slot0
    ));

    // The root yields: the child runs and publishes its own process binding.
    assert!(env_yield(env, slot0, &mut root_cpu).is_some());
    assert_eq!(fixture.zone.slot(slot0).current(), Some(child));
    assert_eq!(env.tasks[0].visible_pid(), Some(child_pid));
    // The child yields: the woken sibling is switched in after it.
    assert!(env_yield(env, slot0, &mut root_cpu).is_some());
    assert_eq!(fixture.zone.slot(slot0).current(), Some(parked));
    assert_eq!(env.tasks[0].execution.task.load(Ordering::Acquire), 43);

    // The sibling's return to EL0 passes the signal checkpoint.
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(slot0.raw()),
        elr: 0x40_0004,
        ..Default::default()
    };
    let mut delivered = 0;
    assert_eq!(
        env_signal_checkpoint(
            env,
            slot0,
            sib_control,
            &root_cpu,
            &mut frame,
            &stack,
            &mut delivered
        ),
        Ok(carrick_el1_abi::Action::Served),
        "the woken sibling's checkpoint refused its own process (vector: entry_binding)"
    );
    assert_eq!(
        (env.tasks[0].visible_pid(), env.tasks[0].root_generation()),
        (Some(root_pid), Some(fixture.address.generation)),
        "the switched-in sibling runs with its own process's binding"
    );
    assert_eq!(delivered, 0, "no signal is owed");

    // Its next call, an EL1-served FUTEX_WAKE, admits through its owner.
    let mut again = carrick_el1_abi::TrapFrame::default();
    again.x[8] = crate::sched::SYS_FUTEX as u64;
    again.x[0] = word.arg();
    again.x[1] = crate::sched::FUTEX_WAKE_PRIVATE;
    again.x[2] = 1;
    env.call(
        slot0,
        fixture.page,
        sib_control,
        &counters,
        &mut again,
        &mut root_cpu,
    );
    assert_eq!(again.x[0], 0, "FUTEX_WAKE with no waiter wakes none");
    settle_boundary(&env.tasks[0]);
    if pending_signal {
        // SIGUSR1 has the root's handler; the sibling signals itself.
        assert_eq!(
            env.tgkill(
                slot0,
                fixture.page,
                sib_control,
                &mut root_cpu,
                (root_pid, 43),
                SIGUSR1_NUM
            ),
            0,
            "tgkill(self, SIGUSR1)"
        );
    }
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: u64::from(slot0.raw()),
        elr: 0x40_0008,
        ..Default::default()
    };
    assert_eq!(
        env_signal_checkpoint(
            env,
            slot0,
            sib_control,
            &root_cpu,
            &mut frame,
            &stack,
            &mut delivered
        ),
        Ok(carrick_el1_abi::Action::Served)
    );
    if pending_signal {
        assert_eq!(delivered, 1, "SIGUSR1 is delivered at this checkpoint");
        assert_eq!(frame.elr, 0x40_1000, "the handler runs next");
        assert_eq!(frame.x[0], SIGUSR1_NUM);
    } else {
        assert_eq!(delivered, 0, "no signal is owed");
        assert_eq!(frame.elr, 0x40_0008, "the call returns in place");
    }
}

#[test]
fn arm_unhomed_host_thread_switched_in_after_another_process_admits() {
    unhomed_host_thread_after_another_process(false);
}

#[test]
fn arm_unhomed_host_thread_switched_in_after_another_process_delivers_pending_signal_once() {
    unhomed_host_thread_after_another_process(true);
}

/// One sibling member running on a second vCPU (`SlotId(1)`) of the
/// harness's process, with its own executor task and services.
struct SecondVcpu {
    slot: SlotId,
    /// Executor tasks indexed by slot, as the vector's `current_tasks`.
    tasks: &'static [CurrentTask; 2],
    task: &'static CurrentTask,
    dispatch_service: Aarch64NativeProcessService<'static, TestStockCrossing>,
    resume_service: Aarch64NativeProcessService<'static, TestStockCrossing>,
    cpu: crate::sched::FakeCpu,
}

impl SecondVcpu {
    fn new(fixture: &'static Fixture) -> Self {
        let slot = SlotId::new(1);
        fixture
            .zone
            .drive(slot, 2, &carrick_sched_core::OwedPasses::new());
        fixture
            .zone
            .publish_slot(slot, 0, None, 0, &carrick_sched_core::OwedPasses::new());
        fixture.zone.enter_guest(slot);
        let tasks: &'static [CurrentTask; 2] =
            Box::leak(Box::new([CurrentTask::new(), CurrentTask::new()]));
        let task = &tasks[1];
        let service = || {
            Aarch64NativeProcessService::with_crossing(
                task,
                slot,
                fixture.zone,
                fixture.region.table(),
                NonZeroU64::MIN,
                TestStockCrossing::new(&[]),
            )
        };
        Self {
            slot,
            tasks,
            task,
            dispatch_service: service(),
            resume_service: service(),
            cpu: crate::sched::FakeCpu::default(),
        }
    }

    fn settle_doorbells(&self) {
        if let Some(work) = self.task.linux.take_host_work_doorbell() {
            work.settled();
        }
        let _ = self.task.linux.take_served_boundary();
    }

    fn call_current(
        &mut self,
        fixture: &'static Fixture,
        frame: &mut carrick_el1_abi::TrapFrame,
    ) -> carrick_personality_linux::dispatch::CompletionRoute {
        self.settle_doorbells();
        let route = call_on_slot(
            fixture,
            self.slot,
            self.tasks,
            &mut self.dispatch_service,
            &mut self.resume_service,
            frame,
            &mut self.cpu,
        );
        self.settle_doorbells();
        route
    }

    fn switch_next(
        &mut self,
        fixture: &'static Fixture,
        frame: &mut carrick_el1_abi::TrapFrame,
    ) -> carrick_el1_abi::Action {
        self.settle_doorbells();
        let action = switch_on_slot(
            fixture,
            self.slot,
            self.task,
            &mut self.resume_service,
            &mut self.cpu,
            frame,
        );
        self.settle_doorbells();
        action
    }
}

/// What the sibling's `wait4` did while the forking thread held its birth
/// reservation.
#[derive(Debug)]
struct ContendedWait {
    x0: i64,
    parked: bool,
}

/// #2095: thread A's `fork`/`vfork` holds its process's birth reservation
/// (`reserve_birth`) across its stock loan crossing. A sibling thread B on a
/// second vCPU calls blocking `wait4` for an already exited child at that
/// moment. Contention is "not now": B must enrol on the reservation's
/// release, park, and reap the zombie once A releases, never return `-11`
/// (`-EAGAIN`). A `vfork` caller still stays suspended until its child exits.
fn wait4_reaps_zombie_while_sibling_holds_birth_reservation(vfork: bool) {
    let mut harness = ProductionProcessHarness::new();
    let fixture = harness.fixture;
    let slot0 = fixture.slot;
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let vfork_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);
    let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);

    // A zombie child first, then the sibling thread B.
    let (zombie_pid, zombie) = harness.fork_child(&mut cpu);
    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                slot0,
                harness.parent_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let mut frame = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        harness.switch_next(&mut cpu, &mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(slot0).current(), Some(zombie));
    harness.exit_current_child(5, &mut cpu, &mut frame);
    // The leader runs on vCPU 0; B waits in vCPU 0's run queue.
    if fixture.zone.slot(slot0).current() == Some(sibling) {
        assert!(
            fixture
                .zone
                .requeue_preempted(slot0, sibling, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut frame),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        fixture.zone.slot(slot0).current(),
        Some(harness.parent_record)
    );

    // vCPU 1 takes B from vCPU 0's queue.
    let second: &'static mut SecondVcpu = Box::leak(Box::new(SecondVcpu::new(fixture)));
    let mut idle = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        second.switch_next(fixture, &mut idle),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(second.slot).current(), Some(sibling));

    // A's stock loan crossing runs B's wait4 on vCPU 1 while A holds the
    // reservation, as a sibling vCPU does during a real synchronous crossing.
    let observed = Arc::new(std::sync::Mutex::new(None));
    let observed_by_hook = observed.clone();
    let second_address = core::ptr::from_mut(second) as usize;
    let fixture_address = core::ptr::from_ref(fixture) as usize;
    let status_arg = status.arg();
    *harness.dispatch_service.crossing.on_loan.lock().unwrap() = Some(Box::new(move || {
        // SAFETY: the leaked vCPU outlives the test; the outer fork runs
        // this hook synchronously and never touches vCPU 1's state.
        let second = unsafe { &mut *(second_address as *mut SecondVcpu) };
        // SAFETY: the harness leaks its fixture for the life of the test.
        let fixture: &'static Fixture = unsafe { &*(fixture_address as *const Fixture) };
        let mut wait = carrick_el1_abi::TrapFrame::default();
        wait.x[8] = 260;
        wait.x[0] = u64::from(zombie_pid);
        wait.x[1] = status_arg;
        second.call_current(fixture, &mut wait);
        let parked = matches!(
            fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        );
        *observed_by_hook.lock().unwrap() = Some(ContendedWait {
            x0: wait.x[0] as i64,
            parked,
        });
    }));

    let mut clone = carrick_el1_abi::TrapFrame::default();
    clone.x[8] = 220;
    if vfork {
        clone.x[0] = 0x4111;
        clone.x[1] = vfork_stack.arg() + 4096;
    } else {
        clone.x[0] = 17;
    }
    harness.call_current(&mut clone, &mut cpu);
    let contended = observed
        .lock()
        .unwrap()
        .take()
        .expect("A's fork crossed for stock while holding its reservation");
    assert!(
        contended.parked,
        "B's wait4 returned {} while A held its birth reservation instead of \
         waiting for the release",
        contended.x0
    );
    assert_eq!(status.get::<i32>(0), -1, "B parked before copying status");

    if vfork {
        assert!(
            matches!(
                fixture.zone.record(harness.parent_record).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ),
            "the vfork caller returned unsuspended (x0 = {})",
            clone.x[0] as i64
        );
    } else {
        assert!(clone.x[0] as i64 > 0, "fork result {}", clone.x[0] as i64);
    }

    // A's release woke B: it reaps the zombie with its exact status.
    let mut resumed = carrick_el1_abi::TrapFrame::default();
    let woken_on_second = fixture.zone.slot(second.slot).queued() > 0;
    if woken_on_second {
        assert_eq!(
            second.switch_next(fixture, &mut resumed),
            carrick_el1_abi::Action::Served
        );
    } else {
        let current = fixture.zone.slot(slot0).current().unwrap();
        if current != sibling {
            assert!(
                fixture
                    .zone
                    .requeue_preempted(slot0, current, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            loop {
                assert_eq!(
                    harness.switch_next(&mut cpu, &mut resumed),
                    carrick_el1_abi::Action::Served
                );
                let now = fixture.zone.slot(slot0).current().unwrap();
                if now == sibling {
                    break;
                }
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(slot0, now, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            }
        }
    }
    assert_eq!(
        resumed.x[0] as i64,
        i64::from(zombie_pid),
        "B's wait4 after the release"
    );
    assert_eq!(
        status.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(5 << 8).raw()
    );
}

#[test]
fn arm_wait4_reaps_zombie_while_sibling_fork_holds_birth_reservation() {
    wait4_reaps_zombie_while_sibling_holds_birth_reservation(false);
}

#[test]
fn arm_wait4_reaps_zombie_while_sibling_vfork_holds_birth_reservation() {
    wait4_reaps_zombie_while_sibling_holds_birth_reservation(true);
}

/// #2109: a glibc thread of a native fork child, pinned with
/// `sched_setaffinity` to CPU 1, ends with a raw `exit` while its leader and
/// a sibling stay live. It runs from the zone on CPU 1's slot, whose executor
/// waits in the guest with no host task loaded: nothing on the host can take
/// the thread's exit there. glibc registers a robust list for every thread,
/// and before the fix the ring declined that exit for its robust list into
/// host custody: the vector captured the SVC for that executor, which had no
/// task to give it to, and the carrier died ("tried to park off-guest").
#[test]
fn arm_pinned_glibc_member_raw_exit_on_an_idle_executor_retires_in_ring() {
    use carrick_el1_abi::Lifecycle;
    use carrick_personality_linux::dispatch::CompletionRoute;
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    let zone = h.env.fixture.zone;
    zone.publish_carrier_cpu_count(2);
    let counters = carrick_el1_abi::Counters::new();
    // The leader pins the new thread to CPU 1 before it first runs.
    let mask = carrick_test_support::GuestUserBuffer::from_value(1u64 << 1);
    let mut pin = carrick_el1_abi::TrapFrame::default();
    pin.x[8] = 122;
    pin.x[..3].copy_from_slice(&[u64::from(h.born_tid), 8, mask.arg()]);
    h.env.call(
        SlotId::new(0),
        h.target_page,
        h.leader_control,
        &counters,
        &mut pin,
        &mut h.leader_cpu,
    );
    assert_eq!(pin.x[0], 0);
    // Slot 3's executor waits in the guest on CPU 1 with no host task.
    let pinned = SlotId::new(3);
    zone.drive(pinned, 4, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        pinned,
        0,
        Some(1),
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.enter_guest(pinned);
    let mut cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(pinned, &mut cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(zone.slot(pinned).current(), Some(h.born_record));
    assert_eq!(zone.slot(pinned).host_record(), None);
    assert!(!zone.current_affinity_excludes_cpu(pinned));

    let call = |nr: u64, args: &[u64], cpu: &mut crate::sched::FakeCpu| {
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = nr;
        frame.x[..args.len()].copy_from_slice(args);
        let route = h.env.call(
            pinned,
            h.target_page,
            h.born_control,
            &counters,
            &mut frame,
            cpu,
        );
        (route, frame.x[0] as i64)
    };
    // glibc's thread start: its own clear_child_tid word and robust list.
    let child_tid = carrick_test_support::GuestUserBuffer::from_value(h.born_tid);
    assert_eq!(
        call(96, &[child_tid.arg()], &mut cpu).1,
        i64::from(h.born_tid)
    );
    let robust = carrick_test_support::GuestUserBuffer::zeroed(24);
    assert_eq!(call(99, &[robust.arg(), 24], &mut cpu).1, 0);
    assert_ne!(h.born_control.robust_list().0, 0);

    let live = h.target_page.live();
    // Nothing else runs on CPU 1: the vCPU idles until a host kick.
    cpu.pending.push_back(carrick_el1_abi::GIC_KICK_INTID);
    let (route, _) = call(93, &[0], &mut cpu);
    assert_ne!(
        route,
        CompletionRoute::HostCustody,
        "the raw exit left for an executor with no host task loaded"
    );
    assert_eq!(route, CompletionRoute::Suspended);
    // Retired in ring: one fewer live member, its clear_child_tid word
    // cleared for the joiner, and the slot no longer runs it.
    assert_eq!(h.target_page.live(), live - 1);
    assert_eq!(child_tid.get::<u32>(0), 0);
    assert_ne!(zone.slot(pinned).current(), Some(h.born_record));

    // The sibling is still live and keeps running.
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    h.env.call(
        SlotId::new(1),
        h.target_page,
        h.sibling_control,
        &counters,
        &mut gettid,
        &mut h.sibling_cpu,
    );
    assert!(gettid.x[0] as i64 > 0);
}

/// What the sibling's `clone` did while the forking thread held its birth
/// reservation.
#[derive(Debug)]
struct ContendedFork {
    x0: i64,
    parked: bool,
}

/// Go forks from several goroutines at once (`go build` resolves each tool's
/// build ID with its own `fork/exec`). Thread A's `fork` holds its process's
/// birth reservation (`reserve_birth`) across its stock loan crossing while
/// sibling thread B on a second vCPU calls `fork` or Go's
/// `clone(CLONE_VM|CLONE_VFORK|SIGCHLD)`. Contention is "not now": B must
/// enrol on the reservation's release, park, and rerun its exact `clone`
/// once A releases, never return `-11` (`-EAGAIN`).
fn fork_while_sibling_holds_birth_reservation(vfork: bool) {
    let mut harness = ProductionProcessHarness::new();
    let fixture = harness.fixture;
    let slot0 = fixture.slot;
    let mut cpu = crate::sched::FakeCpu::default();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    let vfork_stack = carrick_test_support::GuestUserBuffer::zeroed(4096);

    let (_sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    if fixture.zone.slot(slot0).current() != Some(harness.parent_record) {
        let current = fixture.zone.slot(slot0).current().unwrap();
        assert!(
            fixture
                .zone
                .requeue_preempted(slot0, current, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            harness.switch_next(&mut cpu, &mut frame),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        fixture.zone.slot(slot0).current(),
        Some(harness.parent_record)
    );

    // vCPU 1 takes B from vCPU 0's queue. Its rerun forks through vCPU 1's
    // own services, so they carry the live words and spare loan stock.
    let second: &'static mut SecondVcpu = Box::leak(Box::new(SecondVcpu::new(fixture)));
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    second.dispatch_service.words = Some(words);
    second.resume_service.words = Some(words);
    let mut idle = carrick_el1_abi::TrapFrame::default();
    assert_eq!(
        second.switch_next(fixture, &mut idle),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(second.slot).current(), Some(sibling));

    let flags = if vfork { 0x4111 } else { 17 };
    let child_sp = vfork_stack.arg() + 4096;
    let sibling_clone = move || {
        let mut clone = carrick_el1_abi::TrapFrame::default();
        clone.x[8] = 220;
        clone.x[0] = flags;
        if vfork {
            clone.x[1] = child_sp;
        }
        clone.elr = 0x40_0008;
        clone
    };

    // A's stock loan crossing runs B's clone on vCPU 1 while A holds the
    // reservation, as a sibling vCPU does during a real synchronous crossing.
    let observed = Arc::new(std::sync::Mutex::new(None));
    let observed_by_hook = observed.clone();
    let second_address = core::ptr::from_mut(second) as usize;
    let fixture_address = core::ptr::from_ref(fixture) as usize;
    *harness.dispatch_service.crossing.on_loan.lock().unwrap() = Some(Box::new(move || {
        // SAFETY: the leaked vCPU outlives the test; the outer fork runs
        // this hook synchronously and never touches vCPU 1's state.
        let second = unsafe { &mut *(second_address as *mut SecondVcpu) };
        // SAFETY: the harness leaks its fixture for the life of the test.
        let fixture: &'static Fixture = unsafe { &*(fixture_address as *const Fixture) };
        let mut clone = sibling_clone();
        // The vector saves the trapped SVC frame as B's words, which its
        // park retains for the rerun.
        // SAFETY: B is vCPU 1's current record; this lane owns its context.
        let words = unsafe { fixture.zone.record(sibling).ctx_mut() };
        crate::sched::ThreadCpu::save(&mut second.cpu, &clone, words);
        second.call_current(fixture, &mut clone);
        let parked = matches!(
            fixture.zone.record(sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        );
        *observed_by_hook.lock().unwrap() = Some(ContendedFork {
            x0: clone.x[0] as i64,
            parked,
        });
    }));

    let mut clone = carrick_el1_abi::TrapFrame::default();
    clone.x[8] = 220;
    clone.x[0] = 17;
    harness.call_current(&mut clone, &mut cpu);
    let contended = observed
        .lock()
        .unwrap()
        .take()
        .expect("A's fork crossed for stock while holding its reservation");
    assert!(
        contended.parked,
        "B's clone returned {} while A held its birth reservation instead of \
         waiting for the release",
        contended.x0
    );
    assert!(
        clone.x[0] as i64 > 0,
        "A's fork result {}",
        clone.x[0] as i64
    );

    // A's release woke B. It resumes at its exact SVC with every argument.
    let mut resumed = carrick_el1_abi::TrapFrame::default();
    let woken_on_second = fixture.zone.slot(second.slot).queued() > 0;
    if woken_on_second {
        assert_eq!(
            second.switch_next(fixture, &mut resumed),
            carrick_el1_abi::Action::Served
        );
        assert_eq!(fixture.zone.slot(second.slot).current(), Some(sibling));
        // The rerun forks through vCPU 1's services: hand them the spare
        // loan stock that A's crossing left.
        let spare: Vec<RootGpa> = core::mem::take(
            &mut *harness
                .dispatch_service
                .crossing
                .grant_tables
                .lock()
                .unwrap(),
        );
        *second
            .dispatch_service
            .crossing
            .grant_tables
            .lock()
            .unwrap() = spare;
    } else {
        let current = fixture.zone.slot(slot0).current().unwrap();
        if current != sibling {
            assert!(
                fixture
                    .zone
                    .requeue_preempted(slot0, current, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            loop {
                assert_eq!(
                    harness.switch_next(&mut cpu, &mut resumed),
                    carrick_el1_abi::Action::Served
                );
                let now = fixture.zone.slot(slot0).current().unwrap();
                if now == sibling {
                    break;
                }
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(slot0, now, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            }
        }
    }
    let expected = sibling_clone();
    assert_eq!(resumed.elr, 0x40_0004, "B re-enters its clone SVC");
    assert_eq!(resumed.x[8], 220);
    assert_eq!(resumed.x[0], expected.x[0], "the clone flags survive");
    assert_eq!(resumed.x[1], expected.x[1], "the child stack survives");

    // The rerun SVC forks.
    resumed.elr = 0x40_0008;
    if woken_on_second {
        second.call_current(fixture, &mut resumed);
    } else {
        harness.call_current(&mut resumed, &mut cpu);
    }
    if vfork {
        assert!(
            matches!(
                fixture.zone.record(sibling).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ),
            "the vfork caller returned unsuspended (x0 = {})",
            resumed.x[0] as i64
        );
    } else {
        assert!(
            resumed.x[0] as i64 > 0,
            "B's rerun fork result {}",
            resumed.x[0] as i64
        );
    }
}

#[test]
fn arm_fork_waits_while_sibling_fork_holds_birth_reservation() {
    fork_while_sibling_holds_birth_reservation(false);
}

#[test]
fn arm_vfork_waits_while_sibling_fork_holds_birth_reservation() {
    fork_while_sibling_holds_birth_reservation(true);
}

/// #2028: a process CPU clock encoded with the caller's own tid names the
/// caller's process, even from a non-leader thread (clock_gettime(2); a
/// native Linux 6.12 probe: a worker's `(~gettid() << 3) | 2` reads its
/// group's CPU time, the clock its tgid names, and the leader reading that
/// same worker tid as a process clock gets EINVAL). A native fork child's
/// non-leader sibling reads its process clock by its own tid and by its
/// leader's pid, both distinct from its own thread clock; the leader
/// asking for the sibling's tid as a process clock is EINVAL.
#[test]
fn arm_non_leader_process_clock_by_its_own_tid_reads_its_group() {
    use carrick_guest_arch::{CounterFrequency, CounterTick};

    let mut h = setup_native_owned_ring_birth_before_first_entry();
    let zone = h.env.fixture.zone;
    let counters = carrick_el1_abi::Counters::new();
    let mut gettid = carrick_el1_abi::TrapFrame::default();
    gettid.x[8] = 178;
    h.env.call(
        SlotId::new(1),
        h.target_page,
        h.sibling_control,
        &counters,
        &mut gettid,
        &mut h.sibling_cpu,
    );
    let sibling_tid = gettid.x[0] as u32;
    assert_ne!(sibling_tid, h.target_pid, "the sibling is not the leader");

    // Both threads leave their slots, then the leader runs 30 ms of user
    // time and the sibling 5 ms, so the group's clock differs from either
    // thread's.
    zone.publish_counter_frequency(CounterFrequency::new(
        NonZeroU64::new(1_000_000_000).unwrap(),
    ));
    let leader = zone.record_ref(zone.slot(SlotId::new(0)).current().unwrap());
    let sibling = zone.record_ref(zone.slot(SlotId::new(1)).current().unwrap());
    let base = zone.latest_cpu_tick().raw();
    zone.cpu_leave_slot(SlotId::new(0), CounterTick::new(base));
    zone.cpu_leave_slot(SlotId::new(1), CounterTick::new(base));
    let ns = |record| {
        let ticks = zone.sample_record_cpu_ticks(record, None);
        assert_eq!(ticks.user, 0, "no user time before the charge");
        ticks.system
    };
    let (leader_before, sibling_before) = (ns(leader), ns(sibling));
    zone.cpu_enter_user(SlotId::new(0), Some(leader), CounterTick::new(base));
    zone.cpu_leave_slot(SlotId::new(0), CounterTick::new(base + 30_000_000));
    zone.cpu_enter_user(
        SlotId::new(1),
        Some(sibling),
        CounterTick::new(base + 30_000_000),
    );
    zone.cpu_leave_slot(SlotId::new(1), CounterTick::new(base + 35_000_000));
    let group = 35_000_000 + leader_before + sibling_before;
    let own = 5_000_000 + sibling_before;

    // `~pid << 3 | bits`, as clock_getcpuclockid(3) builds it.
    let dynamic = |pid: u32, bits: u32| u64::from((!pid << 3) | bits);
    let env = h.env;
    let page = h.target_page;
    let gettime = |slot: SlotId,
                   control: &'static ThreadControlSlot,
                   cpu: &mut crate::sched::FakeCpu,
                   clock: u64| {
        let ts = carrick_test_support::GuestUserValue::new([u64::MAX; 2]);
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = carrick_abi::syscall::nr::CLOCK_GETTIME.raw();
        frame.x[0] = clock;
        frame.x[1] = ts.arg();
        let route = env.call(slot, page, control, &counters, &mut frame, cpu);
        assert!(
            matches!(
                route,
                carrick_personality_linux::dispatch::CompletionRoute::Served
                    | carrick_personality_linux::dispatch::CompletionRoute::WithWork
            ),
            "clock_gettime({clock:#x}) was not served in ring: {route:?}"
        );
        (frame.x[0] as i64, ts.get())
    };
    let sibling_slot = SlotId::new(1);
    let (control, cpu) = (h.sibling_control, &mut h.sibling_cpu);
    for (clock, expected) in [
        // The group's clock: by the caller's own tid, its leader's pid, and
        // pid 0, for SCHED, PROF and VIRT (user time only).
        (dynamic(sibling_tid, 0b010), group),
        (dynamic(sibling_tid, 0b000), group),
        (dynamic(sibling_tid, 0b001), 35_000_000),
        (dynamic(h.target_pid, 0b010), group),
        (dynamic(h.target_pid, 0b001), 35_000_000),
        (dynamic(0, 0b010), group),
        // The sibling's own thread clock, by its tid and by tid 0.
        (dynamic(sibling_tid, 0b110), own),
        (dynamic(sibling_tid, 0b101), 5_000_000),
        (dynamic(0, 0b110), own),
    ] {
        assert_eq!(
            gettime(sibling_slot, control, cpu, clock),
            (0, [0, expected]),
            "sibling clock_gettime({clock:#x})"
        );
    }
    // The same non-leader tid names no process for any other thread.
    assert_eq!(
        gettime(
            SlotId::new(0),
            h.leader_control,
            &mut h.leader_cpu,
            dynamic(sibling_tid, 0b010)
        ),
        (-22, [u64::MAX; 2]),
        "leader clock_gettime(sibling tid as a process clock)"
    );
}

/// #2932: a ring-born member of a native fork child enters `SYS_exit` before
/// `exit_group` sets `host_exit_requested` (so `resume_owned_continuation` sees
/// nothing pending), and its leader closes the lifecycle gate in `exit_group(38)`
/// before `serve_exit` runs while a third member keeps `page.live() == 2`.
/// Neither ring-born member has a host thread, so the racing raw exit must
/// retire in ring (`Suspended`, never `HostCustody`) and wake the closing
/// leader for the parent's `wait4`.
#[test]
fn arm_ring_born_member_raw_exit_during_group_close_retires_in_ring() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    let mut h = setup_native_owned_ring_birth_before_first_entry();
    let slot = SlotId::new(3);
    h.env.init_guest_slot(slot);
    let mut born_cpu = crate::sched::FakeCpu::default();
    assert_eq!(
        h.env.switch_in(slot, &mut born_cpu),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(h.env.fixture.zone.slot(slot).current(), Some(h.born_record));
    assert_eq!(h.env.fixture.zone.slot(slot).host_record(), None);
    assert!(h.env.fixture.zone.record(h.born_record).is_native_owned());
    let counters = carrick_el1_abi::Counters::new();

    struct ClosingRaceVenue<F> {
        close_group: core::cell::RefCell<Option<F>>,
        calls: core::cell::Cell<usize>,
    }
    impl<F: FnOnce()> crate::lifecycle::LifecycleVenue for ClosingRaceVenue<F> {
        fn thread<'a>(
            &'a self,
            task: &'a CurrentTask,
        ) -> Option<carrick_personality_linux::thread::LifecycleThread<'a>> {
            let seen = self.calls.get();
            self.calls.set(seen + 1);
            if seen == 1
                && let Some(close) = self.close_group.borrow_mut().take()
            {
                close();
            }
            LoadedVenue.thread(task)
        }
        fn born_slot(
            &self,
            page: &ThreadLifecyclePage,
            entry: carrick_el1_abi::EntryRef,
        ) -> Option<&ThreadControlSlot> {
            LoadedVenue.born_slot(page, entry)
        }
    }

    let record = h.env.fixture.zone.slot(slot).current().unwrap();
    // SAFETY: `slot` exclusively owns `record` while OnCpu.
    let saved_native = unsafe { h.env.fixture.zone.record(record).ctx_mut().native };
    let ttbr0 = born_cpu.ttbr.0;
    let mut raw_exit = carrick_el1_abi::TrapFrame {
        slot: u64::from(slot.raw()),
        esr: 0x15 << 26,
        ..Default::default()
    };
    raw_exit.x[8] = 93;
    raw_exit.x[0] = 0;
    let cache = Box::new(carrick_el1_abi::InotifyNameCache::new());
    let mut born_service = h.env.service(slot);
    let env = h.env;
    let target_page = h.target_page;
    let leader_control = h.leader_control;
    let venue = ClosingRaceVenue {
        close_group: core::cell::RefCell::new(Some(|| {
            // `resume_owned_continuation` and the initial `raw_exit_is_process`
            // check have already observed the open 3-thread group; now the
            // leader on CPU 0 closes the group in `exit_group(38)`.
            let mut exit_group = carrick_el1_abi::TrapFrame::default();
            exit_group.x[8] = 94;
            exit_group.x[0] = 38;
            assert_eq!(
                env.call(
                    SlotId::new(0),
                    target_page,
                    leader_control,
                    &counters,
                    &mut exit_group,
                    &mut h.leader_cpu,
                ),
                CompletionRoute::Suspended
            );
            assert_eq!(
                carrick_el1_abi::Lifecycle::gate(target_page),
                carrick_el1_abi::GateState::Closed
            );
            assert_eq!(carrick_el1_abi::Lifecycle::live(target_page), 2);
        })),
        calls: core::cell::Cell::new(0),
    };
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            &mut raw_exit,
            &counters,
            h.env.tasks,
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: h.env.fixture.zone,
                cpu: &mut born_cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(&venue),
            h.target_page,
            h.born_control,
            Aarch64EntryContext::saved(&after_svc(saved_native)),
            ttbr0,
            &mut born_service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut raw_exit,
            &counters,
            h.env.tasks,
            crate::dispatch::Zone {
                tables: h.env.fixture.zone,
                cpu: &mut born_cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .expect("racing raw exit must dispatch cleanly");
    assert_eq!(
        counters.lifecycle_declines[carrick_el1_abi::LifecycleDecline::ExitGate as usize]
            .load(Ordering::Acquire),
        1
    );
    assert_ne!(
        route,
        CompletionRoute::HostCustody,
        "closing-group raw exit left for an executor with no host task loaded"
    );
    assert_eq!(route, CompletionRoute::Suspended);
    assert_eq!(h.env.fixture.zone.slot(slot).current(), None);
    assert!(
        h.env
            .fixture
            .zone
            .live(h.env.fixture.zone.record_ref(record))
            .is_none()
    );
    assert_eq!(carrick_el1_abi::Lifecycle::live(h.target_page), 1);
    crate::dispatch::native_service_idle(h.env.fixture.zone, slot, &mut born_cpu);

    // The remaining sibling retires through its raw exit too, waking the leader.
    let sibling_slot = SlotId::new(1);
    let sibling_record = h.env.fixture.zone.slot(sibling_slot).current().unwrap();
    let mut sibling_exit = carrick_el1_abi::TrapFrame::default();
    sibling_exit.x[8] = 93;
    sibling_exit.x[0] = 0;
    let sibling_route = h.env.call(
        sibling_slot,
        h.target_page,
        h.sibling_control,
        &counters,
        &mut sibling_exit,
        &mut h.sibling_cpu,
    );
    assert_eq!(sibling_route, CompletionRoute::Suspended);
    assert_eq!(h.env.fixture.zone.slot(sibling_slot).current(), None);
    assert!(
        h.env
            .fixture
            .zone
            .live(h.env.fixture.zone.record_ref(sibling_record))
            .is_none()
    );
    assert_eq!(carrick_el1_abi::Lifecycle::live(h.target_page), 0);
    crate::dispatch::native_service_idle(h.env.fixture.zone, sibling_slot, &mut h.sibling_cpu);

    let woken_on = SlotId::new(1);
    assert_eq!(h.env.fixture.zone.slot(woken_on).queued(), 1);
    settle_boundary(&h.env.tasks[woken_on.index()]);
    let leader_record = h.env.fixture.zone.runnable_head(woken_on).unwrap();
    // SAFETY: the queued leader record retains its saved process context.
    let leader_address = unsafe { *h.env.fixture.zone.record(leader_record).ctx_mut() }
        .address_context()
        .expect("leader address context");
    *h.env.crossing.zone.lock().unwrap() = Some(h.env.fixture.zone);
    *h.env.crossing.child.lock().unwrap() = Some((
        super::super::common_entry::execution_binding(&h.env.tasks[0]),
        leader_address,
    ));
    let mut leader_service = h.env.service(woken_on);
    assert_eq!(
        h.env
            .switch_in_with(woken_on, &mut h.sibling_cpu, &mut leader_service),
        carrick_el1_abi::Action::Idle
    );
    assert_eq!(h.env.fixture.zone.slot(woken_on).current(), None);

    let f = h.env.fixture;
    let root_slot = slot;
    let root_cpu = host_load(
        h.env,
        root_slot,
        f.leader.tid,
        f.leader.generation,
        f.leader.serial,
        f.control,
        1,
    );
    let status = carrick_test_support::GuestUserBuffer::from_value(-1i32);
    let mut root_service = h.env.service(root_slot);
    let reaped = super::super::aarch64_process::with_admitted_process(
        BornInZoneSource {
            zone: f.zone,
            slot: root_slot,
        },
        &h.env.tasks[root_slot.index()],
        Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
        root_cpu.ttbr.0,
        f.page,
        f.control,
        &mut root_service,
        |process| {
            process.wait4(
                ProcessWaitPid::from_syscall_argument(u64::from(h.target_pid)),
                status.va(),
                LinuxWaitOptions::WNOHANG,
                UserVa::new(0),
            )
        },
    )
    .unwrap();
    let LifecycleOutcome::Returned { result, .. } = reaped else {
        panic!("WNOHANG wait4 of an exited group must not park");
    };
    assert_eq!(result.raw(), i64::from(h.target_pid));
    assert_eq!(
        status.get::<i32>(0),
        LinuxWaitStatus::from_wait_encoding(38 << 8).raw()
    );
}

struct TwoVcpuForkFixture {
    harness: ProductionProcessHarness,
    cpu0: crate::sched::FakeCpu,
    second: &'static mut SecondVcpu,
    sibling_tid: u32,
    sibling: RecordId,
    parent_mm: u64,
    parent_index: carrick_sched_core::SpaceIndex,
    _stack: carrick_test_support::GuestUserBuffer,
}

impl TwoVcpuForkFixture {
    fn new() -> Self {
        let mut harness = ProductionProcessHarness::new();
        let fixture = harness.fixture;
        let slot0 = fixture.slot;
        let mut cpu0 = crate::sched::FakeCpu::default();
        let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
        let (sibling_tid, sibling) = harness.spawn_thread(&stack, &mut cpu0);
        let mut frame = carrick_el1_abi::TrapFrame::default();
        if fixture.zone.slot(slot0).current() != Some(harness.parent_record) {
            let current = fixture.zone.slot(slot0).current().unwrap();
            assert!(
                fixture
                    .zone
                    .requeue_preempted(slot0, current, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(
                harness.switch_next(&mut cpu0, &mut frame),
                carrick_el1_abi::Action::Served
            );
        }
        assert_eq!(
            fixture.zone.slot(slot0).current(),
            Some(harness.parent_record)
        );
        let second: &'static mut SecondVcpu = Box::leak(Box::new(SecondVcpu::new(fixture)));
        let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
        second.dispatch_service.words = Some(words);
        second.resume_service.words = Some(words);
        // Transfer spare stock pages to vCPU 1 so sibling's fork can cross for stock.
        let spare: Vec<RootGpa> = core::mem::take(
            &mut *harness
                .dispatch_service
                .crossing
                .grant_tables
                .lock()
                .unwrap(),
        );
        *second
            .dispatch_service
            .crossing
            .grant_tables
            .lock()
            .unwrap() = spare;
        let mut idle = carrick_el1_abi::TrapFrame::default();
        assert_eq!(
            second.switch_next(fixture, &mut idle),
            carrick_el1_abi::Action::Served
        );
        assert_eq!(fixture.zone.slot(second.slot).current(), Some(sibling));
        let parent_mm = fixture.zone.record(harness.parent_record).identity().mm;
        let parent_index = fixture.zone.spaces.find(parent_mm).unwrap();
        Self {
            harness,
            cpu0,
            second,
            sibling_tid,
            sibling,
            parent_mm,
            parent_index,
            _stack: stack,
        }
    }

    fn non_sibling_slot(&self) -> SlotId {
        let fixture = self.harness.fixture;
        if fixture.zone.slot(fixture.slot).current() != Some(self.sibling) {
            fixture.slot
        } else {
            self.second.slot
        }
    }

    fn ordinary_edit_slot0(
        &self,
    ) -> Result<
        carrick_sched_core::SpaceEditor<'static, carrick_sched_core::Aarch64ParkedContext>,
        carrick_sched_core::spaces::EditAdmissionRefusal,
    > {
        let fixture = self.harness.fixture;
        let slot = self.non_sibling_slot();
        let access = crate::sched::object_wait::space_access(fixture.zone, slot);
        fixture.zone.spaces.try_begin_edit_cause(
            self.parent_index,
            self.parent_mm,
            carrick_sched_core::EditorHolder::from_slot(slot),
            access.venue(),
        )
    }

    fn parent_call(&mut self, frame: &mut carrick_el1_abi::TrapFrame) {
        let fixture = self.harness.fixture;
        if fixture.zone.slot(fixture.slot).current() == Some(self.harness.parent_record) {
            self.harness.call_current(frame, &mut self.cpu0);
        } else if fixture.zone.slot(self.second.slot).current() == Some(self.harness.parent_record)
        {
            self.second.call_current(fixture, frame);
        } else {
            panic!("parent_record is not currently running on either vCPU");
        }
    }

    fn editor_queue_epoch(&self) -> u64 {
        let fixture = self.harness.fixture;
        let view = crate::mm_portal::test_support::nodes(fixture.region);
        let portal = crate::mm_portal::MmPortal::new(
            NonZeroU64::MIN,
            fixture.region.table(),
            &fixture.zone.spaces,
            &view,
        )
        .with_zone(fixture.zone)
        .unwrap();
        let handle = portal
            .admitted_handle(
                carrick_el1_abi::ReservationMm::new(self.parent_mm).unwrap(),
                0,
            )
            .unwrap();
        let notifications = fixture
            .zone
            .space_entry(NonZeroU64::new(self.parent_mm).unwrap())
            .unwrap()
            .notifications(handle.incarnation())
            .unwrap();
        let key =
            notifications.key(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
        fixture.zone.object_queue_census(key.index()).unwrap().epoch
    }

    fn fork_frame() -> carrick_el1_abi::TrapFrame {
        let mut clone = carrick_el1_abi::TrapFrame::default();
        clone.x[8] = 220;
        clone.x[0] = 17; // SIGCHLD
        clone.elr = 0x40_0008;
        clone
    }

    /// Issue sibling's `clone(SIGCHLD)` on vCPU 1 while saving its trapped SVC
    /// frame just as the EL1 vector does.
    fn sibling_call_fork(&mut self) -> carrick_el1_abi::TrapFrame {
        let fixture = self.harness.fixture;
        let mut clone = Self::fork_frame();
        // SAFETY: `sibling` is currently running on `second.slot`.
        let words = unsafe { fixture.zone.record(self.sibling).ctx_mut() };
        crate::sched::ThreadCpu::save(&mut self.second.cpu, &clone, words);
        self.second.call_current(fixture, &mut clone);
        clone
    }

    /// Resume the woken sibling onto whichever vCPU received its wake and
    /// return `(on_second, resumed_frame)`.
    fn switch_in_sibling(&mut self) -> (bool, carrick_el1_abi::TrapFrame) {
        let fixture = self.harness.fixture;
        let slot0 = fixture.slot;
        let mut resumed = carrick_el1_abi::TrapFrame::default();
        if fixture.zone.slot(self.second.slot).current() == Some(self.sibling) {
            return (true, resumed);
        }
        if fixture.zone.slot(self.second.slot).queued() > 0 {
            if let Some(cur) = fixture.zone.slot(self.second.slot).current() {
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(
                            self.second.slot,
                            cur,
                            &carrick_sched_core::OwedPasses::new()
                        )
                        .is_queued()
                );
            }
            for _ in 0..8 {
                assert_eq!(
                    self.second.switch_next(fixture, &mut resumed),
                    carrick_el1_abi::Action::Served
                );
                let now = fixture.zone.slot(self.second.slot).current().unwrap();
                if now == self.sibling {
                    return (true, resumed);
                }
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(
                            self.second.slot,
                            now,
                            &carrick_sched_core::OwedPasses::new()
                        )
                        .is_queued()
                );
            }
            panic!(
                "sibling {:?} not found on second.slot (claim={:?})",
                self.sibling,
                fixture.zone.record(self.sibling).claim()
            );
        }
        if fixture.zone.slot(slot0).current() != Some(self.sibling) {
            if let Some(current) = fixture.zone.slot(slot0).current() {
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(slot0, current, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            }
            let mut found = false;
            for _ in 0..8 {
                let action = self.harness.switch_next(&mut self.cpu0, &mut resumed);
                assert_eq!(
                    action,
                    carrick_el1_abi::Action::Served,
                    "slot0 idle while looking for sibling {:?} (claim={:?}, slot0_q={}, slot1_q={})",
                    self.sibling,
                    fixture.zone.record(self.sibling).claim(),
                    fixture.zone.slot(slot0).queued(),
                    fixture.zone.slot(self.second.slot).queued(),
                );
                let now = fixture.zone.slot(slot0).current().unwrap();
                if now == self.sibling {
                    found = true;
                    break;
                }
                assert!(
                    fixture
                        .zone
                        .requeue_preempted(slot0, now, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            }
            assert!(
                found,
                "sibling {:?} not found on slot0 after 8 switches (claim={:?}, slot0_cur={:?}, slot0_q={}, slot1_cur={:?}, slot1_q={})",
                self.sibling,
                fixture.zone.record(self.sibling).claim(),
                fixture.zone.slot(slot0).current(),
                fixture.zone.slot(slot0).queued(),
                fixture.zone.slot(self.second.slot).current(),
                fixture.zone.slot(self.second.slot).queued(),
            );
        }
        // If sibling woke on slot 0, hand spare stock pages to slot 0's service.
        let spare: Vec<RootGpa> = core::mem::take(
            &mut *self
                .second
                .dispatch_service
                .crossing
                .grant_tables
                .lock()
                .unwrap(),
        );
        if !spare.is_empty() {
            *self
                .harness
                .dispatch_service
                .crossing
                .grant_tables
                .lock()
                .unwrap() = spare;
        }
        (false, resumed)
    }

    fn rerun_sibling(&mut self, on_second: bool, frame: &mut carrick_el1_abi::TrapFrame) {
        let fixture = self.harness.fixture;
        frame.elr = 0x40_0008;
        if on_second {
            self.second.call_current(fixture, frame);
        } else {
            self.harness.call_current(frame, &mut self.cpu0);
        }
    }

    fn settle_sibling_carrier_work(&mut self, on_second: bool) {
        let fixture = self.harness.fixture;
        let slot = if on_second {
            self.second.slot
        } else {
            fixture.slot
        };
        let task = if on_second {
            self.second.task
        } else {
            self.harness.task
        };
        let reference = fixture.zone.record_ref(self.sibling);
        let identity = fixture.zone.record(self.sibling).identity();
        // SAFETY: native owner retains the sibling's control slot.
        let sibling_control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        let notice = task
            .service_notice
            .take()
            .expect("readable service notice")
            .expect("parked sibling must have published a CarrierDemand::Work notice");
        assert_eq!(notice.record, reference);
        let key =
            carrick_sched_core::object_wait::ObjectWaitKey::native_service(reference).unwrap();
        let complete: &dyn Fn(
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Aarch64ParkedContext>,
        ) = &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned);
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, complete)
            .unwrap();
        // SAFETY: test owns this exact announced service notice.
        let ticket = unsafe {
            carrick_core_abi::service::ServiceCell::claim_notice(
                &sibling_control.service,
                notice,
                NonZeroU64::MIN,
                identity,
            )
        }
        .unwrap();
        drop(queue);
        ticket
            .complete(
                carrick_core_abi::service::CarrierWorkReply::Delivered
                    .supplied_for(carrick_core_abi::service::CarrierDemand::Work)
                    .unwrap(),
            )
            .unwrap_or_else(|_| panic!("complete carrier work ticket"));
        fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, complete)
            .unwrap()
            .notify_object(slot, &mut Default::default())
            .unwrap();
    }

    /// Park `sibling` on `Gate` with its fork-intent marker set and no running
    /// editor holder (`active_editor == None`, `has_fork_intent == true`).
    fn park_sibling_on_gate_with_marked_intent(&mut self) {
        let fixture = self.harness.fixture;
        let held = self
            .ordinary_edit_slot0()
            .expect("vCPU 0 acquires ordinary editor");
        let _ = self.sibling_call_fork();
        assert!(fixture.zone.spaces.has_fork_intent(self.parent_index));
        assert!(matches!(
            fixture.zone.record(self.sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        drop(held);

        // Switch sibling in FIRST while Gate is open (a thread cannot be
        // newly switched into an MM whose host pause Gate is raised), ensure
        // `parent_record` is also running on the other vCPU while Gate is open,
        // THEN raise Gate right before sibling's rerun enters `fork_answer`.
        let (on_second, mut resumed) = self.switch_in_sibling();
        if !on_second && fixture.zone.slot(self.second.slot).current().is_none() {
            let mut parent_frame = carrick_el1_abi::TrapFrame::default();
            assert_eq!(
                self.second.switch_next(fixture, &mut parent_frame),
                carrick_el1_abi::Action::Served
            );
            assert_eq!(
                fixture.zone.slot(self.second.slot).current(),
                Some(self.harness.parent_record)
            );
        }
        let _excluded = fixture
            .zone
            .spaces
            .raise_and_wait_for_editor(self.parent_index, || {
                panic!("host gate raise must never spin on fork intent")
            });

        self.rerun_sibling(on_second, &mut resumed);
        assert!(matches!(
            fixture.zone.record(self.sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        assert!(
            fixture.zone.spaces.has_fork_intent(self.parent_index),
            "Gate park must keep fork intent"
        );
        assert_eq!(fixture.zone.spaces.active_editor(self.parent_index), None);
    }
}

/// Witness 3 (#3633, Binding Amendment 1): two-live-vCPU production witness
/// with NO `inject_editor_busy_once`. vCPU 0 holds a real ordinary in-ring
/// editor on the shared MM; vCPU 1 calls `fork_answer` via `call_current`,
/// marks intent, refuses & parks; vCPU 0 releases and publishes the release;
/// a subsequent ordinary editor on vCPU 0 DEFERS to the intent (both before
/// rerun and during the fork's stock-loan crossing); vCPU 1 wins its probe,
/// publishes the child, clears the whole editor word to zero & publishes
/// `Editor`; vCPU 0's deferred ordinary editor then completes.
#[test]
fn arm_two_vcpu_fork_intent_handoff_beats_ordinary_editors() {
    let mut env = TwoVcpuForkFixture::new();
    let fixture = env.harness.fixture;

    // 1. vCPU 0 holds a real ordinary editor on the shared parent MM.
    let ordinary = env
        .ordinary_edit_slot0()
        .expect("vCPU 0 acquires initial ordinary editor");
    assert_eq!(
        fixture.zone.spaces.active_editor(env.parent_index),
        Some(carrick_sched_core::EditorHolder::from_slot(fixture.slot))
    );

    // 2. vCPU 1 runs production `fork_answer` while vCPU 0 holds the editor.
    let _ = env.sibling_call_fork();
    assert!(
        fixture.zone.spaces.has_fork_intent(env.parent_index),
        "contended fork must mark intent on SpaceEntry::active_editor"
    );
    assert!(
        matches!(
            fixture.zone.record(env.sibling).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ),
        "contended fork must park on Editor"
    );

    // 3. vCPU 0 releases its editor: publishes Editor wake, clears holder, keeps intent.
    let epoch_before_release = env.editor_queue_epoch();
    drop(ordinary);
    assert!(
        env.editor_queue_epoch() > epoch_before_release,
        "releasing ordinary editor must publish Editor notification"
    );
    assert_eq!(fixture.zone.spaces.active_editor(env.parent_index), None);
    assert!(
        fixture.zone.spaces.has_fork_intent(env.parent_index),
        "releasing ordinary editor must preserve the fork-intent marker"
    );

    // 4. Subsequent ordinary editor on vCPU 0 MUST DEFER to the set fork intent.
    assert_eq!(
        env.ordinary_edit_slot0().err(),
        Some(carrick_sched_core::spaces::EditAdmissionRefusal::Editor),
        "ordinary editor must defer to marked fork intent (red under NoMarker mutant)"
    );

    // 5. Fork resumes, crosses for stock (ordinary editor STILL defers during
    //    the stock-loan crossing!), wins its probe, publishes child, and
    //    atomically clears the whole editor word to zero + publishes Editor.
    let (on_second, mut resumed) = env.switch_in_sibling();
    let crossing_deferred = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let crossing_deferred_hook = Arc::clone(&crossing_deferred);
    let parent_index = env.parent_index;
    let parent_mm = env.parent_mm;
    let other_slot = if on_second {
        fixture.slot
    } else {
        env.second.slot
    };
    let fixture_address = core::ptr::from_ref(fixture) as usize;
    let hook = Box::new(move || {
        // SAFETY: the harness leaks `fixture` for the life of the test and
        // invokes `on_loan` synchronously on the test thread.
        let fixture: &'static Fixture = unsafe { &*(fixture_address as *const Fixture) };
        let access = crate::sched::object_wait::space_access(fixture.zone, other_slot);
        let refused = fixture
            .zone
            .spaces
            .try_begin_edit_cause(
                parent_index,
                parent_mm,
                carrick_sched_core::EditorHolder::from_slot(other_slot),
                access.venue(),
            )
            .err();
        assert_eq!(
            refused,
            Some(carrick_sched_core::spaces::EditAdmissionRefusal::Editor),
            "ordinary editor must continue deferring while marked fork crosses for stock"
        );
        crossing_deferred_hook.store(true, Ordering::SeqCst);
    });
    if on_second {
        *env.second.dispatch_service.crossing.on_loan.lock().unwrap() = Some(hook);
    } else {
        *env.harness
            .dispatch_service
            .crossing
            .on_loan
            .lock()
            .unwrap() = Some(hook);
    }

    let epoch_before_publish = env.editor_queue_epoch();
    env.rerun_sibling(on_second, &mut resumed);
    assert!(
        resumed.x[0] as i64 > 0,
        "fork rerun must publish child, got {}",
        resumed.x[0] as i64
    );
    assert!(
        crossing_deferred.load(Ordering::SeqCst),
        "on_loan hook must have witnessed ordinary-editor deferral during stock crossing"
    );
    assert!(
        fixture.zone.spaces.is_editor_word_clear(env.parent_index),
        "publish must clear both holder and fork-intent marker to wholly zero"
    );
    assert!(
        env.editor_queue_epoch() > epoch_before_publish,
        "publish release must publish Editor notification to wake deferred ordinary editors"
    );

    // 6. Deferred ordinary editor on vCPU 0 now succeeds cleanly.
    let completed = env
        .ordinary_edit_slot0()
        .expect("deferred ordinary editor must succeed after fork publishes and clears intent");
    drop(completed);
    assert!(fixture.zone.spaces.is_editor_word_clear(env.parent_index));
}

/// Witness 6 (#3633): kept waits (`Gate` and `RebaseOutgrewLoan` / parent-changed
/// carrier-work park) keep the fork-intent marker across the park so ordinary
/// editors keep deferring, and never depend on any deferring editor to settle.
#[test]
fn arm_fork_intent_kept_across_gate_and_parent_changed_carrier_work() {
    // Part A: Gate wait keeps intent while ordinary editors defer.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;
        env.park_sibling_on_gate_with_marked_intent();

        // Host lowers Gate: sibling wakes, intent stays set, ordinary editor still defers.
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot).lower(env.parent_index);
        assert!(fixture.zone.spaces.has_fork_intent(env.parent_index));
        assert_eq!(
            env.ordinary_edit_slot0().err(),
            Some(carrick_sched_core::spaces::EditAdmissionRefusal::Editor),
            "ordinary editor must defer after Gate lowers while fork wakes"
        );

        let (on_second, mut resumed) = env.switch_in_sibling();
        env.rerun_sibling(on_second, &mut resumed);
        assert!(resumed.x[0] as i64 > 0, "fork after Gate must publish");
        assert!(fixture.zone.spaces.is_editor_word_clear(env.parent_index));
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after Gate fork completes"),
        );
    }

    // Part B: ParentChanged / RebaseOutgrewLoan carrier-work park keeps intent.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;
        let parent_index = env.parent_index;
        let parent_mm = carrick_el1_abi::ReservationMm::new(env.parent_mm).unwrap();
        let mutated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mutated_hook = Arc::clone(&mutated);
        let fixture_address = core::ptr::from_ref(fixture) as usize;

        // During the first fork's stock crossing, add a fresh reservation mapping
        // to the parent root so the moved parent outgrows the initial census loan
        // (`RebaseOutgrewLoan`), forcing the fork to mark intent under its held
        // editor and take the carrier-work rerun path with intent kept.
        *env.second.dispatch_service.crossing.on_loan.lock().unwrap() = Some(Box::new(move || {
            if mutated_hook.swap(true, Ordering::SeqCst) {
                return;
            }
            // SAFETY: the harness leaks `fixture` for the life of the test and
            // invokes `on_loan` synchronously on the test thread.
            let fixture: &'static Fixture = unsafe { &*(fixture_address as *const Fixture) };
            let view = crate::mm_portal::test_support::nodes(fixture.region);
            let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
            let venue = carrick_el1::memory::reservations::RootReleaseVenue::new(
                fixture.region.table(),
                access.venue().unwrap(),
            )
            .unwrap();
            let mut root = venue
                .lock_resolved(
                    parent_index.index(),
                    parent_mm,
                    &view,
                    &carrick_el1::memory::reservations::NoRootWait,
                )
                .unwrap();
            let _ = root.next_transfer_sequence().unwrap();
            root.insert_opaque_backed(
                carrick_el1_abi::ReservationRange::new(0x9000_0000, 0x9000_1000).unwrap(),
                carrick_el1_abi::ReservationProtection::READ_WRITE,
                carrick_el1_abi::ReservationNodeFlags::ANONYMOUS_PRIVATE,
                None,
            )
            .unwrap();
        }));

        let _ = env.sibling_call_fork();
        assert!(mutated.load(Ordering::SeqCst));
        assert!(
            fixture.zone.spaces.has_fork_intent(env.parent_index),
            "RebaseOutgrewLoan must mark and keep fork intent across carrier-work rerun"
        );
        assert_eq!(
            env.ordinary_edit_slot0().err(),
            Some(carrick_sched_core::spaces::EditAdmissionRefusal::Editor),
            "ordinary editor must defer while fork reruns after RebaseOutgrewLoan"
        );

        // Settle the carrier-work service notice that `RebaseOutgrewLoan`
        // published on `second.task` so sibling wakes to rerun from a fresh census.
        env.settle_sibling_carrier_work(true);

        // Sibling was woken by carrier-work settlement; resume and complete the fork.
        let (on_second, mut resumed) = env.switch_in_sibling();
        env.rerun_sibling(on_second, &mut resumed);
        assert!(
            resumed.x[0] as i64 > 0,
            "fork rerun after RebaseOutgrewLoan must publish, got {}",
            resumed.x[0] as i64
        );
        assert!(fixture.zone.spaces.is_editor_word_clear(env.parent_index));
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after RebaseOutgrewLoan fork completes"),
        );
    }
}

/// Witness 7 (#3633): a marked fork encountering a real `MmError::Wait(PendingEdit)`
/// refusal through production `fork_answer` (a wait outside `{Editor, Gate,
/// ParentChanged/RebaseOutgrewLoan}`) MUST give up its intent marker and
/// publish `Editor` before parking on `PendingEdit`, so an ordinary editor can
/// enter without deadlocking and the fork wakes directly from `PendingEdit`
/// publication (no carrier-work settlement) and completes once `PendingEdit`
/// clears.
#[test]
fn arm_fork_intent_given_up_before_pending_edit_wait() {
    let mut env = TwoVcpuForkFixture::new();
    let fixture = env.harness.fixture;
    let parent_index = env.parent_index;
    let parent_mm = carrick_el1_abi::ReservationMm::new(env.parent_mm).unwrap();

    // 1. Mark fork intent by contending once against vCPU 0's ordinary editor.
    let held = env.ordinary_edit_slot0().unwrap();
    let _ = env.sibling_call_fork();
    assert!(fixture.zone.spaces.has_fork_intent(parent_index));
    drop(held);

    // 2. Switch the sibling back in, then install an `on_loan` hook that opens
    //    a pending host `brk` proposal on the parent root during the fork's
    //    stock crossing (after `prepare_mm`'s pre-loan census sees
    //    `root.fork_ready() == true`, before `run_owner_fork_prepare` runs).
    //    That drives a real `MmError::Wait(PendingEdit)` refusal from
    //    `run_owner_fork_prepare` into production `fork_answer`.
    let (on_second, mut resumed) = env.switch_in_sibling();
    let pending_slot = Arc::new(std::sync::Mutex::new(None));
    let pending_hook = Arc::clone(&pending_slot);
    let fixture_address = core::ptr::from_ref(fixture) as usize;
    let on_loan_target = if on_second {
        &env.second.dispatch_service.crossing.on_loan
    } else {
        &env.harness.dispatch_service.crossing.on_loan
    };
    *on_loan_target.lock().unwrap() = Some(Box::new(move || {
        let mut slot = pending_hook.lock().unwrap();
        if slot.is_some() {
            return;
        }
        // SAFETY: the harness leaks `fixture` for the life of the test and
        // invokes `on_loan` synchronously on the test thread.
        let fixture: &'static Fixture = unsafe { &*(fixture_address as *const Fixture) };
        assert!(
            fixture.zone.spaces.has_fork_intent(parent_index),
            "fork must still hold its intent across the stock crossing before PendingEdit"
        );
        let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
        let view = crate::mm_portal::test_support::nodes(fixture.region);
        let venue = carrick_el1::memory::reservations::RootReleaseVenue::new(
            fixture.region.table(),
            access.venue().unwrap(),
        )
        .unwrap();
        let mut root = venue
            .lock_resolved(
                parent_index.index(),
                parent_mm,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        root.begin_host_proposal().unwrap();
        let carrick_el1::memory::reservations::Decision::Work(work) = root.brk(0x20_0000).unwrap()
        else {
            panic!("expected pending brk work");
        };
        *slot = Some(work);
    }));

    // 3. Sibling reruns: `run_owner_fork_prepare` observes `!root.fork_ready()`
    //    and returns `MmError::Wait(PendingEdit)` to `fork_answer`, which MUST
    //    give up fork intent & publish `Editor` before parking on `PendingEdit`.
    let epoch_before = env.editor_queue_epoch();
    env.rerun_sibling(on_second, &mut resumed);
    let pending =
        pending_slot.lock().unwrap().take().expect(
            "on_loan must have planted the pending host brk proposal during stock crossing",
        );
    assert!(matches!(
        fixture.zone.record(env.sibling).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    let task = if on_second {
        env.second.task
    } else {
        env.harness.task
    };
    assert!(
        task.service_notice
            .take()
            .expect("readable service notice")
            .is_none(),
        "MmError::Wait(PendingEdit) must park on PendingEdit, not publish CarrierDemand::Work"
    );
    assert!(
        fixture.zone.spaces.is_editor_word_clear(parent_index),
        "PendingEdit wait must give up fork intent before parking (red under PendingEdit -> Keep)"
    );
    assert!(
        env.editor_queue_epoch() > epoch_before,
        "giving up intent before PendingEdit must publish Editor to wake waiting ordinary editors"
    );

    // 4. Ordinary editor on vCPU 0 is immediately admitted while sibling waits on PendingEdit.
    let editor = env
        .ordinary_edit_slot0()
        .expect("ordinary editor must not deadlock behind a PendingEdit waiter");
    drop(editor);

    // 5. Complete the pending proposal on parent root and publish `PendingEdit`:
    //    wakes sibling directly from the `PendingEdit` wait queue (no carrier-work
    //    settlement) and the fork succeeds.
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let view = crate::mm_portal::test_support::nodes(fixture.region);
    {
        let venue = carrick_el1::memory::reservations::RootReleaseVenue::new(
            fixture.region.table(),
            access.venue().unwrap(),
        )
        .unwrap();
        let mut root = venue
            .lock_resolved(
                parent_index.index(),
                parent_mm,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        // SAFETY: fixture completes the test brk proposal cleanly.
        root.complete(unsafe {
            carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                pending,
                carrick_el1_abi::ReservationBackingReceipt {
                    receipt: 1,
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
            .unwrap()
        })
        .unwrap();
        let incarnation = root.incarnation();
        drop(root);
        let notifications = fixture
            .zone
            .space_entry(NonZeroU64::new(env.parent_mm).unwrap())
            .unwrap()
            .notifications(NonZeroU64::new(incarnation.raw()).unwrap())
            .unwrap();
        access.venue().unwrap().publish(
            notifications
                .reserve(carrick_sched_core::spaces::notification::SpaceWaitCause::PendingEdit),
        );
    }
    assert!(
        matches!(
            fixture.zone.record(env.sibling).claim(),
            carrick_sched_core::Claim::Queued { .. }
        ),
        "publishing SpaceWaitCause::PendingEdit must directly wake the parked fork (not carrier work), got {:?}",
        fixture.zone.record(env.sibling).claim()
    );
    let (on_second, mut resumed) = env.switch_in_sibling();
    env.rerun_sibling(on_second, &mut resumed);
    assert!(
        resumed.x[0] as i64 > 0,
        "fork after PendingEdit completion must succeed, got {}",
        resumed.x[0] as i64
    );
    assert!(fixture.zone.spaces.is_editor_word_clear(parent_index));
}

/// Witness 8 (#3633, Binding Amendment 2): every exit path of a marked forker
/// clears `SpaceEntry::active_editor` wholly to zero and wakes waiting ordinary
/// editors (no reclaim path, no leaked marker):
/// 1. Fatal signal (`SIGKILL`) to the parked forker
/// 2. Sibling `exit_group`
/// 3. `ENOMEM` from stock loan failure on rerun
/// 4. Non-fatal caught signal (`SIGUSR1`) delivered on wake whose handler never returns
///
/// (Sibling `execve` is covered for both ARM and x86 in
/// `native_process_runtime::host_test_support::sibling_execve_clears_parked_fork_intent_*`.)
#[test]
fn arm_fork_intent_cleared_on_every_exit_path() {
    // Exit 1: Fatal SIGKILL to parked marked forker.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;
        env.park_sibling_on_gate_with_marked_intent();
        let epoch_before = env.editor_queue_epoch();

        let mut kill = carrick_el1_abi::TrapFrame::default();
        kill.x[8] = 129; // SYS_kill
        kill.x[0] = u64::from(env.harness._parent_pid);
        kill.x[1] = 9; // SIGKILL
        env.parent_call(&mut kill);

        assert!(
            fixture.zone.spaces.is_editor_word_clear(env.parent_index),
            "SIGKILL exit must leave active_editor wholly zero"
        );
        assert!(env.editor_queue_epoch() > epoch_before);
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot).lower(env.parent_index);
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after SIGKILL cleared fork intent"),
        );
    }

    // Exit 2: Sibling `exit_group`.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;
        env.park_sibling_on_gate_with_marked_intent();
        let epoch_before = env.editor_queue_epoch();

        let mut exit_group = carrick_el1_abi::TrapFrame::default();
        exit_group.x[8] = 94; // SYS_exit_group
        exit_group.x[0] = 0;
        env.parent_call(&mut exit_group);

        assert!(
            fixture.zone.spaces.is_editor_word_clear(env.parent_index),
            "sibling exit_group must leave active_editor wholly zero"
        );
        assert!(env.editor_queue_epoch() > epoch_before);
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot).lower(env.parent_index);
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after exit_group cleared fork intent"),
        );
    }

    // Exit 3: `ENOMEM` from stock loan failure on rerun.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;
        env.park_sibling_on_gate_with_marked_intent();
        // Force stock loan reservation to return NoMemory (-ENOMEM) on rerun.
        *env.second
            .dispatch_service
            .crossing
            .refuse_reserve
            .lock()
            .unwrap() = Some(carrick_el1_abi::ForkStockRefusal::NoMemory);
        *env.harness
            .dispatch_service
            .crossing
            .refuse_reserve
            .lock()
            .unwrap() = Some(carrick_el1_abi::ForkStockRefusal::NoMemory);
        let epoch_before = env.editor_queue_epoch();
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot).lower(env.parent_index);

        let (on_second, mut resumed) = env.switch_in_sibling();
        env.rerun_sibling(on_second, &mut resumed);
        assert_eq!(
            resumed.x[0] as i64, -12,
            "NoMemory stock loan refusal must return -ENOMEM"
        );
        assert!(
            fixture.zone.spaces.is_editor_word_clear(env.parent_index),
            "ENOMEM fork return must leave active_editor wholly zero"
        );
        assert!(env.editor_queue_epoch() > epoch_before);
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after ENOMEM cleared fork intent"),
        );
    }

    // Exit 4: Non-fatal caught signal (`SIGUSR1`) delivered on wake whose
    // handler never returns to rerun `clone`.
    {
        let mut env = TwoVcpuForkFixture::new();
        let fixture = env.harness.fixture;

        // Install a user SIGUSR1 handler (`rt_sigaction`, sa_handler = 0x55_0000).
        const HANDLER_PC: u64 = 0x55_0000;
        let action_buf = carrick_test_support::GuestUserBuffer::from_values(&[
            HANDLER_PC,
            0x0400_0000,
            0x56_0000,
            0,
        ]);
        let mut sa = carrick_el1_abi::TrapFrame::default();
        sa.x[8] = 134; // SYS_rt_sigaction
        sa.x[0] = 10; // SIGUSR1
        sa.x[1] = action_buf.arg();
        sa.x[2] = 0;
        sa.x[3] = 8;
        env.harness.call_current(&mut sa, &mut env.cpu0);
        assert_eq!(sa.x[0], 0, "install SIGUSR1 handler");

        env.park_sibling_on_gate_with_marked_intent();

        // Send SIGUSR1 specifically to the parked forking sibling (`tgkill`),
        // then lower Gate so sibling wakes and receives the signal frame
        // instead of rerunning `clone`.
        let epoch_before = env.editor_queue_epoch();
        let mut tgkill = carrick_el1_abi::TrapFrame::default();
        tgkill.x[8] = 131; // SYS_tgkill
        tgkill.x[0] = u64::from(env.harness._parent_pid);
        tgkill.x[1] = u64::from(env.sibling_tid);
        tgkill.x[2] = 10; // SIGUSR1
        env.parent_call(&mut tgkill);
        assert_eq!(tgkill.x[0], 0, "tgkill(sibling, SIGUSR1)");

        crate::sched::object_wait::space_access(fixture.zone, fixture.slot).lower(env.parent_index);
        let (on_second, mut resumed) = env.switch_in_sibling();
        // Run the production ARM user-return signal checkpoint before EL0
        // re-executes the `clone` SVC: `prepare_signal_frame` must clear the
        // retained fork intent and publish `Editor` before redirecting to the
        // SIGUSR1 handler (which never returns).
        let sig_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
        let slot = if on_second {
            env.second.slot
        } else {
            fixture.slot
        };
        let task = if on_second {
            env.second.task
        } else {
            env.harness.task
        };
        let identity = fixture.zone.record(env.sibling).identity();
        // SAFETY: native owner retains the sibling's lifecycle page and control slot.
        let sibling_page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
        let sibling_control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        // SAFETY: `sibling` is currently running on `slot`.
        let saved = unsafe { *fixture.zone.record(env.sibling).ctx_mut() };
        let ttbr0 = saved
            .address_context()
            .expect("sibling address context")
            .root
            .address()
            .raw();
        let mut delivered = 0usize;
        let service = if on_second {
            &mut env.second.dispatch_service
        } else {
            &mut env.harness.dispatch_service
        };
        let sig_action = super::super::dispatch::arm_signal_user_return_entry(
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            task,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            sibling_page,
            sibling_control,
            (resumed.esr, resumed.x[0]),
            true,
            service,
            |process| {
                super::super::arm_signal::deliver_on_user_return_at(
                    task,
                    sibling_control,
                    process,
                    &mut resumed,
                    |_, _| {
                        delivered += 1;
                        sig_stack.va_at(sig_stack.len())
                    },
                )
            },
        );
        assert_eq!(sig_action, Ok(carrick_el1_abi::Action::Served));
        assert_eq!(
            delivered, 1,
            "SIGUSR1 must be delivered at user-return checkpoint"
        );
        assert_eq!(
            resumed.elr, HANDLER_PC,
            "signal frame must redirect sibling to its SIGUSR1 handler (never returning to clone)"
        );
        assert!(
            fixture.zone.spaces.is_editor_word_clear(env.parent_index),
            "prepare_signal_frame must clear fork intent before entering handler"
        );
        assert!(env.editor_queue_epoch() > epoch_before);
        drop(
            env.ordinary_edit_slot0()
                .expect("ordinary editor admitted after signal-frame delivery cleared fork intent"),
        );
    }
}
