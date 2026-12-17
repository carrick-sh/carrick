#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrick_el1_abi::{
    Aarch64ParkedContext, CurrentTask, GIC_KICK_INTID, GIC_RESCHED_INTID, GIC_VTIMER_INTID, SlotId,
    ThreadCtx, ThreadIdentity, ZoneTables,
};

extern crate std;

use crate::sched::*;
use carrick_el1_abi::TrapFrame;
use carrick_el1_abi::{
    Claim, Counters, DelegatedFile, DelegatedInotify, DelegatedOpenFile, El1TaskId, FdMapSlot,
    Handback, InotifyNameCache, RecordId,
};
use carrick_sched_core::LockWait;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use std::boxed::Box;

#[test]
fn host_futex_fixture_accepts_aligned_pointers_outside_guest_va_range() {
    use carrick_core::user_copy::CopyOutcome;

    let host_pointer = UserVa::new(0xffff_0000_0000_0000);
    assert!(matches!(
        super::futex_word_refusal(host_pointer),
        CopyOutcome::NotYet(_)
    ));
    assert_eq!(
        super::futex_word_refusal(UserVa::new(host_pointer.raw() + 1)),
        CopyOutcome::Fault
    );
}

const MM: u64 = 7;
const SLOT: SlotId = SlotId::new(3);

struct HostWait;

impl LockWait<Aarch64ParkedContext> for HostWait {
    fn wait(&self, _attempt: u32) -> bool {
        core::hint::spin_loop();
        true
    }
}

fn zone() -> carrick_zeroed_pages::ZeroedBox<ZoneTables> {
    // SAFETY: all-zero is the valid empty zone.
    unsafe { carrick_zeroed_pages::ZeroedBox::<ZoneTables>::new_zeroed() }
}

fn identity(tid: u64) -> ThreadIdentity {
    ThreadIdentity {
        tid,
        serial: tid + 1000,
        mm: MM,
        file_table: 5,
        generation: 1,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    }
}

/// What the host publishes when it loads a thread of `mm` on `slot`: the
/// slot's scheduling facts and its occupancy word (the executor installs the
/// loaded task's address space before it runs the vCPU).
fn host_publish(zone: &ZoneTables, slot: SlotId, mm: u64, cpu: Option<u32>, affinity: u64) {
    // The executor that loads it drives the slot (one executor per slot).
    zone.drive(
        slot,
        u64::from(slot.raw()) + 1,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.publish_slot(
        slot,
        mm,
        cpu,
        affinity,
        &carrick_sched_core::OwedPasses::new(),
    );
    let here = carrick_sched_core::ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    if mm != 0 {
        assert!(zone.occupancy.replace(here, 0, mm));
    }
}

fn counters() -> &'static Counters {
    Box::leak(Box::new(Counters::default()))
}

/// Serve a futex syscall on `slot` the way the dispatcher does.
fn serve_on(
    slot: SlotId,
    frame: &mut TrapFrame,
    task: &CurrentTask,
    zone: &ZoneTables,
    cpu: &mut FakeCpu,
    counters: &Counters,
) -> Option<Served> {
    // The host publishes the loaded thread's address space on the slot at
    // every load; EL1 places woken threads by it.
    if zone.slot(slot).mm() == 0 {
        host_publish(zone, slot, task.mm.key.load(Ordering::Relaxed), None, 0);
    }
    let mut sched = Sched {
        handoff: None,
        zone,
        slot,
        task,
        cpu,
        user: &HardwareUserWord,
        counters,
    };
    let served = sched.serve_futex(frame);
    // The entry runs the switch a park owed it (#3093).
    crate::dispatch::run_owed_switch(&mut sched, frame, served == Some(Served::Idle)).or(served)
}

fn serve(
    frame: &mut TrapFrame,
    task: &CurrentTask,
    zone: &ZoneTables,
    cpu: &mut FakeCpu,
) -> Option<Served> {
    serve_on(SLOT, frame, task, zone, cpu, counters())
}

const RETURNED: Option<Served> = Some(Served::Returned { switched: false });
const SWITCHED: Option<Served> = Some(Served::Returned { switched: true });

/// The slot's task record naming the host-loaded thread `tid`.
fn task_for(tid: u64) -> CurrentTask {
    let task = CurrentTask::new();
    task.set(
        El1TaskId::from_linux_tid(tid as i32),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    task.mm.key.store(MM, Ordering::Relaxed);
    task.mm
        .thread_generation
        .store(tid + 1000, Ordering::Relaxed);
    task
}

/// Park `tid` the way the host parks a forwarded wait: context first, then
/// queue and publish under the bucket lock.
fn host_park(zone: &ZoneTables, tid: u64, uaddr: u64, ctx: ThreadCtx) -> RecordId {
    let guard = zone
        .lock(ZoneTables::bucket_of_with_context(MM, uaddr), &HostWait)
        .unwrap();
    let record = zone.alloc_record(identity(tid)).unwrap();
    // SAFETY: freshly allocated and unpublished.
    unsafe {
        *zone.record(record).ctx_mut() = Aarch64ParkedContext::from_register(ctx, TTBR_MM, MM, 1)
    };
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    record
}

fn thread_ctx(tag: u64, uaddr: u64) -> ThreadCtx {
    let mut ctx = ThreadCtx::ZERO;
    for (i, x) in ctx.x.iter_mut().enumerate() {
        *x = tag << 8 | i as u64;
    }
    ctx.x[0] = uaddr;
    ctx.x[8] = SYS_FUTEX as u64;
    ctx.pc = tag << 12;
    ctx.pstate = 0x3c0;
    ctx.sp_el0 = tag << 16;
    ctx.tpidr_el0 = tag << 20;
    ctx.tpidrro_el0 = tag << 24;
    ctx.contextidr_el1 = tag;
    for (i, v) in ctx.v.iter_mut().enumerate() {
        *v = (u128::from(tag) << 64) | i as u128;
    }
    ctx.fpsr = tag;
    ctx.fpcr = tag << 1;
    ctx
}

/// `thread`'s live state: the frame of its futex syscall and its CPU.
fn live(tag: u64, uaddr: u64, op: u64, value: u64) -> (TrapFrame, FakeCpu) {
    let ctx = thread_ctx(tag, uaddr);
    let mut frame = TrapFrame {
        x: ctx.x,
        elr: ctx.pc,
        spsr: ctx.pstate,
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    frame.x[1] = op;
    frame.x[2] = value;
    frame.x[3] = 0;
    let cpu = FakeCpu {
        regs: FakeRegs {
            sp_el0: ctx.sp_el0,
            tpidr_el0: ctx.tpidr_el0,
            tpidrro_el0: ctx.tpidrro_el0,
            contextidr_el1: ctx.contextidr_el1,
            v: ctx.v,
            fpsr: ctx.fpsr,
            fpcr: ctx.fpcr,
        },
        ..FakeCpu::default()
    };
    (frame, cpu)
}

fn set_op(frame: &mut TrapFrame, uaddr: u64, op: u64, value: u64) {
    frame.x[0] = uaddr;
    frame.x[1] = op;
    frame.x[2] = value;
    frame.x[3] = 0;
    frame.x[8] = SYS_FUTEX as u64;
}

/// The ping-pong the design exists for: A wakes B and waits, B runs, wakes A
/// and waits, A runs again with exactly its registers, all in-guest.
fn ping_pong(skip_fpsimd: bool) -> (TrapFrame, FakeCpu, TrapFrame, FakeCpu) {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));

    let (a_frame, a_cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    let (mut frame, mut cpu) = (a_frame, a_cpu.clone());
    cpu.skip_fpsimd = skip_fpsimd;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    assert_eq!(frame.x[0], 1, "one waiter woken");
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: SLOT, seq: 1 });

    // A waits: it parks and the vCPU switches to B.
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    let a_before_wait = (frame, cpu.clone());
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(frame.x[0], 0, "B's wait returns 0");
    assert_eq!(frame.elr, 0xB << 12);
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 202);
    assert_eq!(task.mm.thread_generation.load(Ordering::Relaxed), 1202);
    let a = zone.slot(SLOT).current();
    assert_eq!(a, Some(b), "B is the switched-in record");

    // B runs and uses its FP/SIMD registers.
    cpu.regs.v[0] ^= 0xdead;
    cpu.regs.fpcr ^= 1;

    // B wakes A and waits; A comes back.
    set_op(&mut frame, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 101);
    (a_before_wait.0, a_before_wait.1, frame, cpu)
}

/// A host request arrives after futex dispatch admission, while the current
/// guest thread still owns its OnCpu record. The CPU then finishes its park
/// and handles the host kick. No further futex wake is owed by the workload.
fn host_request_during_repark(kind: Handback) {
    struct RequestOnRead<'a> {
        zone: &'a ZoneTables,
        record: carrick_el1_abi::RecordRef,
        kind: Handback,
    }
    impl UserWord for RequestOnRead<'_> {
        fn read_u32(&self, task: &CurrentTask, uaddr: u64) -> Option<u32> {
            assert_eq!(
                self.zone.claim_for_host(
                    self.record,
                    None,
                    self.kind,
                    &HostWait,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                    &carrick_sched_core::OwedPasses::new()
                ),
                carrick_el1_abi::HostClaim::El1Held { slot: SLOT }
            );
            // Model delivery of the claimant's kick after dispatch admission.
            task.linux.mark_pending_host_work();
            HardwareUserWord.read_u32(task, uaddr)
        }
        fn read_u64(&self, task: &CurrentTask, uaddr: u64) -> Option<u64> {
            HardwareUserWord.read_u64(task, uaddr)
        }
    }

    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let original = zone.record_ref(b);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(zone.slot(SLOT).current(), Some(b));

    let user = RequestOnRead {
        zone: &zone,
        record: original,
        kind,
    };
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    let before = frame;
    let result = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &user,
        counters: counters(),
    }
    .serve_futex(&mut frame);
    assert_eq!(result, None, "refused park forwards the syscall");
    assert_eq!(
        frame, before,
        "forwarding preserves syscall and register state"
    );

    // The stopped executor's normal reconciliation: queue cancellation,
    // requested handbacks, then the current record, if one remains.
    zone.sweep_cancelled(SLOT, &carrick_sched_core::OwedPasses::new());
    let mut handed = std::vec::Vec::new();
    zone.take_host_wanted(
        SLOT,
        &mut |record| handed.push(record),
        &carrick_sched_core::OwedPasses::new(),
    );
    if zone.slot(SLOT).current() == Some(b) {
        let _ = zone.handback_current(SLOT, b);
    }
    if kind == Handback::Cancelled {
        assert!(
            zone.live(original).is_none(),
            "cancelled re-park must retire"
        );
    } else {
        let rec = zone.live(original).expect("signal preserves the thread");
        assert!(
            matches!(rec.claim(), Claim::Host { .. }),
            "host request must survive re-park, got {:?}",
            rec.claim()
        );
        assert_eq!(rec.entry_count(), 0, "no attached wait after handback");
    }
    assert_eq!(cpu.wfis, 0, "the pending host request must prevent WFI");
}

#[test]
fn cancelled_on_cpu_thread_is_not_stranded_by_repark() {
    host_request_during_repark(Handback::Cancelled);
}

#[test]
fn signal_requested_on_cpu_is_not_lost_by_repark() {
    host_request_during_repark(Handback::Signal);
}

#[test]
fn a_futex_handoff_switches_threads_in_guest_and_preserves_state() {
    let (mut before, before_cpu, after, after_cpu) = ping_pong(false);
    before.x[0] = 0; // the wait's return value
    assert_eq!(after, before, "A resumes with exactly its registers");
    assert_eq!(
        after_cpu.regs, before_cpu.regs,
        "and its SP_EL0, TLS, CONTEXTIDR, FP/SIMD"
    );
}

/// #2288 lead control: the result after a futex parks belongs to the selected
/// successor. A saved write result of 28 must survive that selection, while
/// the original op 393 still returns zero when it is subsequently woken.
#[test]
fn production_futex_wait_switch_keeps_successor_result_separate_from_wait_result() {
    let region = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: TestEl1Region owns aligned, zero-valid ABI storage through every
    // dispatch below; the zone's fixed offset and extent are ABI-checked.
    let zone = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<ZoneTables>()
    };
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let tasks = [
        CurrentTask::new(),
        CurrentTask::new(),
        CurrentTask::new(),
        task_for(101),
    ];
    host_publish(zone, SLOT, MM, None, 0);
    let successor = zone.alloc_record(identity(202)).unwrap();
    let mut saved = thread_ctx(0xB, uaddr);
    saved.x[0] = 28;
    saved.x[8] = crate::ipc::SYS_WRITE as u64;
    // SAFETY: the new record is unpublished and exclusively owned here.
    unsafe {
        *zone.record(successor).ctx_mut() =
            Aarch64ParkedContext::from_register(saved, TTBR_MM, MM, 1);
    }
    assert!(
        zone.requeue_preempted(SLOT, successor, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let counters = counters();
    let names = InotifyNameCache::new();
    let operation = carrick_personality_linux::sched::FUTEX_WAIT_BITSET_PRIVATE_REALTIME;
    let (mut frame, mut cpu) = live(0xA, uaddr, operation, 0);
    frame.x[5] = u32::MAX as u64;
    let run = |frame: &mut TrapFrame, cpu: &mut FakeCpu| {
        let action = crate::dispatch::dispatch_syscall_with_regions(
            frame,
            counters,
            &tasks,
            &[],
            &[],
            &[],
            &[],
            &names,
            Some(crate::dispatch::Zone {
                tables: zone,
                cpu: &mut *cpu,
                user: &HardwareUserWord,
            }),
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_switch(
            frame,
            counters,
            &tasks,
            crate::dispatch::Zone {
                tables: zone,
                cpu,
                user: &HardwareUserWord,
            },
            action,
        )
    };
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    let waiter = zone.slot(SLOT).host_record().unwrap();
    assert!(matches!(zone.record(waiter).claim(), Claim::Parked { .. }));
    assert_eq!(zone.slot(SLOT).current(), Some(successor));
    assert_eq!(
        tasks[SLOT.index()].execution.task.load(Ordering::Relaxed),
        202
    );
    assert_eq!(
        frame.x[8],
        crate::ipc::SYS_WRITE as u64,
        "the selected frame is the successor's write"
    );
    assert_eq!(frame.x[0], 28, "28 is the successor's saved result");
    assert_eq!(frame.elr, saved.pc);

    // The successor wakes the actual waiter, then parks itself.
    set_op(&mut frame, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(frame.x[0], 1, "only the waker receives the wake count");
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(zone.slot(SLOT).current(), Some(waiter));
    assert_eq!(
        tasks[SLOT.index()].execution.task.load(Ordering::Relaxed),
        101
    );
    assert_eq!(frame.x[8], SYS_FUTEX as u64);
    assert_eq!(frame.x[1], operation);
    assert_eq!(frame.x[0], 0, "the original wait receives neither 28 nor 1");
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 2);
    assert_eq!(zone.counters.el1_switches.load(Ordering::Relaxed), 2);
    let mut rows = std::string::String::new();
    counters.write_futex_errors(&mut rows).unwrap();
    assert!(!rows.contains("futex-error sample="), "{rows}");

    // An invalid wait really returns EINVAL to this task. Capture must retain
    // its address before x0 is replaced and must not invent successor rows.
    set_op(&mut frame, uaddr, operation, 0);
    frame.x[5] = 0;
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(frame.x[0] as i64, -22);
    rows.clear();
    counters.write_futex_errors(&mut rows).unwrap();
    assert!(rows.contains("futex-error sample="), "{rows}");
    assert!(rows.contains("op=393"), "{rows}");
    assert!(rows.contains("result=-22"), "{rows}");
    assert!(rows.contains(&std::format!("address={uaddr:#x}")), "{rows}");
}

/// Negative control: a switch that does not save FP/SIMD is caught.
#[test]
fn a_switch_without_fpsimd_save_is_detected() {
    let (_, before_cpu, _, after_cpu) = ping_pong(true);
    assert_ne!(after_cpu.regs.v, before_cpu.regs.v);
    assert_ne!(after_cpu.regs.fpcr, before_cpu.regs.fpcr);
}

/// A wait with nothing runnable parks the thread and idles the vCPU in EL1
/// (polling, then WFI); a host kick (the kick SGI) sends the idle vCPU to the
/// host with the thread parked in its home record.
#[test]
fn a_wait_with_nothing_runnable_idles_until_host_work() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let counters = counters();
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    // The kick arrives while the vCPU is parked in WFI.
    cpu.pending.push_back(GIC_KICK_INTID);
    assert_eq!(
        serve_on(SLOT, &mut frame, &task, &zone, &mut cpu, counters),
        Some(Served::Idle)
    );
    assert!(task.linux.has_pending_host_work());
    assert_eq!(
        counters.irq_taken[GIC_KICK_INTID as usize].load(Ordering::Relaxed),
        1
    );
    assert_eq!(zone.counters.el1_idle_entries.load(Ordering::Relaxed), 1);
    assert_eq!(zone.counters.el1_idle_exits.load(Ordering::Relaxed), 1);
    assert_eq!(
        counters.exit_reasons[carrick_el1_abi::El1ExitReason::IdleHostWork as usize]
            .load(Ordering::Relaxed),
        1
    );
    let home = zone
        .slot(SLOT)
        .host_record()
        .expect("the thread parked in its home record");
    assert_eq!(zone.record(home).home(), Some(SLOT));
    assert!(matches!(zone.record(home).claim(), Claim::Parked { .. }));
    assert_eq!(zone.slot(SLOT).current(), None);
    assert_eq!(zone.slot(SLOT).state(), carrick_el1_abi::SlotState::Running);
    assert_eq!(zone.slot(SLOT).sgi_target(), sgi_target_of(cpu.mpidr));
}

/// With nothing to end it, an idle vCPU polls for its spin budget and then
/// parks in WFI (the fake CPU fails the test on a WFI nothing can end, so
/// arm a timer to observe the park).
#[test]
fn an_idle_vcpu_parks_in_wfi_after_its_spin() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    let ts = libc_timespec(0, 5_000_000);
    frame.x[3] = &ts as *const [u64; 2] as u64;
    let start = cpu.now;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert!(cpu.wfis >= 1, "the idle vCPU parked in WFI");
    // The pass polls for the whole idle spin before its first WFI: a waker
    // of a polling slot sends no SGI, so a pass that slept at once would pay
    // a host wakeup for every imminent handoff.
    let spin_ticks = cpu.freq * carrick_sched_core::IDLE_SPIN_NS / 1_000_000_000;
    assert!(
        cpu.spins >= spin_ticks / cpu.spin_ticks,
        "the vCPU polled {} times before WFI, fewer than its {spin_ticks}-tick spin",
        cpu.spins
    );
    assert!(
        cpu.now - start >= cpu.freq / 1000 * 5,
        "it slept until the 5 ms deadline"
    );
    assert_eq!(
        zone.counters.el1_wfi_entries.load(Ordering::Relaxed),
        cpu.wfis
    );
}

/// A host service for another live process can arrive after the idle loop's
/// last queue scan and after it publishes IdleWfi. The host's exit kick may
/// precede the next effective vCPU run; the owed reschedule word must keep
/// that work from sleeping in WFI without an interrupt.
#[test]
fn host_service_posted_at_idle_boundary_does_not_sleep_in_wfi() {
    let zone = std::sync::Arc::new(zone());
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let service = zone
        .alloc_record(ThreadIdentity {
            mm: OTHER_MM,
            generation: 0,
            ..identity(202)
        })
        .unwrap();
    let seq = zone.next_seq(service);
    zone.publish_park(service, seq);
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(service),
            Some(seq),
            Handback::Service,
            &HostWait,
            &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            &carrick_sched_core::OwedPasses::new()
        ),
        carrick_el1_abi::HostClaim::Claimed
    );

    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    let publisher_zone = zone.clone();
    let publisher_gate = gate.clone();
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    cpu.idle_gate = Some(gate);
    std::thread::scope(|scope| {
        let publisher = scope.spawn(move || {
            publisher_gate.wait();
            let placed = publisher_zone
                .place_from_host(service, &carrick_sched_core::OwedPasses::new())
                .expect("other process has a live idle executor");
            assert_eq!(placed.slot, SLOT);
            assert!(placed.resched, "the host owes an idle reschedule");
            publisher_gate.wait();
        });
        let result = serve(&mut frame, &task, &zone, &mut cpu);
        publisher.join().unwrap();
        assert_eq!(result, Some(Served::Idle));
    });
    assert_eq!(cpu.wfis, 0, "owed service cannot sleep behind a lost kick");
    assert_eq!(zone.runnable_head(SLOT), Some(service));
}

/// #3053, #3061 S2a on ARM's production entry (`Sched::idle`): the host
/// publishes work on this vCPU's task after the slot is IdleWfi, with no
/// kick that survives to the WFI (the vCPU was stopped in a crossing). Only
/// the durable pending-work word announces it: the pass's final recheck
/// reads it after the publication, so the vCPU leaves for its host instead
/// of sleeping.
#[test]
fn host_work_published_at_the_idle_boundary_does_not_sleep_in_wfi() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    let publisher_gate = gate.clone();
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    cpu.idle_gate = Some(gate);
    std::thread::scope(|scope| {
        let (zone, task) = (&zone, &task);
        let publisher = scope.spawn(move || {
            publisher_gate.wait();
            assert_eq!(
                zone.slot(SLOT).state(),
                carrick_sched_core::SlotState::IdleWfi,
                "the work is published past the IdleWfi publication"
            );
            task.linux.mark_pending_host_work();
            publisher_gate.wait();
        });
        let result = serve(&mut frame, task, zone, &mut cpu);
        publisher.join().unwrap();
        assert_eq!(result, Some(Served::Idle));
    });
    assert_eq!(cpu.wfis, 0, "host work cannot sleep behind a lost kick");
    assert!(
        cpu.pending.is_empty() && cpu.sgis.is_empty(),
        "no vector announced it"
    );
}

/// The affinity exit at the idle boundary (ARM's own reason to stay awake):
/// the loaded authority narrows to exclude this vCPU's CPU after the slot is
/// IdleWfi. No vector announces it; the pass's final recheck refuses the
/// sleep, and the next pass leaves for the host executor, which moves the
/// thread.
#[test]
fn an_affinity_that_excludes_the_cpu_at_the_idle_boundary_does_not_sleep_in_wfi() {
    use carrick_sched_core::affinity::{AffinityAuthority, AffinityNotification, AffinityNotifier};
    struct NoResidency;
    impl AffinityNotifier for NoResidency {
        fn notify(&mut self, _: AffinityNotification) {}
    }
    const LOADED: SlotId = SlotId::new(4);
    let zone = zone();
    let authority = AffinityAuthority::new();
    authority.initialize(3);
    // SAFETY: this fixture pins the authority until the zone is dropped.
    let source = unsafe { carrick_sched_core::AffinitySource::from_authority(&authority) };
    let word = AtomicU32::new(0);
    let address = word.as_ptr() as u64;
    host_publish(&zone, LOADED, MM, Some(1), 3);
    zone.publish_slot_with_affinity(
        LOADED,
        MM,
        Some(1),
        source,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.enter_guest(LOADED);
    let loaded = task_for(202);
    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    let publisher_gate = gate.clone();
    let (mut frame, mut cpu) = live(0xB, address, FUTEX_WAIT_PRIVATE, 0);
    frame.slot = u64::from(LOADED.raw());
    cpu.idle_gate = Some(gate);
    std::thread::scope(|scope| {
        let (zone, authority) = (&zone, &authority);
        let publisher = scope.spawn(move || {
            publisher_gate.wait();
            assert_eq!(
                zone.slot(LOADED).state(),
                carrick_sched_core::SlotState::IdleWfi,
                "the affinity narrows past the IdleWfi publication"
            );
            assert!(!zone.slot(LOADED).affinity_excludes_cpu());
            // Narrow the loaded authority while its executor stays on CPU 1.
            authority.change(1, &mut NoResidency);
            assert!(zone.slot(LOADED).affinity_excludes_cpu());
            publisher_gate.wait();
        });
        let result = serve_on(LOADED, &mut frame, &loaded, zone, &mut cpu, counters());
        publisher.join().unwrap();
        assert_eq!(result, Some(Served::Idle));
    });
    assert_eq!(cpu.wfis, 0, "an excluded vCPU cannot sleep on its thread");
    assert!(
        !loaded.linux.has_pending_host_work(),
        "the affinity alone ended the idle"
    );
}

fn libc_timespec(secs: u64, nanos: u64) -> [u64; 2] {
    [secs, nanos]
}

/// A 1 ms FUTEX_WAIT_PRIVATE timeout of the host-loaded thread ends in EL1:
/// the vCPU idles, its virtual timer ends the park, and the same thread
/// resumes with ETIMEDOUT and exactly its registers; its home record is
/// freed, so the host never learns of the wait.
#[test]
fn a_timed_wait_ends_in_guest_with_etimedout() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    let ts = libc_timespec(0, 1_000_000);
    frame.x[3] = &ts as *const [u64; 2] as u64;
    let before = (frame, cpu.regs.clone());
    let start = cpu.now;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(frame.x[0] as i64, -110, "ETIMEDOUT");
    let mut expected = before.0;
    expected.x[0] = (-110_i64) as u64;
    assert_eq!(frame, expected, "the thread resumes where it waited");
    assert_eq!(cpu.regs, before.1);
    assert!(
        cpu.now - start >= cpu.freq / 1000,
        "not before its deadline"
    );
    assert_eq!(zone.counters.el1_timeouts.load(Ordering::Relaxed), 1);
    let home = zone
        .slot(SLOT)
        .host_record()
        .expect("the loaded thread's record");
    assert_eq!(
        zone.slot(SLOT).current(),
        Some(home),
        "it runs again, as the host believes"
    );
    assert_eq!(cpu.timer, None, "the timer is disarmed once the park ended");
    // Its next timed wait parks into the same record and ends the same way.
    let ts = libc_timespec(0, 1_000_000);
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    frame.x[3] = &ts as *const [u64; 2] as u64;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(frame.x[0] as i64, -110);
    assert_eq!(zone.slot(SLOT).host_record(), Some(home));
    assert_eq!(zone.counters.el1_timeouts.load(Ordering::Relaxed), 2);
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 101);
}

/// #3174: a timed `FUTEX_WAIT_BITSET` carries an absolute deadline on the
/// clock its op names. Monotonic is the counter's epoch; realtime adds the
/// zone's published offset, as `clock_gettime(CLOCK_REALTIME)` does. Each
/// ends in EL1 with ETIMEDOUT, never before its deadline, on the same
/// timer lease as the relative wait above.
#[test]
fn a_timed_bitset_wait_ends_in_guest_at_its_absolute_deadline() {
    use carrick_personality_linux::sched::FUTEX_WAIT_BITSET_PRIVATE_REALTIME;
    const OFFSET_NS: u64 = 1_700_000_000_000_000_000;
    let zone = zone();
    zone.publish_realtime_offset(OFFSET_NS);
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    for (round, (op, epoch)) in [
        (FUTEX_WAIT_BITSET_PRIVATE, 0),
        (FUTEX_WAIT_BITSET_PRIVATE_REALTIME, OFFSET_NS),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut frame, mut cpu) = live(0xA, uaddr, op, 0);
        frame.x[5] = u64::from(u32::MAX);
        let start = cpu.now;
        let now_ns = (u128::from(start) * 1_000_000_000 / u128::from(cpu.freq)) as u64;
        let deadline = epoch + now_ns + 1_000_000;
        let ts = libc_timespec(deadline / 1_000_000_000, deadline % 1_000_000_000);
        frame.x[3] = &ts as *const [u64; 2] as u64;
        assert_eq!(
            serve(&mut frame, &task, &zone, &mut cpu),
            SWITCHED,
            "op {op}"
        );
        assert_eq!(frame.x[0] as i64, -110, "ETIMEDOUT, op {op}");
        assert!(
            cpu.now - start >= cpu.freq / 1000,
            "not before its deadline, op {op}"
        );
        assert_eq!(
            zone.counters.el1_timeouts.load(Ordering::Relaxed),
            round as u64 + 1
        );
    }
}

/// #3174 (pre-review P0-4): a timed wait whose deadline has already passed
/// answers ETIMEDOUT once its word matches, without publishing a park: no
/// pending signal or racing wake can claim a wait Linux never sleeps in.
/// Before the fix it parked, and the timer then expired it.
#[test]
fn an_expired_bitset_deadline_answers_etimedout_without_parking() {
    use carrick_personality_linux::sched::FUTEX_WAIT_BITSET_PRIVATE_REALTIME;
    let zone = zone();
    // One nanosecond: zero is "no calibration" to the zone.
    zone.publish_realtime_offset(1);
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let past = libc_timespec(0, 0);
    for op in [
        FUTEX_WAIT_BITSET_PRIVATE,
        FUTEX_WAIT_BITSET_PRIVATE_REALTIME,
    ] {
        let (mut frame, mut cpu) = live(0xA, uaddr, op, 0);
        frame.x[5] = u64::from(u32::MAX);
        frame.x[3] = &past as *const [u64; 2] as u64;
        assert_eq!(
            serve(&mut frame, &task, &zone, &mut cpu),
            RETURNED,
            "op {op}: answered, never parked"
        );
        assert_eq!(frame.x[0] as i64, -110, "ETIMEDOUT, op {op}");
        // A changed word is still EAGAIN first.
        let (mut frame, mut cpu) = live(0xA, uaddr, op, 1);
        frame.x[5] = u64::from(u32::MAX);
        frame.x[3] = &past as *const [u64; 2] as u64;
        assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
        assert_eq!(frame.x[0] as i64, -11, "EAGAIN, op {op}");
    }
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 0);
    assert_eq!(zone.counters.el1_timeouts.load(Ordering::Relaxed), 0);
}

/// #3174 (pre-review): the scheduler adapter tells a timeout pointer the
/// guest cannot read (EFAULT, in ring) from one whose page is not backed yet
/// (a guest-copy request naming that page, which the dispatcher turns into
/// an owner wait and a rerun). A timespec straddling two pages whose first
/// page reads names the second page. Once backed, the rerun completes.
#[test]
fn a_timed_wait_timeout_copy_faults_or_waits_for_its_page() {
    use carrick_core::user_copy::CopyOutcome;
    use carrick_guest_arch::GuestLen;
    use core::cell::Cell;
    const LAZY: u64 = 0x10_0000_0000;
    struct LazyTimeout {
        backed: Cell<bool>,
    }
    impl UserWord for LazyTimeout {
        fn read_u32(&self, task: &CurrentTask, uaddr: u64) -> Option<u32> {
            HardwareUserWord.read_u32(task, uaddr)
        }
        fn read_u64(&self, _: &CurrentTask, uaddr: u64) -> Option<u64> {
            // Page LAZY - 4096 reads; page LAZY reads only once supplied.
            // Every readable word is zero: a deadline at the counter epoch.
            let readable = |byte: u64| {
                (LAZY - 4096..LAZY).contains(&byte)
                    || (self.backed.get() && (LAZY..LAZY + 4096).contains(&byte))
            };
            (readable(uaddr) && readable(uaddr + 7)).then_some(0)
        }
    }
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let user = LazyTimeout {
        backed: Cell::new(false),
    };
    let serve_with = |timeout: u64| {
        let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_BITSET_PRIVATE, 0);
        frame.x[5] = u64::from(u32::MAX);
        frame.x[3] = timeout;
        let result = Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &user,
            counters: counters(),
        }
        .serve_futex_operation(&mut frame, &mut None, None);
        (result, frame.x[0] as i64)
    };
    // Outside the user half: EFAULT, never a decline or a copy wait.
    let (result, x0) = serve_with(0xffff_8000_0000_0000);
    assert!(matches!(
        result,
        Ok(Some(Served::Returned { switched: false }))
    ));
    assert_eq!(x0, -14, "EFAULT");
    // Not backed yet: a request for exactly that page.
    let (result, _) = serve_with(LAZY);
    assert!(
        matches!(result, Err(FutexRefusal::Copy(CopyOutcome::NotYet(request)))
            if request.address.raw() == LAZY && request.len == GuestLen::new(8)),
        "lazy timespec"
    );
    // tv_sec reads on the first page, tv_nsec straddles into the second:
    // the request names the second page, from its first byte.
    let (result, _) = serve_with(LAZY - 12);
    assert!(
        matches!(result, Err(FutexRefusal::Copy(CopyOutcome::NotYet(request)))
            if request.address.raw() == LAZY && request.len == GuestLen::new(4)),
        "straddling timespec"
    );
    // Supplied: the rerun reads a deadline already past and answers it.
    user.backed.set(true);
    for timeout in [LAZY, LAZY - 12] {
        let (result, x0) = serve_with(timeout);
        assert!(matches!(
            result,
            Ok(Some(Served::Returned { switched: false }))
        ));
        assert_eq!(x0, -110, "ETIMEDOUT after the page is backed, {timeout:#x}");
    }
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 0);
}

/// A switched-in thread owns its timer lease even when it is not this
/// vCPU's host record. An invalid timespec is Linux's EINVAL, in ring.
#[test]
fn switched_in_timed_wait_uses_its_own_timer_lease() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let bad = libc_timespec(0, 1_000_000_000);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    frame.x[3] = &bad as *const [u64; 2] as u64;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    assert_eq!(frame.x[0] as i64, -22, "EINVAL");
    // Switch B in (A wakes B, then A waits untimed).
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    set_op(&mut frame, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    let ts = libc_timespec(0, 1_000_000);
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    frame.x[3] = &ts as *const [u64; 2] as u64;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(
        frame.x[0] as i64, -110,
        "the selected thread times out in ring"
    );
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    assert_eq!(zone.counters.el1_timeouts.load(Ordering::Relaxed), 1);
    assert_eq!(zone.timer_deadline(SLOT), None, "expired lease is consumed");
}

/// A handoff across vCPUs: the woken thread is the other vCPU's home
/// record, so it is queued there, with a reschedule SGI to its published
/// routing because that vCPU parked in WFI; the other vCPU's idle loop then
/// switches it in with its wait's result, and frees the home record.
#[test]
fn a_wake_hands_a_thread_to_the_idle_vcpu_it_belongs_to() {
    const OTHER: SlotId = SlotId::new(4);
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let counters = counters();
    for slot in [SLOT, OTHER] {
        assert!(zone.reset_slot(slot));
        host_publish(&zone, slot, MM, None, 0);
        zone.enter_guest(slot);
    }
    // B, the thread the host loaded on OTHER, waits with nothing runnable:
    // OTHER idles; a host kick is the only way this test gets it back.
    let task_b = task_for(202);
    let (mut frame_b, mut cpu_b) = live(0xB, uaddr, FUTEX_WAIT_PRIVATE, 0);
    frame_b.slot = u64::from(OTHER.raw());
    cpu_b.mpidr = 0x8000_0104;
    let b_before = frame_b;
    cpu_b.pending.push_back(GIC_KICK_INTID);
    assert_eq!(
        serve_on(OTHER, &mut frame_b, &task_b, &zone, &mut cpu_b, counters),
        Some(Served::Idle)
    );
    if let Some(doorbell) = task_b.linux.take_host_work_doorbell() {
        doorbell.settled();
    }
    // Pretend the kick never happened: OTHER is parked in WFI.
    assert!(!zone.enter_idle(OTHER, false, &carrick_sched_core::OwedPasses::new()));
    assert!(zone.enter_idle(OTHER, true, &carrick_sched_core::OwedPasses::new()));
    let rb = zone.slot(OTHER).host_record().unwrap();

    // A on SLOT wakes B.
    let task_a = task_for(101);
    let (mut frame_a, mut cpu_a) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(
        serve_on(SLOT, &mut frame_a, &task_a, &zone, &mut cpu_a, counters),
        RETURNED
    );
    assert_eq!(frame_a.x[0], 1);
    assert_eq!(
        zone.record(rb).claim(),
        Claim::Queued {
            slot: OTHER,
            seq: 1
        }
    );
    assert_eq!(
        cpu_a.sgis,
        [sgi_target_of(0x8000_0104) | (u64::from(GIC_RESCHED_INTID) << 24)]
    );
    assert_eq!(sgi_target_of(0x8000_0104), (1 << 4) | (1 << 16));
    assert_eq!(zone.counters.el1_cross_wakes.load(Ordering::Relaxed), 1);
    assert_eq!(zone.slot(SLOT).queued(), 0, "nothing queued on the waker");

    // OTHER's idle loop takes the SGI and runs B.
    cpu_b.pending.push_back(GIC_RESCHED_INTID);
    let served = Sched {
        handoff: None,
        zone: &zone,
        slot: OTHER,
        task: &task_b,
        cpu: &mut cpu_b,
        user: &HardwareUserWord,
        counters,
    }
    .idle(&mut frame_b, ETIMEDOUT_RESULT);
    assert_eq!(served, Served::Returned { switched: true });
    let mut expected = b_before;
    expected.x[0] = 0;
    assert_eq!(frame_b, expected, "B resumes from its wait with 0");
    assert_eq!(
        zone.slot(OTHER).current(),
        Some(rb),
        "B, the loaded thread, runs again"
    );
    assert_eq!(
        zone.record(rb).claim(),
        Claim::OnCpu {
            slot: OTHER,
            seq: 1
        }
    );
}

/// #1941: an EL1 futex wake always finishes in the ring, whatever its
/// waiters need. `wake_word` returns a `Served`, never the forward a
/// declined wake took (a ring-owned fork child's forward answered ENOSYS and
/// lost the wake). Three waiters EL1 used to refuse, each served here:
/// - pinned to a vCPU busy running another thread (`Unplaceable`): queued
///   there, with a reschedule SGI, as the host's `place_in_guest` does;
/// - pinned to a vCPU stopped at a host exit (`Unplaceable`, no slot in the
///   guest): queued on the waker, misplaced, for its host exit to relocate;
/// - parked on two futexes (`MultiEntry`, a host `futex_waitv` park): handed
///   to its host continuation through the completion chain.
#[test]
fn an_el1_futex_wake_always_finishes_in_ring() {
    const OTHER: SlotId = SlotId::new(4);
    let park = |zone: &ZoneTables, tid: u64, affinity: u64, words: &[u64]| {
        let record = zone
            .alloc_record(ThreadIdentity {
                affinity,
                ..identity(tid)
            })
            .unwrap();
        assert!(zone.mark_native_owned(record));
        // SAFETY: freshly allocated and unpublished.
        unsafe {
            *zone.record(record).ctx_mut() =
                Aarch64ParkedContext::from_register(thread_ctx(tid, words[0]), TTBR_MM, MM, 1)
        };
        let seq = zone.next_seq(record);
        for (index, uaddr) in words.iter().enumerate() {
            let guard = zone
                .lock(ZoneTables::bucket_of_with_context(MM, *uaddr), &HostWait)
                .unwrap();
            zone.enqueue(&guard, record, seq, MM, *uaddr, u32::MAX, index as u32)
                .unwrap();
        }
        zone.publish_park(record, seq);
        (record, seq)
    };
    let setup = || {
        let zone = zone();
        // SLOT runs guest CPU 0 and OTHER guest CPU 1, each busy running a
        // loaded thread (neither idle).
        for (slot, cpu) in [(SLOT, 0), (OTHER, 1)] {
            assert!(zone.reset_slot(slot));
            host_publish(&zone, slot, MM, Some(cpu), 0);
            zone.enter_guest(slot);
        }
        zone.slot(OTHER).set_sgi_target(0x77);
        zone
    };
    let wake = |zone: &ZoneTables, uaddr: u64| {
        let task = task_for(101);
        let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
        let served = serve_on(SLOT, &mut frame, &task, zone, &mut cpu, counters());
        (served, frame.x[0], cpu.sgis, task)
    };

    // Pinned to a busy vCPU.
    let zone = setup();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let (b, seq) = park(&zone, 202, 1 << 1, &[uaddr]);
    let (served, x0, sgis, task) = wake(&zone, uaddr);
    assert_eq!(served, RETURNED, "a busy pinned waiter is never refused");
    assert_eq!(x0, 1);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: OTHER, seq });
    assert_eq!(sgis, [0x77 | (u64::from(GIC_RESCHED_INTID) << 24)]);
    assert_eq!(zone.slot(SLOT).queued(), 0, "nothing queued on the waker");
    assert!(!task.linux.has_pending_host_work());

    // Pinned to a vCPU stopped at a host exit: queued there, where its
    // driver runs it on re-entry, never on the waker (#1961 review).
    let zone = setup();
    zone.leave_guest(OTHER, &HostWait, &carrick_sched_core::OwedPasses::new());
    let (b, seq) = park(&zone, 202, 1 << 1, &[uaddr]);
    let (served, x0, sgis, task) = wake(&zone, uaddr);
    assert_eq!(
        served, RETURNED,
        "a waiter no slot may take now is never refused"
    );
    assert_eq!(x0, 1);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: OTHER, seq });
    assert_eq!(zone.counters.el1_misplaced.load(Ordering::Relaxed), 0);
    assert!(sgis.is_empty(), "a stopped vCPU takes no SGI");
    assert!(zone.reschedule_owed(OTHER));
    assert_eq!(zone.slot(SLOT).queued(), 0, "nothing queued on the waker");
    assert!(
        !task.linux.has_pending_host_work(),
        "nothing left for a host boundary"
    );

    // Parked on two futexes.
    let zone = setup();
    let other_word = AtomicU32::new(0);
    let other = other_word.as_ptr() as u64;
    let (b, seq) = park(&zone, 202, 0, &[other, uaddr]);
    let (served, x0, _, task) = wake(&zone, uaddr);
    assert_eq!(served, RETURNED, "a futex_waitv waiter is never refused");
    assert_eq!(x0, 1);
    assert!(matches!(
        zone.record(b).claim(),
        Claim::Transferring { seq: s, .. } if s == seq
    ));
    assert!(
        task.linux.has_pending_host_work(),
        "the waker's host boundary settles the completion chain"
    );
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |record| handed.push(record.id));
    assert_eq!(handed, [b]);
    assert_eq!(zone.record(b).entry_count(), 0);
    assert_eq!(zone.record(b).result(), 1, "the index that fired");
}

/// #4142 review P0 (a cross-vCPU EL1 wake onto a host-loaded slot): with a
/// neutral host scheduler owning fairness, EL1 runs no slice clock on a
/// slot that runs a host-loaded thread (`slot_host_loaded_on_scheduler`),
/// and the reschedule SGI a wake owes that slot stays in the guest: its
/// IRQ decision returns `Served`. A ring thread on SLOT that wakes a waiter
/// onto busy, host-loaded OTHER must therefore owe the host its boundary
/// (the waker's pending-host-work doorbell, whose settlement recomputes
/// zone demand: `kernel::scheduler::tests::serial_host::
/// an_el1_wake_doorbell_boundary_is_fairness_demand_on_its_cpu`), or the
/// waiter never runs while OTHER's loaded thread spins. Without a host
/// fairness owner the same wake owes nothing: OTHER's own slice clock runs.
#[test]
fn an_el1_wake_onto_another_host_loaded_slot_owes_the_host_a_demand_boundary() {
    const OTHER: SlotId = SlotId::new(4);
    const OTHER_SGI: u64 = 0x0000_0000_00b0_0077;
    let scenario = |fairness_owner: bool| {
        let zone = zone();
        // SLOT runs guest CPU 0 and OTHER guest CPU 1, each busy running a
        // host-loaded thread.
        for (slot, cpu) in [(SLOT, 0), (OTHER, 1)] {
            assert!(zone.reset_slot(slot));
            host_publish(&zone, slot, MM, Some(cpu), 0);
            zone.enter_guest(slot);
        }
        zone.slot(OTHER).set_sgi_target(OTHER_SGI);
        // SAFETY: while `fairness_owner`, the fixture stands for the host
        // scheduler's running preemption driver; it retires the grant below.
        let grant = fairness_owner
            .then(|| unsafe { carrick_sched_core::HostFairnessGrant::new_for_running_driver() });
        if let Some(grant) = &grant {
            zone.assert_host_fairness_owner(grant);
        }
        assert_eq!(zone.slot_host_loaded_on_scheduler(OTHER), fairness_owner);
        // The waiter may only run on CPU 1: OTHER's.
        let word = AtomicU32::new(0);
        let uaddr = word.as_ptr() as u64;
        let waiter = zone
            .alloc_record(ThreadIdentity {
                affinity: 1 << 1,
                ..identity(202)
            })
            .unwrap();
        assert!(zone.mark_native_owned(waiter));
        // SAFETY: freshly allocated and unpublished.
        unsafe {
            *zone.record(waiter).ctx_mut() =
                Aarch64ParkedContext::from_register(thread_ctx(0xB, uaddr), TTBR_MM, MM, 1)
        };
        let seq = zone.next_seq(waiter);
        {
            let guard = zone
                .lock(ZoneTables::bucket_of_with_context(MM, uaddr), &HostWait)
                .unwrap();
            zone.enqueue(&guard, waiter, seq, MM, uaddr, u32::MAX, 0)
                .unwrap();
        }
        zone.publish_park(waiter, seq);

        // The production EL1 futex wake on SLOT.
        let task = task_for(101);
        let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
        let served = serve_on(SLOT, &mut frame, &task, &zone, &mut cpu, counters());
        assert_eq!(served, RETURNED);
        assert_eq!(frame.x[0], 1, "one waiter woken");
        assert_eq!(
            zone.record(waiter).claim(),
            Claim::Queued { slot: OTHER, seq }
        );
        assert_eq!(zone.slot(SLOT).queued(), 0, "nothing queued on the waker");
        assert_eq!(
            cpu.sgis,
            [OTHER_SGI | (u64::from(GIC_RESCHED_INTID) << 24)],
            "OTHER is sent its reschedule SGI either way"
        );

        // OTHER's EL1 takes that SGI. With a fairness owner it runs no slice
        // clock for its host-loaded thread: the SGI alone never reaches the
        // host scheduler.
        let other_task = task_for(303);
        let (mut other_frame, mut other_cpu) = live(0xC, 0x1000, FUTEX_WAKE_PRIVATE, 1);
        other_frame.slot = u64::from(OTHER.raw());
        other_cpu.pending.push_back(GIC_RESCHED_INTID);
        let other_action = Sched {
            handoff: None,
            zone: &zone,
            slot: OTHER,
            task: &other_task,
            cpu: &mut other_cpu,
            user: &HardwareUserWord,
            counters: counters(),
        }
        .serve_irq(&mut other_frame);
        assert_eq!(other_action, carrick_el1_abi::Action::Served);
        assert_eq!(
            other_cpu.timer.is_some(),
            !fairness_owner,
            "EL1 arms OTHER's slice clock only without a host fairness owner"
        );
        assert!(!other_task.linux.has_pending_host_work());
        if let Some(grant) = grant {
            zone.retire_host_fairness_owner(grant);
        }
        task.linux.has_pending_host_work()
    };

    assert!(
        scenario(true),
        "a wake onto another host-loaded slot must ring the waker's host-work \
         doorbell so the neutral scheduler recomputes that CPU's demand"
    );
    assert!(
        !scenario(false),
        "without a host fairness owner the target's own slice clock serves the \
         waiter: the waker owes the host nothing"
    );
}

/// Timer preemption at EL0: a thread queued behind a compute loop runs once
/// its slice has passed, and the preempted loop later resumes with exactly
/// its registers (no syscall result applied); neither ever left the guest.
#[test]
fn the_virtual_timer_preempts_a_compute_loop() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let counters = counters();
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(
        serve_on(SLOT, &mut frame, &task, &zone, &mut cpu, counters),
        RETURNED
    );
    let slice = cpu.freq / 1000 * 2;
    assert_eq!(cpu.timer, Some(cpu.now + slice), "the slice timer is armed");
    // A computes at EL0: its registers change, no syscall. The frame an
    // IRQ then takes names A's next instruction as its resume point.
    frame.x[5] = 0x5555;
    frame.elr += 0x40;
    frame.syscall_position =
        carrick_guest_arch::SavedSyscallPcWord::new(carrick_sched_core::SavedSyscallPc::AtSyscall);
    let a_running = (frame, cpu.regs.clone());
    let irq = |frame: &mut TrapFrame, cpu: &mut FakeCpu| {
        // The EL1 IRQ hook stores a resume point in every frame it takes
        // (#2900; pinned by `every_el1_hook_stores_its_entry_syscall_position`).
        frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AtSyscall,
        );
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_irq(frame)
    };
    // Before the slice ends nothing changes (a stray reschedule SGI).
    cpu.pending.push_back(GIC_RESCHED_INTID);
    assert_eq!(irq(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(frame, a_running.0);
    // The slice ends: B runs.
    cpu.now += slice;
    assert_eq!(irq(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, 0xB << 12, "B runs");
    assert_eq!(frame.x[0], 0, "B's wait returns 0");
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 202);
    let a = zone.slot(SLOT).host_record().unwrap();
    assert_eq!(
        // SAFETY: timer preemption queued A, so its record owns the saved
        // context until the production scheduler selects it again below.
        unsafe { zone.record(a).ctx_mut() }.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
        "preemption before a resumed SVC executes must preserve its PC"
    );
    // B computes; the next slice end brings A back, untouched.
    cpu.regs.v[3] ^= 7;
    cpu.now += slice;
    assert_eq!(irq(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(
        frame, a_running.0,
        "A resumes exactly where it was preempted"
    );
    assert_eq!(cpu.regs, a_running.1);
    assert_eq!(
        frame.elr, a_running.0.elr,
        "Sched::load must not rewind the preempted instruction"
    );
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 101);
    assert_eq!(zone.slot(SLOT).current(), zone.slot(SLOT).host_record());
    assert_eq!(zone.counters.el1_preemptions.load(Ordering::Relaxed), 2);
    assert_eq!(
        counters.irq_taken[GIC_VTIMER_INTID as usize].load(Ordering::Relaxed),
        2
    );
}

/// Sealing a user return re-anchors a freshly started preemption slice right
/// before `eret` (after EL1 return epilogues such as `arm_signal_user_return`
/// and `cpu_enter_user`), so an epilogue slower than `PREEMPT_SLICE_NS` never
/// returns to EL0 with an already-expired virtual timer. It must not extend
/// an ongoing slice on a later entry, must not delay an earlier timed park,
/// and must discharge any owed refresh on non-user exits (`Forward`).
#[test]
fn seal_entry_exit_reanchors_started_slice_without_extending_ongoing_or_timed_parks() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let counters = counters();
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    frame.slot = u64::from(SLOT.raw());
    assert_eq!(
        serve_on(SLOT, &mut frame, &task, &zone, &mut cpu, counters),
        RETURNED
    );
    let slice = cpu.freq / 1000 * 2;
    let seal_served = |frame: &TrapFrame, cpu: &mut FakeCpu| {
        assert_eq!(
            crate::dispatch::seal_entry_exit_with(
                frame,
                carrick_el1_abi::Action::Served,
                &zone,
                cpu,
            ),
            El1Exit::Served
        );
    };
    // Initial wake started a slice; sealing consumes it.
    seal_served(&frame, &mut cpu);
    // Preempt A -> B, then let the clock advance past a full slice before
    // `seal_entry_exit_with` runs (simulating a slow EL1 return epilogue).
    cpu.now += slice;
    frame.syscall_position =
        carrick_guest_arch::SavedSyscallPcWord::new(carrick_sched_core::SavedSyscallPc::AtSyscall);
    let action = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters,
    }
    .serve_irq(&mut frame);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    let stale_cval = cpu.timer.expect("load armed slice timer");
    cpu.now = stale_cval + slice / 2;
    assert!(
        cpu.now > stale_cval,
        "pre-seal timer is already overdue before eret"
    );
    seal_served(&frame, &mut cpu);
    let refreshed = cpu.now + slice;
    assert_eq!(
        cpu.timer,
        Some(refreshed),
        "seal must re-anchor the newly started slice so EL0 gets a full slice"
    );
    assert_eq!(zone.slot(SLOT).timer_cval(), refreshed);
    assert_eq!(zone.slot(SLOT).queued_since(), cpu.now);

    // A later entry with no switch/slice start must not extend B's ongoing slice.
    let ongoing_since = zone.slot(SLOT).queued_since();
    cpu.now += slice / 4;
    seal_served(&frame, &mut cpu);
    assert_eq!(
        cpu.timer,
        Some(refreshed),
        "ongoing slice must not be extended on a non-switching return"
    );
    assert_eq!(zone.slot(SLOT).queued_since(), ongoing_since);

    // An earlier timed park on this slot must still fire before the refreshed slice.
    let park_deadline = refreshed + slice + slice / 3;
    let c = zone
        .alloc_record(identity(303))
        .expect("alloc timed waiter");
    let seq = zone.next_seq(c);
    zone.set_deadline(c, park_deadline);
    zone.arm_timer(SLOT, c, seq).expect("arm timed waiter");
    zone.publish_park(c, seq);
    // Preempt B -> A, advance past A's pre-seal slice, and confirm the earlier
    // timed park deadline wins over `now + slice`.
    cpu.now = refreshed;
    let action = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters,
    }
    .serve_irq(&mut frame);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    cpu.now = park_deadline - slice / 2;
    seal_served(&frame, &mut cpu);
    assert_eq!(
        cpu.timer,
        Some(park_deadline),
        "refresh must preserve an earlier timed-park hardware deadline"
    );
    assert_eq!(zone.slot(SLOT).timer_cval(), park_deadline);

    // A non-user exit (`Forward`) must discharge any owed slice refresh so a
    // subsequent `Served` seal does not extend an ongoing slice.
    cpu.now = park_deadline + slice;
    let action = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters,
    }
    .serve_irq(&mut frame);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    let armed_before_forward = cpu.timer;
    let since_before_forward = zone.slot(SLOT).queued_since();
    assert_eq!(
        crate::dispatch::seal_entry_exit_with(
            &frame,
            carrick_el1_abi::Action::Forward,
            &zone,
            &mut cpu,
        ),
        El1Exit::Forward
    );
    cpu.now += slice / 2;
    seal_served(&frame, &mut cpu);
    assert_eq!(
        cpu.timer, armed_before_forward,
        "Forward seal must discharge owed slice refresh"
    );
    assert_eq!(zone.slot(SLOT).queued_since(), since_before_forward);
}

/// A host kick taken at EL0 sends the vCPU to the host at that boundary.
#[test]
fn a_kick_taken_at_el0_forwards() {
    let zone = zone();
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, 0x1000, FUTEX_WAKE_PRIVATE, 1);
    cpu.pending.push_back(GIC_KICK_INTID);
    let copy = frame;
    let action = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
    }
    .serve_irq(&mut frame);
    assert_eq!(action, carrick_el1_abi::Action::Forward);
    assert!(task.linux.has_pending_host_work());
    assert_eq!(frame, copy);
}

/// A served native frame can observe host work only after its vector handler
/// returned. The software IRQ re-entry must settle that exact switched owner
/// before any direct host boundary can escape.
#[test]
fn late_host_work_on_a_switched_native_record_enters_its_owner_boundary() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, 0, None, 0);
    zone.enter_guest(SLOT);
    let record = zone.alloc_record(identity(101)).unwrap();
    assert!(zone.mark_native_owned(record));
    // SAFETY: the fresh unpublished record is exclusively owned here.
    unsafe {
        *zone.record(record).ctx_mut() =
            Aarch64ParkedContext::from_register(thread_ctx(0xA, 0x1000), TTBR_MM, MM, 1);
    }
    assert!(
        zone.requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let task = CurrentTask::new();
    let counters = counters();
    let mut frame = TrapFrame {
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    let mut cpu = FakeCpu::default();
    assert_eq!(
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_idle_entry(&mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(zone.slot(SLOT).current(), Some(record));
    task.linux.mark_pending_host_work();
    task.linux.record_completed_with_work();
    cpu.host_work_once = Some(carrick_el1_abi::Action::Idle);

    assert_eq!(
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_irq(&mut frame),
        carrick_el1_abi::Action::Idle,
        "late native host work escaped before its owner settled custody"
    );
    assert_eq!(cpu.host_work_boundaries, [record]);
}

/// A host-loaded task can narrow its affinity after this slot switched to a
/// native-owned record. That host placement change must not bypass the late
/// host-work boundary and strand the native record as current.
#[test]
fn late_host_work_settles_native_owner_before_host_affinity_exit() {
    use carrick_sched_core::affinity::AffinityAuthority;

    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, 0, None, 0);
    zone.enter_guest(SLOT);
    let record = zone.alloc_record(identity(101)).unwrap();
    assert!(zone.mark_native_owned(record));
    // SAFETY: the fresh unpublished record is exclusively owned here.
    unsafe {
        *zone.record(record).ctx_mut() =
            Aarch64ParkedContext::from_register(thread_ctx(0xA, 0x1000), TTBR_MM, MM, 1);
    }
    assert!(
        zone.requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let task = CurrentTask::new();
    let counters = counters();
    let mut frame = TrapFrame {
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    let mut cpu = FakeCpu::default();
    assert_eq!(
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_idle_entry(&mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(zone.slot(SLOT).current(), Some(record));

    let affinity = AffinityAuthority::new();
    affinity.initialize(1 << 1);
    // SAFETY: this fixture retains `affinity` through the scheduler call.
    let source = unsafe { carrick_sched_core::AffinitySource::from_authority(&affinity) };
    zone.publish_slot_with_affinity(
        SLOT,
        0,
        Some(0),
        source,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(zone.slot(SLOT).affinity_excludes_cpu());
    let decision = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters,
    }
    .interrupt_decision_for_test(&mut frame, ETIMEDOUT_RESULT);
    assert_eq!(decision, carrick_el1_abi::Action::Forward);

    // The request is published after the scheduler selected its action but
    // before the one neutral IRQ return boundary commits that decision.
    task.linux.mark_pending_host_work();
    task.linux.record_completed_with_work();
    cpu.host_work_once = Some(carrick_el1_abi::Action::Idle);

    assert_eq!(
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .finish_interrupt_for_test(&mut frame, decision),
        carrick_el1_abi::Action::Idle,
        "late work escaped after the host-affinity decision"
    );
    assert_eq!(cpu.host_work_boundaries, [record]);
}

/// `Idle` from the IRQ decision means the running thread was already parked
/// (affinity park, preemption park, failed preempt) and the slot holds no
/// current record. Host work pending at the return boundary rides the
/// service exit; rewriting `Idle` to `Forward` would leave at EL0 with no
/// host task loaded and retire the executor.
#[test]
fn a_committed_idle_survives_pending_host_work() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, 0, None, 0);
    zone.enter_guest(SLOT);
    assert_eq!(zone.slot(SLOT).current(), None);
    let task = CurrentTask::new();
    task.linux.mark_pending_host_work();
    let mut frame = TrapFrame {
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    let mut cpu = FakeCpu::default();

    assert_eq!(
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: counters(),
        }
        .finish_interrupt_for_test(&mut frame, carrick_el1_abi::Action::Idle),
        carrick_el1_abi::Action::Idle,
        "a parked vCPU's Idle was rewritten into a threadless Forward"
    );
    assert!(cpu.host_work_boundaries.is_empty());
    assert!(task.linux.has_pending_host_work());
}

#[test]
fn a_wait_on_a_changed_word_returns_eagain_without_parking() {
    let zone = zone();
    let word = AtomicU32::new(5);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert!(serve(&mut frame, &task, &zone, &mut cpu).is_some());
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 4);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    assert_eq!(frame.x[0] as i64, EAGAIN);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    assert_eq!(zone.slot(SLOT).current(), None);
}

#[test]
fn unserved_futex_operations_forward() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    for (op, timeout, count, bitset) in [
        (0u64, 0u64, 0u64, 0u64),            // non-private wait
        (1, 0, 1, 0),                        // non-private wake
        (FUTEX_WAKE_PRIVATE, 0, 0, 0),       // wake 0 (the host decides)
        (128 | 3, 0, 1, 0),                  // requeue
        (128 | 4, 0, 1, 0),                  // cmp_requeue
        (256 | FUTEX_WAIT_PRIVATE, 0, 0, 0), // clock-realtime flag
    ] {
        let (mut frame, mut cpu) = live(0xA, uaddr, op, count);
        frame.x[3] = timeout;
        frame.x[5] = bitset;
        assert_eq!(
            serve(&mut frame, &task, &zone, &mut cpu),
            None,
            "op {op:#x}"
        );
    }
    let (mut frame, mut cpu) = live(0xA, uaddr + 1, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), None, "unaligned");
    // An invalid wait operand is Linux's EINVAL, in ring (#3174): a fork
    // child's decline would answer ENOSYS.
    for (address, op, bitset) in [
        (uaddr, FUTEX_WAIT_BITSET_PRIVATE, 0), // bitset 0
        (uaddr + 1, FUTEX_WAIT_PRIVATE, 0),    // unaligned word
    ] {
        let (mut frame, mut cpu) = live(0xA, address, op, 0);
        frame.x[5] = bitset;
        assert_eq!(
            serve(&mut frame, &task, &zone, &mut cpu),
            RETURNED,
            "op {op:#x} address {address:#x}"
        );
        assert_eq!(frame.x[0] as i64, -22, "EINVAL, op {op:#x}");
    }
    let off = CurrentTask::new();
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(
        serve(&mut frame, &off, &zone, &mut cpu),
        None,
        "zone off for the task (zone_mm 0)"
    );
}

#[test]
fn threads_of_another_process_are_not_woken() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    task.mm.key.store(MM + 1, Ordering::Relaxed);
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    assert_eq!(frame.x[0], 0);
    assert!(matches!(zone.record(b).claim(), Claim::Parked { .. }));
}

/// A woken thread waiting on the run queue no longer sends the running
/// thread's other syscalls to the host (EL1 plan 1d; 1b-1c forwarded them so
/// the host could take the queued thread): a servable one is served.
#[test]
fn queued_threads_do_not_send_other_syscalls_to_the_host() {
    // A served delegated file and its scheduler must share the actual carrier
    // region: an unrelated stack inode is not notification authority.
    struct Region {
        ptr: core::ptr::NonNull<u8>,
        layout: std::alloc::Layout,
    }
    impl Drop for Region {
        fn drop(&mut self) {
            unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
        }
    }
    let layout =
        std::alloc::Layout::from_size_align(carrick_el1_abi::EL1_REGION_SIZE as usize, 4096)
            .unwrap();
    let region = Region {
        ptr: core::ptr::NonNull::new(unsafe { std::alloc::alloc_zeroed(layout) }).unwrap(),
        layout,
    };
    let zone = unsafe {
        &*region
            .ptr
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<ZoneTables>()
    };
    let objects = unsafe {
        core::slice::from_raw_parts(
            region
                .ptr
                .as_ptr()
                .add(carrick_el1_abi::EL1_OBJECT_TABLE_OFFSET as usize)
                .cast::<DelegatedFile>(),
            1,
        )
    };
    let authority = carrick_el1_abi::DelegatedFileAuthority::new(
        &objects[0],
        carrick_sched_core::object_wait::DelegatedFileWaitIndex::from_index(0).unwrap(),
        carrick_sched_core::object_wait::DelegatedReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: |_, _, effects| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            },
            owner_ready: |_, _| {},
        },
    )
    .unwrap();
    let mut admission = authority.try_host().unwrap().unwrap();
    admission
        .admit_notifications(core::num::NonZeroU64::new(42).unwrap())
        .unwrap();
    drop(admission);
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let tasks = [
        CurrentTask::new(),
        CurrentTask::new(),
        CurrentTask::new(),
        task_for(101),
    ];
    host_publish(zone, SLOT, MM, None, 0);
    let b = host_park(zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let counters = Counters::default();
    // fd 3 of the task's file table is a delegated file EL1 serves lseek on.
    let fd_map = [FdMapSlot::new()];
    fd_map[0].set(5, 3, 1, 42);
    let opens = [DelegatedOpenFile::new()];
    opens[0]
        .state
        .store(carrick_el1_abi::DELEGATED_STATE_GUEST, Ordering::Relaxed);
    opens[0].inode_handle.store(1, Ordering::Relaxed);
    objects[0]
        .state
        .store(carrick_el1_abi::DELEGATED_STATE_GUEST, Ordering::Relaxed);
    objects[0].generation.store(42, Ordering::Relaxed);
    opens[0].generation.store(42, Ordering::Relaxed);
    opens[0].inode_generation.store(42, Ordering::Relaxed);
    objects[0].size.store(100, Ordering::Relaxed);
    opens[0]
        .flags
        .store(carrick_el1_abi::DELEGATED_FLAG_READABLE, Ordering::Relaxed);
    let inotify = [DelegatedInotify::new()];
    let names = InotifyNameCache::new();
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    let run = |frame: &mut TrapFrame, cpu: &mut FakeCpu| {
        let action = crate::dispatch::dispatch_syscall_with_regions(
            frame,
            &counters,
            &tasks,
            &fd_map,
            objects,
            &opens,
            &inotify,
            &names,
            Some(crate::dispatch::Zone {
                tables: zone,
                cpu: &mut *cpu,
                user: &HardwareUserWord,
            }),
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_switch(
            frame,
            &counters,
            &tasks,
            crate::dispatch::Zone {
                tables: zone,
                cpu,
                user: &HardwareUserWord,
            },
            action,
        )
    };
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(counters.served[SYS_FUTEX].load(Ordering::Relaxed), 1);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    frame.x[0] = 3;
    frame.x[1] = 50;
    frame.x[2] = 0;
    frame.x[8] = 62; // lseek
    assert_eq!(run(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(frame.x[0], 50);
    assert_eq!(counters.forwarded[62].load(Ordering::Relaxed), 0);
    // A pending host kick publishes work before replaying a servable futex call.
    tasks[3].linux.mark_pending_host_work();
    set_op(&mut frame, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(
        run(&mut frame, &mut cpu),
        carrick_el1_abi::Action::ServedWithWork
    );
    let mut retirement = authority.try_host().unwrap().unwrap();
    objects[0]
        .state
        .store(carrick_el1_abi::DELEGATED_STATE_DEAD, Ordering::Release);
    retirement.retire_notifications();
    drop(retirement);
}

// ---------------------------------------------------------------------------
// EL1 plan 1d: host-runnable threads, the idle entry and stealing.

/// A thread the host made runnable (a completed host wait): host-owned with
/// `Service`, queued on `slot` by host placement.
fn host_runnable(zone: &ZoneTables, slot: SlotId, tid: u64) -> RecordId {
    let record = zone.alloc_record(identity(tid)).unwrap();
    let seq = zone.next_seq(record);
    zone.publish_park(record, seq);
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(record),
            None,
            Handback::Service,
            &HostWait,
            &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            &carrick_sched_core::OwedPasses::new()
        ),
        carrick_el1_abi::HostClaim::Claimed
    );
    assert_eq!(
        zone.place_from_host(record, &carrick_sched_core::OwedPasses::new())
            .map(|p| p.slot),
        Some(slot)
    );
    record
}

/// A host-owned service record has an executor on its placement slot. An
/// unrelated idle vCPU cannot serve it and must leave that queue alone.
#[test]
fn an_idle_vcpu_does_not_steal_host_service_work() {
    const OTHER: SlotId = SlotId::new(4);
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let service = host_runnable(&zone, SLOT, 303);
    host_publish(&zone, OTHER, MM, Some(1), 0);
    zone.enter_guest(OTHER);

    assert!(
        zone.steal(OTHER, &carrick_sched_core::OwedPasses::new())
            .is_none()
    );
    assert_eq!(zone.runnable_head(SLOT), Some(service));
    assert_eq!(zone.runnable_head(OTHER), None);
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 0);
}

/// A wait with a host-runnable thread at the head of the run queue parks
/// the waiter and leaves for the host with no thread on the vCPU: EL1 never
/// runs that thread at EL0.
#[test]
fn a_park_before_a_host_runnable_thread_leaves_for_the_host() {
    let zone = zone();
    let counters = counters();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let service = host_runnable(&zone, SLOT, 303);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(
        serve_on(SLOT, &mut frame, &task, &zone, &mut cpu, counters),
        Some(Served::Idle)
    );
    assert_eq!(zone.slot(SLOT).current(), None);
    let own = zone.slot(SLOT).host_record().unwrap();
    assert!(matches!(zone.record(own).claim(), Claim::Parked { .. }));
    assert!(zone.head_needs_host(SLOT));
    assert_eq!(zone.runnable_head(SLOT), Some(service));
    assert_eq!(zone.counters.el1_service_exits.load(Ordering::Relaxed), 1);
    assert_eq!(
        counters.exit_reasons[carrick_el1_abi::El1ExitReason::Service as usize]
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(cpu.wfis, 0, "it did not idle");
}

/// The slice of a running thread ends with a host-runnable thread queued:
/// on a host-loaded slot bound to the neutral scheduler (`#4141`), EL1 does
/// not arm a competing slice clock; on a switched-in ring thread running on
/// that same bound slot, the slice ends, the running thread goes to the tail
/// with its registers (as preempted), and the vCPU leaves through the idle exit.
#[test]
fn a_slice_ending_before_a_host_runnable_thread_leaves_for_the_host() {
    let task = task_for(101);
    let counters = counters();

    // Part 1: a standalone slot without a host fairness owner still arms EL1's
    // slice timer; once a neutral host scheduler takes ownership
    // (`assert_host_fairness_owner` on a `bound_cpu = Some(0)`,
    // `current = None` slot, #4141/#4142), EL1 delegates fairness preemption to
    // the neutral scheduler and does not arm a competing slice timer.
    {
        let zone = zone();
        host_publish(&zone, SLOT, MM, Some(0), 0);
        zone.enter_guest(SLOT);
        let _service = host_runnable(&zone, SLOT, 303);
        let (mut frame, mut cpu) = live(0xA, 0x1000, FUTEX_WAKE_PRIVATE, 1);
        cpu.pending.push_back(GIC_RESCHED_INTID);
        let action = Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_irq(&mut frame);
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert!(
            cpu.timer.is_some(),
            "standalone slot without a host fairness owner must keep EL1's slice timer"
        );

        // SAFETY: the fixture stands for the host scheduler's running
        // preemption driver for the rest of this test.
        let fairness = unsafe { carrick_sched_core::HostFairnessGrant::new_for_running_driver() };
        zone.assert_host_fairness_owner(&fairness);
        let (mut owned_frame, mut owned_cpu) = live(0xA, 0x1000, FUTEX_WAKE_PRIVATE, 1);
        owned_cpu.pending.push_back(GIC_RESCHED_INTID);
        let owned_action = Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut owned_cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_irq(&mut owned_frame);
        assert_eq!(owned_action, carrick_el1_abi::Action::Served);
        assert_eq!(
            owned_cpu.timer, None,
            "host-loaded scheduler slot with host fairness owner must not arm a competing EL1 slice timer"
        );
    }

    // Part 2: a switched-in ring thread (`current = Some(own)`) on the same
    // bound scheduler slot keeps EL1's slice clock: when its slice ends before
    // a host-runnable thread, EL1 parks it with its registers and leaves Idle.
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let own = zone.alloc_record(identity(101)).unwrap();
    assert!(zone.mark_native_owned(own));
    assert!(
        zone.requeue_preempted(SLOT, own, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let _switched = zone
        .switch_in_full(SLOT, &carrick_sched_core::OwedPasses::new())
        .expect("switch in ring thread");
    assert_eq!(zone.slot(SLOT).current(), Some(own));
    let service = host_runnable(&zone, SLOT, 303);
    let (mut frame, mut cpu) = live(0xA, 0x1000, FUTEX_WAKE_PRIVATE, 1);
    frame.x[5] = 0x5555;
    let running = (frame, cpu.regs.clone());
    let slice = cpu.freq / 1000 * 2;
    let irq = |frame: &mut TrapFrame, cpu: &mut FakeCpu| {
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_irq(frame)
    };
    // The reschedule SGI the host placement owed starts the slice.
    cpu.pending.push_back(GIC_RESCHED_INTID);
    assert_eq!(irq(&mut frame, &mut cpu), carrick_el1_abi::Action::Served);
    assert_eq!(cpu.timer, Some(cpu.now + slice), "the slice timer is armed");
    cpu.now += slice;
    assert_eq!(irq(&mut frame, &mut cpu), carrick_el1_abi::Action::Idle);
    assert_eq!(zone.runnable_head(SLOT), Some(service));
    assert!(matches!(zone.record(own).claim(), Claim::Queued { .. }));
    assert_eq!(zone.record(own).handback(), Some(Handback::Resumed));
    // SAFETY: the record is queued on this slot, which the test owns.
    let saved = unsafe { *zone.record(own).ctx_mut() };
    assert_eq!(saved.native.x, running.0.x);
    assert_eq!(saved.native.pc, running.0.elr);
    assert_eq!(saved.native.v, running.1.v);
}

/// The idle entry: an executor with no thread starts its vCPU in the
/// scheduler. With a woken thread queued it runs that thread (the frame
/// becomes its registers); with a host-runnable one it leaves at once; with
/// nothing it idles until host work arrives.
#[test]
fn the_idle_entry_runs_a_queued_thread_or_leaves_for_the_host() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let counters = counters();
    let waker = task_for(101);
    // A thread of MM parked; the slot the waker runs on wakes it.
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &waker, &zone, &mut cpu), RETURNED);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    // The executor of SLOT has no thread: it enters idle (same address
    // space still installed).
    let idle_task = CurrentTask::new();
    idle_task.mm.key.store(MM, Ordering::Relaxed);
    let entry = |frame: &mut TrapFrame, cpu: &mut FakeCpu, task: &CurrentTask| {
        Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task,
            cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_idle_entry(frame)
    };
    let mut idle_frame = TrapFrame {
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    let mut idle_cpu = FakeCpu::default();
    assert_eq!(
        entry(&mut idle_frame, &mut idle_cpu, &idle_task),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(idle_frame.elr, 0xB << 12, "B runs from the idle entry");
    assert_eq!(idle_frame.x[0], 0, "its wait returns 0");
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    // Later, with a host-runnable thread queued and nothing else, the idle
    // entry leaves at once.
    zone.clear_current(SLOT);
    let service = host_runnable(&zone, SLOT, 303);
    let mut idle_frame = TrapFrame {
        slot: u64::from(SLOT.raw()),
        ..TrapFrame::default()
    };
    assert_eq!(
        entry(&mut idle_frame, &mut idle_cpu, &idle_task),
        carrick_el1_abi::Action::Idle
    );
    assert_eq!(zone.runnable_head(SLOT), Some(service));
    // Host work pending: it leaves without looking.
    idle_task.linux.mark_pending_host_work();
    assert_eq!(
        entry(&mut idle_frame, &mut idle_cpu, &idle_task),
        carrick_el1_abi::Action::Idle
    );
}

/// An idle vCPU takes a queued thread of its address space from another
/// vCPU's run queue instead of waiting in WFI.
#[test]
fn an_idle_vcpu_steals_a_queued_thread() {
    let zone = zone();
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let counters = counters();
    let task = task_for(101);
    let b = host_park(&zone, 202, uaddr, thread_ctx(0xB, uaddr));
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAKE_PRIVATE, 1);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), RETURNED);
    assert_eq!(zone.record(b).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    // Another slot of the same address space enters idle.
    let other = SlotId::new(6);
    host_publish(&zone, other, MM, Some(1), 0);
    zone.enter_guest(other);
    let idle_task = CurrentTask::new();
    idle_task.mm.key.store(MM, Ordering::Relaxed);
    let mut idle_frame = TrapFrame {
        slot: u64::from(other.raw()),
        ..TrapFrame::default()
    };
    let mut idle_cpu = FakeCpu::default();
    let action = Sched {
        handoff: None,
        zone: &zone,
        slot: other,
        task: &idle_task,
        cpu: &mut idle_cpu,
        user: &HardwareUserWord,
        counters,
    }
    .serve_idle_entry(&mut idle_frame);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(idle_frame.elr, 0xB << 12);
    assert_eq!(zone.slot(other).current(), Some(b));
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 1);
    assert_eq!(idle_cpu.wfis, 0);
}

// ---------------------------------------------------------------------------
// EL1 increment 2, step 2: switching address spaces in the guest
// (contract `kernel.el1.address-space-switch`).

/// The other process of the two-process cases.
const OTHER_MM: u64 = 9;
const IDLE_TTBR: u64 = 0x0000_0000_4000_0000;
const TTBR_MM: u64 = (7 << 48) | 0x7000_0000;
const TTBR_OTHER: u64 = (9 << 48) | 0x9000_0000;

/// Publish `mm` (open) with `ttbr` the way the host does at its first load.
fn publish_space(zone: &ZoneTables, mm: u64, ttbr: u64) -> carrick_sched_core::SpaceIndex {
    zone.spaces.set_idle_ttbr(IDLE_TTBR);
    let index = zone.spaces.publish_closed(mm, ttbr, ttbr).unwrap();
    zone.spaces.open(index);
    index
}

/// Park thread `tid` of `mm` on `uaddr`, then wake it from the host into the
/// guest: it is queued, ready at EL0, on a slot in the guest that may run it
/// (here the only one, `SLOT`).
fn queue_foreign(zone: &ZoneTables, tid: u64, mm: u64, uaddr: u64, ctx: ThreadCtx) -> RecordId {
    queue_foreign_binding(
        zone,
        ThreadIdentity {
            mm,
            ..identity(tid)
        },
        uaddr,
        ctx,
    )
}

fn queue_foreign_binding(
    zone: &ZoneTables,
    binding: ThreadIdentity,
    uaddr: u64,
    ctx: ThreadCtx,
) -> RecordId {
    let mm = binding.mm;
    let guard = zone
        .lock(ZoneTables::bucket_of_with_context(mm, uaddr), &HostWait)
        .unwrap();
    let record = zone.alloc_record(binding).unwrap();
    // SAFETY: freshly allocated and unpublished.
    unsafe {
        *zone.record(record).ctx_mut() = Aarch64ParkedContext::from_register(
            ctx,
            if mm == MM { TTBR_MM } else { TTBR_OTHER },
            mm,
            binding.generation,
        )
    };
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, mm, uaddr, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    let mut placed = 0;
    let woken = zone.wake_host(
        guard,
        mm,
        uaddr,
        u32::MAX,
        1,
        true,
        &mut |_| panic!("no slot could run the woken thread"),
        &mut |_| placed += 1,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert_eq!((woken, placed), (1, 1));
    record
}

/// The loaded thread A (address space 7) waits while a thread B of another
/// process (address space 9) is queued on its vCPU: EL1 parks A and runs B
/// in B's address space, with no host exit. The vCPU goes to the maintenance
/// root, publishes 9 in its occupancy slot, reads 9's gate, then installs 9's
/// roots. B's wait then hands the vCPU back to A in 7 the same way.
#[test]
fn a_futex_wait_switches_the_vcpu_to_another_process_in_guest() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    let b = queue_foreign_binding(
        &zone,
        ThreadIdentity {
            mm: OTHER_MM,
            lifecycle_page: 0x40000,
            control_slot: 0x50000,
            ..identity(202)
        },
        b_addr,
        thread_ctx(0xB, b_addr),
    );
    let task = task_for(101);
    task.publish_lifecycle(0x10000, 0x20000);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    cpu.ttbr = (TTBR_MM, TTBR_MM);

    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(frame.elr, 0xB << 12, "B runs");
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    assert_eq!(
        cpu.translations,
        [(IDLE_TTBR, IDLE_TTBR), (TTBR_OTHER, TTBR_OTHER)],
        "maintenance root, then B's roots"
    );
    assert_eq!(zone.installed_space(SLOT), OTHER_MM);
    assert_eq!(zone.slot(SLOT).mm(), MM, "the executor still has A loaded");
    assert_eq!(task.mm.key.load(Ordering::Relaxed), OTHER_MM);
    assert_eq!(task.execution.task.load(Ordering::Relaxed), 202);
    assert_eq!(
        task.metadata.lifecycle_page.load(Ordering::Acquire),
        0x40000
    );
    assert_eq!(task.metadata.control_slot.load(Ordering::Acquire), 0x50000);
    assert_eq!(zone.counters.el1_space_switches.load(Ordering::Relaxed), 1);

    // A is woken from another vCPU of its process (here the host) onto its
    // home slot; B waits and the vCPU goes back to A in address space 7.
    {
        let guard = zone
            .lock(ZoneTables::bucket_of_with_context(MM, a_addr), &HostWait)
            .unwrap();
        let woken = zone.wake_host(
            guard,
            MM,
            a_addr,
            u32::MAX,
            1,
            true,
            &mut |_| panic!("A's home slot is in the guest"),
            &mut |_| {},
            &carrick_sched_core::OwedPasses::new(),
        );
        assert_eq!(woken, 1);
    }
    set_op(&mut frame, b_addr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(frame.elr, 0xA << 12, "A runs again");
    assert_eq!(cpu.ttbr, (TTBR_MM, TTBR_MM));
    assert_eq!(zone.installed_space(SLOT), MM);
    assert_eq!(task.mm.key.load(Ordering::Relaxed), MM);
    assert_eq!(
        task.metadata.lifecycle_page.load(Ordering::Acquire),
        0x10000
    );
    assert_eq!(task.metadata.control_slot.load(Ordering::Acquire), 0x20000);
    assert_eq!(zone.counters.el1_space_switches.load(Ordering::Relaxed), 2);
    assert!(
        cpu.asid_invalidations.is_empty(),
        "no TLB flush on a switch"
    );
}

/// A raised gate (a page-table pause of B's address space, or its ASID
/// retiring) refuses the install: B goes back to the head of the run queue,
/// the vCPU holds no address space and leaves for its executor, which takes
/// B ([`ZoneTables::take_service_head`]) and loads it through the host.
#[test]
fn a_raised_gate_sends_the_thread_to_its_executor() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    let other = publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    let b = queue_foreign(&zone, 202, OTHER_MM, b_addr, thread_ctx(0xB, b_addr));
    zone.spaces.raise(other);
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(
        serve(&mut frame, &task, &zone, &mut cpu),
        Some(Served::Idle)
    );
    assert!(matches!(
        zone.record(b).claim(),
        Claim::Queued { slot, .. } if slot == SLOT
    ));
    assert_eq!(zone.slot(SLOT).current(), None);
    // The placement hint already saw the gate raised, so EL1 never left A's
    // space: the vCPU still holds exactly the space its root translates.
    assert_eq!(zone.installed_space(SLOT), MM);
    assert!(cpu.translations.is_empty());
    assert_eq!(
        zone.take_service_head(SLOT, &carrick_sched_core::OwedPasses::new())
            .map(|r| r.id),
        Some(b),
        "the executor takes B"
    );

    // The gate raised between the hint and the install (the Dekker case):
    // the install is refused after the slot was published, and the slot is
    // emptied again (the vCPU is on the maintenance root by then).
    zone.spaces.lower(other);
    assert!(zone.spaces.is_open(OTHER_MM));
    let here = carrick_sched_core::ExecutionSlot::zone(SLOT);
    zone.occupancy.vacate_any(here);
    let index = zone.spaces.find(OTHER_MM).unwrap();
    zone.spaces.raise(index);
    assert_eq!(zone.install_space(SLOT, OTHER_MM), None);
    assert_eq!(zone.installed_space(SLOT), 0, "nothing installed");
    assert_eq!(zone.slot(SLOT).mm(), MM, "the executor still has A loaded");
    assert_eq!(zone.counters.el1_space_refusals.load(Ordering::Relaxed), 1);
}

/// #3519: a woken thread whose switch-in a raised gate refuses keeps its
/// wake. Selecting B consumes its `Woken` handback (#3401); the refused
/// install undoes that switch-in, so it hands the wake back with B. Once the
/// gate is lowered, the vCPU's idle loop switches B in again and B's futex
/// wait returns its wake result, never the argument registers it parked with.
#[test]
fn a_gate_refused_woken_thread_resumes_with_its_wake_result() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    let other = publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    let b_ctx = thread_ctx(0xB, b_addr);
    let b = queue_foreign(&zone, 202, OTHER_MM, b_addr, b_ctx);
    assert_eq!(zone.record(b).handback(), Some(Handback::Woken));
    let woken = zone.record(b).result();
    assert_ne!(
        woken, b_ctx.x[0],
        "the wake result must differ from B's parked x0"
    );
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    // B's address space pauses between the placement hint and the install
    // (the Dekker case): A's wait switches B in, consuming its wake, the
    // vCPU moves to the maintenance root, and the install is refused.
    std::thread_local! {
        static PAUSE: core::cell::Cell<*const ZoneTables> =
            const { core::cell::Cell::new(core::ptr::null()) };
    }
    PAUSE.with(|zone_ptr| zone_ptr.set(&*zone));
    cpu.on_set_translation = Some(|ttbr0| {
        assert_eq!(
            ttbr0, IDLE_TTBR,
            "the switch-in leaves for the maintenance root"
        );
        PAUSE.with(|zone_ptr| {
            // SAFETY: the zone outlives the serve this hook runs inside.
            let zone = unsafe { &*zone_ptr.get() };
            zone.spaces.raise(zone.spaces.find(OTHER_MM).unwrap());
        });
    });
    assert_eq!(
        serve(&mut frame, &task, &zone, &mut cpu),
        Some(Served::Idle)
    );
    assert!(matches!(
        zone.record(b).claim(),
        Claim::Queued { slot, .. } if slot == SLOT
    ));
    assert_eq!(
        zone.record(b).handback(),
        Some(Handback::Woken),
        "the refused switch-in hands B's wake back"
    );
    assert_eq!(zone.counters.el1_space_refusals.load(Ordering::Relaxed), 1);

    // The gate lowers; the idle loop runs B, whose wait returns its wake.
    zone.spaces.lower(other);
    cpu.pending.push_back(GIC_RESCHED_INTID);
    let served = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
    }
    .idle(&mut frame, ETIMEDOUT_RESULT);
    assert_eq!(served, Served::Returned { switched: true });
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    assert_eq!(frame.elr, b_ctx.pc, "B resumes after its futex wait");
    assert_eq!(
        frame.x[0], woken,
        "B's futex wait returns its wake result (#3519)"
    );
}

/// #3061 S2a, the neutral idle pass on ARM's production entry
/// (`Sched::idle`): a thread queued after the pass's scan and before its
/// IdleWfi publication is never slept past. Its waker saw a polling slot, so
/// it sent no SGI: only the publication's own refusal
/// ([`ZoneTables::enter_idle`]) keeps the vCPU out of WFI, and the next pass
/// takes the thread. The window is the move to the maintenance root, the
/// last step before the publication.
#[test]
fn a_thread_queued_between_the_idle_scan_and_its_wfi_publication_is_not_slept_past() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    assert_eq!(
        zone.install_space(SLOT, MM).map(|grant| grant.ttbr0),
        Some(TTBR_MM)
    );
    let b_word = AtomicU32::new(0);
    let b_addr = b_word.as_ptr() as u64;
    let b_ctx = thread_ctx(0xB, b_addr);
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, 0, FUTEX_WAIT_PRIVATE, 0);
    // One poll ends the spin, so the second pass gets ready to sleep.
    cpu.spin_ticks = cpu.freq;
    std::thread_local! {
        static WINDOW: core::cell::Cell<(*const ZoneTables, u64, Option<RecordId>)> =
            const { core::cell::Cell::new((core::ptr::null(), 0, None)) };
    }
    WINDOW.with(|window| window.set((&*zone, b_addr, None)));
    cpu.on_set_translation = Some(|ttbr0| {
        assert_eq!(ttbr0, IDLE_TTBR, "the pass parks on the maintenance root");
        WINDOW.with(|window| {
            let (zone_ptr, b_addr, _) = window.get();
            // SAFETY: the zone outlives the idle call this hook runs inside.
            let zone = unsafe { &*zone_ptr };
            assert_eq!(
                zone.slot(SLOT).state(),
                carrick_sched_core::SlotState::IdleSpin,
                "the window is past the scan and before the IdleWfi publication"
            );
            let b = queue_foreign(zone, 202, OTHER_MM, b_addr, thread_ctx(0xB, b_addr));
            window.set((zone_ptr, b_addr, Some(b)));
        });
    });
    let served = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
    }
    .idle(&mut frame, ETIMEDOUT_RESULT);
    let b = WINDOW
        .with(|window| window.get().2)
        .expect("the pass reached its sleep preparation");
    assert_eq!(cpu.wfis, 0, "the vCPU never slept past the queued thread");
    assert_eq!(zone.counters.el1_wfi_entries.load(Ordering::Relaxed), 0);
    assert!(
        cpu.sgis.is_empty() && cpu.pending.is_empty(),
        "no vector ended a sleep"
    );
    assert_eq!(served, Served::Returned { switched: true });
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    assert_eq!(frame.elr, b_ctx.pc, "B resumes after its futex wait");
}

/// #1100 W1: an idle exit through the entry's seal (`carrick_el1_syscall`'s
/// last step) leaves the slot vacant on the maintenance root, whichever
/// producer chose `Idle`; the other exits keep the thread's space, since the
/// thread (or its host task) stays loaded. The scheduler arm here is the
/// production futex wait whose queued head's space is paused, the shape the
/// signed trace caught (an idle exit that kept space 2).
#[test]
fn every_idle_exit_through_the_entry_seal_vacates_the_slot() {
    use carrick_el1_abi::Action;
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    let other = publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    let _b = queue_foreign(&zone, 202, OTHER_MM, b_addr, thread_ctx(0xB, b_addr));
    zone.spaces.raise(other);
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    cpu.ttbr = (TTBR_MM, TTBR_MM);
    assert_eq!(
        serve(&mut frame, &task, &zone, &mut cpu),
        Some(Served::Idle)
    );
    assert_eq!(zone.installed_space(SLOT), MM, "the producer kept 7");
    let exit = crate::dispatch::seal_entry_exit_with(&frame, Action::Idle, &zone, &mut cpu);
    assert!(matches!(&exit, El1Exit::Idle(vacated) if vacated.slot() == SLOT));
    assert_eq!(exit.encode().raw(), Action::Idle as u64);
    assert_eq!(zone.installed_space(SLOT), 0, "the seal vacated the slot");
    assert_eq!(
        cpu.ttbr,
        (IDLE_TTBR, IDLE_TTBR),
        "root first, then the word"
    );

    // Any producer: a word some arm kept (here installed directly) is
    // vacated by the seal all the same; a vacant slot stays vacant.
    for (installed, live) in [(MM, TTBR_MM), (0, IDLE_TTBR)] {
        if installed != 0 {
            assert!(zone.install_space(SLOT, installed).is_some());
        }
        cpu.ttbr = (live, live);
        let exit = crate::dispatch::seal_entry_exit_with(&frame, Action::Idle, &zone, &mut cpu);
        assert!(matches!(exit, El1Exit::Idle(_)));
        assert_eq!(zone.installed_space(SLOT), 0);
        assert_eq!(cpu.ttbr, (IDLE_TTBR, IDLE_TTBR));
    }

    // Exits that keep the thread loaded keep its space.
    assert!(zone.install_space(SLOT, MM).is_some());
    cpu.ttbr = (TTBR_MM, TTBR_MM);
    for (action, sealed) in [
        (Action::Served, El1Exit::Served),
        (Action::Forward, El1Exit::Forward),
        (Action::ServedWithWork, El1Exit::ServedWithWork),
        (Action::HostCustody, El1Exit::HostCustody),
    ] {
        let raw = action as u64;
        let exit = crate::dispatch::seal_entry_exit_with(&frame, action, &zone, &mut cpu);
        assert_eq!(exit, sealed);
        assert_eq!(exit.encode().raw(), raw);
        assert_eq!(zone.installed_space(SLOT), MM);
        assert_eq!(cpu.ttbr, (TTBR_MM, TTBR_MM));
    }
}

/// The #1100 sequence on one slot: thread A (space 7) waits while the
/// queued head B (space 9) needs its executor, so the entry leaves with
/// `Idle`; the host takes B, wakes A onto its home slot, and its idle entry
/// rewrites both roots to the maintenance root (`run_idle_entry_on_vcpu`).
/// Then A switches in. Returns the switch-in's outcome; `seal` is whether
/// the idle exit went through the entry's seal.
fn idle_round_trip_then_switch_in(
    seal: bool,
) -> (
    std::thread::Result<carrick_el1_abi::Action>,
    carrick_zeroed_pages::ZeroedBox<ZoneTables>,
    FakeCpu,
    u64,
) {
    round_trip_then_switch_in(seal, IDLE_TTBR, |_| {})
}

/// [`idle_round_trip_then_switch_in`] with the root the host leaves live
/// before the switch-in, and `before` run on the zone just before it.
fn round_trip_then_switch_in(
    seal: bool,
    live_at_entry: u64,
    before: impl FnOnce(&ZoneTables),
) -> (
    std::thread::Result<carrick_el1_abi::Action>,
    carrick_zeroed_pages::ZeroedBox<ZoneTables>,
    FakeCpu,
    u64,
) {
    const TRIP: SlotId = SlotId::new(47);
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    let other = publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, TRIP, MM, None, 0);
    zone.enter_guest(TRIP);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    let b = queue_foreign(&zone, 202, OTHER_MM, b_addr, thread_ctx(0xB, b_addr));
    assert!(matches!(
        zone.record(b).claim(),
        Claim::Queued { slot, .. } if slot == TRIP
    ));
    zone.spaces.raise(other);
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    frame.slot = u64::from(TRIP.raw());
    cpu.ttbr = (TTBR_MM, TTBR_MM);
    let counters = counters();
    assert_eq!(
        serve_on(TRIP, &mut frame, &task, &zone, &mut cpu, counters),
        Some(Served::Idle)
    );
    if seal {
        let _ = crate::dispatch::seal_entry_exit_with(
            &frame,
            carrick_el1_abi::Action::Idle,
            &zone,
            &mut cpu,
        );
    }
    let switches_before = zone.counters.el1_space_switches.load(Ordering::Relaxed);
    assert_eq!(
        zone.take_service_head(TRIP, &carrick_sched_core::OwedPasses::new())
            .map(|r| r.id),
        Some(b)
    );
    {
        let guard = zone
            .lock(ZoneTables::bucket_of_with_context(MM, a_addr), &HostWait)
            .unwrap();
        let woken = zone.wake_host(
            guard,
            MM,
            a_addr,
            u32::MAX,
            1,
            true,
            &mut |_| panic!("A's home slot is in the guest"),
            &mut |_| {},
            &carrick_sched_core::OwedPasses::new(),
        );
        assert_eq!(woken, 1);
    }
    // `run_idle_entry_on_vcpu`: both roots to the maintenance root.
    cpu.set_translation(live_at_entry, live_at_entry);
    cpu.translations.clear();
    before(&zone);
    let mut idle_frame = TrapFrame {
        slot: u64::from(TRIP.raw()),
        ..TrapFrame::default()
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Sched {
            handoff: None,
            zone: &zone,
            slot: TRIP,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        }
        .serve_idle_entry(&mut idle_frame)
    }));
    (outcome, zone, cpu, switches_before)
}

/// #1100 W2 and the switch budget: across the host idle entry, A switches
/// in with exactly one install of its own root (one space switch, one
/// translation write), because the idle exit vacated the slot.
#[test]
fn a_switch_in_after_a_sealed_idle_exit_installs_its_own_root_once() {
    let (outcome, zone, cpu, switches_before) = idle_round_trip_then_switch_in(true);
    assert_eq!(outcome.expect("A runs"), carrick_el1_abi::Action::Served);
    assert_eq!(cpu.ttbr, (TTBR_MM, TTBR_MM), "A runs on its own root");
    assert_eq!(cpu.translations, [(TTBR_MM, TTBR_MM)], "one install");
    assert_eq!(
        zone.counters.el1_space_switches.load(Ordering::Relaxed) - switches_before,
        1,
        "one space switch per idle round trip"
    );
    assert_eq!(zone.installed_space(SlotId::new(47)), MM);
}

/// #1100 review: a kept word is authenticated against the space's open
/// grant, not only the root register. With the word and the live root both
/// naming 7, the switch-in keeps them only while 7's gate is open with
/// nothing owed: a raised gate sends A back through the installer protocol
/// (the vCPU leaves 7 and the install is refused, so A goes to its
/// executor), and an owed foreign-COW invalidation is performed by a
/// reinstall instead of being skipped.
#[test]
fn a_kept_word_runs_only_on_an_open_grant_with_nothing_owed() {
    let (outcome, _zone, cpu, _) = round_trip_then_switch_in(false, TTBR_MM, |_| {});
    assert_eq!(outcome.expect("A runs"), carrick_el1_abi::Action::Served);
    assert!(cpu.translations.is_empty(), "kept: no install");

    let (outcome, zone, cpu, _) = round_trip_then_switch_in(false, TTBR_MM, |zone| {
        zone.spaces.raise(zone.spaces.find(MM).unwrap());
    });
    assert_eq!(outcome.expect("no fatal"), carrick_el1_abi::Action::Idle);
    assert_eq!(cpu.ttbr, (IDLE_TTBR, IDLE_TTBR), "A did not run on 7");
    assert_eq!(
        cpu.translations,
        [(IDLE_TTBR, IDLE_TTBR)],
        "left, then refused"
    );
    assert_eq!(zone.installed_space(SlotId::new(47)), 0);

    let (outcome, _zone, cpu, _) = round_trip_then_switch_in(false, TTBR_MM, |zone| {
        zone.spaces.note_cow(zone.spaces.find(MM).unwrap());
    });
    assert_eq!(outcome.expect("A runs"), carrick_el1_abi::Action::Served);
    assert_eq!(
        cpu.asid_invalidations,
        [TTBR_MM],
        "the owed invalidation ran"
    );
    assert_eq!(cpu.translations.last(), Some(&(TTBR_MM, TTBR_MM)));
}

/// #1100 R1, red without the seal: an idle exit that keeps the word (the
/// pre-fix behaviour of every `Idle` producer but the native-service park)
/// is caught at the switch-in, which authenticates the live root against
/// the space's published root instead of trusting the word.
#[test]
fn a_switch_in_that_trusts_a_kept_word_over_the_idle_root_is_a_stale_root_fatal() {
    let (outcome, zone, cpu, _) = idle_round_trip_then_switch_in(false);
    let fatal = outcome.expect_err("A must not run on the maintenance root");
    let text = fatal
        .downcast_ref::<std::string::String>()
        .map(std::string::String::as_str)
        .unwrap_or_default();
    assert_eq!(
        text,
        std::format!(
            "switch-in on a stale root: slot=47 mm=7 live={IDLE_TTBR:#x} expected={TTBR_MM:#x}"
        )
    );
    assert!(cpu.translations.is_empty(), "nothing was installed");
    assert_eq!(zone.installed_space(SlotId::new(47)), MM);
}

#[test]
fn left_checkpoint_skips_selected_frame_and_runs_next_record() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let first_word = AtomicU32::new(0);
    let second_word = AtomicU32::new(0);
    let first_addr = first_word.as_ptr() as u64;
    let second_addr = second_word.as_ptr() as u64;
    let first = queue_foreign(&zone, 202, MM, first_addr, thread_ctx(0xB, first_addr));
    let second = queue_foreign(&zone, 203, MM, second_addr, thread_ctx(0xC, second_addr));
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, first_addr, FUTEX_WAIT_PRIVATE, 0);
    cpu.resume_once = Some(ResumeAction::Left);
    let original = frame.x[1];
    let result = (Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
    })
    .run_next(&mut frame, 0);
    assert_eq!(result, Served::Returned { switched: true });
    assert_eq!(zone.slot(SLOT).current(), Some(second));
    assert_ne!(frame.x[1], original);
    assert_eq!(frame.elr, thread_ctx(0xC, second_addr).pc);
    assert!(matches!(zone.record(first).claim(), Claim::OnCpu { .. }));
}

#[test]
fn syscall_retry_preserves_arguments_and_reenters_the_svc() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let word = AtomicU32::new(0);
    let address = word.as_ptr() as u64;
    let context = thread_ctx(0xB, address);
    let record = queue_foreign(&zone, 202, MM, address, context);
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, address, FUTEX_WAIT_PRIVATE, 0);
    cpu.resume_once = Some(ResumeAction::RetrySyscall);

    assert_eq!(
        (Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: counters(),
        })
        .run_next(&mut frame, 0),
        Served::Returned { switched: true }
    );
    assert_eq!(zone.slot(SLOT).current(), Some(record));
    assert_eq!(frame.x, context.x, "wake result must not replace x0");
    assert_eq!(frame.elr, context.pc - 4);
}

#[test]
fn left_checkpoint_host_exit_keeps_the_prior_frame() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let word = AtomicU32::new(0);
    let address = word.as_ptr() as u64;
    queue_foreign(&zone, 202, MM, address, thread_ctx(0xB, address));
    let task = task_for(101);
    task.linux.mark_pending_host_work();
    let (mut frame, mut cpu) = live(0xA, address, FUTEX_WAIT_PRIVATE, 0);
    let saved_x = frame.x;
    let saved_elr = frame.elr;
    cpu.resume_once = Some(ResumeAction::Left);
    assert_eq!(
        (Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: counters(),
        })
        .run_next(&mut frame, 0),
        Served::Idle
    );
    assert_eq!(frame.x, saved_x);
    assert_eq!(frame.elr, saved_elr);
}

#[test]
fn idle_left_checkpoint_selects_the_next_runnable_record() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let first_word = AtomicU32::new(0);
    let second_word = AtomicU32::new(0);
    let first_addr = first_word.as_ptr() as u64;
    let second_addr = second_word.as_ptr() as u64;
    queue_foreign(&zone, 202, MM, first_addr, thread_ctx(0xB, first_addr));
    let second = queue_foreign(&zone, 203, MM, second_addr, thread_ctx(0xC, second_addr));
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, first_addr, FUTEX_WAIT_PRIVATE, 0);
    cpu.resume_once = Some(ResumeAction::Left);
    assert_eq!(
        (Sched {
            handoff: None,
            zone: &zone,
            slot: SLOT,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: counters(),
        })
        .idle(&mut frame, 0),
        Served::Returned { switched: true }
    );
    assert_eq!(zone.slot(SLOT).current(), Some(second));
    assert_eq!(frame.elr, thread_ctx(0xC, second_addr).pc);
}

/// A foreign-COW publication for B's address space is covered by one
/// broadcast invalidation of its ASID before its roots are installed, once.
#[test]
fn an_owed_cow_invalidation_runs_before_the_install() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    let other = publish_space(&zone, OTHER_MM, TTBR_OTHER);
    zone.spaces.note_cow(other);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let a_word = AtomicU32::new(0);
    let b_word = AtomicU32::new(0);
    let (a_addr, b_addr) = (a_word.as_ptr() as u64, b_word.as_ptr() as u64);
    queue_foreign(&zone, 202, OTHER_MM, b_addr, thread_ctx(0xB, b_addr));
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, a_addr, FUTEX_WAIT_PRIVATE, 0);
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert_eq!(cpu.asid_invalidations, [TTBR_OTHER]);
    assert_eq!(zone.spaces.grant(other, OTHER_MM).unwrap().cow_owed, None);
    assert_eq!(
        zone.counters.el1_cow_invalidations.load(Ordering::Relaxed),
        1
    );
}

/// A vCPU that parks in WFI holds no address space: it switches to the
/// maintenance root and empties its occupancy slot, so no pause of the
/// process it ran kicks it; the wake reinstalls the space.
#[test]
fn a_vcpu_in_wfi_holds_no_address_space() {
    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    let word = AtomicU32::new(0);
    let uaddr = word.as_ptr() as u64;
    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xA, uaddr, FUTEX_WAIT_PRIVATE, 0);
    cpu.ttbr = (TTBR_MM, TTBR_MM);
    let ts = libc_timespec(0, 5_000_000);
    frame.x[3] = &ts as *const [u64; 2] as u64;
    assert_eq!(serve(&mut frame, &task, &zone, &mut cpu), SWITCHED);
    assert!(cpu.wfis >= 1);
    assert_eq!(
        cpu.translations,
        [(IDLE_TTBR, IDLE_TTBR), (TTBR_MM, TTBR_MM)],
        "left for WFI, reinstalled for the timeout"
    );
    assert_eq!(zone.installed_space(SLOT), MM);
}

/// A vCPU in the idle entry (its executor has no task loaded) runs no
/// thread itself and switches no address space: a thread woken with only
/// such a vCPU in the guest goes to its host continuation, whose executor
/// loads it. (Running threads from the idle entry lost a host control claim
/// raced against the idle exit: exit_group waited forever on a sibling.)
#[test]
fn the_idle_entry_runs_no_thread_itself() {
    let zone = zone();
    publish_space(&zone, OTHER_MM, TTBR_OTHER);
    let idle = SlotId::new(6);
    host_publish(&zone, idle, 0, None, 0);
    zone.enter_guest(idle);
    let b_word = AtomicU32::new(0);
    let b_addr = b_word.as_ptr() as u64;
    let guard = zone
        .lock(
            ZoneTables::bucket_of_with_context(OTHER_MM, b_addr),
            &HostWait,
        )
        .unwrap();
    let record = zone
        .alloc_record(ThreadIdentity {
            mm: OTHER_MM,
            ..identity(202)
        })
        .unwrap();
    // SAFETY: freshly allocated and unpublished.
    unsafe {
        *zone.record(record).ctx_mut() =
            Aarch64ParkedContext::from_register(thread_ctx(0xB, b_addr), TTBR_OTHER, OTHER_MM, 1)
    };
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, OTHER_MM, b_addr, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    let (mut handed, mut placed) = (0, 0);
    let woken = zone.wake_host(
        guard,
        OTHER_MM,
        b_addr,
        u32::MAX,
        1,
        true,
        &mut |_| handed += 1,
        &mut |_| placed += 1,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert_eq!((woken, handed, placed), (1, 1, 0), "handed to the host");
    assert_eq!(zone.installed_space(idle), 0);
    assert!(!zone.executor_has_task(idle));
}

#[test]
fn el1_ipc_wait_cross_mm_resume_restores_arguments_and_owned_operation() {
    use super::object_wait::OperationResumePc;
    use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};

    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    publish_space(&zone, OTHER_MM, TTBR_OTHER);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let key_a = ObjectWaitKey::new(1, 3).unwrap();
    let key_b = ObjectWaitKey::new(2, 3).unwrap();
    zone.bind_object_wait(key_a, &HostWait, &|owned| {
        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
    })
    .unwrap();
    zone.bind_object_wait(key_b, &HostWait, &|owned| {
        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
    })
    .unwrap();
    let b = zone
        .alloc_record(ThreadIdentity {
            mm: OTHER_MM,
            ..identity(202)
        })
        .unwrap();
    // Same user VA and numeric fd in two different processes. The operation
    // handles, task generations and saved MM decide which buffer is touched.
    let mut b_ctx = thread_ctx(0xb, 0x4000);
    b_ctx.x[0] = 5;
    b_ctx.x[1] = 0x4000;
    b_ctx.pc = 0x8000;
    // SAFETY: freshly allocated, unpublished record.
    unsafe {
        *zone.record(b).ctx_mut() =
            Aarch64ParkedContext::from_register(b_ctx, TTBR_OTHER, OTHER_MM, 1)
    };
    let guard = zone
        .object_wait(key_b, &HostWait, &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .unwrap();
    guard
        .park(guard.snapshot(), b, OperationToken::new(202, 4).unwrap())
        .unwrap();
    drop(guard);

    let task = task_for(101);
    let (mut frame, mut cpu) = live(0xa, 0x4000, FUTEX_WAIT_PRIVATE, 0);
    frame.x[0] = 5;
    frame.x[1] = 0x4000;
    let a_args = frame.x;
    let a_pc = OperationResumePc::new(0x9000).unwrap();
    let counter = counters();
    let mut sched = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counter,
    };
    let (report, effects) = sched.notify_object(key_b).unwrap();
    assert_eq!(report.queued, 1);
    sched.finish_object_wake(effects);
    // SAFETY: this fixture exclusively owns the blocked object's state.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
            sched.observe_object(key_a).unwrap(),
        )
    };
    let parked = sched
        .park_object(
            &frame,
            key_a,
            snapshot,
            a_pc,
            OperationToken::new(101, 4).unwrap(),
            None,
        )
        .unwrap();
    // The park owes its switch to the entry, which runs it (#3093).
    assert_eq!(sched.defer_after_object_park(parked), Some(Served::Idle));
    assert_eq!(sched.run_entry_switch(&mut frame), SWITCHED);
    assert_eq!(frame.x, b_ctx.x);
    assert_eq!(frame.elr, b_ctx.pc);
    assert_eq!(sched.cpu.ttbr, (TTBR_OTHER, TTBR_OTHER));
    assert_eq!(task.mm.key.load(Ordering::Acquire), OTHER_MM);
    task.mm.key.store(MM, Ordering::Release);
    assert_eq!(
        sched.take_object_operation(),
        Err(carrick_sched_core::object_wait::ObjectWaitError::Stale)
    );
    assert!(zone.record(b).has_object_operation());
    task.mm.key.store(OTHER_MM, Ordering::Release);
    assert_eq!(
        sched.take_object_operation().unwrap(),
        OperationToken::new(202, 4)
    );
    assert_eq!(sched.take_object_operation().unwrap(), None);
    let (report, effects) = sched.notify_object(key_a).unwrap();
    assert_eq!(report.queued, 1);
    sched.finish_object_wake(effects);
    // SAFETY: this fixture exclusively owns the blocked object's state.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
            sched.observe_object(key_b).unwrap(),
        )
    };
    let parked = sched
        .park_object(
            &frame,
            key_b,
            snapshot,
            OperationResumePc::new(b_ctx.pc).unwrap(),
            OperationToken::new(202, 5).unwrap(),
            None,
        )
        .unwrap();
    // The park owes its switch to the entry, which runs it (#3093).
    assert_eq!(sched.defer_after_object_park(parked), Some(Served::Idle));
    assert_eq!(sched.run_entry_switch(&mut frame), SWITCHED);
    assert_eq!(frame.x, a_args);
    assert_eq!(frame.elr, 0x9000);
    assert_eq!(sched.cpu.ttbr, (TTBR_MM, TTBR_MM));
    assert_eq!(task.execution.task.load(Ordering::Acquire), 101);
    assert_eq!(
        sched.take_object_operation().unwrap(),
        OperationToken::new(101, 4)
    );
    assert_eq!(
        zone.counters
            .host_service_placements
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(zone.counters.el1_service_exits.load(Ordering::Acquire), 0);
}

#[test]
fn el1_ipc_wait_cross_slot_wake_sends_sgi_after_queue_unlock() {
    use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};

    let zone = zone();
    let other = SlotId::new(4);
    for slot in [SLOT, other] {
        host_publish(&zone, slot, MM, None, 0);
        zone.enter_guest(slot);
    }
    let target = super::sgi_target_of(0x8000_0004);
    zone.slot(other).set_sgi_target(target);
    let key = ObjectWaitKey::new(1, 1).unwrap();
    zone.bind_object_wait(key, &HostWait, &|owned| {
        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
    })
    .unwrap();
    let record = zone.current_or_new(other, identity(202)).unwrap();
    let guard = zone
        .object_wait(key, &HostWait, &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .unwrap();
    guard
        .park(
            guard.snapshot(),
            record,
            OperationToken::new(202, 1).unwrap(),
        )
        .unwrap();
    drop(guard);
    let task = task_for(101);
    let mut cpu = FakeCpu::default();
    let mut sched = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
    };
    let (report, effects) = sched.notify_object(key).unwrap();
    assert_eq!(report.queued, 1);
    assert_eq!(zone.slot(other).queued(), 1);
    assert!(sched.cpu.sgis.is_empty());
    // Lock reacquisition proves the notification returned with no lock held.
    drop(
        zone.object_wait(key, &carrick_sched_core::BoundedSpin(0), &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .unwrap(),
    );
    sched.finish_object_wake(effects);
    assert_eq!(
        sched.cpu.sgis,
        [target | (u64::from(GIC_RESCHED_INTID) << 24)]
    );
    assert!(!task.linux.has_pending_host_work());
}

#[test]
fn arm_native_wake_effects_reschedule_other_vcpu() {
    let zone = zone();
    let other = SlotId::new(4);
    for slot in [SLOT, other] {
        host_publish(&zone, slot, MM, None, 0);
        zone.enter_guest(slot);
    }
    let target = super::sgi_target_of(0x8000_0004);
    zone.slot(other).set_sgi_target(target);
    let mut effects = carrick_sched_core::WakeEffects::default();
    effects.request_reschedule(other);
    let mut sent = std::vec::Vec::new();
    let mut pending = std::vec::Vec::new();
    super::object_wait::deliver_effects_with(
        &zone,
        Some(SLOT),
        carrick_sched_core::Waker::El1 { slot: SLOT },
        effects,
        false,
        |slot, target| sent.push((slot, target)),
        (|slot| pending.push(slot), || {}),
    );
    assert_eq!(sent, [(other, target)]);
    assert!(pending.is_empty());
}

#[test]
fn host_release_delivers_cross_slot_wake_and_deferred_handback() {
    let zone = zone();
    let other = SlotId::new(4);
    host_publish(&zone, other, MM, None, 0);
    zone.enter_guest(other);
    let target = super::sgi_target_of(0x8000_0004);
    zone.slot(other).set_sgi_target(target);
    let mut effects = carrick_sched_core::WakeEffects::default();
    effects.request_reschedule(other);
    let mut sent = std::vec::Vec::new();
    let mut all_pending = 0;
    super::object_wait::deliver_effects_with(
        &zone,
        None,
        carrick_sched_core::Waker::Host,
        effects,
        true,
        |slot, value| sent.push((slot, value)),
        (
            |_slot| panic!("host completion has no owning slot"),
            || all_pending += 1,
        ),
    );
    assert_eq!(sent, [(other, target)]);
    assert_eq!(all_pending, 1);
}

/// Fixed pre-extraction trace: save A, load B, save B, load A, then roots/timer/
/// wake. The FP/TLS negative control makes loss visible before refactoring.
#[test]
fn arm_fake_backend_context_trace_is_unchanged() {
    let a = thread_ctx(0xa, 0x1000);
    let b = thread_ctx(0xb, 0x2000);
    let (mut frame, mut cpu) = live(0xa, 0x1000, FUTEX_WAIT_PRIVATE, 0);
    frame.x = a.x;
    let mut saved = Aarch64ParkedContext::ZERO;
    cpu.save(&frame, &mut saved);
    assert_eq!(saved.native.x, a.x);
    assert_eq!(saved.native.pc, a.pc);
    assert_eq!(saved.native.pstate, a.pstate);
    assert_eq!(saved.native.sp_el0, a.sp_el0);
    assert_eq!(saved.native.tpidr_el0, a.tpidr_el0);
    assert_eq!(saved.native.tpidrro_el0, a.tpidrro_el0);
    assert_eq!(saved.native.contextidr_el1, a.contextidr_el1);
    assert_eq!(saved.native.v, a.v, "ARM FP state must survive the seam");
    assert_eq!(saved.native.fpsr, a.fpsr);
    assert_eq!(saved.native.fpcr, a.fpcr);
    cpu.load(
        &mut frame,
        &Aarch64ParkedContext::from_register(b, TTBR_MM, MM, 1),
    );
    cpu.save(&frame, &mut saved);
    assert_eq!(saved.native.x, b.x);
    assert_eq!(saved.native.pc, b.pc);
    assert_eq!(saved.native.pstate, b.pstate);
    assert_eq!(saved.native.sp_el0, b.sp_el0);
    assert_eq!(saved.native.tpidr_el0, b.tpidr_el0);
    assert_eq!(saved.native.tpidrro_el0, b.tpidrro_el0);
    assert_eq!(saved.native.contextidr_el1, b.contextidr_el1);
    assert_eq!(saved.native.v, b.v);
    assert_eq!(saved.native.fpsr, b.fpsr);
    assert_eq!(saved.native.fpcr, b.fpcr);
    cpu.load(
        &mut frame,
        &Aarch64ParkedContext::from_register(a, TTBR_MM, MM, 1),
    );
    cpu.set_translation(0x7000, 0x8000);
    cpu.invalidate_asid(0x7000);
    cpu.set_timer(Some(123));
    cpu.send_sgi(456);
    assert_eq!(frame.x, a.x);
    assert_eq!(cpu.regs.v, a.v);
    assert_eq!(cpu.translations, vec![(0x7000, 0x8000)]);
    assert_eq!(cpu.asid_invalidations, vec![0x7000]);
    assert_eq!(cpu.timer, Some(123));
    assert_eq!(cpu.sgis, vec![456]);
}

#[test]
fn concurrent_timer_park_and_guard_refusal_preserve_record_ownership() {
    use super::object_wait::OperationResumePc;
    use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};

    let zone = zone();
    publish_space(&zone, MM, TTBR_MM);
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let task = task_for(101);
    let (frame, mut cpu) = live(0xa, 0x4000, FUTEX_WAIT_PRIVATE, 0);
    let counter = counters();
    let mut sched = Sched {
        handoff: None,
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counter,
    };
    assert!(zone.slot(SLOT).current().is_none());
    assert!(zone.slot(SLOT).host_record().is_none());

    // An unrelated deadline does not occupy the shared timer.
    let dummy = zone.alloc_record(identity(999)).unwrap();
    let seq = zone.next_seq(dummy);
    zone.set_deadline(dummy, 10000);
    zone.arm_timer(SLOT, dummy, seq).unwrap();
    zone.publish_park(dummy, seq);
    assert!(sched.may_time_park());

    let key = ObjectWaitKey::new(1, 1).unwrap();
    zone.bind_object_wait(key, &HostWait, &|owned| {
        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
    })
    .unwrap();
    // SAFETY: this fixture exclusively owns the blocked object's state.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
            sched.observe_object(key).unwrap(),
        )
    };
    let resume = OperationResumePc::new(0x8000).unwrap();
    let op = OperationToken::new(101, 1).unwrap();

    // A host-loaded lane already has a saved context. Force the observed
    // generation stale after the park has replaced that context, then prove
    // failed publication restores the whole prior value, including its PC
    // position. A later adapter refusal must therefore still rewind once.
    let record = zone.current_or_new(SLOT, identity(101)).unwrap();
    let mut prior = Aarch64ParkedContext::from_register(thread_ctx(0xa, 0x4000), TTBR_MM, MM, 1);
    prior.replace_saved_pc(0x7004, carrick_sched_core::SavedSyscallPc::AfterSyscall);
    // SAFETY: this unpublished host-home record belongs to the fixture lane.
    unsafe { *zone.record(record).ctx_mut() = prior };
    let (report, effects) = sched.notify_object(key).unwrap();
    assert_eq!(report.queued, 0);
    sched.finish_object_wake(effects);
    let changed = sched.park_object(
        &frame,
        key,
        snapshot,
        resume,
        OperationToken::new(101, 3).unwrap(),
        None,
    );
    assert!(matches!(
        changed,
        Err((carrick_sched_core::object_wait::ObjectWaitError::Changed, _))
    ));
    assert_eq!(unsafe { *zone.record(record).ctx_mut() }, prior);

    // 2. Guard acquisition error (stale/unbound key)
    let stale_key = ObjectWaitKey::new(2, 99).unwrap();
    let op2 = OperationToken::new(101, 2).unwrap();
    let err2 = sched.park_object(&frame, stale_key, snapshot, resume, op2, None);
    assert!(err2.is_err());
    assert_eq!(
        zone.slot(SLOT).host_record(),
        None,
        "guard error must not leak fresh record"
    );
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
            sched.observe_object(key).unwrap(),
        )
    };
    let parked = sched
        .park_object(&frame, key, snapshot, resume, op, Some(5000))
        .unwrap();
    assert!(parked.matches(&zone, SLOT));
    assert_eq!(zone.timer_deadline(SLOT), Some(5000));
    assert_eq!(
        zone.expire_timer(
            SLOT,
            5000,
            0,
            &|owned| { crate::sched::object_wait::deliver_host_completion(owned.zone(), owned) },
            &carrick_sched_core::OwedPasses::new(),
            &mut carrick_sched_core::WakeEffects::default()
        ),
        Ok(true)
    );
    assert_eq!(zone.timer_deadline(SLOT), Some(10000));
}

#[test]
fn idle_resched_keeps_an_affinity_excluded_home_record_queued() {
    const LOADED: SlotId = SlotId::new(4);
    for use_idle_entry in [false, true] {
        let zone = zone();
        use carrick_sched_core::affinity::{
            AffinityAuthority, AffinityNotification, AffinityNotifier,
        };
        struct NoResidency;
        impl AffinityNotifier for NoResidency {
            fn notify(&mut self, _: AffinityNotification) {}
        }
        let authority = AffinityAuthority::new();
        authority.initialize(3);
        // SAFETY: this fixture pins the authority until the zone is dropped.
        let source = unsafe { carrick_sched_core::AffinitySource::from_authority(&authority) };
        let word = AtomicU32::new(0);
        let address = word.as_ptr() as u64;
        let counters = counters();
        host_publish(&zone, SLOT, MM, Some(0), 3);
        host_publish(&zone, LOADED, MM, Some(1), 3);
        zone.publish_slot_with_affinity(
            LOADED,
            MM,
            Some(1),
            source,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.enter_guest(SLOT);
        zone.enter_guest(LOADED);

        let loaded = task_for(202);
        let (mut frame, mut cpu) = live(0xB, address, FUTEX_WAIT_PRIVATE, 0);
        frame.slot = u64::from(LOADED.raw());
        let initial_now = cpu.now;
        // Bound the initial futex park with a host exit, then settle that
        // setup work before the reschedule-only idle entry under test.
        cpu.pending.push_back(GIC_KICK_INTID);
        assert_eq!(
            serve_on(LOADED, &mut frame, &loaded, &zone, &mut cpu, counters),
            Some(Served::Idle)
        );
        if let Some(doorbell) = loaded.linux.take_host_work_doorbell() {
            doorbell.settled();
        }
        let home = zone.slot(LOADED).host_record().unwrap();
        assert!(matches!(zone.record(home).claim(), Claim::Parked { .. }));

        let waker = task_for(101);
        let (mut wake_frame, mut wake_cpu) = live(0xA, address, FUTEX_WAKE_PRIVATE, 1);
        assert_eq!(
            serve_on(
                SLOT,
                &mut wake_frame,
                &waker,
                &zone,
                &mut wake_cpu,
                counters
            ),
            RETURNED
        );
        assert_eq!(wake_frame.x[0], 1);
        assert_eq!(zone.runnable_head(LOADED), Some(home));
        assert!(matches!(zone.record(home).claim(), Claim::Queued { slot, .. } if slot == LOADED));
        assert_eq!(zone.slot(LOADED).current(), None);

        // Narrow the loaded authority while its executor remains on CPU 1.
        authority.change(1, &mut NoResidency);
        assert_eq!(zone.slot(LOADED).bound_cpu(), Some(1));
        assert_eq!(zone.slot(LOADED).affinity(), 1);
        cpu.pending.push_back(GIC_RESCHED_INTID);
        assert!(!loaded.linux.has_pending_host_work());
        assert_eq!(cpu.now, initial_now);
        let before = frame;
        let mut sched = Sched {
            handoff: None,
            zone: &zone,
            slot: LOADED,
            task: &loaded,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters,
        };
        if use_idle_entry {
            assert_eq!(
                sched.idle_entry(&mut frame, ETIMEDOUT_RESULT),
                carrick_el1_abi::Action::Idle,
                "idle entry must refuse an excluded home record after RESCHED"
            );
        } else {
            assert_eq!(
                sched.idle(&mut frame, ETIMEDOUT_RESULT),
                Served::Idle,
                "idle must refuse an excluded home record after RESCHED"
            );
        }
        assert_eq!(zone.slot(LOADED).current(), None);
        assert_eq!(zone.runnable_head(LOADED), Some(home));
        assert_eq!(frame, before, "no excluded record may be loaded");
        assert_eq!(cpu.now, initial_now);
        assert_eq!(cpu.wfis, 0);
        assert!(!loaded.linux.has_pending_host_work());
    }
}

#[test]
fn switched_thread_affinity_exclusion_migrates_without_a_tick() {
    switched_affinity_boundary(false);
}

#[test]
fn switched_thread_affinity_migrates_at_return_without_an_irq() {
    switched_affinity_boundary(true);
}

fn switched_affinity_boundary(at_return: bool) {
    let zone = zone();
    let other = SlotId::new(4);
    host_publish(&zone, SLOT, MM, Some(1), 3);
    host_publish(&zone, other, MM, Some(0), 3);
    zone.enter_guest(SLOT);
    zone.enter_guest(other);
    zone.enter_idle(other, false, &carrick_sched_core::OwedPasses::new());
    let control = carrick_personality_linux::abi::thread::ThreadControlSlot::new();
    control.initialize_affinity(carrick_core::affinity::CpuAffinity::all(2));
    // SAFETY: this stack control outlives the record and both scheduler slots.
    let source =
        unsafe { carrick_sched_core::AffinitySource::from_authority(control.affinity_authority()) };
    let mut id = identity(202);
    id.affinity_source = source;
    let record = zone.alloc_record(id).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        record
    );
    struct NoHostResidency;
    impl carrick_core::affinity::AffinityNotifier for NoHostResidency {
        fn notify(&mut self, _: carrick_core::affinity::AffinityNotification) {}
    }
    control.change_affinity(
        carrick_core::affinity::CpuAffinity::single(0),
        &mut NoHostResidency,
    );
    let task = task_for(202);
    let mut cpu = FakeCpu::default();
    let before = cpu.now;
    let mut frame = TrapFrame::default();
    let mut scheduler = Sched {
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
        handoff: None,
    };
    if at_return {
        assert_eq!(scheduler.run_ready(&mut frame), Some(Served::Idle));
    } else {
        assert_eq!(
            scheduler.interrupt(&mut frame, ETIMEDOUT_RESULT),
            carrick_el1_abi::Action::Idle
        );
    }
    assert_eq!(zone.slot(SLOT).current(), None);
    assert_eq!(
        zone.switch_in(other, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        record
    );
    assert_eq!(cpu.now, before);
}

#[test]
fn affinity_reschedule_without_sgi_route_reaches_host_transport_once() {
    let zone = zone();
    let target = SlotId::new(4);
    assert_eq!(zone.slot(target).sgi_target(), 0);
    let mut effects = carrick_sched_core::WakeEffects::default();
    effects.request_reschedule(target);
    let mut deliveries = std::vec::Vec::new();
    object_wait::deliver_effects_with(
        &zone,
        Some(SLOT),
        carrick_sched_core::Waker::El1 { slot: SLOT },
        effects,
        false,
        |slot, route| deliveries.push((slot, route)),
        (|_| {}, || {}),
    );
    assert_eq!(
        deliveries.len(),
        1,
        "a missing SGI cannot consume the notification latch"
    );
    assert_eq!(deliveries[0].0, target);
}

#[test]
fn switched_admission_rechecks_affinity_before_loading_its_frame() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(1), 3);
    zone.enter_guest(SLOT);
    let record = zone.alloc_record(identity(703)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    zone.record(record).set_affinity(1);
    let task = task_for(703);
    let mut cpu = FakeCpu::default();
    let mut frame = TrapFrame::default();
    frame.x[0] = 703;
    let mut scheduler = Sched {
        zone: &zone,
        slot: SLOT,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: counters(),
        handoff: None,
    };
    assert_eq!(scheduler.run_ready(&mut frame), Some(Served::Idle));
    assert_eq!(frame.x[0], 703);
    assert_eq!(zone.slot(SLOT).current(), None);
    assert_eq!(
        zone.record(record).claim(),
        carrick_sched_core::Claim::Queued { slot: SLOT, seq: 1 }
    );
}
