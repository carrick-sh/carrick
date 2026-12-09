//! splice(2) and tee(2) between two ring pipes through the ring's IPC entry
//! (`serve_ipc_with_signals`), as both the host-task venue and a native
//! owner present them (#1790).

use super::*;

const SYS_SPLICE: usize = linux::SYS_SPLICE;
const SYS_TEE: usize = linux::SYS_TEE;
const SPLICE_F_NONBLOCK: u64 = 2;
const ESPIPE: i64 = -29;
const VA: u64 = 0x10_0000;
/// Asymmetric and longer than one page, so a lost, repeated or reordered
/// chunk shows.
const PAYLOAD: usize = PAGE as usize + 1234;

fn payload() -> Vec<u8> {
    (0..PAYLOAD).map(|i| (i * 7 + i / 251 + 1) as u8).collect()
}

fn splice(fd_in: i32, off_in: u64, fd_out: i32, off_out: u64, len: u64, flags: u64) -> TrapFrame {
    let mut f = syscall(SYS_SPLICE, fd_in, off_in, fd_out as u32 as u64, A_SVC);
    f.x[3] = off_out;
    f.x[4] = len;
    f.x[5] = flags;
    f
}

fn tee(fd_in: i32, fd_out: i32, len: u64, flags: u64) -> TrapFrame {
    let mut f = syscall(SYS_TEE, fd_in, fd_out as u32 as u64, len, A_SVC);
    f.x[3] = flags;
    f
}

fn fill(w: &mut World, fd: i32, bytes: &[u8]) {
    w.mem.map(MM, VA, 4 * PAGE);
    w.mem.write(MM, VA, bytes);
    let mut f = syscall(SYS_WRITE, fd, VA, bytes.len() as u64, A_SVC);
    assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, bytes.len() as u64));
}

fn drain(w: &mut World, fd: i32, max: usize) -> Result<Vec<u8>, i64> {
    w.mem.map(MM, VA + 8 * PAGE, 4 * PAGE);
    let mut f = syscall(SYS_READ, fd, VA + 8 * PAGE, max as u64, A_SVC);
    assert_eq!(w.call(&mut f), RETURNED);
    let n = f.x[0] as i64;
    if n < 0 {
        return Err(n);
    }
    Ok(w.mem.read(MM, VA + 8 * PAGE, n as usize))
}

/// Every descriptor's close is its description's final release: no
/// operation still pins either end.
fn assert_no_pin_remains(w: &World, t: TableId, fds: &[i32]) {
    for &fd in fds {
        assert!(
            matches!(w.host().close(t, Fd(fd)), Ok(Some(_))),
            "fd {fd} is still pinned by a finished splice"
        );
    }
}

#[test]
fn splice_between_ring_pipes_moves_the_bytes_in_ring_and_consumes_the_source() {
    for native in [false, true] {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(t, NONBLOCK);
        let (r2, w2, _) = w.pipe(t, NONBLOCK);
        let bytes = payload();
        fill(&mut w, w1, &bytes);
        let mut f = splice(r1, 0, w2, 0, 1 << 20, 0);
        assert_eq!(
            (w.call_with_owner(&mut f, native), f.x[0]),
            (RETURNED, PAYLOAD as u64),
            "native={native}"
        );
        assert_eq!(f.elr, A_SVC + 4);
        assert_eq!(drain(&mut w, r2, 2 * PAYLOAD).as_deref(), Ok(&bytes[..]));
        assert_eq!(drain(&mut w, r1, 16), Err(linux::EAGAIN), "source consumed");
        assert_eq!(host_calls(&w), 0, "no host exit or adapter call");
        assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
    }
}

#[test]
fn splice_moves_at_most_the_requested_count_and_leaves_the_rest_queued() {
    let mut w = world();
    let t = w.table(w.a_tid);
    let (r1, w1, _) = w.pipe(t, NONBLOCK);
    let (r2, w2, _) = w.pipe(t, NONBLOCK);
    let bytes = payload();
    fill(&mut w, w1, &bytes);
    let mut f = splice(r1, 0, w2, 0, 4097, SPLICE_F_NONBLOCK);
    assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4097));
    assert_eq!(
        drain(&mut w, r2, 2 * PAYLOAD).as_deref(),
        Ok(&bytes[..4097])
    );
    assert_eq!(
        drain(&mut w, r1, 2 * PAYLOAD).as_deref(),
        Ok(&bytes[4097..])
    );
    assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
}

#[test]
fn tee_between_ring_pipes_copies_the_bytes_and_leaves_the_source_queued() {
    for native in [false, true] {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(t, NONBLOCK);
        let (r2, w2, _) = w.pipe(t, NONBLOCK);
        let bytes = payload();
        fill(&mut w, w1, &bytes);
        let mut f = tee(r1, w2, 1 << 20, 0);
        assert_eq!(
            (w.call_with_owner(&mut f, native), f.x[0]),
            (RETURNED, PAYLOAD as u64)
        );
        assert_eq!(drain(&mut w, r2, 2 * PAYLOAD).as_deref(), Ok(&bytes[..]));
        assert_eq!(
            drain(&mut w, r1, 2 * PAYLOAD).as_deref(),
            Ok(&bytes[..]),
            "a tee consumes nothing"
        );
        assert_eq!(host_calls(&w), 0);
        assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
    }
}

/// Every refusal leaves both pipes as they were and pins nothing.
#[test]
fn splice_and_tee_argument_errors_are_decided_in_ring_without_effects() {
    let mut w = world();
    let t = w.table(w.a_tid);
    let (r1, w1, _) = w.pipe(t, NONBLOCK);
    let (r2, w2, _) = w.pipe(t, NONBLOCK);
    let bytes = b"\x81\x02\xfe\x7f";
    fill(&mut w, w1, bytes);
    let closed = 60;
    let cases: [(&str, TrapFrame, i64); 12] = [
        ("unknown flag", splice(r1, 0, w2, 0, 4, 0x10), linux::EINVAL),
        (
            "unknown flag outranks a closed fd",
            splice(closed, 0, w2, 0, 4, 0x10),
            linux::EINVAL,
        ),
        (
            "closed source",
            splice(closed, 0, w2, 0, 4, 0),
            linux::EBADF,
        ),
        (
            "closed destination",
            splice(r1, 0, closed, 0, 4, 0),
            linux::EBADF,
        ),
        (
            "write end as source",
            splice(w1, 0, w2, 0, 4, 0),
            linux::EBADF,
        ),
        (
            "read end as destination",
            splice(r1, 0, r2, 0, 4, 0),
            linux::EBADF,
        ),
        (
            "source offset on a pipe",
            splice(r1, VA, w2, 0, 4, 0),
            ESPIPE,
        ),
        (
            "destination offset on a pipe",
            splice(r1, 0, w2, VA, 4, 0),
            ESPIPE,
        ),
        (
            "one pipe into itself",
            splice(r1, 0, w1, 0, 4, 0),
            linux::EINVAL,
        ),
        ("zero length", splice(r1, 0, w2, 0, 0, 0), 0),
        ("tee unknown flag", tee(r1, w2, 4, 0x10), linux::EINVAL),
        ("tee one pipe into itself", tee(r1, w1, 4, 0), linux::EINVAL),
    ];
    for native in [false, true] {
        for (what, frame, expected) in cases {
            let mut f = frame;
            assert_eq!(
                (w.call_with_owner(&mut f, native), f.x[0] as i64),
                (RETURNED, expected),
                "{what} native={native}"
            );
        }
    }
    let mut zero = tee(r1, w2, 0, 0);
    assert_eq!((w.call(&mut zero), zero.x[0]), (RETURNED, 0));
    assert_eq!(drain(&mut w, r2, 16), Err(linux::EAGAIN), "nothing moved");
    assert_eq!(drain(&mut w, r1, 16).as_deref(), Ok(&bytes[..]));
    assert_eq!(host_calls(&w), 0);
    assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
}

/// A pair that is not two ring pipes keeps its decline: unchanged frame, no
/// pin, no operation record.
#[test]
fn splice_with_a_host_or_eventfd_end_is_declined_before_any_effect() {
    let mut w = world();
    let t = w.table(w.a_tid);
    let (r1, w1, _) = w.pipe(t, NONBLOCK);
    fill(&mut w, w1, b"kept");
    let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
    let host = w
        .host()
        .open(
            t,
            Fd(0),
            Description::new(
                IpcBacking::Host(token).encode(),
                AccessMode::ReadWrite,
                BLOCK,
            ),
            false,
        )
        .unwrap()
        .0;
    let event = w.eventfd(t, 1, EventMode::Counter, NONBLOCK);
    for other in [host, event] {
        for frame in [
            splice(r1, 0, other, 0, 4, 0),
            splice(other, 0, w1, 0, 4, 0),
            tee(r1, other, 4, 0),
            tee(other, w1, 4, 0),
        ] {
            let mut f = frame;
            assert_eq!(w.call(&mut f), IpcServed::Forward);
            assert_eq!(f.x, frame.x, "a declined call is unchanged");
        }
    }
    assert_eq!(drain(&mut w, r1, 16).as_deref(), Ok(&b"kept"[..]));
    assert_no_pin_remains(&w, t, &[r1, w1]);
}

#[test]
fn nonblocking_splice_is_eagain_on_an_empty_source_and_on_a_full_destination() {
    let mut w = world();
    let t = w.table(w.a_tid);
    // Blocking descriptions: only SPLICE_F_NONBLOCK keeps the call from
    // waiting.
    let (r1, w1, _) = w.pipe(t, BLOCK);
    let (r2, w2, _) = w.pipe(t, BLOCK);
    let mut f = splice(r1, 0, w2, 0, 4, SPLICE_F_NONBLOCK);
    assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, linux::EAGAIN));
    // Fill the destination to its 16-page capacity, then offer one byte.
    let page = std::vec![0x5au8; PAGE as usize];
    for _ in 0..16 {
        fill(&mut w, w2, &page);
    }
    fill(&mut w, w1, b"\xa5");
    for mut f in [
        splice(r1, 0, w2, 0, 1, SPLICE_F_NONBLOCK),
        tee(r1, w2, 1, SPLICE_F_NONBLOCK),
    ] {
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, linux::EAGAIN));
    }
    assert_eq!(drain(&mut w, r1, 16).as_deref(), Ok(&b"\xa5"[..]), "kept");
    assert_eq!(host_calls(&w), 0);
    assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
}

#[test]
fn splice_from_a_pipe_with_no_writer_is_end_of_file() {
    let mut w = world();
    let t = w.table(w.a_tid);
    let (r1, w1, _) = w.pipe(t, BLOCK);
    let (r2, w2, _) = w.pipe(t, BLOCK);
    w.host_close(t, w1);
    let mut f = splice(r1, 0, w2, 0, 4, 0);
    assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0));
    assert_no_pin_remains(&w, t, &[r1, r2, w2]);
}

/// Two live processes: A's blocking splice waits on its empty source, B
/// writes it, and A's rerun moves exactly B's bytes, all in ring.
#[test]
fn two_live_process_blocking_splice_parks_on_its_source_and_resumes_by_token() {
    let mut w = world();
    let a = w.table(w.a_tid);
    let (r1, w1, _) = w.pipe(a, BLOCK);
    let (r2, w2, _) = w.pipe(a, BLOCK);
    let (r3, _w3, _) = w.pipe(a, BLOCK);
    w.fork_table(a, 202);
    w.mem.map(MM, VA, PAGE);
    w.mem.write(OTHER_MM, VA, b"\x91\x02\xf3\x04\x85");
    let b_write = syscall(SYS_WRITE, w1, VA, 5, B_SVC);
    w.queue(202, OTHER_MM, &b_write, B_SVC);
    let mut f = splice(r1, 0, w2, 0, 64, 0);
    let a_regs = f.x;
    assert_eq!(w.call(&mut f), SWITCHED, "A parks on its source, B runs");
    assert_eq!(w.task.mm.key.load(Ordering::Relaxed), OTHER_MM);
    f = b_write;
    assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 5), "B writes");
    // B blocks on another empty pipe: the vCPU goes back to A.
    let mut g = syscall(SYS_READ, r3, VA, 16, B_SVC);
    assert_eq!(w.call(&mut g), SWITCHED);
    assert_eq!(g.x, a_regs, "A's original arguments");
    reenter(&mut g, A_SVC);
    assert_eq!(
        (w.call(&mut g), g.x[0]),
        (RETURNED, 5),
        "A's splice completes"
    );
    assert_eq!(g.elr, A_SVC + 4);
    assert_eq!(host_calls(&w), 0, "no host exit or adapter call");
    assert_eq!(
        drain(&mut w, r2, 64).as_deref(),
        Ok(&b"\x91\x02\xf3\x04\x85"[..])
    );
}

/// Exit of a task whose splice waited: A's splice parks, a write wakes it
/// and the bytes are read away before A runs. A is then current with its
/// operation still owned and nothing moved; the neutral owner's retirement
/// (`retire_native_operation`, the exit path's) drops both pins. A foreign
/// binding is refused and releases nothing.
#[test]
fn retiring_a_woken_splice_releases_both_pinned_ends_and_refuses_a_foreign_task() {
    let mut w = world();
    let a = w.table(w.a_tid);
    let (r1, w1, source) = w.pipe(a, BLOCK);
    let (r2, w2, destination) = w.pipe(a, BLOCK);
    let (r3, _w3, _) = w.pipe(a, BLOCK);
    let b = w.fork_table(a, 202);
    w.mem.map(MM, VA, PAGE);
    w.mem.write(OTHER_MM, VA, b"\xee");
    let b_write = syscall(SYS_WRITE, w1, VA, 1, B_SVC);
    w.queue(202, OTHER_MM, &b_write, B_SVC);
    let mut f = splice(r1, 0, w2, 0, 64, 0);
    assert_eq!(w.call_with_owner(&mut f, true), SWITCHED, "A parks");
    // B wakes A, then takes the byte back and blocks: A runs with nothing
    // to move.
    f = b_write;
    assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1));
    let mut take = syscall(SYS_READ, r1, VA, 1, B_SVC);
    assert_eq!((w.call(&mut take), take.x[0]), (RETURNED, 1));
    let mut g = syscall(SYS_READ, r3, VA, 16, B_SVC);
    assert_eq!(w.call(&mut g), SWITCHED, "back to A");
    // Every descriptor of the two spliced ends closes, in both tables: only
    // the splice's pins keep the source's reader and the destination's
    // writer alive.
    for fd in [r1, w2] {
        assert_eq!(w.host().close(a, Fd(fd)), Ok(None));
        assert_eq!(w.host().close(b, Fd(fd)), Ok(None), "fd {fd} is pinned");
    }
    let ends = |w: &World| {
        let reader = w
            .region
            .lock(source, &HostWait)
            .unwrap()
            .pipe()
            .unwrap()
            .references(End::Reader);
        let writer = w
            .region
            .lock(destination, &HostWait)
            .unwrap()
            .pipe()
            .unwrap()
            .references(End::Writer);
        (reader, writer)
    };
    assert_eq!(ends(&w), (1, 1), "held by the pins alone");
    let record = w.zone.slot(SLOT).current().unwrap();
    let token =
        carrick_core::wait::take_object_operation(&w.zone, SLOT, w.zone.record(record).identity())
            .unwrap()
            .expect("the woken splice still owns its operation");
    let binding = carrick_el1_abi::ExecutionBinding {
        task: carrick_el1_abi::EntryTaskKey::from_raw(task_key(&w.task).0),
        generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
        mm: carrick_el1_abi::EntryMmKey::from_raw(MM),
        thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(1101),
    };
    let foreign = carrick_el1_abi::ExecutionBinding {
        task: carrick_el1_abi::EntryTaskKey::from_raw(task_key(&w.task).0 ^ (1 << 40)),
        ..binding
    };
    let again = || {
        carrick_sched_core::object_wait::OperationToken::new(token.index(), token.generation())
            .unwrap()
    };
    assert!(
        retire_native_operation(w.region, &w.zone, SLOT, &w.task, foreign, again()).is_err(),
        "a foreign binding is refused"
    );
    assert_eq!(ends(&w), (1, 1), "and releases nothing");
    assert_eq!(
        retire_native_operation(w.region, &w.zone, SLOT, &w.task, binding, token).ok(),
        Some(0),
        "nothing moved"
    );
    assert_eq!(ends(&w), (0, 0), "both pins released: both ends are gone");
    let _ = r2;
}

/// The x86 CPL0 venue: a born-in-zone x86 task's `splice` (275) and `tee`
/// (276) enter the shared dispatch with the x86 frame and parked-context
/// shape, and the same ring body serves them between two ring pipes.
#[test]
fn x86_cpl0_splice_and_tee_between_ring_pipes_are_served_by_the_shared_body() {
    type X86Zone = carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>;
    let mut w = world();
    // SAFETY: all-zero is a valid empty zone table.
    let x86_zone: &X86Zone =
        unsafe { &*std::alloc::alloc_zeroed(Layout::new::<X86Zone>()).cast::<X86Zone>() };
    x86_zone
        .bind_ipc_operation_slots(w.region.operation_slot_generation(), &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    x86_zone.spaces.set_idle_ttbr(IDLE_TTBR);
    let mm_index = x86_zone
        .spaces
        .publish_closed(MM, TTBR_MM, TTBR_MM)
        .unwrap();
    x86_zone.spaces.open(mm_index);
    let affinity = 1u64 << SLOT.raw();
    x86_zone.drive(SLOT, 1, &carrick_sched_core::OwedPasses::new());
    x86_zone.publish_slot(
        SLOT,
        MM,
        Some(u32::from(SLOT.raw())),
        affinity,
        &carrick_sched_core::OwedPasses::new(),
    );
    let here = carrick_sched_core::ExecutionSlot::zone(SLOT);
    x86_zone.occupancy.vacate_any(here);
    assert!(x86_zone.occupancy.replace(here, 0, MM));
    x86_zone.enter_guest(SLOT);
    let record = x86_zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: w.a_tid,
            serial: 1101,
            mm: MM,
            file_table: w.a_tid,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    assert!(x86_zone.mark_native_owned(record));
    assert!(
        x86_zone
            .requeue_preempted(SLOT, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        x86_zone.switch_in(SLOT, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );

    // One table, published for the x86 task and for the ARM-framed helper
    // calls that fill and drain the pipes.
    let t = w.table(w.a_tid);
    w.map.publish_owned(w.a_tid, t.to_raw()).unwrap();
    let (r1, w1, _) = w.pipe(t, NONBLOCK);
    let (r2, w2, _) = w.pipe(t, NONBLOCK);
    let bytes = payload();
    fill(&mut w, w1, &bytes);

    let tables = delegated();
    let x86 = |w: &World, native: u64, canonical, args: [u64; 6]| {
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let task = CurrentTask::new();
        task.set(
            El1TaskId::from_linux_tid(w.a_tid as i32),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            w.a_tid,
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        task.mm.thread_generation.store(1101, Ordering::Relaxed);
        let mut process = X86PollProcess {
            task: &task,
            binding: crate::common_entry::execution_binding(&task),
            handoff: None,
        };
        let mut frame = X86PollFrame::new(native, [0; 5]);
        frame.canonical = canonical;
        frame.frame.x[..6].copy_from_slice(&args);
        let route = crate::dispatch::dispatch_syscall_with_native::<
            _,
            FakeCpu,
            HardwareUserWord,
            _,
            carrick_sched_core::ParkedContextWords,
        >(
            &mut frame,
            w.counters,
            core::slice::from_ref(&task),
            &tables.fd_map,
            &tables.objects,
            &tables.opens,
            &[],
            &tables.names,
            None,
            Some(&venue),
            None,
            Some(&mut process),
            Some(carrick_el1_abi::BornInZoneSource {
                zone: x86_zone,
                slot: SLOT,
            }),
            None,
            |_| core::ptr::null_mut(),
        );
        (route, frame.frame.x[0] as i64)
    };
    let splice_nr = carrick_personality_linux::crossing::nr::SPLICE;
    let tee_nr = carrick_personality_linux::crossing::nr::TEE;
    let fd = |fd: i32| fd as u32 as u64;
    // tee first: the source keeps its bytes for the splice that follows.
    assert_eq!(
        x86(&w, 276, tee_nr, [fd(r1), fd(w2), 4097, 0, 0, 0]),
        (CompletionRoute::Served, 4097)
    );
    assert_eq!(
        drain(&mut w, r2, 2 * PAYLOAD).as_deref(),
        Ok(&bytes[..4097])
    );
    assert_eq!(
        x86(&w, 275, splice_nr, [fd(r1), 0, fd(w2), 0, 1 << 20, 0]),
        (CompletionRoute::Served, PAYLOAD as i64)
    );
    assert_eq!(drain(&mut w, r2, 2 * PAYLOAD).as_deref(), Ok(&bytes[..]));
    assert_eq!(drain(&mut w, r1, 16), Err(linux::EAGAIN), "source consumed");
    // The rules are the same body's: a source offset on a pipe is ESPIPE,
    // an unknown flag EINVAL, an empty source with SPLICE_F_NONBLOCK EAGAIN.
    for (args, expected) in [
        ([fd(r1), VA, fd(w2), 0, 4, 0], ESPIPE),
        ([fd(r1), 0, fd(w2), 0, 4, 0x10], linux::EINVAL),
        ([fd(r1), 0, fd(w2), 0, 4, SPLICE_F_NONBLOCK], linux::EAGAIN),
    ] {
        assert_eq!(
            x86(&w, 275, splice_nr, args),
            (CompletionRoute::Served, expected)
        );
    }
    assert_no_pin_remains(&w, t, &[r1, w1, r2, w2]);
}
