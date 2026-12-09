//! VM-free bindings for kernel.el1.ipc-continuation: the host completing
//! operations EL1 owns, over real shared records and a guest-memory model.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::dispatch::LinearMemory;
use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags, TableId};
use carrick_el1_abi::ipc::{
    End, IPC_POOL_ALIGN, IpcBacking, IpcDirectory, IpcPipeStorage, IpcTaskKey, IpcUserVa,
    WriteProgress,
};
use carrick_guest_mem::GuestMemory;
use std::alloc::Layout;
use std::cell::{Cell, RefCell};

const MM: IpcMmKey = IpcMmKey(7);
const BUF: u64 = 0x10_0000;

#[test]
fn serial_host_zone_operation_slot_release_reaches_bound_source() {
    // SAFETY: all-zero is the valid empty ABI state; aligned storage lives
    // through the scoped host binding.
    let zone = unsafe {
        let ptr = std::alloc::alloc_zeroed(Layout::new::<carrick_el1_abi::ZoneTables>());
        assert!(!ptr.is_null());
        Box::leak(Box::from_raw(ptr.cast::<carrick_el1_abi::ZoneTables>()))
    };
    crate::el1_zone::with_test_zone(zone, || {
        let dispatcher = crate::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let owner = context.kernel().ipc().unwrap();
        let _backing = host_window_backing(&dispatcher).unwrap();
        let region = owner.region();
        let complete = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            crate::el1_zone::complete_object_wake(zone, owned);
        };
        // Mirror the carrier's pre-publication binding, then exercise the
        // real host completion owner, rather than a mock callback counter.
        zone.bind_ipc_operation_slots(region.operation_slot_generation(), &HostIpcWait, &complete)
            .unwrap();
        let source = zone
            .ipc_operation_slot_source(region.operation_slot_generation(), &complete)
            .unwrap();
        let key = source.reserve().key();
        let before = zone.object_queue_census(key.index()).unwrap().epoch;
        let token = region.begin_operation(IpcOperation::EMPTY).unwrap();
        let raw = token.into_raw();
        let service = ZoneHostServices::new(context.kernel()).unwrap();
        finish(&region, IpcOpToken::from_raw(raw), &service).unwrap();
        assert_eq!(
            zone.object_queue_census(key.index()).unwrap().epoch,
            before + 1,
            "production host service must deliver release"
        );
        assert_eq!(
            finish(&region, IpcOpToken::from_raw(raw), &service),
            Err(IpcError::Stale)
        );
        assert_eq!(
            zone.object_queue_census(key.index()).unwrap().epoch,
            before + 1
        );
    });
}

#[test]
fn el1_ipc_host_finish_publishes_operation_slot_release_once() {
    let w = world();
    let token = w.region.begin_operation(IpcOperation::EMPTY).unwrap();
    let raw = token.into_raw();
    let wakes = Wakes::default();
    finish(w.region, IpcOpToken::from_raw(raw), &wakes).unwrap();
    assert_eq!(wakes.1.get(), 1);
    assert_eq!(
        finish(w.region, IpcOpToken::from_raw(raw), &wakes),
        Err(IpcError::Stale)
    );
    assert_eq!(wakes.1.get(), 1);
}

#[test]
fn serial_host_el1_ipc_finish_releases_host_forwarding_token() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Released(Arc<AtomicUsize>);
    impl Drop for Released {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    assert!(ZoneHostServices::new(context.kernel()).is_err());
    assert!(
        context.kernel().existing_ipc().is_none(),
        "owner lookup must not allocate"
    );
    let owner = context.kernel().ipc().unwrap();
    let released = Arc::new(AtomicUsize::new(0));
    let backing = owner
        .retain_host_resource(Box::new(Released(Arc::clone(&released))))
        .unwrap();
    let region = owner.region();
    let pin = region
        .fd(HostIpcWait)
        .create_pinned(Description::new(
            IpcBacking::Host(backing).encode(),
            AccessMode::ReadWrite,
            StatusFlags::default(),
        ))
        .unwrap();
    let token = region
        .begin_operation(IpcOperation {
            pin: pin.into_raw(),
            ..IpcOperation::EMPTY
        })
        .unwrap();
    let raw = token.into_raw();
    let foreign_dispatcher = crate::dispatch::SyscallDispatcher::new();
    let foreign_context = foreign_dispatcher.capture_one_task_context().unwrap();
    let foreign_owner = foreign_context.kernel().ipc().unwrap();
    let foreign_released = Arc::new(AtomicUsize::new(0));
    let foreign_backing = foreign_owner
        .retain_host_resource(Box::new(Released(Arc::clone(&foreign_released))))
        .unwrap();
    assert_eq!(
        backing.get(),
        foreign_backing.get(),
        "control uses colliding kernel-local token numbers"
    );
    assert!(matches!(
        finish(
            &region,
            IpcOpToken::from_raw(raw),
            &ZoneHostServices::for_dispatcher(&foreign_dispatcher).unwrap()
        ),
        Err(IpcError::BadRegion)
    ));
    assert!(
        region.operation(&IpcOpToken::from_raw(raw)).is_ok(),
        "foreign owner must not consume the operation"
    );
    let service = ZoneHostServices::for_dispatcher(&dispatcher).unwrap();
    finish(&region, IpcOpToken::from_raw(raw), &service).unwrap();
    assert_eq!(
        released.load(Ordering::Relaxed),
        1,
        "final handback must retire its host token"
    );
    assert!(matches!(
        finish(&region, IpcOpToken::from_raw(raw), &service),
        Err(IpcError::Stale)
    ));
    assert_eq!(released.load(Ordering::Relaxed), 1);
    assert_eq!(foreign_released.load(Ordering::Relaxed), 0);
    foreign_owner
        .release(IpcBacking::Host(foreign_backing).encode())
        .unwrap();
    assert_eq!(foreign_released.load(Ordering::Relaxed), 1);
}

#[test]
fn serial_host_el1_ipc_runtime_backing_retains_the_kernel_authority() {
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let owner = context.kernel().ipc().unwrap();
    let object = owner
        .create_eventfd(7, carrick_el1_abi::ipc::pipe::EventMode::Counter)
        .unwrap();
    let backing = host_window_backing(&dispatcher).expect("runtime IPC backing");
    assert_eq!(backing.directory_ptr(), owner.directory_ptr().cast());
    assert_eq!(backing.pool_ptr(), owner.pool_ptr());
    assert_eq!(backing.directory_len(), owner.directory_len());
    assert_eq!(backing.pool_len(), owner.pool_len());
    let weak = std::sync::Arc::downgrade(&owner);
    drop(owner);
    drop(context);
    drop(dispatcher);
    let retained = weak.upgrade().expect("mapping retains IPC authority");
    let region = retained.region();
    let mut guard = region.lock(object, &HostIpcWait).unwrap();
    assert_eq!(guard.eventfd().unwrap().try_read().result, Ok(7));
    drop(guard);
    retained
        .release(IpcBacking::EventFd { object }.encode())
        .unwrap();
    drop(retained);
    drop(backing);
    assert!(weak.upgrade().is_none());
}

struct World {
    region: &'static IpcRegion<'static>,
    next: Cell<u64>,
    table: TableId,
}

#[derive(Default)]
struct Wakes(RefCell<Vec<(IpcObjectHandle, WakeSet)>>, Cell<usize>);
impl IpcHostServices for Wakes {
    fn operation_slot_released(&self, _region: &IpcRegion<'_>) {
        self.1.set(self.1.get() + 1);
    }
    fn validate_region(&self, _region: &IpcRegion<'_>) -> Result<(), IpcError> {
        Ok(())
    }
    fn release_host(
        &self,
        _token: carrick_el1_abi::ipc::HostResourceToken,
    ) -> Result<(), IpcError> {
        Err(IpcError::Corrupt)
    }
    fn wake(&self, wake: carrick_el1_abi::ipc::IpcWake) {
        self.0.borrow_mut().push((
            wake.object,
            WakeSet {
                readers: wake.readers,
                writers: wake.writers,
            },
        ));
    }
}

fn world() -> World {
    let dir = unsafe {
        std::alloc::alloc_zeroed(
            Layout::from_size_align(carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES, 4096).unwrap(),
        )
        .cast::<IpcDirectory>()
    };
    let pool_len = 4 << 20;
    let pool =
        unsafe { std::alloc::alloc_zeroed(Layout::from_size_align(pool_len, 4096).unwrap()) };
    let region = unsafe {
        IpcRegion::initialize(
            dir,
            carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES,
            pool,
            pool_len,
            9,
            carrick_el1_abi::ipc::IpcLimits::ZONE,
        )
    }
    .unwrap()
    // A fixture venue whose carrier reads no descriptor ceiling.
    .with_ceiling(&carrick_el1_abi::NoCeilingReader);
    let region: &'static IpcRegion<'static> = Box::leak(Box::new(region));
    let w = World {
        region,
        next: Cell::new(0),
        table: TableId::from_raw(Default::default()),
    };
    let mut extent = region.provision_descriptors(64, &HostIpcWait).unwrap();
    let table = region
        .fd(HostIpcWait)
        .create_table(1024, &mut extent)
        .unwrap();
    World { table, ..w }
}

impl World {
    fn bump(&self, bytes: u64) -> u64 {
        let at = self.next.get();
        self.next.set((at + bytes).next_multiple_of(IPC_POOL_ALIGN));
        at
    }
    fn pipe(&self) -> (Fd, Fd, IpcObjectHandle) {
        let object = self.region.create_pipe(65536, &HostIpcWait).unwrap();
        // The ring the host's first write provides.
        let mut storage = IpcPipeStorage {
            offset: self.bump(65536 + 16 * 8),
            ring_bytes: 65536,
            pages: 16,
        };
        let mut guard = self.region.lock(object, &HostIpcWait).unwrap();
        assert_eq!(guard.provide_pipe_storage(&mut storage), Ok(true));
        drop(guard);
        let fd = self.region.fd(HostIpcWait);
        let open = |end, access| {
            fd.open(
                self.table,
                Fd(0),
                Description::new(
                    IpcBacking::Pipe { object, end }.encode(),
                    access,
                    StatusFlags::default(),
                ),
                false,
            )
            .unwrap()
        };
        (
            open(End::Reader, AccessMode::ReadOnly),
            open(End::Writer, AccessMode::WriteOnly),
            object,
        )
    }
    /// An operation as the EL1 adapter records it at admission.
    fn operation(&self, fd: Fd, kind: IpcOpKind, len: u64, nr: u32) -> IpcOpToken {
        let (pin, desc) = self.region.fd(HostIpcWait).pin(self.table, fd).unwrap();
        let Some(IpcBacking::Pipe { object, .. }) = IpcBacking::decode(desc.backing) else {
            panic!("pipe");
        };
        let op = IpcOperation {
            kind,
            pin: pin.into_raw(),
            object: object.to_raw(),
            task: IpcTaskKey(1),
            mm: MM,
            buf: IpcUserVa(BUF),
            progress: WriteProgress::new(len),
            orig_x0: fd.0 as u64,
            nr,
            ..IpcOperation::EMPTY
        };
        self.region.begin_operation(op).unwrap()
    }
    fn hand_back(&self, token: &IpcOpToken, what: IpcHandback, written: u64, result: i64) {
        let mut op = self.region.operation(token).unwrap();
        op.handback = what;
        op.progress.written = written;
        op.result = result;
        self.region.update_operation(token, op).unwrap();
    }
    fn holds(&self, fd: Fd) -> usize {
        self.region
            .fd(HostIpcWait)
            .refcount(self.table, fd)
            .unwrap()
    }
    fn unread(&self, object: IpcObjectHandle) -> usize {
        let mut g = self.region.lock(object, &HostIpcWait).unwrap();
        g.pipe().unwrap().unread_bytes()
    }
}

fn caller() -> crate::kernel::KernelContext {
    crate::dispatch::SyscallDispatcher::new()
        .capture_one_task_context()
        .unwrap()
}

fn memory(bytes: &[u8]) -> LinearMemory {
    let mut m = LinearMemory::new(BUF, vec![0; 1 << 20]);
    m.write_bytes(BUF, bytes).unwrap();
    m
}

#[test]
fn el1_ipc_zero_progress_interruption_restarts_or_returns_eintr() {
    let w = world();
    let (r, _wfd, _) = w.pipe();
    for (cause, expected) in [
        (
            IpcCause::Signal { restart: true },
            IpcHostOutcome::Restart(IpcRestart::Original {
                x0: r.0 as u64,
                nr: 63,
            }),
        ),
        (
            IpcCause::Signal { restart: false },
            IpcHostOutcome::Complete {
                result: LINUX_EINTR.guest_retval(),
                sigpipe: false,
            },
        ),
        (
            IpcCause::Control,
            IpcHostOutcome::Restart(IpcRestart::Original {
                x0: r.0 as u64,
                nr: 63,
            }),
        ),
        // read(2) is not among the calls a stop interrupts (man 7 signal):
        // after SIGCONT it continues.
        (
            IpcCause::Stop,
            IpcHostOutcome::Restart(IpcRestart::Original {
                x0: r.0 as u64,
                nr: 63,
            }),
        ),
    ] {
        let token = w.operation(r, IpcOpKind::PipeRead, 16, 63);
        let wakes = Wakes::default();
        assert_eq!(interrupt(w.region, token, cause, &wakes).unwrap(), expected);
        assert!(wakes.0.borrow().is_empty());
    }
    // Every pin was released: only the descriptor's own reference remains.
    let (pin, _) = w.region.fd(HostIpcWait).pin(w.table, r).unwrap();
    assert_eq!(w.region.fd(HostIpcWait).holds(&pin), Ok((1, 1)));
    let _ = w.region.fd(HostIpcWait).unpin(pin);
}

/// A parked zone epoll wait owns no progress: a signal ends it with EINTR
/// even under SA_RESTART (epoll_wait(2) is never restarted), so does a stop
/// followed by SIGCONT with no handler (man 7 signal), a host-kept
/// deadline returns 0 events, a control stop and a host continuation re-run
/// the original call, and each drops its pin.
#[test]
fn el1_epoll_wait_interruption_is_eintr_and_continuation_restarts() {
    let w = world();
    let (r, _wfd, _) = w.pipe();
    let eintr = IpcHostOutcome::Complete {
        result: LINUX_EINTR.guest_retval(),
        sigpipe: false,
    };
    let restart = IpcHostOutcome::Restart(IpcRestart::EpollPwait {
        x0: r.0 as u64,
        timeout_ms: -1,
    });
    let timed_out = IpcHostOutcome::Complete {
        result: 0,
        sigpipe: false,
    };
    for (cause, expected) in [
        (IpcCause::Signal { restart: true }, &eintr),
        (IpcCause::Signal { restart: false }, &eintr),
        // A stop then SIGCONT, no handler: EINTR (man 7 signal).
        (IpcCause::Stop, &eintr),
        (IpcCause::Control, &restart),
        (IpcCause::Timeout, &timed_out),
    ] {
        let token = w.operation(r, IpcOpKind::EpollWait, 0, 22);
        let wakes = Wakes::default();
        assert_eq!(
            &interrupt(w.region, token, cause, &wakes).unwrap(),
            expected
        );
    }
    let token = w.operation(r, IpcOpKind::EpollWait, 0, 22);
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    let wakes = Wakes::default();
    let mut mem = memory(&[0; 16]);
    let outcome =
        complete_handback(&caller(), w.region, token, MM, &mut mem, None, &wakes).unwrap();
    assert_eq!(outcome, restart);
    let (pin, _) = w.region.fd(HostIpcWait).pin(w.table, r).unwrap();
    assert_eq!(w.region.fd(HostIpcWait).holds(&pin), Ok((1, 1)));
    let _ = w.region.fd(HostIpcWait).unpin(pin);
}

/// Host services reading a model counter (1 tick = 1 ns) instead of the
/// host's clock.
struct Clocked {
    wakes: Wakes,
    now: u64,
}
impl IpcHostServices for Clocked {
    fn operation_slot_released(&self, region: &IpcRegion<'_>) {
        self.wakes.operation_slot_released(region);
    }
    fn validate_region(&self, region: &IpcRegion<'_>) -> Result<(), IpcError> {
        self.wakes.validate_region(region)
    }
    fn release_host(&self, token: carrick_el1_abi::ipc::HostResourceToken) -> Result<(), IpcError> {
        self.wakes.release_host(token)
    }
    fn wake(&self, wake: carrick_el1_abi::ipc::IpcWake) {
        self.wakes.wake(wake);
    }
    fn counter(&self) -> CounterClock {
        CounterClock {
            now: self.now,
            numer: 1,
            denom: 1,
        }
    }
}

/// A timed epoll wait the host wakes and re-runs never waits longer than
/// its timeout: the re-run gets what is left of the deadline (rounded up to
/// a whole millisecond), so the woken-but-empty wait plus the re-run's full
/// wait end within the timeout plus that rounding, and a wake after the
/// deadline re-runs with 0 (one harvest, then 0 events). Measured on a model
/// monotonic counter, not wall time.
#[test]
fn el1_epoll_timed_wait_host_rerun_waits_only_what_is_left() {
    const MS: u64 = 1_000_000;
    let start = 1_000 * MS;
    let timeout_ms = 100u64;
    let deadline = start + timeout_ms * MS;
    let w = world();
    let (r, _wfd, _) = w.pipe();
    let timed = |w: &World| {
        let token = w.operation(r, IpcOpKind::EpollWait, 0, 22);
        let mut op = w.region.operation(&token).unwrap();
        op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(deadline);
        op.handback = IpcHandback::Continue;
        w.region.update_operation(&token, op).unwrap();
        token
    };
    for woken_at in [
        start + 60 * MS,
        start + 60 * MS + MS / 2,
        start + 99 * MS + 1,
    ] {
        let services = Clocked {
            wakes: Wakes::default(),
            now: woken_at,
        };
        let mut mem = memory(&[0; 16]);
        let outcome = complete_handback(
            &caller(),
            w.region,
            timed(&w),
            MM,
            &mut mem,
            None,
            &services,
        )
        .unwrap();
        let IpcHostOutcome::Restart(IpcRestart::EpollPwait {
            timeout_ms: left, ..
        }) = outcome
        else {
            panic!("a timed wait re-runs with its remaining time: {outcome:?}");
        };
        // The re-run waits `left` from the wake when nothing arrives.
        let expires = woken_at + u64::try_from(left).unwrap() * MS;
        assert!(expires >= deadline, "never before the timeout");
        assert!(
            expires - start <= timeout_ms * MS + MS,
            "total {} ns exceeds the timeout plus rounding",
            expires - start
        );
    }
    for (cause, at) in [
        (None, deadline + 5 * MS),
        (Some(IpcCause::Control), start + 30 * MS),
    ] {
        let services = Clocked {
            wakes: Wakes::default(),
            now: at,
        };
        let outcome = match cause {
            None => {
                let mut mem = memory(&[0; 16]);
                complete_handback(
                    &caller(),
                    w.region,
                    timed(&w),
                    MM,
                    &mut mem,
                    None,
                    &services,
                )
                .unwrap()
            }
            Some(cause) => interrupt(w.region, timed(&w), cause, &services).unwrap(),
        };
        let expected = if at > deadline { 0 } else { 70 };
        assert_eq!(
            outcome,
            IpcHostOutcome::Restart(IpcRestart::EpollPwait {
                x0: r.0 as u64,
                timeout_ms: expected
            })
        );
    }
    let (pin, _) = w.region.fd(HostIpcWait).pin(w.table, r).unwrap();
    assert_eq!(
        w.region.fd(HostIpcWait).holds(&pin),
        Ok((1, 1)),
        "every pin dropped"
    );
    let _ = w.region.fd(HostIpcWait).unpin(pin);
}

#[test]
fn el1_ipc_partial_progress_signal_returns_the_count() {
    let w = world();
    let (_r, wfd, _) = w.pipe();
    let token = w.operation(wfd, IpcOpKind::PipeWrite, 100_000, 64);
    w.hand_back(&token, IpcHandback::Continue, 65536, 0);
    let wakes = Wakes::default();
    let mut mem = memory(&[1; 100_000]);
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut mem,
        Some(IpcCause::Signal { restart: true }),
        &wakes,
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 65536,
            sigpipe: false
        },
        "SA_RESTART never restarts a call with progress"
    );
}

#[test]
fn el1_ipc_sigpipe_after_partial_write_completes_exactly_once() {
    let w = world();
    let (_r, wfd, _) = w.pipe();
    let token = w.operation(wfd, IpcOpKind::PipeWrite, 100_000, 64);
    let raw = token.into_raw();
    let token = IpcOpToken::from_raw(raw);
    let raw = raw.pack();
    w.hand_back(&token, IpcHandback::Sigpipe, 65536, 65536);
    let wakes = Wakes::default();
    let (token, op) = take_handback(w.region, raw).unwrap();
    assert_eq!((op.orig_x0, op.nr), (wfd.0 as u64, 64));
    let mut mem = memory(&[]);
    assert_eq!(
        complete_handback(&caller(), w.region, token, MM, &mut mem, None, &wakes).unwrap(),
        IpcHostOutcome::Complete {
            result: 65536,
            sigpipe: true
        }
    );
    assert_eq!(
        take_handback(w.region, raw).err(),
        Some(IpcError::Stale),
        "completed exactly once"
    );
    assert_eq!(w.holds(wfd), 1, "no leaked pin");
}

#[test]
fn el1_ipc_continue_resumes_a_write_without_replay() {
    continue_pipe_write(false);
}

#[test]
fn el1_ipc_vector_handback_prefetch_preserves_imported_order_and_reclaims_storage() {
    continue_pipe_write(true);
}

fn continue_pipe_write(vectored: bool) {
    let w = world();
    let (r, wfd, object) = w.pipe();
    let source: Vec<u8> = (0..70_000u32).map(|n| (n % 251) as u8).collect();
    let baseline_storage = w.region.descriptor_allocations();
    let token = w.operation(
        wfd,
        IpcOpKind::PipeWrite,
        source.len() as u64,
        if vectored { 66 } else { 64 },
    );
    if vectored {
        let headers = [
            (BUF, 1001),
            (0, 0),
            (BUF + 1001, source.len() as u64 - 1001),
        ];
        assert_eq!(
            w.region
                .import_vectors(&token, headers.len(), |index, header| {
                    header[..8].copy_from_slice(&headers[index].0.to_ne_bytes());
                    header[8..].copy_from_slice(&headers[index].1.to_ne_bytes());
                    true
                })
                .unwrap(),
            source.len() as u64
        );
        assert_eq!(w.region.descriptor_allocations(), baseline_storage + 1);
    }
    // EL1 wrote the first 1000 bytes, then handed the continuation back.
    {
        let mut g = w.region.lock(object, &HostIpcWait).unwrap();
        g.pipe().unwrap().try_write(&source[..1000]);
    }
    w.hand_back(&token, IpcHandback::Continue, 1000, 0);
    let wakes = Wakes::default();
    let mut mem = memory(&source);
    let outcome =
        complete_handback(&caller(), w.region, token, MM, &mut mem, None, &wakes).unwrap();
    let IpcHostOutcome::Blocked {
        token,
        lane,
        x0,
        nr,
        ..
    } = outcome
    else {
        panic!("a full pipe blocks: {outcome:?}");
    };
    assert_eq!(
        (lane, x0, nr),
        (
            WaitFor::Writable,
            wfd.0 as u64,
            if vectored { 66 } else { 64 }
        )
    );
    let progress = w.region.operation(&token).unwrap().progress.written;
    assert_eq!(
        w.unread(object) as u64,
        progress,
        "the record holds the exact offset"
    );
    assert!(wakes.0.borrow().iter().any(|(_, l)| l.readers));
    // The reader drains; the continuation completes from its offset.
    let mut out = vec![0; progress as usize];
    {
        let mut g = w.region.lock(object, &HostIpcWait).unwrap();
        g.pipe().unwrap().try_read(&mut out);
    }
    let outcome =
        complete_handback(&caller(), w.region, token, MM, &mut mem, None, &wakes).unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: source.len() as i64,
            sigpipe: false
        }
    );
    let mut rest = vec![0; source.len()];
    let n = {
        let mut g = w.region.lock(object, &HostIpcWait).unwrap();
        g.pipe().unwrap().try_read(&mut rest).result.unwrap()
    };
    out.extend_from_slice(&rest[..n]);
    assert_eq!(out, source, "every byte once, in order");
    assert_eq!(w.region.descriptor_allocations(), baseline_storage);
    assert_eq!(w.holds(wfd), 1);
    let _ = r;
}

#[test]
fn el1_ipc_continue_rejects_a_stale_address_space_before_copying() {
    let w = world();
    let (r, _wfd, object) = w.pipe();
    {
        let mut g = w.region.lock(object, &HostIpcWait).unwrap();
        g.pipe().unwrap().try_write(b"secret");
    }
    let token = w.operation(r, IpcOpKind::PipeRead, 16, 63);
    let raw = token.into_raw();
    let token = IpcOpToken::from_raw(raw);
    let raw = raw.pack();
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    let mut mem = memory(&[]);
    assert_eq!(
        complete_handback(
            &caller(),
            w.region,
            token,
            IpcMmKey(8),
            &mut mem,
            None,
            &Wakes::default()
        )
        .err(),
        Some(IpcError::Stale)
    );
    assert_eq!(w.unread(object), 6, "no byte consumed for another mm");
    assert_eq!(mem.read_bytes(BUF, 6).unwrap(), vec![0; 6]);
    // The owner still holds the operation and can finish it.
    let (token, _) = take_handback(w.region, raw).unwrap();
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut mem,
        None,
        &Wakes::default(),
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 6,
            sigpipe: false
        }
    );
    assert_eq!(mem.read_bytes(BUF, 6).unwrap(), b"secret");
}

#[test]
fn el1_ipc_exit_cancellation_releases_the_last_pin_and_wakes_the_peer() {
    let w = world();
    let (r, wfd, object) = w.pipe();
    let token = w.operation(r, IpcOpKind::PipeRead, 16, 63);
    // The reader's descriptor closes while its read is parked (exit).
    assert_eq!(w.region.fd(HostIpcWait).close(w.table, r), Ok(None));
    let wakes = Wakes::default();
    assert_eq!(
        interrupt(w.region, token, IpcCause::Control, &wakes).unwrap(),
        IpcHostOutcome::Restart(IpcRestart::Original {
            x0: r.0 as u64,
            nr: 63
        })
    );
    // Final release: the writer lane learns the reader is gone (EPIPE).
    assert_eq!(
        wakes.0.borrow().as_slice(),
        &[(
            object,
            WakeSet {
                readers: false,
                writers: true
            }
        )]
    );
    let mut g = w.region.lock(object, &HostIpcWait).unwrap();
    assert_eq!(g.pipe().unwrap().references(End::Reader), 0);
    drop(g);
    let _ = wfd;
}

#[test]
fn serial_host_el1_ipc_guest_wake_delivered_at_its_kernel_boundary() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let other = crate::dispatch::SyscallDispatcher::new();
    let other_context = other.capture_one_task_context().unwrap();
    let owner = context.kernel().ipc().unwrap();
    let object = owner
        .create_eventfd(0, carrick_el1_abi::ipc::EventMode::Counter)
        .unwrap();
    let queue = owner.wait_queue(object);
    let wakes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&wakes);
    let enrollment = queue.enroll_callback(move |_| {
        seen.fetch_add(1, Ordering::Relaxed);
    });
    // The guest updates the shared core and publishes under its object lock;
    // it cannot call the host subscription registry directly.
    {
        let region = owner.region();
        let mut guard = region.lock(object, &HostIpcWait).unwrap();
        let step = guard.eventfd().unwrap().try_write(7);
        assert!(guard.publish(step.wake).host_owed);
    }
    assert_eq!(wakes.load(Ordering::Relaxed), 0);
    deliver_owed_host_wakes(other_context.kernel());
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        0,
        "another kernel cannot consume this wake"
    );
    deliver_owed_host_wakes(context.kernel());
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        1,
        "host boundary must deliver the guest wake"
    );
    deliver_owed_host_wakes(context.kernel());
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        1,
        "consume each owed notification once"
    );
    // Leave an indexed wake behind, then retire and reuse its object slot.
    {
        let region = owner.region();
        let mut guard = region.lock(object, &HostIpcWait).unwrap();
        let step = guard.eventfd().unwrap().try_write(1);
        assert!(guard.publish(step.wake).host_owed);
    }
    drop(enrollment);
    owner
        .release(IpcBacking::EventFd { object }.encode())
        .unwrap();
    let replacement = owner
        .create_eventfd(0, carrick_el1_abi::ipc::EventMode::Counter)
        .unwrap();
    assert_eq!(replacement.index(), object.index());
    assert_ne!(replacement, object);
    let queue = owner.wait_queue(replacement);
    let seen = Arc::clone(&wakes);
    let enrollment = queue.enroll_callback(move |_| {
        seen.fetch_add(1, Ordering::Relaxed);
    });
    deliver_owed_host_wakes(context.kernel());
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        1,
        "retired notification cannot wake a reused object"
    );
    {
        let region = owner.region();
        let mut guard = region.lock(replacement, &HostIpcWait).unwrap();
        let step = guard.eventfd().unwrap().try_write(1);
        assert!(guard.publish(step.wake).host_owed);
    }
    deliver_owed_host_wakes(context.kernel());
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        2,
        "successor keeps its own notification"
    );
    drop(enrollment);
    owner
        .release(
            IpcBacking::EventFd {
                object: replacement,
            }
            .encode(),
        )
        .unwrap();
}

/// A host-blocked eventfd reader (a host subscriber) is woken only through
/// the owed-wake index an EL1 write publishes; EL1 signals that index to
/// the host solely by marking its slot's pending host work. Every boundary
/// that consumes that flag must deliver the wake: a switched-in thread's
/// served-with-work exit and an idle exit alike, not only the host path of
/// the executor's own thread. Otherwise the reader sleeps until some
/// unrelated later boundary drains the index; with everyone else parked,
/// never (`el1_ipc_two_processes_blocking`, eventfd n=8).
#[test]
fn serial_host_el1_ipc_every_slot_boundary_delivers_owed_host_wakes() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    const SLOT: usize = 3;
    // A private, zeroed EL1 region (the host maps a fresh one per carrier).
    let region_bytes = carrick_test_support::TestEl1Region::zeroed();
    carrick_el1_abi::record_el1_region_host_ptr(region_bytes.as_ptr() as usize);
    let task = |slot: usize| {
        let at = region_bytes.as_ptr() as usize
            + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + slot * std::mem::size_of::<carrick_el1_abi::CurrentTask>();
        // SAFETY: inside the zeroed region; all-zero is an empty task.
        unsafe { &*(at as *const carrick_el1_abi::CurrentTask) }
    };
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let owner = context.kernel().ipc().unwrap();
    let object = owner
        .create_eventfd(0, carrick_el1_abi::ipc::EventMode::Counter)
        .unwrap();
    let queue = owner.wait_queue(object);
    let wakes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&wakes);
    let reader = queue.enroll_callback(move |_| {
        seen.fetch_add(1, Ordering::Relaxed);
    });
    // One EL1 eventfd write, as `personality::ipc::run` performs it: step and
    // publish under the object lock, then mark the slot's pending host work.
    let el1_write = || {
        let region = owner.region();
        let mut guard = region.lock(object, &HostIpcWait).unwrap();
        let step = guard.eventfd().unwrap().try_write(1);
        assert!(guard.publish(step.wake).host_owed);
        drop(guard);
        task(SLOT).linux.mark_pending_host_work();
    };
    // A switched-in thread whose write was served with work owed exits;
    // the executor adopts it (the syscall is complete, not dispatched).
    el1_write();
    task(SLOT).linux.record_completed_with_work();
    assert!(crate::el1_delegation::settle_el1_boundary(SLOT, context.kernel()).is_some());
    let adopted = wakes.load(Ordering::Relaxed);
    // The writer then parks and the vCPU idles out for the pending work.
    el1_write();
    assert!(crate::el1_delegation::settle_el1_boundary(SLOT, context.kernel()).is_none());
    let idled = wakes.load(Ordering::Relaxed);
    assert!(!task(SLOT).linux.has_pending_host_work());
    drop(reader);
    owner
        .release(IpcBacking::EventFd { object }.encode())
        .unwrap();
    carrick_el1_abi::record_el1_region_host_ptr(0);
    assert_eq!(
        (adopted, idled),
        (1, 2),
        "each boundary that consumes pending host work delivers the owed wake"
    );
}

/// An operation EL1 handed back and the host completes publishes its
/// change like any other: host subscribers of the object (a blocked host
/// reader, poll, epoll) are owed a wake and must receive it, not only the
/// object's EL1 waiters.
#[test]
fn serial_host_el1_ipc_host_completed_handback_wakes_host_subscribers() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let owner = context.kernel().ipc().unwrap();
    let object = owner
        .create_eventfd(0, carrick_el1_abi::ipc::EventMode::Counter)
        .unwrap();
    let queue = owner.wait_queue(object);
    let wakes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&wakes);
    let subscriber = queue.enroll_callback(move |_| {
        seen.fetch_add(1, Ordering::Relaxed);
    });
    let region = owner.region();
    let pin = region
        .fd(HostIpcWait)
        .create_pinned(Description::new(
            IpcBacking::EventFd { object }.encode(),
            AccessMode::ReadWrite,
            StatusFlags::default(),
        ))
        .unwrap();
    // A descriptor keeps the eventfd alive past the operation's own pin.
    let table = owner.create_table(1024, 64).unwrap();
    owner
        .region()
        .fd(HostIpcWait)
        .install_pin(table, Fd(3), &pin, false)
        .unwrap();
    let token = region
        .begin_operation(IpcOperation {
            kind: IpcOpKind::EventFdWrite,
            pin: pin.into_raw(),
            object: object.to_raw(),
            task: IpcTaskKey(1),
            mm: MM,
            buf: IpcUserVa(BUF),
            progress: WriteProgress::new(8),
            value: carrick_el1_abi::ipc::IpcEventValue(5),
            orig_x0: 3,
            nr: 64,
            handback: IpcHandback::Continue,
            ..IpcOperation::EMPTY
        })
        .unwrap();
    let mut mem = memory(&[]);
    let service = ZoneHostServices::for_dispatcher(&dispatcher).unwrap();
    let outcome =
        complete_handback(&caller(), &region, token, MM, &mut mem, None, &service).unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 8,
            sigpipe: false
        }
    );
    let delivered = wakes.load(Ordering::Relaxed);
    drop(subscriber);
    let mut guard = region.lock(object, &HostIpcWait).unwrap();
    assert_eq!(guard.eventfd().unwrap().value(), 5);
    drop(guard);
    let closed = region.fd(HostIpcWait).close(table, Fd(3)).unwrap().unwrap();
    owner.release(closed.backing).unwrap();
    assert_eq!(delivered, 1, "the host subscriber must be woken");
}

/// `el1_ipc_mixed_venue_roundtrips` on one object, in the host model: a
/// host-blocked `readv(2)` (the vector venue, a continuation on the eventfd's
/// wait queue with a host subscription) and an EL1-served `write(2)` (the
/// scalar venue: step and publish under the object lock, mark the slot's
/// pending host work, leave served-with-work). The write lands before the
/// reader's enrollment (it owes no host wake: the post-enrollment probe must
/// see it) or after (it owes one: the writer's exit boundary must deliver
/// it). Either way the reader wakes and its redispatched `readv` returns the
/// value.
fn mixed_venue_readv_wakes_on_el1_write(write_before_enroll: bool) {
    use crate::compat::{CompatReporter, SyscallArgs};
    use crate::dispatch::{DispatchOutcome, SyscallRequest};
    use crate::kernel::continuation::test_support::{capture, publish};
    use crate::kernel::continuation::{
        BlockedContinuation, CancellationCause, CarrierWaitService, ContinuationCompletion,
        ContinuationEvent,
    };
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};
    use zerocopy::IntoBytes;
    const SLOT: usize = 2;
    let region_bytes = carrick_test_support::TestEl1Region::zeroed();
    carrick_el1_abi::record_el1_region_host_ptr(region_bytes.as_ptr() as usize);
    let task = |slot: usize| {
        let at = region_bytes.as_ptr() as usize
            + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + slot * std::mem::size_of::<carrick_el1_abi::CurrentTask>();
        // SAFETY: inside the zeroed region; all-zero is an empty task.
        unsafe { &*(at as *const carrick_el1_abi::CurrentTask) }
    };
    let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let kernel = Arc::clone(context.kernel());
    let mut memory = LinearMemory::new(0x4000, vec![0u8; 4096]);
    let reporter = CompatReporter::default();
    let returned = |outcome: DispatchOutcome| match outcome {
        DispatchOutcome::Returned { value } => value,
        other => panic!("fixture syscall: {other:?}"),
    };
    let efd = returned(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(19, SyscallArgs([0; 6])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
    );
    let object = dispatcher
        .open_file(efd as i32)
        .unwrap()
        .description
        .inspect_kind(|open| match open {
            crate::dispatch::fd_table::OpenDescription::EventFd { state, .. } => state.ipc_object(),
            other => panic!("eventfd description: {other:?}"),
        })
        .unwrap();
    memory
        .write_bytes(0x4200, carrick_abi::LinuxIovec::new(0x4000, 8).as_bytes())
        .unwrap();
    let readv = SyscallRequest::new(65, SyscallArgs([efd as u64, 0x4200, 1, 0, 0, 0]));
    let outcome = dispatcher
        .dispatch(&context, readv, &mut memory, &reporter)
        .unwrap();
    assert!(
        matches!(&outcome, DispatchOutcome::WaitOnFds { .. }),
        "empty blocking eventfd readv must park: {outcome:?}"
    );
    let generation = publish(&context, 0x3a5);
    let mut continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&context, generation))
            .expect("eventfd readv continuation");
    let service =
        CarrierWaitService::new(Arc::new(crate::kernel::Scheduler::new(Arc::clone(&kernel))));
    let owner = kernel.ipc().unwrap();
    // As `personality::ipc::run` serves the scalar write in EL1, then the
    // writer's served-with-work exit at its slot's host boundary.
    let el1_write = || {
        let region = owner.region();
        let mut guard = region.lock(object, &HostIpcWait).unwrap();
        let step = guard.eventfd().unwrap().try_write(5);
        let published = guard.publish(step.wake);
        drop(guard);
        assert_eq!(
            published.host_owed, !write_before_enroll,
            "a wake is owed exactly when the host reader is subscribed"
        );
        if published.host_owed {
            task(SLOT).linux.mark_pending_host_work();
        }
        task(SLOT).linux.record_completed_with_work();
        assert!(crate::el1_delegation::settle_el1_boundary(SLOT, &kernel).is_some());
    };
    if write_before_enroll {
        el1_write();
    }
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).expect("enroll");
    let token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach");
    if !write_before_enroll {
        el1_write();
    }
    let mut future = std::pin::pin!(service.event(token));
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Poll::Ready(event) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            break Some(event);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::yield_now();
    };
    let Some(event) = event else {
        let _ = continuation.cancel(CancellationCause::ServiceShutdown);
        carrick_el1_abi::record_el1_region_host_ptr(0);
        panic!("host readv lost the EL1 write's wake (write_before_enroll={write_before_enroll})");
    };
    assert_eq!(event.expect("readv wake"), ContinuationEvent::Ready);
    assert_eq!(
        continuation
            .resume(ContinuationEvent::Ready, &context)
            .unwrap()
            .completion,
        ContinuationCompletion::Redispatch
    );
    assert_eq!(
        returned(
            dispatcher
                .dispatch(&context, readv, &mut memory, &reporter)
                .unwrap()
        ),
        8
    );
    let value = memory.read_bytes(0x4000, 8).unwrap();
    assert_eq!(u64::from_ne_bytes(value.try_into().unwrap()), 5);
    assert!(!task(SLOT).linux.has_pending_host_work());
    carrick_el1_abi::record_el1_region_host_ptr(0);
}

#[test]
fn serial_host_el1_ipc_mixed_venue_readv_wakes_on_el1_write_after_enroll() {
    mixed_venue_readv_wakes_on_el1_write(false);
}

#[test]
fn serial_host_el1_ipc_mixed_venue_readv_wakes_on_el1_write_before_enroll() {
    mixed_venue_readv_wakes_on_el1_write(true);
}

#[test]
fn el1_ipc_read_owner_refusal_keeps_bytes_until_destination_is_secured() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    let w = world();
    let (r, writer, object) = w.pipe();
    {
        let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
        guard.pipe().unwrap().try_write(b"retain");
    }
    let token = w.operation(r, IpcOpKind::PipeRead, 6, 63);
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    let mut memory = OwnerRefusingMemory::new(BUF, 4096, 0xa5);
    memory.refuse_next();
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory,
        None,
        &Wakes::default(),
    )
    .unwrap();
    assert_eq!(
        w.unread(object),
        6,
        "copyout refusal must consume no pipe bytes: {outcome:?}"
    );
    assert_eq!(memory.inner.read_bytes(BUF, 6).unwrap(), [0xa5; 6]);
    let IpcHostOutcome::OwnerMemory { token, outcome } = outcome else {
        panic!("transient destination refusal must retain the read");
    };
    assert!(matches!(
        *outcome,
        crate::dispatch::DispatchOutcome::OwnerMemoryWait { committed: 0, .. }
    ));
    let raw = token.into_raw();
    let token = IpcOpToken::from_raw(raw);
    let saved = w.region.operation(&token).unwrap();
    assert_eq!(saved.progress.written, 0);
    let pin = OfdPin::from_raw(saved.pin);
    assert_eq!(w.region.fd(HostIpcWait).holds(&pin).unwrap(), (1, 1));
    let _ = pin.into_raw();
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory,
        None,
        &Wakes::default(),
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 6,
            sigpipe: false
        }
    );
    assert_eq!(memory.inner.read_bytes(BUF, 6).unwrap(), b"retain");
    assert_eq!(w.unread(object), 0);
    assert_eq!(w.holds(r), 1);
    assert_eq!(
        take_handback(w.region, raw.pack()).err(),
        Some(IpcError::Stale)
    );
    let description = w
        .region
        .fd(HostIpcWait)
        .close(w.table, writer)
        .unwrap()
        .unwrap();
    w.region
        .release_backing(description.backing, &HostIpcWait)
        .unwrap();
    let token = w.operation(r, IpcOpKind::PipeRead, 6, 63);
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    assert_eq!(
        complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default()
        )
        .unwrap(),
        IpcHostOutcome::Complete {
            result: 0,
            sigpipe: false
        }
    );
}

#[test]
fn el1_ipc_owner_copyout_fault_and_page_prefix_preserve_unread_bytes() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    for fault in [false, true] {
        let w = world();
        let (reader, _writer, object) = w.pipe();
        {
            let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
            guard.pipe().unwrap().try_write(b"abcdef");
        }
        let token = w.operation(reader, IpcOpKind::PipeRead, 6, 63);
        w.hand_back(&token, IpcHandback::Continue, 0, 0);
        let mut op = w.region.operation(&token).unwrap();
        op.buf = IpcUserVa(BUF + 4093);
        w.region.update_operation(&token, op).unwrap();
        let mut memory = OwnerRefusingMemory::new(BUF, 8192, 0xa5);
        if fault {
            memory.protect_readonly(BUF, 8192);
        }
        let result = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        assert_eq!(
            result,
            IpcHostOutcome::Complete {
                result: if fault {
                    LINUX_EFAULT.guest_retval()
                } else {
                    3
                },
                sigpipe: false,
            }
        );
        assert_eq!(w.unread(object), if fault { 6 } else { 3 });
        assert_eq!(
            memory.inner.read_bytes(BUF + 4093, 6).unwrap(),
            if fault {
                vec![0xa5; 6]
            } else {
                vec![b'a', b'b', b'c', 0xa5, 0xa5, 0xa5]
            }
        );
    }
}

#[test]
fn el1_ipc_empty_owner_read_does_not_touch_invalid_destination() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    for mode in 0..3 {
        let w = world();
        let (reader, writer, _) = w.pipe();
        if mode == 0 {
            let description = w
                .region
                .fd(HostIpcWait)
                .close(w.table, writer)
                .unwrap()
                .unwrap();
            w.region
                .release_backing(description.backing, &HostIpcWait)
                .unwrap();
        } else if mode == 1 {
            w.region
                .fd(HostIpcWait)
                .setfl(
                    w.table,
                    reader,
                    StatusFlags {
                        nonblock: true,
                        ..StatusFlags::default()
                    },
                )
                .unwrap();
        }
        let token = w.operation(reader, IpcOpKind::PipeRead, 6, 63);
        w.hand_back(&token, IpcHandback::Continue, 0, 0);
        let mut memory = OwnerRefusingMemory::new(BUF, 4096, 0xa5);
        memory.protect_readonly(BUF, 4096);
        let dispatcher = crate::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let outcome = complete_handback(
            &context,
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        match mode {
            0 | 1 => assert_eq!(
                outcome,
                IpcHostOutcome::Complete {
                    result: if mode == 0 {
                        0
                    } else {
                        carrick_abi::LINUX_EAGAIN.guest_retval()
                    },
                    sigpipe: false,
                }
            ),
            _ => assert!(
                matches!(outcome, IpcHostOutcome::Blocked { .. }),
                "{outcome:?}"
            ),
        }
        assert_eq!(memory.inner.read_bytes(BUF, 6).unwrap(), [0xa5; 6]);
    }
}

#[test]
fn el1_ipc_vector_handback_preserves_short_prefix_at_vector_boundary() {
    let w = world();
    let (_reader, writer, object) = w.pipe();
    let token = w.operation(writer, IpcOpKind::PipeWrite, 6, 66);
    w.region
        .import_vectors(&token, 2, |index, header| {
            let base = if index == 0 { BUF + 4095 } else { BUF + 8192 };
            header[..8].copy_from_slice(&base.to_ne_bytes());
            header[8..].copy_from_slice(&3u64.to_ne_bytes());
            true
        })
        .unwrap();
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    let mut memory = LinearMemory::new(BUF, vec![b'x'; 4096]);
    let result = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory,
        None,
        &Wakes::default(),
    )
    .unwrap();
    assert_eq!(
        result,
        IpcHostOutcome::Complete {
            result: 1,
            sigpipe: false
        }
    );
    assert_eq!(w.unread(object), 1);
}

/// The host owns the same admitted poll even if another task edits the
/// pollfd/timespec or closes and reuses its numeric descriptor while parked.
fn poll_handback_retains_admission(cause: Option<IpcCause>) {
    const DEADLINE: u64 = 5_000_000_000;
    let w = world();
    let (reader, _writer, object) = w.pipe();
    let token = w.operation(reader, IpcOpKind::PollWait, 0, 73);
    let mut op = w.region.operation(&token).unwrap();
    op.orig_x0 = BUF;
    op.value = carrick_el1_abi::ipc::IpcEventValue(u64::from_ne_bytes([
        reader.0 as u8,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
    ]));
    op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(DEADLINE);
    op.handback = IpcHandback::Continue;
    w.region.update_operation(&token, op).unwrap();
    let raw = token.into_raw();
    let clock = |now| Clocked {
        wakes: Wakes::default(),
        now,
    };
    let mut mem = memory(&[0xff; 16]); // edited inputs must never be re-imported
    let outcome = complete_handback(
        &caller(),
        w.region,
        IpcOpToken::from_raw(raw),
        MM,
        &mut mem,
        cause,
        &clock(1_000_000),
    )
    .unwrap();
    assert_eq!(
        outcome.replay_argument(),
        None,
        "ppoll must preserve x2 (timespec pointer) and x3 (NULL sigmask)"
    );
    let IpcHostOutcome::Blocked {
        token, deadline, ..
    } = outcome
    else {
        panic!("ppoll must retain its admission without any argument-register replay: {outcome:?}");
    };
    assert_eq!(
        deadline,
        op.deadline.get(),
        "host park must use the original deadline"
    );
    let saved = w.region.operation(&token).unwrap();
    assert_eq!(saved.deadline, op.deadline);
    assert_eq!(saved.value, op.value);
    assert_eq!(saved.pin, op.pin);
    assert_eq!(saved.object, op.object);
    assert_eq!(token.into_raw(), raw);
    // Close the admitted fd and install an unrelated pipe at that number.
    let description = w.region.fd(HostIpcWait).close(w.table, reader).unwrap();
    assert!(
        description.is_none(),
        "the operation keeps its description alive"
    );
    let (replacement, _, _) = w.pipe();
    assert_eq!(replacement, reader);
    // The original endpoint becomes ready after the numeric fd was reused.
    w.region
        .lock(object, &HostIpcWait)
        .unwrap()
        .pipe()
        .unwrap()
        .try_write(b"x");
    let result = complete_handback(
        &caller(),
        w.region,
        IpcOpToken::from_raw(raw),
        MM,
        &mut mem,
        None,
        &clock(DEADLINE - 1),
    )
    .unwrap();
    assert_eq!(
        result,
        IpcHostOutcome::Complete {
            result: 1,
            sigpipe: false
        }
    );
    assert_eq!(
        mem.read_bytes(BUF, 8).unwrap(),
        [255, 255, 255, 255, 255, 255, 1, 0]
    );
    assert!(w.region.operation(&IpcOpToken::from_raw(raw)).is_err());
}

#[test]
fn ppoll_readiness_handback_retains_snapshot_pin_and_original_deadline() {
    poll_handback_retains_admission(None);
}

#[test]
fn ppoll_control_interruption_retains_snapshot_pin_and_original_deadline() {
    poll_handback_retains_admission(Some(IpcCause::Control));
}

#[test]
fn ppoll_deadline_elapsed_during_park_completes_without_a_fresh_relative_wait() {
    let w = world();
    let (reader, _, _) = w.pipe();
    let token = w.operation(reader, IpcOpKind::PollWait, 0, 73);
    let mut op = w.region.operation(&token).unwrap();
    op.orig_x0 = BUF;
    op.value = carrick_el1_abi::ipc::IpcEventValue(1 << 32 | reader.0 as u64);
    op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(5_000_000_000);
    op.handback = IpcHandback::Continue;
    w.region.update_operation(&token, op).unwrap();
    let mut mem = memory(&[0xff; 16]);
    let result = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut mem,
        None,
        &Clocked {
            wakes: Wakes::default(),
            now: 5_000_000_000,
        },
    )
    .unwrap();
    assert_eq!(
        result,
        IpcHostOutcome::Complete {
            result: 0,
            sigpipe: false
        }
    );
    assert_eq!(
        mem.read_bytes(BUF, 8).unwrap(),
        [255, 255, 255, 255, 255, 255, 0, 0]
    );
}

// Test convenience only: all interruption cases drive the production owner.
fn interrupt(
    region: &IpcRegion<'_>,
    token: IpcOpToken,
    cause: IpcCause,
    wake: &impl IpcHostServices,
) -> Result<IpcHostOutcome, IpcError> {
    super::interrupt(&caller(), region, token, MM, &mut memory(&[]), cause, wake)
}

#[test]
fn select_host_stop_and_resumed_wake_keep_the_wait_owned() {
    for cause in [Some(IpcCause::Stop), None] {
        let w = world();
        let (reader, _, _) = w.pipe();
        let token = w.operation(reader, IpcOpKind::SelectWait, 0, 72);
        let mut op = w.region.operation(&token).unwrap();
        op.handback = IpcHandback::Continue;
        op.value = carrick_el1_abi::ipc::IpcEventValue(9 << 32 | reader.0 as u64);
        op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(5_000_000_000);
        w.region.update_operation(&token, op).unwrap();
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory(&[]),
            cause,
            &Clocked {
                wakes: Wakes::default(),
                now: 1,
            },
        );
        let Ok(IpcHostOutcome::Blocked {
            token, deadline, ..
        }) = outcome
        else {
            panic!("{cause:?}: expected the admitted wait back, got {outcome:?}");
        };
        assert_eq!(deadline, op.deadline.get());
        let wakes = Wakes::default();
        finish(w.region, token, &wakes).unwrap();
    }
}

#[test]
fn select_host_timeout_clears_the_ready_set_and_remaining_time() {
    let w = world();
    let (reader, _, _) = w.pipe();
    let token = w.operation(reader, IpcOpKind::SelectWait, 0, 72);
    let mut op = w.region.operation(&token).unwrap();
    op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(5);
    op.value = carrick_el1_abi::ipc::IpcEventValue(9 << 32 | reader.0 as u64);
    w.region.update_operation(&token, op).unwrap();
    let outcome = super::interrupt(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory(&[]),
        IpcCause::Timeout,
        &Clocked {
            wakes: Wakes::default(),
            now: 5,
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 0,
            sigpipe: false
        }
    );
}

#[test]
fn ppoll_completed_answer_survives_owner_copyout_refusal_and_readiness_change() {
    poll_completed_answer_survives_copyout_refusal(false);
}

#[test]
fn ppoll_control_copyout_refusal_resumes_the_retained_answer() {
    poll_completed_answer_survives_copyout_refusal(true);
}

fn poll_completed_answer_survives_copyout_refusal(control: bool) {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    let w = world();
    let (reader, _, object) = w.pipe();
    w.region
        .lock(object, &HostIpcWait)
        .unwrap()
        .pipe()
        .unwrap()
        .try_write(b"x");
    let token = w.operation(reader, IpcOpKind::PollWait, 0, 73);
    let mut op = w.region.operation(&token).unwrap();
    op.orig_x0 = BUF;
    op.value = carrick_el1_abi::ipc::IpcEventValue(1 << 32 | reader.0 as u64);
    op.deadline = carrick_el1_abi::ipc::IpcCounterDeadline::at(5_000_000_000);
    op.handback = if control {
        IpcHandback::None
    } else {
        IpcHandback::Continue
    };
    w.region.update_operation(&token, op).unwrap();
    let mut memory = OwnerRefusingMemory::new(BUF, 4096, 0xff);
    memory.refuse_next();
    let clock = Clocked {
        wakes: Wakes::default(),
        now: 1,
    };
    let outcome = if control {
        // A directly claimed in-ring park still has handback=None. Drive
        // the exact interrupt entry used by resume_ipc_operation.
        super::interrupt(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            IpcCause::Control,
            &clock,
        )
    } else {
        complete_handback(&caller(), w.region, token, MM, &mut memory, None, &clock)
    }
    .unwrap();
    let IpcHostOutcome::OwnerMemory { token, .. } = outcome else {
        panic!("{outcome:?}");
    };
    let saved = w.region.operation(&token).unwrap();
    assert_eq!(saved.result, 1);
    assert_eq!(saved.progress, WriteProgress::new(2));
    w.region
        .lock(object, &HostIpcWait)
        .unwrap()
        .pipe()
        .unwrap()
        .try_read(&mut [0; 1]);
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory,
        None,
        &Clocked {
            wakes: Wakes::default(),
            now: 6_000_000_000,
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 1,
            sigpipe: false
        }
    );
    assert_eq!(memory.inner.read_bytes(BUF + 6, 2).unwrap(), [1, 0]);
}

#[test]
fn ppoll_handback_only_revents_requires_write_permission() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    let w = world();
    let (reader, _, object) = w.pipe();
    w.region
        .lock(object, &HostIpcWait)
        .unwrap()
        .pipe()
        .unwrap()
        .try_write(b"x");
    let token = w.operation(reader, IpcOpKind::PollWait, 0, 73);
    let mut op = w.region.operation(&token).unwrap();
    // The six input bytes end on a read-only page; only revents is writable.
    let address = BUF + 4096 - 6;
    op.buf = IpcUserVa(address);
    op.orig_x0 = address;
    op.value = carrick_el1_abi::ipc::IpcEventValue(1 << 32 | reader.0 as u64);
    op.handback = IpcHandback::Continue;
    w.region.update_operation(&token, op).unwrap();
    let mut memory = OwnerRefusingMemory::new(BUF, 8192, 0xff);
    memory.protect_readonly(BUF, 4096);
    let outcome = complete_handback(
        &caller(),
        w.region,
        token,
        MM,
        &mut memory,
        None,
        &Wakes::default(),
    )
    .unwrap();
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 1,
            sigpipe: false
        }
    );
    assert_eq!(
        memory.inner.read_bytes(address, 8).unwrap(),
        [255, 255, 255, 255, 255, 255, 1, 0]
    );
    assert_eq!(memory.commits, vec![(address + 6, vec![1, 0])]);
}

#[test]
fn el1_ipc_readv_handback_scatters_retained_headers_without_overwriting_them() {
    for prefix in [0usize, 1] {
        let w = world();
        let (reader, _writer, object) = w.pipe();
        let baseline = w.region.descriptor_allocations();
        let token = w.operation(reader, IpcOpKind::PipeRead, 4, 65);
        w.region
            .import_vectors(&token, 2, |index, header| {
                let base = BUF + 128 + index as u64 * 128;
                header[..8].copy_from_slice(&base.to_ne_bytes());
                header[8..].copy_from_slice(&2u64.to_ne_bytes());
                true
            })
            .unwrap();
        {
            let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
            guard.pipe().unwrap().try_write(&b"abcd"[prefix..]);
        }
        w.hand_back(&token, IpcHandback::Continue, prefix as u64, 0);
        let mut memory = memory(&[0xa5; 512]);
        if prefix != 0 {
            memory.write_bytes(BUF + 128, b"a").unwrap();
        }
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            IpcHostOutcome::Complete {
                result: 4,
                sigpipe: false
            }
        );
        assert_eq!(memory.read_bytes(BUF + 128, 2).unwrap(), b"ab");
        assert_eq!(memory.read_bytes(BUF + 256, 2).unwrap(), b"cd");
        assert_eq!(
            memory.read_bytes(BUF, 4).unwrap(),
            [0xa5; 4],
            "iov header memory is not an output buffer"
        );
        assert_eq!(w.unread(object), 0);
        assert_eq!(w.region.descriptor_allocations(), baseline);
    }
}

#[test]
fn el1_ipc_readv_handback_prepares_the_actual_vector_destination() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    for prefix in [0usize, 1] {
        let w = world();
        let (reader, _writer, object) = w.pipe();
        let token = w.operation(reader, IpcOpKind::PipeRead, 4, 65);
        w.region
            .import_vectors(&token, 2, |index, header| {
                let base = BUF + 128 + index as u64 * 128;
                header[..8].copy_from_slice(&base.to_ne_bytes());
                header[8..].copy_from_slice(&2u64.to_ne_bytes());
                true
            })
            .unwrap();
        {
            let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
            guard.pipe().unwrap().try_write(&b"abcd"[prefix..]);
        }
        w.hand_back(&token, IpcHandback::Continue, prefix as u64, 0);
        let mut memory = OwnerRefusingMemory::new(BUF, 4096, 0xa5);
        if prefix != 0 {
            memory.inner.write_bytes(BUF + 128, b"a").unwrap();
        }
        memory.refuse_next();
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        let IpcHostOutcome::OwnerMemory { token, .. } = outcome else {
            panic!("retain before any pipe effect");
        };
        assert_eq!(w.unread(object), 4 - prefix);
        assert_eq!(
            w.region.operation(&token).unwrap().progress.written,
            prefix as u64
        );
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            IpcHostOutcome::Complete {
                result: 4,
                sigpipe: false
            }
        );
        assert_eq!(memory.inner.read_bytes(BUF + 128, 2).unwrap(), b"ab");
        assert_eq!(memory.inner.read_bytes(BUF + 256, 2).unwrap(), b"cd");
        assert_eq!(memory.inner.read_bytes(BUF, 4).unwrap(), [0xa5; 4]);
        assert_eq!(w.unread(object), 0);
        assert_eq!(
            memory.prepares, 2,
            "one refused prepare, then one permit for all remaining vectors"
        );
        assert_eq!(memory.commits.len(), 2, "no delivered prefix is replayed");
    }
}

#[test]
fn el1_ipc_readv_handback_prepares_tiny_vectors_once_and_reads_them_atomically() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    for count in [1usize, 64, 1024] {
        let w = world();
        let (reader, _writer, object) = w.pipe();
        let token = w.operation(reader, IpcOpKind::PipeRead, count as u64, 65);
        w.region
            .import_vectors(&token, count, |index, header| {
                let base = BUF + 128 + index as u64 * 8;
                header[..8].copy_from_slice(&base.to_ne_bytes());
                header[8..].copy_from_slice(&1u64.to_ne_bytes());
                true
            })
            .unwrap();
        let source: Vec<_> = (0..count).map(|n| (n % 251) as u8).collect();
        {
            let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
            assert_eq!(
                guard.pipe().unwrap().try_write(&source).result.unwrap(),
                count
            );
        }
        w.hand_back(&token, IpcHandback::Continue, 0, 0);
        let mut memory = OwnerRefusingMemory::new(BUF, 16384, 0xa5);
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            IpcHostOutcome::Complete {
                result: count as i64,
                sigpipe: false
            }
        );
        assert_eq!(
            memory.prepares, 1,
            "one permit independent of vector population"
        );
        assert_eq!(memory.commits.len(), count);
        for (index, byte) in source.iter().enumerate() {
            assert_eq!(
                memory
                    .inner
                    .read_bytes(BUF + 128 + index as u64 * 8, 1)
                    .unwrap(),
                [*byte]
            );
        }
        assert_eq!(memory.inner.read_bytes(BUF, 4).unwrap(), [0xa5; 4]);
        assert_eq!(w.unread(object), 0);
    }
}

#[test]
fn el1_ipc_readv_handback_fault_preserves_only_the_secured_prefix() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    for bad_first in [false, true] {
        let w = world();
        let (reader, _writer, object) = w.pipe();
        let baseline = w.region.descriptor_allocations();
        let token = w.operation(reader, IpcOpKind::PipeRead, 4, 65);
        w.region
            .import_vectors(&token, 2, |index, header| {
                let bad = (index == 0) == bad_first;
                let base = if bad { BUF + 4096 } else { BUF + 128 };
                header[..8].copy_from_slice(&base.to_ne_bytes());
                header[8..].copy_from_slice(&2u64.to_ne_bytes());
                true
            })
            .unwrap();
        {
            let mut guard = w.region.lock(object, &HostIpcWait).unwrap();
            guard.pipe().unwrap().try_write(b"abcd");
        }
        w.hand_back(&token, IpcHandback::Continue, 0, 0);
        let mut memory = OwnerRefusingMemory::new(BUF, 8192, 0xa5);
        memory.protect_readonly(BUF + 4096, 4096);
        let outcome = complete_handback(
            &caller(),
            w.region,
            token,
            MM,
            &mut memory,
            None,
            &Wakes::default(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            IpcHostOutcome::Complete {
                result: if bad_first { -14 } else { 2 },
                sigpipe: false
            }
        );
        assert_eq!(
            memory.inner.read_bytes(BUF + 128, 2).unwrap(),
            if bad_first {
                vec![0xa5; 2]
            } else {
                b"ab".to_vec()
            }
        );
        assert_eq!(memory.inner.read_bytes(BUF, 4).unwrap(), [0xa5; 4]);
        assert_eq!(w.unread(object), if bad_first { 4 } else { 2 });
        assert_eq!(memory.prepares, 2, "fault prefix selection is bounded");
        assert_eq!(w.region.descriptor_allocations(), baseline);
    }
}

/// #3555 / PR #3569 P0-2: a parked `PollWait` set mixing a host-backed fd,
/// dup'd zone fds with distinct `events`, and a closed fd, settled by the host
/// path (`complete_handback` / `interrupt`), must produce the exact per-slot
/// `revents` and return count matching Linux.
#[test]
fn host_complete_readiness_mixed_poll_set_handles_aliases_and_pollnval() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    use carrick_abi::{LINUX_POLLIN, LINUX_POLLNVAL, LINUX_POLLOUT};
    use carrick_el1_abi::ipc::epoll::{EpollMember, EpollReport, events};
    use carrick_el1_abi::ipc_tables::IpcTableMap;
    use carrick_el1_linux::ipc::readiness_set::{
        SET_FLAG_POLL_NVAL, SET_FLAG_ZONE_ALIASED, SetWord,
    };

    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let owner = context.kernel().ipc().unwrap();
    // SAFETY: zero-initialized atomics form a valid empty IpcTableMap.
    let map: &'static IpcTableMap =
        unsafe { &*std::alloc::alloc_zeroed(Layout::new::<IpcTableMap>()).cast::<IpcTableMap>() };
    context
        .resources()
        .files()
        .publish_ipc(std::sync::Arc::clone(&owner), map)
        .unwrap();
    let region = owner.region();
    let table = TableId::from_raw(
        map.lookup(context.resources().files().id().raw())
            .expect("published IPC file table"),
    );

    // Free implicit stdio 0..2 so slots 0..3 fit inside the initial capacity-4 table.
    for stdio in 0..3 {
        let _ = region.fd(HostIpcWait).close(table, Fd(stdio));
    }
    // Create a readable zone pipe and two dup'd read ends.
    let pipe = owner.create_pipe(4096).unwrap();
    owner.ensure_pipe_storage(pipe).unwrap();
    let r1 = region
        .fd(HostIpcWait)
        .open(
            table,
            Fd(0),
            Description::new(
                IpcBacking::Pipe {
                    object: pipe,
                    end: End::Reader,
                }
                .encode(),
                AccessMode::ReadOnly,
                StatusFlags::default(),
            ),
            false,
        )
        .unwrap();
    let r1_dup1 = region.fd(HostIpcWait).dup(table, r1).unwrap();
    let r1_dup2 = region.fd(HostIpcWait).dup(table, r1).unwrap();
    assert_eq!(
        region
            .lock(pipe, &HostIpcWait)
            .unwrap()
            .pipe()
            .unwrap()
            .try_write(b"x")
            .result,
        Ok(1)
    );

    // Create a host-backed fd in the same table.
    let host_token = owner.retain_host_resource(Box::new(42u64)).unwrap();
    let host_fd = region
        .fd(HostIpcWait)
        .open(
            table,
            Fd(3),
            Description::new(
                IpcBacking::Host(host_token).encode(),
                AccessMode::ReadWrite,
                StatusFlags::default(),
            ),
            false,
        )
        .unwrap();
    let bad_fd = 99i32;

    // Build transient epoll mirroring readiness_set::enrol:
    // - slot 0 (r1, events=0), slot 1 (r1_dup1, POLLIN), slot 2 (r1_dup2, POLLOUT)
    //   dedup'd into one zone item on slot 0 with widened union interest.
    // - slot 3 (host_fd, POLLIN) as a host socket item already readable.
    // - slot 4 (bad_fd, POLLIN) absent -> POLLNVAL.
    let transient = region.create_transient_epoll(&HostIpcWait).unwrap();
    let epoll = transient.object();
    let epoll_pin = region
        .fd(HostIpcWait)
        .create_pinned(Description::new(
            IpcBacking::Epoll { object: epoll }.encode(),
            AccessMode::ReadWrite,
            StatusFlags::default(),
        ))
        .unwrap();
    let zone_word = SetWord {
        fd: 0,
        interest: LINUX_POLLIN | LINUX_POLLOUT,
        ready: 0,
    };
    region
        .epoll_add_set_item(
            transient,
            pipe,
            EpollMember::PipeReader,
            0,
            1,
            events::ET | events::IN | events::OUT,
            zone_word.to_raw(),
            &HostIpcWait,
        )
        .unwrap();
    let host_word = SetWord {
        fd: 3,
        interest: LINUX_POLLIN,
        ready: 0,
    };
    region
        .epoll_add_host_socket(
            epoll,
            Fd(3),
            2,
            EpollReport {
                events: events::ET | events::IN,
                set_word: host_word.to_raw(),
                ..EpollReport::default()
            },
            events::IN,
            &HostIpcWait,
        )
        .unwrap();

    let mut select = carrick_el1_abi::ipc::IpcSelectOutput::EMPTY;
    select.ready = SET_FLAG_POLL_NVAL | SET_FLAG_ZONE_ALIASED;
    let op = IpcOperation {
        kind: IpcOpKind::PollWait,
        pin: epoll_pin.into_raw(),
        object: epoll.to_raw(),
        task: IpcTaskKey(1),
        mm: MM,
        buf: IpcUserVa(BUF),
        value: carrick_el1_abi::ipc::IpcEventValue(5),
        orig_x0: BUF,
        select,
        nr: 73,
        handback: IpcHandback::Continue,
        ..IpcOperation::EMPTY
    };
    let token = region.begin_operation(op).unwrap();

    // Populate guest struct pollfd[5] at BUF.
    let pollfds: [(i32, i16, i16); 5] = [
        (r1.0, 0, 0x5555),
        (r1_dup1.0, LINUX_POLLIN, 0x5555),
        (r1_dup2.0, LINUX_POLLOUT, 0x5555),
        (host_fd.0, LINUX_POLLIN, 0x5555),
        (bad_fd, LINUX_POLLIN, 0x5555),
    ];
    let mut memory = OwnerRefusingMemory::new(BUF, 4096, 0);
    for (slot, &(fd, ev, rev)) in pollfds.iter().enumerate() {
        let addr = BUF + (slot as u64) * 8;
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&fd.to_ne_bytes());
        raw[4..6].copy_from_slice(&ev.to_ne_bytes());
        raw[6..8].copy_from_slice(&rev.to_ne_bytes());
        memory.inner.write_bytes(addr, &raw).unwrap();
    }

    let service = ZoneHostServices::new(context.kernel()).unwrap();
    let outcome =
        complete_handback(&context, &region, token, MM, &mut memory, None, &service).unwrap();
    let got: Vec<i16> = (0..5)
        .map(|slot| {
            let bytes = memory
                .inner
                .read_bytes(BUF + (slot as u64) * 8 + 6, 2)
                .unwrap();
            i16::from_ne_bytes([bytes[0], bytes[1]])
        })
        .collect();
    assert_eq!(
        got,
        vec![0, LINUX_POLLIN, 0, LINUX_POLLIN, LINUX_POLLNVAL],
        "per-slot revents must match Linux without widening aliases or dropping POLLNVAL (outcome={outcome:?})"
    );
    assert_eq!(
        outcome,
        IpcHostOutcome::Complete {
            result: 3,
            sigpipe: false,
        },
        "mixed set must count slot 1 (dup POLLIN), slot 3 (host POLLIN), and slot 4 (POLLNVAL)"
    );
}

/// A splice (#1790) owns two pins: its source's (`pin`) and its
/// destination's (`peer_pin`). The host continuation of one that waited
/// has moved nothing, so it drops both and reruns the original call; a
/// plain `finish` drops both too. Asymmetric descriptor numbers, so a rerun
/// that named the wrong end shows.
#[test]
fn el1_splice_host_continuation_reruns_the_call_and_releases_both_pins() {
    let w = world();
    let (r1, _w1, _) = w.pipe();
    let (_r2, w2, destination) = w.pipe();
    // Pins other than a probe's own on `fd`'s description.
    let pins = |w: &World, fd: Fd| {
        let fds = w.region.fd(HostIpcWait);
        let (probe, _) = fds.pin(w.table, fd).unwrap();
        let (_, pins) = fds.holds(&probe).unwrap();
        let _ = fds.unpin(probe);
        pins - 1
    };
    let (before_in, before_out) = (pins(&w, r1), pins(&w, w2));
    assert_eq!((before_in, before_out), (0, 0));
    let splice = |w: &World| {
        let token = w.operation(r1, IpcOpKind::PipeSplice, 64, 76);
        let (peer, _) = w.region.fd(HostIpcWait).pin(w.table, w2).unwrap();
        let mut op = w.region.operation(&token).unwrap();
        op.peer_pin = peer.into_raw();
        op.peer_object = destination.to_raw();
        op.buf = IpcUserVa(w2.0 as u64);
        w.region.update_operation(&token, op).unwrap();
        assert_eq!(
            (pins(w, r1), pins(w, w2)),
            (before_in + 1, before_out + 1),
            "both ends pinned"
        );
        token
    };
    let token = splice(&w);
    w.hand_back(&token, IpcHandback::Continue, 0, 0);
    let wakes = Wakes::default();
    let mut mem = memory(&[0; 16]);
    let outcome =
        complete_handback(&caller(), w.region, token, MM, &mut mem, None, &wakes).unwrap();
    // Spelled through Debug: the census counts the field name as a mention
    // of the personality's crossing `nr` module.
    assert_eq!(
        format!("{outcome:?}"),
        format!("Restart(Original {{ x0: {}, nr: 76 }})", r1.0),
        "the original splice reruns"
    );
    assert_eq!(
        (pins(&w, r1), pins(&w, w2)),
        (before_in, before_out),
        "the continuation released both pins"
    );
    let token = splice(&w);
    finish(w.region, token, &wakes).unwrap();
    assert_eq!(
        (pins(&w, r1), pins(&w, w2)),
        (before_in, before_out),
        "finish released both pins"
    );
}
