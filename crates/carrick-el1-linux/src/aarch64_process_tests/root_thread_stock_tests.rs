//! The ARM root's own thread births are the ring's (#4114, #2751). Every ARM
//! carrier lays the root's lifecycle page in the one [`LifecycleSlot`]
//! shape, and the root's first process entry admits it to the shared native
//! stock owner, as x86 CPL0 and every native fork child are. The stock then
//! grows the pool past the page's own entries; the host ledger, whose page
//! never grows, no longer stocks it.
//!
//! [`LifecycleSlot`]: carrick_el1_abi::LifecycleSlot
use super::*;

/// glibc/musl `pthread_create` clone flags.
const THREAD_FLAGS: u64 = 0x003d_0f00;

/// Four more live clones than the page and one segment hold: the ninth
/// and later are born only into segments the stock linked, the 25th and
/// later only into a second one, reached through the first's link.
const LIVE_CLONES: usize =
    carrick_el1_abi::THREAD_POOL_ENTRIES + carrick_el1_abi::THREAD_POOL_SEGMENT_ENTRIES + 4;

/// A root whose page heads a slot, as every ARM carrier's root page does.
pub(super) fn slot_root() -> &'static Fixture {
    let slot = Box::leak(Box::new(carrick_el1_abi::LifecycleSlot::with_hatches(
        carrick_el1_abi::LifecycleHatches::ON,
    )));
    slot.page()
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
    Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        5,
        slot.page(),
    )))
}

/// The frame of one `clone(CLONE_THREAD)` by the root.
pub(super) fn clone_thread_frame() -> carrick_el1_abi::TrapFrame {
    let stack = Box::leak(Box::new(carrick_test_support::GuestUserBuffer::zeroed(
        8192,
    )));
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    frame.x[8] = 220;
    frame.x[..5].copy_from_slice(&[
        THREAD_FLAGS,
        stack.arg() + 8192,
        stack.arg(),
        stack.arg() + 128,
        stack.arg() + 4,
    ]);
    frame
}

/// One `clone(CLONE_THREAD)` by the root through the production ARM
/// syscall adapter; the child stays alive (it never runs here).
pub(super) fn clone_thread<X: ForkStockCrossing>(
    fixture: &'static Fixture,
    service: &mut Aarch64NativeProcessService<'static, X>,
    cpu: &mut crate::sched::FakeCpu,
) -> i64 {
    let mut frame = clone_thread_frame();
    let route = arm_call_with_cpu(fixture, fixture.control, service, &mut frame, cpu);
    let tid = frame.x[0] as i64;
    assert!(
        route.is_ok() && tid > 0 && frame.x[0] != THREAD_FLAGS,
        "root thread clone route {route:?} result {tid}"
    );
    tid
}

/// Witness for #4114: on main the ARM root's first entry admitted no stock,
/// so its page stayed the host ledger's, which never links a segment. A
/// clone that found the page's 8 entries all live took the unmanaged path
/// (a carrier `ThreadStock` demand, then the host-issued answer), never a
/// ring birth. Here 28 live clones are all ring births and the page grew
/// by two segments.
#[test]
fn arm_root_live_clones_grow_the_ring_stock_past_its_page() {
    use carrick_el1_abi::Lifecycle;
    let fixture = slot_root();
    assert!(!fixture.page.ring_stocked());
    // The host ledger's activity, bound as a carrier binds it on a host page.
    let activity = Box::leak(Box::new(carrick_el1_abi::ThreadLedgerActivity::new()));
    // SAFETY: the leaked activity outlives every record naming the page.
    unsafe { fixture.page.bind_host_activity(activity) };
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let mut service = fixture.process_service().with_words(words);
    let mut cpu = crate::sched::FakeCpu::default();
    let mut tids = Vec::new();
    for _ in 0..LIVE_CLONES {
        tids.push(clone_thread(fixture, &mut service, &mut cpu));
    }
    assert!(
        fixture.page.ring_stocked(),
        "the root's first entry admits its page to the ring's stock owner"
    );
    assert_eq!(
        fixture.page.entry_count(),
        carrick_el1_abi::THREAD_POOL_ENTRIES + 2 * carrick_el1_abi::THREAD_POOL_SEGMENT_ENTRIES,
        "the stock linked two segments past the page's own entries"
    );
    assert_eq!(fixture.page.live(), 1 + LIVE_CLONES as u32);
    assert_eq!(
        activity.pending(),
        0,
        "ring births announced to a host ledger that never settles them"
    );
    let mut unique = tids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        LIVE_CLONES,
        "every live thread has its own tid"
    );
    assert!(!tids.contains(&i64::from(fixture.leader.tid as u32)));
}

/// A page built alone names no slot controls, so its root keeps the host
/// ledger's stock; a slot's page names exactly its own controls.
#[test]
fn slot_controls_are_only_a_slot_pages_own() {
    let alone = Box::leak(Box::new(ThreadLifecyclePage::new()));
    assert!(alone.slot_controls().is_none());
    let slot = Box::leak(Box::new(carrick_el1_abi::LifecycleSlot::with_hatches(
        carrick_el1_abi::LifecycleHatches::ON,
    )));
    let controls = slot.page().slot_controls().unwrap();
    assert_eq!(controls.len(), carrick_el1_abi::THREAD_POOL_ENTRIES + 1);
    assert_eq!(
        controls.as_ptr() as u64 - core::ptr::from_ref(slot.page()) as u64,
        carrick_el1_abi::LIFECYCLE_CONTROLS_OFFSET
    );
}

/// A root that reaches its first process entry with a host-born member
/// already on its page keeps the host ledger's stock: the member's entry has
/// that owner, so the ring's stock would be its second. The entry admits
/// (the member is imported) and the page is not marked ring-stocked.
#[test]
fn arm_root_with_host_born_members_keeps_the_host_stock() {
    let arena = Box::leak(Box::new(
        carrick_kernel::kernel::objects::TestThreadControlArena::try_new().unwrap(),
    ));
    assert!(
        arena.lifecycle().slot_controls().is_some(),
        "a host page heads a slot"
    );
    let fixture = Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        5,
        arena.lifecycle(),
    )));
    let _sibling = imported_thread(fixture);
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .expect("a root with a host-born member admits");
    assert!(!fixture.page.ring_stocked());
}

/// #4118 canary regression (go-crypto_x509): two live threads of the ARM root
/// (the host-loaded leader and a ring-born CLONE_FILES sibling) share one host
/// `FileTable` projected into the shared IPC authority.
///
/// 1. When the ring-born sibling calls `close(fd)` on a host-opened regular
///    file, it must forward through the root's one host `FileTable` owner (not
///    close only the shared IPC slot behind `FileTable.open_files`'s back).
///    Otherwise a subsequent `openat` reserves the freed IPC slot and
///    `FileTable::commit_reserved_slot` refuses it with `-EBUSY`.
/// 2. When the ring-born sibling calls `openat`, `newfstatat`, `statx`,
///    `faccessat`, `read(fd>2)`, `pread64(fd>2)`, `lseek(fd>2)`, or
///    `getdents64(fd>2)` on the root's host files, ARM's `native_host_file_stage`
///    for `ServiceOrigin::Initial` must return `None` (`HostRoute` ->
///    `serve_member_forward`) instead of staging into `begin_host_file_service`
///    (which returns counted `-ENOSYS` because `root.fs.is_none()`, or
///    `IpcPhysicalHold` `ENOSYS`).
/// 3. Negative controls: ring-created pipes on the root still close in ring,
///    and a forked native child (`!is_root_process()`) still closes host-backed
///    descriptors in ring and stages `openat` in `native_host_file_stage`.
#[test]
fn arm_root_ring_sibling_close_and_openat_share_one_host_file_table_owner() {
    use carrick_abi::{LINUX_AT_FDCWD, LINUX_O_CREAT, LINUX_O_TRUNC, LINUX_O_WRONLY};
    use carrick_guest_mem::{CurrentMmMemory, GuestMemory, MemoryError};
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_test_support::GuestUserBuffer;

    struct HostPointerMemory;
    impl GuestMemory for HostPointerMemory {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            if address == 0 {
                return Err(MemoryError::OutOfBounds { address, length });
            }
            // SAFETY: test passes live GuestUserBuffer host addresses.
            let slice = unsafe { core::slice::from_raw_parts(address as *const u8, length) };
            Ok(slice.to_vec())
        }
        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            if address == 0 {
                return Err(MemoryError::OutOfBounds {
                    address,
                    length: bytes.len(),
                });
            }
            // SAFETY: test passes live GuestUserBuffer host addresses.
            let slice = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, bytes.len()) };
            slice.copy_from_slice(bytes);
            Ok(())
        }
    }
    impl CurrentMmMemory for HostPointerMemory {}

    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let owner: &'static _ = Box::leak(Box::new(context.kernel().ipc().unwrap()));
    let files = context.resources().files();
    let root_table_key = files.id().raw();

    let slot = Box::leak(Box::new(carrick_el1_abi::LifecycleSlot::with_hatches(
        carrick_el1_abi::LifecycleHatches::ON,
    )));
    slot.page()
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
    let fixture: &'static Fixture = Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        root_table_key,
        slot.page(),
    )));
    fixture.zone.spaces.set_idle_ttbr(0x30000);

    // SAFETY: IPC table map lives at the fixed ABI offset inside the test region.
    let map = unsafe {
        &*fixture
            .region
            .ptr
            .as_ptr()
            .add(carrick_el1_abi::EL1_IPC_TABLE_MAP_OFFSET as usize)
            .cast::<carrick_el1_abi::ipc_tables::IpcTableMap>()
    };
    files.publish_ipc(Arc::clone(owner), map).unwrap();

    let pages: Vec<_> = (0..16).map(|n| 0x20000 + n * 0x1000).collect();
    let mut crossing = Box::new(TestStockCrossing::new(&pages));
    crossing.ipc = Some((Arc::clone(owner), map));
    let crossing: &'static TestStockCrossing = Box::leak(crossing);
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let tables: &'static _ = Box::leak(Box::new(crate::ipc::MapTables(map)));
    let venue = crate::ipc::IpcVenue {
        region: owner.region(),
        tables,
    };
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        crossing,
    )
    .with_words(words);
    let ttbr0 = fixture_ttbr0(fixture);
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let mut host_mem = HostPointerMemory;
    let reporter = carrick_kernel::compat::CompatReporter::default();
    let mut cpu = crate::sched::FakeCpu::default();

    let dispatch_one =
        |dispatcher: &mut carrick_kernel::dispatch::SyscallDispatcher,
         service: &mut Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
         host_mem: &mut HostPointerMemory,
         control: &'static ThreadControlSlot,
         page: &'static ThreadLifecyclePage,
         call_ttbr0: u64,
         nr: u64,
         args: [u64; 6]|
         -> (CompletionRoute, i64) {
            let mut frame = carrick_el1_abi::TrapFrame {
                esr: 0x15 << 26,
                elr: 0x4000,
                slot: u64::from(fixture.slot.raw()),
                ..Default::default()
            };
            frame.x[..6].copy_from_slice(&args);
            frame.x[8] = nr;
            let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                crossing.fd_map(),
                &[],
                crossing.open_table(),
                &[],
                &cache,
                None::<
                    crate::dispatch::Zone<
                        '_,
                        crate::sched::FakeCpu,
                        crate::sched::HardwareUserWord,
                    >,
                >,
                Some(&venue),
                Some(fixture),
                page,
                control,
                Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
                call_ttbr0,
                service,
                |_| core::ptr::null_mut(),
            )
            .unwrap();
            let ret = if route == CompletionRoute::Forward {
                match dispatcher
                    .dispatch(
                        &context,
                        carrick_kernel::dispatch::SyscallRequest::new(
                            nr,
                            carrick_kernel::compat::SyscallArgs(args),
                        ),
                        host_mem,
                        &reporter,
                    )
                    .unwrap()
                {
                    carrick_kernel::dispatch::DispatchOutcome::Returned { value } => value,
                    carrick_kernel::dispatch::DispatchOutcome::Errno { errno } => {
                        errno.guest_retval()
                    }
                    other => panic!("unexpected host dispatch outcome for nr={nr}: {other:?}"),
                }
            } else {
                frame.x[0] as i64
            };
            (route, ret)
        };

    // 1. Root leader opens /dev/null on the host FileTable -> fd 3.
    let dev_null = GuestUserBuffer::from_bytes(b"/dev/null\0");
    let (open_route, fd3) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        fixture.control,
        fixture.page,
        ttbr0,
        56,
        [
            LINUX_AT_FDCWD,
            dev_null.arg(),
            LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_TRUNC,
            0o600,
            0,
            0,
        ],
    );
    assert_eq!(open_route, CompletionRoute::Forward);
    assert_eq!(fd3, 3);
    assert!(
        files
            .slot(carrick_kernel::kernel::FileSlotNumber::for_open_fd(3).unwrap())
            .is_some()
    );

    // 2. Root leader spawns a ring-born CLONE_FILES sibling thread on its stock page.
    let sibling_tid = clone_thread(fixture, &mut service, &mut cpu);
    assert!(sibling_tid > 0);
    let sibling_record = fixture.zone.runnable_head(fixture.slot).unwrap();
    assert!(
        fixture.zone.record(sibling_record).is_native_owned(),
        "ring-born root sibling runs on a native-owned record"
    );
    let sibling_identity = fixture.zone.record(sibling_record).identity();
    // SAFETY: ring-born sibling control lives in the leaked LifecycleSlot.
    let sibling_control = unsafe { &*(sibling_identity.control_slot as *const ThreadControlSlot) };

    // Switch the ring-born sibling onto slot 0 (as Soft A64 / HVF EL1 does when
    // the leader parks or yields).
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    let mut switch_frame = carrick_el1_abi::TrapFrame {
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    assert_eq!(
        born_thread_entry_tests::switch_in(fixture, &fixture.task, &mut cpu, &mut switch_frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        fixture.zone.slot(fixture.slot).current(),
        Some(sibling_record)
    );
    assert_eq!(
        fixture.task.linux.file_table.load(Ordering::Acquire),
        root_table_key,
        "CLONE_FILES sibling shares the root's host FileTable key"
    );

    // 3. Bug (a1): Ring-born sibling closes host fd 3. Without forwarding to
    //    the root's host FileTable, close_owned_ipc frees IPC slot 3 while
    //    FileTable.open_files still retains fd 3, causing the next host openat
    //    to reserve fd 3 and fail commit_reserved_slot with -EBUSY (-16).
    let (close_route, close_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        57,
        [3, 0, 0, 0, 0, 0],
    );
    assert_eq!(close_ret, 0);

    // 4. Subsequent host openat reuses fd 3 and MUST succeed (never -EBUSY).
    let (reopen_route, reopened_fd) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        fixture.control,
        fixture.page,
        ttbr0,
        56,
        [
            LINUX_AT_FDCWD,
            dev_null.arg(),
            LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_TRUNC,
            0o600,
            0,
            0,
        ],
    );
    assert_eq!(reopen_route, CompletionRoute::Forward);
    assert_eq!(
        reopened_fd, 3,
        "reopening after ring-sibling close must reuse fd 3 without -EBUSY"
    );
    assert_eq!(
        close_route,
        CompletionRoute::Forward,
        "ARM root ring sibling must forward close(host_fd) to the root's host FileTable"
    );

    // 5. Negative control: ring-created pipe on the root still allocates and
    //    closes in ring on the ring-born sibling without hitting the host.
    let pipe_fds = GuestUserBuffer::zeroed(8);
    let (pipe_route, pipe_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        59,
        [pipe_fds.arg(), 0, 0, 0, 0, 0],
    );
    assert_eq!(pipe_route, CompletionRoute::Served);
    assert_eq!(pipe_ret, 0);
    let p0 = i32::from_le_bytes(pipe_fds.as_bytes()[0..4].try_into().unwrap());
    let p1 = i32::from_le_bytes(pipe_fds.as_bytes()[4..8].try_into().unwrap());
    assert!(p0 >= 4 && p1 >= 4);
    let (close_p0_route, close_p0_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        57,
        [p0 as u64, 0, 0, 0, 0, 0],
    );
    assert!(
        matches!(
            close_p0_route,
            CompletionRoute::Served | CompletionRoute::WithWork
        ),
        "ring pipe end p0 must close in ring, got {close_p0_route:?}"
    );
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = fixture.task.linux.take_served_boundary();
    assert_eq!(close_p0_ret, 0);
    let (close_p1_route, close_p1_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        57,
        [p1 as u64, 0, 0, 0, 0, 0],
    );
    assert!(
        matches!(
            close_p1_route,
            CompletionRoute::Served | CompletionRoute::WithWork
        ),
        "ring pipe end p1 must close in ring, got {close_p1_route:?}"
    );
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = fixture.task.linux.take_served_boundary();
    assert_eq!(close_p1_ret, 0);

    // 5b. epoll_ctl on a ring epoll targeting host fd 3 on the ARM root ring
    //     sibling must forward to the host table (`Forward`), never stage
    //     child-only `NativeService`.
    let (ep_route, epfd) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        20, // epoll_create1
        [0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ep_route, CompletionRoute::Served);
    assert!(epfd >= 4, "epoll_create1 failed: {epfd}");
    let ep_event = GuestUserBuffer::zeroed(16);
    let (ep_ctl_route, _) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        21, // epoll_ctl
        [epfd as u64, 1, 3, ep_event.arg(), 0, 0],
    );
    assert_eq!(
        ep_ctl_route,
        CompletionRoute::Forward,
        "ARM root ring sibling epoll_ctl targeting host fd 3 must Forward, not NativeService"
    );
    let (_close_ep_route, close_ep_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        57,
        [epfd as u64, 0, 0, 0, 0, 0],
    );
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = fixture.task.linux.take_served_boundary();
    assert_eq!(close_ep_ret, 0);

    // 6. Negative control: a forked native child (!is_root_process(),
    //    is_native_owned()) owns its ring descriptor table and closes host-
    //    backed descriptors in ring.
    let (fork_route, child_pid) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        sibling_control,
        fixture.page,
        ttbr0,
        220,
        [17, 0, 0, 0, 0, 0],
    );
    assert_eq!(fork_route, CompletionRoute::Served);
    assert!(child_pid > 0, "fork failed: {child_pid}");
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    assert_eq!(fixture.task.linux.take_served_boundary(), None);
    let child_record = fixture.zone.runnable_head(fixture.slot).unwrap();
    let child_identity = fixture.zone.record(child_record).identity();
    // SAFETY: forked child lifecycle and control live in the stock crossing loan.
    let child_page = unsafe { &*(child_identity.lifecycle_page as *const ThreadLifecyclePage) };
    let child_control = unsafe { &*(child_identity.control_slot as *const ThreadControlSlot) };
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    let mut child_switch = carrick_el1_abi::TrapFrame {
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    assert_eq!(
        born_thread_entry_tests::switch_in(fixture, &fixture.task, &mut cpu, &mut child_switch),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        fixture.zone.slot(fixture.slot).current(),
        Some(child_record)
    );
    let (child_close_route, child_close_ret) = dispatch_one(
        &mut dispatcher,
        &mut service,
        &mut host_mem,
        child_control,
        child_page,
        cpu.ttbr.0,
        57,
        [3, 0, 0, 0, 0, 0],
    );
    assert!(
        matches!(
            child_close_route,
            CompletionRoute::Served | CompletionRoute::WithWork
        ),
        "forked native child still closes its inherited host-backed fd 3 in ring, got {child_close_route:?}"
    );
    assert_eq!(child_close_ret, 0);
}

/// #4118 canary regression (go-crypto_x509 `56(openat)x64` counted ENOSYS):
/// ARM's `native_host_file_stage` for `ServiceOrigin::Initial` must return
/// `None` (`HostRoute` -> `serve_member_forward`) for path-resolving calls and
/// non-stdio regular-file ops that `begin_host_file_service` / `IpcPhysicalHold`
/// refuse with ENOSYS, while keeping `ServiceOrigin::Descendant` (forked native
/// children) and `ServiceOrigin::Initial` implicit stdin `read(0)` staged.
#[test]
fn arm_root_initial_host_file_stage_keeps_host_route_for_paths_and_non_stdio_files() {
    use carrick_abi::{LINUX_AT_FDCWD, LINUX_O_WRONLY};
    use carrick_core_abi::service::ServiceOrigin;
    use carrick_personality_linux::native_host_file::{
        DescriptionAccess, HostFileStage, NativeDescriptor,
    };
    use carrick_test_support::GuestUserBuffer;

    struct Resident;
    impl crate::file::MemoryValidator for Resident {
        fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
            len
        }
        fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
            len
        }
    }

    let task = CurrentTask::new();
    let table_words = [3, 4, 5];
    let host_rw = |_| {
        Some(NativeDescriptor::HostBacked {
            access: DescriptionAccess::ReadWrite,
        })
    };
    let dev_null = GuestUserBuffer::from_bytes(b"/dev/null\0");
    let empty_path = GuestUserBuffer::from_bytes(b"\0");
    let buf = GuestUserBuffer::zeroed(128);
    let at_empty = u64::from(carrick_personality_linux::native_host_file::LINUX_AT_EMPTY_PATH);
    let path_and_file_calls: &[(u64, [u64; 6])] = &[
        (
            56, // openat
            [LINUX_AT_FDCWD, dev_null.arg(), LINUX_O_WRONLY, 0, 0, 0],
        ),
        (34, [LINUX_AT_FDCWD, dev_null.arg(), 0o755, 0, 0, 0]), // mkdirat
        (35, [LINUX_AT_FDCWD, dev_null.arg(), 0, 0, 0, 0]),     // unlinkat
        (
            36,
            [dev_null.arg(), LINUX_AT_FDCWD, dev_null.arg(), 0, 0, 0],
        ), // symlinkat
        (
            37,
            [
                LINUX_AT_FDCWD,
                dev_null.arg(),
                LINUX_AT_FDCWD,
                dev_null.arg(),
                0,
                0,
            ],
        ), // linkat
        (
            38,
            [
                LINUX_AT_FDCWD,
                dev_null.arg(),
                LINUX_AT_FDCWD,
                dev_null.arg(),
                0,
                0,
            ],
        ), // renameat
        (46, [3, 0, 0, 0, 0, 0]),                               // ftruncate(fd=3)
        (50, [3, 0, 0, 0, 0, 0]),                               // fchdir(fd=3)
        (79, [LINUX_AT_FDCWD, dev_null.arg(), buf.arg(), 0, 0, 0]), // newfstatat (path)
        (79, [3, empty_path.arg(), buf.arg(), at_empty, 0, 0]), // newfstatat (fd=3)
        (
            291,
            [LINUX_AT_FDCWD, dev_null.arg(), 0, 0xfff, buf.arg(), 0],
        ), // statx (path)
        (291, [3, empty_path.arg(), at_empty, 0xfff, buf.arg(), 0]), // statx (fd=3)
        (48, [LINUX_AT_FDCWD, dev_null.arg(), 0, 0, 0, 0]),     // faccessat (path)
        (49, [dev_null.arg(), 0, 0, 0, 0, 0]),                  // chdir
        (78, [LINUX_AT_FDCWD, dev_null.arg(), buf.arg(), 64, 0, 0]), // readlinkat
        (63, [3, buf.arg(), 64, 0, 0, 0]),                      // read(fd=3)
        (64, [3, buf.arg(), 16, 0, 0, 0]),                      // write(fd=3)
        (67, [3, buf.arg(), 64, 0, 0, 0]),                      // pread64(fd=3)
        (80, [3, buf.arg(), 0, 0, 0, 0]),                       // fstat(fd=3)
        (62, [3, 0, 0, 0, 0, 0]),                               // lseek(fd=3)
        (61, [3, buf.arg(), 64, 0, 0, 0]),                      // getdents64(fd=3)
        (29, [3, 0x5401, buf.arg(), 0, 0, 0]),                  // ioctl(fd=3)
    ];
    for &(nr, args) in path_and_file_calls {
        let mut frame = carrick_el1_abi::TrapFrame {
            esr: 0x15 << 26,
            ..Default::default()
        };
        frame.x[8] = nr;
        frame.x[..6].copy_from_slice(&args);
        assert_eq!(
            crate::dispatch::native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table_words,
                ServiceOrigin::Initial,
                host_rw,
                &mut |_| 0,
            ),
            None,
            "ARM root ServiceOrigin::Initial nr={nr} must keep HostRoute instead of staging child host-file service"
        );
        assert!(
            matches!(
                crate::dispatch::native_host_file_stage(
                    &frame,
                    &task,
                    &Resident,
                    table_words,
                    ServiceOrigin::Descendant,
                    host_rw,
                    &mut |_| 0,
                ),
                Some(HostFileStage::Request { .. })
            ),
            "forked native child ServiceOrigin::Descendant nr={nr} must still stage"
        );
    }

    // Negative controls: implicit stdio read(0) and write(1) on ARM root STILL
    // stage through native_host_file_stage (blocking HostReadinessReactor stdin
    // path and post-leader-exit stdio write path).
    for (nr, fd) in [(63u64, 0u64), (64u64, 1u64)] {
        let mut stdio_frame = carrick_el1_abi::TrapFrame {
            esr: 0x15 << 26,
            ..Default::default()
        };
        stdio_frame.x[8] = nr;
        stdio_frame.x[..3].copy_from_slice(&[fd, buf.arg(), 16]);
        assert!(
            matches!(
                crate::dispatch::native_host_file_stage(
                    &stdio_frame,
                    &task,
                    &Resident,
                    table_words,
                    ServiceOrigin::Initial,
                    host_rw,
                    &mut |_| 0,
                ),
                Some(HostFileStage::Request { .. })
            ),
            "ARM root implicit stdio nr={nr} fd={fd} must keep its staged stdio venue"
        );
    }
}
