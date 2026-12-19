//! A native parent park retains the child's existing in-ring execution.
use super::*;

#[test]
fn arm_native_fork_child_reinstalls_mm_after_service_ack() {
    fork_child_service_ack(false, false, false, false, false);
}

#[test]
fn arm_native_fork_child_stdout_service_keeps_exact_entry() {
    fork_child_service_ack(true, false, false, false, false);
}

#[test]
fn arm_native_fork_child_stdout_retains_capability_after_root_exit_publication() {
    fork_child_service_ack(true, true, false, false, false);
}

#[test]
fn arm_native_fork_tree_releases_capability_after_last_exit() {
    fork_child_service_ack(true, true, true, false, false);
}

/// #1335/#1954: a fork child's `write` to its inherited host-backed stdout
/// whose buffer is readable for 16 bytes and then unmapped returns Linux's
/// short count after the carrier refuses the unmapped page. It runs the
/// shipping ARM staging, owner-fault and begin bodies
/// (`native_service_decision`, `begin_native_service`), not a re-staging.
#[test]
fn arm_native_fork_child_write_keeps_readable_prefix_before_unmapped_page() {
    fork_child_service_ack(true, false, false, true, false);
}

/// go-hello's `entry_binding` stop (#2242): a fork child's write stages
/// through an owner fault, and the carrier supplies the page before the
/// child's park probe. The service settles inline as a restart of the SVC;
/// the shipping ARM user return must re-enter the SVC with every original
/// argument, not fail-stop on `EntryBinding`.
#[test]
fn arm_native_fork_child_pre_park_supply_restarts_svc() {
    fork_child_service_ack(true, false, false, true, true);
}

const PREFIX_BYTES: &[u8; 16] = b"0123456789abcdef";

/// Readable up to `end`, unmapped from there on.
struct ReadableBelow(u64);

impl crate::file::MemoryValidator for ReadableBelow {
    fn writable_bytes(&self, _user_va: u64, _len: usize) -> usize {
        0
    }
    fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
        (self.0.saturating_sub(user_va) as usize).min(len)
    }
}

/// The shipping ARM decision and begin bodies for the prefix write: stage it,
/// take the owner-fault path for its unmapped page, then begin and settle the
/// request exactly as the bare-metal wrapper's process-entry closure does.
fn begin_prefix_write<X: ForkStockCrossing>(
    entry: &mut super::super::native_process_runtime::NativeProcessEntry<
        '_,
        'static,
        super::super::aarch64_process::Mm,
        Aarch64ParkedContext,
        Aarch64NativeProcessService<'static, X>,
    >,
    task: &CurrentTask,
    native: &ThreadCtx,
    slot: carrick_sched_core::SlotId,
    unmapped: u64,
) -> (
    Option<carrick_core_abi::service::ServiceOperation>,
    Result<
        super::super::native_process_runtime::NativeResume,
        super::super::native_process_runtime::NativeProcessError,
    >,
) {
    use carrick_personality_linux::native_host_file::{DescriptionAccess, NativeDescriptor};
    let mut stage_frame = carrick_el1_abi::TrapFrame {
        x: native.x,
        elr: native.pc,
        esr: 0x15 << 26,
        slot: u64::from(slot.raw()),
        ..Default::default()
    };
    let counters = Box::leak(Box::new(carrick_el1_abi::Counters::new()));
    let decision = super::super::dispatch::native_service_decision(
        &mut stage_frame,
        task,
        carrick_el1_abi::Action::Forward,
        crate::cow_resolver::FaultExit::default(),
        counters,
        || super::super::native_process_runtime::NativeThreadGroupOwner::ForkChild,
        |frame| {
            super::super::dispatch::native_host_file_stage(
                frame,
                task,
                &ReadableBelow(unmapped),
                [5, 1, 0],
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |fd| {
                    assert_eq!(fd, 1);
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::WriteOnly,
                    })
                },
                &mut |_| panic!("a write releases no mapping sources"),
            )
        },
        |frame, exit| crate::cow_resolver::dispatch_fault(frame, counters, exit),
    );
    let begin = match decision {
        super::super::dispatch::NativeServiceDecision::Begin(begin) => begin,
        super::super::dispatch::NativeServiceDecision::Reply(result) => {
            panic!("the ring answered {result} instead of publishing a fault request")
        }
        super::super::dispatch::NativeServiceDecision::Action(action) => {
            panic!("the ring finished with {action:?} instead of a fault request")
        }
        super::super::dispatch::NativeServiceDecision::Decline => {
            panic!("an unmapped write tail must publish an owner-fault request")
        }
    };
    let operation = begin.operation;
    let result = super::super::dispatch::begin_native_service(
        entry,
        native.x[8],
        begin,
        None,
        counters,
        counters,
        || None,
    )
    .0;
    (operation, result)
}

fn fork_child_service_ack(
    stdout: bool,
    root_exit: bool,
    child_exit: bool,
    prefix: bool,
    inline_supply: bool,
) {
    use carrick_el1_abi::Lifecycle;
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
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    let child_pid = frame.x[0];
    let child = fixture.zone.runnable_head(fixture.slot).unwrap();
    let identity = fixture.zone.record(child).identity();
    assert!(matches!(
        fixture.zone.record(child).claim(),
        carrick_sched_core::Claim::Queued { slot, .. } if slot == fixture.slot
    ));
    let (weak_capability, weak_runtime) = {
        let owner = registry()
            .for_record(fixture.zone, fixture.zone.record_ref(child))
            .expect("fork child is registered with the process owner");
        (
            owner.weak_exec_capability(),
            std::sync::Arc::downgrade(&owner),
        )
    };
    assert_eq!(
        weak_capability.upgrade().map(|cap| cap.raw().get()),
        Some(11),
        "the tree's capability names its root task's birth serial"
    );
    assert!(weak_runtime.upgrade().is_some());
    if root_exit {
        // Real process exit publication removes the root from the live graph.
        // A second executor can still be serving the child before the root's
        // terminal carrier crossing stops the VM. The test crossing records
        // that terminal request without stopping this VM-free test process.
        fixture
            .enter(
                fixture.control,
                fixture_ttbr0(fixture),
                &mut service,
                |entry| {
                    assert!(matches!(
                        entry.exit_group(0),
                        carrick_personality_linux::lifecycle::LifecycleOutcome::Transferred { .. }
                    ));
                },
            )
            .unwrap();
        assert_eq!(service.crossing.root_exits.load(Ordering::Acquire), 1);
        assert!(
            registry()
                .for_record(fixture.zone, fixture.zone.record_ref(child))
                .is_some()
        );
        assert_eq!(
            weak_capability.upgrade().map(|cap| cap.raw().get()),
            Some(11),
            "surviving fork child retains the tree's host-file capability after root exit"
        );
        assert!(weak_runtime.upgrade().is_some());
    }
    // Use a distinct executor's task binding after root publication. The
    // departed root still owes its terminal host-work doorbell; the child
    // must not consume or inherit that executor-local obligation.
    let task = if root_exit {
        let task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
        service.task = task;
        task
    } else {
        &fixture.task
    };
    // The root's host continuation blocked and its executor detached the
    // loaded task. A native child is the only runnable work left.
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    task.mm.key.store(0, Ordering::Release);
    assert!(
        fixture
            .zone
            .take_service_head_for_executor(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .is_none(),
        "the executor cannot adopt a child with no host thread"
    );
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    let action = super::super::dispatch::native_scheduler(
        &mut zone,
        task,
        &counters,
        fixture.slot,
        &mut handoff,
    )
    .idle_entry(&mut frame, 0);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    assert!(matches!(
        fixture.zone.record(child).claim(),
        carrick_sched_core::Claim::OnCpu { slot, .. } if slot == fixture.slot
    ));
    assert_eq!(frame.x[0], 0);

    let owner = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(child))
        .expect("native child retains its process owner");
    assert!(matches!(
        super::super::aarch64_process::resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            task,
            child,
            &mut service,
        ),
        super::super::native_process_runtime::NativeResume::NoPending
            | super::super::native_process_runtime::NativeResume::Returned(_)
    ));
    // SAFETY: the child owner retains its lifecycle and control until this
    // fixture ends, and the selected record is OnCpu on the only slot.
    let child_page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    let child_control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    // Suspend this very child through the production service continuation.
    // Re-selecting a different MM would hide stale installed-space occupancy.
    let mut saved = unsafe { *fixture.zone.record(child).ctx_mut() };
    let stdout_bytes = b"mask-storm role=child sends=2000 send_failures=0 ok=true\n";
    let stdout_user = carrick_test_support::GuestUserBuffer::from_bytes(stdout_bytes);
    // The prefix witness's buffer: 16 readable bytes at the end of a page,
    // then an unmapped page.
    #[repr(C, align(4096))]
    struct PrefixPage([u8; 4096]);
    let mut prefix_page = Box::new(PrefixPage([0; 4096]));
    prefix_page.0[4080..].copy_from_slice(PREFIX_BYTES);
    let prefix_unmapped = prefix_page.0.as_ptr().addr() as u64 + 4096;
    if stdout {
        // Same SVC words as the signed sender's 57-byte stdout write.
        saved.native.x[0] = 1;
        saved.native.x[1] = stdout_user.arg();
        saved.native.x[2] = 0x39;
        saved.native.x[8] = 64;
        saved.native.pc = 0x2a6f20;
    }
    if prefix {
        // write(1, page + 4080, 0x100001): the same SVC words as a libc
        // write of a megabyte whose tail was never mapped.
        saved.native.x[1] = prefix_page.0.as_ptr().addr() as u64 + 4080;
        saved.native.x[2] = 0x100001;
    }
    let child_ttbr = cpu.ttbr;
    assert_eq!(fixture.zone.installed_space(fixture.slot), identity.mm);
    let mut operation = None;
    let result = with_admitted_process(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        task,
        Aarch64EntryContext::saved(&saved),
        child_ttbr.0,
        child_page,
        child_control,
        &mut service,
        |entry| {
            let result = if prefix {
                if inline_supply {
                    // The carrier serves the supply on another vCPU before
                    // this one reaches its park probe.
                    let control = child_control;
                    crate::native_process_runtime::host_test_support::set_service_published_hook(
                        Arc::as_ptr(&owner) as usize,
                        Box::new(move || {
                            let selector = task.service_notice.take().unwrap().unwrap();
                            // SAFETY: the published request names this exact
                            // child record and control.
                            let ticket = unsafe {
                                carrick_core_abi::service::ServiceCell::claim_notice(
                                    &control.service,
                                    selector,
                                    NonZeroU64::MIN,
                                    identity,
                                )
                            }
                            .unwrap();
                            assert!(matches!(
                                ticket.request().operation,
                                carrick_core_abi::service::ServiceOperation::Fault(_)
                            ));
                            assert!(ticket.complete(true).is_ok(), "supply the page");
                        }),
                    );
                }
                let (staged, result) =
                    begin_prefix_write(entry, task, &saved.native, fixture.slot, prefix_unmapped);
                operation = staged;
                result
            } else if stdout {
                use carrick_personality_linux::native_host_file::{
                    DescriptionAccess, HostFileStage, NativeDescriptor,
                };
                let stage_frame = carrick_el1_abi::TrapFrame {
                    x: saved.native.x,
                    elr: saved.native.pc,
                    esr: 0x56000000,
                    slot: u64::from(fixture.slot.raw()),
                    ..Default::default()
                };
                // Run the shipping staging entry point. A pre-encoded request
                // bypasses its descriptor, input-copy and operation selection.
                let Some(HostFileStage::Request {
                    record,
                    output,
                    resolves_path,
                    map,
                    chdir,
                }) = super::super::dispatch::native_host_file_stage(
                    &stage_frame,
                    task,
                    &crate::file::HardwareValidator,
                    [5, 1, 0],
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                    |fd| {
                        assert_eq!(fd, 1);
                        Some(NativeDescriptor::HostBacked {
                            access: DescriptionAccess::WriteOnly,
                        })
                    },
                    &mut |_| panic!("stdout releases no mapping sources"),
                )
                else {
                    panic!("the fork child's stdout must stage a host request");
                };
                let result = entry.begin_host_file_service(
                    record,
                    output,
                    resolves_path,
                    map,
                    chdir,
                    crate::native_process_runtime::NativeServiceCall::new(
                        carrick_guest_arch::NativeOrdinal::new(56),
                        Box::leak(Box::new(carrick_el1_abi::Counters::new())),
                    ),
                );
                entry.drain_and_settle_service_exit(result)
            } else {
                let result = entry.begin_service(
                    carrick_core_abi::service::ServiceOperation::CarrierWork {
                        entry: carrick_sched_core::object_wait::OwnerEntry::Exception,
                        demand: carrick_core_abi::service::CarrierDemand::Work,
                    },
                    None,
                );
                assert!(entry.take_handoff_receipt().is_some());
                result
            };
            assert!(
                !matches!(
                    result,
                    Err(super::super::native_process_runtime::NativeProcessError::Stale)
                ),
                "child stdout refused Stale at {:?}",
                entry.native_service_phase(),
            );
            result.unwrap()
        },
    )
    .unwrap();
    if inline_supply {
        assert!(
            matches!(
                result,
                super::super::native_process_runtime::NativeResume::RetrySyscall
            ),
            "a pre-park supply settles inline as an SVC restart"
        );
        // The trap words the shipping SVC entry hands to the user return.
        let mut frame = carrick_el1_abi::TrapFrame {
            x: saved.native.x,
            elr: saved.native.pc,
            esr: 0x56000000,
            slot: u64::from(fixture.slot.raw()),
            ..Default::default()
        };
        let mut returned = None;
        let action = super::super::dispatch::native_service_user_return(
            &mut frame,
            operation,
            result,
            |frame| {
                returned = Some((frame.elr, frame.x));
                carrick_el1_abi::Action::Served
            },
        );
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert_eq!(
            returned,
            Some((saved.native.pc - 4, saved.native.x)),
            "the user return re-enters the SVC with every original argument"
        );
        // The restarted SVC is an ordinary admitted call: it stages again and
        // parks its fresh owner-fault request, with no stale service state.
        let rerun = with_admitted_process(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            task,
            Aarch64EntryContext::saved(&saved),
            child_ttbr.0,
            child_page,
            child_control,
            &mut service,
            |entry| begin_prefix_write(entry, task, &saved.native, fixture.slot, prefix_unmapped).1,
        )
        .unwrap();
        assert!(matches!(
            rerun,
            Ok(super::super::native_process_runtime::NativeResume::Left(
                None
            ))
        ));
        assert!(
            task.service_notice.take().unwrap().is_some(),
            "the rerun publishes its own request"
        );
        return;
    }
    assert!(matches!(
        result,
        super::super::native_process_runtime::NativeResume::Left(None)
    ));
    assert_eq!(
        super::super::dispatch::native_service_idle(fixture.zone, fixture.slot, &mut cpu),
        carrick_el1_abi::Action::Idle
    );
    assert_eq!(cpu.ttbr, (0x30000, 0x30000), "park left the child roots");
    assert_eq!(fixture.zone.installed_space(fixture.slot), 0);
    assert!(fixture.zone.slot(fixture.slot).current().is_none());
    if prefix {
        // Round one: the carrier is asked to supply the unmapped page and
        // refuses it. The retained prefix is then written, not EFAULT.
        let selector = task.service_notice.take().unwrap().unwrap();
        let ticket = unsafe {
            carrick_core_abi::service::ServiceCell::claim_notice(
                &child_control.service,
                selector,
                NonZeroU64::MIN,
                identity,
            )
        }
        .unwrap();
        let carrick_core_abi::service::ServiceOperation::Fault(fault) = ticket.request().operation
        else {
            panic!("an unmapped write tail must ask the owner to supply the page");
        };
        assert_eq!(fault.address.raw(), prefix_unmapped, "the unmapped page");
        assert_eq!(fault.access, carrick_guest_arch::Access::Read);
        assert!(ticket.complete(false).is_ok(), "refuse the supply");
        fixture
            .zone
            .object_wait(
                carrick_sched_core::object_wait::ObjectWaitKey::native_service(selector.record)
                    .unwrap(),
                &carrick_sched_core::ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            )
            .unwrap()
            .notify_object(fixture.slot, &mut Default::default())
            .unwrap();
        cpu.ttbr = (0x30000, 0x30000);
        let mut handoff = None;
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert_eq!(
            super::super::dispatch::native_scheduler(
                &mut zone,
                task,
                &counters,
                fixture.slot,
                &mut handoff,
            )
            .idle_entry(&mut frame, 0),
            carrick_el1_abi::Action::Served
        );
        assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
        let refused = super::super::aarch64_process::resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            task,
            child,
            &mut service,
        );
        assert!(
            matches!(
                refused,
                super::super::native_process_runtime::NativeResume::Left(None)
            ),
            "the refused supply must write the prefix, not fault"
        );
        assert_eq!(
            super::super::dispatch::native_service_idle(fixture.zone, fixture.slot, &mut cpu),
            carrick_el1_abi::Action::Idle
        );
        // In production (`resume_production`), `resume_selected` returns
        // `LoadResult::Left` into `Sched::idle`, so publishing the prefix's
        // `HostFile` notice inside `resume_checkpoint` must ring pending host
        // work for carrier intake; settle that carrier doorbell as intake does.
        task.linux
            .take_host_work_doorbell()
            .expect("resumed stage-prefix HostFile park must mark pending host work")
            .settled();
    }
    let selector = task.service_notice.take().unwrap().unwrap();
    let ticket = unsafe {
        carrick_core_abi::service::ServiceCell::claim_notice(
            &child_control.service,
            selector,
            NonZeroU64::MIN,
            identity,
        )
    }
    .unwrap();
    if stdout {
        let carrick_core_abi::service::ServiceOperation::HostFile {
            capability,
            payload,
        } = ticket.request().operation
        else {
            panic!("stdout must enter the host-file bridge");
        };
        assert_eq!(capability.raw().get(), 11, "the root task's capability");
        // SAFETY: the exact pending owner retains this record until this ticket's ACK.
        let record = unsafe {
            core::slice::from_raw_parts_mut(
                payload.address().raw() as *mut u8,
                payload.length().raw() as usize,
            )
        };
        let view = carrick_core_abi::host_file::HostFileRequestView::parse(record).unwrap();
        if prefix {
            assert_eq!(view.input(), PREFIX_BYTES, "the readable prefix only");
            view.reply(PREFIX_BYTES.len() as i64, &[]).unwrap();
        } else {
            assert_eq!(view.input(), stdout_bytes);
            view.reply(57, &[]).unwrap();
        }
    }
    assert!(ticket.complete(true).is_ok());
    fixture
        .zone
        .object_wait(
            carrick_sched_core::object_wait::ObjectWaitKey::native_service(selector.record)
                .unwrap(),
            &carrick_sched_core::ShortLockSpin,
            &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
        )
        .unwrap()
        .notify_object(fixture.slot, &mut Default::default())
        .unwrap();
    // run_idle_entry_on_vcpu resets both hardware roots to the carrier root.
    // It cannot repair the ring's installed-space occupancy on our behalf.
    cpu.ttbr = (0x30000, 0x30000);
    let installs = cpu.translations.len();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        super::super::dispatch::native_scheduler(
            &mut zone,
            task,
            &counters,
            fixture.slot,
            &mut handoff,
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    assert_eq!(
        cpu.ttbr, child_ttbr,
        "same child must reinstall its MM after carrier-root reset"
    );
    assert_eq!(
        cpu.translations.len() - installs,
        1,
        "one bounded child-root installation"
    );
    assert_eq!(fixture.zone.installed_space(fixture.slot), identity.mm);
    // Acknowledged CarrierWork returns the retained machine word explicitly:
    // the service wake's readiness scalar is never the guest's x0.
    let resumed = super::super::aarch64_process::resume_selected(
        &owner,
        registry(),
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        task,
        child,
        &mut service,
    );
    assert!(matches!(
        resumed,
        super::super::native_process_runtime::NativeResume::Returned(result)
            if result.raw() as u64 == if prefix { 16 } else if stdout { 57 } else { saved.native.x[0] }
    ));
    drop(owner);
    assert_eq!(child_page.claimed_count(), 0);
    frame.x[8] = 172; // getpid, the child's first EL0 syscall.
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let grant = fixture
        .zone
        .spaces
        .grant(fixture.zone.spaces.find(identity.mm).unwrap(), identity.mm)
        .unwrap();
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(fixture),
            child_page,
            child_control,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            grant.ttbr0,
            &mut service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(task),
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    assert!(matches!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Served
            | carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(frame.x[0], child_pid);
    if child_exit {
        assert!(weak_capability.upgrade().is_some());
        assert!(weak_runtime.upgrade().is_some());
        let child_address = unsafe { fixture.zone.record(child).ctx_mut() }
            .address_context()
            .unwrap();
        *service.crossing.zone.lock().unwrap() = Some(fixture.zone);
        *service.crossing.child.lock().unwrap() = Some((
            super::super::common_entry::execution_binding(task),
            child_address,
        ));
        with_admitted_process(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            task,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            grant.ttbr0,
            child_page,
            child_control,
            &mut service,
            |entry| {
                assert!(matches!(
                    entry.exit_group(0),
                    carrick_personality_linux::lifecycle::LifecycleOutcome::Transferred { .. }
                ));
            },
        )
        .unwrap();
        assert!(
            registry()
                .for_record(fixture.zone, fixture.zone.record_ref(child))
                .is_none()
        );
        assert_eq!(
            weak_capability.strong_count(),
            0,
            "last member exit releases the tree's retained host-file capability"
        );
        assert_eq!(
            weak_runtime.strong_count(),
            0,
            "last member exit releases the shared NativeProcessRuntime custody"
        );
    }
}

#[test]
fn arm_native_fork_timer_delivers_child_without_parent_wait() {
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
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    let child = fixture.zone.runnable_head(fixture.slot).unwrap();
    let deadline = cpu.timer.expect("fork must arm a preemption timer");

    cpu.now = deadline;
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    let action = super::super::dispatch::native_scheduler(
        &mut zone,
        &fixture.task,
        &counters,
        fixture.slot,
        &mut handoff,
    )
    .interrupt(&mut frame, 0);
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    assert_eq!(frame.x[0], 0, "the child receives fork's zero return");
}

#[test]
fn arm_native_wait_runs_ready_child_before_host_handoff() {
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
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    frame.x[8] = 220;
    frame.x[0] = 17; // SIGCHLD, no child-TID effect in this scheduler witness.
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    let child_pid = frame.x[0];
    assert!(child_pid > 0 && child_pid <= u64::from(u32::MAX));
    let child = fixture.zone.runnable_head(fixture.slot).unwrap();
    let identity = fixture.zone.record(child).identity();
    assert!(identity.affinity_source.is_guest_mapped());
    assert_eq!(identity.affinity_source.load(), Some(1));
    assert!(matches!(
        fixture.zone.record(child).claim(),
        carrick_sched_core::Claim::Queued { slot, .. } if slot == fixture.slot
    ));
    assert_eq!(
        identity.generation,
        carrick_el1_abi::SnapshotGeneration::INITIAL.raw()
    );
    assert_ne!(identity.mm, fixture.address.mm.raw().get());
    assert!(fixture.zone.spaces.is_open(identity.mm));
    assert_eq!(service.crossing.loans_requested.load(Ordering::Acquire), 1);
    assert_eq!(
        service
            .crossing
            .settlements_committed
            .load(Ordering::Acquire),
        1
    );
    assert!(
        cpu.timer.is_some(),
        "a native fork must arm the run-queue timer so its child gets a first EL0 entry"
    );

    frame.x = [0; 31];
    frame.x[8] = 260;
    frame.x[0] = child_pid;
    frame.x[2] = 1; // WNOHANG retains the parent's ordinary return.
    arm_call(fixture, fixture.control, &mut service, &mut frame).unwrap();
    assert_eq!(frame.x[0], 0);
    assert_eq!(
        fixture.task.mm.key.load(Ordering::Acquire),
        fixture.address.mm.raw().get()
    );
    assert_eq!(fixture.zone.runnable_head(fixture.slot), Some(child));

    frame.x = [0; 31];
    frame.x[8] = 260;
    frame.x[0] = child_pid;
    let route = arm_call(fixture, fixture.control, &mut service, &mut frame).unwrap();
    assert!(matches!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Served
            | carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    assert_eq!(
        fixture.task.execution.task.load(Ordering::Acquire),
        identity.tid
    );
    assert_eq!(fixture.task.mm.key.load(Ordering::Acquire), identity.mm);
    assert!(matches!(
        fixture.zone.record(child).claim(),
        carrick_sched_core::Claim::OnCpu { slot, .. } if slot == fixture.slot
    ));
    assert_eq!(frame.x[0], 0, "the child retains its fork return");
    assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
    assert_eq!(
        fixture.zone.counters.el1_switches.load(Ordering::Acquire),
        1
    );
    assert_eq!(
        fixture.zone.counters.lost_adoptions.load(Ordering::Acquire),
        0
    );

    // SAFETY: this fixture owns the selected OnCpu record on this slot.
    let child_context = unsafe { fixture.zone.record(child).ctx_mut() }
        .address_context()
        .unwrap();
    let index = fixture.zone.spaces.find(identity.mm).unwrap();
    let grant = fixture.zone.spaces.grant(index, identity.mm).unwrap();
    assert_ne!(fixture.zone.slot(fixture.slot).mm(), identity.mm);
    // SAFETY: this fixture owns the selected OnCpu record on this slot.
    let observed = unsafe {
        observed_entry_address(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            &fixture.task,
            grant.ttbr0,
            child,
        )
    };
    assert_eq!(observed, Ok(child_context));

    let owner = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(child))
        .expect("fork child retains its native process owner");
    assert!(matches!(
        super::super::aarch64_process::resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            &fixture.task,
            child,
            &mut service,
        ),
        super::super::native_process_runtime::NativeResume::NoPending
            | super::super::native_process_runtime::NativeResume::Returned(_)
    ));

    // Re-enter the selected native child through the production syscall
    // adapter. A queued record and a loaded context alone do not prove its
    // first EL0 trap can reach the native process owner.
    // SAFETY: the committed child retains its lifecycle page and control
    // through the native owner registry for this entire test.
    let child_page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    // SAFETY: the same child owner retains this exact control slot.
    let child_control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    frame.x[8] = 172; // getpid
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(fixture),
            child_page,
            child_control,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            grant.ttbr0,
            &mut service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    assert!(matches!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Served
            | carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(frame.x[0], child_pid);
}

/// Match the production crossing's allocation-domain requirement using the
/// actual current pthread stack, not a guessed distance from a local variable.
#[cfg(target_os = "linux")]
pub(super) fn assert_current_stack_commit(address: u64) {
    let mut attributes = core::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    // SAFETY: attributes is initialized by the successful pthread query below.
    assert_eq!(
        unsafe { libc::pthread_getattr_np(libc::pthread_self(), attributes.as_mut_ptr()) },
        0
    );
    // SAFETY: pthread_getattr_np succeeded and initialized this value.
    let mut attributes = unsafe { attributes.assume_init() };
    let mut base = core::ptr::null_mut();
    let mut size = 0;
    // SAFETY: initialized attributes and valid output storage; destroy on both
    // success and failure before asserting the query result.
    let queried = unsafe { libc::pthread_attr_getstack(&attributes, &mut base, &mut size) };
    // SAFETY: these initialized attributes have not yet been destroyed.
    let destroyed = unsafe { libc::pthread_attr_destroy(&mut attributes) };
    assert_eq!(queried, 0);
    assert_eq!(destroyed, 0);
    let start = base as usize;
    let end = start.checked_add(size).unwrap();
    let address = usize::try_from(address).unwrap();
    let record_end = address
        .checked_add(core::mem::size_of::<ForkStockSettlement>())
        .unwrap();
    assert!(address.is_multiple_of(core::mem::align_of::<ForkStockSettlement>()));
    assert!(
        start <= address && record_end <= end,
        "fork Commit must be a complete current-stack record, not retained heap custody: record={address:#x}..{record_end:#x}, stack={start:#x}..{end:#x}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn arm_exec_binding_then_native_fork_commits_on_current_stack() {
    arm_binding_then_native_fork_commits_on_current_stack(true);
}

#[cfg(target_os = "linux")]
#[test]
fn arm_fresh_binding_then_native_fork_commits_on_current_stack() {
    arm_binding_then_native_fork_commits_on_current_stack(false);
}

#[cfg(target_os = "linux")]
fn arm_binding_then_native_fork_commits_on_current_stack(exec: bool) {
    use carrick_el1_abi::Lifecycle;
    use carrick_kernel::kernel::thread_adoption::{
        ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
    };
    use carrick_kernel::kernel::{Kernel, RootBootstrap};

    #[derive(Debug)]
    struct ExecutableFactory(carrick_kernel::kernel::TaskKey);
    impl ThreadBirthAdoptionFactory for ExecutableFactory {
        fn executable_births(&self) -> bool {
            true
        }
        fn owner(&self) -> carrick_kernel::kernel::TaskKey {
            self.0
        }
        fn reserve(
            &self,
            _: carrick_kernel::kernel::ThreadKey,
        ) -> Option<ThreadBirthAdoptionReservation> {
            None
        }
    }

    {
        let input = RootBootstrap::for_reference_model(
            41,
            carrick_hal::ThreadId::synthetic_for_tests(41),
            "exec-fork-stack".into(),
        )
        .unwrap();
        let (kernel, initial) = Kernel::bootstrap_root(input).unwrap();
        let root = if exec {
            let prepared = kernel.prepare_exec(&initial, None).unwrap();
            let committed = kernel.commit_exec(prepared, None).unwrap();
            assert_ne!(committed.shared().mm().id(), initial.shared().mm().id());
            assert_eq!(
                committed.lifecycle_page().gate(),
                carrick_el1_abi::GateState::AwaitingExecBinding
            );
            committed
        } else {
            initial
        };
        let root = Box::leak(Box::new(root));
        root.task()
            .install_thread_adoption_factory(std::sync::Arc::new(ExecutableFactory(
                root.task().key(),
            )))
            .unwrap();
        kernel.prepare_executable_thread_births(root);
        assert_eq!(
            root.lifecycle_page().gate(),
            carrick_el1_abi::GateState::Open
        );
        let page_lease = Box::leak(Box::new(root.lifecycle_page()));
        let page = &**page_lease;
        let control = root.thread().control_slot();
        let fixture = Box::leak(Box::new(Fixture::with_identity(
            0x10000,
            asid(1),
            page,
            control,
            ThreadIdentity {
                tid: root.thread().key().tid.raw() as u64,
                serial: root.thread().key().serial.raw(),
                generation: if exec { 2 } else { 1 },
                mm: root.shared().mm().id().raw(),
                file_table: root.resources().files().id().raw(),
                affinity: 1,
                affinity_source: Default::default(),
                lifecycle_page: page as *const _ as u64,
                control_slot: control as *const _ as u64,
            },
        )));
        let home = fixture.zone.slot(fixture.slot).host_record().unwrap();
        assert!(fixture.zone.slot(fixture.slot).current().is_none());
        assert_eq!(
            fixture.zone.record(home).claim(),
            carrick_sched_core::Claim::Free,
            "exec binding must retain the same host-home convention as fresh execution"
        );
        let binding = super::super::common_entry::execution_binding(&fixture.task);
        assert!(
            carrick_core::entry::prepare_handoff(
                binding,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot
                },
                home
            )
            .is_some()
        );

        let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
        let mut crossing = TestStockCrossing::new(&[
            0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
        ]);
        crossing.require_stack_commit = true;
        let mut service = Aarch64NativeProcessService::with_crossing(
            &fixture.task,
            fixture.slot,
            fixture.zone,
            fixture.region.table(),
            NonZeroU64::MIN,
            crossing,
        )
        .with_words(words);
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = 220;
        frame.x[0] = 17;
        let route = arm_call(fixture, control, &mut service, &mut frame).unwrap();
        assert!(matches!(
            route,
            carrick_personality_linux::dispatch::CompletionRoute::Served
                | carrick_personality_linux::dispatch::CompletionRoute::WithWork
        ));
        assert!(frame.x[0] > 0 && frame.x[0] <= u64::from(u32::MAX));
        assert_eq!(
            super::super::common_entry::execution_binding(&fixture.task),
            binding
        );
        let child = fixture.zone.runnable_head(fixture.slot).unwrap();
        assert!(
            fixture
                .zone
                .spaces
                .is_open(fixture.zone.record(child).identity().mm)
        );
        assert_eq!(
            service
                .crossing
                .settlements_committed
                .load(Ordering::Acquire),
            1
        );
    }
}

/// VM-free transport binding for `kernel.scheduler.runnable-progress`.
#[test]
fn two_native_children_service_waits_release_the_only_execution_slot() {
    two_native_children_service_waits(ServiceWitness::Fault);
}

#[test]
fn completed_native_service_preserves_result_through_cancellation() {
    two_native_children_service_waits(ServiceWitness::Completed);
}

#[test]
fn deferred_native_service_retries_original_instruction_after_carrier_work() {
    two_native_children_service_waits(ServiceWitness::Retry);
}

#[test]
fn native_child_exec_refusal_parks_once_and_resumes_with_enosys() {
    two_native_children_service_waits(ServiceWitness::ExecRefusal);
}

#[test]
fn interrupted_native_service_preserves_instruction_and_registers() {
    two_native_children_service_waits(ServiceWitness::Interrupt);
}

#[test]
fn native_el0_sync_exceptions_have_owned_service_operations() {
    use carrick_core_abi::service::{NativeExceptionKind, ServiceOperation};
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let mut frame = carrick_el1_abi::TrapFrame {
        elr: 0x401000,
        far: 0x402003,
        ..Default::default()
    };
    for (name, esr, kind, address) in [
        (
            "brk",
            0x3c << 26,
            NativeExceptionKind::Breakpoint,
            frame.elr,
        ),
        (
            "udf",
            1 << 25,
            NativeExceptionKind::UndefinedInstruction,
            frame.elr,
        ),
        (
            "pc alignment",
            0x22 << 26,
            NativeExceptionKind::Alignment,
            frame.far,
        ),
        (
            "sp alignment",
            0x26 << 26,
            NativeExceptionKind::Alignment,
            frame.far,
        ),
        (
            "fp access",
            0x07 << 26,
            NativeExceptionKind::FloatingPoint,
            frame.elr,
        ),
        (
            "fp exception",
            0x2c << 26,
            NativeExceptionKind::FloatingPoint,
            frame.elr,
        ),
        // #1502 review: a class with no handler of its own (here a trapped
        // EL0 `wfi`, EC 0x01; SVE/SME, PAC, BTI alike) is SIGILL at the PC,
        // as Linux answers an unknown EL0 exception, never a host exit.
        (
            "trapped wfi",
            (0x01 << 26) | (1 << 25),
            NativeExceptionKind::UndefinedInstruction,
            frame.elr,
        ),
        (
            "sme access",
            (0x1d << 26) | (1 << 25),
            NativeExceptionKind::UndefinedInstruction,
            frame.elr,
        ),
    ] {
        frame.esr = esr;
        let operation = super::super::dispatch::native_service_operation(
            &mut frame,
            &fixture.task.linux,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
        )
        .unwrap_or_else(|| panic!("{name} must park under the shared exception owner"));
        assert_eq!(
            operation,
            ServiceOperation::Exception(carrick_core_abi::service::NativeException {
                kind,
                address: carrick_guest_arch::UserVa::new(address),
            })
        );
    }
}

#[test]
fn native_sync_exception_refusals_queue_shared_owner_signals() {
    use carrick_signal_core::policy::Signal;
    for (esr, signal) in [
        (0x3c << 26, Signal::TRAP),
        (1 << 25, Signal::ILL),
        (0x22 << 26, Signal::BUS),
        (0x07 << 26, Signal::ILL),
    ] {
        two_native_children_service_waits(ServiceWitness::Exception { esr, signal });
    }
}

#[test]
fn native_service_intake_does_not_reacquire_the_busy_mm_root() {
    two_native_children_service_waits(ServiceWitness::RootBusy);
}

#[test]
fn native_mm_wait_cancellation_retains_the_exact_operation() {
    two_native_children_service_waits(ServiceWitness::MmCancel);
}

#[test]
fn native_mm_wait_source_release_resumes_the_exact_operation() {
    two_native_children_service_waits(ServiceWitness::MmRelease);
}

#[derive(Clone, Copy, Debug)]
enum ServiceWitness {
    MmCancel,
    MmRelease,
    RootBusy,
    Fault,
    Completed,
    Retry,
    ExecRefusal,
    Interrupt,
    Exception {
        esr: u64,
        signal: carrick_signal_core::policy::Signal,
    },
}

fn two_native_children_service_waits(witness: ServiceWitness) {
    use super::super::native_process_runtime::NativeResume;
    use carrick_core::lifecycle::Lifecycle;
    use carrick_core_abi::service::{ServiceCell, ServiceError};
    use carrick_sched_core::SavedSyscallPc::{AfterSyscall, AtSyscall};
    use carrick_sched_core::object_wait::ObjectWaitKey;

    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let pages: Vec<_> = (0..16).map(|index| 0x20000 + index * 4096).collect();
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        TestStockCrossing::new(&pages),
    )
    .with_words(words);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    for _ in 0..2 {
        frame.x[8] = 220;
        frame.x[0] = 17;
        arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
        assert!((frame.x[0] as i64) > 0, "actual native fork must succeed");
    }
    if matches!(witness, ServiceWitness::ExecRefusal) {
        use super::super::dispatch::{
            RootExecServer, arm_owner_must_serve, arm_thread_group_owner,
        };
        use super::super::native_process_runtime::NativeThreadGroupOwner;

        assert_eq!(
            arm_thread_group_owner(fixture.zone, &fixture.task, fixture.page),
            NativeThreadGroupOwner::Root
        );
        assert!(
            !arm_owner_must_serve(
                221,
                0x6000_0010,
                RootExecServer::HostForward,
                || arm_thread_group_owner(fixture.zone, &fixture.task, fixture.page),
                carrick_el1_abi::Lifecycle::live(fixture.page),
            ),
            "the root continues through host exec after two native forks"
        );
    }
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.task.mm.key.store(0, Ordering::Release);
    let counters = carrick_el1_abi::Counters::new();
    let mut pending = Vec::new();
    for _ in 0..2 {
        let mut handoff = None;
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert_eq!(
            super::super::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut handoff
            )
            .idle_entry(&mut frame, 0),
            carrick_el1_abi::Action::Served
        );
        let child = fixture.zone.slot(fixture.slot).current().unwrap();
        let record = fixture.zone.record_ref(child);
        let identity = fixture.zone.record(child).identity();
        let owner = registry().for_record(fixture.zone, record).unwrap();
        let source = BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        };
        assert!(matches!(
            resume_selected(
                &owner,
                registry(),
                source,
                &fixture.task,
                child,
                &mut service
            ),
            NativeResume::NoPending
        ));
        // SAFETY: the real native owner retains these published allocations.
        let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
        let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        frame.x[0] = 73;
        frame.elr = 0x4004;
        frame.esr = 0x15 << 26;
        // The EL1 vector's SVC hook stores "after its SVC" (#2900); the
        // interrupt and fault hooks below store a resume point.
        frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(AfterSyscall);
        let action = match witness {
            ServiceWitness::Completed => {
                fixture.task.linux.record_completed_with_work();
                carrick_el1_abi::Action::ServedWithWork
            }
            ServiceWitness::Retry => {
                fixture.task.linux.record_forward_work(42);
                frame.x[0] = 0xbeef;
                carrick_el1_abi::Action::ServedWithWork
            }
            ServiceWitness::ExecRefusal => {
                use super::super::dispatch::{
                    RootExecServer, arm_owner_must_serve, arm_thread_group_owner,
                };
                use super::super::native_process_runtime::NativeThreadGroupOwner;

                frame.x[8] = 221;
                frame.x[0] = 0x6000_0010;
                assert_eq!(
                    arm_thread_group_owner(fixture.zone, &fixture.task, page),
                    NativeThreadGroupOwner::ForkChild
                );
                let action = super::super::dispatch::resolve_arm_process_route(
                    carrick_personality_linux::dispatch::CompletionRoute::Forward,
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    || {
                        arm_owner_must_serve(
                            221,
                            0x6000_0010,
                            RootExecServer::HostForward,
                            || arm_thread_group_owner(fixture.zone, &fixture.task, page),
                            carrick_el1_abi::Lifecycle::live(page),
                        )
                    },
                );
                assert_eq!(action, carrick_el1_abi::Action::ServedWithWork);
                assert_eq!(frame.x[0] as i64, -38);
                action
            }
            ServiceWitness::Interrupt => {
                frame.esr = 0;
                frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(AtSyscall);
                fixture.task.linux.mark_pending_host_work();
                carrick_el1_abi::Action::Forward
            }
            ServiceWitness::Exception { esr, .. } => {
                frame.esr = esr;
                frame.far = 0x6000000fd8;
                frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(AtSyscall);
                carrick_el1_abi::Action::Forward
            }
            ServiceWitness::Fault
            | ServiceWitness::RootBusy
            | ServiceWitness::MmCancel
            | ServiceWitness::MmRelease => {
                frame.esr = 0x9200004f;
                frame.far = 0x6000000fd8;
                frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(AtSyscall);
                carrick_el1_abi::Action::Forward
            }
        };
        let operation = super::super::dispatch::native_service_operation(
            &mut frame,
            &fixture.task.linux,
            action,
            crate::cow_resolver::FaultExit::default(),
        )
        .unwrap();
        if matches!(witness, ServiceWitness::ExecRefusal) {
            assert!(matches!(
                operation,
                carrick_core_abi::service::ServiceOperation::CarrierWork { .. }
            ));
        }
        // Where the boundary left the PC: a `ForwardOriginal` rerun is now on
        // its `SVC` (0x4000); every other exit keeps the hook's position.
        let boundary = (frame.elr, frame.syscall_position.get());
        assert_eq!(
            boundary,
            match witness {
                ServiceWitness::Retry => (0x4000, Some(AtSyscall)),
                ServiceWitness::Completed | ServiceWitness::ExecRefusal =>
                    (0x4004, Some(AfterSyscall)),
                _ => (0x4004, Some(AtSyscall)),
            },
            "{witness:?}"
        );
        let grant = fixture
            .zone
            .spaces
            .grant(fixture.zone.spaces.find(identity.mm).unwrap(), identity.mm)
            .unwrap();
        assert_eq!(page.claimed_count(), 0);
        // The production service-exit admission saves this exact frame.
        let result = crate::dispatch::arm_native_service_entry(
            &mut cpu,
            &frame,
            source,
            &fixture.task,
            grant.ttbr0,
            page,
            control,
            &mut service,
            |entry| {
                let _root = matches!(witness, ServiceWitness::RootBusy).then(|| {
                    fixture
                        .region
                        .table()
                        .lock_in(
                            crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
                            fixture.zone.spaces.find(identity.mm).unwrap().index(),
                            ReservationMm::new(identity.mm).unwrap(),
                            1,
                        )
                        .unwrap()
                });
                let result = entry.begin_service(operation, None).unwrap();
                assert!(entry.take_handoff_receipt().is_some());
                result
            },
        )
        .unwrap();
        assert!(matches!(result, NativeResume::Left(None)));
        assert!(fixture.zone.slot(fixture.slot).current().is_none());
        assert!(matches!(
            fixture.zone.record(child).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        // The parked context keeps the PC with the position the frame
        // carried (#2900): a rerun already on its `SVC`, or an interrupt or
        // fault's resume point, is never relabelled "after its SVC".
        // SAFETY: the child is parked; nothing runs it until the wake below.
        let parked = unsafe { *fixture.zone.record(child).ctx_mut() };
        assert_eq!(
            (parked.native.pc, parked.saved_syscall_pc()),
            boundary,
            "{witness:?}: the park keeps the boundary's PC and position"
        );
        // A ring switch-in that reruns the call loads this context and puts
        // the PC on its `SVC` from the loaded position, once.
        let mut rerun = carrick_el1_abi::TrapFrame::default();
        crate::sched::ThreadCpu::load(&mut crate::sched::FakeCpu::default(), &mut rerun, &parked);
        assert_eq!(
            carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(&mut rerun),
            Some(match witness {
                // The rerun is already on its SVC; the others' SVC is 4 back.
                ServiceWitness::Retry | ServiceWitness::Completed | ServiceWitness::ExecRefusal => {
                    0x4000
                }
                // An interrupt or fault PC is its own resume point.
                _ => 0x4004,
            }),
            "{witness:?}: a rerun rewinds the parked PC at most once"
        );
        assert_eq!(page.claimed_count(), 1);
        let selector = fixture.task.service_notice.take().unwrap().unwrap();
        // No real wake sources are attached in this fixture; consume the
        // announced carrier work before the single lane selects another child.
        if let Some(doorbell) = fixture.task.linux.take_host_work_doorbell() {
            doorbell.settled();
        }
        assert_eq!(selector.record, record);
        let key = ObjectWaitKey::native_service(record).unwrap();
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        assert_eq!(queue.native_service_member(record), Some(identity));
        let mut recycled = record;
        recycled.incarnation += 1;
        assert_eq!(queue.native_service_member(recycled), None);
        let mut stale = selector;
        stale.execution =
            carrick_core_abi::SnapshotGeneration::from_raw(selector.execution.raw() + 1);
        assert!(matches!(
            unsafe {
                ServiceCell::claim_notice(&control.service, stale, NonZeroU64::MIN, identity)
            },
            Err(ServiceError::Stale)
        ));
        drop(queue);
        pending.push((owner, page, control, selector, identity));
    }
    assert!(
        fixture.zone.runnable_head(fixture.slot).is_none(),
        "both children wait with the single executor free"
    );
    pending[0]
        .0
        .cancel_service(pending[0].3.record, fixture.slot, &mut service)
        .unwrap();
    assert_eq!(
        pending[0].1.claimed_count(),
        1,
        "queued cancellation retains the MM before intake"
    );
    assert_eq!(
        pending[0].2.service.reset_unpublished(),
        Err(ServiceError::Busy)
    );
    let mut pending: Vec<_> = pending
        .into_iter()
        .map(|(owner, page, control, selector, identity)| {
            let key = ObjectWaitKey::native_service(selector.record).unwrap();
            let queue = fixture
                .zone
                .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                    crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                })
                .unwrap();
            assert_eq!(queue.native_service_member(selector.record), Some(identity));
            let ticket = unsafe {
                ServiceCell::claim_notice(&control.service, selector, NonZeroU64::MIN, identity)
            }
            .unwrap();
            (owner, page, control, ticket)
        })
        .collect();
    assert_ne!(
        pending[0].3.request().identity.birth.process,
        pending[1].3.request().identity.birth.process
    );
    assert_ne!(
        pending[0].3.request().identity.birth.mm,
        pending[1].3.request().identity.birth.mm
    );
    let (first_owner, first_page, first_control, first_ticket) = pending.remove(0);
    let first_request = first_ticket.request();
    let first_key = ObjectWaitKey::native_service(first_request.identity.birth.record).unwrap();
    {
        let queue = fixture
            .zone
            .object_wait(first_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        assert!(
            !first_control
                .service
                .cancel(first_request.identity)
                .unwrap()
        );
        assert_eq!(
            first_control.service.consume(first_request.identity),
            Err(ServiceError::Busy)
        );
        assert_eq!(
            first_page.claimed_count(),
            1,
            "cancellation is not physical acknowledgment"
        );
        queue
            .notify_object(fixture.slot, &mut Default::default())
            .unwrap();
    }
    // A cancellation wake before physical ACK must repark the exact owner.
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        super::super::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    let child = fixture.zone.slot(fixture.slot).current().unwrap();
    assert!(matches!(
        resume_selected(
            &first_owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot
            },
            &fixture.task,
            child,
            &mut service
        ),
        NativeResume::Left(None)
    ));
    assert!(fixture.zone.slot(fixture.slot).current().is_none());
    assert_eq!(first_page.claimed_count(), 1);
    let (second_owner, second_page, second_control, second_ticket) = pending.remove(0);
    // Complete out of order while the first child's resources remain retained.
    for (owner, page, control, ticket) in [
        (second_owner, second_page, second_control, second_ticket),
        (first_owner, first_page, first_control, first_ticket),
    ] {
        let request = ticket.request();
        let key = ObjectWaitKey::native_service(request.identity.birth.record).unwrap();
        let mm_wait = matches!(
            witness,
            ServiceWitness::MmCancel | ServiceWitness::MmRelease
        ) && request.identity != first_request.identity;
        let handle = request.identity.birth.mm;
        let source = fixture
            .zone
            .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
            .unwrap()
            .notifications(handle.incarnation())
            .unwrap();
        let observed =
            source.observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
        let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
        let editor = mm_wait.then(|| {
            access
                .try_begin_edit_bounded(
                    access.find(handle.mm().raw()).unwrap(),
                    handle.mm().raw(),
                    carrick_sched_core::EditorHolder::from_worker(90).unwrap(),
                    0,
                )
                .unwrap()
        });
        {
            let queue = fixture
                .zone
                .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                    crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                })
                .unwrap();
            if mm_wait {
                // SAFETY: the exact admitted source was sampled before the
                // conflicting editor acquisition; no resource guard is sent.
                let wait = unsafe {
                    carrick_core_abi::PortalOwnerWait::from_owner(
                        handle,
                        carrick_core_abi::PortalWaitCause::Editor,
                        observed.revision(),
                    )
                };
                assert!(ticket.complete_wait(wait).is_ok());
            } else {
                assert!(
                    ticket
                        .complete(!matches!(witness, ServiceWitness::Exception { .. }))
                        .is_ok()
                );
            }
            queue
                .notify_object(fixture.slot, &mut Default::default())
                .unwrap();
        }
        assert_eq!(
            page.claimed_count(),
            1,
            "ring still owes continuation consumption"
        );
        let mut handoff = None;
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert_eq!(
            super::super::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut handoff
            )
            .idle_entry(&mut frame, 0),
            carrick_el1_abi::Action::Served
        );
        let child = fixture.zone.slot(fixture.slot).current().unwrap();
        assert_eq!(child, request.identity.birth.record.id);
        if mm_wait {
            assert!(matches!(
                resume_selected(
                    &owner,
                    registry(),
                    BornInZoneSource {
                        zone: fixture.zone,
                        slot: fixture.slot
                    },
                    &fixture.task,
                    child,
                    &mut service
                ),
                NativeResume::Left(None)
            ));
            assert_eq!(page.claimed_count(), 1);
            assert!(fixture.zone.slot(fixture.slot).current().is_none());
            if matches!(witness, ServiceWitness::MmCancel) {
                owner
                    .cancel_service(request.identity.birth.record, fixture.slot, &mut service)
                    .unwrap();
                assert_eq!(
                    source
                        .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor),
                    observed,
                    "cancellation cannot fabricate a resource revision"
                );
            }
            drop(editor);
            let mut handoff = None;
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            };
            assert_eq!(
                crate::dispatch::native_scheduler(
                    &mut zone,
                    &fixture.task,
                    &counters,
                    fixture.slot,
                    &mut handoff
                )
                .idle_entry(&mut frame, 0),
                carrick_el1_abi::Action::Served
            );
            assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
        }
        let resumed = resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            &fixture.task,
            child,
            &mut service,
        );
        if matches!(
            request.operation,
            carrick_core_abi::service::ServiceOperation::CarrierWork { .. }
        ) {
            // The retained machine word, not the wake's readiness scalar,
            // resumes the carrier-work continuation.
            let retained_x0 = match witness {
                ServiceWitness::Retry => 42,
                ServiceWitness::ExecRefusal => (-38_i64) as u64,
                _ => 73,
            };
            assert!(
                matches!(resumed, NativeResume::Returned(result) if result.raw() as u64 == retained_x0),
                "{witness:?}"
            );
        } else {
            assert!(matches!(resumed, NativeResume::NoPending), "{witness:?}");
        }
        if let ServiceWitness::Exception { signal, .. } = witness {
            let signals = owner.current_signals(&fixture.task).unwrap();
            assert_eq!(
                signals
                    .pending_set(request.identity.birth.record)
                    .contains(signal),
                request.identity != first_request.identity,
                "only the refused exception, not the cancelled sibling, queues its signal"
            );
        }
        assert_eq!(page.claimed_count(), 0);
        let retained = unsafe { &fixture.zone.record(child).ctx_mut().native };
        let expected = match witness {
            ServiceWitness::Retry => (42, 0x4000),
            ServiceWitness::ExecRefusal => ((-38_i64) as u64, 0x4004),
            _ => (73, 0x4004),
        };
        assert_eq!((retained.x[0], retained.pc), expected);
        assert_eq!(
            control.service.consume(request.identity),
            Err(ServiceError::Busy),
            "exactly one continuation consumed"
        );
        assert!(matches!(
            fixture.zone.release_current(
                fixture.slot,
                child,
                &carrick_sched_core::ShortLockSpin,
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_sched_core::CurrentRelease::Released
        ));
    }
}

/// #1392: a child the host-served root forks gets the root's live cwd,
/// read once by the root fork seed crossing at that fork, in its own ring
/// task row. A later change of the root's host cwd reaches only children
/// forked after it: each child keeps the value it was born with.
#[test]
fn arm_root_fork_seeds_each_childs_row_with_the_roots_live_cwd() {
    root_fork_fs_baseline(false);
}

#[test]
fn native_namespace_mutation_baseline_two_live_children() {
    root_fork_fs_baseline(true);
}

fn root_fork_fs_baseline(measure_namespace: bool) {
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
            0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000, 0x28000,
            0x29000, 0x2a000, 0x2b000, 0x2c000, 0x2d000, 0x2e000, 0x2f000,
        ]),
    )
    .with_words(words);
    let mut cpu = crate::sched::FakeCpu::default();
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    *service.crossing.root_cwd.lock().unwrap() = b"/tmp".to_vec();
    let mut first_frame = frame;
    arm_call_with_cpu(
        fixture,
        fixture.control,
        &mut service,
        &mut first_frame,
        &mut cpu,
    )
    .unwrap();
    let first = first_frame.x[0] as u32;
    let first_record = fixture.zone.runnable_head(fixture.slot).unwrap();
    // After the first fork the root's host cwd moves, and the root drops
    // privileges and tightens its umask in its ring row (`setgroups(0,
    // NULL)`, `setresgid`, `setresuid`, `umask`). The root's identity is
    // ring-served, so its row is its live authority, and the next fork
    // copies exactly those values into the child's row.
    *service.crossing.root_cwd.lock().unwrap() = b"/srv/work".to_vec();
    for (nr, args) in [
        (159u64, [0u64, 0, 0]),
        (149, [1000, 1000, 1000]),
        (147, [1000, 1000, 1000]),
        (166, [0o077, 0, 0]),
    ] {
        let mut call = carrick_el1_abi::TrapFrame::default();
        call.x[8] = nr;
        call.x[..3].copy_from_slice(&args);
        arm_call_with_cpu(fixture, fixture.control, &mut service, &mut call, &mut cpu).unwrap();
        assert!(
            (call.x[0] as i64) >= 0,
            "root identity call {nr} served in ring"
        );
    }
    let mut second_frame = frame;
    arm_call_with_cpu(
        fixture,
        fixture.control,
        &mut service,
        &mut second_frame,
        &mut cpu,
    )
    .unwrap();
    let second = second_frame.x[0] as u32;
    // A refused seed still forks the child, with no known cwd.
    service
        .crossing
        .refuse_root_seed
        .store(true, Ordering::Release);
    let mut third_frame = frame;
    arm_call_with_cpu(
        fixture,
        fixture.control,
        &mut service,
        &mut third_frame,
        &mut cpu,
    )
    .unwrap();
    assert!(
        (third_frame.x[0] as i64) > 0,
        "the fork itself is not refused: {}",
        third_frame.x[0] as i64
    );
    let third = third_frame.x[0] as u32;
    assert_eq!(service.crossing.root_seeds.load(Ordering::Acquire), 2);
    let runtime = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(first_record))
        .expect("the fork child is registered with the tree's process owner");
    let cwd = |pid: u32| {
        runtime
            .task_fs_for_test(Some(pid))
            .unwrap()
            .unwrap()
            .cwd
            .as_bytes()
            .to_vec()
    };
    assert_eq!(
        cwd(first),
        b"/tmp",
        "the first child keeps its fork-time cwd"
    );
    assert_eq!(cwd(second), b"/srv/work");
    let (credentials, umask) = runtime.task_identity_for_test(second).unwrap();
    assert_eq!(
        (
            credentials.fsuid.raw(),
            credentials.euid.raw(),
            credentials.fsgid.raw()
        ),
        (1000, 1000, 1000),
        "the child carries the root's dropped ids"
    );
    assert!(credentials.groups_installed && credentials.groups.is_empty());
    assert_eq!(umask, 0o077);
    let (before, before_umask) = runtime.task_identity_for_test(first).unwrap();
    assert_eq!((before.fsuid.raw(), before_umask), (0, 0o022));
    assert!(!before.groups_installed, "launch identity groups");
    assert_eq!(
        runtime.task_fs_for_test(Some(third)).unwrap(),
        None,
        "an unseeded child's cwd is unknown, never guessed"
    );
    if measure_namespace {
        namespace_baseline(
            fixture,
            &runtime,
            &mut service,
            first_record,
            [first, second],
        );
    }
    assert_eq!(
        runtime.task_fs_for_test(None).unwrap(),
        None,
        "the host-served root's own row never mirrors its host cwd"
    );
}

// This is a baseline, not an expected Linux result. Slice 2 replaces each
// refusal with a typed mutation and must change its own row red first.
fn namespace_baseline(
    fixture: &'static Fixture,
    runtime: &NativeProcessRuntime<'static, Mm, Aarch64ParkedContext>,
    service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    first_record: RecordId,
    children: [u32; 2],
) {
    use carrick_personality_linux::dispatch::CompletionRoute;
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    // SAFETY: the real fork publication retained this live child's record.
    let first = unsafe { runtime.record_binding(fixture.zone.record_ref(first_record)) }.unwrap();
    let parent = runtime.task_parent(first.key).unwrap().unwrap();
    let bindings = children.map(|pid| {
        runtime
            .task_binding(runtime.namespace_child_key(parent, pid).unwrap())
            .unwrap()
    });
    assert_ne!(bindings[0].record, bindings[1].record);
    let tables = bindings
        .each_ref()
        .map(|binding| fixture.zone.record(binding.record.id).identity().file_table);
    assert_ne!(tables[0], tables[1], "fork copies descriptor tables");
    // The root has returned to its host continuation after fork. It is
    // detached from this executor; only the real native children are queued.
    assert!(fixture.zone.slot(fixture.slot).current().is_none());
    let path = carrick_test_support::GuestUserBuffer::from_bytes(b"baseline-name\0");
    let other = carrick_test_support::GuestUserBuffer::from_bytes(b"baseline-target\0");
    let output = carrick_test_support::GuestUserBuffer::from_bytes(&[0u8; 128]);
    let counters = carrick_el1_abi::Counters::new();
    let names = carrick_el1_abi::InotifyNameCache::new();
    let task = Box::leak(Box::new(CurrentTask::new()));
    service.task = task;
    // AArch64 Linux ordinals, through the production ARM entry (including
    // native_unstaged_exit), not a decoder or an inner staging helper.
    for (nr, args) in [
        (34, [(-100i64) as u64, path.arg(), 0o777, 0]),
        (35, [(-100i64) as u64, path.arg(), 0, 0]),
        (
            38,
            [(-100i64) as u64, path.arg(), (-100i64) as u64, other.arg()],
        ),
        (36, [other.arg(), (-100i64) as u64, path.arg(), 0]),
        (78, [(-100i64) as u64, path.arg(), output.arg(), 128]),
        (53, [(-100i64) as u64, path.arg(), 0o700, 0]),
    ] {
        for (index, binding) in bindings.iter().enumerate() {
            activate_target(source, task, binding);
            let identity = fixture.zone.record(binding.record.id).identity();
            // SAFETY: the real fork owner retains both lifecycle allocations.
            let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
            let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
            let mut frame = carrick_el1_abi::TrapFrame {
                esr: 0x15 << 26,
                slot: fixture.slot.index() as u64,
                ..Default::default()
            };
            frame.x[8] = nr;
            frame.x[..4].copy_from_slice(&args);
            let mut cpu = crate::sched::FakeCpu::default();
            let grant = fixture
                .zone
                .spaces
                .grant(fixture.zone.spaces.find(identity.mm).unwrap(), identity.mm)
                .unwrap();
            let route = {
                let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(task),
                    &[],
                    &[],
                    &[],
                    &[],
                    &names,
                    Some(crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu: &mut cpu,
                        user: &crate::sched::HardwareUserWord,
                    }),
                    None,
                    Some(fixture),
                    page,
                    control,
                    Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
                    grant.ttbr0,
                    service,
                    |_| core::ptr::null_mut(),
                );
                // The entry runs the switch a park owed it (#3093).
                crate::dispatch::run_owed_entry_result(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(task),
                    crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu: &mut cpu,
                        user: &crate::sched::HardwareUserWord,
                    },
                    completed,
                )
            }
            .unwrap();
            if nr == 78 {
                // Readlink is now an exact native file service. Its full
                // reply/continuation witness is native_exec_pipe_tests.
                assert_eq!(route, CompletionRoute::NativeService);
                assert_eq!(counters.forwarded[78].load(Ordering::Relaxed), 0);
            } else {
                assert_eq!(route, CompletionRoute::Forward);
                // The vector calls this shipping final-capture policy after
                // dispatch and descriptor drain. It is separate from syscall
                // dispatch, and must see the admitted child's real ownership.
                assert_eq!(
                    super::super::dispatch::native_unstaged_exit(
                        &mut frame,
                        &task.linux,
                        carrick_el1_abi::Action::Forward,
                        crate::cow_resolver::FaultExit::default(),
                        || super::super::dispatch::arm_thread_group_owner(fixture.zone, task, page),
                        &counters,
                    ),
                    super::super::dispatch::NativeUnstagedExit::Refused(
                        carrick_el1_abi::Action::Served
                    ),
                );
                assert_eq!(
                    frame.x[0] as i64, -38,
                    "baseline child {index} ordinal {nr}"
                );
            }
            assert!(
                task.service_notice.take().unwrap().is_none(),
                "ring refusal creates no carrier request"
            );
            assert!(
                fixture
                    .zone
                    .requeue_preempted(
                        fixture.slot,
                        binding.record.id,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
            );
        }
        let refused = if nr == 78 { 0 } else { 2 };
        assert_eq!(
            counters.refused[nr as usize].load(Ordering::Relaxed),
            refused
        );
        assert_eq!(
            counters.refused_child[nr as usize].load(Ordering::Relaxed),
            refused
        );
        assert_eq!(
            counters.venue_refused[nr as usize].load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            counters.venue_refused_child[nr as usize].load(Ordering::Relaxed),
            0
        );
        assert_eq!(counters.served[nr as usize].load(Ordering::Relaxed), 2);
    }
}

struct ForkedChildFutex<T> {
    fixture: &'static Fixture,
    route: carrick_personality_linux::dispatch::CompletionRoute,
    exit: super::super::dispatch::NativeUnstagedExit,
    frame: carrick_el1_abi::TrapFrame,
    counters: carrick_el1_abi::Counters,
    child_cpu: crate::sched::FakeCpu,
    prepared: T,
}

/// One futex call of a ring-owned fork child, driven through the
/// production ARM entry and its final capture (`native_unstaged_exit`),
/// with the root and the real fork child both live. `prepare` sees the
/// child's identity before the call and returns its argument registers
/// `x0..x5` plus whatever the caller wants back.
fn forked_child_futex<T>(
    prepare: impl FnOnce(&'static Fixture, carrick_sched_core::ThreadIdentity) -> ([u64; 6], T),
) -> ForkedChildFutex<T> {
    use carrick_personality_linux::dispatch::CompletionRoute;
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
    // The root forks one child (SIGCHLD).
    let mut fork = carrick_el1_abi::TrapFrame::default();
    fork.x[8] = 220;
    fork.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut fork, &mut cpu).unwrap();
    assert!((fork.x[0] as i64) > 0, "fork: {}", fork.x[0] as i64);
    let child_record = fixture.zone.runnable_head(fixture.slot).unwrap();
    let runtime = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(child_record))
        .expect("the fork child is registered with the tree's process owner");
    // SAFETY: the real fork publication retained this live child's record.
    let binding = unsafe { runtime.record_binding(fixture.zone.record_ref(child_record)) }.unwrap();
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let task = Box::leak(Box::new(CurrentTask::new()));
    service.task = task;
    activate_target(source, task, &binding);
    let identity = fixture.zone.record(binding.record.id).identity();
    let child_mm = identity.mm;
    let (args, prepared) = prepare(fixture, identity);

    // SAFETY: the real fork owner retains both lifecycle allocations.
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        slot: fixture.slot.index() as u64,
        ..Default::default()
    };
    frame.x[8] = 98;
    frame.x[..6].copy_from_slice(&args);
    let counters = carrick_el1_abi::Counters::new();
    let names = carrick_el1_abi::InotifyNameCache::new();
    let mut child_cpu = crate::sched::FakeCpu::default();
    let grant = fixture
        .zone
        .spaces
        .grant(fixture.zone.spaces.find(child_mm).unwrap(), child_mm)
        .unwrap();
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(task),
            &[],
            &[],
            &[],
            &[],
            &names,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut child_cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(fixture),
            page,
            control,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            grant.ttbr0,
            &mut service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(task),
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut child_cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    let action = match route {
        CompletionRoute::Forward => carrick_el1_abi::Action::Forward,
        _ => carrick_el1_abi::Action::Served,
    };
    let exit = super::super::dispatch::native_unstaged_exit(
        &mut frame,
        &task.linux,
        action,
        crate::cow_resolver::FaultExit::default(),
        || super::super::dispatch::arm_thread_group_owner(fixture.zone, task, page),
        &counters,
    );
    ForkedChildFutex {
        fixture,
        route,
        exit,
        frame,
        counters,
        child_cpu,
        prepared,
    }
}

/// #1941: a ring-owned fork child's `FUTEX_WAKE` finishes in ring even when
/// its waiter may run only on a vCPU that is busy running another thread.
/// The wake used to be refused as `Unplaceable`, the futex family forwarded
/// it, and a fork child has no host task to serve a forward: the vector
/// answered a counted ENOSYS, the guest ignored the wake's result and both
/// processes parked forever (`el1_sched_two_processes_share_vcpus`, 10 of
/// 10 hangs).
#[test]
fn forked_child_futex_wake_reaches_a_waiter_pinned_to_a_busy_vcpu() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_sched_core::{Claim, ShortLockSpin};
    let word = 0x2d9e18u64;
    let other = SlotId::new(1);
    let ForkedChildFutex {
        fixture,
        route,
        exit,
        frame,
        counters,
        child_cpu,
        prepared: (waiter, seq),
    } = forked_child_futex(|fixture, identity| {
        let child_mm = identity.mm;
        // Guest CPU 1's vCPU is in the guest, busy running a thread of
        // the child's address space (not idle).
        assert!(fixture.zone.reset_slot(other));
        fixture
            .zone
            .drive(other, 2, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            other,
            child_mm,
            Some(1),
            1 << 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        fixture.zone.enter_guest(other);
        fixture.zone.install_space(other, child_mm).unwrap();
        fixture.zone.slot(other).set_sgi_target(0x77);

        // The child's partner thread, pinned to CPU 1, parks on the word.
        let waiter = fixture
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: identity.tid + 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << 1,
                ..identity
            })
            .unwrap();
        assert!(fixture.zone.mark_native_owned(waiter));
        let guard = fixture.zone.short_lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(child_mm, word),
            &ShortLockSpin,
        );
        let seq = fixture.zone.next_seq(waiter);
        fixture
            .zone
            .enqueue(&guard, waiter, seq, child_mm, word, u32::MAX, 0)
            .unwrap();
        fixture.zone.publish_park(waiter, seq);
        drop(guard);
        // The child wakes it: FUTEX_WAKE_PRIVATE, one waiter.
        let wake = [
            word,
            carrick_personality_linux::sched::FUTEX_WAKE_PRIVATE,
            1,
            0,
            0,
            0,
        ];
        (wake, (waiter, seq))
    });
    assert_ne!(
        route,
        CompletionRoute::Forward,
        "a ring-owned wake never forwards (exit {exit:?}, x0 {})",
        frame.x[0] as i64
    );
    assert_eq!(frame.x[0], 1, "one waiter woken, not ENOSYS");
    assert_eq!(counters.refused[98].load(Ordering::Relaxed), 0);
    assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 0);
    assert_eq!(
        fixture.zone.record(waiter).claim(),
        Claim::Queued { slot: other, seq },
        "queued on the busy vCPU its affinity allows"
    );
    assert_eq!(
        child_cpu.sgis.len(),
        1,
        "the busy vCPU is told to reschedule"
    );
}

/// #3191: the production `FUTEX_WAKE` (`dispatch_syscall_with_native`)
/// takes no run-queue lock while it holds the futex bucket. The waiter is
/// pinned to a busy peer vCPU, so its placement must take that vCPU's run
/// queue lock; before #3191 the wake took it under the bucket, where a
/// preempted slot-lock holder on the host stalled every CPU spinning on
/// the bucket with IRQs masked.
#[test]
fn forked_child_futex_wake_takes_no_run_queue_lock_under_its_bucket() {
    use carrick_sched_core::{Claim, ShortLockSpin};
    let word = 0x2d9e18u64;
    let other = SlotId::new(1);
    let ForkedChildFutex {
        fixture,
        frame,
        prepared: (waiter, seq),
        ..
    } = forked_child_futex(|fixture, identity| {
        let child_mm = identity.mm;
        assert!(fixture.zone.reset_slot(other));
        fixture
            .zone
            .drive(other, 2, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            other,
            child_mm,
            Some(1),
            1 << 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        fixture.zone.enter_guest(other);
        fixture.zone.install_space(other, child_mm).unwrap();
        fixture.zone.slot(other).set_sgi_target(0x77);
        let waiter = fixture
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: identity.tid + 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << 1,
                ..identity
            })
            .unwrap();
        assert!(fixture.zone.mark_native_owned(waiter));
        let guard = fixture.zone.short_lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(child_mm, word),
            &ShortLockSpin,
        );
        let seq = fixture.zone.next_seq(waiter);
        fixture
            .zone
            .enqueue(&guard, waiter, seq, child_mm, word, u32::MAX, 0)
            .unwrap();
        fixture.zone.publish_park(waiter, seq);
        drop(guard);
        // From here: only the dispatched wake.
        carrick_sched_core::lock_order::begin();
        let wake = [
            word,
            carrick_personality_linux::sched::FUTEX_WAKE_PRIVATE,
            1,
            0,
            0,
            0,
        ];
        (wake, (waiter, seq))
    });
    let taken = carrick_sched_core::lock_order::taken();
    assert_eq!(frame.x[0], 1, "one waiter woken");
    assert_eq!(
        fixture.zone.record(waiter).claim(),
        Claim::Queued { slot: other, seq },
        "queued on the busy vCPU its affinity allows"
    );
    assert!(taken.slot >= 1, "the placement took a run queue: {taken:?}");
    assert_eq!(
        taken.slot_under_bucket, 0,
        "a run-queue lock was taken under the futex bucket: {taken:?}"
    );
}

/// A fork child's timed `FUTEX_WAIT_PRIVATE` is served in ring on its own
/// timer lease (#1894). A timespec out of range (`tv_nsec` of one second)
/// is Linux's EINVAL, answered in ring with no refusal (#3174: the policy
/// used to decline it, and the child answered a counted ENOSYS).
#[test]
fn forked_child_timed_futex_wait_with_an_invalid_timespec_answers_einval() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    let word: &'static core::sync::atomic::AtomicU32 =
        Box::leak(Box::new(core::sync::atomic::AtomicU32::new(7)));
    let timeout: &'static [u64; 2] = Box::leak(Box::new([0, 1_000_000_000]));
    let ForkedChildFutex {
        route,
        exit,
        frame,
        counters,
        ..
    } = forked_child_futex(|_, _| {
        let wait = [
            word.as_ptr() as u64,
            carrick_personality_linux::sched::FUTEX_WAIT_PRIVATE,
            7,
            timeout.as_ptr() as u64,
            0,
            0,
        ];
        (wait, ())
    });
    assert_ne!(route, CompletionRoute::Forward, "exit {exit:?}");
    assert_eq!(frame.x[0] as i64, -22, "Linux EINVAL");
    assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 0);
}

/// #1941 review: an untimed `FUTEX_WAIT_PRIVATE` whose word matches but
/// finds the futex-entry pool exhausted declines (`wait_word_with` returns
/// no completion). That decline keeps main's counted refusal for a fork
/// child; it is not an owned-family fatal.
#[test]
fn forked_child_futex_wait_on_an_exhausted_entry_pool_stays_a_counted_refusal() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_sched_core::ShortLockSpin;
    let word: &'static core::sync::atomic::AtomicU32 =
        Box::leak(Box::new(core::sync::atomic::AtomicU32::new(7)));
    let ForkedChildFutex {
        route,
        exit,
        frame,
        counters,
        prepared: filled,
        ..
    } = forked_child_futex(|fixture, identity| {
        // Another thread of the child holds every futex entry on an
        // unrelated word.
        let filler = fixture
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: identity.tid + 1,
                ..identity
            })
            .unwrap();
        let guard = fixture.zone.short_lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(identity.mm, 0x7000),
            &ShortLockSpin,
        );
        let seq = fixture.zone.next_seq(filler);
        let mut filled = 0;
        while fixture
            .zone
            .enqueue(&guard, filler, seq, identity.mm, 0x7000, u32::MAX, filled)
            .is_ok()
        {
            filled += 1;
        }
        drop(guard);
        let wait = [
            word.as_ptr() as u64,
            carrick_personality_linux::sched::FUTEX_WAIT_PRIVATE,
            7,
            0,
            0,
            0,
        ];
        (wait, filled)
    });
    // Entry 0 is reserved as "none".
    assert_eq!(filled as usize, carrick_sched_core::ZONE_ENTRIES - 1);
    assert_eq!(route, CompletionRoute::Forward);
    assert_eq!(
        exit,
        super::super::dispatch::NativeUnstagedExit::Refused(carrick_el1_abi::Action::Served)
    );
    assert_eq!(frame.x[0] as i64, -38);
    assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 1);
}

/// #1961 review P0-1: a ring-owned fork child's `FUTEX_WAKE` whose waiter
/// may run only on a vCPU that is stopped at a host exit (live, driven, not
/// in the guest) places the waiter on that vCPU's run queue, the one slot
/// its affinity allows, through the production ARM entry. No slot in the
/// guest may run it, so the wake used to queue it on the waker's own slot
/// (`misplaced`) for a host relocation no shipping boundary performs: the
/// waker's `switch_in_full` then ran a CPU-1-pinned thread on CPU 0, or its
/// executor found no service head and re-entered the guest forever.
#[test]
fn forked_child_futex_wake_places_a_waiter_pinned_to_a_stopped_vcpu_on_it() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_sched_core::{Claim, ShortLockSpin};
    let word = 0x2d9e18u64;
    let other = SlotId::new(1);
    let ForkedChildFutex {
        fixture,
        route,
        frame,
        counters,
        prepared: (waiter, seq, child_mm),
        ..
    } = forked_child_futex(|fixture, identity| {
        let child_mm = identity.mm;
        // Guest CPU 1's executor drives its slot but is stopped at a host
        // exit: the slot is live and out of the guest.
        assert!(fixture.zone.reset_slot(other));
        fixture
            .zone
            .drive(other, 2, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            other,
            child_mm,
            Some(1),
            1 << 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        fixture.zone.slot(other).set_sgi_target(0x77);
        assert!(!fixture.zone.slot(other).state().in_guest());

        // The child's partner thread, pinned to CPU 1, parks on the word.
        let waiter = fixture
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: identity.tid + 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << 1,
                ..identity
            })
            .unwrap();
        assert!(fixture.zone.mark_native_owned(waiter));
        let guard = fixture.zone.short_lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(child_mm, word),
            &ShortLockSpin,
        );
        let seq = fixture.zone.next_seq(waiter);
        fixture
            .zone
            .enqueue(&guard, waiter, seq, child_mm, word, u32::MAX, 0)
            .unwrap();
        fixture.zone.publish_park(waiter, seq);
        drop(guard);
        let wake = [
            word,
            carrick_personality_linux::sched::FUTEX_WAKE_PRIVATE,
            1,
            0,
            0,
            0,
        ];
        (wake, (waiter, seq, child_mm))
    });
    assert_ne!(route, CompletionRoute::Forward);
    assert_eq!(frame.x[0], 1, "one waiter woken");
    assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 0);
    assert_eq!(
        fixture.zone.record(waiter).claim(),
        Claim::Queued { slot: other, seq },
        "queued on the stopped vCPU its affinity allows, not on the waker"
    );
    assert_eq!(
        fixture.zone.counters.el1_misplaced.load(Ordering::Acquire),
        0,
        "nothing left for a host boundary to relocate"
    );
    assert_ne!(
        fixture.zone.runnable_head(fixture.slot),
        Some(waiter),
        "the waker's CPU never switches in a thread pinned elsewhere"
    );
    // CPU 1's executor comes back to the guest and runs its thread.
    fixture.zone.enter_guest(other);
    fixture.zone.install_space(other, child_mm).unwrap();
    let selected = fixture
        .zone
        .switch_in_full(other, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    assert_eq!(selected.record(), waiter);
    assert_eq!(fixture.zone.commit_switch_in(other, selected), Some(0));
}

/// #1961 second review, P0-1 and P0-2, two live threads: a ring-owned fork
/// child's `FUTEX_WAKE` whose partner thread may run only on CPU 1, whose
/// slot's executor left it (`leave_slot`: `drive == 0`, its CPU still
/// published), through the production ARM entry. No slot an executor
/// drives may run the waiter and its affinity excludes the waker's CPU 0,
/// so the wake hands it to the host through the carrier's completion
/// chain. It used to be queued on the left slot, where no driver ever
/// comes back, or on the waker's own slot, where ARM bounced it between
/// `switch_in_full` and `unswitch` forever.
#[test]
fn forked_child_futex_wake_hands_a_waiter_no_driven_vcpu_may_run_to_the_host() {
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_sched_core::{Claim, ShortLockSpin};
    let word = 0x2d9e20u64;
    let other = SlotId::new(1);
    let ForkedChildFutex {
        fixture,
        route,
        frame,
        counters,
        prepared: (waiter, seq),
        ..
    } = forked_child_futex(|fixture, identity| {
        let child_mm = identity.mm;
        // Guest CPU 1's executor drove its slot, then its mailbox lease
        // moved on: the slot keeps CPU 1 but nobody drives it.
        assert!(fixture.zone.reset_slot(other));
        fixture
            .zone
            .drive(other, 2, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            other,
            child_mm,
            Some(1),
            1 << 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert!(fixture.zone.leave_slot(
            other,
            2,
            &mut |_| {},
            &mut |_| {},
            &carrick_sched_core::OwedPasses::new()
        ));
        assert_eq!(fixture.zone.slot(other).driver(), None);

        // The child's partner thread, pinned to CPU 1, parks on the word.
        let waiter = fixture
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: identity.tid + 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << 1,
                ..identity
            })
            .unwrap();
        assert!(fixture.zone.mark_native_owned(waiter));
        let guard = fixture.zone.short_lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(child_mm, word),
            &ShortLockSpin,
        );
        let seq = fixture.zone.next_seq(waiter);
        fixture
            .zone
            .enqueue(&guard, waiter, seq, child_mm, word, u32::MAX, 0)
            .unwrap();
        fixture.zone.publish_park(waiter, seq);
        drop(guard);
        let wake = [
            word,
            carrick_personality_linux::sched::FUTEX_WAKE_PRIVATE,
            1,
            0,
            0,
            0,
        ];
        (wake, (waiter, seq))
    });
    assert_ne!(route, CompletionRoute::Forward);
    assert_eq!(frame.x[0], 1, "one waiter woken");
    assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 0);
    assert_eq!(
        fixture.zone.record(waiter).claim(),
        Claim::Transferring {
            seq,
            cancelled: false,
            host_requested: false
        },
        "handed to the host, on no run queue"
    );
    assert_eq!(
        fixture.zone.slot(other).queued(),
        0,
        "never on the left slot"
    );
    assert_ne!(
        fixture.zone.runnable_head(fixture.slot),
        Some(waiter),
        "the waker's CPU never switches in a thread pinned elsewhere"
    );
    assert_eq!(
        fixture.zone.counters.el1_misplaced.load(Ordering::Acquire),
        0
    );
    // Exercise the actual host boundary, including native-handback routing.
    carrick_kernel::el1_zone::with_test_zone(fixture.zone, || {
        carrick_kernel::el1_zone::hand_back_completions();
    });
    assert_eq!(fixture.zone.record(waiter).claim(), Claim::Held { seq });
    fixture
        .zone
        .drive(other, 2, &carrick_sched_core::OwedPasses::new());
    fixture.zone.publish_slot(
        other,
        fixture.zone.record(waiter).identity().mm,
        Some(1),
        1 << 1,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(other);
    let switched = fixture
        .zone
        .switch_in_full(other, &carrick_sched_core::OwedPasses::new())
        .expect("held waiter runs on returning CPU 1");
    assert_eq!(switched.record(), waiter);
    assert_eq!(fixture.zone.commit_switch_in(other, switched), Some(0));
    assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
    assert_eq!(fixture.zone.slot(other).queued(), 0);
}

/// #3079: a contended fork reruns without the root's seed crossing. The
/// root's fork, through the production runtime entry, meets a sibling's
/// editor on the parent MM: the fork is "not now" and retained. The rerun
/// after the editor's release forks the child. On x86 KVM every crossing
/// runs under the carrier's custody lock, and at 8 CPUs a vfork reran
/// hundreds of times, each paying `ROOT_FORK_SEED`. The seed is the child's
/// own value, so it is read once, by the attempt that prepared the child's
/// MM, never by a contended one.
#[test]
fn arm_contended_root_fork_reads_the_root_seed_once() {
    let fixture = Fixture::new(0x10000, asid(1));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let words = fixture.tables.live(&fixture.maintenance);
    let runtime = NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
        source,
        &fixture.task,
        fixture.page,
        fixture.control,
        fixture.address,
        fixture.address,
        parked,
    )
    .unwrap();
    let crossing = TestStockCrossing::new(&[
        0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000, 0x28000, 0x29000,
        0x2a000, 0x2b000, 0x2c000, 0x2d000, 0x2e000, 0x2f000,
    ]);
    *crossing.root_cwd.lock().unwrap() = b"/srv/seeded".to_vec();
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::new(1).unwrap(),
        &crossing,
    )
    .with_words(&words);
    let owner = crate::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    );
    let index = fixture.zone.spaces.find(1).unwrap();
    // A sibling's edit of the parent MM holds its editor across the first
    // attempt.
    let editor = owner
        .space_access(1)
        .unwrap()
        .try_begin_edit(
            index,
            1,
            carrick_sched_core::EditorHolder::from_worker(0x3f).unwrap(),
        )
        .unwrap();
    let mut entry = runtime
        .enter(source, &fixture.task, parked, &mut service)
        .unwrap();
    let contended = entry.fork(ProcessForkChildTid::NONE);
    assert!(
        !matches!(contended, LifecycleOutcome::Returned { .. }),
        "the held editor makes the fork not now, never an answer"
    );
    assert_eq!(crossing.loans_requested.load(Ordering::Acquire), 0);
    let seeds_while_contended = crossing.root_seeds.load(Ordering::Acquire);
    drop(editor);
    let forked = entry.fork(ProcessForkChildTid::NONE);
    assert!(
        matches!(forked, LifecycleOutcome::Returned { result, .. } if result.raw() > 0),
        "the rerun after the release forks the child"
    );
    assert_eq!(crossing.loans_requested.load(Ordering::Acquire), 1);
    assert_eq!(
        (
            seeds_while_contended,
            crossing.root_seeds.load(Ordering::Acquire)
        ),
        (0, 1),
        "a contended attempt pays no root seed crossing; the fork that \
         prepared its child reads it once"
    );
}

/// #4164: `go-crypto_x509` crashed with `slice bounds out of range [b.ptr:256]`
/// when the host carrier completed `ServiceOperation::Entropy` (`getrandom`)
/// inline before `park_service_link_record` enrolled. `finish_service` stashed
/// `copyout_ready` and returned `Ok(NativeResume::NoPending)` so service frames
/// unwind, and ARM's `begin_native_service` passed that directly to
/// `settle_service_exit` without draining `copyout_ready` — leaving
/// `frame.x[0]` holding `arg0` (`b.ptr`) at `SVC_PC + 4` and zero bytes
/// written to the guest buffer.
///
/// Drives the exact shipping ARM production path (`native_service_decision` ->
/// `begin_native_service` -> `native_service_completion` ->
/// `native_service_user_return`) with two live processes and an inline
/// carrier completion hook.
#[test]
fn arm_native_getrandom_inline_completion_drains_copyout_and_returns_count() {
    arm_native_getrandom_inline_completion(false);
}

/// #4164 + #2306: same shipping ARM `begin_native_service` inline `Entropy`
/// completion, but the first copyout write hits a held MM editor (`Busy` /
/// `OwnerWait`): contention is "not now" — `drain_copyout` parks
/// `ServicePayload::Copyout` with an authenticated handoff receipt, and once
/// the editor releases and the checkpoint resumes, all 256 bytes land in user
/// memory and `Returned(256)` is delivered (never `arg0` or `NoPending`).
#[test]
fn arm_native_getrandom_inline_completion_copyout_busy_once_then_succeeds() {
    arm_native_getrandom_inline_completion(true);
}

fn arm_native_getrandom_inline_completion(contend_copyout: bool) {
    use crate::native_process_runtime::{NativeResume, NativeThreadGroupOwner};
    use carrick_core_abi::service::entropy;
    use std::sync::Arc;

    let fixture: &'static Fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let crossing = Box::leak(Box::new(TestStockCrossing::new(&[
        0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
    ])));
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let child_task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
    let registry = Box::leak(Box::new(NativeProcessRegistry::new()));
    let runtime = Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            parked,
        )
        .unwrap(),
    );
    registry
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(&*words);
    let LifecycleOutcome::Returned { result, .. } = runtime
        .enter(source, &fixture.task, parked, &mut service)
        .unwrap()
        .fork(ProcessForkChildTid::NONE)
    else {
        panic!("production fork must publish a child");
    };
    assert!(result.raw() > 0);
    let parent = TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
        serial: TaskSerial::from_raw_u64(11).unwrap(),
    };
    let child_key = runtime
        .namespace_child_key(parent, result.raw() as u32)
        .unwrap();
    let child = runtime.task_binding(child_key).unwrap();
    let parent_binding = runtime.task_binding(parent).unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    activate(source, child_task, &child);
    let child_control = unsafe {
        &*(child_task.metadata.control_slot.load(Ordering::Acquire) as *const ThreadControlSlot)
    };
    let child_identity = fixture.zone.record(child.record.id).identity();

    let mut expected_bytes = [0u8; 256];
    for (i, byte) in expected_bytes.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(37).wrapping_add(0x5a);
    }
    let output = carrick_test_support::GuestUserBuffer::zeroed(256);
    let buf_va = output.arg();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        elr: 0xc1a10,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
    frame.x[0] = buf_va;
    frame.x[1] = 256;
    frame.x[2] = 0;

    let counters: &'static carrick_el1_abi::Counters =
        Box::leak(Box::new(carrick_el1_abi::Counters::new()));
    let decision = super::super::dispatch::native_service_decision(
        &mut frame,
        child_task,
        carrick_el1_abi::Action::Forward,
        crate::cow_resolver::FaultExit::default(),
        counters,
        || NativeThreadGroupOwner::ForkChild,
        |_| None,
        |frame, exit| crate::cow_resolver::dispatch_fault(frame, counters, exit),
    );
    let begin = match decision {
        super::super::dispatch::NativeServiceDecision::Begin(begin) => begin,
        super::super::dispatch::NativeServiceDecision::Decline => {
            panic!("getrandom must stage Begin, got Decline")
        }
        super::super::dispatch::NativeServiceDecision::Reply(r) => {
            panic!("getrandom must stage Begin, got Reply({r})")
        }
        super::super::dispatch::NativeServiceDecision::Action(a) => {
            panic!("getrandom must stage Begin, got Action({a:?})")
        }
    };
    let operation = begin.operation;

    // Carrier serves the published Entropy ticket inline BEFORE park probes.
    let expected_copy = expected_bytes;
    let runtime_id = Arc::as_ptr(&runtime) as usize;
    let entropy_calls = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let entropy_calls_hook = entropy_calls.clone();
    let held_editor = if contend_copyout {
        let handle = crate::cow_resolver::admitted_fault_mm_handle(
            fixture.zone,
            fixture.region.table(),
            NonZeroU64::MIN,
            fixture.slot,
            child_task,
        )
        .unwrap();
        let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
        let index = access.find(handle.mm().raw()).unwrap();
        let notifications = fixture
            .zone
            .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
            .unwrap()
            .notifications(handle.incarnation())
            .unwrap();
        let observed =
            notifications.observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
        let editor = access
            .try_begin_edit_bounded(
                index,
                handle.mm().raw(),
                carrick_sched_core::EditorHolder::from_worker(0x2a).unwrap(),
                0,
            )
            .unwrap();
        // SAFETY: exact admitted space handle observed before the conflicting editor lock.
        let wait = unsafe {
            carrick_core_abi::PortalOwnerWait::from_owner(
                handle,
                carrick_core_abi::PortalWaitCause::Editor,
                observed.revision(),
            )
        };
        let contended_once = std::rc::Rc::new(core::cell::Cell::new(false));
        crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
            let contended_once = contended_once.clone();
            *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
                if bytes.is_some() && !contended_once.replace(true) {
                    return Some(Err(
                        crate::native_process_runtime::NativeProcessError::OwnerWait(wait),
                    ));
                }
                None
            }));
        });
        Some(editor)
    } else {
        None
    };
    struct ClearOwnerAccess;
    impl Drop for ClearOwnerAccess {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let _clear_owner_access = ClearOwnerAccess;

    crate::native_process_runtime::host_test_support::set_service_published_hook(
        runtime_id,
        Box::new(move || {
            let notice = child_task.service_notice.take().unwrap().unwrap();
            // SAFETY: this exact live child retains its control slot in fixture stock.
            let ticket = unsafe {
                carrick_core_abi::service::ServiceCell::claim_notice(
                    &child_control.service,
                    notice,
                    NonZeroU64::MIN,
                    child_identity,
                )
            }
            .unwrap();
            let carrick_core_abi::service::ServiceOperation::Entropy { payload } =
                ticket.request().operation
            else {
                panic!("expected Entropy service request");
            };
            entropy_calls_hook.fetch_add(1, Ordering::AcqRel);
            // SAFETY: the pending ring service retains this exact staging record until ACK.
            let record = unsafe {
                core::slice::from_raw_parts_mut(
                    payload.address().raw() as *mut u8,
                    payload.length().raw() as usize,
                )
            };
            record[entropy::ENTROPY_HEADER_BYTES..entropy::ENTROPY_HEADER_BYTES + 256]
                .copy_from_slice(&expected_copy);
            entropy::publish_reply(record, 256).unwrap();
            assert!(ticket.complete(true).is_ok());
        }),
    );

    let mut child_service = Aarch64NativeProcessService::with_crossing(
        child_task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(&*words);
    let (settled, phase) = {
        let mut entry = runtime
            .enter_registered(
                registry,
                source,
                child_task,
                child.address,
                &child.words,
                &mut child_service,
            )
            .unwrap();
        super::super::dispatch::begin_native_service(
            &mut entry,
            frame.x[8],
            begin,
            None,
            counters,
            counters,
            || None,
        )
    };
    let resumed = super::super::dispatch::native_service_completion(settled, phase).unwrap();
    if !contend_copyout {
        match resumed {
            NativeResume::Returned(r) if r.raw() == 256 => {}
            NativeResume::NoPending => panic!(
                "inline-completed getrandom must drain copyout and return 256, got NoPending (copyout_ready dropped!)"
            ),
            NativeResume::Returned(r) => panic!(
                "inline-completed getrandom must return 256, got Returned({})",
                r.raw()
            ),
            NativeResume::RetrySyscall => {
                panic!("inline-completed getrandom must return 256, got RetrySyscall")
            }
            NativeResume::Left(_) => {
                panic!("inline-completed getrandom must return 256, got Left")
            }
            NativeResume::RetrySavedSyscall => {
                panic!("inline-completed getrandom must return 256, got RetrySavedSyscall")
            }
            NativeResume::Invalid => {
                panic!("inline-completed getrandom must return 256, got Invalid")
            }
        }
        let action = super::super::dispatch::native_service_user_return(
            &mut frame,
            operation,
            resumed,
            |_| carrick_el1_abi::Action::Served,
        );
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert_eq!(
            frame.x[0], 256,
            "frame.x[0] must be 256, never the untouched buffer pointer arg0 ({buf_va:#x})"
        );
        assert_eq!(frame.elr, 0xc1a10, "PC must remain at SVC_PC + 4");
        assert_eq!(
            output.as_bytes(),
            &expected_bytes,
            "all 256 entropy bytes must be copied to guest memory"
        );
    } else {
        match resumed {
            NativeResume::Left(None) => {}
            NativeResume::NoPending => panic!(
                "contended inline copyout must park as not now (`Left(None)`), got NoPending (copyout_ready dropped!)"
            ),
            NativeResume::Returned(r) => panic!(
                "contended inline copyout must park as not now (`Left(None)`), got Returned({})",
                r.raw()
            ),
            NativeResume::RetrySyscall => {
                panic!("contended inline copyout must park as not now, got RetrySyscall")
            }
            NativeResume::Left(Some(_)) => {
                panic!("contended inline copyout must park as `Left(None)`, got `Left(Some(_))`")
            }
            NativeResume::RetrySavedSyscall => {
                panic!("contended inline copyout must park as not now, got RetrySavedSyscall")
            }
            NativeResume::Invalid => {
                panic!("contended inline copyout must park as not now, got Invalid")
            }
        }
        assert!(
            output.as_bytes().iter().all(|&b| b == 0),
            "contended copyout must not have written before holder release"
        );
        // Release the held editor: the space wake makes the child runnable again.
        drop(held_editor);
        let selected = fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        if selected != child.record.id {
            assert_eq!(selected, parent_binding.record.id);
            assert!(
                fixture
                    .zone
                    .requeue_preempted(
                        fixture.slot,
                        selected,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
            );
            assert_eq!(
                fixture
                    .zone
                    .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
                    .unwrap(),
                child.record.id
            );
        }
        let saved = unsafe { runtime.record_binding(child.record) }
            .unwrap()
            .words;
        let mut entry = runtime
            .enter_registered(
                registry,
                source,
                child_task,
                child.address,
                &saved,
                &mut child_service,
            )
            .unwrap();
        let resumed = entry.resume_checkpoint(|_| Ok(None)).unwrap();
        match resumed {
            NativeResume::Returned(r) if r.raw() == 256 => {}
            NativeResume::NoPending => {
                panic!("resumed copyout after editor release must return 256, got NoPending")
            }
            NativeResume::Returned(r) => panic!(
                "resumed copyout after editor release must return 256, got Returned({})",
                r.raw()
            ),
            NativeResume::RetrySyscall => {
                panic!("resumed copyout after editor release must return 256, got RetrySyscall")
            }
            NativeResume::Left(_) => {
                panic!("resumed copyout after editor release must return 256, got Left")
            }
            NativeResume::RetrySavedSyscall => {
                panic!(
                    "resumed copyout after editor release must return 256, got RetrySavedSyscall"
                )
            }
            NativeResume::Invalid => {
                panic!("resumed copyout after editor release must return 256, got Invalid")
            }
        }
        assert_eq!(
            output.as_bytes(),
            &expected_bytes,
            "resumed copyout must write all 256 retained entropy bytes"
        );
    }
    assert_eq!(
        entropy_calls.load(Ordering::Acquire),
        1,
        "host entropy service must run exactly once and retain its bytes across contention"
    );
    assert!(
        runtime.task_binding(parent).is_some(),
        "sibling parent process remains live"
    );
}

/// #4164: ARM `begin_native_service` must also drain `copyout_ready` when a
/// `HostFile` call with guest output (`read(fd=7, buf, 16)`) completes inline
/// before park; without `drain_copyout`, `frame.x[0]` stayed `7` (`fd`) and
/// zero bytes reached the guest buffer.
#[test]
fn arm_native_host_file_read_inline_completion_drains_copyout_and_returns_count() {
    use crate::native_process_runtime::{NativeResume, NativeThreadGroupOwner};
    use carrick_personality_linux::native_host_file::{DescriptionAccess, NativeDescriptor};
    use std::sync::Arc;

    let fixture: &'static Fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let crossing = Box::leak(Box::new(TestStockCrossing::new(&[
        0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
    ])));
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let child_task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
    let registry = Box::leak(Box::new(NativeProcessRegistry::new()));
    let runtime = Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            parked,
        )
        .unwrap(),
    );
    registry
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(&*words);
    let LifecycleOutcome::Returned { result, .. } = runtime
        .enter(source, &fixture.task, parked, &mut service)
        .unwrap()
        .fork(ProcessForkChildTid::NONE)
    else {
        panic!("production fork must publish a child");
    };
    let parent = TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
        serial: TaskSerial::from_raw_u64(11).unwrap(),
    };
    let child_key = runtime
        .namespace_child_key(parent, result.raw() as u32)
        .unwrap();
    let child = runtime.task_binding(child_key).unwrap();
    let parent_binding = runtime.task_binding(parent).unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    activate(source, child_task, &child);
    let child_control = unsafe {
        &*(child_task.metadata.control_slot.load(Ordering::Acquire) as *const ThreadControlSlot)
    };
    let child_identity = fixture.zone.record(child.record.id).identity();

    const PAYLOAD: &[u8; 16] = b"carrick-4164-ok!";
    let output = carrick_test_support::GuestUserBuffer::zeroed(16);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        elr: 0x2a6f20,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    // read(fd=7, buf, 16) on AArch64 (nr = 63)
    frame.x[8] = 63;
    frame.x[0] = 7;
    frame.x[1] = output.arg();
    frame.x[2] = PAYLOAD.len() as u64;

    let counters: &'static carrick_el1_abi::Counters =
        Box::leak(Box::new(carrick_el1_abi::Counters::new()));
    let decision = super::super::dispatch::native_service_decision(
        &mut frame,
        child_task,
        carrick_el1_abi::Action::Forward,
        crate::cow_resolver::FaultExit::default(),
        counters,
        || NativeThreadGroupOwner::ForkChild,
        |stage_frame| {
            super::super::dispatch::native_host_file_stage(
                stage_frame,
                child_task,
                &crate::file::HardwareValidator,
                [5, 1, 0],
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |fd| {
                    assert_eq!(fd, 7);
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadOnly,
                    })
                },
                &mut |_| panic!("read releases no mapping sources"),
            )
        },
        |frame, exit| crate::cow_resolver::dispatch_fault(frame, counters, exit),
    );
    let begin = match decision {
        super::super::dispatch::NativeServiceDecision::Begin(begin) => begin,
        super::super::dispatch::NativeServiceDecision::Decline => {
            panic!("host-file read must stage Begin, got Decline")
        }
        super::super::dispatch::NativeServiceDecision::Reply(r) => {
            panic!("host-file read must stage Begin, got Reply({r})")
        }
        super::super::dispatch::NativeServiceDecision::Action(a) => {
            panic!("host-file read must stage Begin, got Action({a:?})")
        }
    };
    let operation = begin.operation;

    crate::native_process_runtime::host_test_support::set_service_published_hook(
        Arc::as_ptr(&runtime) as usize,
        Box::new(move || {
            let notice = child_task.service_notice.take().unwrap().unwrap();
            // SAFETY: this exact live child retains its control slot in fixture stock.
            let ticket = unsafe {
                carrick_core_abi::service::ServiceCell::claim_notice(
                    &child_control.service,
                    notice,
                    NonZeroU64::MIN,
                    child_identity,
                )
            }
            .unwrap();
            let carrick_core_abi::service::ServiceOperation::HostFile { payload, .. } =
                ticket.request().operation
            else {
                panic!("expected HostFile service request");
            };
            // SAFETY: the pending ring service retains this exact record until ACK.
            let record = unsafe {
                core::slice::from_raw_parts_mut(
                    payload.address().raw() as *mut u8,
                    payload.length().raw() as usize,
                )
            };
            let view = carrick_core_abi::host_file::HostFileRequestView::parse(record).unwrap();
            view.reply(PAYLOAD.len() as i64, PAYLOAD).unwrap();
            assert!(ticket.complete(true).is_ok());
        }),
    );

    let mut child_service = Aarch64NativeProcessService::with_crossing(
        child_task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(&*words);
    let (settled, phase) = {
        let mut entry = runtime
            .enter_registered(
                registry,
                source,
                child_task,
                child.address,
                &child.words,
                &mut child_service,
            )
            .unwrap();
        super::super::dispatch::begin_native_service(
            &mut entry,
            frame.x[8],
            begin,
            None,
            counters,
            counters,
            || None,
        )
    };
    let resumed = super::super::dispatch::native_service_completion(settled, phase).unwrap();
    match resumed {
        NativeResume::Returned(r) if r.raw() == 16 => {}
        NativeResume::NoPending => panic!(
            "inline-completed HostFile read must drain copyout and return 16, got NoPending (copyout_ready dropped!)"
        ),
        NativeResume::Returned(r) => panic!(
            "inline-completed HostFile read must return 16, got Returned({})",
            r.raw()
        ),
        NativeResume::RetrySyscall => {
            panic!("inline-completed HostFile read must return 16, got RetrySyscall")
        }
        NativeResume::Left(_) => {
            panic!("inline-completed HostFile read must return 16, got Left")
        }
        NativeResume::RetrySavedSyscall => {
            panic!("inline-completed HostFile read must return 16, got RetrySavedSyscall")
        }
        NativeResume::Invalid => {
            panic!("inline-completed HostFile read must return 16, got Invalid")
        }
    }
    let action =
        super::super::dispatch::native_service_user_return(&mut frame, operation, resumed, |_| {
            carrick_el1_abi::Action::Served
        });
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(
        frame.x[0], 16,
        "frame.x[0] must be 16, never the untouched fd arg0 (7)"
    );
    assert_eq!(
        output.as_bytes(),
        PAYLOAD,
        "inline-completed HostFile read must copy all 16 bytes to guest memory"
    );
    assert!(runtime.task_binding(parent).is_some());
}
