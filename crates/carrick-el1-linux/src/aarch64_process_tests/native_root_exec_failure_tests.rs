//! #4225: the run root's own exec, served in the ring (`RootExec::Ring`),
//! that the carrier refuses before commit returns its errno to the
//! predecessor through the production resume (`resume_production`), with
//! the carrier's own completion venue (`complete_host_object_wake`).

use super::*;
use crate::native_process_runtime::{NativeResume, NativeServiceCall};
use carrick_core_abi::service::{ServiceCell, ServiceFailureCode};
use carrick_sched_core::{ShortLockSpin, WakeEffects};

struct RestoreRegion(usize);
impl Drop for RestoreRegion {
    fn drop(&mut self) {
        carrick_el1_abi::record_el1_region_host_ptr(self.0);
    }
}

struct RestoreGuestSched;
impl Drop for RestoreGuestSched {
    fn drop(&mut self) {
        carrick_kernel::el1_zone::enable(false);
    }
}

struct UnregisterRoot {
    runtime: Arc<NativeProcessRuntime<'static, AddressContext<RootGpa>, Aarch64ParkedContext>>,
}
impl Drop for UnregisterRoot {
    fn drop(&mut self) {
        registry().unregister_root_for_test(&self.runtime);
    }
}

#[test]
fn serial_host_arm_root_exec_failure_returns_its_errno_through_production_resume() {
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
    let launch_root = dispatcher.capture_one_task_context().unwrap();
    let installed = carrick_kernel::dispatch::exec_files::native_exec_capability(&launch_root);
    let task_serial = launch_root.task().key().serial.raw();
    let root_file_table = launch_root.resources().files().id().raw();
    let page = Box::leak(Box::new(ThreadLifecyclePage::new()));
    let control = Box::leak(Box::new(ThreadControlSlot::new()));
    let fixture = Box::leak(Box::new(Fixture::with_identity(
        0x10000,
        asid(1),
        page,
        control,
        ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 1,
            file_table: root_file_table,
            generation: task_serial,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: page as *const _ as u64,
            control_slot: control as *const _ as u64,
        },
    )));
    let _restore_region = RestoreRegion(carrick_el1_abi::get_el1_region_host_ptr());
    carrick_el1_abi::record_el1_region_host_ptr(fixture.region.ptr.as_ptr() as usize);
    let _restore_sched = RestoreGuestSched;
    carrick_kernel::el1_zone::enable(true);
    fixture.zone.spaces.set_idle_ttbr(0x9000);

    let counters: &'static _ = Box::leak(Box::new(carrick_el1_abi::Counters::new()));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let pages: Vec<_> = (0..64).map(|n| 0x20000 + n * 0x1000).collect();
    let mut crossing = TestStockCrossing::new(&pages);
    crossing.installed_exec_capability = Some(installed);
    let crossing: &'static TestStockCrossing = Box::leak(Box::new(crossing));
    let words: &'static _ = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));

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
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let _unregister = UnregisterRoot {
        runtime: Arc::clone(&runtime),
    };
    let root_key = TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
        serial: TaskSerial::from_raw_u64(task_serial).unwrap(),
    };
    let root_binding = runtime.task_binding(root_key).unwrap();

    // The root's execve of a missing path through the ring's exec service.
    let mut path = b"/missing".to_vec();
    path.push(0);
    let mut payload = vec![0; carrick_core_abi::service::EXEC_PAYLOAD_HEADER_BYTES];
    payload.extend_from_slice(&path);
    carrick_core_abi::service::encode_exec_payload_header(
        &mut payload,
        carrick_core_abi::service::ExecCall::Execve,
        path.len(),
        0,
        0,
    )
    .unwrap();
    {
        let mut service = Aarch64NativeProcessService::with_crossing(
            &fixture.task,
            fixture.slot,
            fixture.zone,
            fixture.region.table(),
            NonZeroU64::MIN,
            crossing,
        )
        .with_words(words);
        let mut entry = runtime
            .enter_registered(
                registry(),
                source,
                &fixture.task,
                root_binding.address,
                &root_binding.words,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            entry.begin_exec_service(
                payload.into_boxed_slice(),
                None,
                NativeServiceCall::new(carrick_guest_arch::NativeOrdinal::new(221), counters),
            ),
            Ok(NativeResume::Left(None))
        ));
        assert!(entry.take_handoff_receipt().is_some());
    }

    // The carrier refuses it before commit (ENOENT), completing through the
    // soft carrier's venue.
    {
        let selector = fixture.task.service_notice.take().unwrap().unwrap();
        let member = fixture.zone.record(selector.record.id).identity();
        let queue = fixture
            .zone
            .object_wait(
                carrick_sched_core::object_wait::ObjectWaitKey::native_service(selector.record)
                    .unwrap(),
                &ShortLockSpin,
                &|owned| carrick_kernel::el1_zone::complete_host_object_wake(owned.zone(), owned),
            )
            .unwrap();
        // SAFETY: claim the exact published exec request under its service queue.
        let ticket = unsafe {
            ServiceCell::claim_notice(&fixture.control.service, selector, NonZeroU64::MIN, member)
        }
        .unwrap();
        assert!(
            ticket
                .complete_failure(ServiceFailureCode::new(2).unwrap())
                .is_ok()
        );
        let mut effects = WakeEffects::default();
        queue.notify_object(fixture.slot, &mut effects).unwrap();
    }

    let selected = activate_target(source, &fixture.task, &root_binding);
    assert_eq!(selected.0, root_binding.record.id);
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        crossing,
    )
    .with_words(words);
    let resumed = crate::aarch64_process::resume_production_with_service(
        fixture.zone,
        &fixture.task,
        fixture.slot,
        root_binding.record.id,
        &mut service,
    );
    assert_eq!(
        resumed,
        crate::sched::ResumeAction::Returned(carrick_guest_arch::NativeReturnWord(-2_i64 as u64)),
        "the root's refused exec returns ENOENT to its predecessor"
    );
}
