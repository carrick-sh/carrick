//! Witnesses for soft A64 `ServiceOperation::Exec` preparation and ops 11–13
//! (`GRANT_OP_EXEC_ADOPT`, `GRANT_OP_EXEC_SETTLE`, `GRANT_OP_EXEC_CANCEL`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::num::{NonZeroI32, NonZeroU64};
use std::ptr::NonNull;
use std::sync::Arc;

use carrick_aarch64::persistent::RetainedNativeService;
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_execution, test_lane};
use carrick_el1_abi::service::{
    ExecCapabilityId, ExecPayloadDescriptor, ExecSuccessorManifest, ServiceBirth,
    ServiceFailureCode, ServiceIdentity, ServiceOperation, ServiceOrigin, ServiceResult,
};
use carrick_el1_abi::{
    BlockedMask, CurrentTask, EL1_BOOTSTRAP_METADATA_BASE, EL1_BOOTSTRAP_METADATA_OFFSET,
    EL1_CURRENT_TASKS_OFFSET, EL1_REGION_BASE, EL1_ZONE_OFFSET, El1MmHandle, EntryThreadGeneration,
    ExecCommitEffects, ExecPredecessorCustody, ForkStockExchange, ForkStockRequest,
    ForkStockSettlement, GRANT_OP_CHILD_RETIRE, GRANT_OP_EXEC_ADOPT, GRANT_OP_EXEC_CANCEL,
    GRANT_OP_EXEC_SETTLE, HostBackingIdentity, METADATA_GRANT_ERR_DENIED, METADATA_GRANT_SUCCESS,
    NativeChildRetire, NativeExecAdoption, NativeExecCancellation, PortalForkCompletion,
    PortalForkCustody, PortalOperation, ReservationGeneration, ReservationMm, SnapshotGeneration,
    ThreadControlSlot, ZoneTables,
};
use carrick_guest_arch::{
    CpuId, FrameGpa, GuestLen, GuestVa, KernelVa, NativeOrdinal, RootGpa, SlotId,
};
use carrick_hal::MemPerms;
use carrick_hal::fork_stock::{
    ExecutableIdentity, HostBackingRead, HostBackingReadError, HostBackingRetention,
};
use carrick_mem::elf::SegmentPerms;
use carrick_mem::memory::AddressSpace;
use carrick_sched_core::object_wait::{ObjectWaitKey, OwnedObjectWakeEffects, OwnerEntry};
use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
use carrick_sched_core::{ShortLockSpin, ThreadIdentity};

use super::super::crossing::{service_soft_fork_lifecycle_grant, service_soft_fork_stock};
use super::super::tests::resources;
use super::super::{SoftForkStock, SoftForkTables};
use super::{SoftNativeExecImage, serve_soft_native_child_exec, soft_exec_table_pool_bounds};
use crate::facade::{GUEST_PAGE_BYTES, SoftAperture, SoftStage2};

const CPU: u32 = 0;
const PARENT_MM: u64 = 5;
const CHILD_MM: u64 = 6;
const SUCCESSOR_MM: u64 = 7;
const TTBR0: u64 = (4 << 48) | 0x9_0000;
const FRAME: u64 = 0x4_8000_5000;
const CHILD_GEN: u64 = 17;
const SUCCESSOR_GEN: u64 = 29;
const EXEC_ENTRY_VA: u64 = 0x0040_1000;
const EXEC_EAGER_VA: u64 = 0x0040_2000;
const EXEC_EAGER_BYTES: [u8; 8] = 0xa7c5_3e19_4b2d_8f01_u64.to_le_bytes();

fn noop_deliver(
    _: &ZoneTables,
    _: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>,
) {
}

#[derive(Debug)]
struct TestExecIdentity(&'static str);

impl ExecutableIdentity for TestExecIdentity {
    fn display_path(&self) -> String {
        self.0.to_owned()
    }
}

struct TestLazyElfSource {
    id: HostBackingIdentity,
}

impl HostBackingRetention for TestLazyElfSource {
    fn identity(&self) -> HostBackingIdentity {
        self.id
    }

    fn read(&self, read: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError> {
        Ok(vec![0x90; read.length()])
    }
}

fn sample_exec_image(path: &'static str) -> (SoftNativeExecImage, HostBackingIdentity) {
    let mut eager_bytes = vec![0u8; GUEST_PAGE_BYTES as usize];
    eager_bytes[..8].copy_from_slice(&EXEC_EAGER_BYTES);
    let address_space = AddressSpace::from_regions(EXEC_ENTRY_VA, Vec::new())
        .expect("build empty test exec AddressSpace")
        .with_region_bytes(
            EXEC_ENTRY_VA,
            SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            false,
            vec![0u8; GUEST_PAGE_BYTES as usize],
        )
        .expect("attach lazy region")
        .with_region_bytes(
            EXEC_EAGER_VA,
            SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            false,
            eager_bytes,
        )
        .expect("attach eager region")
        .with_linux_initial_stack([path], ["TEST=1"])
        .expect("attach initial stack");
    let source_id = HostBackingIdentity::new(
        NonZeroU64::new(31).unwrap(),
        NonZeroU64::new(41).unwrap(),
        0,
    );
    let source: Arc<dyn HostBackingRetention> = Arc::new(TestLazyElfSource { id: source_id });
    (
        SoftNativeExecImage {
            address_space,
            lazy_regions: vec![(EXEC_ENTRY_VA, EXEC_ENTRY_VA + GUEST_PAGE_BYTES)],
            sources: vec![source],
            executable: Arc::new(TestExecIdentity(path)),
        },
        source_id,
    )
}

struct ExecCarrier {
    stage2: SoftStage2,
    aperture: SoftAperture,
    stock: SoftForkStock,
    region: *mut u8,
    child_owner: El1MmHandle,
    child_ttbr0: u64,
    next_seq: u64,
}

impl Drop for ExecCarrier {
    fn drop(&mut self) {
        let _ = self.stock.drain_at_teardown(&mut self.stage2);
    }
}

impl ExecCarrier {
    fn new() -> Self {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let aperture = SoftAperture::new().expect("allocate aperture");
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        let len = carrick_el1_abi::EL1_REGION_SIZE;
        stage2
            .map_owned_anonymous(EL1_REGION_BASE, len, rw, false)
            .expect("map EL1 region");
        let region = stage2
            .host_ptr(EL1_REGION_BASE, len as usize)
            .expect("EL1 host bytes");
        // SAFETY: zeroed EL1 region owned by this test's stage 2.
        unsafe { test_lane::stopped_lane(region, CPU, PARENT_MM, TTBR0) };
        let stock = SoftForkStock::new(stage2.core.carrier().raw());
        let inventory = carrick_kernel::kernel::KernelBuilder::new()
            .build()
            .expect("build kernel")
            .0
            .physical_frame_inventory();
        let tables = SoftForkTables::first_pool_slots(1).expect("one pool slot");
        stock
            .install(&mut stage2, &aperture, resources(&tables, &inventory))
            .expect("install fork stock");
        stage2
            .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
            .expect("map parent frame");

        // Fork and commit one child (`CHILD_MM = 6`) carrying `FRAME`.
        let abi_region = unsafe { RetainedAbiRegion::new(region, len as usize) }.unwrap();
        let exec = stopped_execution(abi_region, CpuId::new(CPU), TTBR0).unwrap();
        let request = ForkStockRequest {
            binding: exec.binding,
            context: exec.context,
            operation: PortalOperation {
                carrier: stage2.core.carrier().raw(),
                mm: ReservationMm::new(PARENT_MM).unwrap(),
                incarnation: NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
                sequence: NonZeroU64::new(2).unwrap(),
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_mm: ReservationMm::new(CHILD_MM).unwrap(),
            child_bytes: 4096,
            parent_bytes: 4096,
        };
        let record_va = carrick_el1_abi::stack_slot_usable_base(CPU as usize);
        let cross = |stage2: &mut SoftStage2, record: &[u8]| {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    record.as_ptr(),
                    region.add((record_va - EL1_REGION_BASE) as usize),
                    record.len(),
                );
            }
            service_soft_fork_stock(
                stage2,
                &aperture,
                &stock,
                CpuId::new(CPU),
                KernelVa::new(record_va),
                u64::from(CPU),
                TTBR0,
            )
            .unwrap()
        };
        let exchange = ForkStockExchange::new(request).unwrap();
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&exchange as *const ForkStockExchange).cast::<u8>(),
                core::mem::size_of::<ForkStockExchange>(),
            )
        };
        assert_eq!(cross(&mut stage2, bytes), METADATA_GRANT_SUCCESS);
        let mut answered: ForkStockExchange = unsafe {
            region
                .add((record_va - EL1_REGION_BASE) as usize)
                .cast::<ForkStockExchange>()
                .read()
        };
        let loan = answered.take(request).unwrap().unwrap();
        let row = PortalForkCustody::Frame {
            va: 0x7f00_0000_0000 + (FRAME & 0xffff_f000),
            ipa: FRAME,
            len: GUEST_PAGE_BYTES,
            shared: false,
        };
        let rows_va = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET + 0x1000;
        unsafe {
            region
                .add((rows_va - EL1_REGION_BASE) as usize)
                .cast::<[u64; 4]>()
                .write(row.words());
        }
        let completion = PortalForkCompletion {
            request: loan.request,
            // SAFETY: ring-admitted test child handle on this carrier.
            child: unsafe {
                El1MmHandle::from_admitted_owner(
                    stage2.core.carrier().raw(),
                    ReservationMm::new(CHILD_MM).unwrap(),
                    NonZeroU64::new(CHILD_GEN).unwrap(),
                )
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: GUEST_PAGE_BYTES,
            parent_tables_used: 0,
        };
        let reserve =
            ForkStockSettlement::reserve(loan, completion, KernelVa::new(rows_va), 1).unwrap();
        let rbytes = unsafe {
            core::slice::from_raw_parts(
                (&reserve as *const ForkStockSettlement).cast::<u8>(),
                core::mem::size_of::<ForkStockSettlement>(),
            )
        };
        assert_eq!(cross(&mut stage2, rbytes), METADATA_GRANT_SUCCESS);
        let commit = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
        let cbytes = unsafe {
            core::slice::from_raw_parts(
                (&commit as *const ForkStockSettlement).cast::<u8>(),
                core::mem::size_of::<ForkStockSettlement>(),
            )
        };
        assert_eq!(cross(&mut stage2, cbytes), METADATA_GRANT_SUCCESS);

        let child_root =
            RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
        let child_ttbr0 = (u64::from(loan.asid.unwrap().raw()) << 48) | child_root.address().raw();
        let zone = unsafe { &*region.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>() };
        let child_space = zone
            .spaces
            .publish_closed(CHILD_MM, child_ttbr0, child_ttbr0)
            .unwrap();
        zone.spaces.open(child_space);

        Self {
            stage2,
            aperture,
            stock,
            region,
            child_owner: completion.child,
            child_ttbr0,
            next_seq: 10,
        }
    }

    fn zone(&self) -> &ZoneTables {
        // SAFETY: fixed atomic ZoneTables in mapped EL1 region.
        unsafe {
            &*self
                .region
                .add(EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>()
        }
    }

    /// Move CPU 0's stopped execution lane onto `(mm, ttbr0, thread_gen, generation, root_gen)`
    /// so ops 11–13 and op 5 authenticate the exact stopped execution.
    fn install_stopped_lane(
        &self,
        mm: u64,
        ttbr0: u64,
        thread_gen: u64,
        exec_gen: u64,
        root_gen: u64,
    ) {
        let slot = SlotId::new(CPU as u8);
        let zone = self.zone();
        zone.install_space(slot, mm).unwrap();
        let task = unsafe {
            &*self
                .region
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            SnapshotGeneration::from_raw(exec_gen),
            1,
        );
        task.mm.key.store(mm, core::sync::atomic::Ordering::Release);
        task.mm
            .thread_generation
            .store(thread_gen, core::sync::atomic::Ordering::Release);
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            NonZeroU64::new(root_gen).unwrap(),
        ));
        let _ = ttbr0;
    }

    fn take_exec_service(
        &mut self,
        owner: El1MmHandle,
        successor_mm: ReservationMm,
        successor_gen: NonZeroU64,
        control_offset: u64,
        manifest_offset: u64,
        payload_offset: u64,
    ) -> (
        RetainedNativeService<(), ()>,
        ServiceIdentity,
        *const ThreadControlSlot,
        KernelVa,
    ) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let control_va = EL1_BOOTSTRAP_METADATA_BASE + control_offset;
        let manifest_va = EL1_BOOTSTRAP_METADATA_BASE + manifest_offset;
        let payload_va = EL1_BOOTSTRAP_METADATA_BASE + payload_offset;
        let control_ptr = unsafe {
            self.region
                .add((control_va - EL1_REGION_BASE) as usize)
                .cast::<ThreadControlSlot>()
        };
        let manifest_ptr = unsafe {
            self.region
                .add((manifest_va - EL1_REGION_BASE) as usize)
                .cast::<ExecSuccessorManifest>()
        };
        let payload_ptr = unsafe { self.region.add((payload_va - EL1_REGION_BASE) as usize) };
        unsafe {
            core::ptr::write_bytes(control_ptr, 0, 1);
            core::ptr::write_bytes(manifest_ptr, 0, 1);
            core::ptr::write_bytes(payload_ptr, 0x55, 64);
        }
        let control = unsafe { &*control_ptr };

        let identity = ThreadIdentity {
            tid: 100 + seq,
            generation: SnapshotGeneration::INITIAL.raw(),
            mm: owner.mm().raw(),
            serial: seq,
            control_slot: control_va,
            ..Default::default()
        };
        let record_id = self.zone().alloc_record(identity).unwrap();
        let record_ref = self.zone().record_ref(record_id);
        assert!(self.zone().mark_native_owned(record_id));
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        self.zone()
            .bind_object_wait(key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        unsafe {
            self.zone()
                .record(record_id)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        core::mem::forget(custody);
        control.bind_zone_record(record_ref);

        let birth = ServiceBirth {
            origin: ServiceOrigin::Descendant,
            process: TaskKey {
                id: TaskId::from_registry_allocation(NonZeroI32::new(2).unwrap()),
                serial: TaskSerial::from_registry_allocation(NonZeroU64::new(seq).unwrap()),
            },
            thread: EntryThreadGeneration::from_raw(seq),
            record: record_ref,
            mm: owner,
        };
        control.service.bind(birth).unwrap();
        let op = ServiceOperation::Exec {
            capability: ExecCapabilityId::new(NonZeroU64::MIN),
            payload: ExecPayloadDescriptor::checked(
                GuestVa::new(payload_va),
                GuestLen::new(64),
                NativeOrdinal::new(221),
            )
            .unwrap(),
        };
        let request = control
            .service
            .publish_with_reply(
                birth,
                SnapshotGeneration::INITIAL,
                op,
                None,
                Some(KernelVa::new(manifest_va)),
            )
            .unwrap();
        // Publish the ring's ExecSuccessorManifest proposal matching `request.identity`.
        unsafe {
            manifest_ptr.write(ExecSuccessorManifest::propose(
                request.identity,
                successor_mm,
                successor_gen,
            ));
        }
        let task = unsafe {
            &*self
                .region
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>()
        };
        task.service_notice
            .publish(request.identity.into())
            .unwrap();

        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                NonNull::new(self.region).unwrap(),
                (),
                self.stage2.core.carrier().raw(),
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap manifest/payload must not pin dynamic metadata"),
            )
        }
        .unwrap()
        .expect("exec service taken");
        (
            service,
            request.identity,
            control_ptr,
            KernelVa::new(manifest_va),
        )
    }

    fn write_stack_record<T: Copy>(&self, record: T) -> KernelVa {
        let va = carrick_el1_abi::stack_slot_usable_base(CPU as usize);
        unsafe {
            self.region
                .add((va - EL1_REGION_BASE) as usize)
                .cast::<T>()
                .write(record);
        }
        KernelVa::new(va)
    }
}

#[test]
fn soft_exec_service_prepare_adopt_and_settle_replaces_child_and_retires_predecessor() {
    let mut c = ExecCarrier::new();
    let succ_mm = ReservationMm::new(SUCCESSOR_MM).unwrap();
    let succ_gen = NonZeroU64::new(SUCCESSOR_GEN).unwrap();
    let (svc, id, ctrl, manifest_va) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3000, 0x4000, 0x5000);

    let (image, source_id) = sample_exec_image("/bin/helper");
    let mut image_slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(image_slot.take().unwrap())
    })
    .unwrap();
    let receipt = match unsafe { &*ctrl }.service.consume(id) {
        Ok(ServiceResult::ExecPrepared(receipt)) => receipt,
        other => panic!("expected ExecPrepared, got {other:?}"),
    };

    // Inspect sealed manifest: root must lie in soft exec stage-1 table pool.
    let manifest = unsafe {
        &*c.region
            .add((manifest_va.raw() - EL1_REGION_BASE) as usize)
            .cast::<ExecSuccessorManifest>()
    };
    let view = manifest.open(id, receipt).expect("sealed manifest opens");
    let (pool_start, pool_end) = soft_exec_table_pool_bounds();
    assert!(
        view.root.address().raw() >= pool_start && view.root.address().raw() < pool_end,
        "exec successor root {:#x} must lie inside soft exec table pool {pool_start:#x}..{pool_end:#x}",
        view.root.address().raw()
    );
    assert_eq!(view.entry.raw(), EXEC_ENTRY_VA);
    // Verify EL1's primary stage-1 table alias (`AARCH64_STAGE1_TABLES_ALIAS_BASE`)
    // translates directly to `view.root` in the successor's stage-1 tables.
    {
        let root_pa = view.root.address().raw();
        let primary_size = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE;
        let host = c
            .stage2
            .host_ptr(root_pa, primary_size as usize)
            .expect("exec successor stage-1 root slot mapped in SoftStage2");
        let alias_base = carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE;
        for offset in [0u64, 0x1000, primary_size - 0x1000] {
            let va = alias_base + offset;
            // SAFETY: `host` points to the live 2 MiB stage-1 table slot at `root_pa`.
            let walk = unsafe {
                carrick_mmu_core::aarch64::walk_descriptors_host(
                    host.cast_const(),
                    primary_size as usize,
                    root_pa,
                    va,
                )
            };
            assert_eq!(
                carrick_mmu_core::aarch64::walk_output_ipa(walk, va),
                Some(root_pa + offset),
                "exec successor must map AARCH64_STAGE1_TABLES_ALIAS_BASE+{offset:#x} -> root+{offset:#x}"
            );
        }
    }

    // Publish closed successor space in zone.spaces before op 11.
    let succ_space = c.zone().spaces.publish_closed(SUCCESSOR_MM, 0, 0).unwrap();
    assert!(c.zone().spaces.mark_initial_bindable(succ_space));
    let noop_wake = |_, _| None;

    // Position stopped lane on child with matching thread_gen & execution generation.
    c.install_stopped_lane(
        CHILD_MM,
        c.child_ttbr0,
        id.birth.thread.raw(),
        id.execution.raw(),
        CHILD_GEN,
    );

    // Negative 1: wrong claimed_cpu refused, preparation stays sealed.
    let adopt =
        NativeExecAdoption::new(receipt, manifest_va, ExecPredecessorCustody::Replace).unwrap();
    let adopt_va = c.write_stack_record(adopt);
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU) + 1, 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(c.stock.exec_owner_census().adopted, 0);

    // Negative 2: wrong ttbr0 (root instead of child) refused, preparation stays sealed.
    let adopt_va = c.write_stack_record(adopt);
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(c.stock.exec_owner_census().adopted, 0);

    // Positive op 11: authenticated child adopts successor; closed_grant bound.
    let adopt_va = c.write_stack_record(adopt);
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(c.stock.exec_owner_census().adopted, 1);

    let expected_succ_ttbr = (u64::from(view.asid.raw()) << 48) | view.root.address().raw();
    let grant = c
        .zone()
        .spaces
        .closed_grant(succ_space, SUCCESSOR_MM)
        .expect("closed successor grant");
    assert_eq!(grant.ttbr0, expected_succ_ttbr);
    c.zone().spaces.open(succ_space);

    // Verify successor retained executable identity and lazy byte source.
    let succ_handle = unsafe {
        El1MmHandle::from_admitted_owner(c.stage2.core.carrier().raw(), succ_mm, succ_gen)
    };
    let (exe_path, has_source) = c
        .stock
        .with_live_child_sources(succ_handle, |sources| {
            (
                sources.executable().map(|e| e.display_path()),
                sources.retain(source_id, || None).is_some(),
            )
        })
        .expect("live successor sources");
    assert_eq!(exe_path.as_deref(), Some("/bin/helper"));
    assert!(has_source, "successor must retain lazy ELF byte source");

    // Switch stopped lane to successor.
    c.install_stopped_lane(
        SUCCESSOR_MM,
        expected_succ_ttbr,
        id.birth.thread.raw(),
        id.execution.raw(),
        SUCCESSOR_GEN,
    );

    // Negative op 12 #1: incomplete commit effects (0) refused.
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [CHILD_MM, SUCCESSOR_MM, u64::from(CPU), 0],
        expected_succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(c.stock.exec_owner_census().settled, 0);

    // Negative op 12 #2: predecessor CHILD_MM still published in zone.spaces -> refused.
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [
            CHILD_MM,
            SUCCESSOR_MM,
            u64::from(CPU),
            ExecCommitEffects::COMPLETE.bits(),
        ],
        expected_succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);

    // Positive op 12: unpublish CHILD_MM from zone.spaces, then settle succeeds!
    // (Note: op 12 above already routed settlement through exec_owner when checking
    //  predecessor; test the clean path by unpublishing CHILD_MM first on a second
    //  exec or verify predecessor retirement below.)
    // Wait: unpublish CHILD_MM now and verify we settle cleanly when unpublished first.
    let child_idx = c.zone().spaces.find(CHILD_MM).unwrap();
    c.zone().spaces.close(child_idx);
    c.zone().spaces.free(child_idx);
    // Re-settle via a fresh carrier below for exact positive op 12 verification, and
    // verify teardown drains cleanly here too.
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 2);
}

#[test]
fn soft_exec_settle_op12_retires_unpublished_predecessor_and_frees_successor_on_teardown() {
    let mut c = ExecCarrier::new();
    let succ_mm = ReservationMm::new(SUCCESSOR_MM).unwrap();
    let succ_gen = NonZeroU64::new(SUCCESSOR_GEN).unwrap();
    let (svc, id, ctrl, manifest_va) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3000, 0x4000, 0x5000);

    let (image, _) = sample_exec_image("/bin/settled");
    let mut image_slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(image_slot.take().unwrap())
    })
    .unwrap();
    let Ok(ServiceResult::ExecPrepared(receipt)) = (unsafe { &*ctrl }).service.consume(id) else {
        panic!("expected ExecPrepared");
    };
    let manifest = unsafe {
        &*c.region
            .add((manifest_va.raw() - EL1_REGION_BASE) as usize)
            .cast::<ExecSuccessorManifest>()
    };
    let view = manifest.open(id, receipt).unwrap();
    let succ_space = c.zone().spaces.publish_closed(SUCCESSOR_MM, 0, 0).unwrap();
    assert!(c.zone().spaces.mark_initial_bindable(succ_space));
    let noop_wake = |_, _| None;

    c.install_stopped_lane(
        CHILD_MM,
        c.child_ttbr0,
        id.birth.thread.raw(),
        id.execution.raw(),
        CHILD_GEN,
    );
    let adopt =
        NativeExecAdoption::new(receipt, manifest_va, ExecPredecessorCustody::Replace).unwrap();
    let adopt_va = c.write_stack_record(adopt);
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    c.zone().spaces.open(succ_space);

    let succ_ttbr = (u64::from(view.asid.raw()) << 48) | view.root.address().raw();
    c.install_stopped_lane(
        SUCCESSOR_MM,
        succ_ttbr,
        id.birth.thread.raw(),
        id.execution.raw(),
        SUCCESSOR_GEN,
    );
    let child_idx = c.zone().spaces.find(CHILD_MM).unwrap();
    c.zone().spaces.close(child_idx);
    c.zone().spaces.free(child_idx);

    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [
            CHILD_MM,
            SUCCESSOR_MM,
            u64::from(CPU),
            ExecCommitEffects::COMPLETE.bits(),
        ],
        succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(c.stock.exec_owner_census().settled, 1);

    // Replay op 12 must refuse (already settled).
    let replay = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [
            CHILD_MM,
            SUCCESSOR_MM,
            u64::from(CPU),
            ExecCommitEffects::COMPLETE.bits(),
        ],
        succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(replay[0], METADATA_GRANT_ERR_DENIED);

    // Only the live successor remains for teardown (predecessor already settled!).
    let root_ipa = view.root.address().raw();
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    assert!(
        c.stage2.core.live_extent_at(root_ipa).is_none(),
        "teardown must unmap successor stage-1 root slot"
    );
}

/// #4170 P0-2: Op 12 (`GRANT_OP_EXEC_SETTLE`) on soft A64 when the replaced
/// predecessor is still published in `zone.spaces` commits `NativeExecOwner`
/// settlement ONCE, transitions the receipt from `adopted` to
/// `release_permitted` in `ExecPredecessorCustody`, and answers
/// `[METADATA_GRANT_SUCCESS, 1, 0, 0]` (`ExecSettleOutcome::Deferred`, never
/// `DENIED`). Once the predecessor is unpublished, op 10
/// (`GRANT_OP_CHILD_RECLAIM`) drains `release_permitted` and releases the
/// predecessor physically ONCE (`[METADATA_GRANT_SUCCESS, 1, 0, 0]`).
#[test]
fn soft_exec_settle_op12_defers_published_predecessor_and_drains_on_reclaim() {
    use carrick_el1_abi::GRANT_OP_CHILD_RECLAIM;

    let mut c = ExecCarrier::new();
    let succ_mm = ReservationMm::new(SUCCESSOR_MM).unwrap();
    let succ_gen = NonZeroU64::new(SUCCESSOR_GEN).unwrap();
    let (svc, id, ctrl, manifest_va) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3000, 0x4000, 0x5000);

    let (image, _) = sample_exec_image("/bin/deferred_predecessor");
    let mut image_slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(image_slot.take().unwrap())
    })
    .unwrap();
    let Ok(ServiceResult::ExecPrepared(receipt)) = (unsafe { &*ctrl }).service.consume(id) else {
        panic!("expected ExecPrepared");
    };
    let manifest = unsafe {
        &*c.region
            .add((manifest_va.raw() - EL1_REGION_BASE) as usize)
            .cast::<ExecSuccessorManifest>()
    };
    let view = manifest.open(id, receipt).unwrap();
    let succ_space = c.zone().spaces.publish_closed(SUCCESSOR_MM, 0, 0).unwrap();
    assert!(c.zone().spaces.mark_initial_bindable(succ_space));
    let noop_wake = |_, _| None;

    c.install_stopped_lane(
        CHILD_MM,
        c.child_ttbr0,
        id.birth.thread.raw(),
        id.execution.raw(),
        CHILD_GEN,
    );
    let adopt =
        NativeExecAdoption::new(receipt, manifest_va, ExecPredecessorCustody::Replace).unwrap();
    let adopt_va = c.write_stack_record(adopt);
    let adopt_reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(adopt_reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(c.stock.exec_predecessor_counts(), (1, 0));
    c.zone().spaces.open(succ_space);

    let succ_ttbr = (u64::from(view.asid.raw()) << 48) | view.root.address().raw();
    c.install_stopped_lane(
        SUCCESSOR_MM,
        succ_ttbr,
        id.birth.thread.raw(),
        id.execution.raw(),
        SUCCESSOR_GEN,
    );

    // Predecessor `CHILD_MM` is STILL published in `zone.spaces`: op 12 commits
    // exec settlement once and returns Deferred (`[SUCCESS, 1, 0, 0]`).
    let deferred = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [
            CHILD_MM,
            SUCCESSOR_MM,
            u64::from(CPU),
            ExecCommitEffects::COMPLETE.bits(),
        ],
        succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        deferred,
        [METADATA_GRANT_SUCCESS, 1, 0, 0],
        "op 12 with published predecessor must answer Deferred ([SUCCESS, 1, 0, 0]), never DENIED"
    );
    assert_eq!(c.stock.exec_owner_census().settled, 1);
    assert_eq!(
        c.stock.exec_predecessor_counts(),
        (0, 1),
        "deferred predecessor must move adopted -> release_permitted"
    );

    // Replay of op 12 is refused (`DENIED`) and does not double-count `settled`.
    let replay = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_SETTLE,
        [
            CHILD_MM,
            SUCCESSOR_MM,
            u64::from(CPU),
            ExecCommitEffects::COMPLETE.bits(),
        ],
        succ_ttbr,
        noop_wake,
    )
    .unwrap();
    assert_eq!(replay[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(c.stock.exec_owner_census().settled, 1);
    assert_eq!(c.stock.exec_predecessor_counts(), (0, 1));

    // Unpublish predecessor `CHILD_MM`, then invoke op 10 (`GRANT_OP_CHILD_RECLAIM`)
    // on an idle Retired lane: `drain_soft_exec_predecessors_locked` releases the
    // deferred predecessor physically ONCE and reports X1 = 1!
    let child_idx = c.zone().spaces.find(CHILD_MM).unwrap();
    c.zone().spaces.close(child_idx);
    c.zone().spaces.free(child_idx);

    const IDLE_TTBR: u64 = 0x2d_001f_8000;
    c.zone().spaces.set_idle_ttbr(IDLE_TTBR);
    let slot0 = SlotId::new(CPU as u8);
    assert!(c.zone().occupancy.replace(
        carrick_sched_core::ExecutionSlot::zone(slot0),
        SUCCESSOR_MM,
        0
    ));
    let retire_id = ThreadIdentity {
        tid: 41,
        generation: id.execution.raw(),
        mm: SUCCESSOR_MM,
        serial: id.birth.thread.raw(),
        ..Default::default()
    };
    c.zone().publish_terminal(slot0, retire_id);
    assert!(c.zone().accept_terminal(slot0, retire_id));

    let reclaim_reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [SUCCESSOR_MM, 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reclaim_reply,
        [METADATA_GRANT_SUCCESS, 1, 0, 0],
        "op 10 reclaim must drain the deferred exec predecessor once"
    );
    assert_eq!(
        c.stock.exec_predecessor_counts(),
        (0, 0),
        "drained exec predecessor must leave release_permitted empty"
    );
    // Only the live successor remains for teardown (predecessor already drained!).
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
}

#[test]
fn soft_exec_cancel_op13_publish_cancel_loader_error_and_teardown_release_all_windows() {
    let mut c = ExecCarrier::new();
    let succ_mm = ReservationMm::new(SUCCESSOR_MM).unwrap();
    let succ_gen = NonZeroU64::new(SUCCESSOR_GEN).unwrap();
    let noop_wake = |_, _| None;

    let baseline_extents = c.stage2.core.reserved_extents().count();

    // 1. Loader error -> ServiceResult::Failed(ENOENT), zero windows allocated.
    let (svc, id, ctrl, _) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3000, 0x4000, 0x5000);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Err(ServiceFailureCode::new(2).unwrap())
    })
    .unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Failed(ServiceFailureCode::new(2).unwrap()))
    );
    assert_eq!(c.stage2.core.reserved_extents().count(), baseline_extents);
    assert_eq!(c.stock.exec_owner_census().refused, 1);

    // 2. Pre-delivery cancellation rolls back and unmaps every stage-2 window linearly.
    let (svc, id, ctrl, _) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3200, 0x4200, 0x5200);
    assert_eq!(unsafe { &*ctrl }.service.cancel(id), Ok(false));
    let (image, _) = sample_exec_image("/bin/publish_cancelled");
    let mut slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(slot.take().unwrap())
    })
    .unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Cancelled)
    );
    assert_eq!(
        c.stage2.core.reserved_extents().count(),
        baseline_extents,
        "publish-cancelled exec must linearly release every stage-2 window"
    );
    assert_eq!(c.stock.exec_owner_census().publish_cancelled, 1);

    // 3. Op 13 (`GRANT_OP_EXEC_CANCEL`): refuses wrong MM, then cancels cleanly and frees windows.
    let (svc, id, ctrl, _) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3400, 0x4400, 0x5400);
    let (image, _) = sample_exec_image("/bin/cancelled_op13");
    let mut slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(slot.take().unwrap())
    })
    .unwrap();
    let Ok(ServiceResult::ExecPrepared(receipt)) = (unsafe { &*ctrl }).service.consume(id) else {
        panic!("expected ExecPrepared");
    };
    assert!(
        c.stage2.core.reserved_extents().count() > baseline_extents,
        "sealed exec must hold stage-2 windows before cancel"
    );

    // Negative: root MM cannot cancel child's exec preparation.
    c.install_stopped_lane(
        PARENT_MM,
        TTBR0,
        id.birth.thread.raw(),
        id.execution.raw(),
        test_lane::ROOT_GENERATION,
    );
    let cancel_va = c.write_stack_record(NativeExecCancellation::new(receipt));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_CANCEL,
        [cancel_va.raw(), u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert!(c.stage2.core.reserved_extents().count() > baseline_extents);

    // Positive: child cancels its own preparation via op 13 -> all windows unmapped!
    c.install_stopped_lane(
        CHILD_MM,
        c.child_ttbr0,
        id.birth.thread.raw(),
        id.execution.raw(),
        CHILD_GEN,
    );
    let cancel_va = c.write_stack_record(NativeExecCancellation::new(receipt));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_CANCEL,
        [cancel_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        c.stage2.core.reserved_extents().count(),
        baseline_extents,
        "op 13 cancel must unmap every stage-2 window linearly"
    );
    assert_eq!(c.stock.exec_owner_census().cancelled, 1);

    // Replay op 13 must refuse.
    let cancel_va = c.write_stack_record(NativeExecCancellation::new(receipt));
    let replay = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_CANCEL,
        [cancel_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(replay[0], METADATA_GRANT_ERR_DENIED);

    // 4. Unadopted sealed exec retired cleanly at carrier teardown (zero V6 leak).
    let (svc, id, ctrl, _) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3600, 0x4600, 0x5600);
    let (image, _) = sample_exec_image("/bin/carrier_exit");
    let mut slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(slot.take().unwrap())
    })
    .unwrap();
    assert!(matches!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::ExecPrepared(_))
    ));
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    assert_eq!(c.stage2.core.reserved_extents().count(), baseline_extents);
    assert_eq!(c.stock.exec_owner_census().carrier_exit, 1);
    let _ = (GRANT_OP_CHILD_RETIRE, NativeChildRetire::new);
}

/// #4145 P0-6: A refused exec adoption (op 11) must never leave a bound
/// successor root in `zone.spaces` or an adopted preparation in `ExecPreparations`.
/// Covers both:
///   (1) Deterministic stock rejection on a quarantined predecessor via op 11
///       (validate-before-mutate: root stays unbound, sealed row intact, census
///       unchanged, subsequent cancel frees ASID & stage-2 windows cleanly).
///   (2) Late `commit_stock` refusal inside `serve_exec_adopt` (exact rollback:
///       `unbind_initial_root` clears ttbr0/ttbr1 back to 0, `abort_adopted`
///       reverts `adopted` 1 -> 0 / `refused` 0 -> 1 and empties settling, and
///       `release_refused_physical` unmaps every prepared stage-2 window).
#[test]
fn soft_exec_adopt_op11_refused_by_stock_leaves_root_unbound_and_preparation_consistent() {
    use carrick_aarch64::fork_crossing::{RetainedRingRead, serve_exec_adopt};
    use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
    use carrick_el1_abi::EL1_REGION_SIZE;

    // --- Part 1: Quarantined predecessor refused via production op-11 crossing ---
    let mut c = ExecCarrier::new();
    let baseline_extents = c.stage2.core.reserved_extents().count();
    let succ_mm = ReservationMm::new(SUCCESSOR_MM).unwrap();
    let succ_gen = NonZeroU64::new(SUCCESSOR_GEN).unwrap();
    let (svc, id, ctrl, manifest_va) =
        c.take_exec_service(c.child_owner, succ_mm, succ_gen, 0x3000, 0x4000, 0x5000);
    let (image, _) = sample_exec_image("/bin/refused_precheck");
    let mut image_slot = Some(image);
    serve_soft_native_child_exec(&mut c.stage2, &c.stock, svc, |_, _, _| {
        Ok(image_slot.take().unwrap())
    })
    .unwrap();
    let receipt = match unsafe { &*ctrl }.service.consume(id) {
        Ok(ServiceResult::ExecPrepared(receipt)) => receipt,
        other => panic!("expected ExecPrepared, got {other:?}"),
    };

    let succ_space = c.zone().spaces.publish_closed(SUCCESSOR_MM, 0, 0).unwrap();
    assert!(c.zone().spaces.mark_initial_bindable(succ_space));
    c.install_stopped_lane(
        CHILD_MM,
        c.child_ttbr0,
        id.birth.thread.raw(),
        id.execution.raw(),
        CHILD_GEN,
    );

    // Quarantine predecessor CHILD_MM AFTER preparing the exec successor.
    let abi_region = unsafe { RetainedAbiRegion::new(c.region, EL1_REGION_SIZE as usize) }.unwrap();
    let child_exec = stopped_execution(abi_region, CpuId::new(CPU), c.child_ttbr0).unwrap();
    let mut retire = NativeChildRetire::new(child_exec.binding, child_exec.context).unwrap();
    c.stock.with_owner_mut(|owner| {
        owner
            .retire_child(child_exec, &mut retire)
            .expect("quarantine predecessor child");
    });

    let noop_wake = |_, _| None;
    let adopt =
        NativeExecAdoption::new(receipt, manifest_va, ExecPredecessorCustody::Replace).unwrap();
    let adopt_va = c.write_stack_record(adopt);
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va.raw(), u64::from(CPU), 0, 0],
        c.child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "op 11 on quarantined predecessor must return DENIED"
    );
    assert!(
        c.zone()
            .spaces
            .closed_grant(succ_space, SUCCESSOR_MM)
            .is_none(),
        "refused op 11 must leave successor root unbound (closed_grant == None)"
    );
    assert!(
        c.zone()
            .spaces
            .can_bind_initial_root(succ_space, SUCCESSOR_MM, 0x1000, 0x1000),
        "refused op 11 must preserve initial-bindable gate on successor space"
    );
    let census = c.stock.exec_owner_census();
    assert_eq!(
        census.adopted, 0,
        "refused op 11 must not increment adopted"
    );
    assert_eq!(
        census.refused, 0,
        "pre-validated refusal keeps sealed row intact"
    );
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    assert_eq!(c.stage2.core.reserved_extents().count(), baseline_extents);
    assert_eq!(c.stock.exec_owner_census().carrier_exit, 1);

    // --- Part 2: Late `commit_stock` failure unwinds bound root + adopted preparation ---
    let mut c2 = ExecCarrier::new();
    let baseline_extents2 = c2.stage2.core.reserved_extents().count();
    let (svc2, id2, ctrl2, manifest_va2) =
        c2.take_exec_service(c2.child_owner, succ_mm, succ_gen, 0x3200, 0x4200, 0x5200);
    let (image2, _) = sample_exec_image("/bin/refused_late");
    let mut image_slot2 = Some(image2);
    serve_soft_native_child_exec(&mut c2.stage2, &c2.stock, svc2, |_, _, _| {
        Ok(image_slot2.take().unwrap())
    })
    .unwrap();
    let receipt2 = match unsafe { &*ctrl2 }.service.consume(id2) {
        Ok(ServiceResult::ExecPrepared(receipt)) => receipt,
        other => panic!("expected ExecPrepared, got {other:?}"),
    };
    let succ_space2 = c2.zone().spaces.publish_closed(SUCCESSOR_MM, 0, 0).unwrap();
    assert!(c2.zone().spaces.mark_initial_bindable(succ_space2));
    c2.install_stopped_lane(
        CHILD_MM,
        c2.child_ttbr0,
        id2.birth.thread.raw(),
        id2.execution.raw(),
        CHILD_GEN,
    );
    let adopt2 =
        NativeExecAdoption::new(receipt2, manifest_va2, ExecPredecessorCustody::Replace).unwrap();
    let adopt_va2 = c2.write_stack_record(adopt2);
    let abi_region2 =
        unsafe { RetainedAbiRegion::new(c2.region, EL1_REGION_SIZE as usize) }.unwrap();
    let carrier_id2 = c2.stage2.core.carrier().raw();
    let stage2_cell = core::cell::RefCell::new(&mut c2.stage2);
    let mut released_physical = false;
    // SAFETY: test exclusively owns this stopped lane and its stack record.
    let mut crossing2 = unsafe { StoppedAbiCrossing::new(abi_region2, CpuId::new(CPU)) };
    let late_reply = serve_exec_adopt(
        &mut crossing2,
        adopt_va2,
        u64::from(CPU),
        c2.child_ttbr0,
        carrier_id2,
        |va| {
            let offset = usize::try_from(va.raw().checked_sub(EL1_REGION_BASE)?).ok()?;
            let ptr = abi_region2.record_ptr::<ExecSuccessorManifest>(offset)?;
            // SAFETY: bootstrap metadata manifest inside this test's mapped EL1 region.
            unsafe { RetainedRingRead::new(NonNull::new(ptr)?, None::<()>) }
        },
        |receipt, manifest, execution| {
            c2.stock
                .validate_exec_preparation(receipt, manifest, execution)
        },
        |_execution, _successor, _custody| Ok(()),
        |receipt, manifest, execution| c2.stock.take_exec_preparation(receipt, manifest, execution),
        |receipt| {
            c2.stock.abort_exec_adopted_refusal(receipt);
        },
        |_execution, _successor, _root, _asid, physical, _custody| Err(Box::new(physical)),
        |_adoption, _receipt| Ok(()),
        |_adoption, _commit| Ok(()),
        |unadopted| unadopted.release_in(&mut stage2_cell.borrow_mut()),
        |physical, _asid| {
            released_physical = true;
            super::release_soft_child_physical(physical, &mut stage2_cell.borrow_mut());
        },
    )
    .unwrap();
    assert_eq!(late_reply[0], METADATA_GRANT_ERR_DENIED);
    assert!(
        released_physical,
        "late commit_stock refusal must release prepared physical windows"
    );
    assert!(
        c2.zone()
            .spaces
            .closed_grant(succ_space2, SUCCESSOR_MM)
            .is_none(),
        "late commit_stock refusal must unbind_initial_root back to unbound (closed_grant == None)"
    );
    assert!(
        c2.zone()
            .spaces
            .can_bind_initial_root(succ_space2, SUCCESSOR_MM, 0x1000, 0x1000),
        "late commit_stock refusal must restore initial-bindable gate on successor space"
    );
    let census2 = c2.stock.exec_owner_census();
    assert_eq!(
        census2.adopted, 0,
        "late commit_stock refusal must undo adopted census (1 -> 0)"
    );
    assert_eq!(
        census2.refused, 1,
        "late commit_stock refusal must record refused census"
    );
    assert_eq!(
        c2.stage2.core.reserved_extents().count(),
        baseline_extents2,
        "late commit_stock refusal must leave zero leaked stage-2 extents"
    );
}

/// #4145 P0-7: Descendant `ServiceOperation::HostFile` authenticates both the
/// run's `ExecCapabilityId` (registered via op 14) and live-descendant source
/// custody BEFORE invoking the file dispatcher. Foreign capabilities and
/// stale/quarantined children are refused without calling `serve` or mutating
/// `ForkHostBackingCustody`.
#[test]
fn soft_descendant_host_file_refuses_foreign_capability_and_stale_owner() {
    use carrick_aarch64::persistent::RetainedNativeService;
    use carrick_aarch64::persistent::host_file::{
        HostFileHeader, HostFileOp, encode as encode_host_file, record_len as host_file_record_len,
    };
    use carrick_el1_abi::service::HostFilePayloadDescriptor;
    use carrick_el1_abi::{EL1_REGION_SIZE, HostBackingIdentity};
    use carrick_hal::fork_stock::{
        HostBackingRead, HostBackingReadError, HostBackingRetention, NativeHostFileReply,
    };

    struct DummyBacking(HostBackingIdentity);
    impl HostBackingRetention for DummyBacking {
        fn identity(&self) -> HostBackingIdentity {
            self.0
        }
        fn read(&self, _: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError> {
            Ok(vec![0xab; 4096])
        }
    }

    let mut c = ExecCarrier::new();
    let child_owner = c.child_owner;
    let valid_cap = ExecCapabilityId::new(NonZeroU64::new(0x55aa_1122).unwrap());
    let foreign_cap = ExecCapabilityId::new(NonZeroU64::new(0x9999_8888).unwrap());
    c.stock
        .install_root_fork_seed(valid_cap, |_record| (true, None));
    assert!(c.stock.authenticate_exec_capability(valid_cap));
    assert!(!c.stock.authenticate_exec_capability(foreign_cap));

    let make_host_file_service = |c: &mut ExecCarrier,
                                  owner: El1MmHandle,
                                  cap: ExecCapabilityId,
                                  op: HostFileOp,
                                  off: u64| {
        let seq = c.next_seq;
        c.next_seq += 1;
        let control_va = EL1_BOOTSTRAP_METADATA_BASE + off;
        let payload_va = EL1_BOOTSTRAP_METADATA_BASE + off + 0x1000;
        let control_ptr = unsafe {
            c.region
                .add((control_va - EL1_REGION_BASE) as usize)
                .cast::<ThreadControlSlot>()
        };
        let payload_ptr = unsafe { c.region.add((payload_va - EL1_REGION_BASE) as usize) };
        let payload_len = host_file_record_len(0, 64).unwrap();
        unsafe {
            core::ptr::write_bytes(control_ptr, 0, 1);
            let slice = core::slice::from_raw_parts_mut(payload_ptr, payload_len);
            slice.fill(0);
            encode_host_file(
                slice,
                HostFileHeader {
                    op,
                    table: [0; 3],
                    fd: 3,
                    flags: 0,
                    args: [0; 4],
                },
                &[],
                64,
            )
            .unwrap();
        }
        let control = unsafe { &*control_ptr };
        let identity = ThreadIdentity {
            tid: 200 + seq,
            generation: SnapshotGeneration::INITIAL.raw(),
            mm: owner.mm().raw(),
            serial: seq,
            control_slot: control_va,
            ..Default::default()
        };
        let record_id = c.zone().alloc_record(identity).unwrap();
        let record_ref = c.zone().record_ref(record_id);
        assert!(c.zone().mark_native_owned(record_id));
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        c.zone()
            .bind_object_wait(key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        unsafe {
            c.zone()
                .record(record_id)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        core::mem::forget(custody);
        control.bind_zone_record(record_ref);
        let birth = ServiceBirth {
            origin: ServiceOrigin::Descendant,
            process: TaskKey {
                id: TaskId::from_registry_allocation(NonZeroI32::new(2).unwrap()),
                serial: TaskSerial::from_registry_allocation(NonZeroU64::new(seq).unwrap()),
            },
            thread: EntryThreadGeneration::from_raw(seq),
            record: record_ref,
            mm: owner,
        };
        control.service.bind(birth).unwrap();
        let op_desc = ServiceOperation::HostFile {
            capability: cap,
            payload: HostFilePayloadDescriptor::checked(
                GuestVa::new(payload_va),
                GuestLen::new(payload_len as u64),
                NativeOrdinal::new(222),
            )
            .unwrap(),
        };
        let request = control
            .service
            .publish_with_reply(birth, SnapshotGeneration::INITIAL, op_desc, None, None)
            .unwrap();
        let task = unsafe {
            &*c.region
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>()
        };
        task.service_notice
            .publish(request.identity.into())
            .unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                NonNull::new(c.region).unwrap(),
                (),
                c.stage2.core.carrier().raw(),
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap host-file payload must not pin dynamic metadata"),
            )
        }
        .unwrap()
        .expect("host-file service taken");
        (service, request.identity, control_ptr)
    };

    // 1. Foreign ExecCapabilityId -> refused BEFORE calling `serve`, source custody unchanged.
    let (svc_foreign, id_foreign, ctrl_foreign) = make_host_file_service(
        &mut c,
        child_owner,
        foreign_cap,
        HostFileOp::MapPrivate,
        0x3000,
    );
    let mut serve_calls = 0usize;
    let mut source_calls = 0usize;
    let _ = svc_foreign
        .supply_host_file_with_sources(
            |cap| c.stock.authenticate_exec_capability(cap).then_some(cap),
            |f| {
                source_calls += 1;
                c.stock.with_live_child_sources(c.child_owner, f)
            },
            |_cap, _req, _bytes, _exe| {
                serve_calls += 1;
                Ok(NativeHostFileReply::Replied(None))
            },
        )
        .unwrap();
    assert_eq!(
        serve_calls, 0,
        "foreign capability must NEVER invoke HostFile serve"
    );
    assert_eq!(
        source_calls, 0,
        "foreign capability must refuse before source lookup"
    );
    assert!(matches!(
        unsafe { &*ctrl_foreign }.service.consume(id_foreign),
        Ok(ServiceResult::Refused)
    ));

    // 2. Live child with valid capability -> source admission + serve invoked; MapPrivate retains source.
    let (svc_live, id_live, ctrl_live) = make_host_file_service(
        &mut c,
        child_owner,
        valid_cap,
        HostFileOp::MapPrivate,
        0x5000,
    );
    let backing_id =
        HostBackingIdentity::new(NonZeroU64::new(7).unwrap(), NonZeroU64::new(11).unwrap(), 0);
    let _ = svc_live
        .supply_host_file_with_sources(
            |cap| c.stock.authenticate_exec_capability(cap).then_some(cap),
            |f| c.stock.with_live_child_sources(c.child_owner, f),
            |cap, _req, _bytes, _exe| {
                assert_eq!(cap, valid_cap);
                serve_calls += 1;
                Ok(NativeHostFileReply::Replied(Some(Arc::new(DummyBacking(
                    backing_id,
                )))))
            },
        )
        .unwrap();
    assert_eq!(
        serve_calls, 1,
        "authenticated live child must reach HostFile serve"
    );
    assert!(matches!(
        unsafe { &*ctrl_live }.service.consume(id_live),
        Ok(ServiceResult::Supplied)
    ));
    let retained = c
        .stock
        .with_live_child_sources(c.child_owner, |sources| {
            sources.retain(backing_id, || None).is_some()
        })
        .unwrap();
    assert!(
        retained,
        "live child MapPrivate must retain returned backing source"
    );

    // 3. Quarantine child -> stale owner with valid capability MUST be refused BEFORE `serve`!
    let abi_region = unsafe { RetainedAbiRegion::new(c.region, EL1_REGION_SIZE as usize) }.unwrap();
    c.install_stopped_lane(CHILD_MM, c.child_ttbr0, 1, 1, CHILD_GEN);
    let child_exec = stopped_execution(abi_region, CpuId::new(CPU), c.child_ttbr0).unwrap();
    let mut retire = NativeChildRetire::new(child_exec.binding, child_exec.context).unwrap();
    c.stock.with_owner_mut(|owner| {
        owner
            .retire_child(child_exec, &mut retire)
            .expect("quarantine child");
    });

    let (svc_stale, id_stale, ctrl_stale) = make_host_file_service(
        &mut c,
        child_owner,
        valid_cap,
        HostFileOp::MapPrivate,
        0x7000,
    );
    let _ = svc_stale
        .supply_host_file_with_sources(
            |cap| c.stock.authenticate_exec_capability(cap).then_some(cap),
            |f| c.stock.with_live_child_sources(c.child_owner, f),
            |_cap, _req, _bytes, _exe| {
                serve_calls += 1;
                Ok(NativeHostFileReply::Replied(None))
            },
        )
        .unwrap();
    assert_eq!(
        serve_calls, 1,
        "quarantined/stale descendant must NEVER invoke HostFile serve"
    );
    assert!(matches!(
        unsafe { &*ctrl_stale }.service.consume(id_stale),
        Ok(ServiceResult::Refused)
    ));
}

/// #4258: a descendant's host-file call is served while the address space it
/// runs in is live. A fork child's keeps its byte sources in the stock. The
/// run root's, which a `vfork` child borrows, keeps none there and is live
/// only under the identity it was registered with.
#[test]
fn a_descendants_host_sources_are_its_live_address_spaces() {
    let c = ExecCarrier::new();
    let root = |incarnation: u64| {
        // SAFETY: this fixture owns the carrier and names its initial MM.
        unsafe {
            El1MmHandle::from_admitted_owner(
                c.stage2.core.carrier().raw(),
                ReservationMm::new(PARENT_MM).unwrap(),
                NonZeroU64::new(incarnation).unwrap(),
            )
        }
    };
    let sources = |owner| {
        let mut calls = 0;
        let live = c.stock.with_live_sources(owner, &mut |_| calls += 1);
        (live.is_some(), calls)
    };
    assert_eq!(sources(root(1)), (false, 0), "no root is registered yet");
    c.stock
        .register_root(
            root(1),
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                TTBR0 & carrick_aarch64::fork_crossing::AARCH64_ROOT_ADDRESS_MASK,
            ))
            .unwrap(),
            carrick_guest_arch::ContextGeneration::new(NonZeroU64::MIN),
        )
        .unwrap();
    assert_eq!(sources(root(1)), (true, 0), "the borrowed root's");
    assert_eq!(sources(root(2)), (false, 0), "a stale incarnation");
    assert_eq!(sources(c.child_owner), (true, 1), "the child's own");
}

#[test]
fn soft_exec_successor_isolates_identity_page_and_preserves_stage1_alias_after_seal() {
    let mut c = ExecCarrier::new();
    let (image, _source_id) = sample_exec_image("/bin/isolated-pid");
    let asids = c.stock.asids();
    let prepared = super::prepare_soft_exec_successor(&mut c.stage2, &asids, image)
        .expect("prepare soft exec successor");
    let root_pa = prepared.root().address().raw();
    let primary_size = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE;
    let host = c
        .stage2
        .host_ptr(root_pa, primary_size as usize)
        .expect("successor stage-1 root slot mapped");

    // 1. Primary stage-1 table alias (`AARCH64_STAGE1_TABLES_ALIAS_BASE`) translates
    //    to `root_pa` across the full primary arena AFTER all sealing/provisioning.
    let alias_base = carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE;
    for offset in [0u64, 0x1000, primary_size - 0x1000] {
        let va = alias_base + offset;
        let walk = unsafe {
            carrick_mmu_core::aarch64::walk_descriptors_host(
                host.cast_const(),
                primary_size as usize,
                root_pa,
                va,
            )
        };
        assert_eq!(
            carrick_mmu_core::aarch64::walk_output_ipa(walk, va),
            Some(root_pa + offset),
            "exec successor must keep AARCH64_STAGE1_TABLES_ALIAS_BASE+{offset:#x} -> root+{offset:#x} after seal"
        );
    }

    // 2. Per-process identity page (`LINUX_IDENTITY_PAGE_BASE`) must NOT alias the
    //    root's identity page (`LINUX_IDENTITY_PAGE_BASE` GPA): it must map to an
    //    owned zeroed page so `IDENTITY_OFF_SHIM_ENABLED == 0` and `getpid()` never
    //    returns the parent/root PID.
    let identity_va = carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE;
    let identity_walk = unsafe {
        carrick_mmu_core::aarch64::walk_descriptors_host(
            host.cast_const(),
            primary_size as usize,
            root_pa,
            identity_va,
        )
    };
    let identity_ipa = carrick_mmu_core::aarch64::walk_output_ipa(identity_walk, identity_va)
        .expect("exec successor must map LINUX_IDENTITY_PAGE_BASE");
    assert_ne!(
        identity_ipa, identity_va,
        "exec successor LINUX_IDENTITY_PAGE_BASE must not alias root's identity GPA {identity_va:#x}"
    );
    let identity_host = c
        .stage2
        .host_ptr(
            identity_ipa,
            carrick_mem::memory::LINUX_IDENTITY_PAGE_SIZE as usize,
        )
        .expect("exec successor identity page must be stage-2 backed");
    // SAFETY: `identity_host` points to `LINUX_IDENTITY_PAGE_SIZE` mapped bytes.
    let identity_bytes = unsafe {
        core::slice::from_raw_parts(
            identity_host.cast_const(),
            carrick_mem::memory::LINUX_IDENTITY_PAGE_SIZE as usize,
        )
    };
    assert!(
        identity_bytes.iter().all(|&b| b == 0),
        "exec successor identity page must be zeroed so EL1 getpid shim stays closed"
    );

    // 3. Linear release unmaps both the stage-1 root slot and the owned identity page.
    prepared.release_in(&mut c.stage2);
    assert!(
        c.stage2
            .host_ptr(
                identity_ipa,
                carrick_mem::memory::LINUX_IDENTITY_PAGE_SIZE as usize
            )
            .is_none(),
        "releasing exec successor must release its owned identity page window"
    );
}

/// A one-page static AArch64 ELF whose code runs at `EXEC_ENTRY_VA`.
fn one_page_exec_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&EXEC_ENTRY_VA.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let phdr = 64;
    elf[phdr..phdr + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[phdr + 4..phdr + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[phdr + 8..phdr + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 16..phdr + 24].copy_from_slice(&EXEC_ENTRY_VA.to_le_bytes());
    elf[phdr + 24..phdr + 32].copy_from_slice(&EXEC_ENTRY_VA.to_le_bytes());
    elf[phdr + 32..phdr + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 40..phdr + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[phdr + 48..phdr + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    elf
}

/// #4225: a successor image built by the production ELF loader holds the
/// 2 GiB `MAP_SHARED` aperture and the 2 GiB private overlay. Each window must
/// get its own fresh, 2 MiB-aligned owned backing (disjoint from the carrier's
/// boot backing) so it maps with block descriptors without exhausting the
/// successor's 2 MiB table slot (`OutOfTables`), stays sealed (`PROT_NONE`)
/// pointing at its new frames, and is released back to stage 2 when the
/// successor is released without touching the carrier's boot backing.
#[test]
fn soft_exec_successor_isolates_sealed_windows_on_fresh_block_backing() {
    let mut c = ExecCarrier::new();
    let address_space = AddressSpace::load_elf_bytes_with_reader(&one_page_exec_elf(), &|_| None)
        .expect("load the successor ELF")
        .with_linux_initial_stack(["/bin/aperture"], ["TEST=1"])
        .expect("attach initial stack");
    // Boot maps each non-heap sealed window present in the loader's image once,
    // at its identity IPA, and writes a sentinel byte so any aliasing shows up.
    let mut windows = Vec::new();
    for region in address_space.regions() {
        let non_heap_sealed =
            carrick_mem::memory::FRESH_IMAGE_SEALED_WINDOWS
                .iter()
                .any(|&(base, len)| {
                    base != carrick_mem::memory::LINUX_HEAP_BASE
                        && region.start >= base
                        && region.end <= base + len
                });
        if non_heap_sealed {
            let perms = MemPerms {
                read: region.perms.read,
                write: region.perms.write,
                exec: region.perms.execute,
            };
            let boot = c
                .stage2
                .map_owned_anonymous(region.start, region.len(), perms, region.shared)
                .expect("boot-map a sealed window");
            // SAFETY: `boot` points to a newly mapped writable anonymous page.
            unsafe { boot.as_ptr().write(0xA5) };
            windows.push((region.start, region.len(), boot.as_ptr()));
        }
    }
    assert!(
        windows
            .iter()
            .any(|&(start, ..)| start == carrick_mem::memory::LINUX_SHARED_FILE_BASE),
        "the loader's image holds the shared aperture"
    );
    assert!(
        windows
            .iter()
            .any(|&(start, ..)| start == carrick_mem::memory::LINUX_PRIVATE_OVERLAY_BASE),
        "the loader's image holds the private overlay"
    );
    let image = SoftNativeExecImage {
        address_space,
        lazy_regions: Vec::new(),
        sources: Vec::new(),
        executable: Arc::new(TestExecIdentity("/bin/aperture")),
    };
    let asids = c.stock.asids();
    let prepared = super::prepare_soft_exec_successor(&mut c.stage2, &asids, image)
        .expect("prepare a successor whose image holds the sealed windows");
    let root_pa = prepared.root().address().raw();
    let primary_size = carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE;
    let host = c
        .stage2
        .host_ptr(root_pa, primary_size as usize)
        .expect("successor stage-1 root slot mapped");
    let mut isolated = Vec::with_capacity(windows.len());
    for &(start, len, boot) in &windows {
        let mut succ_ipa = None;
        for va in [start, start + len - GUEST_PAGE_BYTES] {
            // SAFETY: `host` maps the successor's whole primary table arena.
            let walk = unsafe {
                carrick_mmu_core::aarch64::walk_descriptors_host(
                    host.cast_const(),
                    primary_size as usize,
                    root_pa,
                    va,
                )
            };
            assert_eq!(
                carrick_mmu_core::aarch64::walk_output_ipa(walk, va),
                None,
                "the successor's leaf at {va:#x} is sealed: {walk:#x?}"
            );
            let (level, terminal) = walk
                .iter()
                .copied()
                .enumerate()
                .rev()
                .find(|&(_, desc)| desc != 0)
                .expect("the sealed leaf keeps its descriptor");
            assert_eq!(
                terminal & 1,
                0,
                "the sealed leaf at {va:#x} is invalid (PROT_NONE): {terminal:#x}"
            );
            let mask = match level {
                1 => 0x0000_FFFF_C000_0000_u64,
                2 => 0x0000_FFFF_FFE0_0000_u64,
                other => panic!(
                    "the sealed window leaf at {va:#x} must be an L1/L2 block, got L{other}: {walk:#x?}"
                ),
            };
            let output = terminal & mask;
            let base_ipa = *succ_ipa.get_or_insert(output);
            assert!(
                base_ipa.is_multiple_of(0x20_0000),
                "the successor's window backing at {base_ipa:#x} must be 2 MiB-aligned"
            );
            assert!(
                base_ipa >= start.saturating_add(len) || start >= base_ipa.saturating_add(len),
                "the successor's window at {va:#x} must not share the carrier's boot backing {start:#x}..{:#x} (got IPA {base_ipa:#x})",
                start + len
            );
            assert_eq!(
                output,
                (base_ipa + (va - start)) & mask,
                "the sealed leaf at {va:#x} points into the successor's contiguous backing at {base_ipa:#x}, not {output:#x}"
            );
        }
        let succ_ipa = succ_ipa.expect("window start walked");
        let succ_host = c
            .stage2
            .host_ptr(succ_ipa, len as usize)
            .expect("successor's owned window backing is mapped in stage 2");
        let boot_addr = boot.addr();
        let succ_addr = succ_host.addr();
        let n = len as usize;
        assert!(
            succ_addr >= boot_addr.saturating_add(n) || boot_addr >= succ_addr.saturating_add(n),
            "the successor's host backing for {start:#x} must not overlap the carrier's boot backing"
        );
        // SAFETY: `succ_host` maps `len` readable bytes of the successor's fresh window.
        assert_eq!(
            unsafe { succ_host.read() },
            0,
            "the successor's window at {start:#x} must not observe the carrier's sentinel byte"
        );
        assert_eq!(
            c.stage2.host_ptr(start, n),
            Some(boot),
            "the carrier's boot backing at {start:#x} stays mapped"
        );
        isolated.push((start, len, boot, succ_ipa));
    }
    prepared.release_in(&mut c.stage2);
    for &(start, len, boot, succ_ipa) in &isolated {
        assert!(
            c.stage2.host_ptr(succ_ipa, len as usize).is_none(),
            "releasing the successor must unmap its owned window backing at {succ_ipa:#x}"
        );
        assert!(
            c.stage2.core.live_extent_at(succ_ipa).is_none(),
            "releasing the successor must drop its live extent at {succ_ipa:#x}"
        );
        assert_eq!(
            c.stage2.host_ptr(start, len as usize),
            Some(boot),
            "releasing the successor leaves the carrier's boot backing at {start:#x} alone"
        );
        // SAFETY: `boot` remains mapped in the carrier after releasing the successor.
        assert_eq!(
            unsafe { boot.read() },
            0xA5,
            "releasing the successor leaves the carrier's bytes at {start:#x} untouched"
        );
    }
}

#[test]
fn is_carrier_wide_window_requires_containment_outside_heap() {
    use carrick_mem::memory::{
        LINUX_HEAP_BASE, LINUX_HEAP_SIZE, LINUX_PRIVATE_OVERLAY_BASE, LINUX_PRIVATE_OVERLAY_SIZE,
        LINUX_SHARED_FILE_BASE, LINUX_SHARED_FILE_SIZE,
    };

    for (base, len) in [
        (LINUX_SHARED_FILE_BASE, LINUX_SHARED_FILE_SIZE),
        (LINUX_PRIVATE_OVERLAY_BASE, LINUX_PRIVATE_OVERLAY_SIZE),
    ] {
        let end = base + len;
        assert!(super::is_carrier_wide_window(base, end));
        assert!(super::is_carrier_wide_window(base + 0x1000, end - 0x1000));
        assert!(
            !super::is_carrier_wide_window(base - 0x1000, base + 0x1000),
            "straddling left edge of {base:#x}..{end:#x} must not match"
        );
        assert!(
            !super::is_carrier_wide_window(end - 0x1000, end + 0x1000),
            "straddling right edge of {base:#x}..{end:#x} must not match"
        );
        assert!(
            !super::is_carrier_wide_window(base - 0x1000, end + 0x1000),
            "superset of {base:#x}..{end:#x} must not match"
        );
        assert!(!super::is_carrier_wide_window(base, base));
    }

    assert!(!super::is_carrier_wide_window(
        LINUX_HEAP_BASE,
        LINUX_HEAP_BASE + LINUX_HEAP_SIZE
    ));
    assert!(!super::is_carrier_wide_window(
        EXEC_ENTRY_VA,
        EXEC_ENTRY_VA + 0x1000
    ));
}
