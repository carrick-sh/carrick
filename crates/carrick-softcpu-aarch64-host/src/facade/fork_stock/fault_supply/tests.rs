//! Witnesses for soft A64 native child fault supply (`Prepared`, `Backing`,
//! `Cow`) and root guest COW grant refill (`op 6` and forwarded EL0 faults).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::num::{NonZeroI32, NonZeroU64};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use carrick_aarch64::fork_crossing::ArmExcludedOutcome;
use carrick_aarch64::persistent::RetainedNativeService;
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_execution, test_lane};
use carrick_el1_abi::service::{
    ServiceBirth, ServiceFaultSupply, ServiceOperation, ServiceOrigin, ServiceResult,
};
use carrick_el1_abi::{
    BlockedMask, COW_GRANT_SIZE, CowSupplyAdmission, CurrentTask, EL1_BOOTSTRAP_METADATA_BASE,
    EL1_BOOTSTRAP_METADATA_OFFSET, EL1_CURRENT_TASKS_OFFSET, EL1_MM_PORTAL_OFFSET, EL1_REGION_BASE,
    EL1_ZONE_OFFSET, El1MmHandle, EntryThreadGeneration, ForkStockExchange, ForkStockRequest,
    ForkStockSettlement, GRANT_OP_COW_SUPPLY, HostBackingIdentity, METADATA_GRANT_ERR_DENIED,
    METADATA_GRANT_SUCCESS, MmPortalSlots, PortalForkCompletion, PortalForkCustody,
    PortalGrantSlot, PortalGrantWindow, PortalOperation, PortalWaitCause, ReservationGeneration,
    ReservationIncarnation, ReservationMm, ReservationProtection, ReservationRange,
    SnapshotGeneration, ThreadControlSlot, ZoneTables,
};
use carrick_guest_arch::carrier_capabilities::{
    CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
    PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
};
use carrick_guest_arch::{
    Access, CounterFrequency, CpuId, FaultCause, FaultInfo, FrameGpa, KernelVa, RootGpa, SlotId,
    UserVa,
};
use carrick_hal::MemPerms;
use carrick_hal::fork_stock::{HostBackingRead, HostBackingReadError, HostBackingRetention};
use carrick_hal::physical_grants::NativePhysicalGrants;
use carrick_mmu_core::aarch64::descriptor_txn::DescriptorOp;
use carrick_sched_core::object_wait::{ObjectWaitKey, OwnedObjectWakeEffects, OwnerEntry};
use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
use carrick_sched_core::{EditorHolder, ShortLockSpin, ThreadIdentity};

use super::super::crossing::{service_soft_fork_lifecycle_grant, service_soft_fork_stock};
use super::super::tests::resources;
use super::super::{SoftForkStock, SoftForkTables};
use super::{
    serve_soft_native_child_fault, serve_soft_native_root_cow_fault,
    try_serve_soft_root_el0_cow_fault,
};
use crate::facade::{GUEST_PAGE_BYTES, SoftAperture, SoftStage2};

const CPU: u32 = 0;
const PARENT_MM: u64 = 5;
const CHILD_MM: u64 = 6;
const TTBR0: u64 = (4 << 48) | 0x9_0000;
const FRAME: u64 = 0x4_8000_5000;
const FRAME_BYTES: [u8; 8] = 0xc3a5_9e37_0f1e_2d4b_u64.to_le_bytes();

fn noop_deliver(
    _: &ZoneTables,
    _: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>,
) {
}

struct TestFileSource {
    id: HostBackingIdentity,
    bytes: Vec<u8>,
}

impl HostBackingRetention for TestFileSource {
    fn identity(&self) -> HostBackingIdentity {
        self.id
    }

    fn read(&self, read: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError> {
        let offset =
            usize::try_from(read.identity().offset()).map_err(|_| HostBackingReadError::Stale)?;
        if offset >= self.bytes.len() {
            return Err(HostBackingReadError::Inaccessible);
        }
        let end = offset.saturating_add(read.length()).min(self.bytes.len());
        Ok(self.bytes[offset..end].to_vec())
    }
}

struct FaultCarrier {
    stage2: SoftStage2,
    aperture: SoftAperture,
    stock: SoftForkStock,
    region: *mut u8,
    child_owner: El1MmHandle,
    child_ttbr0: u64,
    next_seq: u64,
}

impl Drop for FaultCarrier {
    fn drop(&mut self) {
        let _ = self.stock.drain_at_teardown(&mut self.stage2);
    }
}

impl FaultCarrier {
    fn new(stamp_cow_grant: bool) -> Self {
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
        // SAFETY: test carrier registers its initial root MM with the exact stopped-lane generation.
        let root_owner = unsafe {
            El1MmHandle::from_admitted_owner(
                stage2.core.carrier().raw(),
                ReservationMm::new(PARENT_MM).unwrap(),
                NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
            )
        };
        let root_gpa =
            RootGpa::page_aligned(FrameGpa::new(TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK))
                .expect("aligned root GPA");
        stock
            .register_root(
                root_owner,
                root_gpa,
                carrick_guest_arch::ContextGeneration::new(
                    NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
                ),
            )
            .expect("register root MM for positive COW authentication");
        // Admit space notifications for the root MM with the exact live root
        // generation (matching ReservationRoot::admit_notifications at boot).
        let init_zone = unsafe { &*region.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>() };
        init_zone
            .space_entry(NonZeroU64::new(PARENT_MM).unwrap())
            .expect("root space published by stopped_lane")
            .admit_notifications(root_owner.incarnation(), &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("admit root space notifications");
        stage2
            .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
            .expect("map parent frame");
        stage2
            .write_gpa_bytes(FRAME, &FRAME_BYTES)
            .expect("tag parent frame");

        // Fork and commit one child carrying `FRAME`.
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
            // SAFETY: CPU 0's stack inside mapped EL1 region.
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
                    NonZeroU64::new(17).unwrap(),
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
        zone.space_entry(NonZeroU64::new(CHILD_MM).unwrap())
            .unwrap()
            .admit_notifications(completion.child.incarnation(), &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        // Bind MmPortalSlots carrier identity.
        let slots = unsafe {
            &*region
                .add(EL1_MM_PORTAL_OFFSET as usize)
                .cast::<MmPortalSlots>()
        };
        slots.bind_carrier(stage2.core.carrier().raw());
        if stamp_cow_grant {
            // SAFETY: test carrier capabilities stamp on a fresh ZoneTables.
            let caps = unsafe {
                CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                    executors: ThreadExecutors::Siblings,
                    cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                    vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                    counter_frequency: CounterFrequency::new(NonZeroU64::MIN),
                    process_fork: ProcessFork::Native,
                    exec_venue: ExecVenue::Refused,
                    signal_delivery: SignalDelivery::Full,
                    timer_delivery: TimerDelivery::Full,
                    job_control: JobControl::Served,
                    cow_supply: CowSupply::GuestGrant,
                    private_file_venue: PrivateFileVenue::OwnerGrant,
                    host_thread_birth:
                        carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
                })
            };
            assert!(unsafe {
                zone.carrier_capabilities_slot()
                    .publish_carrier_capabilities_unchecked(caps)
            });
            assert!(CowSupplyAdmission::of_zone(zone).is_some());
        }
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

    fn cow_pool(&self) -> &carrick_el1_abi::CowGrantPool {
        // SAFETY: fixed atomic CowGrantPool in mapped EL1 region.
        unsafe {
            &*self
                .region
                .add(carrick_el1_abi::EL1_COW_GRANT_POOL_OFFSET as usize)
                .cast::<carrick_el1_abi::CowGrantPool>()
        }
    }

    /// Stage one `ServiceOperation::Fault` ticket in the EL1 region for `owner`,
    /// returning the taken `RetainedNativeService`, the request identity, and
    /// pointers to the `ThreadControlSlot` and `PortalGrantSlot` reply.
    fn take_fault_service(
        &mut self,
        owner: El1MmHandle,
        selection: ServiceFaultSupply,
        reply_offset: u64,
        control_offset: u64,
    ) -> (
        RetainedNativeService<(), ()>,
        carrick_el1_abi::service::ServiceIdentity,
        *const ThreadControlSlot,
        *const PortalGrantSlot,
    ) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let control_va = EL1_BOOTSTRAP_METADATA_BASE + control_offset;
        let reply_va = EL1_BOOTSTRAP_METADATA_BASE + reply_offset;
        // SAFETY: disjoint aligned bootstrap metadata offsets inside mapped EL1 region.
        let control_ptr = unsafe {
            self.region
                .add((control_va - EL1_REGION_BASE) as usize)
                .cast::<ThreadControlSlot>()
        };
        let reply_ptr = unsafe {
            self.region
                .add((reply_va - EL1_REGION_BASE) as usize)
                .cast::<PortalGrantSlot>()
        };
        unsafe {
            core::ptr::write_bytes(control_ptr, 0, 1);
            core::ptr::write_bytes(reply_ptr, 0, 1);
        }
        let control = unsafe { &*control_ptr };
        let reply = unsafe { &*reply_ptr };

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
        // SAFETY: freshly allocated test record owned by this fixture.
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

        let (window, fault_addr, access) = match selection {
            ServiceFaultSupply::Prepared(w) => {
                assert!(reply.publish_prepared_fault_selection(w.operation.sequence.get(), w));
                (w, w.fault_page, Access::Read)
            }
            ServiceFaultSupply::Backing(w) => {
                assert!(reply.publish_fault_selection(w.operation.sequence.get(), w));
                (w, w.fault_page, Access::Read)
            }
            ServiceFaultSupply::Cow(w) => {
                assert!(reply.publish_cow_fault_selection(w.operation.sequence.get(), w));
                (w, w.fault_page, Access::Write)
            }
        };
        assert!(self.zone().spaces.bind_selection(owner.mm().raw()));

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
        let op = ServiceOperation::Fault(FaultInfo {
            address: UserVa::new(fault_addr),
            access,
            cause: match selection {
                ServiceFaultSupply::Cow(_) => FaultCause::Permission,
                _ => FaultCause::Translation,
            },
        });
        let request = control
            .service
            .publish_with_reply(
                birth,
                SnapshotGeneration::INITIAL,
                op,
                Some(window.operation.sequence),
                Some(KernelVa::new(reply_va)),
            )
            .unwrap();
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
                |_, _, _| panic!("bootstrap reply/control must not pin dynamic metadata"),
            )
        }
        .unwrap()
        .expect("fault service taken");
        (service, request.identity, control_ptr, reply_ptr)
    }
}

#[test]
fn soft_child_prepared_fault_publishes_inherited_frame_and_refuses_stale_incarnation() {
    let mut c = FaultCarrier::new(true);
    let fault_va = 0x7f00_0000_0000 + (FRAME & 0xffff_f000);
    let window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.child_owner.carrier(),
            mm: c.child_owner.mm(),
            incarnation: c.child_owner.incarnation(),
            sequence: NonZeroU64::new(10).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };

    // Negative: stale child incarnation is refused without offering a descriptor.
    let stale_owner = unsafe {
        El1MmHandle::from_admitted_owner(
            c.child_owner.carrier(),
            c.child_owner.mm(),
            NonZeroU64::new(c.child_owner.incarnation().get() + 1).unwrap(),
        )
    };
    let stale_window = PortalGrantWindow {
        operation: PortalOperation {
            incarnation: stale_owner.incarnation(),
            ..window.operation
        },
        ..window
    };
    let (svc, id, ctrl, reply) = c.take_fault_service(
        stale_owner,
        ServiceFaultSupply::Prepared(stale_window),
        0x4000,
        0x3000,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Refused)
    );
    assert!(unsafe { &*reply }.window().is_none());

    // Positive: live child prepared fault offers Publish targeting inherited FRAME.
    let (svc, id, ctrl, reply) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Prepared(window),
        0x4200,
        0x3200,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );
    let claim = unsafe { &*reply }
        .descriptor()
        .claim_for_mm(CHILD_MM)
        .unwrap();
    assert!(
        matches!(
            claim.txn().unwrap().op,
            DescriptorOp::Publish { expected_ipa, .. } if expected_ipa.raw() == FRAME
        ),
        "prepared fault must publish inherited FRAME IPA"
    );
    drop(claim);

    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
}

#[test]
fn soft_child_backing_fault_supplies_anon_and_file_handles_eof_and_rolls_back_cancel() {
    let mut c = FaultCarrier::new(true);
    let anon_va = 0x7f00_1000_0000;
    let anon_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.child_owner.carrier(),
            mm: c.child_owner.mm(),
            incarnation: c.child_owner.incarnation(),
            sequence: NonZeroU64::new(20).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(2).unwrap(),
        range: ReservationRange::new(anon_va, anon_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: anon_va,
        host_backing: None,
        fork_sequence: None,
    };

    // 1. Anonymous backing supply allocates a fresh stage-2 window and offers Prepare.
    let (svc, id, ctrl, reply) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Backing(anon_window),
        0x4400,
        0x3400,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );
    let claim = unsafe { &*reply }
        .descriptor()
        .claim_for_mm(CHILD_MM)
        .unwrap();
    let supplied_ipa = match claim.txn().unwrap().op {
        DescriptorOp::Prepare { publication, .. } => publication.ipa,
        other => panic!("expected Prepare op, got {other:?}"),
    };
    assert!(c.stage2.core.live_extent_at(supplied_ipa).is_some());
    drop(claim);

    // 2. Cancellation before delivery rolls back and unmaps the allocated window (no leak).
    let cancel_va = 0x7f00_1000_2000;
    let cancel_window = PortalGrantWindow {
        operation: PortalOperation {
            sequence: NonZeroU64::new(21).unwrap(),
            ..anon_window.operation
        },
        range: ReservationRange::new(cancel_va, cancel_va + GUEST_PAGE_BYTES).unwrap(),
        fault_page: cancel_va,
        ..anon_window
    };
    let (svc, id, ctrl, reply) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Backing(cancel_window),
        0x4600,
        0x3600,
    );
    let extents_before = c.stage2.core.reserved_extents().count();
    assert_eq!(unsafe { &*ctrl }.service.cancel(id), Ok(false));
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Cancelled)
    );
    assert!(unsafe { &*reply }.window().is_none());
    assert_eq!(
        c.stage2.core.reserved_extents().count(),
        extents_before,
        "cancelled backing supply must unmap its freshly allocated stage-2 window"
    );

    // 3. File-backed fault copies asymmetric source bytes; EOF yields BackingFault (SIGBUS).
    let file_id =
        HostBackingIdentity::new(NonZeroU64::new(7).unwrap(), NonZeroU64::new(11).unwrap(), 0);
    let payload = [0xdeu8, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
    let source: Arc<dyn HostBackingRetention> = Arc::new(TestFileSource {
        id: file_id,
        bytes: payload.to_vec(),
    });
    c.stock
        .with_live_child_sources(c.child_owner, |sources| sources.inherit(source))
        .expect("child sources");
    let file_va = 0x7f00_2000_0000;
    let file_window = PortalGrantWindow {
        operation: PortalOperation {
            sequence: NonZeroU64::new(22).unwrap(),
            ..anon_window.operation
        },
        range: ReservationRange::new(file_va, file_va + GUEST_PAGE_BYTES).unwrap(),
        fault_page: file_va,
        host_backing: Some(file_id),
        ..anon_window
    };
    let (svc, id, ctrl, reply) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Backing(file_window),
        0x4800,
        0x3800,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );
    let claim = unsafe { &*reply }
        .descriptor()
        .claim_for_mm(CHILD_MM)
        .unwrap();
    let file_ipa = match claim.txn().unwrap().op {
        DescriptorOp::Prepare { publication, .. } => publication.ipa,
        other => panic!("expected Prepare op for file backing, got {other:?}"),
    };
    let mut got = [0u8; 8];
    c.stage2.read_gpa_bytes(file_ipa, &mut got).unwrap();
    assert_eq!(got, payload, "file backing must copy exact source bytes");
    drop(claim);

    // Past-EOF read -> BackingFault (SIGBUS).
    let eof_window = PortalGrantWindow {
        operation: PortalOperation {
            sequence: NonZeroU64::new(23).unwrap(),
            ..anon_window.operation
        },
        range: ReservationRange::new(file_va + 4096, file_va + 8192).unwrap(),
        fault_page: file_va + 4096,
        host_backing: Some(file_id.advance(4096).unwrap()),
        ..anon_window
    };
    let (svc, id, ctrl, _) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Backing(eof_window),
        0x4a00,
        0x3a00,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::BackingFault)
    );

    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    assert!(
        c.stage2.core.live_extent_at(supplied_ipa).is_none(),
        "teardown must release supplied anonymous backing window"
    );
    assert!(
        c.stage2.core.live_extent_at(file_ipa).is_none(),
        "teardown must release supplied file backing window"
    );
}

#[test]
fn soft_child_cow_fault_contends_on_busy_editor_then_refills_and_drains_cleanly() {
    let mut c = FaultCarrier::new(true);
    let fault_va = 0x7f00_3000_0000;
    let cow_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.child_owner.carrier(),
            mm: c.child_owner.mm(),
            incarnation: c.child_owner.incarnation(),
            sequence: NonZeroU64::new(30).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(3).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };

    // 1. Contention ("not now"): held editor completes as OwnerWait(Editor), zero grants issued.
    let space_idx = c.zone().spaces.find(CHILD_MM).unwrap();
    let holder = EditorHolder::from_slot(SlotId::new(1));
    assert!(
        c.zone()
            .spaces
            .fixture_claim_editor(space_idx, CHILD_MM, holder)
    );
    let (svc, id, ctrl, _) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Cow(cow_window),
        0x4c00,
        0x3c00,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    match unsafe { &*ctrl }.service.consume(id) {
        Ok(ServiceResult::Wait(wait)) => {
            assert_eq!(wait.cause(), PortalWaitCause::Editor);
        }
        other => panic!("held editor must answer Wait(Editor), got {other:?}"),
    }
    assert_eq!(c.cow_pool().ready(CHILD_MM).count(), 0);
    assert!(c.zone().spaces.fixture_release_editor(space_idx, holder));

    // 2. Retry after editor release refills REFILL_GRANTS COW grants.
    let (svc, id, ctrl, _) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Cow(cow_window),
        0x4e00,
        0x3e00,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );
    let ready: Vec<u64> = c
        .cow_pool()
        .ready(CHILD_MM)
        .map(|grant| grant.physical_ipa)
        .collect();
    assert_eq!(
        ready.len(),
        NativePhysicalGrants::<()>::REFILL_GRANTS,
        "child COW supply must refill REFILL_GRANTS grants"
    );
    for &ipa in &ready {
        assert!(c.stage2.core.live_extent_at(ipa).is_some());
    }

    // 3. Stale child incarnation is refused without mutating pool.
    let stale_owner = unsafe {
        El1MmHandle::from_admitted_owner(
            c.child_owner.carrier(),
            c.child_owner.mm(),
            NonZeroU64::new(c.child_owner.incarnation().get() + 7).unwrap(),
        )
    };
    let stale_window = PortalGrantWindow {
        operation: PortalOperation {
            incarnation: stale_owner.incarnation(),
            sequence: NonZeroU64::new(31).unwrap(),
            ..cow_window.operation
        },
        ..cow_window
    };
    let (svc, id, ctrl, _) = c.take_fault_service(
        stale_owner,
        ServiceFaultSupply::Cow(stale_window),
        0x5000,
        0x4000,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Refused)
    );

    // 4. Teardown drains every supplied COW grant window linearly.
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    for ipa in ready {
        assert!(
            c.stage2.core.live_extent_at(ipa).is_none(),
            "teardown must release supplied COW grant window at {ipa:#x}"
        );
    }
}

#[test]
fn soft_root_cow_op6_and_el0_fault_refill_only_when_admitted_and_release_bound_selections() {
    let fault_va = 0x7f00_4000_0000;
    let noop_wake = |_, _| None;

    // 1. Unadmitted (no CowSupply::GuestGrant stamp): op 6 and EL0 COW both refuse.
    {
        let mut c = FaultCarrier::new(false);
        let root_window = PortalGrantWindow {
            operation: PortalOperation {
                carrier: c.stage2.core.carrier().raw(),
                mm: ReservationMm::new(PARENT_MM).unwrap(),
                incarnation: NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
                sequence: NonZeroU64::new(40).unwrap(),
            },
            mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
            range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            fault_page: fault_va,
            host_backing: None,
            fork_sequence: None,
        };
        let slots = unsafe {
            &*c.region
                .add(EL1_MM_PORTAL_OFFSET as usize)
                .cast::<MmPortalSlots>()
        };
        let slot = slots.grant(CPU as usize).unwrap();
        assert!(slot.publish_cow_fault_selection(40, root_window));
        let reply = service_soft_fork_lifecycle_grant(
            &mut c.stage2,
            &c.aperture,
            &c.stock,
            CpuId::new(CPU),
            GRANT_OP_COW_SUPPLY,
            [fault_va, u64::from(CPU), 0, 0],
            TTBR0,
            noop_wake,
        )
        .unwrap();
        assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
        assert_eq!(
            try_serve_soft_root_el0_cow_fault(
                &mut c.stage2,
                &c.stock,
                PARENT_MM,
                fault_va,
                TTBR0,
                true,
            )
            .unwrap(),
            ArmExcludedOutcome::Served(false),
        );
        assert!(slot.take_cow_fault_selection(root_window));
        assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    }

    // 2. Admitted (CowSupply::GuestGrant): op 6 and EL0 COW both refill and consume selection;
    //    EL0 COW also releases bound_selections (1 -> 0); teardown frees every window.
    let mut c = FaultCarrier::new(true);
    let root_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.stage2.core.carrier().raw(),
            mm: ReservationMm::new(PARENT_MM).unwrap(),
            incarnation: NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
            sequence: NonZeroU64::new(41).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };
    let slots = unsafe {
        &*c.region
            .add(EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.grant(CPU as usize).unwrap();
    assert!(slot.publish_cow_fault_selection(41, root_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_none()
    );
    let ready: Vec<u64> = c
        .cow_pool()
        .ready(PARENT_MM)
        .map(|g| g.physical_ipa)
        .collect();
    assert_eq!(ready.len(), NativePhysicalGrants::<()>::REFILL_GRANTS);

    // EL0 forwarded root COW fault consumes selection AND decrements bound_selections (1 -> 0).
    let space_idx = c.zone().spaces.find(PARENT_MM).unwrap();
    assert!(c.zone().spaces.bind_selection(PARENT_MM));
    assert_eq!(c.zone().spaces.bound_selections(space_idx), 1);
    let el0_window = PortalGrantWindow {
        operation: PortalOperation {
            sequence: NonZeroU64::new(42).unwrap(),
            ..root_window.operation
        },
        ..root_window
    };
    assert!(slot.publish_cow_fault_selection(42, el0_window));
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va + 0x18,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true),
    );
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_none()
    );
    assert_eq!(
        c.zone().spaces.bound_selections(space_idx),
        0,
        "root EL0 COW supply must release bound_selections"
    );

    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    for ipa in ready {
        assert!(
            c.stage2.core.live_extent_at(ipa).is_none(),
            "teardown must release root COW backing window at {ipa:#x}"
        );
    }
    let _ = (COW_GRANT_SIZE, Ordering::Acquire);
}

#[test]
fn soft_root_unselected_el0_cow_write_fault_refills_only_armed_leaves_and_never_loops() {
    let mut c = FaultCarrier::new(true);
    let root_gpa = TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK;
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    // Four contiguous 4 KiB stage-1 table pages at root_gpa: L0, L1, L2, L3.
    let l0 = root_gpa;
    let l1 = root_gpa + GUEST_PAGE_BYTES;
    let l2 = root_gpa + 2 * GUEST_PAGE_BYTES;
    let l3 = root_gpa + 3 * GUEST_PAGE_BYTES;
    c.stage2
        .map_owned_anonymous(l0, 4 * GUEST_PAGE_BYTES, rw, false)
        .expect("map root stage-1 tables");

    let cow_va = 0x0000_00ff_fffe_f000u64;
    let ro_va = 0x0000_00ff_fffe_e000u64;
    let write_desc = |stage2: &mut SoftStage2, table_gpa: u64, va: u64, shift: u64, desc: u64| {
        let entry_gpa = table_gpa + ((va >> shift) & 511) * 8;
        stage2
            .write_gpa_bytes(entry_gpa, &desc.to_le_bytes())
            .expect("write stage-1 descriptor");
    };
    write_desc(&mut c.stage2, l0, cow_va, 39, l1 | 0x3);
    write_desc(&mut c.stage2, l1, cow_va, 30, l2 | 0x3);
    write_desc(&mut c.stage2, l2, cow_va, 21, l3 | 0x3);

    // Leaf 1 (cow_va): VALID | PAGE | AF | AP_RO | SW_EL1_COW | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE.
    let cow_leaf =
        FRAME | 0x3 | (1u64 << 10) | (0b11u64 << 6) | (1u64 << 55) | (1u64 << 56) | (1u64 << 57);
    // Leaf 2 (ro_va): plain read-only page (no SW_EL1_COW).
    let ro_leaf = FRAME | 0x3 | (1u64 << 10) | (0b11u64 << 6) | (1u64 << 56);
    write_desc(&mut c.stage2, l3, cow_va, 12, cow_leaf);
    write_desc(&mut c.stage2, l3, ro_va, 12, ro_leaf);

    // Negative 1: non-write-permission fault on a COW-armed leaf returns NotCow.
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            false
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);

    // Negative 2: write-permission fault on a plain RO leaf returns NotCow.
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            ro_va + 0x10,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);

    // Negative 2b: cleared root_generation on CPU 0's CurrentTask refuses unselected refill.
    let cpu0_task = unsafe {
        &*c.region
            .add(EL1_CURRENT_TASKS_OFFSET as usize)
            .cast::<CurrentTask>()
    };
    let saved_root_gen = cpu0_task
        .root_generation()
        .expect("stopped lane publishes root_generation");
    assert_eq!(saved_root_gen.raw().get(), test_lane::ROOT_GENERATION);
    cpu0_task.clear();
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    // Restore stopped lane state with the authenticated non-MIN root generation.
    unsafe { test_lane::stopped_lane(c.region, CPU, PARENT_MM, TTBR0) };

    // Negative 2c (#4172 Round-1 P0-1): stopped task's `mm.key` set to CHILD_MM
    // while requesting PARENT_MM MUST return `Served(false)` with pool and
    // `root_cow` custody unchanged.
    cpu0_task.mm.key.store(CHILD_MM, Ordering::Release);
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "mismatched stopped task mm.key must be refused on unselected root COW fault"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());
    cpu0_task.mm.key.store(PARENT_MM, Ordering::Release);

    // Negative 2d (#4172 Round-1 P0-1): stopped task's `root_generation` changed
    // to a different nonzero value MUST return `Served(false)` with pool and
    // `root_cow` custody unchanged.
    cpu0_task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
        NonZeroU64::new(test_lane::ROOT_GENERATION + 1).unwrap(),
    ));
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "mismatched nonzero root_generation must be refused on unselected root COW fault"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());
    cpu0_task.publish_root_generation(saved_root_gen);

    // Negative 2e (#4172 Round-1 P0-1): zone slot installed space switched away
    // from PARENT_MM MUST return `Served(false)` with pool and `root_cow` unchanged.
    c.zone()
        .install_space(SlotId::new(CPU as u8), CHILD_MM)
        .unwrap();
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "mismatched installed slot space must be refused on unselected root COW fault"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());
    c.zone()
        .install_space(SlotId::new(CPU as u8), PARENT_MM)
        .unwrap();

    // Positive: unselected host-owned root write-permission fault on COW-armed leaf refills pool
    // and binds root_cow ownership to CPU 0's live root_generation (never NonZeroU64::MIN).
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true),
    );
    assert_eq!(
        c.stock
            .lock()
            .root_cow
            .as_ref()
            .expect("root_cow initialized")
            .owner()
            .root_generation
            .raw(),
        saved_root_gen.raw(),
    );
    let ready: Vec<u64> = c
        .cow_pool()
        .ready(PARENT_MM)
        .map(|g| g.physical_ipa)
        .collect();
    assert_eq!(ready.len(), NativePhysicalGrants::<()>::REFILL_GRANTS);

    // Negative 3: when pool already holds a ready grant, unselected retry returns NotCow (no loop).
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            cow_va + 0x88,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
    );

    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
    for ipa in ready {
        assert!(c.stage2.core.live_extent_at(ipa).is_none());
    }
}

/// #4145 P0-2: With GuestGrant enabled, stale child incarnations, quarantined
/// children, and stale root generations are strictly DENIED on op 6 and NotCow
/// on forwarded EL0 root COW — never falling through to root authority, leaving
/// selections, COW grant pool, and custody unchanged.
#[test]
fn soft_cow_stale_child_and_stale_root_denied_with_guest_grant_enabled() {
    use carrick_el1_abi::{GRANT_OP_COW_SUPPLY, METADATA_GRANT_ERR_NATIVE_SERVICE};
    use carrick_guest_arch::ContextGeneration;

    let mut c = FaultCarrier::new(true);
    let carrier_id = c.stage2.core.carrier().raw();
    let fault_va = 0x7000_2000u64;
    let noop_wake = |_, _| None;
    let slots = unsafe {
        &*c.region
            .add(EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.grant(CPU as usize).unwrap();
    let base_window = |mm: u64, inc: u64, seq: u64| PortalGrantWindow {
        operation: PortalOperation {
            carrier: carrier_id,
            mm: ReservationMm::new(mm).unwrap(),
            incarnation: NonZeroU64::new(inc).unwrap(),
            sequence: NonZeroU64::new(seq).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };

    // 1. Switch CPU 0 to CHILD_MM under child_ttbr0, publish a STALE child incarnation
    //    (999 != child_owner.incarnation()). With GuestGrant enabled, op 6 MUST deny
    //    (never fall through to root authority).
    let child_ttbr0 = c.child_ttbr0;
    let child_inc = c.child_owner.incarnation().get();
    let cpu0_task = unsafe {
        &*c.region
            .add(EL1_CURRENT_TASKS_OFFSET as usize)
            .cast::<CurrentTask>()
    };
    c.zone()
        .install_space(SlotId::new(CPU as u8), CHILD_MM)
        .unwrap();
    cpu0_task.mm.key.store(CHILD_MM, Ordering::Release);
    cpu0_task.publish_root_generation(ContextGeneration::new(c.child_owner.incarnation()));

    let stale_child_window = base_window(CHILD_MM, 999, 60);
    assert!(slot.publish_cow_fault_selection(60, stale_child_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "stale child incarnation must be DENIED with GuestGrant enabled, never fall through to root"
    );
    assert!(slot.take_cow_fault_selection(stale_child_window));
    assert_eq!(c.cow_pool().ready(CHILD_MM).count(), 0);
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());

    // 1b. Forwarded EL0 root COW with CHILD_MM returns NotCow and allocates nothing.
    let child_el0_window = base_window(CHILD_MM, child_inc, 61);
    assert!(slot.publish_cow_fault_selection(61, child_el0_window));
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            CHILD_MM,
            fault_va,
            child_ttbr0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
    );
    assert!(slot.take_cow_fault_selection(child_el0_window));
    assert_eq!(c.cow_pool().ready(CHILD_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());

    // 1c. Positive child control: exact live child incarnation returns NATIVE_SERVICE.
    let live_child_window = base_window(CHILD_MM, child_inc, 62);
    assert!(slot.publish_cow_fault_selection(62, live_child_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_NATIVE_SERVICE);
    assert!(slot.take_cow_fault_selection(live_child_window));

    // 2. Quarantine CHILD_MM: even with its previously valid incarnation, op 6 MUST deny
    //    (never fall through to root authority).
    let abi_region =
        unsafe { RetainedAbiRegion::new(c.region, carrick_el1_abi::EL1_REGION_SIZE as usize) }
            .unwrap();
    let child_exec = stopped_execution(abi_region, CpuId::new(CPU), child_ttbr0).unwrap();
    let mut retire =
        carrick_el1_abi::NativeChildRetire::new(child_exec.binding, child_exec.context).unwrap();
    c.stock.with_owner_mut(|owner| {
        owner
            .retire_child(child_exec, &mut retire)
            .expect("quarantine child");
    });
    let quarantined_window = base_window(CHILD_MM, child_inc, 63);
    assert!(slot.publish_cow_fault_selection(63, quarantined_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "quarantined child must be DENIED with GuestGrant enabled"
    );
    assert!(slot.take_cow_fault_selection(quarantined_window));
    assert_eq!(c.cow_pool().ready(CHILD_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());

    // 3. Switch CPU 0 back to PARENT_MM under TTBR0: stale root incarnation (888 != ROOT_GENERATION)
    //    MUST be DENIED on op 6 AND NotCow on forwarded EL0 root COW, leaving selection & grants intact.
    c.zone()
        .install_space(SlotId::new(CPU as u8), PARENT_MM)
        .unwrap();
    cpu0_task.mm.key.store(PARENT_MM, Ordering::Release);
    cpu0_task.publish_root_generation(ContextGeneration::new(
        NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
    ));
    let stale_root_window = base_window(PARENT_MM, 888, 64);
    assert!(slot.publish_cow_fault_selection(64, stale_root_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "stale root incarnation must be DENIED on op 6"
    );
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "stale root incarnation must return NotCow on forwarded EL0 root COW"
    );
    assert!(slot.take_cow_fault_selection(stale_root_window));
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());

    // 3b. Unregistered root MM (not in ForkStock's registered root table,
    //     even with matching zone space, live notification incarnation, and
    //     matching portal window) MUST be DENIED on op 6 by positive root
    //     authentication (`is_live_registered_root`), leaving stock untouched.
    const UNREGISTERED_MM: u64 = 999;
    let unreg_space = c
        .zone()
        .spaces
        .publish_closed(UNREGISTERED_MM, TTBR0, TTBR0)
        .unwrap();
    c.zone().spaces.open(unreg_space);
    c.zone()
        .space_entry(NonZeroU64::new(UNREGISTERED_MM).unwrap())
        .unwrap()
        .admit_notifications(NonZeroU64::MIN, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    c.zone()
        .install_space(SlotId::new(CPU as u8), UNREGISTERED_MM)
        .unwrap();
    cpu0_task.mm.key.store(UNREGISTERED_MM, Ordering::Release);
    cpu0_task.publish_root_generation(ContextGeneration::new(NonZeroU64::MIN));
    let unreg_window = base_window(UNREGISTERED_MM, 1, 66);
    assert!(slot.publish_cow_fault_selection(66, unreg_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "unregistered root MM must be DENIED on op 6 by positive root authentication"
    );
    // 3c. Same unregistered root MM with a live matching portal selection must
    //     also be refused (`Served(false)`) by `try_serve_soft_root_el0_cow_fault`
    //     without allocating or mutating `root_cow` custody.
    assert!(
        matches!(
            try_serve_soft_root_el0_cow_fault(
                &mut c.stage2,
                &c.stock,
                UNREGISTERED_MM,
                fault_va,
                TTBR0,
                true,
            )
            .unwrap(),
            ArmExcludedOutcome::Served(false)
        ),
        "unregistered root MM must be refused by try_serve_soft_root_el0_cow_fault"
    );
    assert!(slot.take_cow_fault_selection(unreg_window));
    assert_eq!(c.cow_pool().ready(UNREGISTERED_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());

    // Restore CPU 0 to live registered PARENT_MM for selected-arm execution
    // identity negative witnesses (#4172 Round-1 P0-1) and positive control.
    c.zone()
        .install_space(SlotId::new(CPU as u8), PARENT_MM)
        .unwrap();
    cpu0_task.mm.key.store(PARENT_MM, Ordering::Release);
    cpu0_task.publish_root_generation(ContextGeneration::new(
        NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
    ));

    // 3d (#4172 Round-1 P0-1, selected arm): publish a live valid COW selection
    // for PARENT_MM, then flip stopped task `mm.key` to CHILD_MM and then
    // `root_generation` to a different nonzero value. Both MUST return
    // `Served(false)` (and op 6 `DENIED`) with COW pool, `root_cow`, AND the
    // pending portal selection byte-identical.
    let live_root_window = base_window(PARENT_MM, test_lane::ROOT_GENERATION, 65);
    assert!(slot.publish_cow_fault_selection(65, live_root_window));

    cpu0_task.mm.key.store(CHILD_MM, Ordering::Release);
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "selected root COW must refuse mismatched stopped task mm.key"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_some(),
        "refused mismatched mm.key must leave portal COW selection intact"
    );
    cpu0_task.mm.key.store(PARENT_MM, Ordering::Release);

    cpu0_task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
        NonZeroU64::new(test_lane::ROOT_GENERATION + 1).unwrap(),
    ));
    let stale_gen_op6 = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        stale_gen_op6[0], METADATA_GRANT_ERR_DENIED,
        "op 6 must refuse mismatched nonzero stopped task root_generation"
    );
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(false),
        "selected root COW must refuse mismatched nonzero stopped task root_generation"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert!(c.stock.lock().root_cow.is_none());
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_some(),
        "refused mismatched root_generation must leave portal COW selection intact"
    );
    cpu0_task.publish_root_generation(ContextGeneration::new(
        NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
    ));

    // 4. Positive root control: exact live root execution + incarnation succeeds and refills REFILL_GRANTS.
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        c.cow_pool().ready(PARENT_MM).count(),
        NativePhysicalGrants::<()>::REFILL_GRANTS
    );
}

/// #4145 P0-3: Root COW editor contention ("not now") is NEVER turned into a
/// guest fault/denial. Witness Busy once followed by success on BOTH production
/// entries: op 6 (returns METADATA_GRANT_ERR_NATIVE_SERVICE preserving selection,
/// then METADATA_GRANT_SUCCESS) and forwarded EL0 root COW selected + unselected
/// paths (returns ArmExcludedOutcome::Wait(wait) with PortalWaitCause::Editor,
/// then ArmExcludedOutcome::Served(true)).
#[test]
fn soft_root_cow_op6_and_el0_fault_contend_on_busy_editor_then_succeed() {
    use carrick_el1_abi::METADATA_GRANT_ERR_NATIVE_SERVICE;
    use carrick_sched_core::EditorHolder;
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };

    let mut c = FaultCarrier::new(true);
    let carrier_id = c.stage2.core.carrier().raw();
    let fault_va = 0x7000_3000u64;
    let noop_wake = |_, _| None;
    let slots = unsafe {
        &*c.region
            .add(EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.grant(CPU as usize).unwrap();
    let zone = unsafe { &*c.region.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>() };
    let space_idx = zone.spaces.find(PARENT_MM).unwrap();

    let deliver = |_: &ZoneTables,
                   _: carrick_sched_core::Waker,
                   owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = owned.into_parts();
    };
    let access = SpaceAccess::notified(SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: SpaceWakeDelivery::Captured(&deliver),
    });

    let mk_window = |seq: u64| PortalGrantWindow {
        operation: PortalOperation {
            carrier: carrier_id,
            mm: ReservationMm::new(PARENT_MM).unwrap(),
            incarnation: NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
            sequence: NonZeroU64::new(seq).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };

    // 1. Root op 6: Busy once -> METADATA_GRANT_ERR_NATIVE_SERVICE (selection intact!),
    //    drop editor -> rerun succeeds (METADATA_GRANT_SUCCESS, pool refilled).
    let op6_window = mk_window(70);
    assert!(slot.publish_cow_fault_selection(70, op6_window));
    {
        let _editor = access
            .try_begin_edit(
                space_idx,
                PARENT_MM,
                EditorHolder::from_slot(SlotId::new(1)),
            )
            .expect("acquire contending EL1 root editor");
        let reply = service_soft_fork_lifecycle_grant(
            &mut c.stage2,
            &c.aperture,
            &c.stock,
            CpuId::new(CPU),
            GRANT_OP_COW_SUPPLY,
            [fault_va, u64::from(CPU), 0, 0],
            TTBR0,
            noop_wake,
        )
        .unwrap();
        assert_eq!(
            reply[0], METADATA_GRANT_ERR_NATIVE_SERVICE,
            "root op-6 editor contention must defer via NATIVE_SERVICE, never DENIED"
        );
        assert!(
            slot.pending_cow_fault_selection(PARENT_MM, fault_va)
                .is_some(),
            "contended op-6 must preserve pending COW selection for retry"
        );
        assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    }
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_none()
    );
    assert_eq!(
        c.cow_pool().ready(PARENT_MM).count(),
        NativePhysicalGrants::<()>::REFILL_GRANTS
    );

    // 2. Forwarded EL0 root COW (selected path): Busy once -> ArmExcludedOutcome::Wait(wait)
    //    with Editor release ticket (selection & bound_selections intact!), drop editor -> Supplied!
    assert!(c.zone().spaces.bind_selection(PARENT_MM));
    assert_eq!(c.zone().spaces.bound_selections(space_idx), 1);
    let el0_window = mk_window(71);
    assert!(slot.publish_cow_fault_selection(71, el0_window));
    {
        let _editor = access
            .try_begin_edit(
                space_idx,
                PARENT_MM,
                EditorHolder::from_slot(SlotId::new(1)),
            )
            .expect("acquire contending EL1 root editor");
        let outcome = try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va + 0x20,
            TTBR0,
            true,
        )
        .unwrap();
        match outcome {
            ArmExcludedOutcome::Wait(wait) => {
                assert_eq!(wait.handle().mm().raw(), PARENT_MM);
                assert_eq!(wait.cause(), PortalWaitCause::Editor);
            }
            other => panic!("expected Contended(Editor), got {other:?}"),
        }
        assert!(
            slot.pending_cow_fault_selection(PARENT_MM, fault_va)
                .is_some()
        );
        assert_eq!(c.zone().spaces.bound_selections(space_idx), 1);
    }
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            fault_va + 0x20,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true),
    );
    assert!(
        slot.pending_cow_fault_selection(PARENT_MM, fault_va)
            .is_none()
    );
    assert_eq!(c.zone().spaces.bound_selections(space_idx), 0);

    // 3. Forwarded EL0 root COW (unselected armed-leaf path): Busy once -> Contended(Editor),
    //    drop editor -> Supplied!
    let mut c2 = FaultCarrier::new(true);
    let root_gpa = TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK;
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let (l0, l1, l2, l3) = (
        root_gpa,
        root_gpa + GUEST_PAGE_BYTES,
        root_gpa + 2 * GUEST_PAGE_BYTES,
        root_gpa + 3 * GUEST_PAGE_BYTES,
    );
    c2.stage2
        .map_owned_anonymous(l0, 4 * GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    let cow_va = 0x0000_00ff_fffe_f000u64;
    let write_desc = |stage2: &mut SoftStage2, table_gpa: u64, va: u64, shift: u64, desc: u64| {
        let entry_gpa = table_gpa + ((va >> shift) & 511) * 8;
        stage2
            .write_gpa_bytes(entry_gpa, &desc.to_le_bytes())
            .unwrap();
    };
    write_desc(&mut c2.stage2, l0, cow_va, 39, l1 | 0x3);
    write_desc(&mut c2.stage2, l1, cow_va, 30, l2 | 0x3);
    write_desc(&mut c2.stage2, l2, cow_va, 21, l3 | 0x3);
    let cow_leaf =
        FRAME | 0x3 | (1u64 << 10) | (0b11u64 << 6) | (1u64 << 55) | (1u64 << 56) | (1u64 << 57);
    write_desc(&mut c2.stage2, l3, cow_va, 12, cow_leaf);

    let zone2 = unsafe { &*c2.region.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>() };
    let space_idx2 = zone2.spaces.find(PARENT_MM).unwrap();
    {
        let deliver2 = |_: &ZoneTables,
                        _: carrick_sched_core::Waker,
                        owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            let _ = owned.into_parts();
        };
        let access2 = SpaceAccess::notified(SpaceReleaseVenue {
            zone: zone2,
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver2),
        });
        let _editor2 = access2
            .try_begin_edit(
                space_idx2,
                PARENT_MM,
                EditorHolder::from_slot(SlotId::new(1)),
            )
            .expect("acquire contending EL1 root editor");
        match try_serve_soft_root_el0_cow_fault(
            &mut c2.stage2,
            &c2.stock,
            PARENT_MM,
            cow_va + 0x10,
            TTBR0,
            true,
        )
        .unwrap()
        {
            ArmExcludedOutcome::Wait(wait) => {
                assert_eq!(wait.handle().mm().raw(), PARENT_MM);
                assert_eq!(wait.cause(), PortalWaitCause::Editor);
            }
            other => panic!("expected Contended(Editor) on unselected root COW, got {other:?}"),
        }
        assert_eq!(c2.cow_pool().ready(PARENT_MM).count(), 0);
    }
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c2.stage2,
            &c2.stock,
            PARENT_MM,
            cow_va + 0x10,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true),
    );
    assert_eq!(
        c2.cow_pool().ready(PARENT_MM).count(),
        NativePhysicalGrants::<()>::REFILL_GRANTS
    );
}

/// #4145: `settle_soft_guest_cow_completions` settles completed EL1 COW grants
/// for a live native child under its exclusion proof and fails closed if an
/// unknown MM holds unsettled completions.
#[test]
fn soft_guest_cow_settlement_settles_live_child_and_refuses_unknown_mm() {
    use carrick_el1_abi::{CowGrantCompletion, CowGrantPurpose};

    let mut c = FaultCarrier::new(true);
    let fault_va = 0x7f00_5000_0000;
    let cow_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.child_owner.carrier(),
            mm: c.child_owner.mm(),
            incarnation: c.child_owner.incarnation(),
            sequence: NonZeroU64::new(91).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(3).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };
    let (svc, id, ctrl, _) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Cow(cow_window),
        0x5200,
        0x4200,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );

    let pool = c.cow_pool();
    let grant = pool
        .claim(CHILD_MM, 0)
        .expect("claim supplied live child COW grant");
    assert!(pool.complete(&CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant,
        span_va: 0x7f00_5000_0000,
        span_len: GUEST_PAGE_BYTES,
        old_ipa: 0x5000_0000,
        new_ipa: grant.physical_ipa,
        tables_linked: 0,
    }));
    assert!(pool.has_completions_for(CHILD_MM));

    let spaces = carrick_sched_core::AddressSpaces::new();
    let child_excluded = spaces
        .unpublished(CHILD_MM)
        .expect("unpublished child exclusion");
    super::settle_soft_guest_cow_completions(&c.stock, pool, &child_excluded)
        .expect("live child COW completion settles cleanly");
    assert!(
        !pool.has_completions_for(CHILD_MM),
        "live child COW completion must be cleared after settlement"
    );

    // Negative witness: an unknown MM with an unsettled completion must fail closed.
    let unknown_mm = CHILD_MM + 99;
    let nz = |v| NonZeroU64::new(v).unwrap();
    pool.publish(
        unknown_mm,
        0x9_0000_4000,
        carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
            frame_id: nz(101),
            mapping_id: nz(102),
            owner_generation: nz(103),
            inventory_revision: nz(104),
        },
    )
    .unwrap();
    let bogus = pool.claim(unknown_mm, 0).expect("claim unknown MM grant");
    assert!(pool.complete(&CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: bogus,
        span_va: 0x7f00_6000_0000,
        span_len: GUEST_PAGE_BYTES,
        old_ipa: 0x6000_0000,
        new_ipa: bogus.physical_ipa,
        tables_linked: 0,
    }));
    let unknown_excluded = spaces
        .unpublished(unknown_mm)
        .expect("unpublished unknown exclusion");
    let err = super::settle_soft_guest_cow_completions(&c.stock, pool, &unknown_excluded)
        .expect_err("unknown MM with unsettled COW completion must fail closed");
    assert!(
        err.to_string()
            .contains("no live native child or root COW custody"),
        "unexpected error for unknown MM: {err}"
    );
    pool.release_mm(&unknown_excluded);
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
}

/// #4145 P0-3: Parent COW writes on armed L2 (2 MiB, `split_tables == 1`) and
/// armed L1 (1 GiB, `split_tables == 2`) blocks must receive split tables from
/// the shared fork stock on BOTH the unselected forwarded EL0 fault path and
/// the op-6 path (even when 0-table grants are already ready in `CowGrantPool`).
/// A parent-first write links the split table and writes the new grant IPA
/// while a live child sharing the armed block continues to observe the original
/// bytes; settlement commits linked split tables and returns unused ones to
/// stock; MM release cancels unused READY split-table grants back to stock.
#[test]
fn soft_root_cow_armed_block_supplies_split_tables_and_preserves_live_child_bytes() {
    use carrick_el1_abi::{CowGrantCompletion, CowGrantPurpose};

    let mut c = FaultCarrier::new(true);
    let root_gpa = TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK;
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    // Map parent stage-1 tables (L0, L1, L2) and a shared 2 MiB backing block
    // + a second 2 MiB backing block for an L1-armed test VA.
    let (l0, l1, l2) = (
        root_gpa,
        root_gpa + GUEST_PAGE_BYTES,
        root_gpa + 2 * GUEST_PAGE_BYTES,
    );
    c.stage2
        .map_owned_anonymous(l0, 3 * GUEST_PAGE_BYTES, rw, false)
        .unwrap();

    let shared_block_ipa = 0x0000_0001_0020_0000u64; // 2 MiB aligned
    let l2_armed_va = 0x0000_0001_0020_0000u64;
    let l1_armed_va = 0x0000_0002_0000_0000u64; // distinct L1 entry (1 GiB aligned)
    c.stage2
        .map_owned_anonymous(shared_block_ipa, 4 * GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    let original_bytes = b"ORIGINAL_CHILD_BYTES_01!";
    c.stage2
        .write_gpa_bytes(shared_block_ipa + 0x100, original_bytes)
        .unwrap();

    // Wire a live child L0->L1->L2 mapping the exact same shared armed L2 block
    // (simulating a freshly forked live child sharing the armed block).
    let child_l0 = 0x4_9000_0000u64;
    let child_l1 = child_l0 + GUEST_PAGE_BYTES;
    let child_l2 = child_l0 + 2 * GUEST_PAGE_BYTES;
    c.stage2
        .map_owned_anonymous(child_l0, 3 * GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    let write_desc = |stage2: &mut SoftStage2, table_gpa: u64, va: u64, shift: u64, desc: u64| {
        let entry_gpa = table_gpa + ((va >> shift) & 511) * 8;
        stage2
            .write_gpa_bytes(entry_gpa, &desc.to_le_bytes())
            .unwrap();
    };
    let armed_block_attrs = 0x1u64 /* TYPE_BLOCK */ | (1u64 << 10) | (0b11u64 << 6) | (1u64 << 55) | (1u64 << 56) | (1u64 << 57);
    let armed_l2_desc = shared_block_ipa | armed_block_attrs;
    let armed_l1_desc = 0x0000_0002_0000_0000u64 | armed_block_attrs;

    // Parent: L0 -> L1 -> (L2 armed block at l2_armed_va; L1 armed block at l1_armed_va).
    write_desc(&mut c.stage2, l0, l2_armed_va, 39, l1 | 0x3);
    write_desc(&mut c.stage2, l1, l2_armed_va, 30, l2 | 0x3);
    write_desc(&mut c.stage2, l2, l2_armed_va, 21, armed_l2_desc);
    write_desc(&mut c.stage2, l1, l1_armed_va, 30, armed_l1_desc);

    // Live child: maps the same shared_block_ipa read-only/armed at l2_armed_va.
    write_desc(&mut c.stage2, child_l0, l2_armed_va, 39, child_l1 | 0x3);
    write_desc(&mut c.stage2, child_l1, l2_armed_va, 30, child_l2 | 0x3);
    write_desc(&mut c.stage2, child_l2, l2_armed_va, 21, armed_l2_desc);

    let stock_before = c
        .stock
        .with_owner(&c.aperture, |owner, _| owner.table_stock().len());

    // First pre-populate CowGrantPool with 0-table grants for PARENT_MM via a
    // regular page fault, proving that having 0-table grants ready does NOT
    // prevent armed-block supply from supplying a 1-table grant!
    let l3_page_va = 0x0000_0001_0040_0000u64;
    let l3_table = root_gpa + 3 * GUEST_PAGE_BYTES;
    c.stage2
        .map_owned_anonymous(l3_table, GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    write_desc(&mut c.stage2, l2, l3_page_va, 21, l3_table | 0x3);
    let armed_l3_desc =
        FRAME | 0x3 | (1u64 << 10) | (0b11u64 << 6) | (1u64 << 55) | (1u64 << 56) | (1u64 << 57);
    write_desc(&mut c.stage2, l3_table, l3_page_va, 12, armed_l3_desc);
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            l3_page_va,
            TTBR0,
            true
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true)
    );
    assert!(c.cow_pool().ready(PARENT_MM).any(|g| g.serves(0)));
    assert!(!c.cow_pool().ready(PARENT_MM).any(|g| g.serves(1)));
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before,
        "0-table grants consume zero fork-stock split tables"
    );

    // 1. Unselected forwarded EL0 write permission fault on armed L2 block
    //    (`split_tables == 1`): MUST succeed and publish a 1-table grant!
    assert_eq!(
        try_serve_soft_root_el0_cow_fault(
            &mut c.stage2,
            &c.stock,
            PARENT_MM,
            l2_armed_va + 0x100,
            TTBR0,
            true,
        )
        .unwrap(),
        ArmExcludedOutcome::Served(true),
        "parent COW on armed L2 block must receive split-table grant even when 0-table grants are ready"
    );
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 1,
        "L2 armed-block grant must reserve 1 split table from shared fork stock"
    );
    let l2_grant = c
        .cow_pool()
        .claim(PARENT_MM, 1)
        .expect("claim 1-table L2 armed-block COW grant");
    assert_eq!(l2_grant.tables.len(), 1);
    let split_l3_pa = l2_grant.tables.as_slice()[0];

    // Perform parent-first COW repoint on the armed L2 block: populate split
    // L3 table, point parent's faulting page at `l2_grant.physical_ipa`, link
    // split L3 into parent's L2, write parent-new bytes into the grant IPA,
    // and verify the live child STILL reads `original_bytes`!
    let parent_new_bytes = b"PARENT_FIRST_ARMED_WRIT!";
    c.stage2
        .write_gpa_bytes(l2_grant.physical_ipa + 0x100, parent_new_bytes)
        .unwrap();
    let writable_l3_leaf =
        (l2_grant.physical_ipa & 0x0000_FFFF_FFFF_F000) | 0x3 | (1u64 << 10) | (0b01u64 << 6);
    write_desc(
        &mut c.stage2,
        split_l3_pa,
        l2_armed_va,
        12,
        writable_l3_leaf,
    );
    write_desc(&mut c.stage2, l2, l2_armed_va, 21, split_l3_pa | 0x3);

    // Child's live stage-1 walk still resolves `shared_block_ipa` with untouched bytes.
    let child_l0_host = c
        .stage2
        .host_ptr(child_l0, 3 * GUEST_PAGE_BYTES as usize)
        .unwrap();
    let child_walk = unsafe {
        carrick_mmu_core::aarch64::walk_descriptors_host(
            child_l0_host.cast_const(),
            3 * GUEST_PAGE_BYTES as usize,
            child_l0,
            l2_armed_va + 0x100,
        )
    };
    let child_ipa =
        carrick_mmu_core::aarch64::walk_output_ipa(child_walk, l2_armed_va + 0x100).unwrap();
    assert_eq!(child_ipa, shared_block_ipa + 0x100);
    let mut child_seen = [0u8; 24];
    c.stage2.read_gpa_bytes(child_ipa, &mut child_seen).unwrap();
    assert_eq!(
        &child_seen, original_bytes,
        "parent-first COW write on armed block must leave live child bytes untouched"
    );

    // Complete L2 split-table grant (`tables_linked = 1`) and settle under exclusion.
    assert!(c.cow_pool().complete(&CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: l2_grant,
        span_va: l2_armed_va,
        span_len: COW_GRANT_SIZE,
        old_ipa: shared_block_ipa,
        new_ipa: l2_grant.physical_ipa,
        tables_linked: 1,
    }));
    let spaces = carrick_sched_core::AddressSpaces::new();
    let parent_excluded = spaces.unpublished(PARENT_MM).unwrap();
    super::settle_soft_guest_cow_completions(&c.stock, c.cow_pool(), &parent_excluded)
        .expect("settle root L2 split-table COW completion");
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 1,
        "1 linked split table stays committed to parent root"
    );

    // 2. Op-6 (`GRANT_OP_COW_SUPPLY`) on armed L1 block (`split_tables == 2`):
    //    must reserve 2 split tables, settle linking 1 (returning 1 unused).
    let root_inc = NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap();
    let l1_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.stage2.core.carrier().raw(),
            mm: ReservationMm::new(PARENT_MM).unwrap(),
            incarnation: root_inc,
            sequence: NonZeroU64::new(201).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(l1_armed_va, l1_armed_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: l1_armed_va,
        host_backing: None,
        fork_sequence: None,
    };
    let slots = unsafe {
        &*c.region
            .add(EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.grant(CPU as usize).unwrap();
    assert!(slot.publish_cow_fault_selection(201, l1_window));
    let reply = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [l1_armed_va, u64::from(CPU), 0, 0],
        TTBR0,
        |_, _| None,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_SUCCESS,
        "op 6 root COW on armed L1 block must succeed with 2 split tables"
    );
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 3,
        "2 split tables reserved for armed L1 block"
    );
    let l1_grant = c
        .cow_pool()
        .claim(PARENT_MM, 2)
        .expect("claim 2-table L1 armed-block COW grant");
    assert_eq!(l1_grant.tables.len(), 2);
    assert!(c.cow_pool().complete(&CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: l1_grant,
        span_va: l1_armed_va,
        span_len: COW_GRANT_SIZE,
        old_ipa: 0x0000_0002_0000_0000,
        new_ipa: l1_grant.physical_ipa,
        tables_linked: 1,
    }));
    super::settle_soft_guest_cow_completions(&c.stock, c.cow_pool(), &parent_excluded)
        .expect("settle root L1 split-table COW completion");
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 2,
        "1 linked table committed and 1 unused split table returned to fork stock"
    );

    // 3. Unused READY split-table grant is returned to stock when
    //    `release_soft_guest_cow_pool` runs at root MM release/zone close.
    let mut l1_window2 = l1_window;
    l1_window2.operation.sequence = NonZeroU64::new(202).unwrap();
    assert!(slot.publish_cow_fault_selection(202, l1_window2));
    let reply2 = service_soft_fork_lifecycle_grant(
        &mut c.stage2,
        &c.aperture,
        &c.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [l1_armed_va, u64::from(CPU), 0, 0],
        TTBR0,
        |_, _| None,
    )
    .unwrap();
    assert_eq!(reply2[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 4
    );
    super::release_soft_guest_cow_pool(&c.stock, c.cow_pool(), &parent_excluded);
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);
    assert_eq!(
        c.stock
            .with_owner(&c.aperture, |owner, _| owner.table_stock().len()),
        stock_before - 2,
        "unused READY split tables must return to fork stock on root release"
    );
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
}

/// #4145 Confirmation P0-2: `serve_soft_native_root_cow_fault` positively
/// authenticates the root's live zone notification incarnation and registered
/// root GPA before acquiring exclusion or mutating `CowGrantPool`.
#[test]
fn soft_native_root_cow_fault_service_refuses_stale_incarnation_and_unregistered_root() {
    let mut c = FaultCarrier::new(true);
    let root_gpa =
        RootGpa::page_aligned(FrameGpa::new(TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK)).unwrap();
    let wrong_root = RootGpa::page_aligned(FrameGpa::new(
        (TTBR0 & super::AARCH64_ROOT_ADDRESS_MASK) + 0x20_0000,
    ))
    .unwrap();
    let carrier_id = c.stage2.core.carrier().raw();
    let fault_va = 0x430000u64;
    let mk_cow = |owner: El1MmHandle, seq: u64| {
        ServiceFaultSupply::Cow(PortalGrantWindow {
            operation: PortalOperation {
                carrier: owner.carrier(),
                mm: owner.mm(),
                incarnation: owner.incarnation(),
                sequence: NonZeroU64::new(seq).unwrap(),
            },
            mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
            range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            fault_page: fault_va,
            host_backing: None,
            fork_sequence: None,
        })
    };

    // 1. Stale incarnation (!= live ROOT_GENERATION) -> refused with zero grants published.
    let stale_root = unsafe {
        El1MmHandle::from_admitted_owner(
            carrier_id,
            ReservationMm::new(PARENT_MM).unwrap(),
            NonZeroU64::new(test_lane::ROOT_GENERATION + 1).unwrap(),
        )
    };
    let (svc_stale, id_stale, ctrl_stale, _) =
        c.take_fault_service(stale_root, mk_cow(stale_root, 11), 0x5200, 0x4200);
    serve_soft_native_root_cow_fault(&mut c.stage2, &c.stock, svc_stale, root_gpa).unwrap();
    assert_eq!(
        unsafe { &*ctrl_stale }.service.consume(id_stale),
        Ok(ServiceResult::Refused),
        "stale root incarnation must be refused by serve_soft_native_root_cow_fault"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);

    // 2. Wrong/unregistered root GPA with live incarnation -> refused with zero grants.
    let live_root = unsafe {
        El1MmHandle::from_admitted_owner(
            carrier_id,
            ReservationMm::new(PARENT_MM).unwrap(),
            NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
        )
    };
    let (svc_wrong_root, id_wrong, ctrl_wrong, _) =
        c.take_fault_service(live_root, mk_cow(live_root, 12), 0x5200, 0x4200);
    serve_soft_native_root_cow_fault(&mut c.stage2, &c.stock, svc_wrong_root, wrong_root).unwrap();
    assert_eq!(
        unsafe { &*ctrl_wrong }.service.consume(id_wrong),
        Ok(ServiceResult::Refused),
        "unregistered root GPA must be refused by serve_soft_native_root_cow_fault"
    );
    assert_eq!(c.cow_pool().ready(PARENT_MM).count(), 0);

    // 3. Authenticated live root + registered root GPA -> supplied cleanly.
    let (svc_ok, id_ok, ctrl_ok, _) =
        c.take_fault_service(live_root, mk_cow(live_root, 13), 0x5200, 0x4200);
    serve_soft_native_root_cow_fault(&mut c.stage2, &c.stock, svc_ok, root_gpa).unwrap();
    assert_eq!(
        unsafe { &*ctrl_ok }.service.consume(id_ok),
        Ok(ServiceResult::Supplied),
        "authenticated live root must be supplied by serve_soft_native_root_cow_fault"
    );
    assert_eq!(
        c.cow_pool().ready(PARENT_MM).count(),
        NativePhysicalGrants::<()>::REFILL_GRANTS
    );
    assert_eq!(c.stock.drain_at_teardown(&mut c.stage2), 1);
}

/// #4275: a `HostFileOp::MapShared` window source retained with
/// `inherit_window` maps the host file's own page directly into `SoftStage2`
/// (never a private byte copy), so stores through the child's supplied GPA are
/// immediately visible through an independent `MAP_SHARED` view and
/// `shared_futex_location` reports `SharedFutexLocation::File` with the exact
/// `(st_dev, st_ino, offset)`.
#[test]
fn soft_native_child_shared_window_fault_maps_host_file_live_and_reports_object_identity() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    struct SharedFileRetention {
        id: HostBackingIdentity,
        file: std::fs::File,
    }
    impl HostBackingRetention for SharedFileRetention {
        fn identity(&self) -> HostBackingIdentity {
            self.id
        }
        fn read(&self, _: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError> {
            Err(HostBackingReadError::Unavailable)
        }
        fn host_file(&self) -> Option<std::os::fd::OwnedFd> {
            self.file.try_clone().ok().map(Into::into)
        }
        fn host_file_metadata(&self) -> Option<carrick_hal::fork_stock::HostFileMetadata> {
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            if unsafe { libc::fstat(self.file.as_raw_fd(), &mut st) } != 0 {
                return None;
            }
            Some(carrick_hal::fork_stock::HostFileMetadata {
                device: st.st_dev as u64,
                inode: st.st_ino as u64,
                len: st.st_size as u64,
            })
        }
    }

    let mut c = FaultCarrier::new(true);
    let mut backing_file = tempfile::NamedTempFile::new().expect("temp shared file");
    backing_file.as_file().set_len(GUEST_PAGE_BYTES).unwrap();
    backing_file
        .write_all(&0x1122_3344u32.to_le_bytes())
        .unwrap();
    backing_file.flush().unwrap();

    let file_id =
        HostBackingIdentity::new(NonZeroU64::new(9).unwrap(), NonZeroU64::new(13).unwrap(), 0);
    let expected_identity =
        carrick_host::futex_key::shared_file_key_base(backing_file.as_file().as_raw_fd())
            .expect("stat temp file");
    let source: Arc<dyn HostBackingRetention> = Arc::new(SharedFileRetention {
        id: file_id,
        file: backing_file.as_file().try_clone().unwrap(),
    });
    c.stock
        .with_live_child_sources(c.child_owner, |sources| sources.inherit_window(source))
        .expect("child sources");

    let va = 0x7f00_3000_0000;
    let window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: c.child_owner.carrier(),
            mm: c.child_owner.mm(),
            incarnation: c.child_owner.incarnation(),
            sequence: NonZeroU64::new(31).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(3).unwrap(),
        range: ReservationRange::new(va, va + GUEST_PAGE_BYTES).unwrap(),
        fault_page: va,
        protection: ReservationProtection::READ_WRITE,
        host_backing: Some(file_id),
        fork_sequence: None,
    };
    let (svc, id, ctrl, reply) = c.take_fault_service(
        c.child_owner,
        ServiceFaultSupply::Backing(window),
        0x4800,
        0x3800,
    );
    serve_soft_native_child_fault(&mut c.stage2, &c.aperture, &c.stock, svc).unwrap();
    assert_eq!(
        unsafe { &*ctrl }.service.consume(id),
        Ok(ServiceResult::Supplied)
    );
    let claim = unsafe { &*reply }
        .descriptor()
        .claim_for_mm(CHILD_MM)
        .unwrap();
    let child_ipa = match claim.txn().unwrap().op {
        DescriptorOp::MapAlias {
            access:
                carrick_mmu_core::aarch64::descriptor_txn::AliasAccess::User {
                    writable: true,
                    executable: false,
                },
            span,
            target_ipa,
            ..
        } => {
            assert_eq!(span.va, va);
            assert_eq!(span.len, GUEST_PAGE_BYTES);
            target_ipa.raw()
        }
        other => panic!("expected MapAlias op for window backing, got {other:?}"),
    };
    drop(claim);

    let loc = c
        .stage2
        .shared_futex_location(child_ipa + 0x40, 4)
        .expect("shared futex location for child window");
    assert_eq!(
        loc.key(),
        carrick_guest_mem::SharedFutexKey::File {
            identity: expected_identity,
            offset: 0x40,
        }
    );

    // Store through a separate host MAP_SHARED view of the same file; the
    // child's supplied GPA must observe it immediately (live window, not copy).
    let raw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            GUEST_PAGE_BYTES as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            backing_file.as_file().as_raw_fd(),
            0,
        )
    };
    assert_ne!(raw, libc::MAP_FAILED);
    let word_ptr = unsafe { raw.cast::<u8>().add(0x40).cast::<u32>() };
    unsafe { word_ptr.write_volatile(0xaabb_ccdd) };
    let mut got = [0u8; 4];
    c.stage2.read_gpa_bytes(child_ipa + 0x40, &mut got).unwrap();
    unsafe {
        libc::munmap(raw, GUEST_PAGE_BYTES as usize);
    }
    assert_eq!(u32::from_le_bytes(got), 0xaabb_ccdd);
}
