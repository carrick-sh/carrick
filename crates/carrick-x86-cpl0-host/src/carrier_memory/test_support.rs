#![allow(clippy::unwrap_used)]
use super::*;
use carrick_guest_arch::{ContextGeneration, MmGeneration};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct TestMemoryIo {
    pub(super) regions: Mutex<HashMap<u32, CarrierMemoryRegion>>,
}

impl CarrierMemoryIo for TestMemoryIo {
    fn carrier_slot_limit(&self) -> Result<u32, carrick_hal::OsError> {
        Ok(512)
    }
    unsafe fn set_user_memory_region(
        &self,
        region: CarrierMemoryRegion,
    ) -> Result<(), carrick_hal::OsError> {
        let mut regions = self.regions.lock().unwrap();
        if region.memory_size == 0 {
            regions.remove(&region.slot);
        } else {
            regions.insert(region.slot, region);
        }
        Ok(())
    }
    fn signal_msi(&self, _: u32, _: u32) -> Result<(), carrick_hal::OsError> {
        Err(carrick_hal::OsError::new("unused test MSI"))
    }
}

pub struct MemoryTestIo {
    io: Box<dyn CarrierMemoryIo>,
    calls: std::sync::atomic::AtomicUsize,
    fail_at: std::sync::atomic::AtomicUsize,
}
impl MemoryTestIo {
    pub fn new(io: impl CarrierMemoryIo) -> Self {
        Self {
            io: Box::new(io),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_at: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }
    pub fn fail_region_call(&self, call: usize) {
        self.calls.store(0, Ordering::Relaxed);
        self.fail_at.store(call, Ordering::Relaxed);
    }
    pub fn clear_region_failure(&self) {
        self.fail_at.store(usize::MAX, Ordering::Relaxed);
    }
}
impl CarrierMemoryIo for MemoryTestIo {
    fn carrier_slot_limit(&self) -> Result<u32, carrick_hal::OsError> {
        self.io.carrier_slot_limit()
    }
    unsafe fn set_user_memory_region(
        &self,
        region: CarrierMemoryRegion,
    ) -> Result<(), carrick_hal::OsError> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        if call == self.fail_at.load(Ordering::Relaxed) {
            return Err(carrick_hal::OsError::new(
                "injected slot publication failure",
            ));
        }
        unsafe { self.io.set_user_memory_region(region) }
    }
    fn signal_msi(&self, address_lo: u32, data: u32) -> Result<(), carrick_hal::OsError> {
        self.io.signal_msi(address_lo, data)
    }
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn root(pa: u64) -> RootGpa {
    RootGpa::page_aligned(FrameGpa::new(pa)).unwrap()
}
fn backing(pa: u64, len: usize, tag: u64) -> PreparedBacking {
    PreparedBacking {
        extent: Arc::new(BackingExtent::private(FrameGpa::new(pa), len).unwrap()),
        identity: BackingIdentity {
            frame_id: nz(tag),
            mapping_id: nz(tag),
            owner_generation: nz(tag),
            inventory_revision: nz(tag),
        },
    }
}

pub fn one_memslot_authenticates_each_inventoried_frame_independently(_make: fn() -> MemoryTestIo) {
    let mut memory = CarrierMemory::new(_make()).unwrap();
    let handle = memory
        .install(&[backing(0x800000, 3 * PAGE as usize, 9)])
        .unwrap()[0];
    let first = backing(0x900000, PAGE as usize, 11).identity;
    let second = backing(0xa00000, PAGE as usize, 12).identity;
    memory
        .bind_frame_identities(
            handle,
            &[
                (FrameGpa::new(0x800000), first),
                (FrameGpa::new(0x801000), second),
            ],
        )
        .unwrap();
    let map = |gpa, identity| DescriptorOp::Map {
        span: PageSpan::new(0x4000, PAGE),
        output: FrameGpa::new(gpa),
        permissions: Permissions {
            writable: true,
            executable: false,
            user: true,
        },
        size: LeafSize::Page,
        resident: true,
        backing: identity,
    };
    assert!(memory.authenticate(nz(1), map(0x800000, first)).is_ok());
    assert!(memory.authenticate(nz(1), map(0x801000, second)).is_ok());
    assert!(memory.authenticate(nz(1), map(0x800000, second)).is_err());
    assert!(memory.authenticate(nz(1), map(0x801000, first)).is_err());
    assert!(memory.authenticate(nz(1), map(0x802000, first)).is_err());
}

pub fn carrier_publication_requires_an_already_applied_guest_edit(_make: fn() -> MemoryTestIo) {
    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.install_root(nz(1), context).unwrap();
    let data = backing(0x800000, 4096, 2);
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(1),
        },
        root: context.root,
        tables: &[root(0x2000), root(0x3000), root(0x4000)],
        op: DescriptorOp::Map {
            span: PageSpan::new(0x4000, PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            size: LeafSize::Page,
            resident: true,
            backing: data.identity,
        },
    };
    let mut inventory = Inventory {
        live: false,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    memory.prepare(&[data], &mut inventory).unwrap();
    let forged = GuestMmuPublication {
        revision: GuestMmuPublication::REVISION,
        outcome: GuestMmuPublication::APPLIED,
        mm_key: 1,
        root_gpa: 0x1000,
        generation: 1,
        edit_identity: txn.edit_identity(),
        span_va: 0x4000,
        span_len: PAGE,
        live_stores: 4,
        tables_linked: 3,
    };
    assert!(
        memory
            .publish(&txn, forged, SettlementCustody::EditorHeld, &mut inventory)
            .is_err()
    );
    assert!(memory.is_quarantined());
    assert_eq!(memory.words().load(0x1000).unwrap(), 0);
}
pub fn failed_second_memslot_install_restores_custody_and_reuses_slot_zero(
    _make: fn() -> MemoryTestIo,
) {
    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.vm().fail_region_call(1);
    let a = backing(0x1000, PAGE as usize, 1);
    let b = backing(0x2000, PAGE as usize, 2);
    assert!(memory.install(&[a.clone(), b]).is_err());
    assert_eq!(
        memory.slot_count(),
        0,
        "all earlier physical publications must roll back"
    );
    assert_eq!(memory.retained_bytes(), 0);
    memory.vm().clear_region_failure();
    assert_eq!(
        memory.install(&[a]).unwrap()[0].slot_index(),
        0,
        "failed installs do not burn IDs"
    );
}
struct Inventory {
    live: bool,
    fail_publish: bool,
    fail_commit: bool,
    fail_rollback: bool,
}
impl InventoryTransaction for Inventory {
    fn publish(&mut self) -> Result<(), MemoryError> {
        self.live = true;
        if self.fail_publish {
            Err(error("injected inventory publish failure"))
        } else {
            Ok(())
        }
    }
    fn commit(&mut self, _: &GuestMmuPublication) -> Result<(), MemoryError> {
        if self.fail_commit {
            Err(error("injected inventory commit failure"))
        } else {
            Ok(())
        }
    }
    fn rollback(&mut self) -> Result<(), MemoryError> {
        if self.fail_rollback {
            Err(error("injected rollback failure"))
        } else {
            self.live = false;
            Ok(())
        }
    }
}
pub fn inventory_failure_before_guest_edit_rolls_back_and_after_edit_quarantines(
    _make: fn() -> MemoryTestIo,
) {
    for fail_commit in [false, true] {
        let mut memory = CarrierMemory::new(_make()).unwrap();
        memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
        let context = AddressContext {
            root: root(0x1000),
            mm: MmGeneration::new(nz(1)),
            generation: ContextGeneration::new(nz(1)),
        };
        memory.install_root(nz(1), context).unwrap();
        let data = backing(0x800000, 4096, 2);
        let tables = [root(0x2000), root(0x3000), root(0x4000)];
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(1),
            },
            root: context.root,
            tables: &tables,
            op: DescriptorOp::Map {
                span: PageSpan::new(0x4000, PAGE),
                output: FrameGpa::new(0x800000),
                permissions: Permissions {
                    writable: true,
                    executable: false,
                    user: true,
                },
                size: LeafSize::Page,
                resident: true,
                backing: data.identity,
            },
        };
        let before = memory.read(FrameGpa::new(0x1000), 0x4000).unwrap();
        let mut inventory = Inventory {
            live: false,
            fail_publish: !fail_commit,
            fail_commit,
            fail_rollback: false,
        };
        if !fail_commit {
            assert!(memory.prepare(&[data], &mut inventory).is_err());
            assert!(!inventory.live);
            assert_eq!(memory.slot_count(), 1);
            assert_eq!(memory.read(FrameGpa::new(0x1000), 0x4000).unwrap(), before);
            assert!(memory.read(FrameGpa::new(0x800000), 1).is_err());
        } else {
            memory.prepare(&[data], &mut inventory).unwrap();
            // Fixture-only guest executor: CarrierMemory::publish must consume
            // the result without authoring or undoing a descriptor.
            let receipt = execute_descriptor_txn(
                &memory.words(),
                &txn,
                context.root,
                &mut InlineJournal::new(),
            );
            let publication = GuestMmuPublication::from_x86_receipt(&txn, &receipt).unwrap();
            assert!(
                memory
                    .publish(
                        &txn,
                        publication,
                        SettlementCustody::EditorHeld,
                        &mut inventory
                    )
                    .is_err()
            );
            assert!(memory.is_quarantined());
            assert!(inventory.live);
            assert_eq!(memory.slot_count(), 2);
            assert_ne!(memory.words().load(0x1000).unwrap(), 0);
        }
    }
}
pub fn inventory_rollback_failure_quarantines_and_retains_registered_bytes(
    _make: fn() -> MemoryTestIo,
) {
    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.install_root(nz(1), context).unwrap();
    let data = backing(0x800000, 4096, 2);
    let mut inventory = Inventory {
        live: false,
        fail_publish: true,
        fail_commit: false,
        fail_rollback: true,
    };
    assert!(memory.prepare(&[data], &mut inventory).is_err());
    assert!(memory.is_quarantined());
    assert_eq!(memory.slot_count(), 2);
    assert!(memory.install(&[backing(0x900000, 4096, 3)]).is_err());
    assert!(memory.read(FrameGpa::new(0x1000), 8).is_err());
}
pub fn extent_custody_scales_in_bytes_not_page_slots(_make: fn() -> MemoryTestIo) {
    for pages in [16, 64, 256] {
        let mut memory = CarrierMemory::new(_make()).unwrap();
        memory
            .install(&[backing(0x100000, pages * 4096, 1)])
            .unwrap();
        assert_eq!(memory.slot_count(), 1);
        assert_eq!(memory.retained_bytes(), pages * 4096);
    }
}
pub fn physical_alias_unlink_visits_only_touched_edges_at_three_populations(
    _make: fn() -> MemoryTestIo,
) {
    for population in [16, 128, 512] {
        let mut memory = CarrierMemory::new(_make()).unwrap();
        let handle = memory.install(&[backing(0x100000, 4096, 1)]).unwrap()[0];
        let context = AddressContext {
            root: root(0x100000),
            mm: MmGeneration::new(nz(1)),
            generation: ContextGeneration::new(nz(1)),
        };
        let aliases = memory.aliases.entry(nz(1)).or_default();
        for index in 0..population {
            let span = PageSpan::new(0x10000 + index * 3 * PAGE, 2 * PAGE);
            aliases.insert(
                span.va,
                Alias {
                    slot: handle.slot,
                    span,
                    inherited: None,
                },
            );
        }
        for _ in 0..population {
            memory.holds.alias(handle.slot, key(nz(1))).unwrap();
        }
        memory.remove_aliases(nz(1), PageSpan::new(0x10000 + PAGE, PAGE), context);
        assert_eq!(
            memory.alias_visits, 1,
            "512 unrelated edges cannot amplify unlink"
        );
        assert_eq!(memory.aliases[&nz(1)][&0x10000].span.len, PAGE);
        assert_eq!(memory.holds.alias_count(handle.slot), population as usize);
    }
}
struct TestDrain {
    calls: usize,
    fail: bool,
}
// SAFETY: these unit cases register no CPUs; the test contexts have no live
// translation users. Failure injection tests the receipt ordering only.
unsafe impl TranslationDrain for TestDrain {
    fn drain(&mut self, _: ShootdownPlan) -> Result<(), MemoryError> {
        self.calls += 1;
        if self.fail {
            Err(error("injected drain failure"))
        } else {
            Ok(())
        }
    }
}
struct Retirement {
    failed: bool,
    live: bool,
}
impl InventoryRetirement for Retirement {
    fn retire(&mut self, _: BackingIdentity) -> Result<(), MemoryError> {
        self.live = false;
        if self.failed {
            Err(error("injected retirement failure"))
        } else {
            Ok(())
        }
    }
    fn rollback(&mut self) -> Result<(), MemoryError> {
        self.live = true;
        Ok(())
    }
}
pub fn drain_failure_retains_slot_and_retirement_failure_reinstalls_same_generation(
    _make: fn() -> MemoryTestIo,
) {
    let mut memory = CarrierMemory::new(_make()).unwrap();
    let handle = memory.install(&[backing(0x100000, 4096, 1)]).unwrap()[0];
    let context = AddressContext {
        root: root(0x100000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.holds.alias(handle.slot, key(nz(1))).unwrap();
    memory
        .holds
        .unalias(handle.slot, key(nz(1)), SlotDrain(context))
        .unwrap();
    let mut drain = TestDrain {
        calls: 0,
        fail: true,
    };
    let mut retirement = Retirement {
        failed: true,
        live: true,
    };
    assert!(memory.revoke(handle, &mut drain, &mut retirement).is_err());
    assert_eq!(memory.slot_count(), 1);
    assert!(retirement.live);
    drain.fail = false;
    assert!(memory.revoke(handle, &mut drain, &mut retirement).is_err());
    assert_eq!(memory.record(handle).unwrap().handle, handle);
    assert!(retirement.live);
    assert!(!memory.is_quarantined());
    retirement.failed = false;
    memory.revoke(handle, &mut drain, &mut retirement).unwrap();
    assert_eq!(memory.slot_count(), 0);
    assert!(!retirement.live);
    let replacement = memory.install(&[backing(0x100000, 4096, 2)]).unwrap()[0];
    assert_eq!(replacement.slot, handle.slot);
    assert_ne!(replacement.generation, handle.generation);
}

pub fn two_live_vms_reject_each_others_local_mm_backing_capabilities(_make: fn() -> MemoryTestIo) {
    let mut first = CarrierMemory::new(_make()).unwrap();
    let mut second = CarrierMemory::new(_make()).unwrap();
    let first_handle = first.install(&[backing(0x1000, PAGE as usize, 1)]).unwrap()[0];
    let second_handle = second
        .install(&[backing(0x1000, PAGE as usize, 1)])
        .unwrap()[0];
    assert_eq!(first_handle.slot_index(), second_handle.slot_index());
    assert_eq!(first_handle.generation(), second_handle.generation());
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    first.install_root(nz(1), context).unwrap();
    second.install_root(nz(1), context).unwrap();
    assert_eq!(first.root(nz(1)), second.root(nz(1)));
    assert!(
        first.record(second_handle).is_err(),
        "foreign VM handle authenticated as local backing"
    );
    assert!(second.record(first_handle).is_err());
    let edge = first.share(first_handle).unwrap();
    assert!(second.attach_shared(nz(1), &edge).is_err());
    assert!(
        second
            .bind_frame_identities(
                first_handle,
                &[(
                    FrameGpa::new(0x1000),
                    backing(0x2000, PAGE as usize, 2).identity
                )]
            )
            .is_err()
    );
    first.write(FrameGpa::new(0x1000), b"A").unwrap();
    second.write(FrameGpa::new(0x1000), b"B").unwrap();
    assert_eq!(first.read(FrameGpa::new(0x1000), 1).unwrap(), b"A");
    assert_eq!(second.read(FrameGpa::new(0x1000), 1).unwrap(), b"B");
}

pub fn inherited_inventory_edges_authorize_only_selected_child_pages(_make: fn() -> MemoryTestIo) {
    use carrick_hal::{
        FrameEventCapacity, FrameId, FrameInventoryEvent, FrameLength, MappingGeneration, MemPerms,
    };
    use carrick_kernel::kernel::frame_inventory::FrameInventoryAuthority;
    use carrick_kernel::kernel::{FrameOwner, MmId, ObjectIdRegistry};
    let authority = Arc::new(FrameInventoryAuthority::new());
    let ids = Arc::new(ObjectIdRegistry::new());
    let parent_mm = ids.mm_id().unwrap();
    let child_mm = ids.mm_id().unwrap();
    let inventory_row = |mm: MmId, inherited: Option<FrameId>, gpa: u64| {
        let mut reservation = authority
            .reserve(
                &ids,
                usize::from(inherited.is_none()),
                1,
                FrameEventCapacity::for_event_count(2).unwrap(),
            )
            .unwrap();
        let transaction = reservation.transaction();
        let frame = inherited.unwrap_or_else(|| reservation.claim_frame().unwrap());
        let mapping = reservation.claim_mapping().unwrap();
        let generation = MappingGeneration::from_backend_counter(nz(1));
        reservation
            .push(FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: carrick_guest_mem::Gpa::new(gpa),
                length: FrameLength::from_mapping_extent(nz(PAGE)),
                permissions: MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            })
            .unwrap();
        reservation
            .push(FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .unwrap();
        let (_, receipt) = authority
            .apply_with_receipt(
                FrameOwner::GuestMm(carrick_hal::GuestFrameOwner {
                    native_mm: MmGeneration::new(nz(mm.raw())),
                    root_generation: ContextGeneration::new(nz(1)),
                }),
                reservation.commit(()),
            )
            .unwrap();
        (
            BackingIdentity {
                frame_id: nz(frame.raw()),
                mapping_id: nz(mapping.raw()),
                owner_generation: nz(1),
                inventory_revision: nz(receipt.revision()),
            },
            receipt,
        )
    };
    let (first, _) = inventory_row(parent_mm, None, 0x800000);
    let (adjacent, _) = inventory_row(parent_mm, None, 0x801000);
    let (child_identity, child_receipt) = inventory_row(
        child_mm,
        Some(FrameId::from_kernel_allocation(first.frame_id)),
        0x800000,
    );
    let (child_adjacent, _) = inventory_row(
        child_mm,
        Some(FrameId::from_kernel_allocation(adjacent.frame_id)),
        0x801000,
    );
    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.install(&[backing(0x1000, 0x8000, 90)]).unwrap();
    let data = memory.install(&[backing(0x800000, 0x2000, 91)]).unwrap()[0];
    memory
        .bind_frame_identities(
            data,
            &[
                (FrameGpa::new(0x800000), first),
                (FrameGpa::new(0x801000), adjacent),
            ],
        )
        .unwrap();
    let contexts = [parent_mm, child_mm].map(|mm| AddressContext {
        root: root(if mm == parent_mm { 0x1000 } else { 0x5000 }),
        mm: MmGeneration::new(nz(mm.raw())),
        generation: ContextGeneration::new(nz(1)),
    });
    for context in contexts {
        memory.install_root(context.mm.raw(), context).unwrap();
    }
    let map = |context: AddressContext<RootGpa>, va, gpa, identity| DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: context.mm.raw(),
            generation: nz(1),
        },
        root: context.root,
        tables: &[],
        op: DescriptorOp::Map {
            span: PageSpan::new(va, PAGE),
            output: FrameGpa::new(gpa),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            size: LeafSize::Page,
            resident: true,
            backing: identity,
        },
    };
    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    for (index, context) in contexts.into_iter().enumerate() {
        let tables = if index == 0 {
            [root(0x2000), root(0x3000), root(0x4000)]
        } else {
            [root(0x6000), root(0x7000), root(0x8000)]
        };
        let mut txn = map(context, 0x4000, 0x800000, first);
        txn.op = DescriptorOp::Prepare {
            span: PageSpan::new(0x4000, PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(0x4000, PAGE),
            backing: first,
        };
        txn.tables = &tables;
        let receipt = execute_descriptor_txn(
            &memory.words(),
            &txn,
            context.root,
            &mut InlineJournal::new(),
        );
        let publication = GuestMmuPublication::from_x86_receipt(&txn, &receipt).unwrap();
        if index == 0 {
            memory
                .publish(
                    &txn,
                    publication,
                    SettlementCustody::EditorHeld,
                    &mut inventory,
                )
                .unwrap();
        }
    }
    let selection = carrick_el1_abi::PortalForkCustody::Frame {
        va: 0x4000,
        ipa: 0x800000,
        len: PAGE,
        shared: false,
    };
    let projection = authority.physical_projection(Arc::clone(&ids));
    assert!(matches!(
        memory.select_inherited_frames(
            AddressContext {
                generation: ContextGeneration::new(nz(2)),
                ..contexts[0]
            },
            selection,
            &*projection
        ),
        Err(InheritedFrameSelectionError::Invariant(_))
    ));
    let empty_inventory = Arc::new(FrameInventoryAuthority::new());
    assert!(matches!(
        memory.select_inherited_frames(
            contexts[0],
            selection,
            &*empty_inventory.physical_projection(Arc::clone(&ids))
        ),
        Err(InheritedFrameSelectionError::MappingGone)
    ));
    let edge = memory
        .select_inherited_frames(
            contexts[0],
            selection,
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .unwrap()
        .remove(0);
    assert!(
        memory
            .authenticate(
                contexts[1].mm.raw(),
                map(contexts[1], 0x4000, 0x800000, child_identity).op
            )
            .is_err()
    );
    assert!(
        memory
            .attach_inherited_frame(
                contexts[1],
                &edge,
                first,
                &child_receipt,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_err()
    );
    let changed_parent = AddressContext {
        generation: ContextGeneration::new(nz(2)),
        ..contexts[0]
    };
    memory.roots.insert(contexts[0].mm.raw(), changed_parent);
    assert!(
        memory
            .attach_inherited_frame(
                contexts[1],
                &edge,
                child_identity,
                &child_receipt,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_err()
    );
    memory.roots.insert(contexts[0].mm.raw(), contexts[0]);
    assert!(
        memory
            .attach_inherited_frame(
                contexts[1],
                &edge,
                child_identity,
                &child_receipt,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_err(),
        "private inheritance must reject writable parent and child aliases"
    );
    assert_eq!(memory.holds.alias_count(data.slot), 1);
    let shared = memory
        .select_inherited_frames(
            contexts[0],
            carrick_el1_abi::PortalForkCustody::Frame {
                va: 0x4000,
                ipa: 0x800000,
                len: PAGE,
                shared: true,
            },
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .unwrap()
        .remove(0);
    memory
        .attach_inherited_frame(
            contexts[1],
            &shared,
            child_identity,
            &child_receipt,
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .unwrap();
    memory.remove_aliases(
        contexts[1].mm.raw(),
        PageSpan::new(0x4000, PAGE),
        contexts[1],
    );
    for context in contexts {
        // The stopped fixture executes the guest's permission publication.
        // Physical attachment must observe it, never author these stores.
        let txn = DescriptorTxn {
            op: DescriptorOp::ArmCow(PageSpan::new(0x4000, PAGE)),
            ..map(context, 0x4000, 0x800000, first)
        };
        let receipt = execute_descriptor_txn(
            &memory.words(),
            &txn,
            context.root,
            &mut InlineJournal::new(),
        );
        assert!(GuestMmuPublication::from_x86_receipt(&txn, &receipt).is_some());
        if context == contexts[0] {
            assert!(
                memory
                    .attach_inherited_frame(
                        contexts[1],
                        &edge,
                        child_identity,
                        &child_receipt,
                        &*authority.physical_projection(Arc::clone(&ids))
                    )
                    .is_err(),
                "one read-only leaf cannot license the other writable alias"
            );
        }
    }
    memory
        .attach_inherited_frame(
            contexts[1],
            &edge,
            child_identity,
            &child_receipt,
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .unwrap();
    assert!(
        memory
            .authenticate(
                contexts[1].mm.raw(),
                map(contexts[1], 0x4000, 0x800000, child_identity).op
            )
            .is_ok()
    );
    assert!(
        memory
            .authenticate(
                contexts[1].mm.raw(),
                map(contexts[1], 0x5000, 0x801000, adjacent).op
            )
            .is_err()
    );
    let prepare = |va, gpa, identity| DescriptorTxn {
        op: DescriptorOp::Prepare {
            span: PageSpan::new(va, PAGE),
            output: FrameGpa::new(gpa),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(va, PAGE),
            backing: identity,
        },
        ..map(contexts[1], va, gpa, identity)
    };
    assert!(
        memory
            .admit_guest_edit(&prepare(0x4000, 0x800000, child_identity))
            .is_ok()
    );
    assert!(
        memory
            .admit_guest_edit(&prepare(0x4000, 0x800000, first))
            .is_err()
    );
    assert!(
        memory
            .admit_guest_edit(&prepare(0x5000, 0x801000, child_adjacent))
            .is_err(),
        "a valid child inventory row cannot authorize an unselected adjacent page"
    );
    assert_eq!(
        memory.slot_count(),
        2,
        "inheritance must not allocate a memslot"
    );
    assert_eq!(memory.holds.alias_count(data.slot), 2);
    assert!(
        memory
            .attach_inherited_frame(
                contexts[1],
                &edge,
                child_identity,
                &child_receipt,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_err()
    );
    let stale = AddressContext {
        generation: ContextGeneration::new(nz(2)),
        ..contexts[1]
    };
    assert!(
        memory
            .attach_inherited_frame(
                stale,
                &edge,
                child_identity,
                &child_receipt,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_err()
    );
    let mut transition = authority
        .reserve(&ids, 0, 0, FrameEventCapacity::for_event_count(1).unwrap())
        .unwrap();
    transition
        .push(FrameInventoryEvent::ProtectMapping {
            transaction: transition.transaction(),
            mapping: carrick_hal::MappingId::from_kernel_allocation(first.mapping_id),
            generation: MappingGeneration::from_backend_counter(nz(2)),
            permissions: MemPerms {
                read: true,
                write: false,
                exec: false,
            },
        })
        .unwrap();
    authority
        .apply(
            FrameOwner::GuestMm(contexts[0].into()),
            transition.commit(()),
        )
        .unwrap();
    assert!(
        memory
            .select_inherited_frames(
                contexts[0],
                selection,
                &*authority.physical_projection(Arc::clone(&ids))
            )
            .is_ok(),
        "protect advancing mapping generation must keep the inherited page live"
    );
    memory.remove_aliases(
        contexts[0].mm.raw(),
        PageSpan::new(0x4000, PAGE),
        contexts[0],
    );
    assert_eq!(
        memory.holds.alias_count(data.slot),
        1,
        "child retains physical custody after parent unlink"
    );
    let mut drain = TestDrain {
        calls: 0,
        fail: false,
    };
    let mut retirement = Retirement {
        failed: false,
        live: true,
    };
    assert!(memory.revoke(data, &mut drain, &mut retirement).is_err());
    assert!(
        retirement.live,
        "child alias must prevent physical inventory retirement"
    );
    assert_eq!(drain.calls, 0);
    memory.remove_aliases(
        contexts[1].mm.raw(),
        PageSpan::new(0x4000, PAGE),
        contexts[1],
    );
    assert!(
        memory
            .authenticate(
                contexts[1].mm.raw(),
                map(contexts[1], 0x4000, 0x800000, child_identity).op
            )
            .is_err()
    );
    memory.revoke(data, &mut drain, &mut retirement).unwrap();
    assert!(!retirement.live);
    assert_eq!(drain.calls, 2);
}

pub fn inherited_prepared_leaf_retains_exact_storage_without_committing_it(
    _make: fn() -> MemoryTestIo,
) {
    let gpa = FrameGpa::new(0x800000);
    let prepared = gpa.raw() | USER | PREPARED | PRIVATE | COW | MAY_WRITE;
    assert!(inherited_leaf_names(prepared, PAGE, gpa));
    assert!(!inherited_leaf_names(prepared | RETIRED, PAGE, gpa));
    assert!(!inherited_leaf_names(prepared | PRESENT, PAGE, gpa));
    assert!(!inherited_leaf_names(
        prepared,
        PAGE,
        FrameGpa::new(0x801000)
    ));
    assert!(!inherited_leaf_names(prepared & !USER, PAGE, gpa));
    assert!(!inherited_leaf_names(prepared, 0x200000, gpa));
    assert!(inherited_leaf_names(
        (prepared & !PREPARED) | PRESENT,
        PAGE,
        gpa
    ));
}

pub fn inherited_compound_inventory_authenticates_only_exact_live_owner_pages(
    _make: fn() -> MemoryTestIo,
) {
    use carrick_hal::{
        FrameEventCapacity, FrameInventoryEvent, FrameLength, MappingGeneration, MemPerms,
    };
    use carrick_kernel::kernel::{FrameInventoryAuthority, FrameOwner, ObjectIdRegistry};
    let authority = Arc::new(FrameInventoryAuthority::new());
    let ids = Arc::new(ObjectIdRegistry::new());
    let mm = ids.mm_id().unwrap();
    let other_mm = ids.mm_id().unwrap();
    let owner = carrick_hal::GuestFrameOwner {
        native_mm: carrick_hal::MmGeneration::new(nz(mm.raw())),
        root_generation: carrick_guest_arch::ContextGeneration::new(nz(1)),
    };
    let other_owner = carrick_hal::GuestFrameOwner {
        native_mm: carrick_hal::MmGeneration::new(nz(other_mm.raw())),
        ..owner
    };
    let publish = |owner: FrameOwner| {
        let mut reservation = authority
            .reserve(&ids, 1, 1, FrameEventCapacity::for_event_count(2).unwrap())
            .unwrap();
        let transaction = reservation.transaction();
        let frame = reservation.claim_frame().unwrap();
        let mapping = reservation.claim_mapping().unwrap();
        let generation = MappingGeneration::from_backend_counter(nz(1));
        reservation
            .push(FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: carrick_guest_mem::Gpa::new(0x800000),
                length: FrameLength::from_mapping_extent(nz(0x4000)),
                permissions: MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            })
            .unwrap();
        reservation
            .push(FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .unwrap();
        let (_, receipt) = authority
            .apply_with_receipt(owner, reservation.commit(()))
            .unwrap();
        BackingIdentity {
            frame_id: nz(frame.raw()),
            mapping_id: nz(mapping.raw()),
            owner_generation: nz(1),
            inventory_revision: nz(receipt.revision()),
        }
    };
    let identity = publish(FrameOwner::GuestMm(owner));
    assert!(inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        identity,
        FrameGpa::new(0x801000)
    ));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        other_owner,
        identity,
        FrameGpa::new(0x801000)
    ));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        BackingIdentity {
            frame_id: nz(identity.frame_id.get() + 1),
            ..identity
        },
        FrameGpa::new(0x801000)
    ));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        BackingIdentity {
            mapping_id: nz(identity.mapping_id.get() + 1),
            ..identity
        },
        FrameGpa::new(0x801000)
    ));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        identity,
        FrameGpa::new(0x804000)
    ));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        identity,
        FrameGpa::new(0x801001)
    ));
    let host_identity = publish(FrameOwner::HostMm(mm));
    assert!(!inventory_page_live(
        &*authority.physical_projection(Arc::clone(&ids)),
        owner,
        host_identity,
        FrameGpa::new(0x801000)
    ));
}

/// Retire-child fixture: one root arena slot with a CR3 root per MM, and
/// the real frame inventory projection.
struct RetireFixture {
    memory: CarrierMemory<MemoryTestIo>,
    /// Carrier MM keys are kernel MM ids; `mms[n - 1]` is fixture MM `n`.
    mms: Vec<carrick_kernel::kernel::MmId>,
    authority: Arc<carrick_kernel::kernel::frame_inventory::FrameInventoryAuthority>,
    ids: Arc<carrick_kernel::kernel::ObjectIdRegistry>,
}

impl RetireFixture {
    /// MMs 1..=`mms`, MM `n` rooted at `n * PAGE` in one arena slot.
    fn new(count: u64, _make: fn() -> MemoryTestIo) -> Self {
        let ids = Arc::new(carrick_kernel::kernel::ObjectIdRegistry::new());
        let mut fixture = Self {
            memory: CarrierMemory::new(_make()).unwrap(),
            mms: (0..count).map(|_| ids.mm_id().unwrap()).collect(),
            authority: Arc::new(
                carrick_kernel::kernel::frame_inventory::FrameInventoryAuthority::new(),
            ),
            ids,
        };
        fixture
            .memory
            .install(&[backing(PAGE, (count * PAGE) as usize, 900)])
            .unwrap();
        for mm in 1..=count {
            let context = fixture.context(mm);
            fixture
                .memory
                .install_root(fixture.key(mm), context)
                .unwrap();
        }
        fixture
    }

    fn key(&self, mm: u64) -> NonZeroU64 {
        nz(self.mms[(mm - 1) as usize].raw())
    }

    fn context(&self, mm: u64) -> AddressContext<RootGpa> {
        AddressContext {
            root: root(mm * PAGE),
            mm: MmGeneration::new(self.key(mm)),
            generation: ContextGeneration::new(nz(1)),
        }
    }

    fn inventory(&self) -> Arc<dyn carrick_hal::PhysicalFrameInventory> {
        self.authority.physical_projection(Arc::clone(&self.ids))
    }

    /// A data slot admitted to each of `mms`.
    fn slot(&mut self, pa: u64, tag: u64, mms: &[u64]) -> BackingHandle {
        self.slot_with(backing(pa, PAGE as usize, tag), mms)
    }

    fn slot_with(&mut self, prepared: PreparedBacking, mms: &[u64]) -> BackingHandle {
        let handle = self.memory.install(&[prepared]).unwrap()[0];
        let edge = self.memory.share(handle).unwrap();
        for mm in mms {
            self.memory.attach_shared(self.key(*mm), &edge).unwrap();
        }
        handle
    }

    /// A descriptor alias of `mm` naming `handle` (as `publish` records one).
    fn alias(&mut self, mm: u64, handle: BackingHandle, va: u64, inherited: Option<u64>) {
        let key = self.key(mm);
        self.memory
            .holds
            .alias(handle.slot, super::key(key))
            .unwrap();
        let slot = self.memory.slots.get_mut(&handle.slot).unwrap();
        if let Some(gpa) = inherited {
            slot.inherited_identities
                .insert((key, gpa), slot.backing.identity);
        }
        self.memory.aliases.entry(key).or_default().insert(
            va,
            Alias {
                slot: handle.slot,
                span: PageSpan::new(va, PAGE),
                inherited: inherited.map(FrameGpa::new),
            },
        );
    }

    /// A drain owed to `mm`'s context on `handle` (as `remove_aliases`
    /// records one).
    fn owe_drain(&mut self, mm: u64, handle: BackingHandle) {
        let context = self.context(mm);
        let key = key(self.key(mm));
        self.memory.holds.alias(handle.slot, key).unwrap();
        self.memory
            .holds
            .unalias(handle.slot, key, SlotDrain(context))
            .unwrap();
    }

    /// Publish one fresh inventory row of a fresh frame in `mm` at `gpa`.
    fn map_frame(&self, mm: u64, gpa: u64) -> (carrick_hal::FrameId, carrick_hal::MappingId) {
        use carrick_hal::{
            FrameEventCapacity, FrameInventoryEvent, FrameLength, MappingGeneration,
        };
        let mut reservation = self
            .authority
            .reserve(
                &self.ids,
                1,
                1,
                FrameEventCapacity::for_event_count(2).unwrap(),
            )
            .unwrap();
        let transaction = reservation.transaction();
        let frame = reservation.claim_frame().unwrap();
        let mapping = reservation.claim_mapping().unwrap();
        let generation = MappingGeneration::from_backend_counter(nz(1));
        reservation
            .push(FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: carrick_guest_mem::Gpa::new(gpa),
                length: FrameLength::from_mapping_extent(nz(PAGE)),
                permissions: carrick_hal::MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            })
            .unwrap();
        reservation
            .push(FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .unwrap();
        self.authority
            .apply(
                carrick_kernel::kernel::FrameOwner::GuestMm(self.context(mm).into()),
                reservation.commit(()),
            )
            .unwrap();
        (frame, mapping)
    }

    fn retire(&mut self, mm: u64) -> Result<RetiredChild, MemoryError> {
        let absence = carrick_hal::fork_stock::SlotAbsence::scan(
            carrick_el1_abi::ReservationMm::new(self.key(mm).get()).unwrap(),
            [0],
        )
        .unwrap();
        let inventory = self.inventory();
        self.memory.retire_child(&absence, &*inventory)
    }

    fn allowed(&self, handle: BackingHandle) -> Vec<NonZeroU64> {
        self.memory
            .holds
            .admitted(handle.slot)
            .iter()
            .map(|mm| mm.raw())
            .collect()
    }
    fn alias_count(&self, handle: BackingHandle) -> usize {
        self.memory.holds.alias_count(handle.slot)
    }
    /// The slots `mm` holds anything in.
    fn held_by(&self, mm: u64) -> BTreeSet<u32> {
        self.memory.holds.held_by(key(self.key(mm))).collect()
    }

    /// The hold ledger's index matches its holds (H1 to H3).
    fn assert_admitted_exact(&self) {
        self.memory.holds.check_invariants().unwrap();
    }
}

pub fn retire_child_revokes_private_slots_and_keeps_slots_a_live_parent_shares(
    _make: fn() -> MemoryTestIo,
) {
    let mut fixture = RetireFixture::new(2, _make);
    let private = fixture.slot(0x800000, 91, &[2]);
    let shared = fixture.slot(0x900000, 92, &[1, 2]);
    fixture.alias(2, shared, 0x4000, Some(0x900000));
    fixture.owe_drain(1, shared);
    fixture.owe_drain(2, shared);
    fixture.owe_drain(2, private);
    let slots = fixture.memory.slot_count();
    fixture.assert_admitted_exact();

    let retired = fixture.retire(2).unwrap();

    assert_eq!(
        retired,
        RetiredChild {
            aliases: 1,
            revoked_slots: 1
        }
    );
    assert!(
        fixture.memory.record(private).is_err(),
        "private slot revoked"
    );
    assert_eq!(fixture.memory.slot_count(), slots - 1);
    let kept = fixture.memory.record(shared).unwrap();
    assert_eq!(
        fixture.allowed(shared),
        vec![fixture.key(1)],
        "child left the shared slot"
    );
    assert_eq!(fixture.alias_count(shared), 0);
    assert!(kept.inherited_identities.is_empty());
    // Drains of the retired context are gone with its holds; the live
    // parent's drain debt is untouched.
    assert_eq!(
        fixture.memory.holds.drains(shared.slot),
        [SlotDrain(fixture.context(1))]
    );
    assert!(fixture.held_by(2).is_empty());
    assert_eq!(fixture.held_by(1), BTreeSet::from([shared.slot]));
    assert!(fixture.memory.root(fixture.key(2)).is_none());
    assert!(fixture.memory.root(fixture.key(1)).is_some());
    assert!(!fixture.memory.aliases.contains_key(&fixture.key(2)));
    assert!(fixture.held_by(2).is_empty());
    fixture.assert_admitted_exact();
    assert!(!fixture.memory.is_quarantined());
}

pub fn grandchild_inherits_a_slot_after_its_parent_retired(_make: fn() -> MemoryTestIo) {
    let mut fixture = RetireFixture::new(3, _make);
    // MM 2 forked MM 3; both map the same inherited slot.
    let inherited = fixture.slot(0x800000, 91, &[2, 3]);
    fixture.alias(2, inherited, 0x4000, Some(0x800000));
    fixture.alias(3, inherited, 0x4000, Some(0x800000));

    let first = fixture.retire(2).unwrap();
    assert_eq!(
        first,
        RetiredChild {
            aliases: 1,
            revoked_slots: 0
        }
    );
    let kept = fixture.memory.record(inherited).unwrap();
    assert_eq!(fixture.allowed(inherited), vec![fixture.key(3)]);
    assert_eq!(fixture.alias_count(inherited), 1);
    assert_eq!(
        kept.inherited_identities
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![(fixture.key(3), 0x800000)]
    );
    fixture.assert_admitted_exact();

    // The grandchild now owns the slot alone; its retirement revokes it.
    let second = fixture.retire(3).unwrap();
    assert_eq!(
        second,
        RetiredChild {
            aliases: 1,
            revoked_slots: 1
        }
    );
    assert!(fixture.memory.record(inherited).is_err());
    fixture.assert_admitted_exact();
    assert!(fixture.held_by(2).is_empty() && fixture.held_by(3).is_empty());
}

/// #3127: a slot whose owner retired goes with whichever inheritor drops
/// its last hold, whether that hold was an alias or the drain debt of an
/// unmap, and no retirement refuses or waits on another. Owner 1 holds
/// slots A and B; inheritors 2 and 3 alias both. 2 unmaps B and 3 unmaps
/// A (the cross-unmap shape that once refused both retirements), then
/// each retires.
pub fn an_owner_retired_slot_goes_with_the_retirement_that_drops_its_last_hold(
    _make: fn() -> MemoryTestIo,
) {
    let mut fixture = RetireFixture::new(3, _make);
    let a = fixture.slot(0x800000, 91, &[1]);
    let b = fixture.slot(0x900000, 92, &[1]);
    for (mm, va) in [(2, 0x4000), (3, 0x4000)] {
        fixture.alias(mm, a, va, Some(0x800000));
        fixture.alias(mm, b, va + PAGE, Some(0x900000));
    }
    let slots = fixture.memory.slot_count();
    let owner = fixture.retire(1).unwrap();
    assert_eq!(owner.revoked_slots, 0, "the inheritors still alias both");
    // Each inheritor unmaps the other's slot: the production unlink.
    let (two, three) = (fixture.context(2), fixture.context(3));
    fixture
        .memory
        .remove_aliases(fixture.key(2), PageSpan::new(0x4000 + PAGE, PAGE), two);
    fixture
        .memory
        .remove_aliases(fixture.key(3), PageSpan::new(0x4000, PAGE), three);
    assert!(!fixture.memory.is_quarantined());
    fixture.assert_admitted_exact();
    // 2 still aliases A and owes B a drain; 3 aliases B and owes A one.
    let second = fixture.retire(2).unwrap();
    assert_eq!(second.revoked_slots, 0, "3 still holds both");
    assert_eq!(fixture.memory.slot_count(), slots);
    let last = fixture.retire(3).unwrap();
    assert_eq!(
        last,
        RetiredChild {
            aliases: 1,
            revoked_slots: 2
        },
        "A's last hold was 3's drain debt, B's was 3's alias"
    );
    assert!(fixture.memory.record(a).is_err() && fixture.memory.record(b).is_err());
    assert_eq!(fixture.memory.slot_count(), slots - 2);
    assert!(fixture.held_by(2).is_empty() && fixture.held_by(3).is_empty());
    fixture.assert_admitted_exact();
    assert!(!fixture.memory.is_quarantined());
}

/// #3132 P0: a slot released by its last holder's drain debt, whose frame
/// another MM still maps with no hold on the slot (a broken ledger), is
/// never revoked. Owner 1 owns slot A; inheritor 2 aliases it, the owner
/// retires, then 2 unmaps (its COW repoint off A), so 2's drain debt is
/// A's last hold. MM 3 still has a published row of A's frame. 2's
/// retirement must see that row although it is another MM's, refuse to
/// revoke A, and quarantine the carrier: no holder is left to wait for.
pub fn a_released_slot_whose_frame_another_mm_maps_quarantines_the_carrier(
    _make: fn() -> MemoryTestIo,
) {
    let mut fixture = RetireFixture::new(3, _make);
    let (frame, _) = fixture.map_frame(3, 0x800000);
    let mut prepared = backing(0x800000, PAGE as usize, 91);
    prepared.identity.frame_id = nz(frame.raw());
    let a = fixture.slot_with(prepared, &[1]);
    fixture.alias(2, a, 0x4000, Some(0x800000));
    let owner = fixture.retire(1).unwrap();
    assert_eq!(owner.revoked_slots, 0, "2 still aliases A");
    let two = fixture.context(2);
    fixture
        .memory
        .remove_aliases(fixture.key(2), PageSpan::new(0x4000, PAGE), two);
    assert_eq!(
        fixture.memory.holds.drains(a.slot),
        [SlotDrain(two)],
        "2's drain debt is A's last hold"
    );
    assert!(!fixture.memory.is_quarantined());

    let refused = fixture.retire(2);

    assert!(
        refused.is_err(),
        "A was revoked under MM 3's live row: {refused:?}"
    );
    assert!(fixture.memory.record(a).is_ok(), "A stays registered");
    assert!(
        fixture.memory.is_quarantined(),
        "a broken invariant is fatal"
    );
    // Nothing moved before the refusal.
    assert!(fixture.memory.root(fixture.key(2)).is_some());
    assert_eq!(fixture.held_by(2), BTreeSet::from([a.slot]));
}

/// The retiring MM's own private frame is still mapped when the carrier
/// retires it: production releases the inventory side first
/// (`release_child_mm`), so a live row here means the ledger and the
/// inventory disagree. The slot has no holder left to wait for, so the
/// carrier quarantines (fatal) instead of refusing for a retry that could
/// only loop, and it moves nothing before it does.
pub fn a_released_slot_its_retiring_mm_still_maps_quarantines_the_carrier(
    _make: fn() -> MemoryTestIo,
) {
    let mut fixture = RetireFixture::new(2, _make);
    let (frame, mapping) = fixture.map_frame(2, 0x800000);
    let mut prepared = backing(0x800000, PAGE as usize, 91);
    prepared.identity.frame_id = nz(frame.raw());
    prepared.identity.mapping_id = nz(mapping.raw());
    let private = fixture.slot_with(prepared, &[2]);
    let shared = fixture.slot(0x900000, 92, &[1, 2]);
    fixture.alias(2, shared, 0x4000, Some(0x900000));
    fixture.owe_drain(2, shared);

    assert!(fixture.retire(2).is_err());
    assert!(
        fixture.memory.is_quarantined(),
        "a broken invariant is fatal"
    );
    // Nothing moved: root, aliases, drains and admissions all intact.
    assert!(fixture.memory.root(fixture.key(2)).is_some());
    assert!(fixture.memory.record(private).is_ok());
    assert_eq!(fixture.allowed(private), vec![fixture.key(2)]);
    assert_eq!(
        fixture.allowed(shared),
        vec![fixture.key(1), fixture.key(2)]
    );
    assert_eq!(fixture.alias_count(shared), 1);
    assert_eq!(
        fixture.memory.holds.drains(shared.slot),
        [SlotDrain(fixture.context(2))]
    );
    assert_eq!(
        fixture.held_by(2),
        BTreeSet::from([private.slot, shared.slot])
    );
    fixture.assert_admitted_exact();
    // Quarantined: no later edit, the same retirement included, proceeds.
    assert!(fixture.retire(2).is_err());
}

/// A retirement no drain can repair quarantines the carrier: a second
/// retirement of an MM that already retired finds no CR3 root, and a rerun
/// could only refuse the same way again, so it is a broken invariant (fatal),
/// never a refusal the stock retries (#3061).
pub fn a_retirement_without_a_carrier_root_quarantines_the_carrier(_make: fn() -> MemoryTestIo) {
    let mut fixture = RetireFixture::new(2, _make);
    let private = fixture.slot(0x800000, 91, &[2]);
    assert_eq!(fixture.retire(2).unwrap().revoked_slots, 1);
    assert!(fixture.memory.record(private).is_err());
    assert!(fixture.memory.root(fixture.key(2)).is_none());
    assert!(!fixture.memory.is_quarantined());

    let rerun = fixture.retire(2);

    assert!(rerun.is_err(), "MM 2 has no carrier root: {rerun:?}");
    assert!(
        fixture.memory.is_quarantined(),
        "an unrepairable retirement is fatal, not a retry"
    );
}

/// Returns the first carrier refusal instead of panicking: this harness is
/// compiled into the library under `test-support`, where the no-panic gate
/// applies; the `#[test]` callers unwrap the result.
pub fn inherited_inventory_edge_survives_protect_advancing_mapping_generation(
    _make: fn() -> MemoryTestIo,
) -> Result<(), String> {
    use carrick_hal::{
        FrameEventCapacity, FrameId, FrameInventoryEvent, FrameLength, MappingGeneration,
        MappingId, MemPerms,
    };
    use carrick_kernel::kernel::frame_inventory::FrameInventoryAuthority;
    use carrick_kernel::kernel::{FrameOwner, MmId, ObjectIdRegistry};

    let authority = Arc::new(FrameInventoryAuthority::new());
    let ids = Arc::new(ObjectIdRegistry::new());
    let parent_mm = ids.mm_id().unwrap();
    let child_mm = ids.mm_id().unwrap();

    let inventory_row = |mm: MmId, inherited: Option<FrameId>, gpa: u64| {
        let mut reservation = authority
            .reserve(
                &ids,
                usize::from(inherited.is_none()),
                1,
                FrameEventCapacity::for_event_count(2).unwrap(),
            )
            .unwrap();
        let transaction = reservation.transaction();
        let frame = inherited.unwrap_or_else(|| reservation.claim_frame().unwrap());
        let mapping = reservation.claim_mapping().unwrap();
        let generation = MappingGeneration::from_backend_counter(nz(1));
        reservation
            .push(FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: carrick_guest_mem::Gpa::new(gpa),
                length: FrameLength::from_mapping_extent(nz(PAGE)),
                permissions: MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            })
            .unwrap();
        reservation
            .push(FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .unwrap();
        let (_, receipt) = authority
            .apply_with_receipt(
                FrameOwner::GuestMm(carrick_hal::GuestFrameOwner {
                    native_mm: MmGeneration::new(nz(mm.raw())),
                    root_generation: ContextGeneration::new(nz(1)),
                }),
                reservation.commit(()),
            )
            .unwrap();
        (
            BackingIdentity {
                frame_id: nz(frame.raw()),
                mapping_id: nz(mapping.raw()),
                owner_generation: nz(1),
                inventory_revision: nz(receipt.revision()),
            },
            receipt,
        )
    };

    let (first, _) = inventory_row(parent_mm, None, 0x800000);
    let (child_identity, child_receipt) = inventory_row(
        child_mm,
        Some(FrameId::from_kernel_allocation(first.frame_id)),
        0x800000,
    );

    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.install(&[backing(0x1000, 0x8000, 90)]).unwrap();
    let data = memory.install(&[backing(0x800000, 0x2000, 91)]).unwrap()[0];
    memory
        .bind_frame_identities(data, &[(FrameGpa::new(0x800000), first)])
        .unwrap();

    let parent_context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(parent_mm.raw())),
        generation: ContextGeneration::new(nz(1)),
    };
    let child_context = AddressContext {
        root: root(0x5000),
        mm: MmGeneration::new(nz(child_mm.raw())),
        generation: ContextGeneration::new(nz(1)),
    };
    memory
        .install_root(parent_context.mm.raw(), parent_context)
        .unwrap();
    memory
        .install_root(child_context.mm.raw(), child_context)
        .unwrap();

    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };

    // 1. Map page as writable in parent.
    let parent_tables = [root(0x2000), root(0x3000), root(0x4000)];
    let map_txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: parent_context.mm.raw(),
            generation: nz(1),
        },
        root: parent_context.root,
        tables: &parent_tables,
        op: DescriptorOp::Prepare {
            span: PageSpan::new(0x4000, PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(0x4000, PAGE),
            backing: first,
        },
    };
    let receipt = execute_descriptor_txn(
        &memory.words(),
        &map_txn,
        parent_context.root,
        &mut InlineJournal::new(),
    );
    let publication = GuestMmuPublication::from_x86_receipt(&map_txn, &receipt).unwrap();
    memory
        .publish(
            &map_txn,
            publication,
            SettlementCustody::EditorHeld,
            &mut inventory,
        )
        .unwrap();

    // 2. Protect the page in parent (e.g. mprotect to read-only), advancing mapping generation to 2.
    let mut reservation = authority
        .reserve(&ids, 0, 0, FrameEventCapacity::for_event_count(1).unwrap())
        .unwrap();
    let transaction = reservation.transaction();
    reservation
        .push(FrameInventoryEvent::ProtectMapping {
            transaction,
            mapping: MappingId::from_kernel_allocation(first.mapping_id),
            generation: MappingGeneration::from_backend_counter(nz(2)),
            permissions: MemPerms {
                read: true,
                write: false,
                exec: false,
            },
        })
        .unwrap();
    authority
        .apply_with_receipt(
            FrameOwner::GuestMm(parent_context.into()),
            reservation.commit(()),
        )
        .unwrap();

    let protect_txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: parent_context.mm.raw(),
            generation: nz(2),
        },
        root: parent_context.root,
        tables: &[],
        op: DescriptorOp::Protect {
            span: PageSpan::new(0x4000, PAGE),
            permissions: Permissions {
                writable: false,
                executable: false,
                user: true,
            },
            exec: carrick_mmu_core::x86::descriptor_txn::ExecAuthority::Leaf,
            cow_ceiling: None,
            absent: carrick_guest_arch::AbsentLeaves::Refuse,
        },
    };
    let receipt = execute_descriptor_txn(
        &memory.words(),
        &protect_txn,
        parent_context.root,
        &mut InlineJournal::new(),
    );
    let publication = GuestMmuPublication::from_x86_receipt(&protect_txn, &receipt).unwrap();
    memory
        .publish(
            &protect_txn,
            publication,
            SettlementCustody::EditorHeld,
            &mut inventory,
        )
        .unwrap();

    // 3. Fork: select inherited frames from parent.
    // Mapping generation has advanced to 2 in inventory, while physical owner generation is still 1.
    // The inherited page MUST still be recognized as live.
    let selection = carrick_el1_abi::PortalForkCustody::Frame {
        va: 0x4000,
        ipa: 0x800000,
        len: PAGE,
        shared: false,
    };
    let mut edges = memory
        .select_inherited_frames(
            parent_context,
            selection,
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .map_err(|e| format!("protected page must remain live for fork inheritance: {e:?}"))?;
    assert_eq!(edges.len(), 1);
    let edge = edges.remove(0);

    // 4. Attach inherited frame to child.
    let child_tables = [root(0x6000), root(0x7000), root(0x8000)];
    let child_map_txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: child_context.mm.raw(),
            generation: nz(1),
        },
        root: child_context.root,
        tables: &child_tables,
        op: DescriptorOp::Prepare {
            span: PageSpan::new(0x4000, PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: false,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(0x4000, PAGE),
            backing: child_identity,
        },
    };
    let receipt = execute_descriptor_txn(
        &memory.words(),
        &child_map_txn,
        child_context.root,
        &mut InlineJournal::new(),
    );
    assert!(GuestMmuPublication::from_x86_receipt(&child_map_txn, &receipt).is_some());

    memory
        .attach_inherited_frame(
            child_context,
            &edge,
            child_identity,
            &child_receipt,
            &*authority.physical_projection(Arc::clone(&ids)),
        )
        .map_err(|e| {
            format!("attach_inherited_frame must succeed for protected inherited page: {e:?}")
        })?;
    Ok(())
}

/// A one-chunk host-file window extent at `base` (#1338), with the open
/// file that keeps its fixture alive.
fn window_backing(base: u64, tag: u64) -> (std::fs::File, PreparedBacking) {
    use std::os::fd::AsFd;
    let path = std::env::temp_dir().join(format!(
        "carrick-window-fork-{}-{:?}-{tag}",
        std::process::id(),
        std::thread::current().id()
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    file.set_len(PAGE).unwrap();
    let extent =
        BackingExtent::host_file_window(FrameGpa::new(base), file.as_fd(), 0, PAGE as usize)
            .unwrap();
    (
        file,
        PreparedBacking {
            extent: Arc::new(extent),
            identity: BackingIdentity {
                frame_id: nz(tag),
                mapping_id: nz(tag),
                owner_generation: nz(tag),
                inventory_revision: nz(tag),
            },
        },
    )
}

/// #3153: host publication revalidates a shared-window Map after the ring
/// released the editor. A sibling's later unmap may make the whole span
/// absent, in which case there is no alias to publish. A nonzero replacement
/// is not that case and remains a fatal descriptor mismatch.
pub fn released_window_map_accepts_only_an_absent_superseding_edit(make: fn() -> MemoryTestIo) {
    let settle = |replacement: bool| {
        let mut memory = CarrierMemory::new(make()).unwrap();
        memory.install(&[backing(0x1000, 0x4000, 90)]).unwrap();
        let context = AddressContext {
            root: root(0x1000),
            mm: MmGeneration::new(nz(1)),
            generation: ContextGeneration::new(nz(1)),
        };
        memory.install_root(nz(1), context).unwrap();
        let (_first_file, first) = window_backing(0x3_0000_0000, 91);
        let first_identity = first.identity;
        let first_handle = memory.install(&[first]).unwrap()[0];
        let first_edge = memory.share(first_handle).unwrap();
        memory.attach_shared(nz(1), &first_edge).unwrap();
        let first = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(1),
            },
            root: context.root,
            tables: &[root(0x2000), root(0x3000), root(0x4000)],
            op: DescriptorOp::Map {
                span: PageSpan::new(0x4000, PAGE),
                output: FrameGpa::new(0x3_0000_0000),
                permissions: Permissions {
                    writable: true,
                    executable: false,
                    user: true,
                },
                size: LeafSize::Page,
                resident: true,
                backing: first_identity,
            },
        };
        let first_receipt = execute_descriptor_txn(
            &memory.words(),
            &first,
            context.root,
            &mut InlineJournal::new(),
        );
        let publication = GuestMmuPublication::from_x86_receipt(&first, &first_receipt).unwrap();
        let unmap = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(2),
            },
            root: context.root,
            tables: &[],
            op: DescriptorOp::UnmapWindow(PageSpan::new(0x4000, PAGE)),
        };
        let unmap_receipt = execute_descriptor_txn(
            &memory.words(),
            &unmap,
            context.root,
            &mut InlineJournal::new(),
        );
        assert!(matches!(
            unmap_receipt.outcome,
            DescriptorOutcome::Applied { .. }
        ));
        let mut _second_file = None;
        if replacement {
            let (file, second) = window_backing(0x3_0000_1000, 92);
            _second_file = Some(file);
            let identity = second.identity;
            let handle = memory.install(&[second]).unwrap()[0];
            let edge = memory.share(handle).unwrap();
            memory.attach_shared(nz(1), &edge).unwrap();
            let second = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(1),
                    generation: nz(3),
                },
                root: context.root,
                tables: &[],
                op: DescriptorOp::Map {
                    span: PageSpan::new(0x4000, PAGE),
                    output: FrameGpa::new(0x3_0000_1000),
                    permissions: Permissions {
                        writable: true,
                        executable: false,
                        user: true,
                    },
                    size: LeafSize::Page,
                    resident: true,
                    backing: identity,
                },
            };
            let receipt = execute_descriptor_txn(
                &memory.words(),
                &second,
                context.root,
                &mut InlineJournal::new(),
            );
            assert!(matches!(receipt.outcome, DescriptorOutcome::Applied { .. }));
        }
        let mut inventory = Inventory {
            live: true,
            fail_publish: false,
            fail_commit: false,
            fail_rollback: false,
        };
        let result = memory.publish(
            &first,
            publication,
            SettlementCustody::EditorReleased,
            &mut inventory,
        );
        (result, memory)
    };

    let (absent, memory) = settle(false);
    assert!(
        absent.is_ok(),
        "a later unmap supersedes the Map: {absent:?}"
    );
    assert!(!memory.is_quarantined());
    assert!(memory.aliases.get(&nz(1)).is_none_or(BTreeMap::is_empty));

    let (replaced, memory) = settle(true);
    assert!(replaced.is_err(), "a foreign live Map is not superseded");
    assert!(memory.is_quarantined());
    assert!(memory.aliases.get(&nz(1)).is_none_or(BTreeMap::is_empty));
}

/// #3153: a sibling's `mprotect` of a shared-file window page rewrites the
/// leaf's access bits in place (`ProtectWindow`) after the ring applied a
/// fault's Map and released the editor, before the host published that Map.
/// With the editor released, the publication accepts the protected leaf of
/// its own frame and records its alias. With the editor held nobody else
/// could have edited the leaf, so the same leaf is a mismatch. A protect
/// cannot raise WRITE above the Map's MAY_WRITE ceiling, so that leaf is
/// refused under either custody.
pub fn released_window_map_accepts_a_sibling_protect_of_its_frame(make: fn() -> MemoryTestIo) {
    let rw = Permissions {
        writable: true,
        executable: false,
        user: true,
    };
    let ro = Permissions {
        writable: false,
        executable: false,
        user: true,
    };
    let settle = |map: Permissions, protect: Option<Permissions>, custody: SettlementCustody| {
        let mut memory = CarrierMemory::new(make()).unwrap();
        memory.install(&[backing(0x1000, 0x4000, 90)]).unwrap();
        let context = AddressContext {
            root: root(0x1000),
            mm: MmGeneration::new(nz(1)),
            generation: ContextGeneration::new(nz(1)),
        };
        memory.install_root(nz(1), context).unwrap();
        let (file, window) = window_backing(0x3_0000_0000, 94);
        let identity = window.identity;
        let handle = memory.install(&[window]).unwrap()[0];
        let edge = memory.share(handle).unwrap();
        memory.attach_shared(nz(1), &edge).unwrap();
        let first = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(1),
            },
            root: context.root,
            tables: &[root(0x2000), root(0x3000), root(0x4000)],
            op: DescriptorOp::Map {
                span: PageSpan::new(0x4000, PAGE),
                output: FrameGpa::new(0x3_0000_0000),
                permissions: map,
                size: LeafSize::Page,
                resident: true,
                backing: identity,
            },
        };
        let receipt = execute_descriptor_txn(
            &memory.words(),
            &first,
            context.root,
            &mut InlineJournal::new(),
        );
        assert!(matches!(receipt.outcome, DescriptorOutcome::Applied { .. }));
        let publication = GuestMmuPublication::from_x86_receipt(&first, &receipt).unwrap();
        if let Some(permissions) = protect {
            let protect = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(1),
                    generation: nz(2),
                },
                root: context.root,
                tables: &[],
                op: DescriptorOp::ProtectWindow {
                    span: PageSpan::new(0x4000, PAGE),
                    permissions,
                },
            };
            let receipt = execute_descriptor_txn(
                &memory.words(),
                &protect,
                context.root,
                &mut InlineJournal::new(),
            );
            assert!(
                matches!(receipt.outcome, DescriptorOutcome::Applied { .. }),
                "the sibling's mprotect rewrites the window leaf: {:?}",
                receipt.outcome
            );
        }
        let mut inventory = Inventory {
            live: true,
            fail_publish: false,
            fail_commit: false,
            fail_rollback: false,
        };
        let result = memory.publish(&first, publication, custody, &mut inventory);
        drop(file);
        (result, memory)
    };

    // The production race: RW Map, then a sibling's PROT_READ.
    let (protected, memory) = settle(rw, Some(ro), SettlementCustody::EditorReleased);
    assert!(
        protected.is_ok(),
        "a sibling's mprotect follows the Map in edit order: {protected:?}"
    );
    assert!(!memory.is_quarantined());
    assert!(
        memory
            .aliases
            .get(&nz(1))
            .is_some_and(|aliases| aliases.contains_key(&0x4000)),
        "the protected leaf still names the Map's frame: its alias is recorded"
    );

    // Unprotected, under either custody: the exact Map is accepted.
    for custody in [
        SettlementCustody::EditorHeld,
        SettlementCustody::EditorReleased,
    ] {
        let (exact, memory) = settle(rw, None, custody);
        assert!(exact.is_ok(), "{custody:?}: {exact:?}");
        assert!(!memory.is_quarantined());
    }

    // With the editor held, nobody could have protected the leaf.
    let (held, memory) = settle(rw, Some(ro), SettlementCustody::EditorHeld);
    let reason = format!(
        "{:?}",
        held.expect_err("a held editor admits no sibling edit")
    );
    assert!(reason.contains("live descriptor mismatch"), "{reason}");
    assert!(memory.is_quarantined());
    assert!(memory.aliases.get(&nz(1)).is_none_or(BTreeMap::is_empty));

    // A read-only Map has no MAY_WRITE: a leaf that became writable was not
    // reached by a legal protect of this Map, under either custody.
    for custody in [
        SettlementCustody::EditorHeld,
        SettlementCustody::EditorReleased,
    ] {
        let (above, memory) = settle(ro, Some(rw), custody);
        let reason = format!("{:?}", above.expect_err("WRITE above the Map's ceiling"));
        assert!(
            reason.contains("live descriptor mismatch"),
            "{custody:?}: {reason}"
        );
        assert!(memory.is_quarantined());
    }
}

/// #1338: a shared file window slot is kept for the run (one slot per file
/// chunk, reused by every later fault), so retiring the last MM admitted to
/// it leaves the slot installed rather than revoking it under the window's
/// slot table.
pub fn retire_child_keeps_a_shared_file_window_slot_for_the_run(_make: fn() -> MemoryTestIo) {
    let mut fixture = RetireFixture::new(2, _make);
    let (_file, prepared) = window_backing(0x3_0000_0000, 93);
    let window = fixture.slot_with(prepared, &[2]);
    fixture.alias(2, window, 0x4000, None);
    let slots = fixture.memory.slot_count();

    let retired = fixture.retire(2).unwrap();

    assert_eq!(
        retired,
        RetiredChild {
            aliases: 1,
            revoked_slots: 0
        },
        "a window slot outlives the MMs that mapped it"
    );
    assert!(fixture.allowed(window).is_empty());
    assert_eq!(fixture.alias_count(window), 0);
    assert_eq!(fixture.memory.slot_count(), slots);
    fixture.assert_admitted_exact();
    assert!(!fixture.memory.is_quarantined());
}

/// #1338: fork keeps a parent's shared file window leaf in the child. The
/// guest's custody row names the window slot's GPA with `shared`, and a
/// window page has no frame-inventory row, so selecting it as an
/// inventoried frame answered `MappingGone`. The fork stock refused that
/// as `Inventory`, the guest reran the fork as `Busy`, and the fork never
/// finished (the KVM witness spun ~28k reruns until its deadline).
pub fn forked_shared_file_window_leaf_is_never_an_inventoried_frame(_make: fn() -> MemoryTestIo) {
    use carrick_kernel::kernel::ObjectIdRegistry;
    use carrick_kernel::kernel::frame_inventory::FrameInventoryAuthority;
    let authority = Arc::new(FrameInventoryAuthority::new());
    let ids = Arc::new(ObjectIdRegistry::new());
    let parent_mm = ids.mm_id().unwrap();
    let child_mm = ids.mm_id().unwrap();
    let base = 0x3_0000_0000;
    let (_file, prepared) = window_backing(base, 94);
    let identity = prepared.identity;
    let mut memory = CarrierMemory::new(_make()).unwrap();
    memory.install(&[backing(0x1000, 0x8000, 90)]).unwrap();
    let window = memory.install(&[prepared]).unwrap()[0];
    let contexts = [parent_mm, child_mm].map(|mm| AddressContext {
        root: root(if mm == parent_mm { 0x1000 } else { 0x5000 }),
        mm: MmGeneration::new(nz(mm.raw())),
        generation: ContextGeneration::new(nz(1)),
    });
    for context in contexts {
        memory.install_root(context.mm.raw(), context).unwrap();
    }
    let edge = memory.share(window).unwrap();
    memory.attach_shared(contexts[0].mm.raw(), &edge).unwrap();
    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    // The parent's window fault (a MapAlias, a resident host Map leaf), and
    // the child's copy of that leaf, as the guest's fork walk keeps it.
    for (index, context) in contexts.into_iter().enumerate() {
        let tables = if index == 0 {
            [root(0x2000), root(0x3000), root(0x4000)]
        } else {
            [root(0x6000), root(0x7000), root(0x8000)]
        };
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: context.mm.raw(),
                generation: nz(1),
            },
            root: context.root,
            tables: &tables,
            op: DescriptorOp::Map {
                span: PageSpan::new(0x4000, PAGE),
                output: FrameGpa::new(base),
                permissions: Permissions {
                    writable: true,
                    executable: false,
                    user: true,
                },
                size: LeafSize::Page,
                resident: true,
                backing: identity,
            },
        };
        let receipt = execute_descriptor_txn(
            &memory.words(),
            &txn,
            context.root,
            &mut InlineJournal::new(),
        );
        let publication = GuestMmuPublication::from_x86_receipt(&txn, &receipt).unwrap();
        if index == 0 {
            memory
                .publish(
                    &txn,
                    publication,
                    SettlementCustody::EditorHeld,
                    &mut inventory,
                )
                .unwrap();
        }
    }
    assert_eq!(memory.holds.alias_count(window.slot), 1);
    let selection = carrick_el1_abi::PortalForkCustody::Frame {
        va: 0x4000,
        ipa: base,
        len: PAGE,
        shared: true,
    };
    let projection = authority.physical_projection(Arc::clone(&ids));
    let selected = memory.select_inherited_frames(contexts[0], selection, &*projection);
    assert!(
        matches!(selected, Err(InheritedFrameSelectionError::Invariant(_))),
        "a window page is never selected as an inventoried frame (a \
         `MappingGone` here reruns the fork forever)"
    );
    // A private row over a window, or one naming no parent leaf, is a
    // broken invariant; a row over ordinary storage is not a window.
    assert!(
        memory
            .select_inherited_window(
                contexts[0],
                carrick_el1_abi::PortalForkCustody::Frame {
                    va: 0x4000,
                    ipa: base,
                    len: PAGE,
                    shared: false,
                },
            )
            .is_err()
    );
    assert!(
        memory
            .select_inherited_window(
                contexts[0],
                carrick_el1_abi::PortalForkCustody::Frame {
                    va: 0x5000,
                    ipa: base,
                    len: PAGE,
                    shared: true,
                },
            )
            .is_err()
    );
    assert!(
        memory
            .select_inherited_window(
                contexts[0],
                carrick_el1_abi::PortalForkCustody::Frame {
                    va: 0x4000,
                    ipa: 0x2000,
                    len: PAGE,
                    shared: true,
                },
            )
            .unwrap()
            .is_none()
    );
    // The parent's window leaf is a window edge.
    let edge = memory
        .select_inherited_window(contexts[0], selection)
        .unwrap()
        .unwrap();
    assert!(
        memory.attach_inherited_window(contexts[0], &edge).is_err(),
        "the parent is never its own child"
    );
    memory.attach_inherited_window(contexts[1], &edge).unwrap();
    assert_eq!(
        memory.holds.alias_count(window.slot),
        2,
        "parent and child each map the window"
    );
    assert_eq!(
        memory.holds.admitted(window.slot),
        [key(contexts[0].mm.raw()), key(contexts[1].mm.raw())]
    );
    assert!(
        memory.attach_inherited_window(contexts[1], &edge).is_err(),
        "one child leaf is one alias"
    );
    // The child exits: it leaves the slot, which stays for the parent.
    let absence = carrick_hal::fork_stock::SlotAbsence::scan(
        carrick_el1_abi::ReservationMm::new(child_mm.raw()).unwrap(),
        [0],
    )
    .unwrap();
    let retired = memory.retire_child(&absence, &*projection).unwrap();
    assert_eq!(
        retired,
        RetiredChild {
            aliases: 1,
            revoked_slots: 0
        }
    );
    assert_eq!(memory.holds.alias_count(window.slot), 1);
    assert_eq!(
        memory.holds.admitted(window.slot),
        [key(contexts[0].mm.raw())]
    );
    assert!(!memory.is_quarantined());
}

/// #2875 (slice A review P0): the guest publishes a COW replacement before
/// it crosses to settle it, so a sibling thread may edit that leaf first. A
/// sibling's `mprotect(PROT_NONE)` leaves the replacement frame in a
/// no-access leaf, and its `mprotect(PROT_READ)` leaves it present without
/// hardware write. Both are owned states of the replacement, so the
/// carrier's COW settlement must accept them rather than quarantine the
/// carrier (the production `publish` of the guest's `CowRepoint`).
pub fn cow_settlement_accepts_a_replacement_a_sibling_protected_first(_make: fn() -> MemoryTestIo) {
    let span = PageSpan::new(0x4000, PAGE);
    let read_only = Permissions {
        writable: false,
        executable: false,
        user: true,
    };
    let siblings = [
        DescriptorOp::ProtectNone {
            span,
            absent: carrick_guest_arch::AbsentLeaves::Refuse,
        },
        DescriptorOp::Protect {
            span,
            permissions: read_only,
            exec: carrick_mmu_core::x86::descriptor_txn::ExecAuthority::Leaf,
            cow_ceiling: None,
            absent: carrick_guest_arch::AbsentLeaves::Refuse,
        },
    ];
    for sibling in siblings {
        let mut memory = CarrierMemory::new(_make()).unwrap();
        memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
        let context = AddressContext {
            root: root(0x1000),
            mm: MmGeneration::new(nz(1)),
            generation: ContextGeneration::new(nz(1)),
        };
        memory.install_root(nz(1), context).unwrap();
        let mut inventory = Inventory {
            live: false,
            fail_publish: false,
            fail_commit: false,
            fail_rollback: false,
        };
        let id = DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(1),
        };
        let tables = [root(0x2000), root(0x3000), root(0x4000)];
        let run = |memory: &mut CarrierMemory<MemoryTestIo>,
                   inventory: &mut Inventory,
                   tables: &[RootGpa],
                   op: DescriptorOp,
                   publish: bool| {
            let txn = DescriptorTxn {
                id,
                root: context.root,
                tables,
                op,
            };
            let receipt = execute_descriptor_txn(
                &memory.words(),
                &txn,
                context.root,
                &mut InlineJournal::new(),
            );
            let publication = GuestMmuPublication::from_x86_receipt(&txn, &receipt);
            assert!(
                publication.is_some(),
                "guest edit {op:?} applies: {receipt:?}"
            );
            let publication = publication.unwrap();
            if publish {
                memory.publish(
                    &txn,
                    publication,
                    SettlementCustody::EditorReleased,
                    inventory,
                )
            } else {
                Ok(publication)
            }
        };
        let old = backing(0x800000, PAGE as usize, 2);
        let new = backing(0x900000, PAGE as usize, 3);
        let (old_identity, new_identity) = (old.identity, new.identity);
        memory.prepare(&[old], &mut inventory).unwrap();
        let rw = Permissions {
            writable: true,
            ..read_only
        };
        let prepare = DescriptorOp::Prepare {
            span,
            output: FrameGpa::new(0x800000),
            permissions: rw,
            resident: span,
            backing: old_identity,
        };
        run(&mut memory, &mut inventory, &tables, prepare, true).unwrap();
        run(
            &mut memory,
            &mut inventory,
            &[],
            DescriptorOp::ArmCow(span),
            true,
        )
        .unwrap();
        memory.prepare(&[new], &mut inventory).unwrap();
        let repoint = DescriptorOp::CowRepoint {
            span,
            old: FrameGpa::new(0x800000),
            new: FrameGpa::new(0x900000),
            backing: new_identity,
        };
        // The guest's COW store publishes the replacement in guest...
        let publication = run(&mut memory, &mut inventory, &[], repoint, false).unwrap();
        // ...a sibling edits it before the settlement crosses...
        run(&mut memory, &mut inventory, &[], sibling, false).unwrap();
        // ...and the settlement then publishes the guest's repoint.
        let repoint_txn = DescriptorTxn {
            id,
            root: context.root,
            tables: &[],
            op: repoint,
        };
        let settled = memory.publish(
            &repoint_txn,
            publication,
            SettlementCustody::EditorReleased,
            &mut inventory,
        );
        assert!(
            settled.is_ok() && !memory.is_quarantined(),
            "a sibling's {sibling:?} of the replacement is an owned state, not a broken \
             invariant: {settled:?}"
        );
        let (leaf, _) = read_terminal_descriptor(
            &memory.words(),
            context.root,
            carrick_guest_arch::UserVa::new(0x4000),
        )
        .unwrap();
        assert_eq!(
            leaf & (ADDRESS | COW),
            0x900000,
            "the replacement frame, unarmed"
        );
    }
}

/// A sibling's leaf corruption for [`settle_prepare_after_a_sibling_protect`].
#[derive(Clone, Copy)]
enum LeafEdit {
    /// None: the leaves keep the sibling's protect.
    Keep,
    /// The first leaf gets a hardware write without the MAY_WRITE ceiling,
    /// which no protection writes.
    WriteOutsideCeiling,
}

/// #2766: the ring applies a first touch's Prepare (RW) and releases the
/// MM's editor before the host settles it, so a sibling thread's
/// `mprotect` of the same pages (here RW -> RWX, which also raises the
/// MAY_EXEC ceiling) can land between the two. Applies both through the
/// production descriptor executor, checks that the leaves carry the
/// protect's permissions, optionally corrupts one, and settles the Prepare
/// through `CarrierMemory::publish` with `custody`.
fn settle_prepare_after_a_sibling_protect(
    make: fn() -> MemoryTestIo,
    custody: SettlementCustody,
    edit: LeafEdit,
) -> (Result<GuestMmuPublication, MemoryError>, bool) {
    let mut memory = CarrierMemory::new(make()).unwrap();
    memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.install_root(nz(1), context).unwrap();
    let data = backing(0x800000, 2 * PAGE as usize, 2);
    let tables = [root(0x2000), root(0x3000), root(0x4000)];
    let prepare = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(1),
        },
        root: context.root,
        tables: &tables,
        op: DescriptorOp::Prepare {
            span: PageSpan::new(0x4000, 2 * PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(0x4000, PAGE),
            backing: data.identity,
        },
    };
    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    memory.prepare(&[data], &mut inventory).unwrap();
    let receipt = execute_descriptor_txn(
        &memory.words(),
        &prepare,
        context.root,
        &mut InlineJournal::new(),
    );
    let publication = GuestMmuPublication::from_x86_receipt(&prepare, &receipt).unwrap();
    // The sibling's mprotect(PROT_READ | PROT_WRITE | PROT_EXEC), applied in
    // the ring after the editor's release and before this settlement.
    let protect = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(2),
        },
        root: context.root,
        tables: &[],
        op: DescriptorOp::Protect {
            span: PageSpan::new(0x4000, 2 * PAGE),
            permissions: Permissions {
                writable: true,
                executable: true,
                user: true,
            },
            exec: carrick_mmu_core::x86::descriptor_txn::ExecAuthority::Mapping,
            cow_ceiling: None,
            absent: carrick_guest_arch::AbsentLeaves::Refuse,
        },
    };
    let protected = execute_descriptor_txn(
        &memory.words(),
        &protect,
        context.root,
        &mut InlineJournal::new(),
    );
    assert!(
        GuestMmuPublication::from_x86_receipt(&protect, &protected).is_some(),
        "the sibling's protect applies: {:?}",
        protected.outcome
    );
    // The leaves now carry the protect's permissions, not the Prepare's.
    for va in [0x4000, 0x5000] {
        let (entry, _) = read_terminal_descriptor(
            &memory.words(),
            context.root,
            carrick_guest_arch::UserVa::new(va),
        )
        .unwrap();
        assert!(
            entry & MAY_EXEC != 0 && entry & NX == 0,
            "{va:#x}: {entry:#x}"
        );
    }
    if let LeafEdit::WriteOutsideCeiling = edit {
        let words = memory.words();
        let (entry, _) = read_terminal_descriptor(
            &words,
            context.root,
            carrick_guest_arch::UserVa::new(0x4000),
        )
        .unwrap();
        // The leaf word's address: the one table word holding it.
        let pa = (0x1000..0x5000)
            .step_by(8)
            .find(|pa| words.load(*pa) == Ok(entry))
            .unwrap();
        assert!(
            words
                .compare_exchange(pa, entry, (entry | WRITE) & !MAY_WRITE)
                .unwrap()
        );
    }
    let settled = memory.publish(&prepare, publication, custody, &mut inventory);
    let quarantined = memory.is_quarantined();
    (settled, quarantined)
}

/// #2766: with the editor released, the settlement accepts the sibling's
/// re-protected leaves: the Prepare owns their frame, PRIVATE and
/// residency, not the permissions a later protection owns. It used to
/// quarantine the carrier ("guest MMU publication live descriptor
/// mismatch").
pub fn prepare_settlement_accepts_a_sibling_protect_applied_before_it(make: fn() -> MemoryTestIo) {
    let (settled, quarantined) = settle_prepare_after_a_sibling_protect(
        make,
        SettlementCustody::EditorReleased,
        LeafEdit::Keep,
    );
    assert!(
        settled.is_ok(),
        "a Prepare settles over a sibling's later protect: {settled:?}"
    );
    assert!(!quarantined);
}

/// #3151's pre-review: a settlement whose editor was held through it (the
/// initial image, a closed exec successor) has no sibling to explain a
/// permission change, so the same leaves are still a broken guest.
pub fn prepare_settlement_with_its_editor_held_refuses_changed_permissions(
    make: fn() -> MemoryTestIo,
) {
    let (settled, quarantined) =
        settle_prepare_after_a_sibling_protect(make, SettlementCustody::EditorHeld, LeafEdit::Keep);
    let error = settled.unwrap_err();
    assert!(
        error
            .0
            .starts_with("guest MMU publication live descriptor mismatch: va="),
        "{}",
        error.0
    );
    assert!(quarantined);
}

/// With the editor released the settlement still refuses a leaf whose
/// hardware write has no MAY_WRITE ceiling: no protection writes that.
pub fn prepare_settlement_refuses_a_leaf_outside_its_ceiling(make: fn() -> MemoryTestIo) {
    let (settled, quarantined) = settle_prepare_after_a_sibling_protect(
        make,
        SettlementCustody::EditorReleased,
        LeafEdit::WriteOutsideCeiling,
    );
    let error = settled.unwrap_err();
    assert!(
        error
            .0
            .starts_with("guest MMU publication live descriptor mismatch: va="),
        "{}",
        error.0
    );
    assert!(quarantined);
}

/// How far a sibling's `munmap` of the grant's second page got before the
/// grant's settlement ([`settle_prepare_after_a_sibling_unmap`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SiblingUnmap {
    /// The ring retired the leaf; its return is still owed.
    Retired,
    /// The owed return was settled too, ahead of the grant: the leaf is
    /// cleared. Out of edit order.
    ReturnSettled,
}

/// The retired terminals of `span`, as the owed-return settlement observes
/// them under its exclusion.
fn owed_terminals(
    memory: &CarrierMemory<MemoryTestIo>,
    root: RootGpa,
    span: PageSpan,
) -> Vec<carrick_el1::memory::RetiredTerminal> {
    let words = memory.words();
    let mut terminals = Vec::new();
    carrick_el1::memory::owed_retired_terminals::<carrick_el1::memory::X86AnonymousDecode>(
        &|pa| words.load(pa).ok(),
        root.address().raw(),
        span.va,
        span.len,
        &mut |terminal| terminals.push(terminal),
    )
    .unwrap();
    terminals
}

/// #3153: the ring applies a first touch's Prepare (RW, two pages, the
/// first resident) and releases the MM's editor before the host settles it,
/// so a sibling thread's `munmap` of the second page can land between the
/// two: the ring retires the leaf (`unmap`), and an exclusion may settle its
/// owed return. Applies every edit through the production descriptor
/// executor and `CarrierMemory::clear_settled_return`, then settles the
/// Prepare through `CarrierMemory::publish` with `custody`. Returns the
/// settlement, whether the carrier is quarantined, and the memory.
fn settle_prepare_after_a_sibling_unmap(
    make: fn() -> MemoryTestIo,
    custody: SettlementCustody,
    unmap: SiblingUnmap,
) -> (
    Result<GuestMmuPublication, MemoryError>,
    bool,
    CarrierMemory<MemoryTestIo>,
    AddressContext<RootGpa>,
) {
    let mut memory = CarrierMemory::new(make()).unwrap();
    memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.install_root(nz(1), context).unwrap();
    let data = backing(0x800000, 2 * PAGE as usize, 2);
    let tables = [root(0x2000), root(0x3000), root(0x4000)];
    let prepare = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(1),
        },
        root: context.root,
        tables: &tables,
        op: DescriptorOp::Prepare {
            span: PageSpan::new(0x4000, 2 * PAGE),
            output: FrameGpa::new(0x800000),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(0x4000, PAGE),
            backing: data.identity,
        },
    };
    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    memory.prepare(&[data], &mut inventory).unwrap();
    let receipt = execute_descriptor_txn(
        &memory.words(),
        &prepare,
        context.root,
        &mut InlineJournal::new(),
    );
    let publication = GuestMmuPublication::from_x86_receipt(&prepare, &receipt).unwrap();
    // The sibling's munmap of the second page, applied in the ring after
    // the editor's release and before this settlement.
    let unmapped = PageSpan::new(0x5000, PAGE);
    let retire = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(2),
        },
        root: context.root,
        tables: &[],
        op: DescriptorOp::Retire(unmapped),
    };
    let retired = execute_descriptor_txn(
        &memory.words(),
        &retire,
        context.root,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(retired.outcome, DescriptorOutcome::Applied { .. }),
        "the sibling's munmap retires the leaf: {:?}",
        retired.outcome
    );
    let (entry, _) = read_terminal_descriptor(
        &memory.words(),
        context.root,
        carrick_guest_arch::UserVa::new(0x5000),
    )
    .unwrap();
    // Not present, retired, and still naming the grant's own frame.
    assert_eq!(
        entry & (PRESENT | PREPARED | RETIRED | ADDRESS),
        RETIRED | 0x801000,
        "{entry:#x}"
    );
    if unmap == SiblingUnmap::ReturnSettled {
        let terminals = owed_terminals(&memory, context.root, unmapped);
        assert_eq!(terminals.len(), 1);
        memory
            .clear_settled_return(nz(1), context.root, unmapped, &terminals)
            .unwrap();
    }
    let settled = memory.publish(&prepare, publication, custody, &mut inventory);
    let quarantined = memory.is_quarantined();
    (settled, quarantined, memory, context)
}

/// #3153: with the editor released, the settlement accepts a page a
/// sibling's `munmap` already retired: the leaf still names the grant's own
/// frame, kept for its owed return. It used to quarantine the carrier
/// ("guest MMU publication live descriptor mismatch"). The return then
/// settles after the grant and releases exactly that page's alias edge.
pub fn prepare_settlement_accepts_a_page_a_sibling_unmapped_before_it(make: fn() -> MemoryTestIo) {
    let (settled, quarantined, mut memory, context) = settle_prepare_after_a_sibling_unmap(
        make,
        SettlementCustody::EditorReleased,
        SiblingUnmap::Retired,
    );
    assert!(
        settled.is_ok(),
        "a Prepare settles over a sibling's later munmap: {settled:?}"
    );
    assert!(!quarantined);
    let spans = |memory: &CarrierMemory<MemoryTestIo>| -> Vec<(u64, u64)> {
        memory.aliases[&nz(1)]
            .values()
            .map(|alias| (alias.span.va, alias.span.len))
            .collect()
    };
    assert_eq!(spans(&memory), [(0x4000, 2 * PAGE)]);
    // The owed return settles next, in edit order.
    let unmapped = PageSpan::new(0x5000, PAGE);
    let terminals = owed_terminals(&memory, context.root, unmapped);
    assert_eq!(terminals.len(), 1);
    memory
        .clear_settled_return(nz(1), context.root, unmapped, &terminals)
        .unwrap();
    assert!(!memory.is_quarantined());
    assert_eq!(
        spans(&memory),
        [(0x4000, PAGE)],
        "the return released the unmapped page's alias edge and kept the live one"
    );
}

/// A settlement whose editor was held through it has no sibling to explain
/// a retired leaf: it is still a broken guest.
pub fn prepare_settlement_with_its_editor_held_refuses_a_retired_leaf(make: fn() -> MemoryTestIo) {
    let (settled, quarantined, _, _) = settle_prepare_after_a_sibling_unmap(
        make,
        SettlementCustody::EditorHeld,
        SiblingUnmap::Retired,
    );
    let error = settled.unwrap_err();
    assert!(
        error
            .0
            .starts_with("guest MMU publication live descriptor mismatch: va=0x5000 "),
        "{}",
        error.0
    );
    assert!(quarantined);
}

/// #3153: a leaf whose owed return already settled is cleared, and no
/// custody explains a cleared leaf to a grant's settlement: the grant's
/// alias edge would name a page no descriptor holds. The settlement refuses
/// it; the exclusion sequence keeps this order from happening
/// (`ExclusionSettlement::settle_applied_grants`).
pub fn prepare_settlement_refuses_a_page_whose_return_settled_before_it(
    make: fn() -> MemoryTestIo,
) {
    let (settled, quarantined, memory, _) = settle_prepare_after_a_sibling_unmap(
        make,
        SettlementCustody::EditorReleased,
        SiblingUnmap::ReturnSettled,
    );
    let error = settled.unwrap_err();
    assert!(
        error
            .0
            .starts_with("guest MMU publication live descriptor mismatch: va=0x5000 entry=0x0 "),
        "{}",
        error.0
    );
    assert!(quarantined);
    assert!(
        memory
            .aliases
            .get(&nz(1))
            .is_none_or(|aliases| aliases.is_empty()),
        "a refused settlement records no alias edge"
    );
}

/// What the private-anonymous witness reads after an owner grant settled.
pub struct SettledOwnerGrant {
    pub memory: CarrierMemory<MemoryTestIo>,
    pub context: AddressContext<RootGpa>,
    /// The grant as the ring sent it.
    pub wire: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    pub publication: GuestMmuPublication,
    pub backing: BackingIdentity,
}

/// #3153: the ring applies an owner grant's Prepare (RW, two pages, the
/// first resident) and releases the MM's editor before the host settles it.
/// A sibling thread's vfork, which Carrick serves as a copy-on-write fork,
/// can arm the parent's private leaves in between. Applies the grant from
/// its wire form and, with `fork_arms`, the fork's `ArmCow`, both through
/// the production projection and descriptor executor, then settles the
/// grant through `CarrierMemory::publish` as the owner grant does
/// ([`SettlementCustody::EditorReleased`]).
pub fn owner_grant_settled_after_a_fork(
    make: fn() -> MemoryTestIo,
    fork_arms: bool,
) -> SettledOwnerGrant {
    owner_grant_settled_after(
        make,
        if fork_arms {
            SiblingEdit::ForkArms
        } else {
            SiblingEdit::None
        },
    )
}

/// What a sibling thread did to an owner grant's leaves between the ring's
/// editor release and the host's settlement ([`owner_grant_settled_after`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SiblingEdit {
    None,
    /// A fork (a vfork is served as one) armed both leaves (#3151).
    ForkArms,
    /// A `munmap` retired the second page; its return is still owed (#3153).
    Unmaps,
}

/// [`owner_grant_settled_after_a_fork`] for any [`SiblingEdit`]: the grant
/// and the sibling's edit go through the production projection and
/// descriptor executor, and the grant settles through
/// `CarrierMemory::publish` ([`SettlementCustody::EditorReleased`]).
pub fn owner_grant_settled_after(
    make: fn() -> MemoryTestIo,
    edit: SiblingEdit,
) -> SettledOwnerGrant {
    use carrick_mmu_core::aarch64::descriptor_txn as wire;
    let fork_arms = edit == SiblingEdit::ForkArms;
    let mut memory = CarrierMemory::new(make()).unwrap();
    memory.install(&[backing(0x1000, 0x4000, 1)]).unwrap();
    let context = AddressContext {
        root: root(0x1000),
        mm: MmGeneration::new(nz(1)),
        generation: ContextGeneration::new(nz(1)),
    };
    memory.install_root(nz(1), context).unwrap();
    let data = backing(0x800000, 2 * PAGE as usize, 2);
    let identity = data.identity;
    let tables = [0x2000, 0x3000, 0x4000].map(carrick_mmu_core::aarch64::SubstrateGpa::new);
    let grant = wire::DescriptorTxn {
        id: wire::DescriptorTxnId {
            mm_key: nz(1),
            generation: nz(1),
        },
        root: carrick_mmu_core::aarch64::SubstrateGpa::new(0x1000),
        op: wire::DescriptorOp::Prepare {
            publication: carrick_mmu_core::aarch64::GuestLeafPublication {
                va: 0x4000,
                ipa: 0x800000,
                len: 2 * PAGE,
                writable: true,
                executable: false,
            },
            resident: wire::PageSpan::new(0x4000, PAGE),
            backing: identity,
        },
        tables: wire::TableGrants::new(&tables).unwrap(),
    };
    let mut inventory = Inventory {
        live: true,
        fail_publish: false,
        fail_commit: false,
        fail_rollback: false,
    };
    memory.prepare(&[data], &mut inventory).unwrap();
    let register = context.root.address().raw();
    let publication =
        carrick_mmu_core::x86::owner_mmu::X86Mmu::project_grant(register, &grant, |native| {
            let receipt = execute_descriptor_txn(
                &memory.words(),
                native,
                context.root,
                &mut InlineJournal::new(),
            );
            GuestMmuPublication::from_x86_receipt(native, &receipt)
        })
        .unwrap()
        // The ring applies the grant.
        .unwrap();
    if fork_arms {
        let arm = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(2),
            },
            root: context.root,
            tables: &[],
            op: DescriptorOp::ArmCow(PageSpan::new(0x4000, 2 * PAGE)),
        };
        let armed = execute_descriptor_txn(
            &memory.words(),
            &arm,
            context.root,
            &mut InlineJournal::new(),
        );
        assert!(
            GuestMmuPublication::from_x86_receipt(&arm, &armed).is_some(),
            "the fork arms the grant's leaves: {:?}",
            armed.outcome
        );
        for va in [0x4000, 0x5000] {
            let (entry, _) = read_terminal_descriptor(
                &memory.words(),
                context.root,
                carrick_guest_arch::UserVa::new(va),
            )
            .unwrap();
            assert_eq!(entry & (COW | WRITE), COW, "{va:#x}: {entry:#x}");
        }
    }
    if edit == SiblingEdit::Unmaps {
        let retire = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(1),
                generation: nz(2),
            },
            root: context.root,
            tables: &[],
            op: DescriptorOp::Retire(PageSpan::new(0x5000, PAGE)),
        };
        let retired = execute_descriptor_txn(
            &memory.words(),
            &retire,
            context.root,
            &mut InlineJournal::new(),
        );
        assert!(
            matches!(retired.outcome, DescriptorOutcome::Applied { .. }),
            "the sibling's munmap retires the second page: {:?}",
            retired.outcome
        );
    }
    carrick_mmu_core::x86::owner_mmu::X86Mmu::project_grant(register, &grant, |native| {
        memory.publish(
            native,
            publication,
            SettlementCustody::EditorReleased,
            &mut inventory,
        )
    })
    .unwrap()
    // #3151, #3153: an owner grant settles over leaves a fork armed, or a
    // sibling's munmap retired, after the editor's release.
    .unwrap();
    SettledOwnerGrant {
        memory,
        context,
        wire: grant,
        publication,
        backing: identity,
    }
}
