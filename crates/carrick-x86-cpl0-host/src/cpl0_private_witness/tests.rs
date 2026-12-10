use super::*;
#[test]
fn private_mm_cpu_evidence_uses_each_actual_settled_caller() {
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            PeerActivity(false),
        )
        .unwrap();
    witness
        .record(
            CpuId::new(1),
            (8, 0x3000, 1, 4),
            2,
            &[(0x8000, 0x24000, 20)],
            PeerActivity(true),
        )
        .unwrap();
    assert_eq!(
        witness
            .rows()
            .iter()
            .map(|row| row.cpu_mask)
            .collect::<Vec<_>>(),
        [1, 2]
    );
}

#[test]
fn cpu_evidence_accumulates_real_migration_without_duplicating_pages() {
    let mut witness = PrivateAnonymousWitness::default();
    let key = (7, 0x1000, 1, 4);
    let leaves = [(0x8000, 0x20000, 19)];
    witness
        .record(CpuId::new(0), key, 1, &leaves, PeerActivity(false))
        .unwrap();
    witness
        .record(CpuId::new(1), key, 2, &leaves, PeerActivity(false))
        .unwrap();
    assert_eq!(witness.rows()[0].cpu_mask, 3);
    assert_eq!(witness.rows()[0].private_pages, 1);
    assert_eq!(witness.private_pages(), 1);
    assert_eq!(witness.peer_active_private_grants(), 0);
}

#[test]
fn an_unrepresentable_cpu_cannot_publish_partial_evidence() {
    let mut witness = PrivateAnonymousWitness::default();
    assert!(
        witness
            .record(
                CpuId::new(64),
                (7, 0x1000, 1, 4),
                1,
                &[(0x8000, 0x20000, 19)],
                PeerActivity(true)
            )
            .is_err()
    );
    assert!(witness.rows().is_empty());
    assert_eq!(witness.peer_active_private_grants(), 0);
}

#[test]
fn actual_peer_samples_and_repeated_settlement_count_one_grant() {
    let lanes: [crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS] =
        core::array::from_fn(|_| crate::guest_run_lane::GuestRunLane::new());
    let actual = &lanes[1];
    let selected = PeerRunWindow::open(&lanes, 0);
    let running = actual.enter();
    let settled = selected.close(&lanes);
    let mut witness = PrivateAnonymousWitness::default();
    let key = (7, 0x1000, 1, 4);
    let leaves = [(0x8000, 0x20000, 19)];
    witness
        .record(CpuId::new(0), key, 1, &leaves, settled)
        .unwrap();
    witness
        .record(CpuId::new(0), key, 1, &leaves, settled)
        .unwrap();
    drop(running);
    assert_eq!(witness.rows()[0].private_pages, 1);
    assert_eq!(witness.private_pages(), 1);
    assert_eq!(witness.peer_active_private_grants(), 1);
}

#[test]
fn two_mms_same_va_retain_distinct_private_physical_proof() {
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            PeerActivity(false),
        )
        .unwrap();
    witness
        .record(
            CpuId::new(0),
            (8, 0x3000, 1, 4),
            2,
            &[(0x8000, 0x24000, 20)],
            PeerActivity(true),
        )
        .unwrap();
    assert_eq!(witness.rows().len(), 2);
    assert_eq!(
        witness.rows().iter().map(|r| r.private_pages).sum::<u64>(),
        2
    );
    assert_eq!(witness.cross_mm_private_aliases(), 0);
    assert_eq!(witness.peer_active_private_grants(), 1);
}
#[test]
fn duplicate_physical_frame_across_mms_is_rejected_without_partial_row() {
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            PeerActivity(false),
        )
        .unwrap();
    assert!(
        witness
            .record(
                CpuId::new(0),
                (8, 0x3000, 1, 4),
                2,
                &[(0x9000, 0x24000, 20), (0x8000, 0x20000, 19)],
                PeerActivity(true)
            )
            .is_err()
    );
    assert_eq!(witness.rows().len(), 1);
    assert_eq!(witness.cross_mm_private_aliases(), 1);
    assert_eq!(witness.peer_active_private_grants(), 0);
}
#[test]
fn physical_address_reuse_with_new_frame_identity_is_not_aliasing() {
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            PeerActivity(false),
        )
        .unwrap();
    witness
        .record(
            CpuId::new(0),
            (8, 0x3000, 1, 4),
            2,
            &[(0x8000, 0x20000, 21)],
            PeerActivity(false),
        )
        .unwrap();
    assert_eq!(witness.rows().len(), 2);
}

/// The physical inventory row of the one settled grant, as the
/// production inventory reports it to the witness.
struct SettledInventory(carrick_mmu_core::x86::descriptor_txn::BackingIdentity);
impl carrick_hal::PhysicalFrameInventory for SettledInventory {
    fn bind(
        &self,
        _owner: carrick_hal::GuestFrameOwner,
    ) -> std::sync::Arc<dyn carrick_hal::FrameCowAuthority> {
        std::sync::Arc::new(SettledRow(self.0))
    }
    fn allocate_backing_ids(
        &self,
    ) -> Result<
        (carrick_hal::FrameId, carrick_hal::MappingId),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Err("unused".into())
    }
    fn retire_mm(
        &self,
        _mm: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, carrick_hal::MmRetireBroken> {
        Err(carrick_hal::MmRetireBroken::new("unused"))
    }
    fn frame_is_mapped(&self, _frame: carrick_hal::FrameId) -> bool {
        true
    }
}
struct SettledRow(carrick_mmu_core::x86::descriptor_txn::BackingIdentity);
impl carrick_hal::FrameCowAuthority for SettledRow {
    fn quiesce(
        &self,
    ) -> Result<Box<dyn carrick_hal::FrameCowQuiesce>, Box<dyn std::error::Error + Send + Sync>>
    {
        Err("unused".into())
    }
    fn reserve(
        &self,
        _frames: usize,
        _mappings: usize,
        _events: usize,
    ) -> Result<carrick_hal::FrameInventoryReservation, Box<dyn std::error::Error + Send + Sync>>
    {
        Err("unused".into())
    }
    fn apply(
        &self,
        _commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("unused".into())
    }
    fn mapping_is_live(
        &self,
        _mapping: carrick_hal::MappingId,
        _frame: carrick_hal::FrameId,
        _gpa: carrick_guest_mem::Gpa,
        _length: carrick_hal::FrameLength,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        Err("unused".into())
    }
    fn frame_mapping_count(
        &self,
        _frame: carrick_hal::FrameId,
    ) -> Result<Option<usize>, Box<dyn std::error::Error + Send + Sync>> {
        Err("unused".into())
    }
    fn mapping_is_live_exact_generation(
        &self,
        mapping: carrick_hal::MappingId,
        frame: carrick_hal::FrameId,
        generation: carrick_hal::MappingGeneration,
        gpa: carrick_guest_mem::Gpa,
        length: carrick_hal::FrameLength,
    ) -> bool {
        mapping == carrick_hal::MappingId::from_kernel_allocation(self.0.mapping_id)
            && frame == carrick_hal::FrameId::from_kernel_allocation(self.0.frame_id)
            && generation
                == carrick_hal::MappingGeneration::from_backend_counter(self.0.owner_generation)
            && gpa == carrick_guest_mem::Gpa::new(0x800000)
            && length
                == carrick_hal::FrameLength::from_mapping_extent(
                    std::num::NonZeroU64::new(0x2000).unwrap(),
                )
    }
}

/// Run the production witness over an owner grant that settled after a
/// sibling's fork (`fork_arms`) or with no fork, as the owner-grant
/// settlement calls it.
fn witness_owner_grant(
    fork_arms: bool,
    custody: crate::carrier_memory::SettlementCustody,
) -> (Result<(), carrick_hal::TrapError>, PrivateAnonymousWitness) {
    use crate::carrier_memory::test_support::SiblingEdit;
    witness_owner_grant_after(
        if fork_arms {
            SiblingEdit::ForkArms
        } else {
            SiblingEdit::None
        },
        custody,
    )
}

/// [`witness_owner_grant`] for any sibling edit before the settlement.
fn witness_owner_grant_after(
    edit: crate::carrier_memory::test_support::SiblingEdit,
    custody: crate::carrier_memory::SettlementCustody,
) -> (Result<(), carrick_hal::TrapError>, PrivateAnonymousWitness) {
    use crate::carrier_memory::test_support;
    let settled = test_support::owner_grant_settled_after(
        || test_support::MemoryTestIo::new(test_support::TestMemoryIo::default()),
        edit,
    );
    let mm = settled.context.mm.raw();
    let window = carrick_el1_abi::PortalGrantWindow {
        operation: carrick_el1_abi::PortalOperation {
            carrier: settled.memory.identity().nonzero(),
            mm: carrick_el1_abi::ReservationMm::new(mm.get()).unwrap(),
            incarnation: settled.context.generation.raw(),
            sequence: std::num::NonZeroU64::MIN,
        },
        mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
        range: carrick_el1_abi::ReservationRange::new(0x4000, 0x6000).unwrap(),
        protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
        fault_page: 0x4000,
        host_backing: None,
        fork_sequence: None,
    };
    let inventory = SettledInventory(settled.backing);
    let mut witness = PrivateAnonymousWitness::default();
    let recorded = witness.record_settled(SettledPrivateGrant {
        cpu: CpuId::new(0),
        memory: &settled.memory,
        inventory: &inventory,
        binding: carrick_el1_abi::ExecutionBinding {
            task: carrick_el1_abi::EntryTaskKey::from_raw(41),
            generation: carrick_el1_abi::SnapshotGeneration::from_raw(11),
            mm: carrick_el1_abi::EntryMmKey::from_raw(mm.get()),
            thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(101),
        },
        context: settled.context,
        window,
        txn: &settled.wire,
        publication: settled.publication,
        custody,
        peer: PeerActivity(true),
    });
    (recorded, witness)
}

/// The witness's own control: with no fork, the owner grant's two
/// settled leaves are authenticated.
#[test]
fn an_owner_grant_settled_with_no_fork_is_witnessed() {
    let (recorded, witness) = witness_owner_grant(
        false,
        crate::carrier_memory::SettlementCustody::EditorReleased,
    );
    recorded.unwrap();
    assert_eq!(witness.private_pages(), 2);
}

/// #3153: a sibling thread's vfork (served as a copy-on-write fork) arms
/// a reader's freshly granted leaves after the ring released the editor
/// and before the host settles the grant. `CarrierMemory::publish`
/// accepts those leaves (#3151); the witness killed the carrier on them
/// ("private witness terminal/backing mismatch", exit 125, 3/40 under
/// load), though they keep the grant's frame and identity.
#[test]
fn an_owner_grant_a_fork_armed_before_settlement_is_witnessed() {
    let (recorded, witness) = witness_owner_grant(
        true,
        crate::carrier_memory::SettlementCustody::EditorReleased,
    );
    recorded.unwrap();
    assert_eq!(witness.private_pages(), 2);
    assert_eq!(witness.cross_mm_private_aliases(), 0);
}

/// With the editor held through settlement no fork could have armed the
/// leaves, so an armed leaf is still a broken guest.
#[test]
fn an_armed_leaf_under_a_held_editor_is_still_a_mismatch() {
    let (recorded, witness) =
        witness_owner_grant(true, crate::carrier_memory::SettlementCustody::EditorHeld);
    let error = recorded.unwrap_err();
    assert!(
        format!("{error:?}").contains("private witness terminal/backing mismatch"),
        "{error:?}"
    );
    assert_eq!(witness.private_pages(), 0);
}

/// #3153: a sibling thread's `munmap` retires one of a first touch's
/// freshly granted pages after the ring released the editor and before the
/// host settles the grant. The retired leaf keeps the grant's frame and
/// identity for its owed return; the witness killed the carrier on it
/// ("private witness terminal/backing mismatch", exit 125).
#[test]
fn an_owner_grant_a_sibling_unmapped_before_settlement_is_witnessed() {
    let (recorded, witness) = witness_owner_grant_after(
        crate::carrier_memory::test_support::SiblingEdit::Unmaps,
        crate::carrier_memory::SettlementCustody::EditorReleased,
    );
    recorded.unwrap();
    assert_eq!(witness.private_pages(), 2);
    assert_eq!(witness.cross_mm_private_aliases(), 0);
}

/// With the editor held through settlement no sibling could have unmapped
/// the page, so a retired leaf is still a broken guest.
#[test]
fn a_retired_leaf_under_a_held_editor_is_still_a_mismatch() {
    let (recorded, witness) = witness_owner_grant_after(
        crate::carrier_memory::test_support::SiblingEdit::Unmaps,
        crate::carrier_memory::SettlementCustody::EditorHeld,
    );
    let error = recorded.unwrap_err();
    assert!(
        format!("{error:?}").contains("private witness terminal/backing mismatch: va=0x5000 "),
        "{error:?}"
    );
    assert_eq!(witness.private_pages(), 0);
}

/// #3638: the peer CPU entered the guest and left it again while this grant
/// was in flight, between its prepare and its settlement. Two instant samples
/// at those ends both read "not in the guest", so the peer's overlap with the
/// grant was lost; the grant's lifetime, not its two ends, is the overlap.
#[test]
fn peer_run_inside_the_grant_lifetime_counts_as_overlap() {
    let lanes: [crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS] =
        core::array::from_fn(|_| crate::guest_run_lane::GuestRunLane::new());
    let actual = &lanes[1];
    let selected = PeerRunWindow::open(&lanes, 0);
    drop(actual.enter());
    let settled = selected.close(&lanes);
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            settled,
        )
        .unwrap();
    assert_eq!(witness.peer_active_private_grants(), 1);
}

/// The refusal side of #3638: a peer that ran only before the grant was
/// prepared, and stayed out of the guest until it settled, did not overlap
/// it, and the grant is not counted.
#[test]
fn peer_run_outside_the_grant_lifetime_is_not_overlap() {
    let lanes: [crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS] =
        core::array::from_fn(|_| crate::guest_run_lane::GuestRunLane::new());
    let actual = &lanes[1];
    drop(actual.enter());
    let selected = PeerRunWindow::open(&lanes, 0);
    let settled = selected.close(&lanes);
    let mut witness = PrivateAnonymousWitness::default();
    witness
        .record(
            CpuId::new(0),
            (7, 0x1000, 1, 4),
            1,
            &[(0x8000, 0x20000, 19)],
            settled,
        )
        .unwrap();
    assert_eq!(witness.peer_active_private_grants(), 0);
    assert_eq!(witness.private_pages(), 1);
}

/// #3680: on a carrier of three or more CPUs the grant's peers are every
/// other CPU, not one fixed partner. CPU 2 running inside the lifetime of a
/// grant prepared on CPU 0 overlaps it; CPU 0's own run does not.
#[test]
fn every_other_cpu_is_a_peer_of_the_grant() {
    let lanes: [crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS] =
        core::array::from_fn(|_| crate::guest_run_lane::GuestRunLane::new());
    let selected = PeerRunWindow::open(&lanes, 0);
    drop(lanes[2].enter());
    let PeerActivity(overlap) = selected.close(&lanes);
    assert!(overlap, "CPU 2 ran inside the grant's lifetime");

    let selected = PeerRunWindow::open(&lanes, 0);
    drop(lanes[0].enter());
    let PeerActivity(overlap) = selected.close(&lanes);
    assert!(!overlap, "the grant's own CPU is not its peer");
}
