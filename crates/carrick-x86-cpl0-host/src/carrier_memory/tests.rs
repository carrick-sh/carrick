use super::test_support::TestMemoryIo;
use super::*;
#[test]
fn retained_backings_follow_committed_slot_installs() {
    let mut memory =
        CarrierMemory::new(test_support::MemoryTestIo::new(TestMemoryIo::default())).unwrap();
    let mut ram = GuestRam::new();
    ram.add_window(0x1000, PAGE as usize, crate::guest_ram::WindowKind::Private)
        .unwrap();
    memory.install_bootstrap(Arc::new(ram)).unwrap();
    let tag = NonZeroU64::new(2).unwrap();
    let backing = |gpa| PreparedBacking {
        extent: Arc::new(BackingExtent::private(FrameGpa::new(gpa), PAGE as usize).unwrap()),
        identity: BackingIdentity {
            frame_id: tag,
            mapping_id: tag,
            owner_generation: tag,
            inventory_revision: tag,
        },
    };
    let installed = backing(0x2000);
    let redundant = backing(0x1000);
    assert!(memory.install(&[installed.clone(), redundant]).is_err());
    assert_eq!(memory.retained_backings().count(), 1);
    assert_eq!(
        memory.retained_backings().next().unwrap().base.raw(),
        0x1000
    );

    memory.install(std::slice::from_ref(&installed)).unwrap();
    assert_eq!(memory.retained_backings().count(), 2);
    assert!(
        memory
            .retained_backings()
            .any(|extent| Arc::ptr_eq(extent, &installed.extent))
    );
}

#[test]
fn one_memslot_authenticates_each_inventoried_frame_independently() {
    test_support::one_memslot_authenticates_each_inventoried_frame_independently(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn carrier_publication_requires_an_already_applied_guest_edit() {
    test_support::carrier_publication_requires_an_already_applied_guest_edit(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn failed_second_memslot_install_restores_custody_and_reuses_slot_zero() {
    test_support::failed_second_memslot_install_restores_custody_and_reuses_slot_zero(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inventory_failure_before_guest_edit_rolls_back_and_after_edit_quarantines() {
    test_support::inventory_failure_before_guest_edit_rolls_back_and_after_edit_quarantines(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inventory_rollback_failure_quarantines_and_retains_registered_bytes() {
    test_support::inventory_rollback_failure_quarantines_and_retains_registered_bytes(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn extent_custody_scales_in_bytes_not_page_slots() {
    test_support::extent_custody_scales_in_bytes_not_page_slots(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn physical_alias_unlink_visits_only_touched_edges_at_three_populations() {
    test_support::physical_alias_unlink_visits_only_touched_edges_at_three_populations(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn drain_failure_retains_slot_and_retirement_failure_reinstalls_same_generation() {
    test_support::drain_failure_retains_slot_and_retirement_failure_reinstalls_same_generation(
        || test_support::MemoryTestIo::new(TestMemoryIo::default()),
    );
}
#[test]
fn two_live_vms_reject_each_others_local_mm_backing_capabilities() {
    test_support::two_live_vms_reject_each_others_local_mm_backing_capabilities(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inherited_inventory_edges_authorize_only_selected_child_pages() {
    test_support::inherited_inventory_edges_authorize_only_selected_child_pages(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inherited_prepared_leaf_retains_exact_storage_without_committing_it() {
    test_support::inherited_prepared_leaf_retains_exact_storage_without_committing_it(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inherited_compound_inventory_authenticates_only_exact_live_owner_pages() {
    test_support::inherited_compound_inventory_authenticates_only_exact_live_owner_pages(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn retire_child_revokes_private_slots_and_keeps_slots_a_live_parent_shares() {
    test_support::retire_child_revokes_private_slots_and_keeps_slots_a_live_parent_shares(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn grandchild_inherits_a_slot_after_its_parent_retired() {
    test_support::grandchild_inherits_a_slot_after_its_parent_retired(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn an_owner_retired_slot_goes_with_the_retirement_that_drops_its_last_hold() {
    test_support::an_owner_retired_slot_goes_with_the_retirement_that_drops_its_last_hold(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn a_released_slot_whose_frame_another_mm_maps_quarantines_the_carrier() {
    test_support::a_released_slot_whose_frame_another_mm_maps_quarantines_the_carrier(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn a_retirement_without_a_carrier_root_quarantines_the_carrier() {
    test_support::a_retirement_without_a_carrier_root_quarantines_the_carrier(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn a_released_slot_its_retiring_mm_still_maps_quarantines_the_carrier() {
    test_support::a_released_slot_its_retiring_mm_still_maps_quarantines_the_carrier(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn prepare_settlement_with_its_editor_held_refuses_changed_permissions() {
    test_support::prepare_settlement_with_its_editor_held_refuses_changed_permissions(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn prepare_settlement_refuses_a_leaf_outside_its_ceiling() {
    test_support::prepare_settlement_refuses_a_leaf_outside_its_ceiling(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn inherited_inventory_edge_survives_protect_advancing_mapping_generation() {
    test_support::inherited_inventory_edge_survives_protect_advancing_mapping_generation(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    })
    .unwrap();
}

#[test]
fn ipc_memslots_retain_original_authority_without_copying() {
    use carrick_el1_abi::IpcWindowBacking;
    use carrick_kernel::el1_ipc::HostIpc;
    let owner = Arc::new(HostIpc::new(HostIpc::DEFAULT_POOL_BYTES).unwrap());
    let weak = Arc::downgrade(&owner);
    let directory = IpcWindowBacking::directory_ptr(&*owner) as u64;
    let pool = IpcWindowBacking::pool_ptr(&*owner) as u64;
    let mut memory = CarrierMemory::new(TestMemoryIo::default()).unwrap();
    let backings: Vec<_> = [
        (IpcWindowPart::Directory, 0x2_0000_0000),
        (IpcWindowPart::Pool, 0x2_0800_0000),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (part, base))| {
        let serial = NonZeroU64::new(index as u64 + 1).unwrap();
        PreparedBacking {
            extent: Arc::new(
                BackingExtent::ipc_window(FrameGpa::new(base), owner.clone(), part).unwrap(),
            ),
            identity: BackingIdentity {
                frame_id: serial,
                mapping_id: serial,
                owner_generation: serial,
                inventory_revision: serial,
            },
        }
    })
    .collect();
    memory.install(&backings).unwrap();
    let regions = memory.vm.regions.lock().unwrap();
    assert_eq!(regions[&0].userspace_addr, directory);
    assert_eq!(regions[&1].userspace_addr, pool);
    drop(regions);
    drop(backings);
    drop(owner);
    assert!(
        weak.upgrade().is_some(),
        "registered bytes retain their authority"
    );
    drop(memory);
    assert!(
        weak.upgrade().is_none(),
        "VM destruction releases authority"
    );
}

/// #1338 step 2: a host-file window extent is the file's page cache, not a
/// copy. A store through the carrier's view is the file's byte at once (no
/// write-back), a host write is visible through the view, the memslot
/// projects the mapping itself, and the extent refuses private
/// initialization.
#[test]
fn host_file_window_extent_shares_the_file_page_cache() {
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileExt;
    let path = std::env::temp_dir().join(format!(
        "carrick-host-file-window-{}-{:?}",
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
    file.set_len(2 * PAGE).unwrap();
    file.write_all_at(b"from-the-host", PAGE).unwrap();

    let base = FrameGpa::new(0x3_0000_0000);
    let mut extent =
        BackingExtent::host_file_window(base, file.as_fd(), PAGE, PAGE as usize).unwrap();
    assert_eq!(
        extent.read_unpublished(base.raw(), 13).unwrap(),
        b"from-the-host",
        "the window starts at its file offset"
    );
    let view = extent.ptr(base.raw() + 64, 5).unwrap();
    // SAFETY: the extent owns this live shared mapping of 5 bytes at +64.
    unsafe { core::ptr::copy_nonoverlapping(b"guest".as_ptr(), view, 5) };
    let mut stored = [0; 5];
    file.read_exact_at(&mut stored, PAGE + 64).unwrap();
    assert_eq!(
        &stored, b"guest",
        "a store is the file's byte, with no write-back"
    );
    file.write_all_at(b"again", PAGE + 128).unwrap();
    assert_eq!(
        extent.read_unpublished(base.raw() + 128, 5).unwrap(),
        b"again"
    );
    assert!(
        extent.initialize(0, b"x").is_err(),
        "a host-file window is never private RAM"
    );
    assert!(BackingExtent::host_file_window(base, file.as_fd(), 1, PAGE as usize).is_err());

    let host = extent.host_base().unwrap();
    let serial = NonZeroU64::new(7).unwrap();
    let backing = PreparedBacking {
        extent: Arc::new(extent),
        identity: BackingIdentity {
            frame_id: serial,
            mapping_id: serial,
            owner_generation: serial,
            inventory_revision: serial,
        },
    };
    let mut memory = CarrierMemory::new(TestMemoryIo::default()).unwrap();
    let handle = memory.install(std::slice::from_ref(&backing)).unwrap()[0];
    let region = memory.vm.regions.lock().unwrap()[&handle.slot_index()];
    assert_eq!(region.guest_phys_addr, base.raw());
    assert_eq!(region.memory_size, PAGE);
    assert_eq!(
        region.userspace_addr,
        host.raw() as u64,
        "the slot is the mapping"
    );
    assert!(
        memory.share(handle).is_ok(),
        "a window is shareable guest data"
    );
}
#[test]
fn retire_child_keeps_a_shared_file_window_slot_for_the_run() {
    test_support::retire_child_keeps_a_shared_file_window_slot_for_the_run(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn released_window_revokes_only_once_unaliased_and_drained() {
    test_support::released_window_revokes_only_once_unaliased_and_drained(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn settled_return_reports_only_windows_it_left_unaliased() {
    test_support::settled_return_reports_only_windows_it_left_unaliased(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}
#[test]
fn forked_shared_file_window_leaf_is_never_an_inventoried_frame() {
    test_support::forked_shared_file_window_leaf_is_never_an_inventoried_frame(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}

#[test]
fn window_slot_budget_bounds_windows_preserves_headroom_and_rolls_back() {
    use carrick_core::mm::window::WINDOW_CHUNK_BYTES;
    use std::io::Write;
    use std::os::fd::AsFd;

    let path = std::env::temp_dir().join(format!(
        "carrick-window-budget-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    file.set_len(PAGE).unwrap();
    file.write_all(b"budget").unwrap();

    let mut memory =
        CarrierMemory::new(test_support::MemoryTestIo::new(TestMemoryIo::default())).unwrap();
    let mut ram = GuestRam::new();
    ram.add_window(0x1000, PAGE as usize, crate::guest_ram::WindowKind::Private)
        .unwrap();
    memory.install_bootstrap(Arc::new(ram)).unwrap();

    // TestMemoryIo has limit 512 -> headroom 128 -> 383 available after 1 bootstrap slot.
    assert_eq!(memory.available_window_slots(), 383);
    assert!(memory.admit_window_slots(384).is_none());

    let serial = NonZeroU64::new(9).unwrap();
    let id = BackingIdentity {
        frame_id: serial,
        mapping_id: serial,
        owner_generation: serial,
        inventory_revision: serial,
    };
    let window_backing = |gpa| PreparedBacking {
        extent: Arc::new(
            BackingExtent::host_file_window(
                FrameGpa::new(gpa),
                file.as_fd(),
                0,
                WINDOW_CHUNK_BYTES as usize,
            )
            .unwrap(),
        ),
        identity: id,
    };
    let private_backing = |gpa| PreparedBacking {
        extent: Arc::new(BackingExtent::private(FrameGpa::new(gpa), PAGE as usize).unwrap()),
        identity: id,
    };

    // Stale budget across a private install is refused.
    let stale_budget = memory.admit_window_slots(1).unwrap();
    memory.install(&[private_backing(0x2000)]).unwrap();
    assert_eq!(memory.available_window_slots(), 382);
    assert!(
        memory
            .install_window_slots(stale_budget, &[window_backing(0x1000_0000)])
            .is_err()
    );

    // Mismatched count and non-window extent are refused without consuming slots.
    let bad_len = memory.admit_window_slots(1).unwrap();
    assert!(memory.install_window_slots(bad_len, &[]).is_err());
    let non_window = memory.admit_window_slots(1).unwrap();
    assert!(
        memory
            .install_window_slots(non_window, &[private_backing(0x3000)])
            .is_err()
    );
    assert_eq!(memory.window_slots(), 0);

    // Mid-batch set_region failure rolls back window_slots cleanly.
    let fail_budget = memory.admit_window_slots(2).unwrap();
    memory.vm().fail_region_call(1);
    assert!(
        memory
            .install_window_slots(
                fail_budget,
                &[window_backing(0x1000_0000), window_backing(0x1020_0000)],
            )
            .is_err()
    );
    memory.vm().clear_region_failure();
    assert_eq!(memory.window_slots(), 0);
    assert_eq!(memory.available_window_slots(), 382);

    // Filling the remaining window budget leaves the 128-slot non-window headroom intact.
    let mut backings = Vec::with_capacity(382);
    for idx in 0..382u64 {
        backings.push(window_backing(0x2000_0000 + idx * WINDOW_CHUNK_BYTES));
    }
    let full_budget = memory.admit_window_slots(382).unwrap();
    memory.install_window_slots(full_budget, &backings).unwrap();
    assert_eq!(memory.window_slots(), 382);
    assert_eq!(memory.available_window_slots(), 0);
    assert!(memory.admit_window_slots(1).is_none());
    memory.install(&[private_backing(0x4000)]).unwrap();

    // Large KVM-like slot limits stay bounded by MAX_WINDOW_SLOTS.
    struct LargeSlotIo;
    impl CarrierMemoryIo for LargeSlotIo {
        fn carrier_slot_limit(&self) -> Result<u32, carrick_hal::OsError> {
            Ok(32764)
        }
        unsafe fn set_user_memory_region(
            &self,
            _: CarrierMemoryRegion,
        ) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }
        fn signal_msi(&self, _: u32, _: u32) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }
    }
    let large = CarrierMemory::new(LargeSlotIo).unwrap();
    assert_eq!(large.available_window_slots(), MAX_WINDOW_SLOTS);
}
#[test]
fn cow_settlement_accepts_a_replacement_a_sibling_protected_first() {
    test_support::cow_settlement_accepts_a_replacement_a_sibling_protected_first(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}

/// #3105: an owner window of whole 2 MiB pages starts on a 2 MiB GPA and a
/// 2 MiB host address, past the cursor; any other window stays where the
/// cursor is. The cursor always ends just past the window, and the window's
/// bytes are fresh zeroes the host can write.
#[test]
fn owner_window_places_whole_large_windows_on_large_pages() {
    let large = HostPlacement::LARGE_PAGE_BYTES;
    let mut next = FrameGpa::new(large + PAGE);
    let (small, placement) = BackingExtent::owner_window(&mut next, 3 * PAGE as usize).unwrap();
    assert_eq!(placement, HostPlacement::Page);
    assert_eq!(small.base.raw(), large + PAGE);
    assert_eq!(next.raw(), large + 4 * PAGE);
    let (window, placement) = BackingExtent::owner_window(&mut next, large as usize).unwrap();
    assert_eq!(placement, HostPlacement::LargePage);
    assert_eq!(window.base.raw(), 2 * large);
    assert_eq!(next.raw(), 3 * large);
    let host = window.ptr(window.base.raw(), large as usize).unwrap();
    assert!((host as u64).is_multiple_of(large), "host {host:p}");
    // SAFETY: the extent's own live mapping, `large` bytes long.
    let bytes = unsafe { std::slice::from_raw_parts_mut(host, large as usize) };
    assert!(bytes.iter().all(|byte| *byte == 0));
    bytes[large as usize - 1] = 7;
    assert_eq!(bytes[large as usize - 1], 7);
}

/// A carrier memory backend with a fixed slot table of `limit` entries, that
/// records each registration by slot.
struct SlotTableIo {
    limit: u32,
    regions: std::sync::Mutex<std::collections::BTreeMap<u32, CarrierMemoryRegion>>,
}

impl SlotTableIo {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            regions: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }
    fn slots(&self) -> Vec<u32> {
        self.regions.lock().unwrap().keys().copied().collect()
    }
}

impl CarrierMemoryIo for SlotTableIo {
    fn carrier_slot_limit(&self) -> Result<u32, carrick_hal::OsError> {
        Ok(self.limit)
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
        Ok(())
    }
}

fn private_page(gpa: u64) -> PreparedBacking {
    let tag = NonZeroU64::new(3).unwrap();
    PreparedBacking {
        extent: Arc::new(BackingExtent::private(FrameGpa::new(gpa), PAGE as usize).unwrap()),
        identity: BackingIdentity {
            frame_id: tag,
            mapping_id: tag,
            owner_generation: tag,
            inventory_revision: tag,
        },
    }
}

/// #3751: a hardware slot table still refuses the registration past its
/// size, and the refusal leaves the table as it was.
#[test]
fn a_hardware_slot_table_refuses_past_its_size_and_keeps_its_slots() {
    let mut memory = CarrierMemory::new(SlotTableIo::new(4)).unwrap();
    for page in 0..4u64 {
        memory
            .install(&[private_page(0x10_0000 + page * PAGE)])
            .unwrap();
    }
    assert_eq!(memory.vm().slots(), vec![0, 1, 2, 3]);
    let refused = memory
        .install(&[private_page(0x20_0000)])
        .expect_err("a fifth registration overflows a four-slot table");
    assert!(
        refused.to_string().contains("carrier memslot capacity"),
        "{refused}"
    );
    assert_eq!(memory.slot_count(), 4);
    assert_eq!(memory.vm().slots(), vec![0, 1, 2, 3]);
    assert!(
        memory
            .retained_backings()
            .all(|b| b.base.raw() != 0x20_0000)
    );
}

/// #3751: slots a failed batch rolls back are handed out again, lowest
/// first and before any fresh id, as when the whole table was enumerated
/// up front.
#[test]
fn a_rolled_back_slot_is_reused_lowest_first() {
    let mut memory =
        CarrierMemory::new(test_support::MemoryTestIo::new(SlotTableIo::new(6))).unwrap();
    let initial = memory.install(&[private_page(0x10_0000)]).unwrap();
    assert_eq!(initial[0].slot_index(), 0);

    // Fail on the third registration in the batch so slots 1 and 2 are
    // installed and then rolled back (returned to `free` in reverse order:
    // 2, then 1).
    memory.vm().fail_region_call(2);
    assert!(
        memory
            .install(&[
                private_page(0x11_0000),
                private_page(0x12_0000),
                private_page(0x13_0000),
            ])
            .is_err()
    );
    memory.vm().clear_region_failure();
    assert_eq!(memory.slot_count(), 1);

    let reused_first = memory.install(&[private_page(0x14_0000)]).unwrap();
    let reused_second = memory.install(&[private_page(0x15_0000)]).unwrap();
    let fresh = memory.install(&[private_page(0x16_0000)]).unwrap();
    assert_eq!(
        [
            reused_first[0].slot_index(),
            reused_second[0].slot_index(),
            fresh[0].slot_index(),
        ],
        [1, 2, 3]
    );
    let slot4 = memory.install(&[private_page(0x17_0000)]).unwrap();
    let slot5 = memory.install(&[private_page(0x18_0000)]).unwrap();
    assert_eq!([slot4[0].slot_index(), slot5[0].slot_index()], [4, 5]);
    assert_eq!(memory.slot_count(), 6);
    assert!(memory.install(&[private_page(0x19_0000)]).is_err());
}

/// #3751: a carrier without a hardware slot table reports the whole `u32`
/// slot-id domain. Its custody registers far past any table a hypervisor
/// reports (KVM's 32764 included) without enumerating the namespace.
#[test]
fn a_carrier_without_a_slot_table_registers_past_any_hardware_table() {
    let mut memory = CarrierMemory::new(SlotTableIo::new(u32::MAX)).unwrap();
    assert_eq!(memory.available_window_slots(), MAX_WINDOW_SLOTS);
    let pages = 40_000u64;
    for page in 0..pages {
        memory
            .install(&[private_page(0x10_0000 + page * PAGE)])
            .unwrap();
    }
    assert_eq!(memory.slot_count(), pages as usize);
    assert_eq!(memory.peak_slot_count(), pages as usize);
    let slots = memory.vm().slots();
    assert_eq!(slots.first(), Some(&0));
    assert_eq!(slots.last(), Some(&(pages as u32 - 1)));
}

/// #3751: the lazily minted id namespace answers as the enumerated one did:
/// lowest free id first (before fresh ids), nothing past the limit, and no
/// overflow at the top of the `u32` domain.
#[test]
fn slot_ids_hand_out_the_lowest_free_id_and_stop_at_the_limit() {
    let mut ids = SlotIds::new(6);
    for expected in 0..4u32 {
        assert_eq!(ids.first(), Some(expected));
        ids.remove(expected);
    }
    assert_eq!((ids.first(), ids.len()), (Some(4), 2));

    // Release 3 then 1 while fresh ids (4, 5) remain: lowest released must
    // come out first, then the next released id, then fresh ids.
    ids.insert(3);
    ids.insert(1);
    assert_eq!((ids.first(), ids.len()), (Some(1), 4));
    ids.remove(1);
    assert_eq!((ids.first(), ids.len()), (Some(3), 3));
    ids.remove(3);
    assert_eq!((ids.first(), ids.len()), (Some(4), 2));
    ids.remove(4);
    assert_eq!((ids.first(), ids.len()), (Some(5), 1));
    ids.remove(5);
    assert_eq!((ids.first(), ids.len()), (None, 0));

    // Removing at the limit is a no-op and preserves the empty state.
    ids.remove(6);
    assert_eq!((ids.first(), ids.len()), (None, 0));

    // A released id at exhaustion is still handed back and stops again once taken.
    ids.insert(0);
    assert_eq!((ids.first(), ids.len()), (Some(0), 1));
    ids.remove(0);
    assert_eq!((ids.first(), ids.len()), (None, 0));

    let whole = SlotIds::new(u32::MAX);
    assert_eq!((whole.first(), whole.len()), (Some(0), u32::MAX as usize));

    // Exhaustion at the top of the u32 domain does not overflow `next`.
    let mut top = SlotIds {
        released: BTreeSet::new(),
        next: u32::MAX - 1,
        limit: u32::MAX,
    };
    assert_eq!((top.first(), top.len()), (Some(u32::MAX - 1), 1));
    top.remove(u32::MAX - 1);
    assert_eq!((top.first(), top.len()), (None, 0));
    top.remove(u32::MAX);
    assert_eq!((top.first(), top.len()), (None, 0));
    top.insert(u32::MAX - 1);
    assert_eq!((top.first(), top.len()), (Some(u32::MAX - 1), 1));
}

#[test]
fn window_map_publication_is_exact() {
    test_support::window_map_publication_is_exact(|| {
        test_support::MemoryTestIo::new(TestMemoryIo::default())
    });
}

/// #3105: a granted table page's zero check resolves its storage once and
/// answers exactly as the per-word default does: any nonzero word, first,
/// middle or last, returns false; an unbacked page is refused equally; and
/// unaligned or wrapping addresses cannot construct `TablePagePa`.
#[test]
fn granted_table_page_zero_check_reads_every_word_of_the_live_page() {
    use carrick_mmu_core::live_descriptor_words::{LiveDescriptorWords, TablePagePa};
    struct PerWord<'a, W>(&'a W);
    impl<W: LiveDescriptorWords> LiveDescriptorWords for PerWord<'_, W> {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            self.0.load(pa)
        }
        fn compare_exchange(&self, pa: u64, c: u64, n: u64) -> Result<bool, DescriptorRefusal> {
            self.0.compare_exchange(pa, c, n)
        }
        fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
            self.0.store_unlinked(pa, value)
        }
        fn publish_barrier(&self) {}
        fn invalidate_range(&self, _va: u64, _len: u64) {}
    }
    let mut memory =
        CarrierMemory::new(test_support::MemoryTestIo::new(TestMemoryIo::default())).unwrap();
    let mut ram = GuestRam::new();
    ram.add_window(
        0x1000,
        2 * PAGE as usize,
        crate::guest_ram::WindowKind::Private,
    )
    .unwrap();
    memory.install_bootstrap(Arc::new(ram)).unwrap();
    let words = memory.words();
    let both = |pa| {
        let page = TablePagePa::new(pa).expect("valid aligned non-wrapping table page");
        let whole = words.table_page_is_zero(page);
        assert_eq!(
            whole,
            PerWord(&words).table_page_is_zero(page),
            "page {pa:#x}"
        );
        whole
    };
    assert_eq!(both(0x1000), Ok(true));
    assert_eq!(both(0x2000), Ok(true));
    for offset in [0, 8, PAGE / 2, PAGE - 8] {
        let word = 0x8000_0000_0000_0001 | offset << 32;
        words.store_unlinked(0x2000 + offset, word).unwrap();
        assert_eq!(both(0x2000), Ok(false), "word at {offset:#x}");
        assert_eq!(both(0x1000), Ok(true), "the other page is untouched");
        words.store_unlinked(0x2000 + offset, 0).unwrap();
        assert_eq!(both(0x2000), Ok(true));
    }
    assert_eq!(TablePagePa::new(0x1008), None);
    assert_eq!(TablePagePa::new(u64::MAX - PAGE + 1), None);
    assert_eq!(both(0x9000), Err(DescriptorRefusal::MissingTable));
}

/// #3105: `plan_descriptor_txn` driven with `CarrierMemory::words()` (directly
/// and through `ObservedDescriptorWords`) accepts zero granted table pages and
/// refuses any non-zero first, second, middle or last word with `BadTableGrant`.
#[test]
fn plan_descriptor_txn_with_carrier_words_rejects_nonzero_granted_table_page() {
    use carrick_mmu_core::live_descriptor_words::{LiveDescriptorWords, ObservedDescriptorWords};
    use carrick_mmu_core::x86::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorTxn, DescriptorTxnId, LeafSize, Permissions,
        plan_descriptor_txn,
    };

    let mut memory =
        CarrierMemory::new(test_support::MemoryTestIo::new(TestMemoryIo::default())).unwrap();
    let mut ram = GuestRam::new();
    ram.add_window(
        0x1000,
        5 * PAGE as usize,
        crate::guest_ram::WindowKind::Private,
    )
    .unwrap();
    memory.install_bootstrap(Arc::new(ram)).unwrap();
    let words = memory.words();
    let observed = ObservedDescriptorWords {
        words: &words,
        observe: None,
    };

    let root = RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap();
    let tables = [
        RootGpa::page_aligned(FrameGpa::new(0x2000)).unwrap(),
        RootGpa::page_aligned(FrameGpa::new(0x3000)).unwrap(),
        RootGpa::page_aligned(FrameGpa::new(0x4000)).unwrap(),
    ];
    let tag = NonZeroU64::new(1).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: tag,
            generation: tag,
        },
        root,
        op: DescriptorOp::Map {
            span: PageSpan::new(0x4000, PAGE),
            output: FrameGpa::new(0x5000),
            size: LeafSize::Page,
            resident: true,
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            backing: BackingIdentity {
                frame_id: tag,
                mapping_id: tag,
                owner_generation: tag,
                inventory_revision: tag,
            },
        },
        tables: &tables,
    };

    let direct_plan = plan_descriptor_txn(&words, &txn, root).unwrap();
    let observed_plan = plan_descriptor_txn(&observed, &txn, root).unwrap();
    assert!(
        direct_plan.words_read >= tables.len() * (PAGE / 8) as usize,
        "words_read must still account for all 512 words per granted page"
    );
    assert_eq!(observed_plan.words_read, direct_plan.words_read);

    for offset in [0, 8, PAGE / 2, PAGE - 8] {
        let word = 0x8000_0000_0000_0001 | (offset << 32);
        words.store_unlinked(0x4000 + offset, word).unwrap();
        assert_eq!(
            plan_descriptor_txn(&words, &txn, root).unwrap_err(),
            DescriptorRefusal::BadTableGrant,
            "direct carrier words must refuse dirty grant word at {offset:#x}"
        );
        assert_eq!(
            plan_descriptor_txn(&observed, &txn, root).unwrap_err(),
            DescriptorRefusal::BadTableGrant,
            "observed carrier words must refuse dirty grant word at {offset:#x}"
        );
        words.store_unlinked(0x4000 + offset, 0).unwrap();
        assert!(plan_descriptor_txn(&words, &txn, root).is_ok());
    }
}

/// #3105: a reused vacated slot reads zero on every page, and the pages the
/// host already held stay resident, so the hypervisor's stage-2 fill of
/// them survives the reuse; pages it never held stay unallocated.
#[test]
fn zeroing_a_vacated_extent_keeps_resident_pages_resident() {
    const PAGES: usize = 4;
    let len = PAGES * PAGE as usize;
    // SAFETY: a fresh private anonymous mapping, unmapped below.
    let host = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(host, libc::MAP_FAILED);
    // Page-granular residency: no (multi-size) huge page may back a touch.
    // SAFETY: the mapping above.
    assert_eq!(
        unsafe { libc::madvise(host, len, libc::MADV_NOHUGEPAGE) },
        0
    );
    let host = host.cast::<u8>();
    let resident = || {
        let mut state = [0u8; PAGES];
        // SAFETY: the live mapping above, one byte per page.
        assert_eq!(
            unsafe { libc::mincore(host.cast(), len, state.as_mut_ptr()) },
            0
        );
        state.map(|page| page & 1 != 0)
    };
    // Pages 0 and 2 hold distinct high-bit bytes; 1 and 3 were never touched.
    for page in [0usize, 2] {
        // SAFETY: inside the mapping.
        unsafe {
            std::ptr::write_bytes(
                host.add(page * PAGE as usize),
                0xa5 ^ page as u8,
                PAGE as usize,
            )
        };
    }
    assert_eq!(resident(), [true, false, true, false]);
    // SAFETY: the caller's contract: a live private anonymous mapping that
    // nothing else touches.
    unsafe { zero_vacated_extent(host, len) }.unwrap();
    // Residency first: reading an untouched page maps the zero page.
    assert_eq!(resident(), [true, false, true, false]);
    // SAFETY: inside the mapping.
    let bytes = unsafe { std::slice::from_raw_parts(host, len) };
    assert!(
        bytes.iter().all(|&byte| byte == 0),
        "a reused page kept old bytes"
    );
    // SAFETY: the mapping above.
    unsafe { libc::munmap(host.cast(), len) };
}
