//! The soft parent-frame pin. The child is always the neutral owner-fork
//! custody (`ForkPhysicalCustody::retain` over the soft backend, released by
//! `NativeChildPhysical::release`).
//!
//! The parent's side: the two ruling rows drive a guest's anonymous memory
//! through the runtime's own soft entries, `Aarch64Vmm::add_alias` and
//! `Aarch64Vmm::on_unmap`, where every mapping is one alias window. The
//! other rows drive the stage-2 retirement those entries end in
//! (`SoftStage2::unmap_stage2_range`, also reached through the
//! `SoftMemory::unmap_frame` fixture, which maps one 4 KiB window per frame).

use std::sync::Arc;

use carrick_aarch64::Aarch64Vmm;
use carrick_aarch64::fork::ForkCustody;
use carrick_aarch64::owner_fork::{ForkPhysicalCustody, NativeChildPhysical};
use carrick_core::mm::own::Refusal;
use carrick_el1_abi::{PortalForkCustody, PortalForkRequest, PortalForkTableArena};
use carrick_guest_arch::FrameGpa;
use carrick_hal::{HostAliasSharing, MemPerms};

use super::{
    SOFT_OWNER_FORK_SEAL, SoftChildPhysical, SoftCrossingStage2, SoftOwnerForkBackend,
    SoftOwnerForkBrand,
};
use crate::facade::tests::{make_test_vmm, vmm_add_anon_alias_with};
use crate::facade::{GUEST_PAGE_BYTES, SoftStage2};
use crate::memory::SoftMemory;

/// Two parent frames, far apart, with distinct high-bit contents.
const PINNED: u64 = 0x4_8000_3000;
const UNPINNED: u64 = 0x4_8000_9000;
const PINNED_BYTES: [u8; 8] = 0x8bad_f00d_c0ff_ee01_u64.to_le_bytes();
const UNPINNED_BYTES: [u8; 8] = 0xf1e2_d3c4_b5a6_9788_u64.to_le_bytes();

fn request(stage2: &SoftStage2) -> PortalForkRequest {
    PortalForkRequest {
        operation: carrick_el1_abi::PortalOperation {
            carrier: stage2.core.carrier().raw(),
            mm: carrick_el1_abi::ReservationMm::new(2).unwrap(),
            incarnation: core::num::NonZeroU64::new(3).unwrap(),
            sequence: core::num::NonZeroU64::new(4).unwrap(),
        },
        parent_generation: carrick_el1_abi::ReservationGeneration::new(5).unwrap(),
        child_mm: carrick_el1_abi::ReservationMm::new(6).unwrap(),
        kernel_control_ipa: 0x4000_0000,
        child_tables: PortalForkTableArena::new(0x0000_0008_0020_0000, 0x20_0000).unwrap(),
        parent_tables: PortalForkTableArena::new(0x0000_0008_0040_0000, 0x20_0000).unwrap(),
    }
}

fn frame_row(ipa: u64) -> PortalForkCustody {
    PortalForkCustody::Frame {
        va: 0x7f00_0000_0000 + (ipa & 0xffff_f000),
        ipa,
        len: GUEST_PAGE_BYTES,
        shared: false,
    }
}

/// A child's custody over the parent frame at `ipa`, retained through the
/// neutral owner-fork custody over the soft backend.
fn fork_custody(stage2: &mut SoftStage2, ipa: u64) -> Option<SoftChildPhysical> {
    let request = request(stage2);
    let crossing = SoftCrossingStage2::new(stage2);
    let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
        &SOFT_OWNER_FORK_SEAL,
        SoftOwnerForkBackend::new(&crossing),
        Arc::new(|_, _| None),
    );
    let row = custody
        .retain(request, frame_row(ipa))
        .expect("retain a parent frame")?;
    Some(NativeChildPhysical::new(&SOFT_OWNER_FORK_SEAL, vec![row]))
}

/// Whether `[ipa, ipa + 4 KiB)` is free for a new window: no window, live
/// or retiring, reserves it.
fn free(stage2: &SoftStage2, ipa: u64) -> bool {
    stage2.allocate_free_gpa(ipa, ipa + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES) == Some(ipa)
}

fn read8(stage2: &SoftStage2, ipa: u64) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    stage2
        .read_gpa_bytes(ipa, &mut bytes)
        .expect("read a mapped frame");
    bytes
}

#[test]
fn soft_fork_pin_defers_a_retired_parent_frame_until_the_neutral_custody_releases_it() {
    let mut memory = SoftMemory::new().expect("allocate soft memory");
    for (ipa, bytes) in [(PINNED, PINNED_BYTES), (UNPINNED, UNPINNED_BYTES)] {
        memory.map_zero(FrameGpa::new(ipa)).expect("first touch");
        memory
            .stage2_mut()
            .write_gpa_bytes(ipa + 0xff8, &bytes)
            .expect("write the parent frame");
    }
    let host = memory
        .stage2()
        .host_ptr(PINNED, GUEST_PAGE_BYTES as usize)
        .expect("the parent frame's host bytes");
    let mapped_before = memory.stage2().host_mmap_bytes();

    let child = fork_custody(memory.stage2_mut(), PINNED).expect("a live frame is retained");

    // The parent retires both frames. The unpinned one leaves at once; the
    // pinned one stays reserved with its bytes, but the stage 2 no longer
    // reaches it.
    memory
        .unmap_frame(FrameGpa::new(UNPINNED))
        .expect("retire the unpinned frame");
    assert!(
        free(memory.stage2(), UNPINNED),
        "an unpinned frame stayed reserved"
    );
    memory
        .unmap_frame(FrameGpa::new(PINNED))
        .expect("retire the pinned frame");
    let stage2 = memory.stage2();
    assert!(
        !stage2.has_mapped_frame(FrameGpa::new(PINNED)),
        "the stage 2 still reaches a retired frame"
    );
    assert_eq!(stage2.host_ptr(PINNED, 8), None);
    assert!(
        !free(stage2, PINNED),
        "a pinned frame's GPA was freed for reuse"
    );
    assert_eq!(
        stage2.host_mmap_bytes(),
        mapped_before - stage2.geometry().host_backing_granule as usize,
        "a pinned frame's backing was dropped, or an unpinned one's kept"
    );
    // SAFETY: the child's pin keeps the retired window's backing mapped.
    let kept = unsafe { core::ptr::read_unaligned(host.add(0xff8).cast::<[u8; 8]>()) };
    assert_eq!(kept, PINNED_BYTES, "a pinned frame lost its bytes");
    assert!(
        memory.unmap_frame(FrameGpa::new(PINNED)).is_ok(),
        "a second retirement of a retired frame failed"
    );
    assert!(!free(memory.stage2(), PINNED));

    // The neutral custody ends the pin under the stage 2 its caller holds:
    // the deferred unmap finishes, and the GPA is free again.
    child.release(&SOFT_OWNER_FORK_SEAL, memory.stage2_mut());
    let stage2 = memory.stage2();
    assert!(
        free(stage2, PINNED),
        "the last pin's release left the frame reserved"
    );
    assert_eq!(
        stage2.host_mmap_bytes(),
        mapped_before - 2 * stage2.geometry().host_backing_granule as usize
    );
    stage2.core.check_invariants().expect("core invariants");
    assert_eq!(stage2.core.extent_count(), stage2.core.mapping_count());

    // The GPA takes a fresh window, zeroed.
    memory
        .map_zero(FrameGpa::new(PINNED))
        .expect("first touch after the release");
    assert_eq!(read8(memory.stage2(), PINNED + 0xff8), [0; 8]);
}

#[test]
fn soft_fork_pin_release_while_the_frame_lives_leaves_it_mapped() {
    let mut memory = SoftMemory::new().expect("allocate soft memory");
    memory.map_zero(FrameGpa::new(PINNED)).expect("first touch");
    memory
        .stage2_mut()
        .write_gpa_bytes(PINNED, &PINNED_BYTES)
        .unwrap();
    let child = fork_custody(memory.stage2_mut(), PINNED).expect("retain");
    child.release(&SOFT_OWNER_FORK_SEAL, memory.stage2_mut());
    assert!(memory.stage2().has_mapped_frame(FrameGpa::new(PINNED)));
    assert_eq!(read8(memory.stage2(), PINNED), PINNED_BYTES);
    // Unpinned now: its retirement is immediate.
    memory.unmap_frame(FrameGpa::new(PINNED)).unwrap();
    assert!(free(memory.stage2(), PINNED));
}

#[test]
fn soft_fork_retention_refuses_a_frame_no_live_window_holds() {
    let mut memory = SoftMemory::new().expect("allocate soft memory");
    assert!(
        fork_custody(memory.stage2_mut(), PINNED).is_none(),
        "an unmapped frame was retained"
    );
    memory.map_zero(FrameGpa::new(PINNED)).expect("first touch");
    let child = fork_custody(memory.stage2_mut(), PINNED).expect("retain");
    memory.unmap_frame(FrameGpa::new(PINNED)).unwrap();
    // A retired (retiring) window takes no new pin.
    assert!(
        fork_custody(memory.stage2_mut(), PINNED).is_none(),
        "a retired frame took a new pin"
    );
    child.release(&SOFT_OWNER_FORK_SEAL, memory.stage2_mut());
    assert!(free(memory.stage2(), PINNED));
}

#[test]
fn soft_frame_pin_release_refuses_another_carriers_pin_and_changes_nothing() {
    let mut owner = SoftStage2::new().expect("allocate the owning stage 2");
    let mut other = SoftStage2::new().expect("allocate another stage 2");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    // The same GPA in both carriers, each pinned and retired, so the two
    // pins name the same base and the same per-core extent number: only
    // the carrier tells them apart.
    let mut pins = Vec::new();
    for stage2 in [&mut owner, &mut other] {
        stage2
            .map_owned_anonymous(PINNED, GUEST_PAGE_BYTES, rw, false)
            .unwrap();
        pins.push(
            stage2
                .pin_frame(PINNED, 1)
                .unwrap()
                .expect("pin the carrier's frame")
                .pin,
        );
        stage2.unmap_stage2_range(PINNED, GUEST_PAGE_BYTES).unwrap();
        assert!(!free(stage2, PINNED));
    }
    let other_pin = pins.pop().unwrap();
    let owner_pin = pins.pop().unwrap();
    assert_eq!(owner_pin.window(), other_pin.window());

    let refused = other
        .release_frame_pin(owner_pin)
        .expect_err("another carrier released the pin");
    assert_eq!(refused.reason, Refusal::NotFound);
    assert!(
        !free(&other, PINNED),
        "a foreign pin ended the carrier's own"
    );
    assert!(
        !free(&owner, PINNED),
        "a refused release freed the owner's frame"
    );

    other
        .release_frame_pin(other_pin)
        .expect("the other carrier releases its own pin");
    assert!(free(&other, PINNED));
    assert!(!free(&owner, PINNED));
    owner
        .release_frame_pin(refused.offered)
        .expect("the owner releases its own pin");
    assert!(free(&owner, PINNED));
}

/// #4128: a pin isolates the span it names. Pinning two pages in the middle
/// of a four-page window leaves a window of exactly those two pages, so a
/// cut beside it succeeds; only a cut through that pinned span (part of
/// it) is still refused, with nothing changed.
#[test]
fn soft_unmap_refuses_to_cut_part_of_a_pinned_multi_page_span_and_changes_nothing() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let len = 4 * GUEST_PAGE_BYTES;
    stage2.map_owned_anonymous(PINNED, len, rw, false).unwrap();
    stage2
        .write_gpa_bytes(PINNED + 0x1000, &PINNED_BYTES)
        .unwrap();
    let retained = stage2
        .pin_frame(PINNED + 0x1000, 2 * GUEST_PAGE_BYTES)
        .unwrap()
        .expect("pin two pages of the window");
    assert_eq!(retained.record.ipa, PINNED + 0x1000);
    assert_eq!(retained.record.len, 2 * GUEST_PAGE_BYTES as usize);
    assert_eq!(
        retained.record.host_addr,
        retained.mapping.host.as_ptr() as usize
    );

    // A pin inside a window another pin holds takes that window whole:
    // a pinned window is never split.
    let inner = stage2
        .pin_frame(PINNED + 0x2000, 1)
        .unwrap()
        .expect("pin a page inside the pinned span");
    assert_eq!(
        (inner.record.ipa, inner.record.len),
        (PINNED + 0x1000, 2 * GUEST_PAGE_BYTES as usize),
        "a pinned span was split by a second pin"
    );
    stage2
        .release_frame_pin(inner.pin)
        .expect("release the inner pin");

    assert!(
        stage2
            .unmap_stage2_range(PINNED + 0x1000, GUEST_PAGE_BYTES)
            .is_err(),
        "part of a pinned span was cut"
    );
    assert!(
        stage2
            .host_ptr(PINNED + 0x1000, 2 * GUEST_PAGE_BYTES as usize)
            .is_some(),
        "a refused cut changed the pinned span"
    );
    assert_eq!(read8(&stage2, PINNED + 0x1000), PINNED_BYTES);
    stage2
        .unmap_stage2_range(PINNED, GUEST_PAGE_BYTES)
        .expect("a cut beside the pinned span");
    assert_eq!(stage2.host_ptr(PINNED, 8), None);

    stage2
        .release_frame_pin(retained.pin)
        .expect("release the pin");
    stage2
        .unmap_stage2_range(PINNED + 0x1000, GUEST_PAGE_BYTES)
        .expect("an unpinned span is cut");
    assert_eq!(stage2.host_ptr(PINNED + 0x1000, 8), None);
    for page in [PINNED + 0x2000, PINNED + 0x3000] {
        assert!(stage2.host_ptr(page, GUEST_PAGE_BYTES as usize).is_some());
    }
    stage2.core.check_invariants().expect("core invariants");
}

/// #4128 on wide host pages: isolating a 4 KiB page out of a window backed
/// by 16 KiB or 64 KiB host pages moves no byte. The host page the page
/// shares with its neighbours is shared by every piece, and stays mapped
/// until the last piece holding it goes: the neighbours' retirement keeps
/// it for the pinned page, and the pin's release frees it.
#[test]
fn soft_pin_isolation_shares_a_straddled_host_page_until_every_piece_goes() {
    let host_page = crate::facade::MappingGeometry::probe().host_backing_granule;
    for granule in [
        host_page,
        host_page.max(16 * 1024),
        host_page.max(64 * 1024),
    ] {
        let mut stage2 = crate::facade::tests::stage2_with_granule(granule);
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        let pages = 8u64;
        stage2
            .map_owned_anonymous(PINNED, pages * GUEST_PAGE_BYTES, rw, false)
            .unwrap();
        for page in 0..pages {
            stage2
                .write_gpa_bytes(
                    PINNED + page * GUEST_PAGE_BYTES + 0xff8,
                    &(0x8bad_0000_0000_0000_u64 | page).to_le_bytes(),
                )
                .unwrap();
        }
        let pinned = PINNED + GUEST_PAGE_BYTES;
        let retained = stage2
            .pin_frame(pinned + 0x10, 1)
            .unwrap()
            .expect("pin one page");
        assert_eq!(
            (retained.record.ipa, retained.record.len),
            (pinned, GUEST_PAGE_BYTES as usize),
            "granule={granule}: the pin does not cover exactly its page"
        );
        let inherited = retained.mapping.host.as_ptr();
        // Every neighbour keeps its bytes across the split.
        for page in (0..pages).filter(|page| *page != 1) {
            assert_eq!(
                read8(&stage2, PINNED + page * GUEST_PAGE_BYTES + 0xff8),
                (0x8bad_0000_0000_0000_u64 | page).to_le_bytes(),
                "granule={granule} page={page}: a neighbour lost its bytes"
            );
        }
        // Retire every page in one cut: the neighbours go, the pinned page
        // is deferred and keeps the host page it shares.
        stage2
            .unmap_stage2_range(PINNED, pages * GUEST_PAGE_BYTES)
            .expect("retire the whole mapping");
        assert_eq!(stage2.host_ptr(pinned, 8), None);
        assert_eq!(
            stage2.host_mmap_bytes(),
            granule as usize,
            "granule={granule}: the pinned page keeps more, or less, than its one host page"
        );
        // SAFETY: the pin keeps the retired window's backing mapped.
        let kept = unsafe { core::ptr::read_unaligned(inherited.add(0xff8).cast::<[u8; 8]>()) };
        assert_eq!(
            kept,
            (0x8bad_0000_0000_0000_u64 | 1).to_le_bytes(),
            "granule={granule}: the pinned page lost its bytes"
        );
        stage2
            .release_frame_pin(retained.pin)
            .expect("release the pin");
        assert_eq!(stage2.host_mmap_bytes(), 0, "granule={granule}");
        assert_eq!(stage2.alias_arena_occupied_bytes(), 0, "granule={granule}");
        assert!(free(&stage2, pinned));
        stage2.core.check_invariants().expect("core invariants");
    }
}

#[test]
fn soft_fork_retention_refuses_a_window_whose_bytes_another_owner_frees() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let len = stage2.geometry().host_backing_granule as usize;
    let backing = crate::facade::anonymous_host_mmap(len, true).expect("external bytes");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    // SAFETY: `backing` outlives the window, which is unmapped below.
    unsafe { stage2.map_external_stage2(PINNED, backing.base, GUEST_PAGE_BYTES, rw, true) }
        .expect("map an external window");
    assert!(stage2.has_mapped_frame(FrameGpa::new(PINNED)));
    assert!(
        stage2.pin_frame(PINNED, 1).unwrap().is_none(),
        "a window whose bytes another owner frees was pinned"
    );
    assert!(
        fork_custody(&mut stage2, PINNED).is_none(),
        "the neutral retention kept a window whose bytes another owner frees"
    );
    // Unpinned, it unmaps at once, before its owner's bytes go.
    stage2.unmap_stage2(PINNED, GUEST_PAGE_BYTES).unwrap();
    assert!(free(&stage2, PINNED));
    drop(backing);

    // A shared file alias the host maps read-only is never pinned either.
    use std::os::fd::AsRawFd;
    let file = tempfile::tempfile().expect("a backing file");
    file.set_len(GUEST_PAGE_BYTES)
        .expect("size the backing file");
    stage2
        .map_file_alias(
            UNPINNED,
            GUEST_PAGE_BYTES,
            crate::facade::FileAliasSpec {
                raw_fd: file.as_raw_fd(),
                offset: 0,
                host_prot: libc::PROT_READ,
                sharing: carrick_hal::HostAliasSharing::Shared,
                perms: rw,
            },
        )
        .expect("map a read-only shared alias");
    assert!(stage2.has_mapped_frame(FrameGpa::new(UNPINNED)));
    assert!(
        fork_custody(&mut stage2, UNPINNED).is_none(),
        "a read-only shared alias was pinned"
    );
}

/// The parent's private anonymous mapping, at a high VA the soft carrier
/// backs through its alias arena (`Aarch64Vmm::add_alias` / `on_unmap`).
const PARENT_VA: u64 = 0x4000_0000_0000;

/// A child's custody over the parent's private frame mapped at `va`, at
/// `ipa`, retained through the neutral owner-fork custody over the soft
/// backend, as op 3's reserve retains it.
fn child_custody_at(stage2: &mut SoftStage2, va: u64, ipa: u64) -> SoftChildPhysical {
    let request = request(stage2);
    let crossing = SoftCrossingStage2::new(stage2);
    let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
        &SOFT_OWNER_FORK_SEAL,
        SoftOwnerForkBackend::new(&crossing),
        Arc::new(|_, _| None),
    );
    let row = custody
        .retain(
            request,
            PortalForkCustody::Frame {
                va,
                ipa,
                len: GUEST_PAGE_BYTES,
                shared: false,
            },
        )
        .expect("retain the parent's frame")
        .expect("a live private frame is retained");
    NativeChildPhysical::new(&SOFT_OWNER_FORK_SEAL, vec![row])
}

/// Ruling on #4102 (director, 2026-12-15), condition 1: a parent that
/// munmaps and then mmaps the same VA while its child's custody pins the
/// old frame gets a fresh frame at that VA; only the old GPA stays
/// reserved, holding the bytes the child inherited. Both edits go through
/// the production `Aarch64Vmm::on_unmap` and `Aarch64Vmm::add_alias`.
#[test]
fn soft_parent_remap_while_its_child_pins_the_old_frame_gets_a_fresh_frame() {
    let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
    let old = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    assert_eq!(vmm.resolve_alias_gpa(PARENT_VA, PARENT_VA, 8), Some(old));
    let (child, inherited) = {
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        stage2
            .write_gpa_bytes(old + 0xff8, &PINNED_BYTES)
            .expect("the parent writes its frame");
        let inherited = stage2
            .host_ptr(old, GUEST_PAGE_BYTES as usize)
            .expect("the parent frame's host bytes");
        (child_custody_at(&mut stage2, PARENT_VA, old), inherited)
    };

    // The parent unmaps the VA while the child still holds the frame.
    vmm.on_unmap(PARENT_VA, GUEST_PAGE_BYTES as usize)
        .expect("the parent unmaps a frame its child pins");
    assert_eq!(vmm.resolve_alias_gpa(PARENT_VA, PARENT_VA, 8), None);

    // The parent maps the same VA again: a fresh, zeroed frame at a new GPA.
    let fresh = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    assert_ne!(fresh, old, "the parent's remap took the pinned frame's GPA");
    assert_eq!(
        vmm.resolve_alias_gpa(PARENT_VA, PARENT_VA, 8),
        Some(fresh),
        "the parent's VA does not reach its fresh frame"
    );
    {
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        assert_eq!(
            read8(&stage2, fresh + 0xff8),
            [0; 8],
            "the parent's fresh frame is not zeroed"
        );
        stage2
            .write_gpa_bytes(fresh + 0xff8, &UNPINNED_BYTES)
            .expect("the parent writes its fresh frame");
        assert!(!free(&stage2, old), "the pinned frame's GPA was freed");
        assert_eq!(
            stage2.host_ptr(old, 8),
            None,
            "the stage 2 still reaches the parent's retired frame"
        );
    }
    // SAFETY: the child's pin keeps the retired window's backing mapped.
    let kept = unsafe { core::ptr::read_unaligned(inherited.add(0xff8).cast::<[u8; 8]>()) };
    assert_eq!(
        kept, PINNED_BYTES,
        "the child's inherited frame lost its bytes, or took the parent's new ones"
    );

    // The child exits: its custody's release frees the old GPA, and the
    // parent's fresh frame is untouched.
    child.release(
        &SOFT_OWNER_FORK_SEAL,
        &mut *vmm.stage2.arbiter.borrow_when_released(),
    );
    let stage2 = vmm.stage2.arbiter.borrow_when_released();
    assert!(
        free(&stage2, old),
        "the child's exit left the old GPA reserved"
    );
    assert_eq!(read8(&stage2, fresh + 0xff8), UNPINNED_BYTES);
    stage2.core.check_invariants().expect("core invariants");
}

/// Ruling on #4102 (director, 2026-12-15), condition 2: a frame a child's
/// custody pins after its parent let go is the child's: its custody names
/// it, the parent's frame inventory no longer holds it, and the carrier's
/// pressure views (the alias arena's occupancy and the host bytes backing
/// its windows) still count it. It is released exactly once, when the
/// last custody pinning it retires; two children pin it here, so an early
/// release on the first child's exit, or a second one, shows.
#[test]
fn soft_reserved_frame_is_the_childs_custody_and_is_released_once_by_its_last_holder() {
    let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
    let old = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    let granule = vmm
        .stage2
        .arbiter
        .borrow_when_released()
        .geometry()
        .host_backing_granule as usize;
    let host_before = vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes();
    let (first, second) = {
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        (
            child_custody_at(&mut stage2, PARENT_VA, old),
            child_custody_at(&mut stage2, PARENT_VA, old),
        )
    };
    vmm.on_unmap(PARENT_VA, GUEST_PAGE_BYTES as usize)
        .expect("the parent unmaps a frame its children pin");
    let fresh = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );

    // The parent no longer holds the old frame; each child's custody does.
    let parent = kernel.frame_inventory().snapshot();
    assert_eq!(
        parent
            .mappings
            .iter()
            .map(|mapping| mapping.gpa.raw())
            .collect::<Vec<_>>(),
        vec![fresh],
        "the parent's frame inventory still holds the frame it let go"
    );
    for child in [&first, &second] {
        assert_eq!(
            child.inherited_frame(carrick_guest_arch::UserVa::new(PARENT_VA)),
            Some(PortalForkCustody::Frame {
                va: PARENT_VA,
                ipa: old,
                len: GUEST_PAGE_BYTES,
                shared: false,
            }),
            "a child's custody does not name the frame it pins"
        );
    }
    // The carrier's pressure views still count it.
    assert_eq!(
        vmm.alias_arena_occupied_bytes(),
        2 * GUEST_PAGE_BYTES,
        "the alias arena forgot the frame the children pin"
    );
    assert_eq!(
        vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes(),
        host_before + granule,
        "the host bytes backing the pinned frame went uncounted"
    );

    // The first child exits: the second still pins the frame.
    first.release(
        &SOFT_OWNER_FORK_SEAL,
        &mut *vmm.stage2.arbiter.borrow_when_released(),
    );
    assert!(
        !free(&vmm.stage2.arbiter.borrow_when_released(), old),
        "the first child's exit released a frame the second still pins"
    );
    assert_eq!(vmm.alias_arena_occupied_bytes(), 2 * GUEST_PAGE_BYTES);
    assert_eq!(
        vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes(),
        host_before + granule
    );

    // The last holder exits: the frame is released, once.
    second.release(
        &SOFT_OWNER_FORK_SEAL,
        &mut *vmm.stage2.arbiter.borrow_when_released(),
    );
    assert_eq!(
        vmm.alias_arena_occupied_bytes(),
        GUEST_PAGE_BYTES,
        "the last child's exit did not release the frame"
    );
    let stage2 = vmm.stage2.arbiter.borrow_when_released();
    assert!(free(&stage2, old));
    assert_eq!(
        stage2.host_mmap_bytes(),
        host_before,
        "the frame's host bytes were not released exactly once"
    );
    stage2.core.check_invariants().expect("core invariants");
    assert_eq!(stage2.core.extent_count(), stage2.core.mapping_count());
}

/// Pins outstanding on the frame extent holding `ipa`.
fn pins_at(stage2: &SoftStage2, ipa: u64) -> u64 {
    stage2.core.live_extent_at(ipa).map_or(0, |live| live.pins)
}

/// #4120 review P0, the reviewer's first probe through the production
/// `ForkPhysicalCustody::retain` over the soft backend: a two-page `Frame`
/// row whose second page has no window pins the first and is then
/// refused. The refused retention hands that pin back, so the parent's
/// unmap frees the frame at once and the stage 2 drops clean.
#[test]
fn soft_refused_frame_row_hands_back_the_pins_it_took() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    stage2
        .map_owned_anonymous(PINNED, GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    let request = request(&stage2);
    {
        let crossing = SoftCrossingStage2::new(&mut stage2);
        let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
            &SOFT_OWNER_FORK_SEAL,
            SoftOwnerForkBackend::new(&crossing),
            Arc::new(|_, _| None),
        );
        let row = PortalForkCustody::Frame {
            va: 0x7f00_0000_0000,
            ipa: PINNED,
            len: 2 * GUEST_PAGE_BYTES,
            shared: false,
        };
        assert!(
            custody.retain(request, row).expect("retain").is_none(),
            "a row with an unmapped page was retained"
        );
        assert!(
            custody
                .retain_published_exec_mapping(
                    &SOFT_OWNER_FORK_SEAL,
                    0x7f00_0000_0000,
                    PINNED,
                    2 * GUEST_PAGE_BYTES
                )
                .expect("retain")
                .is_none(),
            "an exec mapping with an unmapped page was retained"
        );
    }
    assert_eq!(pins_at(&stage2, PINNED), 0, "a refused row kept its pin");
    stage2
        .unmap_stage2_range(PINNED, GUEST_PAGE_BYTES)
        .expect("unmap the frame");
    assert!(
        free(&stage2, PINNED),
        "the refused row's frame stayed reserved"
    );
    stage2.core.check_invariants().expect("core invariants");
}

/// #4120 review P0, the reviewer's second probe: a structural copy whose
/// source and destination name one record pins it twice and is then
/// refused. Both pins come back.
#[test]
fn soft_refused_structural_copy_hands_back_both_pins() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    stage2
        .map_owned_anonymous(PINNED, GUEST_PAGE_BYTES, rw, false)
        .unwrap();
    let mut request = request(&stage2);
    request.kernel_control_ipa = PINNED;
    {
        let crossing = SoftCrossingStage2::new(&mut stage2);
        let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
            &SOFT_OWNER_FORK_SEAL,
            SoftOwnerForkBackend::new(&crossing),
            Arc::new(|_, _| None),
        );
        let copy = PortalForkCustody::StructuralCopy {
            source_ipa: PINNED,
            destination_ipa: PINNED,
            len: GUEST_PAGE_BYTES,
            executable: false,
        };
        assert!(
            custody.retain(request, copy).expect("retain").is_none(),
            "a copy onto its own record was retained"
        );
    }
    assert_eq!(pins_at(&stage2, PINNED), 0, "a refused copy kept a pin");
    stage2
        .unmap_stage2_range(PINNED, GUEST_PAGE_BYTES)
        .expect("unmap the frame");
    assert!(free(&stage2, PINNED));
    stage2.core.check_invariants().expect("core invariants");
}

/// A child's custody over one `Frame` row of the parent's private mapping,
/// `len` bytes at `va`/`ipa`, retained through the neutral owner-fork
/// custody, as op 3's reserve retains it.
fn child_custody_over(stage2: &mut SoftStage2, va: u64, ipa: u64, len: u64) -> SoftChildPhysical {
    let request = request(stage2);
    let crossing = SoftCrossingStage2::new(stage2);
    let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
        &SOFT_OWNER_FORK_SEAL,
        SoftOwnerForkBackend::new(&crossing),
        Arc::new(|_, _| None),
    );
    let row = custody
        .retain(
            request,
            PortalForkCustody::Frame {
                va,
                ipa,
                len,
                shared: false,
            },
        )
        .expect("retain the parent's frames")
        .expect("live private frames are retained");
    NativeChildPhysical::new(&SOFT_OWNER_FORK_SEAL, vec![row])
}

/// The window holding the page at `ipa`, as `(start, end)`.
fn window_of(stage2: &SoftStage2, ipa: u64) -> Option<(u64, u64)> {
    stage2
        .window_for_range(ipa, GUEST_PAGE_BYTES as usize)
        .map(|window| (window.start, window.end))
}

fn page_tag(page: u64) -> [u8; 8] {
    (0xc0de_5eed_0000_0000_u64 | (page << 40) | page).to_le_bytes()
}

/// #4128, through the production `Aarch64Vmm::add_alias` and
/// `Aarch64Vmm::on_unmap`, with two live processes: a parent's four-page
/// private mapping, and a child whose custody pins pages 1 and 2 of it as
/// one `Frame` row. The parent unmaps page 0, then page 2 alone, then maps
/// both again; every step succeeds, as on Linux. The child keeps the bytes
/// it inherited, the parent's remaps get fresh frames, and the child's exit
/// frees exactly its one retired page.
#[test]
fn soft_parent_partial_munmap_of_a_mapping_its_child_pins_succeeds_and_the_child_keeps_its_pages() {
    let pages = 4u64;
    let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
    let old = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        pages * GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    let page = |n: u64| old + n * GUEST_PAGE_BYTES;
    let va = |n: u64| PARENT_VA + n * GUEST_PAGE_BYTES;
    let (child, inherited) = {
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        assert_eq!(window_of(&stage2, page(1)), Some((page(0), page(4))));
        for n in 0..pages {
            stage2
                .write_gpa_bytes(page(n) + 0xff8, &page_tag(n))
                .expect("the parent writes its page");
        }
        let inherited = stage2
            .host_ptr(page(1), 2 * GUEST_PAGE_BYTES as usize)
            .expect("the inherited pages' host bytes");
        let child = child_custody_over(&mut stage2, va(1), page(1), 2 * GUEST_PAGE_BYTES);
        for n in 0..pages {
            assert_eq!(read8(&stage2, page(n) + 0xff8), page_tag(n));
        }
        (child, inherited)
    };
    let occupied = vmm.alias_arena_occupied_bytes();
    assert_eq!(occupied, pages * GUEST_PAGE_BYTES);

    // The parent unmaps page 0, which the child does not hold, then page 2
    // alone, which it does.
    vmm.on_unmap(va(0), GUEST_PAGE_BYTES as usize)
        .expect("the parent unmaps a page beside its child's pin");
    vmm.on_unmap(va(2), GUEST_PAGE_BYTES as usize)
        .expect("the parent unmaps one page its child pins");
    assert_eq!(vmm.resolve_alias_gpa(va(0), va(0), 8), None);
    assert_eq!(vmm.resolve_alias_gpa(va(2), va(2), 8), None);
    for n in [1, 3] {
        assert_eq!(
            vmm.resolve_alias_gpa(va(n), va(n), 8),
            Some(page(n)),
            "the parent lost page {n}, which it never unmapped"
        );
        // One pin per page: page 1 is a window of its own, and so is page 3,
        // the survivor of its split.
        assert_eq!(
            window_of(&vmm.stage2.arbiter.borrow_when_released(), page(n)),
            Some((page(n), page(n + 1))),
            "page {n} is not a window of its own"
        );
        assert_eq!(
            read8(&vmm.stage2.arbiter.borrow_when_released(), page(n) + 0xff8),
            page_tag(n),
            "the parent's page {n} lost its bytes"
        );
    }

    // The parent maps both again: fresh, zeroed frames.
    let fresh0 = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        va(0),
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    let fresh2 = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        va(2),
        GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    assert_ne!(
        fresh2,
        page(2),
        "the parent's remap took the pinned page's GPA"
    );
    {
        let stage2 = vmm.stage2.arbiter.borrow_when_released();
        for fresh in [fresh0, fresh2] {
            assert_eq!(read8(&stage2, fresh + 0xff8), [0; 8]);
        }
        assert!(!free(&stage2, page(2)), "the pinned page's GPA was freed");
    }
    // SAFETY: the child's pins keep both inherited windows' backings mapped.
    let kept = |n: usize| unsafe {
        core::ptr::read_unaligned(
            inherited
                .add(n * GUEST_PAGE_BYTES as usize + 0xff8)
                .cast::<[u8; 8]>(),
        )
    };
    assert_eq!(kept(0), page_tag(1), "the child's page 1 lost its bytes");
    assert_eq!(kept(1), page_tag(2), "the child's page 2 lost its bytes");
    assert_eq!(
        vmm.alias_arena_occupied_bytes(),
        occupied + GUEST_PAGE_BYTES,
        "the parent's live pages and the child's one retired page are miscounted"
    );

    // The child exits: exactly its retired page 2 is freed; page 1, which
    // the parent still maps, stays.
    child.release(
        &SOFT_OWNER_FORK_SEAL,
        &mut *vmm.stage2.arbiter.borrow_when_released(),
    );
    assert_eq!(
        vmm.alias_arena_occupied_bytes(),
        occupied,
        "the child's exit freed more, or less, than its one retired page"
    );
    let stage2 = vmm.stage2.arbiter.borrow_when_released();
    assert!(free(&stage2, page(2)));
    assert_eq!(read8(&stage2, page(1) + 0xff8), page_tag(1));
    assert_eq!(read8(&stage2, page(3) + 0xff8), page_tag(3));
    stage2.core.check_invariants().expect("core invariants");
    assert_eq!(stage2.core.extent_count(), stage2.core.mapping_count());
}

/// #4131 review P1, through the production `Aarch64Vmm::on_unmap`: a
/// parent's unmap that would cut part of a span one pin names (a
/// structural copy's) is refused before anything changes. The parent's
/// aliases, the kernel's frame inventory and stage 2 are as they were, so
/// once the pin ends the same unmap succeeds and frees exactly that page.
#[test]
fn soft_parent_unmap_refused_by_a_pinned_span_changes_nothing() {
    let pages = 4u64;
    let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
    let old = vmm_add_anon_alias_with(
        &mut vmm,
        &kernel,
        mm,
        PARENT_VA,
        pages * GUEST_PAGE_BYTES,
        HostAliasSharing::Private,
    );
    let page = |n: u64| old + n * GUEST_PAGE_BYTES;
    let va = |n: u64| PARENT_VA + n * GUEST_PAGE_BYTES;
    let span = {
        let mut stage2 = vmm.stage2.arbiter.borrow_when_released();
        for n in 0..pages {
            stage2
                .write_gpa_bytes(page(n) + 0xff8, &page_tag(n))
                .expect("the parent writes its page");
        }
        stage2
            .pin_frame(page(1), 2 * GUEST_PAGE_BYTES)
            .expect("pin two pages of the mapping")
            .expect("a live private span")
    };
    let inventory = kernel.frame_inventory().snapshot();
    let occupied = vmm.alias_arena_occupied_bytes();

    assert!(
        vmm.on_unmap(va(1), GUEST_PAGE_BYTES as usize).is_err(),
        "part of a pinned span was cut"
    );
    for n in 0..pages {
        assert_eq!(
            vmm.resolve_alias_gpa(va(n), va(n), 8),
            Some(page(n)),
            "a refused unmap dropped the parent's alias of page {n}"
        );
        assert_eq!(
            read8(&vmm.stage2.arbiter.borrow_when_released(), page(n) + 0xff8),
            page_tag(n),
            "a refused unmap changed the parent's page {n}"
        );
    }
    assert_eq!(
        kernel.frame_inventory().snapshot(),
        inventory,
        "a refused unmap edited the kernel's frame inventory"
    );
    assert_eq!(vmm.alias_arena_occupied_bytes(), occupied);

    // The pin ends: the same unmap succeeds and frees exactly page 1.
    vmm.stage2
        .arbiter
        .borrow_when_released()
        .release_frame_pin(span.pin)
        .expect("release the span's pin");
    vmm.on_unmap(va(1), GUEST_PAGE_BYTES as usize)
        .expect("an unpinned span is cut");
    assert_eq!(vmm.resolve_alias_gpa(va(1), va(1), 8), None);
    for n in [0, 2, 3] {
        assert_eq!(vmm.resolve_alias_gpa(va(n), va(n), 8), Some(page(n)));
    }
    let stage2 = vmm.stage2.arbiter.borrow_when_released();
    assert!(free(&stage2, page(1)), "the unmapped page's GPA was kept");
    stage2.core.check_invariants().expect("core invariants");
}

/// #4275 review before landing: confirm that retiring a soft-a64 root's
/// `MAP_SHARED` file alias through `Aarch64Vmm::on_unmap` (called by
/// `Aarch64Engine::unmap_range` during `HostReturnRetirement::prepare`)
/// releases the stage-2 file alias GPA, `host_aliases` entry, kernel frame
/// inventory records, and underlying host `mmap` backing.
#[test]
fn soft_root_shared_file_alias_on_unmap_releases_stage2_and_host_mmap() {
    use carrick_hal::{FrameEventCapacity, HostAliasBacking};
    use std::os::fd::OwnedFd;
    let (mut vmm, _dispatcher, kernel, mm) = make_test_vmm();
    let granule = vmm
        .stage2
        .arbiter
        .borrow_when_released()
        .geometry()
        .host_backing_granule;
    let len = 2 * granule;
    let file = tempfile::tempfile().expect("create shared backing file");
    file.set_len(len).expect("size shared backing file");
    let fd: OwnedFd = file.into();

    let host_before = vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes();
    let occupied_before = vmm.alias_arena_occupied_bytes();
    let aliases_before = vmm.live_host_alias_count();
    let reservation = kernel
        .reserve_frame_inventory(1, 1, FrameEventCapacity::for_event_count(2).expect("cap 2"))
        .expect("reserve shared file alias");
    vmm.begin_alias_inventory(reservation)
        .expect("begin_alias_inventory");
    let (gpa, writable) = vmm
        .add_alias(
            PARENT_VA,
            0,
            len,
            &[],
            HostAliasBacking::File {
                fd: fd.into(),
                offset: 0,
                host_prot: libc::PROT_READ | libc::PROT_WRITE,
                sharing: HostAliasSharing::Shared,
            },
        )
        .expect("add shared file alias");
    assert!(writable);
    let commit = vmm.take_alias_inventory().expect("staged alias inventory");
    kernel
        .frame_inventory()
        .apply(mm, commit)
        .expect("apply alias inventory");
    assert_eq!(
        vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes(),
        host_before + len as usize
    );
    assert_eq!(vmm.alias_arena_occupied_bytes(), occupied_before + len);
    assert_eq!(vmm.live_host_alias_count(), aliases_before + 1);

    // Partial unmap of the first host granule immediately frees that slice.
    vmm.on_unmap(PARENT_VA, granule as usize)
        .expect("partial unmap of shared file alias");
    assert_eq!(
        vmm.stage2.arbiter.borrow_when_released().host_mmap_bytes(),
        host_before + granule as usize
    );
    assert_eq!(vmm.alias_arena_occupied_bytes(), occupied_before + granule);
    assert!(free(&vmm.stage2.arbiter.borrow_when_released(), gpa));
    assert!(!free(
        &vmm.stage2.arbiter.borrow_when_released(),
        gpa + granule
    ));

    // Unmapping the remainder releases the stage-2 GPA, host_aliases entry,
    // kernel frame-inventory records, and host mmap backing completely.
    vmm.on_unmap(PARENT_VA + granule, granule as usize)
        .expect("full unmap of shared file alias");
    assert_eq!(vmm.live_host_alias_count(), aliases_before);
    assert_eq!(vmm.alias_arena_occupied_bytes(), occupied_before);
    let stage2 = vmm.stage2.arbiter.borrow_when_released();
    assert_eq!(stage2.host_mmap_bytes(), host_before);
    assert!(free(&stage2, gpa + granule));
    stage2.core.check_invariants().expect("core invariants");
    let snap = kernel.frame_inventory().snapshot();
    assert!(
        snap.mappings.is_empty(),
        "frame inventory mappings must be retired: {:?}",
        snap.mappings
    );
    assert!(
        snap.frames.is_empty(),
        "frame inventory frames must be retired: {:?}",
        snap.frames
    );
}
