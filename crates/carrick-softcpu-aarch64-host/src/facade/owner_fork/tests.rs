//! The soft parent-frame pin through the production entries: the neutral
//! owner-fork retention (`ForkPhysicalCustody::retain`), the soft frame
//! retirement (`SoftMemory::unmap_frame`, `SoftStage2::unmap_stage2_range`)
//! and the neutral custody release (`NativeChildPhysical::release`).

use std::sync::Arc;

use carrick_aarch64::fork::ForkCustody;
use carrick_aarch64::owner_fork::{ForkPhysicalCustody, NativeChildPhysical};
use carrick_core::mm::own::Refusal;
use carrick_el1_abi::{PortalForkCustody, PortalForkRequest, PortalForkTableArena};
use carrick_guest_arch::FrameGpa;
use carrick_hal::MemPerms;

use super::{
    SOFT_OWNER_FORK_SEAL, SoftFramePin, SoftNativeOwner, SoftOwnerForkBackend, SoftOwnerForkBrand,
    SoftWindowView,
};
use crate::facade::{GUEST_PAGE_BYTES, SoftStage2};
use crate::memory::SoftMemory;

type SoftChildPhysical =
    NativeChildPhysical<SoftOwnerForkBrand, SoftFramePin, SoftWindowView, SoftNativeOwner>;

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
    let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
        &SOFT_OWNER_FORK_SEAL,
        SoftOwnerForkBackend::new(stage2),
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

#[test]
fn soft_unmap_refuses_to_cut_part_of_a_pinned_window_and_changes_nothing() {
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
        .pin_frame(PINNED + 0x2000, 1)
        .unwrap()
        .expect("pin a page of the window");
    assert_eq!(retained.record.ipa, PINNED);
    assert_eq!(retained.record.len, len as usize);
    assert_eq!(
        retained.record.host_addr,
        retained.mapping.host.as_ptr() as usize
    );

    assert!(
        stage2
            .unmap_stage2_range(PINNED + 0x1000, GUEST_PAGE_BYTES)
            .is_err(),
        "a pinned window was cut"
    );
    assert!(
        stage2.host_ptr(PINNED, len as usize).is_some(),
        "a refused cut changed the window"
    );
    assert_eq!(read8(&stage2, PINNED + 0x1000), PINNED_BYTES);

    stage2
        .release_frame_pin(retained.pin)
        .expect("release the pin");
    stage2
        .unmap_stage2_range(PINNED + 0x1000, GUEST_PAGE_BYTES)
        .expect("an unpinned window is cut");
    assert!(stage2.host_ptr(PINNED, GUEST_PAGE_BYTES as usize).is_some());
    assert_eq!(stage2.host_ptr(PINNED + 0x1000, 8), None);
    assert!(
        stage2
            .host_ptr(PINNED + 0x2000, 2 * GUEST_PAGE_BYTES as usize)
            .is_some()
    );
    stage2.core.check_invariants().expect("core invariants");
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
