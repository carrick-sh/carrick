//! A user write holds its pages for its own duration (#4374): the shared
//! protocol, over each ISA's descriptors and its production fork arming.
use super::test_support::*;
use super::*;
use carrick_core::mm::transaction::{
    HeldOutput, HeldWrite, SelectionVenues, Supply, UserAccess, UserWriteError, UserWriteTarget,
    UserWriteVenue, VenueRefusal,
};
use carrick_el1::fault::{CowResolution, CowResolver, NoopPreparedResolver};
use carrick_el1_abi::{Aarch64ParkedContext, FrameGrantResidencyTable, PortalGrantWindow};
use carrick_guest_arch::{GuestLen, SlotId, UserVa};
use carrick_mmu_core::aarch64::LeafAccess;
use carrick_mmu_core::aarch64::descriptor_txn::CallerInvalidatesAsid;
use carrick_mmu_core::owner_mmu::{Aarch64Mmu, OwnerForkMmu};
use carrick_mmu_core::x86::owner_mmu::X86Mmu;
use carrick_sched_core::AddressSpaces;
use core::cell::Cell;
use core::marker::PhantomData;
use core::sync::atomic::Ordering;

const MM: u64 = 77;
const PAGES: usize = 2;

/// Another thread of the caller, forking whenever it can.
struct Sibling<'a, B> {
    spaces: &'a AddressSpaces,
    tables: &'a Tables,
    arms: Cell<usize>,
    _mmu: PhantomData<B>,
}
impl<B: OwnerForkMmu> Sibling<'_, B> {
    /// Protect every page as the fork of this MM does, under its editor.
    /// `false`: the editor is held, so the fork waits.
    fn fork(&self) -> bool {
        let index = self.spaces.find(MM).unwrap();
        let holder = carrick_sched_core::EditorHolder::from_worker(1).unwrap();
        let Some(_editor) = self.spaces.try_begin_edit(index, MM, holder) else {
            return false;
        };
        for page in 0..PAGES {
            let leaf = &self.tables.words[1536 + page];
            let va = UserVa::new(VA + page as u64 * 4096);
            let armed = B::arm_private(leaf.load(Ordering::Acquire), 3, va).unwrap();
            leaf.store(armed, Ordering::Release);
        }
        self.arms.set(self.arms.get() + 1);
        true
    }
    fn writable(&self, va: u64) -> bool {
        B::translate(
            &self.tables.live(&CallerInvalidatesAsid),
            B::root(self.tables.base).unwrap(),
            UserVa::new(va),
            LeafAccess::Write,
            true,
        )
        .is_ok_and(|leaf| leaf.is_some())
    }
}

/// The caller's frame pool: a protected page takes one granted frame, as the
/// production resolver does under the same editor.
struct Pool<'a> {
    tables: &'a Tables,
    leaf: fn(u64) -> u64,
    granted: usize,
    resolved: usize,
}
impl CowResolver for Pool<'_> {
    fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
        panic!("typed COW outcome required")
    }
    fn resolve_cow_outcome(&mut self, _: u64, mm: u64, va: u64) -> CowResolution {
        assert_eq!(mm, MM);
        if self.granted == 0 {
            return CowResolution::NeedsSupply;
        }
        self.granted -= 1;
        self.resolved += 1;
        let page = (va - VA) / 4096;
        self.tables.words[1536 + page as usize]
            .store((self.leaf)(IPA + page * 4096), Ordering::Release);
        CowResolution::Resolved
    }
}

struct Venue<'a, B> {
    sibling: &'a Sibling<'a, B>,
    /// The sibling forks each time the write lets its MM go.
    forks_between_holds: bool,
    prepared: NoopPreparedResolver,
    cow: Pool<'a>,
    residency: Box<FrameGrantResidencyTable>,
    supplies: usize,
    settled: usize,
}
impl<'a, B: OwnerForkMmu> UserWriteVenue<Aarch64ParkedContext> for Venue<'a, B> {
    type Prepared = NoopPreparedResolver;
    type Cow = Pool<'a>;
    type Error = ();
    fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
        SelectionVenues {
            prepared: &mut self.prepared,
            cow: &mut self.cow,
            residency: &self.residency,
            slot: 0,
        }
    }
    fn settle_completions(
        &mut self,
        _: carrick_el1_abi::El1MmHandle,
    ) -> Result<(), VenueRefusal<()>> {
        self.settled += 1;
        if self.forks_between_holds {
            assert!(self.sibling.fork(), "a settlement holds no editor");
        }
        Ok(())
    }
    fn supply_cow(&mut self, _: PortalGrantWindow) -> Result<(), VenueRefusal<()>> {
        self.supplies += 1;
        self.cow.granted += 1;
        if self.forks_between_holds {
            assert!(self.sibling.fork(), "a supply holds no editor");
        }
        Ok(())
    }
    fn copy(&mut self, _: &HeldOutput<'_>, _: &[u8]) -> bool {
        panic!("a source writes its own bytes")
    }
}

/// One held write of `len` bytes at `VA + at` beside the forking sibling.
/// Returns the supplies it took.
fn write_beside_a_fork<B: OwnerForkMmu>(
    mmu: B,
    table: u64,
    leaf: fn(u64) -> u64,
    (at, len): (u64, u64),
    forks_between_holds: bool,
) -> usize {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, MM, ROOT, PAGES, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view).with_mmu(mmu);
    let tables = Tables::new(ROOT, IPA, PAGES);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | table, Ordering::Relaxed);
    }
    for page in 0..PAGES {
        tables.words[1536 + page].store(leaf(IPA + page as u64 * 4096), Ordering::Relaxed);
    }
    let sibling = Sibling::<B> {
        spaces: &spaces,
        tables: &tables,
        arms: Cell::new(0),
        _mmu: PhantomData,
    };
    let mut venue = Venue {
        sibling: &sibling,
        forks_between_holds,
        prepared: NoopPreparedResolver,
        cow: Pool {
            tables: &tables,
            leaf,
            granted: 0,
            resolved: 0,
        },
        residency: residency(),
        supplies: 0,
        settled: 0,
    };
    // The fork that made the ring's direct copy refuse the page.
    assert!(sibling.writable(VA + at));
    assert!(sibling.fork());
    assert!(!sibling.writable(VA + at));
    let mut runs = 0;
    let mut source = |held: &HeldOutput<'_>| {
        runs += 1;
        assert_eq!(held.address().raw(), VA + at);
        assert_eq!(held.len().raw(), len);
        let before = sibling.arms.get();
        assert!(!sibling.fork(), "a fork waits for the write it met");
        assert_eq!(sibling.arms.get(), before);
        for byte in [VA + at, VA + at + len - 1] {
            assert!(sibling.writable(byte), "the write's page was taken back");
        }
    };
    let result = portal.access_user(
        UserWriteTarget {
            handle: portal.admitted_handle(mm, 0).unwrap(),
            address: UserVa::new(VA + at),
            len: GuestLen::new(len),
            slot: SlotId::new(0),
        },
        UserAccess::Write(HeldWrite::Source(&mut source), Supply::Selects),
        &tables.live(&CallerInvalidatesAsid),
        &mut venue,
    );
    assert_eq!(result, Ok::<(), UserWriteError<()>>(()));
    assert_eq!(runs, 1, "the source writes its bytes exactly once");
    assert_eq!(venue.cow.resolved, venue.supplies);
    assert_eq!(venue.cow.granted, 0);
    assert_eq!(venue.settled, venue.supplies + 1, "one settlement per hold");
    let supplies = venue.supplies;
    assert!(sibling.fork(), "the write lets its MM go");
    assert!(!sibling.writable(VA + at));
    supplies
}

const AARCH64_TABLE: u64 = 3;
fn aarch64_leaf(ipa: u64) -> u64 {
    // A private page: EL1's ownership tag and its write ceiling.
    ipa | RW | (1 << 56) | (1 << 57)
}
const X86_TABLE: u64 = {
    use carrick_mmu_core::x86::descriptor_txn::{PRESENT, USER, WRITE};
    PRESENT | WRITE | USER
};
fn x86_leaf(ipa: u64) -> u64 {
    ipa | X86_TABLE | carrick_mmu_core::x86::descriptor_txn::NX
}

#[test]
fn aarch64_held_write_keeps_its_page_from_a_forking_sibling() {
    let write =
        |window, forks| write_beside_a_fork(Aarch64Mmu, AARCH64_TABLE, aarch64_leaf, window, forks);
    assert_eq!(write((8, 8), true), 1);
    assert_eq!(write((4096 - 4, 8), false), 2, "a window over two pages");
}

#[test]
fn x86_held_write_keeps_its_page_from_a_forking_sibling() {
    let write = |window, forks| write_beside_a_fork(X86Mmu, X86_TABLE, x86_leaf, window, forks);
    assert_eq!(write((8, 8), true), 1);
    assert_eq!(write((4096 - 4, 8), false), 2, "a window over two pages");
}
