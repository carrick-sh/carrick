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
use carrick_sched_core::spaces::SpaceEditor;
use carrick_sched_core::{ForkIntentSlot, RecordRef, ThreadIdentity};
use core::cell::{Cell, RefCell};
use core::marker::PhantomData;
use core::sync::atomic::Ordering;

type Zone = carrick_sched_core::ZoneTables<Aarch64ParkedContext>;

const MM: u64 = 77;
const PAGES: usize = 3;

/// A live parked thread of the MM.
fn thread(zone: &Zone, tid: u64) -> RecordRef {
    let record = zone
        .alloc_record(ThreadIdentity {
            tid,
            serial: tid,
            mm: MM,
            file_table: 1,
            generation: 1,
            affinity: 0,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    zone.publish_park(record, 1);
    zone.record_ref(record)
}

/// Another thread of the caller, forking whenever it can.
struct Sibling<'a, B> {
    zone: &'a Zone,
    record: RecordRef,
    /// Its turn, from the refusal that placed it to the fork it is for.
    turn: RefCell<ForkIntentSlot>,
    tables: &'a Tables,
    arms: Cell<usize>,
    _mmu: PhantomData<B>,
}
impl<'a, B: OwnerForkMmu> Sibling<'a, B> {
    /// Protect every page as the fork of this MM does, under its editor.
    /// `false`: the fork waits.
    fn fork(&self) -> bool {
        self.begin_fork().is_some()
    }
    /// A fork that has protected the pages and not yet let the editor go.
    fn begin_fork(&self) -> Option<SpaceEditor<'a, Aarch64ParkedContext>> {
        let access = crate::sched::object_wait::space_access(self.zone, SlotId::new(1));
        let mut turn = self.turn.borrow_mut();
        let mut editor = self
            .zone
            .spaces
            .try_begin_edit_intending(
                self.zone.spaces.find(MM).unwrap(),
                MM,
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                access.venue(),
                &mut turn,
            )
            .ok()?;
        if let Some(claim) = turn.take_claim() {
            editor.clear_fork_intent(claim);
        }
        *turn = ForkIntentSlot::from_intent(self.zone.live_fork_intent(self.record));
        for page in 0..PAGES {
            let leaf = &self.tables.words[1536 + page];
            let va = UserVa::new(VA + page as u64 * 4096);
            let armed = B::arm_private(leaf.load(Ordering::Acquire), 3, va).unwrap();
            leaf.store(armed, Ordering::Release);
        }
        self.arms.set(self.arms.get() + 1);
        Some(editor)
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

/// Where a write has let its MM go, or holds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum At {
    Copy,
    Settle,
    Supply,
}

struct Venue<'a, B> {
    sibling: &'a Sibling<'a, B>,
    /// The sibling asks to fork at every step of the write.
    asks: bool,
    /// What each of those asks was answered: whether the fork ran.
    forks: Vec<(At, bool)>,
    /// The writing thread's turn, when it has them.
    turn: Option<ForkIntentSlot>,
    /// What `HeldWrite::Bytes` wrote, by address.
    written: Vec<(u64, Vec<u8>)>,
    prepared: NoopPreparedResolver,
    cow: Pool<'a>,
    residency: Box<FrameGrantResidencyTable>,
    supplies: usize,
    settled: usize,
}
impl<B: OwnerForkMmu> Venue<'_, B> {
    fn sibling_asks(&mut self, at: At) {
        if self.asks {
            let ran = self.sibling.fork();
            self.forks.push((at, ran));
        }
    }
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
    fn turn(&mut self) -> Option<&mut ForkIntentSlot> {
        self.turn.as_mut()
    }
    fn settle_completions(
        &mut self,
        _: carrick_el1_abi::El1MmHandle,
    ) -> Result<(), VenueRefusal<()>> {
        self.settled += 1;
        self.sibling_asks(At::Settle);
        Ok(())
    }
    fn supply_cow(&mut self, _: PortalGrantWindow) -> Result<(), VenueRefusal<()>> {
        self.supplies += 1;
        self.cow.granted += 1;
        self.sibling_asks(At::Supply);
        Ok(())
    }
    fn copy(&mut self, held: &HeldOutput<'_>, bytes: &[u8]) -> bool {
        self.sibling_asks(At::Copy);
        let at = held.address().raw();
        assert!(self.sibling.writable(at), "the page was taken back");
        self.written.push((at, bytes.to_vec()));
        true
    }
}

/// One ISA's owner MMU, table descriptor and private leaf.
struct Isa<B> {
    mmu: B,
    table: u64,
    leaf: fn(u64) -> u64,
}

/// A caller's portal over `PAGES` private pages, its sibling, and the venue
/// its writes run in.
fn beside_a_sibling<B: OwnerForkMmu>(
    Isa { mmu, table, leaf }: Isa<B>,
    run: impl FnOnce(
        &mut dyn FnMut(&mut Venue<'_, B>, (u64, u64), HeldWrite<'_>) -> Written,
        Venue<'_, B>,
        &Zone,
    ),
) {
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, MM, ROOT, PAGES, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_mmu(mmu)
        .with_zone(zone)
        .unwrap();
    let tables = Tables::new(ROOT, IPA, PAGES);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | table, Ordering::Relaxed);
    }
    for page in 0..PAGES {
        tables.words[1536 + page].store(leaf(IPA + page as u64 * 4096), Ordering::Relaxed);
    }
    let record = thread(zone, 602);
    let sibling = Sibling::<B> {
        zone,
        record,
        turn: RefCell::new(ForkIntentSlot::from_intent(zone.live_fork_intent(record))),
        tables: &tables,
        arms: Cell::new(0),
        _mmu: PhantomData,
    };
    let venue = Venue {
        sibling: &sibling,
        asks: false,
        forks: Vec::new(),
        turn: None,
        written: Vec::new(),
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
    run(
        &mut |venue, (at, len), write| {
            portal.access_user(
                UserWriteTarget {
                    handle: portal.admitted_handle(mm, 0).unwrap(),
                    address: UserVa::new(VA + at),
                    len: GuestLen::new(len),
                    slot: SlotId::new(0),
                },
                UserAccess::Write(write, Supply::Selects),
                &tables.live(&CallerInvalidatesAsid),
                venue,
            )
        },
        venue,
        zone,
    );
    assert!(!zone.spaces.has_fork_intent(zone.spaces.find(MM).unwrap()));
    zone.free_record(record.id);
}
type Written = Result<(), UserWriteError<()>>;

/// One held write of `len` bytes at `VA + at` beside the forking sibling.
/// Returns the supplies it took.
fn write_beside_a_fork<B: OwnerForkMmu>(isa: Isa<B>, (at, len): (u64, u64), asks: bool) -> usize {
    let mut supplies = 0;
    beside_a_sibling(isa, |write, mut venue, _| {
        let sibling = venue.sibling;
        // The fork that made the ring's direct copy refuse the page.
        assert!(sibling.writable(VA + at));
        assert!(sibling.fork());
        assert!(!sibling.writable(VA + at));
        venue.asks = asks;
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
        let result = write(&mut venue, (at, len), HeldWrite::Source(&mut source));
        assert_eq!(result, Ok(()));
        assert_eq!(runs, 1, "the source writes its bytes exactly once");
        assert_eq!(venue.cow.resolved, venue.supplies);
        assert_eq!(venue.cow.granted, 0);
        assert_eq!(venue.settled, venue.supplies + 1, "one settlement per hold");
        assert!(
            venue.forks.iter().all(|(_, ran)| *ran),
            "a write with no turn holds no editor between its holds"
        );
        supplies = venue.supplies;
        assert!(sibling.fork(), "the write lets its MM go");
        assert!(!sibling.writable(VA + at));
    });
    supplies
}

/// The fork a write met asks again at every step. The write is next, for one
/// hold and the supply that hold needs; then the fork is, also when the write
/// has more pages to go (#4374).
fn a_refused_write_and_a_fork_take_turns<B: OwnerForkMmu>(isa: Isa<B>) {
    beside_a_sibling(isa, |write, mut venue, zone| {
        let sibling = venue.sibling;
        let writer = thread(zone, 601);
        venue.turn = Some(ForkIntentSlot::from_intent(zone.live_fork_intent(writer)));
        let len = PAGES as u64 * 4096;
        let bytes: Vec<u8> = (0..len).map(|at| (at % 251) as u8).collect();

        let fork = sibling.begin_fork().unwrap();
        let refused = write(&mut venue, (0, len), HeldWrite::Bytes(&bytes));
        assert!(
            matches!(refused, Err(UserWriteError::Owner(MmError::Wait(_)))),
            "{refused:?}"
        );
        assert!(venue.turn.as_ref().unwrap().is_marked());
        assert_eq!((venue.written.len(), venue.supplies), (0, 0));
        drop(fork);
        for _ in 0..3 {
            assert!(!sibling.fork(), "the write this fork held off is next");
        }

        venue.asks = true;
        assert_eq!(
            write(&mut venue, (0, len), HeldWrite::Bytes(&bytes)),
            Ok(())
        );
        let mut expected = vec![
            // The turn: a hold that needs a page, and the hold that uses it.
            (At::Settle, false),
            (At::Supply, false),
            (At::Copy, false),
            (At::Settle, true),
        ];
        for _ in 1..PAGES {
            // Every later page asks again, beside a fork that gets in
            // whenever the write lets its MM go.
            expected.extend([
                (At::Settle, true),
                (At::Supply, true),
                (At::Copy, false),
                (At::Settle, true),
            ]);
        }
        assert_eq!(venue.forks, expected);
        assert!(!venue.turn.as_ref().unwrap().is_marked(), "one turn");
        let written: Vec<u8> = venue
            .written
            .iter()
            .enumerate()
            .flat_map(|(page, (at, bytes))| {
                assert_eq!(*at, VA + page as u64 * 4096, "each page once, in order");
                bytes.clone()
            })
            .collect();
        assert!(written == bytes);
        zone.free_record(writer.id);
    });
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

const fn aarch64() -> Isa<Aarch64Mmu> {
    Isa {
        mmu: Aarch64Mmu,
        table: AARCH64_TABLE,
        leaf: aarch64_leaf,
    }
}
const fn x86() -> Isa<X86Mmu> {
    Isa {
        mmu: X86Mmu,
        table: X86_TABLE,
        leaf: x86_leaf,
    }
}

#[test]
fn aarch64_held_write_keeps_its_page_from_a_forking_sibling() {
    assert_eq!(write_beside_a_fork(aarch64(), (8, 8), true), 1);
    let two_pages = write_beside_a_fork(aarch64(), (4096 - 4, 8), false);
    assert_eq!(two_pages, 2, "a window over two pages");
}

#[test]
fn x86_held_write_keeps_its_page_from_a_forking_sibling() {
    assert_eq!(write_beside_a_fork(x86(), (8, 8), true), 1);
    let two_pages = write_beside_a_fork(x86(), (4096 - 4, 8), false);
    assert_eq!(two_pages, 2, "a window over two pages");
}

#[test]
fn aarch64_refused_write_and_a_fork_take_turns() {
    a_refused_write_and_a_fork_take_turns(aarch64());
}

#[test]
fn x86_refused_write_and_a_fork_take_turns() {
    a_refused_write_and_a_fork_take_turns(x86());
}
