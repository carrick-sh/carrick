//! What a program says about its memory: mmap(2), munmap(2), mprotect(2), mremap(2), madvise(2), mincore(2). The programs
//! `mappings`, `moves`, `remaps`, `advice` and `mincore` ask real Linux.
use crate::{Cpu, Errno, FromAnyArg, FromArg, Position, X86_64, call::only_here::OnlyHere};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_wire::{index, low_half, record, wrong};
use core::marker::PhantomData;

const READ: u64 = 1;
const WRITE: u64 = 2;
const EXEC: u64 = 4;
/// `PROT_SEM`. It means nothing on either CPU, and mprotect(2) doesn't refuse it.
const SEM: u64 = 8;
/// `PROT_GROWSDOWN` and `PROT_GROWSUP`.
const GROWS_DOWN: u64 = 0x100_0000;
const GROWS_UP: u64 = 0x200_0000;

/// `PROT_READ`, `PROT_WRITE` and `PROT_EXEC`, in any combination. `None` is `PROT_NONE`. mmap(2) doesn't look at any other
/// bit.
///
/// What may be written or run may be read too. On Linux that's so on most CPUs. Some can have pages that may only be run,
/// and there nobody reads them, not even the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapRights(pub Option<Rights>);
impl OnlyHere for MapRights {}
impl FromAnyArg for MapRights {
    fn from_any_arg(raw: u64) -> MapRights {
        let any = READ | WRITE | EXEC;
        MapRights((raw & any != 0).then_some(Rights {
            write: raw & WRITE != 0,
            execute: raw & EXEC != 0 && !wrong!(MappedCodeCantRun),
        }))
    }
}
/// The same for mprotect(2), which looks at every bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewRights {
    These(Option<Rights>),
    /// `PROT_GROWSDOWN`: these for everything below too, as far as the mapping goes. It's EINVAL for one that doesn't grow,
    /// but first something has to be there.
    GrowsDown(Option<Rights>),
    /// `PROT_GROWSUP`: nothing grows that way on either CPU, so it's EINVAL. But first something has to be there, and it has
    /// to have the first page.
    GrowsUp,
    /// Both of them, which is EINVAL whatever else is wrong.
    BothWays,
    /// EINVAL.
    Unknown,
}
impl OnlyHere for NewRights {}
impl FromAnyArg for NewRights {
    fn from_any_arg(raw: u64) -> NewRights {
        let grows = raw & (GROWS_DOWN | GROWS_UP);
        let known = raw & !(READ | WRITE | EXEC | SEM | GROWS_DOWN | GROWS_UP) == 0;
        if grows == GROWS_DOWN | GROWS_UP {
            NewRights::BothWays
        } else if !known && !wrong!(MprotectTakesAnyRight) {
            NewRights::Unknown
        } else if grows == GROWS_DOWN {
            NewRights::GrowsDown(MapRights::from_any_arg(raw).0)
        } else if grows == GROWS_UP {
            NewRights::GrowsUp
        } else {
            NewRights::These(MapRights::from_any_arg(raw).0)
        }
    }
}

/// A length in bytes, as the whole pages that it takes. What none and too many are depends on the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Length(Pages);
impl Length {
    pub const fn is_none(self) -> bool {
        self.0.0 == 0
    }
    /// As mremap(2) has it: nothing is left if the last page is more than an address can say *(record of `remaps`)*.
    pub fn or_none(self) -> Length {
        self.in_large(Pages(1))
    }
    /// Up to whole large pages of this size. Nothing is left if that is more than an address can say *(record of `orders`)*.
    pub fn in_large(self, its_pages: Pages) -> Length {
        let Length(Pages(pages)) = self;
        let up = pages.next_multiple_of(its_pages.0);
        let wraps = up >= ALL_PAGES && !wrong!(ALargeLengthNeverWraps);
        Length(Pages(if wraps { 0 } else { up }))
    }
    /// `None` if the user half hasn't that many.
    pub const fn pages(self) -> Option<Pages> {
        if self.0.0 <= USERS_PAGES {
            Some(self.0)
        } else {
            None
        }
    }
}
const USERS_PAGES: usize = index(UserVa::END.div_ceil(PAGE as u64));
/// The last address is the last byte of the last of them.
const ALL_PAGES: usize = index(u64::MAX.div_ceil(PAGE as u64));
impl OnlyHere for Length {}
impl FromAnyArg for Length {
    fn from_any_arg(raw: u64) -> Length {
        const PAGE_LEN: u64 = PAGE as u64;
        let raw = if wrong!(AByteMoreIsNoPage) {
            raw.saturating_sub(PAGE_LEN.saturating_sub(1))
        } else {
            raw
        };
        Length(Pages(index(raw.div_ceil(PAGE_LEN))))
    }
}
/// Where in a file a mapping begins. That has to be a whole page, or it's EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapOffset(pub Pages);
impl MapOffset {
    /// Whether so many pages from here on end before the last place that a file can have. If not, it's EOVERFLOW, as in the
    /// next one *(asked on Linux 6.12)*.
    pub fn has_room_in_a_file(self, pages: Pages) -> bool {
        let end = self.end(pages).and_then(Position::new);
        end.is_some() || wrong!(AFileHasRoomForAnything)
    }
    /// The same for what isn't a file. It has to end before 2^64.
    pub fn has_room(self, pages: Pages) -> bool {
        self.end(pages).is_some()
    }
    /// Bare: a count of bytes.
    fn end(self, Pages(pages): Pages) -> Option<u64> {
        let end = self.0.0.checked_add(pages)?;
        (end as u64).checked_mul(PAGE as u64)
    }
}
impl OnlyHere for MapOffset {}
impl FromArg for MapOffset {
    fn from_arg(raw: u64) -> Option<MapOffset> {
        let whole = raw.is_multiple_of(PAGE as u64) || wrong!(AnyOffsetWillDo);
        whole.then_some(MapOffset(Pages(index(raw.div_ceil(PAGE as u64)))))
    }
}
/// The address that munmap(2) and mprotect(2) take, and the old one of mremap(2). A program on arm64 may keep a mark of its own in
/// the top byte, and these look away from it. mmap(2) and brk(2) don't, nor do calls that copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkedVa<C: Cpu>(
    /// Without the mark. Any number that a program passes for an address.
    u64,
    PhantomData<C>,
);
/// What a [`MarkedVa`] and a [`Length`] say together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stretch {
    Whole(VaRange),
    /// It begins in the user half, and goes on behind that. This is what lies inside.
    CutOff(VaRange),
    /// It begins outside of the user half.
    Outside,
    /// It would end before it begins.
    Wraps,
}
impl<C: Cpu> MarkedVa<C> {
    pub const fn is_whole_page(self) -> bool {
        self.0.is_multiple_of(PAGE as u64)
    }
    /// `None` if it's outside of the user half.
    pub const fn start(self) -> Option<UserVa> {
        UserVa::new(self.0)
    }
    /// So many pages from here on. This has to be the start of one.
    pub fn stretch(self, Length(pages): Length) -> Stretch {
        let first = index(self.0.div_ceil(PAGE as u64));
        let end = first.saturating_add(pages.0);
        if end >= ALL_PAGES {
            return Stretch::Wraps;
        }
        let Some(start) = UserVa::new(self.0) else {
            return Stretch::Outside;
        };
        if end <= USERS_PAGES {
            return Stretch::Whole(VaRange { start, pages });
        }
        let pages = Pages(USERS_PAGES.saturating_sub(first));
        Stretch::CutOff(VaRange { start, pages })
    }
}
impl<C: Cpu> MarkedVa<C> {
    /// From the beginning of the page that has the first of these bytes to the end of the one with the last: mlock(2). Nothing is left
    /// if the last page is more than an address can say *(record of `filetofile`)*.
    pub fn around(self, LengthInBytes(len): LengthInBytes) -> (MarkedVa<C>, Length) {
        const PAGE_LEN: u64 = PAGE as u64;
        let before = if wrong!(OnlyTheFirstPageHasBytes) {
            0
        } else {
            self.0 % PAGE_LEN
        };
        let start = MarkedVa(self.0.saturating_sub(self.0 % PAGE_LEN), PhantomData);
        let pages = len.wrapping_add(before).div_ceil(PAGE_LEN);
        (start, Length(Pages(index(pages))).or_none())
    }
}
/// A length of which each byte counts, because what it belongs to can begin inside a page.
///
/// Bare: a count of bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LengthInBytes(u64);
impl OnlyHere for LengthInBytes {}
impl FromAnyArg for LengthInBytes {
    fn from_any_arg(raw: u64) -> LengthInBytes {
        LengthInBytes(raw)
    }
}
impl<C: Cpu> OnlyHere for MarkedVa<C> {}
impl<C: Cpu> FromAnyArg for MarkedVa<C> {
    fn from_any_arg(raw: u64) -> Self {
        let mark = if wrong!(AMarkIsAnAddress) { 0 } else { C::MARK };
        MarkedVa(raw & !mark, PhantomData)
    }
}

/// What a mapping is of, and who sees what a program writes there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    /// `MAP_PRIVATE`
    Private,
    /// `MAP_SHARED`, and `MAP_SHARED_VALIDATE`, which also refuses flags that it doesn't know.
    Shared,
    /// `MAP_DROPPABLE`, since Linux 6.11, and only for small pages without a file.
    Droppable,
}
/// What the address means that mmap(2) gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapPlace {
    /// Take it if it's free.
    Hint,
    /// `MAP_FIXED`: take it, whatever is there.
    Fixed,
    /// `MAP_FIXED_NOREPLACE`: this one or none. Linux takes it for that with `MAP_FIXED` too.
    FixedIfFree,
}
/// Which pages a mapping is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Ordinary,
    /// Larger ones, from a pool that somebody has filled before.
    Large(Pages),
    /// This CPU has none of that size, which is EINVAL.
    Unknown,
}
const KINDS: u32 = 0xf;
const SHARED: u32 = 1;
const PRIVATE: u32 = 2;
const SHARED_VALIDATE: u32 = 3;
const DROPPABLE: u32 = 8;
const FIXED: u32 = 0x10;
const ANONYMOUS: u32 = 0x20;
const GROWSDOWN: u32 = 0x100;
const LOCKED: u32 = 0x2000;
const POPULATE: u32 = 0x8000;
const NONBLOCK: u32 = 0x1_0000;
/// What `MAP_SHARED_VALIDATE` lets pass on both CPUs: [`KINDS`], what is above, the flags that mean nothing any more, and the size of
/// a large page *(records of `mapflags-file`, one by one)*.
const VALID: u32 = 0x7c07_f93f;
const NORESERVE: u32 = 0x4000;
const HUGETLB: u32 = 0x4_0000;
const FIXED_NOREPLACE: u32 = 0x10_0000;
/// `MAP_HUGE_SHIFT`. From this bit on there is the size of a large page, as a power of two. Without one it's the usual.
const HUGE_SHIFT: u32 = 26;
/// The flags of mmap(2). It doesn't mind those that it doesn't know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapFlags<C: Cpu>(u32, PhantomData<C>);
impl<C: Cpu> MapFlags<C> {
    /// Bare: one or more flags as mmap(2) has them.
    const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
    /// EINVAL if it's nothing that Linux knows. Large pages without a file are one to Linux, so they have the same kinds as a file.
    ///
    /// `MAP_SHARED_VALIDATE` wants a flag that nobody knows to be refused, and that is EOPNOTSUPP, for `MAP_SYNC` too: no file system
    /// that we have can do it. Small pages without a file don't know the kind itself *(record of `mapflags`)*.
    pub fn kind(self) -> Result<MapKind, Errno> {
        let is_large = self.has(HUGETLB) && !wrong!(LargePagesAreNoFile);
        let is_a_file = !self.is_anonymous() || is_large;
        let known_here = match wrong!(Arm64HasX86sMapFlags) {
            true => X86_64::MAP_FLAGS,
            false => C::MAP_FLAGS,
        };
        let is_unknown = self.0 & !(VALID | known_here) != 0 && !wrong!(ValidateTakesAnything);
        match self.0 & KINDS {
            SHARED => Ok(MapKind::Shared),
            SHARED_VALIDATE if is_a_file && is_unknown => Err(Errno::EOPNOTSUPP),
            SHARED_VALIDATE if is_a_file || wrong!(ValidateKnowsAnonymous) => Ok(MapKind::Shared),
            PRIVATE => Ok(MapKind::Private),
            DROPPABLE if !is_a_file || wrong!(AFileCanBeDropped) => Ok(MapKind::Droppable),
            _ => Err(Errno::EINVAL),
        }
    }
    pub fn place(self) -> MapPlace {
        if self.has(FIXED_NOREPLACE) && !wrong!(NoreplaceReplaces) {
            MapPlace::FixedIfFree
        } else if self.has(FIXED_NOREPLACE | FIXED) {
            MapPlace::Fixed
        } else {
            MapPlace::Hint
        }
    }
    /// `MAP_ANONYMOUS`: zeros, and no file. Then nobody looks at the descriptor.
    pub const fn is_anonymous(self) -> bool {
        self.has(ANONYMOUS)
    }
    /// `MAP_NORESERVE`: the program knows that there may be no memory for all of it.
    pub fn is_unreserved(self) -> bool {
        self.has(NORESERVE) && !wrong!(NoreserveIsForgotten)
    }
    /// `MAP_LOCKED`: no page is ever taken away, which we never do. But a program may have only so many of them.
    pub const fn is_locked(self) -> bool {
        self.has(LOCKED)
    }
    /// `MAP_POPULATE`: all pages come in the call itself. `MAP_NONBLOCK` takes that back, but not for `MAP_LOCKED`, which wants them
    /// too *(record of `populate`)*.
    pub fn brings_pages(self) -> bool {
        let is_taken_back = self.has(NONBLOCK) && !wrong!(NonblockIsForgotten);
        self.has(POPULATE) && !is_taken_back || self.is_locked() && !wrong!(LockedPagesComeLater)
    }
    /// `MAP_HUGETLB`, and `MAP_HUGE_2MB` or another size.
    pub fn page_size(self) -> PageSize {
        if !self.has(HUGETLB) {
            return PageSize::Ordinary;
        }
        let asked = self.0 >> HUGE_SHIFT;
        let mut sizes = C::LARGE_PAGES.iter();
        let size = sizes.find(|size| asked == 0 || **size == asked);
        size.map_or(PageSize::Unknown, |size| {
            PageSize::Large(Pages((1 << size) / PAGE))
        })
    }
    /// `MAP_GROWSDOWN`: it becomes longer, downwards, when somebody touches the page below it.
    pub const fn grows_down(self) -> bool {
        self.has(GROWSDOWN)
    }
    /// x86-64's `MAP_32BIT`. But whoever says where a mapping goes needn't say that it has to be low.
    pub fn has_to_be_low(self) -> bool {
        self.has(C::MAP_32BIT) && self.place() == MapPlace::Hint
    }
}
impl<C: Cpu> OnlyHere for MapFlags<C> {}
impl<C: Cpu> FromAnyArg for MapFlags<C> {
    fn from_any_arg(raw: u64) -> Self {
        MapFlags(low_half(raw), PhantomData)
    }
}

/// The flags of mremap(2). Each combination that it refuses is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveFlags {
    /// None of them: the mapping stays where it is, whatever length it gets.
    Stays,
    /// `MREMAP_MAYMOVE`: it goes elsewhere if there is no room.
    May,
    /// And `MREMAP_FIXED`: it goes to this place, whatever is there.
    To,
    /// `MREMAP_DONTUNMAP`: its pages go elsewhere, and a mapping without any stays. The place is a hint, unless it's fixed.
    LeavesZeros { is_fixed: bool },
}
impl OnlyHere for MoveFlags {}
impl FromArg for MoveFlags {
    fn from_arg(raw: u64) -> Option<MoveFlags> {
        const MAYMOVE: u64 = 1;
        const FIXED: u64 = 2;
        const DONTUNMAP: u64 = 4;
        const TO: u64 = MAYMOVE | FIXED;
        const LEAVES: u64 = MAYMOVE | DONTUNMAP;
        const LEAVES_TO: u64 = LEAVES | FIXED;
        match raw {
            0 => Some(MoveFlags::Stays),
            MAYMOVE => Some(MoveFlags::May),
            TO => Some(MoveFlags::To),
            FIXED if wrong!(APlaceIsLeaveToMove) => Some(MoveFlags::To),
            LEAVES => Some(MoveFlags::LeavesZeros { is_fixed: false }),
            LEAVES_TO => Some(MoveFlags::LeavesZeros { is_fixed: true }),
            _ => None,
        }
    }
}

record! {
    /// What mincore(2) says of one page. Only the lowest bit means anything.
    pub struct InMemory(u8);
}
impl InMemory {
    pub const NO: InMemory = InMemory(0);
    pub const YES: InMemory = InMemory(1);
}

/// The advice of madvise(2). What Linux doesn't know is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advice {
    /// How a program is going to use its memory, or what somebody outside may see of it. No program can tell whether Linux has done
    /// anything, so nothing is a right answer.
    Hint,
    /// `MADV_DONTNEED`: the pages go at once, unless `mlock` keeps them.
    DontNeed,
    /// `MADV_DONTNEED_LOCKED`: those go too.
    DontNeedLocked,
    /// `MADV_FREE`: private pages without a file may go, now or later.
    Free,
    /// `MADV_DONTFORK`: a child doesn't get it.
    DontFork,
    /// `MADV_DOFORK`: a child gets it again.
    DoFork,
    /// `MADV_WIPEONFORK`: a child gets it with zeros in all its pages.
    WipeOnFork,
    /// `MADV_KEEPONFORK`: a child gets what is in the pages again.
    KeepOnFork,
    /// `MADV_POPULATE_READ`: the pages come as if the program read each of them.
    PopulateRead,
    /// `MADV_POPULATE_WRITE`: and as if it wrote there. What they hold stays.
    PopulateWrite,
    /// Linux does this, and a program can tell: `MADV_REMOVE` and `MADV_COLLAPSE`. Nobody has written them yet.
    Unwritten,
}
impl OnlyHere for Advice {}
impl FromArg for Advice {
    fn from_arg(raw: u64) -> Option<Advice> {
        let half = low_half(raw);
        if raw != u64::from(half) && wrong!(AdviceHasTwoHalves) {
            return None;
        }
        match half {
            // `NORMAL`, `RANDOM`, `SEQUENTIAL`, `WILLNEED`.
            0..=3 => Some(Advice::Hint),
            4 => Some(Advice::DontNeed),
            24 => Some(Advice::DontNeedLocked),
            8 => Some(Advice::Free),
            10 => Some(Advice::DontFork),
            11 => Some(Advice::DoFork),
            // `MERGEABLE`, `UNMERGEABLE`, `HUGEPAGE`, `NOHUGEPAGE`, `DONTDUMP`, `DODUMP`.
            12..=17 => Some(Advice::Hint),
            18 => Some(Advice::WipeOnFork),
            19 => Some(Advice::KeepOnFork),
            // `COLD`, `PAGEOUT`.
            20 | 21 => Some(Advice::Hint),
            22 => Some(Advice::PopulateRead),
            23 => Some(Advice::PopulateWrite),
            9 | 25 => Some(Advice::Unwritten),
            // 100 and 101 break a page on purpose, and only a Linux that was built for that knows them. 102 and 103 are guard pages,
            // which came with Linux 6.13.
            _ if wrong!(AnyAdviceWillDo) => Some(Advice::Hint),
            _ => None,
        }
    }
}
