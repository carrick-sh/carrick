//! What a program says about its memory: mmap(2), munmap(2), mprotect(2). The program `mappings` asks real Linux.
use crate::{Cpu, FromAnyArg, FromArg, call::only_here::OnlyHere};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_wire::{index, low_half, wrong};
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
    /// `PROT_GROWSDOWN` or `PROT_GROWSUP`: as far as the mapping goes in that direction. It's EINVAL for one that doesn't
    /// grow, and none does here.
    AsItGrows,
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
        } else if grows != 0 {
            NewRights::AsItGrows
        } else {
            NewRights::These(MapRights::from_any_arg(raw).0)
        }
    }
}

/// A length in bytes, as the whole pages that it takes. What none and too many are depends on the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Length(Pages);
impl Length {
    pub const fn is_none(self) -> bool {
        self.0.0 == 0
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
impl OnlyHere for MapOffset {}
impl FromArg for MapOffset {
    fn from_arg(raw: u64) -> Option<MapOffset> {
        let whole = raw.is_multiple_of(PAGE as u64) || wrong!(AnyOffsetWillDo);
        whole.then_some(MapOffset(Pages(index(raw.div_ceil(PAGE as u64)))))
    }
}
/// The address that munmap(2) and mprotect(2) take. A program on arm64 may keep a mark of its own in the top byte, and these
/// two look away from it. mmap(2) and brk(2) don't, nor do calls that copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkedVa<C: Cpu>(
    /// Without the mark.
    ///
    /// Bare: any number that a program passes for an address.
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
    /// So many pages from here on. This has to be the start of one.
    pub fn stretch(self, Length(pages): Length) -> Stretch {
        let first = index(self.0.div_ceil(PAGE as u64));
        let end = first.saturating_add(pages.0);
        // The last address is the last byte of the last page.
        if end >= index(u64::MAX.div_ceil(PAGE as u64)) {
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
    /// `MAP_DROPPABLE`, since Linux 6.11.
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
/// The flags of mmap(2). It doesn't mind those that it doesn't know.
///
/// Two that we know change nothing here. `MAP_POPULATE` only says what the program will do next. And with `MAP_LOCKED` no
/// page is ever taken away, which we never do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapFlags<C: Cpu>(u32, PhantomData<C>);
impl<C: Cpu> MapFlags<C> {
    /// Bare: one or more flags as mmap(2) has them.
    const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
    /// `None` is EINVAL.
    pub const fn kind(self) -> Option<MapKind> {
        match self.0 & 0xf {
            1 | 3 => Some(MapKind::Shared),
            2 => Some(MapKind::Private),
            8 => Some(MapKind::Droppable),
            _ => None,
        }
    }
    pub fn place(self) -> MapPlace {
        if self.has(0x10_0000) && !wrong!(NoreplaceReplaces) {
            MapPlace::FixedIfFree
        } else if self.has(0x10_0010) {
            MapPlace::Fixed
        } else {
            MapPlace::Hint
        }
    }
    /// `MAP_ANONYMOUS`: zeros, and no file. Then nobody looks at the descriptor.
    pub const fn is_anonymous(self) -> bool {
        self.has(0x20)
    }
    /// `MAP_NORESERVE`: the program knows that there may be no memory for all of it.
    pub fn is_unreserved(self) -> bool {
        self.has(0x4000) && !wrong!(NoreserveIsForgotten)
    }
    /// `MAP_HUGETLB`: from a pool of large pages that somebody has filled before.
    pub const fn is_from_the_pool(self) -> bool {
        self.has(0x4_0000)
    }
    /// Whether it asks for something that nobody has written yet: `MAP_GROWSDOWN`, or x86-64's `MAP_32BIT`.
    pub const fn is_special(self) -> bool {
        self.has(0x100 | C::MAP_32BIT)
    }
}
impl<C: Cpu> OnlyHere for MapFlags<C> {}
impl<C: Cpu> FromAnyArg for MapFlags<C> {
    fn from_any_arg(raw: u64) -> Self {
        MapFlags(low_half(raw), PhantomData)
    }
}
