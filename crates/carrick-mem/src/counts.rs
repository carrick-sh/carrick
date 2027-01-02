//! How many pages of a space have an entry, how many had one at most, and how many frames are held for it: those that its lists name, the
//! lists' own, and its page tables.
//!
//! This lies beside the list, so nobody has to wait for whoever has that: a program that ends asks too, and another one may still use its
//! memory.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "a count's partner is whoever asks for it without the list: `whoever_asks_never_hears_of_too_many`"
)]
use carrick_arch::{CpuId, Pages};
use carrick_sync::AtomU64;
use carrick_wire::{check, index, must, wrong};
use core::{
    array,
    mem::offset_of,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// Those of a space, on every platform, also in a model. Nobody there goes by them, and as steps of their own they would make each model of
/// a space try many more orders. A model of the counts alone, below, tries all of theirs.
pub(crate) type OfASpace = Counts<AtomicU64>;
pub(crate) struct Counts<U: AtomU64> {
    /// So many have come from threads that touched a page beside others.
    beside: Beside<U>,
    /// So many have come while somebody had the list alone, less all that have gone. If pages go that came one beside the other, that's less
    /// than nothing.
    alone: U,
    /// The most that there were before some of them went. It's only brought up to date then: at no other moment, but for now, can
    /// there be more than ever.
    most: U,
    /// So many frames are named by the space's lists, or are such a list, less all that came [beside](Counts::beside) others: each of those
    /// has come into its list too. A page may have no entry, as in a new child, and is held all the same. Shared memory isn't in here.
    named: U,
    /// So many frames of shared memory are named by the lists. None of them ever comes beside others.
    shared: U,
    /// So many entries name pages of files in memory, which are in no list.
    files: U,
    /// So many frames are page tables, with the first one. Only whoever has the list alone makes one or takes one away.
    tables: U,
}
impl<U: AtomU64> Counts<U> {
    pub(crate) fn new() -> Self {
        Counts {
            beside: Beside::new(),
            alone: U::new(0),
            most: U::new(0),
            named: U::new(0),
            shared: U::new(0),
            files: U::new(0),
            tables: U::new(1),
        }
    }
    /// Whoever has the list alone says what it knows, as it lets go of it.
    pub(crate) fn names(&self, named: Named) {
        self.named.store(named.own, Relaxed);
        self.shared.store(named.shared, Relaxed)
    }
    /// The frames of shared memory that the space's lists name now, and those of files that have an entry.
    pub(crate) fn shared(&self) -> Pages {
        let [listed, files] = [&self.shared, &self.files].map(|n| there(n.load(Relaxed)).0);
        let files = if wrong!(AFilesPagesArentShared) {
            0
        } else {
            files
        };
        Pages(listed.saturating_add(files))
    }
    /// Only whoever has the list alone calls these two.
    pub(crate) fn has_more_of_files(&self, Pages(n): Pages) {
        if n != 0 {
            self.files.add(n as u64, Relaxed);
        }
    }
    pub(crate) fn has_fewer_of_files(&self, Pages(n): Pages) {
        if n != 0 {
            self.files.sub(n as u64, Relaxed);
        }
    }
    /// All other frames that the space holds now: they come back once it has gone, but for those that others hold too.
    pub(crate) fn held(&self) -> Pages {
        let named = self.named.load(Relaxed).wrapping_add(self.beside.sum());
        Pages(there(named).0.saturating_add(self.tables().0))
    }
    /// All that the lists name has gone out of the space at once, and all entries with it. Returns what an empty list knows: what has come
    /// [beside](Counts::beside) others stays there, so it's less than nothing by as much. Only whoever has the list alone calls this, and no thread
    /// touches a page any more.
    pub(crate) fn are_gone(&self) -> Named {
        self.has_fewer(self.now());
        self.files.store(0, Relaxed);
        Named {
            own: 0_u64.wrapping_sub(self.beside.sum()),
            shared: 0,
        }
    }
    /// No list is left, and this is what the last one has left behind. For a test build.
    pub(crate) fn check_names_nothing(&self, named: Named) {
        check(
            named.own.wrapping_add(self.beside.sum()) == 0 && named.shared == 0,
            "PAGE: a space holds other frames than it knows",
        )
    }
    /// The frames that are page tables now.
    pub(crate) fn tables(&self) -> Pages {
        Pages(index(self.tables.load(Relaxed)))
    }
    /// Only whoever has the list alone calls these two, too.
    pub(crate) fn has_more_tables(&self, Pages(n): Pages) {
        if n != 0 && !wrong!(ATableIsntCounted) {
            self.tables
                .store(self.tables.load(Relaxed).wrapping_add(n as u64), Relaxed)
        }
    }
    pub(crate) fn has_fewer_tables(&self, Pages(n): Pages) {
        if n == 0 || wrong!(ATableThatWentCounts) {
            return;
        }
        let left = self.tables.load(Relaxed).checked_sub(n as u64);
        // The first one stays for as long as the space.
        let left = must(
            left.filter(|&left| left > 0),
            "PAGE: more tables went than came",
        );
        self.tables.store(left, Relaxed)
    }
    /// If some come and go meanwhile, it may say less than there are, and never more. For that, the order of the looks is the other way
    /// round than whoever takes some out has written. And whoever sees a page that came later sees that another one has gone before.
    pub(crate) fn most(&self) -> Pages {
        let now = self.now();
        now.max(Pages(index(self.most.load(Relaxed))))
    }
    /// As for [`most`](Self::most), but without those that have gone.
    pub(crate) fn now(&self) -> Pages {
        let beside = self.beside.sum();
        there(self.alone.load(Acquire).wrapping_add(beside))
    }
    /// Only whoever has the list alone calls these two, so nobody else writes.
    pub(crate) fn has_more(&self, Pages(n): Pages) {
        let all = self.alone.load(Relaxed).wrapping_add(n as u64);
        self.alone.store(all, Relaxed)
    }
    pub(crate) fn has_fewer(&self, Pages(n): Pages) {
        if n == 0 {
            return;
        }
        let (beside, alone) = (self.beside.sum(), self.alone.load(Relaxed));
        if !wrong!(ThePeakGoesWithItsPages) {
            let Pages(now) = there(alone.wrapping_add(beside));
            let most = self.most.load(Relaxed).max(now as u64);
            self.most.store(most, Relaxed)
        }
        let left = alone.wrapping_sub(n as u64);
        check(
            left.wrapping_add(beside).cast_signed() >= 0,
            "PAGE: more entries went than came",
        );
        self.alone.store(left, Release)
    }
    /// One more has come beside others, on this CPU.
    pub(crate) fn has_one_beside(&self, cpu: CpuId) {
        if !wrong!(ASharedTouchIsntCounted) {
            self.beside.has_one_more(cpu)
        }
    }
}
/// How many frames a list or a part of it names. An image's page is no such frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Names {
    /// They count for the container of whoever's list it is, as often as somebody names them.
    pub own: Pages,
    /// Pages of shared memory. The [object](crate::MemObject) counts them for its container, and each once.
    pub shared: Pages,
}
impl Names {
    pub(crate) const NOTHING: Names = Names {
        own: Pages(0),
        shared: Pages(0),
    };
    pub(crate) const fn own(pages: Pages) -> Names {
        Names {
            own: pages,
            ..Names::NOTHING
        }
    }
    pub(crate) fn and(self, more: Names) -> Names {
        Names {
            own: Pages(self.own.0 + more.own.0),
            shared: Pages(self.shared.0 + more.shared.0),
        }
    }
}
/// How many frames a space's lists name and are, less those that came beside others. So its own may be less than nothing. Whoever has the
/// lists alone has it. The numbers wrap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Named {
    /// Bare: a count of frames that wraps.
    own: u64,
    /// Bare: the same, for shared memory.
    shared: u64,
}
impl Named {
    pub(crate) const NOTHING: Named = Named { own: 0, shared: 0 };
    pub(crate) fn more(&mut self, n: Names) {
        self.own = self.own.wrapping_add(n.own.0 as u64);
        self.shared = self.shared.wrapping_add(n.shared.0 as u64)
    }
    pub(crate) fn fewer(&mut self, n: Names) {
        self.own = self.own.wrapping_sub(n.own.0 as u64);
        self.shared = self.shared.wrapping_sub(n.shared.0 as u64)
    }
}
/// What one list [names](Names), if somebody has counted them and none has come or gone since. Only whoever has the list alone
/// writes a number. Whoever brings a page beside others makes it forget that.
///
/// Both numbers are in one word. Beside them is how many pages of files have an entry here. No list names those, and that number is always known.
pub(crate) struct InAList(AtomicU32);
impl InAList {
    /// Each number is at most 512, so it has 10 bits. The pages that are the list's own come first, then those of shared memory and those of files.
    const ONE: u32 = (1 << InAList::BITS) - 1;
    const BITS: u32 = 10;
    const SHARED: u32 = InAList::BITS;
    const FILES: u32 = 2 * InAList::BITS;
    const NOBODY_KNOWS: u32 = 1 << 31;
    pub(crate) fn has(names: Names) -> InAList {
        let half = |Pages(n)| u16::try_from(n).ok();
        let both = half(names.shared).zip(half(names.own));
        let (shared, own) = must(both, "a list names 512 pages at most");
        let shared = if wrong!(AListForgetsSharedMemory) {
            0
        } else {
            shared
        };
        InAList(AtomicU32::new(
            u32::from(shared) << InAList::SHARED | u32::from(own),
        ))
    }
    pub(crate) fn known(&self) -> Option<Names> {
        let n = self.0.load(Relaxed);
        (n & InAList::NOBODY_KNOWS == 0).then_some(Names {
            own: Pages((n & InAList::ONE) as usize),
            shared: Pages((n >> InAList::SHARED & InAList::ONE) as usize),
        })
    }
    pub(crate) fn forgets(&self) {
        if !wrong!(AListKnowsAnOldNumber) {
            self.0
                .store(self.0.load(Relaxed) | InAList::NOBODY_KNOWS, Relaxed)
        }
    }
    /// The list names these from now on. The entries of files stay as they are.
    pub(crate) fn now_has(&mut self, names: Names) {
        let files = *self.0.get_mut() & InAList::ONE << InAList::FILES;
        *self = InAList::has(names);
        *self.0.get_mut() |= files
    }
    pub(crate) fn files(&self) -> Pages {
        Pages((self.0.load(Relaxed) >> InAList::FILES & InAList::ONE) as usize)
    }
    pub(crate) fn more_files(&mut self, more: Pages) {
        self.has_files(self.files().0.checked_add(more.0))
    }
    pub(crate) fn fewer_files(&mut self, gone: Pages) {
        self.has_files(self.files().0.checked_sub(gone.0))
    }
    /// Bare: a count of pages, or none if it's less than nothing.
    fn has_files(&mut self, files: Option<usize>) {
        let files = files.and_then(|files| u32::try_from(files).ok());
        let files = files.filter(|files| *files <= 512);
        let files = must(files, "PAGE: a file's entry goes that never came");
        let others = *self.0.get_mut() & !(InAList::ONE << InAList::FILES);
        *self.0.get_mut() = others | files << InAList::FILES
    }
}
/// Bare: both parts of the count together, which are less than nothing for a moment if somebody looks while pages go.
fn there(all: u64) -> Pages {
    Pages(index(all.cast_signed().max(0).cast_unsigned()))
}
/// What the CPUs count while they share the list. Each has a place of its own, up to eight of them. With one place for all,
/// `touches-4-apart` seemed to take longer: 1.19 times as long as without a count, and somewhere from 1.02 to 1.55 (#5146).
#[repr(C)]
struct Beside<U: AtomU64> {
    /// The word of the list's gate is before this, and each touch looks at that.
    _far: [u64; 7],
    of: [OfACpu<U>; 8],
}
/// As far from the next one as a line of an x86-64's cache is long. An M4's is twice as long, so two CPUs share one there, and nobody could
/// measure that it costs anything.
///
/// `had` is a count of pages, which only grows.
#[repr(C)]
struct OfACpu<U: AtomU64> {
    had: U,
    _far: [u64; 7],
}
impl<U: AtomU64> Beside<U> {
    fn new() -> Self {
        const {
            check(
                offset_of!(Beside<U>, of) == 56,
                "the first place has a line of its own, too",
            )
        };
        Beside {
            _far: [0; 7],
            of: array::from_fn(|_| OfACpu {
                had: U::new(0),
                _far: [0; 7],
            }),
        }
    }
    /// Release: some may have gone before this one came. Whoever sees this one has to see that too, or there seem to be more than there
    /// ever were. Whoever takes some out has the list, and needs nothing from here.
    fn has_one_more(&self, cpu: CpuId) {
        let place = must(
            self.of.get(cpu.0 as usize % self.of.len()),
            "one of the places",
        );
        #[cfg(carrick_planted)]
        if wrong!(TwoTouchesCountOnce) {
            let all = &self.of[0].had;
            let had = all.load(Relaxed);
            return all.store(had + 1, Relaxed);
        }
        let order = if wrong!(ALaterPageIsSeenAlone) {
            Relaxed
        } else {
            Release
        };
        place.had.add(1, order);
    }
    /// Bare: a count of pages.
    fn sum(&self) -> u64 {
        self.of.iter().map(|cpu| cpu.had.load(Acquire)).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loom::{
        sync::{
            Arc,
            atomic::{self, Ordering},
        },
        thread::spawn,
    };

    /// Loom's, so that it finds each order in which CPUs may see these numbers.
    struct Atom(atomic::AtomicU64);
    impl AtomU64 for Atom {
        fn new(v: u64) -> Self {
            Atom(atomic::AtomicU64::new(v))
        }
        fn load(&self, o: Ordering) -> u64 {
            self.0.load(o)
        }
        fn store(&self, v: u64, o: Ordering) {
            self.0.store(v, o)
        }
        fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
            self.0.compare_exchange(old, new, ok, err)
        }
        fn set_bits(&self, bits: u64, o: Ordering) {
            self.0.fetch_or(bits, o);
        }
        fn clear_bits(&self, bits: u64, o: Ordering) {
            self.0.fetch_and(!bits, o);
        }
        fn add(&self, v: u64, o: Ordering) -> u64 {
            self.0.fetch_add(v, o)
        }
        fn sub(&self, v: u64, o: Ordering) -> u64 {
            self.0.fetch_sub(v, o)
        }
        fn fence(o: Ordering) {
            atomic::fence(o)
        }
    }
    carrick_model::scenarios! {
        whoever_asks_never_hears_of_too_many = one_goes_and_one_comes, None;
        two_come_at_once = two_come, None;
    }
    /// The only page goes, and then another one comes. There was never more than one, whatever somebody else sees first.
    fn one_goes_and_one_comes() {
        let counts = Arc::new(Counts::<Atom>::new());
        counts.has_more(Pages(1));
        let theirs = counts.clone();
        let other = spawn(move || {
            theirs.has_fewer(Pages(1));
            theirs.has_one_beside(CpuId(1))
        });
        assert_eq!(counts.most(), Pages(1), "more than there ever were");
        other.join().unwrap();
        assert_eq!(counts.most(), Pages(1), "once all is quiet")
    }
    fn two_come() {
        let counts = Arc::new(Counts::<Atom>::new());
        let theirs = counts.clone();
        let other = spawn(move || theirs.has_one_beside(CpuId(1)));
        counts.has_one_beside(CpuId(0));
        other.join().unwrap();
        assert_eq!(counts.most(), Pages(2), "both count")
    }
}
