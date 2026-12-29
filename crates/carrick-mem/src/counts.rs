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
        AtomicU16, AtomicU64,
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
    /// has come into its list too. A page may have no entry, as in a new child, and is held all the same.
    named: U,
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
            tables: U::new(1),
        }
    }
    /// Whoever has the list alone says what it knows, as it lets go of it.
    pub(crate) fn names(&self, named: Named) {
        self.named.store(named.0, Relaxed)
    }
    /// All frames that the space holds now: they come back once it has gone, but for those that others hold too.
    pub(crate) fn held(&self) -> Pages {
        let named = self.named.load(Relaxed).wrapping_add(self.beside.sum());
        Pages(there(named).0.saturating_add(self.tables().0))
    }
    /// No list is left, and this is what the last one has left behind. For a test build.
    pub(crate) fn check_names_nothing(&self, named: Named) {
        check(
            named.0.wrapping_add(self.beside.sum()) == 0,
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
/// How many frames a space's lists name and are, less those that came beside others. So it may be less than nothing. Whoever has the lists
/// alone has it. The number wraps.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Named(u64);
impl Named {
    pub(crate) const NOTHING: Named = Named(0);
    pub(crate) fn more(&mut self, Pages(n): Pages) {
        self.0 = self.0.wrapping_add(n as u64)
    }
    pub(crate) fn fewer(&mut self, Pages(n): Pages) {
        self.0 = self.0.wrapping_sub(n as u64)
    }
}
/// How many pages of RAM one list names, if somebody has counted them and none has come or gone since. Only whoever has the list alone
/// writes a number. Whoever brings a page beside others makes it forget that.
pub(crate) struct InAList(AtomicU16);
impl InAList {
    const NOBODY_KNOWS: u16 = u16::MAX;
    pub(crate) fn has(n: Pages) -> InAList {
        let n = u16::try_from(n.0).ok();
        InAList(AtomicU16::new(must(n, "a list names 512 pages at most")))
    }
    pub(crate) fn known(&self) -> Option<Pages> {
        let n = self.0.load(Relaxed);
        (n != InAList::NOBODY_KNOWS).then_some(Pages(n.into()))
    }
    pub(crate) fn forgets(&self) {
        if !wrong!(AListKnowsAnOldNumber) {
            self.0.store(InAList::NOBODY_KNOWS, Relaxed)
        }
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
