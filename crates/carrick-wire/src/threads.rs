//! Where a kernel file keeps its threads, for a tool on the host that looks at them from outside.
use crate::{record, wrong};
use core::{
    num::NonZeroU64,
    sync::atomic::{Ordering::SeqCst, fence},
};

record! {
    /// How to get from the kernel's own record, which lies where [`BootRecord::free_base`](crate::BootRecord::free_base) says, to each of its
    /// threads. A kernel file has one in the section [`SECTION`](ThreadMap::SECTION), and no machine ever loads that. So the kernel can't read
    /// it, and it costs nothing.
    ///
    /// The kernel's crates fill it in with their own `offset_of!`, so nobody works out a layout by hand.
    ///
    /// Bare: each is a count of bytes from where the one before has led to, but for the last two.
    pub struct ThreadMap {
        /// In the kernel's record: a pointer to the kernel.
        pub kernel: u64,
        /// In the kernel: a pointer to the pool of threads.
        pub threads: u64,
        /// In the pool: a pointer to the links of the list itself. Whoever is `after` them is the oldest thread.
        pub list: u64,
        /// In any links: a pointer to the links of the one that was made after it, or 0.
        pub after: u64,
        /// From the links of the list itself: the count of its changes. It is odd while somebody changes the list, and each change makes
        /// it larger by 2.
        pub changes: u64,
        /// From a thread's own links: its number.
        pub id: u64,
        /// Where its stack was left. Good while no CPU is on it.
        pub saved: u64,
        /// How many turns on a CPU it has begun. If that is the same before and after somebody has read its stack, and the state wasn't
        /// [`away`](ThreadMap::away) in between, then nobody was on that stack.
        pub turns: u64,
        /// One byte: where the scheduler has it.
        pub state: u64,
        /// What that byte is while a CPU has the thread, or before anybody has started it.
        pub away: u64,
        /// And while it sleeps until somebody wakes it. Any other value says that it needs only a CPU.
        pub asleep: u64,
    }
}
impl ThreadMap {
    /// Bare: a name in a file.
    pub const SECTION: &str = ".carrick.threads";
}
/// How somebody outside reads the kernel's words, while it runs.
pub trait Words {
    /// Where something is in the kernel.
    type Place: Copy;
    /// Why a word can't be read.
    type NoWay;
    /// More threads than any machine of ours has had. Whoever goes along a damaged list, or one that changes, stops here.
    ///
    /// Bare: a count.
    const MOST: usize = 1 << 16;
    /// The word that lies `skip` bytes behind `from`.
    ///
    /// Bare: a word of the kernel's may be anything, and `skip` is what a [`ThreadMap`] says.
    fn word(&self, from: Self::Place, skip: u64) -> Result<u64, Self::NoWay>;
    /// Where a pointer leads.
    ///
    /// Bare: as above.
    fn place(pointer: NonZeroU64) -> Self::Place;
    /// Whatever has been read before is no newer than what is read after. A full fence, because the kernel's side needs it: see `leave` in
    /// `carrick-mem`.
    fn in_order(&self) {
        fence(SeqCst)
    }
}
/// What is known of a place that somebody has met on the way along the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Met {
    /// A thread was there, and that was its number: the list hadn't changed by the time both had been read.
    AThread,
    /// The list had changed by then, or was about to. It may be anything: the place of a thread that has ended is somebody else's.
    Perhaps,
}
/// How a way along the list of threads ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Along {
    /// At its end. These were all, and the list hasn't changed from the first to the last.
    Whole,
    /// Somebody has changed the list meanwhile, or was in the middle of it. [`Met`] says who was a thread, and others may be missing.
    Changed,
    /// There were more than anybody goes to, in a list that stood still.
    TooMany,
}
impl ThreadMap {
    /// Goes from thread to thread, from the oldest on. `meets` hears where the links of each are, its number, and whether that is certain.
    ///
    /// The list says itself whether it has changed. Nothing that somebody meets on the way says so: the place of a thread that has ended may
    /// belong to another one by now, or to something else, and hold any words. So wherever the way breaks off, a count that has changed is the
    /// answer. It never tries again by itself.
    ///
    /// Bare: a thread's number is one of the kernel's words.
    pub fn along<W: Words>(
        &self,
        words: &W,
        list: W::Place,
        meets: impl FnMut(W::Place, u64, Met),
    ) -> Result<Along, W::NoWay> {
        let before = words.word(list, self.changes)?;
        if !wrong!(TheWayBeginsBeforeTheCount) {
            words.in_order()
        }
        let way = self.way(words, list, before, meets);
        if !wrong!(TheWayEndsAfterTheCount) {
            words.in_order()
        }
        if !stood_still(before, words.word(list, self.changes)?) {
            let broken = wrong!(ABrokenWayIsTheAnswer) && way.is_err();
            if !broken {
                return Ok(Along::Changed);
            }
        }
        way
    }
    fn way<W: Words>(
        &self,
        words: &W,
        list: W::Place,
        before: u64,
        mut meets: impl FnMut(W::Place, u64, Met),
    ) -> Result<Along, W::NoWay> {
        let mut last = list;
        for _ in 0..W::MOST {
            let Some(next) = NonZeroU64::new(words.word(last, self.after)?) else {
                return Ok(Along::Whole);
            };
            last = W::place(next);
            let id = words.word(last, self.id)?;
            if !wrong!(ANumberIsReadAfterItsCount) {
                words.in_order()
            }
            let now = words.word(list, self.changes)?;
            let met = if stood_still(before, now) || wrong!(WhoeverIsMetIsAThread) {
                Met::AThread
            } else {
                Met::Perhaps
            };
            meets(last, id, met)
        }
        Ok(Along::TooMany)
    }
}
/// Whether the list stood still between these two looks at its count.
fn stood_still(before: u64, after: u64) -> bool {
    let the_same = after == before || wrong!(OnlyTheLastCountCounts);
    the_same && (after.is_multiple_of(2) || wrong!(HalfAChangeIsNone))
}
