//! How a test brings two CPUs together at one moment, and knows that it has.
//!
//! One side is held up there: in a gap that nobody else may see, or just before the two race. The other one
//! comes meanwhile. Each has to say first how often that is to happen. When a side goes, it compares, and a test
//! in which they didn't meet so often fails with the meeting's name.
//!
//! ```
//! use carrick_bare::Meeting;
//! static GAP: Meeting = Meeting::new("somebody looks while the shelf is empty");
//! std::thread::scope(|both| {
//!     both.spawn(|| {
//!         let mut gap = GAP.stays(3);
//!         for _ in 0..3 {
//!             // It takes something off the shelf here.
//!             gap.stay();
//!             // And here it puts something else there.
//!         }
//!     });
//!     let mut gap = GAP.comes(3);
//!     for _ in 0..3 {
//!         gap.wait();
//!         // The shelf is empty, and stays so until this side says that it has come.
//!         gap.come();
//!     }
//! });
//! ```
//!
//! **A meeting orders no memory.** What one side wrote before it, the other may not see after it, and Miri calls
//! that a data race. That is on purpose. If a meeting ordered the two sides, nobody would miss a barrier that the
//! code between them has forgotten. A test that needs an order for itself has a `fence` of its own.
//!
//! **Each side has a CPU of its own,** or a thread of the host. It never sleeps in the guest, so the other side
//! must not wait for its CPU.
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
};

#[cfg(not(target_os = "none"))]
use std::thread::yield_now;
/// A guest leaves that to its host.
#[cfg(target_os = "none")]
fn yield_now() {}

/// Two sides, and what brings them together.
pub struct Meeting {
    /// What happens there. A test in which it didn't says so.
    name: &'static str,
    /// The one that stays, and the one that comes.
    sides: [Place; 2],
}
/// Only its own side writes here, on a cache line of its own.
#[repr(align(128))]
struct Place {
    /// How often this side has been there. [`GONE`] comes on top.
    been: AtomicU32,
    taken: AtomicBool,
}
/// This side will never be there again.
const GONE: u32 = 1 << 31;

impl Meeting {
    pub const fn new(name: &'static str) -> Meeting {
        let sides = [const {
            Place {
                been: AtomicU32::new(0),
                taken: AtomicBool::new(false),
            }
        }; 2];
        Meeting { name, sides }
    }
    /// The side that is held up, exactly so many times.
    pub fn stays(&self, times: u32) -> Stays<'_> {
        let [mine, other] = &self.sides;
        Stays(self.side(mine, other, times))
    }
    /// The side that comes meanwhile, exactly so many times.
    pub fn comes(&self, times: u32) -> Comes<'_> {
        let [other, mine] = &self.sides;
        Comes(self.side(mine, other, times))
    }
    fn side<'m>(&self, mine: &'m Place, other: &'m Place, times: u32) -> Side<'m> {
        let taken = mine.taken.swap(true, Relaxed);
        assert!(!taken, "{}: somebody has this side already", self.name);
        let met = Tally::new(self.name, times, None);
        Side { mine, other, met }
    }
}

struct Side<'m> {
    mine: &'m Place,
    other: &'m Place,
    met: Tally,
}
impl Side<'_> {
    fn is_there(&mut self) {
        self.met.now += 1;
        self.mine.been.store(self.met.now, Relaxed)
    }
    /// Returns once the other side has been there so often.
    fn wait_for(&self, times: u32) {
        for looks in 1u32.. {
            let been = self.other.been.load(Relaxed);
            if been & !GONE >= times {
                return;
            }
            let Tally { name, now, .. } = self.met;
            assert!(
                been & GONE == 0,
                "{name}: the other side has gone, after {now} times"
            );
            spin_loop();
            // They may have only one CPU between them. If both have one, this takes far fewer looks.
            if looks.is_multiple_of(1 << 6) {
                yield_now()
            }
        }
    }
}
/// If it is in the middle of a panic, the other side shall not wait for it.
impl Drop for Side<'_> {
    fn drop(&mut self) {
        self.mine.been.store(self.met.now | GONE, Relaxed)
    }
}

/// The side that is held up.
pub struct Stays<'m>(Side<'m>);
impl Stays<'_> {
    /// Returns once the other side has come.
    pub fn stay(&mut self) {
        self.0.is_there();
        self.0.wait_for(self.0.met.now)
    }
}
/// The side that comes meanwhile.
pub struct Comes<'m>(Side<'m>);
impl Comes<'_> {
    /// Returns once the other side is there. It stays until this one has [come](Comes::come).
    pub fn wait(&self) {
        self.0.wait_for(self.0.met.now + 1)
    }
    /// Waits for the other side too, and then lets it go on.
    pub fn come(&mut self) {
        self.wait();
        self.0.is_there()
    }
}

/// How often a test has seen what it can't arrange. Such as that a flush came just when a copy was in the middle of
/// a page, because only the CPU knows how far a copy is.
pub struct AtLeast(Tally);
impl AtLeast {
    /// It has to happen this often, and `why` says why that is enough.
    pub fn times(times: u32, name: &'static str, why: &'static str) -> AtLeast {
        AtLeast(Tally::new(name, times, Some(why)))
    }
    /// Once more.
    pub fn saw(&mut self) {
        self.0.now += 1
    }
}

/// How often something has happened, and how often it had to. Nobody can forget to compare them, because it does
/// that by itself when it goes.
struct Tally {
    name: &'static str,
    now: u32,
    want: u32,
    /// Exactly so often, or at least, for this reason.
    at_least: Option<&'static str>,
}
impl Tally {
    fn new(name: &'static str, want: u32, at_least: Option<&'static str>) -> Tally {
        assert!(
            (1..GONE).contains(&want),
            "{name}: {want} times prove nothing"
        );
        Tally {
            name,
            now: 0,
            want,
            at_least,
        }
    }
}
impl Drop for Tally {
    fn drop(&mut self) {
        // Then the test has failed already, and says why. In a guest nobody goes on after that.
        #[cfg(not(target_os = "none"))]
        if std::thread::panicking() {
            return;
        }
        let Tally {
            name,
            now,
            want,
            at_least,
        } = *self;
        match at_least {
            None => assert_eq!(now, want, "{name}: it didn't happen as often as it had to"),
            Some(why) => assert!(
                now >= want,
                "{name}: only {now} times. It takes {want}, because {why}"
            ),
        }
    }
}
