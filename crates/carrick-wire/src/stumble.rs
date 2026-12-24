//! What hardly ever happens, on purpose, at one place after another: there is no memory, or a wait takes a while.
//!
//! A program that has a machine to itself hardly ever meets either, so nobody would ever try what the kernel does then. A
//! test has it happen: it launches a program again and again, and each time at another place.
//!
//! A long program comes to the same places again and again. So each has a [`Kind`]: who comes there, what about, and how
//! far that has come. The kernel makes a list of them, and nobody has to think of one.
//!
//! Like the planted mistakes, this is only in a build with `--cfg carrick_planted`. In every other one an [`Errand`] is
//! empty and stumbles nowhere, [`note`] does nothing, and the loader keeps no room for [`Stumbling`].
use crate::{Atomics, PROTOCOL, laid_out, low_half};
use core::{
    fmt,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// What can happen at many places of the kernel, and hardly ever does.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stumble {
    /// There is no memory for one thing that somebody wants. The next one gets it again.
    NoMemory = 0,
    /// A thread waits for something that is there. It queues all the same, others run, and then the gate finds that it can
    /// go on.
    WaitOnce,
}
impl Stumble {
    pub const ALL: usize = Stumble::WaitOnce as usize + 1;
    /// 0 is none.
    ///
    /// Bare: a word of [`Stumbling`], and this makes it.
    const fn word(self) -> u32 {
        match self {
            Stumble::NoMemory => 1,
            Stumble::WaitOnce => 2,
        }
    }
}
/// What the kernel has done meanwhile, as it knows it itself. No program can say all of that.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    /// A program needed a page of its own, and there was no memory for it. No call can answer that.
    NoPage = 0,
    /// A process was ended because there was no memory.
    Ended,
    /// A call has answered that there is no memory.
    Refused,
    /// A thread has queued for what was there.
    Queued,
}
impl Noted {
    pub const ALL: usize = Noted::Queued as usize + 1;
}

/// The so many-eth place where a [`Stumble`] can be, since the test [began](Stumbling::begin). The first is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place(
    /// Bare: a count of places.
    pub u64,
);

/// What a thread is about as it comes to a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Doing {
    /// It has just begun. It loads its program, or goes on as the copy of another one.
    Begins,
    /// The control thread, from the wait for one command of the host to the next.
    Command,
    /// Its program needs a page.
    Fault,
    /// Its program has made this call.
    Call(
        /// Bare: the number that the program has passed, which only its personality understands.
        u32,
    ),
    /// It's on its way out.
    Leaves,
}
impl Doing {
    /// Bare: a part of a [`Kind`]'s word.
    const fn word(self) -> u32 {
        match self {
            Doing::Begins => 0,
            Doing::Command => 1,
            Doing::Fault => 2,
            Doing::Leaves => 3,
            Doing::Call(number) => number.saturating_add(4),
        }
    }
    /// Bare: a part of a [`Kind`]'s word.
    const fn of(word: u32) -> Doing {
        match word {
            0 => Doing::Begins,
            1 => Doing::Command,
            2 => Doing::Fault,
            3 => Doing::Leaves,
            call => Doing::Call(call.saturating_sub(4)),
        }
    }
}
/// Places that are alike. On several CPUs too, where the same one has another number in each run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// The so many-eth thread since the launch. The control thread is 0. [`LATE`](Kind::LATE) is every one from there on.
    ///
    /// Bare: a count of threads.
    pub who: u32,
    pub doing: Doing,
    /// So many places of this sort came before, since it's about that. [`FAR`](Kind::FAR) is every one from there on.
    ///
    /// Bare: a count of places.
    pub step: u32,
}
impl Kind {
    /// Bare: a count of threads.
    pub const LATE: u32 = 4;
    /// Bare: a count of places.
    pub const FAR: u32 = 63;
    /// Never 0.
    ///
    /// Bare: a word of [`Stumbling`], and this makes it.
    fn word(self, what: Stumble) -> u64 {
        let who = u64::from(self.who.min(Self::LATE));
        let step = u64::from(self.step.min(Self::FAR));
        (u64::from(what.word()) << 48) | (who << 40) | (step << 32) | u64::from(self.doing.word())
    }
    /// `None` if it's about something else, or nothing.
    ///
    /// Bare: a word of [`Stumbling`].
    fn of(word: u64, what: Stumble) -> Option<Kind> {
        let part = |from: u32| low_half(word >> from) & 0xff;
        (part(48) == what.word()).then(|| Kind {
            who: part(40),
            doing: Doing::of(low_half(word)),
            step: part(32),
        })
    }
}
impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Kind { who, doing, step } = self;
        write!(f, "thread {who}, {doing:?}, step {step}")
    }
}
/// How often a program has come to places of one kind.
#[derive(Clone, Copy, Debug)]
pub struct Turns {
    pub kind: Kind,
    /// Bare: a count of places.
    pub all: u64,
    pub first: Place,
    pub last: Place,
}

/// Where a thread stumbles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    At(Place),
    /// At the first place of that kind.
    First(Kind),
    /// At one place of so many, by chance. If it's of 1, at every place. The same seed gives the same places.
    Often {
        /// Bare: a count of places.
        one_in: u32,
        /// Bare: any number.
        seed: u64,
    },
}
impl Where {
    /// Two words of [`Stumbling`].
    ///
    /// Bare: this makes them.
    fn words(self, what: Stumble) -> (u32, u64) {
        match self {
            Where::At(Place(place)) => (0, place),
            Where::First(kind) => (1, kind.word(what)),
            Where::Often { one_in, seed } => (one_in.saturating_add(1), seed),
        }
    }
}

/// What a test and the kernel tell each other about it. In a build with planted mistakes, the loader has room for it.
#[repr(C)]
pub struct Stumbling {
    /// The [word](Stumble::word) of what happens, or 0.
    what: AtomicU32,
    /// The [`Where`], and `at` is about it.
    how: AtomicU32,
    at: AtomicU64,
    /// So many programs were launched since the machine began.
    launches: AtomicU32,
    /// So many threads were made since the last launch.
    threads: AtomicU32,
    /// `launches`, as it was when nothing was left of all these programs for the last time.
    quiet: AtomicU32,
    /// So many places had no room in `kinds`.
    lost: AtomicU32,
    /// How many places there were, of each sort.
    places: [AtomicU64; Stumble::ALL],
    noted: [AtomicU64; Noted::ALL],
    /// In no order. Each is as near as possible to where its word says.
    kinds: [Row; KINDS],
}
/// Far more than any program has.
const KINDS: usize = 1 << KIND_BITS;
const KIND_BITS: u32 = 11;
/// Makes neighbours far from each other. Any odd number without a pattern will do.
#[cfg(carrick_planted)]
const SPREADS: u64 = 0x9e37_79b9_7f4a_7c15;
#[repr(C)]
struct Row {
    /// The [`Kind`]'s word, or 0.
    kind: AtomicU64,
    all: AtomicU64,
    first: AtomicU64,
    last: AtomicU64,
}
const _: () = laid_out(size_of::<Row>() == 32 && PROTOCOL == 5);
const _: () = laid_out(size_of::<Stumbling>() == 80 + 32 * KINDS && PROTOCOL == 5);
// SAFETY: every field is an atomic, and nothing is between them.
unsafe impl Atomics for Stumbling {}

/// For the test.
impl Stumbling {
    /// From now on all counts begin at 0, and this happens there, if a program gets there. Nothing may run meanwhile.
    pub fn begin(&self, what: Option<(Stumble, Where)>) {
        let (word, (how, at)) = what.map_or((0, (0, 0)), |(what, place)| {
            (what.word(), place.words(what))
        });
        self.what.store(word, Relaxed);
        self.how.store(how, Relaxed);
        self.at.store(at, Relaxed);
        self.lost.store(0, Relaxed);
        for count in self.places.iter().chain(&self.noted) {
            count.store(0, Relaxed)
        }
        for Row {
            kind,
            all,
            first,
            last,
        } in &self.kinds
        {
            kind.store(0, Relaxed);
            all.store(0, Relaxed);
            first.store(u64::MAX, Relaxed);
            last.store(0, Relaxed)
        }
    }
    /// How many places a program had. The one after the last, if they are counted from 0.
    pub fn places(&self, what: Stumble) -> Place {
        let places = self.places.get(what as usize);
        Place(places.map_or(0, |n| n.load(Relaxed)))
    }
    /// All kinds of places that a program had, in no order. `None` if there were too many for the list.
    pub fn kinds(&self, what: Stumble) -> Option<impl Iterator<Item = Turns>> {
        let turns = move |row: &Row| {
            Some(Turns {
                kind: Kind::of(row.kind.load(Relaxed), what)?,
                all: row.all.load(Relaxed),
                first: Place(row.first.load(Relaxed)),
                last: Place(row.last.load(Relaxed)),
            })
        };
        (self.lost.load(Relaxed) == 0).then(|| self.kinds.iter().filter_map(turns))
    }
    /// Bare: how often that has happened.
    pub fn noted(&self, what: Noted) -> u64 {
        self.noted.get(what as usize).map_or(0, |n| n.load(Relaxed))
    }
    /// Is every program over that was ever launched, and all that belonged to it gone?
    ///
    /// Bare: how many there were.
    pub fn is_quiet_after(&self, launches: u32) -> bool {
        self.quiet.load(Acquire) == launches
    }
}
/// For the kernel.
impl Stumbling {
    /// Somebody has come to a place. Counts it, and says whether it happens here.
    #[cfg(carrick_planted)]
    fn stumbles(&self, what: Stumble, kind: Kind) -> bool {
        let places = self.places.get(what as usize);
        let place = places.map_or(0, |n| n.fetch_add(1, Relaxed));
        let word = kind.word(what);
        let turn = self.row(word).map(|row| {
            row.first.fetch_min(place, Relaxed);
            row.last.fetch_max(place, Relaxed);
            row.all.fetch_add(1, Relaxed)
        });
        if turn.is_none() {
            self.lost.fetch_add(1, Relaxed);
        }
        let at = self.at.load(Relaxed);
        self.what.load(Relaxed) == what.word()
            && match self.how.load(Relaxed) {
                0 => place == at,
                1 => word == at && turn == Some(0),
                more => {
                    let one_in = u64::from(more.saturating_sub(1));
                    ((place ^ at).wrapping_mul(SPREADS) >> 32).is_multiple_of(one_in)
                }
            }
    }
    /// The one of this kind, or a new one. `None` if all are taken.
    #[cfg(carrick_planted)]
    fn row(&self, kind: u64) -> Option<&Row> {
        const SHIFT: u32 = u64::BITS - KIND_BITS;
        let from = kind.wrapping_mul(SPREADS) >> SHIFT;
        let (before, after) = self.kinds.split_at_checked(usize::try_from(from).ok()?)?;
        after.iter().chain(before).find(|row| {
            let old = row.kind.compare_exchange(0, kind, Relaxed, Relaxed);
            old.unwrap_or_else(|old| old) == kind || old == Ok(0)
        })
    }
    #[cfg(carrick_planted)]
    fn note(&self, what: Noted) {
        if let Some(n) = self.noted.get(what as usize) {
            n.fetch_add(1, Relaxed);
        }
    }
    /// The control thread has been told to launch a program.
    pub fn launches(&self) {
        self.launches.fetch_add(1, Relaxed);
        self.threads.store(0, Relaxed)
    }
    /// Every CPU is idle, and nothing is left of any program.
    pub fn is_quiet(&self) {
        self.quiet.store(self.launches.load(Relaxed), Release)
    }
}

#[cfg(not(carrick_planted))]
mod build {
    use super::{Doing, Noted, Stumble, Stumbling};

    /// What a thread is about. Nobody asks in this build.
    pub struct Errand;
    impl Errand {
        #[expect(clippy::new_without_default, reason = "each is of one thread")]
        pub const fn new() -> Errand {
            Errand
        }
        pub const fn is(&self, _: Doing) {}
        /// Nothing ever happens in this build.
        pub const fn stumbles(&self, _: Stumble) -> bool {
            false
        }
    }
    /// Nobody asks in this build.
    pub const fn note(_: Noted) {}
    /// There is none in this build.
    pub const fn stumbling() -> Option<&'static Stumbling> {
        None
    }
}
#[cfg(carrick_planted)]
mod build {
    use super::{Doing, Kind, Noted, Stumble, Stumbling};
    use crate::wrong;
    use core::{
        ptr,
        sync::atomic::{
            AtomicPtr, AtomicU32,
            Ordering::{Acquire, Relaxed, Release},
        },
    };

    /// Null until the kernel has found it, and for ever in a process of the host.
    static HERE: AtomicPtr<Stumbling> = AtomicPtr::new(ptr::null_mut());

    /// What a thread is about, and how far that has come. Only the thread itself uses it.
    pub struct Errand {
        who: u32,
        /// The [word](Doing::word).
        doing: AtomicU32,
        /// So many places it has come to since, of each sort.
        steps: [AtomicU32; Stumble::ALL],
    }
    impl Errand {
        /// For a new thread, which begins.
        #[expect(clippy::new_without_default, reason = "each is of one thread")]
        pub fn new() -> Errand {
            let before = stumbling().map_or(0, |here| here.threads.fetch_add(1, Relaxed));
            Errand {
                who: before.saturating_add(1),
                doing: AtomicU32::new(Doing::Begins.word()),
                steps: [const { AtomicU32::new(0) }; Stumble::ALL],
            }
        }
        /// It's about something new.
        pub fn is(&self, doing: Doing) {
            self.doing.store(doing.word(), Relaxed);
            for steps in &self.steps {
                steps.store(0, Relaxed)
            }
        }
        /// Does this happen here? Goes where it can: each call is one place, and counts.
        pub fn stumbles(&self, what: Stumble) -> bool {
            let Some(here) = stumbling() else {
                return false;
            };
            let doing = Doing::of(self.doing.load(Relaxed));
            let steps = self.steps.get(what as usize);
            let kind = Kind {
                who: if doing == Doing::Command { 0 } else { self.who },
                doing,
                step: steps.map_or(0, |n| n.fetch_add(1, Relaxed)),
            };
            !wrong!(StumblesNowhere) && here.stumbles(what, kind)
        }
    }
    /// This has happened.
    pub fn note(what: Noted) {
        if let Some(here) = stumbling() {
            here.note(what)
        }
    }
    /// What the kernel has found.
    pub fn stumbling() -> Option<&'static Stumbling> {
        // SAFETY: only `stumble_by` writes it, and that has a reference which is good for ever.
        unsafe { HERE.load(Acquire).as_ref() }
    }
    /// Once, before the first program.
    pub fn stumble_by(here: &'static Stumbling) {
        HERE.store(ptr::from_ref(here).cast_mut(), Release)
    }
}
pub use build::*;
