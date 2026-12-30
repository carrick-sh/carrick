//! What hardly ever happens, on purpose, at one place after another: there is no memory, or a wait takes a while.
//!
//! A program that has a machine to itself hardly ever meets either, so nobody would ever try what the kernel does then. A
//! test has it happen: it launches a program again and again, and each time at another place.
//!
//! Each [`Place`] has a name, and no number: who comes there, with which of its [errands](Errand), and how far that had
//! come. A thread's own errands come one after another, so a name means the same in each run, whatever the other CPUs and
//! the host do meanwhile. A long program has hundreds of thousands of places, and many are alike. So each also has a
//! [`Kind`]. The kernel makes a list of both, and nobody has to think of one.
//!
//! The kernel also says what came of it: [`Note`].
//!
//! Like the planted mistakes, this is only in a build with `--cfg carrick_planted`. In every other one an [`Errand`] is
//! empty and stumbles nowhere, and the loader keeps no room for [`Stumbling`].
use crate::{Atomics, PROTOCOL, laid_out, low_half};
#[cfg(carrick_planted)]
use core::num::NonZeroU64;
use core::{
    fmt,
    num::NonZeroU32,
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
    /// It has happened to this thread, here.
    Stumbled = 0,
    /// This thread's program needed a page of its own, and there was no memory for it. No call can answer that.
    NoPage,
    /// This thread's process was ended because there was no memory.
    Ended,
    /// This thread's process was to be ended because there was no memory for what the thread wanted, and somebody else had ended it
    /// before. Or its call was to say that there is none, and never answers, for the same reason.
    EndedBefore,
    /// This thread's call has answered that there is no memory, and that was so. A call may say ENOMEM about something else,
    /// and that is no note.
    Refused,
    /// There was no memory for something that this thread's call wanted, and it has answered something else. It did a part of
    /// its work, or it didn't need the memory after all.
    Answered,
    /// There was no memory for a handler's frame, or to read one back. That has ended this thread's process with SIGSEGV.
    NoFrame,
    /// This thread has queued for what was there. That is only counted, and never a [`Note`].
    Queued,
}
impl Noted {
    pub const ALL: usize = Noted::Queued as usize + 1;
    /// Bare: a part of a [`Note`]'s word.
    fn of(word: u32) -> Option<Noted> {
        let all = [
            Noted::Stumbled,
            Noted::NoPage,
            Noted::Ended,
            Noted::EndedBefore,
            Noted::Refused,
            Noted::Answered,
            Noted::NoFrame,
        ];
        all.into_iter().find(|noted| noted.word() == word)
    }
    /// Bare: a part of a [`Note`]'s word, and never 0.
    const fn word(self) -> u32 {
        match self {
            Noted::Stumbled => 1,
            Noted::NoPage => 2,
            Noted::Ended => 3,
            Noted::Refused => 4,
            Noted::Answered => 5,
            Noted::Queued => 6,
            Noted::EndedBefore => 7,
            Noted::NoFrame => 8,
        }
    }
}
/// What the kernel does for one page that a program needs. Whoever has two new pages in one errand, such as a handler's frame that lies
/// over the edge between them, does all of that twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForAPage {
    /// From here on, whatever is taken is for this page.
    Begins,
    /// A frame that was taken for it goes back.
    AFrameIsUnused,
    /// The page is there or not, and nothing is left that was taken for it.
    Ends,
}
/// What had come for the page that was missing, and only for that one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Missing {
    /// Bare: a count of things, whatever their kind, before the one that wasn't there.
    pub came: u32,
    /// Bare: a count of frames that went back.
    pub unused: u32,
}
impl Missing {
    /// Bare: a word of [`Stumbling`]. 0 is none.
    #[cfg(carrick_planted)]
    const fn word(self) -> u64 {
        1 << 63 | (self.came as u64) << 32 | self.unused as u64
    }
    fn of(word: u64) -> Option<Missing> {
        let [came, unused] = [word << 1 >> 33, word].map(low_half);
        (word != 0).then_some(Missing { came, unused })
    }
}
/// Whose thread that is. If its process ends, then a launch ends with the program, and goes on without a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// The program's that was launched. Its first thread is 1, and another one of it can have any number.
    TheProgram,
    /// Another process's.
    AChild,
}
/// Something that the kernel has noted, and about whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub what: Noted,
    /// Bare: a count of threads, as in a [`Place`].
    pub who: u32,
    pub whose: Whose,
    /// What that thread was about. It needn't be what it was ended for.
    pub doing: Doing,
}
impl Note {
    /// Above the 20 bits of `who`.
    ///
    /// Bare: a bit in a word of [`Stumbling`].
    const A_CHILDS: u64 = 1 << 52;
    /// Never 0.
    ///
    /// Bare: a word of [`Stumbling`], and this makes it.
    #[cfg(carrick_planted)]
    fn word(self) -> u64 {
        let who = u64::from(self.who.min(Place::MOST));
        let whose = match self.whose {
            Whose::TheProgram => 0,
            Whose::AChild => Note::A_CHILDS,
        };
        (u64::from(self.what.word()) << 56) | whose | (who << 32) | u64::from(self.doing.word())
    }
    /// Bare: a word of [`Stumbling`].
    fn of(word: u64) -> Option<Note> {
        Some(Note {
            what: Noted::of(low_half(word >> 56))?,
            who: low_half(word >> 32) & Place::MOST,
            whose: if word & Note::A_CHILDS == 0 {
                Whose::TheProgram
            } else {
                Whose::AChild
            },
            doing: Doing::of(low_half(word)),
        })
    }
}
impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Note {
            what,
            who,
            whose,
            doing,
        } = self;
        let whose = match whose {
            Whose::TheProgram => "",
            Whose::AChild => " of a child",
        };
        write!(f, "{what:?} (thread {who}{whose}, {doing:?})")
    }
}

/// Where a [`Stumble`] can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    /// The so many-eth thread since the launch. The control thread is 0.
    ///
    /// Bare: a count of threads.
    pub who: u32,
    /// The so many-eth thing that this thread is about, since it began. A launch is always 0.
    ///
    /// Bare: a count of errands.
    pub errand: u32,
    /// So many places of this sort came before, since it's about that.
    ///
    /// Bare: a count of places.
    pub step: u32,
}
impl Place {
    /// Bare: more threads than any program has.
    const MOST: u32 = (1 << 20) - 1;
    /// Bare: more places than any errand has.
    const FAR: u32 = (1 << 12) - 1;
    /// Bare: a word of [`Stumbling`], and this makes it.
    fn word(self) -> u64 {
        let who = u64::from(self.who.min(Self::MOST));
        let step = u64::from(self.step.min(Self::FAR));
        (who << 44) | (step << 32) | u64::from(self.errand)
    }
    /// Bare: a word of [`Stumbling`].
    fn of(word: u64) -> Place {
        Place {
            who: low_half(word >> 44) & Self::MOST,
            errand: low_half(word),
            step: low_half(word >> 32) & Self::FAR,
        }
    }
}
impl Place {
    /// Is it on the way to a program that will run? Each launch gets there.
    pub const fn is_of_a_launch(self) -> bool {
        self.who <= 1 && self.errand == 0
    }
}
impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Place { who, errand, step } = self;
        write!(f, "thread {who}, errand {errand}, step {step}")
    }
}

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
    #[cfg(carrick_planted)]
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
/// Places that are alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// As in a [`Place`], but [`LATE`](Kind::LATE) is every one from there on.
    ///
    /// Bare: a count of threads.
    pub who: u32,
    pub doing: Doing,
    /// As in a [`Place`], but [`FAR`](Kind::FAR) is every one from there on.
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
    #[cfg(carrick_planted)]
    fn word(self) -> u64 {
        let who = u64::from(self.who.min(Self::LATE));
        let step = u64::from(self.step.min(Self::FAR));
        (1 << 48) | (who << 40) | (step << 32) | u64::from(self.doing.word())
    }
    /// Bare: a word of [`Stumbling`].
    fn of(word: u64) -> Option<Kind> {
        let part = |from: u32| low_half(word >> from) & 0xff;
        (word != 0).then(|| Kind {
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
    /// The first of them.
    pub first: Place,
    /// Any of them, by chance.
    pub any: Place,
}

/// Where a thread stumbles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spots {
    /// Nowhere. The test only looks where it could be. The same seed gives the same [`Turns::any`].
    Nowhere {
        /// Bare: any number.
        seed: u64,
    },
    /// There, once.
    At(Place),
    /// There, once, and its thread goes on only once somebody else has ended its process. It does so in a page fault
    /// without memory, in the middle of a fork without memory, and before a wait. Another call without memory doesn't stay.
    Late(Place),
    /// There, and at every place that anybody comes to after that.
    From(Place),
    /// At one place of so many, by chance. If it's of 1, at every place. The same seed gives the same places.
    ///
    /// There is no one place of none:
    /// ```compile_fail,E0308
    /// let _ = carrick_wire::Spots::Often { one_in: 0, seed: 0 };
    /// ```
    Often {
        /// Bare: a count of places.
        one_in: NonZeroU32,
        /// Bare: any number.
        seed: u64,
    },
}
impl Spots {
    /// Bare: a word of [`Stumbling`], for each of these. All that are above them say one place of how many: [`often`](Spots::often).
    const NOWHERE: u32 = 0;
    /// Bare: as above.
    const AT: u32 = 1;
    /// Bare: as above.
    const FROM: u32 = 2;
    /// Bare: as above.
    const LATE: u32 = 3;
    /// Two words of [`Stumbling`].
    ///
    /// Bare: this makes them.
    fn words(self) -> (u32, u64) {
        match self {
            Spots::Nowhere { seed } => (Self::NOWHERE, seed),
            Spots::At(place) => (Self::AT, place.word()),
            Spots::Late(place) => (Self::LATE, place.word()),
            Spots::From(place) => (Self::FROM, place.word()),
            Spots::Often { one_in, seed } => (Self::often(one_in), seed),
        }
    }
    /// Bare: a word of [`Stumbling`], and this makes it.
    fn often(one_in: NonZeroU32) -> u32 {
        let from = if crate::wrong!(OftenIsLate) {
            Self::FROM
        } else {
            Self::LATE
        };
        from.saturating_add(one_in.get())
    }
    /// The other way. `None` if the word says something else.
    ///
    /// Bare: a word of [`Stumbling`].
    #[cfg(carrick_planted)]
    fn one_in(word: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(word.checked_sub(Self::LATE)?)
    }
}

/// What a test and the kernel tell each other about it. In a build with planted mistakes, the loader has room for it.
///
/// It is about one [`Stumble`] at a time, and nobody counts the places of the other.
#[repr(C)]
pub struct Stumbling {
    /// The [word](Stumble::word) of what this is about.
    what: AtomicU32,
    /// The [`Spots`], and `at` is about it.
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
    /// How many places there were.
    places: AtomicU64,
    /// How many [`Note`]s there were.
    notes: AtomicU64,
    /// How often a thread has come to the [`Place`] in `at`, until it happened there. `list` can't say so: it ends at some point.
    there: AtomicU64,
    /// How deep any thread has ever gone on its stack, as it was when `quiet` was written.
    deepest: AtomicU64,
    /// 1 if no time slice ends: [`Stumbling::no_slice_ends`].
    endless: AtomicU64,
    /// The [`Missing`] one's word.
    missing: AtomicU64,
    noted: [AtomicU64; Noted::ALL],
    /// The first of these.
    log: [AtomicU64; LOG],
    /// The first of these places, as they came.
    list: [AtomicU64; Stumbling::LIST],
    /// In no order. Each is as near as possible to where its word says.
    kinds: [Row; KINDS],
}
/// More than ever come of one stumble.
const LOG: usize = 64;
/// Stands in the list for a place that has no name after all. No place has this word, because no thread has so many errands.
const TAKEN_BACK: u64 = u64::MAX;
/// Far more than any program has.
const KINDS: usize = 1 << KIND_BITS;
const KIND_BITS: u32 = 11;
/// Makes neighbours far from each other. Any odd number without a pattern will do.
#[cfg(carrick_planted)]
const SPREADS: u64 = 0x9e37_79b9_7f4a_7c15;
/// One of so many, and the same one for the same numbers.
///
/// Bare: any numbers.
#[cfg(carrick_planted)]
fn is_one_of(all: NonZeroU64, number: u64, seed: u64) -> bool {
    let mixed = (number ^ seed).wrapping_mul(SPREADS);
    let mixed = (mixed ^ (mixed >> 29)).wrapping_mul(SPREADS);
    (mixed >> 32).is_multiple_of(all.get())
}
#[repr(C)]
struct Row {
    /// The [`Kind`]'s word, or 0.
    kind: AtomicU64,
    all: AtomicU64,
    /// Two [`Place`]s' words.
    first: AtomicU64,
    any: AtomicU64,
}
impl Row {
    /// The other place that it names stands for both then. If there is none, the next one that comes is its first.
    ///
    /// Bare: a [`Place`]'s word.
    #[cfg(carrick_planted)]
    fn takes_back(&self, word: u64) {
        let (first, any) = (self.first.load(Relaxed), self.any.load(Relaxed));
        match (first == word, any == word) {
            (true, true) => return self.all.store(0, Relaxed),
            (true, false) => self.first.store(any, Relaxed),
            (false, true) if crate::wrong!(AnyMayBeTakenBack) => {}
            (false, true) => self.any.store(first, Relaxed),
            (false, false) => {}
        }
        self.all.fetch_sub(1, Relaxed);
    }
}
const _: () = laid_out(size_of::<Row>() == 32 && PROTOCOL == 14);
const _: () = laid_out(
    size_of::<Stumbling>() == 144 + 8 * (LOG + Stumbling::LIST) + 32 * KINDS && PROTOCOL == 14,
);
// SAFETY: every field is an atomic, and nothing is between them.
unsafe impl Atomics for Stumbling {}

/// For the test.
impl Stumbling {
    /// How many places there are with their names, in the order in which they came. More than any case has that the night tries in
    /// parts: `descriptors_beside` had 9,459 once.
    ///
    /// Bare: a count of places.
    pub const LIST: usize = 1 << 14;
    /// From now on this is about `what`, all counts begin at 0, and it happens there, if a program gets there. Nothing may
    /// run meanwhile.
    pub fn begin(&self, what: Stumble, place: Spots) {
        let (how, at) = place.words();
        self.what.store(what.word(), Relaxed);
        self.how.store(how, Relaxed);
        self.at.store(at, Relaxed);
        self.lost.store(0, Relaxed);
        let counts = [&self.places, &self.notes, &self.there, &self.missing].into_iter();
        let counts = counts.chain(&self.noted);
        for word in counts.chain(&self.log).chain(&self.list) {
            word.store(0, Relaxed)
        }
        for row in &self.kinds {
            row.kind.store(0, Relaxed);
            row.all.store(0, Relaxed)
        }
    }
    /// From now on a thread keeps its CPU until it waits, ends, gives up its turn or may no longer run there. So with one CPU a program always
    /// runs the same way, however long it takes and whatever the host interrupts. Whoever waits for another in its own code, without a call,
    /// waits for ever then. A command of the host waits too, until the thread that runs does.
    pub fn no_slice_ends(&self) {
        self.endless.store(1, Relaxed)
    }
    /// Bare: how many places a program had.
    pub fn places(&self) -> u64 {
        self.places.load(Relaxed)
    }
    /// Has any thread come to the one place that this is about? With [`Spots::Nowhere`] and [`Spots::Often`] there is none.
    pub fn got_there(&self) -> bool {
        self.there.load(Relaxed) > 0
    }
    /// All places that a program had, in the order in which it came there. `None` if they are more than
    /// [`LIST`](Stumbling::LIST). Those of a refusal that [was no errand](Errand::was_none) aren't in it.
    pub fn list(&self) -> Option<impl Iterator<Item = Place>> {
        let all = usize::try_from(self.places()).ok()?;
        let these = self.list.get(..all)?;
        let words = these.iter().map(|word| word.load(Relaxed));
        Some(words.filter(|word| *word != TAKEN_BACK).map(Place::of))
    }
    /// All kinds of places that a program had, in no order. `None` if there were too many.
    pub fn kinds(&self) -> Option<impl Iterator<Item = Turns>> {
        let turns = |row: &Row| {
            let all = row.all.load(Relaxed);
            // All of this kind were taken back.
            if all == 0 {
                return None;
            }
            Some(Turns {
                kind: Kind::of(row.kind.load(Relaxed))?,
                all,
                first: Place::of(row.first.load(Relaxed)),
                any: Place::of(row.any.load(Relaxed)),
            })
        };
        (self.lost.load(Relaxed) == 0).then(|| self.kinds.iter().filter_map(turns))
    }
    /// Bare: how often that has happened.
    pub fn noted(&self, what: Noted) -> u64 {
        self.noted.get(what as usize).map_or(0, |n| n.load(Relaxed))
    }
    /// What had come for the page that was missing, if one was.
    pub fn missing(&self) -> Option<Missing> {
        Missing::of(self.missing.load(Relaxed))
    }
    /// What has happened, one after another. Only the first few dozen.
    pub fn notes(&self) -> impl Iterator<Item = Note> {
        let words = self.log.iter().map(|word| word.load(Acquire));
        words.map_while(Note::of)
    }
    /// Is every program over that was ever launched, and all that belonged to it gone?
    ///
    /// Bare: how many there were.
    pub fn is_quiet_after(&self, launches: u32) -> bool {
        self.quiet.load(Acquire) == launches
    }
    /// How deep any thread of the machine has ever gone on its stack, as the kernel saw it when all was quiet.
    ///
    /// Bare: a count of bytes.
    pub fn deepest(&self) -> u64 {
        self.deepest.load(Relaxed)
    }
}
/// For the kernel.
impl Stumbling {
    /// Whether a thread that others wait for has to give way to them at some time: [`Stumbling::no_slice_ends`].
    pub fn slices_end(&self) -> bool {
        self.endless.load(Relaxed) == 0 || crate::wrong!(ATestCantStopSlices)
    }
    /// Somebody has come to a place. Notes that, and says whether it happens here.
    #[cfg(carrick_planted)]
    fn stumbles(&self, place: Place, kind: Kind) -> bool {
        let (word, at) = (place.word(), self.at.load(Relaxed));
        let before = self.places.fetch_add(1, Relaxed);
        if let Some(mine) = usize::try_from(before).ok().and_then(|n| self.list.get(n)) {
            mine.store(word, Relaxed)
        }
        if let Some(row) = self.row(kind.word()) {
            let turn = row.all.fetch_add(1, Relaxed);
            if turn == 0 {
                row.first.store(word, Relaxed)
            }
            // So each has the same chance to stay.
            if is_one_of(NonZeroU64::MIN.saturating_add(turn), word, at) {
                row.any.store(word, Relaxed)
            }
        } else {
            self.lost.fetch_add(1, Relaxed);
        }
        let how = self.how.load(Relaxed);
        if word == at && matches!(how, Spots::AT | Spots::LATE | Spots::FROM) {
            self.there.fetch_add(1, Relaxed);
        }
        match how {
            Spots::NOWHERE => false,
            // The control thread comes there again, for its next command.
            Spots::AT => {
                let its =
                    word == at && (place.is_of_a_launch() || !crate::wrong!(OnlyLaunchesStumble));
                its && self.now_it_is(Spots::AT, Spots::NOWHERE)
            }
            // The control thread comes to a place twice, and so does a thread whose CPU was refused by an old entry: its next errand has that
            // name again. But whoever is late waits for its end, and has no next errand.
            Spots::LATE => word == at,
            Spots::FROM => word == at && self.now_it_is(Spots::FROM, Spots::often(NonZeroU32::MIN)),
            often => Spots::one_in(often).is_some_and(|all| is_one_of(all.into(), word, at)),
        }
    }
    /// These places have no name after all: the next errand gets it. So nobody is sent there. They are the last ones of their thread, and
    /// others may have come to some since.
    #[cfg(carrick_planted)]
    fn takes_back(&self, places: impl Iterator<Item = (Place, Kind)>) {
        let all = usize::try_from(self.places()).unwrap_or(usize::MAX);
        let list = self.list.get(..all).unwrap_or(&self.list);
        for (place, kind) in places {
            let word = place.word();
            if let Some(its) = list.iter().rev().find(|its| its.load(Relaxed) == word) {
                its.store(TAKEN_BACK, Relaxed)
            }
            if let Some(row) = self.row(kind.word())
                && !crate::wrong!(AKindKeepsWhatIsTakenBack)
            {
                row.takes_back(word)
            }
        }
    }
    /// False if it was another CPU.
    ///
    /// Bare: two [words](Spots::words).
    #[cfg(carrick_planted)]
    fn now_it_is(&self, was: u32, is: u32) -> bool {
        let done = self.how.compare_exchange(was, is, Relaxed, Relaxed);
        done.is_ok()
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
    fn note(&self, note: Note) {
        if let Some(n) = self.noted.get(note.what as usize) {
            n.fetch_add(1, Relaxed);
        }
        if note.what == Noted::Queued {
            return;
        }
        let before = self.notes.fetch_add(1, Relaxed);
        if let Some(mine) = usize::try_from(before).ok().and_then(|n| self.log.get(n)) {
            mine.store(note.word(), Release)
        }
    }
    /// The control thread has been told to launch a program.
    pub fn launches(&self) {
        self.launches.fetch_add(1, Relaxed);
        if !crate::wrong!(NamesOfTheFirstLaunch) {
            self.threads.store(0, Relaxed)
        }
    }
    /// Every CPU is idle, and nothing is left of any program.
    ///
    /// Bare: `deepest` is a count of bytes.
    pub fn is_quiet(&self, deepest: usize) {
        self.deepest.store(deepest as u64, Relaxed);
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
        pub const fn is_beside(&self, _: &Errand) {}
        pub const fn was_none(&self) {}
        /// Nothing ever happens in this build.
        pub const fn stumbles(&self, _: Stumble) -> bool {
            false
        }
        pub const fn note(&self, _: Noted) {}
        /// Nobody waits for that in this build.
        pub const fn is_late(&self, _: Stumble) -> bool {
            false
        }
    }
    /// There is none in this build.
    pub const fn stumbling() -> Option<&'static Stumbling> {
        None
    }
    /// Never in this build.
    pub const fn memory_may_run_out() -> bool {
        false
    }
}
#[cfg(carrick_planted)]
mod build {
    use super::{
        Doing, ForAPage, Kind, Missing, Note, Noted, Place, Spots, Stumble, Stumbling, Whose,
    };
    use crate::wrong;
    use core::{
        ptr,
        sync::atomic::{
            AtomicBool, AtomicPtr, AtomicU32,
            Ordering::{Acquire, Relaxed, Release},
        },
    };

    /// Null until the kernel has found it, and for ever in a process of the host.
    static HERE: AtomicPtr<Stumbling> = AtomicPtr::new(ptr::null_mut());

    /// What a thread is about, and how far that has come. Only the thread itself uses it.
    pub struct Errand {
        who: u32,
        /// Its process is not the program that was launched.
        is_a_childs: AtomicBool,
        /// The [word](Doing::word).
        doing: AtomicU32,
        /// So many it had before this one.
        before: AtomicU32,
        /// So many places it has come to since, of each sort.
        steps: [AtomicU32; Stumble::ALL],
        /// `doing` and `steps`, as they were when the last errand ended.
        last: (AtomicU32, [AtomicU32; Stumble::ALL]),
        /// There was no memory for something since.
        lacked: AtomicBool,
        /// And what came of that is noted.
        told: AtomicBool,
        /// So many places it had come to when the page began that it needs now, of those where memory may be missing.
        page_began: AtomicU32,
        /// So many frames that were taken for this page have gone back.
        page_unused: AtomicU32,
        /// One more than what had come for this page before something was missing, or 0.
        page_lacks: AtomicU32,
    }
    impl Errand {
        /// For a new thread, which begins. The launch makes the first one, and each other one is a child's, unless somebody says that it
        /// [is beside](Errand::is_beside) another one.
        #[expect(clippy::new_without_default, reason = "each is of one thread")]
        pub fn new() -> Errand {
            let before = stumbling().map_or(0, |here| here.threads.fetch_add(1, Relaxed));
            Errand {
                who: before.saturating_add(1),
                is_a_childs: AtomicBool::new(before != 0),
                doing: AtomicU32::new(Doing::Begins.word()),
                before: AtomicU32::new(0),
                steps: [const { AtomicU32::new(0) }; Stumble::ALL],
                last: (
                    AtomicU32::new(Doing::Begins.word()),
                    [const { AtomicU32::new(0) }; Stumble::ALL],
                ),
                lacked: AtomicBool::new(false),
                told: AtomicBool::new(false),
                page_began: AtomicU32::new(0),
                page_unused: AtomicU32::new(0),
                page_lacks: AtomicU32::new(0),
            }
        }
        /// Before it runs: it's in the same process as this one.
        pub fn is_beside(&self, other: &Errand) {
            let is_a_childs = other.is_a_childs.load(Relaxed);
            self.is_a_childs.store(is_a_childs, Relaxed)
        }
        /// It's about something new.
        pub fn is(&self, doing: Doing) {
            // Every launch is the control thread's first errand, so they all have the same names.
            if doing != Doing::Command {
                self.before.fetch_add(1, Relaxed);
            }
            let (last, its_steps) = &self.last;
            last.store(self.doing.swap(doing.word(), Relaxed), Relaxed);
            self.lacked.store(false, Relaxed);
            self.page_began.store(0, Relaxed);
            for (steps, last) in self.steps.iter().zip(its_steps) {
                last.store(steps.swap(0, Relaxed), Relaxed)
            }
        }
        /// What it's about was no errand: its CPU has refused something that was allowed already. Whether a CPU does so is up to that CPU, so
        /// it may not move the names of all that comes later (#5482). The errand before it goes on, and the next one gets this one's name.
        ///
        /// Whoever wants a place of that name finds the first that has it. If the refusal has one like that, it happens there.
        pub fn was_none(&self) {
            let doing = Doing::of(self.doing.load(Relaxed));
            let (who, errand) = (self.who(doing), self.before.load(Relaxed));
            if let Some(here) = stumbling()
                && !wrong!(ARefusalsPlacesStay)
            {
                let steps = self.steps.iter().map(|steps| steps.load(Relaxed)).max();
                let places = (0..steps.unwrap_or(0))
                    .map(|step| (Place { who, errand, step }, Kind { who, doing, step }));
                here.takes_back(places)
            }
            self.before.store(errand.saturating_sub(1), Relaxed);
            let (last, its_steps) = &self.last;
            self.doing.store(last.load(Relaxed), Relaxed);
            if wrong!(ARefusalResetsTheSteps) {
                return;
            }
            for (steps, last) in self.steps.iter().zip(its_steps) {
                steps.store(last.load(Relaxed), Relaxed)
            }
        }
        /// The control thread was made before any program, and has no turn among theirs.
        fn who(&self, doing: Doing) -> u32 {
            if doing == Doing::Command { 0 } else { self.who }
        }
        /// Does this happen here? Goes where it can: each call is one place, and counts.
        pub fn stumbles(&self, what: Stumble) -> bool {
            let Some(here) = stumbling() else {
                return false;
            };
            if wrong!(StumblesNowhere) || here.what.load(Relaxed) != what.word() {
                return false;
            }
            let doing = Doing::of(self.doing.load(Relaxed));
            let who = self.who(doing);
            let steps = self.steps.get(what as usize);
            let step = steps.map_or(0, |n| n.fetch_add(1, Relaxed));
            let errand = self.before.load(Relaxed);
            let stumbles = here.stumbles(Place { who, errand, step }, Kind { who, doing, step });
            if stumbles && what == Stumble::NoMemory {
                let came = step.saturating_sub(self.page_began.load(Relaxed));
                self.page_lacks.store(came.saturating_add(1), Relaxed)
            }
            if stumbles {
                self.lacked.store(what == Stumble::NoMemory, Relaxed);
                self.told.store(false, Relaxed);
                self.note(Noted::Stumbled)
            }
            stumbles
        }
        /// This has just happened to its thread, which is to stay there until somebody else has ended its process:
        /// [`Spots::Late`].
        pub fn is_late(&self, what: Stumble) -> bool {
            let is_late = |here: &Stumbling| {
                here.how.load(Relaxed) == Spots::LATE && here.what.load(Relaxed) == what.word()
            };
            let has_happened = what == Stumble::WaitOnce || self.lacked.load(Relaxed);
            has_happened && stumbling().is_some_and(is_late)
        }
        /// Its thread is about one page.
        pub fn for_a_page(&self, what: ForAPage) {
            match what {
                ForAPage::Begins => {
                    let [steps, _] = &self.steps;
                    if !wrong!(APageBeginsWithItsErrand) {
                        self.page_began.store(steps.load(Relaxed), Relaxed)
                    }
                    if !wrong!(UnusedCountsForTheNextPage) {
                        self.page_unused.store(0, Relaxed)
                    }
                    self.page_lacks.store(0, Relaxed)
                }
                ForAPage::AFrameIsUnused => {
                    self.page_unused.fetch_add(1, Relaxed);
                }
                ForAPage::Ends => {
                    let lacks = self.page_lacks.swap(0, Relaxed);
                    if let (Some(came), Some(here)) = (lacks.checked_sub(1), stumbling()) {
                        let unused = self.page_unused.load(Relaxed);
                        here.missing.store(Missing { came, unused }.word(), Relaxed)
                    }
                }
            }
        }
        /// This has happened to its thread.
        pub fn note(&self, what: Noted) {
            // These are only about what it lacks, and not about anything that comes later.
            let is_about_it = matches!(what, Noted::EndedBefore | Noted::Refused | Noted::Answered);
            if is_about_it && !self.lacked.load(Relaxed) {
                return;
            }
            // A thread that has ended its process for want of memory leaves its call without an answer too.
            let is_told = self.told.load(Relaxed);
            if what == Noted::EndedBefore && is_told && !wrong!(OneEndIsNotedTwice) {
                return;
            }
            let is_an_outcome = !matches!(what, Noted::Stumbled | Noted::NoPage | Noted::Queued);
            self.told.store(is_told || is_an_outcome, Relaxed);
            if let Some(here) = stumbling() {
                let doing = Doing::of(self.doing.load(Relaxed));
                let whose = if self.is_a_childs.load(Relaxed) {
                    Whose::AChild
                } else {
                    Whose::TheProgram
                };
                here.note(Note {
                    what,
                    who: self.who(doing),
                    whose,
                    doing,
                })
            }
        }
    }
    /// What the kernel has found.
    pub fn stumbling() -> Option<&'static Stumbling> {
        // SAFETY: only `stumble_by` writes it, and that has a reference which is good for ever.
        unsafe { HERE.load(Acquire).as_ref() }
    }
    /// Whether this machine is there to run out of memory.
    pub fn memory_may_run_out() -> bool {
        stumbling().is_some_and(|here| here.what.load(Relaxed) == Stumble::NoMemory.word())
    }
    /// Once, before the first program.
    pub fn stumble_by(here: &'static Stumbling) {
        HERE.store(ptr::from_ref(here).cast_mut(), Release)
    }
}
pub use build::*;
