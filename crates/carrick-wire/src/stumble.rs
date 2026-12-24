//! "There is no memory" on purpose, at one place after another.
//!
//! A program that has a machine to itself hardly ever meets that, so nobody would ever try what the kernel does then. A
//! test has it happen: it launches a program again and again, and each time at the next place.
//!
//! Like the planted mistakes, this is only in a build with `--cfg carrick_planted`. In every other one
//! [`stumbles`] is `false`, [`note`] does nothing, and the loader keeps no room for [`Stumbling`].
use crate::{Atomics, PROTOCOL, laid_out};
use core::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

/// What can happen at many places of the kernel, and hardly ever does.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stumble {
    /// There is no memory for one thing that somebody wants. The next one gets it again.
    NoMemory = 0,
}
impl Stumble {
    pub const ALL: usize = Stumble::NoMemory as usize + 1;
    /// 0 is none.
    ///
    /// Bare: a word of [`Stumbling`], and this makes it.
    const fn word(self) -> u32 {
        match self {
            Stumble::NoMemory => 1,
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
}
impl Noted {
    pub const ALL: usize = Noted::Refused as usize + 1;
}

/// The so many-eth place of its kind since the test [began](Stumbling::begin). The first is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place(
    /// Bare: a count of places.
    pub u64,
);

/// What a test and the kernel tell each other about it. In a build with planted mistakes, the loader has room for it.
#[repr(C)]
pub struct Stumbling {
    /// The [word](Stumble::word) of what happens, or 0.
    what: AtomicU32,
    /// So many programs were launched since the machine began.
    launches: AtomicU32,
    /// The [`Place`].
    at: AtomicU64,
    /// How many places there were, of each kind.
    places: [AtomicU64; Stumble::ALL],
    noted: [AtomicU64; Noted::ALL],
    /// `launches`, as it was when nothing was left of all these programs for the last time.
    quiet: AtomicU32,
    _pad: AtomicU32,
}
const _: () = laid_out(size_of::<Stumbling>() == 56 && PROTOCOL == 5);
// SAFETY: every field is an atomic, and nothing is between them.
unsafe impl Atomics for Stumbling {}

/// For the test.
impl Stumbling {
    /// From now on all counts begin at 0, and this happens at that place, if a program gets there. Nothing may run
    /// meanwhile.
    pub fn begin(&self, what: Option<(Stumble, Place)>) {
        let (what, at) = what.map_or((0, 0), |(what, Place(at))| (what.word(), at));
        self.what.store(what, Relaxed);
        self.at.store(at, Relaxed);
        for count in self.places.iter().chain(&self.noted) {
            count.store(0, Relaxed)
        }
    }
    /// How many places a program had. The one after the last, if they are counted from 0.
    pub fn places(&self, what: Stumble) -> Place {
        let places = self.places.get(what as usize);
        Place(places.map_or(0, |n| n.load(Relaxed)))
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
    #[cfg(carrick_planted)]
    fn stumbles(&self, what: Stumble) -> bool {
        let places = self.places.get(what as usize);
        let place = places.map(|n| n.fetch_add(1, Relaxed));
        self.what.load(Relaxed) == what.word() && place == Some(self.at.load(Relaxed))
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
    }
    /// Every CPU is idle, and nothing is left of any program.
    pub fn is_quiet(&self) {
        self.quiet.store(self.launches.load(Relaxed), Release)
    }
}

#[cfg(not(carrick_planted))]
mod build {
    use super::{Noted, Stumble, Stumbling};

    /// Does this happen here? Nothing ever does in this build.
    pub const fn stumbles(_: Stumble) -> bool {
        false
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
    use super::{Noted, Stumble, Stumbling};
    use crate::wrong;
    use core::{
        ptr,
        sync::atomic::{
            AtomicPtr,
            Ordering::{Acquire, Release},
        },
    };

    /// Null until the kernel has found it, and for ever in a process of the host.
    static HERE: AtomicPtr<Stumbling> = AtomicPtr::new(ptr::null_mut());

    /// Does this happen here? Goes where it can: each call is one place, and counts.
    pub fn stumbles(what: Stumble) -> bool {
        !wrong!(StumblesNowhere) && stumbling().is_some_and(|here| here.stumbles(what))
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
