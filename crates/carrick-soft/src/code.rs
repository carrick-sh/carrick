//! Which frames of the guest's memory hold code that somebody has translated, and what happens when one of them
//! changes.
//!
//! | A frame is | and that means |
//! |---|---|
//! | data | CPUs may have it among their writable pages, and store there without asking anybody |
//! | becoming code | a CPU wants to translate it. Some may still have it as writable |
//! | code | nobody has. A store comes here first |
//!
//! Every translation remembers the frame's version. A store makes a new one, *before* its bytes can be seen: so
//! whoever sees a new byte and serializes finds the old translation gone. That is Intel's sequence for code
//! that another CPU changes (Software Developer's Manual, volume 3A, "Handling Self- and Cross-Modifying Code").
use crate::{domains::AuthenticatedGpa, everyone::Everyone};
use alloc::collections::BTreeMap;
use carrick_wire::wrong;
use std::sync::{
    Mutex, MutexGuard,
    atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
        fence,
    },
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Data,
    Becoming,
    Code,
}
#[derive(Clone, Copy, Debug, Default)]
struct Frame {
    state: State,
    /// It never comes again, so an old translation can't match. The first is 1.
    version: u64,
    /// The version it had when it began to become code. Stores don't move it, or somebody who stores there again
    /// and again would keep it from ever being finished.
    since: u64,
    /// How many stores are between "the old translation is gone" and "the new bytes are there".
    changing: u32,
}

/// Counted up whenever any translation goes. A CPU that knows the count needs to look no further. 0 is for a count
/// that has run out, and matches nothing. On a line of its own, because every CPU reads it before each block.
#[repr(align(128))]
#[derive(Debug)]
struct Epoch(AtomicU64);

/// See the top of this file.
#[derive(Debug)]
pub struct Code {
    frames: Mutex<BTreeMap<u64, Frame>>,
    epoch: Epoch,
}

/// What a CPU that wants to translate a frame has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// Read it. This is its version.
    Code(u64),
    /// Make every CPU drop its writable pages, then call [`Code::became`] with this number, and ask again.
    Becoming(u64),
    /// Somebody else is at that already, and this is the number. Do the same: nobody may read it before.
    HalfWay(u64),
    /// Somebody stores there at this moment. Wait until they have done it, and ask again.
    Changing,
}

/// This code is changing. The old translations are gone already, and nobody starts a new one while this exists.
///
/// A store touches two pages at most, because none is longer than a page. Wait for nobody while you hold this: a
/// CPU that wants to translate the page is waiting for you. Spend it with [`Code::changed`].
#[must_use = "nobody can translate these frames until it is given back"]
#[derive(Debug)]
pub struct Changing {
    frames: [Option<AuthenticatedGpa>; 2],
    spent: bool,
}
impl Drop for Changing {
    fn drop(&mut self) {
        debug_assert!(
            self.spent || std::thread::panicking(),
            "code is still changing"
        );
    }
}

impl Code {
    pub(crate) fn new(epoch: u64) -> Code {
        Code {
            frames: Mutex::new(BTreeMap::new()),
            epoch: Epoch(AtomicU64::new(epoch)),
        }
    }
    fn frames(&self) -> MutexGuard<'_, BTreeMap<u64, Frame>> {
        self.frames.lock().expect("nobody panics in here")
    }
    fn get(&self, frame: AuthenticatedGpa) -> Frame {
        self.frames().get(&frame.raw()).copied().unwrap_or_default()
    }

    /// Before a CPU reads `frame` to translate it.
    pub fn open(&self, frame: AuthenticatedGpa) -> Open {
        let mut frames = self.frames();
        let it = frames.entry(frame.raw()).or_default();
        match it.state {
            _ if it.changing != 0 => Open::Changing,
            State::Data => {
                it.state = State::Becoming;
                it.version = next(it.version);
                it.since = it.version;
                Open::Becoming(it.since)
            }
            State::Becoming if wrong!(OnlyTheFirstWaits) => Open::Code(it.version),
            State::Becoming => Open::HalfWay(it.since),
            State::Code => Open::Code(it.version),
        }
    }
    /// After [`open`](Self::open) said `Becoming(since)` or `HalfWay(since)`, every CPU has dropped its writable pages.
    pub fn became(&self, frame: AuthenticatedGpa, since: u64) {
        let mut frames = self.frames();
        let it = frames.entry(frame.raw()).or_default();
        if it.state == State::Becoming && it.since == since {
            it.state = State::Code;
        }
    }

    /// Does a store to `frame` have to come here first?
    pub fn is_code(&self, frame: AuthenticatedGpa) -> bool {
        !wrong!(BlindCode) && self.get(frame).state != State::Data
    }
    pub fn is_changing(&self, frame: AuthenticatedGpa) -> bool {
        self.get(frame).changing != 0
    }
    /// 0 if it never held code.
    pub fn version(&self, frame: AuthenticatedGpa) -> u64 {
        self.get(frame).version
    }
    /// Is a translation of this version still right?
    pub fn is_still(&self, frame: AuthenticatedGpa, version: u64) -> bool {
        let it = self.get(frame);
        let ready = match it.state {
            State::Data => false,
            State::Becoming => wrong!(OnlyTheFirstWaits),
            State::Code => true,
        };
        ready && it.changing == 0 && it.version == version
    }
    pub fn epoch(&self) -> u64 {
        self.epoch.0.load(Acquire)
    }

    /// The translations of these frames go, before a store to them.
    pub fn change(&self, frames: [Option<AuthenticatedGpa>; 2]) -> Changing {
        let mut all = self.frames();
        for frame in frames.into_iter().flatten() {
            let it = all.entry(frame.raw()).or_default();
            it.changing = it.changing.strict_add(1);
            if !wrong!(StoreSeenFirst) {
                it.version = next(it.version);
            }
        }
        if !wrong!(StoreSeenFirst) {
            self.count();
        }
        // The count goes up before the store that comes now.
        fence(Release);
        Changing {
            frames,
            spent: false,
        }
    }
    /// The store is done.
    pub fn changed(&self, mut changing: Changing, everyone: &Everyone) {
        changing.spent = true;
        if wrong!(StoreSeenFirst) {
            crate::linger();
        }
        let mut all = self.frames();
        for frame in changing.frames.into_iter().flatten() {
            let it = all.entry(frame.raw()).or_default();
            it.changing = it.changing.strict_sub(1);
            if wrong!(StoreSeenFirst) {
                it.version = next(it.version);
                self.count();
            }
        }
        drop(all);
        everyone.wake();
    }

    /// These frames aren't the guest's any more, or belong to somebody else.
    ///
    /// The table has let go of them already, but a CPU may have found one just before, and open it only after this. That
    /// does no harm. The frame is data now, so the CPU must make it code first. For that it goes out, and when it is
    /// back it asks the table again, which knows nothing of the frame. And whoever finds it to be code after that has
    /// asked the table later still, because making it code waits for every CPU that is in. All this holds only as long
    /// as every CPU that plans a block asks the table, and does so again each time that it has been out.
    pub(crate) fn forget(&self, frames: core::ops::Range<u64>) {
        let mut any = false;
        for it in self.frames().range_mut(frames).map(|(_, it)| it) {
            any |= it.state != State::Data;
            it.state = State::Data;
        }
        if any {
            self.count();
        }
    }
    fn count(&self) {
        let up = |n: u64| {
            Some(if n == 0 {
                0
            } else {
                n.checked_add(1).unwrap_or(0)
            })
        };
        let done = self.epoch.0.fetch_update(Release, Relaxed, up);
        debug_assert!(done.is_ok(), "`up` always has an answer");
    }
}

fn next(version: u64) -> u64 {
    version.checked_add(1).expect("nobody stores 2^64 times")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(raw: u64) -> AuthenticatedGpa {
        AuthenticatedGpa::from_authenticated_raw(raw)
    }

    /// The first one makes a page into code. The second finds that it isn't finished, and has to wait as well.
    #[test]
    fn whoever_finds_a_page_half_way_waits_too() {
        let code = Code::new(1);
        let page = frame(0x5000);
        assert!(!code.is_code(page));
        assert_eq!(code.open(page), Open::Becoming(1));
        assert_eq!(
            code.open(page),
            Open::HalfWay(1),
            "only the first one waits"
        );
        assert!(code.is_code(page), "a store has to come here from now on");
        assert!(!code.is_still(page, 1), "nobody may run it yet");
        code.became(page, 1);
        assert_eq!(code.open(page), Open::Code(1));
        assert!(code.is_still(page, 1));
    }

    #[test]
    fn an_old_translation_is_gone_before_the_store() {
        let (code, everyone) = (Code::new(1), Everyone::default());
        let (page, other) = (frame(0x5000), frame(0x6000));
        for page in [page, other] {
            assert_eq!(code.open(page), Open::Becoming(1));
            code.became(page, 1);
        }
        let epoch = code.epoch();
        let changing = code.change([Some(page), None]);
        assert!(!code.is_still(page, 1) && code.is_still(other, 1));
        assert_eq!(code.epoch(), epoch + 1);
        assert_eq!(code.open(page), Open::Changing);
        code.changed(changing, &everyone);
        assert_eq!(code.open(page), Open::Code(2));
        assert!(code.is_still(page, 2));
    }

    /// Two store to one page at once, and it is code again only when both have done it.
    #[test]
    fn a_page_waits_for_every_store() {
        let (code, everyone) = (Code::new(1), Everyone::default());
        let page = frame(0x5000);
        assert_eq!(code.open(page), Open::Becoming(1));
        let (one, two) = (
            code.change([Some(page), None]),
            code.change([None, Some(page)]),
        );
        code.changed(one, &everyone);
        assert!(code.is_changing(page));
        code.changed(two, &everyone);
        // The stores went on while somebody waited to make it into code. That doesn't have to begin again.
        assert_eq!(code.open(page), Open::HalfWay(1));
        code.became(page, 1);
        assert_eq!(code.open(page), Open::Code(3));
    }

    #[test]
    fn a_page_that_is_gone_comes_back_as_another() {
        let code = Code::new(1);
        let page = frame(0x5000);
        assert_eq!(code.open(page), Open::Becoming(1));
        code.became(page, 1);
        let epoch = code.epoch();
        code.forget(0..0x5000);
        assert_eq!(code.epoch(), epoch, "it wasn't among them");
        code.forget(0x5000..0x6000);
        assert!(!code.is_code(page) && !code.is_still(page, 1));
        assert_eq!(code.epoch(), epoch + 1);
        assert_eq!(code.open(page), Open::Becoming(2));
        // Whoever began before it went has waited for the wrong thing.
        code.became(page, 1);
        assert_eq!(code.open(page), Open::HalfWay(2));
    }

    /// 0 means that nobody can rely on the count, so it must stay there.
    #[test]
    fn a_count_that_runs_out_matches_nothing() {
        let code = Code::new(u64::MAX - 1);
        let count = || {
            code.count();
            code.epoch()
        };
        assert_eq!([count(), count(), count()], [u64::MAX, 0, 0]);
    }
}
