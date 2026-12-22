//! The thread's word: the only record of whether it sleeps, and of how its wait ends.
use crate::{At, Level, Platform, Timers};
use core::marker::PhantomData;

/// One thing a thread can be told, whatever it is doing. The personality gives it its meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(u8);
impl Alert {
    /// 1 to 7. The eighth is the kill, which only [`Word::kill`] posts.
    pub const fn new(n: u8) -> Alert {
        assert!(n >= 1 && n <= 7);
        Alert(1 << n)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Alerts(u8);
impl Alerts {
    pub const NONE: Alerts = Alerts(0);
    pub const fn with(self, a: Alert) -> Alerts {
        Alerts(self.0 | a.0)
    }
    pub const fn has(self, a: Alert) -> bool {
        self.0 & a.0 != 0
    }
}

/// This thread must end. Only a wait or [`Word::alive`] makes one: pass it up to the kernel.
#[derive(Debug)]
pub struct Killed(());
/// These alerts were accepted by the wait, and posted. They stay until `take_attention`.
#[derive(Debug)]
pub struct Attention(Alerts);
impl Attention {
    pub fn alerts(&self) -> Alerts {
        self.0
    }
}

/// Why a wait ended without its result. It never converts to an error code (NOT-YET): a
/// personality matches on it, and says what each case means for the call at hand.
#[must_use]
#[derive(Debug)]
pub enum Ended {
    Killed(Killed),
    Attention(Attention),
    TimedOut,
}

/// What `carrick-sync` keeps for each thread.
pub struct Word<P: Platform> {
    word: P::U64,
    /// Links threads that one lock hold has claimed, until they are queued.
    next: P::Cell<*const Word<P>>,
    seat: P::Seat,
}
// SAFETY: `next` belongs to whoever claimed the thread. The rest is atomic, or `Sync` itself.
unsafe impl<P: Platform> Send for Word<P> {}
// SAFETY: as above.
unsafe impl<P: Platform> Sync for Word<P> {}

impl<P: Platform> Word<P> {
    pub fn new(seat: P::Seat) -> Self {
        todo!()
    }
    pub fn seat(&self) -> &P::Seat {
        &self.seat
    }
    /// Ends the thread's wait if it accepts this, and otherwise interrupts its CPU. The caller has
    /// nothing left to do.
    pub fn post<H: Level>(&self, at: &mut At<'_, H>, alert: Alert) {
        todo!()
    }
    /// Never taken back: the thread can't return to user mode.
    pub fn kill<H: Level>(&self, at: &mut At<'_, H>) {
        todo!()
    }
    pub fn alive(&self) -> Result<(), Killed> {
        todo!()
    }
    /// Clears the alerts and returns them. Do it before looking at what they mean.
    pub fn take_attention(&self) -> Alerts {
        todo!()
    }
}

/// Proof that this thread is the one running. It can't leave the thread.
pub struct Current<'a, P: Platform> {
    word: &'a Word<P>,
    timers: &'a Timers<P>,
    here: PhantomData<*mut ()>,
}
impl<'a, P: Platform> Current<'a, P> {
    /// # Safety
    /// `word` belongs to the thread that calls this.
    pub unsafe fn new(word: &'a Word<P>, timers: &'a Timers<P>) -> Self {
        Current {
            word,
            timers,
            here: PhantomData,
        }
    }
    pub fn word(&self) -> &'a Word<P> {
        self.word
    }
}
