//! That a signal has come to a process, for whoever watches for one at a signalfd(2).
//!
//! **It only counts, and it says nothing of who gets a signal.** Each process has one gate, made as the first of its threads asks for a signalfd's
//! signals. Whatever comes to the process or to one of its threads counts one up there, in the hold in which it begins to wait. So does a new set
//! for a signalfd, at the gate of whoever sets it. Whoever sleeps there wants a higher count than the one before its look.
//!
//! **So there is one order for each look: the count, then the set, then the signals.** Whatever comes behind the count wakes the sleeper, and
//! whatever came before it is there to be seen. A wake says only "look again": the signal may be for another thread, in no set, or gone.
//!
//! A signalfd is no mailbox. It has a set, and whoever reads there gets its own signals: signalfd(2). So a child that has inherited one sleeps at
//! its own process's gate.
//!
//! A loom model compiles this file too, by its path (`tests/model/signalfds.rs`).
use super::wrong;
use carrick_linux_abi::SignalSet;
use carrick_mem::{Pooled, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, ObjectL, State, Until,
    Watch,
};

/// How many times something has come. It never goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Heard(u64);
/// Where whoever watches a process's signals sleeps.
pub(crate) struct News<S: Sys> {
    heard: Gate<Count, ObjectL, S>,
}
struct Count(Heard);
impl State for Count {
    type Shared = ();
    /// What there was before the look.
    type Want = Heard;
    type Got = ();
    const NAME: &'static str = "the news of a process's signals";
    fn ready(&self, _: &(), before: &Heard) -> bool {
        self.0 > *before
    }
    fn take(&mut self, _: &(), _: &Heard) {}
}
impl<S: Sys> Pooled for News<S> {
    /// Whoever sleeps here has one.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// The set of one signalfd.
pub(crate) struct Watches<S: Sys>(Locked<Set, ObjectL, S>);
struct Set(SignalSet);
impl Law for Set {
    /// Whoever sets it says so at its own process's [`News`], behind this hold.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Watches<S> {
    /// SIGKILL and SIGSTOP go without a word: signalfd(2).
    pub(crate) fn new(set: SignalSet) -> Self {
        Watches(Locked::new(Set(set.without(SignalSet::unstoppable()))))
    }
    /// Nobody hears of it here. The next is [`News::counts`], at the gate of whoever sets it.
    pub(crate) fn change<H: Level>(&self, at: &mut At<'_, H>, set: SignalSet) {
        let set = set.without(SignalSet::unstoppable());
        self.0.with(at, |now, _| now.0 = set)
    }
    pub(crate) fn set<H: Level>(&self, at: &mut At<'_, H>) -> SignalSet {
        self.0.with(at, |now, _| now.0)
    }
}
impl<S: Sys> News<S> {
    pub(crate) fn new() -> Self {
        News {
            heard: Gate::new(Count(Heard(0))),
        }
    }
    /// Something has come. It wakes all that sleep here in one hold, as an eventfd does. To make that faster, let it have rounds.
    pub(crate) fn counts<H: Level>(&self, at: &mut At<'_, H>) {
        self.heard.with(at, |now, _| {
            let Heard(before) = now.0;
            now.0 = Heard(before.wrapping_add(1))
        })
    }
    /// Before a look.
    pub(crate) fn heard<H: Level>(&self, at: &mut At<'_, H>) -> Heard {
        self.heard.with(at, |now, _| now.0)
    }
    /// One look of a call that may sleep behind it. `finds` looks at the signals of this set.
    pub(crate) fn looks<H: Level, T>(
        &self,
        at: &mut At<'_, H>,
        watches: &Watches<S>,
        finds: impl FnOnce(&mut At<'_, H>, SignalSet) -> T,
    ) -> (T, Heard) {
        #[cfg(carrick_planted)]
        if wrong!(TheSetIsReadBeforeTheCount) {
            let set = watches.set(at);
            let before = self.heard(at);
            return (finds(at, set), before);
        }
        let before = self.heard(at);
        let set = watches.set(at);
        let found = finds(at, set);
        if wrong!(TheCountIsReadBehindTheLook) {
            return (found, self.heard(at));
        }
        (found, before)
    }
    /// Until something comes behind that look.
    pub(crate) fn sleeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        before: Heard,
        until: Until,
    ) -> Result<(), Ended> {
        self.heard.wait(at, me, before, until)
    }
    /// The same, for one of several things that a thread waits for.
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        before: Heard,
    ) -> Watch<'a, impl State + 'a, ObjectL, S> {
        Watch::new(&self.heard, me, before)
    }
}
