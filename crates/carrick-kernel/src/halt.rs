//! Threads that have to stand still, until somebody lets them go on. Linux stops a whole process, and Windows one thread.
//!
//! [`Halt`] is no lock, and nobody waits for it here. It says whether some threads have to stand, and counts those that do. Whoever has one
//! keeps it under a lock of its own, and sees to the rest in the holds in which it changes:
//!
//! - **Whoever changes it tells all of its threads to look,** by an alert to each. That may take several holds. The last one who has changed it
//!   always begins with the first thread, so nobody is left out, whatever others are still telling.
//! - **A thread looks before it goes back to its program, and as part of its waits.** If it has to stand, it counts itself in that same hold,
//!   sleeps, and looks again: [`Cx::stands_still`].
//! - **Whoever comes or leaves says so** in the hold in which others find it, or don't any more.
use crate::Cx;
use carrick_mem::Sys;
use carrick_sync::{Alert, Alerts, Ended, Killed, Until, wait_any};
use carrick_wire::{check, must, stop, wrong};

/// Which halt. 0 is none, so whoever is new has stood for none. A program decides how often it stops, so it has 64 bits: a thread that finds
/// its old number again would run through a halt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HaltNr(u64);
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Threads(u32);
impl Threads {
    fn one_more(self) -> Threads {
        Threads(must(self.0.checked_add(1), "HALT: 2^32 threads"))
    }
    fn one_less(self) -> Threads {
        let left = self.0.checked_sub(1);
        Threads(must(left, "HALT: more threads leave than have come"))
    }
}
/// The last halt for which a thread has counted itself. Each thread has its own, beside the [`Halt`] and under the same lock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stood(HaltNr);

/// Whether some threads have to stand still, and how many do.
#[derive(Debug, Default)]
pub struct Halt {
    /// Each has its own, so a thread that hasn't run since the last one finds that this is another.
    nr: HaltNr,
    is_on: bool,
    /// All that it's about, also while it's off.
    all: Threads,
    /// So many of them stand, if it's on.
    stand: Threads,
    /// Somebody has got its [`AllStand`].
    all_stood: bool,
}
/// What a halt was when somebody ended it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Was {
    /// Nobody had to stand.
    Off,
    /// It had begun, and none stood yet.
    AllRan,
    /// Some stood, and others still ran. So nobody has heard that all stand.
    SomeStood,
    /// All stood, and whoever got the [`AllStand`] knows.
    AllStood,
}
/// None of the threads runs any more. This comes out once for each halt, in the hold in which it becomes true, and **is only sure in that
/// hold.** Behind it the halt may be over, and another one on. So whoever is woken by this looks again.
#[must_use = "a dropped `AllStand` stops a test build: tell whoever waits for it, and call `told`"]
#[derive(Debug)]
pub struct AllStand {
    is_told: bool,
}
impl AllStand {
    /// Whoever waits for that has been told, or there is nobody.
    pub fn told(mut self) {
        self.is_told = true
    }
}
impl Drop for AllStand {
    fn drop(&mut self) {
        if cfg!(debug_assertions) && !wrong!(NobodyMissesTheNews) {
            check(self.is_told, "HALT: all stand, and nobody has told that")
        }
    }
}
impl Halt {
    /// They have to stand from now on. Says whether that is new. If not, nothing has changed.
    #[must_use = "if it's new, all threads have to be told to look"]
    pub fn begins(&mut self) -> bool {
        if self.is_on {
            return false;
        }
        if !wrong!(ASecondHaltHasTheOldNumber) || self.nr == HaltNr(0) {
            self.nr = HaltNr(must(self.nr.0.checked_add(1), "HALT: 2^64 halts"))
        }
        self.is_on = true;
        self.stand = Threads(0);
        self.all_stood = false;
        true
    }
    /// They may go on. Unless it was [`Off`](Was::Off), all threads have to be told to look.
    #[must_use = "all threads have to be told to look, unless it was off"]
    pub fn ends(&mut self) -> Was {
        let was_on = core::mem::replace(&mut self.is_on, false);
        match (was_on, self.all_stood) {
            (false, _) => Was::Off,
            (true, true) => Was::AllStood,
            (true, false) if self.stand == Threads(0) => Was::AllRan,
            (true, false) => Was::SomeStood,
        }
    }
    /// Whether they have to stand.
    pub fn is_on(&self) -> bool {
        self.is_on
    }
    /// Whether this one stands, or is just about to: it does nothing more for its program.
    pub fn has_counted(&self, its: &Stood) -> bool {
        self.is_on && its.0 == self.nr
    }
    /// This thread stands from now on: it does nothing more for its program before the halt has ended. It may say so more than once.
    #[must_use = "if all stand, whoever waits for that has to be told"]
    pub fn stands(&mut self, its: &mut Stood) -> Option<AllStand> {
        check(self.is_on, "HALT: a thread stands, and needn't");
        if self.has_counted(its) {
            return None;
        }
        its.0 = self.nr;
        self.stand = self.stand.one_more();
        self.all_stand()
    }
    /// Another thread, which hasn't counted itself for any halt. If this one is on, it has to be told to look before it runs.
    ///
    /// Whoever makes a thread for its own process runs, so not all of them stand just then. If somebody else adds one to those that all stand,
    /// it doesn't come out again that all do. A thread that is to stand before its first step gets a halt with this one first, and then
    /// [`begins`](Halt::begins).
    pub fn one_more(&mut self) {
        if self.is_on && wrong!(ANewThreadIsntCounted) {
            return;
        }
        self.all = self.all.one_more()
    }
    /// This thread leaves, and never stands or runs again.
    #[must_use = "if all others stand, whoever waits for that has to be told"]
    pub fn one_less(&mut self, its: &Stood) -> Option<AllStand> {
        self.all = self.all.one_less();
        if self.has_counted(its) && !wrong!(WhoeverStoodStillCounts) {
            self.stand = self.stand.one_less()
        }
        if wrong!(AnExitForgetsTheHalt) {
            return None;
        }
        self.all_stand()
    }
    /// If nobody is left at all, nobody stands.
    fn all_stand(&mut self) -> Option<AllStand> {
        let do_stand = self.is_on
            && self.stand == self.all
            && (self.all != Threads(0) || wrong!(AnEmptyHouseStands));
        if !do_stand || self.all_stood && !wrong!(AllStandTwice) {
            return None;
        }
        self.all_stood = true;
        Some(AllStand { is_told: false })
    }
}
impl<S: Sys> Cx<'_, S> {
    /// This thread stands still for as long as `look` says `None`, and hears a kill. What `look` says in the end is the answer.
    ///
    /// **The order is the whole point.** It takes its alert back, then looks, and sleeps only then. So if the halt ends behind the look, the
    /// alert that says so is still there, and there is no sleep. That's why the look is a part of this, and not its caller's affair.
    ///
    /// `look` counts the thread in the same hold in which it finds that it has to stand ([`Halt::stands`]). It may have any other news too that
    /// comes with this alert. The thread has no lock and no turn of the kernel's here. What its program owns, such as a lock in its own memory,
    /// is that program's affair: others may wait for that as long as the halt lasts.
    ///
    /// **Where it came in is written down before the first look,** and stays there until this is over. Whoever hears in the hold in which the
    /// thread counts itself that all stand may ask at once: [`Thread::stands_in`](crate::Thread::stands_in).
    pub fn stands_still<R>(
        &mut self,
        hears: Alert,
        look: impl FnMut(&mut Self) -> Option<R>,
    ) -> Result<R, Killed> {
        let thread = self.thread();
        let written = if wrong!(WhereItStandsComesWithTheSleep) {
            None
        } else {
            thread.enter_wait()
        };
        let said = self.looks_and_sleeps(hears, look);
        if !wrong!(WhereItStoodStays) {
            thread.leave_wait(written)
        }
        said
    }
    fn looks_and_sleeps<R>(
        &mut self,
        hears: Alert,
        mut look: impl FnMut(&mut Self) -> Option<R>,
    ) -> Result<R, Killed> {
        let until = Until {
            deadline: None,
            accept: if wrong!(WhoeverStandsIsDeaf) {
                Alerts::NONE
            } else {
                Alerts::NONE.with(hears)
            },
        };
        loop {
            let early = wrong!(LooksBeforeItTakes).then(|| look(self));
            self.me.word().take_alert(hears);
            if let Some(said) = early.unwrap_or_else(|| look(self)) {
                return Ok(said);
            }
            match wait_any(&mut self.at, &self.me, &[], until) {
                Err(Ended::Attention(_)) => {}
                Err(Ended::Killed(why)) => return Err(why),
                Ok(_) | Err(Ended::TimedOut) => {
                    stop("HALT: a thread stands, and what it never asked for has come")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A halt with so many threads that all run.
    fn with<const N: usize>() -> (Halt, [Stood; N]) {
        let mut halt = Halt::default();
        let all = [Stood::default(); N];
        all.iter().for_each(|_| halt.one_more());
        (halt, all)
    }
    /// Whether that was the news.
    fn is_news(all: Option<AllStand>) -> bool {
        all.map(AllStand::told).is_some()
    }
    fn begins(halt: &mut Halt) {
        assert!(halt.begins(), "it was off")
    }

    #[test]
    fn all_stand_once_the_last_one_does() {
        let (mut halt, [mut one, mut two]) = with();
        begins(&mut halt);
        assert!(!halt.begins(), "a second one changes nothing");
        assert!(!is_news(halt.stands(&mut one)), "the other one still runs");
        assert!(!is_news(halt.stands(&mut one)), "it says so twice");
        assert_eq!([one, two].map(|its| halt.has_counted(&its)), [true, false]);
        assert!(is_news(halt.stands(&mut two)), "all stand");
        assert_eq!(halt.ends(), Was::AllStood);
        assert_eq!(halt.ends(), Was::Off);
        assert!(!halt.has_counted(&one), "nobody stands any more")
    }
    #[test]
    fn whoever_stood_for_the_last_one_counts_anew() {
        let (mut halt, [mut one, mut two]) = with();
        begins(&mut halt);
        assert!(!is_news(halt.stands(&mut one)));
        assert_eq!(halt.ends(), Was::SomeStood);
        begins(&mut halt);
        assert!(!halt.has_counted(&one), "that was another halt");
        assert!(!is_news(halt.stands(&mut two)));
        assert!(
            is_news(halt.stands(&mut one)),
            "all stand for the second one"
        )
    }
    #[test]
    fn whoever_leaves_may_be_the_last_that_ran() {
        let (mut halt, [mut one, two]) = with();
        begins(&mut halt);
        assert!(!is_news(halt.stands(&mut one)));
        assert!(
            is_news(halt.one_less(&two)),
            "only one is left, and it stands"
        );
        assert!(!is_news(halt.one_less(&one)), "nobody is left");
    }
    /// A kill takes them in any order, and those that run may be the last.
    #[test]
    fn whoever_stood_and_leaves_counts_no_more() {
        let (mut halt, [mut one, mut two, mut three]) = with();
        begins(&mut halt);
        assert!(!is_news(halt.stands(&mut one)));
        assert!(!is_news(halt.one_less(&one)), "two still run");
        assert!(!is_news(halt.stands(&mut two)), "one still runs");
        assert!(is_news(halt.stands(&mut three)), "all stand")
    }
    #[test]
    fn a_new_one_runs_until_it_stands() {
        let (mut halt, [mut one]) = with();
        begins(&mut halt);
        let mut new = Stood::default();
        halt.one_more();
        assert!(!is_news(halt.stands(&mut one)), "the new one runs");
        assert!(is_news(halt.stands(&mut new)), "all stand");
    }
    #[test]
    fn all_stand_only_once() {
        let (mut halt, [mut one, mut two]) = with();
        begins(&mut halt);
        assert!(!is_news(halt.stands(&mut one)));
        assert!(is_news(halt.stands(&mut two)), "all stand");
        assert!(!is_news(halt.one_less(&one)), "that was no news any more");
        // Somebody else than one of them has made it.
        let mut late = Stood::default();
        halt.one_more();
        assert!(!is_news(halt.stands(&mut late)), "nor that")
    }
    /// The only thread goes as soon as the halt has begun.
    #[test]
    fn if_nobody_is_left_nobody_stands() {
        let (mut halt, [one]) = with();
        begins(&mut halt);
        assert!(!is_news(halt.one_less(&one)), "nobody is left");
        assert_eq!(halt.ends(), Was::AllRan, "none has stood")
    }
    /// It gets a halt with one thread first.
    #[test]
    fn one_may_stand_before_its_first_step() {
        let mut halt = Halt::default();
        begins(&mut halt);
        assert_eq!(halt.ends(), Was::AllRan, "there is nobody who could stand");
        let mut its = Stood::default();
        halt.one_more();
        begins(&mut halt);
        assert!(!halt.has_counted(&its), "it has stood for none");
        assert!(is_news(halt.stands(&mut its)), "all stand")
    }
    #[test]
    #[should_panic(expected = "HALT: all stand, and nobody has told that")]
    fn nobody_drops_the_news() {
        let (mut halt, [mut one]) = with();
        begins(&mut halt);
        drop(halt.stands(&mut one))
    }
}
