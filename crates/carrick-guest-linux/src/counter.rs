//! The number behind an eventfd(2), and who waits for it.
//!
//! **It has one gate, and whoever takes something out of the number does so in the hold that lets it go.** So two readers never get the same,
//! nobody has a turn, and there is nothing to pass on. A `poll` sleeps at the same gate and takes nothing. So it's in nobody's way: the hold
//! that lets it go asks everybody else too.
//!
//! A loom model compiles this file too, by its path (`tests/model/counters.rs`).
use super::wrong;
use carrick_linux_abi::EventCount;
use carrick_mem::Sys;
use carrick_sync::{At, Current, Ended, Gate, Level, MayWaitForever, ObjectL, State, Until, Watch};

pub(crate) struct Counter<S: Sys> {
    number: Gate<Number, ObjectL, S>,
}
/// What a read takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gives {
    All,
    /// `EFD_SEMAPHORE`.
    One,
}
struct Number {
    now: EventCount,
    gives: Gives,
}
/// What somebody does there once it can.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Does {
    Takes,
    Adds(EventCount),
    /// It changes nothing, and wants to hear when this is there.
    Looks(ToSee),
}
/// What a look can find.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToSee {
    /// A read wouldn't wait.
    Something,
    /// Whoever adds one wouldn't wait.
    Room,
}
/// What is there now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) something: bool,
    pub(crate) room: bool,
}
impl Number {
    fn seen(&self) -> Seen {
        Seen {
            something: self.now != EventCount::NONE,
            room: self.now.and(EventCount::ONE).is_some(),
        }
    }
}
impl State for Number {
    type Shared = ();
    type Want = Does;
    /// What somebody has taken out, and nothing for all others.
    type Got = EventCount;
    const NAME: &'static str = "the number of an eventfd";
    fn ready(&self, _: &(), does: &Does) -> bool {
        let Seen { something, room } = self.seen();
        match does {
            Does::Takes => something,
            Does::Adds(more) => self.now.and(*more).is_some() || wrong!(NobodyWaitsForRoom),
            Does::Looks(ToSee::Something) => something,
            Does::Looks(ToSee::Room) => room && !(something && wrong!(OnlyAnEmptyOneHasRoom)),
        }
    }
    fn take(&mut self, _: &(), does: &Does) -> EventCount {
        match does {
            Does::Looks(_) if !wrong!(WhoeverPollsTakesIt) => EventCount::NONE,
            Does::Takes | Does::Looks(_) => {
                let taken = match self.gives {
                    Gives::One if !wrong!(ASemaphoreGivesAll) => EventCount::ONE,
                    Gives::One | Gives::All => self.now,
                };
                self.now = self.now.without(taken);
                taken
            }
            Does::Adds(more) => {
                self.now = self.now.and(*more).unwrap_or(EventCount::MOST);
                EventCount::NONE
            }
        }
    }
}
impl<S: Sys> Counter<S> {
    pub(crate) fn new(first: EventCount, gives: Gives) -> Self {
        let now = first;
        Counter {
            number: Gate::new(Number { now, gives }),
        }
    }
    /// What a read gets, all of it or one. It sleeps until something is there. With `None` for `until` it mustn't, and that is `None`.
    pub(crate) fn take<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Option<Until>,
    ) -> Result<Option<EventCount>, Ended> {
        self.does(at, me, Does::Takes, until)
    }
    /// Sleeps until there is room for all of it. As for [`take`](Counter::take), `None` says that there isn't.
    pub(crate) fn add<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        more: EventCount,
        until: Option<Until>,
    ) -> Result<Option<EventCount>, Ended> {
        self.does(at, me, Does::Adds(more), until)
    }
    fn does<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        does: Does,
        until: Option<Until>,
    ) -> Result<Option<EventCount>, Ended> {
        match until {
            Some(until) => self.number.wait(at, me, does, until).map(Some),
            None => Ok(self.number.try_now(at, &does)),
        }
    }
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.number.with(at, |number, _| number.seen())
    }
    /// For one of several things that a thread waits for. It's over once this can be seen, and that may be gone again by the time of a
    /// [look](Counter::look).
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        sees: ToSee,
    ) -> Watch<'a, impl State + 'a, ObjectL, S> {
        Watch::new(&self.number, me, Does::Looks(sees))
    }
}
