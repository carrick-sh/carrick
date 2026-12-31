//! The number behind an eventfd(2), and who waits for it.
//!
//! **It has one gate, and whoever takes something out of the number does so in the hold that lets it go.** So two readers never get the same,
//! nobody has a turn, and there is nothing to pass on.
//!
//! **Whoever only watches sleeps elsewhere:** at one [`Watching`] for something to read, and at one for room. So a `poll` and a set of
//! descriptors are in no reader's way, and however many they are, they make no hold of the number longer. Each change says in its own hold what
//! can be seen now, and shows it after that.
//!
//! **Each write that works is news to whoever reads, and each read that works to whoever writes,** also if it looks as before: a write of 0, or
//! a read that leaves something. `epoll_edges` in `programs` has asked real Linux.
//!
//! A loom model compiles this file too, by its path (`tests/model/counters.rs`).
use super::wrong;
use carrick_kernel::{
    lookout::{Awaits, Sight, There},
    shown::{Comes, Rests, Shown, Wants, Watching},
};
use carrick_linux_abi::EventCount;
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Level, MayAllocate, MayWaitForever, ObjectL, State, Until,
    Watch,
};

/// Where all of Linux's eventfds come from.
pub(crate) struct Counters<S: Sys> {
    all: Pool<Counter<S>>,
    watching: Pool<Watching<There, S>>,
    rests: &'static Rests<S>,
}
impl<S: Sys> Counters<S> {
    /// `rests` is the kernel's.
    pub(crate) fn new(rests: &'static Rests<S>) -> Self {
        Counters {
            all: Pool::new::<S>(),
            watching: Pool::new::<S>(),
            rests,
        }
    }
}
pub(crate) struct Counter<S: Sys> {
    number: Gate<Number, ObjectL, S>,
    /// Who watches for something.
    readers: Ref<Watching<There, S>>,
    /// Who watches for room.
    writers: Ref<Watching<There, S>>,
}
impl<S: Sys> Pooled for Counter<S> {
    /// Nobody waits here any more: whoever does has a count.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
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
    something: Shown<There>,
    room: Shown<There>,
}
/// What somebody does there once it can.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Does {
    Takes,
    Adds(EventCount),
}
/// What somebody has done, and what everybody may see now. That isn't shown before the hold is over.
#[must_use = "nobody hears of it before it's shown"]
pub(crate) struct Did {
    /// Nothing for whoever adds.
    taken: EventCount,
    something: Option<Shown<There>>,
    room: Option<Shown<There>>,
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
        let something = self.now != EventCount::NONE;
        Seen {
            something,
            room: self.now.and(EventCount::ONE).is_some()
                && !(something && wrong!(OnlyAnEmptyOneHasRoom)),
        }
    }
    /// It's this many now. `more` is what has come, whether or not it was there before.
    fn becomes(&mut self, now: EventCount, more: ToSee, taken: EventCount) -> Did {
        self.now = now;
        let Seen { something, room } = self.seen();
        let comes = |of| {
            let is_news = match of {
                ToSee::Something => !wrong!(AWriteBehindAnotherIsNoNews),
                ToSee::Room => !wrong!(ARoomThatWasThereIsNoNews),
            };
            if of == more && is_news {
                Comes::More
            } else {
                Comes::Nothing
            }
        };
        Did {
            taken,
            something: (self.something).becomes(something.into(), comes(ToSee::Something)),
            room: self.room.becomes(room.into(), comes(ToSee::Room)),
        }
    }
    fn shown(&self, of: ToSee) -> Shown<There> {
        match of {
            ToSee::Something => self.something,
            ToSee::Room => self.room,
        }
    }
}
impl State for Number {
    type Shared = ();
    type Want = Does;
    type Got = Did;
    const NAME: &'static str = "the number of an eventfd";
    fn ready(&self, _: &(), does: &Does) -> bool {
        match does {
            Does::Takes => self.now != EventCount::NONE,
            Does::Adds(more) => self.now.and(*more).is_some() || wrong!(NobodyWaitsForRoom),
        }
    }
    fn take(&mut self, _: &(), does: &Does) -> Did {
        match does {
            Does::Takes => {
                let taken = match self.gives {
                    Gives::One if !wrong!(ASemaphoreGivesAll) => EventCount::ONE,
                    Gives::One | Gives::All => self.now,
                };
                self.becomes(self.now.without(taken), ToSee::Room, taken)
            }
            Does::Adds(more) => {
                let now = self.now.and(*more).unwrap_or(EventCount::MOST);
                self.becomes(now, ToSee::Something, EventCount::NONE)
            }
        }
    }
}
impl<S: Sys> Counter<S> {
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static Counters<S>,
        first: EventCount,
        gives: Gives,
    ) -> Result<Ref<Self>, TakeError> {
        let mut number = Number {
            now: first,
            gives,
            something: Shown::new(There::Nothing),
            room: Shown::new(There::Nothing),
        };
        let Seen { something, room } = number.seen();
        number.something = Shown::new(something.into());
        number.room = Shown::new(room.into());
        let watching = |at: &mut At<'_, H>, is| Watching::new(at, &from.watching, from.rests, is);
        let new = Counter {
            readers: watching(at, number.something)?,
            writers: watching(at, number.room)?,
            number: Gate::new(number),
        };
        Ref::new(at, &from.all, new)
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
        let done = match until {
            Some(until) => Some(self.number.wait(at, me, does, until)?),
            None => self.number.try_now(at, &does),
        };
        Ok(done.map(|done| self.shows(at, done)))
    }
    /// Returns what was taken.
    fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, done: Did) -> EventCount {
        let Did {
            taken,
            something,
            room,
        } = done;
        for (of, now) in [(ToSee::Something, something), (ToSee::Room, room)] {
            if let Some(now) = now
                && !wrong!(NobodyShowsANumber)
            {
                self.watching(of).shows(at, now)
            }
        }
        taken
    }
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.number.with(at, |number, _| number.seen())
    }
    /// Where whoever watches for this waits.
    pub(crate) fn watching(&self, of: ToSee) -> &Ref<Watching<There, S>> {
        match of {
            ToSee::Something => &self.readers,
            ToSee::Room => &self.writers,
        }
    }
    /// What there is to see of this now. Whoever wants to wait for more shows this first.
    pub(crate) fn reads<H: Level>(&self, at: &mut At<'_, H>, of: ToSee) -> Shown<There> {
        self.number.with(at, |number, _| number.shown(of))
    }
    /// What an entry of a set finds, in the hold of its turn. It [asks the number](Counter::reads). A write may have changed that and not shown it
    /// yet, and a program that has seen it with a `poll` finds it in its set too.
    pub(crate) fn looks<H: Level>(&self, at: &mut At<'_, H>, of: ToSee) -> Sight {
        let watching = self.watching(of);
        let read = if wrong!(ASetLooksAtWhatIsShown) {
            watching.reads(at)
        } else {
            self.reads(at, of)
        };
        Watching::looks(watching, at, read, There::Something)
    }
    /// For one of several things that a thread waits for. It's over once this can be seen, and that may be gone again by the time of a
    /// [look](Counter::look). It's over at once if this can be seen already.
    pub(crate) fn watch<'a, H: MayAllocate>(
        &'a self,
        at: &mut At<'_, H>,
        me: &Current<'a, S>,
        of: ToSee,
    ) -> Watch<'a, Shown<There>, ObjectL, S> {
        let read = self.reads(at, of);
        let watching = self.watching(of);
        if !wrong!(APollLeavesTheOldNumber) {
            watching.shows(at, read)
        }
        let until = Awaits::Something;
        let counts = There::Something;
        watching.watch(me, Wants { counts, until })
    }
}
