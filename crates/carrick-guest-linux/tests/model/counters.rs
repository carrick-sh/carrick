//! The number behind an eventfd, and who waits for it: readers, writers, and whoever polls (`SLICE5.md` 5.6) or waits for news (5.7).
//!
//! **It runs the library's own `counter.rs`,** compiled in here by its path. Whoever polls does as `polls.rs`: it looks, sleeps if what it waits
//! for isn't there, and looks again. Whoever waits for news does as an entry of a set.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top, whole},
    wrong,
};
use carrick_kernel::{
    drain_here,
    lookout::{Awaits, There, Times},
    shown::{Rests, Wants},
};
use carrick_linux_abi::EventCount;
use carrick_mem::Ref;
use carrick_sync::{Ended, Until, Watched, wait_any};
use counter::{Counter, Counters, Gives, Seen, ToSee};
use std::{
    boxed::Box,
    cell::RefCell,
    pin::{Pin, pin},
    rc::Rc,
};

#[path = "../../src/counter.rs"]
pub(super) mod counter;

carrick_kernel::scenarios! {
    a_poller_beside_a_reader = a_poller_beside_a_reader::<SHIPS>, Some(3);
    two_readers_get_one_each = two_readers_get_one_each::<SHIPS>, Some(3);
    a_poller_beside_a_writer = a_poller_beside_a_writer::<SHIPS>, Some(3);
    a_reader_is_killed_beside_a_write = a_reader_is_killed_beside_a_write::<SHIPS>, Some(3);
    a_write_behind_another_is_news = a_write_behind_another_is_news::<SHIPS>, Some(3);
    a_read_that_leaves_something_is_news = a_read_that_leaves_something_is_news::<SHIPS>, Some(3);
    a_set_finds_what_a_poll_has_found = a_set_finds_what_a_poll_has_found::<SHIPS>, Some(3);
}

/// An eventfd, and a thread for each CPU.
struct Eventfd<const SHIPS: bool> {
    counter: Ref<Counter<Loom<SHIPS>>>,
    world: &'static World<SHIPS>,
}
impl<const SHIPS: bool> Clone for Eventfd<SHIPS> {
    fn clone(&self) -> Self {
        let (counter, world) = (self.counter.clone(), self.world);
        Eventfd { counter, world }
    }
}
/// This thread puts things in and takes them out, and hardly ever sleeps.
const MAIN: usize = 0;
/// Nothing here changes a number so often that a poll could have to look again after this many looks.
const LOOKS: usize = 8;
impl<const SHIPS: bool> Eventfd<SHIPS> {
    fn new(first: EventCount, gives: Gives) -> Self {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(MAIN));
        let rests: &'static Rests<_> = Box::leak(Box::default());
        let from = Box::leak(Box::new(Counters::new(rests)));
        let counter = Counter::new(&mut top(), from, first, gives);
        let counter = counter.expect("there is memory");
        Eventfd { counter, world }
    }
    /// The next CPU does this, and leaves what it gets.
    fn beside<R: 'static>(&self, who: usize, f: impl FnOnce(&Self) -> R + 'static) -> Got<R> {
        let (it, got) = (self.clone(), Rc::new(RefCell::new(None)));
        let to = got.clone();
        beside::<SHIPS>(move || {
            runs(it.world.me(who));
            *to.borrow_mut() = Some(f(&it));
            drop(it);
            drains::<SHIPS>()
        });
        Got(got)
    }
    fn reads(&self, who: usize) -> Result<EventCount, Ended> {
        let forever = Some(Until::default());
        let got = (self.counter).take(&mut top(), &self.world.me(who), forever)?;
        Ok(got.expect("it may wait"))
    }
    fn gets(&self, who: usize, all: EventCount) {
        let got = self.reads(who).expect("nobody kills it");
        assert_eq!(got, all, "what thread {who} has read")
    }
    fn writes(&self, who: usize, more: EventCount) {
        let forever = Some(Until::default());
        let done = (self.counter).add(&mut top(), &self.world.me(who), more, forever);
        assert!(matches!(done, Ok(Some(_))), "nobody kills a writer")
    }
    fn is_there(&self) -> Seen {
        self.counter.look(&mut top())
    }
    /// It ends once this is there, and says what it has found then.
    fn polls(&self, who: usize, sees: ToSee) -> Seen {
        let me = self.world.me(who);
        for _ in 0..LOOKS {
            let seen = self.is_there();
            let Seen { something, room } = seen;
            let is_over = match sees {
                ToSee::Something => something,
                ToSee::Room => room,
            };
            if is_over {
                return seen;
            }
            let watch = pin!(self.counter.watch(&mut top(), &me, sees));
            let only = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &me, &only, Until::default());
            assert!(matches!(came, Ok(0)), "nobody ends its wait: {came:?}")
        }
        panic!("whoever polls is woken again and again, and finds nothing")
    }
    fn news(&self, of: ToSee) -> Times {
        self.counter.reads(&mut top(), of).news()
    }
    /// It ends once this has come more often than so.
    fn hears(&self, who: usize, of: ToSee, heard: Times) {
        let me = self.world.me(who);
        let wants = Wants {
            counts: There::Something,
            until: Awaits::SomethingNewerThan(heard),
        };
        loop {
            let read = self.counter.reads(&mut top(), of);
            if wants.is_met(&read) {
                return;
            }
            let watching = self.counter.watching(of);
            let slept = watching.sleeps(&mut top(), &me, read, wants, Until::default());
            slept.expect("nobody kills it")
        }
    }
    fn ends(self) {
        drop(self);
        drains::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
}
/// What another CPU leaves. Its order is over by then.
struct Got<R>(Rc<RefCell<Option<R>>>);
impl<R> Got<R> {
    fn there(self) -> R {
        self.0.take().expect("it has ended")
    }
}
fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}

/// Somebody polls, somebody reads, in any order, and one comes. The reader gets it, also if the poller is in front. It may be gone before the
/// poller looks, and then that one hears of the next.
fn a_poller_beside_a_reader<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::All);
    let poller = it.beside(1, |it| it.polls(1, ToSee::Something));
    it.writes(MAIN, EventCount::ONE);
    it.gets(MAIN, EventCount::ONE);
    it.writes(MAIN, EventCount::ONE);
    join_all::<SHIPS>();
    assert!(poller.there().something, "what a poll has found");
    it.gets(MAIN, EventCount::ONE);
    assert!(!it.is_there().something, "both are read");
    it.ends()
}
/// `EFD_SEMAPHORE`: two sleep, and one write brings two. Nobody has to hand the second one on.
fn two_readers_get_one_each<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::One);
    for who in [1, 2] {
        it.beside(who, move |it| it.gets(who, EventCount::ONE));
    }
    let two = EventCount::ONE.and(EventCount::ONE);
    it.writes(MAIN, two.expect("a small one"));
    join_all::<SHIPS>();
    assert!(!it.is_there().something, "both are read");
    it.ends()
}
/// The number is full. Somebody waits to add as much again, and somebody polls for room. A read takes all, and the writer goes on in the same hold.
/// So whoever polls may find it full once more, and says so only by sleeping on. The next read lets it go.
fn a_poller_beside_a_writer<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::MOST, Gives::All);
    it.beside(1, |it| it.writes(1, EventCount::MOST));
    let poller = it.beside(2, |it| it.polls(2, ToSee::Room));
    it.gets(MAIN, EventCount::MOST);
    it.gets(MAIN, EventCount::MOST);
    join_all::<SHIPS>();
    assert!(poller.there().room, "what a poll has found");
    let Seen { something, room } = it.is_there();
    assert!(!something && room, "all is read");
    it.ends()
}
/// One of two readers is killed, just as one comes. Whoever has it says so, and it's never lost.
fn a_reader_is_killed_beside_a_write<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::All);
    let killed = it.beside(1, |it| it.reads(1));
    it.beside(2, |it| it.writes(2, EventCount::ONE));
    it.world.word[1].kill(&mut top());
    join_all::<SHIPS>();
    match killed.there() {
        Ok(got) => assert_eq!(got, EventCount::ONE, "it has read before it died"),
        Err(why) => {
            assert!(matches!(why, Ended::Killed(_)), "{why:?}");
            it.gets(MAIN, EventCount::ONE)
        }
    }
    let Seen { something, room } = it.is_there();
    assert!(!something && room, "all is read");
    it.ends()
}
/// One is there already, and somebody has heard of it. Whoever writes 0 changes nothing that a look could find, and it's news all the same.
fn a_write_behind_another_is_news<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::ONE, Gives::All);
    let heard = it.news(ToSee::Something);
    it.beside(1, move |it| it.hears(1, ToSee::Something, heard));
    it.writes(MAIN, EventCount::NONE);
    join_all::<SHIPS>();
    it.ends()
}
/// There is room, and somebody has heard of it. A read takes one of two, and that is news for whoever writes, and none for whoever reads.
fn a_read_that_leaves_something_is_news<const SHIPS: bool>() {
    let two = EventCount::ONE.and(EventCount::ONE);
    let it = Eventfd::<SHIPS>::new(two.expect("a small one"), Gives::One);
    let heard = it.news(ToSee::Room);
    let something = it.news(ToSee::Something);
    it.beside(1, move |it| it.hears(1, ToSee::Room, heard));
    it.gets(MAIN, EventCount::ONE);
    join_all::<SHIPS>();
    assert_eq!(it.news(ToSee::Something), something, "nobody has written");
    it.ends()
}
/// Somebody writes, and somebody else looks at the number, as a `poll` does. What they have found an entry of a set finds too.
fn a_set_finds_what_a_poll_has_found<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::All);
    it.beside(1, |it| it.writes(1, EventCount::ONE));
    if it.is_there().something {
        let sight = it.counter.looks(&mut top(), ToSee::Something);
        assert_eq!(sight.there, There::Something, "what a set finds");
    }
    join_all::<SHIPS>();
    it.gets(MAIN, EventCount::ONE);
    it.ends()
}
