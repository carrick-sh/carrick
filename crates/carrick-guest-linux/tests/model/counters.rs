//! The number behind an eventfd, and who waits for it: readers, writers, and whoever polls (`SLICE5.md` 5.6).
//!
//! **It runs the library's own `counter.rs`,** compiled in here by its path. Whoever polls does as `polls.rs`: it looks, sleeps if what it waits
//! for isn't there, and looks again.
use super::{
    platform::{Loom, World, cpu, join, top, whole},
    wrong,
};
use carrick_linux_abi::EventCount;
use carrick_sync::{Ended, Until, Watched, wait_any};
use counter::{Counter, Gives, Seen, ToSee};
use std::{
    pin::{Pin, pin},
    sync::Arc,
};

#[path = "../../src/counter.rs"]
pub(super) mod counter;

carrick_kernel::scenarios! {
    a_poller_beside_a_reader = a_poller_beside_a_reader::<SHIPS>, Some(3);
    two_readers_get_one_each = two_readers_get_one_each::<SHIPS>, Some(3);
    a_poller_beside_a_writer = a_poller_beside_a_writer::<SHIPS>, Some(3);
    a_reader_is_killed_beside_a_write = a_reader_is_killed_beside_a_write::<SHIPS>, Some(3);
}

/// An eventfd, and three threads.
struct Eventfd<const SHIPS: bool> {
    counter: Counter<Loom<SHIPS>>,
    world: Arc<World<SHIPS>>,
}
/// This thread puts things in and takes them out, and hardly ever sleeps.
const MAIN: usize = 2;
impl<const SHIPS: bool> Eventfd<SHIPS> {
    fn new(first: EventCount, gives: Gives) -> Arc<Self> {
        Arc::new(Eventfd {
            counter: Counter::new(first, gives),
            world: World::new(),
        })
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
        loop {
            let seen = self.is_there();
            let Seen { something, room } = seen;
            let is_over = match sees {
                ToSee::Something => something,
                ToSee::Room => room,
            };
            if is_over {
                return seen;
            }
            let watch = pin!(self.counter.watch(&me, sees));
            let only = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &me, &only, Until::default());
            assert!(matches!(came, Ok(0)), "nobody ends its wait: {came:?}")
        }
    }
}
/// Clones the eventfd, and runs this on another CPU.
macro_rules! go {
    ($it:ident, $body:expr) => {{
        let $it = $it.clone();
        loom::thread::spawn(move || cpu(|| $body))
    }};
}

/// Somebody polls, somebody reads, in any order, and one comes. The reader gets it, also if the poller is in front. It may be gone before the
/// poller looks, and then that one hears of the next.
fn a_poller_beside_a_reader<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::All);
    let poller = go!(it, it.polls(0, ToSee::Something));
    let reader = go!(it, it.gets(1, EventCount::ONE));
    it.writes(MAIN, EventCount::ONE);
    join(reader);
    it.writes(MAIN, EventCount::ONE);
    assert!(join(poller).something, "what a poll has found");
    it.gets(MAIN, EventCount::ONE);
    assert!(!it.is_there().something, "both are read")
}
/// `EFD_SEMAPHORE`: two sleep, and one write brings two. Nobody has to hand the second one on.
fn two_readers_get_one_each<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::One);
    let readers = [
        go!(it, it.gets(0, EventCount::ONE)),
        go!(it, it.gets(1, EventCount::ONE)),
    ];
    let two = EventCount::ONE.and(EventCount::ONE);
    it.writes(MAIN, two.expect("a small one"));
    for reader in readers {
        join(reader)
    }
    assert!(!it.is_there().something, "both are read")
}
/// The number is full. Somebody waits to add as much again, and somebody polls for room. A read takes all, and the writer goes on in the same hold.
/// So whoever polls may find it full once more, and says so only by sleeping on. The next read lets it go.
fn a_poller_beside_a_writer<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::MOST, Gives::All);
    let writer = go!(it, it.writes(0, EventCount::MOST));
    let poller = go!(it, it.polls(1, ToSee::Room));
    it.gets(MAIN, EventCount::MOST);
    join(writer);
    it.gets(MAIN, EventCount::MOST);
    assert!(join(poller).room, "what a poll has found");
    let Seen { something, room } = it.is_there();
    assert!(!something && room, "all is read")
}
/// One of two readers is killed, just as one comes. Whoever has it says so, and it's never lost.
fn a_reader_is_killed_beside_a_write<const SHIPS: bool>() {
    let it = Eventfd::<SHIPS>::new(EventCount::NONE, Gives::All);
    let killed = go!(it, it.reads(0));
    let reader = go!(it, it.gets(1, EventCount::ONE));
    it.world.word[0].kill(&mut top());
    it.writes(MAIN, EventCount::ONE);
    match join(killed) {
        Ok(got) => {
            assert_eq!(got, EventCount::ONE, "it has read before it died");
            it.writes(MAIN, EventCount::ONE)
        }
        Err(why) => assert!(matches!(why, Ended::Killed(_)), "{why:?}"),
    }
    join(reader);
    assert!(!it.is_there().something, "all are read")
}
