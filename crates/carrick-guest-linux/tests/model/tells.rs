//! Somebody wants to hear of whatever is new at an end of a pair of sockets, as the owner of a file does by SIGIO (`docs/design/NETWORK.md`, section 13).
//!
//! **It runs the library's own `streams/tells.rs`,** compiled in here by its path, with a real pair of `carrick-net`. Whoever hears only counts. What a signal
//! does with its process has its scenarios elsewhere.
use super::{
    machine::{beside, have_pages, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top, whole},
    wrong,
};
use carrick_arch::Pages;
use carrick_kernel::{drain_here, finishes, lookout::Times};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally};
use carrick_net::{AClose, By, Connected, Ways};
use carrick_sync::{At, Drain};
use library::{Hears, Tells};
use std::{
    boxed::Box,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[path = "../../src/streams/tells.rs"]
#[expect(
    dead_code,
    reason = "a program's question about its owner has no scenario here"
)]
mod library;

carrick_kernel::scenarios! {
    news_beside_the_end = news_beside_the_end::<SHIPS>, None;
    news_beside_an_off_and_on = news_beside_an_off_and_on::<SHIPS>, None;
    two_kinds_of_news = two_kinds_of_news::<SHIPS>, None;
}

/// It counts how often it has heard something. That is no step of its own in any order.
struct Counts(AtomicUsize);
impl Hears for Counts {
    fn hears(this: &Ref<Self>, _: &mut At<'_, Drain>) {
        this.0.fetch_add(1, Relaxed);
    }
}
impl Pooled for Counts {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
type End<const SHIPS: bool> = Ref<Connected<Loom<SHIPS>>>;

/// One end of a pair, and whoever hears what is new there. The news comes from the other end.
struct Watched<const SHIPS: bool> {
    tells: Ref<Tells<Counts, Loom<SHIPS>>>,
    who: Ref<Counts>,
    end: End<SHIPS>,
}
impl<const SHIPS: bool> Watched<SHIPS> {
    fn is_on(&self, is_on: bool) {
        Tells::changes(&self.tells, &mut top(), |its| its.is_on = is_on)
    }
    fn heard(&self) -> usize {
        self.who.0.load(Relaxed)
    }
    fn has_come(&self) -> bool {
        self.end.looks(&mut top()).came > Times::NEVER
    }
    /// The socket goes.
    fn ends(self) {
        self.tells.ends(&mut top().lend());
        goes_back::<SHIPS>(self)
    }
}
/// It has let go of these, and what waited for that goes too.
fn goes_back<const SHIPS: bool>(all: impl Sized) {
    drop(all);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    finishes::<Loom<SHIPS>>(&mut top().lend());
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
/// `does` gets the other end too. Nothing is left in the end.
fn with<const SHIPS: bool>(does: impl FnOnce(&'static World<SHIPS>, Watched<SHIPS>, End<SHIPS>)) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    have_pages();
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    runs(world.me(0));
    let (watched, other) = a_pair();
    goes_back::<SHIPS>(());
    does(world, watched, other);
    join_all::<SHIPS>();
    goes_back::<SHIPS>(());
    nothing_is_left::<SHIPS>()
}
fn a_pair<const SHIPS: bool>() -> (Watched<SHIPS>, End<SHIPS>) {
    let ways: &'static Ways<Loom<SHIPS>> = Box::leak(Box::default());
    let pools: &'static Pools<SHIPS> = Box::leak(Box::default());
    let at = &mut top();
    let bytes = &Tally::new(at).expect("there is memory");
    let itself = Ref::new(at, &pools.purses, Purse::new(bytes.clone()));
    let itself = &itself.expect("there is memory");
    let by = [(); 2].map(|()| By { bytes, itself });
    let ends = ways.pair(at, Pages(1), by, AClose::EndsBoth);
    let [end, other] = ends.expect("there is memory");
    let who = Ref::new(at, &pools.counts, Counts(AtomicUsize::new(0)));
    let who = who.expect("there is memory");
    let tells = Ref::new(at, &pools.tells, Tells::new(end.face().clone()));
    let tells = tells.expect("there is memory");
    Tells::changes(&tells, at, |its| {
        its.who = Some(who.clone());
        its.is_on = true
    });
    (Watched { tells, who, end }, other)
}
struct Pools<const SHIPS: bool> {
    purses: Pool<Purse<Loom<SHIPS>>>,
    counts: Pool<Counts>,
    tells: Pool<Tells<Counts, Loom<SHIPS>>>,
}
impl<const SHIPS: bool> Default for Pools<SHIPS> {
    fn default() -> Self {
        Pools {
            purses: Pool::new::<Loom<SHIPS>>(),
            counts: Pool::new::<Loom<SHIPS>>(),
            tells: Pool::new::<Loom<SHIPS>>(),
        }
    }
}
/// It sends no more, and that is news at the other end. Its reference to that goes.
fn sends_no_more<const SHIPS: bool>(world: &'static World<SHIPS>, end: End<SHIPS>) {
    runs(world.me(1));
    let done = end.ends_sending(&mut top(), &world.me(1));
    done.expect("nobody is killed");
    goes_back::<SHIPS>(end)
}

/// The socket goes just as something comes there. Whoever wanted to hear it hears it once at most, and afterwards nobody keeps anybody.
fn news_beside_the_end<const SHIPS: bool>() {
    with::<SHIPS>(|world, watched, other| {
        let (its, who) = (other.clone(), watched.who.clone());
        beside::<SHIPS>(move || sends_no_more(world, its));
        watched.ends();
        join_all::<SHIPS>();
        assert!(who.0.load(Relaxed) <= 1, "one piece of news");
        goes_back::<SHIPS>((who, other))
    })
}
/// It's off, and still waits at the face from before that. Something comes just as it's switched on again. What had come before is no news, and what comes after is.
fn news_beside_an_off_and_on<const SHIPS: bool>() {
    with::<SHIPS>(|world, watched, other| {
        watched.is_on(false);
        let its = other.clone();
        beside::<SHIPS>(move || sends_no_more(world, its));
        let before = watched.has_come();
        watched.is_on(true);
        let after = watched.has_come();
        join_all::<SHIPS>();
        let heard = watched.heard();
        assert!(!before || heard == 0, "it had seen that");
        assert!(after || heard == 1, "nobody has told it");
        watched.ends();
        goes_back::<SHIPS>(other)
    })
}
/// The other side sends no more, and another thread of it reads no more. The first is news to whoever listens, and the second is none. Both change the face, so
/// one comes as it waits there again for the other one.
fn two_kinds_of_news<const SHIPS: bool>() {
    with::<SHIPS>(|world, watched, other| {
        let its = other.clone();
        beside::<SHIPS>(move || sends_no_more(world, its));
        other.ends_reading(&mut top());
        goes_back::<SHIPS>(());
        join_all::<SHIPS>();
        assert_eq!(watched.heard(), 1, "how often it was told");
        watched.ends();
        goes_back::<SHIPS>(other)
    })
}
