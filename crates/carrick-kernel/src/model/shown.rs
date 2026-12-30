//! What is shown of a thing (`SLICE5.md`, 5.7), and what can meet there. **It runs the kernel's own `shown.rs`,** with one look in each hold.
//!
//! The thing is the smallest that there can be: a state with a lock of its own. Some who wait for it are threads. The others are objects, and
//! say in which order they have heard.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top, whole},
};
use crate::{
    AllHaveLeft, drain_here,
    lookout::{Awaits, There, Times},
    shown::{Comes, Rests, Says, Shown, Wants, Watching},
};
use carrick_mem::{Pool, Pooled, Ref};
use carrick_sync::{
    At, Current, Drain, Law, Level, Locked, Node, ObjectL, Observer, Until, WatchL,
};
use loom::sync::atomic::{AtomicUsize, Ordering::AcqRel};
use std::{
    boxed::Box,
    sync::{Arc, Mutex},
    vec::Vec,
};

crate::scenarios! {
    two_changes_in_either_order = two_changes_in_either_order::<SHIPS>, Some(3);
    somebody_looks_before_it_is_shown = somebody_looks_before_it_is_shown::<SHIPS>, Some(3);
    an_object_looks_before_it_is_shown = an_object_looks_before_it_is_shown::<SHIPS>, None;
    something_that_doesnt_count = something_that_doesnt_count::<SHIPS>, Some(3);
    whatever_is_new_is_news = whatever_is_new_is_news::<SHIPS>, None;
    the_end_behind_bytes = the_end_behind_bytes::<SHIPS>, Some(3);
    the_thread_has_the_rest = the_thread_has_the_rest::<SHIPS>, Some(3);
    two_drains_change_one_thing = two_drains_change_one_thing::<SHIPS>, Some(2);
    it_changes_while_it_is_in_the_list = it_changes_while_it_is_in_the_list::<SHIPS>, None;
    each_thing_has_one_turn = each_thing_has_one_turn::<SHIPS>, None;
    a_thing_goes_while_it_has_a_rest = a_thing_goes_while_it_has_a_rest::<SHIPS>, Some(3);
    it_leaves_the_list_as_it_ends = it_leaves_the_list_as_it_ends::<SHIPS>, None;
    nobody_waits_at_the_end = nobody_waits_at_the_end::<SHIPS>, None;
    one_drain_looks_once = one_drain_looks_once::<SHIPS>, None;
}
type S<const SHIPS: bool> = Loom<SHIPS>;

/// Two flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct What(u8);
const BYTES: What = What(1);
const THE_END: What = What(2);
const ALL: What = What(3);
impl Says for What {
    const NOTHING: Self = What(0);
    fn and(self, What(other): Self) -> Self {
        What(self.0 & other)
    }
    fn without(self, What(other): Self) -> Self {
        What(self.0 & !other)
    }
}

/// The state of the thing. What is shown of it is all that it has.
struct Kept(Shown<What>);
impl Law for Kept {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Thing<const SHIPS: bool> {
    state: Locked<Kept, WatchL, S<SHIPS>>,
    watching: Ref<Watching<What, S<SHIPS>>>,
}
type Its<const SHIPS: bool> = Arc<Thing<SHIPS>>;
type List<const SHIPS: bool> = &'static Rests<S<SHIPS>>;
impl<const SHIPS: bool> Thing<SHIPS> {
    fn new(from: &'static Pool<Watching<What, S<SHIPS>>>, rests: List<SHIPS>) -> Its<SHIPS> {
        let shown = Shown::new(What::NOTHING);
        let watching = Watching::new(&mut top(), from, rests, shown);
        Arc::new(Thing {
            state: Locked::new(Kept(shown)),
            watching: watching.expect("there is memory"),
        })
    }
    fn becomes(&self, is: What, comes: Comes) -> Option<Shown<What>> {
        (self.state).with(&mut top(), |kept, _| kept.0.becomes(is, comes))
    }
    /// In a call.
    fn changes(&self, is: What, comes: Comes) {
        if let Some(now) = self.becomes(is, comes) {
            self.watching.shows(&mut top(), now)
        }
    }
    fn changes_at_a_drain(&self, at: &mut At<'_, Drain>, is: What, comes: Comes) {
        if let Some(now) = self.becomes(is, comes) {
            Watching::shows_without_a_pause(&self.watching, at, now)
        }
    }
    fn is(&self) -> Shown<What> {
        self.state.with(&mut top(), |kept, _| kept.0)
    }
    /// As every wait does it: asks the thing, sleeps, and asks again. Returns what it has read.
    fn waits(&self, me: &Current<'static, S<SHIPS>>, wants: Wants<What>) -> Shown<What> {
        loop {
            let read = self.is();
            if wants.is_met(&read) {
                return read;
            }
            let sleeps = (self.watching).sleeps(&mut top(), me, read, wants, Until::default());
            sleeps.expect("nobody is killed")
        }
    }
}
fn something(counts: What) -> Wants<What> {
    Wants {
        counts,
        until: Awaits::Something,
    }
}
/// Something has come more often than so many times.
fn newer_than(many: usize) -> Wants<What> {
    let mut heard = Times::NEVER;
    (0..many).for_each(|_| heard.once_more());
    Wants {
        counts: ALL,
        until: Awaits::SomethingNewerThan(heard),
    }
}

/// An object that waits, and says who it is once it has heard. Then it may change another thing.
struct Hears<const SHIPS: bool> {
    who: u8,
    log: Arc<Mutex<Vec<u8>>>,
    changes: Option<Its<SHIPS>>,
    node: Node<Shown<What>, ObjectL, S<SHIPS>>,
}
impl<const SHIPS: bool> Pooled for Hears<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const SHIPS: bool> Observer<Shown<What>> for Hears<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, (): ()) {
        this.log.lock().unwrap().push(this.who);
        if let Some(other) = &this.changes {
            other.changes_at_a_drain(at, BYTES, Comes::More)
        }
    }
}
/// What a scenario needs. This CPU has the first program.
struct Machine<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    me: Current<'static, S<SHIPS>>,
    things: &'static Pool<Watching<What, S<SHIPS>>>,
    hears: &'static Pool<Hears<SHIPS>>,
    rests: List<SHIPS>,
    log: Arc<Mutex<Vec<u8>>>,
}
impl<const SHIPS: bool> Machine<SHIPS> {
    fn new() -> Self {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(0));
        Machine {
            world,
            me: world.me(0),
            things: Box::leak(Box::new(Pool::new::<S<SHIPS>>())),
            hears: Box::leak(Box::new(Pool::new::<S<SHIPS>>())),
            rests: Box::leak(Box::default()),
            log: Arc::default(),
        }
    }
    fn thing(&self) -> Its<SHIPS> {
        Thing::new(self.things, self.rests)
    }
    /// An object waits there. It says `who` once it has heard, and changes something else.
    fn hears(
        &self,
        of: &Its<SHIPS>,
        who: u8,
        wants: Wants<What>,
        changes: Option<Its<SHIPS>>,
    ) -> Ref<Hears<SHIPS>> {
        let new = Hears {
            who,
            log: self.log.clone(),
            changes,
            node: Node::new(),
        };
        let new = Ref::new(&mut top(), self.hears, new).expect("there is memory");
        fn node<const SHIPS: bool>(hears: &Hears<SHIPS>) -> &Node<Shown<What>, ObjectL, S<SHIPS>> {
            &hears.node
        }
        of.watching.enrol(&mut top(), &new, node, wants);
        new
    }
    /// The kernel's thread, on another CPU.
    fn the_thread_goes_round(&self, cpu: usize) {
        let (world, rests) = (self.world, self.rests);
        beside::<SHIPS>(move || {
            runs(world.me(cpu));
            rests.goes_round(&mut top(), &world.me(cpu));
            drains::<SHIPS>()
        })
    }
    fn heard(&self) -> Vec<u8> {
        self.log.lock().unwrap().clone()
    }
    fn ends(self, rest: impl Sized) {
        assert!(self.rests.is_empty(&mut top()), "a rest is left behind");
        drop(rest);
        drains::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
}
fn drains<const SHIPS: bool>() {
    drain_here::<S<SHIPS>>(&mut top().lend())
}

/// Two CPUs each bring something, and show it in either order. Somebody waits until both have come, and somebody else for anything.
fn two_changes_in_either_order<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let (world, thing) = (machine.world, machine.thing());
    let any = machine.hears(&thing, 1, something(ALL), None);
    for cpu in [1, 2] {
        let its = thing.clone();
        beside::<SHIPS>(move || {
            runs(world.me(cpu));
            its.changes(BYTES, Comes::More);
            drop(its);
            drains::<SHIPS>()
        })
    }
    let read = thing.waits(&machine.me, newer_than(1));
    assert_eq!(read.is(), BYTES);
    join_all::<SHIPS>();
    drains::<SHIPS>();
    assert_eq!(machine.heard(), [1], "who waits for anything");
    machine.ends((any, thing))
}
/// Somebody has taken all, and hasn't shown that yet. Whoever looks then finds nothing, and the gate still says that there is something.
fn somebody_looks_before_it_is_shown<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let (world, thing) = (machine.world, machine.thing());
    thing.changes(BYTES, Comes::More);
    let its = thing.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        its.changes(What::NOTHING, Comes::Nothing);
        its.changes(THE_END, Comes::Nothing);
        drop(its);
        drains::<SHIPS>()
    });
    let read = thing.waits(&machine.me, something(ALL));
    assert!(matches!(read.is(), BYTES | THE_END), "{read:?}");
    join_all::<SHIPS>();
    machine.ends(thing)
}
/// The same, and it's an object that looks. It asks the thing, and waits because nothing is there. So it hears of what comes next, and of nothing
/// before that.
fn an_object_looks_before_it_is_shown<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let thing = machine.thing();
    thing.changes(BYTES, Comes::More);
    let taken = thing.becomes(What::NOTHING, Comes::Nothing);
    let sight = Watching::looks(&thing.watching, &mut top(), thing.is(), ALL);
    assert_eq!(sight.there, There::Nothing, "what it finds");
    let waits = machine.hears(&thing, 1, something(ALL), None);
    drains::<SHIPS>();
    assert_eq!(machine.heard(), [], "it hears of what has gone");
    let taken = taken.expect("it's different");
    thing.watching.shows(&mut top(), taken);
    thing.changes(BYTES, Comes::More);
    drains::<SHIPS>();
    assert_eq!(machine.heard(), [1], "it hears of what comes");
    machine.ends((waits, thing))
}
/// Bytes are there, and somebody wants to hear only of the end.
fn something_that_doesnt_count<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let (world, thing) = (machine.world, machine.thing());
    let its = thing.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        its.changes(BYTES, Comes::More);
        its.changes(ALL, Comes::Nothing);
        drop(its);
        drains::<SHIPS>()
    });
    let read = thing.waits(&machine.me, something(THE_END));
    assert_eq!(read.is(), ALL, "what counts isn't there");
    join_all::<SHIPS>();
    machine.ends(thing)
}
/// What wasn't there before is news, also if the thing doesn't say so. If nothing is different, nobody hears of it.
fn whatever_is_new_is_news<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let thing = machine.thing();
    let news = |comes| thing.becomes(BYTES, comes).map(|now| now.news());
    let [mut first, never] = [Times::NEVER; 2];
    first.once_more();
    assert_eq!(news(Comes::Nothing), Some(first), "it wasn't there before");
    assert_eq!(news(Comes::Nothing), None, "nothing is different");
    first.once_more();
    assert_eq!(news(Comes::More), Some(first), "more has come");
    let gone = thing.becomes(What::NOTHING, Comes::Nothing);
    let gone = gone.expect("it's different");
    assert_eq!(
        (gone.is(), gone.news()),
        (What::NOTHING, first),
        "it has gone"
    );
    assert_ne!(first, never);
    machine.ends(thing)
}
/// Bytes are there, and somebody has heard of them. Then the last writer goes, and nobody has read. Whoever waits for news hears of the end.
fn the_end_behind_bytes<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let (world, thing) = (machine.world, machine.thing());
    thing.changes(BYTES, Comes::More);
    let its = thing.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        its.changes(ALL, Comes::Nothing);
        drop(its);
        drains::<SHIPS>()
    });
    let read = thing.waits(&machine.me, newer_than(1));
    assert_eq!(read.is(), ALL, "what there is to hear of");
    join_all::<SHIPS>();
    machine.ends(thing)
}
/// Something changes at a drain point, and three wait for it. The first hears of it there, and the kernel's thread has the others.
fn the_thread_has_the_rest<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let thing = machine.thing();
    let three = [1, 2, 3].map(|who| machine.hears(&thing, who, something(ALL), None));
    machine.the_thread_goes_round(1);
    thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::Nothing);
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    drains::<SHIPS>();
    join_all::<SHIPS>();
    let mut heard = machine.heard();
    heard.sort_unstable();
    assert_eq!(heard, [1, 2, 3], "who has heard");
    machine.ends((three, thing))
}
/// Two CPUs change one thing at their drain points, each with a rest, and the kernel's thread goes round meanwhile.
fn two_drains_change_one_thing<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let (world, thing) = (machine.world, machine.thing());
    let three = [(1, 0), (2, 1), (3, 1)]
        .map(|(who, heard)| machine.hears(&thing, who, newer_than(heard), None));
    machine.the_thread_goes_round(1);
    let (its, rests) = (thing.clone(), machine.rests);
    let leave = Arc::new(AtomicUsize::new(0));
    // The last of the two says that nobody comes any more.
    let leaves = move |leave: &AtomicUsize| {
        if leave.fetch_add(1, AcqRel) == 1 {
            rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL)
        }
    };
    let other = leave.clone();
    beside::<SHIPS>(move || {
        runs(world.me(2));
        its.changes_at_a_drain(&mut top().lend(), BYTES, Comes::More);
        drop(its);
        drains::<SHIPS>();
        leaves(&other);
        drains::<SHIPS>()
    });
    thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::More);
    drains::<SHIPS>();
    thing.waits(&machine.me, newer_than(1));
    leaves(&leave);
    join_all::<SHIPS>();
    let mut heard = machine.heard();
    heard.sort_unstable();
    assert_eq!(heard, [1, 2, 3], "who has heard");
    machine.ends((three, thing))
}
/// A thing changes again while it's in the list, with another one behind it. It keeps its place, and nobody is forgotten.
fn it_changes_while_it_is_in_the_list<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let things = [machine.thing(), machine.thing()];
    let mut all = Vec::new();
    for (thing, who) in things.iter().zip([10, 20]) {
        for nth in 1..=3 {
            all.push(machine.hears(thing, who + nth, something(ALL), None))
        }
    }
    for nth in [0, 1, 0] {
        things[nth].changes_at_a_drain(&mut top().lend(), BYTES, Comes::More);
        drains::<SHIPS>()
    }
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    machine.rests.goes_round(&mut top(), &machine.me);
    drains::<SHIPS>();
    let heard = machine.heard();
    assert_eq!(heard, [11, 21, 12, 13, 22, 23], "whose turn it was");
    machine.ends((all, things))
}
/// Two things have a rest of two each. Each has one turn, and then the other one.
fn each_thing_has_one_turn<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let things = [machine.thing(), machine.thing()];
    let mut all = Vec::new();
    for (thing, who) in things.iter().zip([10, 20]) {
        for nth in 1..=3 {
            all.push(machine.hears(thing, who + nth, something(ALL), None))
        }
        thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::Nothing);
        drains::<SHIPS>()
    }
    assert_eq!(machine.heard(), [11, 21], "the first of each, at a drain");
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    machine.rests.goes_round(&mut top(), &machine.me);
    drains::<SHIPS>();
    assert_eq!(
        machine.heard(),
        [11, 21, 12, 22, 13, 23],
        "whose turn it was"
    );
    machine.ends((all, things))
}
/// A thing has a rest, and goes at any moment. By then nobody waits there any more.
fn a_thing_goes_while_it_has_a_rest<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let thing = machine.thing();
    let two = [1, 2].map(|who| machine.hears(&thing, who, something(ALL), None));
    machine.the_thread_goes_round(1);
    thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::Nothing);
    for one in &two {
        thing.watching.withdraw(&mut top(), &one.node)
    }
    drop((two, thing));
    drains::<SHIPS>();
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    join_all::<SHIPS>();
    machine.ends(())
}
/// The last count goes while there is a rest. The thing has gone by the end of that drain, whenever the kernel's thread gets a CPU.
fn it_leaves_the_list_as_it_ends<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let things = [machine.thing(), machine.thing(), machine.thing()];
    for thing in things {
        let two = [1, 2].map(|who| machine.hears(&thing, who, something(ALL), None));
        thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::Nothing);
        drains::<SHIPS>();
        assert!(!machine.rests.is_empty(&mut top()), "one is left");
        for one in &two {
            thing.watching.withdraw(&mut top(), &one.node)
        }
        let before = machine.things.live();
        drop((two, thing));
        drains::<SHIPS>();
        assert_eq!(machine.things.live(), before - 1, "the list has kept it");
        assert!(machine.rests.is_empty(&mut top()), "a rest is left behind")
    }
    machine.ends(())
}
/// All have left. A thing that still ends changes twice in one drain, and nobody waits for it.
fn nobody_waits_at_the_end<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let thing = machine.thing();
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    thing.changes_at_a_drain(&mut top().lend(), BYTES, Comes::More);
    thing.changes_at_a_drain(&mut top().lend(), ALL, Comes::Nothing);
    drains::<SHIPS>();
    machine.ends(thing)
}
/// Whoever hears of the first thing changes another one, all in one drain. A portion is one here, so the first change has used it up.
fn one_drain_looks_once<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new();
    let things = [machine.thing(), machine.thing()];
    let all = [
        machine.hears(&things[1], 2, something(ALL), None),
        machine.hears(&things[0], 1, something(ALL), Some(things[1].clone())),
    ];
    things[0].changes_at_a_drain(&mut top().lend(), BYTES, Comes::Nothing);
    drains::<SHIPS>();
    assert_eq!(machine.heard(), [1], "who has heard in one drain");
    machine.rests.is_over(&mut top(), AllHaveLeft::IN_A_MODEL);
    machine.rests.goes_round(&mut top(), &machine.me);
    drains::<SHIPS>();
    assert_eq!(machine.heard(), [1, 2], "who has heard in the end");
    machine.ends((all, things))
}
