//! A lookout (`SLICE5.md`, 5.7), and what can meet there. **It runs the kernel's own `lookout.rs`,** over `carrick-mem`'s memory.
//!
//! The things that are watched are the smallest that there can be: a gate that says something or nothing, and counts how often something has
//! come. A pipe's end is no more than that for a lookout. One kind of thing has two of these, and one is another lookout.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, sets_pockets, start_with},
    memory::take,
    platform::{Loom, World, pauses_of, top, whole},
};
use crate::{
    AllIdle, Finding, drain_here, finishes,
    lookout::{
        After, Asked, Awaits, Entry, Kind, Lookout, Lookouts, NotAdded, Nth, Onlookers, Saw, Sight,
        Taken, There, Thing, Times, Turn,
    },
    shape::{LONGEST, Refused},
    shown::{Rests, Shown, Wants},
};
use carrick_arch::Pages;
use carrick_mem::{PocketSize, Pool, Pooled, Ref, Sys, Tally};
use carrick_sync::{
    At, Current, Drain, DrainList, Gate, InRounds, Node, ObjectL, OnlyLooks, Platform, Prompt,
    Rounds, SizeL, State, Until, WatchL,
};
use core::{
    cell::Cell,
    ptr,
    sync::atomic::{AtomicU8, Ordering::Relaxed},
};
use std::{boxed::Box, sync::Arc};

crate::scenarios! {
    a_sleeper_hears_of_it = a_sleeper_hears_of_it::<SHIPS>, Some(2);
    the_last_one_goes_as_another_comes = the_last_one_goes_as_another_comes::<SHIPS>, Some(2);
    one_edge_and_two_takers = one_edge_and_two_takers::<SHIPS>, Some(2);
    something_comes_after_the_look = something_comes_after_the_look::<SHIPS>, Some(2);
    an_edge_is_gone_again = an_edge_is_gone_again::<SHIPS>, Some(2);
    one_of_two_gates_says_something = one_of_two_gates_says_something::<SHIPS>, Some(2);
    a_new_one_with_the_same_key = a_new_one_with_the_same_key::<SHIPS>, Some(2);
    both_ends_at_once = both_ends_at_once::<SHIPS>, Some(2);
    a_lookout_in_another_one = a_lookout_in_another_one::<SHIPS>, Some(2);
    two_of_them_in_each_other = two_of_them_in_each_other::<SHIPS>, Some(2);
    so_many_of_them_in_a_row = so_many_of_them_in_a_row::<SHIPS>, None;
    one_thing_in_two_of_them = one_thing_in_two_of_them::<SHIPS>, Some(2);
    the_last_one_that_it_may_watch = the_last_one_that_it_may_watch::<SHIPS>, Some(2);
    an_entry_is_asked_for_anew = an_entry_is_asked_for_anew::<SHIPS>, Some(2);
    a_line_and_little_room = a_line_and_little_room::<SHIPS>, None;
    a_line_of_edges_and_little_room = a_line_of_edges_and_little_room::<SHIPS>, None;
    somebody_asks_anew_for_an_edge = somebody_asks_anew_for_an_edge::<SHIPS>, None;
    a_lookout_that_is_watched_for_news = a_lookout_that_is_watched_for_news::<SHIPS>, None;
    something_comes_as_the_inner_one_is_asked = something_comes_as_the_inner_one_is_asked::<SHIPS>, Some(2);
    what_it_takes_counts = what_it_takes_counts::<SHIPS>, Some(2);
    one_in_line_is_behind_a_portion = one_in_line_is_behind_a_portion::<SHIPS>, Some(2);
    an_edge_is_behind_a_portion = an_edge_is_behind_a_portion::<SHIPS>, Some(2);
    a_grant_comes_after_the_end_of_an_entry = a_grant_comes_after_the_end_of_an_entry::<SHIPS>, Some(2);
    killed_between_two_parts = killed_between_two_parts::<SHIPS>, Some(2);
    a_thing_ends_between_two_parts = a_thing_ends_between_two_parts::<SHIPS>, Some(2);
    each_finishes_its_own = each_finishes_its_own::<SHIPS>, Some(2);
    a_short_sleep_between_two_parts = a_short_sleep_between_two_parts::<SHIPS>, Some(2);
    a_pocket_goes_between_two_parts = a_pocket_goes_between_two_parts::<SHIPS>, Some(2);
    a_long_sleep_after_an_end = a_long_sleep_after_an_end::<SHIPS>, Some(2);
}

type S<const SHIPS: bool> = Loom<SHIPS>;

#[derive(Clone, Copy, PartialEq)]
struct Toy {
    there: There,
    news: Times,
}
impl Toy {
    fn sight(&self) -> Sight {
        let Toy { there, news } = *self;
        Sight { there, news }
    }
}
impl InRounds for Toy {
    const A_PORTION: usize = 1;
}
impl OnlyLooks for Toy {}
impl State for Toy {
    type Shared = Rounds;
    type Want = Awaits;
    type Got = ();
    const NAME: &'static str = "a thing of the model";
    fn ready(&self, _: &Rounds, awaits: &Awaits) -> bool {
        awaits.is_met(self.sight())
    }
    fn take(&mut self, _: &Rounds, _: &Awaits) {}
}
/// The model brings it soon.
impl Prompt for Toy {}
type Its<const SHIPS: bool> = &'static Gate<Toy, ObjectL, S<SHIPS>>;
/// It stays until the next order has begun, as the machine does.
fn nothing_there<const SHIPS: bool>() -> Its<SHIPS> {
    Box::leak(Box::new(Gate::new(Toy {
        there: There::Nothing,
        news: Times::default(),
    })))
}
fn changes<const SHIPS: bool>(at: Its<SHIPS>, f: impl FnOnce(&mut Toy)) {
    let round = at.changes(&mut top(), f);
    at.goes_on(&mut top(), round)
}
/// What a write does. This CPU hears of it at its next drain point, and that's before the next portion.
fn comes<const SHIPS: bool>(at: Its<SHIPS>) {
    changes(at, |toy| {
        toy.there = There::Something;
        toy.news.once_more()
    })
}
/// What a read of everything does.
fn goes<const SHIPS: bool>(at: Its<SHIPS>) {
    changes(at, |toy| toy.there = There::Nothing)
}

struct Toys;
/// One sign for each gate, so a test sees which one has said something.
type Signs = u8;
enum Watched<const SHIPS: bool> {
    One(Its<SHIPS>),
    Two([Its<SHIPS>; 2]),
    Another(Ref<All<SHIPS>>),
}
#[derive(Default)]
struct Places<const SHIPS: bool> {
    first: Node<Toy, ObjectL, S<SHIPS>>,
    second: Node<Toy, ObjectL, S<SHIPS>>,
    another: Node<Shown<There>, ObjectL, S<SHIPS>>,
}
type All<const SHIPS: bool> = Lookout<Toys, S<SHIPS>>;
type One<const SHIPS: bool> = Entry<Toys, S<SHIPS>>;
impl<const SHIPS: bool> Kind<S<SHIPS>> for Toys {
    type Key = u8;
    type Data = u8;
    type Signs = Signs;
    type Thing = Watched<SHIPS>;
}
impl<const SHIPS: bool> Watched<SHIPS> {
    fn toy(&self, gate: Nth) -> Option<Its<SHIPS>> {
        match (self, gate) {
            (Watched::One(its) | Watched::Two([its, _]), Nth::First) => Some(its),
            (Watched::Two([_, its]), Nth::Second) => Some(its),
            (Watched::One(_), Nth::Second) | (Watched::Another(_), _) => None,
        }
    }
    fn another(&self, gate: Nth) -> Option<&Ref<All<SHIPS>>> {
        match (self, gate) {
            (Watched::Another(another), Nth::First) => Some(another),
            (Watched::Another(_), Nth::Second) | (Watched::One(_) | Watched::Two(_), _) => None,
        }
    }
}
fn place<const SHIPS: bool>(gate: Nth) -> fn(&One<SHIPS>) -> &Node<Toy, ObjectL, S<SHIPS>> {
    match gate {
        Nth::First => |one| &one.places.first,
        Nth::Second => |one| &one.places.second,
    }
}
impl<const SHIPS: bool> Thing<Toys, S<SHIPS>> for Watched<SHIPS> {
    type Places = Places<SHIPS>;
    type Counts = ();
    fn lookout(&self) -> Option<&Ref<All<SHIPS>>> {
        self.another(Nth::First)
    }
    fn counts(&self, gate: Nth, _: Signs) -> Option<()> {
        (self.another(gate).is_some() || self.toy(gate).is_some()).then_some(())
    }
    fn looks(&self, gate: Nth, at: &mut At<'_, WatchL>, (): ()) -> Saw<Signs> {
        let signs = match gate {
            Nth::First => 1,
            Nth::Second => 2,
        };
        let sight = match (self.another(gate), self.toy(gate)) {
            (Some(another), _) => another.watching.reads(at).sight(There::Something),
            (None, Some(toy)) => toy.reads(at).sight(),
            (None, None) => unreachable!("there is no such gate"),
        };
        Saw { sight, signs }
    }
    fn enrols(entry: &Ref<One<SHIPS>>, gate: Nth, at: &mut At<'_, WatchL>, (): (), awaits: Awaits) {
        if let Some(another) = entry.thing.another(gate) {
            let wants = Wants {
                counts: There::Something,
                until: awaits,
            };
            (another.watching).enrol(at, entry, |one: &One<SHIPS>| &one.places.another, wants)
        }
        if let Some(toy) = entry.thing.toy(gate) {
            toy.enrol(at, entry, place(gate), awaits)
        }
    }
    fn withdraws(entry: &One<SHIPS>, gate: Nth, at: &mut At<'_, WatchL>) {
        if let Some(another) = entry.thing.another(gate) {
            another.watching.withdraw(at, &entry.places.another);
        }
        if let Some(toy) = entry.thing.toy(gate) {
            toy.withdraw(at, place(gate)(entry));
        }
    }
    /// No model asks the idle check.
    fn audits(
        _: &Entry<Toys, S<SHIPS>>,
        _: Nth,
        _: &mut AllIdle<'_, S<SHIPS>>,
    ) -> Result<(), Finding> {
        Ok(())
    }
}

fn asked<const SHIPS: bool>(after: After, data: u8) -> Asked<Toys, S<SHIPS>> {
    Asked {
        counts: 3,
        data,
        after,
    }
}
/// A machine, and an empty lookout. This CPU has the first program.
fn begins<const SHIPS: bool>() -> (
    &'static World<SHIPS>,
    Current<'static, S<SHIPS>>,
    Ref<All<SHIPS>>,
) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    runs(world.me(0));
    let rests: &'static Rests<S<SHIPS>> = Box::leak(Box::default());
    RESTS.set(ptr::from_ref(rests).cast());
    let lookout = another::<SHIPS>();
    (world, world.me(0), lookout)
}
fn another<const SHIPS: bool>() -> Ref<All<SHIPS>> {
    let by = Tally::new(&mut top()).expect("there is memory");
    another_of(by, 100)
}
/// Bare: so many things may a container watch.
fn lookouts<const SHIPS: bool>(most: usize) -> &'static Lookouts<Toys, S<SHIPS>> {
    let all = Lookouts::new(&mut top(), rests(), most).expect("there is memory");
    Box::leak(Box::new(all))
}
/// Its container has this tally, and may watch so many things.
fn another_of<const SHIPS: bool>(by: Ref<Tally<S<SHIPS>>>, most: usize) -> Ref<All<SHIPS>> {
    let from: &'static Lookouts<Toys, S<SHIPS>> = lookouts(most);
    let lookout = Lookout::new(&mut top(), from, by).expect("there is memory");
    drains::<SHIPS>();
    lookout
}
std::thread_local! {
    /// This order's list of things with a rest. Loom runs all its threads on one.
    static RESTS: Cell<*const ()> = const { Cell::new(ptr::null()) };
}
fn rests<const SHIPS: bool>() -> &'static Rests<S<SHIPS>> {
    // SAFETY: `begins` has put it there for this order, and it's never dropped.
    unsafe { &*RESTS.get().cast() }
}
/// What this CPU has to do before it goes on. There is no thread of the kernel's here, so each CPU also has a turn at what is left for that
/// thread. `model/shown.rs` has the thread.
fn drains<const SHIPS: bool>() {
    loop {
        drain_here::<S<SHIPS>>(&mut top().lend());
        if !rests::<SHIPS>().has_a_turn(&mut top().lend()) {
            return;
        }
    }
}
fn in_turn<const SHIPS: bool, R>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    f: impl FnOnce(&Turn<'_, Toys, S<SHIPS>>, &mut At<'_, SizeL>) -> R,
) -> R {
    Lookout::in_turn(of, &mut top(), me, f).expect("nobody is killed")
}
/// Of a file that nobody has watched yet. The entries keep it, once somebody does.
fn onlookers<const SHIPS: bool>() -> Ref<Onlookers<Toys, S<SHIPS>>> {
    let from: &'static Lookouts<Toys, S<SHIPS>> = lookouts(0);
    Onlookers::new(&mut top(), from).expect("there is memory")
}
/// The end of the file that this one watches.
fn file_ends<const SHIPS: bool>(entry: &One<SHIPS>) {
    Onlookers::ends(entry.watched_by().clone(), &mut top().lend());
    finishes::<S<SHIPS>>(&mut top().lend())
}
fn adds<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    key: u8,
    thing: Watched<SHIPS>,
    after: After,
) -> Ref<One<SHIPS>> {
    let by = onlookers();
    let added = in_turn(of, me, |turn, at| {
        turn.adds(at, key, (thing, &by), asked(after, key))
    });
    drains::<SHIPS>();
    added.expect("there is room")
}
/// Lookouts of one kernel, each with a file of its own.
struct Nested<const SHIPS: bool> {
    set: Ref<All<SHIPS>>,
    file: Ref<Onlookers<Toys, S<SHIPS>>>,
}
impl<const SHIPS: bool> Nested<SHIPS> {
    fn some<const N: usize>() -> [Self; N] {
        let from: &'static Lookouts<Toys, S<SHIPS>> = lookouts(100);
        [(); N].map(|()| {
            let by = Tally::new(&mut top()).expect("there is memory");
            let set = Lookout::new(&mut top(), from, by).expect("there is memory");
            let file = Onlookers::new(&mut top(), from).expect("there is memory");
            drains::<SHIPS>();
            Nested { set, file }
        })
    }
    fn also(&self) -> Self {
        let Nested { set, file } = self;
        Nested {
            set: set.clone(),
            file: file.clone(),
        }
    }
    fn puts(&self, me: &Current<'static, S<SHIPS>>, key: u8, inner: &Self) -> Result<(), NotAdded> {
        let what = (Watched::Another(inner.set.clone()), &inner.file);
        let added = in_turn(&self.set, me, |turn, at| {
            turn.adds(at, key, what, asked(After::Stays, key))
        });
        let added = added.map(drop);
        drains::<SHIPS>();
        added
    }
    fn takes_out(&self, me: &Current<'static, S<SHIPS>>, key: u8) {
        in_turn(&self.set, me, |turn, at| turn.removes(at, key)).expect("it's there");
        drains::<SHIPS>()
    }
    /// Its last descriptor is closed.
    fn closes(&self) {
        ends(self.set.clone());
        Onlookers::ends(self.file.clone(), &mut top().lend());
        finishes::<S<SHIPS>>(&mut top().lend());
        drains::<SHIPS>()
    }
}
/// Everything that is in line now, one after the other, as a call with much room does it: what each is, and its signs.
fn takes<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
) -> std::vec::Vec<(u8, Signs)> {
    takes_so_many(of, me, usize::MAX)
}
/// The same with little room.
fn takes_so_many<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    room: usize,
) -> std::vec::Vec<(u8, Signs)> {
    let all = in_turn(of, me, |turn, at| {
        let (mut way, mut all) = (turn.begins(at), std::vec![]);
        while all.len() < room
            && let Some(taken) = turn.next(at, &mut way)
        {
            let Taken { data, signs, .. } = taken;
            all.push((data, signs));
            turn.settles(at, taken)
        }
        all
    });
    drains::<SHIPS>();
    all
}
/// The same, and it sleeps until there is something.
fn waits<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
) -> std::vec::Vec<(u8, Signs)> {
    loop {
        let all = takes(of, me);
        if !all.is_empty() {
            return all;
        }
        (of.sleeps(&mut top(), me, Until::default())).expect("nobody is killed")
    }
}
/// All its entries go, and this thread finishes that.
fn ends<const SHIPS: bool>(of: Ref<All<SHIPS>>) {
    Lookout::ends(of, &mut top().lend());
    finishes::<S<SHIPS>>(&mut top().lend())
}
/// The only handle that a program has on a lookout. As its last count goes, the lookout ends.
struct Handle<const SHIPS: bool>(Option<Ref<All<SHIPS>>>);
impl<const SHIPS: bool> Pooled for Handle<SHIPS> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Lookout::ends(self.0.take().expect("it ends once"), at)
    }
}
fn handle<const SHIPS: bool>(of: Ref<All<SHIPS>>) -> Ref<Handle<SHIPS>> {
    let pool: &'static Pool<Handle<SHIPS>> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    Ref::new(&mut top(), pool, Handle(Some(of))).expect("there is memory")
}
/// A lookout that watches so many things of its own, and nothing else has a count on it.
fn full<const SHIPS: bool>(
    me: &Current<'static, S<SHIPS>>,
    many: u8,
) -> (Ref<Handle<SHIPS>>, std::vec::Vec<Its<SHIPS>>) {
    let lookout = another::<SHIPS>();
    let toys = (0..many).map(|key| {
        let toy = nothing_there();
        drop(adds(&lookout, me, key, Watched::One(toy), After::Stays));
        toy
    });
    let toys = toys.collect();
    (handle(lookout), toys)
}
/// Nobody is on the way any more. So what everybody sees is what is in the list.
fn agrees<const SHIPS: bool>(of: &Ref<All<SHIPS>>) {
    drains::<SHIPS>();
    of.check(&mut top())
}
/// All of them end, and nothing of them is left.
fn over<const SHIPS: bool, const N: usize>(all: [Ref<All<SHIPS>>; N], rest: impl Sized) {
    for one in &all {
        agrees(one);
        ends(one.clone())
    }
    drop((all, rest));
    drains::<SHIPS>();
    nothing_is_left::<SHIPS>()
}

/// Something comes as somebody falls asleep.
fn a_sleeper_hears_of_it<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::Stays);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    assert_eq!(waits(&lookout, &me), [(7, 1)], "what somebody heard");
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 1)], "it's still there");
    over([lookout], entry)
}
/// One CPU empties what is in line, and another one brings something else, each with a number for what everybody may see. Somebody sleeps until
/// there is something, and there is.
fn the_last_one_goes_as_another_comes<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let [one, two] = [nothing_there(), nothing_there()];
    let entries = [(1, one), (2, two)].map(|(key, toy)| {
        // Only the second one is for the sleeper.
        adds(&lookout, &me, key, Watched::One(toy), After::WaitsForNewer)
    });
    comes(one);
    drains::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        goes(one);
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        comes(two);
        drains::<SHIPS>()
    });
    while !waits(&lookout, &me).contains(&(2, 1)) {}
    join_all::<SHIPS>();
    over([lookout], entries)
}
/// One of the two gets it, and nobody else ever.
fn one_edge_and_two_takers<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::WaitsForNewer);
    comes(toy);
    drains::<SHIPS>();
    let counts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (its, of) = (counts.clone(), lookout.clone());
    beside::<SHIPS>(move || {
        runs(world.me(1));
        its.fetch_add(
            takes(&of, &world.me(1)).len(),
            std::sync::atomic::Ordering::Relaxed,
        );
        drop(of);
        drains::<SHIPS>()
    });
    let mine = takes(&lookout, &me).len();
    join_all::<SHIPS>();
    let all = mine + counts.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(all, 1, "so many have taken one edge");
    over([lookout], entry)
}
/// Somebody has looked, and something newer comes before they settle it. That is for the next one.
fn something_comes_after_the_look<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::WaitsForNewer);
    comes(toy);
    drains::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    let heard = in_turn(&lookout, &me, |turn, at| {
        let mut way = turn.begins(at);
        let taken = turn.next(at, &mut way).expect("it's in line");
        let heard = taken.heard();
        turn.settles(at, taken);
        heard
    });
    join_all::<SHIPS>();
    drains::<SHIPS>();
    let news = toy.reads(&mut top()).news;
    let next = takes(&lookout, &me).len();
    assert_eq!(
        next,
        usize::from(news > heard),
        "news that nobody has heard of"
    );
    over([lookout], entry)
}
/// Something comes, and is gone before anybody looks. Whoever watches for something newer has heard of the time before that. It hears nothing
/// now, and its CPU goes on.
fn an_edge_is_gone_again<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::WaitsForNewer);
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 1)], "the first time");
    goes(toy);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        goes(toy);
        drains::<SHIPS>()
    });
    let _ = takes(&lookout, &me);
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [], "nothing is there");
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 1)], "the next time");
    over([lookout], entry)
}
/// Two gates, of which only one says something. The first one says nothing any more as the second one begins.
fn one_of_two_gates_says_something<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let [first, second] = [nothing_there(), nothing_there()];
    let entry = adds(
        &lookout,
        &me,
        7,
        Watched::Two([first, second]),
        After::Stays,
    );
    comes(first);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 1)], "the first one");
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(second);
        drains::<SHIPS>()
    });
    goes(first);
    drains::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 2)], "the second one");
    comes(first);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 3)], "both");
    goes(first);
    goes(second);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [], "neither");
    over([lookout], entry)
}
/// An entry goes, and another one gets its key. Meanwhile something comes for the old one, and the old one's thing ends.
fn a_new_one_with_the_same_key<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let [old, new] = [nothing_there(), nothing_there()];
    let entry = adds(&lookout, &me, 7, Watched::One(old), After::Stays);
    let of = lookout.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(old);
        drains::<SHIPS>();
        file_ends(&entry);
        drop((of, entry));
        drains::<SHIPS>()
    });
    let by = onlookers();
    let entry = in_turn(&lookout, &me, |turn, at| {
        // The other CPU may have been faster.
        let _ = turn.removes(at, 7);
        turn.adds(at, 7, (Watched::One(new), &by), asked(After::Stays, 8))
    });
    let entry = entry.unwrap_or_else(|why: NotAdded| panic!("{why:?}"));
    drains::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [], "the new one has nothing");
    comes(new);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(8, 1)], "the new one");
    over([lookout], (entry, by))
}
/// A thing ends, the lookout ends, and something has come, all at once.
///
/// This CPU keeps the entry until the other one is done. Loom doesn't see the order that the last count of a [`Ref`] gives, so whoever frees the
/// entry is a matter for Miri.
fn both_ends_at_once<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::Stays);
    let (of, its) = (lookout.clone(), entry.clone());
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        file_ends(&its);
        drop((of, its));
        drains::<SHIPS>()
    });
    ends(lookout.clone());
    join_all::<SHIPS>();
    over([lookout], entry)
}
/// Something comes for an entry of the inner one, and goes again, as somebody takes from the outer one. In the end neither has anything.
fn a_lookout_in_another_one<const SHIPS: bool>() {
    let (world, me, outer) = begins::<SHIPS>();
    let (inner, toy) = (another(), nothing_there());
    let entries = [
        adds(&inner, &me, 1, Watched::One(toy), After::Stays),
        adds(
            &outer,
            &me,
            2,
            Watched::Another(inner.clone()),
            After::Stays,
        ),
    ];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>();
        goes(toy);
        drains::<SHIPS>()
    });
    let all = takes(&outer, &me);
    assert!(matches!(&*all, [] | [(2, 1)]), "{all:?}");
    join_all::<SHIPS>();
    agrees(&inner);
    assert_eq!(takes(&outer, &me), [], "the inner one has nothing");
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(takes(&outer, &me), [(2, 1)], "the inner one has something");
    over([outer, inner], entries)
}
/// Whoever took it hears nothing more until it's asked for anew, whatever comes meanwhile.
fn an_entry_is_asked_for_anew<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::WaitsToBeAsked);
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(7, 1)], "the first time");
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    assert_eq!(takes(&lookout, &me), [], "nobody has asked for it");
    in_turn(&lookout, &me, |turn, at| {
        turn.asks_anew(at, 7, asked(After::WaitsToBeAsked, 8))
            .expect("it's there")
    });
    drains::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(8, 1)], "somebody has asked for it");
    over([lookout], entry)
}
/// Five things, and room for two. As real Linux has it: `epoll_line`.
const COME: [u8; 5] = [3, 1, 5, 2, 4];
fn five<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    after: After,
) -> [Its<SHIPS>; 5] {
    let toys = [1, 2, 3, 4, 5].map(|key| {
        let toy = nothing_there();
        drop(adds(of, me, key, Watched::One(toy), after));
        toy
    });
    for key in COME {
        comes(toys[usize::from(key) - 1]);
        drains::<SHIPS>()
    }
    toys
}
/// Whom a call with so much room hears of.
fn hears<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    room: usize,
) -> std::vec::Vec<u8> {
    let all = takes_so_many(of, me, room);
    all.into_iter().map(|(key, _)| key).collect()
}
/// They come first in, first out. What has been taken goes to the end, as long as something is there.
fn a_line_and_little_room<const SHIPS: bool>() {
    let (_, me, lookout) = begins::<SHIPS>();
    let toys = five(&lookout, &me, After::Stays);
    assert_eq!(hears(&lookout, &me, 2), [3, 1], "the first time");
    assert_eq!(hears(&lookout, &me, 2), [5, 2], "the second time");
    assert_eq!(hears(&lookout, &me, 2), [4, 3], "the third time");
    assert_eq!(hears(&lookout, &me, 2), [1, 5], "the fourth time");
    comes(toys[0]);
    drains::<SHIPS>();
    assert_eq!(hears(&lookout, &me, 8), [2, 4, 3, 1, 5], "all of them");
    over([lookout], ());

    // Somebody takes what one of them has before anybody has heard of it. When it has something again, it comes last.
    let lookout = another::<SHIPS>();
    let toys = five(&lookout, &me, After::Stays);
    assert_eq!(hears(&lookout, &me, 2), [3, 1], "the first time");
    goes(toys[4]);
    drains::<SHIPS>();
    assert_eq!(hears(&lookout, &me, 2), [2, 4], "5 has nothing");
    comes(toys[4]);
    drains::<SHIPS>();
    assert_eq!(hears(&lookout, &me, 8), [3, 1, 2, 4, 5], "5 has something");
    // Whoever asks anew for one that is in line leaves it at its place.
    asks_anew(&lookout, &me, 2, After::Stays);
    assert_eq!(hears(&lookout, &me, 8), [3, 1, 2, 4, 5], "2 was asked anew");
    over([lookout], ())
}
fn asks_anew<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    key: u8,
    after: After,
) {
    let asked = in_turn(of, me, |turn, at| {
        turn.asks_anew(at, key, asked(after, key))
    });
    assert_eq!(asked, Ok(()), "it's there");
    drains::<SHIPS>()
}
/// Each comes once, and whoever had no room for it hears of it the next time.
fn a_line_of_edges_and_little_room<const SHIPS: bool>() {
    for (after, once_more) in [
        (After::WaitsForNewer, &[1][..]),
        (After::WaitsToBeAsked, &[]),
    ] {
        let (_, me, lookout) = begins::<SHIPS>();
        let toys = five(&lookout, &me, after);
        assert_eq!(hears(&lookout, &me, 2), [3, 1], "the first time");
        assert_eq!(hears(&lookout, &me, 2), [5, 2], "the second time");
        assert_eq!(hears(&lookout, &me, 2), [4], "the third time");
        assert_eq!(hears(&lookout, &me, 2), [], "each has come once");
        comes(toys[0]);
        drains::<SHIPS>();
        assert_eq!(hears(&lookout, &me, 8), once_more, "something newer");
        assert_eq!(hears(&lookout, &me, 8), [], "nothing newer");
        over([lookout], ())
    }
}
/// Somebody has heard of an edge, and asks for it anew. All that is there is news to them.
fn somebody_asks_anew_for_an_edge<const SHIPS: bool>() {
    let (_, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::WaitsForNewer);
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(hears(&lookout, &me, 8), [7], "the first time");
    assert_eq!(hears(&lookout, &me, 8), [], "heard already");
    asks_anew(&lookout, &me, 7, After::WaitsForNewer);
    assert_eq!(hears(&lookout, &me, 8), [7], "asked anew");
    assert_eq!(hears(&lookout, &me, 8), [], "heard already");
    goes(toy);
    asks_anew(&lookout, &me, 7, After::WaitsForNewer);
    assert_eq!(hears(&lookout, &me, 8), [], "nothing is there");
    over([lookout], entry)
}
/// The outer one hears of whatever comes into the inner one's line, once each. As real Linux has it: `epoll_line news`.
fn a_lookout_that_is_watched_for_news<const SHIPS: bool>() {
    for inner_after in [After::Stays, After::WaitsForNewer] {
        let (_, me, outer) = begins::<SHIPS>();
        let (inner, toys) = (another(), [nothing_there(), nothing_there()]);
        for (key, toy) in [1, 2].into_iter().zip(toys) {
            drop(adds(&inner, &me, key, Watched::One(toy), inner_after))
        }
        let watched = Watched::Another(inner.clone());
        let entry = adds(&outer, &me, 9, watched, After::WaitsForNewer);
        let once = |who: &[u8], about: &str| {
            drains::<SHIPS>();
            assert_eq!(hears(&outer, &me, 8), who, "{about}");
            assert_eq!(hears(&outer, &me, 8), [], "{about}, and once more")
        };
        let [first, second] = toys;
        once(&[], "nothing has happened");
        comes(first);
        once(&[9], "to the first one");
        // It's in line already, or nobody has heard of it.
        asks_anew(&inner, &me, 1, inner_after);
        once(&[], "asked anew for the first one");
        comes(second);
        once(&[9], "to the second one");
        assert_eq!(hears(&inner, &me, 8), [1, 2], "what the inner one has");
        once(&[], "somebody has asked the inner one");
        asks_anew(&inner, &me, 1, inner_after);
        let is_edge = inner_after == After::WaitsForNewer;
        once(
            if is_edge { &[9] } else { &[] },
            "asked anew once it was heard",
        );
        let _ = hears(&inner, &me, 8);
        goes(first);
        once(&[], "the first one has nothing");
        goes(second);
        once(&[], "neither has anything");
        assert_eq!(hears(&inner, &me, 8), [], "what the inner one has");
        comes(first);
        once(&[9], "to the first one again");
        goes(first);
        drains::<SHIPS>();
        comes(first);
        once(&[9], "it had nothing, and has something");
        over([outer, inner], entry)
    }
}
/// Somebody takes from the inner one until it has nothing, and something new comes meanwhile. Either they have it, or the outer one says so.
fn something_comes_as_the_inner_one_is_asked<const SHIPS: bool>() {
    let (world, me, outer) = begins::<SHIPS>();
    let (inner, toy) = (another(), nothing_there());
    let watched = Watched::Another(inner.clone());
    let entries = [
        adds(&inner, &me, 1, Watched::One(toy), After::WaitsForNewer),
        adds(&outer, &me, 2, watched, After::WaitsForNewer),
    ];
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(hears(&outer, &me, 8), [2], "the first time");
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    while !hears(&inner, &me, 8).is_empty() {}
    join_all::<SHIPS>();
    drains::<SHIPS>();
    let says = hears(&outer, &me, 8).len();
    let has = hears(&inner, &me, 8).len();
    assert!(has <= says, "something new is there, and nobody says so");
    over([outer, inner], entries)
}
/// All that a lookout keeps counts for whoever made it, until the lookout is gone.
fn what_it_takes_counts<const SHIPS: bool>() {
    let (_, me, lookout) = begins::<SHIPS>();
    let by = lookout.held();
    assert_eq!(by.held(), Pages(1), "an empty one");
    // An entry is much smaller than a page, and has more than a hundred bytes.
    const MANY: u8 = 40;
    for key in 0..MANY {
        let toy = Watched::One(nothing_there());
        drop(adds(&lookout, &me, key, toy, After::Stays))
    }
    let many = by.held();
    assert!(
        many > Pages(1) && many < Pages(MANY.into()),
        "many entries take {many:?}"
    );
    for key in 0..MANY {
        in_turn(&lookout, &me, |turn, at| turn.removes(at, key)).expect("it's there")
    }
    drains::<SHIPS>();
    assert_eq!(by.held(), Pages(1), "they are gone");
    agrees(&lookout);
    ends(lookout);
    drains::<SHIPS>();
    assert_eq!(by.held(), Pages(0), "and so is the lookout");
    over::<SHIPS, 0>([], by)
}
/// A container may watch one thing more, and two CPUs add one each, to two lookouts. One of them hears that it's too many. Once the other has
/// gone, there is room again.
fn the_last_one_that_it_may_watch<const SHIPS: bool>() {
    let (world, me, first) = begins::<SHIPS>();
    let by = Tally::new(&mut top()).expect("there is memory");
    let [one, two] = [(); 2].map(|()| another_of(by.clone(), 1));
    let tries = |of: &Ref<All<SHIPS>>, me: &Current<'static, S<SHIPS>>| {
        let (toy, by) = (Watched::One(nothing_there()), onlookers());
        let added = in_turn(of, me, |turn, at| {
            turn.adds(at, 1, (toy, &by), asked(After::Stays, 1))
        });
        match added {
            Ok(_) => 1,
            Err(NotAdded::TooMany) => 0,
            Err(why) => panic!("{why:?}"),
        }
    };
    let (theirs, has) = (two.clone(), Arc::new(AtomicU8::new(0)));
    let tells = has.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        tells.store(tries(&theirs, &world.me(1)), Relaxed);
        drop(theirs);
        drains::<SHIPS>()
    });
    let mine = tries(&one, &me);
    join_all::<SHIPS>();
    assert_eq!(mine + has.load(Relaxed), 1, "so many have got the last one");
    let of = if mine == 1 { &one } else { &two };
    in_turn(of, &me, |turn, at| turn.removes(at, 1)).expect("it's there");
    assert_eq!(tries(&one, &me), 1, "there is room again");
    over([first, one, two], by)
}
/// Two threads put two of them into each other. One is refused, whoever comes first.
fn two_of_them_in_each_other<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let all = Nested::<SHIPS>::some::<2>();
    let [one, two] = &all;
    let (one_too, two_too) = (one.also(), two.also());
    let has = Arc::new(AtomicU8::new(0));
    let tells = has.clone();
    let hears = |added| match added {
        Ok(()) => 1,
        Err(NotAdded::DoesntFit(Refused::ARing)) => 0,
        Err(why) => panic!("{why:?}"),
    };
    beside::<SHIPS>(move || {
        runs(world.me(1));
        tells.store(hears(two_too.puts(&world.me(1), 2, &one_too)), Relaxed);
        drop((one_too, two_too));
        drains::<SHIPS>()
    });
    let mine = hears(one.puts(&me, 1, two));
    join_all::<SHIPS>();
    assert_eq!(mine + has.load(Relaxed), 1, "so many are in the other one");
    for one in &all {
        one.closes()
    }
    over([lookout], all)
}
/// Rows are joined, cut and joined again. `shape.rs` has the rule, and this is about whether a lookout knows its neighbours.
fn so_many_of_them_in_a_row<const SHIPS: bool>() {
    let (_, me, lookout) = begins::<SHIPS>();
    const ONE_MORE: usize = LONGEST + 1;
    let row = Nested::<SHIPS>::some::<ONE_MORE>();
    let [first, second, third, fourth, fifth, more] = &row;
    for (outer, inner) in [(first, second), (second, third), (fourth, fifth)] {
        outer.puts(&me, 1, inner).expect("two rows");
    }
    third.puts(&me, 1, fourth).expect("they are joined");
    let is_long = |added| matches!(added, Err(NotAdded::DoesntFit(Refused::TooLong)));
    let is_ring = |added| matches!(added, Err(NotAdded::DoesntFit(Refused::ARing)));
    assert!(is_long(more.puts(&me, 1, first)), "one more in front");
    assert!(is_long(fifth.puts(&me, 1, more)), "one more behind");
    assert!(is_ring(fifth.puts(&me, 1, first)), "a ring");
    let again = third.puts(&me, 1, fourth);
    assert!(matches!(again, Err(NotAdded::IsThere)), "it's there");
    // Where something has gone, there is room.
    third.takes_out(&me, 1);
    more.puts(&me, 1, first).expect("one was taken out");
    fifth.puts(&me, 1, more).expect_err("four are behind it");
    second.closes();
    fifth.puts(&me, 1, more).expect("one was closed");
    for one in [first, third, fourth, fifth, more] {
        one.closes()
    }
    over([lookout], row)
}
/// Two of them watch one thing. Each hears of it, whatever the other one does with it, and a call hears once of what stays in line.
fn one_thing_in_two_of_them<const SHIPS: bool>() {
    let (world, me, first) = begins::<SHIPS>();
    let (second, toy) = (another(), nothing_there());
    let entries = [
        adds(&first, &me, 1, Watched::One(toy), After::Stays),
        adds(&second, &me, 2, Watched::One(toy), After::WaitsForNewer),
    ];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    assert_eq!(waits(&first, &me), [(1, 1)], "the first one");
    assert_eq!(waits(&second, &me), [(2, 1)], "the second one");
    join_all::<SHIPS>();
    assert_eq!(takes(&first, &me), [(1, 1)], "the first one, once more");
    assert_eq!(takes(&second, &me), [], "the second one has heard of it");
    over([first, second], entries)
}

/// Two of them have the same thing in line, and wait until it says nothing any more. It does so as somebody takes from the second one, which is
/// behind the first portion. In the end neither has anything in line.
fn one_in_line_is_behind_a_portion<const SHIPS: bool>() {
    let (world, me, first) = begins::<SHIPS>();
    let (second, toy) = (another(), nothing_there());
    let entries = [
        adds(&first, &me, 1, Watched::One(toy), After::Stays),
        adds(&second, &me, 2, Watched::One(toy), After::Stays),
    ];
    comes(toy);
    drains::<SHIPS>();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        goes(toy);
        drains::<SHIPS>()
    });
    let all = takes(&second, &me);
    assert!(matches!(&*all, [] | [(2, 1)]), "{all:?}");
    join_all::<SHIPS>();
    for lookout in [&first, &second] {
        agrees(lookout);
        assert!(
            lookout
                .watching
                .reads(&mut top())
                .sight(There::Something)
                .there
                == There::Nothing
        );
        assert_eq!(takes(lookout, &me), [], "nothing is there")
    }
    over([first, second], entries)
}
/// Something comes, goes and comes again, and the one that watches for news is behind the first portion each time. It hears of it once.
fn an_edge_is_behind_a_portion<const SHIPS: bool>() {
    let (world, me, first) = begins::<SHIPS>();
    let (second, toy) = (another(), nothing_there());
    let entries = [
        adds(&first, &me, 1, Watched::One(toy), After::WaitsForNewer),
        adds(&second, &me, 2, Watched::One(toy), After::WaitsForNewer),
    ];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        goes(toy);
        comes(toy);
        drains::<SHIPS>()
    });
    let all = takes(&first, &me);
    assert!(matches!(&*all, [] | [(1, 1)]), "{all:?}");
    join_all::<SHIPS>();
    drains::<SHIPS>();
    assert_eq!(takes(&second, &me), [(2, 1)], "it's there");
    assert_eq!(takes(&second, &me), [], "somebody has heard of it");
    let _ = takes(&first, &me);
    // One change alone, so no later one can look at the second one in its place.
    comes(toy);
    drains::<SHIPS>();
    assert_eq!(takes(&first, &me), [(1, 1)], "news for the first one");
    assert_eq!(takes(&second, &me), [(2, 1)], "news for the second one");
    over([first, second], entries)
}
/// Something comes for an entry, goes again, and the entry is taken out. Whoever was told of it by then finds nothing to do.
fn a_grant_comes_after_the_end_of_an_entry<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::Stays);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    goes(toy);
    in_turn(&lookout, &me, |turn, at| turn.removes(at, 7)).expect("it's there");
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [], "nothing is watched");
    comes(toy);
    over([lookout], entry)
}
/// A thread ends a lookout in parts, and is killed at any moment meanwhile. It finishes that all the same.
fn killed_between_two_parts<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let (handle, toys) = full(&me, 2);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        world.word[0].kill(&mut top());
        drains::<SHIPS>()
    });
    drop(handle);
    finishes::<S<SHIPS>>(&mut top().lend());
    // Nobody watches them. This CPU would find out here if they still had an entry.
    toys.into_iter().for_each(comes);
    join_all::<SHIPS>();
    over([lookout], ())
}
/// A lookout ends in parts, and meanwhile one of its things ends too, and something comes to it. Its entry goes once.
fn a_thing_ends_between_two_parts<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toys = [nothing_there(), nothing_there()];
    let entries = [(1, toys[0]), (2, toys[1])]
        .map(|(key, toy)| adds(&lookout, &me, key, Watched::One(toy), After::Stays));
    let (of, its) = (lookout.clone(), entries[1].clone());
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toys[1]);
        file_ends(&its);
        drop((of, its));
        drains::<SHIPS>()
    });
    ends(lookout.clone());
    join_all::<SHIPS>();
    over([lookout], entries)
}
/// Two threads each end a lookout. Each one does the parts of its own, and pauses after each.
fn each_finishes_its_own<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let [small, large] = [1, 3].map(|many| full(&me, many).0);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let many = pauses_of(|| {
            drop(small);
            finishes::<S<SHIPS>>(&mut top().lend())
        });
        assert_eq!(many, 1, "it has done parts that aren't its own")
    });
    let many = pauses_of(|| {
        drop(large);
        finishes::<S<SHIPS>>(&mut top().lend())
    });
    assert_eq!(many, 3, "it has done parts that aren't its own");
    join_all::<SHIPS>();
    over([lookout], ())
}
/// Between two parts a thread sleeps for what always comes soon. That's all right, and the rest is still its own after it.
fn a_short_sleep_between_two_parts<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let (handle, _) = full(&me, 2);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    // The first part is done as the thread falls asleep, and not before that.
    drop(handle);
    toy.wait_prompt(&mut top(), &me, Awaits::Something);
    finishes::<S<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    over([lookout], ())
}
/// A thread has ended a lookout, and its CPU gives its pocket back between two parts, because another one finds no memory. That CPU has nothing on
/// its way then. The other parts are the thread's, which has them as it has all that it uses.
fn a_pocket_goes_between_two_parts<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    sets_pockets::<SHIPS>(PocketSize {
        pages: Pages(4),
        ..PocketSize::NONE
    });
    let (handle, toys) = full(&me, 3);
    // A CPU gets its pocket at the end of a drain, and this is the first page for it.
    drop(take::<SHIPS>().expect("there is memory"));
    drains::<SHIPS>();
    let toy = toys[0];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    drop(handle);
    drains::<SHIPS>();
    // SAFETY: looking doesn't sleep.
    let has_a_rest = || unsafe { S::<SHIPS>::drain_list(DrainList::has_a_rest) };
    assert!(has_a_rest(), "a CPU has done what a thread has to finish");
    let gives = S::<SHIPS>::memory().frames.empty_pocket(&mut top().lend());
    assert!(gives, "this CPU had no pocket");
    assert!(has_a_rest(), "a CPU has done what a thread has to finish");
    finishes::<S<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    over([lookout], ())
}
/// A thread has ended a lookout, and sleeps for long. It finishes the first before that, and nobody has to remind it.
fn a_long_sleep_after_an_end<const SHIPS: bool>() {
    let (world, me, lookout) = begins::<SHIPS>();
    let toy = nothing_there();
    let entry = adds(&lookout, &me, 7, Watched::One(toy), After::Stays);
    let (handle, _) = full(&me, 3);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        comes(toy);
        drains::<SHIPS>()
    });
    drop(handle);
    assert_eq!(waits(&lookout, &me), [(7, 1)], "what somebody heard");
    // If something was there at once, it hasn't slept.
    finishes::<S<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    over([lookout], entry)
}
