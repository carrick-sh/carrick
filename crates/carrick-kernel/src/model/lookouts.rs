//! A lookout (`SLICE5.md`, 5.7), and what can meet there. **It runs the kernel's own `lookout.rs`,** over `carrick-mem`'s memory.
//!
//! The things that are watched are the smallest that there can be: a gate that says something or nothing, and counts how often something has
//! come. A pipe's end is no more than that for a lookout. One kind of thing has two of these, and one is another lookout.
use super::{
    machine::{beside, join_all, nothing_is_left, on_pause, runs, start_with},
    platform::{Loom, World, top, whole},
};
use crate::{
    drain_here, finishes,
    lookout::{
        After, Asked, Awaits, Entry, Grants, Kind, Leaves, Lookout, Lookouts, NotAdded, Nth, Saw,
        Shown, Taken, There, Thing, Times, Turn,
    },
};
use carrick_arch::Pages;
use carrick_mem::{Pool, Pooled, Ref, Tally};
use carrick_sync::{At, Current, Drain, Gate, Node, ObjectL, Prompt, SizeL, State, Until, WatchL};
use std::{boxed::Box, cell::Cell};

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
    one_thing_in_two_of_them = one_thing_in_two_of_them::<SHIPS>, Some(2);
    an_entry_is_asked_for_anew = an_entry_is_asked_for_anew::<SHIPS>, Some(2);
    what_it_takes_counts = what_it_takes_counts::<SHIPS>, Some(2);
    killed_between_two_parts = killed_between_two_parts::<SHIPS>, Some(2);
    a_thing_ends_between_two_parts = a_thing_ends_between_two_parts::<SHIPS>, Some(2);
    each_finishes_its_own = each_finishes_its_own::<SHIPS>, Some(2);
    a_short_sleep_between_two_parts = a_short_sleep_between_two_parts::<SHIPS>, Some(2);
    a_long_sleep_after_an_end = a_long_sleep_after_an_end::<SHIPS>, Some(2);
}

/// These have to stop, and say why.
mod stops {
    use super::{a_long_sleep_between_two_parts, whole};
    const WHY: &str = "REST: a thread goes to sleep, and has something to finish";
    fn many() {
        whole(a_long_sleep_between_two_parts::<false>)
    }
    fn ships() {
        whole(a_long_sleep_between_two_parts::<true>)
    }
    carrick_model::stops! {
        a_long_sleep_with_many_locks = many, WHY;
        a_long_sleep_as_it_ships = ships, WHY;
    }
}

type S<const SHIPS: bool> = Loom<SHIPS>;

struct Toy {
    there: There,
    news: Times,
}
impl State for Toy {
    type Shared = ();
    type Want = Awaits;
    type Got = ();
    const NAME: &'static str = "a thing of the model";
    fn ready(&self, _: &(), awaits: &Awaits) -> bool {
        awaits.is_met(self.there, self.news)
    }
    fn take(&mut self, _: &(), _: &Awaits) {}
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
/// What a write does. This CPU hears of it at its next drain point.
fn comes<const SHIPS: bool>(at: Its<SHIPS>) {
    at.with(&mut top(), |toy, _| {
        toy.there = There::Something;
        toy.news.once_more()
    })
}
/// What a read of everything does.
fn goes<const SHIPS: bool>(at: Its<SHIPS>) {
    at.with(&mut top(), |toy, _| toy.there = There::Nothing)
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
    another: Node<Shown, ObjectL, S<SHIPS>>,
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
    fn looks(&self, gate: Nth, at: &mut At<'_, WatchL>, _: Signs) -> Option<Saw<Signs>> {
        let signs = match gate {
            Nth::First => 1,
            Nth::Second => 2,
        };
        if let Some(another) = self.another(gate) {
            let news = another.shown.with(at, |shown, _| shown.news())?;
            return Some(Saw { signs, news });
        }
        let news = (self.toy(gate)?).with(at, |toy, _| {
            (toy.there == There::Something).then_some(toy.news)
        })?;
        Some(Saw { signs, news })
    }
    fn enrols(
        entry: &Ref<One<SHIPS>>,
        gate: Nth,
        at: &mut At<'_, WatchL>,
        _: Signs,
        awaits: Awaits,
    ) {
        if let Some(another) = entry.thing.another(gate) {
            (another.shown).enrol(at, entry, |one: &One<SHIPS>| &one.places.another, awaits)
        }
        if let Some(toy) = entry.thing.toy(gate) {
            toy.enrol(at, entry, place(gate), awaits)
        }
    }
    fn withdraws(entry: &One<SHIPS>, gate: Nth, at: &mut At<'_, WatchL>) {
        if let Some(another) = entry.thing.another(gate) {
            another.shown.withdraw(at, &entry.places.another);
        }
        if let Some(toy) = entry.thing.toy(gate) {
            toy.withdraw(at, place(gate)(entry));
        }
    }
}

fn asked<const SHIPS: bool>(after: After, data: u8) -> Asked<Toys, S<SHIPS>> {
    Asked {
        counts: 3,
        data,
        after,
        leaves: Leaves::WithItsThing,
        grants: Grants::Looks,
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
    let lookout = another::<SHIPS>();
    (world, world.me(0), lookout)
}
fn another<const SHIPS: bool>() -> Ref<All<SHIPS>> {
    let from: &'static Lookouts<Toys, S<SHIPS>> = Box::leak(Box::default());
    let by = Tally::new(&mut top()).expect("there is memory");
    let lookout = Lookout::new(&mut top(), from, by).expect("there is memory");
    drains::<SHIPS>();
    lookout
}
fn drains<const SHIPS: bool>() {
    drain_here::<S<SHIPS>>(&mut top().lend())
}
fn in_turn<const SHIPS: bool, R>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    f: impl FnOnce(&Turn<'_, Toys, S<SHIPS>>, &mut At<'_, SizeL>) -> R,
) -> R {
    Lookout::in_turn(of, &mut top(), me, f).expect("nobody is killed")
}
fn adds<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
    key: u8,
    thing: Watched<SHIPS>,
    after: After,
) -> Ref<One<SHIPS>> {
    let added = in_turn(of, me, |turn, at| {
        turn.adds(at, key, thing, asked(after, key))
    });
    drains::<SHIPS>();
    added.expect("there is room")
}
/// Everything that is in line now, one after the other, as a call with much room does it: what each is, and its signs.
fn takes<const SHIPS: bool>(
    of: &Ref<All<SHIPS>>,
    me: &Current<'static, S<SHIPS>>,
) -> std::vec::Vec<(u8, Signs)> {
    let all = in_turn(of, me, |turn, at| {
        let (mut way, mut all) = (turn.begins(at), std::vec![]);
        while let Some(taken) = turn.next(at, &mut way) {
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
/// How often this CPU has paused.
fn pauses_of(does: impl FnOnce()) -> u32 {
    loom::thread_local! { static MANY: Cell<u32> = Cell::new(0); }
    MANY.with(|many| many.set(0));
    on_pause(Some(|| MANY.with(|many| many.set(many.get() + 1))));
    does();
    on_pause(None);
    MANY.with(Cell::get)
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
    let news = toy.with(&mut top(), |toy, _| toy.news);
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
        of.loses(&mut top(), &entry);
        drop((of, entry));
        drains::<SHIPS>()
    });
    let entry = in_turn(&lookout, &me, |turn, at| {
        // The other CPU may have been faster.
        let _ = turn.removes(at, 7);
        turn.adds(at, 7, Watched::One(new), asked(After::Stays, 8))
    });
    let entry = entry.unwrap_or_else(|why: NotAdded| panic!("{why:?}"));
    drains::<SHIPS>();
    join_all::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [], "the new one has nothing");
    comes(new);
    drains::<SHIPS>();
    assert_eq!(takes(&lookout, &me), [(8, 1)], "the new one");
    over([lookout], entry)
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
        of.loses(&mut top(), &its);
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
/// All that a lookout keeps counts for whoever made it, until the entries are gone.
fn what_it_takes_counts<const SHIPS: bool>() {
    let (_, me, lookout) = begins::<SHIPS>();
    let by = lookout.held(&mut top());
    assert_eq!(by.held(), Pages(0), "nothing is watched");
    let entry = adds(
        &lookout,
        &me,
        7,
        Watched::One(nothing_there()),
        After::Stays,
    );
    assert_eq!(by.held(), Pages(1), "one entry");
    in_turn(&lookout, &me, |turn, at| turn.removes(at, 7)).expect("it's there");
    drains::<SHIPS>();
    assert_eq!(by.held(), Pages(0), "it's gone");
    over([lookout], (entry, by))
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
        of.loses(&mut top(), &its);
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
/// A thread has ended a lookout, and sleeps for long. It finishes the first before the second.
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
    finishes::<S<SHIPS>>(&mut top().lend());
    assert_eq!(waits(&lookout, &me), [(7, 1)], "what somebody heard");
    join_all::<SHIPS>();
    over([lookout], entry)
}
/// A thread has something to finish, and sleeps for long all the same. That's never right.
fn a_long_sleep_between_two_parts<const SHIPS: bool>() {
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
    waits(&lookout, &me);
    finishes::<S<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    over([lookout], entry)
}
