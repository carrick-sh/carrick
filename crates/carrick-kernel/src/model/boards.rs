//! Something that changes at a drain point, with more who wait than one hold looks at (`rest.rs`). Here a hold looks at one. It's a board, or the second
//! side of an object that has two.
//!
//! Those who wait are objects, and say that they have heard.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, drain, top, whole},
};
use crate::{
    Board, finishes,
    rest::{HasARest, Rest},
};
use carrick_mem::{Pool, Pooled, Ref};
use carrick_sync::{
    At, Drain, Gate, InRounds, Left, Node, ObjectL, Observer, OnlyLooks, Rounds, State,
};
use core::mem::offset_of;
use std::{
    boxed::Box,
    sync::{Arc, Mutex},
    vec::Vec,
};

crate::scenarios! {
    a_rest_is_finished_later = a_rest_is_finished_later::<SHIPS>, None;
    both_sides_have_a_rest = both_sides_have_a_rest::<SHIPS>, None;
    two_threads_change_one_board = || two_threads_change::<IsABoard<SHIPS>, SHIPS>(&[ONE, TWO, ONE, TWO]), Some(3);
    a_change_as_the_last_part_ends = || two_threads_change::<IsABoard<SHIPS>, SHIPS>(&[TWO, TWO]), None;
    two_threads_change_one_side = || two_threads_change::<TwoSides<SHIPS>, SHIPS>(&[ONE, TWO, ONE, TWO]), Some(3);
    a_side_changes_as_its_last_part_ends = || two_threads_change::<TwoSides<SHIPS>, SHIPS>(&[TWO, TWO]), None;
    a_call_changes_it_beside_a_rest = a_call_changes_it_beside_a_rest::<SHIPS>, Some(3);
}
type S<const SHIPS: bool> = Loom<SHIPS>;

/// Two flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flags(u8);
const ONE: Flags = Flags(1);
const TWO: Flags = Flags(2);
impl InRounds for Flags {
    const A_PORTION: usize = 1;
}
impl OnlyLooks for Flags {}
impl State for Flags {
    type Shared = Rounds;
    type Want = Flags;
    type Got = ();
    const NAME: &'static str = "two flags";
    fn ready(&self, _: &Rounds, Flags(want): &Flags) -> bool {
        self.0 & want != 0
    }
    fn take(&mut self, _: &Rounds, _: &Flags) {}
}
type IsABoard<const SHIPS: bool> = Board<Flags, S<SHIPS>>;
type Log = Arc<Mutex<Vec<u8>>>;
struct Hears<const SHIPS: bool> {
    who: u8,
    log: Log,
    node: Node<Flags, ObjectL, S<SHIPS>>,
}
impl<const SHIPS: bool> Pooled for Hears<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const SHIPS: bool> Observer<Flags> for Hears<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Self::Ref, _: &mut At<'_, Drain>, (): ()) {
        this.log.lock().unwrap().push(this.who)
    }
}
fn node<const SHIPS: bool>(hears: &Hears<SHIPS>) -> &Node<Flags, ObjectL, S<SHIPS>> {
    &hears.node
}
/// What changes here.
trait Changes<const SHIPS: bool>: Pooled + Sync + Sized {
    fn new() -> Self;
    fn enrol(&self, who: &Ref<Hears<SHIPS>>, want: Flags);
    fn changes(this: &Ref<Self>, at: &mut At<'_, Drain>, flag: Flags);
}
impl<const SHIPS: bool> Changes<SHIPS> for IsABoard<SHIPS> {
    fn new() -> Self {
        Board::new(Flags(0))
    }
    fn enrol(&self, who: &Ref<Hears<SHIPS>>, want: Flags) {
        self.enrol(&mut top(), who, node, want)
    }
    fn changes(this: &Ref<Self>, at: &mut At<'_, Drain>, flag: Flags) {
        Board::changes_at_a_drain(this, at, |flags| flags.0 |= flag.0)
    }
}
/// As a pipe has those who read and those who write, in one object.
struct TwoSides<const SHIPS: bool> {
    first: Side<SHIPS>,
    second: Side<SHIPS>,
}
struct Side<const SHIPS: bool> {
    says: Gate<Flags, ObjectL, S<SHIPS>>,
    rest: Rest<S<SHIPS>>,
}
struct First;
struct Second;
impl<const SHIPS: bool> Pooled for TwoSides<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const SHIPS: bool> HasARest<First, S<SHIPS>> for TwoSides<SHIPS> {
    const PLACE: usize = offset_of!(Self, first.rest);
    fn rest(&self) -> &Rest<S<SHIPS>> {
        &self.first.rest
    }
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool {
        self.first.says.looks_on(at) != Left::Nobody
    }
}
impl<const SHIPS: bool> HasARest<Second, S<SHIPS>> for TwoSides<SHIPS> {
    const PLACE: usize = offset_of!(Self, second.rest);
    fn rest(&self) -> &Rest<S<SHIPS>> {
        &self.second.rest
    }
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool {
        self.second.says.looks_on(at) != Left::Nobody
    }
}
impl<const SHIPS: bool> TwoSides<SHIPS> {
    fn changes_one<Which>(this: &Ref<Self>, side: &Side<SHIPS>, at: &mut At<'_, Drain>, flag: Flags)
    where
        Self: HasARest<Which, S<SHIPS>>,
    {
        let left = side.says.changes_at_a_drain(at, |flags| flags.0 |= flag.0);
        if left != Left::Nobody {
            Rest::is_left::<Which, _>(this, at)
        }
    }
}
impl<const SHIPS: bool> Changes<SHIPS> for TwoSides<SHIPS> {
    fn new() -> Self {
        let side = |rest| Side {
            says: Gate::new(Flags(0)),
            rest,
        };
        TwoSides {
            first: side(Rest::of::<First, Self>()),
            second: side(Rest::of::<Second, Self>()),
        }
    }
    fn enrol(&self, who: &Ref<Hears<SHIPS>>, want: Flags) {
        self.second.says.enrol(&mut top(), who, node, want)
    }
    fn changes(this: &Ref<Self>, at: &mut At<'_, Drain>, flag: Flags) {
        Self::changes_one::<Second>(this, &this.second, at, flag)
    }
}
fn starts<const SHIPS: bool>() -> &'static World<SHIPS> {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    runs(world.me(0));
    world
}
fn new<T: Pooled, const SHIPS: bool>(what: impl FnOnce() -> T) -> Ref<T> {
    let pool: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    Ref::new(&mut top(), pool, what()).expect("there is memory")
}
/// So many wait, each for one of the flags. Number 0 is the first.
fn all_wait<const SHIPS: bool>(
    waits: &[Flags],
    log: &Log,
    mut enrols: impl FnMut(&Ref<Hears<SHIPS>>, Flags),
) {
    let all: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    for (who, want) in (0..).zip(waits) {
        let new = Hears {
            who,
            log: log.clone(),
            node: Node::new(),
        };
        let new = Ref::new(&mut top(), all, new).expect("there is memory");
        enrols(&new, *want)
    }
}
fn each_has_heard_once(waits: &[Flags], log: &Log) {
    let mut heard = log.lock().unwrap().clone();
    heard.sort_unstable();
    let all: Vec<u8> = (0..).zip(waits).map(|(who, _)| who).collect();
    assert_eq!(heard, all, "who has heard")
}
fn with<T: Changes<SHIPS>, const SHIPS: bool>(
    waits: &[Flags],
    does: impl FnOnce(&Ref<T>, &'static World<SHIPS>, &Log),
) {
    let world = starts::<SHIPS>();
    let it = new::<T, SHIPS>(T::new);
    let log = Log::default();
    all_wait(waits, &log, |who, want| T::enrol(&it, who, want));
    does(&it, world, &log);
    join_all::<SHIPS>();
    each_has_heard_once(waits, &log);
    drop(it);
    drain();
    nothing_is_left::<SHIPS>()
}
/// As a close does it.
fn changes_at_a_drain<T: Changes<SHIPS>, const SHIPS: bool>(it: &Ref<T>, flag: Flags) {
    T::changes(it, &mut top().lend(), flag);
    drain()
}
/// Its call goes back.
fn goes_back<const SHIPS: bool>() {
    finishes::<S<SHIPS>>(&mut top().lend());
    drain()
}

/// One CPU. The first one hears at once, and the others before the call goes back.
fn a_rest_is_finished_later<const SHIPS: bool>() {
    with::<IsABoard<SHIPS>, SHIPS>(&[ONE; 3], |board, _, log| {
        changes_at_a_drain(board, ONE);
        assert_eq!(*log.lock().unwrap(), [0], "one hold looks at one");
        goes_back::<SHIPS>()
    })
}
/// One CPU. Both sides change, and each has a rest, so one object is twice on the thread's list.
fn both_sides_have_a_rest<const SHIPS: bool>() {
    with::<TwoSides<SHIPS>, SHIPS>(&[TWO; 3], |it, _, log| {
        let of_the_first = Log::default();
        all_wait(&[ONE; 3], &of_the_first, |who, want| {
            it.first.says.enrol(&mut top(), who, node, want)
        });
        TwoSides::changes_one::<First>(it, &it.first, &mut top().lend(), ONE);
        drain();
        changes_at_a_drain(it, TWO);
        let heard = [&of_the_first, log].map(|log| log.lock().unwrap().len());
        assert_eq!(heard, [1, 1], "one hold looks at one");
        goes_back::<SHIPS>();
        each_has_heard_once(&[ONE; 3], &of_the_first)
    })
}
/// The second thread changes it while the first one has the rest, or the other way round.
///
/// If both who wait want only what the second one brings, few steps are left, and this tries every order. A limit on forced switches leaves out the one
/// that matters: the second thread comes right after the first one has looked at its last.
fn two_threads_change<T: Changes<SHIPS>, const SHIPS: bool>(waits: &[Flags]) {
    with::<T, SHIPS>(waits, |it, world, _| {
        let its = it.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            changes_at_a_drain(&its, TWO);
            drop(its);
            goes_back::<SHIPS>()
        });
        changes_at_a_drain(it, ONE);
        goes_back::<SHIPS>()
    })
}
/// The second one is in a call, and goes on itself.
fn a_call_changes_it_beside_a_rest<const SHIPS: bool>() {
    with::<IsABoard<SHIPS>, SHIPS>(&[ONE, TWO, ONE, TWO], |board, world, _| {
        let its = board.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            its.changes(&mut top(), |flags| flags.0 |= TWO.0);
            drop(its);
            goes_back::<SHIPS>()
        });
        changes_at_a_drain(board, ONE);
        goes_back::<SHIPS>()
    })
}
