//! A board (`board.rs`) that changes at a drain point, with more who wait than one hold looks at. Here a hold looks at one.
//!
//! Those who wait are objects, and say that they have heard.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, drain, top, whole},
};
use crate::{Board, finishes};
use carrick_mem::{Pool, Pooled, Ref};
use carrick_sync::{At, Drain, InRounds, Node, ObjectL, Observer, OnlyLooks, Rounds, State};
use std::{
    boxed::Box,
    sync::{Arc, Mutex},
    vec::Vec,
};

crate::scenarios! {
    a_rest_is_finished_later = a_rest_is_finished_later::<SHIPS>, None;
    two_threads_change_one_board = || two_threads_change_one_board::<SHIPS>(&[ONE, TWO, ONE, TWO]), Some(3);
    a_change_as_the_last_part_ends = || two_threads_change_one_board::<SHIPS>(&[TWO, TWO]), None;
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
type Its<const SHIPS: bool> = Ref<Board<Flags, S<SHIPS>>>;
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
/// A board where so many wait, each for one of the flags. Number 0 is the first.
fn with<const SHIPS: bool>(
    waits: &[Flags],
    does: impl FnOnce(&Its<SHIPS>, &'static World<SHIPS>, &Log),
) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    runs(world.me(0));
    let boards: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    let all: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    let board = Ref::new(&mut top(), boards, Board::new(Flags(0))).expect("there is memory");
    let log = Log::default();
    for (who, want) in (0..).zip(waits) {
        let new = Hears {
            who,
            log: log.clone(),
            node: Node::new(),
        };
        let new = Ref::new(&mut top(), all, new).expect("there is memory");
        fn node<const SHIPS: bool>(hears: &Hears<SHIPS>) -> &Node<Flags, ObjectL, S<SHIPS>> {
            &hears.node
        }
        board.enrol(&mut top(), &new, node, *want)
    }
    does(&board, world, &log);
    join_all::<SHIPS>();
    let mut heard = log.lock().unwrap().clone();
    heard.sort_unstable();
    let all: Vec<u8> = (0..).zip(waits).map(|(who, _)| who).collect();
    assert_eq!(heard, all, "who has heard");
    drop(board);
    drain();
    nothing_is_left::<SHIPS>()
}
/// As a close does it.
fn changes_at_a_drain<const SHIPS: bool>(board: &Its<SHIPS>, flag: Flags) {
    Board::changes_at_a_drain(board, &mut top().lend(), |flags| flags.0 |= flag.0);
    drain()
}
/// Its call goes back.
fn goes_back<const SHIPS: bool>() {
    finishes::<S<SHIPS>>(&mut top().lend());
    drain()
}

/// One CPU. The first one hears at once, and the others before the call goes back.
fn a_rest_is_finished_later<const SHIPS: bool>() {
    with::<SHIPS>(&[ONE; 3], |board, _, log| {
        changes_at_a_drain(board, ONE);
        assert_eq!(*log.lock().unwrap(), [0], "one hold looks at one");
        goes_back::<SHIPS>()
    })
}
/// The second thread changes the board while the first one has the rest, or the other way round.
///
/// If both who wait want only what the second one brings, few steps are left, and this tries every order. A limit on forced switches leaves out the one
/// that matters: the second thread comes right after the first one has looked at its last.
fn two_threads_change_one_board<const SHIPS: bool>(waits: &[Flags]) {
    with::<SHIPS>(waits, |board, world, _| {
        let its = board.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            changes_at_a_drain(&its, TWO);
            drop(its);
            goes_back::<SHIPS>()
        });
        changes_at_a_drain(board, ONE);
        goes_back::<SHIPS>()
    })
}
/// The second one is in a call, and goes on itself.
fn a_call_changes_it_beside_a_rest<const SHIPS: bool>() {
    with::<SHIPS>(&[ONE, TWO, ONE, TWO], |board, world, _| {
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
