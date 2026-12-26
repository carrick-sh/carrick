//! Two threads ask for random bytes at the same moment, each on a CPU of its own.
use super::{
    machine::{beside, join_all, kernel, nothing_is_left, runs, start},
    platform::{World, top, whole},
};
use std::{cell::Cell, rc::Rc};

scenarios! {
    two_ask_at_once = two_ask::<ONE>, None;
}
/// What the first block of a key makes. Nobody gets the same by chance.
type Got = [u8; 16];

/// Whoever comes second finds the key gone, or the next one there, and never the one that somebody has. Then the first one asks
/// again, and gets a third one.
fn two_ask<const ONE: bool>() {
    start::<ONE>(|_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*std::sync::Arc::into_raw(World::<ONE>::new()) };
    let asks = |cpu: usize| -> Got {
        let mut got = [0; 16];
        kernel::<ONE>().random(&mut top(), &world.me(cpu), &mut got);
        got
    };
    let theirs = Rc::new(Cell::new([0; 16]));
    let their_place = theirs.clone();
    beside::<ONE>(move || {
        runs(world.me(1));
        their_place.set(asks(1))
    });
    runs(world.me(0));
    let mine = asks(0);
    join_all::<ONE>();
    let all = [mine, theirs.get(), asks(0)];
    for (n, got) in all.iter().enumerate() {
        assert_ne!(*got, [0; 16], "it got nothing");
        assert!(!all[..n].contains(got), "somebody else has the same bytes")
    }
    nothing_is_left::<ONE>()
}
