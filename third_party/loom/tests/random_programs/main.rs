#![deny(warnings, rust_2018_idioms)]
//! Small random programs, always the same ones. For each kind, two questions:
//!
//! - Does the model reach every outcome that C++ allows? `standard` works those out from the text of
//!   the standard. It knows nothing of loom.
//! - Does it reach the same outcomes, with and without a limit on forced switches, as when it really
//!   tries every order? This also covers what the standard knows nothing of: yields, tokens, limits.
//!
//! To look at more of them: `RANDOM_PROGRAMS=5000 cargo test -p loom --test random_programs`.

mod program;
mod run;
mod standard;

use program::{program, Kind, Op};
use run::{outcomes, Search};
use std::collections::BTreeSet;

/// How many of each kind.
fn how_many(usual: u64) -> std::ops::Range<u64> {
    let asked = std::env::var("RANDOM_PROGRAMS").map(|n| n.parse().expect("a number"));
    0..asked.unwrap_or(usual)
}

fn shows_all_that_the_standard_allows(kind: Kind) {
    let mut more = 0u64;
    for seed in how_many(200) {
        let program = program(kind, seed);
        let want = standard::allowed(&program);
        let got = outcomes(&program, Search::OursWithin(None));

        // One order with a race is enough to stop the model.
        if want.contains(&None) {
            assert!(got.is_err(), "{kind:?} {seed}: no race in {program:#?}");
            continue;
        }
        let want: BTreeSet<_> = want.into_iter().flatten().collect();
        let got = got.unwrap_or_else(|why| panic!("{kind:?} {seed}: {why} in {program:#?}"));
        let missing: Vec<_> = want.difference(&got).collect();
        assert!(
            missing.is_empty(),
            "{kind:?} {seed}: {missing:?} is missing in {program:#?}"
        );
        more += u64::from(got.len() > want.len());
    }
    // `rt::order` doesn't know what every load and every fence says about the order of two stores
    // that nobody has compared. So the model may, rarely, show what can't be. It costs a false alarm.
    assert!(
        more <= how_many(200).end / 100,
        "{more} programs of {kind:?} show more than is allowed"
    );
}

fn tries_every_order_that_matters(kind: Kind) {
    for seed in how_many(100) {
        let program = program(kind, seed);
        // Without a limit, a longer program can have millions of orders. That each thread drops its
        // own count makes the same difference.
        let most = if kind == Kind::Counts { 2 } else { 4 };
        let small = program.iter().map(Vec::len).sum::<usize>() <= most;
        let limits = [Some(0), Some(1), Some(2), None];
        for limit in limits.into_iter().filter(|l| small || l.is_some()) {
            let every = outcomes(&program, Search::EveryOrderWithin(limit));
            let ours = outcomes(&program, Search::OursWithin(limit));
            match (&every, &ours) {
                // Which failure comes first may differ.
                (Err(_), Err(_)) => {}
                _ => assert_eq!(
                    every, ours,
                    "{kind:?} {seed}, limit {limit:?}: every order, then ours, in {program:#?}"
                ),
            }
        }
    }
}

/// Whoever gives way instead of yielding may do more, and nothing less. So a model that changes from
/// one to the other loses no order, with the same limit.
#[test]
fn giving_way_shows_all_that_a_yield_does() {
    for seed in how_many(400) {
        let gives_way = program(Kind::Pauses, seed);
        let yields = gives_way.iter().map(|ops| {
            let yields = |op: &Op| match op {
                Op::GiveWay => Op::Yield,
                op => *op,
            };
            ops.iter().map(yields).collect::<Vec<_>>()
        });
        let yields: Vec<_> = yields.collect();
        for limit in [Some(0), Some(1), Some(2)] {
            // Some of them wait for ever, either way.
            let Ok(want) = outcomes(&yields, Search::OursWithin(limit)) else {
                continue;
            };
            let Ok(got) = outcomes(&gives_way, Search::OursWithin(limit)) else {
                continue;
            };
            let missing: Vec<_> = want.difference(&got).collect();
            assert!(
                missing.is_empty(),
                "{seed}, limit {limit:?}: only a yield shows {missing:?} in {gives_way:#?}"
            );
        }
    }
}

macro_rules! tests {
    ($($name:ident: $($kind:ident)*;)*) => { $(mod $name {
        use super::*;
        $(#[test]
        #[allow(non_snake_case)]
        fn $kind() {
            $name(Kind::$kind)
        })*
    })* };
}
tests! {
    shows_all_that_the_standard_allows: Atomics Fences Cells Locks;
    tries_every_order_that_matters: Atomics Fences Cells Locks TryLocks RwLocks Yields Tokens Counts Messages Pauses;
}
