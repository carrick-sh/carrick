//! The test of `kernel/memory.rs` about waiting: one CPU gives what another has just looked for.
use crate::cx::Cx;
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_mem::Sys;
use carrick_sync::{Gate, ObjectL, State, Until};
use core::{
    ptr::{from_ref, null_mut},
    sync::atomic::{
        AtomicPtr,
        Ordering::{Acquire, Release},
    },
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_token_comes_just_as_somebody_looks" => a_token_comes_just_as_somebody_looks(cx),
        _ => return false,
    }
    true
}

/// It's there, with the number of the round, until somebody takes it.
struct Token(Option<u32>);
impl State for Token {
    type Want = ();
    type Got = Option<u32>;
    const NAME: &'static str = "a token between two CPUs";
    fn ready(&self, (): &()) -> bool {
        let is_there = self.0.is_some();
        OneEach::here_is(Place::LooksAtTheToken);
        is_there
    }
    fn take(&mut self, (): &()) -> Option<u32> {
        self.0.take()
    }
}
/// The first CPU has looked, and hasn't gone to sleep yet.
static GAP: Meeting = Meeting::new("a token comes just as somebody has looked for it");
/// Whoever looks for something and finds nothing is in the queue before anybody can bring it. So nobody sleeps
/// beside what they wait for.
///
/// In each round the first CPU stops after its look, still under the gate's lock, until the second one is in line for
/// that lock with the token. So the second is the next to get in, whatever the first does then. The others watch.
pub fn a_token_comes_just_as_somebody_looks(cx: &mut Cx) {
    static MADE: AtomicPtr<Gate<Token, ObjectL, OneEach>> = AtomicPtr::new(null_mut());
    if cx.cpu.0 == 0 {
        let gate = OneEach::memory().keep(&mut cx.at, Gate::new(Token(None)));
        MADE.store(from_ref(gate.expect("room")).cast_mut(), Release)
    }
    cx.meet();
    // SAFETY: it's there for ever.
    let gate = unsafe { MADE.load(Acquire).as_ref() }.expect("the first CPU has made it");
    let rounds = 1..=cx.rounds();
    match cx.cpu.0 {
        0 => {
            let mut gap = GAP.stays(cx.rounds());
            for round in rounds {
                let got = OneEach::during(
                    Place::LooksAtTheToken,
                    || gap.stay(),
                    || gate.wait(&mut cx.at, &cx.me, (), Until::default()),
                );
                assert_eq!(got.expect("nobody kills it"), Some(round));
                cx.round_done()
            }
        }
        1 => {
            let mut gap = GAP.comes(cx.rounds());
            for round in rounds {
                gap.wait();
                let mut in_line = false;
                let comes = || {
                    in_line = true;
                    gap.come()
                };
                OneEach::during(Place::InLine, comes, || {
                    gate.with(&mut cx.at, |token, _| token.0 = Some(round))
                });
                assert!(in_line, "the gate was open while somebody looked");
                cx.round_done()
            }
        }
        _ => rounds.for_each(|_| cx.round_done()),
    }
}
