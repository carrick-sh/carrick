//! How a call in rt_sigtimedwait(2) sleeps, with a sender and a clock that the test plays itself.
extern crate std;

use super::*;
use crate::signal::state::SIGNAL;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Setup},
    one_each::own_errands,
};
use std::vec::Vec;

/// What happens while the thread looks.
#[derive(Clone, Copy)]
enum Meanwhile {
    Nothing,
    /// Somebody sends a signal that this look doesn't find any more.
    ASignal,
}
/// The times of all its looks. It finds something in the last one, or nothing at all. Its time is over as soon as it really sleeps.
fn looks(all: &'static [Meanwhile], finds_it_at_last: bool) -> Vec<ItsTime> {
    let seen = std::sync::Mutex::new(Vec::new());
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, me| {
        let word = me.word();
        let look = |at: &mut At<'_, Top>, its_time| {
            let mut seen = seen.lock().expect("nobody has failed");
            assert!(seen.len() < 9, "it runs in circles");
            if let Some(Meanwhile::ASignal) = all.get(seen.len()) {
                word.post(at, SIGNAL)
            }
            seen.push(its_time);
            if finds_it_at_last && seen.len() == all.len() {
                return Looked::Interrupted;
            }
            match its_time {
                ItsTime::IsOver => Looked::TimeOver,
                ItsTime::None | ItsTime::IsLeft => Looked::Sleeps,
            }
        };
        let sleeps = |at: &mut At<'_, Top>| {
            if !word.take_alert(SIGNAL) {
                return Ended::TimedOut;
            }
            word.post(at, SIGNAL);
            wait_any(at, me, &[], until_a_signal()).expect_err("it's told already")
        };
        let end = has_an_answer(at, word, ItsTime::IsLeft, look, sleeps);
        let right = if finds_it_at_last {
            Looked::Interrupted
        } else {
            Looked::TimeOver
        };
        assert_eq!(end, Ok(right));
        word.take_attention();
    });
    seen.into_inner().expect("nobody has failed")
}
/// A signal comes just after the look has found nothing. The thread looks once more before it sleeps.
#[test]
fn a_signal_after_the_look_is_heard() {
    alone("signal::queue::tests::a_signal_after_the_look_is_heard", || {
        let times = looks(&[Meanwhile::ASignal, Meanwhile::Nothing], true);
        assert_eq!(times, [ItsTime::IsLeft; 2], "it sleeps beside a signal")
    })
}
/// Somebody else has that signal. Then the thread sleeps, and doesn't look again before its time is over. That is its last look.
#[test]
fn an_alert_is_heard_once() {
    alone("signal::queue::tests::an_alert_is_heard_once", || {
        let times = looks(&[Meanwhile::ASignal], false);
        assert_eq!(times, [ItsTime::IsLeft, ItsTime::IsLeft, ItsTime::IsOver], "when it looks")
    })
}
