#![no_std]
#![no_main]

//! Whoever sleeps in accept(2) or connect(2), and what ends that before its time: a signal whose handler asks to go on or doesn't, as signal(7) says, and
//! a longer queue, of which no page speaks.
//!
//! `/proc` says that a thread sleeps in its call, before and after. So nobody guesses.

mod shared;
mod shared_cpus;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use core::sync::atomic::{AtomicU32, Ordering};
use shared::*;
use shared_cpus::takes_cpu;
use shared_in_call::InCall;
use shared_signals::{Action, SA_RESTORER, SIGUSR1, back, until};
use shared_tcp::*;

const ACCEPT: u64 = number(43, 202);
const SA_RESTART: u64 = 0x1000_0000;

fn or_0(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    must(call(CLOSE, [answer as u64]));
    0
}

fn gets_longer() {
    title(b"the queue is full, and gets longer:");
    let listener = Tcp::listens(0);
    let inside = Tcp::gets_in(listener.address());
    let it = Tcp::begins(listener.address());
    say(b"  poll ", it.signs());
    say(b"  listen ", call(LISTEN, [listener.0, 1]));
    it.waits_for(OUT);
    say(b"  connect ", it.connect(listener.address()));
    for one in [it, inside, listener] {
        one.close()
    }
}

static HANDLED: AtomicU32 = AtomicU32::new(0);
extern "C" fn is_handled(_: i32) {
    HANDLED.fetch_add(1, Ordering::SeqCst);
}
/// It gets the signal where it sleeps, and its handler has run. Whether it sleeps on.
#[track_caller]
fn is_handled_by(one: &InCall) -> i64 {
    let before = HANDLED.load(Ordering::SeqCst);
    one.gets(SIGUSR1);
    until(|| HANDLED.load(Ordering::SeqCst) != before);
    one.waits().into()
}
fn signals() {
    for (words, flags) in [
        (
            &b"a signal comes, and its handler doesn't ask to go on:"[..],
            0,
        ),
        (b"its handler asks to go on:", SA_RESTART),
    ] {
        title(words);
        let handler = Action {
            handler: is_handled as *const () as u64,
            flags: flags | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        };
        handler.set(SIGUSR1);
        let listener = Tcp::listens(0);
        let at = listener.address();
        let one = InCall::new(ACCEPT, [listener.0]);
        let sleeps = is_handled_by(&one);
        say(b"  accept sleeps on ", sleeps);
        let inside = Tcp::gets_in(at);
        say(b"  and says ", or_0(one.answer()));
        let next = if sleeps == 1 {
            inside.close();
            Tcp::gets_in(at)
        } else {
            inside
        };
        let it = Tcp::new(0);
        let one = InCall::new(CONNECT, [it.0, &raw const at as u64, Address::LEN]);
        say(b"  connect sleeps on ", is_handled_by(&one));
        listener.accept().close();
        say(b"  and says ", one.answer());
        it.waits_for(OUT);
        say(b"  and once more ", it.connect(at));
        say(b"  and then ", it.connect(at));
        for one in [it, next, listener] {
            one.close()
        }
    }
}
pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    gets_longer();
    signals()
}
