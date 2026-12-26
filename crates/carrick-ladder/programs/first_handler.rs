#![no_std]
#![no_main]

//! The first program with a signal handler: it sets one for SIGUSR1 with a return stub, sends itself that signal, and writes
//! a line inside the handler and a second line after returning.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

extern "C" fn handle(_: i32) {
    title(b"in the handler");
}

fn main(_: Start) {
    block_only(NONE_AT_ALL);
    Action {
        handler: handle as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: NONE_AT_ALL,
    }
    .set(SIGUSR1);
    send(SIGUSR1);
    title(b"after the signal");
}
