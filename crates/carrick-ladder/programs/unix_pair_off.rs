#![no_std]
#![no_main]

//! Whether SIGIO may still come once a program has said that it wants no more: fcntl(2) and ioctl(2) (#5840, N5b). `unix_pair_owner` has who gets it at all.
//!
//! A process switches it off while another one writes and writes. Then a SIGIO ends this process, for a few calls, and after them it hears again. So one that
//! comes late ends it. Only luck finds one: this asks Linux, and `carrick-guest-linux`'s model of `tells` holds the rule. Each round waits until one has come.

mod shared;
mod shared_signals;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
use shared::*;
use shared_signals::{Action, DEFAULT, FCNTL, until};

const SOCKETPAIR: u64 = number(53, 199);
const IOCTL: u64 = number(16, 29);
const GETPPID: u64 = number(110, 173);
const FIONBIO: u64 = 0x5421;
const FIOASYNC: u64 = 0x5452;
const F_SETFL: u64 = 4;
const F_SETOWN: u64 = 8;
const O_NONBLOCK: u64 = 0o4000;
const SIGIO: u64 = 29;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_RESTART: u64 = 0x1000_0000;
const EAGAIN: i64 = -11;
const ROUNDS: u32 = 100;
/// Each of these needs a pair and a process of its own.
const CLOSES: u32 = 30;

static HAS_HEARD: AtomicU32 = AtomicU32::new(0);
extern "C" fn hears(_: i32) {
    HAS_HEARD.store(HAS_HEARD.load(Relaxed) + 1, Relaxed)
}
fn hears_again() {
    let action = Action {
        handler: hears as *const () as u64,
        flags: SA_RESTART | SA_RESTORER,
        restorer: shared_signals::back as *const () as u64,
        mask: 0,
    };
    action.set(SIGIO)
}
#[track_caller]
fn switch(which: u64, end: u64, on: i32) {
    must(call(IOCTL, [end, which, &raw const on as u64]));
}
fn belongs_to(end: u64, whom: u64) {
    must(call(FCNTL, [end, F_SETOWN, whom]));
}
/// This process owns the first end and never waits at it. Another process writes to the other end until nobody reads any more. How that ends it is in
/// `unix_pair`, and doesn't count here.
fn a_writer() -> (u64, u64) {
    let mut ends = [0i32; 2];
    must(call(SOCKETPAIR, [1, 1, 0, ends.as_mut_ptr() as u64]));
    let [end, other] = ends.map(|end| end as u64);
    let writer = fork();
    if writer == 0 {
        must(call(CLOSE, [end]));
        // A page each time, so it soon has to wait. With single bytes the other process would do nothing for long but hear of them.
        let page = Memory([b'a'; PAGE]);
        let at = page.0.as_ptr() as u64;
        while call(WRITE, [other, at, PAGE as u64]) > 0 {}
        exit(0)
    }
    must(call(CLOSE, [other]));
    switch(FIONBIO, end, 1);
    belongs_to(end, must(call(GETPID, [])));
    (end, writer)
}
/// It reads meanwhile, so whoever writes always gets room again.
fn until_one_comes(end: u64) {
    let before = HAS_HEARD.load(Relaxed);
    let mut room = [0u8; PAGE];
    let at = room.as_mut_ptr() as u64;
    until(|| {
        // Nothing is there just now, or some bytes are. With any other answer, also with the end, nobody writes any more, and this would go on for ever.
        let got = call(READ, [end, at, PAGE as u64]);
        if got != EAGAIN && must(got) == 0 {
            exit(1)
        }
        HAS_HEARD.load(Relaxed) != before
    })
}
/// A SIGIO would end this process now.
fn a_few_calls() {
    Action::plain(DEFAULT).set(SIGIO);
    for _ in 0..3 {
        must(call(GETPPID, []));
    }
    hears_again()
}
/// In a process of its own. `off` switches it off at this end, and `on` makes it as it was.
fn lives(words: &[u8], on: fn(u64), off: fn(u64)) {
    let child = fork();
    if child == 0 {
        hears_again();
        let (end, writer) = a_writer();
        switch(FIOASYNC, end, 1);
        for _ in 0..ROUNDS {
            until_one_comes(end);
            off(end);
            a_few_calls();
            on(end)
        }
        off(end);
        must(call(CLOSE, [end]));
        end_of(writer);
        exit(0)
    }
    say(words, end_of(child).into())
}
fn closes() {
    let child = fork();
    if child == 0 {
        hears_again();
        for _ in 0..CLOSES {
            let (end, writer) = a_writer();
            switch(FIOASYNC, end, 1);
            until_one_comes(end);
            must(call(CLOSE, [end]));
            a_few_calls();
            end_of(writer);
        }
        exit(0)
    }
    say(b"  it closes this end ", end_of(child).into())
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    title(b"how somebody ends who wants no more SIGIO:");
    lives(
        b"  FIOASYNC with 0 ",
        |end| switch(FIOASYNC, end, 1),
        |end| switch(FIOASYNC, end, 0),
    );
    lives(
        b"  F_SETFL without O_ASYNC ",
        |end| switch(FIOASYNC, end, 1),
        |end| {
            must(call(FCNTL, [end, F_SETFL, O_NONBLOCK]));
        },
    );
    lives(
        b"  F_SETOWN with nobody ",
        |end| belongs_to(end, must(call(GETPID, []))),
        |end| belongs_to(end, 0),
    );
    closes()
}
