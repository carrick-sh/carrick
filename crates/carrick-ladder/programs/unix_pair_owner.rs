#![no_std]
#![no_main]

//! Who gets SIGIO from an end of a pair of Unix sockets, and what it says: fcntl(2), `F_SETOWN`, and ioctl(2), `FIOASYNC` (#5840, N5b). When it comes at all
//! is in `unix_pair_signs`.

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::*;
use shared_tcp::{SHUT_RD, SHUT_WR, SHUTDOWN};

const SOCKETPAIR: u64 = number(53, 199);
const IOCTL: u64 = number(16, 29);
const FIONBIO: u64 = 0x5421;
const FIOASYNC: u64 = 0x5452;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const O_NONBLOCK: u64 = 0o4000;
const O_ASYNC: u64 = 0o20000;
const SIGIO: u64 = 29;
/// A signal may come while this process waits for a child.
const SA_RESTART: u64 = 0x1000_0000;

/// Nobody waits at either end.
#[track_caller]
fn pair() -> [u64; 2] {
    let mut ends = [0i32; 2];
    must(call(SOCKETPAIR, [1, 1, 0, ends.as_mut_ptr() as u64]));
    for end in ends {
        switch(FIONBIO, end as u64, 1);
    }
    ends.map(|end| end as u64)
}
#[track_caller]
fn switch(which: u64, end: u64, on: i32) {
    must(call(IOCTL, [end, which, &raw const on as u64]));
}
#[track_caller]
fn close(ends: [u64; 2]) {
    for end in ends {
        must(call(CLOSE, [end]));
    }
}
fn own_number() -> u64 {
    must(call(GETPID, []))
}
/// A pair, and this process hears of its first end.
#[track_caller]
fn heard_pair() -> [u64; 2] {
    let [a, b] = pair();
    must(call(FCNTL, [a, F_SETOWN, own_number()]));
    switch(FIOASYNC, a, 1);
    [a, b]
}
fn writes(end: u64, len: u64) -> i64 {
    static BYTES: [u8; PAGE] = [b'a'; PAGE];
    call(WRITE, [end, BYTES.as_ptr() as u64, len])
}
fn reads(end: u64, len: u64) -> i64 {
    let mut room = [0u8; PAGE];
    call(READ, [end, room.as_mut_ptr() as u64, len])
}
/// How many have come, and what each says.
fn say_each(words: &[u8]) {
    say(words, how_many());
    let me = own_number() as i32;
    heard(|info, _| {
        say(b"    signal ", info.signal.into());
        say(b"    errno ", info.error.into());
        say(b"    code ", info.code.into());
        say(
            b"    its number is this process's ",
            (info.pid == me).into(),
        );
        say(b"    its number is 0 ", (info.pid == 0).into());
        say(b"    user ", info.uid.into());
        say(b"    value ", info.value as i64);
    });
}

fn what_it_says() {
    title(b"what it says:");
    let [a, b] = heard_pair();
    must(writes(b, 1));
    say_each(b"  the other one writes ");
    must(call(SHUTDOWN, [b, SHUT_WR]));
    say_each(b"  it ends its writing ");
    close([b, a]);
    say_each(b"  it closes, and then this end ");
}
fn who_has_it() {
    title(b"who has it:");
    let [a, b] = pair();
    say(b"  at first ", call(FCNTL, [a, F_GETOWN]));
    switch(FIOASYNC, a, 1);
    must(writes(b, 1));
    say_heard(b"  without an owner ");
    let me = own_number();
    say(b"  this process ", call(FCNTL, [a, F_SETOWN, me]));
    say_heard(b"  something lies there already ");
    must(writes(b, 1));
    say_heard(b"  another byte ");
    say(b"  it's this one ", is(call(FCNTL, [a, F_GETOWN]), me));
    say(b"  the other end has ", call(FCNTL, [b, F_GETOWN]));
    say(b"  nobody's number ", call(FCNTL, [a, F_SETOWN, NOBODY]));
    say(
        b"  it's still this one ",
        is(call(FCNTL, [a, F_GETOWN]), me),
    );
    say(b"  nobody ", call(FCNTL, [a, F_SETOWN, 0]));
    say(b"  then it has ", call(FCNTL, [a, F_GETOWN]));
    must(writes(b, 1));
    say_heard(b"  a byte for nobody ");
    close([a, b]);

    let [a, b] = pair();
    must(call(FCNTL, [a, F_SETOWN, me]));
    must(writes(b, 1));
    say_heard(b"  an owner, and nobody has switched it on ");
    close([a, b])
}
fn flags() {
    title(b"the flags:");
    let [a, b] = heard_pair();
    let flags = |end| call(FCNTL, [end, F_GETFL]);
    say(b"  once it's on ", flags(a));
    say(b"  of the other end ", flags(b));
    say(b"  F_SETFL ", call(FCNTL, [a, F_SETFL, O_NONBLOCK]));
    say(b"  then ", flags(a));
    must(writes(b, 1));
    say_heard(b"  a byte ");
    say(
        b"  F_SETFL with O_ASYNC ",
        call(FCNTL, [a, F_SETFL, O_NONBLOCK | O_ASYNC]),
    );
    say(b"  then ", flags(a));
    must(writes(b, 1));
    say_heard(b"  a byte ");
    switch(FIOASYNC, a, 0);
    say(b"  FIOASYNC with 0, and then ", flags(a));
    must(writes(b, 1));
    say_heard(b"  a byte ");
    switch(FIOASYNC, a, 1);
    let twin = must(call(DUP, [a]));
    must(call(CLOSE, [a]));
    must(writes(b, 1));
    say_heard(b"  a byte, and only another number of this end is left ");
    say(
        b"  FIOASYNC from nowhere ",
        call(IOCTL, [twin, FIOASYNC, NOWHERE]),
    );
    close([twin, b])
}
fn when_else() {
    title(b"when else:");
    let [a, b] = heard_pair();
    say(b"  a write without a byte ", writes(b, 0));
    say_heard(b"  it has sent ");
    must(writes(b, 10));
    must(writes(b, 10));
    say_heard(b"  two writes, and nobody reads ");
    must(call(SHUTDOWN, [b, SHUT_RD]));
    say_heard(b"  the other one wants to read no more ");
    must(call(SHUTDOWN, [a, SHUT_WR]));
    say_heard(b"  this one ends its writing ");
    must(call(SHUTDOWN, [a, SHUT_RD]));
    say_heard(b"  this one wants to read no more ");
    must(call(CLOSE, [a]));
    say_heard(b"  this one closes ");
    must(call(CLOSE, [b]));

    let [a, b] = heard_pair();
    let mut sent = 0;
    loop {
        let more = writes(a, PAGE as u64);
        if more <= 0 {
            say(b"  there is no room ", more);
            break;
        }
        sent += more
    }
    let mut left = sent - reads(b, 1);
    say_heard(b"  one byte is read ");
    while how_many() == 0 && left > 0 {
        left -= must(reads(b, PAGE as u64)) as i64
    }
    say(b"  it comes before all is read ", (left > 0).into());
    say(
        b"  more than a tenth is read by then ",
        (left < sent / 10 * 9).into(),
    );
    say_heard(b"  then ");
    while left > 0 {
        left -= must(reads(b, PAGE as u64)) as i64
    }
    say_heard(b"  the rest is read ");
    close([a, b])
}
fn several() {
    title(b"several processes:");
    let [a, b] = heard_pair();
    let child = fork();
    if child == 0 {
        must(writes(b, 1));
        say_heard(b"  the child writes, and hears ");
        exit(0)
    }
    ended(child, 0);
    say_heard(b"  its parent hears ");
    let child = fork();
    if child == 0 {
        must(call(FCNTL, [a, F_SETOWN, own_number()]));
        must(writes(b, 1));
        say_heard(b"  a child takes it over, and hears ");
        exit(0)
    }
    ended(child, 0);
    say_heard(b"  its parent hears ");
    say(
        b"  that child has ended, and it is ",
        call(FCNTL, [a, F_GETOWN]),
    );
    say(b"  a byte ", writes(b, 1));
    say_heard(b"  its parent hears ");
    close([a, b]);

    let child = fork();
    if child == 0 {
        Action::plain(DEFAULT).set(SIGIO);
        let [_a, b] = heard_pair();
        writes(b, 1);
        exit(7)
    }
    say(b"  without a handler it ends by ", end_of(child).into());
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::heard(SA_RESTART).set(SIGIO);
    what_it_says();
    who_has_it();
    flags();
    when_else();
    several()
}
