#![no_std]
#![no_main]

//! A connect that doesn't wait comes about, and the other end closes or breaks off before the socket has asked how it went. Is that connect still told
//! to have worked, and which call tells the break? connect(2) says only that `SO_ERROR` tells whether it has worked.
//!
//! Nobody sleeps here but for what is on its way already.

mod shared;
mod shared_cpus;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_tcp::*;

#[derive(Clone, Copy)]
enum Does {
    Connects,
    Asks,
    Reads,
    Writes,
}
use Does::*;

#[derive(Clone, Copy)]
enum Other {
    StaysThere,
    Ends,
    BreaksOff,
    /// A byte has come before the break.
    SendsAndBreaksOff,
    /// It has closed, and then a byte has come back to it.
    EndsAndIsSentAByte,
    /// Both have ended their sending, and neither has broken anything off.
    EndsAsThisOneDoes,
}
use Other::*;

fn becomes(other: Other, all: &[Does]) {
    let listener = Tcp::listens(1);
    // It stops if that hasn't begun: nobody would ever come to the accept.
    let it = Tcp::begins(listener.address());
    let there = listener.accept();
    title(b"  a connect has begun:");
    match other {
        StaysThere => it.waits_for(OUT),
        Ends => {
            there.close();
            it.waits_for(RDHUP)
        }
        BreaksOff => {
            there.breaks_off();
            there.close();
            it.waits_for(ERR)
        }
        SendsAndBreaksOff => {
            must(there.sends(b"abc"));
            it.has_come(3);
            there.breaks_off();
            there.close();
            it.waits_for(ERR)
        }
        EndsAndIsSentAByte => {
            there.close();
            it.waits_for(RDHUP);
            must(it.sends(b"a"));
            it.waits_for(ERR)
        }
        EndsAsThisOneDoes => {
            there.close();
            it.waits_for(RDHUP);
            must(call(SHUTDOWN, [it.0, SHUT_WR]));
            it.waits_for(HUP)
        }
    }
    say(b"    poll ", it.signs());
    for one in all {
        match one {
            Connects => say(b"    connect ", it.connect(listener.address())),
            Asks => say(b"    SO_ERROR ", it.error()),
            Reads => say(b"    read ", it.takes()),
            Writes => say(b"    write ", it.sends(b"a")),
        }
        say(b"      poll ", it.signs())
    }
    if let StaysThere = other {
        there.close()
    }
    it.close();
    listener.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    for (words, other) in [
        (&b"the other end is there:"[..], StaysThere),
        (b"the other end has closed:", Ends),
        (b"the other end has broken off:", BreaksOff),
        (b"it has sent something and broken off:", SendsAndBreaksOff),
        (
            b"it has closed, and then a byte came back:",
            EndsAndIsSentAByte,
        ),
        (b"both have ended their sending:", EndsAsThisOneDoes),
    ] {
        title(words);
        for all in [
            &[Connects, Reads, Reads, Connects][..],
            &[Connects, Asks, Writes, Connects],
            &[Connects, Connects, Writes, Reads],
            &[Asks, Connects, Connects],
            &[Reads, Connects, Connects],
        ] {
            becomes(other, all)
        }
    }
}
