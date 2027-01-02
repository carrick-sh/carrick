#![no_std]
#![no_main]

//! An end that breaks off after a direction has ended, or while somebody sleeps in `recv`: shutdown(2) and socket(7) say what each of them does, and not
//! what is left to hear after both, or who hears of it first.
//!
//! `/proc` says that a thread sleeps in its call, before and after. So nobody guesses. And nobody else is at the CPU of the loopback's packets.

mod shared;
mod shared_cpus;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_in_call::InCall;
use shared_tcp::*;

#[track_caller]
fn all_of(it: Tcp) {
    say(b"    poll ", it.signs());
    say(b"    read ", it.takes());
    say(b"    write ", it.sends(b"a"));
    say(b"    SO_ERROR ", it.error());
}
static INTO: Memory<PAGE> = Memory([0; PAGE]);
fn receives(it: Tcp) -> InCall {
    /// The bytes go unseen: tcp(7).
    const MSG_TRUNC: u64 = 0x20;
    let at = &raw const INTO as u64;
    InCall::new(RECVFROM, [it.0, at, PAGE as u64, MSG_TRUNC])
}
fn a_sleeper() {
    title(b"a thread sleeps in recv, and another one closes the socket, which then breaks off:");
    let [here, there] = Tcp::pair();
    here.breaks_off();
    let one = receives(here);
    here.close();
    say(b"  it sleeps on ", one.waits().into());
    say(b"  poll at the other end ", there.signs());
    must(there.sends(b"hello"));
    say(b"  recv ", one.answer());
    there.waits_for(0);
    all_of(there);
    there.close()
}

#[derive(Clone, Copy)]
enum First {
    Reads,
    ReadsAndThenAsks,
    Writes,
    AsksForTheError,
}
/// Four ends that are alike, and a program that does its calls in another order at each. `poll` says after each call what is left to hear.
#[track_caller]
fn each_first(words: &[u8], makes: impl Fn() -> Tcp) {
    title(words);
    let orders = [
        First::Reads,
        First::ReadsAndThenAsks,
        First::Writes,
        First::AsksForTheError,
    ];
    for first in orders {
        let it = makes();
        say(b"  poll ", it.signs());
        let and_poll = |words: &[u8], answer: i64| {
            say(words, answer);
            say(b"      poll ", it.signs())
        };
        let reads = || and_poll(b"    read ", it.takes());
        let writes = || and_poll(b"    write ", it.sends(b"a"));
        let asks = || and_poll(b"    SO_ERROR ", it.error());
        match first {
            First::Reads => {
                reads();
                reads();
                writes();
                asks()
            }
            First::ReadsAndThenAsks => {
                reads();
                asks();
                reads();
                writes()
            }
            First::Writes => {
                writes();
                asks();
                reads();
                reads()
            }
            First::AsksForTheError => {
                asks();
                writes();
                reads();
                reads()
            }
        };
        it.close()
    }
}
#[track_caller]
fn ends(it: Tcp) {
    must(call(SHUTDOWN, [it.0, SHUT_WR]));
}
fn ends_and_breaks() {
    each_first(
        b"the other one has ended its sending, and closes with something unread:",
        || {
            let [it, other] = Tcp::pair();
            must(it.sends(b"hello"));
            other.has_come(5);
            ends(other);
            it.waits_for(RDHUP);
            other.close();
            it.waits_for(0);
            it
        },
    );
    each_first(
        b"it has ended its sending, 2 bytes come, and the other one breaks off:",
        || {
            let [it, other] = Tcp::pair();
            ends(it);
            must(other.sends(b"ab"));
            it.has_come(2);
            other.breaks_off();
            other.close();
            it.waits_for(0);
            it
        },
    );
    each_first(
        b"both have ended their sending, and then the other one breaks off:",
        || {
            let [it, other] = Tcp::pair();
            ends(it);
            ends(other);
            it.waits_for(0);
            other.breaks_off();
            other.close();
            it
        },
    );
    each_first(
        b"the other one has closed, and a byte has been written since:",
        || {
            let [it, other] = Tcp::pair();
            other.close();
            it.waits_for(RDHUP);
            must(it.sends(b"a"));
            it.waits_for(0);
            it
        },
    )
}

pub fn main(_: Start) {
    takes_cpu(0);
    a_sleeper();
    ends_and_breaks()
}
