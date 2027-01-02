#![no_std]
#![no_main]

//! `SO_RCVTIMEO` and `SO_SNDTIMEO`: socket(7). A call that has waited so long has only EAGAIN, or what it has done until then, and a connect EINPROGRESS.
//! signal(7) says that such a call is never made again after a handler, and that a stop ends it too.
//!
//! **What no page says:** which times are refused, whether the limit counts for the whole call or for each wait in it, what an accepted socket has from its
//! listener, and whether a call hears of a limit that comes while it sleeps.
//!
//! No answer depends on how fast this machine is. Whoever says that a limit counts for the whole call has more waits than fit into it, and a signal
//! comes only once `/proc` says that the call sleeps.

mod shared;
mod shared_caught;
mod shared_cpus;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_caught::*;
use shared_cpus::takes_cpu;
use shared_in_call::InCall;
use shared_signals::{
    Action, KILL, MONOTONIC, SA_RESTORER, SIGCONT, SIGKILL, SIGUSR1, back, time_by,
};
use shared_tcp::*;

const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const SA_RESTART: u64 = 0x1000_0000;
const MSG_WAITALL: u64 = 0x100;
/// More than any connection holds.
const A_LOT: u64 = 32 << 20;
const NANOSLEEP: u64 = number(35, 101);
/// `struct timeval`: seconds and microseconds.
type Time = [i64; 2];

fn sets(it: Tcp, option: u64, time: Time, len: u64) -> i64 {
    call(
        SETSOCKOPT,
        [it.0, SOL_SOCKET, option, time.as_ptr() as u64, len],
    )
}
#[track_caller]
fn limits(it: Tcp, option: u64, time: Time) {
    must(sets(it, option, time, 16));
}
fn says(it: Tcp, option: u64, room: u32) {
    let (mut time, mut len) = ([-7i64; 2], room);
    let to = [&raw mut time as u64, &raw mut len as u64];
    say(
        b"    it is now ",
        call(GETSOCKOPT, [it.0, SOL_SOCKET, option, to[0], to[1]]),
    );
    say(b"      bytes ", len.into());
    say(b"      seconds ", time[0]);
    say(b"      microseconds ", time[1]);
}
fn values() {
    title(b"a new socket:");
    let it = Tcp::new(0);
    says(it, SO_RCVTIMEO, 16);
    says(it, SO_SNDTIMEO, 16);
    for (words, time) in [
        (&b"  two seconds and a half "[..], [2, 500_000]),
        (b"  a million microseconds ", [0, 1_000_000]),
        (b"  -1 microsecond ", [0, -1]),
        (b"  a bad number and a good one ", [3, 1_000_000]),
        (b"  -1 second ", [-1, 0]),
        (b"  -1 second and a half ", [-1, 500_000]),
        (b"  another good one ", [4, 0]),
        (b"  as many seconds as there are ", [i64::MAX, 0]),
        (b"  a hundred years ", [100 * 365 * 86400, 0]),
        (b"  none ", [0, 0]),
    ] {
        say(words, sets(it, SO_RCVTIMEO, time, 16));
        says(it, SO_RCVTIMEO, 16)
    }
    limits(it, SO_RCVTIMEO, [2, 0]);
    title(b"how long it is:");
    for (words, len) in [
        (&b"  15 bytes "[..], 15),
        (b"  4 ", 4),
        (b"  none ", 0),
        (b"  8 ", 8),
        (b"  -1 ", u64::from(u32::MAX)),
    ] {
        say(words, sets(it, SO_RCVTIMEO, [5, 0], len))
    }
    say(b"  17 ", {
        let time = [5i64, 0, 0];
        let from = time.as_ptr() as u64;
        call(SETSOCKOPT, [it.0, SOL_SOCKET, SO_RCVTIMEO, from, 17])
    });
    say(b"  nothing is mapped there ", {
        call(SETSOCKOPT, [it.0, SOL_SOCKET, SO_RCVTIMEO, NOWHERE, 16])
    });
    title(b"with less room, and with more:");
    says(it, SO_RCVTIMEO, 15);
    says(it, SO_RCVTIMEO, 8);
    says(it, SO_RCVTIMEO, 3);
    says(it, SO_SNDTIMEO, 16);
    it.close()
}

/// A twenty-fifth of a second. Linux rounds up to the ticks of its clock, and this is a whole number of them, however often that ticks.
const SHORT: Time = [0, 40_000];
/// Says what it answers, and whether it came back before its time.
fn in_time(words: &[u8], makes: impl FnOnce() -> i64) {
    let begins = time_by(MONOTONIC);
    let answer = makes();
    say(words, answer);
    let took = time_by(MONOTONIC) - begins;
    say(b"    it came back too early ", (took < 40_000_000).into())
}
fn nothing_comes() {
    title(b"nothing comes in a twenty-fifth of a second:");
    let listener = Tcp::listens(1);
    limits(listener, SO_RCVTIMEO, SHORT);
    in_time(b"  accept ", || call(ACCEPT4, [listener.0]));
    limits(listener, SO_SNDTIMEO, [3, 0]);
    let client = Tcp::new(0);
    must(client.connect(listener.address()));
    let server = listener.accept();
    title(b"  what an accepted one has from its listener:");
    says(server, SO_RCVTIMEO, 16);
    says(server, SO_SNDTIMEO, 16);
    limits(client, SO_RCVTIMEO, SHORT);
    let mut at = [0u8; 64];
    let to = at.as_mut_ptr() as u64;
    in_time(b"  recv ", || call(RECVFROM, [client.0, to, 64, 0]));
    in_time(b"  read ", || call(READ, [client.0, to, 64]));
    must(server.sends(b"abc"));
    in_time(b"  it wants 8 bytes, and 3 have come ", || {
        call(RECVFROM, [client.0, to, 8, MSG_WAITALL])
    });
    in_time(b"  once more ", || {
        call(RECVFROM, [client.0, to, 8, MSG_WAITALL])
    });
    say(b"  its error ", client.error());
    say(b"  poll ", client.signs());
    limits(client, SO_SNDTIMEO, SHORT);
    // How much room there is, is Linux's own affair. It may find some more once it has looked again.
    in_time(b"  send has sent some of it ", || {
        let sent = call(SENDTO, [client.0, zeros(), A_LOT, MSG_NOSIGNAL]);
        (sent > 0 && sent < A_LOT as i64).into()
    });
    in_time(b"  once more, some of it or nothing ", || {
        let sent = call(SENDTO, [client.0, zeros(), A_LOT, MSG_NOSIGNAL]);
        (sent == -11 || sent > 0 && sent < A_LOT as i64).into()
    });
    for one in [client, server, listener] {
        one.close()
    }
}
/// Nobody looks at the bytes: the same pages, all 0.
#[track_caller]
fn zeros() -> u64 {
    const READ_ONLY: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, A_LOT, READ_ONLY, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
#[track_caller]
fn sleeps(nanoseconds: u64) {
    let time = [0u64, nanoseconds];
    must(call(NANOSLEEP, [&raw const time as u64]));
}

/// Somebody does a part every 200 ms, and the limit is half a second. All of it takes at least four times as long.
fn for_the_whole_call() {
    const OFTEN: u32 = 10;
    const PAUSE: u64 = 200_000_000;
    title(b"a byte comes every fifth of a second, and it wants ten:");
    let [here, there] = Tcp::pair();
    limits(here, SO_RCVTIMEO, [0, 500_000]);
    let child = fork();
    if child == 0 {
        for _ in 0..OFTEN {
            sleeps(PAUSE);
            must(there.sends(b"a"));
        }
        exit(0)
    }
    let mut at = [0u8; 64];
    let to = [here.0, at.as_mut_ptr() as u64, OFTEN.into(), MSG_WAITALL];
    let got = must(call(RECVFROM, to));
    say(b"  it has got all ", (got == u64::from(OFTEN)).into());
    say(b"  or none ", (got == 0).into());
    ended(child, 0);
    here.close();
    there.close();
    title(b"somebody reads a part every fifth of a second:");
    let [here, there] = Tcp::pair();
    limits(here, SO_SNDTIMEO, [0, 500_000]);
    let child = fork();
    if child == 0 {
        // Its parent has the only one of these by then, so the end comes.
        here.close();
        const MSG_TRUNC: u64 = 0x20;
        let mut left = A_LOT;
        while left > 0 {
            sleeps(PAUSE);
            let got = must(call(RECVFROM, [there.0, 0, 4 << 20, MSG_TRUNC]));
            if got == 0 {
                break;
            }
            left = left.saturating_sub(got)
        }
        exit(0)
    }
    there.close();
    let sent = must(call(SENDTO, [here.0, zeros(), A_LOT, MSG_NOSIGNAL]));
    say(b"  it has sent all ", (sent == A_LOT).into());
    here.close();
    ended(child, 0)
}
/// The limit is far away, and only says that there is one.
const FAR: Time = [1000, 0];
fn waits() -> [(&'static [u8], u64, [Tcp; 3]); 4] {
    let listener = Tcp::listens(1);
    limits(listener, SO_RCVTIMEO, FAR);
    let accepts = (&b"  accept "[..], ACCEPT4, [listener, listener, listener]);
    let [here, there] = Tcp::pair();
    limits(here, SO_RCVTIMEO, FAR);
    let receives = (&b"  recv "[..], RECVFROM, [here, there, there]);
    let [here, there] = Tcp::pair();
    limits(here, SO_SNDTIMEO, FAR);
    let sends = (
        &b"  send has sent some of it "[..],
        SENDTO,
        [here, there, there],
    );
    let full = Tcp::listens(0);
    let inside = Tcp::gets_in(full.address());
    let it = Tcp::new(0);
    limits(it, SO_SNDTIMEO, FAR);
    [
        accepts,
        receives,
        sends,
        (b"  connect ", CONNECT, [it, full, inside]),
    ]
}
fn cut_short(words: &[u8], cuts: impl Fn(&Caught)) {
    title(words);
    for (words, number, [it, other, _]) in waits() {
        let from = zeros();
        let to = other.address();
        let mut at = [0u8; 64];
        let args = match number {
            ACCEPT4 => [it.0, 0, 0, 0],
            CONNECT => [it.0, &raw const to as u64, Address::LEN, 0],
            SENDTO => [it.0, from, A_LOT, MSG_NOSIGNAL],
            _ => [it.0, at.as_mut_ptr() as u64, 64, 0],
        };
        let handler = Action {
            handler: is_handled as *const () as u64,
            flags: SA_RESTART | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        };
        let one = Caught::new(number, || handler.set(SIGUSR1), || call(number, args));
        cuts(&one);
        if one.sleeps() {
            say(words, 0);
            title(b"    no, it sleeps on");
            must(call(KILL, [one.id, SIGKILL]));
            end_of(one.id);
            continue;
        }
        let answer = one.answer();
        let part = number == SENDTO && answer > 0 && answer < A_LOT as i64;
        say(words, if part { 1 } else { answer })
    }
}
/// The limit comes only once the call sleeps.
fn too_late() {
    title(b"a limit comes while it sleeps:");
    let [here, there] = Tcp::pair();
    let mut at = [0u8; 64];
    let one = InCall::new(RECVFROM, [here.0, at.as_mut_ptr() as u64, 64, 0]);
    limits(here, SO_RCVTIMEO, SHORT);
    sleeps(400_000_000);
    say(b"  it sleeps on ", one.waits().into());
    must(there.sends(b"abc"));
    say(b"  recv ", one.answer());
    here.close();
    there.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    values();
    nothing_comes();
    for_the_whole_call();
    cut_short(b"a handler that asks to go on, and a limit:", |one| {
        one.hears(SIGUSR1);
        one.has_handled(1)
    });
    cut_short(b"a stop, and a limit:", |one| {
        one.stops();
        one.hears(SIGCONT)
    });
    too_late()
}
