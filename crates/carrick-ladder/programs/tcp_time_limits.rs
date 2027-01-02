#![no_std]
#![no_main]

//! `SO_RCVTIMEO` and `SO_SNDTIMEO`: socket(7). A call that has waited so long has only EAGAIN, or what it has done until then, and a connect EINPROGRESS.
//! signal(7) says that such a call is never made again after a handler, and that a stop ends it too.
//!
//! **What no page says:** which times are refused, whether the limit counts for the whole call or for each wait in it, what an accepted socket has from its
//! listener, and whether a call hears of a limit that comes while it sleeps.
//!
//! No answer depends on how fast this machine is. Whoever says that a limit counts for the whole call has more waits than fit into it, and what somebody
//! does to a call comes only once `/proc` says that it sleeps.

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
use shared_proc::sleeps_in;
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
const SETITIMER: u64 = number(38, 103);
const SIGALRM: u64 = 14;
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
extern "C" fn goes_on(_: i32) {}
/// A handler cuts short whoever still sleeps after so many seconds: EINTR. None stops it.
fn alarm(seconds: i64) {
    const ITIMER_REAL: u64 = 0;
    // Once, and not again.
    let timer = [0i64, 0, seconds, 0];
    must(call(SETITIMER, [ITIMER_REAL, timer.as_ptr() as u64, 0]));
}
/// `getsockopt` shows such a limit as if there were none. So only a call says what it is. An alarm ends one that waits after all.
fn less_than_no_time() {
    const LESS: Time = [-1, 0];
    let action = Action {
        handler: goes_on as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    };
    action.set(SIGALRM);
    alarm(10);
    title(b"a limit of -1 second, and nothing comes:");
    let listener = Tcp::listens(1);
    limits(listener, SO_RCVTIMEO, LESS);
    say(b"  accept ", call(ACCEPT4, [listener.0]));
    let client = Tcp::new(0);
    must(client.connect(listener.address()));
    listener.waits_for(IN);
    // Somebody is there, so this one comes back with them.
    let server = listener.accept();
    limits(client, SO_RCVTIMEO, LESS);
    limits(client, SO_SNDTIMEO, LESS);
    let mut at = [0u8; 64];
    let to = at.as_mut_ptr() as u64;
    say(b"  recv ", call(RECVFROM, [client.0, to, 64, 0]));
    say(b"  read ", call(READ, [client.0, to, 64]));
    limits(client, SO_RCVTIMEO, [-1, 500_000]);
    say(
        b"  recv, with half a second more ",
        call(RECVFROM, [client.0, to, 64, 0]),
    );
    must(server.sends(b"abc"));
    client.has_come(3);
    say(b"  3 bytes have come ", {
        call(RECVFROM, [client.0, to, 8, MSG_WAITALL])
    });
    let sent = call(SENDTO, [client.0, zeros(), A_LOT, MSG_NOSIGNAL]);
    say(
        b"  send has sent some of it ",
        (sent > 0 && sent < A_LOT as i64).into(),
    );
    title(b"  connect:");
    let (roomy, full) = (Tcp::listens(1), Tcp::listens(0));
    let inside = Tcp::gets_in(full.address());
    for (words, to) in [
        (&b"    there is room "[..], roomy),
        (b"    there is none ", full),
    ] {
        let it = Tcp::new(0);
        limits(it, SO_SNDTIMEO, LESS);
        say(words, it.connect(to.address()));
        it.close()
    }
    alarm(0);
    for one in [client, server, listener, roomy, full, inside] {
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

/// A child makes this call, which has a limit of half a second and would have all of it after many parts. Each part comes once the child has slept for a
/// fifth of a second, so its waits are longer than its limit long before the last one. Whether it has got some of it, and not all.
///
/// A slow machine changes nothing. If nobody sees the child asleep in time, its limit ends the call with what there was at its beginning.
#[track_caller]
fn is_cut_short(number: u64, args: [u64; 4], part: impl Fn()) -> bool {
    const PAUSE: u64 = 200_000_000;
    const WNOHANG: u64 = 1;
    let child = fork();
    if child == 0 {
        let done = must(call(number, args));
        exit((done > 0 && done < args[2]).into())
    }
    let mut status = 0u32;
    loop {
        let sleeps_there = sleeps_in(child, child) == Ok(Some(number));
        if must(call(WAIT4, [child, &raw mut status as u64, WNOHANG, 0])) != 0 {
            return status == 1 << 8;
        }
        if sleeps_there {
            sleeps(PAUSE);
            part()
        } else {
            // It may need this CPU.
            sleeps(1_000_000)
        }
    }
}
fn for_the_whole_call() {
    title(b"a byte comes again and again, and it wants ten:");
    let [here, there] = Tcp::pair();
    limits(here, SO_RCVTIMEO, [0, 500_000]);
    must(there.sends(b"a"));
    here.has_come(1);
    let mut at = [0u8; 64];
    let args = [here.0, at.as_mut_ptr() as u64, 10, MSG_WAITALL];
    let has_some = is_cut_short(RECVFROM, args, || {
        must(there.sends(b"a"));
    });
    say(b"  it has got some of them ", has_some.into());
    here.close();
    there.close();
    title(b"somebody reads a part again and again:");
    let [here, there] = Tcp::pair();
    limits(here, SO_SNDTIMEO, [0, 500_000]);
    let args = [here.0, zeros(), A_LOT, MSG_NOSIGNAL];
    let has_some = is_cut_short(SENDTO, args, || {
        const MSG_TRUNC: u64 = 0x20;
        must(call(RECVFROM, [there.0, 0, 4 << 20, MSG_TRUNC]));
    });
    say(b"  it has sent some of it ", has_some.into());
    here.close();
    there.close()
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
    less_than_no_time();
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
