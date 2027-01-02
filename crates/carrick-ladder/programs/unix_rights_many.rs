#![no_std]
#![no_main]

//! How many descriptors may be on their way at once, which is ETOOMANYREFS after that: unix(7). The page names `RLIMIT_NOFILE`, and not what counts
//! together, nor how close to it a program comes (#5840, N5b).

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::limit;

const SETUID: u64 = number(105, 146);
const SOCKETPAIR: u64 = number(53, 199);
const SENDMSG: u64 = number(46, 211);
const IOCTL: u64 = number(16, 29);
const FIONREAD: u64 = 0x541b;
const RLIMIT_NOFILE: u64 = 7;
const MSG_DONTWAIT: u64 = 0x40;
/// So many may be open.
const MOST: u64 = 20;

/// A control message with up to twelve descriptors: cmsg(3).
#[repr(C)]
struct Rights {
    len: usize,
    level: i32,
    kind: i32,
    fds: [i32; 12],
}
/// Linux counts together what all programs of a user have on their way, and root has others on a machine *(one of them made it 20 and not 21 once)*. So this becomes
/// a user that nobody else is.
fn is_a_user_of_its_own() {
    let mut some = [0u8; 4];
    must(call(GETRANDOM, [some.as_mut_ptr() as u64, 4, 0]));
    let user = 0x1000_0000 | u32::from_ne_bytes(some) >> 4;
    must(call(SETUID, [user.into()]));
}
#[track_caller]
fn pair() -> [u64; 2] {
    let mut f = [0u32; 2];
    must(call(SOCKETPAIR, [1, 1, 0, f.as_mut_ptr() as u64]));
    f.map(u64::from)
}
/// One byte, and its own end so many times, which is open anyway.
fn sends(through: u64, of: u64, many: usize) -> i64 {
    let mut rights = Rights {
        len: 16 + 4 * many,
        level: 1,
        kind: 1,
        fds: [of as i32; 12],
    };
    let data = [b"a".as_ptr() as u64, 1];
    let control = &raw mut rights as u64;
    let room = (16 + 4 * many).next_multiple_of(8) as u64;
    let message = [0, 0, data.as_ptr() as u64, 1, control, room, 0u64];
    call(SENDMSG, [through, message.as_ptr() as u64, MSG_DONTWAIT])
}
fn fills(title_of: &[u8], many: usize) {
    title(title_of);
    let ([here, there], [other, its]) = (pair(), pair());
    let mut pipe = [0u32; 2];
    must(call(PIPE2, [pipe.as_mut_ptr() as u64]));
    let file = u64::from(pipe[0]);
    let mut went = 0;
    let last = loop {
        let sent = sends(there, file, many);
        if sent != 1 || went == 100 {
            break sent;
        }
        went += 1
    };
    // Something has to be there for the read further down, or it would wait for ever.
    if went == 0 {
        stop(b"  not even one message has gone ", last)
    }
    say(b"  so many messages ", went);
    say(b"  the next one ", last);
    let mut ready = 0u32;
    must(call(IOCTL, [here, FIONREAD, &raw mut ready as u64]));
    say(b"  so many bytes wait ", ready.into());
    say(b"  through another pair ", sends(its, file, many));
    say(
        b"  without a descriptor ",
        call(WRITE, [there, b"a".as_ptr() as u64, 1]),
    );
    let mut byte = [0u8; 1];
    let taken = call(READ, [here, byte.as_mut_ptr() as u64, 1]);
    say(b"  one is read ", taken);
    say(b"  the next one ", sends(there, file, many));
    say(b"  and one more ", sends(there, file, many));
    must(call(CLOSE, [here]));
    say(
        b"  all go, and through the other pair ",
        sends(its, file, many),
    );
    for fd in [there, other, its, file, pipe[1].into()] {
        must(call(CLOSE, [fd]));
    }
}

fn main(start: Start) {
    match start.part {
        // A few files that somebody else has on their way change nothing here.
        b"" => {
            limit(RLIMIT_NOFILE, MOST);
            fills(b"seven in each message:", 7);
            fills(b"eleven in each message:", 11)
        }
        // Here a single one would.
        b"one-by-one" => {
            is_a_user_of_its_own();
            limit(RLIMIT_NOFILE, MOST);
            fills(b"one in each message:", 1)
        }
        _ => no_such_part(),
    }
}
