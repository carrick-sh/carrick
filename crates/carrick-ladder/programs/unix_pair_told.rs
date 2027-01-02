#![no_std]
#![no_main]

//! What else a program can ask of one end of a pair of Unix sockets, and what Linux says: names, options, the flags of a message, `shutdown`, and the
//! calls that are for a listener (unix(7), socket(7), #5840, N5b). `unix_pair` has the bytes and the close.

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::{Action, say_heard};
use shared_tcp::*;

const SOCKETPAIR: u64 = number(53, 199);
const UNIX: u64 = 1;
const SIGPIPE: u64 = 13;
const FIONREAD: u64 = 0x541b;
const GET_CLOEXEC: u64 = 1;
const CLOSES: u64 = 0o2_000_000;

#[track_caller]
fn pair() -> [Tcp; 2] {
    let mut f = [0u32; 2];
    let to = f.as_mut_ptr() as u64;
    must(call(SOCKETPAIR, [UNIX, STREAM, 0, to]));
    f.map(|it| Tcp(it.into()))
}
fn closes([here, there]: [Tcp; 2]) {
    here.close();
    there.close()
}
/// How it is made, and what is wrong with a call comes in which order.
fn makes() {
    title(b"socketpair:");
    let mut f = [7u32; 2];
    let to = f.as_mut_ptr() as u64;
    say(
        b"  both flags ",
        call(SOCKETPAIR, [UNIX, STREAM | NONBLOCKING | CLOSES, 0, to]),
    );
    for it in f {
        say(b"    flags ", call(FCNTL, [it.into(), GET_FLAGS]));
        say(b"    closes ", call(FCNTL, [it.into(), GET_CLOEXEC]));
        must(call(CLOSE, [it.into()]));
    }
    say(
        b"  another flag ",
        call(SOCKETPAIR, [UNIX, STREAM | 0o10_000, 0, to]),
    );
    say(b"  type 0 ", call(SOCKETPAIR, [UNIX, 0, 0, to]));
    say(b"  type 4 ", call(SOCKETPAIR, [UNIX, 4, 0, to]));
    say(b"  type 11 ", call(SOCKETPAIR, [UNIX, 11, 0, to]));
    say(b"  family 0 ", call(SOCKETPAIR, [0, STREAM, 0, to]));
    say(b"  family 46 ", call(SOCKETPAIR, [46, STREAM, 0, to]));
    say(b"  no place ", call(SOCKETPAIR, [UNIX, STREAM, 0, 8]));
    say(
        b"  no place, and IPv4 ",
        call(SOCKETPAIR, [INET, STREAM, 0, 8]),
    );
    say(
        b"  no place, and protocol 2 ",
        call(SOCKETPAIR, [UNIX, STREAM, 2, 8]),
    );
    // None of these has left a number.
    let next = pair();
    say(b"  the next number ", next[0].0 as i64);
    closes(next)
}
fn names() {
    title(b"names:");
    let [here, there] = pair();
    for (words, which) in [
        (&b"  getsockname "[..], GETSOCKNAME),
        (b"  getpeername ", GETPEERNAME),
    ] {
        let (mut it, mut len) = ([0xffffu16; 8], 16u32);
        let to = [here.0, it.as_mut_ptr() as u64, &raw mut len as u64];
        say(words, call(which, to));
        say(b"    length ", len.into());
        say(b"    family ", it[0].into());
        say(b"    behind it ", it[1].into())
    }
    title(b"the calls of others:");
    say(b"  listen ", call(LISTEN, [here.0, 1]));
    say(b"  accept ", call(ACCEPT4, [here.0]));
    say(b"  bind, IPv4 ", here.bind(Address::new(LOOPBACK, 0)));
    say(b"  connect, IPv4 ", here.connect(Address::new(LOOPBACK, 1)));
    let nobody = [0u16; 8];
    say(
        b"  connect, no family ",
        call(CONNECT, [here.0, nobody.as_ptr() as u64, 16]),
    );
    closes([here, there])
}
fn options() {
    title(b"options:");
    let [here, there] = pair();
    let all: [(&[u8], u64); 10] = [
        (b"  SO_REUSEADDR ", SO_REUSEADDR),
        (b"  SO_TYPE ", 3),
        (b"  SO_ERROR ", SO_ERROR),
        (b"  SO_KEEPALIVE ", 9),
        (b"  SO_LINGER ", SO_LINGER),
        (b"  SO_RCVTIMEO ", 20),
        (b"  SO_SNDTIMEO ", 21),
        (b"  SO_ACCEPTCONN ", 30),
        (b"  SO_PROTOCOL ", 38),
        (b"  SO_DOMAIN ", 39),
    ];
    for (words, option) in all {
        let (mut it, mut len) = ([7i32; 4], 16u32);
        let to = [&raw mut it as u64, &raw mut len as u64];
        say(
            words,
            call(GETSOCKOPT, [here.0, SOL_SOCKET, option, to[0], to[1]]),
        );
        say(b"    length ", len.into());
        say(b"    it is ", it[0].into());
        let one = [1i32, 0, 0, 0];
        let from = one.as_ptr() as u64;
        say(
            b"    set ",
            call(SETSOCKOPT, [here.0, SOL_SOCKET, option, from, 16]),
        )
    }
    say(b"  TCP_NODELAY ", here.sets(6, 1, 1));
    let (mut it, mut len) = (7i32, 4u32);
    let to = [&raw mut it as u64, &raw mut len as u64];
    say(
        b"  and asked ",
        call(GETSOCKOPT, [here.0, 6, 1, to[0], to[1]]),
    );
    closes([here, there])
}
fn sends_with(it: &Tcp, bytes: &[u8], flags: u64) -> i64 {
    call(
        SENDTO,
        [it.0, bytes.as_ptr() as u64, bytes.len() as u64, flags],
    )
}
fn takes_with(it: &Tcp, most: u64, flags: u64) -> i64 {
    let mut bytes = [0u8; 64];
    call(
        RECVFROM,
        [it.0, bytes.as_mut_ptr() as u64, most, flags | MSG_DONTWAIT],
    )
}
/// The first byte that a call with these flags has put there, and 0 if it has put none.
fn first_with(it: &Tcp, flags: u64) -> i64 {
    let mut bytes = [0u8; 4];
    call(
        RECVFROM,
        [it.0, bytes.as_mut_ptr() as u64, 2, flags | MSG_DONTWAIT],
    );
    bytes[0].into()
}
fn messages() {
    title(b"messages:");
    let [here, there] = pair();
    let addressed = [0u16; 8];
    let bytes = b"abcdef";
    say(
        b"  sendto somebody ",
        call(
            SENDTO,
            [
                here.0,
                bytes.as_ptr() as u64,
                6,
                0,
                addressed.as_ptr() as u64,
                16,
            ],
        ),
    );
    say(b"  nothing there ", takes_with(&there, 64, 0));
    say(b"  0 bytes sent ", sends_with(&here, b"", 0));
    say(b"  0 bytes taken, nothing there ", takes_with(&there, 0, 0));
    say(b"  sent ", sends_with(&here, bytes, 0));
    let mut ready = 7i32;
    say(
        b"  FIONREAD ",
        call(IOCTL, [there.0, FIONREAD, &raw mut ready as u64]),
    );
    say(b"    it is ", ready.into());
    say(b"  0 bytes taken ", takes_with(&there, 0, 0));
    say(b"  MSG_PEEK ", takes_with(&there, 4, 2));
    say(b"    the first is ", first_with(&there, 2));
    say(
        b"  MSG_TRUNC, and only a look ",
        takes_with(&there, 4, 0x22),
    );
    say(b"    the first is ", first_with(&there, 0x22));
    say(b"  MSG_TRUNC ", takes_with(&there, 1, 0x20));
    say(b"    the first is ", first_with(&there, 0x20));
    say(
        b"  MSG_WAITALL, and not all there ",
        takes_with(&there, 64, 0x100),
    );
    say(b"  MSG_ERRQUEUE ", takes_with(&there, 64, 0x2000));
    say(b"  MSG_OOB taken ", takes_with(&there, 1, 1));
    sends_with(&here, b"xy", 0);
    let (mut from, mut len) = ([7u16; 8], 16u32);
    let mut at = [0u8; 8];
    let to = [&raw mut from as u64, &raw mut len as u64];
    say(
        b"  recvfrom ",
        call(
            RECVFROM,
            [
                there.0,
                at.as_mut_ptr() as u64,
                8,
                MSG_DONTWAIT,
                to[0],
                to[1],
            ],
        ),
    );
    say(b"    length ", len.into());
    say(b"    family ", from[0].into());
    closes([here, there])
}
fn says_signs(words: &[u8], [here, there]: [&Tcp; 2]) {
    title(words);
    say(b"    its own signs ", here.each_sign());
    say(b"    the other's ", there.each_sign())
}
fn shutdowns() {
    title(b"shutdown:");
    for (words, how) in [
        (&b"  reads no more "[..], SHUT_RD),
        (b"  sends no more ", SHUT_WR),
        (b"  both ", 2),
    ] {
        let [here, there] = pair();
        must(there.sends(b"ab"));
        say(words, call(SHUTDOWN, [here.0, how]));
        says_signs(b"  now:", [&here, &there]);
        say(b"    it takes ", here.takes());
        say(b"    it takes ", here.takes());
        say(b"    it sends ", sends_with(&here, b"c", 0));
        say_heard(b"    SIGPIPE ");
        say(b"    the other sends ", sends_with(&there, b"d", 0));
        say_heard(b"    SIGPIPE ");
        say(b"    the other sends, MSG_NOSIGNAL ", there.sends(b"d"));
        say_heard(b"    SIGPIPE ");
        say(b"    the other takes ", there.takes());
        say(b"    the other takes ", there.takes());
        say(b"    its error ", here.error());
        say(b"    the other's ", there.error());
        say(b"    again ", call(SHUTDOWN, [here.0, how]));
        says_signs(b"  then:", [&here, &there]);
        closes([here, there])
    }
}
fn ends() {
    title(b"the other end closes with something unread:");
    let [here, there] = pair();
    must(here.sends(b"ab"));
    must(there.sends(b"cd"));
    there.close();
    says_sign(&here);
    say(b"  it sends ", sends_with(&here, b"c", 0));
    say_heard(b"  SIGPIPE ");
    says_sign(&here);
    say(b"  it takes ", here.takes());
    say(b"  it takes ", here.takes());
    say(b"  it takes ", here.takes());
    here.close();
    title(b"the same, and it asks for the error:");
    let [here, there] = pair();
    must(here.sends(b"ab"));
    there.close();
    say(b"  error ", here.error());
    say(b"  error ", here.error());
    say(b"  it takes ", here.takes());
    say(b"  shutdown ", call(SHUTDOWN, [here.0, SHUT_WR]));
    says_sign(&here);
    here.close();
    title(b"it closes with a linger of no time:");
    let [here, there] = pair();
    there.breaks_off();
    there.close();
    says_sign(&here);
    say(b"  it takes ", here.takes());
    here.close()
}
fn says_sign(it: &Tcp) {
    say(b"  signs ", it.each_sign())
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::heard(0).set(SIGPIPE);
    makes();
    names();
    options();
    messages();
    shutdowns();
    ends()
}
