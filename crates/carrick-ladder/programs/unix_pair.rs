#![no_std]
#![no_main]

//! What Linux says about `socketpair(AF_UNIX, SOCK_STREAM)`: bytes both ways, closing with and
//! without unread data, `epoll` with `EPOLLIN | EPOLLRDHUP | EPOLLET`, types and protocols, and
//! `FIOASYNC` + `F_SETOWN` `SIGIO` delivery (#5840, N5b).

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::*;
use shared_tcp::{IN, OUT, PPOLL, RDHUP, SHUT_WR, SHUTDOWN};

const SOCKETPAIR: u64 = number(53, 199);
const IOCTL: u64 = number(16, 29);

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const FIONBIO: u64 = 0x5421;
const FIOASYNC: u64 = 0x5452;
const F_SETOWN: u64 = 8;
const SIGPIPE: u64 = 13;
const SIGIO: u64 = 29;

#[repr(C)]
struct Polled {
    fd: i32,
    events: i16,
    revents: i16,
}

#[track_caller]
fn pair() -> [u64; 2] {
    let mut fds = [0i32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr() as u64],
    ));
    [fds[0] as u64, fds[1] as u64]
}

#[track_caller]
fn close(fd: u64) {
    must(call(CLOSE, [fd]));
}

fn poll_now(fd: u64) -> i64 {
    let mut p = Polled {
        fd: fd as i32,
        events: IN | OUT | RDHUP,
        revents: 0,
    };
    let zero = [0u64, 0];
    must(call(
        PPOLL,
        [&raw mut p as u64, 1, &raw const zero as u64, 0],
    ));
    p.revents as i64
}

fn write_bytes(fd: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [fd, bytes.as_ptr() as u64, bytes.len() as u64])
}

fn read_bytes(fd: u64, buf: &mut [u8]) -> i64 {
    call(READ, [fd, buf.as_mut_ptr() as u64, buf.len() as u64])
}

fn bytes_both_ways() {
    title(b"bytes both ways");
    let [a, b] = pair();
    let mut buf = [0u8; 8];
    say(b"  write a->b ", write_bytes(a, b"ab"));
    let n1 = read_bytes(b, &mut buf);
    say(b"  read b ", n1);
    say(b"  b matches ", (&buf[..2] == b"ab") as i64);
    say(b"  write b->a ", write_bytes(b, b"cd"));
    let n2 = read_bytes(a, &mut buf);
    say(b"  read a ", n2);
    say(b"  a matches ", (&buf[..2] == b"cd") as i64);
    close(a);
    close(b);
}

fn close_without_unread() {
    title(b"close without unread");
    let [a, b] = pair();
    let mut buf = [0u8; 8];
    close(b);
    say(b"  poll after close ", poll_now(a));
    say(b"  read after close ", read_bytes(a, &mut buf));
    say(b"  write after close ", write_bytes(a, b"x"));
    say(b"  poll after write ", poll_now(a));
    close(a);
}

fn close_with_unread() {
    title(b"close with unread on peer");
    let [a, b] = pair();
    let mut buf = [0u8; 8];
    say(b"  write a->b ", write_bytes(a, b"xy"));
    close(b);
    say(b"  poll after close ", poll_now(a));
    say(b"  first read ", read_bytes(a, &mut buf));
    say(b"  second read ", read_bytes(a, &mut buf));
    say(b"  write after close ", write_bytes(a, b"z"));
    say(b"  poll after read ", poll_now(a));
    close(a);

    title(b"close after writing to peer");
    let [a, b] = pair();
    say(b"  write b->a ", write_bytes(b, b"hi"));
    close(b);
    say(b"  poll before read ", poll_now(a));
    let n = read_bytes(a, &mut buf);
    say(b"  first read ", n);
    say(b"  matches ", (&buf[..2] == b"hi") as i64);
    say(b"  second read ", read_bytes(a, &mut buf));
    close(a);
}

fn epoll_after_close() {
    title(b"epoll with EPOLLIN|EPOLLRDHUP|EPOLLET");
    let [a, b] = pair();
    let ep = Epoll::new();
    ep.add(a, EPOLLIN | EPOLLRDHUP | EPOLLET, 1);
    ep.say(b"  before close ", 4, 0);
    close(b);
    ep.say(b"  after close ", 4, 0);
    ep.say(b"  second wait ", 4, 0);
    close(a);
    ep.close();
}

fn types_protocols_family() {
    title(b"types, protocols, and family");
    let mut fds = [0i32; 2];
    for ty in [1u64, 2, 3, 5] {
        let rc = call(SOCKETPAIR, [AF_UNIX, ty, 0, fds.as_mut_ptr() as u64]);
        say(b"  AF_UNIX type ", ty as i64);
        say(b"    rc ", rc);
        if rc == 0 {
            close(fds[0] as u64);
            close(fds[1] as u64);
        }
    }
    for proto in [0u64, 1, 2] {
        let rc = call(
            SOCKETPAIR,
            [AF_UNIX, SOCK_STREAM, proto, fds.as_mut_ptr() as u64],
        );
        say(b"  AF_UNIX proto ", proto as i64);
        say(b"    rc ", rc);
        if rc == 0 {
            close(fds[0] as u64);
            close(fds[1] as u64);
        }
    }
    let rc = call(
        SOCKETPAIR,
        [AF_INET, SOCK_STREAM, 0, fds.as_mut_ptr() as u64],
    );
    say(b"  AF_INET stream rc ", rc);
    if rc == 0 {
        close(fds[0] as u64);
        close(fds[1] as u64);
    }
}

fn async_sigio() {
    title(b"FIOASYNC and F_SETOWN SIGIO");
    Action::heard(0).set(SIGIO);
    let [a, b] = pair();
    let one: i32 = 1;
    let nonblock = call(IOCTL, [a, FIONBIO, &raw const one as u64]);
    say(b"  FIONBIO ", nonblock);
    let pid = must(call(GETPID, []));
    say(b"  F_SETOWN ", call(FCNTL, [a, F_SETOWN, pid]));
    say(
        b"  FIOASYNC ",
        call(IOCTL, [a, FIOASYNC, &raw const one as u64]),
    );
    say_heard(b"  before anything ");

    let mut buf = [0u8; 8];
    must(write_bytes(b, b"1"));
    say_heard(b"  other writes ");

    must(read_bytes(a, &mut buf));
    say_heard(b"  mine reads ");

    must(write_bytes(a, b"2"));
    say_heard(b"  mine writes ");

    must(read_bytes(b, &mut buf));
    say_heard(b"  other reads ");

    let chunk = [b'f'; 4096];
    let mut filled = 0usize;
    while nonblock == 0 {
        let rc = write_bytes(a, &chunk);
        if rc > 0 {
            filled += rc as usize;
        } else {
            say(b"  fill hit ", rc);
            break;
        }
    }
    say_heard(b"  after fill ");

    let mut drain = [0u8; 4096];
    let mut left = filled;
    while left > 0 {
        let take = left.min(drain.len());
        let rc = read_bytes(b, &mut drain[..take]);
        if rc <= 0 {
            break;
        }
        left -= rc as usize;
    }
    say_heard(b"  other drains full ");

    close(b);
    say_heard(b"  other closes ");
    close(a);

    let [c, d] = pair();
    must(call(IOCTL, [c, FIONBIO, &raw const one as u64]));
    must(call(FCNTL, [c, F_SETOWN, pid]));
    must(call(IOCTL, [c, FIOASYNC, &raw const one as u64]));
    must(call(SHUTDOWN, [d, SHUT_WR]));
    say_heard(b"  other shutdown SHUT_WR ");
    close(d);
    close(c);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::plain(IGNORE).set(SIGPIPE);
    bytes_both_ways();
    close_without_unread();
    close_with_unread();
    epoll_after_close();
    types_protocols_family();
    async_sigio();
}
