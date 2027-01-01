#![no_std]
#![no_main]

//! splice(2) from a pipe into what is neither a file nor a pipe. Without an argument that is a terminal, from both of its sides: pty(7). With `sockets`
//! it's a stream of two sockets, and one of TCP over loopback. `filetopipe` asks about an eventfd.
//!
//! **Nothing here can have a new terminal for its session.** It opens both sides with `O_NOCTTY`. So nobody gets a signal when they go.

mod shared;
mod shared_files;
mod shared_tcp;
use shared::*;
use shared_files::{IOCTL, O_RDWR, open};
use shared_tcp::*;

const SPLICE: u64 = number(275, 76);
const SOCKETPAIR: u64 = number(53, 199);

pub fn main(start: Start) {
    match start.part {
        b"" => terminals(),
        b"sockets" => sockets(),
        _ => no_such_part(),
    }
}

/// A line goes into `to`, and if any of it does, it comes out of `other`.
#[track_caller]
fn a_line(to: u64, other: u64) {
    const FIONREAD: u64 = 0x541b;
    const LINE: &[u8] = b"hello\n";
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
    let [out, into] = ends.map(u64::from);
    let len = LINE.len() as u64;
    must(call(WRITE, [into, LINE.as_ptr() as u64, len]));
    let went = call(SPLICE, [out, 0, to, 0, 100, 0]);
    say(b"  a line of six bytes ", went);
    let mut left = 0i32;
    must(call(IOCTL, [out, FIONREAD, &raw mut left as u64]));
    say(b"    still in the pipe ", left.into());
    if went == len as i64 {
        say(b"    at the other side come ", until_its_end(other))
    }
    for one in [out, into] {
        must(call(CLOSE, [one]));
    }
}
/// How many bytes come, with the one that ends the line. It waits for that.
#[track_caller]
fn until_its_end(from: u64) -> i64 {
    let mut count = 0;
    loop {
        let mut byte = 0u8;
        if must(call(READ, [from, &raw mut byte as u64, 1])) == 0 {
            stop(b"  it ends without a whole line, after ", count)
        }
        count += 1;
        if byte == b'\n' {
            break count;
        }
    }
}

fn terminals() {
    const O_NOCTTY: u64 = 0o400;
    /// ioctl_tty(2): whether the other side is locked, and a descriptor of it.
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const TIOCGPTPEER: u64 = 0x5441;
    let flags = O_RDWR | O_NOCTTY;
    let outer = must(open(c"/dev/ptmx", flags));
    let no = 0i32;
    must(call(IOCTL, [outer, TIOCSPTLCK, &raw const no as u64]));
    let terminal = must(call(IOCTL, [outer, TIOCGPTPEER, flags]));
    title(b"into a terminal, as a program in it writes:");
    a_line(terminal, outer);
    title(b"into its other side, as somebody types:");
    a_line(outer, terminal);
    for one in [terminal, outer] {
        must(call(CLOSE, [one]));
    }
}

fn sockets() {
    const AF_UNIX: u64 = 1;
    title(b"into a stream of two sockets:");
    let mut ends = [0u32; 2];
    let at = ends.as_mut_ptr() as u64;
    must(call(SOCKETPAIR, [AF_UNIX, STREAM, 0, at]));
    let [one, other] = ends.map(u64::from);
    a_line(one, other);
    for one in [one, other] {
        must(call(CLOSE, [one]));
    }
    title(b"into one of TCP over loopback:");
    let [one, other] = Tcp::pair();
    a_line(one.0, other.0);
    one.close();
    other.close()
}
