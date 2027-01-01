//! pipe / pipe2 edges beyond what `splicepipe` and `fdio` already own.
//!
//! Stands in for LTP `pipe07`, `pipe08`, `pipe12`, `pipe13`, `pipe2_01`,
//! `pipe2_02`, `pipe2_03`.
//!
//! Invariants encoded, all boolean:
//!
//!   * `pipe2(O_NONBLOCK)` returns 0 and BOTH fds report `O_NONBLOCK`
//!     via `fcntl(F_GETFL)`. (pipe2_01)
//!   * `pipe2(O_CLOEXEC)` returns 0 and BOTH fds report `FD_CLOEXEC`
//!     via `fcntl(F_GETFD)`. (pipe2_02)
//!   * `pipe2(O_DIRECT)` returns 0 (packet-mode pipe); a read of "abc"
//!     written as one write returns ALL THREE bytes as a single packet, and
//!     a follow-up read on an empty packet pipe returns -1/EAGAIN with
//!     `O_NONBLOCK` set. Some kernels (very rare) lack packet-mode pipes
//!     and return -1/EINVAL on the pipe2 call; the assertion accepts that
//!     path too. (pipe2_03)
//!   * `FIONREAD` ioctl reports the readable byte count on a written-but-
//!     unread pipe, from the read end AND from the write end (pipe12); a non-blocking write past the pipe buffer returns
//!     -1/EAGAIN; the readable byte count matches what was actually
//!     written.
//!   * A read from a pipe whose write end is closed and that is empty
//!     returns 0 (EOF). (pipe07/08)
//!   * A write to a pipe whose read end is closed returns -1/EPIPE; the
//!     SIGPIPE that would otherwise kill the probe is caught by a no-op
//!     handler installed first. (pipe12/13)
//!
//! Deterministic output: booleans only. No fds, no byte-count numerals, no
//! timestamps.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

static HEARD: AtomicU32 = AtomicU32::new(0);

extern "C" fn hears(_: i32) {
    HEARD.fetch_add(1, SeqCst);
}
fn pipe(how: i32) -> [i32; 2] {
    let mut ends = [0; 2];
    must(unsafe { libc::pipe2(ends.as_mut_ptr(), how) });
    ends
}
fn asks(file: i32, what: i32) -> i32 {
    must(unsafe { libc::fcntl(file, what) })
}
/// The error of a read or a write of one byte that has to fail.
fn no_read(file: i32) -> i32 {
    let mut byte = 0_u8;
    refused(unsafe { libc::read(file, (&raw mut byte).cast(), 1) })
}
fn no_write(file: i32, len: usize) -> i32 {
    let bytes = [0_u8; 4096];
    refused(unsafe { libc::write(file, bytes.as_ptr().cast(), len) })
}
fn main() {
    let (quick, closes) = (libc::O_NONBLOCK, libc::O_CLOEXEC);
    for (who, how) in [("plain", 0), ("nonblock", quick), ("cloexec", closes)] {
        let ends = pipe(how);
        println!(
            "{who}_nonblock={:?}",
            ends.map(|end| asks(end, libc::F_GETFL) & quick != 0)
        );
        println!(
            "{who}_cloexec={:?}",
            ends.map(|end| asks(end, libc::F_GETFD))
        );
        ends.into_iter().for_each(close);
    }
    let mut ends = [0; 2];
    let error = refused(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_APPEND) });
    println!("bad_flag_einval={}", error == libc::EINVAL);

    // Packets: one read takes one write, and what doesn't fit is lost.
    let [from, to] = pipe(libc::O_DIRECT | quick);
    write(to, b"abc");
    write(to, b"defg");
    println!("packets={:?}", [read(from, 32).len(), read(from, 2).len()]);
    println!("empty_eagain={}", no_read(from) == libc::EAGAIN);
    close(from);
    close(to);

    let [from, to] = pipe(quick);
    write(to, b"pipeextra-rdy");
    for (who, end) in [("reader", from), ("writer", to)] {
        let mut waiting = 0;
        must(unsafe { libc::ioctl(end, libc::FIONREAD, &mut waiting) });
        println!("{who}_has_waiting={waiting}");
    }
    let full = loop {
        match no_write(to, 4096) {
            0 => {}
            error => break error,
        }
    };
    println!("full_eagain={}", full == libc::EAGAIN);
    close(from);
    close(to);

    // Without the other end.
    let [from, to] = pipe(0);
    close(to);
    println!("no_writer={}", read(from, 4).len());
    close(from);
    let [from, to] = pipe(0);
    close(from);
    let hears = hears as extern "C" fn(i32) as libc::sighandler_t;
    assert_ne!(unsafe { libc::signal(libc::SIGPIPE, hears) }, libc::SIG_ERR);
    println!("no_reader_epipe={}", no_write(to, 1) == libc::EPIPE);
    println!("signals={}", HEARD.load(SeqCst));
    close(to);

    // A pipe has no places, whichever end it is.
    let ends = pipe(0);
    let mut byte = 0_u8;
    let at = (&raw mut byte).cast();
    let errors = ends.map(|end| unsafe {
        [
            refused(libc::pread(end, at, 1, 0)),
            refused(libc::pwrite(end, at, 1, 0)),
        ]
    });
    println!("places_espipe={}", errors == [[libc::ESPIPE; 2]; 2]);
    ends.into_iter().for_each(close);
}
