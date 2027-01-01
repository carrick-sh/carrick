//! A named-FIFO read-end registered in epoll must report EOF when the last
//! writer closes — `EPOLLHUP` (and `EPOLLIN`, read→0). Go's netpoller does
//! exactly this on an `O_NONBLOCK` FIFO and HUNG on carrick (Go issue 66239 /
//! os.TestFIFONonBlockingEOF) because macOS `poll`/`kqueue` never report a named
//! FIFO's writer-close.
//!
//! carrick now backs the readiness on a kernel "beacon" pipe (dispatch::
//! fifo_beacon): the kernel reports the beacon's HUP correctly. This probe
//! reproduces the exact shape that exposed the original bug — the read-end is
//! registered for `EPOLLIN | EPOLLOUT` (Go watches both directions), so the host
//! poll returns a spurious POLLOUT that must NOT mask the EOF. INVARIANT:
//! `epoll_wait` returns (does not time out) with HUP/IN after writer-close, and
//! the subsequent read returns 0 (EOF).

#[path = "../slice6/fifos.rs"]
mod fifos;
#[path = "../slice6/mod.rs"]
mod slice6;

use fifos::*;
use slice6::*;

fn main() {
    let path = at("fifoepolleof");
    make_fifo(&path);
    let reader = open(&path, libc::O_RDONLY | libc::O_NONBLOCK);
    let writer = open(&path, libc::O_WRONLY);
    let epoll = epoll();
    // Go's runtime asks for both directions too.
    listen(epoll, reader, libc::EPOLLIN | libc::EPOLLOUT);
    println!("with_a_writer={:#x}", heard(epoll, 0));
    write(writer, b"hi");
    println!("with_bytes={:#x}", heard(epoll, -1));
    println!("bytes={}", read(reader, 8).len());
    println!("empty={:#x}", heard(epoll, 0));
    close(writer);
    println!("without_a_writer={:#x}", heard(epoll, -1));
    println!("read_at_the_end={}", read(reader, 8).len());
    // Somebody else comes to write, and it isn't the end any more.
    let writer = open(&path, libc::O_WRONLY);
    println!("with_another_writer={:#x}", heard(epoll, 0));
    let error = refused(unsafe { libc::read(reader, [0u8; 1].as_mut_ptr().cast(), 1) });
    println!("read_eagain={}", error == libc::EAGAIN);
    close(writer);
    println!("and_without_it={:#x}", heard(epoll, -1));
    close(epoll);
    close(reader);
    remove(&path);
}
