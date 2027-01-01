//! FIFO EOF readiness must survive fork inheritance.
//!
//! A forked child inherits the FIFO writer fd. After the child closes its copy
//! and the parent closes its copy, the read end must observe EOF through epoll.
//! This pins the guest-visible shape behind carrick's fork-child FIFO beacon
//! reconciliation: stale process-local writer bookkeeping must not keep the
//! EOF beacon alive after the real writer fds are gone.

#[path = "../slice6/fifos.rs"]
mod fifos;
#[path = "../slice6/mod.rs"]
mod slice6;

use fifos::*;
use slice6::*;

fn main() {
    let path = at("fifoforkeof");
    make_fifo(&path);
    let reader = open(&path, libc::O_RDONLY | libc::O_NONBLOCK);
    let writer = open(&path, libc::O_WRONLY | libc::O_NONBLOCK);
    let epoll = epoll();
    listen(epoll, reader, libc::EPOLLIN | libc::EPOLLHUP);
    let child = in_a_child(|| {
        close(writer);
        0
    });
    println!("child={}", how(child));
    println!("one_writer_is_left={:#x}", heard(epoll, 0));
    close(writer);
    println!("none_is_left={:#x}", heard(epoll, -1));
    println!("read_at_the_end={}", read(reader, 1).len());

    // A child has the only one, and ends without closing it.
    let writer = open(&path, libc::O_WRONLY | libc::O_NONBLOCK);
    let child = in_a_child(|| {
        write(writer, b"last");
        0
    });
    println!("child={}", how(child));
    close(writer);
    println!("bytes_are_left={:#x}", heard(epoll, -1));
    println!("bytes={}", read(reader, 8).len());
    println!("read_at_the_end={}", read(reader, 8).len());
    close(reader);
    close(epoll);
    remove(&path);
}
