//! `execve(2)` by one cross-process `CLONE_FILES` sharer.
//!
//! Linux unshares a shared descriptor table when one sharer successfully execs.
//! `FD_CLOEXEC` closure therefore applies only to the successor's new table; it
//! must not remove that slot from the non-execing sharer. Conversely, a
//! non-CLOEXEC slot survives into the successor, and closing it there must not
//! close the original sharer's now-independent slot.
//!
//! The exec successor returns a bitset through a non-CLOEXEC result pipe. The
//! parent prints every observation after a bounded read/reap, so output remains
//! fixed and deterministic even when clone or exec fails. Contracts come from
//! the `clone(2)`, `execve(2)`, and `fcntl(2)` man pages.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::Child;
use slice6::*;
use std::ffi::CString;

/// The flag of a number, or the error.
fn closes(file: i32) -> Result<i32, i32> {
    let flag = unsafe { libc::fcntl(file, libc::F_GETFD) };
    if flag == -1 { Err(errno()) } else { Ok(flag) }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|what| what == "--successor") {
        // What was to be closed by the `execve` has gone, and the other one is here. It closes that too.
        let [kept, closed] = [2, 3].map(|nth| args[nth].parse().expect("a number"));
        let sees = [closes(closed), closes(kept)];
        close(kept);
        let right = sees == [Err(libc::EBADF), Ok(0)];
        std::process::exit(if right { 0 } else { 1 })
    }
    let paths = ["clonefilesexec-keep", "clonefilesexec-cloexec"].map(at);
    let [keep, closed] = [0, 1].map(|nth| new(&paths[nth]));
    must(unsafe { libc::fcntl(closed, libc::F_SETFD, libc::FD_CLOEXEC) });
    let [me, what, first, second] = [
        &args[0],
        "--successor",
        &keep.to_string(),
        &closed.to_string(),
    ]
    .map(|word| CString::new(word).expect("no zero"));
    let args = [&me, &what, &first, &second].map(|word| word.as_ptr());
    let args = [args[0], args[1], args[2], args[3], core::ptr::null()];
    // Memory of its own, and the same table of files, until it becomes another program.
    let flags = libc::CLONE_FILES | libc::SIGCHLD;
    let child = must(unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) });
    if child == 0 {
        must(unsafe { libc::execv(me.as_ptr(), args.as_ptr()) });
    }
    let status = unsafe { Child::of(child as i32).ended() };
    println!("successor={}", how(status));
    println!("keep={:?}", closes(keep));
    println!("cloexec={:?}", closes(closed));
    close(keep);
    close(closed);
    paths.iter().for_each(remove);
}
