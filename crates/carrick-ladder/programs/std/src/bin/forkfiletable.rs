//! Ordinary `fork(2)` file-table membership versus open-description sharing.
//!
//! `fork(2)` gives the child a copy of the parent's descriptor table. Later
//! opens and descriptor flags are table-local, but inherited slots refer to the
//! same open file description, so file offset and status flags are shared. Two
//! control pipes order the observations and every blocking read/reap is bounded.
//!
//! The fixed descriptor numbers are closed before fork, then installed on only
//! one side with `dup3(2)`. That makes membership checks independent of the
//! allocator's lowest-free choice. Behavior comes from `fork(2)` and `fcntl(2)`
//! man-page contracts; output contains deterministic booleans only.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{Child, errno, must, pipe2, report};
use slice6::{at, close, how, new, read, remove, write};

const CHILDS: i32 = 200;
const PARENTS: i32 = 201;

/// Opens a file of its own under this number.
fn opens(name: &str, number: i32) {
    let file = new(&at(name));
    unsafe { must(libc::dup3(file, number, 0)) };
    close(file);
}
fn nobody_has(number: i32) -> bool {
    unsafe { libc::fcntl(number, libc::F_GETFD) == -1 && errno() == libc::EBADF }
}
/// One of them says a word, and the other waits for it. If the other one has gone, the read is empty.
fn hears(from: i32) -> String {
    let word = String::from_utf8(read(from, 8)).expect("a word");
    assert_eq!(word.len(), 8, "the other one has gone");
    word
}
fn main() {
    let shared = at("forkfiletable-shared");
    let file = new(&shared);
    write(file, b"abcdefgh");
    unsafe { must(libc::lseek(file, 0, libc::SEEK_SET)) };
    let (from_child, to_parent) = pipe2();
    let (from_parent, to_child) = pipe2();
    let fcntl = |ask, with: i32| unsafe { must(libc::fcntl(file, ask, with)) };
    // A flag of the open file, which both have, and one of the number, which each has.
    let append = || fcntl(libc::F_GETFL, 0) & libc::O_APPEND != 0;
    let cloexec = || fcntl(libc::F_GETFD, 0) & libc::FD_CLOEXEC != 0;

    let child = unsafe { libc::fork() };
    if child == 0 {
        close(from_child);
        close(to_child);
        opens("forkfiletable-child", CHILDS);
        write(to_parent, b"opened  ");
        assert_eq!(hears(from_parent), "opened  ");
        let isolated = nobody_has(PARENTS);
        let first = read(file, 2) == b"ab";
        write(to_parent, if first { b"read ab " } else { b"other   " });
        assert_eq!(hears(from_parent), "read    ");
        fcntl(libc::F_SETFL, libc::O_APPEND);
        fcntl(libc::F_SETFD, libc::FD_CLOEXEC);
        write(to_parent, if isolated { b"isolated" } else { b"sees it " });
        unsafe { libc::_exit(0) }
    }
    let child = Child::of(child);
    close(to_parent);
    close(from_parent);
    assert_eq!(hears(from_child), "opened  ");
    report!(child_open_isolated_from_parent = nobody_has(CHILDS));
    opens("forkfiletable-parent", PARENTS);
    write(to_child, b"opened  ");
    report!(child = hears(from_child).trim_end());
    report!(shared_offset_parent_read_next = read(file, 2) == b"cd");
    report!(append_before = append(), cloexec_before = cloexec());
    write(to_child, b"read    ");
    report!(parent_open = hears(from_child));
    report!(append_after = append(), cloexec_after = cloexec());
    report!(child_ended = how(unsafe { child.ended() }));

    for one in [PARENTS, file, from_child, to_child] {
        close(one)
    }
    for name in ["shared", "child", "parent"] {
        remove(&at(&format!("forkfiletable-{name}")));
    }
}
