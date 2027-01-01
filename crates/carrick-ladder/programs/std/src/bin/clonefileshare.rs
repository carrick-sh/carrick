//! Cross-process `CLONE_FILES` file-table sharing.
//!
//! The Linux `clone(2)` contract says `CLONE_FILES` makes the child and parent
//! refer to the same file-descriptor table even without `CLONE_VM`. Changes by
//! either process are therefore immediately visible to the other. This probe
//! orders four opposite-process mutations with two control pipes:
//!
//! 1. the child opens a descriptor and the parent observes it;
//! 2. the parent closes that descriptor and the child observes `EBADF`;
//! 3. the parent creates a `F_DUPFD_CLOEXEC` slot and the child observes it;
//! 4. the child clears `FD_CLOEXEC` and sets `O_APPEND`, which the parent sees.
//!
//! `FD_CLOEXEC` is descriptor-table state (`fcntl(2)`), while `O_APPEND` is
//! open-file-description state. All synchronization reads and child reaping are
//! bounded. Output is deterministic booleans only.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

/// Says a number to the other one.
fn say(to: i32, number: i32) {
    write(to, &number.to_ne_bytes());
}
fn hear(from: i32) -> i32 {
    i32::from_ne_bytes(read(from, 4).try_into().expect("the other one has gone"))
}
/// The flag of a number, or the error.
fn closes(file: i32) -> Result<i32, i32> {
    let flag = unsafe { libc::fcntl(file, libc::F_GETFD) };
    if flag == -1 { Err(errno()) } else { Ok(flag) }
}
fn set(file: i32, what: i32, to: i32) -> i32 {
    must(unsafe { libc::fcntl(file, what, to) })
}
fn main() {
    let paths = ["clonefileshare-seed", "clonefileshare-child"].map(at);
    let seed = new(&paths[0]);
    let (parent_hears, child_says) = conformance_probes::pipe2();
    let (child_hears, parent_says) = conformance_probes::pipe2();
    // To say something and to hear it goes well. If it didn't, both would wait: they keep each other's ends open.
    say(parent_says, 1);
    hear(child_hears);
    // Memory of its own, and the same table of files.
    let flags = libc::CLONE_FILES | libc::SIGCHLD;
    let child = must(unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) });
    if child == 0 {
        say(child_says, new(&paths[1]));
        let closed = hear(child_hears);
        say(child_says, closes(closed).expect_err("it is still open"));
        let copy = hear(child_hears);
        say(child_says, closes(copy).expect("the copy"));
        set(copy, libc::F_SETFD, 0);
        set(seed, libc::F_SETFL, libc::O_APPEND);
        say(child_says, 0);
        unsafe { libc::_exit(0) }
    }
    let opened = hear(parent_hears);
    println!("child_opens={:?}", closes(opened));
    close(opened);
    say(parent_says, opened);
    println!("parent_closes_ebadf={}", hear(parent_hears) == libc::EBADF);
    let copy = set(seed, libc::F_DUPFD_CLOEXEC, 100);
    say(parent_says, copy);
    println!("parent_copies={}", hear(parent_hears) == libc::FD_CLOEXEC);
    hear(parent_hears);
    println!("child_takes_the_flag_away={:?}", closes(copy));
    let status = set(seed, libc::F_GETFL, 0);
    println!("child_sets_append={}", status & libc::O_APPEND != 0);
    let child = unsafe { conformance_probes::Child::of(child as i32).ended() };
    println!("child={}", how(child));
    // Its end has closed nothing.
    println!("copy_after_it={:?}", closes(copy));
    for file in [
        copy,
        seed,
        parent_hears,
        child_says,
        child_hears,
        parent_says,
    ] {
        close(file);
    }
    paths.iter().for_each(remove);
}
