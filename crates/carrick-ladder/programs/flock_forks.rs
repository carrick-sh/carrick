#![no_std]
#![no_main]

//! Whose lock it is after a fork: flock(2). It belongs to the open file, and a child has the same open files as its parent.
//!
//! Each time a thread sleeps in `flock`, because an open file of its parent's process has the lock. Then somebody lets go.
//!
//! **What the page says:** whoever unlocks does so for all who share the open file. Otherwise the lock stays until the last of them has
//! closed it. **So a child can keep a lock that its parent has got only after the fork,** if the parent's thread waited for it meanwhile.

mod shared;
mod shared_files;
mod shared_proc;
mod shared_signals;
mod shared_sleeper;
use core::ffi::CStr;
use shared::*;
use shared_files::*;
use shared_sleeper::*;

const FLOCK: u64 = number(73, 32);
const UNLINKAT: u64 = number(263, 35);
const EXCLUSIVE: u64 = 2;
const AT_ONCE: u64 = 4;
const UNLOCK: u64 = 8;

const PATH: &CStr = c"/dev/shm/flock_forks";

fn file() -> u64 {
    must(open(PATH, O_RDWR))
}
fn waits(file: u64) -> i64 {
    call(FLOCK, [file, EXCLUSIVE])
}
/// What a new open file hears that asks for the lock and doesn't wait.
fn is_free() -> i64 {
    call(FLOCK, [file(), EXCLUSIVE | AT_ONCE])
}
/// In a process of its own, so that nothing of it stays.
fn say_free(words: &[u8]) {
    let child = fork();
    if child == 0 {
        say(words, is_free());
        exit(0)
    }
    ended(child, 0)
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
/// A child does this, ends, and has been waited for.
fn in_a_child(does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

pub fn main(_: Start) {
    must(opens(open(PATH, O_CREAT | O_EXCL | O_RDWR)));

    title(b"a child unlocks, and a thread of its parent waits:");
    let (has, wants) = (file(), file());
    must(waits(has));
    let task = Task::new(waits, wants);
    let sleeper = Sleeper::new(&task, FLOCK);
    in_a_child(|| say(b"  it unlocks ", call(FLOCK, [has, UNLOCK])));
    say(b"  the thread gets ", sleeper.ends());
    say_free(b"  somebody else gets ");
    close(has);
    close(wants);

    title(b"a child closes the file, and ends:");
    let (has, wants) = (file(), file());
    must(waits(has));
    let task = Task::new(waits, wants);
    let sleeper = Sleeper::new(&task, FLOCK);
    in_a_child(|| say(b"  it closes ", call(CLOSE, [has])));
    say_free(b"  somebody else gets ");
    say(b"  the thread still waits ", (!sleeper.is_done()).into());
    close(has);
    say(
        b"  its parent closes too, and the thread gets ",
        sleeper.ends(),
    );
    close(wants);
    say_free(b"  and once that is closed, somebody else ");

    title(b"the child is there before the thread gets the lock:");
    let (has, wants) = (file(), file());
    must(waits(has));
    let task = Task::new(waits, wants);
    let sleeper = Sleeper::new(&task, FLOCK);
    let child = Helper::new(|| ());
    must(call(FLOCK, [has, UNLOCK]));
    say(b"  the thread gets ", sleeper.ends());
    close(has);
    close(wants);
    say_free(b"  all of its parent's are closed, and somebody else gets ");
    child.ends();
    say_free(b"  the child has ended, and somebody else gets ");
    must(call(UNLINKAT, [AT_FDCWD, PATH.as_ptr() as u64, 0]));
}
