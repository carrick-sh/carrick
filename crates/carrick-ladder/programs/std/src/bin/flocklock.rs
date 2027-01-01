//! flock(2) real advisory locking. carrick forwards flock to the macOS kernel
//! on host-backed fds, so two independent open descriptions of the same file
//! genuinely conflict: an exclusive lock held on one fd makes a LOCK_NB
//! exclusive request on the other fail with EAGAIN (EWOULDBLOCK), and the lock
//! is reacquirable after LOCK_UN. Plus the errno edges: bad fd → EBADF, bad
//! operation → EINVAL. Stands in for LTP flock04 / flock06.
//!
//! Deterministic booleans (no fd numbers / timing), diffed line-exact
//! carrick-vs-Linux.

#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use sleeps::until_it_sleeps;
use slice6::*;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

const MANY: usize = 32;

fn main() {
    let path = at("flocklock");
    let mine = new(&path);
    let other = open(&path, libc::O_RDWR);
    let lock = |file: i32, how: i32| refused(unsafe { libc::flock(file, how) });
    const TRY: i32 = libc::LOCK_NB;
    println!("ex={}", lock(mine, libc::LOCK_EX));
    println!(
        "other_eagain={}",
        lock(other, libc::LOCK_EX | TRY) == libc::EAGAIN
    );
    println!(
        "other_shared_eagain={}",
        lock(other, libc::LOCK_SH | TRY) == libc::EAGAIN
    );
    // Whoever has it may ask again, and may make it less.
    println!("ex_again={}", lock(mine, libc::LOCK_EX | TRY));
    println!("down_to_shared={}", lock(mine, libc::LOCK_SH | TRY));
    println!("both_shared={}", lock(other, libc::LOCK_SH | TRY));
    println!(
        "up_eagain={}",
        lock(mine, libc::LOCK_EX | TRY) == libc::EAGAIN
    );
    println!("un={}", lock(other, libc::LOCK_UN));
    println!("un_again={}", lock(other, libc::LOCK_UN));
    println!("bad_file_ebadf={}", lock(-1, libc::LOCK_EX) == libc::EBADF);
    println!("bad_operation_einval={}", lock(mine, 0) == libc::EINVAL);
    // The lock goes with the last number of the open file.
    println!("ex={}", lock(mine, libc::LOCK_EX));
    let copy = must(unsafe { libc::dup(mine) });
    close(mine);
    println!(
        "copy_has_it_eagain={}",
        lock(other, libc::LOCK_EX | TRY) == libc::EAGAIN
    );
    close(copy);
    println!("after_the_last_close={}", lock(other, libc::LOCK_EX | TRY));

    // Many sleep for it, each with an open file of its own. One unlocks, and all get their turn.
    let numbers = [const { AtomicI32::new(0) }; MANY];
    let me = unsafe { libc::getpid() };
    let took: i32 = std::thread::scope(|scope| {
        let all: Vec<_> = numbers
            .iter()
            .map(|number| {
                let path = &path;
                scope.spawn(move || unsafe {
                    let file = open(path, libc::O_RDWR);
                    // Its next call is the one that waits.
                    number.store(must(libc::syscall(libc::SYS_gettid)) as i32, SeqCst);
                    must(libc::flock(file, libc::LOCK_EX));
                    must(libc::flock(file, libc::LOCK_UN));
                    close(file);
                    1
                })
            })
            .collect();
        for number in &numbers {
            while number.load(SeqCst) == 0 {
                std::thread::yield_now();
            }
            until_it_sleeps(me, number.load(SeqCst));
        }
        must(unsafe { libc::flock(other, libc::LOCK_UN) });
        all.into_iter()
            .map(|one| one.join().expect("a thread"))
            .sum()
    });
    println!("had_it={took}");
    close(other);
    remove(&path);
}
