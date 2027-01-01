//! Exec-time reduction of LTP `tst_checkpoint` reattach.
//!
//! `ltpcheckpoint` covers the basic parent/child MAP_SHARED futex handshake
//! before exec. `setpgid03` exercises a stricter shape: the child `execve`s a
//! helper, the helper reopens an existing `/dev/shm` checkpoint file, mmaps it,
//! and then `FUTEX_WAKE`s a parent that is blocked in `FUTEX_WAIT`. The futex
//! word lives inside the checkpoint page, not at byte zero, so model that layout
//! explicitly.

#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use children::beside;
use futex::{wait_while, wake};
use sleeps::until_it_sleeps;
use slice6::*;
use std::{
    ffi::CString,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

/// Where the word is in its page.
const WORD: usize = 0x4c;

fn mapped(file: i32) -> &'static AtomicU32 {
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    close(file);
    unsafe { &*there.add(WORD).cast::<AtomicU32>() }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|what| what == "--child") {
        // Another program, which knows only the file's name.
        let path = CString::new(&*args[2]).expect("no zero");
        let word = mapped(open(&path, libc::O_RDWR));
        let parent = args[3].parse().expect("a number");
        until_it_sleeps(parent, parent);
        word.store(1, SeqCst);
        std::process::exit(wake(word, i32::MAX) as i32)
    }
    let path = at("carrick_ltpcheckpointexec");
    let file = new(&path);
    cut(file, page());
    let word = mapped(file);
    let sleeper = unsafe { libc::getpid() };
    assert!(sleeper > 0, "getpid");
    let [me, what, sleeper] = [&args[0], "--child", &sleeper.to_string()]
        .map(|word| CString::new(word).expect("no zero"));
    let (_, child) = beside(|| {
        let end = in_a_child(|| unsafe {
            let args = [me.as_ptr(), what.as_ptr(), path.as_ptr(), sleeper.as_ptr()];
            let args = [args[0], args[1], args[2], args[3], core::ptr::null()];
            must(libc::execv(me.as_ptr(), args.as_ptr()))
        });
        // If the other program has ended too early, nobody else wakes the sleeper.
        if word.load(SeqCst) == 0 {
            word.store(2, SeqCst);
            wake(word, i32::MAX);
        }
        assert!(libc::WIFEXITED(end), "{}", how(end));
        libc::WEXITSTATUS(end)
    });
    while word.load(SeqCst) == 0 {
        wait_while(word, 0);
    }
    assert_eq!(word.load(SeqCst), 1, "the other program has ended");
    println!("child_wakes={}", how(unsafe { child.ended() }));
    remove(&path);
}
