//! Cross-thread signal delivery to a thread blocked in pthread_join (futex).
//! main installs an SA handler, spawns B; B signals main, then exits; main
//! (blocked in join) must run the handler before join returns (POSIX). Isolates
//! the cross-thread-to-blocked-thread delivery the altstack probe exposed.
//!
//! B sends it only once main sleeps in the join, and ends only once the handler has run. So the end of B can't be what woke main.

use slice5::{first, must, until_it_sleeps};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static GOT: AtomicBool = AtomicBool::new(false);
static MAIN_TH: AtomicU64 = AtomicU64::new(0);
/// Main's next call is the one that waits for B.
static JOINS: AtomicBool = AtomicBool::new(false);

extern "C" fn handler(_sig: libc::c_int) {
    GOT.store(true, Ordering::SeqCst);
}

extern "C" fn thread_b(_arg: *mut libc::c_void) -> *mut libc::c_void {
    unsafe {
        while !JOINS.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        until_it_sleeps(libc::getpid(), libc::getpid());
        let main = MAIN_TH.load(Ordering::SeqCst) as libc::pthread_t;
        assert_eq!(libc::pthread_kill(main, libc::SIGUSR1), 0, "pthread_kill");
        while !GOT.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
    }
    std::ptr::null_mut()
}

fn main() {
    first::futex();
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        must(libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()));
        MAIN_TH.store(libc::pthread_self() as u64, Ordering::SeqCst);

        let mut tb: libc::pthread_t = std::mem::zeroed();
        let made = libc::pthread_create(&mut tb, std::ptr::null(), thread_b, std::ptr::null_mut());
        assert_eq!(made, 0, "pthread_create");
        JOINS.store(true, Ordering::SeqCst);
        let joined = libc::pthread_join(tb, std::ptr::null_mut());
        assert_eq!(joined, 0, "pthread_join");
        println!("delivered={}", GOT.load(Ordering::SeqCst));
    }
}
