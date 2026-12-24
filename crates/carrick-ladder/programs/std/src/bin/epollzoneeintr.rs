//! A signal that arrives while a thread is blocked in epoll_wait on an
//! eventfd interrupts the wait with EINTR, with and without
//! SA_RESTART, whether it is sent by another process or by a sibling thread.
//!
//! Authority: `man 2 epoll_wait` (EINTR),
//! `man 7 signal` ("never restarted after being interrupted by a signal
//! handler": epoll_wait, epoll_pwait).
//!
//! Invariants encoded (errno numbers, not names):
//!   * `<case>_rc=-1`, `<case>_errno=4`, `<case>_handler_ran=true`;
//!   * after the interruption the same set still delivers a later post.
//! The signal comes every 20 ms, so one comes during the wait, however late that begins. If none ends it, it lasts for ever.

use conformance_probes::{Child, errno, report};
use slice5::{first, install_handler, must};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

#[path = "../slice5/mod.rs"]
mod slice5;

const IN: u32 = 0x001;
static RAN: AtomicBool = AtomicBool::new(false);
static WAITER_TID: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_: i32) {
    RAN.store(true, Ordering::SeqCst);
}

unsafe fn set() -> (i32, i32) {
    let efd = libc::eventfd(0, libc::EFD_NONBLOCK);
    let ep = libc::epoll_create1(0);
    let mut ev = libc::epoll_event { events: IN, u64: 9 };
    assert_eq!(libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, efd, &mut ev), 0);
    (efd, ep)
}

unsafe fn blocked_wait(ep: i32) -> (i32, i32) {
    let mut out = [libc::epoll_event { events: 0, u64: 0 }; 2];
    let n = libc::epoll_wait(ep, out.as_mut_ptr(), 2, -1);
    (n, if n < 0 { errno() } else { 0 })
}

unsafe fn still_delivers(efd: i32, ep: i32) -> bool {
    let one = 1u64;
    must(libc::write(efd, (&one as *const u64).cast(), 8));
    let mut out = [libc::epoll_event { events: 0, u64: 0 }; 2];
    libc::epoll_wait(ep, out.as_mut_ptr(), 2, -1) == 1 && out[0].u64 == 9
}

/// A forked child signals the parent after 100 ms.
unsafe fn from_process(flags: i32) -> (i32, i32, bool, bool) {
    assert!(install_handler(libc::SIGUSR1, on_usr1, flags));
    RAN.store(false, Ordering::SeqCst);
    let (efd, ep) = set();
    let parent = libc::getpid();
    let child = must(libc::fork());
    if child == 0 {
        loop {
            libc::usleep(20_000);
            must(libc::kill(parent, libc::SIGUSR1));
        }
    }
    let (n, e) = blocked_wait(ep);
    let ran = RAN.load(Ordering::SeqCst);
    must(libc::kill(child, libc::SIGKILL));
    assert_eq!(Child::of(child).ended(), libc::SIGKILL);
    let after = still_delivers(efd, ep);
    must(libc::close(ep));
    must(libc::close(efd));
    (n, e, ran, after)
}

/// A sibling thread signals the waiting thread (tgkill) after 100 ms.
unsafe fn from_thread() -> (i32, i32, bool, bool) {
    assert!(install_handler(libc::SIGUSR1, on_usr1, 0));
    RAN.store(false, Ordering::SeqCst);
    let (efd, ep) = set();
    WAITER_TID.store(libc::syscall(libc::SYS_gettid) as i32, Ordering::SeqCst);
    let pid = libc::getpid();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let sender = std::thread::spawn(move || {
        while !stopped.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
            unsafe {
                must(libc::syscall(
                    libc::SYS_tgkill,
                    pid,
                    WAITER_TID.load(Ordering::SeqCst),
                    libc::SIGUSR1,
                ))
            };
        }
    });
    let (n, e) = blocked_wait(ep);
    let ran = RAN.load(Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    let _ = sender.join();
    let after = still_delivers(efd, ep);
    must(libc::close(ep));
    must(libc::close(efd));
    (n, e, ran, after)
}

fn main() {
    first::kill();
    unsafe {
        let (n, e, ran, after) = from_process(0);
        report!(
            process_rc = n,
            process_errno = e,
            process_handler_ran = ran,
            process_after_delivers = after
        );
        let (n, e, ran, after) = from_process(libc::SA_RESTART);
        report!(
            restart_rc = n,
            restart_errno = e,
            restart_handler_ran = ran,
            restart_after_delivers = after
        );
        let (n, e, ran, after) = from_thread();
        report!(
            thread_rc = n,
            thread_errno = e,
            thread_handler_ran = ran,
            thread_after_delivers = after
        );
    }
}
