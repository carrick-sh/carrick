//! Regression: an indefinite `epoll_pwait` must stay reachable after its
//! instance kqueue drains a stale in-memory wake.
//!
//! In the old carrick, a write to an eventfd left a second wake behind. The wait took that one, found nothing, and from
//! then on it slept where no later write could reach it. A Node program with worker threads never ended because of that.
//!
//!   * `woke_via_eventfd`: a cross-thread eventfd write wakes a blocked
//!     `epoll_pwait(timeout=-1)` promptly, even after a prior write+read primed
//!     (and left pending) an in-memory wake on the epoll instance.
//!
//! A wake that is lost makes it wait for ever.

use slice5::must;
use std::thread;
use std::time::Duration;

#[path = "../slice5/mod.rs"]
mod slice5;

const EPOLLIN: u32 = 0x001;

fn main() {
    unsafe { run() }
}

unsafe fn run() {
    let efd = libc::eventfd(0, 0);
    let epfd = libc::epoll_create1(0);
    if efd < 0 || epfd < 0 {
        println!("woke_via_eventfd=false");
        return;
    }
    let mut ev = libc::epoll_event {
        events: EPOLLIN,
        u64: efd as u64,
    };
    must(libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, efd, &mut ev));

    // Prime a pending in-memory wake on the epoll instance, then clear the
    // eventfd's own readiness: the 0->nonzero write fires the in-memory wake
    // (which the instance kqueue latches), and the read drains the eventfd
    // counter so the fd itself is NOT ready when we block below. No epoll_wait
    // runs in between, so that latched in-memory wake is still pending and gets
    // consumed by the blocking epoll_pwait's pre-wait drain.
    let one: u64 = 1;
    must(libc::write(
        efd,
        &one as *const u64 as *const libc::c_void,
        8,
    ));
    let mut drain: u64 = 0;
    must(libc::read(
        efd,
        &mut drain as *mut u64 as *mut libc::c_void,
        8,
    ));

    // Writer: from another thread, make the eventfd ready after the main thread
    // has reached epoll_pwait.
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        let one: u64 = 1;
        unsafe {
            must(libc::write(
                efd,
                &one as *const u64 as *const libc::c_void,
                8,
            ))
        };
    });

    let mut out = [libc::epoll_event { events: 0, u64: 0 }; 1];
    let ret = libc::epoll_pwait(epfd, out.as_mut_ptr(), 1, -1, std::ptr::null());

    // Woke promptly via the eventfd readiness (not the 3s watchdog signal).
    let woke_via_eventfd = ret == 1 && (out[0].events & EPOLLIN) != 0;

    let _ = writer.join();
    must(libc::close(epfd));
    must(libc::close(efd));

    println!("woke_via_eventfd={woke_via_eventfd}");
}
