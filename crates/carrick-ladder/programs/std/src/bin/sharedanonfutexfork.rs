//! A futex in memory that processes share (`MAP_SHARED | MAP_ANONYMOUS`) has one queue, not one for each process.
//!
//! Two children, forked after the mapping, wait on the word. The parent's wakes on the same word must find both. The old
//! carrick once kept a queue for each address space: then no wake found anyone, and every wait ran into its timeout. A
//! word in a shared file is another thing, because the file names it.
//!
//! Each child waits once, and the word never changes. So the parent wakes until it has found two, however late they
//! come, or until both have given up.

use conformance_probes::{Child, errno, must, report};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

const WAITERS: u32 = 2;

#[repr(C)]
struct Shared {
    word: AtomicU32,
    woken: AtomicU32,
    timed_out: AtomicU32,
    returned: AtomicU32,
}

fn main() {
    let shared: &Shared = unsafe {
        let (rw, shared) = (
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
        );
        let page = libc::mmap(std::ptr::null_mut(), 4096, rw, shared, -1, 0);
        assert!(page != libc::MAP_FAILED);
        &*page.cast()
    };
    let word = shared.word.as_ptr();
    let pids = [(); WAITERS as usize].map(|()| unsafe {
        let pid = must(libc::fork());
        if pid == 0 {
            let most = libc::timespec {
                tv_sec: 8,
                tv_nsec: 0,
            };
            let rc = libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAIT, 0, &most);
            if rc == 0 {
                shared.woken.fetch_add(1, SeqCst);
            } else if errno() == libc::ETIMEDOUT {
                shared.timed_out.fetch_add(1, SeqCst);
            }
            shared.returned.fetch_add(1, SeqCst);
            libc::_exit(0);
        }
        pid
    });
    assert!(pids.iter().all(|&pid| pid > 0), "fork");
    let mut found = 0;
    while found < WAITERS as i64 && shared.returned.load(SeqCst) < WAITERS {
        let none = std::ptr::null::<libc::timespec>();
        let woken =
            unsafe { libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAKE, i32::MAX, none) };
        assert!(woken >= 0, "wake: {}", errno());
        found += woken as i64;
        std::thread::yield_now();
    }
    report!(
        children_ended_well = pids
            .iter()
            .all(|&pid| unsafe { Child::of(pid).ended() } == 0),
        wakes_found = found,
        waits_returned_zero = shared.woken.load(SeqCst),
        waits_timed_out = shared.timed_out.load(SeqCst),
    );
}
