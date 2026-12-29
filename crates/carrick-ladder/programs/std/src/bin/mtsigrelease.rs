//! Four children with two threads each sleep for a while, and then a signal wakes each of them.
//!
//! It is `procladder_mt` with a longer sleep. The old carrick gave up the virtual machine of a process that slept for long, and
//! a signal that came after that got lost.
//!
//! Each child writes a pattern into a private mmap BEFORE blocking, blocks SIGUSR1 (inherited by a sibling std::thread parked
//! in pause(2)), and consumes the wake with `sigwait(3)`. Then it looks whether the pattern is still there.
//!
//! All eight threads say where they are, and the long sleep begins only once each of them sleeps in its call.
//!
//!   * ladder_forked_all: all forks succeeded
//!   * ladder_children_ok: every child exited 0 (woken; pattern intact)

use conformance_probes::report;
use slice5::{block_signal, must, until_it_sleeps};
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

#[path = "../slice5/mod.rs"]
mod slice5;

const CHILDREN: usize = 4;

const PAGE: usize = 4096;
const PAT_PAGES: usize = 16;

/// The two threads of a child: each writes its number here when its next call is the one that it sleeps in.
type Threads = [AtomicI32; 2];

fn child_body(threads: &'static Threads) -> ! {
    unsafe {
        // Block SIGUSR1 FIRST: the sibling thread inherits this mask at spawn
        // (it can never steal the process-directed wake), and `sigwait` below
        // atomically consumes a pending-or-future SIGUSR1 — no pause() lost-
        // wake window, no delivery-thread ambiguity.
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR1);
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ));
        let pat = libc::mmap(
            std::ptr::null_mut(),
            PAT_PAGES * PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if pat == libc::MAP_FAILED {
            libc::_exit(3);
        }
        for i in 0..PAT_PAGES {
            *pat.cast::<u8>().add(i * PAGE) = (i as u8) ^ 0x5a;
        }
        std::thread::spawn(|| {
            threads[1].store(must(libc::gettid()), SeqCst);
            loop {
                libc::pause();
                if conformance_probes::errno() != libc::EINTR {
                    libc::_exit(4);
                }
            }
        });
        let mut sig: libc::c_int = 0;
        threads[0].store(libc::getpid(), SeqCst);
        if libc::sigwait(&set, &mut sig) != 0 || sig != libc::SIGUSR1 {
            libc::_exit(5);
        }
        for i in 0..PAT_PAGES {
            if *pat.cast::<u8>().add(i * PAGE) != (i as u8) ^ 0x5a {
                libc::_exit(4);
            }
        }
        libc::_exit(0);
    }
}

fn main() {
    let mut pids: Vec<i32> = Vec::with_capacity(CHILDREN);
    unsafe {
        // A child inherits this, so the signal comes only when it waits for it.
        assert!(block_signal(libc::SIGUSR1));
        let shared = libc::mmap(
            std::ptr::null_mut(),
            PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        must(shared as isize);
        let threads = &*shared.cast::<[Threads; CHILDREN]>();
        for threads in threads {
            let pid = must(libc::fork());
            if pid == 0 {
                child_body(threads);
            }
            if pid < 0 {
                break;
            }
            pids.push(pid);
        }
        let forked = pids.len();
        for (&pid, threads) in pids.iter().zip(threads) {
            for thread in threads {
                while thread.load(SeqCst) == 0 {
                    let mut status = 0i32;
                    assert_eq!(
                        libc::waitpid(pid, &mut status, libc::WNOHANG),
                        0,
                        "child ended before sleeping"
                    );
                    std::thread::yield_now();
                }
                until_it_sleeps(pid, thread.load(SeqCst));
            }
        }
        must(libc::usleep(1_000_000));
        for &pid in &pids {
            must(libc::kill(pid, libc::SIGUSR1));
        }
        let mut exited_clean = 0usize;
        for &pid in &pids {
            let mut status = 0i32;
            if libc::waitpid(pid, &mut status, 0) == pid
                && libc::WIFEXITED(status)
                && libc::WEXITSTATUS(status) == 0
            {
                exited_clean += 1;
            }
        }
        report!(
            ladder_forked_all = forked == CHILDREN,
            ladder_children_ok = exited_clean == forked,
        );
    }
}
