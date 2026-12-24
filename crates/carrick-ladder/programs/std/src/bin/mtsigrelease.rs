//! Four children with two threads each sleep for a while, and then a signal wakes each of them.
//!
//! It is `procladder_mt` with a longer sleep. The old carrick gave up the virtual machine of a process that slept for long, and
//! a signal that came after that got lost.
//!
//! Each child writes a pattern into a private mmap BEFORE blocking, blocks SIGUSR1 (inherited by a sibling std::thread parked
//! in pause(2)), and consumes the wake with `sigwait(3)`. Then it looks whether the pattern is still there.
//!
//!   * ladder_forked_all: all forks succeeded
//!   * ladder_children_ok: every child exited 0 (woken; pattern intact)

use conformance_probes::report;
use slice5::{block_signal, must};

#[path = "../slice5/mod.rs"]
mod slice5;

const CHILDREN: usize = 4;

const PAGE: usize = 4096;
const PAT_PAGES: usize = 16;

fn child_body() -> ! {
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
            loop {
                libc::pause();
            }
        });
        let mut sig: libc::c_int = 0;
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
        for _ in 0..CHILDREN {
            let pid = must(libc::fork());
            if pid == 0 {
                child_body();
            }
            if pid < 0 {
                break;
            }
            pids.push(pid);
        }
        let forked = pids.len();
        libc::usleep(1_000_000);
        // A little past the 2 s release + into the stretched slice (~3.2 s).
        libc::usleep(200_000);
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
