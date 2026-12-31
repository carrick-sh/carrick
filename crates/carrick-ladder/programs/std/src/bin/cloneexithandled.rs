//! Caught child-exit SIGCHLD must run before the parent reaps.
//!
//! The parent installs a SIGCHLD handler, creates 24 fast-exiting children with
//! fork-style `clone(SIGCHLD)`, waits for the handler with `sigsuspend`, then
//! reaps each child.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{Child, errno, must, report};
use std::sync::atomic::{AtomicU32, Ordering};

const ITERS: u32 = 24;
static HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_sigchld(_sig: i32) {
    HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe fn raw_clone(flags: u64) -> i64 {
    libc::syscall(libc::SYS_clone, flags as i64, 0i64, 0i64, 0i64, 0i64) as i64
}

fn main() {
    unsafe {
        let install_ok = slice5::install_handler(libc::SIGCHLD, on_sigchld, 0);
        slice5::block_signal(libc::SIGCHLD);
        let mut empty: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut empty);

        let mut cloned_all = install_ok;
        let mut reaped_all = install_ok;
        let mut all_seen = install_ok;

        for expected in 1..=ITERS {
            let child = must(raw_clone(libc::SIGCHLD as u64));
            if child == 0 {
                libc::_exit(0);
            }

            while HITS.load(Ordering::SeqCst) < expected {
                let rc = libc::sigsuspend(&empty);
                assert!(
                    rc == -1 && errno() == libc::EINTR,
                    "sigsuspend: rc={rc} errno={}",
                    errno()
                );
            }

            let status = Child::of(child as i32).ended();
            if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
                reaped_all = false;
                all_seen = false;
                cloned_all = false;
                break;
            }
        }

        report!(
            install_ok = install_ok,
            cloned_all = cloned_all,
            reaped_all = reaped_all,
            all_exit_handlers_observed = all_seen,
        );
    }
}
