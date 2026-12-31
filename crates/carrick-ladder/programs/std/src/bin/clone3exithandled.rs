//! clone3 exit_signal with a caught SIGCHLD handler.
//!
//! Each fast-exiting child created with `clone3(exit_signal = SIGCHLD)` must
//! deliver `SIGCHLD` to the parent's caught handler before the parent reaps it.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{Child, errno, must, report};
use std::sync::atomic::{AtomicU32, Ordering};

const ITERS: u32 = 24;
static HITS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

extern "C" fn on_sigchld(_sig: i32) {
    HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe fn clone3(args: *mut CloneArgs) -> i64 {
    libc::syscall(
        libc::SYS_clone3,
        args,
        core::mem::size_of::<CloneArgs>() as libc::c_long,
    ) as i64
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
            let mut args = CloneArgs {
                exit_signal: libc::SIGCHLD as u64,
                ..CloneArgs::default()
            };
            let child = must(clone3(&mut args));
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
