//! Cross-process kill + BLOCKING reap of a death-by-signal child.
//!
//! A parent forks a child that blocks in `pause()`, sends it a terminating signal, then BLOCKS in `wait4(pid, 0)` (no WNOHANG)
//! to reap it. That must return the child's pid with `WIFSIGNALED` set to the killing signal, and must not wait for ever.
//!
//! Both SIGTERM, which a program can catch, and SIGKILL, which it can't. Several rounds, so that a wake that is lost only
//! sometimes has more chances to show.

use conformance_probes::report;
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

/// Fork a child that blocks in `pause()`, kill it with `sig`, then BLOCK in
/// `wait4(pid, 0)` to reap it. Returns `(reaped_ok, wifsignaled_matches)`.
unsafe fn fork_kill_blocking_reap(sig: i32) -> (bool, bool) {
    let pid = must(libc::fork());
    if pid < 0 {
        return (false, false);
    }
    if pid == 0 {
        // Child: install no handler; block until the signal ends us.
        loop {
            libc::pause();
        }
    }
    // Parent: let the child reach pause(), then signal + blocking reap.
    let ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    libc::nanosleep(&ts, std::ptr::null_mut());
    must(libc::kill(pid, sig));
    let mut st = 0i32;
    // Blocking wait4 (options == 0): this is the path that parks in
    // WaitOnProcExit and the one that deadlocked.
    let r = loop {
        let r = libc::wait4(pid, &mut st, 0, std::ptr::null_mut());
        if r == -1 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        break r;
    };
    (r == pid, libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == sig)
}

fn main() {
    unsafe {
        const ROUNDS: i32 = 8;
        let mut term_reaped = true;
        let mut term_signalled = true;
        let mut kill_reaped = true;
        let mut kill_signalled = true;
        for _ in 0..ROUNDS {
            let (tr, ts) = fork_kill_blocking_reap(libc::SIGTERM);
            term_reaped &= tr;
            term_signalled &= ts;
            let (kr, ks) = fork_kill_blocking_reap(libc::SIGKILL);
            kill_reaped &= kr;
            kill_signalled &= ks;
        }
        report!(
            sigterm_reaped = term_reaped,
            sigterm_wifsignaled = term_signalled,
            sigkill_reaped = kill_reaped,
            sigkill_wifsignaled = kill_signalled,
        );
    }
}
