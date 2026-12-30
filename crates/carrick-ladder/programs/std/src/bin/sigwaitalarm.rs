//! Timer-generated SIGALRM must be consumable by synchronous signal waits.
//!
//! CPython's `test_signal.PendingSignalsTests.test_sigwait` runs in a freshly
//! exec'd child process, blocks SIGALRM, arms `alarm(1)`, then calls
//! `sigwait([SIGALRM])`. Linux queues the timer signal while it is blocked and
//! `sigwait` consumes it synchronously; the async handler must not run when the
//! signal is later unblocked.

use conformance_probes::Child;
use slice5::must;
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static HANDLER_COUNT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_alrm(_: i32) {
    HANDLER_COUNT.fetch_add(1, Ordering::SeqCst);
}

unsafe fn child_sigwait_alarm() -> i32 {
    let mut action: libc::sigaction = std::mem::zeroed();
    action.sa_sigaction = on_alrm as *const () as usize;
    action.sa_flags = 0;
    libc::sigemptyset(&mut action.sa_mask);
    if libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) != 0 {
        return 10;
    }

    let mut set: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut set);
    libc::sigaddset(&mut set, libc::SIGALRM);
    if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
        return 11;
    }

    HANDLER_COUNT.store(0, Ordering::SeqCst);
    // Once is enough: the signal is blocked, so it can't get lost. A second one could run the handler below.
    let mut in_a_second: libc::itimerval = std::mem::zeroed();
    in_a_second.it_value.tv_sec = 1;
    must(libc::setitimer(
        libc::ITIMER_REAL,
        &in_a_second,
        std::ptr::null_mut(),
    ));

    let mut received = 0;
    let sigwait_rc = libc::sigwait(&set, &mut received);
    let handler_count_before_unblock = HANDLER_COUNT.load(Ordering::SeqCst);
    let unblock_rc = libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    let handler_count_after_unblock = HANDLER_COUNT.load(Ordering::SeqCst);

    if sigwait_rc != 0 {
        return 20 + sigwait_rc.min(99);
    }
    if received != libc::SIGALRM {
        return 30;
    }
    if handler_count_before_unblock != 0 {
        return 31;
    }
    if unblock_rc != 0 {
        return 32;
    }
    if handler_count_after_unblock != 0 {
        return 33;
    }
    0
}

fn main() {
    unsafe {
        if std::env::args().nth(1).as_deref() == Some("child") {
            libc::_exit(child_sigwait_alarm());
        }

        let self_path =
            std::ffi::CString::new(std::env::args().next().unwrap_or_default()).expect("argv0");
        let child_arg = c"child";
        let pid = must(libc::fork());
        if pid == 0 {
            let argv = [self_path.as_ptr(), child_arg.as_ptr(), std::ptr::null()];
            libc::execv(self_path.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
        let status = Child::of(pid).ended();
        println!("sigwait_alarm_child_exited={}", libc::WIFEXITED(status));
        println!("sigwait_alarm_child_status_zero={}", status == 0);
    }
}
