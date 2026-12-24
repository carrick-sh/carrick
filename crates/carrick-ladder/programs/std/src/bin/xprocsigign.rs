//! A signal set to SIG_IGN must be DROPPED also when another process sends it (`kill(other_pid, sig)`). It must not end the
//! process.
//!
//! CPython's signalinterproctester.py (PosixTests.test_interprocess_signal) sets SIGUSR2 to SIG_IGN, and then a child sends
//! it. In the old carrick, the parent was killed by it.
//!
//! Process 1 of a container isn't ended by such a signal in any case. So the one that ignores it is a child, and its own
//! child sends it. The same without SIG_IGN shows that the signal does come.

use conformance_probes::{Child, report};
use slice5::{install_ign, must};

#[path = "../slice5/mod.rs"]
mod slice5;

/// Gives the status of a process to which its child sends SIGUSR2.
unsafe fn gets_sigusr2(ignores_it: bool) -> i32 {
    let pid = must(libc::fork());
    if pid == 0 {
        if ignores_it && !install_ign(libc::SIGUSR2) {
            libc::_exit(2);
        }
        let me = libc::getpid();
        let sender = must(libc::fork());
        if sender == 0 {
            libc::_exit(if libc::kill(me, libc::SIGUSR2) == 0 {
                0
            } else {
                1
            });
        }
        // It has sent the signal when it has ended.
        libc::_exit(if Child::of(sender).ended() == 0 { 0 } else { 3 });
    }
    Child::of(pid).ended()
}

fn main() {
    unsafe {
        report!(
            ignored_status = gets_sigusr2(true),
            default_status = gets_sigusr2(false),
        );
    }
}
