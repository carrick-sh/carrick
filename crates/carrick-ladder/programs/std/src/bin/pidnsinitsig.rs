//! pidnsinitsig: pid-1 signal defaults (pid_namespaces(7)). The namespace init
//! does not get the default action for a signal it has no handler for — a
//! SIGTERM from within the namespace to pid 1 with no installed handler is
//! dropped, so the init survives. The init here is this program itself: if the signal ended it, nothing more would be
//! printed. Then we verify that a signal with a handler is delivered, as a control.
//!
//! Deterministic booleans. (carrick models this in the kill/raise path; Linux
//! enforces it in the kernel.)
use conformance_probes::{errno, report};
use slice5::{install_handler, must};
use std::sync::atomic::{AtomicBool, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static GOT: AtomicBool = AtomicBool::new(false);
extern "C" fn on_term(_: i32) {
    GOT.store(true, Ordering::SeqCst);
}
fn main() {
    unsafe {
        // Elsewhere that would be somebody else's process 1.
        if libc::getpid() != 1 {
            println!("we_are_init=false");
            return;
        }
        // (1) Send SIGTERM to pid 1 (the init) with no handler installed there.
        //     Linux drops it (init has no default action in its own ns); the
        //     call itself returns 0 (permitted). The init must NOT die — if it
        //     did, this process is SIGKILLed during teardown and reports nothing.
        let rc = libc::kill(1, libc::SIGTERM);
        let kill_errno = if rc < 0 { errno() } else { 0 };

        // (2) Control: a member WITH a handler receives its own signal.
        install_handler(libc::SIGUSR1, on_term, 0);
        must(libc::kill(libc::getpid(), libc::SIGUSR1));

        report!(
            we_are_init = libc::getpid() == 1,
            kill_init_term_ok = rc == 0,
            kill_init_term_errno = kill_errno,
            survived_after_signalling_init = true,
            self_handler_fired = GOT.load(Ordering::SeqCst),
        );
    }
}
