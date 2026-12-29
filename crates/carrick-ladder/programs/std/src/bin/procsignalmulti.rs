//! Two DISTINCT process-directed signals delivered back-to-back must BOTH
//! reach a handler, even when they route to the same thread. `kill(getpid(),
//! SIGUSR1)` then `kill(getpid(), SIGUSR2)` with both blocked in the calling
//! thread and unblocked in one worker thread: Linux holds both pending for the
//! worker and runs both handlers.
//!
//! The old carrick kept only the last one, and libuv's signal_multiple_loops waited for ever. So does this one if a signal
//! gets lost.
//!
//!  * both_signals_delivered_every_round: over many rounds of the two-kill
//!    sequence, BOTH handlers ran every time (no coalescing loss). The single
//!    worker forces both signals onto one tid, the exact coalescing condition.
//!  * both_pending_at_once, and_both_come: in a last round the worker blocks both too, until both are pending. In the others,
//!    the first may be handled before the second is sent.

use conformance_probes::report;
use slice5::{block_signal, is_pending, must, unblock_signal, until_it_sleeps};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;

#[path = "../slice5/mod.rs"]
mod slice5;

static GOT1: AtomicBool = AtomicBool::new(false);
static GOT2: AtomicBool = AtomicBool::new(false);
/// The worker, once it is about to read.
static WORKER: AtomicI32 = AtomicI32::new(0);

extern "C" fn h1(_s: libc::c_int) {
    GOT1.store(true, Ordering::Release);
}
extern "C" fn h2(_s: libc::c_int) {
    GOT2.store(true, Ordering::Release);
}

fn install(sig: libc::c_int, h: extern "C" fn(libc::c_int)) -> bool {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = h as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART: EINTR is fine, the worker re-loops
        libc::sigaction(sig, &sa, std::ptr::null_mut()) == 0
    }
}

/// A byte from the other thread. A handler may run meanwhile.
unsafe fn take(from: i32) {
    let mut byte = 0u8;
    while libc::read(from, (&raw mut byte).cast(), 1) != 1 {
        assert_eq!(conformance_probes::errno(), libc::EINTR);
    }
}
unsafe fn give(to: i32) {
    assert_eq!(must(libc::write(to, [1u8].as_ptr().cast(), 1)), 1);
}

fn main() {
    unsafe {
        if !install(libc::SIGUSR1, h1) || !install(libc::SIGUSR2, h2) {
            report!(setup_ok = false);
            return;
        }

        // ONE worker, spawned before main blocks the signals, so it inherits an
        // UNBLOCKED SIGUSR1+SIGUSR2. Both process-directed signals therefore
        // route to this single tid — the coalescing condition. It sleeps in a
        // read, and goes back there after each handler.
        let (hears, tell) = conformance_probes::pipe2();
        let (told, answers) = conformance_probes::pipe2();
        let worker = thread::spawn(move || {
            WORKER.store(must(libc::gettid()), Ordering::Release);
            take(hears);
            let blocked = block_signal(libc::SIGUSR1) && block_signal(libc::SIGUSR2);
            assert!(blocked);
            give(answers);
            take(hears);
            // Whatever is pending comes before the call that lets it in is over.
            assert!(unblock_signal(libc::SIGUSR1) && unblock_signal(libc::SIGUSR2));
        });
        while WORKER.load(Ordering::Acquire) == 0 {
            thread::yield_now();
        }

        // Block both in the main (calling) thread only.
        let mut block: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGUSR1);
        libc::sigaddset(&mut block, libc::SIGUSR2);
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block,
            std::ptr::null_mut(),
        ));

        const ROUNDS: usize = 100;
        let mut rounds = 0usize;
        for _ in 0..ROUNDS {
            until_it_sleeps(libc::getpid(), WORKER.load(Ordering::Acquire));
            GOT1.store(false, Ordering::Release);
            GOT2.store(false, Ordering::Release);
            // Back-to-back, and both target the same per-tid pending slot.
            must(libc::kill(libc::getpid(), libc::SIGUSR1));
            must(libc::kill(libc::getpid(), libc::SIGUSR2));
            while !(GOT1.load(Ordering::Acquire) && GOT2.load(Ordering::Acquire)) {
                thread::yield_now();
            }
            rounds += 1;
        }
        report!(both_signals_delivered_every_round = rounds == ROUNDS);

        give(tell);
        take(told);
        GOT1.store(false, Ordering::Release);
        GOT2.store(false, Ordering::Release);
        must(libc::kill(libc::getpid(), libc::SIGUSR1));
        must(libc::kill(libc::getpid(), libc::SIGUSR2));
        let pending = is_pending(libc::SIGUSR1) && is_pending(libc::SIGUSR2);
        let early = GOT1.load(Ordering::Acquire) || GOT2.load(Ordering::Acquire);
        give(tell);
        let ended_well = worker.join().is_ok();
        report!(
            both_pending_at_once = pending && !early,
            and_both_come =
                ended_well && GOT1.load(Ordering::Acquire) && GOT2.load(Ordering::Acquire),
        );
    }
}
