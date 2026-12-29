//! A process-directed signal — `kill(getpid(), sig)` — must be delivered to
//! SOME thread that does not block `sig`, honoring the PER-THREAD signal mask.
//! When the calling thread blocks the signal but a sibling thread leaves it
//! unblocked, Linux runs the handler on the sibling.
//!
//! In the old carrick, the signal stayed with the calling thread, and libuv's signal_multiple_loops waited for ever.
//!
//!  * delivered_to_unblocked_thread: with SIGUSR1 blocked in the main thread
//!    and unblocked in a worker thread, kill(getpid(),SIGUSR1) causes the
//!    handler to run (the worker observes the handler's pipe write).
//!  * handler_ran_in_the_worker: the handler asks which thread it runs in, and that is the worker.

use conformance_probes::report;
use slice5::{must, until_it_sleeps};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;

#[path = "../slice5/mod.rs"]
mod slice5;

static PIPE_W: AtomicI32 = AtomicI32::new(-1);
/// The worker, and the thread that the handler ran in.
static WORKER: AtomicI32 = AtomicI32::new(0);
static HANDLED_BY: AtomicI32 = AtomicI32::new(-1);
static DELIVERED: AtomicBool = AtomicBool::new(false);

extern "C" fn handler(_sig: libc::c_int) {
    // Both calls are allowed in a handler.
    HANDLED_BY.store(unsafe { must(libc::gettid()) }, Ordering::SeqCst);
    let w = PIPE_W.load(Ordering::Relaxed);
    if w >= 0 {
        let c: u8 = b'x';
        unsafe {
            must(libc::write(w, &c as *const u8 as *const libc::c_void, 1));
        }
    }
}

fn main() {
    unsafe {
        let mut fds = [0i32; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            report!(setup_ok = false);
            return;
        }
        PIPE_W.store(fds[1], Ordering::Relaxed);
        let read_fd = fds[0];

        // Process-wide handler for SIGUSR1 (no SA_RESTART; EINTR is fine).
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        if libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()) != 0 {
            report!(setup_ok = false);
            return;
        }

        // Worker spawned BEFORE main blocks SIGUSR1, so it inherits an UNBLOCKED
        // SIGUSR1. It blocks in read() until the handler (which must run on
        // THIS thread, the only unblocked one) writes the self-pipe byte.
        let worker = thread::spawn(move || {
            WORKER.store(must(libc::gettid()), Ordering::SeqCst);
            let mut buf = [0u8; 1];
            loop {
                let n = libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1);
                if n == 1 {
                    DELIVERED.store(true, Ordering::Release);
                    return;
                }
                if n < 0 {
                    let e = *libc::__errno_location();
                    if e == libc::EINTR {
                        continue; // handler ran here; retry the read
                    }
                    return;
                }
                return; // EOF/unexpected
            }
        });

        // The worker sleeps in its read().
        while WORKER.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        until_it_sleeps(libc::getpid(), WORKER.load(Ordering::SeqCst));

        // Block SIGUSR1 in the MAIN (calling) thread only.
        let mut block: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGUSR1);
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block,
            std::ptr::null_mut(),
        ));

        // Process-directed: must be delivered to the unblocked worker, not the
        // blocked main thread.
        must(libc::kill(libc::getpid(), libc::SIGUSR1));

        let _ = worker.join();

        report!(
            delivered_to_unblocked_thread = DELIVERED.load(Ordering::Acquire),
            handler_ran_in_the_worker =
                HANDLED_BY.load(Ordering::SeqCst) == WORKER.load(Ordering::SeqCst),
        );

        std::process::exit(0);
    }
}
