//! Cross-process standard-signal sigqueue payload. A parent queues SIGUSR1 with
//! a sigval to a forked child; the child's SA_SIGINFO handler must observe
//! SI_QUEUE and the payload, not a host-kill-shaped zero siginfo.

use conformance_probes::{Child, report};
use slice5::{block_signal, first, must};
use std::sync::atomic::{AtomicI32, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

const PAYLOAD: i32 = 777;
static CODE: AtomicI32 = AtomicI32::new(0);
static VALUE: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    if info.is_null() {
        return;
    }
    let p = info as *const u8;
    unsafe {
        CODE.store(
            core::ptr::read_unaligned(p.add(8) as *const i32),
            Ordering::SeqCst,
        );
        VALUE.store(
            core::ptr::read_unaligned(p.add(24) as *const i32),
            Ordering::SeqCst,
        );
    }
}

fn main() {
    first::sigqueue();
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = on_usr1 as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGUSR1, &sa, core::ptr::null_mut()),
            0
        );
        // The child inherits this, so the signal comes only when it waits for it.
        assert!(block_signal(libc::SIGUSR1));

        let pid = must(libc::fork());
        if pid == 0 {
            let mut none: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::sigsuspend(&none);
            report!(
                sigqueue_usr1_code_is_queue = CODE.load(Ordering::SeqCst) == libc::SI_QUEUE,
                sigqueue_usr1_payload = VALUE.load(Ordering::SeqCst) == PAYLOAD,
            );
            libc::_exit(0);
        }
        // Time for it to wait. The signal is right too if it comes before.
        libc::usleep(50_000);
        let val = libc::sigval {
            sival_ptr: PAYLOAD as usize as *mut libc::c_void,
        };
        let queue_ok = libc::sigqueue(pid, libc::SIGUSR1, val) == 0;
        if !queue_ok {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
        let child_ended_well = Child::of(pid).ended() == 0;
        report!(
            sigqueue_usr1_queue_ok = queue_ok,
            child_ended_well = child_ended_well,
        );
    }
}
