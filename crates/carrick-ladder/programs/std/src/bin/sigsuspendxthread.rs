//! rt_sigsuspend(2) must wake on a THREAD-DIRECTED (tgkill/tkill) signal, not
//! only a process-global one. A sibling thread blocks SIGUSR1, then calls
//! sigsuspend() with a mask that UNBLOCKS SIGUSR1 (so SIGUSR1 can come while it waits). The main thread sends
//! tgkill(getpid, sibling_tid, SIGUSR1). On Linux the suspended thread wakes
//! immediately, runs the SIGUSR1 handler, and sigsuspend returns -1/EINTR.
//!
//! The old carrick looked only at the signals of the process there, and the thread went on sleeping for 5 seconds. The
//! sibling blocks the signal before it says that it is there. So it can't come too early.

use conformance_probes::report;
use slice5::{first, must};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::Duration;

#[path = "../slice5/mod.rs"]
mod slice5;

static HITS: AtomicU32 = AtomicU32::new(0);
static SIB_TID: AtomicI32 = AtomicI32::new(0);
static SIB_IN_SUSPEND: AtomicU32 = AtomicU32::new(0); // sibling about to enter sigsuspend
static SIB_RETURNED: AtomicU32 = AtomicU32::new(0); // sigsuspend returned
static SIB_RC: AtomicI32 = AtomicI32::new(0);
static SIB_ERRNO: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_sig: i32) {
    HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe fn install(sig: i32) -> bool {
    let mut sa: libc::sigaction = core::mem::zeroed();
    sa.sa_sigaction = on_usr1 as *const () as usize;
    sa.sa_flags = 0;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(sig, &sa, core::ptr::null_mut()) == 0
}

extern "C" fn sibling(_arg: *mut libc::c_void) -> *mut libc::c_void {
    unsafe {
        let sig = libc::SIGUSR1;
        let tid = libc::syscall(libc::SYS_gettid) as i32;
        SIB_TID.store(tid, Ordering::SeqCst);

        // Block SIGUSR1 in this thread's persistent mask, so it is NOT delivered
        // until sigsuspend atomically unblocks it. Capture the prior mask to
        // derive the suspend mask (== prior with SIGUSR1 cleared).
        let mut block: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, sig);
        let mut prev: libc::sigset_t = core::mem::zeroed();
        must(libc::sigprocmask(libc::SIG_BLOCK, &block, &mut prev));

        // suspend_mask = prev with SIGUSR1 explicitly cleared -> SIGUSR1 is
        // deliverable for the duration of the suspend.
        let mut suspend_mask: libc::sigset_t = prev;
        libc::sigdelset(&mut suspend_mask, sig);

        SIB_IN_SUSPEND.store(1, Ordering::SeqCst);
        let rc = libc::sigsuspend(&suspend_mask);
        SIB_RC.store(rc, Ordering::SeqCst);
        SIB_ERRNO.store(conformance_probes::errno(), Ordering::SeqCst);
        SIB_RETURNED.store(1, Ordering::SeqCst);
    }
    core::ptr::null_mut()
}

fn main() {
    first::tgkill();
    unsafe {
        let sig = libc::SIGUSR1;
        if !install(sig) {
            report!(install_ok = false);
            return;
        }

        let mut thr: libc::pthread_t = core::mem::zeroed();
        let prc = libc::pthread_create(&mut thr, core::ptr::null(), sibling, core::ptr::null_mut());
        if prc != 0 {
            report!(install_ok = true, sibling_spawned = false);
            return;
        }

        while SIB_IN_SUSPEND.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
        // Give the sibling a beat to actually be parked inside the rt_sigsuspend
        // wait before
        // we signal it. Bounded constant, not a correctness dependency.
        std::thread::sleep(Duration::from_millis(100));
        let target = SIB_TID.load(Ordering::SeqCst);

        // tgkill the SUSPENDED sibling. On Linux this wakes it.
        let tgkill_rc = libc::syscall(
            libc::SYS_tgkill,
            libc::getpid() as libc::c_long,
            target as libc::c_long,
            sig as libc::c_long,
        ) as i32;
        libc::pthread_join(thr, core::ptr::null_mut());

        let woke = SIB_RETURNED.load(Ordering::SeqCst) == 1;
        let handler_ran = HITS.load(Ordering::SeqCst) >= 1;
        let returned_eintr = woke
            && SIB_RC.load(Ordering::SeqCst) == -1
            && SIB_ERRNO.load(Ordering::SeqCst) == libc::EINTR;

        report!(
            tgkill_rc_ok = tgkill_rc == 0,
            // Linux: true.
            suspended_thread_woke = woke,
            sigsuspend_handler_ran = handler_ran,
            sigsuspend_returned_eintr = returned_eintr,
        );
    }
}
