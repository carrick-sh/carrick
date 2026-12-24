//! What the programs about signals need. Those with threads block a signal before they start one, and most waits need no
//! limit: if nothing comes, whoever runs the program sees that it doesn't end.

use super::must;
use core::mem::MaybeUninit;

/// SIGALRM after this time, and then again and again. One that comes before we wait for it does no harm.
pub unsafe fn alarm_every_ms(ms: i64) {
    let every = libc::timeval {
        tv_sec: ms / 1000,
        tv_usec: ms % 1000 * 1000,
    };
    let timer = libc::itimerval {
        it_interval: every,
        it_value: every,
    };
    must(libc::setitimer(
        libc::ITIMER_REAL,
        &timer,
        core::ptr::null_mut(),
    ));
}

/// Install a CAUGHT handler (`sa_sigaction = handler as *const () as usize`)
/// for `sig`. `flags` is passed through (`0`, `SA_RESTART`, `SA_ONSTACK`, ...).
/// The signal mask used inside the handler is empty. Returns whether the
/// kernel accepted the install.
pub unsafe fn install_handler(sig: i32, handler: extern "C" fn(i32), flags: i32) -> bool {
    let mut sa: libc::sigaction = MaybeUninit::zeroed().assume_init();
    sa.sa_sigaction = handler as *const () as usize;
    sa.sa_flags = flags;
    libc::sigemptyset(&mut sa.sa_mask);
    must(libc::sigaction(sig, &sa, core::ptr::null_mut())) == 0
}

/// Install `SIG_IGN` for `sig`.
pub unsafe fn install_ign(sig: i32) -> bool {
    let mut sa: libc::sigaction = MaybeUninit::zeroed().assume_init();
    sa.sa_sigaction = libc::SIG_IGN;
    libc::sigemptyset(&mut sa.sa_mask);
    must(libc::sigaction(sig, &sa, core::ptr::null_mut())) == 0
}

/// Install `SIG_DFL` for `sig`.
pub unsafe fn install_dfl(sig: i32) -> bool {
    let mut sa: libc::sigaction = MaybeUninit::zeroed().assume_init();
    sa.sa_sigaction = libc::SIG_DFL;
    sa.sa_flags = 0;
    libc::sigemptyset(&mut sa.sa_mask);
    must(libc::sigaction(sig, &sa, core::ptr::null_mut())) == 0
}

/// Return the CURRENT disposition of `sig` as the raw `sa_sigaction` value
/// (`SIG_DFL == 0`, `SIG_IGN == 1`, otherwise a handler address). Callers
/// compare against `libc::SIG_DFL` / `libc::SIG_IGN`.
pub unsafe fn current_disposition(sig: i32) -> usize {
    let mut cur: libc::sigaction = MaybeUninit::zeroed().assume_init();
    must(libc::sigaction(sig, core::ptr::null(), &mut cur));
    cur.sa_sigaction
}

fn singleton_set(sig: i32) -> libc::sigset_t {
    unsafe {
        let mut s: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        libc::sigemptyset(&mut s);
        libc::sigaddset(&mut s, sig);
        s
    }
}

/// `sigprocmask(SIG_BLOCK, {sig}, NULL)`. Returns whether the call succeeded.
pub unsafe fn block_signal(sig: i32) -> bool {
    let set = singleton_set(sig);
    must(libc::sigprocmask(
        libc::SIG_BLOCK,
        &set,
        core::ptr::null_mut(),
    )) == 0
}

/// `sigprocmask(SIG_UNBLOCK, {sig}, NULL)`.
pub unsafe fn unblock_signal(sig: i32) -> bool {
    let set = singleton_set(sig);
    must(libc::sigprocmask(
        libc::SIG_UNBLOCK,
        &set,
        core::ptr::null_mut(),
    )) == 0
}

/// Is `sig` currently blocked in this thread's mask?
pub unsafe fn is_blocked(sig: i32) -> bool {
    let mut cur: libc::sigset_t = MaybeUninit::zeroed().assume_init();
    must(libc::sigprocmask(
        libc::SIG_SETMASK,
        core::ptr::null(),
        &mut cur,
    ));
    libc::sigismember(&cur, sig) == 1
}

/// Is `sig` currently pending on this thread/process?
pub unsafe fn is_pending(sig: i32) -> bool {
    let mut p: libc::sigset_t = MaybeUninit::zeroed().assume_init();
    must(libc::sigpending(&mut p));
    libc::sigismember(&p, sig) == 1
}

/// Disarm `ITIMER_REAL`.
pub unsafe fn disarm_alarm() {
    let zero: libc::itimerval = MaybeUninit::zeroed().assume_init();
    must(libc::setitimer(
        libc::ITIMER_REAL,
        &zero,
        core::ptr::null_mut(),
    ));
}
