//! Threads of our own, in somebody else's process.
use std::{
    io,
    mem::MaybeUninit,
    thread::{Builder, JoinHandle},
};

/// Starts one that hears no signals, from its first moment on. So the embedder's handlers run on the
/// embedder's threads.
///
/// Those that a thread gets for a mistake of its own stay open. If they were blocked, the process would end
/// without a word to whoever writes its crash reports.
pub(crate) fn spawn(
    name: String,
    life: impl FnOnce() + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    const OWN_MISTAKES: [i32; 6] = [
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
        libc::SIGTRAP,
        libc::SIGSYS,
    ];
    let mut most = MaybeUninit::uninit();
    // SAFETY: the first call fills in the set, and the others change it.
    let most = unsafe {
        libc::sigfillset(most.as_mut_ptr());
        for signal in OWN_MISTAKES {
            libc::sigdelset(most.as_mut_ptr(), signal);
        }
        most.assume_init()
    };
    // A thread is born with the mask of whoever makes it.
    let mine = mask(&most)?;
    let thread = Builder::new().name(name).spawn(life);
    mask(&mine)?;
    thread
}
/// This thread's mask from now on. Says what it was before.
fn mask(set: &libc::sigset_t) -> io::Result<libc::sigset_t> {
    let mut before = MaybeUninit::uninit();
    // SAFETY: changes this thread's mask only, and fills in the old one.
    match unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, set, before.as_mut_ptr()) } {
        // SAFETY: filled in just now.
        0 => Ok(unsafe { before.assume_init() }),
        why => Err(io::Error::from_raw_os_error(why)),
    }
}
