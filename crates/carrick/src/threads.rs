//! Threads of our own, in somebody else's process.
use carrick_wire::wrong;
use std::{
    any::Any,
    io,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    thread::{Builder, JoinHandle},
};

/// Hears that one of a machine's threads has panicked, and ends the machine with these words. It doesn't keep the
/// machine: a thread that hangs in a write has this too.
pub(crate) type Alarm = Arc<dyn Fn(String) + Send + Sync>;

/// Starts one that hears no signals, from its first moment on. This is the only way to start one, so none of them
/// panics without a word.
///
/// `life` may end in a panic. The machine hears of that first, and only then `last` lets go of whatever others wait
/// for. The other way round, a program could go on with an answer that it should never have had.
pub(crate) fn spawn<T: Send + 'static>(
    name: String,
    alarm: &Alarm,
    mut its: T,
    life: impl FnOnce(&mut T) + Send + 'static,
    last: impl FnOnce(T) + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    let (who, alarm) = (name.clone(), alarm.clone());
    let all = move || {
        heard(&who, &alarm, || life(&mut its));
        heard(&who, &alarm, || last(its));
    };
    deaf(|| Builder::new().name(name).spawn(all))?
}
fn heard(who: &str, alarm: &Alarm, step: impl FnOnce()) {
    if wrong!(PanicsInSilence) {
        return step();
    }
    if let Err(panic) = catch_unwind(AssertUnwindSafe(step)) {
        alarm(format!("the thread {who} panicked: {}", words(&*panic)));
    }
}
/// What a panic says, if it says anything.
pub(crate) fn words(panic: &(dyn Any + Send)) -> &str {
    let text = panic.downcast_ref::<String>().map(String::as_str);
    text.or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("it didn't say why")
}
/// Whatever threads this starts, none of them hears a signal. So the embedder's handlers run on the embedder's
/// threads.
///
/// Those that a thread gets for a mistake of its own stay open. If they were blocked, the process would end
/// without a word to whoever writes its crash reports.
pub(crate) fn deaf<T>(starts: impl FnOnce() -> T) -> io::Result<T> {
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
    let mine = Mine(mask(&most)?);
    if wrong!(OurThreadsTakeSignals) {
        mask(&mine.0)?;
    }
    Ok(starts())
}
/// The caller's own, which comes back however this ends.
struct Mine(libc::sigset_t);
impl Drop for Mine {
    fn drop(&mut self) {
        // It was good before.
        drop(mask(&self.0));
    }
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

/// For a test in which no thread panics.
#[cfg(test)]
pub(crate) fn no_alarm() -> Alarm {
    Arc::new(|why| {
        eprintln!("{why}");
        std::process::abort()
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// The mask of the thread that calls it.
    fn blocked() -> Vec<i32> {
        let mut none = MaybeUninit::uninit();
        // SAFETY: the first call fills it in, and the second changes nothing with an empty set.
        let now = unsafe {
            libc::sigemptyset(none.as_mut_ptr());
            let mut now = MaybeUninit::uninit();
            libc::pthread_sigmask(libc::SIG_BLOCK, none.as_ptr(), now.as_mut_ptr());
            now.assume_init()
        };
        // SAFETY: a good set.
        let is_in = |&signal: &i32| unsafe { libc::sigismember(&now, signal) } == 1;
        (1..32).filter(is_in).collect()
    }
    #[test]
    fn a_thread_hears_only_of_its_own_mistakes() {
        let before = blocked();
        let (tell, hear) = mpsc::channel();
        let life = |tell: &mut mpsc::Sender<_>| tell.send(blocked()).unwrap();
        let thread = spawn("a test".into(), &no_alarm(), tell, life, drop);
        thread.unwrap().join().unwrap();
        let there = hear.recv().unwrap();
        // Nobody can block these two.
        let always = [libc::SIGKILL, libc::SIGSTOP];
        let open: Vec<_> = (1..32)
            .filter(|signal| !there.contains(signal) && !always.contains(signal))
            .collect();
        let mut wanted = vec![
            libc::SIGSEGV,
            libc::SIGBUS,
            libc::SIGILL,
            libc::SIGFPE,
            libc::SIGTRAP,
            libc::SIGSYS,
        ];
        wanted.sort();
        assert_eq!(open, wanted);
        assert_eq!(blocked(), before, "whoever starts it");
        std::panic::catch_unwind(|| deaf(|| panic!("on purpose"))).unwrap_err();
        assert_eq!(blocked(), before, "whoever is on the way out of a panic");
    }
}
