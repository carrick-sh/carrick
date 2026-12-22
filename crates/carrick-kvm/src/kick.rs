//! Getting a CPU out of `KVM_RUN` from another thread, without a signal handler.
//!
//! ```text
//! kicker: wanted = true, then signal the thread
//! CPU:    take the signal off the queue, then read `wanted`
//! ```
//!
//! The order on the CPU's side matters. The other way round, a kick between the two steps loses its
//! signal and waits in `wanted` until the next one: 41 of 104 were lost like that in #4400.
use crate::{ioctl, request};
use kvm_ioctls::VcpuFd;
use std::{
    cell::RefCell,
    io,
    mem::{MaybeUninit, zeroed},
    ptr::null_mut,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};

struct ClearOnExit(Vec<Arc<Mutex<Option<libc::pthread_t>>>>);
impl Drop for ClearOnExit {
    fn drop(&mut self) {
        for slot in self.0.drain(..) {
            *slot.lock().expect("nothing panics while it holds this") = None;
        }
    }
}
thread_local! {
    /// Clears a leaked `KvmCpu`'s thread id before POSIX can reuse the `pthread_t`.
    static REGISTERED: RefCell<ClearOnExit> = const { RefCell::new(ClearOnExit(Vec::new())) };
}

pub struct Kick {
    signal: i32,
    wanted: AtomicBool,
    /// Held behind an `Arc` so a thread-local guard clears it when the thread exits, even if
    /// `KvmCpu` is leaked. Whoever holds the lock knows that the thread, if there is one, is alive.
    /// A signal sent later might reach a new thread that got the same number, and end the process.
    thread: Arc<Mutex<Option<libc::pthread_t>>>,
}
impl Kick {
    pub fn new(signal: i32) -> io::Result<Kick> {
        // Real-time signals (> 31) can fail with EAGAIN when RLIMIT_SIGPENDING is full, losing a
        // kick. SIGKILL and SIGSTOP can't be blocked.
        if !(1..=31).contains(&signal) || [libc::SIGKILL, libc::SIGSTOP].contains(&signal) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        only(signal)?;
        Ok(Kick {
            signal,
            wanted: AtomicBool::new(false),
            thread: Arc::default(),
        })
    }
    fn thread(&self) -> MutexGuard<'_, Option<libc::pthread_t>> {
        self.thread
            .lock()
            .expect("nothing panics while it holds this")
    }
    pub fn send(&self) {
        self.wanted.store(true, SeqCst);
        // Without a thread there is nothing to interrupt, and the flag waits for `run`.
        if let Some(thread) = *self.thread() {
            // SAFETY: it lives, because it takes the lock before it ends.
            let rc = unsafe { libc::pthread_kill(thread, self.signal) };
            debug_assert_eq!(rc, 0);
        }
    }
    pub fn wanted(&self) -> bool {
        self.wanted.swap(false, SeqCst)
    }
    /// The calling thread runs this CPU from now on.
    pub fn listen(&self, cpu: &VcpuFd) -> io::Result<libc::sigset_t> {
        let kick = only(self.signal)?;
        let mut before = MaybeUninit::uninit();
        // SAFETY: changes this thread's mask only, and fills in the old one.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &kick, before.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        // SAFETY: filled in just now.
        let before = unsafe { before.assume_init() };
        // Inside `KVM_RUN`, block what this thread blocked before, except the kick. If another
        // blocked signal were let through, it would end every run until somebody took it.
        // SAFETY: a valid set.
        let blocked = |signal| unsafe { libc::sigismember(&before, signal) } == 1;
        let inside = (1..=64)
            .filter(|&signal| signal != self.signal && blocked(signal))
            .fold(0u64, |set, signal| set | 1 << (signal - 1));
        if let Err(why) = let_through(cpu, inside) {
            restore(&before);
            return Err(why);
        }
        // Register before publishing the thread id so even a leak clears it at thread exit.
        let slot = self.thread.clone();
        REGISTERED.with(|reg| reg.borrow_mut().0.push(slot));
        // SAFETY: always allowed.
        *self.thread() = Some(unsafe { libc::pthread_self() });
        Ok(before)
    }
    /// Takes the signal off this thread's queue, if it is there.
    pub fn take_signal(&self) {
        let kick = only(self.signal).expect("it was valid before");
        let now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: plain local data.
        while unsafe { libc::sigtimedwait(&kick, null_mut(), &now) } == self.signal {}
    }
    /// Gives the thread back as it was.
    pub fn stop_listening(&self, before: &libc::sigset_t) {
        *self.thread() = None;
        let _ = REGISTERED.try_with(|reg| {
            reg.borrow_mut()
                .0
                .retain(|slot| !Arc::ptr_eq(slot, &self.thread));
        });
        self.take_signal();
        restore(before);
    }
}

fn only(signal: i32) -> io::Result<libc::sigset_t> {
    // SAFETY: a set of plain bits, for which zero is empty.
    unsafe {
        let mut set = zeroed();
        match libc::sigaddset(&mut set, signal) {
            0 => Ok(set),
            _ => Err(io::Error::last_os_error()),
        }
    }
}
fn restore(before: &libc::sigset_t) {
    // SAFETY: this thread's own mask from earlier.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, before, null_mut()) };
    debug_assert_eq!(rc, 0);
}
/// While `cpu` runs, its thread blocks `set` and nothing else. Signal 1 is the lowest bit.
fn let_through(cpu: &VcpuFd, set: u64) -> io::Result<()> {
    /// `kvm_signal_mask`, with the set that follows it.
    #[repr(C, packed)]
    struct Mask {
        len: u32,
        set: u64,
    }
    let mask = Mask { len: 8, set };
    // SAFETY: KVM copies it during the call.
    unsafe { ioctl(cpu, request::SET_SIGNAL_MASK, &raw const mask) }.map(drop)
}
