//! Getting a CPU out of `KVM_RUN` from another thread, without a signal handler.
//!
//! ```text
//! kicker: wanted = true, then signal the thread
//! CPU:    take the signal off the queue, then read `wanted`
//! ```
//!
//! The order on the CPU's side matters. The other way round, a kick between the two steps loses its
//! signal and waits in `wanted` until the next one: 41 of 104 were lost like that in #4400.
use crate::calls::{ioctl, request};
use carrick_machine::CreateError;
use carrick_wire::wrong;
use kvm_ioctls::VcpuFd;
use std::{
    io,
    mem::{MaybeUninit, zeroed},
    ptr::{null, null_mut},
};

pub struct Kick {
    signal: i32,
    inner: carrick_machine::Kick<libc::pthread_t>,
}
impl Kick {
    pub fn new(signal: i32) -> Result<Kick, CreateError> {
        // Real-time signals (> 31) can fail with EAGAIN when RLIMIT_SIGPENDING is full, losing a
        // kick. SIGKILL and SIGSTOP can't be blocked.
        if !(1..=31).contains(&signal) || [libc::SIGKILL, libc::SIGSTOP].contains(&signal) {
            return Err(CreateError::Host(io::ErrorKind::InvalidInput.into()));
        }
        if has_handler(signal).map_err(CreateError::Host)? {
            return Err(CreateError::SignalInUse(signal));
        }
        Ok(Kick {
            signal,
            inner: carrick_machine::Kick::new(),
        })
    }
    pub fn send(&self) {
        self.inner.send(|thread| self.signal(thread));
    }
    /// For a look, which wants nothing of the CPU but that it comes out. `false` if no thread runs it.
    pub fn only_interrupt(&self) -> bool {
        self.inner.only_interrupt(|thread| self.signal(thread))
    }
    /// Only while [`carrick_machine::Kick`] holds its lock: it does until the thread stops listening, or has run its exit guard.
    fn signal(&self, thread: libc::pthread_t) {
        // SAFETY: so this `pthread_t` can't be somebody else's yet.
        let rc = unsafe { libc::pthread_kill(thread, self.signal) };
        debug_assert_eq!(rc, 0);
    }
    pub fn wanted(&self) -> bool {
        self.inner.wanted()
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
            .zip(0..64)
            .filter(|&(signal, _)| signal != self.signal && blocked(signal))
            .fold(0u64, |set, (_, bit)| set | 1 << bit);
        if let Err(why) = let_through(cpu, inside) {
            restore(&before);
            return Err(why);
        }
        // SAFETY: always allowed.
        if self.inner.listen(unsafe { libc::pthread_self() }).is_err() {
            restore(&before);
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "this thread already runs a CPU",
            ));
        }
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
        self.inner.stop_listening();
        self.take_signal();
        restore(before);
    }
}

fn has_handler(signal: i32) -> io::Result<bool> {
    let mut now = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: only fills in what is there now.
    if unsafe { libc::sigaction(signal, null(), now.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled in just now.
    let action = unsafe { now.assume_init() }.sa_sigaction;
    let free = action == libc::SIG_DFL || action == libc::SIG_IGN && !wrong!(IgnoredIsInUse);
    Ok(!free && !wrong!(HandlerNotSeen))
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
