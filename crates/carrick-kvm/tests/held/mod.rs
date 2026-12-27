//! A host whose KVM takes as long for a call as a test wants: seccomp_unotify(2).
use crate::refused::filters;
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

/// From now on each such call of this thread waits for an answer from whoever has what this returns.
pub fn is_held(request: u32) -> Held {
    let listens = filters(
        request,
        libc::SECCOMP_RET_USER_NOTIF,
        libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
    );
    // SAFETY: it's new, and nobody else has it.
    Held(unsafe { OwnedFd::from_raw_fd(listens) })
}

/// Calls of one thread that wait until somebody here answers them.
pub struct Held(OwnedFd);
/// One of them.
pub struct Call(u64);
impl Held {
    /// Waits until the thread makes one.
    pub fn next(&self) -> Call {
        // SAFETY: plain numbers. Linux wants zeros there, and fills it in.
        let mut call: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        self.asks(libc::SECCOMP_IOCTL_NOTIF_RECV, &raw mut call)
            .expect("the thread makes that call");
        Call(call.id)
    }
    /// Does the thread still wait for the answer to this one?
    pub fn still_has(&self, Call(id): &Call) -> bool {
        let id = *id;
        self.asks(
            libc::SECCOMP_IOCTL_NOTIF_ID_VALID,
            (&raw const id).cast_mut(),
        )
        .is_ok()
    }
    /// It is over, and all is well.
    pub fn answers(&self, Call(id): Call) {
        let mut answer = libc::seccomp_notif_resp {
            id,
            val: 0,
            error: 0,
            flags: 0,
        };
        self.asks(libc::SECCOMP_IOCTL_NOTIF_SEND, &raw mut answer)
            .expect("the thread waits for it");
    }
    fn asks<T>(&self, what: libc::Ioctl, about: *mut T) -> io::Result<()> {
        // SAFETY: seccomp_unotify(2) has what each request reads and writes, and it's that for all three.
        match unsafe { libc::ioctl(self.0.as_raw_fd(), what, about) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}
