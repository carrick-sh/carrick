//! `signalfd(2)` read delivers pending blocked signals as `struct signalfd_siginfo` records:
//! - `read()` returns `sizeof(struct signalfd_siginfo) == 128`.
//! - `ssi_signo` matches the raised signal (`SIGUSR1`).
//! - a buffer smaller than one record returns `EINVAL`.

use conformance_probes::{errno, must, report};

fn main() {
    unsafe {
        let mut mask: libc::sigset_t = core::mem::zeroed();
        must(libc::sigemptyset(&mut mask));
        must(libc::sigaddset(&mut mask, libc::SIGUSR1));
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &mask,
            core::ptr::null_mut(),
        ));

        let sfd = must(libc::signalfd(-1, &mask, 0));
        report!(signalfd_ok = sfd >= 0);

        must(libc::raise(libc::SIGUSR1));

        let mut si: libc::signalfd_siginfo = core::mem::zeroed();
        let n = libc::read(
            sfd,
            &mut si as *mut libc::signalfd_siginfo as *mut libc::c_void,
            core::mem::size_of::<libc::signalfd_siginfo>(),
        );
        report!(read_returns_full_record = n == 128);
        report!(ssi_signo_is_sigusr1 = si.ssi_signo as i32 == libc::SIGUSR1);

        let mut tiny = [0u8; 64];
        let r = libc::read(sfd, tiny.as_mut_ptr() as *mut libc::c_void, tiny.len());
        report!(short_buffer_einval = r == -1 && errno() == libc::EINVAL);

        must(libc::close(sfd));
    }
}
