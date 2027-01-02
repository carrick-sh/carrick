//! Cluster #10 errno edges (roadmap remainder after getrandom + capget landed):
//!   - pidfd_open(self, 0) returns an fd with FD_CLOEXEC set (kernel creates the
//!     pidfd O_CLOEXEC unconditionally).                       — pidfd_open01
//!   - posix_fadvise with an out-of-range advice → EINVAL.     — posix_fadvise03
//!   - posix_fadvise on a pipe/FIFO → ESPIPE.                  — posix_fadvise04
//!   - ftruncate on a read-only fd → EINVAL (NOT EBADF; the fd is valid, it is
//!     just not open for writing).                             — ftruncate03
//!   - fdatasync on a char device (/dev/null) → EINVAL; bad fd → EBADF;
//!     regular file → 0.                                       — fdatasync02/01
//!
//! Deterministic booleans only; the harness diffs carrick vs real Linux
//! line-exact. (All four are oracle-agreed: Docker linux/arm64 cleanly passes
//! the corresponding LTP tests.)

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{errno, must, pipe2};
use slice6::{at, close, cut, new, open, refused, remove, write};

// The libc crate has no name for it on arm64.
#[cfg(target_arch = "aarch64")]
const FADVISE64: libc::c_long = 223;
#[cfg(target_arch = "x86_64")]
const FADVISE64: libc::c_long = libc::SYS_fadvise64;

unsafe fn advise(file: i32, advice: i64) -> i64 {
    libc::syscall(FADVISE64, file as i64, 0i64, 0i64, advice)
}
fn main() {
    unsafe {
        // (1) pidfd_open: it is closed at an execve without being asked to.
        let me = libc::getpid() as i64;
        let pidfd = must(libc::syscall(libc::SYS_pidfd_open, me, 0i64)) as i32;
        let flags = must(libc::fcntl(pidfd, libc::F_GETFD));
        println!("pidfd_open_ok={}", pidfd >= 0);
        println!("pidfd_cloexec={}", flags & libc::FD_CLOEXEC != 0);
        close(pidfd);

        // (2) An advice that isn't one, and (2b) one that is.
        let advised = at("cl10_fadv");
        let file = new(&advised);
        println!(
            "fadvise_bad_advice_einval={}",
            refused(advise(file, 999)) == libc::EINVAL
        );
        println!("fadvise_normal_ok={}", advise(file, 0) == 0);
        close(file);
        remove(&advised);

        // (3) The same for a pipe.
        let (from, to) = pipe2();
        println!(
            "fadvise_pipe_espipe={}",
            refused(advise(from, 0)) == libc::ESPIPE
        );
        close(from);
        close(to);

        // (4) A cut needs a file that is open for writing, and says EINVAL and not EBADF.
        let cuts = at("cl10_tr");
        let file = new(&cuts);
        write(file, b"abc");
        cut(file, 2);
        close(file);
        let file = open(&cuts, libc::O_RDONLY);
        let error = refused(libc::ftruncate(file, 0));
        println!("ftruncate_ro_einval={}", error == libc::EINVAL);
        println!(
            "ftruncate_ro_leaves={}",
            must(libc::lseek(file, 0, libc::SEEK_END))
        );
        close(file);
        remove(&cuts);

        // (5) fdatasync: a device without it, a number that is no file, and a plain file.
        let null = must(libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY));
        println!(
            "fdatasync_devnull_einval={}",
            refused(libc::fdatasync(null)) == libc::EINVAL
        );
        close(null);
        println!(
            "fdatasync_badfd_ebadf={}",
            libc::fdatasync(-1) == -1 && errno() == libc::EBADF
        );
        let synced = at("cl10_sync");
        let file = new(&synced);
        println!("fdatasync_regular_ok={}", libc::fdatasync(file) == 0);
        close(file);
        remove(&synced);
    }
}
