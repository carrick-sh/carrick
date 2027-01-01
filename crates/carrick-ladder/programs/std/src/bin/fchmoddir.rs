//! fchmod(2) on a directory fd persists the mode so a subsequent fstat on the
//! SAME fd reflects it (LTP fchmod04/05). carrick reported the cached open-time
//! mode for Directory fds (only HostFile fstat re-read the live xattr), so an
//! fchmod(dirfd)+fstat(dirfd) saw the stale mode. Runs privileged (root in
//! docker / guest-root under run-elf) so the setgid bit is preserved.
//! Deterministic, line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("fchmod_d");
    unsafe {
        must(libc::mkdir(path.as_ptr(), 0o755));
        let folder = open(&path, libc::O_RDONLY | libc::O_DIRECTORY);
        for (label, mode) in [
            ("fchmod_sticky_1777", 0o1777),
            ("fchmod_plain_0750", 0o750),
            ("fchmod_setgid_2755", 0o2755),
        ] {
            must(libc::fchmod(folder, mode));
            let mut stat: libc::stat = core::mem::zeroed();
            must(libc::fstat(folder, &mut stat));
            println!("{label}={}", stat.st_mode & 0o7777 == mode);
        }
        close(folder);
        must(libc::rmdir(path.as_ptr()));
    }
}
