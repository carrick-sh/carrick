//! fstatat(2) flag-validation probe. The flags argument to newfstatat accepts
//! only a small set of bits (AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW);
//! any other bit is rejected with EINVAL *before* the stat is attempted.
//! carrick previously ignored unknown flag bits and stat()'d anyway, so an
//! invalid-flags call succeeded where Linux returns -1/EINVAL. This probe pins
//! both halves: garbage flags → EINVAL, flags==0 on an existing file → success.
//! The harness diffs carrick vs Linux line by line.
//!
//! Deterministic: two booleans only (never sizes/inodes/times).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("fstatatflags-seed");
    close(new(&path));
    unsafe {
        let mut stat: libc::stat = core::mem::zeroed();
        let mut ask = |flags| libc::fstatat(libc::AT_FDCWD, path.as_ptr(), &mut stat, flags);
        println!("badflags_einval={}", refused(ask(9999)) == libc::EINVAL);
        println!("goodflags_ok={}", ask(0) == 0);
        println!("is_a_file={}", stat.st_mode & libc::S_IFMT == libc::S_IFREG);
    }
    remove(&path);
}
