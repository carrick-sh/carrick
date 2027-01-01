//! linkat(2) AT_* flag-validation invariant.
//!
//! linkat accepts EXACTLY two flags: AT_SYMLINK_FOLLOW (0x400, dereference the
//! old path if it is a symlink) and AT_EMPTY_PATH (0x1000, link by fd). It does
//! NOT accept AT_SYMLINK_NOFOLLOW (0x100) — that bit is meaningless for linkat,
//! whose DEFAULT (flags == 0) is already no-follow. Any unknown bit is EINVAL.
//!
//! carrick validates linkat against the WRONG mask
//! (dispatch/fs.rs:4850 `flags & !(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH)`)
//! because carrick-abi never defines LINUX_AT_SYMLINK_FOLLOW (0x400). The bug is
//! visible at the syscall boundary, independent of whether the link is created:
//!   - AT_SYMLINK_FOLLOW (0x400) is a legal flag, so Linux ACCEPTS it; carrick
//!     treats 0x400 as an unknown bit and rejects with EINVAL.
//!   - AT_SYMLINK_NOFOLLOW (0x100) is NOT legal for linkat, so Linux rejects
//!     with EINVAL; carrick ACCEPTS it.
//!
//! This probe reports only the linkat RETURN status (0 / errno) for four flag
//! values plus the baseline default-link rc. It deliberately does NOT assert
//! whether AT_SYMLINK_FOLLOW dereferenced the symlink (link-vs-target content):
//! that deref branch is a separate, larger implementation concern; the flag
//! VALIDATION is the bounded finding under test.
//!
//! Deterministic: every reported value is a fixed bool / token. No fds, sizes,
//! inodes, pids or paths leak into the diff.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [target, sym, new_one] = ["linkat_target", "linkat_sym", "linkat_new"].map(at);
    close(new(&target));
    symlink(&target, &sym);
    let whose = |path| lstat(path).expect("lstat");
    let linkat = |old: &std::ffi::CStr, folder: i32, how: i32| {
        let error = refused(unsafe {
            libc::linkat(folder, old.as_ptr(), libc::AT_FDCWD, new_one.as_ptr(), how)
        });
        if error != 0 {
            return format!("errno {error}");
        }
        let now = whose(&new_one);
        remove(&new_one);
        let of_the_target = same(&now, &whose(&target));
        format!(
            "link to the {}",
            if of_the_target { "target" } else { "symlink" }
        )
    };
    const HERE: i32 = libc::AT_FDCWD;
    println!("follow={}", linkat(&sym, HERE, libc::AT_SYMLINK_FOLLOW));
    println!("default={}", linkat(&sym, HERE, 0));
    println!("default_of_a_file={}", linkat(&target, HERE, 0));
    println!(
        "nofollow_einval={}",
        linkat(&target, HERE, libc::AT_SYMLINK_NOFOLLOW)
    );
    println!("bogus_einval={}", linkat(&target, HERE, 0x0400_0000));
    // By the open file, without a name.
    let file = open(&target, libc::O_RDONLY);
    println!("empty_path={}", linkat(c"", file, libc::AT_EMPTY_PATH));
    println!("empty_path_without_the_flag={}", linkat(c"", file, 0));
    close(file);
    remove(&sym);
    remove(&target);
}
