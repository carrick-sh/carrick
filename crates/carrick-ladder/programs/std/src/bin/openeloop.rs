//! Opening a symlink that forms a cycle must fail with ELOOP (libuv fs_file_loop).
//! Carrick's open() followed the final symlink via canonicalize_following but
//! SWALLOWED its Err — including the ELOOP a cycle produces — so it returned a
//! descriptor instead of -ELOOP.
//!
//!  * open_loop_is_eloop: open() of a 2-symlink cycle (a->b->a) returns
//!    -1/ELOOP, matching Linux.
//!  * open_missing_still_enoent: open() (no O_CREAT) of a normal missing path
//!    still returns ENOENT (guards that the fix only propagates ELOOP, not every
//!    canonicalize error).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [a, b, missing, itself] = ["eloop_a", "eloop_b", "eloop_missing", "eloop_itself"].map(at);
    symlink(&b, &a);
    symlink(&a, &b);
    symlink(c"eloop_itself", &itself);
    let opens =
        |path: &std::ffi::CString, how| refused(unsafe { libc::open(path.as_ptr(), how, 0o644) });
    println!(
        "open_loop_is_eloop={}",
        opens(&a, libc::O_RDONLY) == libc::ELOOP
    );
    println!(
        "open_itself_is_eloop={}",
        opens(&itself, libc::O_RDONLY) == libc::ELOOP
    );
    println!(
        "create_loop_is_eloop={}",
        opens(&a, libc::O_CREAT | libc::O_WRONLY) == libc::ELOOP
    );
    println!(
        "open_missing_still_enoent={}",
        opens(&missing, libc::O_RDONLY) == libc::ENOENT
    );
    println!("stat_eloop={}", stat(&a).err() == Some(libc::ELOOP));
    println!("lstat_ok={}", lstat(&a).is_ok());
    [&a, &b, &itself].into_iter().for_each(remove);
}
