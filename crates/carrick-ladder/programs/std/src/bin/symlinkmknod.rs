//! mknod through a symlink path component must follow the link WITHIN the
//! guest rootfs, exactly like real Linux: `ln -s /tmp/sm_real /tmp/sm_link;
//! mkfifo /tmp/sm_link/f` lands a FIFO at /tmp/sm_real/f.
//!
//! carrick's host backend creates a FIFO via a raw mkfifoat/fchmodat on the
//! cap-std scratch dir fd. BEFORE that raw call, the mknodat dispatch path runs
//! a parent-directory check: `path_is_directory(parent)` (dispatch/fs/pathres.rs)
//! consults `overlay.lookup(parent)`, and HostBackend::lookup uses a NO-FOLLOW
//! `symlink_metadata`, so a symlink parent comes back as OverlayEntry::File
//! (fs_backend.rs:966-971) -> path_is_directory returns false -> mknodat returns
//! ENOENT (dispatch/fs.rs:4543) before the raw call ever runs. So a contained
//! mknod-through-symlink that Linux accepts is over-rejected. The booleans
//! diverge exactly on that gap; `contained_consistent` stays true on both sides
//! (carrick over-rejects rather than escaping — the containment invariant holds).
//!
//! Deterministic: umask(0) fixes the mode; everything lives under /tmp; no
//! blocking calls (no FIFO is opened, only mknod/stat/lstat). Re-runnable
//! (cleanup unlinks/rmdirs first).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    unsafe { libc::umask(0) };
    let [folder, link, by_link, there] = ["sm_real", "sm_link", "sm_link/f", "sm_real/f"].map(at);
    make_folder(&folder);
    symlink(&folder, &link);
    must(unsafe { libc::mknod(by_link.as_ptr(), libc::S_IFIFO | 0o644, 0) });
    let [one, other] = [&there, &by_link].map(|path| lstat(path).expect("lstat"));
    println!("same={} mode={:o}", same(&one, &other), one.st_mode);
    // The last name is never followed.
    let error = refused(unsafe { libc::mknod(link.as_ptr(), libc::S_IFIFO | 0o644, 0) });
    println!("the_link_itself_eexist={}", error == libc::EEXIST);
    remove(&by_link);
    println!("gone={}", lstat(&there).err() == Some(libc::ENOENT));
    remove(&link);
    remove_folder(&folder);
}
