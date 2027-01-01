//! setgid-directory inheritance (LTP mkdir02): a directory created inside a
//! parent with the S_ISGID bit set inherits the parent's GID and itself gets
//! S_ISGID. carrick previously gave the new dir the creator's egid and dropped
//! S_ISGID. Deterministic booleans, line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

/// Some group that isn't ours.
const GROUP: u32 = 100;

fn stat(path: &CString) -> libc::stat {
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    must(unsafe { libc::stat(path.as_ptr(), &mut stat) });
    stat
}
fn main() {
    let parent = at("sgp");
    let [child, file] = ["sgp/c", "sgp/f"].map(at);
    unsafe {
        must(libc::umask(0o022) as i32);
        must(libc::mkdir(parent.as_ptr(), 0o755));
        must(libc::chown(parent.as_ptr(), u32::MAX, GROUP));
        must(libc::chmod(parent.as_ptr(), 0o2755));
        must(libc::mkdir(child.as_ptr(), 0o755));
    }
    close(new(&file));
    for (who, path) in [("parent", &parent), ("child", &child), ("file", &file)] {
        let stat = stat(path);
        println!("{who}_has_the_group={}", stat.st_gid == GROUP);
        println!("{who}_mode={:o}", stat.st_mode);
    }
    remove(&file);
    for path in [&child, &parent] {
        must(unsafe { libc::rmdir(path.as_ptr()) });
    }
}
