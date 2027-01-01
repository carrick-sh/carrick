//! chmod(2) (and fchmodat without AT_SYMLINK_NOFOLLOW) FOLLOWS a final symlink:
//! it changes the TARGET's mode, not the link's. CPython
//! test_posix.test_chmod_dir_symlink relies on this (chmod a symlink-to-dir →
//! the dir's mode changes). carrick's chmod_at stopped at the link (resolve_at_path
//! doesn't follow the final component), so the target was never chmod'd.
//!
//!  * chmod_followed_symlink: chmod(link→dir, 0o500); stat(dir).mode & 0o777 == 0o500.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [folder, link] = ["chmod-target", "chmod-link"].map(at);
    make_folder(&folder);
    symlink(&folder, &link);
    must(unsafe { libc::chmod(link.as_ptr(), 0o500) });
    println!("chmod={:o}", stat(&folder).expect("stat").st_mode);
    must(unsafe { libc::fchmodat(libc::AT_FDCWD, link.as_ptr(), 0o711, 0) });
    println!("fchmodat={:o}", stat(&folder).expect("stat").st_mode);
    println!("the_link={:o}", lstat(&link).expect("lstat").st_mode);
    remove(&link);
    remove_folder(&folder);
}
