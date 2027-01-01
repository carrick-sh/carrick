//! lchown(2) records the SYMLINK's own owner (not its target's). carrick stores
//! guest owners in xattrs (not root on macOS); for a symlink the xattr must live
//! on the LINK (macOS path-based setxattr/getxattr with XATTR_NOFOLLOW, since
//! cap-std can't open a symlink). It previously followed the link → lstat showed
//! 0 (CPython test_posix.test_lchown: 0 != 2147483648). Uses CWD-relative paths
//! so they route to the rootfs backend, like the test's TESTFN.
//!
//!  * link_owner_set:   lchown(link, U, G); lstat(link).{uid,gid} == {U,G}.
//!  * target_untouched: stat(target).uid stays 0.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    // A folder of our own. In one where everybody may write, such as `/dev/shm`, the machine may forbid to follow a link of somebody else's.
    let base = at("lchown");
    make_folder(&base);
    must(unsafe { libc::chdir(base.as_ptr()) });
    let [target, link] = [c"lchown_t", c"lchown_l"].map(|name| name.to_owned());
    close(new(&target));
    symlink(&target, &link);
    let owners =
        |stat: Result<libc::stat, i32>| stat.map(|stat| (stat.st_uid, stat.st_gid)).expect("stat");
    must(unsafe { libc::lchown(link.as_ptr(), 4242, 4243) });
    println!(
        "link={:?} target={:?}",
        owners(lstat(&link)),
        owners(stat(&link))
    );
    // chown(2) goes to the target, and -1 leaves one as it is.
    must(unsafe { libc::chown(link.as_ptr(), 17, u32::MAX) });
    println!(
        "link={:?} target={:?}",
        owners(lstat(&link)),
        owners(stat(&link))
    );
    must(unsafe { libc::lchown(link.as_ptr(), u32::MAX, 18) });
    println!(
        "link={:?} target={:?}",
        owners(lstat(&link)),
        owners(stat(&link))
    );
    remove(&link);
    remove(&target);
    must(unsafe { libc::chdir(c"/".as_ptr()) });
    remove_folder(&base);
}
