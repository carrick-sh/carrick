//! `utimensat(AT_SYMLINK_NOFOLLOW)` (a.k.a. lutimes) sets the SYMLINK's own
//! timestamps, NOT the target's (libuv fs_lutime). On the --fs host overlay
//! backend carrick set times via open()+futimens, which follows the link — so
//! the target's mtime changed and the symlink's did not.
//!
//!  * link_time_set:   lstat(symlink).mtime == the time we set.
//!  * target_untouched: stat(target).mtime != the time we set (link not followed).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

/// A moment long ago, 1982-09-10.
const PAST: i64 = 400_497_753;

fn main() {
    let [target, link] = ["lut_target", "lut_link"].map(at);
    close(new(&target));
    symlink(&target, &link);
    let sets = |sec: i64, nsec: i64, how: i32| {
        let time = libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        };
        must(unsafe { libc::utimensat(libc::AT_FDCWD, link.as_ptr(), [time; 2].as_ptr(), how) });
        for (who, stat) in [("link", lstat(&link)), ("target", stat(&link))] {
            let stat = stat.expect("stat");
            // What nobody has set is now, and no record can have it.
            let of_ours = |sec: i64, nsec: i64| match (PAST..PAST + 9).contains(&sec) {
                true => format!("{}.{nsec}", sec - PAST),
                false => "now".into(),
            };
            let (read, written) = (
                of_ours(stat.st_atime, stat.st_atime_nsec),
                of_ours(stat.st_mtime, stat.st_mtime_nsec),
            );
            println!("{who}: atime={read} mtime={written}");
        }
    };
    println!("of the link itself:");
    sets(PAST, 5, libc::AT_SYMLINK_NOFOLLOW);
    println!("through the link:");
    sets(PAST + 1, 999_999_999, 0);
    remove(&link);
    remove(&target);
}
