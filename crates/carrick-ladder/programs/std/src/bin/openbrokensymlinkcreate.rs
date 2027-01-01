//! `open(broken_symlink, O_CREAT|O_WRONLY)` must FOLLOW the dangling link and
//! CREATE its target — not return ENOENT. Linux open(2): a trailing symlink is
//! followed; O_CREAT (without O_EXCL) creates the missing target, and the link
//! then resolves to it. carrick's broken-symlink-follow fix (a plain open of a
//! dangling link is ENOENT, for fwalk) over-applied to the O_CREAT case, so
//! zipfile/tarfile extraction that overwrites a broken symlink as a file failed
//! with FileNotFoundError (CPython test_zipfile
//! test_overwrite_broken_file_symlink_as_file).
//!
//! INVARIANT: a dangling symlink opened O_CREAT|O_WRONLY succeeds, writes, and
//! materialises the target file (the link stays, now non-broken).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [link, target] = ["obsl_link", "obsl_target"].map(at);
    symlink(c"obsl_target", &link);
    let opens = |how| unsafe { libc::open(link.as_ptr(), how, 0o644) };
    println!(
        "open_enoent={}",
        refused(opens(libc::O_WRONLY)) == libc::ENOENT
    );
    let error = refused(opens(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL));
    println!("excl_eexist={}", error == libc::EEXIST);
    println!(
        "still_no_target={}",
        stat(&target).err() == Some(libc::ENOENT)
    );
    let file = must(opens(libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC));
    write(file, b"hi");
    close(file);
    println!("target_materialised={}", all_of(&target) == b"hi");
    println!(
        "link_unchanged={}",
        is(libc::S_IFLNK, &lstat(&link).expect("lstat"))
    );
    remove(&link);
    remove(&target);
}
