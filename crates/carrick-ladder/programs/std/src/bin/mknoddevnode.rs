//! mknod(2) device-node probe. Creates a character device and a block device
//! node in a tmpdir, then stat()s each and asserts the reported file TYPE,
//! permission bits, and major/minor device numbers; finally re-creates the
//! existing node and asserts EEXIST. The conformance harness runs this identical
//! static binary under carrick and real Linux and diffs line by line — a
//! divergent line names the exact failing behavior.
//!
//! Deterministic only: type/perms/major/minor constants and booleans, never raw
//! addresses, pids, inodes, or timestamps.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    unsafe { libc::umask(0o022) };
    let path = at("mknoddevnode");
    let makes = |mode: u32, [major, minor]: [u32; 2]| {
        refused(unsafe { libc::mknod(path.as_ptr(), mode, libc::makedev(major, minor)) })
    };
    // Nobody opens any of them.
    for (name, kind, number) in [
        ("char", libc::S_IFCHR, [1, 3]),
        ("block", libc::S_IFBLK, [7, 0]),
        ("large_numbers", libc::S_IFCHR, [4095, 1_048_575]),
        ("socket", libc::S_IFSOCK, [0, 0]),
        ("file", libc::S_IFREG, [0, 0]),
    ] {
        let error = makes(kind | 0o666, number);
        if error != 0 {
            println!("{name}=errno {error}");
            continue;
        }
        let it = stat(&path).expect("stat");
        let (major, minor) = (libc::major(it.st_rdev), libc::minor(it.st_rdev));
        println!(
            "{name} mode={:o} device={major}:{minor} size={}",
            it.st_mode, it.st_size
        );
        println!(
            "{name}_again_eexist={}",
            makes(kind | 0o666, number) == libc::EEXIST
        );
        remove(&path);
    }
    println!(
        "folder_eperm={}",
        makes(libc::S_IFDIR | 0o777, [0, 0]) == libc::EPERM
    );
}
