//! /dev/shm hard-link (linkat) conformance probe — the multiprocessing SemLock path.
//!
//! glibc `sem_open` (which CPython's `_multiprocessing.SemLock` uses for every
//! multiprocessing/concurrent_futures lock) does:
//!   openat("/dev/shm/sem.TMP", O_CREAT|O_EXCL|O_RDWR) -> linkat(TMP, FINAL) -> unlink(TMP)
//! carrick mounts /dev/shm as a BindVfs (host-backed, hard-links supported), but
//! the linkat dispatcher used to bypass the mount table and hit the rootfs
//! overlay, which returned EROFS — so SemLock failed with OSError(30) and the
//! whole multiprocessing/concurrent_futures cluster SKIPPED ("broken
//! multiprocessing SemLock"). The fix routes linkat through the mount.
//!
//! This probe reproduces the exact sequence and asserts booleans. On Linux (and
//! now carrick) every step succeeds; with the bug, `link_ok=false`.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [first, last] = ["sem.tmp", "sem.final"].map(at);
    let file = new(&first);
    write(file, b"semaphore");
    let here = libc::AT_FDCWD;
    must(unsafe { libc::linkat(here, first.as_ptr(), here, last.as_ptr(), 0) });
    remove(&first);
    println!("first_enoent={}", stat(&first).err() == Some(libc::ENOENT));
    let [by_name, opened] = [stat(&last).expect("stat"), unsafe {
        let mut stat = core::mem::zeroed();
        must(libc::fstat(file, &mut stat));
        stat
    }];
    println!("same={} links={}", same(&by_name, &opened), opened.st_nlink);
    println!("read_back={}", all_of(&last) == b"semaphore");
    remove(&last);
    close(file);
}
