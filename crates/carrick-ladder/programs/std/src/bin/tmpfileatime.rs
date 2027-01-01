//! Anonymous-temp-file writes from a thread, plus atime stability across a
//! directory enumeration — the two carrick gaps behind CPython `test_mailbox`
//! (`tempfile.TemporaryFile` round-trips + `mailbox.Maildir.clean`).
//!
//! 1. **O_TMPFILE / memfd_create writes work on the threaded path.** carrick's
//!    multithreaded run-loop (`dispatch_threaded`) gated `write(2)` behind a
//!    per-fd allowlist that only covered host-fd / pipe / socket / eventfd
//!    descriptors — an in-memory anonymous file (O_TMPFILE, memfd_create) fell
//!    through to the "unhandled syscall → ENOSYS" dead-end, so a worker thread
//!    writing a `tempfile.TemporaryFile` got `OSError: [Errno 38] Function not
//!    implemented` even though `read`/`lseek`/`writev` all worked on the same
//!    fd. The write is done from a SPAWNED THREAD so the guest is genuinely
//!    multithreaded (single-threaded guests never hit the gate). We then seek
//!    to 0 and read the bytes back: a faithful anonymous file round-trips.
//!
//! 2. **utime'd atime survives a getdents enumeration.** On a strict-atime
//!    APFS scratch, carrick read each file's guest-mode xattr (every stat) and
//!    its size (every directory read) by `open()`ing the file — which bumped
//!    the access time to "now", silently undoing a guest
//!    `utimensat(path, {past_atime, ...})`. We set atime far in the past,
//!    enumerate the parent directory (opendir/readdir → getdents), then
//!    re-stat: the atime must still be the past value, NOT "now".
//!
//! Pure booleans; bounded; no raw times/pids/addrs cross the diff boundary.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const PAYLOAD: &[u8] = b"carrick anon tempfile payload\n";
/// A time long ago.
const OLD: i64 = 1_600_000_000;
const WRITTEN: i64 = 1_650_000_000;

fn main() {
    // A thread writes into two files that have no name.
    let folder = at("");
    let temporary = unsafe { libc::open(folder.as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
    let name = c"carrick-probe".as_ptr();
    let memfd = unsafe { libc::syscall(libc::SYS_memfd_create, name, libc::MFD_CLOEXEC) };
    for (who, file) in [
        ("o_tmpfile", must(temporary)),
        ("memfd", must(memfd) as i32),
    ] {
        let same = std::thread::spawn(move || {
            write(file, PAYLOAD);
            must(unsafe { libc::lseek(file, 0, libc::SEEK_SET) });
            read(file, 99) == PAYLOAD
        });
        println!("{who}_in_a_thread={}", same.join().expect("a thread"));
        close(file);
    }

    // To look through a folder doesn't read the files in it. To read one does.
    let folder = at("carrick_atime_dir");
    let path = at("carrick_atime_dir/foo");
    must(unsafe { libc::mkdir(folder.as_ptr(), 0o755) });
    let file = new(&path);
    write(file, b"@");
    close(file);
    let times = [OLD, WRITTEN].map(|tv_sec| libc::timespec { tv_sec, tv_nsec: 0 });
    // Asked directly: if the kernel doesn't know this call, the C library takes an older one.
    must(unsafe {
        libc::syscall(
            libc::SYS_utimensat,
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            0,
        )
    });
    let read_at_old = || {
        let mut stat: libc::stat = unsafe { core::mem::zeroed() };
        must(unsafe { libc::stat(path.as_ptr(), &mut stat) });
        assert_eq!(stat.st_mtime, WRITTEN);
        stat.st_atime == OLD
    };
    println!("old={}", read_at_old());
    let names = std::fs::read_dir(folder.to_str().expect("a name")).expect("read_dir");
    println!("names={}", names.map(|name| name.expect("a name")).count());
    println!("old_after_the_list={}", read_at_old());
    println!("bytes={}", all_of(&path).len());
    println!("old_after_a_read={}", read_at_old());
    remove(&path);
    must(unsafe { libc::rmdir(folder.as_ptr()) });
}
