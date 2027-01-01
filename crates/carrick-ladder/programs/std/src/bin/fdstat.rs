//! fd-stat vs path-stat consistency probe. Pins the invariant that
//! `fstat(fd)`, `fstatat(path)`, and `statx(fd, AT_EMPTY_PATH)` report the
//! SAME stat for the same file — size, mtime, mode, and inode all agree.
//!
//! Motivation: a carrick bug returned `st_mtime = 0` from `fstat(fd)` while
//! `statx(path)` returned the real mtime. apt's cache cross-check compares the
//! two and aborted install with "Cache is out of sync, can't x-ref a package
//! file". This probe guards against regression.
//!
//! Deterministic only: prints BOOLEAN agreement of the three stat views (the
//! absolute mtimes differ between carrick and real Linux, so we never print a
//! raw mtime — except the ONE value we explicitly set via futimens, which is
//! deterministic by construction). On real Linux every boolean is `true`.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

/// The time that the file gets, in seconds.
const SET: i64 = 1_700_000_000;
const EVERYTHING: u32 = 0x0fff;

/// The libc crate has no `statx` for musl: statx(2).
#[repr(C)]
struct Time {
    seconds: i64,
    nanoseconds: u32,
    _pad: i32,
}
#[repr(C)]
struct Statx {
    mask: u32,
    block: u32,
    attributes: u64,
    links: u32,
    user: u32,
    group: u32,
    mode: u16,
    _pad: u16,
    number: u64,
    len: u64,
    blocks: u64,
    attributes_mask: u64,
    read: Time,
    born: Time,
    changed: Time,
    written: Time,
    _rest: [u8; 256 - 128],
}
const _: () = assert!(size_of::<Statx>() == 256);

fn main() {
    let path = at("fdstat_probe_file");
    let file = new(&path);
    write(file, b"twelve-bytes");
    unsafe {
        must(libc::fsync(file));
        let time = |tv_nsec| libc::timespec {
            tv_sec: SET,
            tv_nsec,
        };
        must(libc::futimens(file, [time(0), time(500)].as_ptr()));
        let [mut by_file, mut by_name]: [libc::stat; 2] = core::mem::zeroed();
        must(libc::fstat(file, &mut by_file));
        must(libc::stat(path.as_ptr(), &mut by_name));
        println!("size={} {}", by_file.st_size, by_name.st_size);
        println!("mode={:o} {:o}", by_file.st_mode, by_name.st_mode);
        println!("same_number={}", by_file.st_ino == by_name.st_ino);
        for (who, stat) in [("fstat", &by_file), ("stat", &by_name)] {
            println!(
                "{who}_written={}",
                stat.st_mtime == SET && stat.st_mtime_nsec == 500
            );
            println!(
                "{who}_read={}",
                stat.st_atime == SET && stat.st_atime_nsec == 0
            );
        }
        // Without a name it asks about the open file itself.
        let mut x: Statx = core::mem::zeroed();
        let into = &raw mut x;
        let none = c"".as_ptr();
        must(libc::syscall(
            libc::SYS_statx,
            file,
            none,
            libc::AT_EMPTY_PATH,
            EVERYTHING,
            into,
        ));
        println!("statx_size={}", x.len);
        println!("statx_mode={:o}", x.mode);
        println!("statx_same_number={}", x.number == by_file.st_ino);
        println!(
            "statx_written={}",
            x.written.seconds == SET && x.written.nanoseconds == 500
        );
        // And without the word for that, a name that is empty is no name.
        let error = refused(libc::syscall(
            libc::SYS_statx,
            file,
            none,
            0,
            EVERYTHING,
            into,
        ));
        println!("statx_without_a_name_enoent={}", error == libc::ENOENT);
    }
    close(file);
    remove(&path);
}
