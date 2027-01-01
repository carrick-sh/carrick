//! Named-pipe (FIFO) support: `mknod(S_IFIFO)` creates a real node that stats
//! as `S_IFIFO` with the requested mode; opening it `O_RDWR` yields a
//! bidirectional fd that `select` reports writable (empty) and readable after a
//! write; `mknod(S_IFMT)` (ambiguous type) → EINVAL. Stands in for LTP
//! mknod01/mknod09 and the FIFO leg of select01. Crucially, a writer-less
//! `O_RDONLY` open returns immediately (carrick opens the host FIFO
//! NON-BLOCKING so it can't wedge the single dispatcher thread).
//!
//! Deterministic booleans, diffed line-exact carrick-vs-Linux. `umask(0)` keeps
//! the mode comparison independent of the ambient umask on both sides.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

/// The byte of a set that has this descriptor's bit, and the bit: select(2). Both CPUs put the low byte first, so it's the same as with a word.
/// `FD_SET` of the `libc` crate would bring the path of whoever builds this into the program.
fn bit(file: i32) -> (usize, u8) {
    (file as usize / 8, 1 << (file % 8))
}
/// How many of the two are ready, to read and to write.
fn ready(file: i32, asks: [bool; 2]) -> String {
    unsafe {
        let mut sets: [libc::fd_set; 2] = core::mem::zeroed();
        for (set, asks) in sets.iter_mut().zip(asks) {
            if asks {
                let (byte, bit) = bit(file);
                *(&raw mut *set).cast::<u8>().add(byte) |= bit
            }
        }
        let mut no_time: libc::timeval = core::mem::zeroed();
        let [to_read, to_write] = &mut sets;
        let none = core::ptr::null_mut();
        let many = must(libc::select(
            file + 1,
            to_read,
            to_write,
            none,
            &mut no_time,
        ));
        let [r, w] = [&sets[0], &sets[1]].map(|set| {
            let (byte, bit) = bit(file);
            *(&raw const *set).cast::<u8>().add(byte) & bit != 0
        });
        format!("{many} read={r} write={w}")
    }
}
fn main() {
    let path = at("fifonode");
    unsafe { libc::umask(0) };
    must(unsafe { libc::mknod(path.as_ptr(), libc::S_IFIFO | 0o644, 0) });
    let it = stat(&path).expect("stat");
    println!(
        "mode={:o} size={} links={}",
        it.st_mode, it.st_size, it.st_nlink
    );

    // Both ends in one.
    let both = open(&path, libc::O_RDWR);
    println!("empty: {}", ready(both, [true, true]));
    write(both, b"hi");
    println!("with_bytes: {}", ready(both, [true, true]));
    println!("with_bytes_to_read: {}", ready(both, [true, false]));
    let mut waiting = 0;
    must(unsafe { libc::ioctl(both, libc::FIONREAD as _, &mut waiting) });
    println!(
        "waiting={waiting} size={}",
        stat(&path).expect("stat").st_size
    );
    println!("read={}", read(both, 9).len());
    write(both, b"lost");
    close(both);

    // What nobody has read is gone with the last one who had it open.
    let reader = open(&path, libc::O_RDONLY | libc::O_NONBLOCK);
    println!("read_after_all_have_closed={}", read(reader, 9).len());
    close(reader);
    remove(&path);
    let error = refused(unsafe { libc::mknod(path.as_ptr(), libc::S_IFMT, 0) });
    println!("mknod_of_no_kind_einval={}", error == libc::EINVAL);
    println!(
        "nothing_is_there={}",
        stat(&path).err() == Some(libc::ENOENT)
    );
}
