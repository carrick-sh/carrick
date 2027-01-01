//! A regular file's guest-visible access mode and status flags are what the
//! guest asked for, independent of how carrick opened the host fd.
//!
//! carrick opens every host-backed file `O_NONBLOCK` (a racing FIFO must
//! never block the dispatcher) and used to open a guest `O_RDONLY` file
//! `O_RDWR` on the host so a later `MAP_SHARED` mapping could carry the
//! write max-protection HVF demands. Both leaked: `fcntl(F_GETFL)` reported
//! `O_NONBLOCK` the guest never set, and `mprotect(PROT_WRITE)` on a
//! `MAP_SHARED` mapping of a read-only fd SUCCEEDED where Linux clears
//! `VM_MAYWRITE` and answers `EACCES`. The fix opens with the guest's own
//! access mode and upgrades the host fd only when a shared mapping needs
//! it, so the invariants below pin both the visible flags and the things
//! the upgrade must not disturb: the fd's file offset and the mapping's
//! coherence with later writes through another descriptor.
//!
//! Invariants encoded (one `key=value` line each, no addresses or pids):
//!   * `F_GETFL` of `O_RDONLY`/`O_WRONLY`/`O_RDWR|O_APPEND` opens reports
//!     exactly the access mode (+`O_APPEND`) with no `O_NONBLOCK`
//!   * an explicit `O_NONBLOCK` on open, or set by `F_SETFL`, IS reported,
//!     and a child's `F_SETFL` is visible through the parent's shared
//!     description
//!   * `mmap(PROT_READ, MAP_SHARED)` of an `O_RDONLY` fd works, sees a write
//!     made through a second descriptor, and refuses `mprotect(PROT_WRITE)`
//!     with `EACCES`; `mmap(PROT_WRITE, MAP_SHARED)` of it is `EACCES`
//!   * a read issued before the shared map continues from the same offset
//!     after it
//!   * `mmap(PROT_WRITE, MAP_PRIVATE)` of the read-only fd is writable and
//!     its stores never reach the file

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{must, report};
use slice6::{
    at, close, how, in_a_child, map, new, open, page, read, read_at, refused, remove, unmap, write,
    write_at,
};

const READS: i32 = libc::PROT_READ;
const WRITES: i32 = libc::PROT_READ | libc::PROT_WRITE;

/// What it may do with the file, and which of these two flags it has.
fn flags(file: i32) -> String {
    let flags = unsafe { must(libc::fcntl(file, libc::F_GETFL)) };
    let has = |flag| u8::from(flags & flag != 0);
    let may = flags & libc::O_ACCMODE;
    format!(
        "{may} append={} nonblock={}",
        has(libc::O_APPEND),
        has(libc::O_NONBLOCK)
    )
}
fn main() {
    let path = at("carrick-fileaccessmode");
    let file = new(&path);
    write(file, b"hello world\n");
    close(file);

    let reads = open(&path, libc::O_RDONLY);
    report!(rdonly = flags(reads));
    let other = open(&path, libc::O_WRONLY);
    report!(wronly = flags(other));
    close(other);
    let other = open(&path, libc::O_RDWR | libc::O_APPEND);
    report!(rdwr_append = flags(other));
    close(other);

    // The flags belong to the open file, so a child changes them for its parent too.
    let shared = open(&path, libc::O_RDONLY | libc::O_NONBLOCK);
    report!(explicit_nonblock = flags(shared));
    let set = |flags: i32| unsafe { must(libc::fcntl(shared, libc::F_SETFL, flags)) };
    set(0);
    report!(after_clear = flags(shared));
    let child = in_a_child(|| set(libc::O_NONBLOCK));
    report!(child = how(child), child_setfl_visible = flags(shared));
    close(shared);

    // A mapping leaves the place in the file where it is, and sees what others write.
    let show = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    report!(read_before_map = show(&read(reads, 5)));
    let len = page();
    let m = map(reads, 0, len, READS, libc::MAP_SHARED);
    let there = || {
        show(
            &(0..5)
                .map(|i| unsafe { m.add(i).read_volatile() })
                .collect::<Vec<_>>(),
        )
    };
    report!(shared_map_content = there());
    report!(read_after_map = show(&read(reads, 6)));
    let other = open(&path, libc::O_WRONLY);
    write_at(other, b"HELLO", 0);
    close(other);
    report!(shared_map_sees_write = there());

    // Nobody may write to a file through a mapping of one that is open only for reading, unless it's private.
    let error = refused(unsafe { libc::mprotect(m.cast(), len, WRITES) });
    report!(mprotect_write_eacces = error == libc::EACCES);
    unmap(m, len);
    let nowhere = core::ptr::null_mut();
    let bad = unsafe { libc::mmap(nowhere, len, WRITES, libc::MAP_SHARED, reads, 0) };
    let error = std::io::Error::last_os_error().raw_os_error();
    report!(shared_write_map_eacces = bad == libc::MAP_FAILED && error == Some(libc::EACCES));
    let m = map(reads, 0, len, WRITES, libc::MAP_PRIVATE);
    unsafe { m.write_volatile(b'x') };
    report!(private_store_not_in_file = show(&read_at(reads, 1, 0)));
    unmap(m, len);
    close(reads);
    remove(&path);
}
