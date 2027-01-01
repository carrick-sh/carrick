//! O_TMPFILE write roundtrip on the MULTI-THREADED dispatch path.
//!
//! `open(dir, O_RDWR|O_TMPFILE)` yields an unnamed, writable regular inode.
//! carrick models it as an in-memory `OpenDescription::File`. On the
//! single-threaded run-loop a write(2) to that fd works, but the multithreaded
//! shared dispatcher's `write_shared_supported()` whitelist excluded the
//! in-memory `File` kind, so write(2) fell through to ENOSYS — but ONLY once
//! the guest had become multithreaded. `tempfile.TemporaryFile()` (which uses
//! O_TMPFILE) therefore failed under threaded CPython, surfacing as 58 ERRORs
//! in test_csv (every test that wrote through a TemporaryFile).
//!
//! To exercise the threaded path deterministically, this probe spawns a helper
//! thread FIRST (forcing carrick onto its multithreaded run-loop), then on the
//! main thread does the O_TMPFILE write/seek/read roundtrip and prints the
//! relationships (never the bytes/sizes themselves as raw values — just the
//! booleans: did open succeed, did write report the full length, did the
//! readback equal what we wrote). Diffed line-exact carrick-vs-Linux.
//!
//! O_TMPFILE is `__O_TMPFILE (0o20000000) | O_DIRECTORY`; the libc crate doesn't
//! expose O_TMPFILE on every target so it's assembled here. `O_DIRECTORY` is
//! ARCH-SPECIFIC (0o40000 on aarch64 but 0o200000 on x86_64, where 0o40000 is
//! instead O_DIRECT) — so it MUST come from `libc::O_DIRECTORY`, not a hardcoded
//! 0o40000. Hardcoding it produced `__O_TMPFILE | O_DIRECT` on x86_64, a
//! malformed flag combo that real Linux rejects at open(2) while carrick
//! tolerated it — the x86_64-lane DIFF this resolves.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::mpsc;

const PAYLOAD: &[u8] = b"carrick-o-tmpfile-roundtrip";

fn main() {
    // There is a second thread until all is over.
    let (ends, waits) = mpsc::channel::<()>();
    let other = std::thread::spawn(move || waits.recv().is_err());
    let folder = at("");
    let makes =
        |how: i32| must(unsafe { libc::open(folder.as_ptr(), libc::O_TMPFILE | how, 0o600) });
    let file = makes(libc::O_RDWR);
    write(file, PAYLOAD);
    must(unsafe { libc::lseek(file, 0, libc::SEEK_SET) });
    println!("o_tmpfile_readback={}", read(file, 64) == PAYLOAD);
    close(file);
    // One that is only for writing.
    let file = makes(libc::O_WRONLY);
    write(file, PAYLOAD);
    let mut byte = 0_u8;
    let error = refused(unsafe { libc::read(file, (&raw mut byte).cast(), 1) });
    println!("wronly_ebadf={}", error == libc::EBADF);
    close(file);
    drop(ends);
    println!("thread={}", other.join().expect("the thread"));
}
