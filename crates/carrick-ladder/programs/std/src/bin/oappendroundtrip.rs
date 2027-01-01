//! `O_APPEND` must survive an `F_GETFL` → `F_SETFL` round trip, and an append
//! write must land at end-of-file rather than at the current offset.
//!
//! This is the exact sequence Go's runtime performs on every file it opens.
//! `os.OpenFile` calls `syscall.SetNonblock`, which is a read-modify-write:
//!
//! ```text
//! flag = fcntl(fd, F_GETFL, 0);
//! fcntl(fd, F_SETFL, flag &^ O_NONBLOCK);
//! ```
//!
//! If `F_GETFL` under-reports the status flags, the guest writes the
//! under-reported word straight back and the missing flag is destroyed for the
//! lifetime of the open file description. Nothing in the sequence looks wrong
//! from the guest's side, which is why it is invisible to a probe that only
//! checks a freshly opened fd.
//!
//! carrick shipped exactly that bug: `F_GETFL` on a host-backed description
//! overlaid the mutable bits from the HOST fd, but carrick never opens an
//! overlay file with `O_APPEND` (`FsBackend::open_raw_fd` has no append
//! parameter), so the flag read back as absent. `cmd/go` opens archives with
//! `O_WRONLY|O_APPEND`; losing the flag sent the archive's member header to
//! offset 0 instead of end-of-file, so the `!<arch>\n` magic never appeared and
//! a cold `go build` failed with "not the start of an archive file".
//!
//! `fsetfl` does not catch this: it opens WITHOUT `O_APPEND` and never asserts
//! that an existing status flag survives being read and written back.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{must, report};
use slice6::{all_of, at, close, new, open, remove, write};

fn main() {
    let path = at("oappend_probe");
    let file = new(&path);
    write(file, b"HEAD");
    close(file);
    // As Go opens it: `os.OpenFile(path, O_WRONLY|O_APPEND, 0)`.
    let file = open(&path, libc::O_WRONLY | libc::O_APPEND);
    let (before, after) = unsafe {
        let before = must(libc::fcntl(file, libc::F_GETFL));
        // Go reads the flags, clears one and writes them back. The others have to stay.
        must(libc::fcntl(file, libc::F_SETFL, before & !libc::O_NONBLOCK));
        let after = must(libc::fcntl(file, libc::F_GETFL));
        // It writes at the end, wherever its place in the file is.
        must(libc::lseek(file, 0, libc::SEEK_SET));
        (before, after)
    };
    write(file, b"TAIL");
    let place = unsafe { must(libc::lseek(file, 0, libc::SEEK_CUR)) };
    close(file);
    report!(
        append_reported_before = before & libc::O_APPEND != 0,
        append_survives_roundtrip = after & libc::O_APPEND != 0,
        appended_after_seek_zero = all_of(&path) == b"HEADTAIL",
        place_after = place,
    );
    remove(&path);
}
