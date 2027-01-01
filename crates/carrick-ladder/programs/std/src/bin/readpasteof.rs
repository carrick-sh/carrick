//! read() positioned at/after EOF must return 0 on Linux and NEVER fault the
//! process. carrick's in-memory File/SyntheticFile read path slices
//! `&contents[*offset..]` with no bound check (dispatch/fs.rs:3043), and lseek
//! happily stores an offset past EOF (fs.rs:2857-2872), so `lseek` past EOF
//! then `read` is a Rust slice-index-out-of-bounds panic that aborts the
//! carrick host process.
//!
//! This triggers ONLY for in-memory File/SyntheticFile, so run it under
//! `--fs memory` (a regular file is then an in-memory File). Under `--fs host`
//! a regular file is a HostFile (libc::read on a real fd, returns 0 at EOF) and
//! the bug does NOT trigger — which is itself a useful datum.
//!
//! Direct (non-forked) so that under carrick the abort is visible as a missing
//! stdout line + panic, and under Linux the single deterministic line prints.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("rpe");
    let file = new(&path);
    write(file, b"hello");
    println!("read_at_the_end={}", read(file, 16).len());
    println!(
        "seek={}",
        must(unsafe { libc::lseek(file, 1 << 20, libc::SEEK_SET) })
    );
    println!("read_past_it={}", read(file, 16).len());
    println!("pread_past_it={}", read_at(file, 16, 1 << 30).len());
    println!(
        "place={}",
        must(unsafe { libc::lseek(file, 0, libc::SEEK_CUR) })
    );
    println!(
        "end={}",
        must(unsafe { libc::lseek(file, 0, libc::SEEK_END) })
    );
    close(file);
    remove(&path);
}
