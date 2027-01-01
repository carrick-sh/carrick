//! sync_file_range(fd, offset, nbytes, flags) error validation (LTP
//! sync_file_range01): bad fd → EBADF, a pipe → ESPIPE, negative offset/nbytes
//! → EINVAL, unknown flags → EINVAL, a valid regular-file call → 0. carrick was
//! ENOSYS. Raw syscall (aarch64 nr 84: fd, offset, nbytes, flags). Deterministic
//! booleans, line-exact vs Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("syncfilerange");
    let file = new(&path);
    write(file, b"x");
    let mut ends = [0; 2];
    must(unsafe { libc::pipe(ends.as_mut_ptr()) });
    const WRITE: u32 = libc::SYNC_FILE_RANGE_WRITE;
    for (name, file, from, len, flags) in [
        ("badfd", -1, 0, 1, WRITE),
        ("pipe", ends[0], 0, 1, WRITE),
        ("neg_offset", file, -1, 1, WRITE),
        ("neg_nbytes", file, 0, -1, WRITE),
        ("end_wraps", file, i64::MAX, 2, WRITE),
        ("bad_flags", file, 0, 1, 8),
        ("write", file, 0, 1, WRITE),
        ("all_flags", file, 0, 0, 7),
        ("no_flags", file, 0, 1, 0),
        ("past_the_end", file, 1 << 20, 1, WRITE),
    ] {
        println!(
            "{name}={}",
            refused(unsafe { libc::sync_file_range(file, from, len, flags) })
        );
    }
    [file, ends[0], ends[1]].into_iter().for_each(close);
    remove(&path);
}
