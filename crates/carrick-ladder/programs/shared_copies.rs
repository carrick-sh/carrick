//! What `filetofile` and `filetopipe` need beside `shared.rs` and `shared_files.rs`: files whose bytes say where they belong, and the folder where
//! all of them are. See `shared_files.rs` for why it's a file of its own.
#![allow(dead_code)]

use crate::{shared::*, shared_files::*};
use core::ffi::CStr;

pub const LSEEK: u64 = number(8, 62);
pub const PWRITE64: u64 = number(18, 68);
pub const SENDFILE: u64 = number(40, 71);
pub const FTRUNCATE: u64 = number(77, 46);
pub const MKDIRAT: u64 = number(258, 34);
pub const SPLICE: u64 = number(275, 76);

pub const P: u64 = PAGE as u64;
pub const O_APPEND: u64 = 0o2000;
/// More than a pipe holds, and no whole number of pages.
pub const MUCH: u64 = 300_000;

/// Where a case works. Nothing was in these folders before.
pub struct Names {
    pub folder: &'static CStr,
    pub from: &'static CStr,
    pub to: &'static CStr,
    /// A file in another tree.
    pub elsewhere: &'static CStr,
}
/// `/a` and `/b` are trees in memory, and both are mounted for this case alone.
const IN_MEMORY: Names = Names {
    folder: c"/a",
    from: c"/a/from",
    to: c"/a/to",
    elsewhere: c"/b/elsewhere",
};
/// A new folder of the container's own root.
const IN_THE_ROOT: Names = Names {
    folder: c"/made",
    from: c"/made/from",
    to: c"/made/to",
    elsewhere: c"/dev/shm/elsewhere",
};
impl Names {
    /// Without an argument it's the tree in memory, and with `root` the container's root.
    #[track_caller]
    pub fn of(start: Start) -> Names {
        match start.part {
            b"" => IN_MEMORY,
            b"root" => {
                let folder = IN_THE_ROOT.folder.as_ptr() as u64;
                must(call(MKDIRAT, [AT_FDCWD, folder, 0o755]));
                IN_THE_ROOT
            }
            _ => no_such_part(),
        }
    }
    pub fn are_in_memory(&self) -> bool {
        self.folder == IN_MEMORY.folder
    }
}

/// New memory, for so many bytes.
#[track_caller]
pub fn memory(len: u64) -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    must(call(
        MMAP,
        [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ))
}
/// The byte that belongs to this place. No two pages look alike, because a prime isn't a part of a page.
const fn belongs_to(place: u64) -> u8 {
    (place % 251) as u8
}
/// A new file with so many bytes, each as it belongs there. Its position is 0.
#[track_caller]
pub fn file_of(path: &CStr, len: u64) -> u64 {
    let file = must(open(path, O_CREAT | O_TRUNC | O_RDWR));
    if len > 0 {
        let at = memory(len);
        for place in 0..len {
            // SAFETY: it's ours, and that long.
            unsafe { ((at + place) as *mut u8).write(belongs_to(place)) }
        }
        whole(call(WRITE, [file, at, len]), len);
        must(call(MUNMAP, [at, len]));
        goes_to(file, 0)
    }
    file
}
/// The call has to have moved all of it, or this program can't go on.
#[track_caller]
pub fn whole(answer: i64, len: u64) {
    if answer != len as i64 {
        stop(b"  not all of it was moved, but ", answer)
    }
}
/// 1 if the file has so many bytes there, and they are those of another place. 0 if not.
#[track_caller]
pub fn has(file: u64, at: u64, len: u64, of: u64) -> i64 {
    let to = memory(len);
    let read = must(call(PREAD64, [file, to, len, at]));
    let is_right = |which: &u64| {
        // SAFETY: as in `file_of`.
        let byte = unsafe { ((to + which) as *const u8).read() };
        byte == belongs_to(of + which)
    };
    let all = read == len && (0..len).all(|which| is_right(&which));
    must(call(MUNMAP, [to, len]));
    all.into()
}
/// The byte there, or the error. -1000 if the file ends before it.
pub fn byte_at(file: u64, at: u64) -> i64 {
    let mut byte = 0u8;
    match call(PREAD64, [file, &raw mut byte as u64, 1, at]) {
        1 => byte.into(),
        0 => -1000,
        error => error,
    }
}
#[track_caller]
pub fn position(file: u64) -> i64 {
    const FROM_HERE: u64 = 1;
    must(call(LSEEK, [file, 0, FROM_HERE])) as i64
}
#[track_caller]
pub fn goes_to(file: u64, place: u64) {
    must(call(LSEEK, [file, place, 0]));
}
#[track_caller]
pub fn length(file: u64) -> i64 {
    match Stat::opened(file) {
        Ok(stat) => stat.size,
        Err(error) => stop(b"  nobody says how long a file is: ", error),
    }
}
#[track_caller]
pub fn close(file: u64) {
    must(call(CLOSE, [file]));
}
/// It writes until nothing fits any more, and gives so many pages back. So just those are free in this tree.
#[track_caller]
pub fn fills_all_but(path: &CStr, pages: u64) -> u64 {
    const A_FEW: u64 = 16 * P;
    const ENOSPC: i64 = -28;
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    let bytes = memory(A_FEW);
    loop {
        match call(WRITE, [file, bytes, A_FEW]) {
            ENOSPC => break,
            answer => must(answer),
        };
    }
    let all = length(file) as u64;
    must(call(FTRUNCATE, [file, all - pages * P]));
    file
}
/// The two ends of a new pipe, both in this process: where one reads, and where one writes.
#[track_caller]
pub fn pair(flags: u64) -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, flags]));
    ends.map(u64::from)
}
