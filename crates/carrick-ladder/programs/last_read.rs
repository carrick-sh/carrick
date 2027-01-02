#![no_std]
#![no_main]

//! When a file was last read: inode(7), "atime", and mount(8), "relatime".
//!
//! **What the pages say:** a read moves the time of reading, and so does a mapping. With the usual option of a mount it does so only if that
//! time isn't newer than the last write or change, or is more than a day old. `O_NOATIME` leaves it alone.
//!
//! **What they leave open:** whether a read of nothing counts, one at the end or one that fails, what a listing and a walk through a link
//! do, and what becomes of a time that lies in the future. So each call is made twice, and all three times of the file are looked at.
//!
//! A day can't pass here, so nothing asks about that rule.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FTRUNCATE: u64 = number(77, 46);
const MKDIRAT: u64 = number(258, 34);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const FCHMODAT: u64 = number(268, 53);
const UTIMENSAT: u64 = number(280, 88);
const NANOSLEEP: u64 = number(35, 101);
const CLOCK_GETTIME: u64 = number(228, 113);
const CLOCK_REALTIME: u64 = 0;
const CLOCK_REALTIME_COARSE: u64 = 5;
const O_NOATIME: u64 = 0o1000000;
/// utimensat(2): this time stays as it is.
const UTIME_OMIT: i64 = (1 << 30) - 2;

const P: u64 = PAGE as u64;
const ONLY_READ: u64 = 1;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;

const FILE: &CStr = c"file";
const EMPTY: &CStr = c"empty";
const FOLDER: &CStr = c"folder";
const LINK: &CStr = c"link";
const FROM_THE_IMAGE: &CStr = c"/etc/passwd";

/// The time of day in nanoseconds, by one of the clocks of clock_gettime(2).
fn by(clock: u64) -> i64 {
    let mut now = [0i64; 2];
    must(call(CLOCK_GETTIME, [clock, now.as_mut_ptr() as u64]));
    now[0] * 1_000_000_000 + now[1]
}
/// Waits until two moments can't be the same. A file's times come from the coarse clock, which goes on in steps, and a busy machine may be
/// late with a step. So no fixed time would do: this waits for that clock to come past the exact one.
fn a_moment() {
    let now = by(CLOCK_REALTIME);
    while by(CLOCK_REALTIME_COARSE) <= now {
        let millisecond = [0u64, 1_000_000];
        must(call(NANOSLEEP, [millisecond.as_ptr() as u64, 0]));
    }
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// Seconds and nanoseconds, first of the last read and then of the last write.
fn set(path: &CStr, times: [i64; 4]) {
    must(call(
        UTIMENSAT,
        [
            AT_FDCWD,
            path.as_ptr() as u64,
            times.as_ptr() as u64,
            AT_SYMLINK_NOFOLLOW,
        ],
    ));
    a_moment();
}
/// Its last read is long ago, and older than its last write.
fn read_long_ago(path: &CStr) {
    set(path, [1_000, 0, 2_000, 0]);
}
/// Which of its times another one is now: 1 for the last read, 2 for the last write and 4 for the last change, all added up.
fn moved(before: &Stat, now: &Stat) -> i64 {
    i64::from(before.read != now.read)
        + 2 * i64::from(before.written != now.written)
        + 4 * i64::from(before.changed != now.changed)
}
/// What the call answers, and which times it moves.
fn does(path: &CStr, what: impl Fn() -> i64) {
    let before = at(path);
    say(b"    it answers ", what());
    say(b"    and moves ", moved(&before, &at(path)));
    a_moment();
}
fn twice(words: &[u8], path: &CStr, what: impl Fn() -> i64) {
    title(words);
    read_long_ago(path);
    does(path, &what);
    does(path, &what);
}
fn read(file: u64, len: u64, from: u64) -> i64 {
    let mut bytes = [0u8; 8];
    call(PREAD64, [file, bytes.as_mut_ptr() as u64, len, from])
}
fn list(folder: u64) -> i64 {
    let mut names = [0u64; 64];
    let len = size_of_val(&names) as u64;
    // How long a listing is hangs on the kind of the folder, so only this is said.
    call(GETDENTS64, [folder, names.as_mut_ptr() as u64, len]).min(1)
}
fn target() -> i64 {
    let mut bytes = [0u8; 8];
    let (at, len) = (bytes.as_mut_ptr() as u64, bytes.len() as u64);
    call(READLINKAT, [AT_FDCWD, LINK.as_ptr() as u64, at, len])
}
fn write(path: &CStr, byte: &[u8]) {
    let file = must(open(path, O_RDWR));
    must(call(WRITE, [file, byte.as_ptr() as u64, byte.len() as u64]));
    must(call(CLOSE, [file]));
}
fn map(file: u64, kind: u64) -> u64 {
    must(call(MMAP, [0, P, ONLY_READ, kind, file, 0]))
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            begin();
            reads();
            maps();
            folders_and_links();
            what_makes_it_old();
            by_hand()
        }
        b"root" => of_the_image(),
        _ => no_such_part(),
    }
}

fn begin() {
    let base = c"/dev/shm/last_read";
    must(call(MKDIRAT, [AT_FDCWD, base.as_ptr() as u64, 0o755]));
    must(call(CHDIR, [base.as_ptr() as u64]));
    must(call(MKDIRAT, [AT_FDCWD, FOLDER.as_ptr() as u64, 0o755]));
    must(call(
        SYMLINKAT,
        [FILE.as_ptr() as u64, AT_FDCWD, LINK.as_ptr() as u64],
    ));
    for path in [FILE, EMPTY, c"folder/one"] {
        must(opens(open(path, O_CREAT | O_EXCL | O_RDWR)));
    }
    write(FILE, b"four");
}

fn reads() {
    let file = must(open(FILE, 0));
    let empty = must(open(EMPTY, 0));
    twice(b"a read of one byte:", FILE, || read(file, 1, 0));
    twice(b"of no bytes:", FILE, || read(file, 0, 0));
    twice(b"at the end:", FILE, || read(file, 1, 4));
    twice(b"far behind the end:", FILE, || read(file, 1, 1 << 30));
    twice(b"in an empty file:", EMPTY, || read(empty, 1, 0));
    twice(b"into memory that isn't there:", FILE, || {
        call(PREAD64, [file, NOWHERE, 1, 0])
    });
    let quiet = must(open(FILE, O_NOATIME));
    twice(b"with O_NOATIME:", FILE, || read(quiet, 1, 0));
    twice(b"an open and a close:", FILE, || opens(open(FILE, 0)));
    for file in [file, empty, quiet] {
        must(call(CLOSE, [file]));
    }
}

fn maps() {
    let file = must(open(FILE, 0));
    let maps = |kind| call(MUNMAP, [map(file, kind), P]);
    twice(b"a mapping:", FILE, || maps(SHARED));
    twice(b"one for this program alone:", FILE, || maps(PRIVATE));
    let place = map(file, SHARED);
    twice(b"a look into one that is there:", FILE, || {
        // SAFETY: a mapping of ours, and its file has that byte.
        unsafe { (place as *const u8).read_volatile() }.into()
    });
    must(call(MUNMAP, [place, P]));
    must(call(CLOSE, [file]));
}

fn folders_and_links() {
    let folder = must(open(FOLDER, O_DIRECTORY));
    title(b"a listing, and then one at its end:");
    read_long_ago(FOLDER);
    does(FOLDER, || list(folder));
    does(FOLDER, || list(folder));
    title(b"only one at its end:");
    read_long_ago(FOLDER);
    does(FOLDER, || list(folder));
    must(call(LSEEK, [folder, 0, 0]));
    title(b"a listing without room for a name:");
    read_long_ago(FOLDER);
    does(FOLDER, || {
        let mut names = [0u64; 1];
        call(GETDENTS64, [folder, names.as_mut_ptr() as u64, 8])
    });
    must(call(CLOSE, [folder]));
    twice(b"a walk through a folder:", FOLDER, || {
        opens(open(c"folder/one", 0))
    });

    twice(b"readlink:", LINK, target);
    twice(b"a walk through the link:", LINK, || opens(open(LINK, 0)));
    title(b"what that does to its file:");
    read_long_ago(FILE);
    does(FILE, || opens(open(LINK, 0)));
    twice(b"stat of the link itself:", LINK, || {
        at(LINK);
        0
    });
}

/// It was read a moment ago, so the next read would move nothing. Then something happens to it.
fn after(words: &[u8], change: impl Fn()) {
    title(words);
    read_long_ago(FILE);
    let file = must(open(FILE, 0));
    must(read(file, 1, 0));
    a_moment();
    change();
    a_moment();
    does(FILE, || read(file, 1, 0));
    does(FILE, || read(file, 1, 0));
    must(call(CLOSE, [file]));
}
fn what_makes_it_old() {
    after(b"a read after a read:", || ());
    after(b"after a write:", || write(FILE, b"f"));
    after(b"after a write of nothing:", || write(FILE, b""));
    after(b"after a new length:", || {
        let file = must(open(FILE, O_RDWR));
        must(call(FTRUNCATE, [file, 5]));
        must(call(CLOSE, [file]));
    });
    after(b"after a new mode:", || {
        must(call(FCHMODAT, [AT_FDCWD, FILE.as_ptr() as u64, 0o600]));
    });
    after(b"after a second name:", || {
        let (from, to) = (FILE.as_ptr() as u64, c"second".as_ptr() as u64);
        must(call(LINKAT, [AT_FDCWD, from, AT_FDCWD, to, 0]));
    });
}

/// 2096, and a second later.
const FAR: i64 = 4_000_000_000;
fn by_hand() {
    let file = must(open(FILE, 0));
    for (words, times) in [
        (
            &b"its last read is in the future, and its last write isn't:"[..],
            [FAR, 0, 2_000, 0],
        ),
        (b"both are at the same moment there:", [FAR, 0, FAR, 0]),
        (b"the read is one nanosecond later:", [FAR, 1, FAR, 0]),
        (b"the read is one nanosecond earlier:", [FAR, 0, FAR, 1]),
    ] {
        title(words);
        set(FILE, times);
        does(FILE, || read(file, 1, 0));
        does(FILE, || read(file, 1, 0));
    }
    title(b"only the last write is set by hand, to the future:");
    set(FILE, [FAR + 1, 0, 2_000, 0]);
    does(FILE, || read(file, 1, 0));
    set(FILE, [0, UTIME_OMIT, FAR + 2, 0]);
    does(FILE, || read(file, 1, 0));
    must(call(CLOSE, [file]));
}

/// A read must never make a copy of an image's file, so nobody notes there when it was read. Once it has been written to, it has a copy.
fn of_the_image() {
    let file = must(open(FROM_THE_IMAGE, 0));
    let one = || read(file, 1, 0);
    title(b"a file of the image:");
    does(FROM_THE_IMAGE, one);
    does(FROM_THE_IMAGE, one);
    title(b"somebody writes to it:");
    does(FROM_THE_IMAGE, || {
        write(FROM_THE_IMAGE, b"r");
        0
    });
    title(b"whoever had it open before:");
    does(FROM_THE_IMAGE, one);
    does(FROM_THE_IMAGE, one);
    title(b"whoever opens it now:");
    let file = must(open(FROM_THE_IMAGE, 0));
    let one = || read(file, 1, 0);
    does(FROM_THE_IMAGE, one);
    does(FROM_THE_IMAGE, one);
    title(b"after one more write:");
    write(FROM_THE_IMAGE, b"r");
    a_moment();
    does(FROM_THE_IMAGE, one);
    does(FROM_THE_IMAGE, one);
}
