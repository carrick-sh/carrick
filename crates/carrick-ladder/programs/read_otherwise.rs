#![no_std]
#![no_main]

//! Who else has read a file, if nobody calls `read`: inode(7), "atime".
//!
//! **What the pages leave open:** whether a program that is started counts as read, and its script and its shell, and whether `sendfile`,
//! `copy_file_range` and `splice` read a file like `read` does. And what a pipe with a name and a file of `memfd_create` say, which are on no mount that
//! anybody has chosen options for.
//!
//! `last_read` has what `read` and its relatives do. As there, each call is made twice, and all three times are looked at.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const SPLICE: u64 = number(275, 76);
const SENDFILE: u64 = number(40, 71);
const EXECVE: u64 = number(59, 221);
const CLOCK_GETTIME: u64 = number(228, 113);
const MKNODAT: u64 = number(259, 33);
const FCHMOD: u64 = number(91, 52);
const FCHMODAT: u64 = number(268, 53);
const UTIMENSAT: u64 = number(280, 88);
const MEMFD_CREATE: u64 = number(319, 279);
const COPY_FILE_RANGE: u64 = number(326, 285);
const NANOSLEEP: u64 = number(35, 101);
const CLOCK_REALTIME: u64 = 0;
const CLOCK_REALTIME_COARSE: u64 = 5;
const O_NONBLOCK: u64 = 0o4000;
const A_PIPE: u64 = 0o010644;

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
fn about(file: u64) -> Stat {
    match Stat::opened(file) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nobody knows about it: ", error),
    }
}
/// Which of its times another one is now: 1 for the last read, 2 for the last write and 4 for the last change, all added up.
fn moved(before: &Stat, now: &Stat) -> i64 {
    i64::from(before.read != now.read)
        + 2 * i64::from(before.written != now.written)
        + 4 * i64::from(before.changed != now.changed)
}
/// Its last read is long ago, and older than its last write.
#[track_caller]
fn read_long_ago(file: u64) {
    let times = [1_000i64, 0, 2_000, 0];
    must(call(UTIMENSAT, [file, 0, times.as_ptr() as u64, 0]));
    a_moment();
}
fn does(file: u64, what: impl Fn() -> i64) {
    let before = about(file);
    say(b"    it answers ", what());
    say(b"    and moves ", moved(&before, &about(file)));
    a_moment();
}
#[track_caller]
fn twice(words: &[u8], file: u64, what: impl Fn() -> i64) {
    title(words);
    read_long_ago(file);
    does(file, &what);
    does(file, &what);
}
fn closes(file: u64) {
    must(call(CLOSE, [file]));
}
fn write(file: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [file, bytes.as_ptr() as u64, bytes.len() as u64])
}
/// `does`, and its last read is long ago.
#[track_caller]
fn once(words: &[u8], file: u64, what: impl Fn() -> i64) {
    title(words);
    read_long_ago(file);
    does(file, what)
}
/// A new file that may run, with these bytes. It's closed again, or nobody could run it.
#[track_caller]
fn makes(path: &CStr, fill: impl FnOnce(u64)) {
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(call(FCHMOD, [file, 0o755]));
    fill(file);
    closes(file)
}
fn copies_itself(to: u64) {
    let from = must(open(c"/proc/self/exe", 0));
    let mut bytes = [0u8; 2048];
    loop {
        let len = must(call(READ, [from, bytes.as_mut_ptr() as u64, 2048])) as usize;
        if len == 0 {
            break;
        }
        if must(write(to, &bytes[..len])) != len as u64 {
            stop(b"  not all of it fits ", 0)
        }
    }
    closes(from)
}
/// It runs in a child and is over, and this is what it ends with, or 100 and the error if it doesn't start. So nobody has to guess when.
/// A script gets no argument: its shell gets the script's path as one.
fn runs(path: &CStr, argument: Option<&CStr>) -> i64 {
    let child = fork();
    if child == 0 {
        let path = path.as_ptr() as u64;
        let argument = argument.map_or(0, |it| it.as_ptr() as u64);
        let (args, nothing) = ([path, argument, 0], [0u64]);
        let error = call(
            EXECVE,
            [path, args.as_ptr() as u64, nothing.as_ptr() as u64],
        );
        exit(100 + error.unsigned_abs())
    }
    (end_of(child) >> 8).into()
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            programs();
            a_pipe()
        }
        b"calls" => calls(),
        b"memfd" => a_file_without_a_folder(),
        // A program that was started, and has nothing else to do.
        b"ends" | b"/a/script" => exit(7),
        _ => no_such_part(),
    }
}

fn programs() {
    makes(c"/a/program", copies_itself);
    makes(c"/a/script", |file| {
        must(write(file, b"#!/a/program\n"));
    });
    let [program, script] = [c"/a/program", c"/a/script"].map(|path| must(open(path, 0)));
    twice(b"a program that starts and ends:", program, || {
        runs(c"/a/program", Some(c"ends"))
    });
    twice(b"a script, which its shell runs:", script, || {
        runs(c"/a/script", None)
    });
    once(b"what that does to its shell:", program, || {
        runs(c"/a/script", None)
    });
    [program, script].into_iter().for_each(closes);

    makes(c"/a/nothing", |file| {
        must(write(file, b"no program"));
    });
    makes(c"/a/empty", |_| ());
    makes(c"/a/alone", |file| {
        must(write(file, b"#!/a/nobody\n"));
    });
    makes(c"/a/quiet", copies_itself);
    must(call(
        FCHMODAT,
        [AT_FDCWD, c"/a/quiet".as_ptr() as u64, 0o644],
    ));
    for (words, path) in [
        (&b"a file that is no program:"[..], c"/a/nothing"),
        (b"an empty one:", c"/a/empty"),
        (b"a script without its shell:", c"/a/alone"),
        (b"a program that nobody may run:", c"/a/quiet"),
    ] {
        let file = must(open(path, 0));
        once(words, file, || runs(path, None));
        closes(file)
    }
}

fn calls() {
    makes(c"/a/file", |file| {
        must(write(file, b"four"));
    });
    makes(c"/a/to", |_| ());
    let file = must(open(c"/a/file", 0));
    let to = must(open(c"/a/to", O_RDWR));
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [reader, writer] = ends.map(u64::from);
    let empties = |sent: i64| {
        let mut bytes = [0u8; 8];
        if sent > 0 {
            must(call(READ, [reader, bytes.as_mut_ptr() as u64, 8]));
        }
    };
    let from = |place: &mut u64| {
        *place = 0;
        place as *mut u64 as u64
    };
    twice(b"sendfile into a pipe:", file, || {
        let mut place = 0;
        let sent = call(SENDFILE, [writer, file, from(&mut place), 1]);
        empties(sent);
        sent
    });
    twice(b"sendfile of no bytes:", file, || {
        let mut place = 0;
        call(SENDFILE, [writer, file, from(&mut place), 0])
    });
    twice(b"splice into a pipe:", file, || {
        let mut place = 0;
        let sent = call(SPLICE, [file, from(&mut place), writer, 0, 1, 0]);
        empties(sent);
        sent
    });
    let copies = |len: u64| {
        let (mut one, mut other) = (0, 0);
        let places = [from(&mut one), from(&mut other)];
        call(COPY_FILE_RANGE, [file, places[0], to, places[1], len, 0])
    };
    twice(b"copy_file_range:", file, || copies(1));
    twice(b"copy_file_range of no bytes:", file, || copies(0));
    title(b"what that does to the file that gets them:");
    read_long_ago(to);
    does(to, || copies(1));
    [file, to, reader, writer].into_iter().for_each(closes)
}

fn a_pipe() {
    must(call(
        MKNODAT,
        [AT_FDCWD, c"/a/pipe".as_ptr() as u64, A_PIPE, 0],
    ));
    let pipe = must(open(c"/a/pipe", O_RDWR | O_NONBLOCK));
    let reads = |file, len| {
        let mut byte = 0u8;
        call(READ, [file, &raw mut byte as u64, len])
    };
    let writes = |bytes: &[u8]| write(pipe, bytes);
    once(b"a pipe with a name that is empty:", pipe, || {
        reads(pipe, 1)
    });
    once(b"no bytes go in:", pipe, || writes(b""));
    once(b"two bytes go in:", pipe, || writes(b"ab"));
    once(b"no bytes come out:", pipe, || reads(pipe, 0));
    twice(b"and two do:", pipe, || reads(pipe, 1));
    closes(pipe)
}
fn a_file_without_a_folder() {
    let file = must(call(MEMFD_CREATE, [c"name".as_ptr() as u64, 0]));
    must(write(file, b"four"));
    let first = || {
        let mut byte = 0u8;
        call(PREAD64, [file, &raw mut byte as u64, 1, 0])
    };
    twice(b"a file of memfd_create:", file, first);
    closes(file)
}
