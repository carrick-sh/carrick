#![no_std]
#![no_main]

//! A mount from which no program may run (mount(2), `MS_NOEXEC`): what execve(2), access(2), mmap(2) and mprotect(2) say of a file there. From `/a` none
//! may, and from `/b` they may. `/dev/shm` and `/proc` are as Docker makes them.
//!
//! **What the pages don't say:** what access(2) answers there, and which mistake comes first where there are two.
//!
//! The files are empty. So one that may run is no program (ENOEXEC), and nobody has to write to it.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const MKNODAT: u64 = number(259, 33);
const FCHMODAT: u64 = number(268, 53);
const EXECVE: u64 = number(59, 221);
const FACCESSAT2: u64 = 439;
const READS: u64 = 1;
const WRITES: u64 = 2;
const RUNS: u64 = 4;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
/// mknod(2): a pipe with a name.
const A_PIPE: u64 = 0o010000;
/// For access(2), and these three are in another order there.
const TO_READ: u64 = 4;
const TO_WRITE: u64 = 2;
const TO_RUN: u64 = 1;

fn runs(path: &CStr) -> i64 {
    let args = [path.as_ptr() as u64, 0];
    let nothing = [0u64];
    call(
        EXECVE,
        [args[0], args.as_ptr() as u64, nothing.as_ptr() as u64],
    )
}
fn may(path: &CStr, how: u64) -> i64 {
    call(FACCESSAT, [AT_FDCWD, path.as_ptr() as u64, how])
}
/// The same for a file that is open.
fn may_opened(path: &CStr, how: u64) -> i64 {
    let file = must(open(path, O_PATH));
    let nothing = c"".as_ptr() as u64;
    let answer = call(FACCESSAT2, [file, nothing, how, AT_EMPTY_PATH]);
    must(call(CLOSE, [file]));
    answer
}
/// A file with this mode, whatever the mask of this process is.
fn new_file(path: &CStr, mode: u64) {
    opens(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(call(FCHMODAT, [AT_FDCWD, path.as_ptr() as u64, mode]));
}
/// 1 if it can be mapped so.
fn maps(path: &CStr, flags: u64, rights: u64, kind: u64, offset: u64) -> i64 {
    let file = must(open(path, flags));
    let answer = call(MMAP, [0, PAGE as u64, rights, kind, file, offset]);
    must(call(CLOSE, [file]));
    if answer < 0 {
        return answer;
    }
    must(call(MUNMAP, [answer as u64, PAGE as u64]));
    1
}
/// What mprotect(2) says to this right for a mapping that only reads.
fn gets(path: &CStr, kind: u64, rights: u64) -> i64 {
    let file = must(open(path, 0));
    let at = must(call(MMAP, [0, PAGE as u64, READS, kind, file, 0]));
    must(call(CLOSE, [file]));
    let answer = call(MPROTECT, [at, PAGE as u64, rights]);
    must(call(MUNMAP, [at, PAGE as u64]));
    answer
}

struct Names {
    title: &'static [u8],
    /// Everybody may run it, as far as its mode goes.
    runs: &'static CStr,
    /// And nobody may run this one.
    never: &'static CStr,
    folder: &'static CStr,
    /// A pipe with a name.
    pipe: &'static CStr,
}
const PLACES: [Names; 3] = [
    Names {
        title: b"where no program may run:",
        runs: c"/a/runs",
        never: c"/a/never",
        folder: c"/a/folder",
        pipe: c"/a/pipe",
    },
    Names {
        title: b"where programs may run:",
        runs: c"/b/runs",
        never: c"/b/never",
        folder: c"/b/folder",
        pipe: c"/b/pipe",
    },
    Names {
        title: b"/dev/shm:",
        runs: c"/dev/shm/runs",
        never: c"/dev/shm/never",
        folder: c"/dev/shm/folder",
        pipe: c"/dev/shm/pipe",
    },
];
fn asks(names: &Names) {
    let Names {
        runs: program,
        never,
        folder,
        pipe,
        ..
    } = *names;
    title(names.title);
    new_file(program, 0o755);
    new_file(never, 0o644);
    must(call(MKDIRAT, [AT_FDCWD, folder.as_ptr() as u64, 0o755]));

    say(b"  execve of a file with the right to run ", runs(program));
    say(b"  execve of one without ", runs(never));
    say(b"  execve of a folder ", runs(folder));

    say(b"  access, to run it ", may(program, TO_RUN));
    say(
        b"  access, to read it and run it ",
        may(program, TO_READ | TO_RUN),
    );
    say(
        b"  access, to read and write it ",
        may(program, TO_READ | TO_WRITE),
    );
    say(
        b"  access, to run one without the right ",
        may(never, TO_RUN),
    );
    say(b"  access, to go into a folder ", may(folder, TO_RUN));
    say(
        b"  access, to run it, by its descriptor ",
        may_opened(program, TO_RUN),
    );

    say(b"  mmap to read ", maps(program, 0, READS, PRIVATE, 0));
    say(
        b"  mmap to run, private ",
        maps(program, 0, READS | RUNS, PRIVATE, 0),
    );
    say(
        b"  mmap to run, shared ",
        maps(program, 0, READS | RUNS, SHARED, 0),
    );
    say(
        b"  mmap to run a file without the right ",
        maps(never, 0, RUNS, PRIVATE, 0),
    );
    say(
        b"  mmap to run what is only open to write ",
        maps(program, O_WRONLY, RUNS, PRIVATE, 0),
    );
    say(
        b"  mmap to write and run what is only open to read ",
        maps(program, 0, WRITES | RUNS, SHARED, 0),
    );
    say(
        b"  mmap to run, from inside of a page ",
        maps(program, 0, RUNS, PRIVATE, 1),
    );
    say(
        b"  mmap to run, neither private nor shared ",
        maps(program, 0, RUNS, 0, 0),
    );
    say(
        b"  mmap of a folder to read ",
        maps(folder, O_DIRECTORY, READS, PRIVATE, 0),
    );
    say(
        b"  mmap of a folder to run ",
        maps(folder, O_DIRECTORY, RUNS, PRIVATE, 0),
    );
    must(call(
        MKNODAT,
        [AT_FDCWD, pipe.as_ptr() as u64, A_PIPE | 0o755, 0],
    ));
    // Whoever has both ends opens it without waiting, and nor does anybody else as long as it's open.
    let both = must(open(pipe, O_RDWR));
    say(
        b"  mmap of a pipe with a name to read ",
        maps(pipe, O_RDWR, READS, PRIVATE, 0),
    );
    say(
        b"  mmap of a pipe with a name to run ",
        maps(pipe, O_RDWR, RUNS, PRIVATE, 0),
    );
    say(
        b"  mmap to run what is only open to write, a pipe with a name ",
        maps(pipe, O_WRONLY, RUNS, PRIVATE, 0),
    );
    must(call(CLOSE, [both]));

    say(
        b"  mprotect to run, private ",
        gets(program, PRIVATE, READS | RUNS),
    );
    say(
        b"  mprotect to run, shared ",
        gets(program, SHARED, READS | RUNS),
    );
    say(
        b"  mprotect to write, private ",
        gets(program, PRIVATE, READS | WRITES),
    );
}

pub fn main(_: Start) {
    PLACES.iter().for_each(asks);
    title(b"/proc:");
    let text = c"/proc/self/status";
    say(b"  execve of a text ", runs(text));
    say(b"  access, to run it ", may(text, TO_RUN));
    say(b"  mmap to read it ", maps(text, 0, READS, PRIVATE, 0));
    say(b"  mmap to run it ", maps(text, 0, RUNS, PRIVATE, 0))
}
