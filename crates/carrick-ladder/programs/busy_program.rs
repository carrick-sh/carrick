#![no_std]
#![no_main]

//! ETXTBSY: who may not write to a program that runs, and what doesn't run while somebody may write to it. open(2), execve(2), truncate(2), and memfd_create(2).
//! Without an argument it asks in `/a`, a tree in memory from which programs may run, and about `/dev/shm`, from which none may. With `root` it asks in a
//! folder of the container's own root.
//!
//! **What the pages don't say:** only the program itself is busy. A script isn't, and its shell is. A second name of the file is as busy as the first. A
//! child that was only forked keeps it busy too, and a program that has ended doesn't, also before anybody has waited for it. access(2) says that one may
//! write to it all the same.
//!
//! The programs that it starts are itself, with one more word. They say through a pipe that they run, so nobody has to guess when.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const DUP3: u64 = number(292, 24);
const EXECVE: u64 = number(59, 221);
const KILL: u64 = number(62, 129);
const TRUNCATE: u64 = number(76, 45);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const FCHMODAT: u64 = number(268, 53);
const RENAMEAT2: u64 = number(316, 276);
const MEMFD_CREATE: u64 = number(319, 279);
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const READS: u64 = 1;
const READS_AND_WRITES: u64 = 3;
const RUNS: u64 = 4;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const P: u64 = PAGE as u64;

/// Where a program that runs finds the pipe to say so, and the one whose end is its own end.
const SAYS: u64 = 40;
const WAITS: u64 = 41;

/// The names that it uses, in one folder.
struct Names {
    folder: &'static CStr,
    program: &'static CStr,
    second: &'static CStr,
    new: &'static CStr,
    script: &'static CStr,
    /// What is in that.
    text: &'static [u8],
}
const IN_MEMORY: Names = Names {
    folder: c"/a",
    program: c"/a/program",
    second: c"/a/second",
    new: c"/a/new",
    script: c"/a/script",
    text: b"#!/a/program stays\n",
};
const IN_THE_ROOT: Names = Names {
    folder: c"/made",
    program: c"/made/program",
    second: c"/made/second",
    new: c"/made/new",
    script: c"/made/script",
    text: b"#!/made/program stays\n",
};

fn writes(path: &CStr) -> i64 {
    opens(open(path, O_WRONLY))
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0])
}
fn link(from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(LINKAT, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
fn rename(from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
fn may(path: &CStr, what: u64) -> i64 {
    call(FACCESSAT, [AT_FDCWD, path.as_ptr() as u64, what])
}
fn rights(path: &CStr, mode: u64) -> i64 {
    call(FCHMODAT, [AT_FDCWD, path.as_ptr() as u64, mode])
}
#[track_caller]
fn fill(file: u64, bytes: &[u8]) {
    let len = bytes.len() as u64;
    if must(call(WRITE, [file, bytes.as_ptr() as u64, len])) != len {
        stop(b"  not all of it fits ", 0)
    }
}
/// Itself goes into this file.
#[track_caller]
fn copy_to(file: u64) {
    let from = must(open(c"/proc/self/exe", 0));
    let mut bytes = [0u8; 2048];
    loop {
        let len = must(call(READ, [from, bytes.as_mut_ptr() as u64, 2048]));
        if len == 0 {
            break;
        }
        fill(file, &bytes[..len as usize])
    }
    must(call(CLOSE, [from]));
}
#[track_caller]
fn new_file(path: &CStr) -> u64 {
    // It has another mode, whatever the mask of this process is.
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(rights(path, 0o755));
    file
}
#[track_caller]
fn new_program(path: &CStr) {
    let file = new_file(path);
    copy_to(file);
    must(call(CLOSE, [file]));
}

/// A program that runs, or the error.
struct Running {
    child: u64,
    says: Reader,
    ends: Writer,
    /// What the kernel or the program said first.
    began: i64,
}
impl Running {
    #[track_caller]
    fn new(path: &CStr, words: &[&CStr]) -> Running {
        let (says, ends) = (Pipe::new(), Pipe::new());
        let child = fork();
        if child == 0 {
            must(call(DUP3, [says.writer().0, SAYS, 0]));
            must(call(DUP3, [ends.reader().0, WAITS, 0]));
            Writer(SAYS).give(runs(path, words));
            exit(0)
        }
        let (says, ends) = (says.reader(), ends.writer());
        let began = says.take();
        Running {
            child,
            says,
            ends,
            began,
        }
    }
    /// It's killed, and nobody has waited for it yet. It's over: wait(2) can say that without taking it away.
    #[track_caller]
    fn is_killed(&self) {
        must(call(KILL, [self.child, 9]));
        has_ended(self.child)
    }
    #[track_caller]
    fn goes(self) {
        must(call(KILL, [self.child, 9]));
        end_of(self.child);
        self.says.close();
        self.ends.close()
    }
}
/// It comes back only with an error.
fn runs(path: &CStr, words: &[&CStr]) -> i64 {
    let mut args = [0u64; 5];
    args[0] = path.as_ptr() as u64;
    for (place, word) in args[1..4].iter_mut().zip(words) {
        *place = word.as_ptr() as u64
    }
    let nothing = [0u64];
    call(
        EXECVE,
        [args[0], args.as_ptr() as u64, nothing.as_ptr() as u64],
    )
}
/// 1 if it runs, or the error.
#[track_caller]
fn starts(path: &CStr) -> i64 {
    let running = Running::new(path, &[c"stays"]);
    let began = running.began;
    running.goes();
    began
}
/// It runs until nobody can write into this pipe any more.
fn stays() -> ! {
    Writer(SAYS).give(1);
    Reader(WAITS).wait();
    exit(0)
}

/// While somebody may write to it, or only might have.
fn to_start(names: &Names) {
    let program = names.program;
    title(b"to start it:");
    let file = new_file(program);
    copy_to(file);
    say(b"  while it's open to write ", starts(program));
    let map = |file, rights, kind| must(call(MMAP, [0, P, rights, kind, file, 0]));
    let at = map(file, READS_AND_WRITES, SHARED);
    must(call(CLOSE, [file]));
    say(
        b"  while it's only mapped, to write, and that is shared ",
        starts(program),
    );
    must(call(MUNMAP, [at, P]));
    say(b"  after that ", starts(program));
    let file = must(open(program, 0));
    let at = map(file, READS_AND_WRITES, PRIVATE);
    say(
        b"  while it's open to read, and mapped for oneself ",
        starts(program),
    );
    must(call(MUNMAP, [at, P]));
    must(call(CLOSE, [file]));
}
fn while_it_runs(names: &Names) {
    let Names {
        program,
        second,
        new,
        ..
    } = *names;
    title(b"while it runs:");
    let running = Running::new(program, &[c"stays"]);
    say(b"  it runs ", running.began);
    for (words, flags) in [
        (&b"  O_WRONLY "[..], O_WRONLY),
        (b"  O_RDWR ", O_RDWR),
        (b"  O_RDONLY and O_TRUNC ", O_TRUNC),
        (b"  O_WRONLY and O_TRUNC ", O_WRONLY | O_TRUNC),
        (b"  O_WRONLY and O_CREAT ", O_WRONLY | O_CREAT),
        (
            b"  O_WRONLY and O_CREAT and O_EXCL ",
            O_WRONLY | O_CREAT | O_EXCL,
        ),
        (b"  O_WRONLY and O_DIRECTORY ", O_WRONLY | O_DIRECTORY),
        (b"  O_PATH and O_WRONLY ", O_PATH | O_WRONLY),
        (b"  O_RDONLY ", 0),
    ] {
        say(words, opens(open(program, flags)));
    }
    let path = program.as_ptr() as u64;
    say(b"  truncate ", call(TRUNCATE, [path, 0]));
    say(b"  access to write ", may(program, 2));
    say(b"  another mode ", rights(program, 0o755));
    say(b"  a second time at once ", starts(program));
    say(b"  a second name ", link(program, second));
    say(b"  to write by that ", writes(second));

    must(opens(new_file(new) as i64));
    say(b"  something else gets its name ", rename(new, program));
    say(b"  to write to that ", writes(program));
    say(b"  to write to the old one ", writes(second));
    say(b"  the old one loses its last name ", unlink(second));
    must(unlink(program));
    say(
        b"  to write to this program itself ",
        writes(c"/proc/self/exe"),
    );
    running.goes();
}
fn when_it_ends(names: &Names) {
    let (program, second) = (names.program, names.second);
    new_program(program);
    new_program(second);
    title(b"when it's over:");
    let running = Running::new(program, &[c"stays"]);
    say(b"  it runs ", writes(program));
    running.is_killed();
    say(b"  it was killed, and nobody has waited ", writes(program));
    running.goes();

    let running = Running::new(program, &[c"becomes", second, c"stays"]);
    say(
        b"  it has become another program: the old one ",
        writes(program),
    );
    say(b"  and the new one ", writes(second));
    running.goes();

    // The first one ends, and its child stays.
    let running = Running::new(program, &[c"forks"]);
    must(call(KILL, [running.child, 9]));
    has_ended(running.child);
    say(b"  only its forked child is left ", writes(program));
    running.ends.close();
    // At the end of the last one nobody is left who could say something.
    running.says.wait();
    running.says.close();
    end_of(running.child);
}
fn only_the_program(names: &Names) {
    let Names {
        program,
        script,
        new,
        ..
    } = *names;
    title(b"a script:");
    let file = new_file(script);
    fill(file, names.text);
    must(call(CLOSE, [file]));
    let running = Running::new(script, &[]);
    say(b"  it runs ", running.began);
    say(b"  to write to it ", writes(script));
    say(b"  to write to its shell ", writes(program));
    running.goes();

    title(b"what is no program:");
    let file = new_file(new);
    fill(file, b"nothing that runs");
    say(b"  to start it while it's open to write ", starts(new));
    must(call(CLOSE, [file]));
    say(b"  to start it ", starts(new));
    say(b"  to write to it then ", writes(new));
}

/// `/proc/self/fd/` and a number of one digit or two.
fn path_of(file: u64) -> [u8; 20] {
    let mut path = [0; 20];
    path[..14].copy_from_slice(b"/proc/self/fd/");
    if file < 10 {
        path[14] = b'0' + file as u8
    } else {
        path[14] = b'0' + (file / 10) as u8;
        path[15] = b'0' + (file % 10) as u8
    }
    path
}
fn starts_opened(file: u64) -> i64 {
    let path = path_of(file);
    match CStr::from_bytes_until_nul(&path) {
        Ok(path) => starts(path),
        Err(_) => stop(b"  this path has no end ", 0),
    }
}
fn again(file: u64, flags: u64) -> u64 {
    let path = path_of(file);
    must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, flags]))
}
/// A file without a name. Whoever made it may write to it.
fn without_a_name(words: &[u8], file: u64) {
    title(words);
    must(call(number(91, 52), [file, 0o755]));
    copy_to(file);
    say(b"  while whoever made it has it open ", starts_opened(file));
    let writer = again(file, O_RDWR);
    say(b"  while somebody else may write too ", starts_opened(file));
    must(call(CLOSE, [writer]));
    let reader = again(file, 0);
    must(call(CLOSE, [file]));
    say(
        b"  while somebody has it open to read ",
        starts_opened(reader),
    );
    must(call(CLOSE, [reader]));
}
fn where_none_may_run() {
    title(b"in /dev/shm, from which no program may run:");
    let path = c"/dev/shm/program";
    new_program(path);
    say(b"  access to run it ", may(path, 1));
    say(b"  access to run a folder there ", may(c"/dev/shm", 1));
    say(b"  to start it ", starts(path));
    let file = must(open(path, 0));
    let maps = |rights, kind| {
        let at = call(MMAP, [0, P, rights, kind, file, 0]);
        if at < 0 {
            return at;
        }
        must(call(MUNMAP, [at as u64, P]));
        1
    };
    say(b"  to map it to run ", maps(READS | RUNS, PRIVATE));
    say(b"  to map it to read ", maps(READS, PRIVATE));
    let at = must(call(MMAP, [0, P, READS, PRIVATE, file, 0]));
    say(b"  and then to run ", call(MPROTECT, [at, P, READS | RUNS]));
    must(unlink(path));
}

pub fn main(start: Start) {
    let mut words = start.arguments().skip(1);
    let names = match words.next().map(CStr::to_bytes) {
        None => IN_MEMORY,
        Some(b"root") => IN_THE_ROOT,
        Some(b"stays") => stays(),
        Some(b"becomes") => {
            let (Some(next), Some(word)) = (words.next(), words.next()) else {
                no_such_part()
            };
            Writer(SAYS).give(runs(next, &[word]));
            exit(1)
        }
        Some(b"forks") => {
            if fork() == 0 {
                stays()
            }
            // Until it's killed.
            Reader(WAITS).wait();
            exit(0)
        }
        Some(_) => no_such_part(),
    };
    if names.folder == IN_THE_ROOT.folder {
        must(call(
            MKDIRAT,
            [AT_FDCWD, names.folder.as_ptr() as u64, 0o755],
        ));
    }
    to_start(&names);
    while_it_runs(&names);
    when_it_ends(&names);
    only_the_program(&names);
    if names.folder == IN_MEMORY.folder {
        let file = must(call(MEMFD_CREATE, [c"x".as_ptr() as u64, 0]));
        without_a_name(b"a file of memfd_create:", file);
        where_none_may_run()
    }
    let folder = names.folder.as_ptr() as u64;
    let file = must(call(OPENAT, [AT_FDCWD, folder, O_TMPFILE | O_RDWR, 0o755]));
    without_a_name(b"a file of O_TMPFILE:", file);
}
