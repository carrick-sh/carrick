#![no_std]
#![no_main]

//! `/proc/<pid>/fd`: a folder with a link for each descriptor of a process. `/a` is a tree in memory, and `/b` another one.
//!
//! **What proc(5) says:** each link is called by its number and leads to the open file, also if that has no name. A pipe is `pipe:[NUMBER]`, and a file
//! whose name has gone has ` (deleted)` behind it.
//!
//! **What it doesn't say:** whether the link knows a name that has changed, and which one if there are two. What its rights and its size are. Whether an
//! open through it may do more than the descriptor. What a number means that is written in another way. And what somebody hears who wants to change
//! something in that folder.
//!
//! Each part of it is a case: a name, a long name, a kind, a way through, the folder, and threads that don't have the same files. Numbers that nobody chooses are left out of every line.

mod shared;
mod shared_files;
mod shared_proc;
mod shared_signals;
use core::{
    ffi::CStr,
    sync::atomic::{AtomicU64, Ordering},
};
use shared::*;
use shared_files::*;
use shared_proc::*;
use shared_signals::*;

const SOCKETPAIR: u64 = number(53, 199);
const FCNTL: u64 = number(72, 25);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const TIMERFD_CREATE: u64 = number(283, 85);
const SIGNALFD4: u64 = number(289, 74);
const EVENTFD2: u64 = number(290, 19);
const EPOLL_CREATE1: u64 = number(291, 20);
const MEMFD_CREATE: u64 = number(319, 279);
const PIDFD_OPEN: u64 = 434;
const AT_REMOVEDIR: u64 = 0x200;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const O_NONBLOCK: u64 = 0o4000;
const F_GETFL: u64 = 3;
const F_DUPFD: u64 = 0;
/// How many numbers a program has from its beginning.
const FIRST: u64 = 3;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
fn unlink(path: &CStr) {
    must(call(UNLINKAT, [AT_FDCWD, at(path), 0]));
}
fn rename(from: &CStr, to: &CStr) {
    must(call(RENAMEAT2, [AT_FDCWD, at(from), AT_FDCWD, at(to), 0]));
}
fn make_folder(path: &CStr) {
    must(call(MKDIRAT, [AT_FDCWD, at(path), 0o755]));
}
#[track_caller]
fn new(path: &CStr) -> u64 {
    must(open(path, O_CREAT | O_EXCL | O_RDWR))
}
/// A path that ends with a number, and maybe with something behind it.
struct Path([u8; 64]);
impl Path {
    fn of(folder: &[u8], number: u64, behind: &[u8]) -> Path {
        let mut path = Path([0; 64]);
        let mut digits = [0; 20];
        let (mut number, mut first) = (number, digits.len());
        loop {
            first -= 1;
            digits[first] = b'0' + (number % 10) as u8;
            number /= 10;
            if number == 0 {
                break;
            }
        }
        let mut end = 0;
        for byte in [folder, &digits[first..], behind].into_iter().flatten() {
            path.0[end] = *byte;
            end += 1
        }
        path
    }
    fn text(&self) -> &CStr {
        match CStr::from_bytes_until_nul(&self.0) {
            Ok(text) => text,
            Err(_) => stop(b"  this path has no end ", 0),
        }
    }
}
/// Its link in this process.
fn link(file: u64) -> Path {
    Path::of(b"/proc/self/fd/", file, b"")
}
/// What the link says, without its digits, or why there's nothing.
fn says(words: &[u8], path: &CStr) {
    let mut to = [0u8; 80];
    let len = call(READLINKAT, [AT_FDCWD, at(path), to.as_mut_ptr() as u64, 80]);
    if len < 0 {
        return say(words, len);
    }
    let mut line = [0u8; 120];
    line[..words.len()].copy_from_slice(words);
    let mut end = words.len();
    for byte in &to[..len as usize] {
        if !byte.is_ascii_digit() {
            line[end] = *byte;
            end += 1
        }
    }
    title(&line[..end]);
}
fn called(words: &[u8], file: u64) {
    says(words, link(file).text())
}
#[track_caller]
fn about(answer: Result<Stat, i64>) -> Stat {
    match answer {
        Ok(stat) => stat,
        Err(error) => stop(b"  stat says ", error),
    }
}

fn names() {
    title(b"a file in memory is called:");
    let file = new(c"/a/one");
    called(b"  at first ", file);
    rename(c"/a/one", c"/a/other");
    called(b"  with another name ", file);
    make_folder(c"/a/folder");
    rename(c"/a/other", c"/a/folder/it");
    called(b"  in another folder ", file);
    rename(c"/a/folder", c"/a/moved");
    called(b"  which has another name now ", file);
    let second = [AT_FDCWD, at(c"/a/moved/it"), AT_FDCWD, at(c"/a/second"), 0];
    must(call(LINKAT, second));
    called(b"  with a second name ", file);
    let by_that = must(open(c"/a/second", O_RDWR));
    called(b"  opened by that one ", by_that);
    unlink(c"/a/moved/it");
    called(b"  the first name has gone ", file);
    called(b"  and the other one sees ", by_that);
    rename(c"/a/second", c"/a/third");
    called(b"  the second name changes ", by_that);
    called(b"  and the first one sees ", file);
    unlink(c"/a/third");
    called(b"  the last name has gone ", by_that);
    close(by_that);
    close(file);

    let file = new(c"/a/one");
    close(new(c"/a/over"));
    let covered = must(open(c"/a/over", 0));
    rename(c"/a/one", c"/a/over");
    called(b"  another file has taken its name ", covered);
    called(b"  and that one is called ", file);
    unlink(c"/a/over");
    close(new(c"/a/over"));
    called(b"  a new one has its name ", file);
    unlink(c"/a/over");
    close(file);
    close(covered);
    let odd = new(c"/a/odd (deleted)");
    called(b"  with an odd name ", odd);
    unlink(c"/a/odd (deleted)");
    close(odd);

    title(b"a folder is called:");
    let folder = must(open(c"/a/moved", O_DIRECTORY));
    called(b"  at first ", folder);
    rename(c"/a/moved", c"/a/gone");
    called(b"  with another name ", folder);
    let inside = new(c"/a/gone/inside");
    unlink(c"/a/gone/inside");
    must(call(UNLINKAT, [AT_FDCWD, at(c"/a/gone"), AT_REMOVEDIR]));
    called(b"  without one ", folder);
    called(b"  a file that was in there ", inside);
    close(inside);
    close(folder);
    for (words, path) in [
        (&b"  the root "[..], c"/"),
        (b"  where a tree is mounted ", c"/b"),
        (b"  by a longer way ", c"/a/../b/."),
        (b"  /proc/self ", c"/proc/self/task"),
    ] {
        let folder = must(open(path, O_DIRECTORY));
        called(words, folder);
        close(folder)
    }

    title(b"a file whose name has gone first, and then its folder changes:");
    make_folder(c"/a/folder");
    let file = new(c"/a/folder/it");
    unlink(c"/a/folder/it");
    rename(c"/a/folder", c"/a/later");
    called(b"  that has another name ", file);
    make_folder(c"/a/folder");
    called(b"  and a new one has the old name ", file);
    must(call(UNLINKAT, [AT_FDCWD, at(c"/a/later"), AT_REMOVEDIR]));
    called(b"  the first one has gone too ", file);
    must(call(UNLINKAT, [AT_FDCWD, at(c"/a/folder"), AT_REMOVEDIR]));
    close(file);

    title(b"a file that never had a name is called:");
    let file = must(open(c"/a", O_TMPFILE | O_RDWR));
    called(b"  at first ", file);
    let path = link(file);
    let first = [
        AT_FDCWD,
        at(path.text()),
        AT_FDCWD,
        at(c"/a/name"),
        AT_SYMLINK_FOLLOW,
    ];
    must(call(LINKAT, first));
    called(b"  with its first name ", file);
    rename(c"/a/name", c"/a/later");
    called(b"  with another one ", file);
    let by_name = must(open(c"/a/later", O_RDWR));
    called(b"  opened by its name ", by_name);
    unlink(c"/a/later");
    called(b"  without one again ", file);
    close(by_name);
    close(file);
}

/// A file so deep that its path doesn't fit in a page. Each folder has a name of 250 letters.
fn long() {
    const LETTERS: usize = 250;
    static NAME: Memory<PAGE> = Memory([b'n'; PAGE]);
    /// The same letter, so often.
    fn name(letters: usize) -> Memory<256> {
        let mut name = Memory([0; 256]);
        name.0[..letters].copy_from_slice(&NAME.0[..letters]);
        name
    }
    fn text(name: &Memory<256>) -> &CStr {
        match CStr::from_bytes_until_nul(&name.0) {
            Ok(text) => text,
            Err(_) => stop(b"  this name has no end ", 0),
        }
    }
    fn letters(words: &[u8], file: u64) {
        let mut to = Memory([0u8; 2 * PAGE]);
        let room = to.0.len() as u64;
        let args = [
            AT_FDCWD,
            at(link(file).text()),
            to.0.as_mut_ptr() as u64,
            room,
        ];
        say(words, call(READLINKAT, args))
    }
    title(b"how long the path may be that a link says:");
    must(call(CHDIR, [at(c"/a")]));
    for _ in 0..16 {
        let folder = name(LETTERS);
        make_folder(text(&folder));
        must(call(CHDIR, [at(text(&folder))]));
    }
    // `/a`, and sixteen folders with a stroke each.
    let above = 2 + 16 * (LETTERS + 1);
    say(b"  the folder's path has so many letters ", above as i64);
    for whole in [4084, 4085, 4086, 4094, 4095, 4096] {
        let own = name(whole - above - 1);
        let file = new(text(&own));
        say(b"  a file's has ", whole as i64);
        letters(b"    the link says so many ", file);
        say(b"    it opens ", opens(open(link(file).text(), O_RDWR)));
        unlink(text(&own));
        letters(b"    without a name ", file);
        say(b"    it opens ", opens(open(link(file).text(), O_RDWR)));
        close(file);
    }
}

fn kinds() {
    title(b"what is no file of a folder is called:");
    let mut ends = [0i32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
    let pipe = ends.map(|end| end as u64);
    called(b"  the reading end of a pipe ", pipe[0]);
    called(b"  the writing end ", pipe[1]);
    must(call(SOCKETPAIR, [1, 1, 0, ends.as_mut_ptr() as u64]));
    let pair = ends.map(|end| end as u64);
    called(b"  a socket ", pair[0]);
    let none = 0u64;
    let none = &raw const none as u64;
    let others = [
        (&b"  an eventfd "[..], call(EVENTFD2, [0, 0])),
        (b"  a timerfd ", call(TIMERFD_CREATE, [1, 0])),
        (b"  an epoll set ", call(EPOLL_CREATE1, [0])),
        (b"  a signalfd ", call(SIGNALFD4, [u64::MAX, none, 8, 0])),
        (b"  a pidfd ", call(PIDFD_OPEN, [must(call(GETPID, [])), 0])),
        (b"  a memfd ", call(MEMFD_CREATE, [at(c"its name"), 0])),
        (
            b"  a memfd without a name ",
            call(MEMFD_CREATE, [at(c""), 0]),
        ),
        (b"  /dev/null ", open(c"/dev/null", 0)),
    ];
    for (words, file) in others {
        called(words, must(file))
    }
    title(b"to open it again by its link:");
    for (words, file) in [
        (&b"  a pipe's writing end, to read "[..], pipe[1]),
        (b"  a socket ", pair[0]),
    ] {
        say(words, opens(open(link(file).text(), O_NONBLOCK)))
    }
    for (words, file) in others {
        say(words, opens(open(link(must(file)).text(), 0)))
    }
    title(b"the kind that stat says through the link:");
    for (words, file) in [(&b"  a pipe "[..], pipe[0]), (b"  a socket ", pair[0])] {
        say(
            words,
            about(Stat::of(AT_FDCWD, link(file).text(), 0)).kind(),
        )
    }
    say(
        b"  an eventfd ",
        about(Stat::of(AT_FDCWD, link(must(others[0].1)).text(), 0)).kind(),
    );
}

/// How a file is open, and what the link itself says of that.
fn rights() {
    title(b"the link itself, by how its file is open:");
    for (words, how) in [
        (&b"  to read "[..], 0),
        (b"  to write ", O_WRONLY),
        (b"  both ", O_RDWR),
        (b"  O_PATH ", O_PATH),
    ] {
        let file = must(open(c"/a/file", how));
        let itself = about(Stat::of(AT_FDCWD, link(file).text(), AT_SYMLINK_NOFOLLOW));
        say(words, (itself.mode & 0o7777).into());
        say(b"    its kind ", itself.kind());
        say(b"    its size ", itself.size);
        say(b"    its names ", itself.links as i64);
        close(file)
    }
}
fn through() {
    must(call(WRITE, [new(c"/a/file"), at(c"some bytes"), 10]));
    rights();
    title(b"through the link of a file that is open to read:");
    let file = must(open(c"/a/file", 0));
    let (path, it) = (link(file), about(Stat::opened(file)));
    let there = about(Stat::of(AT_FDCWD, path.text(), 0));
    say(
        b"  it's the same file ",
        ((there.device, there.inode) == (it.device, it.inode)).into(),
    );
    let mut to = [0u8; 4];
    must(call(READ, [file, to.as_mut_ptr() as u64, 4]));
    let again = must(open(path.text(), O_RDWR));
    title(b"  open to read and to write");
    say(b"  it begins at ", call(LSEEK, [again, 0, 1]));
    say(b"  a write there ", call(WRITE, [again, at(c"SOME"), 4]));
    close(again);
    for (words, how) in [
        (&b"  O_NOFOLLOW "[..], O_NOFOLLOW),
        (b"  O_CREAT ", O_CREAT),
        (b"  O_CREAT and O_EXCL ", O_CREAT | O_EXCL),
        (b"  O_DIRECTORY ", O_DIRECTORY),
        (b"  O_PATH ", O_PATH),
        (b"  O_TMPFILE ", O_TMPFILE | O_RDWR),
    ] {
        say(words, opens(open(path.text(), how)))
    }
    let itself = must(open(path.text(), O_PATH | O_NOFOLLOW));
    say(
        b"  O_PATH and O_NOFOLLOW give something of the kind ",
        about(Stat::opened(itself)).kind(),
    );
    close(itself);
    unlink(c"/a/file");
    say(
        b"  once its name has gone ",
        opens(open(path.text(), O_RDWR)),
    );
    say(
        b"  and O_TRUNC ",
        opens(open(path.text(), O_WRONLY | O_TRUNC)),
    );
    say(b"  its size then ", about(Stat::opened(file)).size);
    say(
        b"  a slash behind it ",
        opens(open(Path::of(b"/proc/self/fd/", file, b"/").text(), 0)),
    );
    close(file);
    say(b"  once the number is closed ", opens(open(path.text(), 0)));
    says(b"  and what it says ", path.text());

    title(b"through the link of what lies in a tree that is only for reading:");
    let program = must(open(c"/proc/self/exe", 0));
    say(b"  to read ", opens(open(link(program).text(), 0)));
    say(b"  to write ", opens(open(link(program).text(), O_RDWR)));
    close(program);

    title(b"through the link of a folder:");
    make_folder(c"/a/folder");
    close(new(c"/a/folder/file"));
    close(new(c"/a/beside"));
    let folder = must(open(c"/a/folder", O_PATH));
    for (words, behind) in [
        (&b"  a file in it "[..], &b"/file"[..]),
        (b"  what lies beside it ", b"/../beside"),
        (b"  what isn't there ", b"/none"),
    ] {
        let path = Path::of(b"/proc/self/fd/", folder, behind);
        say(words, opens(open(path.text(), 0)))
    }
    must(call(CHDIR, [at(link(folder).text())]));
    let here = must(open(c".", O_PATH));
    called(b"  somebody goes there, and is in ", here);
    must(call(CHDIR, [at(c"/")]));
    must(call(
        SYMLINKAT,
        [at(c"file"), AT_FDCWD, at(c"/a/folder/link")],
    ));
    let to_it = must(open(c"/a/folder/link", O_PATH | O_NOFOLLOW));
    called(b"  a link that is open itself ", to_it);
    say(b"  to open that one ", opens(open(link(to_it).text(), 0)));
}

/// Its entries, without the numbers that a program has from its beginning: how many, whether they come by their size, and the dots.
fn list(words: &[u8], path: &CStr) {
    let folder = must(open(path, O_DIRECTORY));
    // A thread has four pages for its stack.
    let mut bytes = [0u8; 1024];
    let (mut numbers, mut dots, mut before, mut in_order) = (0, 0, None, true);
    loop {
        let len = must(call(GETDENTS64, [folder, bytes.as_mut_ptr() as u64, 1024])) as usize;
        if len == 0 {
            break;
        }
        let mut from = 0;
        while from < len {
            let entry = &bytes[from..len];
            let long = u16::from_le_bytes([entry[16], entry[17]]) as usize;
            if entry[19] == b'.' {
                dots += 1
            } else {
                let digits = entry[19..].iter().take_while(|byte| **byte != 0);
                let number = digits.fold(0, |all, digit| all * 10 + u64::from(digit - b'0'));
                in_order &= before.is_none_or(|before| before < number);
                before = Some(number);
                numbers += i64::from(number >= FIRST);
                if entry[18] != 10 {
                    say(b"    one is of the kind ", entry[18].into())
                }
            }
            from += long
        }
    }
    say(words, numbers);
    say(b"    beside two dots ", (dots == 2).into());
    say(b"    the smallest first ", in_order.into());
    close(folder)
}
fn folder() {
    title(b"the folder itself:");
    let own = about(Stat::of(AT_FDCWD, c"/proc/self/fd", 0));
    say(b"  who may do what ", (own.mode & 0o7777).into());
    say(b"  its names ", own.links as i64);
    say(b"  its size ", own.size);
    list(
        b"  so many numbers, with that of the list ",
        c"/proc/self/fd",
    );
    let file = new(c"/a/file");
    must(call(FCNTL, [file, F_DUPFD, 200]));
    list(b"  with two more ", c"/proc/self/fd");
    say(
        b"  its size then ",
        about(Stat::of(AT_FDCWD, c"/proc/self/fd", 0)).size,
    );
    let task = must(call(GETTID, []));
    let of_the_thread = Path::of(b"/proc/self/task/", task, b"/fd");
    list(b"  a thread's ", of_the_thread.text());

    title(b"numbers that are written in another way:");
    for (words, path) in [
        (&b"  with a zero before it "[..], c"/proc/self/fd/01"),
        (b"  with a sign ", c"/proc/self/fd/+1"),
        (b"  below zero ", c"/proc/self/fd/-1"),
        (b"  a word ", c"/proc/self/fd/one"),
        (b"  too large ", c"/proc/self/fd/4294967297"),
        (b"  one that is closed ", c"/proc/self/fd/199"),
    ] {
        says(words, path)
    }
    title(b"who wants to change something there:");
    let path = link(file);
    let it = at(path.text());
    for (words, answer) in [
        (
            &b"  a new file "[..],
            opens(open(c"/proc/self/fd/new", O_CREAT | O_RDWR)),
        ),
        (
            b"  a new folder ",
            call(MKDIRAT, [AT_FDCWD, at(c"/proc/self/fd/new"), 0o755]),
        ),
        (b"  away with one ", call(UNLINKAT, [AT_FDCWD, it, 0])),
        (
            b"  another name for one ",
            call(
                RENAMEAT2,
                [AT_FDCWD, it, AT_FDCWD, at(c"/proc/self/fd/new"), 0],
            ),
        ),
        (
            b"  a second name for the link ",
            call(LINKAT, [AT_FDCWD, it, AT_FDCWD, at(c"/a/new"), 0]),
        ),
        (
            b"  and for what it leads to ",
            call(
                LINKAT,
                [AT_FDCWD, it, AT_FDCWD, at(c"/a/new"), AT_SYMLINK_FOLLOW],
            ),
        ),
        (
            b"  that in another tree ",
            call(
                LINKAT,
                [AT_FDCWD, it, AT_FDCWD, at(c"/b/new"), AT_SYMLINK_FOLLOW],
            ),
        ),
    ] {
        say(words, answer)
    }

    title(b"of a child:");
    let (begins, ends) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        let (begins, ends) = (begins.writer(), ends.reader());
        must(call(FCNTL, [file, F_DUPFD, 300]));
        begins.give(1);
        ends.wait();
        exit(0)
    }
    let (begins, ends) = (begins.reader(), ends.writer());
    begins.take();
    let its = Path::of(b"/proc/", child, b"/fd/300");
    says(b"  a number that only it has ", its.text());
    let through = must(open(its.text(), O_RDWR));
    say(
        b"  open to read and to write ",
        (call(FCNTL, [through, F_GETFL]) & 3).into(),
    );
    called(b"  which is called here ", through);
    ends.close();
    // It has ended, and nobody has waited for it yet.
    has_ended(child);
    says(b"  when it's over ", its.text());
    say(
        b"  the folder then ",
        opens(open(Path::of(b"/proc/", child, b"/fd").text(), O_DIRECTORY)),
    );
    ended(child, 0);
    says(b"  when somebody has waited ", its.text());
}

/// A number that only the first thread has in its table, and one that only the other has.
const FIRSTS: u64 = 250;
const OTHERS: u64 = 251;
/// The process, whose first thread has the same number, and the other thread.
static THREADS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
fn asks(process: u64, other: u64) {
    let task = |thread: u64, number: u64| {
        // `/proc/PROCESS/task/THREAD/fd/NUMBER`
        let before = Path::of(b"/proc/", process, b"/task/");
        let with = Path::of(before.text().to_bytes(), thread, b"/fd/");
        Path::of(with.text().to_bytes(), number, b"")
    };
    let whole = |number: u64| {
        let before = Path::of(b"/proc/", process, b"/fd/");
        Path::of(before.text().to_bytes(), number, b"")
    };
    says(b"  the process, the first one's ", whole(FIRSTS).text());
    says(b"  the process, the other's ", whole(OTHERS).text());
    says(
        b"  the first thread, its own ",
        task(process, FIRSTS).text(),
    );
    says(
        b"  the first thread, the other's ",
        task(process, OTHERS).text(),
    );
    says(
        b"  the other thread, the first one's ",
        task(other, FIRSTS).text(),
    );
    says(b"  the other thread, its own ", task(other, OTHERS).text());
    let folder = |words: &[u8], path: Path| {
        let answer = open(path.text(), O_DIRECTORY);
        say(words, opens(answer));
        if answer >= 0 {
            list(b"    it has ", path.text())
        }
    };
    folder(
        b"  the process's folder ",
        Path::of(b"/proc/", process, b"/fd"),
    );
    let before = Path::of(b"/proc/", process, b"/task/");
    let of = |thread| Path::of(before.text().to_bytes(), thread, b"/fd");
    folder(b"  the first thread's folder ", of(process));
    folder(b"  the other thread's folder ", of(other));
}
/// The thread that isn't the first. It gets its number only once everybody may ask.
extern "C" fn other(has_its_own: u64) {
    let own = must(call(GETTID, []));
    let process = THREADS[0].load(Ordering::SeqCst);
    if has_its_own == 1 {
        must(call(CLOSE, [FIRSTS]));
    }
    let file = must(open(c"/a/other", O_RDWR));
    must(call(FCNTL, [file, F_DUPFD, OTHERS]));
    close(file);
    title(b"  the other thread asks while the first one is there");
    asks(process, own);
    called(b"  /proc/self, the first one's ", FIRSTS);
    called(b"  /proc/self, its own ", OTHERS);
    THREADS[1].store(own, Ordering::SeqCst);
    // It's over with the first one's files before it is called a zombie.
    until(|| match state_of(process, process) {
        Ok(state) => state == b'Z',
        Err(why) => stop(b"  nobody can say what the first one does ", why),
    });
    title(b"  and once the first one has gone");
    asks(process, own);
    called(b"  /proc/self, its own ", OTHERS);
    exit(0)
}
fn threads() {
    close(new(c"/a/first"));
    close(new(c"/a/other"));
    for (words, has_its_own) in [
        (&b"two threads with the same table:"[..], 0),
        (b"the other thread has a table of its own:", 1),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            THREADS[0].store(must(call(GETPID, [])), Ordering::SeqCst);
            let file = must(open(c"/a/first", 0));
            must(call(FCNTL, [file, F_DUPFD, FIRSTS]));
            close(file);
            // Without `CLONE_FILES` it gets a copy of the table.
            let flags = if has_its_own == 1 {
                A_THREAD & !CLONE_FILES
            } else {
                A_THREAD
            };
            must(clone_does(flags, [0; 3], other, has_its_own));
            until(|| THREADS[1].load(Ordering::SeqCst) != 0);
            leave(0)
        }
        ended(child, 0);
    }
}

pub fn main(start: Start) {
    match start.part {
        b"" => names(),
        b"long" => long(),
        b"threads" => threads(),
        b"kinds" => kinds(),
        b"through" => through(),
        b"folder" => folder(),
        _ => no_such_part(),
    }
}
