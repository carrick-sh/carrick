#![no_std]
#![no_main]

//! path_resolution(7) and open(2): every mistake that a path can have, and which of two comes first. Then links, dots and slashes, each
//! flag of `openat`, and the folder where a process is.
//!
//! The pages don't say in which order the mistakes are looked for, nor what a path means that goes on behind a file. Real Linux has
//! answered that.
//!
//! `paths all` tries every path of two to four parts from nine names. `paths older` asks the calls that arm64 doesn't have, and the ones
//! that stand for them there.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

/// The longest path, with its zero at the end: limits.h(0p), `PATH_MAX`.
const PATH_MAX: usize = 4096;
/// No file has this number.
const MISSING: u64 = 99;
const RLIMIT_NOFILE: u64 = 7;
const O_APPEND: u64 = 0o2000;
/// The kernel sets it by itself on a machine with 64 bits.
const O_LARGEFILE: u64 = number(0o100000, 0o400000);
const O_CLOEXEC: u64 = 0o2000000;
const O_ASYNC: u64 = 0o20000;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
/// fcntl(2)
const FCNTL: u64 = number(72, 25);
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
/// poll(2)
const PPOLL: u64 = number(271, 73);
const POLLIN: u64 = 1;
const POLLOUT: u64 = 4;
const POLLRDNORM: u64 = 0x40;
const POLLWRNORM: u64 = 0x100;

static mut MEMORY: Memory<{ 2 * PAGE }> = Memory([0; 2 * PAGE]);
/// There is a hole behind it.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
/// `before`, then so many times `part`, and then `behind`.
fn long(before: &[u8], part: &[u8], count: usize, behind: &[u8]) -> &'static CStr {
    let memory = memory();
    let mut len = 0;
    let mut add = |bytes: &[u8]| {
        memory[len..][..bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    };
    add(before);
    for _ in 0..count {
        add(part)
    }
    add(behind);
    add(b"\0");
    match CStr::from_bytes_until_nul(memory) {
        Ok(path) => path,
        Err(_) => exit(98),
    }
}
/// How the path can be opened: 1, or the error.
fn ask(words: &[u8], path: &CStr) {
    say(words, opens(open(path, 0)));
}
/// The answer for a path with 21 to 40 links. Linux opens it, but now and then it says ELOOP all the same: about once in 10,000 times,
/// also if nobody changes anything there. So this asks again, and says what the path is otherwise. With 20 links Linux never did that,
/// and with 41 it always says ELOOP.
fn at_last(mut answer: impl FnMut() -> i64) -> i64 {
    const ELOOP: i64 = -40;
    let other = (0..100).map(|_| answer()).find(|answer| *answer != ELOOP);
    other.unwrap_or(ELOOP)
}
fn ask_until_it_opens(words: &[u8], path: &CStr) {
    say(words, at_last(|| opens(open(path, 0))))
}
/// What is there: which file it is, and of which kind. Without following a link at its end.
fn stat(path: &CStr, flags: u64) -> Result<Stat, i64> {
    Stat::of(AT_FDCWD, path, flags)
}

fn mistakes() {
    title(b"one mistake");
    for (words, path) in [
        (&b"  a file "[..], c"/greeting"),
        (b"  no path at all ", c""),
        (b"  no such file ", c"/there is nothing"),
        (b"  no such folder ", c"/there is/nothing"),
        (b"  a file is no folder ", c"/greeting/x"),
        (b"  not even for itself ", c"/greeting/."),
        (b"  nor for its folder ", c"/greeting/.."),
        (b"  a file, and a slash ", c"/greeting/"),
        (b"  a folder, and a slash ", c"/same/"),
        (b"  many slashes ", c"///same////one"),
        (b"  dots ", c"/./same/./deeper/../one"),
        (
            b"  no such folder, and back again ",
            c"/there is/../greeting",
        ),
        (b"  three dots are a name ", c"/names/..."),
        (b"  nobody may read it, and this is root ", c"/private"),
        (
            b"  nobody may enter it, and this is root ",
            c"/tree/folder/folder/to_folder/file",
        ),
        (b"  a name that is no text ", c"/names/\xff\xfe"),
        (b"  capital letters are others ", c"/Greeting"),
    ] {
        ask(words, path);
    }
    title(b"long ones");
    ask(b"  a name of 255 bytes ", long(b"/names/", b"x", 255, b""));
    ask(b"  one that isn't there ", long(b"/names/", b"n", 255, b""));
    ask(b"  a name of 256 bytes ", long(b"/names/", b"x", 256, b""));
    ask(
        b"    behind a folder that isn't there ",
        long(b"/there is/", b"x", 256, b""),
    );
    ask(b"    behind a file ", long(b"/greeting/", b"x", 256, b""));
    ask(b"    in the middle ", long(b"/names/", b"x", 256, b"/x"));
    let name = b"greeting";
    ask(
        b"  a path of 4095 bytes ",
        long(b"", b"/", PATH_MAX - 1 - name.len(), name),
    );
    ask(
        b"  a path of 4096 bytes ",
        long(b"", b"/", PATH_MAX - name.len(), name),
    );
    ask(
        b"    and no such folder ",
        long(b"/there is", b"/", PATH_MAX, b""),
    );
}
fn links() {
    title(b"a link");
    for (words, path) in [
        (&b"  to a file "[..], c"/links/file"),
        (b"  and a slash ", c"/links/file/"),
        (
            b"  that ends with a slash itself ",
            c"/links/file_with_a_slash",
        ),
        (b"  to a folder ", c"/links/folder/one"),
        (
            b"  that ends with a slash itself ",
            c"/links/folder_with_a_slash/one",
        ),
        (
            b"  to a folder, and back: that one's parent ",
            c"/links/folder/../greeting",
        ),
        (b"  and not the link's own ", c"/links/folder/../file"),
        (b"  to nothing ", c"/links/nothing"),
        (b"  to nothing, further on ", c"/links/nothing_further"),
        (b"  to itself ", c"/links/itself"),
        (b"  in a circle ", c"/links/round"),
        (b"  in a circle, and on ", c"/links/round/x"),
        (b"  to where it is ", c"/links/here/here/here/file"),
        (b"  to the folder above ", c"/links/up/greeting"),
        (b"  from the root ", c"/links/from_the_root"),
        (b"  with 4093 bytes ", c"/links/long"),
        (b"  20 links ", c"/links/chain/20"),
        (b"  41 links ", c"/links/chain/41"),
        (b"  20 links to a folder ", c"/links/steps/20/one"),
        (b"  41 links to a folder ", c"/links/steps/41/one"),
        (b"  20 and 21 ", c"/links/steps/20/../links/chain/21"),
    ] {
        ask(words, path);
    }
    for (words, path) in [
        (&b"  40 links "[..], c"/links/chain/40"),
        (b"  40 links to a folder ", c"/links/steps/40/one"),
        (b"  20 and 20 ", c"/links/steps/20/../links/chain/20"),
    ] {
        ask_until_it_opens(words, path);
    }
    ask_until_it_opens(
        b"  one link 39 times, and another ",
        long(b"/links", b"/here", 39, b"/file"),
    );
    ask(
        b"  one link 40 times, and another ",
        long(b"/links", b"/here", 40, b"/file"),
    );
    title(b"a link itself: its kind, or the error");
    for (words, path) in [
        (&b"  to a file "[..], c"/links/file"),
        (b"  to a file, and a slash ", c"/links/file/"),
        (b"  to a folder ", c"/links/folder"),
        (b"  to a folder, and a slash ", c"/links/folder/"),
        (b"  to a folder, and a dot ", c"/links/folder/."),
        (b"  to nothing ", c"/links/nothing"),
        (b"  to nothing, and a slash ", c"/links/nothing/"),
        (b"  to itself ", c"/links/itself"),
        (b"  to itself, and a slash ", c"/links/itself/"),
        (b"  behind 20 others ", c"/links/steps/20/../links/file"),
    ] {
        say(words, itself(path));
    }
    say(
        b"  behind 40 others ",
        at_last(|| itself(c"/links/steps/40/../links/file")),
    );
}
/// Of which kind a path's last part is, without following it, or the error.
fn itself(path: &CStr) -> i64 {
    let kind = stat(path, AT_SYMLINK_NOFOLLOW).map(|stat| stat.kind());
    kind.unwrap_or_else(|error| error)
}
/// Where a relative path begins.
fn from_a_descriptor() {
    let folder = must(open(c"/same", 0));
    let file = must(open(c"/greeting", 0));
    let place = must(open(c"/same", O_PATH));
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let all = [
        (&b"  a folder "[..], folder),
        (b"  a folder, only as a path ", place),
        (b"  a file ", file),
        (b"  a pipe ", ends[0].into()),
        (b"  not open ", MISSING),
        (b"  -1 ", u64::MAX),
        (b"  the low half of its number counts ", folder | HIGH),
    ];
    for (words, path) in [
        (&b"from a descriptor: `one`"[..], c"one"),
        (b"from a descriptor: `..`", c".."),
        (b"from a descriptor: an empty path", c""),
        (b"from a descriptor: a path from the root", c"/greeting"),
    ] {
        title(words);
        for (words, from) in all {
            say(words, opens(open_from(from, path, 0)));
        }
    }
    title(b"two mistakes: the descriptor isn't open");
    let too_long = long(b"", b"x", 256, b"");
    say(b"  a name of 256 bytes ", open_from(MISSING, too_long, 0));
    let too_long = long(b"x", b"/", PATH_MAX - 1, b"");
    say(b"  a path of 4096 bytes ", open_from(MISSING, too_long, 0));
    for each in [folder, file, place, ends[0].into(), ends[1].into()] {
        must(call(CLOSE, [each]));
    }
}
/// Which of two mistakes is looked for first: the flags, whether there is a number left for the file, or the way to it. And the flags or
/// the path's text.
fn order() {
    title(b"no number is left for a file");
    let next = must(open(c"/greeting", 0));
    must(call(CLOSE, [next]));
    let mut before = [0u64; 2];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_NOFILE, 0, before.as_mut_ptr() as u64],
    ));
    let limit = [next, before[1]];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0],
    ));
    ask(b"  a file ", c"/greeting");
    ask(b"  no such file ", c"/there is nothing");
    // Nobody asks about an empty path, one of 4096 bytes or no text here: 6.12 looks at the text first, and 7.0 at the number.
    ask(b"  a name of 256 bytes ", long(b"/", b"x", 256, b""));
    say(b"  from no descriptor ", open_from(MISSING, c"x", 0));
    say(
        b"  flags that contradict each other ",
        open(c"/greeting", O_CREAT | O_DIRECTORY),
    );
    must(call(
        PRLIMIT64,
        [0, RLIMIT_NOFILE, before.as_ptr() as u64, 0],
    ));
    title(b"flags that contradict each other");
    say(b"  a folder ", open(c"/same", O_CREAT | O_DIRECTORY));
    say(
        b"  no such file ",
        open(c"/there is nothing", O_CREAT | O_DIRECTORY),
    );
    say(b"  an empty path ", open(c"", O_CREAT | O_DIRECTORY));
    say(
        b"  no text ",
        call(OPENAT, [AT_FDCWD, NOWHERE, O_CREAT | O_DIRECTORY, 0]),
    );
    say(
        b"  from no descriptor ",
        open_from(MISSING, c"x", O_CREAT | O_DIRECTORY),
    );
    title(b"no text");
    say(b"  no address ", call(OPENAT, [AT_FDCWD, 0, 0, 0]));
    say(
        b"  the kernel's memory ",
        call(OPENAT, [AT_FDCWD, KERNELS, 0, 0]),
    );
    say(
        b"  and from no descriptor ",
        call(OPENAT, [MISSING, NOWHERE, 0, 0]),
    );
    let memory = memory();
    let end = memory.as_ptr_range().end as u64;
    let path = b"/greeting\0";
    let at = memory.len() - path.len();
    memory[at..].copy_from_slice(path);
    let from = end - path.len() as u64;
    say(
        b"  its zero is right before a hole ",
        opens(call(OPENAT, [AT_FDCWD, from, 0, 0])),
    );
    memory[at + path.len() - 1] = b'x';
    say(
        b"  there is no zero before the hole ",
        call(OPENAT, [AT_FDCWD, from, 0, 0]),
    );
}
fn flags() {
    for (words, path) in [
        (&b"each flag alone, for a file"[..], c"/greeting"),
        (b"each flag alone, for a folder", c"/same"),
        (b"each flag alone, for a link to a file", c"/links/file"),
        (b"each flag alone, for a link to a folder", c"/links/folder"),
        (
            b"each flag alone, and nothing is there",
            c"/there is nothing",
        ),
    ] {
        title(words);
        for (words, flag) in [
            (&b"  O_WRONLY "[..], O_WRONLY),
            (b"  O_RDWR ", O_RDWR),
            (b"  O_CREAT ", O_CREAT),
            (b"  O_EXCL ", O_EXCL),
            (b"  O_NOCTTY ", 0o400),
            (b"  O_TRUNC ", O_TRUNC),
            (b"  O_APPEND ", O_APPEND),
            (b"  O_NONBLOCK ", 0o4000),
            (b"  O_DSYNC ", 0o10000),
            (b"  O_ASYNC ", O_ASYNC),
            (b"  O_LARGEFILE ", O_LARGEFILE),
            (b"  O_DIRECTORY ", O_DIRECTORY),
            (b"  O_NOFOLLOW ", O_NOFOLLOW),
            (b"  O_NOATIME ", 0o1000000),
            (b"  O_CLOEXEC ", O_CLOEXEC),
            (b"  O_SYNC ", 0o4010000),
            (b"  O_PATH ", O_PATH),
            (b"  O_TMPFILE ", O_TMPFILE),
            (b"  half of O_TMPFILE ", 0o20000000),
            (b"  a bit that nobody knows ", 1 << 30),
            (b"  another one ", 1 << 25),
            (b"  one in the upper half ", HIGH),
        ] {
            say(words, opens(open(path, flag)));
        }
    }
    title(b"two flags");
    for (words, path, flags) in [
        (
            &b"  a link to a folder, O_NOFOLLOW and O_DIRECTORY "[..],
            c"/links/folder",
            O_NOFOLLOW | O_DIRECTORY,
        ),
        (
            b"  and a slash ",
            c"/links/folder/",
            O_NOFOLLOW | O_DIRECTORY,
        ),
        (
            b"  a link to a folder and a slash, O_NOFOLLOW ",
            c"/links/folder/",
            O_NOFOLLOW,
        ),
        (
            b"  a link to a file and a slash, O_NOFOLLOW ",
            c"/links/file/",
            O_NOFOLLOW,
        ),
        (
            b"  a link, O_NOFOLLOW and O_PATH ",
            c"/links/file",
            O_NOFOLLOW | O_PATH,
        ),
        (
            b"  and O_DIRECTORY ",
            c"/links/file",
            O_NOFOLLOW | O_PATH | O_DIRECTORY,
        ),
        (
            b"  a link to nothing, O_NOFOLLOW and O_PATH ",
            c"/links/nothing",
            O_NOFOLLOW | O_PATH,
        ),
        (
            b"  a file, O_PATH and O_WRONLY ",
            c"/greeting",
            O_PATH | O_WRONLY,
        ),
        (
            b"  a file, O_PATH and O_CREAT and O_DIRECTORY ",
            c"/greeting",
            O_PATH | O_CREAT | O_DIRECTORY,
        ),
        (
            b"  a file, O_PATH and a bit that nobody knows ",
            c"/greeting",
            O_PATH | 1 << 30,
        ),
    ] {
        say(words, opens(open(path, flags)));
    }
}
/// Nothing here can be made, because the root is read-only. So this is about which mistake it is.
fn make() {
    for (words, flags) in [
        (&b"O_CREAT"[..], O_CREAT),
        (b"O_CREAT and O_EXCL", O_CREAT | O_EXCL),
        (b"O_CREAT and O_NOFOLLOW", O_CREAT | O_NOFOLLOW),
    ] {
        title(words);
        for (words, path) in [
            (&b"  the root "[..], c"/"),
            (b"  a dot ", c"."),
            (b"  two dots ", c".."),
            (b"  a folder, and a dot ", c"/same/."),
            (b"  a folder, and two dots ", c"/same/.."),
            (b"  a folder ", c"/same"),
            (b"  a folder, and a slash ", c"/same/"),
            (b"  a file, and a slash ", c"/greeting/"),
            (b"  a file, and a dot ", c"/greeting/."),
            (b"  a link to a file, and a slash ", c"/links/file/"),
            (b"  a link to a folder, and a slash ", c"/links/folder/"),
            (b"  a link to nothing, and a slash ", c"/links/nothing/"),
            (b"  a link to itself, and a slash ", c"/links/itself/"),
            (
                b"  a link to a file that ends with a slash itself ",
                c"/links/file_with_a_slash",
            ),
            (b"  one to a folder ", c"/links/folder_with_a_slash"),
            (b"  nothing, and a dot ", c"/there is nothing/."),
        ] {
            say(words, opens(open(path, flags)));
        }
        say(
            b"  the first of 41 links, and a slash ",
            opens(open(c"/links/chain/41/", flags)),
        );
        say(
            b"  a name of 256 bytes, and a slash ",
            opens(open(long(b"/names/", b"x", 256, b"/"), flags)),
        );
    }
    title(b"O_TMPFILE with mode 3, which is neither reading nor writing");
    for (words, path) in [
        (&b"  a file "[..], c"/greeting"),
        (b"  a folder ", c"/same"),
        (b"  a link to a folder ", c"/links/folder"),
        (b"  a link to itself ", c"/links/itself"),
        (b"  nothing ", c"/there is nothing"),
    ] {
        say(words, opens(open(path, O_TMPFILE | 3)));
    }
}
/// The flags that a descriptor still has: 1 for `O_PATH`, 2 for `O_DIRECTORY`, 4 for `O_NOFOLLOW`, 8 for `O_LARGEFILE`, 16 for `O_CLOEXEC`,
/// 32 for `O_APPEND`, 64 for `O_WRONLY`, 128 for `O_ASYNC`, and 256 if there is any other.
fn still_has(which: u64) -> i64 {
    let mut flags = must(call(FCNTL, [which, F_GETFL]));
    let mut has = 0;
    for (at, flag) in [
        O_PATH,
        O_DIRECTORY,
        O_NOFOLLOW,
        O_LARGEFILE,
        O_CLOEXEC,
        O_APPEND,
        O_WRONLY,
        O_ASYNC,
    ]
    .into_iter()
    .enumerate()
    {
        has |= i64::from(flags & flag != 0) << at;
        flags &= !flag;
    }
    has | i64::from(flags != 0) << 8
}
fn what_a_descriptor_remembers() {
    title(b"the flags that a descriptor still has");
    for (words, path, flags) in [
        (&b"  a file "[..], c"/greeting", 0),
        (b"  a file, O_NOFOLLOW ", c"/greeting", O_NOFOLLOW),
        (b"  a file, O_APPEND ", c"/greeting", O_APPEND),
        (b"  a file, O_CLOEXEC ", c"/greeting", O_CLOEXEC),
        (b"  a file, O_ASYNC ", c"/greeting", O_ASYNC),
        (b"  a folder ", c"/same", 0),
        (b"  a folder, O_DIRECTORY ", c"/same", O_DIRECTORY),
        (b"  a file, O_PATH ", c"/greeting", O_PATH),
        (
            b"  a file, O_PATH and O_WRONLY and O_APPEND ",
            c"/greeting",
            O_PATH | O_WRONLY | O_APPEND,
        ),
        (
            b"  a file, O_PATH and O_CLOEXEC ",
            c"/greeting",
            O_PATH | O_CLOEXEC,
        ),
        (
            b"  a folder, O_PATH and O_DIRECTORY ",
            c"/same",
            O_PATH | O_DIRECTORY,
        ),
        (
            b"  a link, O_PATH and O_NOFOLLOW ",
            c"/links/file",
            O_PATH | O_NOFOLLOW,
        ),
    ] {
        let which = must(open(path, flags));
        say(words, still_has(which));
        // `F_GETFL` never shows `O_CLOEXEC`.
        say(b"    F_GETFD ", call(FCNTL, [which, F_GETFD]));
        must(call(CLOSE, [which]));
    }
    title(b"`fcntl` on O_PATH");
    let which = must(open(c"/greeting", O_PATH));
    say(b"  F_GETFD ", call(FCNTL, [which, F_GETFD]));
    say(b"  F_SETFD ", call(FCNTL, [which, F_SETFD, 1]));
    say(b"  and now F_GETFD ", call(FCNTL, [which, F_GETFD]));
    say(b"  F_SETFL ", call(FCNTL, [which, F_SETFL, O_APPEND]));
    let twin = call(FCNTL, [which, F_DUPFD, 0]);
    say(b"  F_DUPFD ", opens(twin));
    say(b"  a command that nobody knows ", call(FCNTL, [which, 99]));
    must(call(CLOSE, [which]));
    title(b"`poll`: what there is of reading and writing");
    for (words, path, flags) in [
        (&b"  a file "[..], c"/greeting", 0),
        (b"  a folder ", c"/same", 0),
        (b"  a file, O_PATH ", c"/greeting", O_PATH),
    ] {
        let which = must(open(path, flags));
        // poll(2), `struct pollfd`, from the lowest bit on: the descriptor, then what we ask for, and then what there is.
        let ask = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;
        let mut asked = which | ask << 32;
        let at_once = [0u64; 2];
        let place = &raw mut asked as u64;
        must(call(PPOLL, [place, 1, at_once.as_ptr() as u64, 0, 0]));
        // SAFETY: it's this function's own, and the kernel is done with it.
        let asked = unsafe { (&raw const asked).read_volatile() };
        say(words, (asked >> 48) as i64);
        must(call(CLOSE, [which]));
    }
}
fn only_a_path() {
    title(b"what one can do with O_PATH");
    let file = must(open(c"/greeting", O_PATH));
    let folder = must(open(c"/same", O_PATH));
    let link = must(open(c"/links/file", O_PATH | O_NOFOLLOW));
    let mut bytes = [0u8; 16];
    let place = bytes.as_mut_ptr() as u64;
    for (words, which) in [
        (&b"  a file"[..], file),
        (b"  a folder", folder),
        (b"  a link", link),
    ] {
        title(words);
        say(b"    read ", call(READ, [which, place, 16]));
        say(b"    pread64 ", call(PREAD64, [which, place, 16, 0]));
        say(b"    write ", call(WRITE, [which, place, 16]));
        say(b"    lseek ", call(LSEEK, [which, 0, 0]));
        say(b"    mmap ", call(MMAP, [0, 4096, 1, 2, which, 0]));
        say(b"    getdents64 ", call(GETDENTS64, [which, place, 16]));
        say(
            b"    its kind ",
            Stat::opened(which)
                .map(|stat| stat.kind())
                .unwrap_or_else(|error| error),
        );
        say(b"    dup ", opens(call(DUP, [which])));
        say(b"    a path from it ", opens(open_from(which, c"one", 0)));
        say(
            b"    readlink of it ",
            call(READLINKAT, [which, c"".as_ptr() as u64, place, 16]),
        );
        say(b"    close ", call(CLOSE, [which]));
    }
}
fn where_it_is() {
    title(b"the folder where a process is");
    let place = memory().as_mut_ptr() as u64;
    let size = memory().len() as u64;
    let getcwd = |at, size| call(GETCWD, [at, size]);
    for (words, path) in [
        (&b"  the root: `getcwd` answers "[..], c"/"),
        (b"  a folder ", c"/same/deeper"),
        (b"  and up again ", c".."),
        (
            b"  through a link: what it leads to ",
            c"/links/folder/deeper",
        ),
        (b"  above the root ", c"../../../.."),
        (
            b"  a folder that nobody may enter, and this is root ",
            c"/tree/folder/folder",
        ),
    ] {
        must(call(CHDIR, [path.as_ptr() as u64]));
        say(words, getcwd(place, size));
    }
    must(call(
        CHDIR,
        [long(b"/names/", b"y", 255, b"").as_ptr() as u64],
    ));
    say(b"  a name of 255 bytes ", getcwd(place, size));
    must(call(CHDIR, [c"/tree/folder/folder".as_ptr() as u64]));
    title(b"  the one before is called");
    let len = must(getcwd(place, size)) as usize;
    title(&memory()[..len - 1]);
    say(
        b"  with room for it and its zero ",
        getcwd(place, len as u64),
    );
    say(b"  one byte less ", getcwd(place, len as u64 - 1));
    say(b"  no room ", getcwd(place, 0));
    say(b"  no place ", getcwd(NOWHERE, size));
    say(b"  no place and no room ", getcwd(NOWHERE, 0));
    say(
        b"  right before a hole ",
        getcwd(place + size - len as u64, size),
    );
    say(
        b"  a byte too near ",
        getcwd(place + size - len as u64 + 1, size),
    );
    memory().fill(OLD);
    must(getcwd(place, size));
    say(b"  bytes that it has written ", changed(memory()));
    title(b"what `chdir` refuses");
    for (words, path) in [
        (&b"  no path "[..], c""),
        (b"  no such folder ", c"/there is nothing"),
        (b"  a file ", c"/greeting"),
        (b"  a link to a file ", c"/links/file"),
        (b"  a link to itself ", c"/links/itself"),
    ] {
        say(words, call(CHDIR, [path.as_ptr() as u64]));
    }
    say(b"  no text ", call(CHDIR, [NOWHERE]));
    say(
        b"  it is still where it was ",
        is(getcwd(place, size), len as u64),
    );
    title(b"a child begins where its parent is, and goes its own way");
    must(call(CHDIR, [c"/same".as_ptr() as u64]));
    let child = fork();
    if child == 0 {
        say(b"  the child ", getcwd(place, size));
        must(call(CHDIR, [c"/".as_ptr() as u64]));
        exit(0)
    }
    ended(child, 0);
    say(b"  the parent afterwards ", getcwd(place, size));
    must(call(CHDIR, [c"/".as_ptr() as u64]));
}

/// Every path from these.
const NAMES: [&[u8]; 9] = [
    b"file",
    b"folder",
    b"to_file",
    b"to_folder",
    b"to_nothing",
    b"to_itself",
    b"to_root",
    b".",
    b"..",
];
/// Everything that such a path can lead to.
const PLACES: [&CStr; 15] = [
    c"/",
    c"/tree",
    c"/tree/file",
    c"/tree/to_file",
    c"/tree/to_folder",
    c"/tree/to_nothing",
    c"/tree/to_itself",
    c"/tree/to_root",
    c"/tree/folder",
    c"/tree/folder/file",
    c"/tree/folder/to_file",
    c"/tree/folder/to_folder",
    c"/tree/folder/to_nothing",
    c"/tree/folder/to_root",
    c"/tree/folder/folder",
];
/// For each first and second name it says two numbers. They stand for where all the paths lead that begin so: once with a link at the
/// end followed, and once not. If one of them differs, one of its 91 paths leads elsewhere, or one of them with a slash at its end.
fn all() {
    let mut places = [0u64; PLACES.len()];
    for (place, path) in places.iter_mut().zip(PLACES) {
        *place = match stat(path, AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat.inode,
            Err(error) => {
                say(b"a place that isn't there ", error);
                exit(1)
            }
        }
    }
    let place = |path: &CStr, flags| match stat(path, flags) {
        Ok(stat) => places
            .iter()
            .position(|place| *place == stat.inode)
            .map_or(100, |at| at as i64),
        Err(error) => error,
    };
    for first in NAMES {
        for second in NAMES {
            // FNV-1a, http://www.isthe.com/chongo/tech/comp/fnv, over the low byte of each answer.
            let mut sums = [0xcbf2_9ce4_8422_2325u64; 2];
            let mut add = |parts: &[&[u8]], slash: bool| {
                let mut path = [0; 64];
                path[..5].copy_from_slice(b"/tree");
                let mut len = 5;
                for part in parts {
                    path[len] = b'/';
                    path[len + 1..][..part.len()].copy_from_slice(part);
                    len += 1 + part.len();
                }
                if slash {
                    path[len] = b'/';
                }
                let Ok(path) = CStr::from_bytes_until_nul(&path) else {
                    exit(98)
                };
                for (sum, flags) in sums.iter_mut().zip([0, AT_SYMLINK_NOFOLLOW]) {
                    *sum =
                        (*sum ^ (place(path, flags) & 0xff) as u64).wrapping_mul(0x100_0000_01b3);
                }
            };
            for slash in [false, true] {
                add(&[first, second], slash);
                for third in NAMES {
                    add(&[first, second, third], slash);
                    for fourth in NAMES {
                        add(&[first, second, third, fourth], slash)
                    }
                }
            }
            let mut words = [b' '; 24];
            words[..first.len()].copy_from_slice(first);
            words[first.len()] = b'/';
            words[first.len() + 1..][..second.len()].copy_from_slice(second);
            title(&words[..first.len() + 1 + second.len()]);
            // The upper half would do as well.
            say(b"  followed ", (sums[0] >> 1) as i64);
            say(b"  itself ", (sums[1] >> 1) as i64);
        }
    }
}

/// On x86-64 `open`, `access`, `readlink`, `stat` and `lstat`, and on arm64 the calls that do the same.
fn older() {
    let x86 = cfg!(target_arch = "x86_64");
    let mut memory = [0u64; 32];
    let place = memory.as_mut_ptr() as u64;
    for (words, path) in [
        (&b"a file"[..], c"/greeting".as_ptr() as u64),
        (b"a folder", c"/same".as_ptr() as u64),
        (b"a link", c"/links/file".as_ptr() as u64),
        (b"a link to nothing", c"/links/nothing".as_ptr() as u64),
        (b"a link to itself", c"/links/itself".as_ptr() as u64),
        (b"nothing", c"/there is nothing".as_ptr() as u64),
        (b"behind a file", c"/greeting/x".as_ptr() as u64),
        (b"an empty path", c"".as_ptr() as u64),
        (b"no text", NOWHERE),
    ] {
        title(words);
        let old = |n: u64, args: [u64; 3], new: u64, more: [u64; 4]| {
            if x86 { call(n, args) } else { call(new, more) }
        };
        let folder = AT_FDCWD;
        say(
            b"  open ",
            opens(old(2, [path, 0, 0], OPENAT, [folder, path, 0, 0])),
        );
        say(
            b"  open, to write ",
            opens(old(2, [path, 1, 0], OPENAT, [folder, path, 1, 0])),
        );
        say(
            b"  access: is it there? ",
            old(21, [path, 0, 0], FACCESSAT, [folder, path, 0, 0]),
        );
        say(
            b"  access: may one run it? ",
            old(21, [path, 1, 0], FACCESSAT, [folder, path, 1, 0]),
        );
        say(
            b"  access: a wrong mode ",
            old(21, [path, 8, 0], FACCESSAT, [folder, path, 8, 0]),
        );
        say(
            b"  readlink ",
            old(89, [path, place, 99], READLINKAT, [folder, path, place, 99]),
        );
        say(
            b"  readlink, no room ",
            old(89, [path, place, 0], READLINKAT, [folder, path, place, 0]),
        );
        say(
            b"  stat ",
            old(4, [path, place, 0], NEWFSTATAT, [folder, path, place, 0]),
        );
        say(
            b"  lstat ",
            old(
                6,
                [path, place, 0],
                NEWFSTATAT,
                [folder, path, place, AT_SYMLINK_NOFOLLOW],
            ),
        );
        say(
            b"  stat, and no place ",
            old(
                4,
                [path, NOWHERE, 0],
                NEWFSTATAT,
                [folder, path, NOWHERE, 0],
            ),
        );
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            mistakes();
            links();
            from_a_descriptor();
            order();
            flags();
            make();
            what_a_descriptor_remembers();
            only_a_path();
            where_it_is();
        }
        b"all" => all(),
        b"older" => older(),
        _ => no_such_part(),
    }
}
