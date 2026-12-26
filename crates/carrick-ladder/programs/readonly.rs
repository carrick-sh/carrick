#![no_std]
#![no_main]

//! What a root says on which nobody may write: open(2) and access(2), for root. Every flag that would write, alone and with others, and
//! which mistake comes first if there are two. The pages have EROFS among many, and don't say what it wins over.
//!
//! `readonly access` asks `faccessat` and `faccessat2`, and `readonly running` about a program that somebody runs.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FACCESSAT2: u64 = 439;
const O_APPEND: u64 = 0o2000;
/// Without `O_DIRECTORY` it means nothing.
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
/// No file has this number.
const MISSING: u64 = 99;

/// Each is something else for a call that wants to write.
const PATHS: [(&[u8], &CStr); 11] = [
    (b"a file", c"/greeting"),
    (b"a file that nobody may read", c"/private"),
    (b"a program", c"/first_file"),
    (b"a folder", c"/same"),
    (b"a link to a file", c"/links/file"),
    (b"a link to nothing", c"/links/nothing"),
    (b"a link to itself", c"/links/itself"),
    (b"nothing", c"/there is nothing"),
    (b"nothing, and a slash", c"/there is nothing/"),
    (
        b"nothing, in a folder that isn't there",
        c"/there is/nothing",
    ),
    (b"behind a file", c"/greeting/x"),
];

fn opening() {
    for (words, path) in PATHS {
        title(words);
        for (words, flags) in [
            (&b"  O_WRONLY "[..], O_WRONLY),
            (b"  O_RDWR ", O_RDWR),
            (b"  both, which is no mode ", O_WRONLY | O_RDWR),
            (b"  O_TRUNC ", O_TRUNC),
            (b"  O_WRONLY and O_APPEND ", O_WRONLY | O_APPEND),
            (b"  O_CREAT ", O_CREAT),
            (b"  O_CREAT and O_WRONLY ", O_CREAT | O_WRONLY),
            (
                b"  O_CREAT and O_WRONLY and O_TRUNC ",
                O_CREAT | O_WRONLY | O_TRUNC,
            ),
            (b"  O_CREAT and O_EXCL ", O_CREAT | O_EXCL),
            (
                b"  O_CREAT and O_EXCL and O_WRONLY ",
                O_CREAT | O_EXCL | O_WRONLY,
            ),
            (b"  O_CREAT and O_NOFOLLOW ", O_CREAT | O_NOFOLLOW),
            (b"  O_WRONLY and O_NOFOLLOW ", O_WRONLY | O_NOFOLLOW),
            (b"  O_WRONLY and O_DIRECTORY ", O_WRONLY | O_DIRECTORY),
            (b"  O_TMPFILE and O_WRONLY ", O_TMPFILE | O_WRONLY),
            (
                b"  O_TMPFILE and O_RDWR and O_EXCL ",
                O_TMPFILE | O_RDWR | O_EXCL,
            ),
        ] {
            say(words, opens(open(path, flags)));
        }
    }
}
/// open(2) has ETXTBSY for a program that somebody runs. This one runs.
fn running() {
    title(b"a program that runs");
    for (words, flags) in [
        (&b"  O_WRONLY "[..], O_WRONLY),
        (b"  O_RDWR ", O_RDWR),
        (b"  O_TRUNC ", O_TRUNC),
        (b"  O_WRONLY and O_TRUNC ", O_WRONLY | O_TRUNC),
        (b"  O_CREAT and O_WRONLY ", O_CREAT | O_WRONLY),
    ] {
        say(words, opens(open(c"/readonly", flags)));
    }
}
/// A file that was opened with the mode that is none.
fn neither() {
    title(b"open with no mode at all");
    let file = must(open(c"/greeting", O_WRONLY | O_RDWR));
    let mut byte = 0u8;
    let place = &raw mut byte as u64;
    say(b"  read ", call(READ, [file, place, 1]));
    say(b"  write ", call(WRITE, [file, place, 1]));
    say(
        b"  a mapping to read ",
        call(MMAP, [0, 4096, 1, 2, file, 0]),
    );
    say(b"  lseek ", call(LSEEK, [file, 0, 2]));
    title(b"open only to read");
    let file = must(open(c"/greeting", 0));
    say(b"  write ", call(WRITE, [file, place, 1]));
    say(
        b"  a shared mapping to write ",
        call(MMAP, [0, 4096, 3, 1, file, 0]),
    );
}
fn access() {
    /// access(2)
    const R_OK: u64 = 4;
    const W_OK: u64 = 2;
    const X_OK: u64 = 1;
    const AT_EACCESS: u64 = 0x200;
    let ask = |path: &CStr, mode| call(FACCESSAT, [AT_FDCWD, path.as_ptr() as u64, mode]);
    let flags =
        |path: &CStr, mode, flags| call(FACCESSAT2, [AT_FDCWD, path.as_ptr() as u64, mode, flags]);
    for (words, path) in PATHS {
        title(words);
        for (words, mode) in [
            (&b"  is it there? "[..], 0),
            (b"  may one read it? ", R_OK),
            (b"  write? ", W_OK),
            (b"  run? ", X_OK),
            (b"  read and write? ", R_OK | W_OK),
            (b"  write and run? ", W_OK | X_OK),
            (b"  all three? ", R_OK | W_OK | X_OK),
            (b"  a mode that there isn't ", 8),
        ] {
            say(words, ask(path, mode));
        }
    }
    title(b"with flags");
    for (words, path, mode, more) in [
        (&b"  none "[..], c"/greeting", W_OK, 0),
        (b"  AT_EACCESS ", c"/greeting", W_OK, AT_EACCESS),
        (
            b"  a link itself: is it there? ",
            c"/links/nothing",
            0,
            AT_SYMLINK_NOFOLLOW,
        ),
        (
            b"  may one write it? ",
            c"/links/nothing",
            W_OK,
            AT_SYMLINK_NOFOLLOW,
        ),
        (b"  run it? ", c"/links/nothing", X_OK, AT_SYMLINK_NOFOLLOW),
        (b"  an empty path ", c"", 0, 0),
        (b"  and AT_EMPTY_PATH ", c"", 0, AT_EMPTY_PATH),
        (b"  a flag that nobody knows ", c"/greeting", 0, 1),
        (
            b"  that flag, and no such file ",
            c"/there is nothing",
            0,
            1,
        ),
        (
            b"  that flag, and a wrong mode ",
            c"/there is nothing",
            8,
            1,
        ),
        (
            b"  a wrong mode, and no such file ",
            c"/there is nothing",
            8,
            0,
        ),
    ] {
        say(words, flags(path, mode, more));
    }
    // access(2): it has three arguments. Whatever a program has left behind them doesn't count.
    let greeting = c"/greeting".as_ptr() as u64;
    say(
        b"`faccessat` with an unknown flag, for which it has no place ",
        call(FACCESSAT, [AT_FDCWD, greeting, 0, 1]),
    );
    let from = |folder, path: &CStr| call(FACCESSAT, [folder, path.as_ptr() as u64, 0]);
    title(b"from a descriptor");
    let folder = must(open(c"/same", 0));
    say(b"  a folder ", from(folder, c"one"));
    say(b"  not open ", from(MISSING, c"one"));
    say(
        b"  not open, and a path from the root ",
        from(MISSING, c"/greeting"),
    );
    say(b"  no text ", call(FACCESSAT, [AT_FDCWD, NOWHERE, 0]));
    say(
        b"  no text, and a wrong mode ",
        call(FACCESSAT, [AT_FDCWD, NOWHERE, 8]),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            opening();
            neither();
        }
        b"access" => access(),
        b"running" => running(),
        _ => no_such_part(),
    }
}
