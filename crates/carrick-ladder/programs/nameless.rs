#![no_std]
#![no_main]

//! Files that no folder has: open(2) with `O_TMPFILE`, and memfd_create(2). `/a` is a tree in memory, and `/b` another one.
//!
//! **What the pages don't say:** which mistake comes first, what such a file is called in `/proc/self/fd`, that it gets its first name also if it was
//! made in a folder that has gone, and that it gets none any more once it has lost its last one.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FCNTL: u64 = number(72, 25);
const FTRUNCATE: u64 = number(77, 46);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const UTIMENSAT: u64 = number(280, 88);
const MEMFD_CREATE: u64 = number(319, 279);
const AT_REMOVEDIR: u64 = 0x200;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
const F_ADD_SEALS: u64 = 1033;
const F_GET_SEALS: u64 = 1034;
const CLOEXEC: u64 = 1;
const ALLOW_SEALING: u64 = 2;
const NOEXEC_SEAL: u64 = 8;
const EXEC: u64 = 16;

fn nameless(folder: &CStr, flags: u64) -> i64 {
    call(
        OPENAT,
        [AT_FDCWD, folder.as_ptr() as u64, O_TMPFILE | flags, 0o640],
    )
}
/// `/proc/self/fd/` and a number of two digits at most.
struct Path([u8; 20]);
impl Path {
    fn of(file: u64) -> Path {
        let mut path = [0; 20];
        path[..14].copy_from_slice(b"/proc/self/fd/");
        if file < 10 {
            path[14] = b'0' + file as u8
        } else {
            path[14] = b'0' + (file / 10) as u8;
            path[15] = b'0' + (file % 10) as u8
        }
        Path(path)
    }
    fn text(&self) -> &CStr {
        match CStr::from_bytes_until_nul(&self.0) {
            Ok(text) => text,
            Err(_) => stop(b"  this path has no end ", 0),
        }
    }
}
/// It gets this name.
fn named(file: u64, name: &CStr) -> i64 {
    let path = Path::of(file);
    let (from, to) = (path.text().as_ptr() as u64, name.as_ptr() as u64);
    call(LINKAT, [AT_FDCWD, from, AT_FDCWD, to, AT_SYMLINK_FOLLOW])
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0])
}
#[track_caller]
fn about(file: u64) -> Stat {
    match Stat::opened(file) {
        Ok(stat) => stat,
        Err(error) => stop(b"  fstat says ", error),
    }
}
#[track_caller]
fn describe(file: u64) {
    let stat = about(file);
    say(b"  its kind ", stat.kind());
    say(b"  who may do what ", (stat.mode & 0o7777).into());
    say(b"  its names ", stat.links as i64);
    say(b"  its size ", stat.size);
}
/// What `/proc/self/fd` calls it, without the digits: one of them is its number.
fn called(words: &[u8], file: u64) {
    let (path, mut to) = (Path::of(file), [0u8; 64]);
    let at = path.text().as_ptr() as u64;
    let len = must(call(READLINKAT, [AT_FDCWD, at, to.as_mut_ptr() as u64, 64]));
    let mut line = [0u8; 100];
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
fn write_to(file: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [file, bytes.as_ptr() as u64, bytes.len() as u64])
}

fn in_a_folder() {
    title(b"O_TMPFILE, and what else it needs:");
    for (words, folder, flags) in [
        (&b"  O_WRONLY "[..], c"/a", O_WRONLY),
        (b"  O_RDONLY ", c"/a", 0),
        (b"  O_RDWR and O_CREAT ", c"/a", O_RDWR | O_CREAT),
        (b"  O_RDWR and O_TRUNC ", c"/a", O_RDWR | O_TRUNC),
        (b"  in what is no folder ", c"/a/file", O_RDWR),
        (b"  in what isn't there ", c"/a/nothing", O_RDWR),
        (b"  in /proc ", c"/proc", O_RDWR),
        (b"  in /proc, to read ", c"/proc", 0),
    ] {
        say(words, opens(nameless(folder, flags)));
    }

    title(b"such a file:");
    let old = [1000i64, 0, 1000, 0];
    let root = c"/a".as_ptr() as u64;
    must(call(UTIMENSAT, [AT_FDCWD, root, old.as_ptr() as u64, 0]));
    let file = must(nameless(c"/a", O_RDWR));
    let folder = must(open(c"/a", O_DIRECTORY));
    say(
        b"  its folder's time is the old one ",
        (about(folder).written[0] == 1000).into(),
    );
    describe(file);
    called(b"  it's called ", file);
    say(b"  it takes bytes ", write_to(file, b"bytes"));

    title(b"its first name:");
    say(b"  in another tree ", named(file, c"/b/name"));
    say(b"  one that is taken ", named(file, c"/a/file"));
    say(b"  one that is free ", named(file, c"/a/name"));
    describe(file);
    called(b"  it's called ", file);
    say(
        b"  its folder's time is the old one ",
        (about(folder).written[0] == 1000).into(),
    );
    say(b"  a second name ", named(file, c"/a/second"));
    must(unlink(c"/a/name"));
    must(unlink(c"/a/second"));
    say(b"  both have gone, and it has ", about(file).links as i64);
    say(b"  a name once more ", named(file, c"/a/name"));

    title(b"with O_EXCL:");
    let file = must(nameless(c"/a", O_RDWR | O_EXCL));
    say(b"  a name ", named(file, c"/a/name"));
    say(
        b"  a name that is taken, and it may have none ",
        named(file, c"/a/file"),
    );

    title(b"in a folder that has gone:");
    must(call(MKDIRAT, [AT_FDCWD, c"/a/gone".as_ptr() as u64, 0o755]));
    let gone = must(open(c"/a/gone", O_DIRECTORY));
    let path = c"/a/gone".as_ptr() as u64;
    must(call(UNLINKAT, [AT_FDCWD, path, AT_REMOVEDIR]));
    say(
        b"  a file with a name ",
        opens(open_from(gone, c"name", O_CREAT | O_RDWR)),
    );
    let here = c".".as_ptr() as u64;
    let file = call(OPENAT, [gone, here, O_TMPFILE | O_RDWR, 0o600]);
    say(b"  one without ", is(file, file as u64));
    say(b"  that gets a name ", named(file as u64, c"/a/name"));
    must(unlink(c"/a/name"));
}

fn memfd(name: &CStr, flags: u64) -> i64 {
    call(MEMFD_CREATE, [name.as_ptr() as u64, flags])
}
fn in_no_folder() {
    title(b"memfd_create, what it takes:");
    let mut long = [b'x'; 251];
    long[249] = 0;
    say(
        b"  a name of 249 bytes ",
        opens(call(MEMFD_CREATE, [long.as_ptr() as u64, CLOEXEC])),
    );
    long[249] = b'x';
    long[250] = 0;
    say(
        b"  a name of 250 bytes ",
        opens(call(MEMFD_CREATE, [long.as_ptr() as u64, CLOEXEC])),
    );
    for (words, name, flags) in [
        (&b"  no name "[..], c"", 0),
        (b"  a name with a slash ", c"a/b", 0),
        (b"  a flag that nobody knows ", c"x", 0x8000),
        (b"  MFD_EXEC and MFD_NOEXEC_SEAL ", c"x", EXEC | NOEXEC_SEAL),
    ] {
        say(words, opens(memfd(name, flags)));
    }
    say(
        b"  a name that nobody can read ",
        call(MEMFD_CREATE, [NOWHERE, 0]),
    );
    say(
        b"  that, and a flag that nobody knows ",
        call(MEMFD_CREATE, [NOWHERE, 0x8000]),
    );

    title(b"such a file:");
    let file = must(memfd(c"hello", CLOEXEC));
    describe(file);
    called(b"  it's called ", file);
    say(
        b"  it closes at the next program ",
        call(FCNTL, [file, F_GETFD]),
    );
    let flags = must(call(FCNTL, [file, F_GETFL]));
    say(
        b"  it's open to read and to write ",
        (flags & 3 == 2).into(),
    );
    say(b"  its seals ", call(FCNTL, [file, F_GET_SEALS]));
    say(b"  another seal ", call(FCNTL, [file, F_ADD_SEALS, 2]));
    say(b"  it takes bytes ", write_to(file, b"bytes"));
    say(b"  it gets longer ", call(FTRUNCATE, [file, 5000]));
    say(b"  and is as long as that ", about(file).size);
    say(b"  a name in a tree ", named(file, c"/a/name"));
    say(
        b"  somebody else opens it ",
        opens(open(Path::of(file).text(), O_RDWR)),
    );

    title(b"a second one of that name:");
    let second = must(memfd(c"hello", ALLOW_SEALING));
    let (one, other) = (about(file), about(second));
    say(
        b"  on the same file system ",
        (one.device == other.device).into(),
    );
    say(b"  the same file ", (one.inode == other.inode).into());
    let tree = about(must(open(c"/a", O_DIRECTORY)));
    say(
        b"  that file system is /a's ",
        (one.device == tree.device).into(),
    );
    say(
        b"  it stays open at the next program ",
        call(FCNTL, [second, F_GETFD]),
    );
    say(b"  its seals ", call(FCNTL, [second, F_GET_SEALS]));

    for (words, flags) in [
        (&b"with MFD_EXEC:"[..], EXEC),
        (b"with MFD_NOEXEC_SEAL:", NOEXEC_SEAL),
    ] {
        title(words);
        let file = must(memfd(c"x", flags));
        describe(file);
        say(b"  its seals ", call(FCNTL, [file, F_GET_SEALS]));
    }
}

pub fn main(_: Start) {
    must(opens(open(c"/a/file", O_CREAT | O_RDWR)));
    in_a_folder();
    in_no_folder()
}
