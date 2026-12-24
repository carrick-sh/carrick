#![no_std]
#![no_main]

//! fstatat(2), the call `newfstatat`: what a path leads to, or an open file. How a path begins decides where the search starts, and its
//! last argument has flags. The page doesn't say which of two mistakes wins, nor which flags are wrong. Real Linux has answered that.
//!
//! It asks about the folder `/`, about `/dev/null` and about the program's own file, because everybody has these. EACCES isn't here,
//! because it depends on who asks. Neither are symbolic links and ELOOP: they need a file system where this program can make one.

mod shared;
use shared::*;

/// The longest path, with its zero at the end: limits.h(0p), `PATH_MAX`.
const PATH_MAX: usize = 4096;
/// No file has this number.
const MISSING: u64 = 99;
const MINUS_ONE: u64 = u64::MAX;
/// The folder where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_EMPTY_PATH: u64 = 0x1000;
/// Linux has no such flag.
const WRONG: u64 = 1;

/// `struct stat`
#[repr(C)]
#[cfg(target_arch = "x86_64")]
struct Stat {
    device: u64,
    inode: u64,
    links: u64,
    mode: u32,
    user: u32,
    group: u32,
    _gap: u32,
    which: u64,
    size: i64,
    block: i64,
    blocks: i64,
    _read: [u64; 2],
    written: [u64; 2],
    changed: [u64; 2],
    _rest: [u64; 3],
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
struct Stat {
    device: u64,
    inode: u64,
    mode: u32,
    links: u32,
    user: u32,
    group: u32,
    which: u64,
    _gap: u64,
    size: i64,
    block: i32,
    _gap_2: i32,
    blocks: i64,
    _read: [u64; 2],
    written: [u64; 2],
    changed: [u64; 2],
    _rest: [u32; 2],
}
const LEN: usize = size_of::<Stat>();
impl Stat {
    /// What kind of file it is: inode(7), S_IFMT.
    fn kind(&self) -> i64 {
        (self.mode & 0o170000).into()
    }
    /// All but when somebody has read it last, because somebody may do that now.
    fn is(&self, other: &Stat) -> bool {
        self.device == other.device
            && self.inode == other.inode
            && self.links == other.links
            && self.mode == other.mode
            && (self.user, self.group) == (other.user, other.group)
            && self.which == other.which
            && self.size == other.size
            && (self.block, self.blocks) == (other.block, other.blocks)
            && self.written == other.written
            && self.changed == other.changed
    }
}
static mut MEMORY: Memory<{ 2 * PAGE }> = Memory([0; 2 * PAGE]);
/// It ends with a page, and behind that there is a hole.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}

/// Each path here ends with its zero.
fn ask(from: u64, path: &[u8], flags: u64) -> (i64, Stat) {
    // SAFETY: any bytes are numbers.
    let mut stat = unsafe { core::mem::transmute::<[u8; LEN], Stat>([OLD; LEN]) };
    let args = [from, path.as_ptr() as u64, &raw mut stat as u64, flags];
    (call(NEWFSTATAT, args), stat)
}
fn answer(from: u64, path: &[u8], flags: u64) -> i64 {
    ask(from, path, flags).0
}
/// The answer, and what kind of file it is.
fn say_kind(words: &[u8], from: u64, path: &[u8], flags: u64) {
    let (answer, stat) = ask(from, path, flags);
    say(words, answer);
    if answer == 0 {
        say(b"    its kind ", stat.kind());
    }
}
fn open(path: &[u8], flags: u64) -> u64 {
    must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, flags]))
}
const O_PATH: u64 = 0o10000000;
/// Two folders, a file, and one that is only a path.
struct Open {
    root: u64,
    dev: u64,
    null: u64,
    path: u64,
}
const ROOT: &[u8] = b"/\0";
const NULL: &[u8] = b"/dev/null\0";
const RELATIVE: &[u8] = b"dev/null\0";
const NO_FILE: &[u8] = b"/there is no such file\0";

/// The same file, asked for in two ways.
fn what_it_says(open: &Open, itself: &[u8]) {
    for (words, path) in [
        (&b"the root folder "[..], ROOT),
        (b"the null device ", NULL),
        (b"this program ", itself),
    ] {
        let (answer, stat) = ask(AT_FDCWD, path, 0);
        say(words, answer);
        say(b"  its kind ", stat.kind());
        let descriptor = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
        let (_, mut same) = ask(AT_FDCWD, NO_FILE, 0);
        must(call(FSTAT, [descriptor, &raw mut same as u64]));
        say(b"  fstat says the same ", stat.is(&same).into());
        say(
            b"  its time has too many nanoseconds ",
            (stat.written[1] >= 1_000_000_000).into(),
        );
    }
    let (_, null) = ask(AT_FDCWD, NULL, 0);
    // null(4): 1 and 3.
    say(b"the null device has the number ", null.which as i64);
    say(b"  its size ", null.size);
    let (_, program) = ask(AT_FDCWD, itself, 0);
    say(b"this program has a size ", (program.size > 0).into());
    say(b"  it is a device ", program.which as i64);
    say(
        b"  somebody may run it ",
        (program.mode & 0o111 != 0).into(),
    );
    let (_, root) = ask(open.root, b"\0", AT_EMPTY_PATH);
    let (_, above) = ask(AT_FDCWD, b"/..\0", 0);
    say(
        b"above the root folder is the root folder ",
        root.is(&above).into(),
    );
}
fn where_a_path_begins(open: &Open) {
    title(b"a path from the root, and a folder that nobody needs");
    say_kind(b"  the null device ", open.null, NULL, 0);
    say_kind(b"  a descriptor that isn't open ", MISSING, NULL, 0);
    say_kind(b"  -1 ", MINUS_ONE, NULL, 0);
    title(b"a path from a folder");
    say_kind(b"  the root ", open.root, RELATIVE, 0);
    say_kind(b"  /dev ", open.dev, b"null\0", 0);
    say_kind(b"  /dev, and it isn't there ", open.dev, RELATIVE, 0);
    say_kind(
        b"  /dev, by the low half of its number ",
        1 << 32 | open.dev,
        b"null\0",
        0,
    );
    say_kind(b"  up and down ", open.dev, b"../dev/null\0", 0);
    say_kind(b"  the null device is no folder ", open.null, RELATIVE, 0);
    say_kind(b"  not open ", MISSING, RELATIVE, 0);
    say_kind(b"  -1 ", MINUS_ONE, RELATIVE, 0);
    title(b"a path from where this process is");
    must(call(CHDIR, [ROOT.as_ptr() as u64]));
    say_kind(b"  the root ", AT_FDCWD, RELATIVE, 0);
    say_kind(b"  that folder itself ", AT_FDCWD, b".\0", 0);
    must(call(CHDIR, [b"/dev\0".as_ptr() as u64]));
    say_kind(b"  then /dev ", AT_FDCWD, RELATIVE, 0);
    say_kind(b"  and only the name ", AT_FDCWD, b"null\0", 0);
    say_kind(
        b"  a folder's number still leads elsewhere ",
        open.root,
        RELATIVE,
        0,
    );
}
fn paths() {
    for (words, path) in [
        (&b"a folder, and a slash "[..], &b"/dev/\0"[..]),
        (b"a file, and a slash ", b"/dev/null/\0"),
        (b"a file, and a dot ", b"/dev/null/.\0"),
        (b"a file, and up again ", b"/dev/null/..\0"),
        (b"something in a file ", b"/dev/null/x\0"),
        (b"two slashes ", b"//dev//null\0"),
        (b"dots ", b"/./dev/./null\0"),
        (b"above the root ", b"/../../dev/null\0"),
        (b"no such file ", NO_FILE),
        (b"no such folder ", b"/there is no such folder/x\0"),
        (
            b"no such folder, and up again ",
            b"/there is no such folder/..\0",
        ),
    ] {
        say_kind(words, AT_FDCWD, path, 0);
    }
    // Any name, and any length: NAME_MAX is 255.
    for (words, len) in [
        (&b"a name of 255 bytes "[..], 255),
        (b"  of 256 ", 256),
        (b"  of 4094 ", PATH_MAX - 2),
    ] {
        let path = &mut memory()[..len + 2];
        path.fill(b'x');
        path[0] = b'/';
        path[len + 1] = 0;
        say(words, answer(AT_FDCWD, path, 0));
    }
    for (words, len) in [
        (
            &b"slashes before the null device, 4095 bytes "[..],
            PATH_MAX - 1,
        ),
        (b"  4096 ", PATH_MAX),
    ] {
        let path = &mut memory()[..len + 1];
        path.fill(b'/');
        path[len + 1 - RELATIVE.len()..].copy_from_slice(RELATIVE);
        say(words, answer(AT_FDCWD, path, 0));
    }
}
fn no_path(open: &Open) {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let all = [
        (&b"  the root "[..], open.root),
        (b"  the null device ", open.null),
        (b"  the null device, only as a path ", open.path),
        (b"  a pipe ", ends[0].into()),
        (b"  where this process is ", AT_FDCWD),
        (b"  not open ", MISSING),
        (b"  -1 ", MINUS_ONE),
    ];
    title(b"an empty path");
    for (words, from) in all {
        say_kind(words, from, b"\0", 0);
    }
    title(b"an empty path, and AT_EMPTY_PATH");
    for (words, from) in all {
        say_kind(words, from, b"\0", AT_EMPTY_PATH);
    }
    title(b"no path, and AT_EMPTY_PATH");
    // Not from where this process is, and not from -1. The page says that this is the folder where it is, and Linux 7.0 does that, but
    // 6.12 answers EFAULT.
    for (words, from) in all.into_iter().filter(|(_, from)| *from as i64 >= 0) {
        let mut stat = ask(AT_FDCWD, NO_FILE, 0).1;
        let args = [from, 0, &raw mut stat as u64, AT_EMPTY_PATH];
        let answer = call(NEWFSTATAT, args);
        say(words, answer);
        if answer == 0 {
            say(b"    its kind ", stat.kind());
        }
    }
    title(b"a path, and AT_EMPTY_PATH");
    say_kind(b"  from the root ", open.null, NULL, AT_EMPTY_PATH);
    say_kind(b"  from a folder ", open.root, RELATIVE, AT_EMPTY_PATH);
    say_kind(b"  from a file ", open.null, RELATIVE, AT_EMPTY_PATH);
}
fn flags(open: &Open) {
    say_kind(
        b"AT_SYMLINK_NOFOLLOW, and no link ",
        AT_FDCWD,
        NULL,
        AT_SYMLINK_NOFOLLOW,
    );
    say_kind(b"AT_NO_AUTOMOUNT ", AT_FDCWD, NULL, AT_NO_AUTOMOUNT);
    let all = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH;
    say_kind(b"all three, and a path ", AT_FDCWD, NULL, all);
    say_kind(b"all three, and an empty path ", open.null, b"\0", all);
    title(b"each flag alone");
    for bit in 0..33 {
        say(b"  bit ", bit);
        say(b"    ", answer(AT_FDCWD, NULL, 1 << bit));
    }
    title(b"a wrong flag");
    say(b"  no such file ", answer(AT_FDCWD, NO_FILE, WRONG));
    say(b"  not open ", answer(MISSING, RELATIVE, WRONG));
    say(b"  an empty path ", answer(AT_FDCWD, b"\0", WRONG));
    let nowhere = [AT_FDCWD, NOWHERE, NOWHERE, WRONG];
    say(b"  no path and no place ", call(NEWFSTATAT, nowhere));
}
fn wrong_places(open: &Open) {
    title(b"where the path is");
    let hole = memory().as_ptr_range().end as u64;
    let mut stat = ask(AT_FDCWD, NO_FILE, 0).1;
    let place = &raw mut stat as u64;
    for (words, path) in [
        (&b"  address 0 "[..], 0),
        (b"  nothing is there ", NOWHERE),
        (b"  a hole ", hole),
        (b"  the kernel's memory ", KERNELS),
    ] {
        say(words, call(NEWFSTATAT, [AT_FDCWD, path, place, 0]));
        say(
            b"    and the folder isn't open ",
            call(NEWFSTATAT, [MISSING, path, place, 0]),
        );
        say(
            b"    and no place for the answer ",
            call(NEWFSTATAT, [AT_FDCWD, path, NOWHERE, 0]),
        );
    }
    let end = memory().len();
    let at = &mut memory()[end - NULL.len()..];
    at.copy_from_slice(NULL);
    let at = at.as_ptr() as u64;
    say(
        b"  its zero is right before a hole ",
        call(NEWFSTATAT, [AT_FDCWD, at, place, 0]),
    );
    // Now the name goes on, and there is no zero.
    memory()[end - 1] = b'x';
    say(
        b"  there is no zero before the hole ",
        call(NEWFSTATAT, [AT_FDCWD, at, place, 0]),
    );
    title(b"where the answer goes");
    let null = NULL.as_ptr() as u64;
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, place) in [
        (&b"  address 0 "[..], 0),
        (b"  nothing is there ", NOWHERE),
        (b"  a hole ", hole),
        (b"  the kernel's memory ", KERNELS),
        (b"  one may only read there ", read_only),
    ] {
        say(words, call(NEWFSTATAT, [AT_FDCWD, null, place, 0]));
        say(
            b"    and no such file ",
            call(NEWFSTATAT, [AT_FDCWD, NO_FILE.as_ptr() as u64, place, 0]),
        );
        say(
            b"    and the folder isn't open ",
            call(NEWFSTATAT, [MISSING, RELATIVE.as_ptr() as u64, place, 0]),
        );
        say(
            b"    and an open file ",
            call(
                NEWFSTATAT,
                [open.null, b"\0".as_ptr() as u64, place, AT_EMPTY_PATH],
            ),
        );
    }
    say(
        b"changed where one may only read ",
        changed_where_one_may_only_read(),
    );
}
/// How much of a place it writes to, and that it does nothing when it says no.
fn what_it_writes() {
    let null = NULL.as_ptr() as u64;
    memory().fill(OLD);
    let end = memory().len();
    let last = memory()[end - LEN..].as_mut_ptr() as u64;
    say(
        b"right before a hole ",
        call(NEWFSTATAT, [AT_FDCWD, null, last, 0]),
    );
    say(b"  changed before it ", changed(&memory()[..end - LEN]));
    say(
        b"a byte too far ",
        call(NEWFSTATAT, [AT_FDCWD, null, last + 1, 0]),
    );
    memory().fill(OLD);
    let odd = memory()[1..].as_mut_ptr() as u64;
    say(
        b"at an odd address ",
        call(NEWFSTATAT, [AT_FDCWD, null, odd, 0]),
    );
    say(
        b"  changed beside it ",
        changed(&memory()[..1]) + changed(&memory()[1 + LEN..]),
    );
    memory().fill(OLD);
    title(b"changed by a call that says no");
    for (words, from, path, flags) in [
        (&b"  no such file "[..], AT_FDCWD, NO_FILE, 0),
        (b"  not open ", MISSING, RELATIVE, 0),
        (b"  no folder ", AT_FDCWD, b"/dev/null/x\0", 0),
        (b"  an empty path ", AT_FDCWD, b"\0", 0),
        (b"  a wrong flag ", AT_FDCWD, NULL, WRONG),
    ] {
        let place = memory().as_mut_ptr() as u64;
        call(NEWFSTATAT, [from, path.as_ptr() as u64, place, flags]);
        say(words, changed(memory()));
    }
}

fn main(start: Start) {
    let open = Open {
        root: open(ROOT, 0),
        dev: open(b"/dev\0", 0),
        null: open(NULL, 0),
        path: open(NULL, O_PATH),
    };
    what_it_says(&open, start.path.to_bytes_with_nul());
    where_a_path_begins(&open);
    paths();
    no_path(&open);
    flags(&open);
    wrong_places(&open);
    what_it_writes();
}
