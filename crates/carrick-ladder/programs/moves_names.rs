#![no_std]
#![no_main]

//! rename(2) for root, who may do all of it. Each kind of old name meets each kind of new one, in a tree in memory. `renames` asks what a program
//! without rights may do.
//!
//! **What the page doesn't say:** which mistake comes first where there are two, and what it does to somebody who stands in a folder that moves.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT: u64 = number(264, 38);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const UTIMENSAT: u64 = number(280, 88);
const RENAMEAT2: u64 = number(316, 276);
const GETCWD: u64 = number(79, 17);
const STATFS: u64 = number(137, 43);
const CLOCK_NANOSLEEP: u64 = number(230, 115);
const AT_REMOVEDIR: u64 = 0x200;
const NOREPLACE: u64 = 1;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn rename(old: &CStr, new: &CStr, flags: u64) -> i64 {
    call(RENAMEAT2, [AT_FDCWD, at(old), AT_FDCWD, at(new), flags])
}
fn mkdir(path: &CStr) {
    must(call(MKDIRAT, [AT_FDCWD, at(path), 0o755]));
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, at(path), 0])
}
fn rmdir(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, at(path), AT_REMOVEDIR])
}
fn makes(path: &CStr) {
    must(opens(open(path, O_CREAT | O_RDWR)));
}
fn symlink(way: &CStr, path: &CStr) {
    must(call(SYMLINKAT, [at(way), AT_FDCWD, at(path)]));
}
fn link(old: &CStr, new: &CStr) {
    must(call(LINKAT, [AT_FDCWD, at(old), AT_FDCWD, at(new), 0]));
}
fn go(path: &CStr) {
    must(call(CHDIR, [at(path)]));
}
/// One number of what has this name, a link itself.
fn of(path: &CStr, what: impl FnOnce(&Stat) -> i64) -> i64 {
    Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW).map_or_else(|error| error, |stat| what(&stat))
}
fn inode(path: &CStr) -> i64 {
    of(path, |stat| stat.inode as i64)
}

/// In `/a/t`: a file, one with a second name, a folder with a file in it, an empty one, a link to the file, one to the folder, and one that leads
/// nowhere.
fn sets_up() {
    mkdir(c"/a/t");
    go(c"/a/t");
    makes(c"f");
    link(c"f", c"same");
    mkdir(c"d");
    makes(c"d/in");
    mkdir(c"empty");
    symlink(c"f", c"l");
    symlink(c"d", c"to_d");
    symlink(c"nowhere", c"lost");
}
fn clears() {
    // Whatever stands where. What is in a folder goes before the folder.
    for folder in [c"t/new", c"t/empty", c"t/d/in", c"t/d/new", c"t/f", c"t/d"] {
        go(c"/a");
        if call(CHDIR, [at(folder)]) == 0 {
            for name in [c"in", c"new"] {
                unlink(name);
                rmdir(name);
            }
        }
    }
    go(c"/a");
    for path in [
        c"t/f", c"t/same", c"t/l", c"t/to_d", c"t/lost", c"t/new", c"t/empty", c"t/d/in",
        c"t/d/new", c"t/d",
    ] {
        unlink(path);
        rmdir(path);
    }
    must(rmdir(c"t"));
}
fn with_some(one: impl FnOnce() -> i64) -> i64 {
    sets_up();
    let answer = one();
    clears();
    answer
}
/// 256 bytes, and a name has 255 at most.
const TOO_LONG: [u8; 257] = {
    let mut path = [b'n'; 257];
    path[256] = 0;
    path
};
fn too_long() -> &'static CStr {
    // SAFETY: a zero is at its end.
    unsafe { CStr::from_bytes_with_nul_unchecked(&TOO_LONG) }
}
fn each_onto_each() {
    let names = [
        (&b"a file"[..], c"f"),
        (b"a file and a slash", c"f/"),
        (b"its second name", c"same"),
        (b"a folder", c"d"),
        (b"a folder and a slash", c"d/"),
        (b"an empty folder", c"empty"),
        (b"what is in a folder", c"d/in"),
        (b"a link", c"l"),
        (b"a link and a slash", c"l/"),
        (b"a link to a folder", c"to_d"),
        (b"that one and a slash", c"to_d/"),
        (b"a link that leads nowhere", c"lost"),
        (b"what isn't there", c"new"),
        (b"that one and a slash", c"new/"),
        (b"what isn't there, in a folder", c"d/new"),
        (b"by a link to a folder", c"to_d/new"),
        (b"this folder", c"."),
        (b"a folder itself", c"d/."),
        (b"above a folder", c"d/.."),
        (b"the root", c"/"),
        (b"in no folder", c"no/x"),
        (b"in a file", c"f/x"),
        (b"no path", c""),
        (b"a name that is too long", too_long()),
        (b"another mount", c"/dev/shm/f"),
    ];
    // What has the new name then, or 100 if both names stay. What has said no has changed nothing, so the next one finds all as it was.
    let asks = |old: &CStr, new, flags| {
        let answer = rename(old, new, flags);
        if answer != 0 {
            return answer;
        }
        let now = if inode(old) > 0 {
            100
        } else {
            of(new, Stat::kind)
        };
        clears();
        sets_up();
        now
    };
    sets_up();
    for (words, old) in names {
        title(words);
        for (words, new) in names {
            let mut line = Line::new();
            line.adds(b"  onto ");
            line.adds(words);
            line.number(asks(old, new, 0));
            line.adds(b", or never over anything");
            line.number(asks(old, new, NOREPLACE));
            title(&line.text[..line.len]);
        }
    }
    clears();
}
/// Two numbers go into one.
struct Line {
    text: [u8; 120],
    len: usize,
}
impl Line {
    fn new() -> Line {
        Line {
            text: [0; 120],
            len: 0,
        }
    }
    fn adds(&mut self, words: &[u8]) {
        self.text[self.len..][..words.len()].copy_from_slice(words);
        self.len += words.len()
    }
    /// It has three digits at most.
    fn number(&mut self, number: i64) {
        self.adds(if number < 0 { b" -" } else { b" " });
        let digits = [100, 10, 1].map(|one| (number.unsigned_abs() / one % 10) as u8 + b'0');
        let zeros = digits[..2]
            .iter()
            .take_while(|digit| **digit == b'0')
            .count();
        self.adds(&digits[zeros..])
    }
}
fn flags() {
    title(b"flags:");
    for (words, flags) in [
        (&b"  both "[..], 3),
        (b"  one that there isn't ", 8),
        (b"  a high one ", 0x8000_0000),
        (b"  one in the upper half ", 1 << 32),
    ] {
        say(words, with_some(|| rename(c"f", c"new", flags)));
    }
    say(
        b"  no flag and no path ",
        call(RENAMEAT2, [AT_FDCWD, NOWHERE, AT_FDCWD, NOWHERE, 8]),
    );
    title(b"a path from nowhere:");
    let asks = |old, new| call(RENAMEAT2, [AT_FDCWD, old, AT_FDCWD, new, 0]);
    say(b"  the old one ", asks(NOWHERE, at(c"x")));
    say(b"  the old one, and no new one ", asks(NOWHERE, at(c"")));
    say(b"  the new one ", with_some(|| asks(at(c"f"), NOWHERE)));
    say(b"  the new one, and no old one ", asks(at(c""), NOWHERE));
    say(
        b"  the new one, of what isn't there ",
        asks(at(c"no/x"), NOWHERE),
    );
    title(b"a folder that isn't open:");
    let fd = |from, to| call(RENAMEAT, [from, at(c"f"), to, at(c"new")]);
    say(b"  the old one ", with_some(|| fd(99, AT_FDCWD)));
    say(b"  the new one ", with_some(|| fd(AT_FDCWD, 99)));
    say(
        b"  the new one, of what isn't there ",
        call(RENAMEAT, [AT_FDCWD, at(c"no/x"), 99, at(c"new")]),
    );
    say(b"  none of them ", with_some(|| fd(AT_FDCWD, AT_FDCWD)));
}
/// The root is only for reading, and `/proc` has names that nobody gives.
fn elsewhere() {
    title(b"where nobody may write:");
    for (words, old, new) in [
        (&b"  a folder of the root "[..], c"/dev", c"/new"),
        (b"  onto another ", c"/dev", c"/proc"),
        (b"  onto itself ", c"/dev", c"/dev"),
        (b"  what isn't there ", c"/no", c"/new"),
        (b"  that one onto what is ", c"/no", c"/dev"),
        (b"  that one and a slash ", c"/no/", c"/new/"),
        (b"  the root itself ", c"/", c"/new"),
        (b"  out of the root ", c"/dev", c"/a/new"),
        (b"  this folder ", c"/.", c"/new"),
        (b"  a file of /proc ", c"/proc/self/stat", c"/proc/self/new"),
        (b"  onto itself ", c"/proc/self/stat", c"/proc/self/stat"),
        (b"  onto another ", c"/proc/self/stat", c"/proc/self/status"),
        (b"  what isn't there ", c"/proc/no", c"/proc/new"),
        (b"  out of /proc ", c"/proc/self/stat", c"/a/new"),
    ] {
        say(words, rename(old, new, 0));
        say(b"    never over anything ", rename(old, new, NOREPLACE));
    }
}
/// `/a/sub/m` is a mount of its own.
fn mounts() {
    title(b"where something is mounted:");
    go(c"/a/sub");
    makes(c"m/in");
    makes(c"f");
    mkdir(c"d");
    for (words, old, new) in [
        (&b"  its name "[..], c"m", c"new"),
        (b"  onto itself ", c"m", c"m"),
        (b"  into it ", c"d", c"m/d"),
        (b"  a file onto it ", c"f", c"m"),
        (b"  a folder onto it ", c"d", c"m"),
        (b"  it onto a file ", c"m", c"f"),
        (b"  it onto a folder ", c"m", c"d"),
        (b"  what is in it ", c"m/in", c"m/new"),
        (b"  and back ", c"m/new", c"m/in"),
        (b"  it into a folder ", c"m", c"d/m"),
    ] {
        say(words, rename(old, new, 0));
    }
    say(
        b"  a folder onto it, never over anything ",
        rename(c"d", c"m", NOREPLACE),
    );
    go(c"m");
    say(b"  the folder above it ", rename(c"/a/sub", c"/a/other", 0));
    say(b"  it's still mounted ", of(c"/a/other/m/in", Stat::kind));
    where_am_i();
    say(b"  its name ", rename(c"/a/other/m", c"/a/other/new", 0));
    say(b"  back ", rename(c"/a/other", c"/a/sub", 0));
    where_am_i();
    go(c"/a/sub");
    must(unlink(c"m/in"));
    must(unlink(c"f"));
    must(rmdir(c"d"));
    go(c"/a");
}
fn where_am_i() {
    let mut line = Line::new();
    line.adds(b"  this folder is called ");
    let into = line.text[line.len..].as_mut_ptr() as u64;
    let len = must(call(GETCWD, [into, 64]));
    // Without its zero.
    title(&line.text[..line.len + len as usize - 1])
}
/// Long ago. So whatever gets a new time has a later one.
fn long_ago(path: &CStr) {
    let times = [1_000_000_000_i64, 0, 1_000_000_000, 0];
    must(call(
        UTIMENSAT,
        [
            AT_FDCWD,
            at(path),
            times.as_ptr() as u64,
            AT_SYMLINK_NOFOLLOW,
        ],
    ));
}
fn is_old(path: &CStr) -> i64 {
    of(path, |stat| (stat.written[0] == 1_000_000_000).into())
}
fn what_moves() {
    title(b"what a move does:");
    go(c"/a");
    mkdir(c"one");
    mkdir(c"two");
    mkdir(c"one/d");
    makes(c"one/f");
    makes(c"two/f");
    link(c"two/f", c"two/other");
    let all = [c"one", c"two", c"one/d", c"one/f"];
    all.into_iter().for_each(long_ago);
    let [file, folder] = [c"one/f", c"one/d"].map(inode);
    go(c"one/d");
    say(b"  a folder ", rename(c"/a/one/d", c"/a/two/moved", 0));
    where_am_i();
    say(
        b"  what is above it is the other one ",
        (inode(c"..") == inode(c"/a/two")).into(),
    );
    go(c"/a");
    say(
        b"  it's the same folder ",
        (inode(c"two/moved") == folder).into(),
    );
    say(
        b"  links of the one it has left ",
        of(c"one", |stat| stat.links as i64),
    );
    say(
        b"  links of the other ",
        of(c"two", |stat| stat.links as i64),
    );
    for (words, path) in [
        (&b"  the first was written long ago "[..], c"one"),
        (b"  the other was too ", c"two"),
        (b"  it was too ", c"two/moved"),
    ] {
        say(words, is_old(path));
    }
    say(b"  a file over another ", rename(c"one/f", c"two/f", 0));
    say(b"  it's the same file ", (inode(c"two/f") == file).into());
    say(b"  it was written long ago ", is_old(c"two/f"));
    say(
        b"  the one before has a name less ",
        of(c"two/other", |stat| stat.links as i64),
    );
    say(
        b"  a folder into itself ",
        rename(c"two", c"two/moved/two", 0),
    );
    say(
        b"  the same, over what is there ",
        rename(c"two", c"two/moved", 0),
    );
    say(
        b"  the same, never over anything ",
        rename(c"two", c"two/moved", NOREPLACE),
    );
    say(
        b"  a folder onto the one it's in ",
        rename(c"two/moved", c"two", 0),
    );
    say(
        b"  a file onto the one it's in ",
        rename(c"two/f", c"two", 0),
    );
    makes(c"two/moved/f");
    say(
        b"  a file onto one above that ",
        rename(c"two/moved/f", c"two", 0),
    );
    say(
        b"  a file onto a full folder ",
        rename(c"two/f", c"two/moved", 0),
    );
    must(unlink(c"two/moved/f"));
    let here = must(open(c"two/moved", O_PATH));
    must(rmdir(c"two/moved"));
    say(
        b"  into a folder that has gone ",
        call(RENAMEAT, [AT_FDCWD, at(c"two/f"), here, at(c"new")]),
    );
    must(call(CLOSE, [here]));
    for path in [c"two/f", c"two/other"] {
        must(unlink(path));
    }
    must(rmdir(c"one"));
    must(rmdir(c"two"));
}

/// So many files still fit into the tree: statfs(2).
fn places() -> i64 {
    let mut says = [0_i64; 16];
    must(call(STATFS, [at(c"/a"), says.as_mut_ptr() as u64]));
    says[6]
}
/// A file by one of its names onto another one. Nothing at all changes, neither for the file nor for the two folders.
fn no_need() {
    title(b"two names of one file:");
    go(c"/a");
    mkdir(c"one");
    mkdir(c"two");
    makes(c"one/f");
    link(c"one/f", c"two/g");
    for path in [c"one", c"two", c"one/f"] {
        long_ago(path);
    }
    let changed = |path| {
        of(path, |stat| {
            stat.changed[0] * 1_000_000 + stat.changed[1] / 1_000
        })
    };
    let before = [c"one", c"two", c"one/f"].map(changed);
    let free = places();
    // Linux's times move with its clock, and that only from one of its ticks to the next.
    let pause = [0_i64, 50_000_000];
    must(call(CLOCK_NANOSLEEP, [0, 0, pause.as_ptr() as u64, 0]));
    say(b"  one onto the other ", rename(c"one/f", c"two/g", 0));
    say(
        b"  never over anything ",
        rename(c"one/f", c"two/g", NOREPLACE),
    );
    say(b"  onto the very same name ", rename(c"one/f", c"one/f", 0));
    say(b"  its names ", of(c"one/f", |stat| stat.links as i64));
    say(
        b"  it's the same by both ",
        (inode(c"one/f") == inode(c"two/g")).into(),
    );
    for path in [c"one", c"two", c"one/f"] {
        say(b"  written long ago ", is_old(path));
    }
    let now = [c"one", c"two", c"one/f"].map(changed);
    say(b"  none of the three has changed ", (now == before).into());
    say(b"  as many places are free ", (places() == free).into());
    makes(c"one/other");
    say(b"  over another file ", rename(c"one/f", c"one/other", 0));
    say(b"  and then one more is free ", places() - free);
    for path in [c"one/other", c"two/g"] {
        must(unlink(path));
    }
    must(rmdir(c"one"));
    must(rmdir(c"two"));
}

/// Each CPU has `renameat` and `renameat2`. The oldest one is only here.
#[cfg(target_arch = "x86_64")]
fn older() {
    let asks = |old: &CStr, new: &CStr| call(82, [at(old), at(new)]);
    title(b"the older call:");
    say(b"  a file ", with_some(|| asks(c"f", c"new")));
    say(b"  over another ", with_some(|| asks(c"f", c"l")));
    say(
        b"  a folder into itself ",
        with_some(|| asks(c"d", c"d/new")),
    );
}
#[cfg(target_arch = "aarch64")]
fn older() {}

pub fn main(_: Start) {
    makes(c"/dev/shm/f");
    each_onto_each();
    flags();
    elsewhere();
    mounts();
    what_moves();
    no_need();
    older();
    must(unlink(c"/dev/shm/f"));
}
