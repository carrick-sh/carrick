#![no_std]
#![no_main]

//! What gives a file one more name, and what makes a link: link(2), symlink(2). `/a` is a tree in memory, and the root can only be read.
//!
//! **What the pages don't say:** which mistake comes first where there are two. What a slash at the end of either name does. What `.`, `..` and `/` are
//! there. And which times move.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const FCHMODAT: u64 = number(268, 53);
const UTIMENSAT: u64 = number(280, 88);
const CLOCK_NANOSLEEP: u64 = number(230, 115);
const UMASK: u64 = number(95, 166);
const AT_REMOVEDIR: u64 = 0x200;
const AT_SYMLINK_FOLLOW: u64 = 0x400;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn symlink(way: &CStr, path: &CStr) -> i64 {
    call(SYMLINKAT, [at(way), AT_FDCWD, at(path)])
}
fn link(old: &CStr, new: &CStr) -> i64 {
    link_with((AT_FDCWD, old), new, 0)
}
fn link_with((folder, old): (u64, &CStr), new: &CStr, flags: u64) -> i64 {
    call(LINKAT, [folder, at(old), AT_FDCWD, at(new), flags])
}
fn mkdir(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, at(path), 0o755])
}
fn rmdir(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, at(path), AT_REMOVEDIR])
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, at(path), 0])
}
fn makes(path: &CStr) -> i64 {
    opens(open(path, O_CREAT | O_RDWR))
}
fn go(path: &CStr) {
    must(call(CHDIR, [at(path)]));
}
/// One number of what has this name, a link itself.
fn of(path: &CStr, what: impl FnOnce(&Stat) -> i64) -> i64 {
    Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW).map_or_else(|error| error, |stat| what(&stat))
}
fn links(path: &CStr) -> i64 {
    of(path, |stat| stat.links as i64)
}

/// In `/a/t` there is a file `f`, a folder `d`, a link `l` to the file, one to the folder, `to_d`, and one that leads nowhere.
fn with_some(one: impl FnOnce() -> i64) -> i64 {
    must(mkdir(c"/a/t"));
    go(c"/a/t");
    must(makes(c"f"));
    must(mkdir(c"d"));
    must(symlink(c"f", c"l"));
    must(symlink(c"d", c"to_d"));
    must(symlink(c"nowhere", c"lost"));
    let answer = one();
    go(c"/a");
    for path in [
        c"t/f",
        c"t/l",
        c"t/to_d",
        c"t/lost",
        c"t/new",
        c"t/nowhere",
        c"t/d/new",
    ] {
        unlink(path);
    }
    must(rmdir(c"t/d"));
    must(rmdir(c"t"));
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
fn new_names() {
    for (words, path) in [
        (&b"a new name:"[..], c"new"),
        (b"a new name and a slash:", c"new/"),
        (b"a file:", c"f"),
        (b"a file and a slash:", c"f/"),
        (b"a folder:", c"d"),
        (b"a folder and a slash:", c"d/"),
        (b"a link:", c"l"),
        (b"a link to a folder and a slash:", c"to_d/"),
        (b"a link that leads nowhere:", c"lost"),
        (b"that one and a slash:", c"lost/"),
        (b"by a link to a folder:", c"to_d/new"),
        (b"this folder:", c"."),
        (b"a folder itself:", c"d/."),
        (b"above a folder:", c"d/.."),
        (b"the root:", c"/"),
        (b"in no folder:", c"no/x"),
        (b"in a file:", c"f/x"),
        (b"no path:", c""),
        (b"a name that is too long:", too_long()),
    ] {
        title(words);
        say(b"  symlink ", with_some(|| symlink(c"way", path)));
        say(
            b"  that leads to nothing ",
            with_some(|| symlink(c"", path)),
        );
        say(b"  link ", with_some(|| link(c"f", path)));
        say(b"  of a folder ", with_some(|| link(c"d", path)));
        say(b"  of what isn't there ", with_some(|| link(c"no", path)));
        say(
            b"  from another mount ",
            with_some(|| link(c"/dev/shm/f", path)),
        );
    }
}
fn old_names() {
    for (words, path) in [
        (&b"a file:"[..], c"f"),
        (b"a file and a slash:", c"f/"),
        (b"a folder and a slash:", c"d/"),
        (b"a link:", c"l"),
        (b"a link and a slash:", c"l/"),
        (b"a link to a folder:", c"to_d"),
        (b"a link to a folder and a slash:", c"to_d/"),
        (b"a link that leads nowhere:", c"lost"),
        (b"that one and a slash:", c"lost/"),
        (b"this folder:", c"."),
        (b"above a folder:", c"d/.."),
        (b"the root:", c"/"),
        (b"no path:", c""),
        (b"a name that is too long:", too_long()),
        (b"a file of /proc:", c"/proc/self/stat"),
        (b"where a tree begins:", c"/a"),
    ] {
        title(words);
        for (words, flags) in [(&b"  link "[..], 0), (b"  it follows ", AT_SYMLINK_FOLLOW)] {
            say(
                words,
                with_some(|| link_with((AT_FDCWD, path), c"new", flags)),
            );
        }
        let kind = || {
            must(link(path, c"new"));
            of(c"new", Stat::kind)
        };
        if with_some(|| link(path, c"new")) == 0 {
            say(b"  what it is ", with_some(kind));
        }
    }
}
fn flags() {
    title(b"what linkat takes:");
    let with = |flags| with_some(|| link_with((AT_FDCWD, c"f"), c"new", flags));
    say(b"  not to follow ", with(AT_SYMLINK_NOFOLLOW));
    say(b"  a flag that there isn't ", with(1));
    say(b"  one in the upper half ", with(1 << 32));
    say(
        b"  an empty path may be, and it isn't ",
        with(AT_EMPTY_PATH),
    );
    say(
        b"  a flag that there isn't, and no path ",
        call(LINKAT, [AT_FDCWD, NOWHERE, AT_FDCWD, NOWHERE, 1]),
    );
    title(b"a file by its descriptor:");
    for (words, flags) in [
        (&b"  for writing "[..], O_RDWR),
        (b"  with O_PATH ", O_PATH),
    ] {
        let by_itself = || {
            let file = must(open(c"f", flags));
            let answer = link_with((file, c""), c"new", AT_EMPTY_PATH);
            must(call(CLOSE, [file]));
            answer
        };
        say(words, with_some(by_itself));
    }
    let gone = || {
        let file = must(open(c"f", O_RDWR));
        must(unlink(c"f"));
        let answer = link_with((file, c""), c"new", AT_EMPTY_PATH);
        must(call(CLOSE, [file]));
        answer
    };
    say(b"  its name has gone ", with_some(gone));
    let gone_and_taken = || {
        let file = must(open(c"f", O_RDWR));
        must(unlink(c"f"));
        let answer = link_with((file, c""), c"d", AT_EMPTY_PATH);
        must(call(CLOSE, [file]));
        answer
    };
    say(b"  and the new one is taken ", with_some(gone_and_taken));
    let has_another = || {
        let file = must(open(c"f", O_RDWR));
        must(link(c"f", c"new"));
        must(unlink(c"f"));
        let answer = link_with((file, c""), c"f", AT_EMPTY_PATH);
        must(call(CLOSE, [file]));
        answer
    };
    say(b"  it has another one ", with_some(has_another));
    let here = || link_with((AT_FDCWD, c""), c"new", AT_EMPTY_PATH);
    say(b"  this folder ", with_some(here));
    let gone_folder = || {
        let folder = must(open(c"d", O_PATH));
        must(rmdir(c"d"));
        let answer = link_with((folder, c""), c"new", AT_EMPTY_PATH);
        must(call(CLOSE, [folder]));
        must(mkdir(c"d"));
        answer
    };
    say(b"  a folder that has gone ", with_some(gone_folder));
    let nobody = || link_with((99, c""), c"new", AT_EMPTY_PATH);
    say(b"  nobody's ", with_some(nobody));
    title(b"a path from nowhere:");
    say(
        b"  symlink ",
        call(SYMLINKAT, [at(c"way"), AT_FDCWD, NOWHERE]),
    );
    say(
        b"  where it leads ",
        call(SYMLINKAT, [NOWHERE, AT_FDCWD, at(c"/a")]),
    );
    say(
        b"  in a folder that isn't open ",
        call(SYMLINKAT, [at(c"way"), 99, at(c"x")]),
    );
    say(
        b"  and it leads to nothing ",
        call(SYMLINKAT, [at(c""), 99, at(c"x")]),
    );
    say(
        b"  link ",
        call(LINKAT, [AT_FDCWD, NOWHERE, AT_FDCWD, NOWHERE, 0]),
    );
    say(
        b"  to no path ",
        call(LINKAT, [AT_FDCWD, NOWHERE, AT_FDCWD, at(c""), 0]),
    );
    say(
        b"  to there, of what isn't there ",
        call(LINKAT, [AT_FDCWD, at(c"no"), AT_FDCWD, NOWHERE, 0]),
    );
    say(
        b"  to there ",
        with_some(|| call(LINKAT, [AT_FDCWD, at(c"f"), AT_FDCWD, NOWHERE, 0])),
    );
    say(
        b"  to a folder that isn't open ",
        with_some(|| call(LINKAT, [AT_FDCWD, at(c"f"), 99, at(c"x"), 0])),
    );
}

/// Nobody can make anything in the root, nor in `/proc`. `/a` and `/dev/shm` are trees of their own.
fn elsewhere() {
    must(makes(c"/a/f"));
    for (words, path) in [
        (&b"a new name in the root:"[..], c"/new"),
        (b"that one and a slash:", c"/new/"),
        (b"a folder of the root:", c"/dev"),
        (b"where another tree begins:", c"/dev/shm"),
        (b"a new name in another tree:", c"/dev/shm/new"),
        (b"a new name in /proc:", c"/proc/new"),
        (b"that one and a slash:", c"/proc/new/"),
        (b"a file of /proc:", c"/proc/self/stat"),
    ] {
        title(words);
        say(b"  symlink ", symlink(c"way", path));
        unlink(path);
        say(b"  link ", link(c"/a/f", path));
        unlink(path);
        say(b"  of a folder ", link(c"/a", path));
        unlink(path);
        say(b"  of the root ", link(c"/", path));
        unlink(path);
        say(b"  of a file of /proc ", link(c"/proc/self/stat", path));
        unlink(path);
    }
    must(unlink(c"/a/f"));
}

/// Where a link leads may have up to 4,095 bytes.
fn ways() {
    let mut way = [b'w'; 4097];
    let mut read = [0u8; 4096];
    title(b"how long a link's way may be:");
    for len in [1, 2, 255, 1000, 4095, 4096] {
        way[len] = 0;
        // SAFETY: a zero is at its end, and the rest are letters.
        let text = unsafe { CStr::from_bytes_with_nul_unchecked(&way[..=len]) };
        let path = c"/a/link";
        say(b"  bytes ", len as i64);
        say(b"    symlink ", symlink(text, path));
        say(b"    its size ", of(path, |stat| stat.size));
        let buffer = read.as_mut_ptr() as u64;
        say(
            b"    what readlink gives ",
            call(READLINKAT, [AT_FDCWD, at(path), buffer, 4096]),
        );
        unlink(path);
        way[len] = b'w';
    }
    title(b"a new link:");
    must(call(UMASK, [0o77]));
    must(symlink(c"way", c"/a/link"));
    must(call(UMASK, [0o22]));
    let path = c"/a/link";
    say(b"  what it is ", of(path, Stat::kind));
    say(b"  it may ", of(path, |stat| (stat.mode & 0o7777).into()));
    say(b"  its links ", links(path));
    must(unlink(path));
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
fn is_old(time: [i64; 2]) -> i64 {
    (time[0] == 1_000_000_000).into()
}
fn names() {
    title(b"one file with two names:");
    go(c"/a");
    must(mkdir(c"one"));
    must(mkdir(c"two"));
    must(makes(c"one/f"));
    for path in [c"one", c"two", c"one/f"] {
        long_ago(path);
    }
    let before = of(c"one/f", |stat| {
        stat.changed[0] * 1_000_000 + stat.changed[1] / 1_000
    });
    // Linux's times move with its clock, and that only from one of its ticks to the next.
    let pause = [0_i64, 50_000_000];
    must(call(CLOCK_NANOSLEEP, [0, 0, pause.as_ptr() as u64, 0]));
    say(b"  link ", link(c"one/f", c"two/g"));
    say(b"  links of the file ", links(c"one/f"));
    say(b"  by its other name ", links(c"two/g"));
    say(b"  links of the other folder ", links(c"two"));
    let nr = |path| of(path, |stat| stat.inode as i64);
    say(
        b"  it's the same file ",
        (nr(c"one/f") == nr(c"two/g")).into(),
    );
    let after = of(c"one/f", |stat| {
        stat.changed[0] * 1_000_000 + stat.changed[1] / 1_000
    });
    say(b"  it has changed ", (after > before).into());
    say(
        b"  it was written long ago ",
        of(c"one/f", |stat| is_old(stat.written)),
    );
    say(
        b"  the first folder was too ",
        of(c"one", |stat| is_old(stat.written)),
    );
    say(
        b"  the other one was too ",
        of(c"two", |stat| is_old(stat.written)),
    );
    must(call(FCHMODAT, [AT_FDCWD, at(c"two/g"), 0o600]));
    say(
        b"  rights by one name are there by the other ",
        of(c"one/f", |stat| (stat.mode & 0o7777).into()),
    );
    must(unlink(c"one/f"));
    say(b"  with one name less ", links(c"two/g"));
    say(b"  the first name again ", link(c"two/g", c"one/f"));
    must(unlink(c"two/g"));
    say(b"  and only that one ", links(c"one/f"));
    must(unlink(c"one/f"));
    title(b"a link with two names:");
    must(symlink(c"way", c"one/l"));
    say(b"  link ", link(c"one/l", c"two/l"));
    say(b"  its links ", links(c"one/l"));
    must(unlink(c"one/l"));
    must(unlink(c"two/l"));
    must(rmdir(c"one"));
    must(rmdir(c"two"));
}

/// Each CPU has the calls that take a folder. The older ones are only here.
#[cfg(target_arch = "x86_64")]
fn older() {
    let (link, symlink) = (86, 88);
    let two = |call_of: u64, one: &CStr, two: &CStr| call(call_of, [at(one), at(two)]);
    title(b"the older calls:");
    must(makes(c"/a/f"));
    say(b"  link ", two(link, c"/a/f", c"/a/g"));
    say(b"  again ", two(link, c"/a/f", c"/a/g"));
    say(b"  symlink ", two(symlink, c"f", c"/a/l"));
    say(b"  again ", two(symlink, c"f", c"/a/l"));
    say(b"  of the link ", two(link, c"/a/l", c"/a/m"));
    say(b"  what it is ", of(c"/a/m", Stat::kind));
    say(b"  links of the file ", links(c"/a/f"));
    for path in [c"/a/f", c"/a/g", c"/a/l", c"/a/m"] {
        must(unlink(path));
    }
}
#[cfg(target_arch = "aarch64")]
fn older() {}

pub fn main(_: Start) {
    must(call(UMASK, [0o22]));
    must(makes(c"/dev/shm/f"));
    new_names();
    old_names();
    flags();
    elsewhere();
    ways();
    names();
    older();
    must(unlink(c"/dev/shm/f"));
}
