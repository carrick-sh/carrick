#![no_std]
#![no_main]

//! What `moves_names` and `makes_links` don't ask about rename(2) and symlink(2). Two things are wrong with the names at once: what comes first? And whose
//! times move when something gets another name?
//!
//! All of it is in `/a`, a tree in memory.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const CLOCK_NANOSLEEP: u64 = number(230, 115);
const AT_REMOVEDIR: u64 = 0x200;
const NOREPLACE: u64 = 1;
/// Nothing is open there.
const CLOSED: u64 = 99;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn mkdir(path: &CStr) {
    must(call(MKDIRAT, [AT_FDCWD, at(path), 0o755]));
}
fn makes(path: &CStr) {
    must(opens(open(path, O_CREAT | O_RDWR)));
}
/// A file or an empty folder, if there is one.
fn goes(path: &CStr) {
    call(UNLINKAT, [AT_FDCWD, at(path), 0]);
    call(UNLINKAT, [AT_FDCWD, at(path), AT_REMOVEDIR]);
}
/// In `/a`: a folder with a file and a folder in it, an empty folder, and a file.
fn rename(old: &CStr, new: &CStr, flags: u64) -> i64 {
    mkdir(c"d");
    makes(c"d/in");
    mkdir(c"d/sub");
    mkdir(c"empty");
    makes(c"f");
    let answer = call(RENAMEAT2, [AT_FDCWD, at(old), AT_FDCWD, at(new), flags]);
    for path in [
        c"f",
        c"empty/in",
        c"empty",
        c"d/in",
        c"d/sub",
        c"d/new",
        c"d",
        c"new",
    ] {
        goes(path)
    }
    answer
}
fn a_slash_behind_the_old_name() {
    for (words, old) in [
        (&b"a file in a folder, and a slash, onto"[..], c"d/in/"),
        (b"the same file without a slash, onto", c"d/in"),
        (b"a folder in a folder, and a slash, onto", c"d/sub/"),
        (b"a file and a slash, onto", c"f/"),
    ] {
        title(words);
        say(b"  its folder ", rename(old, c"d", 0));
        say(b"  its folder and a slash ", rename(old, c"d/", 0));
        say(
            b"  its folder, which mustn't be there ",
            rename(old, c"d", NOREPLACE),
        );
        say(b"  an empty folder ", rename(old, c"empty", 0));
        say(b"  a file ", rename(old, c"f", 0));
        say(b"  a name in its folder ", rename(old, c"d/new", 0));
        say(b"  a name below itself ", rename(old, c"d/in/new", 0));
        say(b"  a dot ", rename(old, c".", 0));
        say(b"  a folder that isn't there ", rename(old, c"none/new", 0));
        say(b"  nothing ", rename(old, c"", 0));
    }
}

/// A name has 255 bytes at most, and a path 4,095.
const LONG: [u8; 4097] = {
    let mut path = [b'n'; 4097];
    path[4096] = 0;
    path
};
/// Its last bytes, so many of them.
fn long(len: usize) -> &'static CStr {
    // SAFETY: a zero is at its end.
    unsafe { CStr::from_bytes_with_nul_unchecked(&LONG[4096 - len..]) }
}
fn a_way_and_a_path() {
    makes(c"/a/there");
    for (words, way) in [
        (&b"a link that leads somewhere:"[..], at(c"way")),
        (b"one that leads to nothing:", at(c"")),
        (b"one whose way is nowhere:", NOWHERE),
        (b"one whose way is too long:", at(long(4096))),
    ] {
        title(words);
        for (words, folder, path) in [
            (&b"  a path from nowhere "[..], AT_FDCWD, NOWHERE),
            (b"  an empty path ", AT_FDCWD, at(c"")),
            (b"  a path that is too long ", AT_FDCWD, at(long(4096))),
            (b"  a name that is too long ", AT_FDCWD, at(long(256))),
            (b"  a name that is there ", AT_FDCWD, at(c"there")),
            (b"  a folder that isn't there ", AT_FDCWD, at(c"none/new")),
            (b"  a file as a folder ", AT_FDCWD, at(c"there/new")),
            (b"  a new name and a slash ", AT_FDCWD, at(c"new/")),
            (b"  a folder that isn't open ", CLOSED, at(c"new")),
            (b"  a root that can only be read ", AT_FDCWD, at(c"/new")),
        ] {
            say(words, call(SYMLINKAT, [way, folder, path]))
        }
    }
    goes(c"there")
}

/// A descriptor of it, and when it was written and changed.
struct Seen(u64, [[i64; 2]; 2]);
impl Seen {
    fn of(path: &CStr) -> Seen {
        let it = must(open(path, O_PATH | O_NOFOLLOW));
        Seen(it, Seen::times(it))
    }
    fn times(it: u64) -> [[i64; 2]; 2] {
        match Stat::opened(it) {
            Ok(stat) => [stat.written, stat.changed],
            Err(why) => stop(b"  fstat has answered ", why),
        }
    }
    fn says(self, words: &[u8]) {
        let now = Seen::times(self.0);
        title(words);
        say(
            b"    it has been written since ",
            (now[0] != self.1[0]).into(),
        );
        say(b"    it has changed since ", (now[1] != self.1[1]).into());
        must(call(CLOSE, [self.0]));
    }
}
/// `one` has a file with one name, a file with two and a folder. `two` has the second name, and another file with two names.
fn whose_times_move() {
    for (words, old, new, flags) in [
        (&b"a file gets another name:"[..], c"one/f", c"one/new", 0),
        (b"a file goes into another folder:", c"one/f", c"two/new", 0),
        (b"a folder gets another name:", c"one/d", c"one/new", 0),
        (
            b"a folder goes into another folder:",
            c"one/d",
            c"two/new",
            0,
        ),
        (
            b"a file takes the place of another:",
            c"one/f",
            c"two/other",
            0,
        ),
        (b"a link gets another name:", c"one/l", c"one/new", 0),
        (
            b"a file goes onto its own second name:",
            c"one/same",
            c"two/same",
            0,
        ),
        (
            b"a name that is taken, and it mustn't be:",
            c"one/f",
            c"two/other",
            NOREPLACE,
        ),
    ] {
        title(words);
        for folder in [c"one", c"two", c"one/d"] {
            mkdir(folder)
        }
        for file in [c"one/f", c"one/same", c"two/other"] {
            makes(file)
        }
        must(call(SYMLINKAT, [at(c"f"), AT_FDCWD, at(c"one/l")]));
        for (old, new) in [(c"one/same", c"two/same"), (c"two/other", c"two/stays")] {
            must(call(LINKAT, [AT_FDCWD, at(old), AT_FDCWD, at(new), 0]));
        }
        let [it, from, to, other] = [old, c"one", c"two", c"two/other"].map(Seen::of);
        // Linux's times move with its clock, and that only from one of its ticks to the next.
        let pause = [0_i64, 50_000_000];
        must(call(CLOCK_NANOSLEEP, [0, 0, pause.as_ptr() as u64, 0]));
        say(
            b"  rename ",
            call(RENAMEAT2, [AT_FDCWD, at(old), AT_FDCWD, at(new), flags]),
        );
        it.says(b"  itself:");
        from.says(b"  the folder that it was in:");
        to.says(b"  the other folder:");
        other.says(b"  the file `other`:");
        for path in [
            c"one/f",
            c"one/same",
            c"one/l",
            c"one/d",
            c"one/new",
            c"two/same",
            c"two/other",
            c"two/stays",
            c"two/new",
            c"one",
            c"two",
        ] {
            goes(path)
        }
    }
}

pub fn main(_: Start) {
    must(call(CHDIR, [at(c"/a")]));
    a_slash_behind_the_old_name();
    a_way_and_a_path();
    whose_times_move()
}
