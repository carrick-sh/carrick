#![no_std]
#![no_main]

//! What becomes of the files of an image when somebody writes to them, in a container whose root can be written. Docker lays what a
//! container writes over its image. This asks open(2), mmap(2), ftruncate(2), rename(2) and unlink(2) there.
//!
//! **What no page says:** the first open for writing leaves a file's number as it was. Whoever had it open before reads the new bytes, but
//! finds the old ones in memory, also in a mapping that is made only then. That last one is a part of its own.
//!
//! **Not everywhere the same:** whether a folder of the image can get another name. Linux 7.0 on GitHub's machines gives it one, and Linux
//! 6.12 on one of ours says EXDEV. The machine's kernel decides whether overlays may rename folders: `docs/linux.md`, "Container images". So both are right here, and no
//! record can ask for one of them.
//!
//! **How a program sees that a file was copied:** the time of its last change is a new one, and nothing else is. Four parts ask by that which calls copy a file.
//! The image has only three files, and each can be copied once. So each part has a container of its own, and uses each file for one question.
//! - `opened`: each open that may write copies the file. One that is refused doesn't.
//! - `changed`: so does one through `/proc/self/fd`. After another change an open brings no new time.
//! - `emptied`: whoever empties a file, or gives it the length that it has.
//! - `maps`: what maps the file from then on agrees with whoever writes, also later.
//!
//! Two things are for overlays only, and each has a part of its own: `copyup limited` opens a file that is longer than this program may make one, and
//! `copyup nameless` opens one for writing that has lost its name.
//!
//! It leaves its changes where they are. If another run ever found them, it would say something else.

mod shared;
mod shared_files;
mod shared_signals;
use core::ffi::CStr;
use shared::*;
use shared_files::*;
use shared_signals::*;

const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;
const TRUNCATE: u64 = number(76, 45);
const FCHMODAT: u64 = number(268, 53);
const LINKAT: u64 = number(265, 37);
const CLOCK_GETTIME: u64 = number(228, 113);
const NEITHER: u64 = 3;
const TO_WRITE: u64 = 2;
const SIGXFSZ: u64 = 25;
const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_NOFILE: u64 = 7;

const P: u64 = PAGE as u64;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;

const FROM_THE_IMAGE: &CStr = c"/etc/passwd";
/// The image has no other files. Nobody runs them here.
const SECOND: &CStr = c"/bin/sh";
const THIRD: &CStr = c"/bin/true";

fn write_at(file: u64, from: u64, bytes: &[u8]) -> i64 {
    let (at, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
    call(PWRITE64, [file, at, len, from])
}
/// The byte there, or the error. -1000 if the file ends before it.
fn byte_at(file: u64, from: u64) -> i64 {
    let mut byte = 0u8;
    match call(PREAD64, [file, &raw mut byte as u64, 1, from]) {
        1 => byte.into(),
        0 => -1000,
        error => error,
    }
}
#[track_caller]
fn map(file: u64, rights: u64, kind: u64) -> u64 {
    must(call(MMAP, [0, P, rights, kind, file, 0]))
}
fn get(at: u64) -> i64 {
    // SAFETY: a mapping of ours, and its file has that byte.
    unsafe { (at as *const u8).read_volatile() }.into()
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours that may be written.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn remove(path: &CStr, flags: u64) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, flags])
}
fn make_folder(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn rename(from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// 1 if both are the same file, by number and device.
fn same(one: &Stat, other: &Stat) -> i64 {
    (one.inode == other.inode && one.device == other.device).into()
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            writes_to_it();
            names();
            own()
        }
        b"mapped-later" => mapped_later(),
        b"opened" => who_copies(),
        b"changed" => changed(),
        b"emptied" => emptied(),
        b"maps" => maps(),
        b"limited" => limited(),
        b"nameless" => nameless(),
        _ => no_such_part(),
    }
}

/// Carrick will say something else here, on purpose: this case's facts have the reason.
fn mapped_later() {
    title(b"a file of the image, open for reading:");
    let old = must(open(FROM_THE_IMAGE, 0));
    say(b"  it begins with ", byte_at(old, 0));
    let file = must(open(FROM_THE_IMAGE, O_RDWR));
    say(b"somebody else writes one byte ", write_at(file, 0, b"N"));
    say(b"  whoever had it open reads ", byte_at(old, 0));
    say(
        b"  and finds in a mapping made only now ",
        get(map(old, ONLY_READ, SHARED)),
    );
}

fn writes_to_it() {
    title(b"a file of the image, open for reading and mapped:");
    let before = at(FROM_THE_IMAGE);
    let old = must(open(FROM_THE_IMAGE, 0));
    let [shared, private] = [SHARED, PRIVATE].map(|kind| map(old, ONLY_READ, kind));
    let untouched = map(old, ONLY_READ, SHARED);
    say(b"  it begins with ", byte_at(old, 0));
    say(b"  in memory ", get(shared));
    say(b"  in memory for this program alone ", get(private));

    title(b"somebody opens it for writing:");
    let file = must(open(FROM_THE_IMAGE, O_RDWR));
    say(b"  it's the same file ", same(&before, &at(FROM_THE_IMAGE)));
    say(b"and writes one byte ", write_at(file, 0, b"N"));
    say(b"  it's the same file ", same(&before, &at(FROM_THE_IMAGE)));
    say(b"  whoever had it open reads ", byte_at(old, 0));
    say(b"  and finds in memory ", get(shared));
    say(b"  in memory for this program alone ", get(private));
    say(b"  where nobody had touched it ", get(untouched));
    say(
        b"  whoever writes maps ",
        get(map(file, READ_WRITE, SHARED)),
    );

    say(b"it gets two bytes ", call(FTRUNCATE, [file, 2]));
    let Ok(now) = Stat::opened(old) else {
        stop(b"  no fstat ", 0)
    };
    say(b"  whoever had it open hears of so many ", now.size);
    say(b"  reads behind the end ", byte_at(old, 2));
    say(b"  and finds in memory ", get(shared));
    say(b"  its name goes ", remove(FROM_THE_IMAGE, 0));
    say(b"  and whoever had it open reads ", byte_at(old, 0));
    say(
        b"  and a new one is made ",
        opens(open(FROM_THE_IMAGE, O_CREAT | O_EXCL | O_RDWR)),
    );
    say(b"  it has so many bytes ", at(FROM_THE_IMAGE).size);
}

/// It gets one and has its old one back, or it hears EXDEV.
#[track_caller]
fn gets_another_name(folder: &CStr) {
    const EXDEV: i64 = -18;
    const ENOENT: i64 = -2;
    let before = at(folder);
    match rename(folder, c"/elsewhere") {
        0 => {
            if same(&before, &at(c"/elsewhere")) != 1 {
                stop(b"  it's another folder now ", 0)
            }
            if open(folder, 0) != ENOENT {
                stop(b"  its old name is still there ", 1)
            }
            must(rename(c"/elsewhere", folder));
        }
        EXDEV => (),
        other => stop(b"  no machine has said this yet: ", other),
    }
    title(b"    it gets one, or EXDEV")
}
fn names() {
    title(b"a folder of the image:");
    let before = at(c"/etc");
    say(b"  gets a new folder ", make_folder(c"/etc/new"));
    say(b"  it's the same one ", same(&before, &at(c"/etc")));
    title(b"  another name, for one with something in it and for an empty one:");
    for folder in [c"/var", c"/tmp"] {
        gets_another_name(folder)
    }
    say(
        b"  another name for a new one ",
        rename(c"/etc/new", c"/elsewhere"),
    );
    let before = at(c"/bin/true");
    say(
        b"  for a file of the image ",
        rename(c"/bin/true", c"/bin/false"),
    );
    say(
        b"  that's the same file ",
        same(&before, &at(c"/bin/false")),
    );
    say(
        b"  a folder with something in it goes ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
    say(
        b"  what is in it goes ",
        remove(c"/var/cache/apt", AT_REMOVEDIR),
    );
    say(
        b"  now the folder goes ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
    say(b"  it's made again ", make_folder(c"/var/cache"));
    say(
        b"  what was in it is there ",
        opens(open(c"/var/cache/apt", 0)),
    );
    say(
        b"  it's empty, so it goes again ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
}

fn own() {
    title(b"a new file, mapped twice, once for this program alone:");
    let file = must(open(c"/mine", O_CREAT | O_EXCL | O_RDWR));
    is(write_at(file, 0, &[b'a'; 1000]), 1000);
    let [shared, private] = [SHARED, PRIVATE].map(|kind| map(file, READ_WRITE, kind));
    put(private + 500, b'M');
    say(b"  it gets 200 bytes ", call(FTRUNCATE, [file, 200]));
    say(b"  its own byte behind the end ", get(private + 500));
    say(b"  the file's there ", get(shared + 500));
    put(shared + 500, b's');
    say(
        b"  one is written there, and the file gets 1000 bytes ",
        call(FTRUNCATE, [file, 1000]),
    );
    say(b"  its own byte ", get(private + 500));
    say(b"  the file has ", byte_at(file, 500));
}

/// A file, and what it said at first.
struct Watched<'a> {
    path: &'a CStr,
    then: Stat,
}
/// Waits until the clock by which files get their times has gone on. So two changes have two times. It sleeps longer than that clock stands still, so each run
/// makes as many calls.
fn the_clock_goes_on() {
    const REALTIME_COARSE: u64 = 5;
    let now = || {
        let mut time = [0i64; 2];
        must(call(CLOCK_GETTIME, [REALTIME_COARSE, &raw mut time as u64]));
        time
    };
    let before = now();
    while now() == before {
        let some = [0i64, 10_000_000];
        must(call(NANOSLEEP, [some.as_ptr() as u64, 0]));
    }
}
impl Watched<'_> {
    fn new(path: &CStr) -> Watched<'_> {
        the_clock_goes_on();
        let then = at(path);
        Watched { path, then }
    }
    /// Says what a call has answered, and what of the file is another than before.
    #[track_caller]
    fn says(&mut self, words: &[u8], answer: i64) {
        say(words, answer);
        let now = at(self.path);
        let other = |is: bool| i64::from(is);
        say(
            b"      its last change is a new one ",
            other(now.changed != self.then.changed),
        );
        let same = now.written == self.then.written
            && now.size == self.then.size
            && now.blocks == self.then.blocks
            && now.mode == self.then.mode
            && now.links == self.then.links
            && now.inode == self.then.inode;
        say(b"      something else is ", other(!same));
        self.then = now;
        the_clock_goes_on()
    }
}
/// An open of the file, which is closed at once.
#[track_caller]
fn looks(file: &mut Watched<'_>, words: &[u8], flags: u64) {
    let answer = open(file.path, flags);
    file.says(words, opens(answer))
}
fn truncate(path: &CStr, len: u64) -> i64 {
    call(TRUNCATE, [path.as_ptr() as u64, len])
}
/// This limit for this process. Gives back the one from before.
#[track_caller]
fn limit(which: u64, soft: u64) -> u64 {
    let mut old = [0u64; 2];
    must(call(PRLIMIT64, [0, which, 0, &raw mut old as u64]));
    let new = [soft, old[1]];
    must(call(PRLIMIT64, [0, which, &raw const new as u64, 0]));
    old[0]
}
/// Its path by the number of a descriptor.
fn by_number(file: u64) -> [u8; 16] {
    let mut path = *b"/proc/self/fd/0\0";
    if file > 9 {
        stop(b"  a number with one digit, and not ", file as i64)
    }
    path[14] += file as u8;
    path
}
fn open_by_number(file: u64, flags: u64) -> i64 {
    let path = by_number(file);
    let path = CStr::from_bytes_with_nul(&path).unwrap_or(c"");
    open(path, flags)
}

fn who_copies() {
    title(b"these don't copy a file of the image. It's opened");
    let file = &mut Watched::new(FROM_THE_IMAGE);
    looks(file, b"  for reading ", 0);
    looks(file, b"  for reading, or made ", O_CREAT);
    looks(file, b"  as a place, and for writing ", O_PATH | O_RDWR);
    looks(file, b"  for neither ", NEITHER);
    looks(
        file,
        b"  for writing, if it's new ",
        O_CREAT | O_EXCL | O_RDWR,
    );
    looks(
        file,
        b"  for writing, if it's a folder ",
        O_DIRECTORY | O_RDWR,
    );
    let free = must(open(c"/", O_PATH));
    must(call(CLOSE, [free]));
    let before = limit(RLIMIT_NOFILE, free);
    let answer = open(file.path, O_RDWR);
    let emptied = open(file.path, O_WRONLY | O_TRUNC);
    limit(RLIMIT_NOFILE, before);
    file.says(b"  for writing, and no number is free ", answer);
    file.says(b"  the same with O_TRUNC ", emptied);
    let may = call(FACCESSAT, [AT_FDCWD, file.path.as_ptr() as u64, TO_WRITE]);
    file.says(b"somebody asks whether they may write ", may);
    let answer = truncate(file.path, -1i64 as u64);
    file.says(b"it gets a length below 0 ", answer);

    title(b"these do. It's opened");
    looks(file, b"  for reading and writing ", O_RDWR);
    looks(file, b"  once more ", O_RDWR);
    let file = &mut Watched::new(SECOND);
    looks(file, b"  only for writing ", O_WRONLY);
    let file = &mut Watched::new(THIRD);
    looks(file, b"  for writing, or made ", O_CREAT | O_RDWR);
}
fn changed() {
    title(b"it's opened for writing by the number of somebody who only reads:");
    let file = &mut Watched::new(FROM_THE_IMAGE);
    let old = must(open(file.path, 0));
    let new = open_by_number(old, O_RDWR);
    file.says(b"  that goes ", (new >= 0).into());
    is(write_at(must(new), 0, b"N"), 1);
    say(b"      whoever only reads finds ", byte_at(old, 0));
    title(b"it's opened for writing after another change:");
    let file = &mut Watched::new(SECOND);
    let path = file.path.as_ptr() as u64;
    let answer = call(FCHMODAT, [AT_FDCWD, path, 0o600]);
    file.says(b"  it gets other rights ", answer);
    looks(file, b"  then it's opened ", O_RDWR);
    let file = &mut Watched::new(THIRD);
    let (old, new) = (file.path.as_ptr() as u64, c"/linked".as_ptr() as u64);
    let answer = call(LINKAT, [AT_FDCWD, old, AT_FDCWD, new, 0]);
    file.says(b"  it gets one more name ", answer);
    looks(file, b"  then it's opened ", O_RDWR);
}
fn emptied() {
    title(b"it's emptied, or stays as long as it was:");
    for (words, path, flags) in [
        (&b"  by an open for reading "[..], FROM_THE_IMAGE, O_TRUNC),
        (b"  by one for writing ", SECOND, O_TRUNC | O_WRONLY),
    ] {
        let before = at(path);
        the_clock_goes_on();
        say(words, opens(open(path, flags)));
        says_its_length(&before, path)
    }
    let before = at(THIRD);
    the_clock_goes_on();
    let same = truncate(THIRD, before.size as u64);
    say(b"  by its path, as long as it was ", same);
    says_its_length(&before, THIRD)
}
fn says_its_length(before: &Stat, path: &CStr) {
    let now = at(path);
    let is = |is: bool| i64::from(is);
    say(
        b"      it's as long as before ",
        is(now.size == before.size),
    );
    say(b"      it's empty ", is((now.size, now.blocks) == (0, 0)));
    let both = now.written != before.written && now.written == now.changed;
    say(b"      it was written and changed just now ", is(both))
}
fn maps() {
    title(b"who sees what is written in memory. Whoever writes has mapped it before:");
    let file = must(open(FROM_THE_IMAGE, O_RDWR));
    let [shared, private] = [SHARED, PRIVATE].map(|kind| map(file, ONLY_READ, kind));
    is(write_at(file, 0, b"N"), 1);
    say(b"  it has ", get(shared));
    say(
        b"  for this program alone, and nobody had touched it ",
        get(private),
    );
    title(b"somebody else opens it for reading, while it's open for writing:");
    let file = must(open(SECOND, O_RDWR));
    let reader = must(open(SECOND, 0));
    let mapped = map(reader, ONLY_READ, SHARED);
    is(write_at(file, 0, b"N"), 1);
    say(b"  they have ", get(mapped));
    title(b"it was open for writing, and was closed. Somebody maps it, and then it's written to:");
    must(call(CLOSE, [must(open(THIRD, O_RDWR))]));
    let reader = must(open(THIRD, 0));
    let mapped = map(reader, ONLY_READ, SHARED);
    let file = must(open(THIRD, O_RDWR));
    is(write_at(file, 0, b"N"), 1);
    say(b"  they have ", get(mapped));
}

/// On an overlay the copy counts as something that this program writes. Carrick will just open the file: this case's facts have the reason.
fn limited() {
    title(b"this program may make no file longer than 50 bytes, and the image has one:");
    say(b"  it has so many ", at(FROM_THE_IMAGE).size);
    block_only(only(SIGXFSZ));
    Action::heard(0).set(SIGXFSZ);
    limit(RLIMIT_FSIZE, 50);
    say(
        b"  it opens that for writing ",
        opens(open(FROM_THE_IMAGE, O_RDWR)),
    );
    block_only(0);
    say_heard(b"  so many signals have come ");
    say(
        b"  it opens that and empties it ",
        opens(open(FROM_THE_IMAGE, O_RDWR | O_TRUNC)),
    );
    say_heard(b"  so many signals have come ")
}

/// On an overlay a file of the image that has no name can't be copied any more. Carrick will open it: this case's facts have the reason.
fn nameless() {
    title(b"a file of the image, open for reading, loses its name:");
    let file = must(open(FROM_THE_IMAGE, 0));
    let links = || match Stat::opened(file) {
        Ok(stat) => stat.links as i64,
        Err(error) => error,
    };
    say(b"  so many names before ", links());
    say(b"  its name goes ", remove(FROM_THE_IMAGE, 0));
    say(b"  so many after ", links());
    say(
        b"  it's opened by its number for reading ",
        opens(open_by_number(file, 0)),
    );
    say(b"  and for writing ", opens(open_by_number(file, O_RDWR)));
}
