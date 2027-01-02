#![no_std]
#![no_main]

//! Calls about files that never wait for anybody: copy_file_range(2), sendfile(2) from one file to another, sync_file_range(2), and mlock(2) with
//! munlock(2). Without an argument it asks in `/a`, a tree in memory, and `/b` is a second one. With `root` it asks in a folder of the container's own
//! root. What these calls do with a pipe is in `filetopipe`.
//!
//! **What the pages don't say:** two ranges of one file end where the file does, and only then it counts whether they overlap. `sendfile` from a file
//! to its own end goes on through the bytes that it has just written. And whoever goes past the end of a file with `mlock` hears ENOMEM.

mod shared;
mod shared_copies;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_copies::*;
use shared_files::*;
use shared_signals::limit;

const COPY_FILE_RANGE: u64 = number(326, 285);
const SYNC_FILE_RANGE: u64 = number(277, 84);
const MINCORE: u64 = number(27, 232);
const SETRESUID: u64 = number(117, 147);
const SETRESGID: u64 = number(119, 149);
const MLOCK: u64 = number(149, 228);
const MUNLOCK: u64 = number(150, 229);

/// So long is the file from which most is copied.
const LONG: u64 = 10_000;
const LARGEST: i64 = i64::MAX;

fn copies(from: u64, to: u64, len: u64) -> i64 {
    call(COPY_FILE_RANGE, [from, 0, to, 0, len, 0])
}
/// The same with a place for each side, and where the two places are afterwards.
fn copies_at(from: (u64, i64), to: (u64, i64), len: u64) -> (i64, [i64; 2]) {
    let mut places = [from.1, to.1];
    let [one, other] = places.each_mut().map(|place| &raw mut *place as u64);
    let answer = call(COPY_FILE_RANGE, [from.0, one, to.0, other, len, 0]);
    (answer, places)
}
fn sends(to: u64, from: u64, len: u64) -> i64 {
    call(SENDFILE, [to, from, 0, len])
}
fn sends_from(to: u64, (from, mut place): (u64, i64), len: u64) -> (i64, i64) {
    let answer = call(SENDFILE, [to, from, &raw mut place as u64, len]);
    (answer, place)
}

/// What can be in the place of a file, for both calls.
struct Others {
    from: u64,
    to: u64,
    only_read: u64,
    only_written: u64,
    appends: u64,
    only_named: u64,
    folder: u64,
    pipe: [u64; 2],
    zero: u64,
    null: u64,
    made_up: u64,
}
impl Others {
    #[track_caller]
    fn new(names: &Names) -> Others {
        let opened = |path, flags| must(open(path, flags));
        let from = file_of(names.from, LONG);
        let to = file_of(names.to, 0);
        let pipe = pair(0);
        Others {
            from,
            to,
            only_read: opened(names.from, 0),
            only_written: opened(names.to, O_WRONLY),
            appends: opened(names.to, O_WRONLY | O_APPEND),
            only_named: opened(names.from, O_PATH),
            folder: opened(names.folder, 0),
            pipe,
            zero: opened(c"/dev/zero", O_RDWR),
            null: opened(c"/dev/null", O_RDWR),
            made_up: opened(c"/proc/self/stat", 0),
        }
    }
}

pub fn main(start: Start) {
    let names = Names::of(start);
    copies_go_well(&names);
    copies_are_refused(&names);
    other_trees(&names);
    sendfile_goes_well(&names);
    sendfile_is_refused(&names);
    if names.are_in_memory() {
        a_full_tree();
        the_largest_place(&names)
    }
    out_to_the_disk(&names);
    memory_that_stays(&names);
}

fn copies_go_well(names: &Names) {
    title(b"copy_file_range from a file of 10000 bytes:");
    let (from, to) = (file_of(names.from, LONG), file_of(names.to, 0));
    say(b"  4000 bytes ", copies(from, to, 4000));
    say(b"    the first file's position ", position(from));
    say(b"    the second one's ", position(to));
    say(b"    it's as long as ", length(to));
    say(b"  more than there is ", copies(from, to, 100_000));
    say(b"    all of it is right ", has(to, 0, LONG, 0));
    say(b"  at its end ", copies(from, to, 100));
    goes_to(from, 0);
    say(b"  0 bytes ", copies(from, to, 0));
    goes_to(to, 0);
    say(
        b"  as many as a number can say ",
        copies(from, to, u64::MAX),
    );
    title(b"  with places of its own:");
    goes_to(from, 7);
    goes_to(to, 8);
    let (answer, [one, other]) = copies_at((from, 5000), (to, 20_000), 100);
    say(b"    100 bytes ", answer);
    say(b"    the first place ", one);
    say(b"    the second ", other);
    say(b"    the first position ", position(from));
    say(b"    the second ", position(to));
    say(b"    they are right ", has(to, 20_000, 100, 5000));
    say(b"    where nobody has written ", byte_at(to, 15_000));
    let (answer, [one, _]) = copies_at((from, 20_000), (to, 0), 100);
    say(b"    from behind the end ", answer);
    say(b"    its place ", one);
    close(to);
    title(b"  from a file to itself:");
    let (answer, places) = copies_at((from, 0), (from, 100), 100);
    say(b"    side by side ", answer);
    say(b"    the places ", places[0]);
    say(b"    ", places[1]);
    say(b"    they are right ", has(from, 100, 100, 0));
    say(
        b"    one over the other ",
        copies_at((from, 0), (from, 50), 100).0,
    );
    say(
        b"    both the same ",
        copies_at((from, 0), (from, 0), 100).0,
    );
    say(
        b"    over each other only behind the end ",
        copies_at((from, 0), (from, 9_950), 20_000).0,
    );
    let to_its_end = copies_at((from, 0), (from, LONG as i64), 20_000).0;
    say(b"    to its end, and more than there is ", to_its_end);
    say(b"    it's as long as ", length(from));
    close(from)
}

fn copies_are_refused(names: &Names) {
    title(b"copy_file_range, and what it can't copy:");
    let it = Others::new(names);
    let (from, to) = (it.from, it.to);
    for (words, from, to) in [
        (
            &b"  to a file that is open to append "[..],
            from,
            it.appends,
        ),
        (b"  to one that is open to read ", from, it.only_read),
        (b"  from one that is open to write ", it.only_written, to),
        (b"  from one that is open with O_PATH ", it.only_named, to),
        (b"  from a folder ", it.folder, to),
        (b"  to a folder ", from, it.folder),
        (b"  from a pipe ", it.pipe[0], to),
        (b"  to a pipe ", from, it.pipe[1]),
        (b"  from /dev/zero ", it.zero, to),
        (b"  to /dev/null ", from, it.null),
        (b"  from a made-up file ", it.made_up, to),
        (b"  from what isn't open ", NOBODY, to),
    ] {
        say(words, copies(from, to, 10));
    }
    let flagged = |flags| call(COPY_FILE_RANGE, [from, 0, to, 0, 10, flags]);
    say(b"  with a flag ", flagged(1));
    say(
        b"  from a place below 0 ",
        copies_at((from, -1), (to, 0), 10).0,
    );
    say(
        b"  to a place below 0 ",
        copies_at((from, 0), (to, -1), 10).0,
    );
    let (answer, _) = copies_at((from, LARGEST - 15), (to, 0), 100);
    say(b"  from nearly the largest place ", answer);
    let at = |from_place, to_place| {
        let args = [from, from_place, to, to_place, 10, 0];
        call(COPY_FILE_RANGE, args)
    };
    say(b"  a place that nobody can read ", at(NOWHERE, 0));
    say(b"  and the other one ", at(0, NOWHERE));
    say(b"  nothing was written ", length(to));
    it.close()
}
impl Others {
    #[track_caller]
    fn close(self) {
        let [out, into] = self.pipe;
        for one in [
            self.from,
            self.to,
            self.only_read,
            self.only_written,
            self.appends,
            self.only_named,
            self.folder,
            out,
            into,
            self.zero,
            self.null,
            self.made_up,
        ] {
            close(one)
        }
    }
}

fn other_trees(names: &Names) {
    title(b"from one tree to another:");
    let from = file_of(names.from, LONG);
    let elsewhere = file_of(names.elsewhere, 0);
    say(b"  copy_file_range ", copies(from, elsewhere, 100));
    say(b"  sendfile ", sends(elsewhere, from, 100));
    say(b"  they are right ", has(elsewhere, 0, 100, 0));
    close(elsewhere);
    close(from);
    title(b"from a file of the image:");
    let image = must(open(c"/etc/passwd", 0));
    let to = file_of(names.to, 0);
    say(b"  copy_file_range ", copies(image, to, 10));
    say(b"  sendfile ", sends(to, image, 10));
    close(image);
    close(to)
}

fn sendfile_goes_well(names: &Names) {
    title(b"sendfile from a file of 10000 bytes to another one:");
    let (from, to) = (file_of(names.from, LONG), file_of(names.to, 0));
    say(b"  4000 bytes ", sends(to, from, 4000));
    say(b"    the first file's position ", position(from));
    say(b"    the second one's ", position(to));
    say(b"  more than there is ", sends(to, from, 100_000));
    say(b"    all of it is right ", has(to, 0, LONG, 0));
    say(b"  at its end ", sends(to, from, 100));
    say(b"  0 bytes ", sends(to, from, 0));
    goes_to(from, 7);
    let (answer, place) = sends_from(to, (from, 5000), 100);
    say(b"  from a place of its own ", answer);
    say(b"    the place ", place);
    say(b"    the position ", position(from));
    say(b"    they are right ", has(to, LONG, 100, 5000));
    say(
        b"  from a place behind the end ",
        sends_from(to, (from, 50_000), 100).0,
    );
    close(to);
    title(b"  from a file to itself:");
    let itself = must(open(names.from, O_RDWR));
    goes_to(from, 0);
    goes_to(itself, LONG);
    say(b"    30000 bytes to its end ", sends(itself, from, 30_000));
    say(b"    it's as long as ", length(from));
    let all_alike = [1, 2, 3].map(|which| has(from, which * LONG, LONG, 0));
    say(
        b"    so many more times it has what it had ",
        all_alike.iter().sum(),
    );
    goes_to(from, 0);
    goes_to(itself, 10);
    say(b"    one over the other ", sends(itself, from, 100));
    close(itself);
    close(from)
}

fn sendfile_is_refused(names: &Names) {
    title(b"sendfile, and what it can't send:");
    let it = Others::new(names);
    let (from, to) = (it.from, it.to);
    for (words, from, to) in [
        (
            &b"  to a file that is open to append "[..],
            from,
            it.appends,
        ),
        (b"  to one that is open to read ", from, it.only_read),
        (b"  from one that is open to write ", it.only_written, to),
        (b"  from one that is open with O_PATH ", it.only_named, to),
        (b"  from a folder ", it.folder, to),
        (b"  to a folder ", from, it.folder),
        (b"  from a pipe ", it.pipe[0], to),
        (b"  from a made-up file ", it.made_up, to),
        (b"  from /dev/null ", it.null, to),
        (b"  from what isn't open ", NOBODY, to),
    ] {
        say(words, sends(to, from, 10));
    }
    say(b"  from a place below 0 ", sends_from(to, (from, -1), 10).0);
    say(
        b"  a place that nobody can read ",
        call(SENDFILE, [to, from, NOWHERE, 10]),
    );
    say(b"  a count below 0 ", sends(to, from, u64::MAX));
    say(b"  nothing was written ", length(to));
    title(b"and what it can:");
    say(b"  from /dev/zero ", sends(to, it.zero, 10));
    say(b"  that is ", byte_at(to, 9));
    say(b"  to /dev/null ", sends(it.null, from, 10));
    it.close()
}

fn a_full_tree() {
    const PAGES: u64 = 25;
    title(b"a tree that has room for 25 more pages:");
    let full = fills_all_but(c"/b/full", PAGES);
    let much = file_of(c"/a/much", MUCH);
    let to = file_of(c"/b/to", 0);
    say(b"  sendfile of 300000 bytes ", sends(to, much, MUCH));
    say(b"    the position ", position(much));
    say(b"    they are right ", has(to, 0, PAGES * P, 0));
    say(b"  once more ", sends(to, much, MUCH));
    say(b"    the position ", position(much));
    must(call(FTRUNCATE, [full, length(full) as u64 - P]));
    title(b"  one page more:");
    let third = file_of(c"/b/third", 0);
    goes_to(to, 0);
    say(b"    copy_file_range of three ", copies(to, third, 3 * P));
    say(b"    the first position ", position(to));
    say(b"    the second ", position(third));
    say(b"    once more ", copies(to, third, 3 * P));
    for file in [full, much, to, third] {
        close(file)
    }
}

/// A tree in memory can have a file of any length. Another one may have a limit, so nobody asks there.
fn the_largest_place(names: &Names) {
    title(b"to nearly the largest place:");
    let (from, to) = (file_of(names.from, LONG), file_of(names.to, 0));
    let largest = LARGEST - 15;
    say(
        b"  copy_file_range of 100 bytes ",
        copies_at((from, 0), (to, largest), 100).0,
    );
    say(
        b"  and no file is longer than this one ",
        is(length(to), LARGEST as u64),
    );
    goes_to(to, LARGEST as u64);
    say(b"  sendfile at the largest one ", sends(to, from, 100));
    close(from);
    close(to)
}

fn out_to_the_disk(names: &Names) {
    title(b"sync_file_range:");
    let it = Others::new(names);
    let syncs = |file, from: i64, len: i64, flags| {
        call(SYNC_FILE_RANGE, [file, from as u64, len as u64, flags])
    };
    for (words, file) in [
        (&b"  a file "[..], it.from),
        (b"  one that is open to read ", it.only_read),
        (b"  a folder ", it.folder),
        (b"  O_PATH ", it.only_named),
        (b"  a pipe ", it.pipe[0]),
        (b"  /dev/null ", it.null),
        (b"  what isn't open ", NOBODY),
    ] {
        say(words, syncs(file, 0, 0, 2));
    }
    let file = it.from;
    say(b"  no flag ", syncs(file, 0, 0, 0));
    say(b"  all three flags ", syncs(file, 0, LONG as i64, 7));
    say(b"  a flag that nobody knows ", syncs(file, 0, 0, 8));
    say(b"  behind the end ", syncs(file, 50_000, 10, 2));
    say(b"  a place below 0 ", syncs(file, -1, 10, 2));
    say(b"  a length below 0 ", syncs(file, 10, -1, 2));
    say(
        b"  an end above the largest place ",
        syncs(file, LARGEST - 255, 4096, 2),
    );
    it.close()
}

const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const PRIVATE_ANONYMOUS: u64 = 0x22;
/// getrlimit(2): so many bytes may stay in memory.
const RLIMIT_MEMLOCK: u64 = 8;
/// It may lock so many pages.
const MAY_LOCK: u64 = 16;

#[track_caller]
fn map(pages: u64, rights: u64) -> u64 {
    let args = [0, pages * P, rights, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
/// Three pages, and the one in the middle isn't there. The next mapping may go into the hole, so whoever asks about it does so at once.
#[track_caller]
fn around_a_hole() -> u64 {
    let three = map(3, READ_WRITE);
    must(call(MUNMAP, [three + P, P]));
    three
}
fn lock(at: u64, len: u64) -> i64 {
    call(MLOCK, [at, len])
}
fn unlock(at: u64, len: u64) -> i64 {
    call(MUNLOCK, [at, len])
}
/// Whether the page is in memory: 0 or 1, or the error.
fn is_in(at: u64) -> i64 {
    let mut page = 0u8;
    match call(MINCORE, [at, P, &raw mut page as u64]) {
        0 => (page & 1).into(),
        error => error,
    }
}
/// A child does this as an ordinary user who may lock [`MAY_LOCK`] pages. So nothing depends on what root may here.
#[track_caller]
fn as_a_user(does: impl FnOnce()) {
    const USER: u64 = 1000;
    let child = fork();
    if child == 0 {
        limit(RLIMIT_MEMLOCK, MAY_LOCK * P);
        must(call(SETRESGID, [USER, USER, USER]));
        must(call(SETRESUID, [USER, USER, USER]));
        does();
        exit(0)
    }
    ended(child, 0)
}

fn memory_that_stays(names: &Names) {
    let file = file_of(names.to, 100);
    as_a_user(|| {
        title(b"mlock:");
        let two = map(2, READ_WRITE);
        say(b"  a page that nobody has touched is in ", is_in(two));
        say(b"  one of two pages ", lock(two, P));
        say(b"    it's in ", is_in(two));
        say(b"    and the other one ", is_in(two + P));
        say(b"  ten bytes, and not from a page's beginning ", {
            lock(two + P + 1, 10)
        });
        say(b"    that page is in ", is_in(two + P));
        let three = around_a_hole();
        say(b"  over a hole ", lock(three, 3 * P));
        say(b"    the page before it is in ", is_in(three));
        say(b"    the page behind it ", is_in(three + 2 * P));
        say(b"  0 bytes in the hole ", lock(three + P, 0));
        say(b"  a length that wraps to 0 ", lock(two, u64::MAX));
        say(
            b"  memory that one may only read ",
            lock(map(1, ONLY_READ), P),
        );
        say(b"  memory without rights ", lock(map(1, NONE), P));
        for (words, kind) in [
            (&b"  two pages of a file of 100 bytes, shared "[..], SHARED),
            (b"  the same, for oneself ", PRIVATE),
        ] {
            let at = must(call(MMAP, [0, 2 * P, READ_WRITE, kind, file, 0]));
            say(words, lock(at, 2 * P));
            say(b"    only the first one ", lock(at, P));
            say(b"    it's in ", is_in(at));
        }
        title(b"munlock:");
        say(b"  both pages ", unlock(two, 2 * P));
        say(b"  once more ", unlock(two, 2 * P));
        say(b"    they are in still ", is_in(two));
        say(b"  over a hole ", unlock(around_a_hole(), 3 * P));
        say(b"  memory without rights ", unlock(map(1, NONE), P));
        say(
            b"  a length that wraps ",
            unlock(two, (2 * P).wrapping_neg()),
        );
    });
    as_a_user(|| {
        title(b"somebody who may lock 16 pages:");
        let all = map(MAY_LOCK + 1, READ_WRITE);
        let the_last = all + MAY_LOCK * P;
        say(b"  17 pages ", lock(all, (MAY_LOCK + 1) * P));
        say(b"    the first one is in ", is_in(all));
        say(b"  16 pages ", lock(all, MAY_LOCK * P));
        say(b"  the same again ", lock(all, MAY_LOCK * P));
        say(b"  one more ", lock(the_last, P));
        say(b"  one goes ", unlock(all, P));
        say(b"  and then one more ", lock(the_last, P));
        limit(RLIMIT_MEMLOCK, 0);
        say(b"  nobody may lock any more ", lock(all, P));
        say(b"  and unlock ", unlock(all, (MAY_LOCK + 1) * P));
    });
    close(file)
}
