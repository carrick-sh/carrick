#![no_std]
#![no_main]

//! mlock(2) and munlock(2), with the other calls that know of locked memory: mmap(2) with `MAP_LOCKED`, mremap(2), madvise(2), munmap(2) and
//! fork(2). `filetofile` has each call by itself. This one has what they make of each other.
//!
//! **What the pages don't say:** mlock(2) is ENOMEM for more than the limit, and mmap(2) and mremap(2) are EAGAIN. All of them count the
//! same pages, and none twice. And once `mlock` has met a hole, or memory without rights, everything before that is locked all the same.
//!
//! Whether a page is locked shows in `MADV_DONTNEED`, which is EINVAL then.

mod shared;
use shared::*;

const MREMAP: u64 = number(25, 216);
const MINCORE: u64 = number(27, 232);
const MADVISE: u64 = number(28, 233);
const MLOCK: u64 = number(149, 228);
const MUNLOCK: u64 = number(150, 229);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
/// mmap(2) has the names.
const SHARED: u64 = 0x21;
const PRIVATE: u64 = 0x22;
const FIXED: u64 = 0x10;
const LOCKED: u64 = 0x2000;
const MAYMOVE: u64 = 1;
/// madvise(2).
const DONTNEED: u64 = 4;
const FREE: u64 = 8;
const DONTNEED_LOCKED: u64 = 24;
/// prlimit(2): so many bytes may stay in memory.
const MEMLOCK: u64 = 8;
/// What every program here may lock when it begins.
const MOST: u64 = 8 << 20;

fn may_lock(pages: u64) {
    let new = [pages * P, MOST];
    must(call(PRLIMIT64, [0, MEMLOCK, new.as_ptr() as u64]));
}
fn maps(pages: u64, rights: u64, flags: u64) -> i64 {
    call(MMAP, [0, pages * P, rights, flags, u64::MAX, 0])
}
fn map(pages: u64) -> u64 {
    must(maps(pages, READ_WRITE, PRIVATE))
}
fn unmap(at: u64, pages: u64) {
    must(call(MUNMAP, [at, pages * P]));
}
fn lock(at: u64, pages: u64) -> i64 {
    call(MLOCK, [at, pages * P])
}
fn unlock(at: u64, pages: u64) -> i64 {
    call(MUNLOCK, [at, pages * P])
}
fn advise(at: u64, pages: u64, advice: u64) -> i64 {
    call(MADVISE, [at, pages * P, advice])
}
/// Only whether it could: an address is different each time.
fn could(answer: i64) -> i64 {
    if answer > 0 { 0 } else { answer }
}
/// Whether the page is in memory: 0 or 1, or the error.
fn is_in(at: u64) -> i64 {
    let mut page = 0u8;
    match call(MINCORE, [at, P, &raw mut page as u64]) {
        0 => (page & 1).into(),
        error => error,
    }
}
/// How many of these pages can't go, one after the other.
fn say_locked(words: &[u8], at: u64, pages: u64) {
    let is_locked = |page: &u64| advise(at + page * P, 1, DONTNEED) == -22;
    say(words, (0..pages).filter(is_locked).count() as i64)
}

fn one_limit_for_all() {
    title(b"it may lock 16 pages, and 10 are locked by mmap");
    may_lock(16);
    let ten = must(maps(10, READ_WRITE, PRIVATE | LOCKED));
    say(b"  the last one is in ", is_in(ten + 9 * P));
    let seven = map(7);
    say(b"  mlock of 7 more ", lock(seven, 7));
    say(b"  of 6 more ", lock(seven, 6));
    say(
        b"  mmap of 1 more ",
        could(maps(1, READ_WRITE, PRIVATE | LOCKED)),
    );
    let args = [ten, P, READ_WRITE, PRIVATE | FIXED | LOCKED, u64::MAX, 0];
    say(
        b"  the same in the place of one of them ",
        could(call(MMAP, args)),
    );
    say(b"  mlock of all 10 again ", lock(ten, 10));
    say(b"  of these 10 and a hole behind them ", {
        let to = ten + 9 * P;
        unmap(to, 1);
        lock(ten, 10)
    });
    say_locked(b"  so many of them are locked ", ten, 9);
    say(
        b"  one has gone, and there is room for 1 ",
        lock(seven + 6 * P, 1),
    );
    say(b"  MAP_LOCKED without rights, once 1 is unlocked ", {
        must(unlock(seven, 1));
        could(maps(1, NONE, PRIVATE | LOCKED))
    });
    say(b"  and mlock of 1 more ", lock(seven, 1));

    title(b"a child of that");
    let child = fork();
    if child == 0 {
        say_locked(b"  so many of its 9 pages are locked ", ten, 9);
        say(b"  it may lock 16 itself ", lock(map(16), 16));
        exit(0)
    }
    ended(child, 0);
    say_locked(b"  its parent has ", ten, 9);
}
fn over_a_hole() {
    title(b"mlock over a hole");
    let at = map(4);
    unmap(at + 2 * P, 1);
    say(b"  the answer ", lock(at, 4));
    say_locked(b"  so many of the two before it are locked ", at, 2);
    say_locked(b"  and behind it ", at + 3 * P, 1);
    must(lock(at + 3 * P, 1));
    say(
        b"  munlock, once the page behind it is locked too ",
        unlock(at, 4),
    );
    say_locked(b"  so many of the two are locked ", at, 2);
    say_locked(b"  and behind it ", at + 3 * P, 1);
    title(b"mlock, and the second of three pages has no rights");
    let at = map(3);
    must(call(MPROTECT, [at + P, P, NONE]));
    say(b"  the answer ", lock(at, 3));
    for page in 0..3 {
        say(b"  a page is in ", is_in(at + page * P));
    }
    say_locked(b"  so many are locked ", at, 3);
    title(b"mlock from a hole on");
    let at = map(2);
    unmap(at, 1);
    say(b"  the answer ", lock(at, 2));
    say_locked(b"  the page behind it is locked ", at + P, 1);
}
fn with_advice() {
    title(b"madvise for a locked page");
    let at = map(1);
    must(lock(at, 1));
    say(b"  DONTNEED ", advise(at, 1, DONTNEED));
    say(b"  FREE ", advise(at, 1, FREE));
    say(b"  DONTNEED_LOCKED ", advise(at, 1, DONTNEED_LOCKED));
    say(b"  it's in ", is_in(at));
    say(b"  and then DONTNEED ", advise(at, 1, DONTNEED));
    must(call(MPROTECT, [at, P, ONLY_READ]));
    say(b"  with other rights ", advise(at, 1, DONTNEED));
    must(unlock(at, 1));
    say(b"  unlocked ", advise(at, 1, DONTNEED));
    say(b"  shared memory ", {
        let at = must(maps(1, READ_WRITE, SHARED | LOCKED));
        advise(at, 1, DONTNEED)
    });
}
fn longer() {
    title(b"mremap of 2 locked pages");
    let at = map(4);
    unmap(at + 2 * P, 2);
    must(lock(at, 2));
    let at = must(call(MREMAP, [at, 2 * P, 4 * P, MAYMOVE, 0]));
    say(b"  to 4, and the last one is in ", is_in(at + 3 * P));
    say_locked(b"  so many are locked ", at, 4);
    let moves = |from: u64, to: u64| could(call(MREMAP, [at, from * P, to * P, MAYMOVE, 0]));
    say(b"  to 2 ", moves(4, 2));
    may_lock(3);
    say(b"  to 4, and it may have fewer ", moves(2, 4));
    say(b"  to 3 ", moves(2, 3));
    may_lock(0);
    say(b"  to 2, and it may have none ", moves(3, 2));
    say(b"  to 3 ", moves(2, 3));
}
/// mremap(2) with `MREMAP_DONTUNMAP` leaves the old place mapped.
fn one_place_stays() {
    const DONTUNMAP: u64 = 4;
    title(b"a locked page moves, and its old place stays");
    let at = map(1);
    must(lock(at, 1));
    // That it's in two places for a moment doesn't count.
    may_lock(1);
    let to = must(call(MREMAP, [at, P, P, MAYMOVE | DONTUNMAP, 0]));
    may_lock(4);
    say_locked(b"  the old one is locked ", at, 1);
    say_locked(b"  the new one ", to, 1);
    title(b"2 locked pages may be 3, and the process has as many as it may");
    let at = map(4);
    unmap(at + 2 * P, 2);
    must(lock(at, 2));
    const AS: u64 = 9;
    let new = [P, u64::MAX];
    must(call(PRLIMIT64, [0, AS, new.as_ptr() as u64]));
    for to in [3, 4] {
        say(b"  it gets longer ", {
            could(call(MREMAP, [at, 2 * P, to * P, 0, 0]))
        })
    }
}
/// madvise(2), `MADV_WIPEONFORK`. The mapping keeps that in a child, and its own child finds zeros too.
fn wiped_too() {
    const WIPEONFORK: u64 = 18;
    title(b"two pages are locked, and a child finds zeros in the first one");
    let at = map(2);
    must(lock(at, 2));
    must(advise(at, 1, WIPEONFORK));
    for page in 0..2 {
        put(at + page * P, b'a')
    }
    let child = fork();
    if child == 0 {
        see(b"  a child has ", at, 2);
        say_locked(b"  so many of them are locked ", at + P, 1);
        put(at, b'b');
        let its_own = fork();
        if its_own == 0 {
            see(b"  and its own child ", at, 1);
            exit(0)
        }
        ended(its_own, 0);
        see(b"  the child has still ", at, 1);
        exit(0)
    }
    ended(child, 0);
    see(b"  its parent ", at, 2);
    say_locked(b"  so many of them are locked ", at, 2)
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours that may be written.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn nobody_may() {
    title(b"nobody may lock any more");
    may_lock(0);
    let one = map(1);
    say(b"  mlock ", lock(one, 1));
    say(b"  of nothing ", lock(one, 0));
    say(b"  munlock ", unlock(one, 1));
    say(
        b"  MAP_LOCKED ",
        could(maps(1, READ_WRITE, PRIVATE | LOCKED)),
    );
}
fn places() {
    title(b"places");
    may_lock(4);
    say(b"  mlock in the kernel's half ", lock(KERNELS, 1));
    say(b"  of nothing there ", lock(KERNELS, 0));
    say(b"  munlock there ", unlock(KERNELS, 1));
    say(
        b"  mlock up to where all addresses end ",
        lock(0u64.wrapping_sub(P), 1),
    );
    say(b"  munlock ", unlock(0u64.wrapping_sub(P), 1));
    say(b"  and a page further ", lock(0u64.wrapping_sub(P), 2));
    say(b"  munlock ", unlock(0u64.wrapping_sub(P), 2));
    say(b"  ten bytes over the end of a page ", {
        let at = map(2);
        must(call(MLOCK, [at + P - 5, 10]));
        is_in(at) + is_in(at + P)
    });
}
/// In a child of its own, which has nothing that is locked.
fn alone(does: fn()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

pub fn main(_: Start) {
    alone(one_limit_for_all);
    alone(over_a_hole);
    alone(with_advice);
    alone(longer);
    alone(one_place_stays);
    alone(wiped_too);
    alone(nobody_may);
    alone(places);
}
