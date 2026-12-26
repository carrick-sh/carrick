#![no_std]
#![no_main]

//! A thread sleeps on a number, and then something happens to the page where that is: it moves, or it is given back, or nobody may use it
//! any more. futex(2) says that a futex shared by processes is known by its place in memory, and one with FUTEX_PRIVATE_FLAG by its
//! address. It doesn't say whether the sleeper can still be woken then, and from where.
//!
//! - `futex_pages` asks about memory of one process.
//! - `futex_pages shared` asks about a page that is at two addresses.
//! - `futex_pages files` asks about a page of a file.
//!
//! Each row is a child, so that a sleeper whom nobody can reach ends with it.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_futex;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_signals::*;

const MADVISE: u64 = number(28, 233);
const MREMAP: u64 = number(25, 216);

const NOTHING: u64 = 0;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const LEN: u64 = PAGE as u64;

/// A new page with zeros.
#[track_caller]
fn page(kind: u64) -> u64 {
    must(call(
        MMAP,
        [0, LEN, READ_WRITE, kind | MAP_ANONYMOUS, u64::MAX, 0],
    ))
}
/// The same, at this address.
#[track_caller]
fn page_at(at: u64, kind: u64) {
    let kind = kind | MAP_ANONYMOUS | MAP_FIXED;
    must(call(MMAP, [at, LEN, READ_WRITE, kind, u64::MAX, 0]));
}
#[track_caller]
fn moves(from: u64) -> u64 {
    const MAYMOVE_AND_FIXED: u64 = 3;
    // Something is at the new address already, and has to go.
    let to = page(MAP_PRIVATE);
    must(call(MREMAP, [from, LEN, LEN, MAYMOVE_AND_FIXED, to]))
}
#[track_caller]
fn may(at: u64, rights: u64) {
    must(call(MPROTECT, [at, LEN, rights]));
}
fn number_at(at: u64) -> u64 {
    // SAFETY: there is a page, and one may read it.
    unsafe { (at as *const u32).read_volatile() }.into()
}

/// What happens to the page. The answer is where somebody else might look for the sleeper.
type Event = fn(u64) -> u64;

/// With the flag and without: somebody sleeps in such a page, and then this happens to it. Who finds the sleeper? If there is a second
/// address, another child asks there, because the first one's sleeper is awake by then.
fn ask(words: &[u8], makes: impl Fn() -> u64, event: Event) {
    title(words);
    for (words, private) in [
        (&b"  with FUTEX_PRIVATE_FLAG"[..], PRIVATE),
        (b"  without", 0),
    ] {
        title(words);
        let looks = |there: fn([u64; 2]) -> u64| {
            let child = fork();
            if child == 0 {
                let at = makes();
                let sleeper = Asleep::thread([at, private, number_at(at), 0, 0, 0]);
                let both = [at, event(at)];
                look(there(both), private, sleeper);
                exit(if both[0] == both[1] { ONE } else { TWO })
            }
            end_of(child) >> 8
        };
        // How many addresses there are. 1 is the end of a program that can't go on.
        const ONE: u64 = 3;
        const TWO: u64 = 4;
        match looks(|[at, _]| at).into() {
            ONE => {}
            TWO => {
                title(b"    from the other address");
                if u64::from(looks(|[_, other]| other)) != TWO {
                    stop(b"  the other address has gone ", 0)
                }
            }
            other => stop(b"  a child has ended with ", other as i64),
        }
    }
}
fn look(there: u64, private: u64, sleeper: Asleep) {
    say(b"    so many sleep there ", sleep_at(there, private));
    let woken = wake(there, private, ALL);
    say(b"    a wake says ", woken);
    if woken > 0 {
        say(b"    the sleeper's call says ", sleeper.answer())
    } else {
        say(
            b"    the sleeper's call has come back ",
            sleeper.said().is_some().into(),
        )
    }
}

fn of_one_process() {
    let own = || page(MAP_PRIVATE);
    ask(b"nothing happens", own, |at| at);
    ask(b"munmap", own, |at| {
        must(call(MUNMAP, [at, LEN]));
        at
    });
    ask(b"munmap, and a new page is there", own, |at| {
        must(call(MUNMAP, [at, LEN]));
        page_at(at, MAP_PRIVATE);
        at
    });
    ask(
        b"a new page takes its place, for processes to share",
        own,
        |at| {
            page_at(at, MAP_SHARED);
            at
        },
    );
    ask(b"MADV_DONTNEED", own, |at| {
        const DONTNEED: u64 = 4;
        must(call(MADVISE, [at, LEN, DONTNEED]));
        at
    });
    ask(b"nobody may use it any more: mprotect", own, |at| {
        may(at, NOTHING);
        at
    });
    ask(b"  and then one may again", own, |at| {
        may(at, NOTHING);
        may(at, READ_WRITE);
        at
    });
    ask(b"one may only read it", own, |at| {
        may(at, READ_ONLY);
        at
    });
    ask(b"mremap moves it", own, moves);
    ask(b"mremap moves it, and a new page is there", own, |at| {
        let to = moves(at);
        page_at(at, MAP_PRIVATE);
        to
    });
    ask(b"mremap moves it away and back", own, |at| {
        const MAYMOVE_AND_FIXED: u64 = 3;
        let to = moves(at);
        must(call(MREMAP, [to, LEN, LEN, MAYMOVE_AND_FIXED, at]))
    });
    ask(
        b"a child is made, and then this process writes to the page",
        own,
        |at| {
            let has_written = Pipe::new();
            let child = fork();
            if child == 0 {
                // It has the page too until then, so the writer gets another one.
                has_written.reader().take();
                for (words, private) in [
                    (&b"    in the child, with the flag "[..], PRIVATE),
                    (b"    and without ", 0),
                ] {
                    say(words, sleep_at(at, private));
                }
                exit(0)
            }
            // SAFETY: the page is there, and nobody else uses this part.
            unsafe { ((at + 8) as *mut u32).write_volatile(1) };
            has_written.writer().give(1);
            ended(child, 0);
            at
        },
    );
}

/// "If the value of old_size is zero, and old_address refers to a shareable mapping, then mremap() will create a new mapping of the same
/// pages."
#[track_caller]
fn once_more(at: u64) -> u64 {
    const MAYMOVE: u64 = 1;
    must(call(MREMAP, [at, 0, LEN, MAYMOVE]))
}
fn of_several() {
    let together = || page(MAP_SHARED);
    ask(
        b"a shared page is at a second address: mremap",
        together,
        once_more,
    );
    ask(b"  and the first one goes", together, |at| {
        let other = once_more(at);
        must(call(MUNMAP, [at, LEN]));
        other
    });
    ask(b"a shared page moves", together, moves);
    ask(b"nobody may use the first address", together, |at| {
        let other = once_more(at);
        may(at, NOTHING);
        other
    });
    let at = page(MAP_SHARED);
    may(at, READ_ONLY);
    read_only(b"one may only read a shared page", at);

    title(b"a child sleeps on a shared page, which it has at another address");
    let at = page(MAP_SHARED);
    let child_sleeps = |before: fn(u64) -> u64, words: &[u8]| {
        title(words);
        let answer = Together::new();
        let child = fork();
        if child == 0 {
            let at = before(at);
            let sleeper = Asleep::thread([at, 0, 0, 0, 0, 0]);
            must(call(MUNMAP, [at, LEN]));
            answer.add();
            exit(sleeper.answer().unsigned_abs())
        }
        until(|| {
            still_runs(child);
            answer.get() == 1
        });
        say(b"    its parent finds so many ", sleep_at(at, 0));
        say(b"    and wakes ", wake(at, 0, ALL));
        say(b"    the child's end ", end_of(child).into());
    };
    child_sleeps(|at| at, b"  it gives the page back meanwhile");
    child_sleeps(moves, b"  it has moved it before, and gives it back");
}
/// One may only read this page, also whoever sleeps there. No time goes by, so nobody has to wake anybody.
fn read_only(words: &[u8], at: u64) {
    title(words);
    let no_time = [0u64; 2];
    for (words, private) in [
        (&b"  with FUTEX_PRIVATE_FLAG"[..], PRIVATE),
        (b"  without", 0),
    ] {
        title(words);
        let wait = [at, private, number_at(at), no_time.as_ptr() as u64];
        say(b"    a wait for no time ", call(FUTEX, wait));
        say(b"    a wake ", wake(at, private, 1));
    }
}
/// Nobody else has this file: it has no name. A sleeper belongs to the file, so two runs of this program would find each other's in a file
/// that both can open, such as the program itself.
fn of_files() {
    const OPEN_HERE: u64 = -100i64 as u64;
    const FTRUNCATE: u64 = number(77, 46);
    const O_TMPFILE: u64 = 0x40_0000
        | if cfg!(target_arch = "x86_64") {
            0x1_0000
        } else {
            0x4000
        };
    const O_RDWR: u64 = 2;
    const OWNER_ONLY: u64 = 0o600;
    static FILE: AtomicU64 = AtomicU64::new(0);
    let args = [
        OPEN_HERE,
        c"/dev/shm".as_ptr() as u64,
        O_TMPFILE | O_RDWR,
        OWNER_ONLY,
    ];
    let file = must(call(OPENAT, args));
    must(call(FTRUNCATE, [file, 2 * LEN]));
    FILE.store(file, Ordering::SeqCst);
    fn map(kind: u64, page: u64) -> u64 {
        let file = FILE.load(Ordering::SeqCst);
        must(call(MMAP, [0, LEN, READ_WRITE, kind, file, page * LEN]))
    }
    let shared = || map(MAP_SHARED, 0);
    let own = || map(MAP_PRIVATE, 0);
    /// This writes what is there already. From then on a MAP_PRIVATE page is this process's own.
    fn is_written(at: u64) -> u64 {
        // SAFETY: the page is there.
        unsafe { (at as *mut u32).write_volatile(number_at(at) as u32) };
        at
    }
    ask(b"a file is mapped twice with MAP_SHARED", shared, |_| {
        map(MAP_SHARED, 0)
    });
    ask(b"  the second time another page of it", shared, |_| {
        map(MAP_SHARED, 1)
    });
    ask(b"  the second time with MAP_PRIVATE", shared, |_| {
        map(MAP_PRIVATE, 0)
    });
    ask(b"  and that is written", shared, |_| {
        is_written(map(MAP_PRIVATE, 0))
    });
    ask(b"it is mapped twice with MAP_PRIVATE", own, |_| {
        map(MAP_PRIVATE, 0)
    });
    ask(b"  and the sleeper's page is written then", own, |at| {
        is_written(at);
        map(MAP_PRIVATE, 0)
    });
    for (words, kind) in [
        (
            &b"one may only read the page of a file, with MAP_SHARED"[..],
            MAP_SHARED,
        ),
        (b"with MAP_PRIVATE", MAP_PRIVATE),
    ] {
        let at = must(call(MMAP, [0, LEN, READ_ONLY, kind, file, 0]));
        read_only(words, at)
    }
    fn is_so_long(len: u64) {
        must(call(FTRUNCATE, [FILE.load(Ordering::SeqCst), len]));
    }
    let as_long_as_before = || {
        is_so_long(2 * LEN);
        map(MAP_SHARED, 0)
    };
    ask(
        b"it gets shorter, and the page is behind its end",
        as_long_as_before,
        |at| {
            is_so_long(0);
            at
        },
    );
    ask(
        b"  and as long as before, with a new page",
        as_long_as_before,
        |at| {
            is_so_long(0);
            is_so_long(2 * LEN);
            at
        },
    );
}

fn main(start: Start) {
    match start.part {
        b"" => of_one_process(),
        b"shared" => of_several(),
        b"files" => of_files(),
        _ => no_such_part(),
    }
}
