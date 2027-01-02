#![no_std]
#![no_main]

//! Two processes that have one table of descriptors: clone(2) with `CLONE_FILES`, and without `CLONE_THREAD`. `clonefileshare` asks what one sees of the
//! other one's calls, and `clonefilesexec` what an execve(2) leaves. This asks for the rest.
//!
//! - `one_table` asks about two limits at one table, who closes it in the end, and about an `execve` by a second thread, by a `vfork` child, and with very many
//!   descriptors.
//! - `one_table unshared` asks about `close_range` with `CLOSE_RANGE_UNSHARE`, by a thread and by a process.
//! - `one_table shown` asks what `/proc/PID/fd` has once the first thread of a process has gone, and others go on.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
const CLOSE_RANGE: u64 = number(436, 436);
const GETDENTS64: u64 = number(217, 61);
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_DUPFD_CLOEXEC: u64 = 1030;
const ANY_CHILD: u64 = u64::MAX;

/// Another process with this table. It has a memory of its own.
#[track_caller]
fn with_my_table(does: impl FnOnce()) -> u64 {
    let child = must(call(CLONE, [CLONE_FILES | SIGCHLD]));
    if child == 0 {
        does();
        exit(0)
    }
    child
}
/// 1 if an `execve` closes it, 0 if not, or the error.
fn flag(number: u64) -> i64 {
    call(FCNTL, [number, F_GETFD])
}
#[track_caller]
fn moves(from: u64, to: u64, flags: u64) {
    must(call(DUP3, [from, to, flags]));
    must(call(CLOSE, [from]));
}

static PATH: AtomicU64 = AtomicU64::new(0);
fn becomes(part: &CStr) -> ! {
    // SAFETY: `main` has put it there, and it stays.
    again(
        unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) },
        part,
    )
}

fn limits() {
    const HIGH: u64 = 30;
    title(b"each has a limit of its own");
    let asks = |words: &[u8]| say(words, call(FCNTL, [1, F_DUPFD, HIGH]));
    let child = with_my_table(|| {
        limit(RLIMIT_NOFILE, 20);
        asks(b"  one may have 20, and asks for number 30 or a higher one ")
    });
    ended(child, 0);
    asks(b"  the other one asks for it ");
    let child = with_my_table(|| {
        limit(RLIMIT_NOFILE, 20);
        say(b"  one may have 20, and 30 is there ", flag(HIGH));
        say(
            b"    it puts something else there ",
            call(DUP3, [1, HIGH, 0]),
        );
        say(b"    it closes it ", call(CLOSE, [HIGH]))
    });
    ended(child, 0);
    say(b"  then the other one has ", flag(HIGH))
}

fn the_last_one_closes() {
    title(b"who closes it in the end");
    let (end, other) = Pipe::ends();
    let (gate, opens) = Pipe::ends();
    let first = fork();
    if first == 0 {
        end.close();
        opens.close();
        with_my_table(|| gate.wait());
        exit(3)
    }
    other.close();
    gate.close();
    ended(first, 3);
    say(b"  one has ended. A pipe of theirs says ", poll(end.0));
    opens.close();
    end.wait();
    say(b"  both have ended. It says ", poll(end.0));
    end.close()
}

/// Where the new programs find what they ask about.
const GOES: u64 = 200;
const STAYS: u64 = 201;
const TELLS: u64 = 202;
extern "C" fn runs_it(_: u64) {
    becomes(c"threads")
}
fn by_a_thread() {
    title(b"an execve by a second thread");
    let (end, other) = Pipe::ends();
    let (gate, opens) = Pipe::ends();
    let (hears, tells) = Pipe::ends();
    let first = fork();
    if first == 0 {
        end.close();
        opens.close();
        hears.close();
        moves(other.0, GOES, O_CLOEXEC);
        moves(gate.0, STAYS, 0);
        moves(tells.0, TELLS, 0);
        with_my_table(|| {
            Reader(STAYS).wait();
            say(b"  the other process still has both ", flag(GOES));
            say(b"    ", flag(STAYS));
            exit(5)
        });
        Thread::new(runs_it, 0);
        sleeps()
    }
    other.close();
    gate.close();
    tells.close();
    // If the new program never comes, the other process still has all these pipes.
    until(|| poll(hears.0) != 0 || not_yet(first) != 0);
    if poll(hears.0) == 0 {
        stop(b"  there is no new program, but this from `poll`: ", 0)
    }
    hears.take();
    say(b"  a pipe that the other process has says ", poll(end.0));
    opens.close();
    ended(first, 0);
    end.wait();
    say(b"  both have ended. It says ", poll(end.0));
    end.close();
    hears.close()
}
fn sleeps() -> ! {
    let word = AtomicU32::new(0);
    loop {
        must(call(FUTEX, [&raw const word as u64]));
    }
}
/// The new program of `by_a_thread`.
fn threads() {
    say(
        b"  the new program has what an `execve` closes ",
        flag(GOES),
    );
    say(b"    and the other one ", flag(STAYS));
    must(call(CLOSE, [STAYS]));
    Writer(TELLS).give(1);
    let mut status = 0u32;
    must(call(WAIT4, [ANY_CHILD, &raw mut status as u64]));
    say(b"  the other process has ended with ", (status >> 8).into())
}

extern "C" fn becomes_another(_: u64) {
    becomes(c"vfork")
}
fn by_a_lent_memory() {
    title(b"an execve by a vfork child");
    for (number, flags) in [(GOES, O_CLOEXEC), (STAYS, 0)] {
        must(call(DUP3, [1, number, flags]));
    }
    let flags = CLONE_VM | CLONE_VFORK | CLONE_FILES | SIGCHLD;
    let child = must(clone_does(flags, [0; 3], becomes_another, 0));
    // Its parent goes on as soon as there is a new program, and that one says something too.
    ended(child, 0);
    say(b"  its parent still has both ", flag(GOES));
    say(b"    ", flag(STAYS));
    for number in [GOES, STAYS] {
        must(call(CLOSE, [number]));
    }
}
/// The new program of `by_a_lent_memory`.
fn vfork() {
    say(
        b"  the new program has what an `execve` closes ",
        flag(GOES),
    );
    say(b"    and the other one ", flag(STAYS));
    must(call(CLOSE, [STAYS]));
}

const MANY: u64 = 600;
fn how_many() -> i64 {
    (GOES..GOES + MANY)
        .filter(|&number| flag(number) >= 0)
        .count() as i64
}
fn with_very_many() {
    title(b"an execve with 600 descriptors");
    for nth in 0..MANY / 2 {
        for how in [F_DUPFD, F_DUPFD_CLOEXEC] {
            let number = must(call(FCNTL, [1, how, GOES]));
            if number < GOES || number >= GOES + MANY {
                stop(b"  it isn't the lowest one: ", nth as i64)
            }
        }
    }
    let child = with_my_table(|| becomes(c"many"));
    ended(child, 0);
    say(b"  the other process still has ", how_many());
    for number in GOES..GOES + MANY {
        must(call(CLOSE, [number]));
    }
}

const UNSHARE: u64 = 2;
const CLOEXEC: u64 = 4;
/// Three numbers: what the thread closes, what it leaves, and what it opens.
const GOES_HERE: u64 = 210;
const STAYS_HERE: u64 = 211;
const COMES_HERE: u64 = 212;
fn close_range(number: u64, flags: u64) -> i64 {
    call(CLOSE_RANGE, [number, number, flags])
}
#[track_caller]
fn opens_two() {
    for number in [GOES_HERE, STAYS_HERE] {
        must(call(DUP3, [1, number, 0]));
    }
}
/// 0 for a number that is there, 1 if an `execve` closes it, or the error.
fn says_what_is_left(whose: &[u8]) {
    say(whose, 0);
    say(b"    the number that it has closed ", flag(GOES_HERE));
    say(b"    one that it has left alone ", flag(STAYS_HERE));
    say(b"    one that it has opened since ", flag(COMES_HERE));
}
extern "C" fn closes_one(flags: u64) {
    say(b"    it says ", close_range(GOES_HERE, flags));
    call(DUP3, [1, COMES_HERE, 0]);
    says_what_is_left(b"  then that thread has ")
}
extern "C" fn closes_none(_: u64) {
    say(
        b"    backwards ",
        call(CLOSE_RANGE, [STAYS_HERE, GOES_HERE, UNSHARE]),
    );
    say(b"    a wrong flag ", close_range(GOES_HERE, UNSHARE | 1));
    must(call(CLOSE, [GOES_HERE]));
}
/// Where a thread and its maker are.
static STEP: AtomicU32 = AtomicU32::new(0);
extern "C" fn keeps_an_end(number: u64) {
    must(close_range(GOES_HERE, UNSHARE));
    STEP.store(1, Ordering::SeqCst);
    until(|| STEP.load(Ordering::SeqCst) == 2);
    say(b"  a thread has closed nothing of it ", flag(number))
}
fn unshared() {
    title(b"close_range by a thread, for itself");
    for (words, flags) in [
        (&b"  closes "[..], UNSHARE),
        (b"  marks for an `execve` ", UNSHARE | CLOEXEC),
        (b"  closes for all ", 0),
    ] {
        opens_two();
        say(words, flags as i64);
        Thread::new(closes_one, flags).join();
        says_what_is_left(b"  and the others have ");
        call(CLOSE, [COMES_HERE]);
    }
    title(b"with a mistake it stays as it was");
    opens_two();
    Thread::new(closes_none, 0).join();
    say(b"  what the thread has closed then ", flag(GOES_HERE));

    title(b"a thread ends, and its own table with it");
    let (end, other) = Pipe::ends();
    let thread = Thread::new(keeps_an_end, other.0);
    until(|| STEP.load(Ordering::SeqCst) == 1);
    other.close();
    say(b"  the pipe says ", poll(end.0));
    STEP.store(2, Ordering::SeqCst);
    thread.join();
    end.wait();
    say(b"  the thread has ended. It says ", poll(end.0));
    end.close();

    title(b"close_range by a process, for itself");
    opens_two();
    let child = with_my_table(|| closes_one(UNSHARE));
    ended(child, 0);
    says_what_is_left(b"  and the other one has ")
}

/// So many files `/proc` shows of a process, or of one of its threads, or the error.
fn shown(process: u64, thread: Option<u64>) -> i64 {
    let mut path = Path([0; 64], 0);
    path.adds(b"/proc/");
    path.adds_number(process);
    if let Some(thread) = thread {
        path.adds(b"/task/");
        path.adds_number(thread)
    }
    path.adds(b"/fd");
    const O_DIRECTORY: u64 = number(0x1_0000, 0x4000);
    let folder = call(OPENAT, [0, path.0.as_ptr() as u64, O_DIRECTORY]);
    if folder < 0 {
        return folder;
    }
    let mut count = 0;
    loop {
        let mut all = Entries([0; 1024]);
        let args = [folder as u64, all.0.as_mut_ptr() as u64, 1024];
        let len = call(GETDENTS64, args);
        if len <= 0 {
            must(call(CLOSE, [folder as u64]));
            return if len < 0 { len } else { count };
        }
        let mut at = 0;
        while at < len as usize {
            // `struct linux_dirent64`: two numbers of 8 bytes, its length in 2, its kind in 1, and then its name.
            let its_len = u16::from_ne_bytes([all.0[at + 16], all.0[at + 17]]);
            count += i64::from(all.0[at + 19] != b'.');
            at += usize::from(its_len)
        }
    }
}
#[repr(align(8))]
struct Entries([u8; 1024]);
struct Path([u8; 64], usize);
impl Path {
    fn adds(&mut self, words: &[u8]) {
        self.0[self.1..][..words.len()].copy_from_slice(words);
        self.1 += words.len()
    }
    fn adds_number(&mut self, number: u64) {
        if number > 9 {
            self.adds_number(number / 10)
        }
        self.adds(&[b'0' + (number % 10) as u8])
    }
}
/// The kernel puts a 0 here when the first thread has gone.
static FIRST: AtomicU32 = AtomicU32::new(1);
static TALK: AtomicU64 = AtomicU64::new(0);
extern "C" fn stays(_: u64) {
    // SAFETY: it's on the first thread's stack. That one never comes back from there, and the memory stays.
    let talk = unsafe { &*(TALK.load(Ordering::SeqCst) as *const Talk) };
    talk.to.give(must(call(GETTID, [])) as i64);
    talk.hear();
    FIRST.store(2, Ordering::SeqCst);
    until(|| FIRST.load(Ordering::SeqCst) == 0);
    talk.say();
    talk.hear();
    exit(0)
}
fn what_is_shown() {
    title(b"/proc/PID/fd");
    let (child, its) = Talk::with(|talk| {
        TALK.store(&raw const *talk as u64, Ordering::SeqCst);
        leaves_a_mark(&FIRST);
        Thread::new(stays, 0);
        until(|| FIRST.load(Ordering::SeqCst) == 2);
        leave(3)
    });
    let second = its.from.take() as u64;
    // Three of whoever starts it, and two of the pipes.
    say(b"  a process with two threads ", shown(child, None));
    say(b"    its first one ", shown(child, Some(child)));
    say(b"    its second one ", shown(child, Some(second)));
    its.say();
    its.hear();
    say(b"  its first thread has gone ", shown(child, None));
    say(b"    its first one ", shown(child, Some(child)));
    say(b"    its second one ", shown(child, Some(second)));
    its.say();
    has_ended(child);
    say(
        b"  it has ended, and nobody has waited ",
        shown(child, None),
    );
    ended(child, 0);
    its.close()
}

fn main(start: Start) {
    PATH.store(&raw const start.path as u64, Ordering::SeqCst);
    match start.part {
        b"" => {
            limits();
            the_last_one_closes();
            by_a_thread();
            by_a_lent_memory();
            with_very_many()
        }
        b"threads" => threads(),
        b"vfork" => vfork(),
        b"many" => say(b"  the new program has ", how_many()),
        b"unshared" => unshared(),
        b"shown" => what_is_shown(),
        _ => no_such_part(),
    }
}
