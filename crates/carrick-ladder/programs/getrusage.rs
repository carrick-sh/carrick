#![no_std]
#![no_main]

//! getrusage(2) and times(2): how much a process has used, and how much its children have. Real Linux says what the pages leave open:
//! which mistake wins, and when exactly a child's time becomes its parent's.
//!
//! - `getrusage` asks about the call itself, and what it counts.
//! - `getrusage children` asks when somebody else's time counts. It has to be the first process of its container, because that one gets
//!   the children that others leave behind.
//! - `getrusage threads` asks about RUSAGE_THREAD.
//! - `getrusage exec` asks what is left when a program begins.
//! - `getrusage times` asks about `times`, which counts the same in ticks.
//!
//! No number is printed that the machine has a say in. **Somebody works until the kernel says that it has been 20 milliseconds,**
//! however long that takes, and then they have to be there. So nobody asks for less than something, only for more. How a time is split
//! between the program and the kernel is a guess of Linux's, so both are always taken together.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETRUSAGE: u64 = number(98, 165);
const TIMES: u64 = number(100, 153);
const MUNMAP: u64 = number(11, 215);

const SELF: u64 = 0;
const CHILDREN: u64 = -1i64 as u64;
const THREAD: u64 = 1;

/// `struct rusage`: the times first, each in seconds and microseconds, and then 14 numbers.
const NUMBERS: usize = 18;
type Usage = [i64; NUMBERS];
const UNKNOWN: i64 = 0x5a5a_5a5a_5a5a_5a5a;
/// How much of it has been in memory at most, in KiB.
const MAXRSS: usize = 4;
/// Faults for which nobody had to read a file.
const MINFLT: usize = 8;
/// How often it has waited, and let others go on.
const NVCSW: usize = 16;

fn getrusage(of: u64, to: u64) -> i64 {
    call(GETRUSAGE, [of, to])
}
#[track_caller]
fn usage(of: u64) -> Usage {
    let mut usage = [UNKNOWN; NUMBERS];
    must(getrusage(of, usage.as_mut_ptr() as u64));
    usage
}
/// In microseconds, the program's and the kernel's together.
fn time_in(usage: &Usage) -> i64 {
    (usage[0] + usage[2]) * 1_000_000 + usage[1] + usage[3]
}
#[track_caller]
fn time(of: u64) -> i64 {
    time_in(&usage(of))
}
const MILLISECOND: i64 = 1000;
/// What each of the two times loses when it's cut to microseconds is far less than one of these.
const WORK: i64 = 20 * MILLISECOND;
const ITS_WORK: i64 = 19 * MILLISECOND;
/// This thread works, until the kernel says that it has been so long.
#[track_caller]
fn work(so_long: i64) {
    let begin = time(THREAD);
    while time(THREAD) - begin < so_long {
        core::hint::spin_loop()
    }
}
/// 1 if so much time has the work of somebody in it.
fn has_work(time: i64) -> i64 {
    (time >= ITS_WORK).into()
}
const MEGABYTES: u64 = 8;
#[track_caller]
fn new_memory(len: u64) -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
/// It takes so much memory, touches all of it, and gives it back.
#[track_caller]
fn touch_and_give_back() {
    let len = MEGABYTES << 20;
    let at = new_memory(len);
    for page in (at..at + len).step_by(PAGE) {
        // SAFETY: it's this program's own.
        unsafe { (page as *mut u8).write_volatile(1) }
    }
    must(call(MUNMAP, [at, len]));
}
/// Linux doesn't count each page at once, so nobody asks for all of them.
fn at_least_half(usage: &Usage) -> i64 {
    (usage[MAXRSS] >= MEGABYTES as i64 * 1024 / 2).into()
}

fn whose() {
    for (words, who) in [
        (&b"RUSAGE_SELF "[..], SELF),
        (b"RUSAGE_CHILDREN ", CHILDREN),
        (b"RUSAGE_THREAD ", THREAD),
        (b"2 ", 2),
        (b"-2 ", -2i64 as u64),
        (b"the largest number ", i32::MAX as u64),
        // It's an int.
        (b"2^32 ", HIGH | SELF),
        (b"2^32 - 1 ", u32::MAX as u64),
    ] {
        let mut usage = [UNKNOWN; NUMBERS];
        say(words, getrusage(who, usage.as_mut_ptr() as u64));
        let written = usage.iter().filter(|number| **number != UNKNOWN);
        say(b"  numbers that have been written ", written.count() as i64);
        say(b"  and nowhere to write them ", getrusage(who, NOWHERE));
    }
}
fn places() {
    const LEN: usize = size_of::<Usage>();
    // A page, and behind it a hole.
    let page = new_memory(2 * PAGE as u64);
    must(call(MUNMAP, [page + PAGE as u64, PAGE as u64]));
    // SAFETY: the page is there, and nobody else has it.
    let memory = unsafe { &mut *(page as *mut [u8; PAGE]) };
    memory.fill(OLD);
    let last = page + (PAGE - LEN) as u64;
    say(b"right before a hole ", getrusage(SELF, last));
    let (before, usage) = memory.split_at(PAGE - LEN);
    say(b"  changed before it ", changed(before));
    say(b"  something is written ", (changed(usage) > 0).into());
    say(b"a byte too far ", getrusage(SELF, last + 1));
    for (words, at) in [
        (&b"where nothing is "[..], NOWHERE),
        (b"no address ", 0),
        (b"in the kernel's memory ", KERNELS),
        (b"where one may only read ", READ_ONLY.as_ptr() as u64),
    ] {
        say(words, getrusage(SELF, at));
    }
    say(b"  changed there ", changed_where_one_may_only_read());
}
fn what_counts() {
    let first = usage(SELF);
    say(
        b"microseconds, below a million, as a program ",
        (0..1_000_000).contains(&first[1]).into(),
    );
    say(
        b"  and in the kernel ",
        (0..1_000_000).contains(&first[3]).into(),
    );
    work(WORK);
    say(b"it has worked ", has_work(time(SELF)));
    touch_and_give_back();
    let after = usage(SELF);
    say(
        b"it has touched memory, and that were faults ",
        (after[MINFLT] > first[MINFLT]).into(),
    );
    say(b"  so much was there at once ", at_least_half(&after));
    // If something else has the CPU just then, a sleep may be over before it begins, and isn't counted.
    let sleeps = || {
        let millisecond = [0i64, 1_000_000];
        must(call(NANOSLEEP, [millisecond.as_ptr() as u64]));
        usage(SELF)[NVCSW] > after[NVCSW]
    };
    say(
        b"it sleeps 100 times, and once at least others could go on ",
        (0..100).any(|_| sleeps()).into(),
    );
    title(b"Linux doesn't count these");
    for (words, which) in [
        (&b"  ru_ixrss "[..], 5),
        (b"  ru_idrss ", 6),
        (b"  ru_isrss ", 7),
        (b"  ru_nswap ", 10),
        (b"  ru_msgsnd ", 13),
        (b"  ru_msgrcv ", 14),
        (b"  ru_nsignals ", 15),
    ] {
        say(words, after[which]);
    }
}

/// A child that does this, and then ends.
#[track_caller]
fn child_that(does: impl FnOnce()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    child
}
/// What a child has used at its beginning.
#[track_caller]
fn of_a_new_child() -> i64 {
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        let writer = pipe.writer();
        writer.give(time(SELF));
        title(b"a new child");
        say(b"  its children have nothing ", time(CHILDREN));
        exit(0)
    }
    let its = pipe.reader().take();
    ended(child, 0);
    its
}
fn children() {
    // Nobody knows how much a child needs for its beginning. So this one works far longer than that.
    let first = of_a_new_child();
    work(WORK + 10 * first);
    let mine = time(SELF);
    say(
        b"  itself has less than its parent ",
        (of_a_new_child() < mine).into(),
    );
    let before = usage(CHILDREN);
    let child = child_that(|| work(WORK));
    has_ended(child);
    title(b"the child has worked, and has ended");
    say(
        b"  nobody has waited, and its parent has what it had ",
        (usage(CHILDREN) == before).into(),
    );
    ended(child, 0);
    let more = time(CHILDREN) - time_in(&before);
    say(b"  now its parent has that, too ", has_work(more));

    title(b"a grandchild works");
    let before = time(CHILDREN);
    let child = child_that(|| {
        let own = child_that(|| work(WORK));
        ended(own, 0);
        say(b"  its parent waits for it ", has_work(time(CHILDREN)));
    });
    ended(child, 0);
    say(
        b"  and its parent's parent for that one ",
        has_work(time(CHILDREN) - before),
    );
    // Process 1 gets the grandchild, and waits for it like any other.
    let child = child_that(|| {
        child_that(|| work(WORK));
    });
    ended(child, 0);
    let before = time(CHILDREN);
    const ANY: u64 = u64::MAX;
    must(call(WAIT4, [ANY]));
    say(
        b"  nobody waits for it but process 1 ",
        has_work(time(CHILDREN) - before),
    );

    title(b"its parent ignores SIGCHLD");
    let before = usage(CHILDREN);
    Action::plain(IGNORE).set(SIGCHLD);
    let child = child_that(|| work(WORK));
    say(b"  a wait for it ", call(WAIT4, [child]));
    say(
        b"  no number has changed ",
        (usage(CHILDREN) == before).into(),
    );
    Action::plain(DEFAULT).set(SIGCHLD);

    title(b"two children have used memory, one after the other");
    for _ in 0..2 {
        ended(child_that(touch_and_give_back), 0);
        let usage = usage(CHILDREN);
        say(b"  that much is there ", at_least_half(&usage));
        let both = usage[MAXRSS] >= MEGABYTES as i64 * 1024 * 3 / 2;
        say(b"    and for both together ", both.into());
    }
}

fn threads() {
    static STEP: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    use core::sync::atomic::Ordering::SeqCst;
    extern "C" fn other(_: u64) {
        title(b"another thread");
        work(WORK);
        say(b"  has worked ", has_work(time(THREAD)));
        ended(child_that(|| work(WORK)), 0);
        say(b"  its child has, too ", has_work(time(CHILDREN)));
        STEP.store(1, SeqCst);
        until(|| STEP.load(SeqCst) == 2);
    }
    // Whatever the process has more than this thread, others have done.
    let of_others = || {
        let mine = time(THREAD);
        time(SELF) - mine
    };
    let thread = Thread::new(other, 0);
    until(|| STEP.load(SeqCst) == 1);
    title(b"the first thread, while the other one lives");
    say(
        b"  its process has more than itself ",
        has_work(of_others()),
    );
    say(
        b"  the other one's child is its own, too ",
        has_work(time(CHILDREN)),
    );
    STEP.store(2, SeqCst);
    thread.join();
    title(b"when the other one has gone");
    say(b"  its process still has more ", has_work(of_others()));
    work(WORK);
    say(b"  this one has worked ", has_work(time(THREAD)));
}

fn exec(path: &core::ffi::CStr) {
    work(WORK);
    touch_and_give_back();
    ended(child_that(|| work(WORK)), 0);
    again(path, c"new")
}
fn new_program() {
    title(b"a program has worked, and has become another one");
    say(b"  its time is still there ", has_work(time(SELF)));
    say(b"  as a thread ", has_work(time(THREAD)));
    say(b"  its child's time, too ", has_work(time(CHILDREN)));
    say(
        b"  and how much memory it once had ",
        at_least_half(&usage(SELF)),
    );
}

/// `struct tms`: its own time as a program and in the kernel, and the same of its children, in ticks.
type Ticks = [i64; 4];
/// It's the same everywhere, whatever the kernel's own clock does: time(7), `USER_HZ`.
const TICK: i64 = 10 * MILLISECOND;
fn times(to: u64) -> i64 {
    call(TIMES, [to])
}
#[track_caller]
fn ticks() -> Ticks {
    let mut ticks = [UNKNOWN; 4];
    must(times(ticks.as_mut_ptr() as u64));
    ticks
}
fn ticks_of_time() {
    // Each of the two times is cut to whole ticks.
    const FIVE: i64 = 5 * TICK;
    const AT_LEAST: i64 = 3;
    let own = |ticks: Ticks| ticks[0] + ticks[1];
    let childs = |ticks: Ticks| ticks[2] + ticks[3];
    title(b"times");
    work(FIVE);
    let now = ticks();
    say(b"  it has worked ", (own(now) >= AT_LEAST).into());
    say(
        b"  that isn't more than `getrusage` says ",
        (own(now) * TICK <= time(SELF)).into(),
    );
    let child = child_that(|| {
        say(b"  a new child's children have nothing ", childs(ticks()));
        work(FIVE)
    });
    has_ended(child);
    say(b"  nobody has waited for its child ", childs(ticks()));
    ended(child, 0);
    say(b"  now somebody has ", (childs(ticks()) >= AT_LEAST).into());
    title(b"what it answers");
    let begin = times(0);
    say(b"  an error, if it has no place ", begin.min(0));
    must(call(NANOSLEEP, [[0i64, 50_000_000].as_ptr() as u64]));
    let mut place = [UNKNOWN; 6];
    let end = must(times(place.as_mut_ptr() as u64)) as i64;
    say(b"  it goes on during a sleep ", (end - begin >= 2).into());
    let written = place.iter().filter(|number| **number != UNKNOWN);
    say(b"  numbers that have been written ", written.count() as i64);
    for (words, at) in [
        (&b"  where nothing is "[..], NOWHERE),
        (b"  in the kernel's memory ", KERNELS),
        (b"  where one may only read ", READ_ONLY.as_ptr() as u64),
    ] {
        say(words, times(at));
    }
    say(b"    changed there ", changed_where_one_may_only_read());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            whose();
            places();
            what_counts();
        }
        b"children" => children(),
        b"threads" => threads(),
        b"exec" => exec(start.path),
        b"new" => new_program(),
        b"times" => ticks_of_time(),
        _ => no_such_part(),
    }
}
