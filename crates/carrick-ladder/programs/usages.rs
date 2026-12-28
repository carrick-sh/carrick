#![no_std]
#![no_main]

//! What getrusage(2) counts beside the time: faults, the most memory, and how often a thread has slept or given way. The page leaves
//! open which of the last two sched_yield(2) is, whether a sleep counts before it's over, what a thread hears of its process, and how
//! much memory a new child has had. `getrusage` asks about the call itself.
//!
//! Whoever listens to each call of a program makes it sleep each time (seccomp_unotify(2)), as our recorder does. So what a call adds is
//! measured against one that never sleeps by itself.
//!
//! No number is printed that the machine has a say in. Where somebody else may take the CPU, one of ten tries has to be right.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETRUSAGE: u64 = number(98, 165);
const MUNMAP: u64 = number(11, 215);
const YIELD: u64 = number(24, 124);
const SCHED_SETAFFINITY: u64 = number(203, 122);
const SCHED_GETAFFINITY: u64 = number(204, 123);

const OF_THE_PROCESS: u64 = 0;
const OF_THE_THREAD: u64 = 1;
/// `struct rusage`: getrusage(2) has the names.
type Usage = [i64; 18];
const MAXRSS: usize = 4;
const MINFLT: usize = 8;
const NVCSW: usize = 16;
const NIVCSW: usize = 17;

#[track_caller]
fn usage(of: u64) -> Usage {
    let mut usage = [0; 18];
    must(call(GETRUSAGE, [of, usage.as_mut_ptr() as u64]));
    usage
}
/// How often this thread has slept and given way during that.
fn switches(does: impl FnOnce()) -> [i64; 2] {
    let before = usage(OF_THE_THREAD);
    does();
    let after = usage(OF_THE_THREAD);
    [NVCSW, NIVCSW].map(|which| after[which] - before[which])
}
/// Whether it's so in one of ten tries.
fn once(is_so: impl Fn() -> bool) -> i64 {
    (0..10).any(|_| is_so()).into()
}
/// From now on this thread and its children share one CPU.
fn one_cpu() {
    let mut set = [0u64; 128];
    let len = size_of_val(&set) as u64;
    must(call(SCHED_GETAFFINITY, [0, len, set.as_mut_ptr() as u64]));
    let first = set.iter().position(|word| *word != 0).unwrap_or(0);
    let lowest = set[first] & set[first].wrapping_neg();
    set = [0; 128];
    set[first] = lowest;
    must(call(SCHED_SETAFFINITY, [0, len, set.as_ptr() as u64]));
}
fn sleep(nanoseconds: u64) {
    let time = [0, nanoseconds];
    must(call(NANOSLEEP, [time.as_ptr() as u64, 0]));
}
const MILLISECOND: u64 = 1_000_000;

/// How many more sleeps so many of these calls count than so many that never sleep.
fn sleeps_of(call_it: impl Fn()) -> i64 {
    let sleeps = |call_it: &dyn Fn()| switches(|| (0..100).for_each(|_| call_it()))[0];
    let of_none = sleeps(&|| {
        must(call(GETPPID, []));
    });
    sleeps(&call_it) - of_none
}

fn who_leaves_its_cpu() {
    one_cpu();
    title(b"two threads on one CPU, and each gives way all the time");
    let other = fork();
    if other == 0 {
        loop {
            must(call(YIELD, []));
        }
    }
    let gives_way = || {
        must(call(YIELD, []));
    };
    say(
        b"  many of 100 count ",
        once(|| {
            switches(|| (0..100).for_each(|_| gives_way()))
                .iter()
                .sum::<i64>()
                > 50
        }),
    );
    say(
        b"  few of them as a sleep ",
        once(|| sleeps_of(gives_way) < 10),
    );
    must(call(KILL, [other, SIGKILL]));
    end_of(other);

    title(b"it sleeps 20 times for a millisecond");
    let sleeps = || switches(|| (0..20).for_each(|_| sleep(MILLISECOND)));
    say(
        b"  many of them count as a sleep ",
        once(|| sleeps()[0] > 10),
    );
    say(
        b"  few of them count as given way ",
        once(|| sleeps()[1] < 10),
    );
    title(b"it wants to sleep 100 times at a number that is another one");
    let number = 1u32;
    let waits = || {
        call(FUTEX, [&raw const number as u64, FUTEX_WAIT_PRIVATE, 0, 0]);
    };
    say(
        b"  few of them count as a sleep ",
        once(|| sleeps_of(waits) < 10),
    );
}

const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;
const MEGABYTES: u64 = 8;
/// It takes so much memory and touches all of it. Says where that is.
fn touch() -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let len = MEGABYTES << 20;
    let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let at = must(call(MMAP, args));
    for page in (at..at + len).step_by(PAGE) {
        // SAFETY: it's this program's own.
        unsafe { (page as *mut u8).write_volatile(1) }
    }
    at
}
fn give_back(at: u64) {
    must(call(MUNMAP, [at, MEGABYTES << 20]));
}
fn touch_and_give_back() {
    give_back(touch())
}
/// Linux doesn't count each page at once, so nobody asks for all of them.
fn at_least_half(usage: &Usage) -> i64 {
    (usage[MAXRSS] >= MEGABYTES as i64 * 1024 / 2).into()
}
static GOES_ON: AtomicU32 = AtomicU32::new(0);
static FAULTS: AtomicU32 = AtomicU32::new(0);
extern "C" fn touches_and_sleeps(_: u64) {
    let before = usage(OF_THE_THREAD)[MINFLT];
    touch_and_give_back();
    let its = usage(OF_THE_THREAD)[MINFLT] - before;
    FAULTS.store(its as u32, SeqCst);
    while GOES_ON.load(SeqCst) == 0 {
        call(FUTEX, [GOES_ON.as_ptr() as u64, FUTEX_WAIT_PRIVATE, 0, 0]);
    }
}
fn two_threads() {
    title(b"another thread touches memory, and then it sleeps");
    let [mine, all] = [OF_THE_THREAD, OF_THE_PROCESS].map(usage);
    let other = Thread::new(touches_and_sleeps, 0);
    until(|| FAULTS.load(SeqCst) != 0);
    // This thread sleeps too, and that counts for both.
    let it_sleeps = || {
        sleep(MILLISECOND);
        let [mine_now, all_now] = [OF_THE_THREAD, OF_THE_PROCESS].map(usage);
        all_now[NVCSW] - all[NVCSW] > mine_now[NVCSW] - mine[NVCSW]
    };
    let counts = (0..1000).any(|_| it_sleeps());
    say(b"  its sleep counts before it's over ", counts.into());
    let its = i64::from(FAULTS.load(SeqCst));
    let [mine_now, all_now] = [OF_THE_THREAD, OF_THE_PROCESS].map(usage);
    say(b"  it had faults ", (its > 0).into());
    say(
        b"  the process has them too ",
        (all_now[MINFLT] - all[MINFLT] >= its).into(),
    );
    say(
        b"  so much memory was there, the first thread hears ",
        at_least_half(&mine_now),
    );
    GOES_ON.store(1, SeqCst);
    must(call(
        FUTEX,
        [GOES_ON.as_ptr() as u64, FUTEX_WAKE_PRIVATE, 1],
    ));
    other.join();
    let all_now = usage(OF_THE_PROCESS);
    title(b"the other one has gone");
    say(
        b"  the process still has its faults ",
        (all_now[MINFLT] - all[MINFLT] >= its).into(),
    );
}
/// The code that this child ended with. One that something has killed has said nothing, so then this program stops.
fn code_of(child: u64) -> i64 {
    let end = end_of(child);
    if end & 0x7f != 0 {
        stop(b"  a child was killed: ", end.into())
    }
    i64::from(end >> 8)
}
fn a_child_has_had_so_much_memory() {
    let child = fork();
    if child == 0 {
        exit(at_least_half(&usage(OF_THE_PROCESS)) as u64)
    }
    let its = code_of(child);
    say(b"  a new child has had so much memory ", its);
}
fn new_children() {
    title(b"a program has touched memory");
    let at = touch();
    a_child_has_had_so_much_memory();
    title(b"it has given that back");
    give_back(at);
    a_child_has_had_so_much_memory();
}
const LEN: usize = size_of::<Usage>();
fn a_part_of_it() {
    title(b"there is no room for its last byte");
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [
        0,
        2 * PAGE as u64,
        READ_WRITE,
        PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    let page = must(call(MMAP, args));
    must(call(MUNMAP, [page + PAGE as u64, PAGE as u64]));
    // SAFETY: the page is there, and nobody else has it.
    let memory = unsafe { &mut *(page as *mut [u8; PAGE]) };
    memory.fill(OLD);
    let last = page + (PAGE - LEN + 1) as u64;
    say(b"  ", call(GETRUSAGE, [OF_THE_PROCESS, last]));
    let written = &memory[PAGE - LEN + 1..];
    say(b"  some of it is there ", (changed(written) > 0).into());
}

const BECAME: &CStr = c"became";
fn becomes(path: &CStr) -> ! {
    title(b"it has slept 20 times and touched memory, and becomes another program");
    (0..20).for_each(|_| sleep(MILLISECOND));
    touch_and_give_back();
    again(path, BECAME)
}
fn became() {
    for (words, of) in [
        (&b"  the process "[..], OF_THE_PROCESS),
        (b"  the thread ", OF_THE_THREAD),
    ] {
        let usage = usage(of);
        title(words);
        say(b"    has slept ", (usage[NVCSW] >= 10).into());
        say(b"    has had so much memory ", at_least_half(&usage));
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            a_part_of_it();
            two_threads();
            new_children();
            who_leaves_its_cpu()
        }
        b"becomes" => becomes(start.path),
        b"became" => became(),
        _ => no_such_part(),
    }
}
