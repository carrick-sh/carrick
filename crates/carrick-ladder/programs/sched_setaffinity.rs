#![no_std]
#![no_main]

//! sched_setaffinity(2) and sched_getaffinity(2): the CPUs that a thread may run on. Real Linux says what the page leaves open: which
//! mistake wins, and what it makes of a set with CPUs that aren't there.
//!
//! - `sched_setaffinity` asks about the calls themselves.
//! - `sched_setaffinity others` asks about a child, and about nobody.
//! - `sched_setaffinity threads` asks whether that is a thread's own.
//! - `sched_setaffinity moves` moves other threads while they compute, sleep, and move whoever moves them.
//! - `sched_setaffinity ended` asks about a process whose first thread has ended, and another one lives.
//! - `sched_setaffinity rights` asks what somebody without the right to it hears. It has to begin as root.
//! - `sched_setaffinity exec` asks what a new program has of it.
//!
//! How many CPUs there are, and how long the kernel's set is, are the machine's business. So this asks only for the lowest one that it
//! may have, and whether two sets are the same. It needs two, and has to begin with every one that it may ever have. If somebody has
//! taken one away before, `taskset` for example, it gets that back when it asks for all numbers, and says so.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SCHED_SETAFFINITY: u64 = number(203, 122);
const SCHED_GETAFFINITY: u64 = number(204, 123);
const GETCPU: u64 = number(309, 168);

/// More than any Linux has: 8192 CPUs.
const WORDS: usize = 128;
const LEN: u64 = (WORDS * 8) as u64;
type Set = [u64; WORDS];
const EMPTY: Set = [0; WORDS];

fn set(of: u64, len: u64, set: &Set) -> i64 {
    call(SCHED_SETAFFINITY, [of, len, set.as_ptr() as u64])
}
/// The page says that this call answers how many bytes it has written. It leaves the others alone.
fn get(of: u64) -> (i64, Set) {
    let mut set = EMPTY;
    let answer = call(SCHED_GETAFFINITY, [of, LEN, set.as_mut_ptr() as u64]);
    (answer, set)
}
#[track_caller]
fn mine() -> Set {
    let (answer, set) = get(0);
    must(answer);
    set
}
/// What it begins with. With one CPU, a kernel that sets nothing would look like a right one.
#[track_caller]
fn every_one() -> Set {
    let all = mine();
    let count: u32 = all.iter().map(|word| word.count_ones()).sum();
    if count < 2 {
        stop(b"  this needs two CPUs, and has ", count.into())
    }
    all
}
/// The one with the lowest number.
#[track_caller]
fn lowest(of: &Set) -> usize {
    match of.iter().position(|word| *word != 0) {
        Some(word) => word * 64 + of[word].trailing_zeros() as usize,
        None => stop(b"  it may run nowhere ", 0),
    }
}
fn only_cpu(cpu: usize) -> Set {
    let mut set = EMPTY;
    set[cpu / 64] = 1 << (cpu % 64);
    set
}
/// The CPU that runs this now.
fn runs_on() -> usize {
    let mut cpu = u32::MAX;
    must(call(GETCPU, [&raw mut cpu as u64]));
    cpu as usize
}

fn the_calls() {
    let all = every_one();
    let one = only_cpu(lowest(&all));
    let (answer, _) = get(0);
    title(b"what it may have");
    say(b"  something is written ", (answer > 0).into());
    say(b"  whole words ", answer % 8);
    say(b"  the CPU that runs this is there ", {
        let cpu = runs_on();
        (all[cpu / 64] >> (cpu % 64) & 1) as i64
    });
    title(b"only the lowest one");
    say(b"  set ", set(0, LEN, &one));
    say(b"  that is what it has now ", (mine() == one).into());
    say(b"  and it runs there ", (runs_on() == lowest(&all)).into());
    title(b"all of them again");
    say(b"  set ", set(0, LEN, &all));
    say(b"  that is what it has now ", (mine() == all).into());

    title(b"CPUs that aren't there");
    let mut more = one;
    more[WORDS - 1] = 1 << 63;
    say(b"  and one that is ", set(0, LEN, &more));
    say(b"    it has only that one ", (mine() == one).into());
    must(set(0, LEN, &all));
    more = EMPTY;
    more[WORDS - 1] = 1 << 63;
    say(b"  and no other ", set(0, LEN, &more));
    say(b"  no CPU at all ", set(0, LEN, &EMPTY));
    say(
        b"  every number that there is ",
        set(0, LEN, &[u64::MAX; WORDS]),
    );
    say(b"    it has what it had ", (mine() == all).into());
}
/// How long a set may be. The page has EINVAL for one that is shorter than the kernel's, but only for reading.
fn lengths() {
    let all = mine();
    let mut place = EMPTY;
    let at = place.as_mut_ptr() as u64;
    title(b"how long the place is");
    for (words, len) in [
        (&b"  nothing "[..], 0),
        (b"  half a word ", 4),
        (b"  not whole words ", LEN - 1),
        (b"  half a word too long ", LEN - 4),
    ] {
        say(words, call(SCHED_GETAFFINITY, [0, len, at]));
    }
    say(b"  nothing is written ", (place == EMPTY).into());
    say(
        b"  as long as a page, and it isn't there ",
        call(SCHED_GETAFFINITY, [0, PAGE as u64, NOWHERE]),
    );
    // Only the lower half counts.
    say(b"  2^32 bytes ", call(SCHED_GETAFFINITY, [0, HIGH, at]));
    title(b"how long the new set is");
    say(b"  nothing ", set(0, 0, &all));
    let one = only_cpu(lowest(&all));
    let shortest = lowest(&all) as u64 / 8 + 1;
    say(b"  only as long as it has to be ", set(0, shortest, &one));
    say(b"    it has that one ", (mine() == one).into());
    say(b"  a byte more than words ", set(0, LEN - 7, &all));
    say(b"    it has all ", (mine() == all).into());
    say(b"  longer than any kernel's ", {
        static LONG: Memory<PAGE> = Memory([0xff; PAGE]);
        call(SCHED_SETAFFINITY, [0, PAGE as u64, LONG.0.as_ptr() as u64])
    });
    say(b"    it has all ", (mine() == all).into());
}
fn mistakes() {
    let all = mine();
    let place = &raw const all as u64;
    for (words, of) in [
        (&b"its own"[..], 0),
        (b"nobody's", NOBODY),
        (b"a negative number's", -1i64 as u64),
    ] {
        title(words);
        let calls = |words: &[u8], len: u64, at: u64| {
            title(words);
            say(b"    read ", call(SCHED_GETAFFINITY, [of, len, at]).min(0));
            say(b"    set ", call(SCHED_SETAFFINITY, [of, len, at]).min(0));
        };
        calls(b"  all is well", LEN, place);
        calls(b"  no length", 0, place);
        calls(b"  no length, and nowhere", 0, NOWHERE);
        calls(b"  nowhere", LEN, NOWHERE);
        calls(b"  in the kernel's memory", LEN, KERNELS);
    }
    say(
        b"a place where one may only read ",
        call(SCHED_GETAFFINITY, [0, 256, READ_ONLY.as_ptr() as u64]).min(0),
    );
    say(b"  changed there ", changed_where_one_may_only_read());
    say(b"it has what it had ", (mine() == all).into());
}

fn others() {
    let all = every_one();
    let one = only_cpu(lowest(&all));
    let is = |of: u64, set: &Set| {
        let (answer, its) = get(of);
        if answer < 0 {
            answer
        } else {
            (its == *set).into()
        }
    };
    must(set(0, LEN, &one));
    let (ready, go) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        let (ready, go) = (ready.writer(), go.reader());
        title(b"a child");
        say(b"  has what its parent has ", (mine() == one).into());
        ready.give(0);
        go.take();
        say(
            b"  and now what its parent has given it ",
            (mine() == all).into(),
        );
        exit(0)
    }
    let (ready, go) = (ready.reader(), go.writer());
    ready.take();
    title(b"its parent");
    say(b"  reads the same for the child ", is(child, &one));
    say(b"  gives it all ", set(child, LEN, &all));
    say(b"  its own is as before ", is(0, &one));
    title(b"mistakes about the child");
    say(b"  no CPU at all ", set(child, LEN, &EMPTY));
    say(b"  no length ", set(child, 0, &all));
    say(
        b"  nowhere ",
        call(SCHED_SETAFFINITY, [child, LEN, NOWHERE]),
    );
    say(b"  it still has all ", is(child, &all));
    say(b"nobody's, and no CPU at all ", set(NOBODY, LEN, &EMPTY));
    go.give(0);
    has_ended(child);
    title(b"the child has ended, and nobody has waited for it");
    say(b"  it still has all ", is(child, &all));
    say(b"  it can get another set ", set(child, LEN, &one));
    ended(child, 0);
    title(b"somebody has waited");
    say(b"  read ", is(child, &all));
    say(b"  set ", set(child, LEN, &all));
    must(set(0, LEN, &all));
}

fn threads() {
    use core::sync::atomic::{AtomicU32, Ordering::SeqCst};
    static STEP: AtomicU32 = AtomicU32::new(0);
    extern "C" fn other(first: u64) {
        let (process, thread) = (must(call(GETPID, [])), must(call(GETTID, [])));
        // SAFETY: the first thread keeps it until this one has gone.
        let all = unsafe { &*(first as *const Set) };
        let one = only_cpu(lowest(all));
        title(b"a new thread");
        say(b"  has what the first one has ", (mine() == one).into());
        must(set(thread, LEN, all));
        say(b"  has all now, by its number ", (mine() == *all).into());
        say(
            b"  the first one has what it had ",
            (get(process).1 == one).into(),
        );
        STEP.store(1, SeqCst);
        until(|| STEP.load(SeqCst) == 2);
        say(
            b"  has what the first one has given it ",
            (mine() == one).into(),
        );
    }
    let all = every_one();
    let one = only_cpu(lowest(&all));
    must(set(0, LEN, &one));
    let thread = Thread::new(other, &raw const all as u64);
    until(|| STEP.load(SeqCst) == 1);
    title(b"the first one");
    let of_process = must(call(GETPID, []));
    must(set(of_process, LEN, &all));
    say(
        b"  has all, by the process's number ",
        (mine() == all).into(),
    );
    say(b"  gives the other one less ", set(thread.id, LEN, &one));
    say(b"    it has that ", (get(thread.id).1 == one).into());
    STEP.store(2, SeqCst);
    thread.join();
    say(b"  still has all ", (mine() == all).into());
}

/// The two with the lowest numbers.
fn lowest_two(of: &Set) -> [usize; 2] {
    let first = lowest(of);
    let mut others = *of;
    others[first / 64] &= !(1 << (first % 64));
    [first, lowest(&others)]
}
/// Once the call has returned, the thread is where it may be. Each of these is moved to and fro between two CPUs.
fn moves() {
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
    const TIMES: u64 = 200;
    /// Which move this was, and where it went: 0 while nobody can say, and `u64::MAX` at the end.
    static SENT: AtomicU64 = AtomicU64::new(0);
    static SEEN: AtomicU64 = AtomicU64::new(0);
    static ELSEWHERE: AtomicU64 = AtomicU64::new(0);
    /// It asks for the CPU only after it has read where it was sent, and that is written after the call has returned.
    extern "C" fn computes(_: u64) {
        loop {
            let sent = SENT.load(SeqCst);
            if sent == u64::MAX {
                break;
            }
            let on = runs_on() as u64;
            if sent != 0 && SENT.load(SeqCst) == sent {
                ELSEWHERE.fetch_add((on != sent & 0xffff).into(), SeqCst);
                SEEN.store(sent, SeqCst)
            }
        }
    }
    let cpus = lowest_two(&every_one());
    let to = |n: u64| cpus[(n % 2) as usize];
    title(b"a thread that computes");
    let thread = Thread::new(computes, 0);
    for n in 1..=TIMES {
        SENT.store(0, SeqCst);
        must(set(thread.id, LEN, &only_cpu(to(n))));
        let sent = n << 16 | to(n) as u64;
        SENT.store(sent, SeqCst);
        until(|| SEEN.load(SeqCst) == sent);
    }
    SENT.store(u64::MAX, SeqCst);
    thread.join();
    let elsewhere = ELSEWHERE.load(SeqCst) as i64;
    say(b"  so often it was elsewhere after a call ", elsewhere);

    extern "C" fn sleeps(pipe: u64) {
        let go = Reader(pipe);
        for _ in 0..2 {
            let sent = go.take();
            say(
                b"  it wakes up where it was sent ",
                (runs_on() as i64 == sent).into(),
            );
            SEEN.fetch_add(1, SeqCst);
        }
    }
    title(b"a thread that sleeps");
    SEEN.store(0, SeqCst);
    // Both ends stay open: the two threads have one table of files.
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);
    let thread = Thread::new(sleeps, out);
    for n in 0..2 {
        must(set(thread.id, LEN, &only_cpu(to(n))));
        Writer(into).give(to(n) as i64);
        until(|| SEEN.load(SeqCst) == n + 1);
    }
    thread.join();

    /// The number of each, which the first thread writes, and how many are through.
    static WHO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static CPUS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static THROUGH: AtomicU64 = AtomicU64::new(0);
    static MISTAKES: AtomicU64 = AtomicU64::new(0);
    extern "C" fn moves_the_other(me: u64) {
        let other = &WHO[1 - me as usize];
        until(|| other.load(SeqCst) != 0);
        for n in 0..TIMES {
            // Not from its own set, which the other one changes.
            let to = only_cpu(CPUS[(n % 2) as usize].load(SeqCst) as usize);
            let answer = set(other.load(SeqCst), LEN, &to);
            MISTAKES.fetch_add((answer != 0).into(), SeqCst);
        }
        // Nobody goes before the other one is through, or that one would find nobody.
        THROUGH.fetch_add(1, SeqCst);
        until(|| THROUGH.load(SeqCst) == 2)
    }
    title(b"two threads that move each other");
    for (place, cpu) in CPUS.iter().zip(cpus) {
        place.store(cpu as u64, SeqCst)
    }
    let both = [0, 1].map(|n| Thread::new(moves_the_other, n));
    for (who, thread) in WHO.iter().zip(&both) {
        who.store(thread.id, SeqCst)
    }
    for thread in both {
        thread.join()
    }
    say(b"  another answer than 0 ", MISTAKES.load(SeqCst) as i64);
}
/// The process's number is the first thread's too, and stays as long as the process.
fn first_ended() {
    use core::sync::atomic::{AtomicU32, Ordering::SeqCst};
    const SET_TID_ADDRESS: u64 = number(218, 96);
    /// The kernel puts a 0 here when the first thread has gone: set_tid_address(2).
    static FIRST: AtomicU32 = AtomicU32::new(1);
    /// The ends of two pipes.
    static ENDS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    extern "C" fn lives_on(_: u64) {
        until(|| FIRST.load(SeqCst) == 0);
        // It has a few steps left after that.
        must(call(NANOSLEEP, [[0u64, 20_000_000].as_ptr() as u64]));
        let [ready, go] = [0, 1].map(|n| u64::from(ENDS[n].load(SeqCst)));
        let all = mine();
        Writer(ready).give(0);
        Reader(go).take();
        say(
            b"  the one that lives has what it had ",
            (mine() == all).into(),
        );
        exit(0)
    }
    let all = every_one();
    let one = only_cpu(lowest(&all));
    let (ready, go) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        ENDS[0].store(ready.writer().0 as u32, SeqCst);
        ENDS[1].store(go.reader().0 as u32, SeqCst);
        must(call(SET_TID_ADDRESS, [FIRST.as_ptr() as u64]));
        Thread::new(lives_on, 0);
        call(EXIT, []);
    }
    let (ready, go) = (ready.reader(), go.writer());
    ready.take();
    title(b"its first thread has ended, and another one lives");
    say(b"  it still has all ", (get(child).1 == all).into());
    say(b"  it can get another set ", set(child, LEN, &one));
    let (answer, now) = get(child);
    say(b"    read ", answer.min(0));
    say(b"    it has that ", (now == one).into());
    go.give(0);
    ended(child, 0);
}
/// The page has EPERM for whoever is neither the same user nor privileged. Which mistake wins if there are two?
fn rights() {
    const SETUID: u64 = number(105, 146);
    const SOMEBODY: u64 = 65534;
    let all = every_one();
    let parent = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        must(call(SETUID, [SOMEBODY]));
        title(b"another user");
        say(b"  reads root's ", (get(parent).1 == all).into());
        say(b"  sets root's ", set(parent, LEN, &all));
        say(b"  no CPU left ", set(parent, LEN, &EMPTY));
        say(b"  no length ", set(parent, 0, &all));
        say(
            b"  nowhere ",
            call(SCHED_SETAFFINITY, [parent, LEN, NOWHERE]),
        );
        say(b"  sets nobody's ", set(NOBODY, LEN, &all));
        say(b"  sets its own ", set(0, LEN, &all));
        exit(0)
    }
    ended(child, 0);
    say(b"root has what it had ", (mine() == all).into());
}

fn exec(path: &core::ffi::CStr) {
    must(set(0, LEN, &only_cpu(lowest(&every_one()))));
    again(path, c"new")
}
fn new_program() {
    let mine = mine();
    say(
        b"a program had one CPU, and the next one has only that ",
        (mine == only_cpu(lowest(&mine))).into(),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_calls();
            lengths();
            mistakes();
        }
        b"others" => others(),
        b"threads" => threads(),
        b"moves" => moves(),
        b"ended" => first_ended(),
        b"rights" => rights(),
        b"exec" => exec(start.path),
        b"new" => new_program(),
        _ => no_such_part(),
    }
}
