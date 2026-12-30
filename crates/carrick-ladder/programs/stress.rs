#![no_std]
#![no_main]

//! The threaded process stress: `fork`, `execve`, exits, threads, futexes, `vfork` and pipes meet each other, on as many CPUs as there are.
//!
//! `stress SEED ROUNDS THREADS [WORD...]` plays scenarios, each in a group of processes of its own, all at the same time. There are as many
//! groups as it takes to have that many threads together, and at least one for each scenario. With names, only those are played: `S1`
//! and so on. `counts` says at the end how often each result has come. That is luck, and decides nothing.
//!
//! `stress SEED ROUNDS THREADS S2/1/17` plays round 17 of the second group of `S2` alone, so many times. What a group does in a round follows
//! from these four numbers, whoever else is there.
//!
//! | | What meets in one round |
//! |---|---|
//! | `S1` | A process exits while its child forks. Or a parent that ignores SIGCHLD forks while its children exit |
//! | `S2` | `execve` meets another thread that is in its exit, has just ended, ends the process or calls `execve` too. Or a SIGKILL comes |
//! | `S5` | One process moves a sleeper of another one to another futex, as its time runs out |
//! | `S6` | A long `read` or `write` of a pipe is half done as another thread forks |
//! | `S9` | Two threads `vfork` at once while a third one maps and unmaps. Or a thread ends the process meanwhile |
//!
//! **Each scenario knows all that Linux may answer.** If it sees anything else, it says the seed, the scenario, the round and what it saw, and
//! the program ends with 1. The lists are those of `docs/design/lessons.md`, section 7.
//!
//! **Where a meeting can be made, the program makes it:** it waits until somebody sleeps in the call that is meant, or until all have come
//! to a line. Then no luck is in it. In other rounds the seed says how long each one waits behind the line, so that they meet somewhere
//! else each time. The rounds take turns with all the kinds of a scenario. So the same numbers play the same rounds, though not at the same
//! moments.
//!
//! **Every round ends with a quiet point.** The first process, the referee, tells each group's leader the round, and sleeps until all have
//! said that they are done. A leader collects everybody whom its round has made, until nobody is left. It's a subreaper, prctl(2), so those
//! whom others leave behind come to it. Then it says so and sleeps until the next round. So if a group hangs, everybody else sleeps, and
//! whoever looks sees who waits for what.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

mod shared;
mod shared_files;
mod shared_futex;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_futex::{PRIVATE, sleep_at, wake};
use shared_proc::*;
use shared_signals::*;

const ENOENT: i64 = -2;
const ECHILD: i64 = -10;
const ETIMEDOUT: i64 = -110;
const ESRCH: i64 = -3;
const ANYBODY: u64 = u64::MAX;
const MREMAP: u64 = number(25, 216);
/// How wait(2) writes that a process has ended with this code.
const fn code(code: u32) -> u32 {
    code << 8
}
const BY_SIGKILL: u32 = SIGKILL as u32;

/// What a group's processes have together. Its leader sets all but the last field to 0 before each round.
#[repr(C)]
struct Table {
    /// So many have come to each line.
    lines: [AtomicU64; 4],
    /// What a scenario needs. Each says what.
    seen: [AtomicU64; 4],
    /// The two futexes of `S5`.
    words: [AtomicU32; 2],
    /// How often each result has come, in all rounds.
    results: [AtomicU64; 8],
}
impl Table {
    /// Whoever comes to a line goes on once so many are there. In between it gives up its turn, because there may be fewer CPUs. It also
    /// looks whether whoever is missing may still come.
    fn line(&self, which: usize, all: u64) {
        let line = &self.lines[which];
        line.fetch_add(1, SeqCst);
        while line.load(SeqCst) < all {
            for _ in 0..200 {
                if line.load(SeqCst) >= all {
                    return;
                }
                core::hint::spin_loop()
            }
            must(call(SCHED_YIELD, []));
            if HEARS_OF_ITS_CHILDREN.load(SeqCst) == 1 {
                one_ends(WNOHANG, None);
            } else if call(KILL, [LEADER.load(SeqCst), 0]) != 0 {
                // Something is wrong, and all go. An orphan has nobody else who would tell it.
                exit(1)
            }
        }
    }
    fn begins(&self) {
        self.lines.iter().for_each(|line| line.store(0, SeqCst));
        self.seen.iter().for_each(|seen| seen.store(0, SeqCst));
        self.words.iter().for_each(|word| word.store(0, SeqCst));
    }
}
/// The table of this process's group, once it has one.
static TABLE: AtomicU64 = AtomicU64::new(0);
fn table() -> &'static Table {
    // SAFETY: the referee has put it there for the leader, which has set this. The page never goes away, it was all 0, and everybody uses
    // it as this.
    unsafe { &*(TABLE.load(SeqCst) as *const Table) }
}
/// A page that a process shares with its children, all 0.
fn shared_page() -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}

/// Where a process belongs, so that it can say so.
static SEED: AtomicU64 = AtomicU64::new(0);
static ROUND: AtomicU64 = AtomicU64::new(0);
/// The place in [`ALL`], and which of its groups this is.
static SCENARIO: AtomicU64 = AtomicU64::new(0);
static GROUP: AtomicU64 = AtomicU64::new(0);
/// Its leader's number, and the descriptor by which that says that it's done.
static LEADER: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);

/// One line, all in one `write`.
struct Line {
    bytes: [u8; 256],
    len: usize,
}
impl Line {
    fn new() -> Line {
        let (bytes, len) = ([b'\n'; 256], 0);
        Line { bytes, len }
    }
    fn words(mut self, words: &[u8]) -> Line {
        self.bytes[self.len..][..words.len()].copy_from_slice(words);
        self.len += words.len();
        self
    }
    fn number(self, number: i64) -> Line {
        let sign: &[u8] = if number < 0 { b"-" } else { b"" };
        let mut digits = [0; 20];
        self.words(sign)
            .words(decimal(number.unsigned_abs(), &mut digits))
    }
    fn write(self) {
        let len = self.len as u64 + 1;
        if call(WRITE, [1, self.bytes.as_ptr() as u64, len]) != len as i64 {
            exit(1)
        }
    }
}
fn decimal(mut number: u64, digits: &mut [u8; 20]) -> &[u8] {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &digits[at..];
        }
    }
}
/// Where this is, for whoever plays it again.
fn here() -> Line {
    let scenario = &ALL[SCENARIO.load(SeqCst) as usize];
    Line::new()
        .words(b"seed ")
        .number(SEED.load(SeqCst) as i64)
        .words(b", ")
        .words(scenario.name)
        .words(b"/")
        .number(GROUP.load(SeqCst) as i64)
        .words(b"/")
        .number(ROUND.load(SeqCst) as i64)
        .words(b": ")
}
/// Linux never answers this. The process that has seen it ends with 1, and then so does its leader.
fn wrong(what: &[u8], number: i64) -> ! {
    here().words(what).number(number).write();
    exit(1)
}
fn is_right(is_so: bool, what: &[u8], number: i64) {
    if !is_so {
        wrong(what, number)
    }
}

/// What the seed says, one number after the other: Vigna's `splitmix64`.
struct Chance(u64);
impl Chance {
    /// Each round of each group has its own.
    fn of(seed: u64, scenario: u64, group: u64, round: u64) -> Chance {
        let mut chance = Chance(seed);
        for more in [scenario, group, round] {
            chance.0 = chance.next() ^ more
        }
        chance
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }
    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
    /// How long somebody waits behind a line. Half of them go on at once.
    fn pause(&mut self) -> Pause {
        Pause(if self.below(2) == 0 {
            0
        } else {
            self.below(3_000)
        })
    }
}
#[derive(Clone, Copy)]
struct Pause(u64);
impl Pause {
    fn wait(self) {
        for _ in 0..self.0 {
            core::hint::spin_loop()
        }
    }
}

/// A child that does this and ends with 0, if it doesn't end otherwise. It dies with its parent. So if anything is wrong, all of them go,
/// and nobody waits for one that has gone.
fn child(does: impl FnOnce()) -> u64 {
    let its = pid();
    outlives(move || {
        dies_with(its);
        does()
    })
}
/// The same, but it outlives its parent. It lets go of its leader's word first, so that the referee hears if the leader ends.
fn outlives(does: impl FnOnce()) -> u64 {
    let answer = call(CLONE, [SIGCHLD]);
    if answer == 0 {
        HEARS_OF_ITS_CHILDREN.store(0, SeqCst);
        // Whoever comes from a child has let go of it already.
        call(CLOSE, [DONE.load(SeqCst)]);
        does();
        exit(0)
    }
    is_right(answer > 0, b"a fork says ", answer);
    answer as u64
}
fn dies_with(its: u64) {
    const SET_PDEATHSIG: u64 = 1;
    must(call(PRCTL, [SET_PDEATHSIG, SIGKILL]));
    if parent() != its {
        exit(1)
    }
}
/// 1 in a leader, and in whoever else has one thread and meets its child at a line. It hears of any child that ends, also while it waits for
/// another one. A child that has seen something wrong ends with 1, and nobody ends so otherwise. Nor does a signal end anybody but the one that
/// is waited for.
static HEARS_OF_ITS_CHILDREN: AtomicU32 = AtomicU32::new(0);
/// Those children of a leader that have ended before it has asked for them: their numbers and statuses.
static HAVE_ENDED: [(AtomicU64, AtomicU32); 8] =
    [const { (AtomicU64::new(0), AtomicU32::new(0)) }; 8];
/// The end of this child, or of any.
fn waits_for(child: u64) -> (i64, u32) {
    if HEARS_OF_ITS_CHILDREN.load(SeqCst) == 0 {
        return wait4(child, 0);
    }
    loop {
        for (who, status) in &HAVE_ENDED {
            let its = who.load(SeqCst);
            if its != 0 && (its == child || child == ANYBODY) {
                who.store(0, SeqCst);
                return (its as i64, status.load(SeqCst));
            }
        }
        let answer = one_ends(0, Some(child));
        if answer <= 0 {
            return (answer, 0);
        }
    }
}
/// It hears of one more end, and keeps it.
fn one_ends(options: u64, wanted: Option<u64>) -> i64 {
    let (who, how) = wait4(ANYBODY, options);
    if who > 0 {
        let is_wanted = wanted == Some(ANYBODY) || wanted == Some(who as u64);
        let is_well = how != code(1) && (how & 0x7f == 0 || is_wanted);
        is_right(is_well, b"it has gone too early: process ", who);
        let place = HAVE_ENDED.iter().find(|(who, _)| who.load(SeqCst) == 0);
        let Some((its, status)) = place else {
            wrong(b"more children than places: ", HAVE_ENDED.len() as i64)
        };
        status.store(how, SeqCst);
        its.store(who as u64, SeqCst)
    }
    who
}
fn wait4(child: u64, options: u64) -> (i64, u32) {
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64, options]);
    (answer, status)
}
fn ends_with(child: u64, status: u32, what: &[u8]) {
    let (who, how) = waits_for(child);
    is_right(who == child as i64, b"a wait for one child says ", who);
    is_right(how == status, what, how.into())
}
fn pid() -> u64 {
    must(call(GETPID, []))
}
fn parent() -> u64 {
    must(call(GETPPID, []))
}
fn result(which: usize) {
    table().results[which].fetch_add(1, SeqCst);
}
/// For a thread that never goes on by itself.
fn sleep() -> ! {
    let word = AtomicU32::new(0);
    loop {
        call(FUTEX, [&raw const word as u64]);
    }
}

struct Scenario {
    name: &'static [u8],
    /// So many threads are at it together, those of its processes too.
    threads: u64,
    /// It does the kind with this number in this round.
    kinds: &'static [fn(&mut Chance)],
    results: &'static [&'static [u8]],
}
static ALL: [Scenario; 5] = [
    Scenario {
        name: b"S1",
        threads: 4,
        kinds: &[s1::exits_beside_a_fork, s1::ignores_its_children],
        results: &[],
    },
    Scenario {
        name: b"S2",
        threads: 3,
        kinds: &s2::KINDS,
        results: &[
            b"ends the process, and there is a new program",
            b"ends the process, and there is none",
            b"is killed after the new program has come",
            b"is killed before that",
        ],
    },
    Scenario {
        name: b"S5",
        threads: 4,
        kinds: &[
            s5::is_moved,
            s5::is_moved_and_its_time_runs_out,
            s5::is_moved_as_its_time_runs_out,
        ],
        results: &[
            b"it's woken",
            b"it's moved, and its time is over",
            b"its time is over before that",
        ],
    },
    Scenario {
        name: b"S6",
        threads: 4,
        kinds: &[
            s6::forks_as_a_write_sleeps,
            s6::forks_as_a_read_sleeps,
            s6::forks_beside_a_write,
            s6::forks_beside_a_read,
        ],
        results: &[],
    },
    Scenario {
        name: b"S9",
        threads: 6,
        kinds: &[
            s9::runs_a_program,
            s9::finds_no_program,
            s9::is_killed,
            s9::loses_its_parent,
        ],
        results: &[],
    },
];

mod s1 {
    use super::*;

    /// This process has a child, and that one has another. The first one ends as the second one forks. So its child gets a new parent in
    /// the middle of that.
    pub fn exits_beside_a_fork(chance: &mut Chance) {
        let [exits, forks] = [chance.pause(), chance.pause()];
        let first = child(|| {
            let me = pid();
            outlives(|| {
                table().line(0, 2);
                forks.wait();
                let its = pid();
                let last = child(|| {
                    is_right(parent() == its, b"a child's parent is ", parent() as i64);
                    exit(4)
                });
                ends_with(last, code(4), b"the child of the one that forks: ");
                until(|| parent() != me);
                let new = parent();
                is_right(
                    new == LEADER.load(SeqCst),
                    b"its new parent is ",
                    new as i64,
                );
                exit(3)
            });
            HEARS_OF_ITS_CHILDREN.store(1, SeqCst);
            table().line(0, 2);
            exits.wait();
            exit(0)
        });
        ends_with(first, code(0), b"the one that exits beside a fork: ");
        let (left, how) = waits_for(ANYBODY);
        is_right(left > 0, b"nobody is left behind: ", left);
        is_right(how == code(3), b"the one that has forked: ", how.into())
    }
    /// It doesn't want to hear of its children, so nobody collects them, and the last wait ends when all have gone: wait(2).
    pub fn ignores_its_children(chance: &mut Chance) {
        let pauses = [(); 16].map(|()| chance.pause());
        let ignores = child(|| {
            Action::plain(IGNORE).set(SIGCHLD);
            for pause in pauses {
                child(|| pause.wait());
            }
            let (last, _) = waits_for(ANYBODY);
            is_right(last == ECHILD, b"the last wait says ", last)
        });
        ends_with(ignores, code(0), b"the one that ignores its children: ")
    }
}

/// The new program of `S2` and `S9` ends with this.
const NEW: u32 = 42;
/// The path of this program. It's one of its arguments, and those stay.
static PATH: AtomicU64 = AtomicU64::new(0);

mod s2 {
    use super::*;

    /// What the other thread does as one calls `execve`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(u64)]
    enum Other {
        IsInItsExit,
        HasJustEnded,
        EndsTheProcess,
        CallsItToo,
        Sleeps,
    }
    use Other::*;
    pub const KINDS: [fn(&mut Chance); 10] = [
        |chance| meets(chance, IsInItsExit, true),
        |chance| meets(chance, IsInItsExit, false),
        |chance| meets(chance, HasJustEnded, true),
        |chance| meets(chance, HasJustEnded, false),
        |chance| meets(chance, EndsTheProcess, true),
        |chance| meets(chance, EndsTheProcess, false),
        |chance| meets(chance, CallsItToo, true),
        |chance| meets(chance, CallsItToo, false),
        |chance| meets(chance, Sleeps, true),
        |chance| meets(chance, Sleeps, false),
    ];
    /// What the two threads need. A thread gets only one number, and this is a process of its own.
    struct Both {
        /// The new program says there that it has come.
        says: u64,
        pauses: [Pause; 2],
        other: Other,
        /// Not the first thread. Its number is gone in the new program.
        second: AtomicU64,
        /// 1 until the first thread has gone.
        first_is_there: AtomicU32,
    }
    fn becomes_new(both: &Both) -> ! {
        let mut texts = [[0u8; 21]; 4];
        let second = both.second.load(SeqCst);
        // Whoever is killed from outside may be a new program by then, and then it waits for that.
        let stays = u64::from(both.other == Sleeps);
        for (text, number) in texts.iter_mut().zip([both.says, pid(), second, stays]) {
            let mut digits = [0; 20];
            let digits = decimal(number, &mut digits);
            text[..digits.len()].copy_from_slice(digits)
        }
        let path = PATH.load(SeqCst);
        let mut args = [path, c"new".as_ptr() as u64, 0, 0, 0, 0, 0];
        for (arg, text) in args[2..].iter_mut().zip(&texts) {
            *arg = text.as_ptr() as u64
        }
        let nothing = 0u64;
        let answer = call(
            EXECVE,
            [path, args.as_ptr() as u64, &raw const nothing as u64],
        );
        wrong(b"an execve says ", answer)
    }
    fn calls_it(both: &Both) -> ! {
        if both.other != HasJustEnded {
            table().line(0, 2);
            both.pauses[0].wait()
        }
        becomes_new(both)
    }
    fn does_the_other_thing(both: &Both) -> ! {
        if !matches!(both.other, HasJustEnded | Sleeps) {
            table().line(0, 2);
            both.pauses[1].wait()
        }
        match both.other {
            IsInItsExit | HasJustEnded => leave(0),
            EndsTheProcess => exit(7),
            CallsItToo => becomes_new(both),
            Sleeps => sleep(),
        }
    }
    fn meets(chance: &mut Chance, other: Other, first_calls: bool) {
        let (hears, says) = Pipe::ends();
        let pauses = [chance.pause(), chance.pause()];
        let who = child(|| {
            must(call(CLOSE, [hears.descriptor()]));
            let both = Both {
                says: says.descriptor(),
                pauses,
                other,
                second: AtomicU64::new(0),
                first_is_there: AtomicU32::new(1),
            };
            both_play(&both, first_calls)
        });
        says.close();
        if other == Sleeps {
            table().line(0, 2);
            pauses[1].wait();
            must(call(KILL, [who, SIGKILL]));
        }
        let mut new = 0;
        loop {
            let mut number = 0;
            match hears.read_to(&mut number) {
                0 => break,
                8 => is_right(
                    number == who,
                    b"the new program's number is ",
                    number as i64,
                ),
                other => wrong(b"the new program's pipe says ", other),
            }
            new += 1
        }
        hears.close();
        let (whose, how) = waits_for(who);
        is_right(whose == who as i64, b"a wait for one child says ", whose);
        match other {
            IsInItsExit | HasJustEnded | CallsItToo => {
                is_right(new == 1, b"so many new programs: ", new);
                is_right(how == code(NEW), b"its status is ", how.into())
            }
            EndsTheProcess => {
                is_right(
                    (new, how) == (1, code(NEW)) || (new, how) == (0, code(7)),
                    b"with exit_group(7), its status is ",
                    how.into(),
                );
                result((new == 0).into())
            }
            Sleeps => {
                is_right(new <= 1, b"so many new programs: ", new);
                is_right(how == BY_SIGKILL, b"killed, its status is ", how.into());
                result(if new == 1 { 2 } else { 3 })
            }
        }
    }
    fn both_play(both: &Both, first_calls: bool) -> ! {
        extern "C" fn second(what: u64) {
            // SAFETY: the first thread never returns from `both_play`, so its caller's variable is there as long as the process.
            let (both, first_calls) = unsafe { &*(what as *const (&Both, bool)) };
            both.second.store(must(call(GETTID, [])), SeqCst);
            table().seen[0].store(1, SeqCst);
            if *first_calls {
                does_the_other_thing(both)
            }
            if both.other == HasJustEnded {
                until(|| both.first_is_there.load(SeqCst) == 0)
            }
            calls_it(both)
        }
        let here = &raw const both.first_is_there as u64;
        must(call(SET_TID_ADDRESS, [here]));
        let what = (both, first_calls);
        let thread = Thread::new(second, &raw const what as u64);
        until(|| table().seen[0].load(SeqCst) == 1);
        if !first_calls {
            does_the_other_thing(both)
        }
        if both.other == HasJustEnded {
            thread.join()
        }
        calls_it(both)
    }
    /// The new program. It's alone, it has the process's number, and nobody else has become it.
    pub fn new(mut numbers: impl FnMut() -> u64) -> ! {
        let [says, process, second, stays] = [(); 4].map(|()| numbers());
        let me = pid();
        let thread = must(call(GETTID, []));
        let is_there = call(TGKILL, [me, second, 0]);
        // Its parent knows where this is, and this program only what is wrong.
        if me != process || thread != me || is_there != ESRCH {
            Line::new()
                .words(b"a new program has the number ")
                .number(me as i64)
                .words(b", its thread ")
                .number(thread as i64)
                .words(b", and for its old thread a signal says ")
                .number(is_there)
                .write();
            exit(1)
        }
        Writer(says).give(me as i64);
        if stays == 1 {
            sleep()
        }
        exit(NEW.into())
    }
}

mod s5 {
    use super::*;

    /// How a sleeper's call has ended.
    struct Slept {
        answer: i64,
        /// How long it took, by the clock of its time.
        took: u64,
    }
    const WAIT: u64 = 0;
    const SECOND: u64 = 1_000_000_000;
    fn address(table: &Table, which: usize) -> u64 {
        table.words[which].as_ptr() as u64
    }
    /// One process sleeps at the first word, for so many nanoseconds or for as long as it takes. Another one, which has the same page at another
    /// address, does something with it. Then this says how the sleep has ended.
    fn beside(time: Option<u64>, does: impl FnOnce(&Table)) -> Slept {
        let sleeper = child(|| {
            let since = time_by(MONOTONIC);
            let limit = time.map(|time| [time / SECOND, time % SECOND]);
            let limit = limit.as_ref().map_or(0, |limit| limit.as_ptr() as u64);
            let answer = call(FUTEX, [address(table(), 0), WAIT, 0, limit]);
            let took = time_by(MONOTONIC) - since;
            table().seen[1].store(took as u64, SeqCst);
            table().seen[0].store(answer as u64, SeqCst);
            table().seen[2].store(1, SeqCst)
        });
        let other = child(|| {
            const READ_WRITE: u64 = 3;
            const PRIVATE_ANONYMOUS: u64 = 0x22;
            const MAY_MOVE_AND_FIXED: u64 = 3;
            let page = PAGE as u64;
            let there = [0, page, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
            let there = must(call(MMAP, there));
            let from = TABLE.load(SeqCst);
            let moved = call(MREMAP, [from, page, page, MAY_MOVE_AND_FIXED, there]);
            is_right(moved == there as i64, b"mremap says ", moved);
            TABLE.store(there, SeqCst);
            does(table())
        });
        ends_with(other, code(0), b"whoever moves a sleeper: ");
        ends_with(sleeper, code(0), b"a sleeper: ");
        let slept = Slept {
            answer: table().seen[0].load(SeqCst) as i64,
            took: table().seen[1].load(SeqCst),
        };
        if let Some(time) = time
            && slept.answer == ETIMEDOUT
        {
            is_right(
                slept.took >= time,
                b"its time was over so many nanoseconds too early: ",
                time.wrapping_sub(slept.took) as i64,
            )
        }
        slept
    }
    /// Until it sleeps, or until it's back already. That can only be if it has a time.
    fn until_it_sleeps(table: &Table) {
        until(|| table.seen[2].load(SeqCst) == 1 || sleep_at(address(table, 0), 0) == 1)
    }
    /// From the first word to the second one: how many have come along.
    fn moves(table: &Table) -> i64 {
        const REQUEUE: u64 = 3;
        let [from, to] = [0, 1].map(|which| address(table, which));
        let moved = call(FUTEX, [from, REQUEUE, 0, 1, to]);
        is_right((0..=1).contains(&moved), b"a move says ", moved);
        moved
    }
    fn wakes(table: &Table, which: usize, private: u64) -> i64 {
        wake(address(table, which), private, 1)
    }

    /// It sleeps for ever, so nothing here is luck. Once it has moved, nobody finds it at the old word, or by another kind of address.
    pub fn is_moved(_: &mut Chance) {
        let slept = beside(None, |table| {
            until_it_sleeps(table);
            is_right(moves(table) == 1, b"a sleeper isn't moved: ", 0);
            for (which, private) in [(0, 0), (1, PRIVATE), (0, PRIVATE)] {
                let woken = wakes(table, which, private);
                is_right(woken == 0, b"a wake where nobody sleeps says ", woken)
            }
            let woken = wakes(table, 1, 0);
            is_right(woken == 1, b"a wake where it sleeps says ", woken)
        });
        is_right(
            slept.answer == 0,
            b"a sleeper that is woken says ",
            slept.answer,
        );
        result(0)
    }
    /// Nobody wakes it. Its time still counts at the other word. If its time was over before the move, it gets twice as long.
    pub fn is_moved_and_its_time_runs_out(_: &mut Chance) {
        let mut time = 2_000_000;
        loop {
            table().begins();
            let slept = beside(Some(time), |table| {
                until_it_sleeps(table);
                table.seen[3].store(moves(table) as u64, SeqCst)
            });
            let answer = slept.answer;
            is_right(
                answer == ETIMEDOUT,
                b"nobody wakes it, and it says ",
                answer,
            );
            let woken = wakes(table(), 1, 0);
            is_right(woken == 0, b"it has gone, and a wake says ", woken);
            if table().seen[3].load(SeqCst) == 1 {
                return result(1);
            }
            result(2);
            time *= 2
        }
    }
    /// The move and the wake come about when its time is over.
    pub fn is_moved_as_its_time_runs_out(chance: &mut Chance) {
        let time = 20_000 + chance.below(300_000);
        let pauses = [chance.pause(), chance.pause()];
        let slept = beside(Some(time), |its| {
            struct Waker(Pause, AtomicU64);
            extern "C" fn wakes_it(waker: u64) {
                // SAFETY: whoever has made this thread waits for its end, and keeps this so long.
                let Waker(pause, woken) = unsafe { &*(waker as *const Waker) };
                table().line(0, 2);
                pause.wait();
                woken.store(wakes(table(), 1, 0) as u64, SeqCst)
            }
            let waker = Waker(pauses[0], AtomicU64::new(0));
            let thread = Thread::new(wakes_it, &raw const waker as u64);
            until_it_sleeps(its);
            pauses[1].wait();
            table().line(0, 2);
            let moved = moves(its);
            thread.join();
            // Once more, for one that came after the wake.
            let woken = waker.1.load(SeqCst) as i64 + wakes(its, 1, 0);
            is_right(
                woken <= moved,
                b"so many are woken, of those moved: ",
                woken,
            );
            its.seen[3].store((moved << 8 | woken) as u64, SeqCst)
        });
        let both = table().seen[3].load(SeqCst);
        let (moved, woken) = (both >> 8, both & 0xff);
        let is_so = match slept.answer {
            0 => woken == 1,
            ETIMEDOUT => woken == 0,
            _ => false,
        };
        is_right(
            is_so,
            b"it says this, and the wakes something else: ",
            slept.answer,
        );
        result(match (woken, moved) {
            (1, _) => 0,
            (_, 1) => 1,
            _ => 2,
        })
    }
}

mod s6 {
    use super::*;
    use core::{cell::UnsafeCell, slice};

    /// Longer than a pipe.
    const LONG: usize = 256 << 10;
    /// As long as a pipe.
    const SHORT: usize = 64 << 10;
    #[repr(C, align(4096))]
    struct Buffer(UnsafeCell<[u8; LONG]>);
    // SAFETY: at any moment one thread writes there, or the kernel for it, and nobody has a reference meanwhile.
    unsafe impl Sync for Buffer {}
    static BUFFER: Buffer = Buffer(UnsafeCell::new([0; LONG]));
    impl Buffer {
        fn address(&self) -> u64 {
            self.0.get() as u64
        }
        fn is_set(&self, to: impl Fn(usize) -> u8) {
            for at in 0..LONG {
                // SAFETY: it's inside, and this thread alone uses it now. No reference: another thread's call may have one of the kernel's.
                unsafe { (self.0.get() as *mut u8).add(at).write_volatile(to(at)) }
            }
        }
        fn byte(&self, at: usize) -> u8 {
            // SAFETY: the same.
            unsafe { (self.0.get() as *const u8).add(at).read_volatile() }
        }
    }
    /// What comes through the pipe at this place. It's never [`OLD`].
    fn sent(at: usize) -> u8 {
        (at % 163) as u8
    }
    /// What a child writes over its copy.
    const CHILDS: u8 = 0xee;

    fn forks_and_looks(looks: impl FnOnce()) -> u64 {
        child(|| {
            looks();
            BUFFER.is_set(|_| CHILDS)
        })
    }
    /// Reads all until the pipe ends, and each byte has to be the next one.
    fn hears_all(pipe: &Reader, all: usize) {
        static PART: Buffer = Buffer(UnsafeCell::new([0; LONG]));
        let mut have = 0;
        loop {
            let got = call(READ, [pipe.descriptor(), PART.address(), SHORT as u64]);
            is_right(got >= 0, b"a read says ", got);
            if got == 0 {
                break;
            }
            for at in 0..got as usize {
                let is_next = PART.byte(at) == sent(have + at);
                is_right(is_next, b"a wrong byte at ", (have + at) as i64)
            }
            have += got as usize
        }
        is_right(have == all, b"so many bytes have come: ", have as i64)
    }

    /// 256 KiB from one thread, while another one forks. `ready` says when.
    fn write(reads_at_once: bool, ready: impl FnOnce(u64)) {
        extern "C" fn writes(to: u64) {
            table().line(0, 2);
            let answer = call(WRITE, [to, BUFFER.address(), LONG as u64]);
            table().seen[0].store(answer as u64, SeqCst)
        }
        let (hears, says) = Pipe::ends();
        let writer = child(|| {
            must(call(CLOSE, [hears.descriptor()]));
            BUFFER.is_set(sent);
            let thread = Thread::new(writes, says.descriptor());
            table().line(0, 2);
            ready(thread.id);
            let copy = forks_and_looks(|| {
                for at in 0..LONG {
                    is_right(
                        BUFFER.byte(at) == sent(at),
                        b"a child's copy is wrong at ",
                        at as i64,
                    )
                }
            });
            ends_with(copy, code(0), b"a copy beside a write: ");
            if !reads_at_once {
                table().line(1, 2)
            }
            thread.join();
            let answer = table().seen[0].load(SeqCst) as i64;
            is_right(answer == LONG as i64, b"a long write says ", answer)
        });
        says.close();
        if !reads_at_once {
            table().line(1, 2)
        }
        hears_all(&hears, LONG);
        hears.close();
        ends_with(writer, code(0), b"a process with a long write: ")
    }
    /// The pipe is full, and nobody reads before the child has gone.
    pub fn forks_as_a_write_sleeps(_: &mut Chance) {
        write(false, |thread| until_it_sleeps_in(thread, WRITE))
    }
    pub fn forks_beside_a_write(chance: &mut Chance) {
        let pause = chance.pause();
        write(true, |_| pause.wait())
    }
    fn until_it_sleeps_in(thread: u64, wanted: u64) {
        let me = pid();
        until(|| match sleeps_in(me, thread) {
            Ok(its) => its == Some(wanted),
            Err(why) => stop(b"  nobody says where a thread is: ", why),
        })
    }

    /// Bytes that have come so far.
    const HAVE: usize = 0;
    extern "C" fn reads(from: u64) {
        let mut have = 0;
        while have < SHORT {
            let (to, rest) = (BUFFER.address() + have as u64, (SHORT - have) as u64);
            let got = call(READ, [from, to, rest]);
            is_right(got > 0, b"a read says ", got);
            have += got as usize;
            table().seen[HAVE].store(have as u64, SeqCst)
        }
    }
    fn send(says: &Writer, bytes: core::ops::Range<usize>) {
        // SAFETY: nobody writes to this process's buffer any more.
        let all = unsafe { slice::from_raw_parts(BUFFER.address() as *const u8, LONG) };
        let part = &all[bytes];
        let answer = call(
            WRITE,
            [says.descriptor(), part.as_ptr() as u64, part.len() as u64],
        );
        is_right(answer == part.len() as i64, b"a write says ", answer)
    }
    fn all_has_come() {
        for at in 0..SHORT {
            is_right(
                BUFFER.byte(at) == sent(at),
                b"a wrong byte after a fork, at ",
                at as i64,
            )
        }
    }
    /// A part has come, and the thread sleeps in its next `read`. The child has just that part, also when the rest has come.
    pub fn forks_as_a_read_sleeps(chance: &mut Chance) {
        let first = 1 + chance.below(SHORT as u64 - 1) as usize;
        let (hears, says) = Pipe::ends();
        let reader = child(|| {
            BUFFER.is_set(|_| OLD);
            let thread = Thread::new(reads, hears.descriptor());
            until(|| table().seen[HAVE].load(SeqCst) == first as u64);
            until_it_sleeps_in(thread.id, READ);
            let copy = forks_and_looks(|| {
                let looks = || {
                    for at in 0..LONG {
                        let is_there = if at < first { sent(at) } else { OLD };
                        is_right(
                            BUFFER.byte(at) == is_there,
                            b"a child has what came later, at ",
                            at as i64,
                        )
                    }
                };
                looks();
                table().line(0, 2);
                until(|| table().seen[HAVE].load(SeqCst) == SHORT as u64);
                looks()
            });
            ends_with(copy, code(0), b"a copy beside a read: ");
            thread.join();
            all_has_come()
        });
        BUFFER.is_set(sent);
        send(&says, 0..first);
        table().line(0, 2);
        send(&says, first..SHORT);
        ends_with(reader, code(0), b"a process with a long read: ");
        hears.close();
        says.close()
    }
    /// The bytes come as it forks. Whatever the child has of them, that stays as it is.
    pub fn forks_beside_a_read(chance: &mut Chance) {
        let [sends, forks] = [chance.pause(), chance.pause()];
        let (hears, says) = Pipe::ends();
        let reader = child(|| {
            BUFFER.is_set(|_| OLD);
            let thread = Thread::new(reads, hears.descriptor());
            table().line(0, 2);
            forks.wait();
            let copy = forks_and_looks(|| {
                let looks = || {
                    let mut sum = 0u64;
                    for at in 0..SHORT {
                        let byte = BUFFER.byte(at);
                        is_right(
                            byte == OLD || byte == sent(at),
                            b"a child has something else at ",
                            at as i64,
                        );
                        sum = sum.wrapping_mul(31).wrapping_add(byte.into())
                    }
                    sum
                };
                let before = looks();
                until(|| table().seen[HAVE].load(SeqCst) == SHORT as u64);
                is_right(looks() == before, b"a child's copy changes ", 0)
            });
            ends_with(copy, code(0), b"a copy beside a read: ");
            thread.join();
            all_has_come()
        });
        BUFFER.is_set(sent);
        table().line(0, 2);
        sends.wait();
        send(&says, 0..SHORT);
        ends_with(reader, code(0), b"a process with a long read: ");
        hears.close();
        says.close()
    }
}

mod s9 {
    use super::*;

    /// What a child does in its parent's memory.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Does {
        RunsAProgram,
        FindsNone,
        IsKilled,
        LosesItsParent,
    }
    use Does::*;
    /// One of the two threads that `vfork`, and its child.
    struct One {
        does: Does,
        pause: Pause,
        /// The child has written them, in the memory of both.
        child: AtomicU64,
        answer: AtomicU64,
        /// Its parent's threads.
        thread: AtomicU64,
    }
    static IS_OVER: AtomicU32 = AtomicU32::new(0);

    /// It does its last thing in this memory just before it lets go of it.
    extern "C" fn in_its_memory(one: u64) {
        // SAFETY: the thread that has made it sleeps until it has gone, or its process ends. Then the memory stays until this has gone.
        let one = unsafe { &*(one as *const One) };
        let parents = parent();
        one.child.store(pid(), SeqCst);
        match one.does {
            RunsAProgram => {
                let path = PATH.load(SeqCst);
                let args = [path, c"leaves".as_ptr() as u64, 0];
                one.answer.store(1, SeqCst);
                let answer = call(
                    EXECVE,
                    [path, args.as_ptr() as u64, &raw const args[2] as u64],
                );
                wrong(b"an execve says ", answer)
            }
            FindsNone => {
                let nobody = c"/there/is/no/such/program".as_ptr() as u64;
                let args = [nobody, 0];
                let answer = call(
                    EXECVE,
                    [nobody, args.as_ptr() as u64, &raw const args[1] as u64],
                );
                one.answer.store(answer as u64, SeqCst);
                exit(127)
            }
            IsKilled => {
                dies_with(parents);
                one.answer.store(1, SeqCst);
                sleep()
            }
            LosesItsParent => {
                until(|| parent() != parents);
                let new = parent();
                is_right(
                    new == LEADER.load(SeqCst),
                    b"after vfork, its new parent is ",
                    new as i64,
                );
                exit(9)
            }
        }
    }
    extern "C" fn vforks(one: u64) {
        // SAFETY: `both` joins this thread before it goes.
        let its = unsafe { &*(one as *const One) };
        its.thread.store(must(call(GETTID, [])), SeqCst);
        table().line(0, 3);
        its.pause.wait();
        let flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
        let child = clone_does(flags, [0; 3], in_its_memory, one);
        is_right(child > 0, b"a vfork says ", child);
        let answer = its.answer.load(SeqCst) as i64;
        let (wanted, status) = match its.does {
            RunsAProgram => (1, code(NEW)),
            FindsNone => (ENOENT, code(127)),
            IsKilled => (1, BY_SIGKILL),
            LosesItsParent => wrong(b"a vfork comes back before its child has gone: ", child),
        };
        is_right(
            its.child.load(SeqCst) == child as u64,
            b"a vfork says another number than its child has: ",
            child,
        );
        is_right(
            answer == wanted,
            b"what a child in this memory has left there: ",
            answer,
        );
        ends_with(child as u64, status, b"a child of vfork: ")
    }
    /// Maps two pages, writes to them and takes them away, until all is over.
    extern "C" fn maps(_: u64) {
        table().line(0, 3);
        while IS_OVER.load(SeqCst) == 0 {
            const READ_WRITE: u64 = 3;
            const PRIVATE_ANONYMOUS: u64 = 0x22;
            let len = 2 * PAGE as u64;
            let at = must(call(
                MMAP,
                [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
            ));
            for page in 0..2 {
                let at = (at as usize + page * PAGE) as *mut u64;
                // SAFETY: it has just been mapped, and nobody else knows of it.
                let was = unsafe { at.replace(at as u64) };
                is_right(was == 0, b"a new page has ", was as i64)
            }
            must(call(MUNMAP, [at, len]));
            must(call(SCHED_YIELD, []));
        }
    }
    fn both(does: Does, chance: &mut Chance) {
        let pauses = [chance.pause(), chance.pause()];
        let who = child(|| {
            let ones = pauses.map(|pause| One {
                does,
                pause,
                child: AtomicU64::new(0),
                answer: AtomicU64::new(0),
                thread: AtomicU64::new(0),
            });
            let mapper = Thread::new(maps, 0);
            let threads = ones
                .each_ref()
                .map(|one| Thread::new(vforks, one as *const One as u64));
            // Both sleep in `vfork` now, and this thread runs. So only they have stopped. What a child writes here, it has written.
            let sleeping = |one: &One| {
                until(|| one.child.load(SeqCst) != 0);
                until(|| does != IsKilled || one.answer.load(SeqCst) != 0);
                let thread = one.thread.load(SeqCst);
                until(|| match sleeps_in(pid(), thread) {
                    Ok(its) => its == Some(CLONE),
                    Err(why) => stop(b"  nobody says where a thread is: ", why),
                })
            };
            match does {
                RunsAProgram | FindsNone => {}
                IsKilled => {
                    ones.iter().for_each(sleeping);
                    for one in &ones {
                        must(call(KILL, [one.child.load(SeqCst), SIGKILL]));
                    }
                }
                LosesItsParent => {
                    ones.iter().for_each(sleeping);
                    exit(5)
                }
            }
            threads.into_iter().for_each(Thread::join);
            IS_OVER.store(1, SeqCst);
            mapper.join()
        });
        if does != LosesItsParent {
            return ends_with(who, code(0), b"a process with two vforks: ");
        }
        // Its children become this one's, and may be first.
        let mut parents = 0;
        for _ in 0..3 {
            let (whose, how) = waits_for(ANYBODY);
            is_right(whose > 0, b"somebody is missing after an exit: ", whose);
            let is_parent = whose == who as i64;
            parents += i32::from(is_parent);
            let wanted = if is_parent { code(5) } else { code(9) };
            is_right(
                how == wanted,
                b"after an exit beside vfork, a status is ",
                how.into(),
            )
        }
        is_right(parents == 1, b"its parent ends so often: ", parents.into())
    }
    pub fn runs_a_program(chance: &mut Chance) {
        both(RunsAProgram, chance)
    }
    pub fn finds_no_program(chance: &mut Chance) {
        both(FindsNone, chance)
    }
    /// The first thread kills both children, and only once both parents sleep.
    pub fn is_killed(chance: &mut Chance) {
        both(IsKilled, chance)
    }
    /// The first thread ends the process as the other two sleep in `vfork`.
    pub fn loses_its_parent(chance: &mut Chance) {
        both(LosesItsParent, chance)
    }
}

/// A group, as the referee knows it.
#[derive(Clone, Copy)]
struct Group {
    scenario: usize,
    /// Which one of its scenario.
    nth: u64,
    /// The number of a round goes there.
    go: u64,
    /// And comes back from there.
    done: u64,
    leader: u64,
    table: u64,
}
/// The leader of a group: it plays each round that it is told, and leaves nobody behind.
fn leads(group: u64, scenario: usize, hears: Reader, says: Writer) -> ! {
    const SET_CHILD_SUBREAPER: u64 = 36;
    must(call(PRCTL, [SET_CHILD_SUBREAPER, 1]));
    LEADER.store(pid(), SeqCst);
    HEARS_OF_ITS_CHILDREN.store(1, SeqCst);
    SCENARIO.store(scenario as u64, SeqCst);
    GROUP.store(group, SeqCst);
    DONE.store(says.descriptor(), SeqCst);
    let kinds = ALL[scenario].kinds;
    loop {
        let mut round = 0;
        match hears.read_to(&mut round) {
            8 => {}
            // The referee has gone, or wants no more.
            0 => exit(0),
            other => wrong(b"the referee's pipe says ", other),
        }
        ROUND.store(round, SeqCst);
        table().begins();
        let mut chance = Chance::of(SEED.load(SeqCst), scenario as u64, group, round);
        // Two groups of one scenario are at different kinds.
        kinds[((round + group) % kinds.len() as u64) as usize](&mut chance);
        let (left, _) = waits_for(ANYBODY);
        is_right(left == ECHILD, b"somebody is left after the round: ", left);
        says.give(round as i64)
    }
}
/// So many groups at most.
const MOST: usize = 128;
/// One round of one group, again and again.
#[derive(Clone, Copy)]
struct Again {
    group: u64,
    round: u64,
}
fn referees(
    rounds: u64,
    threads: u64,
    plays: &[bool; ALL.len()],
    counts: bool,
    again: Option<Again>,
) {
    let mut groups = [None::<Group>; MOST];
    let mut have = 0;
    let scenarios = (0..ALL.len()).filter(|which| plays[*which]).cycle();
    let least = plays.iter().filter(|plays| **plays).count();
    let mut count = 0;
    for scenario in scenarios.take(MOST) {
        if count >= least && (have >= threads || again.is_some()) {
            break;
        }
        let table = shared_page();
        // The scenarios take turns.
        let nth = again.map_or((count / least) as u64, |again| again.group);
        let (go, done) = (Pipe::ends(), Pipe::ends());
        let me = pid();
        let leader = fork();
        if leader == 0 {
            dies_with(me);
            go.1.close();
            done.0.close();
            // Those of the groups before it.
            for group in groups.iter().flatten() {
                must(call(CLOSE, [group.go]));
                must(call(CLOSE, [group.done]));
            }
            TABLE.store(table, SeqCst);
            leads(nth, scenario, go.0, done.1)
        }
        go.0.close();
        done.1.close();
        groups[count] = Some(Group {
            scenario,
            nth,
            go: go.1.descriptor(),
            done: done.0.descriptor(),
            leader,
            table,
        });
        count += 1;
        have += ALL[scenario].threads
    }
    let groups = || groups.iter().flatten();
    say(b"groups: ", count as i64);
    for turn in 0..rounds {
        let round = again.map_or(turn, |again| again.round);
        ROUND.store(round, SeqCst);
        // Before it begins. So if somebody else ends this program, the last line says where it was.
        Line::new()
            .words(b"seed ")
            .number(SEED.load(SeqCst) as i64)
            .words(b", round ")
            .number(round as i64)
            .write();
        for group in groups() {
            Writer(group.go).give(round as i64)
        }
        for group in groups() {
            let mut answer = 0;
            let len = Reader(group.done).read_to(&mut answer);
            if len != 8 || answer != round {
                SCENARIO.store(group.scenario as u64, SeqCst);
                GROUP.store(group.nth, SeqCst);
                here().words(b"its leader has gone").write();
                exit(1)
            }
        }
    }
    for group in groups() {
        must(call(CLOSE, [group.go]));
        ended(group.leader, 0)
    }
    say(b"rounds, and each was as on Linux: ", rounds as i64);
    if counts {
        for (which, scenario) in ALL.iter().enumerate() {
            for (at, words) in scenario.results.iter().enumerate() {
                let its = groups().filter(|group| group.scenario == which);
                // SAFETY: the page is there, it was all 0, and everybody uses it as this.
                let count = |group: &Group| {
                    unsafe { &*(group.table as *const Table) }.results[at].load(SeqCst)
                };
                let line = Line::new().words(b"  ").words(scenario.name).words(b": ");
                let line = line.words(words).words(b": ");
                line.number(its.map(count).sum::<u64>() as i64).write()
            }
        }
    }
}

fn number_of(text: &CStr) -> u64 {
    number_in(text.to_bytes())
}
fn number_in(digits: &[u8]) -> u64 {
    digits.iter().fold(0u64, |all, digit| {
        if !digit.is_ascii_digit() {
            no_such_part()
        }
        all.wrapping_mul(10).wrapping_add(u64::from(digit - b'0'))
    })
}
fn main(start: Start) {
    PATH.store(start.path.as_ptr() as u64, SeqCst);
    let mut arguments = start.arguments().skip(1).peekable();
    let Some(first) = arguments.peek().copied() else {
        no_such_part()
    };
    match first.to_bytes() {
        b"new" => {
            arguments.next();
            s2::new(|| arguments.next().map_or(0, number_of))
        }
        b"leaves" => exit(NEW.into()),
        _ => {}
    }
    let mut next = || arguments.next().map_or_else(|| no_such_part(), number_of);
    let [seed, rounds, threads] = [next(), next(), next()];
    SEED.store(seed, SeqCst);
    let (mut plays, mut counts, mut again) = ([false; ALL.len()], false, None);
    for word in arguments {
        if word == c"counts" {
            counts = true;
            continue;
        }
        let mut parts = word.to_bytes().split(|byte| *byte == b'/');
        let name = parts.next().unwrap_or(b"");
        let Some(which) = ALL.iter().position(|one| one.name == name) else {
            no_such_part()
        };
        plays[which] = true;
        if let (Some(group), Some(round)) = (parts.next(), parts.next()) {
            let [group, round] = [group, round].map(number_in);
            again = Some(Again { group, round })
        }
    }
    if plays == [false; ALL.len()] {
        plays = [true; ALL.len()]
    }
    referees(rounds, threads, &plays, counts, again)
}
