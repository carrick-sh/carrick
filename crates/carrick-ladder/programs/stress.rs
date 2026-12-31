#![no_std]
#![no_main]

//! The threaded process stress: `fork`, `execve`, exits, threads, futexes, signals, `vfork` and pipes meet each other, on as many CPUs as there are.
//!
//! `stress SEED ROUNDS THREADS [WORD...]` plays scenarios, each in a group of processes of its own, all at the same time. There are as many
//! groups as it takes to have that many threads together, and at least one for each scenario. With names, only those are played: `S1`
//! and so on. `counts` says at the end how often each result has come. That is luck, and decides nothing. But if one of them never comes in
//! a long run, then what is meant has never met.
//!
//! `stress SEED ROUNDS THREADS S2/1/17` plays round 17 of the second group of `S2` alone, so many times. What a group does in a round follows
//! from these four numbers, whoever else is there.
//!
//! `broken` lets one child of `S1` end too early, without a word, and in `S3` the child whose end is the signal, as if there had been no memory
//! for it. So a test sees that somebody hears of it. `late` lets that child come to its line a little later than everybody else, and all is well.
//!
//! `heard` is for a run whose calls somebody listens to. Then a signal may end a call that never waits. Without the word, that is wrong.
//!
//! | | What meets in one round |
//! |---|---|
//! | `S1` | A process exits while its child forks. Or a parent that ignores SIGCHLD forks while its children exit |
//! | `S2` | `execve` meets another thread that is in its exit, has just ended, ends the process or calls `execve` too. Or a SIGKILL comes |
//! | `S3` | A signal comes as somebody sleeps in a call, or is about to: from a thread, a process, a child's end or an alarm |
//! | `S5` | One process moves a sleeper of another one to another futex, as its time runs out |
//! | `S6` | A long `read` or `write` of a pipe is half done as another thread forks |
//! | `S7` | A thread counts in a page all the time. Others fork, protect the page or unmap it, and another process takes new ones |
//! | `S8` | A pipe's number is closed as a `read` sleeps there, and another pipe gets it |
//! | `S9` | Two threads `vfork` at once while a third one maps and unmaps. Or a thread ends the process meanwhile |
//! | `N8` | A thread makes threads or processes as another one calls `execve` or ends the process |
//! | `N12` | A pipe's or a counter's number is closed as a `poll` sleeps there or begins, and another counter gets it |
//! | `N13` | Threads that share one CPU give up their turns, and a short sleep ends there again and again. Nobody falls far behind |
//!
//! **Each scenario knows all that Linux may answer.** If it sees anything else, it says the seed, the scenario, the round and what it saw, and
//! the program ends with 1. The lists are those of `docs/design/lessons.md`, section 7.
//!
//! **Where a meeting can be made, the program makes it:** it waits until somebody sleeps in the call that is meant, or until all have come
//! to a line. Then no luck is in it. In other rounds the seed says how long each one waits behind the line, so that they meet somewhere
//! else each time. The rounds take turns with all the kinds of a scenario. So the same numbers play the same rounds, though not at the same
//! moments.
//!
//! **There the program looks whether they have met,** and counts it: `results` of each scenario. Two things nobody can see from inside:
//! whether a thread that is still there is in its exit already (`S2`), and whether a SIGKILL has come before an `execve` or in the middle
//! of it (`S2`).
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
mod shared_cpus;
mod shared_files;
mod shared_futex;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_cpus::takes_cpu;
use shared_futex::{PRIVATE, sleep_at, wake};
use shared_proc::*;
use shared_signals::*;

const EAGAIN: i64 = -11;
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

/// What a group's processes have together. Its leader sets all but the results to 0 before each round.
#[repr(C)]
struct Table {
    /// So many have come to each line.
    lines: [AtomicU64; 4],
    /// What a scenario needs. Each says what.
    seen: [AtomicU64; 5],
    /// The two futexes of `S5`.
    words: [AtomicU32; 2],
    /// How often each result has come, in all rounds.
    results: [AtomicU64; 26],
}
impl Table {
    /// Whoever comes to a line goes on once so many are there.
    fn line(&self, which: usize, all: u64) {
        let line = &self.lines[which];
        line.fetch_add(1, SeqCst);
        self.waits_until(|| line.load(SeqCst) >= all)
    }
    /// In between it gives up its turn, because there may be fewer CPUs. It also looks whether whoever it waits for may still come.
    fn waits_until(&self, is_so: impl Fn() -> bool) {
        loop {
            for _ in 0..200 {
                if is_so() {
                    return;
                }
                core::hint::spin_loop()
            }
            must(at_once(|| call(SCHED_YIELD, [])));
            if HEARS_OF_ITS_CHILDREN.load(SeqCst) == 1 {
                let nobody_is_left = one_ends(WNOHANG, None) == ECHILD;
                // Whoever has ended since has done its part before that.
                if nobody_is_left && !is_so() {
                    wrong(b"it waits, and all its children have ended: ", ECHILD)
                }
            } else if at_once(|| call(KILL, [LEADER.load(SeqCst), 0])) != 0 {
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
/// another one. A child that has seen something wrong ends with 1, or with 99 if this program is wrong itself, and nobody ends so otherwise. Nor
/// does a signal end anybody but the one that is waited for.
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
/// Whether it has heard of this child's end. Then the number may be somebody else's.
fn has_ended(child: u64) -> bool {
    HAVE_ENDED.iter().any(|(who, _)| who.load(SeqCst) == child)
}
/// It hears of one more end, and keeps it.
fn one_ends(options: u64, wanted: Option<u64>) -> i64 {
    let (who, how) = wait4(ANYBODY, options);
    if who > 0 {
        let is_wanted = wanted == Some(ANYBODY) || wanted == Some(who as u64);
        let is_well = ![code(1), code(99)].contains(&how) && (how & 0x7f == 0 || is_wanted);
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

/// This process asks about a child of its own, or about one of its threads.
fn until_it_sleeps_in(process: u64, thread: u64, wanted: u64) {
    table().waits_until(|| match sleeps_in(process, thread) {
        Ok(its) => its == Some(wanted),
        Err(why) => stop(b"  nobody says where a thread is: ", why),
    })
}

struct Scenario {
    name: &'static [u8],
    /// So many threads are at it together, those of its processes too.
    threads: u64,
    /// It does the kind with this number in this round.
    kinds: &'static [fn(&mut Chance)],
    /// What may come of it, by [`result`]'s number. In a long run each of them does.
    results: &'static [&'static [u8]],
}
impl Scenario {
    /// As its name says. So it stays the same, whichever others there are.
    fn number(&self) -> u64 {
        number_in(&self.name[1..])
    }
}
static ALL: [Scenario; 11] = [
    Scenario {
        name: b"S1",
        threads: 4,
        kinds: &[s1::exits_beside_a_fork, s1::ignores_its_children],
        results: &[
            b"a parent ends as its child forks",
            b"a parent ends before its child forks",
            b"a parent ends after its child has forked",
            b"children end, and their parent forks once more",
        ],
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
            b"both call execve, and it's the first thread's",
            b"both call execve, and it's the second one's",
            b"calls execve, and the other one is before its end or in it",
            b"calls execve, and the other one has just gone",
        ],
    },
    Scenario {
        name: b"S3",
        threads: 4,
        kinds: &s3::KINDS,
        results: &[
            b"a read sleeps, and a signal comes",
            b"a futex's sleeper sleeps, and a signal comes",
            b"a nanosleep sleeps, and a signal comes",
            b"a wait4 sleeps, and a signal comes",
            b"a ppoll sleeps, and a signal comes",
            b"a rt_sigsuspend sleeps, and a signal comes",
            b"a rt_sigtimedwait sleeps, and another signal comes",
            b"an epoll_pwait sleeps, and a signal comes",
            b"a read of a timer sleeps, and a signal comes",
            b"a signal comes about when a read begins, and cuts it short",
            b"a signal comes about when a futex's sleep begins, and cuts it short",
            b"a signal comes about when a nanosleep begins, and cuts it short",
            b"a signal comes about when a wait4 begins, and cuts it short",
            b"a signal comes about when a ppoll begins, and cuts it short",
            b"a signal comes about when a rt_sigsuspend begins, and cuts it short",
            b"another signal comes about when a rt_sigtimedwait begins, and cuts it short",
            b"a signal comes about when an epoll_pwait begins, and cuts it short",
            b"a signal comes about when a read of a timer begins, and cuts it short",
            b"a thread sends it to one that sleeps",
            b"a process sends it to one that sleeps",
            b"a child's end sends it to one that sleeps",
            b"an alarm sends it to one that sleeps",
            b"a sleeper goes on behind the handler",
            b"a wait4 has its child, though that one's end is a signal",
            b"a rt_sigtimedwait sleeps, and takes the signal",
            b"a rt_sigtimedwait begins about when its signal comes, and takes it",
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
        results: &[
            b"forks in the middle of a long write",
            b"forks before a write or after it",
            b"a child has none of the bytes that come",
            b"a child has some of them",
            b"a child has all of them",
        ],
    },
    Scenario {
        name: b"S7",
        threads: 4,
        kinds: &s7::KINDS,
        results: &[
            b"a fork copies a page, and somebody counts in it meanwhile",
            b"a fork copies a page, and nobody counts just then",
            b"a page is protected under its counter, and a handler repairs that",
            b"a page is unmapped under its counter, and a handler maps another one",
            b"another process has got new pages after that",
        ],
    },
    Scenario {
        name: b"S8",
        threads: 3,
        kinds: &s8::KINDS,
        results: &[
            b"a read has slept through its close, and has its own pipe's bytes",
            b"a read has slept through its close, and its own pipe ends",
            b"a read has slept through its close, and a signal lets it begin anew at the new pipe",
            b"a read has slept through its close, and is killed there",
            b"a read that begins beside a close has the first pipe",
            b"a read that begins beside a close has the new pipe",
            b"a read that begins beside a close finds no file",
        ],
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
        results: &[
            b"two children of vfork are in one memory",
            b"one comes after the other has gone",
            b"a page comes and goes as a child is there",
            b"no page does",
        ],
    },
    Scenario {
        name: b"N8",
        threads: 5,
        kinds: &n8::KINDS,
        results: &[
            b"an execve comes before the first clone",
            b"an execve comes between the clones",
            b"an execve comes after the last clone",
            b"an exit_group comes before the first clone",
            b"an exit_group comes between the clones",
            b"an exit_group comes after the last clone",
        ],
    },
    Scenario {
        name: b"N12",
        threads: 3,
        kinds: &n12::KINDS,
        results: &[
            b"a poll has slept through its close, and finds no file",
            b"a poll has slept through its close, and finds the new file",
            b"a poll has slept through its close, finds nothing at the new file, and finds it later",
            b"a poll has slept through its close, its own pipe ends, and it finds the new file",
            b"a poll has slept through its close, and is killed there",
            b"a poll that begins beside a close finds the first pipe",
            b"a poll that begins beside a close finds the new file",
            b"a poll that begins beside a close finds no file",
        ],
    },
    Scenario {
        name: b"N13",
        threads: 5,
        kinds: &n13::KINDS,
        results: &[
            b"nobody has got twice as far as another one",
            b"somebody has got further, but not too far",
            b"a short sleep has ended meanwhile",
        ],
    },
];

/// 1 if a child is to end too early: `broken`.
static IS_BROKEN: AtomicU32 = AtomicU32::new(0);
/// 1 if the child whose end is the signal comes late to its line: `late`.
static IS_LATE: AtomicU32 = AtomicU32::new(0);
/// 1 if somebody may listen to its calls: `heard`.
static IS_HEARD: AtomicU32 = AtomicU32::new(0);
/// A call that never waits, so no signal ends it. Only while somebody listens, Linux waits for them at the call's door, and there a signal does.
fn at_once(mut ask: impl FnMut() -> i64) -> i64 {
    if IS_HEARD.load(SeqCst) == 1 {
        retried(ask)
    } else {
        ask()
    }
}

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
                let has_ended = || parent() != me;
                let before = has_ended();
                let last = child(|| {
                    is_right(parent() == its, b"a child's parent is ", parent() as i64);
                    exit(4)
                });
                result(match (before, has_ended()) {
                    (false, true) => 0,
                    (true, _) => 1,
                    (false, false) => 2,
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
    /// It doesn't want to hear of its children, so nobody collects them, and the last wait ends when all have gone: wait(2). Nobody hears how they
    /// have ended either. So each of them says in the end that it has come so far.
    pub fn ignores_its_children(chance: &mut Chance) {
        let pauses = [(); 16].map(|()| chance.pause());
        let ignores = child(|| {
            Action::plain(IGNORE).set(SIGCHLD);
            let have_come = || table().seen[0].load(SeqCst);
            let mut before = 0;
            for (nth, pause) in pauses.into_iter().enumerate() {
                before = have_come();
                child(|| {
                    pause.wait();
                    if nth == 7 && IS_BROKEN.load(SeqCst) == 1 {
                        exit(11)
                    }
                    table().seen[0].fetch_add(1, SeqCst);
                });
            }
            if before > 0 {
                result(3)
            }
            let (last, _) = waits_for(ANYBODY);
            is_right(last == ECHILD, b"the last wait says ", last);
            let have_come = have_come();
            is_right(
                have_come == pauses.len() as u64,
                b"so many of its 16 children have come to their end: ",
                have_come as i64,
            )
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
    /// Nothing is counted here that the new program could say.
    const NOTHING: usize = usize::MAX;
    /// Which result it is that this thread calls `execve`.
    fn comes_to(both: &Both, is_first: bool) -> usize {
        match both.other {
            CallsItToo => 4 + usize::from(!is_first),
            IsInItsExit => {
                let is_there = if is_first {
                    call(TGKILL, [pid(), both.second.load(SeqCst), 0]) == 0
                } else {
                    both.first_is_there.load(SeqCst) == 1
                };
                6 + usize::from(!is_there)
            }
            HasJustEnded | EndsTheProcess | Sleeps => NOTHING,
        }
    }
    fn becomes_new(both: &Both, is_first: bool) -> ! {
        let mut texts = [[0u8; 21]; 6];
        let second = both.second.load(SeqCst);
        // Whoever is killed from outside may be a new program by then, and then it waits for that.
        let stays = u64::from(both.other == Sleeps);
        let comes_to = comes_to(both, is_first) as u64;
        let parents = LEADER.load(SeqCst);
        let numbers = [both.says, pid(), parents, second, stays, comes_to];
        for (text, number) in texts.iter_mut().zip(numbers) {
            let mut digits = [0; 20];
            let digits = decimal(number, &mut digits);
            text[..digits.len()].copy_from_slice(digits)
        }
        let path = PATH.load(SeqCst);
        let mut args = [path, c"new".as_ptr() as u64, 0, 0, 0, 0, 0, 0, 0];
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
    /// For another scenario: the first thread calls `execve`, whatever the other one is at.
    pub fn becomes_new_beside(thread: u64, says: u64) -> ! {
        let both = Both {
            says,
            pauses: [Pause(0); 2],
            other: EndsTheProcess,
            second: AtomicU64::new(thread),
            first_is_there: AtomicU32::new(1),
        };
        becomes_new(&both, true)
    }
    fn calls_it(both: &Both, is_first: bool) -> ! {
        if both.other != HasJustEnded {
            table().line(0, 2);
            both.pauses[0].wait()
        }
        becomes_new(both, is_first)
    }
    fn does_the_other_thing(both: &Both, is_first: bool) -> ! {
        if !matches!(both.other, HasJustEnded | Sleeps) {
            table().line(0, 2);
            both.pauses[1].wait()
        }
        match both.other {
            IsInItsExit | HasJustEnded => leave(0),
            EndsTheProcess => exit(7),
            CallsItToo => becomes_new(both, is_first),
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
            is_right(
                !has_ended(who),
                b"it has ended before its SIGKILL: process ",
                who as i64,
            );
            must(call(KILL, [who, SIGKILL]));
        }
        let mut new = 0;
        loop {
            let mut says = [0u64; 2];
            let len = size_of_val(&says);
            let answer = call(
                READ,
                [hears.descriptor(), says.as_mut_ptr() as u64, len as u64],
            );
            if answer == 0 {
                break;
            }
            is_right(
                answer == len as i64,
                b"the new program's pipe says ",
                answer,
            );
            let [number, comes_to] = says;
            is_right(
                number == who,
                b"the new program's number is ",
                number as i64,
            );
            if comes_to != NOTHING as u64 {
                result(comes_to as usize)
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
                does_the_other_thing(both, false)
            }
            if both.other == HasJustEnded {
                until(|| both.first_is_there.load(SeqCst) == 0)
            }
            calls_it(both, false)
        }
        let here = &raw const both.first_is_there as u64;
        must(call(SET_TID_ADDRESS, [here]));
        let what = (both, first_calls);
        let thread = Thread::new(second, &raw const what as u64);
        until(|| table().seen[0].load(SeqCst) == 1);
        if !first_calls {
            does_the_other_thing(both, true)
        }
        if both.other == HasJustEnded {
            thread.join()
        }
        calls_it(both, true)
    }
    /// The new program. It's alone, it has the process's number, and nobody else has become it.
    pub fn new(mut numbers: impl FnMut() -> u64) -> ! {
        let [says, process, parents, second, stays, comes_to] = [(); 6].map(|()| numbers());
        // That belongs to a thread, and another one than the first may have called `execve`: PR_SET_PDEATHSIG(2const), and the record
        // `thread_own`.
        dies_with(parents);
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
        let news = [me, comes_to];
        let len = size_of_val(&news) as u64;
        // All or nothing: that's less than a pipe takes at once, pipe(7).
        let answer = call(WRITE, [says, news.as_ptr() as u64, len]);
        if answer != len as i64 {
            stop(b"  nobody takes its number. `write` said ", answer)
        }
        if stays == 1 {
            sleep()
        }
        exit(NEW.into())
    }
}

mod s3 {
    use super::*;

    const SA_RESTART: u64 = 0x1000_0000;
    const SIGALRM: u64 = 14;
    const SETITIMER: u64 = number(38, 103);
    const ITIMER_REAL: u64 = 0;
    const TIMERFD_CREATE: u64 = number(283, 85);
    const TIMERFD_SETTIME: u64 = number(286, 86);
    /// What a process sleeps in.
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(usize)]
    enum Wait {
        Reads,
        Futex,
        Sleeps,
        Child,
        Polls,
        Suspends,
        /// `rt_sigtimedwait`, for another signal than the one with the handler.
        Takes,
        /// `epoll_pwait`, at a set with the pipe in it.
        ASet,
        /// A `read` of a timer's descriptor.
        ATimer,
    }
    use Wait::*;
    impl Wait {
        fn number(self) -> u64 {
            [
                READ,
                FUTEX,
                NANOSLEEP,
                WAIT4,
                PPOLL,
                RT_SIGSUSPEND,
                RT_SIGTIMEDWAIT,
                EPOLL_PWAIT,
                READ,
            ][self as usize]
        }
        /// With `SA_RESTART` it goes on behind the handler. All others say EINTR whatever the flags are: signal(7).
        fn may_go_on(self) -> bool {
            matches!(self, Reads | Futex | Child | ATimer)
        }
    }
    /// Who sends the signal.
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(usize)]
    enum Sender {
        AThread,
        AProcess,
        AChildsEnd,
        /// `setitimer`. A thread of the sleeper sets it, and doesn't take the signal itself.
        AnAlarm,
    }
    use Sender::*;
    impl Sender {
        fn any(chance: &mut Chance) -> Sender {
            [AThread, AProcess, AChildsEnd, AnAlarm][chance.below(4) as usize]
        }
        fn signal(self) -> u64 {
            match self {
                AThread | AProcess => SIGUSR1,
                AChildsEnd => SIGCHLD,
                AnAlarm => SIGALRM,
            }
        }
        fn is_a_thread(self) -> bool {
            matches!(self, AThread | AnAlarm)
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum When {
        /// It sleeps for sure.
        Asleep,
        /// About when the call begins. What the call waits for comes only after the handler has run.
        AsItBegins,
        /// And so does what the call waits for.
        AllAtOnce,
    }
    use When::*;
    /// In the table: so often the handler has run.
    const HEARD: usize = 0;
    /// The results begin there: a sleeper of each kind, then those that weren't surely asleep, then the senders.
    const WAS_ASLEEP: usize = 0;
    const IS_CUT: usize = 9;
    const SENDERS: usize = 18;
    const GOES_ON: usize = 22;
    const HAS_ITS_CHILD: usize = 23;
    const TAKES_IT: usize = 24;
    const TAKES_IT_AS_IT_BEGINS: usize = 25;

    extern "C" fn hears(_: i32) {
        table().seen[HEARD].fetch_add(1, SeqCst);
    }
    fn heard() -> u64 {
        table().seen[HEARD].load(SeqCst)
    }
    /// To a line that the sender has to come to as well. It sends nothing before both are there. So if there is a signal and the line isn't full, a child
    /// has gone too early, such as one that found no memory for a page. Nobody else would hear of it: with `SA_RESTART` the sleeper sleeps on,
    /// and its parent would wait here for ever, also on Linux.
    fn meets_the_sender(nth: usize) {
        let line = &table().lines[nth];
        line.fetch_add(1, SeqCst);
        table().waits_until(|| {
            // In this order: a signal that comes behind the line is fine.
            let came = heard() > 0 || is_pending();
            let full = line.load(SeqCst) >= 2;
            is_right(full || !came, b"the sender never came to line ", nth as i64);
            full
        })
    }
    /// Whether a signal waits, because the sleeper takes it only in its call.
    fn is_pending() -> bool {
        let mut set = 0u64;
        must(at_once(|| {
            call(RT_SIGPENDING, [&raw mut set as u64, SET_LEN])
        }));
        set != 0
    }
    struct Round {
        wait: Wait,
        from: Sender,
        when: When,
        /// Whether the handler has `SA_RESTART`.
        restarts: bool,
        /// It waits for the very child whose end is the signal.
        its_own: bool,
        begins: Pause,
        sends: Pause,
        /// For a sleep that isn't surely one: so many nanoseconds.
        time: u64,
        /// So many microseconds after it was set, an alarm rings, and a timer.
        rings: u64,
        /// The descriptor of what somebody waits for: a pipe, a set or a timer.
        at: u64,
    }
    impl Round {
        /// The sender's part, once it may.
        fn comes(&self) {
            if self.when == Asleep {
                // The leader comes there once it has seen the sleeper.
                table().line(1, 2)
            } else {
                table().line(0, 2);
                self.sends.wait()
            }
        }
    }
    extern "C" fn sends(round: u64) {
        // SAFETY: `sleeps` joins this thread before it goes.
        let round = unsafe { &*(round as *const Round) };
        if round.from == AnAlarm {
            // Neither is for this thread. If it took one, the sleeper would sleep on.
            block_only(only(SIGALRM) | only(SIGUSR2));
            round.comes();
            let time = [0, 0, 0, round.rings];
            must(call(SETITIMER, [ITIMER_REAL, time.as_ptr() as u64, 0]));
            return;
        }
        round.comes();
        let me = pid();
        must(call(TGKILL, [me, me, SIGUSR1]));
    }
    /// The process that sleeps. What it waits for comes from `gives`.
    fn sleeps(round: &Round, gives: &Reader) {
        let Round { wait, from, .. } = *round;
        let flags = if round.restarts { SA_RESTART } else { 0 };
        let action = Action {
            handler: hears as *const () as u64,
            flags: flags | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        };
        let signal = from.signal();
        if wait == Suspends {
            // Whatever comes before the call waits for it. That's what the call is for.
            block_only(only(signal))
        }
        if wait == Takes {
            block_only(only(SIGUSR2))
        }
        action.set(signal);
        let thread = from
            .is_a_thread()
            .then(|| Thread::new(sends, &raw const *round as u64));
        let ends = (from == AChildsEnd).then(|| {
            child(|| {
                if IS_BROKEN.load(SeqCst) == 1 {
                    must(call(KILL, [pid(), SIGKILL]));
                }
                if IS_LATE.load(SeqCst) == 1 {
                    let time = [0u64, 20_000_000];
                    must(call(NANOSLEEP, [time.as_ptr() as u64, 0]));
                }
                round.comes()
            })
        });
        let waits_for = (wait == Child).then(|| match ends {
            Some(ends) if round.its_own => ends,
            _ => child(|| {
                let mut byte = 0u8;
                let answer = call(READ, [gives.descriptor(), &raw mut byte as u64, 1]);
                is_right(answer == 1, b"a child's read says ", answer)
            }),
        });
        if round.when != Asleep {
            meets_the_sender(0);
            round.begins.wait()
        }
        let (answer, left, took) = sleeps_in_it(round, waits_for);
        // Only the handler or what comes after it ends the call, but for a sleep's own time.
        let is_due = heard() > 0 || round.when == AllAtOnce || wait == Sleeps;
        is_right(is_due, b"nothing has come, and its call says ", answer);
        let is_cut = answer == EINTR;
        let goes_on = round.its_own || round.restarts && wait.may_go_on();
        is_right(
            !(is_cut && goes_on),
            b"it says EINTR and had to go on, call ",
            wait.number() as i64,
        );
        if !goes_on && (round.when == Asleep || wait == Suspends) {
            is_right(is_cut, b"a signal has come, and it says ", answer)
        }
        let is_well = match wait {
            _ if is_cut => true,
            Reads | Polls | ASet => answer == 1,
            ATimer => answer == 8,
            // The word had changed before it slept, or before it went back to sleep.
            Futex => answer == 0 || answer == EAGAIN,
            Sleeps => answer == 0 && took >= round.time,
            Child => waits_for == Some(answer as u64),
            Takes => answer == SIGUSR2 as i64,
            Suspends => false,
        };
        is_right(is_well, b"its call says ", answer);
        if is_cut {
            // None of what it has waited for is lost.
            match wait {
                Reads => {
                    let answer = retried(|| reads(round.at, 1));
                    is_right(answer == 1, b"the next read says ", answer)
                }
                ATimer => {
                    let answer = retried(|| reads(round.at, 8));
                    is_right(answer == 8, b"the timer's next read says ", answer)
                }
                ASet => {
                    let answer = retried(|| waits_at(round.at));
                    is_right(answer == 1, b"the set says next ", answer)
                }
                Child => {
                    let child = waits_for.unwrap_or(0);
                    let (who, _) = wait_through(child);
                    is_right(who == child as i64, b"the next wait says ", who)
                }
                Sleeps => is_right(
                    left + took >= round.time,
                    b"so many nanoseconds are left, and it's too few: ",
                    left as i64,
                ),
                Takes => {
                    let answer = retried(|| takes(only(SIGUSR2), None));
                    is_right(answer == SIGUSR2 as i64, b"the next one says ", answer)
                }
                Futex | Polls | Suspends => {}
            }
        }
        table().waits_until(|| heard() > 0);
        if let Some(thread) = thread {
            thread.join()
        }
        if let Some(ends) = ends
            && !round.its_own
        {
            let (who, how) = wait_through(ends);
            is_right(who == ends as i64, b"a wait for its child says ", who);
            is_right(how == 0, b"its child's status is ", how.into())
        }
        // The other child's end is one more, or both have come as one.
        let (least, most) = match (wait, from, round.its_own) {
            (Child, AChildsEnd, false) if round.when == AllAtOnce => (1, 2),
            (Child, AChildsEnd, false) => (2, 2),
            _ => (1, 1),
        };
        is_right(
            (least..=most).contains(&heard()),
            b"its handler has run so often: ",
            heard() as i64,
        );
        if round.when == Asleep {
            result(WAS_ASLEEP + wait as usize);
            result(SENDERS + from as usize);
            if goes_on && !round.its_own {
                result(GOES_ON)
            }
        } else if is_cut {
            result(IS_CUT + wait as usize)
        }
        if round.its_own {
            result(HAS_ITS_CHILD)
        }
    }
    fn wait_through(child: u64) -> (i64, u32) {
        loop {
            let (who, how) = wait4(child, 0);
            if who != EINTR {
                return (who, how);
            }
        }
    }
    /// A byte of a pipe, or the 8 of a timer.
    fn reads(from: u64, bytes: u64) -> i64 {
        let mut place = 0u64;
        call(READ, [from, &raw mut place as u64, bytes])
    }
    fn waits_at(set: u64) -> i64 {
        const FOR_EVER: u64 = u64::MAX;
        let mut event = [0u32; 4];
        call(EPOLL_PWAIT, [set, event.as_mut_ptr() as u64, 1, FOR_EVER])
    }
    /// The one call. It says its answer, and for a sleep also what is left of it and how long it took, in nanoseconds.
    fn sleeps_in_it(round: &Round, waits_for: Option<u64>) -> (i64, u64, u64) {
        const SECOND: u64 = 1_000_000_000;
        const POLLIN: u64 = 1;
        let mut answer = match round.wait {
            Reads => reads(round.at, 1),
            ATimer => reads(round.at, 8),
            ASet => waits_at(round.at),
            Futex => {
                const WAIT: u64 = 0;
                call(FUTEX, [table().words[0].as_ptr() as u64, WAIT, 0, 0])
            }
            Child => wait4(waits_for.unwrap_or(0), 0).0,
            Polls => {
                let mut one = round.at | POLLIN << 32;
                call(PPOLL, [&raw mut one as u64, 1])
            }
            Suspends => {
                let nothing = NONE_AT_ALL;
                call(RT_SIGSUSPEND, [&raw const nothing as u64, SET_LEN])
            }
            Takes => takes(only(SIGUSR2), None),
            Sleeps => 0,
        };
        let (mut rest, mut took) = ([0u64; 2], 0);
        if round.wait == Sleeps {
            let time = [round.time / SECOND, round.time % SECOND];
            let since = time_by(MONOTONIC);
            answer = call(NANOSLEEP, [time.as_ptr() as u64, rest.as_mut_ptr() as u64]);
            took = (time_by(MONOTONIC) - since) as u64
        }
        (answer, rest[0] * SECOND + rest[1], took)
    }
    /// `rt_sigtimedwait` without a time. `into` hears who has sent it.
    fn takes(these: u64, into: Option<&mut Info>) -> i64 {
        let into = into.map_or(0, |into| &raw mut *into as u64);
        call(RT_SIGTIMEDWAIT, [&raw const these as u64, into, 0, SET_LEN])
    }
    fn gives_a_byte(to: &Writer) {
        let answer = call(WRITE, [to.descriptor(), c"g".as_ptr() as u64, 1]);
        is_right(answer == 1, b"a write says ", answer)
    }
    /// The sleeper and its sender have come to their line.
    fn both_are_there() {
        let line = &table().lines[0];
        table().waits_until(|| line.load(SeqCst) >= 2)
    }
    /// This process's part, for whoever sleeps in `number`, or soon will.
    fn lets_it_come(round: &Round, sleeper: u64, number: u64) {
        if round.when == Asleep {
            until_it_sleeps_in(sleeper, sleeper, number);
        }
        if round.from == AProcess {
            if round.when != Asleep {
                table().line(0, 2);
                round.sends.wait()
            }
            must(call(KILL, [sleeper, SIGUSR1]));
        } else if round.when == Asleep {
            meets_the_sender(1)
        }
    }
    /// The signal is what the call waits for, and no handler runs. If it's lost between a look and the sleep, everybody sleeps here.
    fn takes_it(chance: &mut Chance, when: When) {
        let round = Round {
            wait: Takes,
            from: Sender::any(chance),
            when,
            restarts: false,
            its_own: false,
            begins: chance.pause(),
            sends: chance.pause(),
            time: 0,
            rings: 1 + chance.below(100),
            at: 0,
        };
        let me = pid();
        let sleeper = child(|| {
            let from = round.from;
            let signal = from.signal();
            block_only(only(signal));
            let thread = from
                .is_a_thread()
                .then(|| Thread::new(sends, &raw const round as u64));
            let ends = (from == AChildsEnd).then(|| child(|| round.comes()));
            if when != Asleep {
                meets_the_sender(0);
                round.begins.wait()
            }
            let mut says = Info::EMPTY;
            let answer = takes(only(signal), Some(&mut says));
            is_right(
                answer == signal as i64,
                b"it takes a signal, and says ",
                answer,
            );
            let who = says.pid as u64;
            let should = match from {
                AThread => pid(),
                AProcess => me,
                AChildsEnd => ends.unwrap_or(0),
                // Nobody has sent it.
                AnAlarm => 0,
            };
            is_right(
                who == should,
                b"it has the signal of another process: ",
                who as i64,
            );
            let waiting = waiting();
            is_right(
                waiting == 0,
                b"it has taken the signal, and these still wait: ",
                waiting as i64,
            );
            if let Some(thread) = thread {
                thread.join()
            }
            if let Some(ends) = ends {
                let (who, how) = wait4(ends, 0);
                is_right(
                    who == ends as i64 && how == 0,
                    b"a wait for its child says ",
                    who,
                )
            }
        });
        lets_it_come(&round, sleeper, RT_SIGTIMEDWAIT);
        ends_with(sleeper, code(0), b"whoever takes a signal: ");
        result(if when == Asleep {
            TAKES_IT
        } else {
            TAKES_IT_AS_IT_BEGINS
        })
    }
    fn meets(chance: &mut Chance, wait: Wait, is_asleep: bool) {
        let from = Sender::any(chance);
        let (gives, has) = Pipe::ends();
        let made = match wait {
            ASet => {
                let set = Epoll::new();
                set.add(gives.descriptor(), EPOLLIN, 0);
                Some(set.0)
            }
            ATimer => Some(must(call(TIMERFD_CREATE, [MONOTONIC]))),
            Reads | Futex | Sleeps | Child | Polls | Suspends | Takes => None,
        };
        let round = Round {
            wait,
            from,
            when: match (is_asleep, chance.below(2)) {
                (true, _) => Asleep,
                (false, 0) => AsItBegins,
                (false, _) => AllAtOnce,
            },
            restarts: chance.below(2) == 0,
            its_own: wait == Child && from == AChildsEnd && chance.below(2) == 0,
            begins: chance.pause(),
            sends: chance.pause(),
            // Whoever is surely asleep sleeps until somebody comes.
            time: if is_asleep {
                1_000_000_000_000
            } else {
                1_000 + chance.below(200_000)
            },
            rings: 1 + chance.below(100),
            at: made.unwrap_or(gives.descriptor()),
        };
        let sleeper = child(|| sleeps(&round, &gives));
        lets_it_come(&round, sleeper, wait.number());
        if round.when != AllAtOnce {
            // Nothing else ends the call now. If the signal is lost, everybody sleeps here, and whoever looks sees it.
            table().waits_until(|| heard() > 0)
        }
        match wait {
            Reads | Polls | ASet => gives_a_byte(&has),
            ATimer => {
                let soon = [0, 0, 0, round.rings * 1_000];
                must(call(TIMERFD_SETTIME, [round.at, 0, soon.as_ptr() as u64]));
            }
            Child if !round.its_own => {
                if from == AChildsEnd && round.when == AllAtOnce {
                    // The byte ends another child, and that is a SIGCHLD too. Before the sender is at its line, it would look as if that had gone.
                    both_are_there()
                }
                gives_a_byte(&has)
            }
            Futex => {
                let word = &table().words[0];
                word.store(1, SeqCst);
                let woken = wake(word.as_ptr() as u64, 0, 1);
                is_right((0..=1).contains(&woken), b"a wake says ", woken)
            }
            Takes => {
                if round.when == AllAtOnce {
                    // The sleeper blocks it on its way to the line.
                    both_are_there()
                }
                must(call(KILL, [sleeper, SIGUSR2]));
            }
            Child | Sleeps | Suspends => {}
        }
        ends_with(sleeper, code(0), b"whoever sleeps as a signal comes: ");
        if let Some(made) = made {
            must(call(CLOSE, [made]));
        }
        gives.close();
        has.close()
    }
    pub const KINDS: [fn(&mut Chance); 20] = [
        |chance| meets(chance, Reads, true),
        |chance| meets(chance, Reads, false),
        |chance| meets(chance, Futex, true),
        |chance| meets(chance, Futex, false),
        |chance| meets(chance, Sleeps, true),
        |chance| meets(chance, Sleeps, false),
        |chance| meets(chance, Child, true),
        |chance| meets(chance, Child, false),
        |chance| meets(chance, Polls, true),
        |chance| meets(chance, Polls, false),
        |chance| meets(chance, Suspends, true),
        |chance| meets(chance, Suspends, false),
        |chance| meets(chance, ASet, true),
        |chance| meets(chance, ASet, false),
        |chance| meets(chance, ATimer, true),
        |chance| meets(chance, ATimer, false),
        // These last, from round 16 on. The case whose calls somebody listens to ends before them, because then `rt_sigtimedwait` says EINTR
        // now and then though no signal has come (#5765).
        |chance| meets(chance, Takes, true),
        |chance| meets(chance, Takes, false),
        |chance| takes_it(chance, Asleep),
        |chance| takes_it(chance, AsItBegins),
    ];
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
            if let Some(time) = time {
                table().seen[4].store(since as u64 + time, SeqCst)
            }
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
    /// From the first word to the second one: how many have come along. It has slept there, so it does as long as its time isn't over. The kernel's
    /// clock for that begins later than the sleeper's own.
    fn moves(table: &Table) -> i64 {
        const REQUEUE: u64 = 3;
        let [from, to] = [0, 1].map(|which| address(table, which));
        let moved = call(FUTEX, [from, REQUEUE, 0, 1, to]);
        let now = time_by(MONOTONIC) as u64;
        is_right((0..=1).contains(&moved), b"a move says ", moved);
        let its_end = match table.seen[4].load(SeqCst) {
            0 => u64::MAX,
            end => end,
        };
        is_right(
            moved == 1 || now >= its_end,
            b"a sleeper isn't moved, and has so many nanoseconds left: ",
            its_end.wrapping_sub(now) as i64,
        );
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
            table().seen[1].store(1, SeqCst);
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
            let has_begun = table().seen[1].load(SeqCst) == 1;
            let copy = forks_and_looks(|| {
                for at in 0..LONG {
                    is_right(
                        BUFFER.byte(at) == sent(at),
                        b"a child's copy is wrong at ",
                        at as i64,
                    )
                }
            });
            let has_ended = table().seen[0].load(SeqCst) != 0;
            ends_with(copy, code(0), b"a copy beside a write: ");
            if reads_at_once {
                result(if has_begun && !has_ended { 0 } else { 1 })
            } else {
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
        write(false, |thread| until_it_sleeps_in(pid(), thread, WRITE))
    }
    pub fn forks_beside_a_write(chance: &mut Chance) {
        let pause = chance.pause();
        write(true, |_| pause.wait())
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
            until_it_sleeps_in(pid(), thread.id, READ);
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
                    let (mut sum, mut have) = (0u64, 0);
                    for at in 0..SHORT {
                        let byte = BUFFER.byte(at);
                        is_right(
                            byte == OLD || byte == sent(at),
                            b"a child has something else at ",
                            at as i64,
                        );
                        sum = sum.wrapping_mul(31).wrapping_add(byte.into());
                        have += usize::from(byte != OLD)
                    }
                    (sum, have)
                };
                let before = looks();
                result(match before.1 {
                    0 => 2,
                    SHORT => 4,
                    _ => 3,
                });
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

mod s7 {
    use super::*;

    const SEGV_MAPERR: i32 = 1;
    const SEGV_ACCERR: i32 = 2;
    const READ_ONLY: u64 = 1;
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    /// What happens to the page.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Goes {
        Forks,
        IsProtected,
        IsUnmapped,
        /// The first two at the same time.
        ForksProtected,
    }
    use Goes::*;
    /// So often in a round.
    const TIMES: u64 = 4;
    /// The page with the counter, and so often that has gone up. The second number is in another page, which stays as it is.
    static AT: AtomicU64 = AtomicU64::new(0);
    static COUNTED: AtomicU64 = AtomicU64::new(0);
    /// What it had counted as its last page went. Each new one begins with 0.
    static BEFORE: AtomicU64 = AtomicU64::new(0);
    static REPAIRS: AtomicU64 = AtomicU64::new(0);
    static IS_OVER: AtomicU32 = AtomicU32::new(0);
    /// The code that a fault may have now.
    static WANTED: AtomicU32 = AtomicU32::new(0);
    /// In the table: so many pages another process has had. And 1 once it has to end.
    const HAD: usize = 0;
    const HAS_TO_END: usize = 1;
    /// What a child has seen in its copy.
    const COPY: usize = 2;

    fn counter() -> &'static AtomicU64 {
        // SAFETY: it's a page of 4 KiB, and it's there again whenever somebody touches it: the handler sees to that.
        unsafe { &*(AT.load(SeqCst) as *const AtomicU64) }
    }
    /// It makes no call. So only an interrupt or a fault brings the kernel to its CPU.
    extern "C" fn counts(_: u64) {
        while IS_OVER.load(SeqCst) == 0 {
            // One step, or a page that goes in the middle of it could leave a number in the next one.
            counter().fetch_add(1, SeqCst);
            COUNTED.fetch_add(1, SeqCst);
        }
    }
    extern "C" fn repairs(_: i32, info: *const [u32; 6], _: u64) {
        // SAFETY: the kernel has written it: sigaction(2), `siginfo_t`. The address has 8 bytes behind the first 16.
        let info = unsafe { &*info };
        let (code, address) = (
            info[2] as i32,
            u64::from(info[4]) | u64::from(info[5]) << 32,
        );
        let at = AT.load(SeqCst);
        is_right(
            address == at,
            b"a fault is so far from the page: ",
            address.wrapping_sub(at) as i64,
        );
        is_right(
            code == WANTED.load(SeqCst) as i32,
            b"a fault has the code ",
            code.into(),
        );
        if code == SEGV_ACCERR {
            must(call(MPROTECT, [at, PAGE as u64, READ_WRITE]));
        } else {
            BEFORE.store(COUNTED.load(SeqCst), SeqCst);
            maps(at, FIXED);
        }
        REPAIRS.fetch_add(1, SeqCst);
    }
    fn maps(at: u64, more: u64) -> u64 {
        let args = [
            at,
            PAGE as u64,
            READ_WRITE,
            PRIVATE_ANONYMOUS | more,
            u64::MAX,
            0,
        ];
        must(call(MMAP, args))
    }
    /// So the counter runs, and its CPU knows the page.
    fn counts_on() {
        let before = COUNTED.load(SeqCst);
        table().waits_until(|| COUNTED.load(SeqCst) > before + 100)
    }
    /// The page is taken from the counter, and nobody else brings it back.
    fn is_repaired(takes: impl FnOnce(u64)) {
        let before = REPAIRS.load(SeqCst);
        counts_on();
        takes(AT.load(SeqCst));
        table().waits_until(|| REPAIRS.load(SeqCst) > before)
    }
    /// A child's copy is what was there at one moment, and stays so.
    fn forks(pause: Pause) {
        counts_on();
        let before = counter().load(SeqCst);
        let copy = child(|| {
            let its = counter().load(SeqCst);
            table().seen[COPY].store(its, SeqCst);
            pause.wait();
            must(at_once(|| call(SCHED_YIELD, [])));
            let later = counter().load(SeqCst);
            is_right(
                later == its,
                b"a child's copy goes on by ",
                later.wrapping_sub(its) as i64,
            )
        });
        let after = counter().load(SeqCst);
        ends_with(copy, code(0), b"a copy of a page that somebody counts in: ");
        let its = table().seen[COPY].load(SeqCst);
        is_right(
            its >= before,
            b"a child's copy is too old by ",
            before.wrapping_sub(its) as i64,
        );
        is_right(
            its <= after,
            b"a child's copy is too new by ",
            its.wrapping_sub(after) as i64,
        );
        result(if after > before { 0 } else { 1 })
    }
    extern "C" fn forks_beside(pause: u64) {
        for _ in 0..TIMES {
            forks(Pause(pause))
        }
    }
    /// Another process that always takes new pages, writes to them and gives them back. Whatever the counter's CPU still writes to a page that
    /// has gone would be there.
    fn takes_pages() {
        const PAGES: usize = 4;
        const WORDS: usize = PAGES * PAGE / 8;
        let len = (PAGES * PAGE) as u64;
        let mut mark = pid() << 32;
        while table().seen[HAS_TO_END].load(SeqCst) == 0 {
            let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
            let at = must(call(MMAP, args));
            // SAFETY: these pages are this function's alone.
            let words = unsafe { core::slice::from_raw_parts(at as *const AtomicU64, WORDS) };
            for word in words {
                let was = word.swap(mark, SeqCst);
                is_right(was == 0, b"a new page has something in it: ", was as i64)
            }
            for word in words {
                let is = word.load(SeqCst);
                is_right(is == mark, b"somebody else writes to a page: ", is as i64)
            }
            must(call(MUNMAP, [at, len]));
            mark += 1;
            table().seen[HAD].fetch_add(1, SeqCst);
        }
    }
    fn plays(chance: &mut Chance, goes: Goes) {
        let pause = chance.pause();
        let taker = (goes == IsUnmapped).then(|| child(takes_pages));
        let counting = child(|| {
            AT.store(maps(0, 0), SeqCst);
            let action = Action {
                handler: repairs as *const () as u64,
                flags: SA_SIGINFO | SA_RESTORER,
                restorer: back as *const () as u64,
                mask: 0,
            };
            action.set(SIGSEGV);
            let code = if goes == IsUnmapped {
                SEGV_MAPERR
            } else {
                SEGV_ACCERR
            };
            WANTED.store(code as u32, SeqCst);
            let thread = Thread::new(counts, 0);
            let other = (goes == ForksProtected).then(|| Thread::new(forks_beside, pause.0));
            for _ in 0..TIMES {
                match goes {
                    Forks => forks(pause),
                    IsProtected | ForksProtected => {
                        is_repaired(|at| {
                            must(call(MPROTECT, [at, PAGE as u64, READ_ONLY]));
                        });
                        result(2)
                    }
                    IsUnmapped => {
                        let had = table().seen[HAD].load(SeqCst);
                        is_repaired(|at| {
                            must(call(MUNMAP, [at, PAGE as u64]));
                        });
                        result(3);
                        // Its frame is free now, and the other process takes one after the other.
                        table().waits_until(|| table().seen[HAD].load(SeqCst) > had + 1);
                        result(4)
                    }
                }
            }
            if let Some(other) = other {
                other.join()
            }
            IS_OVER.store(1, SeqCst);
            thread.join();
            let (has, counted) = (counter().load(SeqCst), COUNTED.load(SeqCst));
            let lost = (counted - BEFORE.load(SeqCst)).wrapping_sub(has) as i64;
            is_right(lost == 0, b"so many have got lost: ", lost);
            let (repairs, wanted) = (REPAIRS.load(SeqCst), if goes == Forks { 0 } else { TIMES });
            is_right(repairs == wanted, b"so many faults: ", repairs as i64)
        });
        ends_with(counting, code(0), b"whoever counts in a page: ");
        if let Some(taker) = taker {
            table().seen[HAS_TO_END].store(1, SeqCst);
            ends_with(taker, code(0), b"whoever takes pages: ")
        }
    }
    pub const KINDS: [fn(&mut Chance); 4] = [
        |chance| plays(chance, IsUnmapped),
        |chance| plays(chance, Forks),
        |chance| plays(chance, IsProtected),
        |chance| plays(chance, ForksProtected),
    ];
}

mod s8 {
    use super::*;

    const SA_RESTART: u64 = 0x1000_0000;
    const SIGPIPE: u64 = 13;
    const EBADF: i64 = -9;
    const EPIPE: i64 = -32;
    /// What comes through the pipe that was there first, and through the one that has its number now.
    const FIRST: u8 = 1;
    const NEXT: u8 = 2;
    /// What happens once the number belongs to another pipe.
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(usize)]
    enum Then {
        BytesCome,
        ThePipeEnds,
        ASignalComes,
        ItIsKilled,
        /// The read begins about when the number is closed, and nobody knows what it finds. Bytes come through both.
        BytesComeToBoth,
    }
    use Then::*;
    /// In the table: what the read has said, and what it has got. And 1 once the handler has run.
    const ANSWER: usize = 0;
    const GOT: usize = 1;
    const HEARD: usize = 2;
    /// What the leader's `write` has said.
    const WROTE: usize = 3;

    struct Read {
        from: u64,
        begins: Option<Pause>,
        thread: AtomicU64,
    }
    extern "C" fn reads(what: u64) {
        // SAFETY: the first thread waits for this one's end, or the process is killed.
        let what = unsafe { &*(what as *const Read) };
        what.thread.store(must(call(GETTID, [])), SeqCst);
        if let Some(pause) = what.begins {
            table().line(0, 2);
            pause.wait()
        }
        let mut byte = 0u8;
        let answer = call(READ, [what.from, &raw mut byte as u64, 1]);
        table().seen[GOT].store(byte.into(), SeqCst);
        table().seen[ANSWER].store(answer as u64, SeqCst)
    }
    extern "C" fn hears(_: i32) {
        table().seen[HEARD].store(1, SeqCst)
    }
    fn write(to: u64, byte: u8) -> i64 {
        call(WRITE, [to, &raw const byte as u64, 1])
    }
    /// Its thread reads from a pipe, and it closes the number meanwhile and gets it again.
    fn closes(first: &Reader, then: Then, [begins, closes, opens]: [Pause; 3]) {
        let number = first.descriptor();
        let read = Read {
            from: number,
            begins: (then == BytesComeToBoth).then_some(begins),
            thread: AtomicU64::new(0),
        };
        let thread = Thread::new(reads, &raw const read as u64);
        if then == BytesComeToBoth {
            table().line(0, 2);
            closes.wait()
        } else {
            until_it_sleeps_in(pid(), thread.id, READ)
        }
        must(call(CLOSE, [number]));
        opens.wait();
        let (next, says) = Pipe::ends();
        // The lowest one that is free: open(2). It was the lowest when the first pipe got it, and nobody else opens anything here.
        is_right(
            next.descriptor() == number,
            b"a new pipe has another number: ",
            next.descriptor() as i64,
        );
        if then == ASignalComes {
            let action = Action {
                handler: hears as *const () as u64,
                flags: SA_RESTART | SA_RESTORER,
                restorer: back as *const () as u64,
                mask: 0,
            };
            action.set(SIGUSR1);
            must(call(TGKILL, [pid(), thread.id, SIGUSR1]));
            table().waits_until(|| table().seen[HEARD].load(SeqCst) == 1)
        }
        let answer = write(says.descriptor(), NEXT);
        is_right(answer == 1, b"a write to the new pipe says ", answer);
        table().line(1, 2);
        thread.join();
        // Then the first pipe has nobody any more who could read.
        table().line(2, 2);
        let [answer, got, wrote] =
            [ANSWER, GOT, WROTE].map(|which| table().seen[which].load(SeqCst) as i64);
        let from_first = (answer, got) == (1, FIRST.into());
        let from_next = (answer, got) == (1, NEXT.into());
        let which = match then {
            BytesCome if from_first => 0,
            ThePipeEnds if answer == 0 => 1,
            ASignalComes if from_next => 2,
            BytesComeToBoth if from_first => 4,
            BytesComeToBoth if from_next => 5,
            BytesComeToBoth if answer == EBADF => 6,
            _ if answer == 1 => wrong(b"it reads from the wrong pipe: ", got),
            _ => wrong(b"a read whose number is closed says ", answer),
        };
        let is_there = poll(next.descriptor()) != 0;
        is_right(
            is_there != from_next,
            b"whether the new pipe still has its byte: ",
            is_there.into(),
        );
        // As long as a read is there, the first pipe has a reader, and not a moment longer.
        let wanted = match then {
            ThePipeEnds => 0,
            _ if from_first => 1,
            _ => EPIPE,
        };
        is_right(wrote == wanted, b"a write to the first pipe says ", wrote);
        result(which);
        next.close();
        says.close()
    }
    fn plays(chance: &mut Chance, then: Then) {
        Action::plain(IGNORE).set(SIGPIPE);
        let pauses = [(); 3].map(|()| chance.pause());
        let (hears, says) = Pipe::ends();
        let first = says.descriptor();
        let closer = child(|| {
            must(call(CLOSE, [first]));
            closes(&hears, then, pauses)
        });
        hears.close();
        // Now the number is the new pipe's, and that one has its byte.
        table().line(1, 2);
        match then {
            BytesCome | ASignalComes | BytesComeToBoth => {
                table().seen[WROTE].store(write(first, FIRST) as u64, SeqCst)
            }
            ThePipeEnds => {}
            ItIsKilled => {
                must(call(KILL, [closer, SIGKILL]));
                ends_with(closer, BY_SIGKILL, b"whoever is killed in a read: ");
                let answer = write(first, FIRST);
                is_right(
                    answer == EPIPE,
                    b"its reader is dead, and a write says ",
                    answer,
                );
                result(3);
                return says.close();
            }
        }
        says.close();
        table().line(2, 2);
        ends_with(closer, code(0), b"whoever closes under a read: ")
    }
    pub const KINDS: [fn(&mut Chance); 6] = [
        |chance| plays(chance, BytesCome),
        |chance| plays(chance, BytesComeToBoth),
        |chance| plays(chance, ThePipeEnds),
        |chance| plays(chance, ASignalComes),
        |chance| plays(chance, BytesComeToBoth),
        |chance| plays(chance, ItIsKilled),
    ];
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
        /// Its parent's process. If the child asked for that itself, its parent might have gone by then, and it would take the next one for it.
        process: u64,
        /// It stays until the other one's child is there too, and a page has come and gone meanwhile. Otherwise it's luck whether they meet.
        meets: bool,
        pause: Pause,
        /// The child has written them, in the memory of both.
        child: AtomicU64,
        answer: AtomicU64,
        /// Its parent's threads.
        thread: AtomicU64,
    }
    static IS_OVER: AtomicU32 = AtomicU32::new(0);
    /// In the table: so many children are in this memory now.
    const ARE_THERE: usize = 1;
    /// 1 if there were two at once.
    const WERE_TWO: usize = 2;
    /// 1 if a page has come and gone as one was there.
    const A_PAGE_CAME: usize = 3;

    /// It does its last thing in this memory just before it lets go of it.
    extern "C" fn in_its_memory(one: u64) {
        // SAFETY: the thread that has made it sleeps until it has gone, or its process ends. Then the memory stays until this has gone.
        let one = unsafe { &*(one as *const One) };
        let parents = one.process;
        one.child.store(pid(), SeqCst);
        let are_there = &table().seen[ARE_THERE];
        if are_there.fetch_add(1, SeqCst) == 1 {
            table().seen[WERE_TWO].store(1, SeqCst)
        }
        if one.meets {
            table().waits_until(|| {
                [WERE_TWO, A_PAGE_CAME]
                    .iter()
                    .all(|which| table().seen[*which].load(SeqCst) == 1)
            })
        }
        match one.does {
            RunsAProgram => {
                let path = PATH.load(SeqCst);
                let args = [path, c"leaves".as_ptr() as u64, 0];
                one.answer.store(1, SeqCst);
                are_there.fetch_sub(1, SeqCst);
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
                are_there.fetch_sub(1, SeqCst);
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
            let is_one_there = || table().seen[ARE_THERE].load(SeqCst) > 0;
            let before = is_one_there();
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
            if before && is_one_there() {
                table().seen[A_PAGE_CAME].store(1, SeqCst)
            }
            must(at_once(|| call(SCHED_YIELD, [])));
        }
    }
    fn both(does: Does, chance: &mut Chance) {
        let pauses = [chance.pause(), chance.pause()];
        let meets = matches!(does, RunsAProgram | FindsNone) && chance.below(2) == 0;
        let who = child(|| {
            let process = pid();
            let ones = pauses.map(|pause| One {
                does,
                process,
                meets,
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
                until_it_sleeps_in(pid(), thread, CLONE)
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
            mapper.join();
            if matches!(does, RunsAProgram | FindsNone) {
                let is_so = |which: usize| table().seen[which].load(SeqCst) == 1;
                result(if is_so(WERE_TWO) { 0 } else { 1 });
                result(if is_so(A_PAGE_CAME) { 2 } else { 3 })
            }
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

mod n8 {
    use super::*;

    /// How the process ends as its other thread makes new threads, or new processes.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ends {
        ByExecve,
        ByExitGroup,
    }
    use Ends::*;
    /// So many it makes at most.
    const MOST: u64 = 6;
    /// In the table: so many have begun, and so many has a `clone` spoken of.
    const BEGAN: usize = 0;
    const SAID: usize = 1;
    /// That goes up for as long as one of the threads is there.
    const RUNS: usize = 2;

    extern "C" fn runs(_: u64) {
        table().seen[BEGAN].fetch_add(1, SeqCst);
        loop {
            table().seen[RUNS].fetch_add(1, SeqCst);
            must(at_once(|| call(SCHED_YIELD, [])));
        }
    }
    /// New threads beside an `execve` (1) or an `exit_group` (2), or else new processes (0).
    extern "C" fn makes(ends: u64) {
        table().line(0, 2);
        for _ in 0..MOST {
            if ends != 0 {
                let answer = clone_does(A_THREAD, [0; 3], runs, 0);
                // Linux refuses a new thread for as long as another one is in its `execve`, and this one goes on for a moment. It never does so
                // beside an `exit_group`, nor for a new process.
                if answer == EAGAIN && ends == 1 {
                    continue;
                }
                is_right(answer > 0, b"a clone of a thread says ", answer)
            } else {
                // It outlives this process, and the leader collects it.
                outlives(|| {
                    table().seen[BEGAN].fetch_add(1, SeqCst);
                });
            }
            table().seen[SAID].fetch_add(1, SeqCst);
        }
        sleep()
    }
    fn plays(chance: &mut Chance, threads: bool, ends: Ends) {
        let pause = chance.pause();
        // In most rounds some have been made for sure.
        let first = chance.below(MOST);
        let (hears, says) = Pipe::ends();
        let who = child(|| {
            must(call(CLOSE, [hears.descriptor()]));
            let what = match ends {
                _ if !threads => 0,
                ByExecve => 1,
                ByExitGroup => 2,
            };
            let thread = Thread::new(makes, what);
            table().line(0, 2);
            // Beside an `execve` nothing is refused yet, so they come.
            table().waits_until(|| table().seen[SAID].load(SeqCst) >= first);
            pause.wait();
            match ends {
                ByExecve => s2::becomes_new_beside(thread.id, says.descriptor()),
                ByExitGroup => exit(7),
            }
        });
        says.close();
        let wanted = code(if ends == ByExecve { NEW } else { 7 });
        ends_with(who, wanted, b"whoever ends as its thread makes others: ");
        // Nobody has the other end any more but those that were made in the middle, and they end by themselves.
        let mut news = [0u64; 2];
        let (at, len) = (news.as_mut_ptr() as u64, size_of_val(&news) as u64);
        let answer = call(READ, [hears.descriptor(), at, len]);
        let new_ones = if ends == ByExecve { len as i64 } else { 0 };
        is_right(answer == new_ones, b"the new program's pipe says ", answer);
        hears.close();
        let [began, said, ran] = [BEGAN, SAID, RUNS].map(|which| table().seen[which].load(SeqCst));
        // They were there a moment ago, and each says so all the time.
        for _ in 0..20 {
            must(at_once(|| call(SCHED_YIELD, [])));
        }
        let more = table().seen[RUNS].load(SeqCst) - ran;
        is_right(
            more == 0,
            b"a thread has outlived its process, and ran on so often: ",
            more as i64,
        );
        let made = if threads {
            // One that nobody has spoken of may have begun. One that somebody has spoken of may have ended before that.
            is_right(
                began <= said + 1,
                b"so many threads too many: ",
                (began - said) as i64,
            );
            said
        } else {
            let mut left = 0;
            loop {
                let (whose, how) = waits_for(ANYBODY);
                if whose == ECHILD {
                    break;
                }
                is_right(whose > 0, b"a wait for those that are left says ", whose);
                is_right(how == code(0), b"one that is left ends with ", how.into());
                left += 1
            }
            is_right(
                (said..=said + 1).contains(&left),
                b"so many processes, and `clone` has spoken of others: ",
                left as i64,
            );
            let began = table().seen[BEGAN].load(SeqCst);
            is_right(began == left, b"so many of them have begun: ", began as i64);
            left
        };
        let which = match made {
            0 => 0,
            MOST => 2,
            _ => 1,
        };
        result(which + if ends == ByExecve { 0 } else { 3 })
    }
    pub const KINDS: [fn(&mut Chance); 4] = [
        |chance| plays(chance, true, ByExecve),
        |chance| plays(chance, true, ByExitGroup),
        |chance| plays(chance, false, ByExecve),
        |chance| plays(chance, false, ByExitGroup),
    ];
}

mod n12 {
    use super::*;

    const SIGPIPE: u64 = 13;
    const EPIPE: i64 = -32;
    const EVENTFD2: u64 = number(290, 19);
    /// `struct pollfd`, `events` and `revents`: poll(2).
    const POLLIN: u64 = 1;
    const POLLOUT: u64 = 4;
    const BOTH: u64 = POLLIN | POLLOUT;
    const POLLHUP: u64 = 16;
    /// The pipe has a byte, and nobody writes to it any more.
    const THE_REST: u64 = POLLIN | POLLHUP;
    const POLLNVAL: u64 = 32;
    /// What the number stands for until it's closed. A counter takes its place, of eventfd(2).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum First {
        APipe,
        ACounter,
    }
    use First::*;
    /// What the poll has to do with it. It looks at the number again each time that it wakes, and sleeps at the file that it has found first. So
    /// the first file wakes it, and it answers for the new one.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Then {
        NobodyHasTheNumber,
        TheNewOneIsReady,
        /// It wakes once more before that, and finds nothing.
        TheNewOneIsReadyLater,
        /// Nobody can write to the first pipe any more.
        TheFirstOneEnds,
        ItIsKilled,
        /// The poll begins about when the number is closed. Both files are ready, and each says something else.
        ItBegins,
        /// The same, and nothing is ready, and nobody gets the number. It may go between the poll's look and its sleep.
        ItBeginsWithNothingReady,
    }
    use Then::*;
    impl Then {
        fn is_a_beginning(self) -> bool {
            matches!(self, ItBegins | ItBeginsWithNothingReady)
        }
        fn has_a_new_one(self) -> bool {
            !matches!(self, NobodyHasTheNumber | ItBeginsWithNothingReady)
        }
    }
    /// In the table: what the poll has said, what it has found, and then 1.
    const ANSWER: usize = 0;
    const FOUND: usize = 1;
    const HAS_SAID: usize = 2;

    struct Poll {
        at: u64,
        asks: u64,
        begins: Option<Pause>,
    }
    extern "C" fn polls(what: u64) {
        // SAFETY: the first thread waits for this one's end, or the process is killed.
        let what = unsafe { &*(what as *const Poll) };
        if let Some(pause) = what.begins {
            table().line(0, 2);
            pause.wait()
        }
        let mut one = what.at | what.asks << 32;
        let answer = call(PPOLL, [&raw mut one as u64, 1]);
        table().seen[ANSWER].store(answer as u64, SeqCst);
        table().seen[FOUND].store(one >> 48, SeqCst);
        table().seen[HAS_SAID].store(1, SeqCst)
    }
    fn counter(begins_with: u64) -> u64 {
        must(call(EVENTFD2, [begins_with, 0]))
    }
    fn adds_one(to: u64) -> i64 {
        let one = 1u64;
        call(WRITE, [to, &raw const one as u64, 8])
    }
    /// Its thread polls the number, and it closes that meanwhile, and gets it again.
    fn closes(number: u64, then: Then, [begins, closes, opens]: [Pause; 3]) {
        let poll = Poll {
            at: number,
            // Only a counter can be written to, so its answer isn't that of a pipe.
            asks: if then == ItBegins { BOTH } else { POLLIN },
            begins: then.is_a_beginning().then_some(begins),
        };
        let thread = Thread::new(polls, &raw const poll as u64);
        let has_said = || table().seen[HAS_SAID].load(SeqCst) == 1;
        if then.is_a_beginning() {
            table().line(0, 2);
            closes.wait()
        } else {
            until_it_sleeps_in(pid(), thread.id, PPOLL)
        }
        must(call(CLOSE, [number]));
        opens.wait();
        if then.has_a_new_one() {
            let new = counter(u64::from(then != TheNewOneIsReadyLater));
            is_right(
                new == number,
                b"a new counter has another number: ",
                new as i64,
            )
        }
        table().line(1, 2);
        if then == TheNewOneIsReadyLater {
            table().line(2, 2);
            // The first file has woken it. A thread that has gone sleeps nowhere, and has said something.
            table().waits_until(|| has_said() || sleeps_in(pid(), thread.id) == Ok(Some(PPOLL)));
            is_right(
                !has_said(),
                b"nothing is ready at the new counter, and a poll finds ",
                table().seen[FOUND].load(SeqCst) as i64,
            );
            let answer = adds_one(number);
            is_right(answer == 8, b"a write to the new counter says ", answer);
            table().line(3, 2)
        }
        thread.join();
        let [answer, found] = [ANSWER, FOUND].map(|which| table().seen[which].load(SeqCst));
        is_right(
            answer == 1,
            b"a poll whose number is closed says ",
            answer as i64,
        );
        result(match (then, found) {
            (NobodyHasTheNumber, POLLNVAL) => 0,
            (TheNewOneIsReady, POLLIN) => 1,
            (TheNewOneIsReadyLater, POLLIN) => 2,
            (TheFirstOneEnds, POLLIN) => 3,
            // The poll has found the first file before the close, and asks it only now. By then a byte may have come, and the writer may have
            // gone. Linux 6.12 said so too, and twice in 12 million times only that nobody writes.
            (ItBegins | ItBeginsWithNothingReady, POLLIN | THE_REST) => 5,
            (ItBeginsWithNothingReady, POLLHUP) => 5,
            (ItBegins, BOTH) => 6,
            (ItBegins | ItBeginsWithNothingReady, POLLNVAL) => 7,
            _ => wrong(b"a poll whose number is closed finds ", found as i64),
        });
        if then.has_a_new_one() {
            must(call(CLOSE, [number]));
        }
    }
    fn plays(chance: &mut Chance, first: First, then: Then) {
        Action::plain(IGNORE).set(SIGPIPE);
        let pauses = [(); 3].map(|()| chance.pause());
        // The number that is closed, and where this process wakes whoever polls.
        let (number, wakes) = match first {
            APipe => {
                let (hears, says) = Pipe::ends();
                (hears.descriptor(), says.descriptor())
            }
            ACounter => {
                let its = counter(0);
                (its, its)
            }
        };
        let gives = || adds_one(wakes);
        if then == ItBegins {
            let answer = gives();
            is_right(answer == 8, b"a write before the poll says ", answer)
        }
        let closer = child(|| {
            if first == APipe {
                must(call(CLOSE, [wakes]));
            }
            closes(number, then, pauses)
        });
        if first == APipe {
            must(call(CLOSE, [number]));
        }
        table().line(1, 2);
        match then {
            ItBeginsWithNothingReady => {
                // Without this a poll that sleeps would sleep for ever. One that has seen the close is through already.
                let answer = gives();
                is_right(
                    [8, EPIPE].contains(&answer),
                    b"a write beside a poll says ",
                    answer,
                )
            }
            NobodyHasTheNumber | TheNewOneIsReady => {
                // Whoever polls has the first file until it's through.
                let answer = gives();
                is_right(answer == 8, b"a write under a poll says ", answer)
            }
            TheNewOneIsReadyLater => {
                let answer = gives();
                is_right(answer == 8, b"a write under a poll says ", answer);
                table().line(2, 2);
                table().line(3, 2);
                // The first write may wake it as late as now, and then the poll is through.
                let answer = gives();
                is_right(
                    [8, EPIPE].contains(&answer),
                    b"a second write under a poll says ",
                    answer,
                )
            }
            ItIsKilled => {
                must(call(KILL, [closer, SIGKILL]));
                ends_with(closer, BY_SIGKILL, b"whoever is killed in a poll: ");
                let answer = gives();
                is_right(
                    answer == EPIPE,
                    b"whoever polled a pipe is dead, and a write says ",
                    answer,
                );
                result(4);
                must(call(CLOSE, [wakes]));
                return;
            }
            TheFirstOneEnds | ItBegins => {}
        }
        must(call(CLOSE, [wakes]));
        ends_with(closer, code(0), b"whoever closes under a poll: ")
    }
    pub const KINDS: [fn(&mut Chance); 10] = [
        |chance| plays(chance, APipe, TheNewOneIsReady),
        |chance| plays(chance, APipe, ItBegins),
        |chance| plays(chance, ACounter, TheNewOneIsReadyLater),
        |chance| plays(chance, APipe, TheFirstOneEnds),
        |chance| plays(chance, APipe, ItBeginsWithNothingReady),
        |chance| plays(chance, ACounter, NobodyHasTheNumber),
        |chance| plays(chance, APipe, ItBegins),
        |chance| plays(chance, APipe, ItIsKilled),
        |chance| plays(chance, ACounter, TheNewOneIsReady),
        |chance| plays(chance, APipe, TheNewOneIsReadyLater),
    ];
}

mod n13 {
    use super::*;
    use core::array;

    /// So many threads are equal, and do nothing but give up their turn.
    const EQUAL: usize = 4;
    /// The place of the fifth one in `HAVE`. It sleeps, again and again.
    const SLEEPER: usize = EQUAL;
    /// Each of them has to get so far. A sleep counts as ten turns.
    const SHARE: u64 = 300;
    /// Nobody gets so far before all have their share. Linux doesn't promise that they take turns one by one, but that each has its part of
    /// the CPU.
    const FAR: u64 = 100 * SHARE;
    static HAVE: [AtomicU64; EQUAL + 1] = [const { AtomicU64::new(0) }; EQUAL + 1];
    /// So many nanoseconds long is each sleep.
    static SLEEP: AtomicU64 = AtomicU64::new(0);

    fn all_have_their_share() -> bool {
        HAVE.iter().all(|its| its.load(SeqCst) >= SHARE)
    }
    extern "C" fn yields(which: u64) {
        let its = &HAVE[which as usize];
        while !all_have_their_share() {
            must(at_once(|| call(SCHED_YIELD, [])));
            let has = its.fetch_add(1, SeqCst) + 1;
            if has >= FAR && !all_have_their_share() {
                let line = here()
                    .words(b"beside sleeps of ")
                    .number(SLEEP.load(SeqCst) as i64)
                    .words(b" ns somebody is far ahead. All have come to");
                let has_come =
                    |line: Line, its: &AtomicU64| line.words(b" ").number(its.load(SeqCst) as i64);
                HAVE.iter().fold(line, has_come).write();
                exit(1)
            }
        }
    }
    extern "C" fn sleeps(nanoseconds: u64) {
        while !all_have_their_share() {
            must(call(NANOSLEEP, [[0, nanoseconds].as_ptr() as u64]));
            HAVE[SLEEPER].fetch_add(10, SeqCst);
            result(2)
        }
    }
    /// Each sleep of a round has the same length. So if its end takes somebody's turn before that one has got anywhere, it may be the same
    /// one's each time.
    fn share_a_cpu(chance: &mut Chance) {
        let (cpu, nanoseconds) = (chance.below(1024), 5_000 + chance.below(45_001));
        let together = child(|| {
            const SET_TIMERSLACK: u64 = 29;
            // Otherwise Linux may let each sleep last 50 us longer.
            must(call(PRCTL, [SET_TIMERSLACK, 1]));
            takes_cpu(cpu as usize);
            SLEEP.store(nanoseconds, SeqCst);
            let sleeper = Thread::new(sleeps, nanoseconds);
            let equal: [Thread; EQUAL] = array::from_fn(|which| Thread::new(yields, which as u64));
            equal.into_iter().for_each(Thread::join);
            sleeper.join();
            let have = HAVE[..EQUAL].iter().map(|its| its.load(SeqCst));
            let is_even = have.fold(0, u64::max) < 2 * SHARE;
            result(if is_even { 0 } else { 1 })
        });
        ends_with(together, code(0), b"those who share a CPU: ")
    }
    /// A round takes far longer than anybody else's, and asks the same each time. So it plays only one of ten, and the others have more rounds.
    pub const KINDS: [fn(&mut Chance); 10] = {
        let mut all: [fn(&mut Chance); 10] = [|_| {}; 10];
        all[0] = share_a_cpu;
        all
    };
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
        let mut chance = Chance::of(SEED.load(SeqCst), ALL[scenario].number(), group, round);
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
        if word == c"broken" {
            IS_BROKEN.store(1, SeqCst);
            continue;
        }
        if word == c"late" {
            IS_LATE.store(1, SeqCst);
            continue;
        }
        if word == c"heard" {
            IS_HEARD.store(1, SeqCst);
            continue;
        }
        let mut parts = word.to_bytes().split(|byte| *byte == b'/');
        let name = parts.next().unwrap_or(b"");
        let Some(which) = ALL.iter().position(|one| one.name == name) else {
            no_such_part()
        };
        plays[which] = true;
        match [(); 3].map(|()| parts.next()) {
            [None, ..] => {}
            [Some(group), Some(round), None] if again.is_none() => {
                let [group, round] = [group, round].map(number_in);
                again = Some(Again { group, round })
            }
            _ => no_such_part(),
        }
    }
    // One round of one group is played again, and nothing else beside it.
    let is_more = again.is_some() && plays.iter().filter(|plays| **plays).count() > 1;
    if rounds == 0 || is_more {
        no_such_part()
    }
    if plays == [false; ALL.len()] {
        plays = [true; ALL.len()]
    }
    referees(rounds, threads, &plays, counts, again)
}
