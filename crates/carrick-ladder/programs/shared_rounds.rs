//! How a stress plays: a referee, groups of processes and rounds, and a seed that says what each group does in a round. `stress` says it for
//! whoever starts one, and `stress_files` plays the same way. A file of its own, so that both have one referee, and no other program's lines
//! move.
//!
//! The program that takes it in has `ALL`, its scenarios.
#![allow(dead_code)]

use crate::{ALL, shared::*, shared_proc::*, shared_signals::*};
use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

pub const ECHILD: i64 = -10;
pub const ANYBODY: u64 = u64::MAX;
/// How wait(2) writes that a process has ended with this code.
pub const fn code(code: u32) -> u32 {
    code << 8
}

/// What a group's processes have together. Its leader sets all but the results to 0 before each round.
#[repr(C)]
pub struct Table {
    /// So many have come to each line.
    pub lines: [AtomicU64; 4],
    /// What a scenario needs. Each says what.
    pub seen: [AtomicU64; 5],
    /// The two futexes of `S5`.
    pub words: [AtomicU32; 2],
    /// How often each result has come, in all rounds.
    pub results: [AtomicU64; 26],
}
impl Table {
    /// Whoever comes to a line goes on once so many are there.
    pub fn line(&self, which: usize, all: u64) {
        let line = &self.lines[which];
        line.fetch_add(1, SeqCst);
        self.waits_until(|| line.load(SeqCst) >= all)
    }
    /// In between it gives up its turn, because there may be fewer CPUs. It also looks whether whoever it waits for may still come.
    pub fn waits_until(&self, is_so: impl Fn() -> bool) {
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
    pub fn begins(&self) {
        self.lines.iter().for_each(|line| line.store(0, SeqCst));
        self.seen.iter().for_each(|seen| seen.store(0, SeqCst));
        self.words.iter().for_each(|word| word.store(0, SeqCst));
    }
}
/// The table of this process's group, once it has one.
pub static TABLE: AtomicU64 = AtomicU64::new(0);
pub fn table() -> &'static Table {
    // SAFETY: the referee has put it there for the leader, which has set this. The page never goes away, it was all 0, and everybody uses
    // it as this.
    unsafe { &*(TABLE.load(SeqCst) as *const Table) }
}
/// A page that a process shares with its children, all 0.
pub fn shared_page() -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}

/// Where a process belongs, so that it can say so.
pub static SEED: AtomicU64 = AtomicU64::new(0);
pub static ROUND: AtomicU64 = AtomicU64::new(0);
/// The place in [`ALL`], and which of its groups this is.
pub static SCENARIO: AtomicU64 = AtomicU64::new(0);
pub static GROUP: AtomicU64 = AtomicU64::new(0);
/// Its leader's number, and the descriptor by which that says that it's done.
pub static LEADER: AtomicU64 = AtomicU64::new(0);
pub static DONE: AtomicU64 = AtomicU64::new(0);

/// One line, all in one `write`.
pub struct Line {
    bytes: [u8; 256],
    len: usize,
}
impl Line {
    pub fn new() -> Line {
        let (bytes, len) = ([b'\n'; 256], 0);
        Line { bytes, len }
    }
    pub fn words(mut self, words: &[u8]) -> Line {
        self.bytes[self.len..][..words.len()].copy_from_slice(words);
        self.len += words.len();
        self
    }
    pub fn number(self, number: i64) -> Line {
        let sign: &[u8] = if number < 0 { b"-" } else { b"" };
        let mut digits = [0; 20];
        self.words(sign)
            .words(decimal(number.unsigned_abs(), &mut digits))
    }
    pub fn write(self) {
        let len = self.len as u64 + 1;
        if call(WRITE, [1, self.bytes.as_ptr() as u64, len]) != len as i64 {
            exit(1)
        }
    }
}
pub fn decimal(mut number: u64, digits: &mut [u8; 20]) -> &[u8] {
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
pub fn here() -> Line {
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
pub fn wrong(what: &[u8], number: i64) -> ! {
    here().words(what).number(number).write();
    exit(1)
}
pub fn is_right(is_so: bool, what: &[u8], number: i64) {
    if !is_so {
        wrong(what, number)
    }
}

/// What the seed says, one number after the other: Vigna's `splitmix64`.
pub struct Chance(u64);
impl Chance {
    /// Each round of each group has its own.
    pub fn of(seed: u64, scenario: u64, group: u64, round: u64) -> Chance {
        let mut chance = Chance(seed);
        for more in [scenario, group, round] {
            chance.0 = chance.next() ^ more
        }
        chance
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }
    pub fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
    /// How long somebody waits behind a line. Half of them go on at once.
    pub fn pause(&mut self) -> Pause {
        Pause(if self.below(2) == 0 {
            0
        } else {
            self.below(3_000)
        })
    }
}
#[derive(Clone, Copy)]
pub struct Pause(pub u64);
impl Pause {
    pub fn wait(self) {
        for _ in 0..self.0 {
            core::hint::spin_loop()
        }
    }
}

/// A child that does this and ends with 0, if it doesn't end otherwise. It dies with its parent. So if anything is wrong, all of them go,
/// and nobody waits for one that has gone.
pub fn child(does: impl FnOnce()) -> u64 {
    let its = pid();
    outlives(move || {
        dies_with(its);
        does()
    })
}
/// The same, but it outlives its parent. It lets go of its leader's word first, so that the referee hears if the leader ends.
pub fn outlives(does: impl FnOnce()) -> u64 {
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
pub fn dies_with(its: u64) {
    const SET_PDEATHSIG: u64 = 1;
    must(call(PRCTL, [SET_PDEATHSIG, SIGKILL]));
    if parent() != its {
        exit(1)
    }
}
/// 1 in a leader, and in whoever else has one thread and meets its child at a line. It hears of any child that ends, also while it waits for
/// another one. A child that has seen something wrong ends with 1, or with 99 if this program is wrong itself, and nobody ends so otherwise. Nor
/// does a signal end anybody but the one that is waited for.
pub static HEARS_OF_ITS_CHILDREN: AtomicU32 = AtomicU32::new(0);
/// Those children of a leader that have ended before it has asked for them: their numbers and statuses.
pub static HAVE_ENDED: [(AtomicU64, AtomicU32); 8] =
    [const { (AtomicU64::new(0), AtomicU32::new(0)) }; 8];
/// The end of this child, or of any.
pub fn waits_for(child: u64) -> (i64, u32) {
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
pub fn has_gone(child: u64) -> bool {
    HAVE_ENDED.iter().any(|(who, _)| who.load(SeqCst) == child)
}
/// It hears of one more end, and keeps it.
pub fn one_ends(options: u64, wanted: Option<u64>) -> i64 {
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
pub fn wait4(child: u64, options: u64) -> (i64, u32) {
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64, options]);
    (answer, status)
}
pub fn ends_with(child: u64, status: u32, what: &[u8]) {
    let (who, how) = waits_for(child);
    is_right(who == child as i64, b"a wait for one child says ", who);
    is_right(how == status, what, how.into())
}
pub fn pid() -> u64 {
    must(call(GETPID, []))
}
pub fn parent() -> u64 {
    must(call(GETPPID, []))
}
pub fn result(which: usize) {
    table().results[which].fetch_add(1, SeqCst);
}
/// For a thread that never goes on by itself.
pub fn sleep() -> ! {
    let word = AtomicU32::new(0);
    loop {
        call(FUTEX, [&raw const word as u64]);
    }
}

/// This process asks about a child of its own, or about one of its threads.
pub fn until_it_sleeps_in(process: u64, thread: u64, wanted: u64) {
    table().waits_until(|| match sleeps_in(process, thread) {
        Ok(its) => its == Some(wanted) && !may_be_at_the_door(process, thread),
        Err(why) => stop(b"  nobody says where a thread is: ", why),
    })
}
/// Whether a thread that sleeps may still be at its call's door, with somebody who listens there: seccomp_unotify(2). Then the call hasn't begun,
/// and has no file yet. `/proc` names the call already, and says that the thread sleeps. Only proc_pid_wchan(5) says where: at the door that
/// has `seccomp` in its name. 0 is a thread that doesn't sleep any more, so it may just have come through. Linux also says 0 to somebody who may not
/// know it, and then this waits for good. So whoever gives carrick such a file has to let it say where a thread sleeps.
fn may_be_at_the_door(process: u64, thread: u64) -> bool {
    if IS_HEARD.load(SeqCst) == 0 {
        return false;
    }
    let mut path = [0u8; 64];
    let mut digits = [[0u8; 20]; 2];
    let [first, second] = &mut digits;
    let mut len = 0;
    for part in [
        b"/proc/",
        decimal(process, first),
        b"/task/",
        decimal(thread, second),
        b"/wchan",
    ] {
        path[len..][..part.len()].copy_from_slice(part);
        len += part.len()
    }
    let file = at_once(|| call(OPENAT, [0, path.as_ptr() as u64, 0]));
    if file < 0 {
        // There is no such file where nobody can listen.
        return false;
    }
    let mut place = [0u8; 64];
    let args = [file as u64, place.as_mut_ptr() as u64, place.len() as u64];
    let len = at_once(|| call(READ, args));
    at_once(|| call(CLOSE, [file as u64]));
    let place = &place[..len.max(0) as usize];
    matches!(place, b"" | b"0") || place.windows(7).any(|part| part == b"seccomp")
}

pub struct Scenario {
    pub name: &'static [u8],
    /// So many threads are at it together, those of its processes too.
    pub threads: u64,
    /// It does the kind with this number in this round.
    pub kinds: &'static [fn(&mut Chance)],
    /// What may come of it, by [`result`]'s number. In a long run each of them does.
    pub results: &'static [&'static [u8]],
}
impl Scenario {
    /// As its name says. So it stays the same, whichever others there are.
    pub fn number(&self) -> u64 {
        number_in(&self.name[1..])
    }
}

/// 1 if somebody may listen to its calls: `heard`.
pub static IS_HEARD: AtomicU32 = AtomicU32::new(0);
/// A call that never waits, so no signal ends it. Only while somebody listens, Linux waits for them at the call's door, and there a signal does.
pub fn at_once(mut ask: impl FnMut() -> i64) -> i64 {
    if IS_HEARD.load(SeqCst) == 1 {
        retried(ask)
    } else {
        ask()
    }
}

/// A group, as the referee knows it.
#[derive(Clone, Copy)]
pub struct Group {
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
pub fn leads(group: u64, scenario: usize, hears: Reader, says: Writer) -> ! {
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
pub const MOST: usize = 128;
/// One round of one group, again and again.
#[derive(Clone, Copy)]
pub struct Again {
    group: u64,
    round: u64,
}
pub fn referees(
    rounds: u64,
    threads: u64,
    plays: &[bool; ALL.len()],
    counts: bool,
    again: Option<Again>,
    at_rest: fn(is_first: bool),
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
    at_rest(true);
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
        at_rest(false)
    }
    for group in groups() {
        must(call(CLOSE, [group.go]));
        ended(group.leader, 0)
    }
    say(b"rounds, and each was as on Linux: ", rounds as i64);
    if counts {
        for (which, scenario) in ALL.iter().enumerate().filter(|(which, _)| plays[*which]) {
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

pub fn number_of(text: &CStr) -> u64 {
    number_in(text.to_bytes())
}
pub fn number_in(digits: &[u8]) -> u64 {
    digits.iter().fold(0u64, |all, digit| {
        if !digit.is_ascii_digit() {
            no_such_part()
        }
        all.wrapping_mul(10).wrapping_add(u64::from(digit - b'0'))
    })
}
/// What the command line says behind the program's name: the seed, the rounds, the threads, and words. `is_its_own` takes a word that only
/// this program knows. `at_rest` is asked before the first round and after each one, when all groups have said that they are done.
pub fn plays(
    mut arguments: impl Iterator<Item = &'static CStr>,
    is_its_own: impl Fn(&CStr) -> bool,
    at_rest: fn(is_first: bool),
) {
    let mut next = || arguments.next().map_or_else(|| no_such_part(), number_of);
    let [seed, rounds, threads] = [next(), next(), next()];
    SEED.store(seed, SeqCst);
    let (mut plays, mut counts, mut again) = ([false; ALL.len()], false, None);
    for word in arguments {
        if word == c"counts" {
            counts = true;
            continue;
        }
        if word == c"heard" {
            IS_HEARD.store(1, SeqCst);
            continue;
        }
        if is_its_own(word) {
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
    referees(rounds, threads, &plays, counts, again, at_rest)
}
