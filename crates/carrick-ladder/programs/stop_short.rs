#![no_std]
#![no_main]

//! Three meetings with a stop that the manual pages leave open: signal(7), wait(2), ppoll(2), setpgid(2).
//!
//! - `stop_short` asks what the parent hears if a SIGCONT, or a signal that ends the process, comes before all threads stand. One of two
//!   is in `vfork`, which no stop ends.
//! - `stop_short ppoll` asks what becomes of a `ppoll` that can't write how much of its time is left.
//! - `stop_short select` asks the same of `pselect6`, and of `select`, which only x86-64 has.
//! - `stop_short tie` asks about a process that ends without any child, and is its group's last tie to the session: somebody else in the
//!   group has stopped. This has to be the first process of its container, as for `orphaned_group`.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_proc::*;
use shared_signals::*;

const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const SIGHUP: u64 = 1;
const SIGQUIT: u64 = 3;
const SET_DUMPABLE: u64 = 4;
const SETSID: u64 = number(112, 157);

/// A process with two threads. One only counts, and the other one is in `vfork`.
struct Process {
    id: u64,
    counter: u64,
    lets_go: Writer,
    /// It has gone on behind its `vfork`.
    goes_on: Together,
}
/// What its threads get.
struct Work {
    /// The number of the thread that counts, once it's there.
    counter: &'static AtomicU64,
    /// So is the child of the `vfork`.
    child: Together,
    from: Reader,
    counts: Together,
    goes_on: Together,
}
impl Work {
    /// It has its parent's memory, but not its files: the pipes' numbers mean the same there.
    extern "C" fn waits(work: u64) {
        // SAFETY: as below, and whoever has made it sleeps.
        let work = unsafe { &*(work as *const Work) };
        work.child.add();
        work.from.wait()
    }
    extern "C" fn vforks(work: u64) {
        const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;
        must(clone_does(LIKE_VFORK, [0; 3], Work::waits, work));
        // SAFETY: it's on the first thread's stack, and that one never leaves it.
        unsafe { &*(work as *const Work) }.goes_on.add();
        loop {
            let long = [1000u64, 0];
            call(NANOSLEEP, [long.as_ptr() as u64]);
        }
    }
    extern "C" fn counts(work: u64) {
        // SAFETY: as above.
        let work = unsafe { &*(work as *const Work) };
        (work.counter).store(must(call(GETTID, [])), Ordering::SeqCst);
        loop {
            work.counts.add()
        }
    }
}
impl Process {
    /// Both are where they should be when this comes back. The kernel lets nobody out of a call to stop, so it's enough that there is a
    /// child.
    ///
    /// They say so in memory and not through a pipe. If the process ends too early, that child still has the pipe's other end, and nobody would
    /// hear that nothing comes.
    #[track_caller]
    fn new(first_vforks: bool) -> Process {
        let [counts, goes_on, child] = [(); 3].map(|()| Together::new());
        // SAFETY: a new page that is all 0, and everybody uses it as this.
        let counter = unsafe { &*(page() as *const AtomicU64) };
        let pipe = Pipe::new();
        let id = fork();
        if id == 0 {
            // It never leaves a core file, or its status would say so for some signals.
            must(call(PRCTL, [SET_DUMPABLE, 0]));
            let work = Work {
                counter,
                child,
                from: pipe.reader(),
                counts,
                goes_on,
            };
            let at = &raw const work as u64;
            if first_vforks {
                Thread::new(Work::counts, at);
                Work::vforks(at)
            } else {
                Thread::new(Work::vforks, at);
                Work::counts(at)
            }
            exit(97)
        }
        let mut its = Process {
            id,
            counter: 0,
            lets_go: pipe.writer(),
            goes_on,
        };
        its.waits_until(|| child.get() != 0 && counts.get() != 0);
        its.counter = counter.load(Ordering::SeqCst);
        its
    }
    #[track_caller]
    fn gets(&self, signal: u64) {
        must(call(KILL, [self.id, signal]));
    }
    /// If it has ended before its time, nobody waits for it in vain.
    #[track_caller]
    fn waits_until(&self, is_so: impl Fn() -> bool) {
        until(|| {
            if has_gone(self.id) {
                stop(b"  the child has gone ", 0)
            }
            is_so()
        })
    }
    #[track_caller]
    fn counter_stands(&self) -> bool {
        match state_of(self.id, self.counter) {
            Ok(letter) => letter == b'T',
            Err(why) => stop(b"  nobody says how it is: ", why),
        }
    }
    /// What the parent has heard since the last time. So many signals have to come, and more may.
    #[track_caller]
    fn tells(&self, signals: i64) {
        let late = time_by(MONOTONIC) + 10_000_000_000;
        until(|| how_many() >= signals || time_by(MONOTONIC) > late);
        a_while();
        say(b"    so many SIGCHLD ", how_many());
        heard(|info, _| say(b"      with the code ", info.code.into()));
        let mut status = 0u32;
        let options = WNOHANG | WUNTRACED | WCONTINUED;
        let args = [self.id, &raw mut status as u64, options];
        let who = must(call(WAIT4, args));
        say(b"    a wait has news ", (who != 0).into());
        if who != 0 {
            say(b"      the status ", status.into())
        }
    }
    #[track_caller]
    fn child_ends(&self) {
        self.lets_go.give(1);
        self.waits_until(|| self.goes_on.get() != 0)
    }
    #[track_caller]
    fn is_killed(self) {
        self.gets(SIGKILL);
        say(b"  it's killed, and ends with ", end_of(self.id).into());
        self.lets_go.close();
        heard(|_, _| ())
    }
}
/// A new page that is all 0, and that a child shares.
#[track_caller]
fn page() -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
/// Time enough for what nobody expects.
#[track_caller]
fn a_while() {
    let end = time_by(MONOTONIC) + 20_000_000;
    until(|| time_by(MONOTONIC) >= end)
}

fn some_stand() {
    // The signal may come while this one waits for the end.
    const SA_RESTART: u64 = 0x1000_0000;
    Action::heard(SA_RESTART).set(SIGCHLD);
    title(b"the second thread is in vfork, and the first one counts");
    let one = Process::new(false);
    title(b"  the process gets SIGSTOP");
    one.gets(SIGSTOP);
    one.waits_until(|| one.counter_stands());
    say(b"    the first one stands ", 1);
    one.tells(0);
    title(b"  it gets SIGCONT");
    one.gets(SIGCONT);
    one.waits_until(|| !one.counter_stands());
    say(b"    the first one stands ", 0);
    one.tells(1);
    title(b"  the child of its vfork ends");
    one.child_ends();
    one.tells(0);
    one.is_killed();

    title(b"the first thread is in vfork, and the second one counts");
    let one = Process::new(true);
    title(b"  the process gets SIGSTOP");
    one.gets(SIGSTOP);
    a_while();
    say(b"    the second one stands ", one.counter_stands().into());
    one.tells(0);
    title(b"  it gets SIGCONT");
    one.gets(SIGCONT);
    one.tells(0);
    title(b"  the child of its vfork ends");
    one.child_ends();
    one.tells(0);
    one.is_killed();

    // SIGQUIT is one of those that leave a core file. Our kernel takes such a signal by another way than one that merely
    // ends the process, so one of each kind is asked.
    const TERM: &[u8] = b"one stands, the other one is in vfork, and SIGTERM comes";
    const QUIT: &[u8] = b"the same with SIGQUIT";
    for (words, signal) in [(TERM, SIGTERM), (QUIT, SIGQUIT)] {
        title(words);
        would_end(signal)
    }
}
/// It comes as one thread stands and the other one doesn't yet.
fn would_end(signal: u64) {
    let one = Process::new(false);
    one.gets(SIGSTOP);
    one.waits_until(|| one.counter_stands());
    one.gets(signal);
    a_while();
    let gone = has_gone(one.id);
    say(b"  the process has ended ", gone.into());
    if !gone {
        // The second thread comes out of its vfork, and stands too.
        title(b"  the child of its vfork ends");
        one.lets_go.give(1);
        one.tells(1);
        title(b"  it gets SIGCONT");
        one.gets(SIGCONT);
    }
    say(b"  it ends with ", end_of(one.id).into());
    one.lets_go.close();
    // The next one begins with nothing heard.
    heard(|_, _| ())
}

fn ppoll() {
    cant_write_its_time(PPOLL, |time| call(PPOLL, [0, 0, time, 0, SET_LEN]))
}
fn select() {
    const PSELECT6: u64 = number(270, 72);
    #[cfg(target_arch = "x86_64")]
    {
        const SELECT: u64 = 23;
        title(b"select");
        cant_write_its_time(SELECT, |time| call(SELECT, [0, 0, 0, 0, time]))
    }
    title(b"pselect6");
    cant_write_its_time(PSELECT6, |time| call(PSELECT6, [0, 0, 0, 0, time, 0]))
}
/// This call waits for the time that stands there, and nothing else ends it but a signal.
fn cant_write_its_time(number: u64, waits: fn(u64) -> i64) {
    const READ_ONLY: u64 = 1;
    for (words, may_write) in [
        (&b"it can write what is left of its time"[..], true),
        (b"it can't", false),
    ] {
        title(words);
        let page = page();
        // Longer than anybody waits.
        // SAFETY: a new page, and nobody else has it yet.
        unsafe { (page as *mut [u64; 2]).write([1000, 0]) };
        if !may_write {
            must(call(MPROTECT, [page, PAGE as u64, READ_ONLY]));
        }
        let one = Caught::new(number, || (), || waits(page));
        one.stops();
        one.hears(SIGCONT);
        if may_write {
            a_while()
        } else {
            let late = time_by(MONOTONIC) + 10_000_000_000;
            until(|| one.said().is_some() || time_by(MONOTONIC) > late)
        }
        match one.said() {
            Some(_) => say(b"  after a stop its call says ", one.answer()),
            None => {
                say(b"  after a stop its call waits ", 1);
                one.hears(SIGKILL);
                end_of(one.id);
            }
        }
    }
}

fn tie() {
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(2)
    }
    title(b"a member of a group has stopped, and its parent has gone. The group's last tie ends, without a child");
    // SAFETY: a new page that is all 0, and everybody uses it as this.
    let number = unsafe { &*(page() as *const AtomicU64) };
    let [is_ready, tie_has_gone] = [(); 2].map(|()| Together::new());
    let [ties, goes, leads] = [(); 3].map(|()| Pipe::new());
    let leader = fork();
    if leader == 0 {
        must(call(SETSID, []));
        let tie = fork();
        if tie == 0 {
            ties.reader().wait();
            exit(0)
        }
        must(call(SETPGID, [tie, tie]));
        let parent = fork();
        if parent == 0 {
            must(call(SETPGID, [0, tie]));
            if fork() == 0 {
                number.store(must(call(GETPID, [])), Ordering::SeqCst);
                block_only(only(SIGHUP) | only(SIGCONT));
                is_ready.add();
                goes.reader().wait();
                say_set(b"  these wait for the member ", waiting());
                exit(3)
            }
            exit(0)
        }
        ended(parent, 0);
        ended(tie, 0);
        tie_has_gone.add();
        leads.reader().wait();
        exit(0)
    }
    let leader_lives = || {
        if has_gone(leader) {
            stop(b"  whoever leads the session has gone ", 0)
        }
    };
    // It is this one's child once its parent has ended. Until then, a wait for it is an error.
    until(|| {
        leader_lives();
        let member = number.load(Ordering::SeqCst);
        let told = if member == 0 {
            0
        } else {
            call(WAIT4, [member, 0, WNOHANG])
        };
        if told > 0 {
            stop(b"  the member has gone ", 0)
        }
        told == 0 && is_ready.get() != 0
    });
    let member = number.load(Ordering::SeqCst);
    must(call(KILL, [member, SIGSTOP]));
    let mut status = 0u32;
    must(call(WAIT4, [member, &raw mut status as u64, WUNTRACED]));
    say(b"  it stops, and its status is ", status.into());
    ties.writer().give(1);
    until(|| {
        leader_lives();
        tie_has_gone.get() != 0
    });
    let args = [member, &raw mut status as u64, WNOHANG | WCONTINUED];
    let goes_on = must(call(WAIT4, args)) == member;
    say(b"  the tie ends. The member goes on ", goes_on.into());
    if !goes_on {
        must(call(KILL, [member, SIGCONT]));
    }
    goes.writer().give(1);
    say(b"  it ends with ", end_of(member).into());
    leads.writer().give(1);
    ended(leader, 0)
}

fn main(start: Start) {
    match start.part {
        b"" => some_stand(),
        b"ppoll" => ppoll(),
        b"select" => select(),
        b"tie" => tie(),
        _ => no_such_part(),
    }
}
