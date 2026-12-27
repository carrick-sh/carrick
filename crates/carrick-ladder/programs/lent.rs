#![no_std]
#![no_main]

//! Two processes in one memory: clone(2) with CLONE_VM, and with CLONE_VFORK or without. What the page leaves open, real Linux says.
//!
//! What each has of its own is asked in `clone lends`, and who waits for whom in `clone vfork` and `vforks`.
//!
//! - `lent` asks who goes on when somebody ends, or can't start another program.
//! - `lent numbers` asks who sees the child's number: CLONE_PARENT_SETTID and CLONE_CHILD_SETTID.
//! - `lent zero` asks when a 0 is there instead: CLONE_CHILD_CLEARTID, also when the child runs another program.
//! - `lent register` asks for a thread register of the child's own: CLONE_SETTLS.
//! - `lent wakes` asks whether two that both run wake each other at a number: futex(2).
//! - `lent stops` asks what a stop does to a process whose first thread waits for a child, and to its other threads.
//! - `lent stops-beside` asks the same of one whose first thread goes on, and another one waits.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_proc::*;
use shared_signals::*;

const CLONE_CHILD_SETTID: u64 = 0x100_0000;
/// The three ways to share a memory, or to wait.
const KINDS: [(&[u8], u64); 3] = [
    (b"CLONE_VM and CLONE_VFORK", CLONE_VM | CLONE_VFORK),
    (b"CLONE_VM", CLONE_VM),
    (b"CLONE_VFORK", CLONE_VFORK),
];
/// Where a new program finds the end of a pipe.
const FOR_LATER: u64 = 100;
const DUP3: u64 = number(292, 24);

fn at(number: &AtomicU32) -> u64 {
    &raw const *number as u64
}
fn get(number: &AtomicU32) -> u64 {
    number.load(Ordering::SeqCst).into()
}
fn set(number: &AtomicU32, to: u64) {
    number.store(to as u32, Ordering::SeqCst)
}
/// Whether a wait for this child has said this.
#[track_caller]
fn wait_for(child: u64, options: u64) -> u32 {
    let mut status = 0u32;
    let args = [child, &raw mut status as u64, options];
    if must(call(WAIT4, args)) != child {
        stop(b"  a wait has told of another child ", 0)
    }
    status
}

/// Two processes in one memory, and who goes on.
fn ends() {
    static WORD: AtomicU32 = AtomicU32::new(0);
    static ANSWER: AtomicU32 = AtomicU32::new(0);
    static CHILD: AtomicU64 = AtomicU64::new(0);

    title(b"CLONE_VM. Both run, and each sees what the other one writes");
    extern "C" fn answers(_: u64) {
        until(|| get(&WORD) == 5);
        set(&ANSWER, 6);
    }
    let child = must(clone_does(CLONE_VM | SIGCHLD, [0; 3], answers, 0));
    set(&WORD, 5);
    // If somebody kills it, nobody answers.
    // It looks for that each time, so that the calls that it makes aren't a matter of luck.
    until(|| has_gone(child) || get(&ANSWER) != 0);
    say(b"  the child has seen a 5, and says ", get(&ANSWER) as i64);
    ended(child, 0);

    title(b"CLONE_VM, and the parent ends first");
    let (over, tell) = Pipe::ends();
    let (hear, says) = Pipe::ends();
    let parent = fork();
    if parent == 0 {
        struct Ends(Reader, Writer);
        extern "C" fn outlives(ends: u64) {
            // SAFETY: the parent has it on its stack, and the memory stays as long as this one has it.
            let Ends(over, says) = unsafe { &*(ends as *const Ends) };
            let parent = must(call(GETPPID, []));
            set(&ANSWER, 1);
            over.take();
            let has_another = is(call(GETPPID, []), parent) == 0;
            says.give(has_another.into());
            says.give(get(&WORD) as i64);
            // A page that nobody has touched yet.
            static NEW: [AtomicU64; PAGE / 4] = [const { AtomicU64::new(0) }; PAGE / 4];
            says.give(call(
                RT_SIGPENDING,
                [&raw const NEW[PAGE / 8] as u64, SET_LEN],
            ));
        }
        tell.close();
        hear.close();
        set(&WORD, 7);
        set(&ANSWER, 0);
        let ends = Ends(over, says);
        let with = &raw const ends as u64;
        let child = must(clone_does(CLONE_VM | SIGCHLD, [0; 3], outlives, with));
        // Its child has to know who its parent was.
        until(|| has_gone(child) || get(&ANSWER) == 1);
        set(&WORD, 8);
        exit(9)
    }
    over.close();
    says.close();
    say(b"  its end ", end_of(parent).into());
    tell.give(1);
    say(b"  its child has another parent ", hear.take());
    say(b"    and sees what the first one has written ", hear.take());
    say(b"    and there is a new page for it ", hear.take());
    hear.close();
    tell.close();

    title(b"CLONE_VM and CLONE_VFORK. The parent's other thread kills the child");
    extern "C" fn says_who_it_is(_: u64) {
        CHILD.store(must(call(GETPID, [])), Ordering::SeqCst);
        // Nobody ever comes.
        let word = AtomicU32::new(0);
        loop {
            must(call(FUTEX, [at(&word)]));
        }
    }
    extern "C" fn kills(_: u64) {
        let child = until_some(|| Some(CHILD.load(Ordering::SeqCst)).filter(|child| *child != 0));
        must(call(KILL, [child, SIGKILL]));
    }
    CHILD.store(0, Ordering::SeqCst);
    let thread = Thread::new(kills, 0);
    let lent = CLONE_VM | CLONE_VFORK | SIGCHLD;
    let child = must(clone_does(lent, [0; 3], says_who_it_is, 0));
    if CHILD.load(Ordering::SeqCst) == 0 {
        // The other thread would wait for it for ever.
        stop(b"  the child hasn't said who it is ", 0)
    }
    say(b"  the child's end ", end_of(child).into());
    thread.join();

    title(b"CLONE_VM and CLONE_VFORK. The child can't run another program");
    extern "C" fn fails(_: u64) {
        let nothing = [0u64];
        let nothing = nothing.as_ptr() as u64;
        let answer = call(
            EXECVE,
            [c"/there/is/none".as_ptr() as u64, nothing, nothing],
        );
        set(&ANSWER, answer.unsigned_abs());
        // Whoever goes on because of the call has some time to do so.
        a_moment();
        set(&WORD, 3);
    }
    set(&WORD, 0);
    let child = must(clone_does(lent, [0; 3], fails, 0));
    say(b"  what the child has written since ", get(&WORD) as i64);
    say(b"    its error was ", get(&ANSWER) as i64);
    ended(child, 0);

    title(b"set_robust_list: whether the child has its parent's list");
    static LIST: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    let list = &raw const LIST as u64;
    LIST[0].store(list, Ordering::SeqCst);
    must(call(SET_ROBUST_LIST, [list, 24]));
    extern "C" fn has_it(list: u64) {
        let mut both = [7u64; 2];
        let [head, len] = both.each_mut().map(|one| &raw mut *one as u64);
        must(call(GET_ROBUST_LIST, [0, head, len]));
        exit(if both[0] == list {
            1
        } else if both[0] == 0 {
            0
        } else {
            2
        })
    }
    for (words, flags) in KINDS.into_iter().chain([(&b"neither"[..], 0)]) {
        title(words);
        let child = must(clone_does(flags | SIGCHLD, [0; 3], has_it, list));
        say(b"  it has ", (end_of(child) >> 8).into());
    }
    must(call(SET_ROBUST_LIST, [0, 24]));
}

/// Two places for the child's number: its parent's, and its own.
struct Places {
    parent: AtomicU32,
    own: AtomicU32,
}
impl Places {
    /// No child can have the number that is there before. In a new container the first ones get small numbers.
    const fn new() -> Places {
        const NOTHING_YET: u32 = NOBODY as u32;
        Places {
            parent: AtomicU32::new(NOTHING_YET),
            own: AtomicU32::new(NOTHING_YET),
        }
    }
    fn say(&self, who: u64) {
        for (words, place) in [
            (&b"    where its parent wants it "[..], &self.parent),
            (b"    where the child wants it ", &self.own),
        ] {
            say(words, (get(place) == who).into());
        }
    }
}
fn numbers() {
    extern "C" fn looks(places: u64) {
        // SAFETY: its parent has them on its stack until this one has ended.
        let places = unsafe { &*(places as *const Places) };
        title(b"  the child sees its number");
        places.say(must(call(GETPID, [])));
    }
    for (kind, how) in KINDS {
        for (words, flags) in [
            (&b"  and CLONE_PARENT_SETTID"[..], CLONE_PARENT_SETTID),
            (b"  and CLONE_CHILD_SETTID", CLONE_CHILD_SETTID),
            (b"  and both", CLONE_PARENT_SETTID | CLONE_CHILD_SETTID),
        ] {
            title(kind);
            title(words);
            let places = Places::new();
            let [parent, own] = [&places.parent, &places.own].map(at);
            let with = &raw const places as u64;
            let child = must(clone_does(
                how | flags | SIGCHLD,
                [parent, own, 0],
                looks,
                with,
            ));
            ended(child, 0);
            title(b"  its parent sees it");
            places.say(child);
        }
        extern "C" fn nothing_at_all(_: u64) {}
        title(b"  there is no place for them, and there is a child all the same");
        for (words, place) in [
            (&b"    nowhere "[..], NOWHERE),
            (b"    in the kernel ", KERNELS),
        ] {
            let flags = how | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD;
            let child = clone_does(flags, [place, place, 0], nothing_at_all, 0);
            ended(must(child), 0);
            say(words, 1);
        }
    }
}

/// What the child does, for the 0.
struct Zero {
    place: AtomicU32,
    /// So that whoever sleeps there is seen before.
    waits_for_a_sleeper: bool,
    path: &'static CStr,
    says: Writer,
}
impl Zero {
    /// If somebody has to sleep there first, this comes back when it does.
    fn is_ready(&self) {
        const REQUEUE: u64 = 3;
        const ALL: u64 = i32::MAX as u64;
        let place = at(&self.place);
        // That says how many it has moved, and moving them from here to here changes nothing.
        until(|| {
            !self.waits_for_a_sleeper || must(call(FUTEX, [place, REQUEUE, 0, ALL, place])) != 0
        })
    }
}
fn zero(path: &'static CStr) {
    fn its(zero: u64) -> &'static Zero {
        // SAFETY: its parent keeps it for as long as this child has its memory.
        unsafe { &*(zero as *const Zero) }
    }
    extern "C" fn ends(zero: u64) {
        its(zero).is_ready()
    }
    extern "C" fn is_killed(zero: u64) {
        its(zero).is_ready();
        send(SIGKILL)
    }
    extern "C" fn fails(zero: u64) {
        let nothing = [0u64];
        let nothing = nothing.as_ptr() as u64;
        call(
            EXECVE,
            [c"/there/is/none".as_ptr() as u64, nothing, nothing],
        );
        // It ends with what is there after the call, and doesn't write the 0 itself.
        exit(get(&its(zero).place).into())
    }
    extern "C" fn runs_another(zero: u64) {
        let zero = its(zero);
        zero.is_ready();
        must(call(DUP3, [zero.says.descriptor(), FOR_LATER, 0]));
        again(zero.path, c"later")
    }
    /// The child has ended. If its call has failed, its end says what was there after it.
    fn tells(child: u64) {
        let was = end_of(child) >> 8;
        if was != 0 {
            say(b"    after the call that failed it was ", was.into());
        }
    }
    /// The child, what is there for it, and the end of a pipe where its new program says that it runs. If the child goes before, whoever
    /// reads there hears that: nobody else has the other end.
    fn begins(zero: &mut Zero, how: u64, does: extern "C" fn(u64)) -> (u64, Reader) {
        let (hear, says) = Pipe::ends();
        zero.says = says;
        set(&zero.place, 7);
        let flags = how | CLONE_CHILD_CLEARTID | SIGCHLD;
        let places = [0, at(&zero.place), 0];
        let child = must(clone_does(flags, places, does, &raw const *zero as u64));
        must(call(CLOSE, [zero.says.descriptor()]));
        (child, hear)
    }
    let mut zero = Zero {
        place: AtomicU32::new(7),
        waits_for_a_sleeper: false,
        path,
        says: Writer(0),
    };
    for (kind, how) in KINDS {
        title(kind);
        for (words, does, runs) in [
            (
                &b"  the child ends. The number was 7, and is "[..],
                ends as extern "C" fn(u64),
                false,
            ),
            (b"  it's killed ", is_killed, false),
            (b"  it can't run another program, and ends ", fails, false),
            (b"  it runs another program ", runs_another, true),
        ] {
            let (child, hear) = begins(&mut zero, how, does);
            if how & CLONE_VFORK != 0 {
                // It's there before its parent goes on, or never.
                say(words, get(&zero.place) as i64);
                if runs {
                    hear.take();
                }
                hear.close();
                tells(child);
                continue;
            }
            if runs {
                // The new program says that it is there.
                hear.take();
            } else {
                has_ended(child);
            }
            say(words, get(&zero.place) as i64);
            hear.close();
            tells(child);
        }
    }
    title(b"CLONE_VM. Its parent sleeps there, and is woken when the child");
    zero.waits_for_a_sleeper = true;
    for (words, does, runs) in [
        (&b"  ends "[..], ends as extern "C" fn(u64), false),
        (b"  is killed ", is_killed, false),
        (b"  runs another program ", runs_another, true),
    ] {
        let (child, hear) = begins(&mut zero, CLONE_VM, does);
        // The child doesn't go on before this one sleeps.
        say(words, call(FUTEX, [at(&zero.place), 0, 7]));
        if runs {
            hear.take();
        }
        hear.close();
        end_of(child);
    }
}
/// The new program, for whoever waits until it runs.
fn later() {
    Writer(FOR_LATER).give(1)
}

fn register() {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    extern "C" fn looks(to: u64) {
        exit((tls() == to).into())
    }
    extern "C" fn nothing_at_all(_: u64) {}
    let old = tls();
    let own = &raw const SEEN as u64;
    for (kind, how) in KINDS.into_iter().chain([(&b"neither"[..], 0)]) {
        title(kind);
        let flags = how | SIGCHLD;
        let child = must(clone_does(flags | CLONE_SETTLS, [0, 0, own], looks, own));
        say(
            b"  with CLONE_SETTLS, the child's is what one asks for ",
            (end_of(child) >> 8).into(),
        );
        let child = must(clone_does(flags, [0, 0, own], looks, old));
        say(
            b"    without, it's its parent's ",
            (end_of(child) >> 8).into(),
        );
        say(
            b"    its parent's is still the old one ",
            (tls() == old).into(),
        );
        let place = AtomicU32::new(7);
        let flags = flags | CLONE_SETTLS | CLONE_PARENT_SETTID;
        let child = clone_does(flags, [at(&place), 0, KERNELS], nothing_at_all, 0);
        say(b"  an address that no program can have ", child.min(1));
        if child < 0 {
            say(b"    the place for its number has ", get(&place) as i64);
        }
        say(b"    a wait for any child ", call(WAIT4, [u64::MAX]).min(1));
    }
}

/// What a process that waits for its child and its parent have together.
#[repr(C)]
struct Both {
    /// A thread of the process counts here, and makes a call each time.
    counts: AtomicU64,
    counter: AtomicU64,
    waiter: AtomicU64,
    child: AtomicU64,
    /// The process goes on.
    goes_on: AtomicU64,
    /// What its other thread has heard of the child.
    heard: AtomicU64,
    looks: AtomicU64,
}
static BOTH: AtomicU64 = AtomicU64::new(0);
fn both() -> &'static Both {
    // SAFETY: `Waits::new` has put a page there that is all 0, and everybody uses it as this.
    unsafe { &*(BOTH.load(Ordering::SeqCst) as *const Both) }
}
/// Who waits in `clone` with CLONE_VFORK. The other one of the two counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    TheFirst,
    Another,
}
/// A process with two threads, of which one waits.
struct Waits {
    id: u64,
    /// The child goes when it hears something, or nobody is left.
    lets_go: Writer,
}
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const HAS_STOPPED: u32 = (SIGSTOP as u32) << 8 | 0x7f;
const GOES_ON: u32 = 0xffff;
const STOPPED: u8 = b'T';
impl Waits {
    /// All of them are where they should be when this comes back.
    #[track_caller]
    fn new(who: Who) -> Waits {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        extern "C" fn counts(_: u64) {
            loop {
                // A signal that has come is seen here, at the latest.
                must(call(GETPPID, []));
                both().counts.fetch_add(1, Ordering::SeqCst);
                let child = both().looks.swap(0, Ordering::SeqCst);
                if child != 0 {
                    let status = wait_for(child, WUNTRACED);
                    both().heard.store(status.into(), Ordering::SeqCst);
                }
            }
        }
        // The child.
        extern "C" fn waits(from: u64) {
            both().child.store(must(call(GETPID, [])), Ordering::SeqCst);
            Reader(from).wait()
        }
        extern "C" fn makes_a_child(from: u64) {
            let flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
            let child = must(clone_does(flags, [0; 3], waits, from));
            both().goes_on.store(1, Ordering::SeqCst);
            ended(child, 0);
            exit(7)
        }
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        BOTH.store(must(call(MMAP, args)), Ordering::SeqCst);
        let (from, lets_go) = Pipe::ends();
        let id = fork();
        if id == 0 {
            lets_go.close();
            let me = must(call(GETPID, []));
            let from = from.descriptor();
            if who == Who::TheFirst {
                both().waiter.store(me, Ordering::SeqCst);
                let counter = Thread::new(counts, 0);
                both().counter.store(counter.id, Ordering::SeqCst);
                makes_a_child(from)
            } else {
                both().counter.store(me, Ordering::SeqCst);
                let waiter = Thread::new(makes_a_child, from);
                both().waiter.store(waiter.id, Ordering::SeqCst);
                counts(0)
            }
            exit(1)
        }
        from.close();
        let its = Waits { id, lets_go };
        until(|| {
            if call(WAIT4, [id, 0, WNOHANG]) != 0 {
                stop(b"  the process has gone ", 0)
            }
            both().counts.load(Ordering::SeqCst) != 0
                && both().child.load(Ordering::SeqCst) != 0
                && its.is_in_its_call()
        });
        its
    }
    /// Whether the one that waits sleeps in `clone`.
    #[track_caller]
    fn is_in_its_call(&self) -> bool {
        match sleeps_in(self.id, both().waiter.load(Ordering::SeqCst)) {
            Ok(call) => call == Some(CLONE),
            Err(why) => stop(b"  nobody says where the thread is: ", why),
        }
    }
    #[track_caller]
    fn has_stopped(&self, thread: u64) -> bool {
        match state_of(self.id, thread) {
            Ok(state) => state == STOPPED,
            Err(why) => stop(b"  nobody says what the thread does: ", why),
        }
    }
    /// Whether the one that counts runs on. That has made a whole call since, or it has stopped: one of the two comes.
    #[track_caller]
    fn counts_still(&self) -> i64 {
        let counts = || both().counts.load(Ordering::SeqCst);
        let before = counts();
        let counter = both().counter.load(Ordering::SeqCst);
        until_some(|| {
            if self.has_stopped(counter) {
                Some(0)
            } else {
                (counts() >= before + 3).then_some(1)
            }
        })
    }
    /// What there is to see while its child has its memory.
    #[track_caller]
    fn say(&self) {
        say(b"  its other thread runs on ", self.counts_still());
        say(
            b"  its first one is still in its call ",
            self.is_in_its_call().into(),
        );
        say(
            b"  its parent hears of a stop ",
            call(WAIT4, [self.id, 0, WUNTRACED | WNOHANG]),
        );
    }
}
/// The first thread goes on, and another one waits for a child.
fn stops_beside() {
    let look = |its: &Waits| {
        say(b"  its first thread runs on ", its.counts_still());
        say(
            b"  the one that waits is still in its call ",
            its.is_in_its_call().into(),
        );
    };
    let hears = |its: &Waits| {
        let mut status = 0u32;
        let how = WUNTRACED | WCONTINUED | WNOHANG;
        let it = call(WAIT4, [its.id, &raw mut status as u64, how]);
        say(
            b"  its parent hears of a stop ",
            (it > 0 && status == HAS_STOPPED).into(),
        );
        say(
            b"  its parent hears that it goes on ",
            (it > 0 && status == GOES_ON).into(),
        );
    };
    title(b"another thread of a process waits for its child, and the process gets SIGSTOP");
    let its = Waits::new(Who::Another);
    must(call(KILL, [its.id, SIGSTOP]));
    look(&its);
    hears(&its);
    title(b" the child lets go");
    its.lets_go.give(1);
    say(
        b"  its parent hears of a stop ",
        (wait_for(its.id, WUNTRACED) == HAS_STOPPED).into(),
    );
    say(
        b"  the one that has waited has gone on ",
        both().goes_on.load(Ordering::SeqCst) as i64,
    );
    must(call(KILL, [its.id, SIGCONT]));
    say(b"  after SIGCONT, its end ", end_of(its.id).into());
    its.lets_go.close();

    title(b"the same, and SIGCONT comes before the child lets go");
    let its = Waits::new(Who::Another);
    must(call(KILL, [its.id, SIGSTOP]));
    look(&its);
    let before = both().counts.load(Ordering::SeqCst);
    must(call(KILL, [its.id, SIGCONT]));
    hears(&its);
    until(|| both().counts.load(Ordering::SeqCst) != before || has_gone(its.id));
    say(b"  its first thread goes on ", 1);
    its.lets_go.give(1);
    say(b"  its end ", end_of(its.id).into());
    its.lets_go.close();
}
fn stops() {
    for (words, to_its_thread) in [
        (
            &b"a process waits for its child, and gets SIGSTOP"[..],
            false,
        ),
        (b"its other thread alone gets it, with `tgkill`", true),
    ] {
        title(words);
        let its = Waits::new(Who::TheFirst);
        if to_its_thread {
            let thread = both().counter.load(Ordering::SeqCst);
            must(call(TGKILL, [its.id, thread, SIGSTOP]));
        } else {
            must(call(KILL, [its.id, SIGSTOP]));
        }
        its.say();
        title(b" the child lets go");
        its.lets_go.give(1);
        say(
            b"  its parent hears of a stop ",
            (wait_for(its.id, WUNTRACED) == HAS_STOPPED).into(),
        );
        say(
            b"  the first thread has gone on ",
            both().goes_on.load(Ordering::SeqCst) as i64,
        );
        say(b"  the other one runs on ", its.counts_still());
        must(call(KILL, [its.id, SIGCONT]));
        say(b"  after SIGCONT, its end ", end_of(its.id).into());
        its.lets_go.close();
    }

    title(b"it gets SIGSTOP, and then SIGCONT, before the child lets go");
    let its = Waits::new(Who::TheFirst);
    must(call(KILL, [its.id, SIGSTOP]));
    must(call(KILL, [its.id, SIGCONT]));
    its.say();
    its.lets_go.give(1);
    let status = wait_for(its.id, WUNTRACED | WCONTINUED);
    say(
        b"  its parent hears that it goes on ",
        (status == GOES_ON).into(),
    );
    let end = if status == GOES_ON {
        end_of(its.id)
    } else {
        status
    };
    say(b"  its end ", end.into());
    its.lets_go.close();

    title(b"its child gets SIGSTOP");
    let its = Waits::new(Who::TheFirst);
    let child = both().child.load(Ordering::SeqCst);
    must(call(KILL, [child, SIGSTOP]));
    // Only its parent can wait for it, and one thread of that has nothing else to do.
    both().looks.store(child, Ordering::SeqCst);
    let heard = until_some(|| Some(both().heard.load(Ordering::SeqCst)).filter(|it| *it != 0));
    say(
        b"  its parent's other thread hears of the stop ",
        (heard == HAS_STOPPED.into()).into(),
    );
    its.say();
    its.lets_go.give(1);
    must(call(KILL, [child, SIGCONT]));
    say(
        b"  after SIGCONT for the child, the end ",
        end_of(its.id).into(),
    );
    its.lets_go.close();

    title(b"a process that has got SIGSTOP and waits for its child gets SIGKILL");
    let its = Waits::new(Who::TheFirst);
    must(call(KILL, [its.id, SIGSTOP]));
    must(call(KILL, [its.id, SIGKILL]));
    say(b"  its end ", end_of(its.id).into());
    its.lets_go.close();
}

/// One sleeps until the other wakes it, and then the other way round.
fn wakes() {
    const WAKE: u64 = 1;
    const PRIVATELY: u64 = 128;
    struct Numbers {
        /// What each operation is asked with.
        flag: u64,
        childs: AtomicU32,
        parents: AtomicU32,
    }
    impl Numbers {
        /// The answer of a wait at the one, while there is a 0.
        fn sleep(&self, here: &AtomicU32) -> i64 {
            call(FUTEX, [at(here), self.flag, 0, 0])
        }
        /// Until somebody sleeps there. The answer of the call that has woken them.
        fn wake(&self, there: &AtomicU32) -> i64 {
            let ask = || must(call(FUTEX, [at(there), WAKE | self.flag, 1]));
            until_some(|| Some(ask()).filter(|&woken| woken != 0)) as i64
        }
    }
    extern "C" fn sleeps_first(numbers: u64) {
        // SAFETY: its parent keeps it until this child has ended.
        let numbers = unsafe { &*(numbers as *const Numbers) };
        say(b"  the child is woken ", numbers.sleep(&numbers.childs));
        say(b"  it wakes ", numbers.wake(&numbers.parents));
    }
    for (words, flag) in [
        (&b"FUTEX_PRIVATE_FLAG"[..], PRIVATELY),
        (b"without it", 0),
    ] {
        title(words);
        let numbers = Numbers {
            flag,
            childs: AtomicU32::new(0),
            parents: AtomicU32::new(0),
        };
        let with = &raw const numbers as u64;
        let child = must(clone_does(CLONE_VM | SIGCHLD, [0; 3], sleeps_first, with));
        // Said only once the child has gone, because it speaks too.
        let woken = numbers.wake(&numbers.childs);
        let answer = numbers.sleep(&numbers.parents);
        ended(child, 0);
        say(b"  its parent has woken ", woken);
        say(b"  and is woken ", answer);
    }
}
fn main(start: Start) {
    match start.part {
        b"" => ends(),
        b"numbers" => numbers(),
        b"zero" => zero(start.path),
        b"later" => later(),
        b"wakes" => wakes(),
        b"register" => without_children(register),
        b"stops" => stops(),
        b"stops-beside" => stops_beside(),
        _ => no_such_part(),
    }
}
