#![no_std]
#![no_main]

//! execve(2) in a process with several threads, seen by those who have some memory together with it. `execve_threads` asks what the new
//! program finds. This asks what the old one leaves to others.
//!
//! - `execve_shared` has three threads that each hold a lock, as get_robust_list(2) has it. One of them runs another program. The page
//!   says that each lock is marked when "a thread dies". The one that goes on doesn't die, but nobody will ever give its lock back.
//! - `execve_shared lent` has a process and its `vfork` child in one memory, and one of the two has more threads. vfork(2) doesn't say which
//!   of them count.
//! - `execve_shared parents` asks whose end a child hears of that has said PR_SET_PDEATHSIG(2const): "the 'parent' in this case is
//!   considered to be the thread that created this process".

use core::{
    ffi::CStr,
    sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const FUTEX_WAITERS: u32 = 1 << 31;
const FUTEX_OWNER_DIED: u32 = 1 << 30;
const TID: u32 = (1 << 30) - 1;
const DUP3: u64 = number(292, 24);
/// Where a new program has its two ends: to hear from whoever started it all, and to tell that one something.
const FOR_IT: [u64; 2] = [100, 101];

/// Who runs the new program, and from where. A thread gets only one argument, so this is for all.
static PATH: AtomicU64 = AtomicU64::new(0);
fn path() -> &'static CStr {
    // SAFETY: `main` has put it there, and it stays.
    unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) }
}
/// The new program has these two ends of a pipe, and no other.
#[track_caller]
fn hand_on(from: u64, to: u64) {
    for (end, place) in [(from, FOR_IT[0]), (to, FOR_IT[1])] {
        must(call(DUP3, [end, place, 0]));
        must(call(CLOSE, [end]));
    }
}
/// The new program: it says that it is there, waits, and ends with 4.
fn stays() -> ! {
    Writer(FOR_IT[1]).give(1);
    Reader(FOR_IT[0]).take();
    exit(4)
}
fn sleep() -> ! {
    let word = AtomicU32::new(0);
    loop {
        must(call(FUTEX, [&raw const word as u64]));
    }
}

/// A list with one lock in it, for one thread: get_robust_list(2).
#[repr(C)]
struct Lock {
    /// The list's head: the first lock, how far a number is from there, and the one that the thread is about to take.
    first: AtomicU64,
    offset: AtomicI64,
    pending: AtomicU64,
    /// The lock itself: the next one, which is the head again, and its number.
    next: AtomicU64,
    word: AtomicU32,
    /// Where the kernel puts a 0 when the thread has gone: set_tid_address(2).
    mark: AtomicU32,
}
impl Lock {
    const NOBODYS: Lock = Lock {
        first: AtomicU64::new(0),
        offset: AtomicI64::new(size_of::<u64>() as i64),
        pending: AtomicU64::new(0),
        next: AtomicU64::new(0),
        word: AtomicU32::new(0),
        mark: AtomicU32::new(0),
    };
    /// The caller has this lock, and no other. Others wait for it, it says.
    #[track_caller]
    fn is_mine(&'static self) {
        self.is_in_my_list(must(call(GETTID, [])))
    }
    /// The caller's list has this lock and no other, and the lock says that `owner` has it.
    #[track_caller]
    fn is_in_my_list(&'static self, owner: u64) {
        let head = &raw const self.first as u64;
        self.offset.store(size_of::<u64>() as i64, Ordering::SeqCst);
        self.next.store(head, Ordering::SeqCst);
        self.first
            .store(&raw const self.next as u64, Ordering::SeqCst);
        self.word
            .store(owner as u32 | FUTEX_WAITERS, Ordering::SeqCst);
        must(call(SET_ROBUST_LIST, [head, 3 * size_of::<u64>() as u64]));
        leaves_a_mark(&self.mark);
    }
    /// 1 for an owner, 10 for FUTEX_OWNER_DIED, 100 for FUTEX_WAITERS. The mark is 1 as long as nobody has cleared it.
    fn say(&self, whose: &[u8]) {
        title(whose);
        let word = self.word.load(Ordering::SeqCst);
        let bit = |bit: u32, says: i64| i64::from(word & bit != 0) * says;
        let all = bit(FUTEX_OWNER_DIED, 10) + bit(FUTEX_WAITERS, 100) + bit(TID, 1);
        say(b"    its lock ", all);
        say(
            b"    its place for a 0 ",
            self.mark.load(Ordering::SeqCst).into(),
        );
    }
}

/// Which thread of a process runs the new program.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    TheFirst,
    TheSecond,
    /// The lock in its list has the process's number, which it only gets with the new program.
    TheSecondWithTheNextNumber,
}
/// What the parent and its child have together.
#[repr(C)]
struct Both {
    locks: [Lock; 3],
    /// So many are where the others want them: threads that have their lock, or a child that has said what it wants.
    ready: AtomicU32,
}
/// A new page for each question, and a child has it too.
static BOTH: AtomicU64 = AtomicU64::new(0);
fn both() -> &'static Both {
    // SAFETY: `new_both` has put it there. The memory has room for it, zeros are right for each number in it, and it stays.
    unsafe { &*(BOTH.load(Ordering::SeqCst) as *const Both) }
}
#[track_caller]
fn new_both() {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let page = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    BOTH.store(must(call(MMAP, page)), Ordering::SeqCst);
}
fn locks() {
    fn has_its_lock(which: usize) {
        both().locks[which].is_mine();
        both().ready.fetch_add(1, Ordering::SeqCst);
    }
    fn becomes_another() -> ! {
        until(|| both().ready.load(Ordering::SeqCst) == 3);
        again(path(), c"stays")
    }
    extern "C" fn has_its_lock_and_sleeps(which: u64) {
        has_its_lock(which as usize);
        sleep()
    }
    extern "C" fn has_its_lock_and_goes_on(which: u64) {
        has_its_lock(which as usize);
        becomes_another()
    }
    extern "C" fn has_the_next_number_and_goes_on(which: u64) {
        both().locks[which as usize].is_in_my_list(must(call(GETPID, [])));
        both().ready.fetch_add(1, Ordering::SeqCst);
        becomes_another()
    }
    for (words, by) in [
        (
            &b"three threads have a lock each, and the first runs another program"[..],
            By::TheFirst,
        ),
        (b"the second one does", By::TheSecond),
        (
            b"the second one does, and its lock has the process's number already",
            By::TheSecondWithTheNextNumber,
        ),
    ] {
        title(words);
        new_both();
        let (child, its) = Talk::with(|parent| {
            hand_on(parent.from.0, parent.to.0);
            Thread::new(has_its_lock_and_sleeps, 2);
            has_its_lock(0);
            match by {
                By::TheFirst => {
                    Thread::new(has_its_lock_and_sleeps, 1);
                    becomes_another()
                }
                By::TheSecond => Thread::new(has_its_lock_and_goes_on, 1),
                By::TheSecondWithTheNextNumber => Thread::new(has_the_next_number_and_goes_on, 1),
            };
            sleep()
        });
        its.hear();
        let [first, second, third] = &both().locks;
        first.say(b"  the first one");
        second.say(b"  the second one");
        third.say(b"  the third one");
        its.say();
        ended(child, 4);
        its.close();
    }
}

/// For everybody in this one memory.
static THEIRS: [Lock; 2] = [Lock::NOBODYS; 2];
static ENDS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// What the `vfork` child of `lends` says about itself, and what it waits for.
static CHILD: AtomicU64 = AtomicU64::new(0);

/// A `vfork` child runs another program, from one of its threads.
fn a_borrower_becomes_another() {
    fn becomes_another() -> ! {
        hand_on(
            ENDS[0].load(Ordering::SeqCst),
            ENDS[1].load(Ordering::SeqCst),
        );
        again(path(), c"stays")
    }
    extern "C" fn has_its_lock_and_goes_on(_: u64) {
        THEIRS[1].is_mine();
        becomes_another()
    }
    extern "C" fn by_the_first(_: u64) {
        THEIRS[0].is_mine();
        becomes_another()
    }
    extern "C" fn by_the_second(_: u64) {
        THEIRS[0].is_mine();
        Thread::new(has_its_lock_and_goes_on, 0);
        sleep()
    }
    for (words, does, by) in [
        (
            &b"a child in its parent's memory runs another program"[..],
            by_the_first as extern "C" fn(u64),
            By::TheFirst,
        ),
        (
            b"another thread of the child does",
            by_the_second,
            By::TheSecond,
        ),
    ] {
        title(words);
        let (hears, says) = Pipe::ends();
        let (its_input, goes) = Pipe::ends();
        for (place, end) in ENDS.iter().zip([its_input.0, says.0]) {
            place.store(end, Ordering::SeqCst)
        }
        let kind = CLONE_VFORK | CLONE_VM | SIGCHLD;
        let child = must(clone_does(kind, [0; 3], does, 0));
        // It has a table of its own, so these are still open here.
        its_input.close();
        says.close();
        hears.take();
        title(b"  its parent goes on, and the new program is there");
        say(b"    it is this child, and hasn't ended ", not_yet(child));
        THEIRS[0].say(b"  the child's first thread");
        if by != By::TheFirst {
            THEIRS[1].say(b"  its second one");
        }
        goes.give(0);
        ended(child, 4);
        hears.close();
        goes.close();
    }
}
/// A thread sleeps in `vfork`, and another one of its process runs a new program. The child has the old memory all the while.
fn a_lender_becomes_another() {
    /// It says who it is, and waits in the old memory. What it finds there is how it ends.
    extern "C" fn waits_in_the_old_memory(_: u64) {
        let me = must(call(GETPID, []));
        // It has a table of its own. If its parent stops, whoever started it all hears of that.
        must(call(CLOSE, [FOR_IT[1]]));
        CHILD.store(me, Ordering::SeqCst);
        Reader(FOR_IT[0]).take();
        // The place is in the old memory. Nobody else can have changed it.
        exit(if CHILD.load(Ordering::SeqCst) == me {
            6
        } else {
            97
        })
    }
    extern "C" fn lends(_: u64) {
        let kind = CLONE_VFORK | CLONE_VM | SIGCHLD;
        must(clone_does(kind, [0; 3], waits_in_the_old_memory, 0));
        stop(b"  a thread goes on, and its child has its memory ", 0)
    }
    title(b"a thread waits for its child in this memory, and another one runs a new program");
    let (process, its) = Talk::with(|parent| {
        hand_on(parent.from.0, parent.to.0);
        Thread::new(lends, 0);
        until(|| CHILD.load(Ordering::SeqCst) != 0);
        Writer(FOR_IT[1]).give(CHILD.load(Ordering::SeqCst) as i64);
        again(path(), c"has-a-child")
    });
    let child = its.from.take();
    its.hear();
    // One word for the child, which may only then go on, and nobody else reads it.
    its.say();
    its.to.give(child);
    ended(process, 4);
    its.close();
}
/// The new program of [`a_lender_becomes_another`]. The next word in its pipe is for the child, so it says itself how that is until then.
fn has_a_child() -> ! {
    say(
        b"    its child hasn't ended ",
        call(WAIT4, [u64::MAX, 0, WNOHANG]),
    );
    Writer(FOR_IT[1]).give(1);
    let mut status = 0u32;
    let child = must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    say(b"    it ends with ", (status >> 8).into());
    say(
        b"    it's the one that has the old memory ",
        (Reader(FOR_IT[0]).take() as u64 == child).into(),
    );
    exit(4)
}

/// A child wants a signal when its parent ends. Its parent has two threads, and the second has made it.
fn parents() {
    const PR_SET_PDEATHSIG: u64 = 1;
    extern "C" fn makes_a_child(after: u64) {
        let child = fork();
        if child == 0 {
            // If its parent stops, whoever started it all hears of that.
            must(call(CLOSE, [FOR_IT[1]]));
            block_only(only(SIGUSR1));
            must(call(PRCTL, [PR_SET_PDEATHSIG, SIGUSR1]));
            both().ready.fetch_add(1, Ordering::SeqCst);
            // Whoever started it all says when the parent has done what it does.
            Reader(FOR_IT[0]).take();
            say_set(b"    signals that its child has ", waiting());
            exit(0)
        }
        // Its child has said what it wants, or it would hear nothing.
        until(|| {
            if not_yet(child) != 0 {
                stop(b"  a child has ended too early ", child as i64)
            }
            both().ready.load(Ordering::SeqCst) == 1
        });
        if after != 0 {
            sleep()
        }
    }
    for (words, by_exec) in [
        (&b"a thread has made a child, and ends"[..], false),
        (b"it sleeps, and another one runs a new program", true),
    ] {
        title(words);
        new_both();
        let (process, its) = Talk::with(|parent| {
            hand_on(parent.from.0, parent.to.0);
            let maker = Thread::new(makes_a_child, by_exec.into());
            until(|| both().ready.load(Ordering::SeqCst) == 1);
            if by_exec {
                again(path(), c"stays-by-its-child")
            }
            // Its place for a 0 says so too early: the thread hasn't gone by then.
            has_left(maker.id);
            stays_by_its_child()
        });
        its.hear();
        its.say();
        ended(process, 4);
        its.close();
    }
}
/// It says that it is there, and waits for its child, which has to end well. A new program doesn't know that one's number.
fn stays_by_its_child() -> ! {
    Writer(FOR_IT[1]).give(1);
    let mut status = 0u32;
    must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
    if status != 0 {
        stop(b"  its child has ended with the status ", status.into())
    }
    exit(4)
}

fn main(start: Start) {
    PATH.store(&raw const start.path as u64, Ordering::SeqCst);
    match start.part {
        b"" => locks(),
        b"lent" => {
            a_borrower_becomes_another();
            a_lender_becomes_another();
        }
        b"parents" => parents(),
        b"stays" => stays(),
        b"has-a-child" => has_a_child(),
        b"stays-by-its-child" => stays_by_its_child(),
        _ => no_such_part(),
    }
}
