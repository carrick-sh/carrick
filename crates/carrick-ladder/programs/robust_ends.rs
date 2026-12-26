#![no_std]
#![no_main]

//! What becomes of a thread's locks when it ends: get_robust_list(2). "If a thread dies while holding" one, the kernel marks it with
//! FUTEX_OWNER_DIED and wakes one that waits for it. `futex robust` asks that inside one process. Here the locks are in memory that
//! two processes have together, and the parent looks at them when their owner has gone, whichever way that was.
//!
//! The page says that the list may be wrong, but not what the kernel then still does. Real Linux has answered that.
//!
//! - `robust_ends` has an owner that dies in each way while somebody sleeps at its lock.
//! - `robust_ends lists` has owners whose lists are broken, very long or go in a circle.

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

/// A thread's list of its locks: the first one, how far a number is from there, and the one that it is about to take or to give back.
#[repr(C)]
struct List {
    first: AtomicU64,
    offset: AtomicI64,
    pending: AtomicU64,
}
/// A lock in that list. It says where the next one is.
#[repr(C)]
struct Lock {
    next: AtomicU64,
    word: AtomicU32,
}
const LOCKS: usize = 3000;
/// What both processes have. It begins with zeros.
#[repr(C)]
struct Both {
    list: List,
    /// How many are where the parent wants them.
    ready: AtomicU32,
    /// What the sleeper's call has said.
    answer: AtomicI64,
    locks: [Lock; LOCKS],
}
/// For the entries of a list that are a number and a next one, in this order.
const WORD_BEHIND: i64 = size_of::<u64>() as i64;
/// "The PI bit": the lowest one of an entry's address. The page doesn't have it, but `linux/futex.h` names it for programs.
const FUTEX_ROBUST_LIST_ENTRY_PI: u64 = 1;

fn map(len: u64, protection: u64) -> u64 {
    const SHARED_ANONYMOUS: u64 = 0x21;
    must(call(
        MMAP,
        [0, len, protection, SHARED_ANONYMOUS, u64::MAX, 0],
    ))
}
impl Both {
    #[track_caller]
    fn new() -> &'static Both {
        const READ_WRITE: u64 = 3;
        // SAFETY: the memory has room for it, zeros are right for each number in it, and it stays.
        unsafe { &*(map(size_of::<Both>() as u64, READ_WRITE) as *const Both) }
    }
    fn at(&self, which: usize) -> u64 {
        &raw const self.locks[which] as u64
    }
    fn list(&self) -> u64 {
        &raw const self.list as u64
    }
    /// The caller has these locks in this order, and no other list.
    #[track_caller]
    fn has(&self, locks: core::ops::Range<usize>) {
        let me = must(call(GETTID, [])) as u32;
        let last = locks.end;
        self.list.offset.store(WORD_BEHIND, Ordering::SeqCst);
        self.list
            .first
            .store(self.at(locks.start), Ordering::SeqCst);
        for which in locks {
            let next = if which + 1 == last {
                self.list()
            } else {
                self.at(which + 1)
            };
            self.locks[which].next.store(next, Ordering::SeqCst);
            self.locks[which].word.store(me, Ordering::SeqCst);
        }
        self.is_the_list();
    }
    #[track_caller]
    fn is_the_list(&self) {
        must(call(
            SET_ROBUST_LIST,
            [self.list(), size_of::<List>() as u64],
        ));
    }
    fn word(&self, which: usize) -> u32 {
        self.locks[which].word.load(Ordering::SeqCst)
    }
    fn say(&self, words: &[u8], which: usize) {
        say_word(words, self.word(which))
    }
    /// How many of them have the mark.
    fn marked(&self) -> usize {
        self.locks
            .iter()
            .filter(|lock| lock.word.load(Ordering::SeqCst) & FUTEX_OWNER_DIED != 0)
            .count()
    }
    fn is_ready(&self) {
        self.ready.fetch_add(1, Ordering::SeqCst);
    }
}
/// 1 for an owner, 10 for FUTEX_OWNER_DIED, 100 for FUTEX_WAITERS.
fn say_word(words: &[u8], word: u32) {
    let marks =
        i64::from(word & FUTEX_OWNER_DIED != 0) * 10 + i64::from(word & FUTEX_WAITERS != 0) * 100;
    say(words, marks + i64::from(word & TID != 0));
}

const PRIVATE: u64 = 128;
/// How many sleep at this number: all of them move to where they are.
#[track_caller]
fn sleep_at(word: &AtomicU32) -> u64 {
    const REQUEUE: u64 = 3;
    let at = word.as_ptr() as u64;
    must(call(FUTEX, [at, REQUEUE, 0, i32::MAX as u64, at]))
}
#[track_caller]
fn wake_all(word: &AtomicU32) -> u64 {
    const WAKE: u64 = 1;
    must(call(FUTEX, [word.as_ptr() as u64, WAKE, i32::MAX as u64]))
}
/// A child that sleeps at the first lock, as long as that has the number that it has now.
#[track_caller]
fn sleeper(both: &Both) -> u64 {
    let word = &both.locks[0].word;
    let child = fork();
    if child == 0 {
        let answer = call(
            FUTEX,
            [word.as_ptr() as u64, 0, word.load(Ordering::SeqCst).into()],
        );
        both.answer.store(answer, Ordering::SeqCst);
        exit(0)
    }
    until(|| sleep_at(word) == 1);
    child
}

/// A child that has the first two locks, and a second one that sleeps at the first. The owner does this once the sleeper is there and
/// somebody says so.
struct Owner {
    id: u64,
    its: Talk,
    both: &'static Both,
    sleeper: u64,
}
impl Owner {
    /// `waiters` is what the lock says about those who wait.
    #[track_caller]
    fn new(waiters: u32, does: impl FnOnce(&'static Both, &Talk)) -> Owner {
        let both = Both::new();
        let (id, its) = Talk::with(|parent| {
            both.has(0..2);
            both.locks[0].word.fetch_or(waiters, Ordering::SeqCst);
            parent.say();
            parent.hear();
            does(both, parent);
            exit(97)
        });
        its.hear();
        let sleeper = sleeper(both);
        Owner {
            id,
            its,
            both,
            sleeper,
        }
    }
    fn say_locks(&self) {
        self.both.say(b"  the lock ", 0);
        self.both.say(b"  its other lock ", 1);
    }
    /// Somebody has woken the sleeper.
    #[track_caller]
    fn say_sleeper(self) {
        ended(self.sleeper, 0);
        say(
            b"  the sleeper's call has said ",
            self.both.answer.load(Ordering::SeqCst),
        );
        self.its.close();
    }
    /// Maybe somebody has woken it. If not, this does.
    #[track_caller]
    fn say_sleepers(self) {
        say(
            b"  so many sleep there still ",
            wake_all(&self.both.locks[0].word) as i64,
        );
        ended(self.sleeper, 0);
        self.its.close();
    }
}
/// Ways to die for a process that has a lock.
fn owners_that_die(path: &CStr) {
    extern "C" fn ends_all(_: u64) {
        exit(3)
    }
    for (words, dies) in [
        (
            &b"its only thread ends with `exit`"[..],
            (|| leave(1)) as fn(),
        ),
        (b"it ends with `exit_group`", || exit(2)),
        (b"another thread of it ends with `exit_group`", || {
            Thread::new(ends_all, 0);
            loop {
                call(SCHED_YIELD, []);
            }
        }),
        (b"it goes where nothing is", || {
            no_core_dumps();
            // SAFETY: this is wrong on purpose. The process ends here.
            unsafe { (NOWHERE as *const u32).read_volatile() };
        }),
    ] {
        title(words);
        let owner = Owner::new(FUTEX_WAITERS, |_, _| dies());
        owner.its.say();
        say(b"  its end ", end_of(owner.id).into());
        owner.say_locks();
        owner.say_sleeper();
    }

    title(b"its parent kills it");
    let owner = Owner::new(FUTEX_WAITERS, |_, _| ());
    must(call(KILL, [owner.id, SIGKILL]));
    say(b"  its end ", end_of(owner.id).into());
    owner.say_locks();
    owner.say_sleeper();

    title(b"nobody has told it that somebody waits");
    let owner = Owner::new(0, |_, _| exit(4));
    owner.its.say();
    say(b"  its end ", end_of(owner.id).into());
    owner.say_locks();
    owner.say_sleepers();

    title(b"it runs another program");
    let owner = Owner::new(FUTEX_WAITERS, |_, parent| {
        for (from, to) in [(parent.from.0, FOR_IT[0]), (parent.to.0, FOR_IT[1])] {
            must(call(DUP3, [from, to, 0]));
            must(call(CLOSE, [from]));
        }
        again(path, c"after")
    });
    owner.its.say();
    owner.its.hear();
    title(b"  it is there");
    owner.say_locks();
    let id = owner.id;
    owner.its.say();
    say(b"  its end ", end_of(id).into());
    owner.say_sleeper();
}
const DUP3: u64 = number(292, 24);
/// Where the new program has its two ends: to hear from its parent, and to tell it something.
const FOR_IT: [u64; 2] = [100, 101];
fn after() {
    let (mut list, mut len) = (1u64, 1u64);
    let places = [&raw mut list as u64, &raw mut len as u64];
    say(
        b"  the new program asks for its list ",
        call(GET_ROBUST_LIST, [0, places[0], places[1]]),
    );
    say(b"    there is none ", (list == 0).into());
    Writer(FOR_IT[1]).give(1);
    Reader(FOR_IT[0]).take();
    exit(5)
}

/// More threads than one have locks, and all end at once.
fn each_thread_has_a_list() {
    title(b"three threads have a lock each, and one ends them all");
    static BOTH: AtomicU64 = AtomicU64::new(0);
    static LISTS: [List; 2] = [const {
        List {
            first: AtomicU64::new(0),
            offset: AtomicI64::new(WORD_BEHIND),
            pending: AtomicU64::new(0),
        }
    }; 2];
    let both = Both::new();
    BOTH.store(both.list(), Ordering::SeqCst);
    extern "C" fn has_one(which: u64) {
        // SAFETY: the first thread has put it there, and it stays.
        let both = unsafe { &*(BOTH.load(Ordering::SeqCst) as *const Both) };
        let (list, lock) = (&LISTS[which as usize], &both.locks[1 + which as usize]);
        list.first.store(&raw const *lock as u64, Ordering::SeqCst);
        lock.next.store(&raw const *list as u64, Ordering::SeqCst);
        lock.word
            .store(must(call(GETTID, [])) as u32, Ordering::SeqCst);
        must(call(
            SET_ROBUST_LIST,
            [&raw const *list as u64, size_of::<List>() as u64],
        ));
        both.is_ready();
        loop {
            call(SCHED_YIELD, []);
        }
    }
    let owner = fork();
    if owner == 0 {
        both.has(0..1);
        for which in 0..2 {
            Thread::new(has_one, which);
        }
        until(|| both.ready.load(Ordering::SeqCst) == 2);
        exit(6)
    }
    say(b"  its end ", end_of(owner).into());
    for which in 0..3 {
        both.say(b"  a lock ", which);
    }
}

/// A child has a list, and ends. The answer is what both can see of it.
#[track_caller]
fn dies(words: &[u8], prepares: impl Fn(&'static Both)) -> &'static Both {
    let both = Both::new();
    dies_with(words, both, prepares);
    both
}
#[track_caller]
fn dies_with(words: &[u8], both: &'static Both, prepares: impl Fn(&'static Both)) {
    title(words);
    let owner = fork();
    if owner == 0 {
        prepares(both);
        exit(7)
    }
    ended(owner, 7);
}
fn lists() {
    let set = |place: &AtomicU64, to: u64| place.store(to, Ordering::SeqCst);
    let both = dies(b"three thousand locks", |both| both.has(0..LOCKS));
    say(b"  so many are marked ", both.marked() as i64);
    both.say(b"  the first ", 0);
    both.say(b"  the last ", LOCKS - 1);

    let both = dies(
        b"three locks in a circle, which never comes back to the list",
        |both| {
            both.has(0..3);
            set(&both.locks[2].next, both.at(0));
        },
    );
    say(b"  so many are marked ", both.marked() as i64);

    let both = dies(
        b"the second lock says that the next one is where nothing is",
        |both| {
            both.has(0..3);
            set(&both.locks[1].next, NOWHERE);
            set(&both.list.pending, both.at(3));
            both.locks[3]
                .word
                .store(must(call(GETTID, [])) as u32, Ordering::SeqCst);
        },
    );
    both.say(b"  the first ", 0);
    both.say(b"  the second ", 1);
    both.say(b"  the third, which nobody finds ", 2);
    both.say(b"  the one that it was about to take ", 3);

    let both = dies(b"the second lock belongs to somebody else", |both| {
        both.has(0..3);
        both.locks[1].word.fetch_add(1, Ordering::SeqCst);
    });
    both.say(b"  it ", 1);
    both.say(b"  the third ", 2);

    let both = dies(b"the second lock is nobody's", |both| {
        both.has(0..3);
        both.locks[1].word.store(0, Ordering::SeqCst);
    });
    both.say(b"  it ", 1);
    both.say(b"  the third ", 2);

    let both = dies(
        b"the second lock has FUTEX_OWNER_DIED from its last owner",
        |both| {
            both.has(0..3);
            both.locks[1]
                .word
                .fetch_or(FUTEX_OWNER_DIED, Ordering::SeqCst);
        },
    );
    both.say(b"  it ", 1);

    title(b"the second lock is where one may only read");
    let (both, page) = (Both::new(), map(PAGE as u64, 3));
    // SAFETY: the page is there, with room for a lock, and zeros are right.
    let lock = unsafe { &*(page as *const Lock) };
    let owner = fork();
    if owner == 0 {
        both.has(0..3);
        set(&both.locks[0].next, page);
        set(&lock.next, both.at(2));
        lock.word.store(both.word(0), Ordering::SeqCst);
        set(&both.list.pending, both.at(3));
        both.locks[3].word.store(both.word(0), Ordering::SeqCst);
        const READ_ONLY: u64 = 1;
        must(call(MPROTECT, [page, PAGE as u64, READ_ONLY]));
        exit(7)
    }
    ended(owner, 7);
    both.say(b"  the first ", 0);
    say_word(b"  it ", lock.word.load(Ordering::SeqCst));
    both.say(b"  the third ", 2);
    both.say(b"  the one that it was about to take ", 3);

    let both = dies(b"the numbers stand before their entries", |both| {
        both.has(0..2);
        // Each number is in the lock before.
        both.list
            .offset
            .store(WORD_BEHIND - size_of::<Lock>() as i64, Ordering::SeqCst);
        set(&both.list.first, both.at(1));
        set(&both.locks[1].next, both.at(2));
        set(&both.locks[2].next, both.list());
    });
    both.say(b"  the first ", 0);
    both.say(b"  the second ", 1);

    let both = dies(b"the numbers are at an odd address", |both| {
        both.has(0..1);
        both.list.offset.store(WORD_BEHIND + 1, Ordering::SeqCst);
        let me = both.word(0);
        set(&both.list.pending, both.at(1));
        for lock in 0..2 {
            both.locks[lock].word.store(0, Ordering::SeqCst);
            let at = both.at(lock) + size_of::<u64>() as u64 + 1;
            // SAFETY: the lock has room for it: there are four bytes more behind the number.
            unsafe { (at as *mut u32).write_unaligned(me) };
        }
    });
    for (words, lock) in [
        (&b"  one "[..], 0),
        (b"  one that it was about to take ", 1),
    ] {
        let at = both.at(lock) + size_of::<u64>() as u64 + 1;
        // SAFETY: as above.
        say_word(words, unsafe { (at as *const u32).read_unaligned() });
    }

    title(b"a list that isn't there");
    for (words, list) in [
        (&b"  at address 0 "[..], 0),
        (b"  where nothing is ", NOWHERE),
        (b"  in the kernel's memory ", KERNELS),
    ] {
        let owner = fork();
        if owner == 0 {
            must(call(SET_ROBUST_LIST, [list, size_of::<List>() as u64]));
            exit(8)
        }
        say(words, end_of(owner).into());
    }
    let both = dies(
        b"an empty list, and a lock that it was about to take",
        |both| {
            both.has(0..1);
            set(&both.list.first, both.list());
            set(&both.list.pending, both.at(0));
        },
    );
    both.say(b"  the lock ", 0);
    let both = dies(
        b"the lock that it was about to give back is in the list still",
        |both| {
            both.has(0..2);
            both.locks[0].word.fetch_or(FUTEX_WAITERS, Ordering::SeqCst);
            set(&both.list.pending, both.at(0));
        },
    );
    both.say(b"  it ", 0);
    both.say(b"  the other one ", 1);
    let both = dies(
        b"the addresses have the lowest bit, as for locks with priorities",
        |both| {
            both.has(0..2);
            set(&both.list.first, both.at(0) | FUTEX_ROBUST_LIST_ENTRY_PI);
            set(&both.locks[0].next, both.at(1) | FUTEX_ROBUST_LIST_ENTRY_PI);
        },
    );
    both.say(b"  the first ", 0);
    both.say(b"  the second ", 1);
}

/// It has given the lock back, and dies before it can wake the one who waits. Only `pending` says so.
fn given_back() {
    let dies = |words: &[u8], leaves: u32, pending: bool| {
        title(words);
        let owner = Owner::new(FUTEX_WAITERS, |both, _| {
            both.list.first.store(both.list(), Ordering::SeqCst);
            let pending = if pending { both.at(0) } else { 0 };
            both.list.pending.store(pending, Ordering::SeqCst);
            both.locks[0].word.store(leaves, Ordering::SeqCst);
            exit(9)
        });
        owner.its.say();
        ended(owner.id, 9);
        owner.both.say(b"  the lock ", 0);
        owner.say_sleepers();
    };
    dies(
        b"it has given its lock back, and hasn't woken anybody",
        0,
        true,
    );
    dies(b"  nor said which one that was", 0, false);
    // Process 1 has taken it, without a sleep. So it doesn't know that anybody waits, and won't wake anybody when it gives it back.
    dies(b"somebody else has the lock by now", 1, true);
    dies(b"  and knows that others wait", 1 | FUTEX_WAITERS, true);
}
/// FUTEX_PRIVATE_FLAG is for sleepers and wakers of one process. The kernel doesn't know which kind a lock has.
fn private_sleeper() {
    title(b"a thread sleeps with FUTEX_PRIVATE_FLAG at another one's lock");
    static BOTH: AtomicU64 = AtomicU64::new(0);
    fn both() -> &'static Both {
        // SAFETY: the first thread has put it there, and it stays.
        unsafe { &*(BOTH.load(Ordering::SeqCst) as *const Both) }
    }
    BOTH.store(Both::new().list(), Ordering::SeqCst);
    extern "C" fn owns(_: u64) {
        both().has(0..1);
        both().locks[0]
            .word
            .fetch_or(FUTEX_WAITERS, Ordering::SeqCst);
        both().is_ready();
        until(|| both().ready.load(Ordering::SeqCst) == 2);
    }
    extern "C" fn sleeps(_: u64) {
        let word = &both().locks[0].word;
        let expected = word.load(Ordering::SeqCst);
        both().answer.store(
            call(FUTEX, [word.as_ptr() as u64, PRIVATE, expected.into()]),
            Ordering::SeqCst,
        );
    }
    let owner = Thread::new(owns, 0);
    until(|| both().ready.load(Ordering::SeqCst) == 1);
    let sleeper = Thread::new(sleeps, 0);
    let at = both().locks[0].word.as_ptr() as u64;
    until(|| must(call(FUTEX, [at, 3 | PRIVATE, 0, 1, at])) == 1);
    both().is_ready();
    owner.join();
    both().say(b"  the owner has gone. The lock ", 0);
    say(
        b"  so many sleep there still ",
        call(FUTEX, [at, 1 | PRIVATE, i32::MAX as u64]),
    );
    sleeper.join();
    say(
        b"  the sleeper's call has said ",
        both().answer.load(Ordering::SeqCst),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            owners_that_die(start.path);
            each_thread_has_a_list();
            given_back();
            private_sleeper();
        }
        b"after" => after(),
        b"lists" => lists(),
        _ => no_such_part(),
    }
}
