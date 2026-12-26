#![no_std]
#![no_main]

//! futex(2), with a page for each operation: threads sleep on a number, and others wake them. Real Linux says what the pages leave open:
//! which mistake wins, and what an operation makes of a number that it has no use for.
//!
//! - `futex` asks one thread about each operation. Nobody else is there to wake it.
//! - `futex threads` asks who is woken, and how many.
//! - `futex processes` asks the same of processes, which have the number together or don't.
//! - `futex signals` asks what a handler makes of a sleep.
//! - `futex robust` asks what becomes of the locks of a thread that ends: get_robust_list(2).
//! - `futex pi` asks about locks that know their owner, with "priority inheritance".
//! - `futex pi-mistakes` asks what is refused there.
//! - `futex pi-processes` asks for such a lock that two processes have, and `futex pi-signals` what a handler makes of the wait for one.
//!
//! Nobody guesses here whether a thread sleeps already: [`Word::has`] counts those that do. In which order they are woken, the page
//! doesn't say, so nobody asks. If a sleep is over before anybody has woken the sleeper, [`Back`] says so, and the program ends.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WAIT: u64 = 0;
const WAKE: u64 = 1;
const FD: u64 = 2;
const REQUEUE: u64 = 3;
const CMP_REQUEUE: u64 = 4;
const WAKE_OP: u64 = 5;
const LOCK_PI: u64 = 6;
const UNLOCK_PI: u64 = 7;
const TRYLOCK_PI: u64 = 8;
const WAIT_BITSET: u64 = 9;
const WAKE_BITSET: u64 = 10;
const WAIT_REQUEUE_PI: u64 = 11;
const CMP_REQUEUE_PI: u64 = 12;
const LOCK_PI2: u64 = 13;
const PRIVATE: u64 = 128;
const CLOCK_REALTIME: u64 = 256;
/// As many as there are.
const ALL: u64 = i32::MAX as u64;
const EVERY_BIT: u64 = u32::MAX as u64;

/// `struct timespec`: seconds, and nanoseconds.
type Time = [i64; 2];
const AT_ONCE: Time = [0, 0];
const MILLISECOND: Time = [0, 1_000_000];
const FOR_EVER: u64 = 0;
fn time(time: &Time) -> u64 {
    &raw const *time as u64
}

/// The other way round.
fn moment(at: i64) -> Time {
    [at / 1_000_000_000, at % 1_000_000_000]
}

/// What somebody sleeps on.
#[repr(align(8))]
struct Word(AtomicU32);
impl Word {
    const fn new(value: u32) -> Word {
        Word(AtomicU32::new(value))
    }
    fn at(&self) -> u64 {
        &raw const self.0 as u64
    }
    fn get(&self) -> i64 {
        self.0.load(Ordering::SeqCst).into()
    }
    fn set(&self, value: u32) {
        self.0.store(value, Ordering::SeqCst)
    }
    /// Comes back when somebody has set it to this.
    #[track_caller]
    fn is(&self, value: i64) {
        until(|| self.get() == value);
    }
    fn wake(&self, count: u64) -> i64 {
        call(FUTEX, [self.at(), WAKE | PRIVATE, count])
    }
    /// Comes back when so many threads sleep here, or processes.
    ///
    /// FUTEX_REQUEUE says how many it has moved, and moving them from here to here changes nothing.
    #[track_caller]
    fn has(&self, count: i64, private: u64, back: &Back) {
        until(|| {
            let args = [self.at(), REQUEUE | private, 0, ALL, self.at()];
            let all_sleep = must(call(FUTEX, args)) == count as u64;
            all_sleep || back.nobody_yet()
        });
    }
}
/// Who has slept and is back. Whoever waits until they sleep would wait for ever if they didn't.
struct Back {
    count: AtomicU32,
    /// What the call has answered the last one.
    answer: AtomicU32,
}
/// For the threads of this process.
static BACK: Back = Back {
    count: AtomicU32::new(0),
    answer: AtomicU32::new(0),
};
impl Back {
    /// Before the next ones begin. The last ones have gone.
    fn begin(&self) {
        self.count.store(0, Ordering::SeqCst)
    }
    /// Whoever sleeps says it with this, and what the call has answered.
    fn is(&self, answer: i64) {
        self.answer.store(answer as u32, Ordering::SeqCst);
        self.count.fetch_add(1, Ordering::SeqCst);
    }
    fn answer(&self) -> i64 {
        (self.answer.load(Ordering::SeqCst) as i32).into()
    }
    /// Always `false`: if somebody is back, this program can't go on.
    #[track_caller]
    fn nobody_yet(&self) -> bool {
        if self.count.load(Ordering::SeqCst) != 0 {
            let why = b"  nobody has woken a sleeper, and its call has answered ";
            stop(why, self.answer())
        }
        false
    }
}

fn waits_alone() {
    let word = Word::new(5);
    let wait = |does: u64, value: u64, time: u64| {
        call(FUTEX, [word.at(), does, value, time, 0, EVERY_BIT])
    };
    let bad = [-1, 0];
    for (words, does) in [
        (&b"FUTEX_WAIT"[..], WAIT),
        (b"FUTEX_WAIT_PRIVATE", WAIT | PRIVATE),
        (
            b"FUTEX_WAIT and FUTEX_CLOCK_REALTIME",
            WAIT | CLOCK_REALTIME,
        ),
        (b"FUTEX_WAIT_BITSET", WAIT_BITSET),
        (
            b"FUTEX_WAIT_BITSET and FUTEX_CLOCK_REALTIME",
            WAIT_BITSET | CLOCK_REALTIME,
        ),
    ] {
        title(words);
        say(b"  the number is another one ", wait(does, 4, FOR_EVER));
        // For FUTEX_WAIT_BITSET that is a time by the clock, and long over.
        say(
            b"  it's this one, and there is a millisecond ",
            wait(does, 5, time(&MILLISECOND)),
        );
        say(b"  no time ", wait(does, 5, time(&AT_ONCE)));
        // It's 32 bits long.
        say(b"  2^32 more ", wait(does, HIGH | 5, time(&AT_ONCE)));
        for (words, wrong) in [
            (&b"  -1 second "[..], [-1, 0]),
            (b"  -1 nanosecond ", [0, -1]),
            (b"  10^9 nanoseconds ", [0, 1_000_000_000]),
        ] {
            say(words, wait(does, 5, time(&wrong)));
        }
        say(b"  a time nowhere ", wait(does, 5, NOWHERE));
        say(
            b"  another number, and -1 second ",
            wait(does, 4, time(&bad)),
        );
        say(b"    and a time nowhere ", wait(does, 4, NOWHERE));
    }
    title(b"FUTEX_WAIT_BITSET without a bit");
    let no_bit = |value: u64, time: u64| call(FUTEX, [word.at(), WAIT_BITSET, value, time]);
    say(b"  this number ", no_bit(5, time(&AT_ONCE)));
    say(b"  another number ", no_bit(4, time(&AT_ONCE)));
    say(b"  -1 second ", no_bit(5, time(&bad)));
    title(b"how long a millisecond is");
    let begin = time_by(MONOTONIC);
    say(
        b"  FUTEX_WAIT, from now on ",
        wait(WAIT, 5, time(&MILLISECOND)),
    );
    say(
        b"    so much has passed ",
        (time_by(MONOTONIC) - begin >= 1_000_000).into(),
    );
    for (words, clock, realtime) in [
        (
            &b"  FUTEX_WAIT_BITSET, until then by CLOCK_MONOTONIC "[..],
            1,
            0,
        ),
        (
            b"  FUTEX_WAIT_BITSET, until then by CLOCK_REALTIME ",
            0,
            CLOCK_REALTIME,
        ),
    ] {
        let end = time_by(clock) + 1_000_000;
        let until = moment(end);
        say(words, wait(WAIT_BITSET | realtime, 5, time(&until)));
        say(b"    it's so late ", (time_by(clock) >= end).into());
    }
}
/// What a call says about an address, for a word that a thread itself has, and for one that others may have too.
fn addresses() {
    const MMAP_PRIVATE: u64 = 0x22;
    let page = |rights: u64| {
        must(call(
            MMAP,
            [0, PAGE as u64, rights, MMAP_PRIVATE, u64::MAX, 0],
        ))
    };
    let (nothing, only_to_read, good) = (page(0), page(1), page(3));
    let time = time(&AT_ONCE);
    for (words, at) in [
        (&b"a good address"[..], good),
        (b"one that is no multiple of 4", good + 2),
        (b"address 0", 0),
        (b"nowhere", NOWHERE),
        (b"in the kernel", KERNELS),
        (b"a page that nobody may use", nothing),
        (b"a page that one may only read", only_to_read),
    ] {
        title(words);
        for (words, private) in [
            (&b"  with FUTEX_PRIVATE_FLAG"[..], PRIVATE),
            (b"  without", 0),
        ] {
            title(words);
            say(
                b"    FUTEX_WAIT ",
                call(FUTEX, [at, WAIT | private, 0, time]),
            );
            say(b"    FUTEX_WAKE ", call(FUTEX, [at, WAKE | private, 1]));
            say(
                b"    FUTEX_WAKE_BITSET ",
                call(FUTEX, [at, WAKE_BITSET | private, 1, 0, 0, EVERY_BIT]),
            );
            say(
                b"    FUTEX_REQUEUE from there ",
                call(FUTEX, [at, REQUEUE | private, 1, 1, good]),
            );
            say(
                b"      to there ",
                call(FUTEX, [good, REQUEUE | private, 1, 1, at]),
            );
            say(
                b"    FUTEX_CMP_REQUEUE from there ",
                call(FUTEX, [at, CMP_REQUEUE | private, 1, 1, good]),
            );
            say(
                b"      to there ",
                call(FUTEX, [good, CMP_REQUEUE | private, 1, 1, at]),
            );
            say(
                b"    FUTEX_WAKE_OP, and it changes the number there ",
                call(FUTEX, [good, WAKE_OP | private, 1, 1, at]),
            );
        }
    }
}
fn others_alone() {
    let (word, second) = (Word::new(5), Word::new(6));
    title(b"nobody sleeps");
    for (words, count) in [
        (&b"  FUTEX_WAKE 1 "[..], 1),
        (b"  0 ", 0),
        (b"  as many as there are ", ALL),
        (b"  -1 ", -1i64 as u64),
    ] {
        say(words, call(FUTEX, [word.at(), WAKE, count]));
        say(
            b"    FUTEX_WAKE_BITSET ",
            call(FUTEX, [word.at(), WAKE_BITSET, count, 0, 0, 1]),
        );
        say(
            b"    FUTEX_REQUEUE wakes so many ",
            call(FUTEX, [word.at(), REQUEUE, count, 0, second.at()]),
        );
        say(
            b"      and moves so many ",
            call(FUTEX, [word.at(), REQUEUE, 0, count, second.at()]),
        );
    }
    say(
        b"FUTEX_WAKE_BITSET without a bit ",
        call(FUTEX, [word.at(), WAKE_BITSET, 1]),
    );
    let requeue = |value: u64| call(FUTEX, [word.at(), CMP_REQUEUE, 1, 1, second.at(), value]);
    say(
        b"FUTEX_CMP_REQUEUE, and the number is this one ",
        requeue(5),
    );
    say(b"  another one ", requeue(4));
    say(b"  2^32 more ", requeue(HIGH | 5));
    title(b"operations that there aren't");
    for (words, does) in [
        (&b"  FUTEX_FD "[..], FD),
        (b"  14 ", 14),
        (b"  100 ", 100),
        (b"  127 ", 127),
        // Not 512: Linux 6.12 doesn't know that bit, and 7.3 does.
        (b"  FUTEX_WAKE and 2^31 ", WAKE | 1 << 31),
        // It's an int.
        (b"  FUTEX_WAKE and 2^32 ", WAKE | HIGH),
        (
            b"  FUTEX_WAKE and FUTEX_CLOCK_REALTIME ",
            WAKE | CLOCK_REALTIME,
        ),
        (
            b"  FUTEX_REQUEUE and FUTEX_CLOCK_REALTIME ",
            REQUEUE | CLOCK_REALTIME,
        ),
        (
            b"  FUTEX_WAKE_OP and FUTEX_CLOCK_REALTIME ",
            WAKE_OP | CLOCK_REALTIME,
        ),
        (
            b"  FUTEX_WAKE_BITSET and FUTEX_CLOCK_REALTIME ",
            WAKE_BITSET | CLOCK_REALTIME,
        ),
    ] {
        say(
            words,
            call(FUTEX, [word.at(), does, 1, 0, second.at(), EVERY_BIT]),
        );
        say(
            b"    and nowhere ",
            call(FUTEX, [NOWHERE, does, 1, 0, second.at(), EVERY_BIT]),
        );
    }
}
/// FUTEX_OP of the page: what is done to the second number, and what it is compared with.
fn encoded(does: u64, with: u64, compares: u64, to: u64) -> u64 {
    (does & 0xf) << 28 | (compares & 0xf) << 24 | (with & 0xfff) << 12 | to & 0xfff
}
fn wake_op() {
    const SHIFT: u64 = 8;
    let (word, second) = (Word::new(0), Word::new(0));
    title(b"FUTEX_WAKE_OP, and the second number is 12");
    for (words, does, with) in [
        (&b"  FUTEX_OP_SET 10 "[..], 0, 10),
        (b"  FUTEX_OP_ADD 10 ", 1, 10),
        (b"  FUTEX_OP_OR 10 ", 2, 10),
        (b"  FUTEX_OP_ANDN 10 ", 3, 10),
        (b"  FUTEX_OP_XOR 10 ", 4, 10),
        (b"  5 ", 5, 10),
        (b"  7 ", 7, 10),
        (b"  FUTEX_OP_SET 1 << 10 ", SHIFT, 10),
        (b"  FUTEX_OP_ADD 1 << 31 ", SHIFT | 1, 31),
        // 12 bits are all that it has.
        (b"  FUTEX_OP_SET 2047 ", 0, 2047),
        (b"  FUTEX_OP_SET 2048 ", 0, 2048),
        (b"  FUTEX_OP_ADD 4095 ", 1, 4095),
    ] {
        second.set(12);
        say(
            words,
            call(
                FUTEX,
                [
                    word.at(),
                    WAKE_OP,
                    1,
                    1,
                    second.at(),
                    encoded(does, with, 0, 0),
                ],
            ),
        );
        say(b"    it is now ", second.get());
    }
    title(b"a comparison that there isn't");
    second.set(12);
    say(
        b"  6 ",
        call(
            FUTEX,
            [word.at(), WAKE_OP, 1, 1, second.at(), encoded(1, 1, 6, 0)],
        ),
    );
    say(b"    it is now ", second.get());
}

/// A thread sleeps once, and says what the call has answered.
struct Sleeper {
    word: &'static Word,
    /// It sleeps if this is there.
    value: u64,
    does: u64,
    bits: u64,
    time: u64,
    /// Nobody has it before the thread has ended.
    answer: AtomicU32,
}
static MOVED: Word = Word::new(0);
static FROM: Word = Word::new(0);
impl Sleeper {
    const fn on(word: &'static Word) -> Sleeper {
        Sleeper {
            word,
            value: 0,
            does: WAIT | PRIVATE,
            bits: EVERY_BIT,
            time: FOR_EVER,
            answer: AtomicU32::new(0),
        }
    }
    const fn bits(bits: u64) -> Sleeper {
        Sleeper {
            does: WAIT_BITSET | PRIVATE,
            bits,
            ..Sleeper::on(&FROM)
        }
    }
    fn begin(&self) -> Thread {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: it's there until this thread has ended, because whoever has begun it waits for that.
            let this = unsafe { &*(this as *const Sleeper) };
            let args = [
                this.word.at(),
                this.does,
                this.value,
                this.time,
                0,
                this.bits,
            ];
            let answer = call(FUTEX, args);
            this.answer.store(answer as u32, Ordering::SeqCst);
            BACK.is(answer);
        }
        Thread::new(sleeps, &raw const *self as u64)
    }
    fn answer(&self) -> i64 {
        (self.answer.load(Ordering::SeqCst) as i32).into()
    }
}
/// So many begin, and all of them sleep when this comes back.
#[track_caller]
fn begin<const N: usize>(all: &[Sleeper; N]) -> [Thread; N] {
    BACK.begin();
    let threads = all.each_ref().map(Sleeper::begin);
    for one in all {
        let same = all
            .iter()
            .filter(|other| core::ptr::eq(one.word, other.word));
        one.word.has(same.count() as i64, one.does & PRIVATE, &BACK);
    }
    threads
}
/// Everybody should be awake by now. Whoever isn't is woken here, or nobody would come back from the wait for them.
#[track_caller]
fn end<const N: usize>(all: &[Sleeper; N], threads: [Thread; N]) {
    let still = all.iter().map(|one| {
        let wake = |word: &Word| must(call(FUTEX, [word.at(), WAKE | one.does & PRIVATE, ALL]));
        wake(one.word) + wake(&MOVED)
    });
    say(b"    so many sleep still ", still.sum::<u64>() as i64);
    threads.into_iter().for_each(Thread::join);
    for one in all {
        say(b"    a sleeper's answer ", one.answer());
    }
}
fn threads() {
    title(b"three sleep");
    let all = [const { Sleeper::on(&FROM) }; 3];
    let threads = begin(&all);
    say(b"  wake 0 ", FROM.wake(0));
    say(b"  wake those of another number ", MOVED.wake(ALL));
    say(
        b"  without FUTEX_PRIVATE_FLAG ",
        call(FUTEX, [FROM.at(), WAKE, ALL]),
    );
    say(b"  wake 1 ", FROM.wake(1));
    say(b"  wake 5 ", FROM.wake(5));
    say(b"  wake 5 again ", FROM.wake(5));
    end(&all, threads);
    title(b"two sleep, and nobody says FUTEX_PRIVATE_FLAG");
    let all = [const {
        Sleeper {
            does: WAIT,
            ..Sleeper::on(&FROM)
        }
    }; 2];
    let threads = begin(&all);
    say(b"  wake with it ", FROM.wake(ALL));
    say(b"  wake without it ", call(FUTEX, [FROM.at(), WAKE, ALL]));
    end(&all, threads);
    title(b"three sleep, with the bits 1, 2 and 6");
    let all = [Sleeper::bits(1), Sleeper::bits(2), Sleeper::bits(6)];
    let threads = begin(&all);
    let wake = |bits: u64| call(FUTEX, [FROM.at(), WAKE_BITSET | PRIVATE, ALL, 0, 0, bits]);
    say(b"  wake 8 ", wake(8));
    say(b"  wake 4 ", wake(4));
    say(b"  wake 6 ", wake(6));
    say(b"  FUTEX_WAKE ", FROM.wake(ALL));
    end(&all, threads);
    title(b"FUTEX_WAIT, and somebody wakes only one bit");
    let all = [Sleeper::on(&FROM)];
    let threads = begin(&all);
    say(b"  wake 2^31 ", wake(1 << 31));
    end(&all, threads);
    title(b"four sleep. FUTEX_CMP_REQUEUE wakes one of them, and moves two");
    let all = [const { Sleeper::on(&FROM) }; 4];
    let threads = begin(&all);
    let requeue = |value: u64| {
        call(
            FUTEX,
            [FROM.at(), CMP_REQUEUE | PRIVATE, 1, 2, MOVED.at(), value],
        )
    };
    say(b"  the number is another one ", requeue(1));
    say(b"  it's this one ", requeue(0));
    say(b"  wake those that have moved ", MOVED.wake(ALL));
    say(b"  wake the others ", FROM.wake(ALL));
    end(&all, threads);
    title(b"three sleep. FUTEX_REQUEUE wakes none, and moves all");
    let all = [const { Sleeper::on(&FROM) }; 3];
    let threads = begin(&all);
    say(
        b"  ",
        call(FUTEX, [FROM.at(), REQUEUE | PRIVATE, 0, ALL, MOVED.at()]),
    );
    say(b"  wake those that haven't moved ", FROM.wake(ALL));
    say(b"  wake those that have moved ", MOVED.wake(ALL));
    end(&all, threads);
    title(b"FUTEX_WAKE_OP. Two sleep on the first number, and two on the second, which is 0");
    for (words, compares, to) in [
        (&b"  FUTEX_OP_CMP_EQ 0 "[..], 0, 0),
        (b"  FUTEX_OP_CMP_NE 0 ", 1, 0),
        (b"  FUTEX_OP_CMP_LT 0 ", 2, 0),
        (b"  FUTEX_OP_CMP_LE 0 ", 3, 0),
        (b"  FUTEX_OP_CMP_GT 0 ", 4, 0),
        (b"  FUTEX_OP_CMP_GE 0 ", 5, 0),
        (b"  FUTEX_OP_CMP_GT 4095 ", 4, 4095),
    ] {
        let all = [
            Sleeper::on(&FROM),
            Sleeper::on(&FROM),
            Sleeper::on(&MOVED),
            Sleeper::on(&MOVED),
        ];
        let threads = begin(&all);
        let does = encoded(1, 1, compares, to);
        say(
            words,
            call(
                FUTEX,
                [FROM.at(), WAKE_OP | PRIVATE, 1, 1, MOVED.at(), does],
            ),
        );
        say(b"    the first number has so many left ", FROM.wake(ALL));
        say(b"    the second ", MOVED.wake(ALL));
        MOVED.set(0);
        threads.into_iter().for_each(Thread::join);
    }
    title(b"somebody sleeps for a millisecond, and nobody wakes them");
    let soon = MILLISECOND;
    let one = Sleeper {
        time: time(&soon),
        ..Sleeper::on(&FROM)
    };
    one.begin().join();
    say(b"    the sleeper's answer ", one.answer());
}

/// After a `fork`, both have a page together, and each has its own variables.
fn processes() {
    let args = [0, PAGE as u64, 3, 0x21, u64::MAX, 0];
    let page = must(call(MMAP, args));
    // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
    let (together, back) = unsafe { &*(page as *const (Word, Back)) };
    let own = Word::new(0);
    let wait = |word: &Word, private: u64| call(FUTEX, [word.at(), WAIT | private, 0]);
    let wake = |word: &Word, private: u64| call(FUTEX, [word.at(), WAKE | private, ALL]);
    title(b"a child sleeps on a number that both have");
    let child = fork();
    if child == 0 {
        back.is(wait(together, 0));
        exit(0)
    }
    together.has(1, 0, back);
    say(
        b"  its parent wakes it with FUTEX_PRIVATE_FLAG ",
        wake(together, PRIVATE),
    );
    title(b"  and without");
    let woken = wake(together, 0);
    say(b"  so many are awake ", woken);
    if woken < 1 {
        stop(b"  nobody has woken the child: ", woken)
    }
    ended(child, 0);
    say(b"  the child's answer ", back.answer());
    title(b"a child sleeps on a number of its own, at the same address");
    let ready = Pipe::new();
    let child = fork();
    if child == 0 {
        extern "C" fn sleeps(own: u64) {
            // SAFETY: the word is on the first thread's stack, which waits for this one.
            let own = unsafe { &*(own as *const Word) };
            BACK.is(call(FUTEX, [own.at(), WAIT, 0]));
        }
        let thread = Thread::new(sleeps, &raw const own as u64);
        own.has(1, 0, &BACK);
        ready.writer().give(1);
        // Its parent has asked when this comes.
        together.set(1);
        until(|| together.get() == 2);
        say(b"  another thread of the child wakes it ", wake(&own, 0));
        thread.join();
        exit(0)
    }
    ready.reader().take();
    say(b"  its parent wakes it ", wake(&own, 0));
    until(|| together.get() == 1);
    together.set(2);
    ended(child, 0);
}
/// A child has a lock that both have, and its parent waits for it.
fn locks_of_processes() {
    let args = [0, PAGE as u64, 3, 0x21, u64::MAX, 0];
    let page = must(call(MMAP, args));
    // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
    let lock = unsafe { &*(page as *const Word) };
    let does = |what: u64| call(FUTEX, [lock.at(), what]);
    let me = must(call(GETTID, [])) as u32;
    for (words, ends) in [
        (
            &b"a child has a lock, and gives it back when its parent sleeps"[..],
            false,
        ),
        (b"a child has a lock, and ends when its parent sleeps", true),
    ] {
        title(words);
        lock.set(0);
        let ready = Pipe::new();
        let child = fork();
        if child == 0 {
            must(does(LOCK_PI));
            ready.writer().give(1);
            // Only when somebody sleeps, FUTEX_WAKE says that this isn't the way to wake them.
            until(|| call(FUTEX, [lock.at(), WAKE, 1]) != 0);
            if !ends {
                must(does(UNLOCK_PI));
            }
            exit(0)
        }
        ready.reader().take();
        say(b"  FUTEX_TRYLOCK_PI ", does(TRYLOCK_PI));
        // If this one doesn't sleep, the child waits for that in vain.
        say_must(b"  FUTEX_LOCK_PI ", does(LOCK_PI));
        let word = lock.get() as u32;
        say(b"    it's this process's ", (word & TID == me).into());
        say(
            b"    FUTEX_OWNER_DIED ",
            (word & FUTEX_OWNER_DIED != 0).into(),
        );
        say(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
        ended(child, 0);
    }
}

const SA_RESTART: u64 = 0x1000_0000;
fn signals() {
    let long: Time = [1000, 0];
    let word = Word::new(0);
    // Without this, the child below ends early, and its parent sleeps for ever.
    must(call(SCHED_YIELD, []));
    block_only(NONE_AT_ALL);
    for (words, does) in [
        (&b"FUTEX_WAIT"[..], WAIT),
        (b"FUTEX_WAIT_BITSET", WAIT_BITSET),
    ] {
        title(words);
        let wait = |time: u64| {
            let caller = Caller::new(SIGUSR1);
            let answer = call(FUTEX, [word.at(), does, 0, time, 0, EVERY_BIT]);
            caller.enough();
            answer
        };
        let counts = Counts::new();
        counts.action(0).set(SIGUSR1);
        say(
            b"  a handler hears a signal, again and again ",
            wait(FOR_EVER),
        );
        let time_left = if does == WAIT {
            long
        } else {
            [i64::MAX / 2_000_000_000, 0]
        };
        say(b"  and there is a long time ", wait(time(&time_left)));
        counts.action(SA_RESTART).set(SIGUSR1);
        say(
            b"  with SA_RESTART, and there is a long time ",
            wait(time(&time_left)),
        );
        // It goes on with that until somebody wakes it.
        let args = [0, PAGE as u64, 3, 0x21, u64::MAX, 0];
        let page = must(call(MMAP, args));
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
        let together = unsafe { &*(page as *const Word) };
        let caller = Caller::new(SIGUSR1);
        let child = fork();
        if child == 0 {
            counts.wait_for_more(20);
            // Whoever sleeps already is woken, and whoever doesn't sees another number.
            // If the call has come back too early, there is a 2 already, and that stays.
            let _ = together
                .0
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst);
            until(|| must(call(FUTEX, [together.at(), WAKE, 1])) != 0 || together.get() == 2);
            exit(0)
        }
        let answer = call(FUTEX, [together.at(), does, 0, FOR_EVER, 0, EVERY_BIT]);
        together.set(2);
        ended(child, 0);
        caller.enough();
        // -11: a signal has come just then, and the call has begun again after the number has changed.
        let is_right = answer == 0 || answer == -11;
        say(
            b"  with SA_RESTART, and somebody wakes it. It's 0 or -11: ",
            if is_right { 1 } else { answer },
        );
    }
}
/// Locks, and a handler that hears signals while this thread waits. The other thread blocks them.
fn waits_for_a_lock() {
    const EAGAIN: i64 = -11;
    must(call(SCHED_YIELD, []));
    static DONE: Word = Word::new(0);
    extern "C" fn owns(counts: u64) {
        // SAFETY: it's there until this thread has ended.
        let counts = unsafe { *(counts as *const Counts) };
        must(call(FUTEX, [GOAL.at(), LOCK_PI | PRIVATE]));
        DONE.set(1);
        until(|| GOAL.wake(1) != 0);
        counts.wait_for_more(20);
        must(call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]));
    }
    extern "C" fn moves(counts: u64) {
        // SAFETY: it's there until this thread has ended.
        let counts = unsafe { *(counts as *const Counts) };
        counts.wait_for_more(20);
        // Whoever has stopped to sleep can't be moved.
        until(|| match requeue(1, GOAL.at(), 0) {
            // A signal has just taken the sleeper away.
            0 | EAGAIN => DONE.get() == 2,
            answer => must(answer) != 0,
        });
        DONE.set(3);
    }
    let counts = Counts::new();
    let begin = |does: extern "C" fn(u64)| {
        block_only(only(SIGUSR1));
        let thread = Thread::new(does, &raw const counts as u64);
        block_only(NONE_AT_ALL);
        thread
    };
    for (words, flags) in [
        (&b"locks, and a handler hears signals"[..], 0),
        (b"  with SA_RESTART", SA_RESTART),
    ] {
        title(words);
        counts.action(flags).set(SIGUSR1);
        let owner = begin(owns);
        DONE.is(1);
        let caller = Caller::new(SIGUSR1);
        // If this one doesn't sleep, the owner waits for that in vain.
        say_must(
            b"    FUTEX_LOCK_PI ",
            call(FUTEX, [GOAL.at(), LOCK_PI | PRIVATE]),
        );
        caller.enough();
        owner.join();
        say(
            b"      FUTEX_UNLOCK_PI ",
            call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]),
        );
        DONE.set(0);
        let mover = begin(moves);
        let caller = Caller::new(SIGUSR1);
        let does = WAIT_REQUEUE_PI | PRIVATE;
        let answer = call(FUTEX, [FROM.at(), does, 0, FOR_EVER, GOAL.at()]);
        // The mover may have finished. If it hasn't, it counts signals still.
        let _ = DONE
            .0
            .compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst);
        DONE.is(3);
        caller.enough();
        mover.join();
        say(b"    FUTEX_WAIT_REQUEUE_PI ", answer);
        let owns = GOAL.get() != 0;
        say(b"      it has the lock ", owns.into());
        if owns {
            must(call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]));
        }
        DONE.set(0);
    }
}

const FUTEX_WAITERS: u32 = 1 << 31;
const FUTEX_OWNER_DIED: u32 = 1 << 30;
const TID: u32 = (1 << 30) - 1;
/// A thread's list of the locks that it has: the first one, how far the number is from there, and the one that it is about to take.
#[repr(C)]
struct List {
    first: u64,
    offset: i64,
    pending: u64,
}
/// A lock in that list. It says where the next one is.
#[repr(C)]
struct Lock {
    next: u64,
    word: Word,
}
struct Locks {
    list: List,
    locks: [Lock; 4],
}
fn robust() {
    static mut LOCKS: Locks = Locks {
        list: List {
            first: 0,
            offset: 8,
            pending: 0,
        },
        locks: [const {
            Lock {
                next: 0,
                word: Word::new(0),
            }
        }; 4],
    };
    /// It takes three of them and is about to take the last one. Then it ends, and gives none back.
    extern "C" fn takes(end: u64) {
        let me = must(call(GETTID, [])) as u32;
        // SAFETY: the first thread waits until this one has gone.
        let all = unsafe { &mut *(&raw mut LOCKS) };
        let list = &raw const all.list as u64;
        let at = all.locks.each_ref().map(|lock| &raw const *lock as u64);
        all.list.first = at[0];
        all.locks[0].next = at[1];
        all.locks[1].next = at[2];
        all.locks[2].next = list;
        all.list.pending = at[3];
        all.locks[0].word.set(me);
        // Somebody waits for this one.
        all.locks[1].word.set(me | FUTEX_WAITERS);
        // This one belongs to somebody else.
        all.locks[2].word.set(me + 1);
        all.locks[3].word.set(me);
        must(call(SET_ROBUST_LIST, [list, size_of::<List>() as u64]));
        if end != 0 {
            exit(0)
        }
    }
    title(b"a thread ends, and has locks");
    Thread::new(takes, 0).join();
    // SAFETY: that thread has gone.
    let locks = unsafe { &(*(&raw const LOCKS)).locks };
    for (words, lock) in [
        (&b"  its lock"[..], &locks[0]),
        (b"  its lock, and somebody waits for it", &locks[1]),
        (b"  somebody else's", &locks[2]),
        (b"  the one that it is about to take", &locks[3]),
    ] {
        let word = lock.word.get() as u32;
        title(words);
        say(
            b"    FUTEX_OWNER_DIED ",
            (word & FUTEX_OWNER_DIED != 0).into(),
        );
        say(b"    FUTEX_WAITERS ", (word & FUTEX_WAITERS != 0).into());
        say(b"    there is an owner ", (word & TID != 0).into());
    }
    wakes_one();
}
/// "If there are waiters, one of them is woken": two wait for the lock of a thread that ends.
fn wakes_one() {
    struct Dying {
        lock: Lock,
        list: List,
        go: Word,
    }
    static mut DYING: Dying = Dying {
        lock: Lock {
            next: 0,
            word: Word::new(0),
        },
        list: List {
            first: 0,
            offset: 8,
            pending: 0,
        },
        go: Word::new(0),
    };
    extern "C" fn owns(_: u64) {
        let me = must(call(GETTID, [])) as u32;
        // SAFETY: nobody else writes to the list, and everybody else only looks at the numbers.
        let all = unsafe { &mut *(&raw mut DYING) };
        all.list.first = &raw const all.lock as u64;
        all.lock.next = &raw const all.list as u64;
        all.lock.word.set(me | FUTEX_WAITERS);
        must(call(
            SET_ROBUST_LIST,
            [&raw const all.list as u64, size_of::<List>() as u64],
        ));
        all.go.set(1);
        until(|| all.go.get() == 2);
    }
    extern "C" fn waits(expected: u64) {
        // SAFETY: it stays there.
        let word = unsafe { &(*(&raw const DYING)).lock.word };
        BACK.is(call(FUTEX, [word.at(), WAIT, expected]));
    }
    // SAFETY: these numbers are for all threads.
    let (word, go) = unsafe { (&(*(&raw const DYING)).lock.word, &(*(&raw const DYING)).go) };
    title(b"two sleep, and the owner ends");
    let owner = Thread::new(owns, 0);
    until(|| go.get() == 1);
    let expected = word.get() as u64;
    BACK.begin();
    let both = [(); 2].map(|()| Thread::new(waits, expected));
    word.has(2, 0, &BACK);
    go.set(2);
    owner.join();
    say(
        b"  so many sleep still ",
        call(FUTEX, [word.at(), WAKE, ALL]),
    );
    say(
        b"  FUTEX_OWNER_DIED ",
        (word.get() as u32 & FUTEX_OWNER_DIED != 0).into(),
    );
    both.into_iter().for_each(Thread::join);
}

fn pi() {
    static LOCK: Word = Word::new(0);
    let me = must(call(GETTID, [])) as u32;
    let does = |what: u64| call(FUTEX, [LOCK.at(), what | PRIVATE]);
    let say_lock = || {
        let word = LOCK.get() as u32;
        say(b"    it's this thread's ", (word & TID == me).into());
        say(b"    it's nobody's ", (word == 0).into());
        say(b"    FUTEX_WAITERS ", (word & FUTEX_WAITERS != 0).into());
    };
    title(b"a lock that is free");
    for (words, what) in [
        (&b"  FUTEX_LOCK_PI "[..], LOCK_PI),
        (b"  FUTEX_LOCK_PI2 ", LOCK_PI2),
        (b"  FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
    ] {
        say(words, does(what));
        say_lock();
        say(b"    once more ", does(what));
        // Another thread wants it below.
        say_must(b"    FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
        say_lock();
    }
    say(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    title(b"a second thread has it, and gives it back when this one sleeps");
    static STEP: Word = Word::new(0);
    extern "C" fn owns(_: u64) {
        must(call(FUTEX, [LOCK.at(), LOCK_PI | PRIVATE]));
        STEP.set(1);
        // FUTEX_WAITERS is there after FUTEX_TRYLOCK_PI too, and then nobody waits yet.
        until(|| LOCK.wake(1) != 0);
        must(call(FUTEX, [LOCK.at(), UNLOCK_PI | PRIVATE]));
    }
    let owner = Thread::new(owns, 0);
    STEP.is(1);
    say(b"  FUTEX_TRYLOCK_PI ", does(TRYLOCK_PI));
    say(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    say(b"  FUTEX_LOCK_PI ", does(LOCK_PI));
    say(
        b"    it's this thread's ",
        (LOCK.get() as u32 & TID == me).into(),
    );
    owner.join();
    say(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    say_lock();
    for (words, word) in [
        (&b"it has an owner that there isn't"[..], NOBODY as u32),
        (
            b"its owner has died, and nobody has it: FUTEX_OWNER_DIED",
            FUTEX_OWNER_DIED,
        ),
        (b"nobody has it, and FUTEX_WAITERS is there", FUTEX_WAITERS),
    ] {
        title(words);
        for (words, what) in [
            (&b"  FUTEX_LOCK_PI "[..], LOCK_PI),
            (b"  FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
        ] {
            LOCK.set(word);
            let answer = does(what);
            say(words, answer);
            let word = LOCK.get() as u32;
            say(b"    it's this thread's ", (word & TID == me).into());
            say(
                b"    FUTEX_OWNER_DIED ",
                (word & FUTEX_OWNER_DIED != 0).into(),
            );
            if answer == 0 {
                say(b"    FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
            }
        }
    }
    title(b"its owner ends while this thread sleeps");
    extern "C" fn dies(_: u64) {
        must(call(FUTEX, [LOCK.at(), LOCK_PI | PRIVATE]));
        STEP.set(2);
        // FUTEX_WAITERS comes before Linux knows whom the other thread waits for. FUTEX_WAKE finds it only once it's in the queue, and
        // says that this isn't the way to wake it.
        until(|| LOCK.wake(1) != 0);
    }
    LOCK.set(0);
    let owner = Thread::new(dies, 0);
    STEP.is(2);
    say(b"  FUTEX_LOCK_PI ", does(LOCK_PI));
    say(
        b"    it's this thread's ",
        (LOCK.get() as u32 & TID == me).into(),
    );
    say(
        b"    FUTEX_OWNER_DIED ",
        (LOCK.get() as u32 & FUTEX_OWNER_DIED != 0).into(),
    );
    owner.join();
    say(b"    FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    title(b"somebody sleeps on it with FUTEX_WAIT");
    LOCK.set(0);
    must(does(LOCK_PI));
    let all = [Sleeper {
        value: me.into(),
        ..Sleeper::on(&LOCK)
    }];
    let threads = begin(&all);
    say(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    say(
        b"    it's this thread's ",
        (LOCK.get() as u32 & TID == me).into(),
    );
    say(b"  FUTEX_WAKE ", LOCK.wake(1));
    end(&all, threads);
    LOCK.set(0);
}
/// How long somebody waits for a lock. The time is a moment. For FUTEX_LOCK_PI it's always one of CLOCK_REALTIME.
fn locks_with_a_time() {
    static LOCK: Word = Word::new(0);
    static STEP: Word = Word::new(0);
    extern "C" fn owns(_: u64) {
        must(call(FUTEX, [LOCK.at(), LOCK_PI | PRIVATE]));
        STEP.set(1);
        STEP.is(2);
        must(call(FUTEX, [LOCK.at(), UNLOCK_PI | PRIVATE]));
    }
    let locks = |does: u64, time: u64| call(FUTEX, [LOCK.at(), does | PRIVATE, 0, time]);
    let bad = [-1, 0];
    title(b"the lock is free, and the time is -1 second");
    for (words, does) in [
        (&b"  FUTEX_LOCK_PI "[..], LOCK_PI),
        (b"  FUTEX_LOCK_PI2 ", LOCK_PI2),
    ] {
        LOCK.set(0);
        say(words, locks(does, time(&bad)));
        say(b"    nobody has it ", (LOCK.get() == 0).into());
    }
    LOCK.set(0);
    let owner = Thread::new(owns, 0);
    STEP.is(1);
    for (words, does, clock) in [
        (
            &b"another thread has it. FUTEX_LOCK_PI"[..],
            LOCK_PI,
            REALTIME,
        ),
        (b"FUTEX_LOCK_PI2", LOCK_PI2, MONOTONIC),
        (
            b"FUTEX_LOCK_PI2 and FUTEX_CLOCK_REALTIME",
            LOCK_PI2 | CLOCK_REALTIME,
            REALTIME,
        ),
    ] {
        title(words);
        let end = time_by(clock) + 1_000_000;
        say(
            b"  until in a millisecond ",
            locks(does, time(&moment(end))),
        );
        say(b"    it's so late ", (time_by(clock) >= end).into());
        say(b"  until long ago ", locks(does, time(&AT_ONCE)));
        say(b"  -1 second ", locks(does, time(&bad)));
        say(
            b"  10^9 nanoseconds ",
            locks(does, time(&[0, 1_000_000_000])),
        );
        say(b"  a time nowhere ", locks(does, NOWHERE));
        say(
            b"  FUTEX_WAITERS ",
            (LOCK.get() as u32 & FUTEX_WAITERS != 0).into(),
        );
    }
    // By CLOCK_REALTIME, that was long ago.
    let far = moment(time_by(MONOTONIC) + 1_000_000_000_000);
    say(
        b"FUTEX_LOCK_PI, until in 1000 seconds by CLOCK_MONOTONIC ",
        locks(LOCK_PI, time(&far)),
    );
    say(
        b"FUTEX_LOCK_PI and FUTEX_CLOCK_REALTIME ",
        locks(LOCK_PI | CLOCK_REALTIME, time(&AT_ONCE)),
    );
    say(
        b"FUTEX_TRYLOCK_PI, and a time nowhere ",
        locks(TRYLOCK_PI, NOWHERE),
    );
    STEP.set(2);
    owner.join();
    say(
        b"its owner gives it back. Nobody has it ",
        (LOCK.get() == 0).into(),
    );
}

/// Waits for this lock, and gives it back.
extern "C" fn takes(lock: u64) {
    must(call(FUTEX, [lock, LOCK_PI | PRIVATE]));
    must(call(FUTEX, [lock, UNLOCK_PI | PRIVATE]));
}
/// A thread that waits for this lock. Somebody has it, and gives it back later. It's in the queue when this comes back: only then
/// FUTEX_WAKE says that this isn't the way to wake it.
fn waits_for(lock: &'static Word) -> Thread {
    let thread = Thread::new(takes, lock.at());
    until(|| lock.wake(1) != 0);
    thread
}
/// The way that locks are meant for: nobody asks the kernel for one that is free.
fn locks_by_hand() {
    static LOCK: Word = Word::new(0);
    static STEP: Word = Word::new(0);
    extern "C" fn owns(_: u64) {
        LOCK.set(must(call(GETTID, [])) as u32);
        STEP.set(1);
        until(|| LOCK.wake(1) != 0);
        must(call(FUTEX, [LOCK.at(), UNLOCK_PI | PRIVATE]));
    }
    let me = must(call(GETTID, [])) as u32;
    title(b"a thread has written its number there itself, and gives it back when this one sleeps");
    let owner = Thread::new(owns, 0);
    STEP.is(1);
    say(
        b"  FUTEX_TRYLOCK_PI ",
        call(FUTEX, [LOCK.at(), TRYLOCK_PI | PRIVATE]),
    );
    say(
        b"  FUTEX_LOCK_PI ",
        call(FUTEX, [LOCK.at(), LOCK_PI | PRIVATE]),
    );
    say(
        b"    it's this thread's ",
        (LOCK.get() as u32 & TID == me).into(),
    );
    owner.join();
    title(b"this thread has it, and two wait");
    let both = [waits_for(&LOCK), waits_for(&LOCK)];
    say_must(
        b"  FUTEX_UNLOCK_PI ",
        call(FUTEX, [LOCK.at(), UNLOCK_PI | PRIVATE]),
    );
    both.into_iter().for_each(Thread::join);
    say(
        b"    both had it, and nobody has it now ",
        (LOCK.get() == 0).into(),
    );
}
/// This thread has one lock and the other thread has the other one. Then each wants both.
fn each_waits_for_the_other() {
    static FIRST: Word = Word::new(0);
    static SECOND: Word = Word::new(0);
    extern "C" fn takes_both(_: u64) {
        must(call(FUTEX, [SECOND.at(), LOCK_PI | PRIVATE]));
        let does = WAIT_REQUEUE_PI | PRIVATE;
        must(call(FUTEX, [FROM.at(), does, 0, FOR_EVER, FIRST.at()]));
        for lock in [&FIRST, &SECOND] {
            must(call(FUTEX, [lock.at(), UNLOCK_PI | PRIVATE]));
        }
    }
    title(b"another thread has a lock and waits for this one's, and this one wants that lock");
    must(call(FUTEX, [FIRST.at(), LOCK_PI | PRIVATE]));
    BACK.begin();
    let thread = Thread::new(takes_both, 0);
    // Whoever comes last hears EDEADLK, and here that has to be this thread. If the other one asked for the lock by itself, nobody could say
    // when Linux knows that it waits. So it sleeps somewhere else, and this thread puts it into the queue for its lock.
    must(until_it_sleeps(|| requeue(1, FIRST.at(), 0)));
    for (words, does) in [
        (&b"  FUTEX_LOCK_PI "[..], LOCK_PI),
        (b"  FUTEX_LOCK_PI2 ", LOCK_PI2),
        (b"  FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
    ] {
        say(words, call(FUTEX, [SECOND.at(), does | PRIVATE]));
    }
    say_must(
        b"  this one gives its lock back ",
        call(FUTEX, [FIRST.at(), UNLOCK_PI | PRIVATE]),
    );
    thread.join();
    say(
        b"    nobody has them ",
        (FIRST.get() == 0 && SECOND.get() == 0).into(),
    );
}
/// What the operations for locks say about an address.
fn addresses_of_locks() {
    const MMAP_PRIVATE: u64 = 0x22;
    let page = |rights: u64| {
        must(call(
            MMAP,
            [0, PAGE as u64, rights, MMAP_PRIVATE, u64::MAX, 0],
        ))
    };
    let (nothing, only_to_read, good) = (page(0), page(1), page(3));
    let over = time(&AT_ONCE);
    for (words, at) in [
        (&b"a good address"[..], good),
        (b"one that is no multiple of 4", good + 2),
        (b"address 0", 0),
        (b"nowhere", NOWHERE),
        (b"in the kernel", KERNELS),
        (b"a page that nobody may use", nothing),
        (b"a page that one may only read", only_to_read),
    ] {
        title(words);
        for (words, private) in [
            (&b"  with FUTEX_PRIVATE_FLAG"[..], PRIVATE),
            (b"  without", 0),
        ] {
            title(words);
            for (words, does) in [
                (&b"    FUTEX_LOCK_PI "[..], LOCK_PI),
                (b"    FUTEX_LOCK_PI2 ", LOCK_PI2),
                (b"    FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
            ] {
                say(words, call(FUTEX, [at, does | private]));
                say(
                    b"      FUTEX_UNLOCK_PI ",
                    call(FUTEX, [at, UNLOCK_PI | private]),
                );
            }
            // Its second number is the good one, or the other way round.
            say(
                b"    FUTEX_WAIT_REQUEUE_PI from there ",
                call(FUTEX, [at, WAIT_REQUEUE_PI | private, 0, over, good + 8]),
            );
            say(
                b"    FUTEX_CMP_REQUEUE_PI from there ",
                call(FUTEX, [at, CMP_REQUEUE_PI | private, 1, 1, good + 8]),
            );
        }
    }
}
/// Who waits in one way can't be woken in another.
fn ways_that_dont_fit() {
    static LOCK: Word = Word::new(0);
    static OTHER: Word = Word::new(0);
    let does = |what: u64| {
        call(
            FUTEX,
            [LOCK.at(), what | PRIVATE, 1, 1, OTHER.at(), EVERY_BIT],
        )
    };
    title(b"FUTEX_CLOCK_REALTIME");
    for (words, what) in [
        (&b"  FUTEX_UNLOCK_PI "[..], UNLOCK_PI),
        (b"  FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
        (b"  FUTEX_CMP_REQUEUE_PI ", CMP_REQUEUE_PI),
    ] {
        say(words, does(what | CLOCK_REALTIME));
    }
    title(b"a thread waits for this one's lock");
    must(does(TRYLOCK_PI));
    let thread = waits_for(&LOCK);
    let value = LOCK.get() as u64;
    for (words, what) in [
        (&b"  FUTEX_WAKE "[..], WAKE),
        (b"  FUTEX_WAKE_BITSET ", WAKE_BITSET),
        (b"  FUTEX_REQUEUE ", REQUEUE),
    ] {
        say(words, does(what));
    }
    for (words, what) in [
        (&b"  FUTEX_CMP_REQUEUE "[..], CMP_REQUEUE),
        (b"  FUTEX_CMP_REQUEUE_PI ", CMP_REQUEUE_PI),
    ] {
        say(
            words,
            call(FUTEX, [LOCK.at(), what | PRIVATE, 1, 1, OTHER.at(), value]),
        );
    }
    // It adds 0, and wakes if it's not 0.
    let adds_none = encoded(1, 0, 1, 0);
    say(
        b"  FUTEX_WAKE_OP ",
        call(
            FUTEX,
            [LOCK.at(), WAKE_OP | PRIVATE, 1, 1, OTHER.at(), adds_none],
        ),
    );
    say(
        b"  FUTEX_WAKE_OP, and it is the second number ",
        call(
            FUTEX,
            [OTHER.at(), WAKE_OP | PRIVATE, 1, 1, LOCK.at(), adds_none],
        ),
    );
    say_must(b"  FUTEX_UNLOCK_PI ", does(UNLOCK_PI));
    thread.join();
    say(b"    nobody has it ", (LOCK.get() == 0).into());
    title(b"a thread sleeps with FUTEX_WAIT, and nobody has the lock");
    let all = [Sleeper::on(&LOCK)];
    let threads = begin(&all);
    for (words, what) in [
        (&b"  FUTEX_LOCK_PI "[..], LOCK_PI),
        (b"  FUTEX_LOCK_PI2 ", LOCK_PI2),
        (b"  FUTEX_TRYLOCK_PI ", TRYLOCK_PI),
    ] {
        say(words, call(FUTEX, [LOCK.at(), what | PRIVATE]));
        say(b"    nobody has it ", (LOCK.get() == 0).into());
    }
    say(
        b"  FUTEX_CMP_REQUEUE_PI ",
        call(
            FUTEX,
            [LOCK.at(), CMP_REQUEUE_PI | PRIVATE, 1, 1, OTHER.at(), 0],
        ),
    );
    say(b"  FUTEX_WAKE ", LOCK.wake(ALL));
    end(&all, threads);
}

/// The lock that threads are moved to from [`FROM`].
static GOAL: Word = Word::new(0);
static ANSWER: AtomicU32 = AtomicU32::new(0);
/// So many had the lock after they were moved.
static HAD: AtomicU32 = AtomicU32::new(0);
/// Sleeps on `FROM` until it has the lock. It takes the lock before, if it's asked to.
extern "C" fn sleeps_for_the_goal(takes_it_before: u64) {
    if takes_it_before != 0 {
        must(call(FUTEX, [GOAL.at(), LOCK_PI | PRIVATE]));
    }
    let does = WAIT_REQUEUE_PI | PRIVATE;
    let answer = call(FUTEX, [FROM.at(), does, 0, FOR_EVER, GOAL.at()]);
    ANSWER.store(answer as u32, Ordering::SeqCst);
    BACK.is(answer);
    let me = must(call(GETTID, [])) as u32;
    if GOAL.get() as u32 & TID == me {
        HAD.fetch_add(1, Ordering::SeqCst);
        must(call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]));
    }
}
fn requeue(wake: u64, to: u64, value: u64) -> i64 {
    let does = CMP_REQUEUE_PI | PRIVATE;
    call(FUTEX, [FROM.at(), does, wake, ALL, to, value])
}
/// Asks until somebody is there. Whoever is moved sleeps, so nobody has to know since when.
#[track_caller]
fn until_it_sleeps(does: impl Fn() -> i64) -> i64 {
    until_some(|| {
        let answer = does();
        (answer != 0 || BACK.nobody_yet()).then_some(answer)
    })
}
/// A thread that does [`sleeps_for_the_goal`].
#[track_caller]
fn one_for_the_goal(takes_it_before: u64) -> Thread {
    BACK.begin();
    Thread::new(sleeps_for_the_goal, takes_it_before)
}
fn say_moved(thread: Thread) {
    thread.join();
    let answer = ANSWER.load(Ordering::SeqCst) as i32;
    say(b"    the sleeper's answer ", answer.into());
    say(
        b"      it had the lock ",
        HAD.swap(0, Ordering::SeqCst).into(),
    );
}
/// A thread sleeps on a number, and is moved to a lock from there.
fn moves_to_a_lock() {
    title(b"FUTEX_CMP_REQUEUE_PI, and nobody sleeps");
    say(b"  ", requeue(1, GOAL.at(), 0));
    say(b"  the number is another one ", requeue(1, GOAL.at(), 1));
    say(b"  to wake 0 ", requeue(0, GOAL.at(), 0));
    say(b"  to wake 2 ", requeue(2, GOAL.at(), 0));
    say(b"  from there to there ", requeue(1, FROM.at(), 0));
    say(b"  to nowhere ", requeue(1, NOWHERE, 0));
    say(
        b"  to an address that is no multiple of 4 ",
        requeue(1, GOAL.at() + 2, 0),
    );
    title(b"FUTEX_WAIT_REQUEUE_PI, and nobody comes");
    let wait = |value: u64, until: u64, to: u64| {
        call(
            FUTEX,
            [FROM.at(), WAIT_REQUEUE_PI | PRIVATE, value, until, to],
        )
    };
    let (over, bad) = ([0, 0], [-1, 0]);
    say(b"  its time is over ", wait(0, time(&over), GOAL.at()));
    say(
        b"  the number is another one ",
        wait(1, time(&over), GOAL.at()),
    );
    say(b"  -1 second ", wait(0, time(&bad), GOAL.at()));
    say(b"  a time nowhere ", wait(0, NOWHERE, GOAL.at()));
    for (words, clock, realtime) in [
        (&b"  until in a millisecond "[..], MONOTONIC, 0),
        (b"    by CLOCK_REALTIME ", REALTIME, CLOCK_REALTIME),
    ] {
        let end = time_by(clock) + 1_000_000;
        let until = moment(end);
        let does = WAIT_REQUEUE_PI | PRIVATE | realtime;
        say(
            words,
            call(FUTEX, [FROM.at(), does, 0, time(&until), GOAL.at()]),
        );
        say(b"      it's so late ", (time_by(clock) >= end).into());
    }
    say(b"  from there to there ", wait(0, time(&over), FROM.at()));
    say(b"  to nowhere ", wait(0, time(&over), NOWHERE));
    say(
        b"  to an address that is no multiple of 4 ",
        wait(0, time(&over), GOAL.at() + 2),
    );
    title(b"a thread sleeps. The lock is free");
    let thread = one_for_the_goal(0);
    say_must(
        b"  so many are moved or woken ",
        until_it_sleeps(|| requeue(1, GOAL.at(), 0)),
    );
    say_moved(thread);
    title(b"a thread sleeps, and this one has the lock");
    must(call(FUTEX, [GOAL.at(), LOCK_PI | PRIVATE]));
    let thread = one_for_the_goal(0);
    say_must(
        b"  so many are moved or woken ",
        until_it_sleeps(|| requeue(1, GOAL.at(), 0)),
    );
    say(
        b"    FUTEX_WAITERS ",
        (GOAL.get() as u32 & FUTEX_WAITERS != 0).into(),
    );
    say(
        b"  FUTEX_UNLOCK_PI ",
        call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]),
    );
    say_moved(thread);
    title(b"a thread sleeps, and somebody uses FUTEX_WAKE");
    let thread = one_for_the_goal(0);
    let woken = until_it_sleeps(|| FROM.wake(1));
    say(b"  ", woken);
    if woken < 0 {
        say_must(
            b"  it sleeps still. So many are moved or woken ",
            until_it_sleeps(|| requeue(1, GOAL.at(), 0)),
        );
    }
    say_moved(thread);
    title(b"three sleep, and this one has the lock");
    must(call(FUTEX, [GOAL.at(), LOCK_PI | PRIVATE]));
    let three = [(); 3].map(|()| one_for_the_goal(0));
    let mut moved = 0;
    while moved < 3 {
        moved += must(until_it_sleeps(|| requeue(1, GOAL.at(), 0)));
    }
    say(b"  so many are moved or woken ", moved as i64);
    say(
        b"  so many had the lock ",
        HAD.load(Ordering::SeqCst).into(),
    );
    say(
        b"  FUTEX_UNLOCK_PI ",
        call(FUTEX, [GOAL.at(), UNLOCK_PI | PRIVATE]),
    );
    three.into_iter().for_each(Thread::join);
    say(
        b"    so many had the lock ",
        HAD.swap(0, Ordering::SeqCst).into(),
    );
    say(b"    nobody has it now ", (GOAL.get() == 0).into());
}
/// Somebody sleeps, and can't be moved like this.
fn moves_that_dont_fit() {
    static OTHER: Word = Word::new(0);
    // Whoever hasn't been moved goes on to sleep, and is moved now.
    let then = |answer: i64, thread: Thread| {
        if answer < 0 {
            say_must(
                b"  and then: so many are moved or woken ",
                until_it_sleeps(|| requeue(1, GOAL.at(), 0)),
            );
        }
        say_moved(thread);
    };
    title(b"a thread sleeps for another lock");
    let thread = one_for_the_goal(0);
    let answer = until_it_sleeps(|| requeue(1, OTHER.at(), 0));
    say(b"  FUTEX_CMP_REQUEUE_PI ", answer);
    then(answer, thread);
    title(b"the lock has an owner that there isn't");
    GOAL.set(NOBODY as u32);
    let thread = one_for_the_goal(0);
    let answer = until_it_sleeps(|| requeue(1, GOAL.at(), 0));
    say(b"  FUTEX_CMP_REQUEUE_PI ", answer);
    GOAL.set(0);
    then(answer, thread);
    title(b"the thread that sleeps has the lock itself");
    let thread = one_for_the_goal(1);
    let answer = until_it_sleeps(|| requeue(1, GOAL.at(), 0));
    say(b"  FUTEX_CMP_REQUEUE_PI ", answer);
    GOAL.set(0);
    then(answer, thread);
    title(b"somebody sleeps on the lock with FUTEX_WAIT");
    let all = [Sleeper::on(&GOAL)];
    let threads = begin(&all);
    let thread = one_for_the_goal(0);
    let answer = until_it_sleeps(|| requeue(1, GOAL.at(), 0));
    say(b"  FUTEX_CMP_REQUEUE_PI ", answer);
    say(b"  FUTEX_WAKE ", GOAL.wake(ALL));
    end(&all, threads);
    then(answer, thread);
    title(b"a thread sleeps for a lock, and is asked for in other ways");
    let thread = one_for_the_goal(0);
    let ask = |does: u64| call(FUTEX, [FROM.at(), does | PRIVATE, 1, 1, OTHER.at(), 0]);
    say(b"  FUTEX_REQUEUE ", until_it_sleeps(|| ask(REQUEUE)));
    say(b"  FUTEX_CMP_REQUEUE ", ask(CMP_REQUEUE));
    say(b"  FUTEX_WAKE_OP ", ask(WAKE_OP));
    then(-1, thread);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            waits_alone();
            addresses();
            others_alone();
            wake_op();
        }
        b"threads" => threads(),
        b"processes" => processes(),
        b"signals" => signals(),
        b"pi-processes" => locks_of_processes(),
        b"pi-signals" => waits_for_a_lock(),
        b"robust" => robust(),
        b"pi" => {
            pi();
            locks_by_hand();
            each_waits_for_the_other();
            locks_with_a_time();
            moves_to_a_lock();
        }
        b"pi-mistakes" => {
            addresses_of_locks();
            ways_that_dont_fit();
            moves_that_dont_fit();
        }
        _ => no_such_part(),
    }
}
