#![no_std]
#![no_main]

//! What programs make of futexes: a lock, a condition and a barrier, as every C library and every language has them. futex(7) says how: the
//! number is changed without the kernel, and only whoever has to wait or to wake calls it. `futex` and its like ask what each call does.
//! Here many threads do all of that at once, and one wake-up that gets lost is enough to stop them.
//!
//! Each wait has a limit of 20 seconds. Nobody ever waits that long, so whoever does says that a wake-up is lost.
//!
//! - `futex_locks` asks about threads, with FUTEX_PRIVATE_FLAG.
//! - `futex_locks processes` asks the same about processes that have the numbers in shared memory.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const EAGAIN: i64 = -11;
const PRIVATE: u64 = 128;
/// So many do the same at once.
const ALL: u64 = 6;

/// 0 if all have the numbers together, and FUTEX_PRIVATE_FLAG if only the threads of a process do.
static KIND: AtomicU64 = AtomicU64::new(0);
/// A number to wait on.
struct Number(AtomicU32);
impl Number {
    fn call(&self, does: u64, args: [u64; 4]) -> i64 {
        let kind = KIND.load(Ordering::Relaxed);
        let [value, time, other, compared] = args;
        let at = &raw const self.0 as u64;
        call(FUTEX, [at, does | kind, value, time, other, compared])
    }
    /// FUTEX_WAIT, if this is there. The answer is whether somebody has woken it.
    #[track_caller]
    fn waits(&self, value: u32) -> bool {
        const WAIT: u64 = 0;
        let time = [20u64, 0];
        match self.call(WAIT, [value.into(), time.as_ptr() as u64, 0, 0]) {
            0 => {
                all().woken.0.fetch_add(1, Ordering::Relaxed);
                true
            }
            EAGAIN => false,
            other => stop(
                b"  a wake-up is lost, or futex has said something else: ",
                other,
            ),
        }
    }
    /// FUTEX_WAKE
    #[track_caller]
    fn wakes(&self, count: u64) {
        const WAKE: u64 = 1;
        must(self.call(WAKE, [count, 0, 0, 0]));
    }
}

/// 0 is free, 1 is taken, and 2 is taken and somebody may wait.
struct Lock(Number);
impl Lock {
    #[track_caller]
    fn takes(&self) {
        let number = &self.0.0;
        if (number.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)).is_err() {
            self.takes_and_others_wait()
        }
    }
    /// Whoever has waited can't know whether it was the last one. So it leaves a 2.
    #[track_caller]
    fn takes_and_others_wait(&self) {
        while self.0.0.swap(2, Ordering::Acquire) != 0 {
            all().waiting.0.fetch_add(1, Ordering::Release);
            self.0.waits(2);
            all().waiting.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    #[track_caller]
    fn gives(&self) {
        if self.0.0.swap(0, Ordering::Release) == 2 {
            self.0.wakes(1)
        }
    }
}
/// Its number is another one after each change.
struct Condition(Number);
impl Condition {
    #[track_caller]
    fn waits(&self, lock: &Lock) {
        let now = self.0.0.load(Ordering::Relaxed);
        lock.gives();
        self.0.waits(now);
        // Others may have moved to the lock with this one.
        lock.takes_and_others_wait()
    }
    #[track_caller]
    fn wakes_one(&self) {
        self.0.0.fetch_add(1, Ordering::Relaxed);
        self.0.wakes(1)
    }
    /// One wakes up, and all others wait for the lock from now on: FUTEX_CMP_REQUEUE. Whoever has the lock calls this.
    #[track_caller]
    fn wakes_all(&self, lock: &Lock) {
        const CMP_REQUEUE: u64 = 4;
        const AS_MANY_AS_THERE_ARE: u64 = i32::MAX as u64;
        let now = self.0.0.fetch_add(1, Ordering::Relaxed) + 1;
        let to = &raw const lock.0.0 as u64;
        must(
            self.0
                .call(CMP_REQUEUE, [1, AS_MANY_AS_THERE_ARE, to, now.into()]),
        );
    }
}

/// What all of them have together. It begins with zeros.
struct Everything {
    /// So often somebody has slept, and was woken.
    woken: Counter,
    /// How many are about to sleep on `lock`, and how many have finished `adds`.
    waiting: Counter,
    done: Counter,
    lock: Lock,
    /// Only whoever has the lock uses these.
    sum: Counter,
    inside: Counter,
    wrong: Counter,
    /// A store with four places.
    has: Counter,
    not_full: Condition,
    not_empty: Condition,
    /// A barrier: how many have come, and how often all have.
    come: Counter,
    rounds: Counter,
    all_have_come: Condition,
}
/// One after the other looks at it and changes it, so it needs no atomic addition: it would show if two did at once.
struct Counter(AtomicU64);
impl Counter {
    fn is(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    fn adds(&self, more: i64) {
        self.0
            .store(self.is().wrapping_add_signed(more), Ordering::Relaxed)
    }
}
static AT: AtomicU64 = AtomicU64::new(0);
fn all() -> &'static Everything {
    // SAFETY: the page is there, is all zeros at first, and everybody uses it as this.
    unsafe { &*(AT.load(Ordering::Relaxed) as *const Everything) }
}

const TIMES: u64 = 1000;
/// Adds one so many times, and gives up its turn in between, so that others have to wait for the lock.
extern "C" fn adds(which: u64) {
    let all = all();
    for round in 0..TIMES {
        all.lock.takes();
        all.inside.adds(1);
        if round % 16 == which {
            while all.done.0.load(Ordering::Acquire) + 1 < ALL
                && all.waiting.0.load(Ordering::Acquire) == 0
            {
                must(call(SCHED_YIELD, []));
            }
            must(call(SCHED_YIELD, []));
        }
        all.wrong.adds((all.inside.is() != 1).into());
        all.sum.adds(1);
        all.inside.adds(-1);
        all.lock.gives();
    }
    all.done.0.fetch_add(1, Ordering::Release);
}
const ROOM: u64 = 4;
/// Half of them put numbers into the store, and the others take them out.
extern "C" fn gives_or_takes(which: u64) {
    let all = all();
    for _ in 0..TIMES {
        all.lock.takes();
        if which.is_multiple_of(2) {
            while all.has.is() == ROOM {
                all.not_full.waits(&all.lock)
            }
            all.has.adds(1);
            all.not_empty.wakes_one();
        } else {
            while all.has.is() == 0 {
                all.not_empty.waits(&all.lock)
            }
            all.has.adds(-1);
            all.sum.adds(1);
            all.not_full.wakes_one();
        }
        all.wrong.adds((all.has.is() > ROOM).into());
        all.lock.gives();
    }
}
/// Nobody goes on before all have come, again and again.
extern "C" fn meets(_: u64) {
    let all = all();
    for round in 0..TIMES {
        all.lock.takes();
        all.wrong.adds((all.rounds.is() != round).into());
        all.come.adds(1);
        if all.come.is() == ALL {
            all.come.adds(-(ALL as i64));
            all.rounds.adds(1);
            all.all_have_come.wakes_all(&all.lock);
        } else {
            while all.rounds.is() == round {
                all.all_have_come.waits(&all.lock)
            }
        }
        all.lock.gives();
    }
}

/// So many do this at once, until so many sleepers have been woken.
fn many(threads: bool, does: extern "C" fn(u64)) {
    const OFTEN: u64 = 200;
    let begun = all().woken.is();
    for _ in 0..200 {
        if threads {
            let threads = core::array::from_fn::<_, { ALL as usize }, _>(|which| {
                Thread::new(does, which as u64)
            });
            threads.into_iter().for_each(Thread::join);
        } else {
            let children = core::array::from_fn::<_, { ALL as usize }, _>(|which| {
                let child = fork();
                if child == 0 {
                    does(which as u64);
                    exit(0)
                }
                child
            });
            children.into_iter().for_each(|child| ended(child, 0));
        }
        ROUNDS.fetch_add(1, Ordering::Relaxed);
        if all().woken.is() - begun >= OFTEN {
            return;
        }
        // The barrier counts its rounds from the beginning each time, and `adds` its finished workers.
        all().rounds.0.store(0, Ordering::Relaxed);
        all().done.0.store(0, Ordering::Relaxed);
    }
    stop(
        b"  too few have slept, only ",
        (all().woken.is() - begun) as i64,
    )
}
/// How often the question was asked.
static ROUNDS: AtomicU64 = AtomicU64::new(0);

fn main(start: Start) {
    let threads = match start.part {
        b"" => true,
        b"processes" => false,
        _ => no_such_part(),
    };
    KIND.store(if threads { PRIVATE } else { 0 }, Ordering::Relaxed);
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    let ask = |words: &[u8], does| {
        title(words);
        AT.store(must(call(MMAP, args)), Ordering::Relaxed);
        ROUNDS.store(0, Ordering::Relaxed);
        many(threads, does);
        ROUNDS.load(Ordering::Relaxed)
    };
    let rounds = ask(b"six add to one number, and have a lock for it", adds);
    let is_right = |count: &Counter, each: u64| i64::from(count.is() == each * TIMES * rounds);
    say(b"  the sum is right ", is_right(&all().sum, ALL));
    say(b"  so often two had the lock ", all().wrong.is() as i64);

    let rounds = ask(
        b"three put something into a store with four places, and three take it out",
        gives_or_takes,
    );
    let is_right = |count: &Counter, each: u64| i64::from(count.is() == each * TIMES * rounds);
    say(
        b"  all of it has been taken ",
        is_right(&all().sum, ALL / 2),
    );
    say(b"  so much is left ", all().has.is() as i64);
    say(
        b"  so often it had too much or too little ",
        all().wrong.is() as i64,
    );

    ask(b"six wait for each other, 1000 times", meets);
    say(
        b"  so often one was in another round ",
        all().wrong.is() as i64,
    );
    say(b"  so many are left ", all().come.is() as i64);
}
