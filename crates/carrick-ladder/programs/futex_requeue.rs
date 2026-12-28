#![no_std]
#![no_main]

//! FUTEX_REQUEUE and FUTEX_CMP_REQUEUE move sleepers from one number to another: futex(2). `futex threads` asks who is woken then, and how
//! many. The page doesn't say what a sleeper keeps of its own call: its time limit, its bits, and whether it may move again. Real Linux
//! has answered that.
//!
//! - `futex_requeue` asks about threads of one process.
//! - `futex_requeue processes` asks about sleepers of another process.
//! - `futex_requeue stopped` stops a sleeper that was moved, and lets it go on.
//!
//! **A wait may begin again, whatever the program does.** Whoever stops a process from outside for a moment ends its waits, and each begins
//! again with the address of its call. So a sleeper that was moved is back at its first number (#5379), and `stopped` makes that happen. The
//! others say the same with it and without:
//! - Whoever moves sleepers says first where they belong ([`Asleep::moves`]), and changes the number that they leave. A wait that begins
//!   again there says EAGAIN, and the sleeper goes where it belongs by itself. Each user of a condition variable has such a loop.
//! - Such a one sleeps nowhere for a moment. So [`Asleep::places`] waits until each is asleep or back, and a last wake is tried until all are.
//!
//! **One thing is left: what a single call answers that finds sleepers,** as in `moved 2`. It finds one fewer if one is on its way just then.
//! With one stop in each run that was 30 in 25,227 runs of the threads. On GitHub's machines something stops a program about once in 500,000
//! runs, so that is one in a few hundred million. If a record from Linux ever has such a number, this is why. Carrick has no such stop.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_futex;
mod shared_signals;
use shared::*;
use shared_futex::{ALL, PRIVATE, Place, sleep_at, still_runs, wake};
use shared_signals::*;

const WAIT_BITSET: u64 = 9;
const REQUEUE: u64 = 3;
const CMP_REQUEUE: u64 = 4;
const WAKE_OP: u64 = 5;
const WAKE_BITSET: u64 = 10;
const EVERY_BIT: u64 = u32::MAX as u64;
const FOR_EVER: u64 = 0;

static FIRST: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);
static THIRD: AtomicU32 = AtomicU32::new(0);
fn at(word: &AtomicU32) -> u64 {
    word.as_ptr() as u64
}
const EAGAIN: i64 = -11;
/// The number at this address. It's there as long as the program runs.
fn number_at(address: u64) -> &'static AtomicU32 {
    // SAFETY: the page is there, the address is a multiple of 4, and everybody uses it as this number.
    unsafe { &*(address as *const AtomicU32) }
}

/// What a sleeper does. A thread and a child of its maker have the same pages behind each [`Place`].
#[derive(Clone, Copy)]
struct Sleeps {
    first: u64,
    private: u64,
    bits: u64,
    /// The address of the number where it belongs, once it has left the first one. 0 if nobody can sleep there yet.
    belongs: Place,
    /// What its call has said in the end, or one of the two below. No call says those.
    said: Place,
}
impl Sleeps {
    /// It doesn't know yet what to call.
    const NOT_YET: usize = 1 << 33;
    const STILL: usize = 1 << 32;
    fn sleeps(self) {
        self.said.is(Sleeps::STILL);
        let (mut address, mut number) = (self.first, 0);
        let answer = loop {
            let does = WAIT_BITSET | self.private;
            match call(FUTEX, [address, does, number, FOR_EVER, 0, self.bits]) {
                EAGAIN => {}
                answer => break answer,
            }
            // The number has changed, so it belongs elsewhere.
            until(|| self.belongs.get() != 0);
            address = self.belongs.get() as u64;
            number = number_at(address).load(Ordering::SeqCst).into();
        };
        self.said.is(answer as usize)
    }
}
enum Who {
    Thread(Thread),
    Child(u64),
}
/// So many who sleep at the first number, and later where they belong.
struct Asleep<const N: usize> {
    all: [(Who, Sleeps); N],
    belongs: Place,
    private: u64,
}
impl<const N: usize> Asleep<N> {
    /// Each wants to hear of its bits. All are asleep when this comes back.
    #[track_caller]
    fn begin(first: u64, private: u64, bits: [u64; N], who: fn(&Sleeps) -> Who) -> Asleep<N> {
        number_at(first).store(0, Ordering::SeqCst);
        let belongs = Place::new();
        let mut so_many = 0;
        let all = bits.map(|bits| {
            let said = Place::new();
            said.is(Sleeps::NOT_YET);
            let what = Sleeps {
                first,
                private,
                bits,
                belongs,
                said,
            };
            let who = who(&what);
            so_many += 1;
            until(|| {
                Sleeps::goes_on(&who, &what);
                said.get() == Sleeps::STILL && sleep_at(first, private) == so_many
            });
            (who, what)
        });
        Asleep {
            all,
            belongs,
            private,
        }
    }
    /// Threads of this process, at its own first number.
    #[track_caller]
    fn threads(bits: [u64; N]) -> Asleep<N> {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: whoever has made this thread waits until it says `STILL`, and this is copied before that.
            let this = unsafe { *(this as *const Sleeps) };
            this.sleeps()
        }
        Asleep::begin(at(&FIRST), PRIVATE, bits, |what| {
            Who::Thread(Thread::new(sleeps, what as *const Sleeps as u64))
        })
    }
    /// They belong at `to` from now on, and nobody who comes to `from` sleeps there any more. Then this moves so many, and says how many
    /// that were.
    fn moves(&self, from: u64, to: u64, so_many: u64) -> i64 {
        self.belongs.is(to as usize);
        if from != to {
            number_at(from).fetch_add(1, Ordering::SeqCst);
        }
        call(FUTEX, [from, REQUEUE | self.private, 0, so_many, to])
    }
    /// So many calls have come back.
    fn back(&self) -> i64 {
        let is_back = |what: &Sleeps| ![Sleeps::NOT_YET, Sleeps::STILL].contains(&what.said.get());
        self.all.iter().filter(|(_, what)| is_back(what)).count() as i64
    }
    /// Waits until each one sleeps at one of these or has come back, and says how many sleep at which.
    #[track_caller]
    fn places<const P: usize>(&self, at: [u64; P]) -> [i64; P] {
        until_some(|| {
            for (who, what) in &self.all {
                Sleeps::goes_on(who, what)
            }
            let back = self.back();
            let each = at.map(|at| must(sleep_at(at, self.private)) as i64);
            (each.iter().sum::<i64>() + back == N as i64).then_some(each)
        })
    }
    /// The same for threads: 100 for each at the first number, 10 for each at the second, and 1 for each at the third.
    #[track_caller]
    fn sleep(&self, words: &[u8]) {
        let [first, second, third] = self.places([&FIRST, &SECOND, &THIRD].map(at));
        say(words, 100 * first + 10 * second + third)
    }
    /// Wakes the last ones, wherever they are, and each says what its call has answered.
    #[track_caller]
    fn end(self, at: &[u64]) {
        until(|| {
            for at in at {
                must(wake(*at, self.private, ALL));
            }
            self.back() == N as i64
        });
        for (who, what) in self.all {
            match who {
                Who::Thread(thread) => thread.join(),
                Who::Child(child) => ended(child, 0),
            }
            say(b"    a sleeper's answer ", what.said.get() as i64)
        }
    }
}
impl Sleeps {
    /// If its call has failed, or its process is gone, nobody will ever sleep there, and this program can't go on.
    #[track_caller]
    fn goes_on(who: &Who, what: &Sleeps) {
        if (what.said.get() as i64) < 0 {
            stop(
                b"  it should sleep, and its call has said ",
                what.said.get() as i64,
            )
        }
        if let Who::Child(child) = who {
            still_runs(*child)
        }
    }
}
/// Wakes again and again, until so many have been woken in all. Somebody may be on its way to where it belongs.
fn until_woken(so_many: i64, wakes: impl Fn() -> i64) -> i64 {
    let mut woken = 0;
    while woken < so_many {
        woken += must(wakes()) as i64;
        if woken < so_many {
            must(call(SCHED_YIELD, []));
        }
    }
    woken
}
/// Where threads may sleep.
fn everywhere() -> [u64; 3] {
    [&FIRST, &SECOND, &THIRD].map(at)
}
fn requeue(from: &AtomicU32, to: &AtomicU32, wakes: u64, moves: u64) -> i64 {
    call(FUTEX, [at(from), REQUEUE | PRIVATE, wakes, moves, at(to)])
}
fn wake_bits(word: &AtomicU32, bits: u64) -> i64 {
    call(FUTEX, [at(word), WAKE_BITSET | PRIVATE, ALL, 0, 0, bits])
}

/// It sleeps until a moment by the clock. Moving it has to come before that. A slow machine may be later, and then the next one has four
/// times as long. If its call begins again, it still ends at that moment and says the same.
fn keeps_its_time() {
    title(b"it has a time limit, and is moved");
    let mut limit = 4_000_000;
    let (until, answer) = loop {
        let until = time_by(MONOTONIC) + limit;
        let time = [until / 1_000_000_000, until % 1_000_000_000];
        limit *= 4;
        let answer = Place::new();
        // Its own number, so that nobody meets the last one.
        FIRST.store(0, Ordering::SeqCst);
        let what = (time, answer);
        extern "C" fn sleeps(what: u64) {
            // SAFETY: whoever has made this thread waits for its end.
            let (time, answer) = unsafe { &*(what as *const ([i64; 2], Place)) };
            let time = &raw const *time as u64;
            let said = call(
                FUTEX,
                [at(&FIRST), WAIT_BITSET | PRIVATE, 0, time, 0, EVERY_BIT],
            );
            answer.is(said as usize);
        }
        let thread = Thread::new(sleeps, &raw const what as u64);
        let moved = loop {
            must(call(SCHED_YIELD, []));
            match must(requeue(&FIRST, &SECOND, 0, 1) as i64) {
                0 if time_by(MONOTONIC) < until => {}
                moved => break moved,
            }
        };
        thread.join();
        if moved == 1 {
            break (until, answer.get() as i64);
        }
    };
    say(b"  its call says ", answer);
    say(
        b"    its time was over ",
        (time_by(MONOTONIC) >= until).into(),
    );
    let sleep: i64 = everywhere().map(|at| sleep_at(at, PRIVATE)).iter().sum();
    say(b"  so many sleep ", sleep);
}

fn threads() {
    let [first, second, third] = everywhere();
    title(b"two sleep with the bits 1 and 2, and are moved");
    let two = Asleep::threads([1, 2]);
    say(b"  moved ", two.moves(first, second, ALL));
    two.sleep(b"  they sleep ");
    say(b"  wake the bit 4 there ", wake_bits(&SECOND, 4));
    say(b"  the bit 1 where they were ", wake_bits(&FIRST, 1));
    let woken = until_woken(1, || wake_bits(&SECOND, 1));
    say(b"  the bit 1 there ", woken);
    two.sleep(b"  they sleep ");
    two.end(&everywhere());

    title(b"one is moved again and again");
    let one = Asleep::threads([EVERY_BIT]);
    for (words, from, to) in [
        (&b"  to the second "[..], first, second),
        (b"  from the first once more ", first, second),
        (b"  to the third ", second, third),
        (b"  back to the first ", third, first),
        (b"  to where it is ", first, first),
    ] {
        say(words, one.moves(from, to, 1));
        one.sleep(b"    it sleeps ");
    }
    one.end(&everywhere());

    title(b"one is moved, and the numbers change. Nobody looks at them any more");
    let one = Asleep::threads([EVERY_BIT]);
    say(b"  moved ", one.moves(first, second, 1));
    SECOND.fetch_add(1, Ordering::SeqCst);
    one.sleep(b"  it sleeps ");
    one.end(&everywhere());

    title(b"one is moved to an address where nothing is, and then a page comes there");
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    let page = |at: u64, flags: u64| {
        let flags = PRIVATE_ANONYMOUS | flags;
        must(call(
            MMAP,
            [at, PAGE as u64, READ_WRITE, flags, u64::MAX, 0],
        ))
    };
    let nowhere = page(0, 0);
    must(call(MUNMAP, [nowhere, PAGE as u64]));
    let one = Asleep::threads([EVERY_BIT]);
    // If it begins again, it has to wait until there is a number.
    FIRST.fetch_add(1, Ordering::SeqCst);
    let moves = [first, REQUEUE | PRIVATE, 0, 1, nowhere];
    say(b"  moved ", call(FUTEX, moves));
    page(nowhere, FIXED);
    one.belongs.is(nowhere as usize);
    let [there] = one.places([nowhere]);
    say(b"  so many sleep there ", there);
    one.end(&[nowhere]);

    let does = |does: u64, wakes: u64, moves: u64, to: u64, value: u64| {
        call(FUTEX, [first, does | PRIVATE, wakes, moves, to, value])
    };
    let minus_one = -1i64 as u64;
    title(b"three sleep, and a call goes wrong");
    let three = Asleep::threads([EVERY_BIT; 3]);
    for (words, answer) in [
        (
            &b"  the second number is in the kernel's memory "[..],
            does(CMP_REQUEUE, 1, 1, KERNELS, 0),
        ),
        (
            b"  it's no multiple of 4 ",
            does(CMP_REQUEUE, 1, 1, second + 2, 0),
        ),
        (
            b"  the first number is another one ",
            does(CMP_REQUEUE, 1, 1, second, 1),
        ),
        (b"  it wakes -1 ", does(REQUEUE, minus_one, 1, second, 0)),
        (b"  it moves -1 ", does(REQUEUE, 1, minus_one, second, 0)),
    ] {
        say(words, answer);
    }
    three.sleep(b"  they sleep ");
    title(b"  and then one goes right");
    say(
        b"  it wakes 0 and moves 0 ",
        does(CMP_REQUEUE, 0, 0, second, 0),
    );
    three.sleep(b"  they sleep ");
    say(
        b"  it wakes 1 and moves 1 ",
        does(CMP_REQUEUE, 1, 1, second, 0),
    );
    // Which of the two was moved, nobody knows. So the other one follows.
    three.moves(first, second, ALL);
    three.sleep(b"  the last one is moved too. They sleep ");
    three.end(&everywhere());

    title(b"three sleep. FUTEX_REQUEUE wakes one and moves two, from there to there");
    let three = Asleep::threads([EVERY_BIT; 3]);
    say(b"  its answer ", requeue(&FIRST, &FIRST, 1, 2));
    three.sleep(b"  they sleep ");
    three.end(&everywhere());

    title(b"three sleep, and FUTEX_WAKE_OP has one number twice");
    let three = Asleep::threads([EVERY_BIT; 3]);
    // The number changes, and they still belong there.
    three.belongs.is(first as usize);
    // FUTEX_OP_ADD 1, and it wakes others if the number was 0.
    const ADD_ONE: u64 = 1 << 28 | 1 << 12;
    say(
        b"  it wakes one and one ",
        does(WAKE_OP, 1, 1, first, ADD_ONE),
    );
    say(
        b"    the number is now ",
        FIRST.load(Ordering::SeqCst).into(),
    );
    three.sleep(b"  they sleep ");
    three.end(&everywhere());
}

/// Two pages that a child has too, each with a number.
#[track_caller]
fn two_pages() -> [u64; 2] {
    [(); 2].map(|()| Place::new().address())
}
/// A child sleeps at a number that both have.
#[track_caller]
fn child_at(first: u64) -> Asleep<1> {
    Asleep::begin(first, 0, [EVERY_BIT], |what| {
        let child = fork();
        if child == 0 {
            what.sleeps();
            exit(0)
        }
        Who::Child(child)
    })
}
/// A child sleeps, and its parent moves it.
fn processes() {
    let [first, second] = two_pages();
    title(b"a child sleeps on a number that both have");
    let child = child_at(first);
    let with_the_flag = [first, REQUEUE | PRIVATE, 0, ALL, second];
    say(
        b"  its parent moves it with FUTEX_PRIVATE_FLAG ",
        call(FUTEX, with_the_flag),
    );
    say(
        b"  and without, to another number that both have ",
        child.moves(first, second, ALL),
    );
    let [at_first, at_second] = child.places([first, second]);
    say(b"    so many sleep at the first ", at_first);
    say(b"    at the second ", at_second);
    child.end(&[second]);

    // The child can't go to a number that only its parent has, so a thread of the parent sleeps here.
    title(b"a thread sleeps there, and is moved to a number that only its process has");
    let thread = Asleep::begin(first, 0, [EVERY_BIT], |what| {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: as in `threads`.
            let this = unsafe { *(this as *const Sleeps) };
            this.sleeps()
        }
        Who::Thread(Thread::new(sleeps, what as *const Sleeps as u64))
    });
    let own = at(&THIRD);
    THIRD.store(1, Ordering::SeqCst);
    say(b"  moved ", thread.moves(first, own, ALL));
    let [there] = thread.places([own]);
    say(b"  so many sleep there ", there);
    say(b"  with FUTEX_PRIVATE_FLAG ", sleep_at(own, PRIVATE));
    let other = fork();
    if other == 0 {
        say(
            b"  in another process, at the same address ",
            sleep_at(own, 0),
        );
        exit(0)
    }
    ended(other, 0);
    thread.end(&[own]);
}

/// The wait of a sleeper that is stopped ends, and it's nowhere then. When it goes on, its call begins again, with the address that it was
/// called with.
fn stopped() {
    const WUNTRACED: u64 = 2;
    let [first, second] = two_pages();
    let stops = || {
        let one = child_at(first);
        let Who::Child(child) = one.all[0].0 else {
            stop(b"  it's a thread, and no child ", 0)
        };
        // The first number stays as it is.
        let moves = [first, REQUEUE, 0, ALL, second];
        say(b"  it's moved ", call(FUTEX, moves));
        must(call(KILL, [child, SIGSTOP]));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
        say(b"  and stopped. Its status ", status.into());
        say(b"    so many sleep at the first ", sleep_at(first, 0));
        say(b"    at the second ", sleep_at(second, 0));
        (one, child)
    };
    let looks = |one: &Asleep<1>| {
        let [at_first, at_second] = one.places([first, second]);
        say(b"  it goes on. At the first ", at_first);
        say(b"    at the second ", at_second);
    };
    title(b"a sleeper is moved, is stopped, and goes on");
    let (one, child) = stops();
    must(call(KILL, [child, SIGCONT]));
    looks(&one);
    one.end(&[first]);
    title(b"the same, and the first number changes while it is stopped. It goes to the second by itself");
    let (one, child) = stops();
    one.belongs.is(second as usize);
    number_at(first).fetch_add(1, Ordering::SeqCst);
    must(call(KILL, [child, SIGCONT]));
    looks(&one);
    one.end(&[second]);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            threads();
            keeps_its_time();
        }
        b"processes" => processes(),
        b"stopped" => stopped(),
        _ => no_such_part(),
    }
}
