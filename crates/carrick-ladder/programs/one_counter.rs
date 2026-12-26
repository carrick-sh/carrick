#![no_std]
#![no_main]

//! Several threads at one eventfd(2) or one timerfd_create(2). The pages say what one `read` takes away. Real Linux says who gets it if two
//! wait, and what becomes of the other: threads that share a timer mustn't count a tick twice, and nobody may sleep on while there is
//! something for them.
//!
//! Which of two threads comes first is luck, so nobody prints it. They are asleep before anything happens: `/proc` says so.

use core::{
    ptr::addr_of_mut,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const EFD_SEMAPHORE: u64 = 1;
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
/// The greatest number that an eventfd can have.
const MOST: u64 = u64::MAX - 1;

#[track_caller]
fn eventfd(flags: u64) -> u64 {
    must(call(EVENTFD2, [0, flags]))
}
#[track_caller]
fn gives(descriptor: u64, number: u64) {
    must(call(WRITE, [descriptor, &raw const number as u64, 8]));
}
#[track_caller]
fn takes(descriptor: u64) -> i64 {
    let mut number = 0i64;
    must(call(READ, [descriptor, &raw mut number as u64, 8]));
    number
}

/// The number that each of two threads reads or writes.
static mut NUMBERS: [i64; 2] = [0; 2];
fn place(which: usize) -> *mut i64 {
    addr_of_mut!(NUMBERS).cast::<i64>().wrapping_add(which)
}
/// Two threads sleep in this call.
struct Two([Option<InCall>; 2]);
impl Two {
    #[track_caller]
    fn new(number: u64, descriptor: u64, with: i64) -> Two {
        Two([0, 1].map(|which| {
            // SAFETY: no thread uses it now.
            unsafe { place(which).write(with) };
            Some(InCall::new(number, [descriptor, place(which) as u64, 8]))
        }))
    }
    /// Waits until one has an answer, and takes it. Its call has said 8, and this is its number.
    #[track_caller]
    fn next(&mut self) -> i64 {
        let which = until_some(|| {
            self.0
                .iter()
                .position(|one| one.as_ref().is_some_and(InCall::has_answered))
        });
        let Some(one) = self.0[which].take() else {
            stop(b"  nobody has an answer ", 0)
        };
        let answer = one.answer();
        if answer != 8 {
            stop(b"  the call says ", answer)
        }
        // SAFETY: its thread has gone.
        unsafe { place(which).read() }
    }
    /// Whether those that are left wait still.
    #[track_caller]
    fn say_others(&self) {
        let still = self.0.iter().flatten().filter(|one| one.waits()).count();
        say(b"    so many wait still ", still as i64);
    }
}

fn events() {
    title(b"two threads read an eventfd");
    let one = eventfd(0);
    let mut threads = Two::new(READ, one, 0);
    gives(one, 5);
    say(b"  somebody writes 5. One of them has ", threads.next());
    threads.say_others();
    gives(one, 3);
    say(b"  somebody writes 3. The other one has ", threads.next());

    title(b"EFD_SEMAPHORE");
    let one = eventfd(EFD_SEMAPHORE);
    let mut threads = Two::new(READ, one, 0);
    gives(one, 1);
    say(b"  somebody writes 1. One of them has ", threads.next());
    threads.say_others();
    gives(one, 1);
    say(b"  somebody writes 1. The other one has ", threads.next());
    let mut threads = Two::new(READ, one, 0);
    gives(one, 3);
    say(
        b"  two threads again, and somebody writes 3. One has ",
        threads.next(),
    );
    say(b"    the other one ", threads.next());
    say(b"    something is left ", poll(one));

    title(b"two threads write 1 to an eventfd that has the greatest number");
    let one = eventfd(0);
    gives(one, MOST);
    let mut threads = Two::new(WRITE, one, 1);
    say(
        b"  somebody reads, and has that ",
        (takes(one) as u64 == MOST).into(),
    );
    threads.next();
    threads.next();
    say(b"  both have written. It has ", takes(one));

    title(b"an eventfd has 10, and two threads write the greatest number less 9, and less 8");
    gives(one, 10);
    let mut threads = Two([9, 8].map(|less| {
        let which = 9 - less;
        // SAFETY: no thread uses it now.
        unsafe { place(which).write(MOST as i64 - less as i64) };
        Some(InCall::new(WRITE, [one, place(which) as u64, 8]))
    }));
    gives(one, 1);
    threads.say_others();
    say(b"  somebody writes 1 meanwhile, and reads ", takes(one));
    let first = threads.next();
    threads.say_others();
    say(
        b"  one of them has written, and somebody reads that ",
        (takes(one) == first).into(),
    );
    let second = threads.next();
    say(b"  the other one too ", (takes(one) == second).into());
}

const ABSTIME: u64 = 1;
/// Seconds and nanoseconds of the interval, and then of the first time.
#[track_caller]
fn set(timer: u64, flags: u64, times: [u64; 4]) {
    must(call(TIMERFD_SETTIME, [timer, flags, times.as_ptr() as u64]));
}
/// Its time has long passed, so it comes at once, and only once.
#[track_caller]
fn long_ago(timer: u64) {
    set(timer, ABSTIME, [0, 0, 0, 1]);
}
const MILLISECOND: i64 = 1_000_000;
fn timers() {
    title(b"two threads read a timer");
    let timer = must(call(TIMERFD_CREATE, [MONOTONIC, 0]));
    let mut threads = Two::new(READ, timer, 0);
    long_ago(timer);
    say(b"  its time comes. One of them has ", threads.next());
    threads.say_others();
    long_ago(timer);
    say(
        b"  it's set again, and its time comes. The other one has ",
        threads.next(),
    );

    title(b"it's set while they wait");
    let mut threads = Two::new(READ, timer, 0);
    set(timer, 0, [0, 0, 1000, 0]);
    threads.say_others();
    set(timer, 0, [0; 4]);
    title(b"  it's set to nothing");
    threads.say_others();
    long_ago(timer);
    say(b"  its time comes. One of them has ", threads.next());
    threads.say_others();
    long_ago(timer);
    threads.next();

    title(b"its time comes each millisecond, and two threads read it, 20 times each");
    static ALL: AtomicU64 = AtomicU64::new(0);
    static NONE: AtomicU64 = AtomicU64::new(0);
    extern "C" fn reads(timer: u64) {
        for _ in 0..20 {
            let ticks = takes(timer) as u64;
            ALL.fetch_add(ticks, Ordering::SeqCst);
            NONE.fetch_add((ticks == 0).into(), Ordering::SeqCst);
        }
    }
    let begins = time_by(MONOTONIC);
    set(timer, 0, [0, MILLISECOND as u64, 0, MILLISECOND as u64]);
    for thread in [(); 2].map(|()| Thread::new(reads, timer)) {
        thread.join()
    }
    let most = (time_by(MONOTONIC) - begins) / MILLISECOND;
    let all = ALL.load(Ordering::SeqCst) as i64;
    say(
        b"  so often a thread has nothing ",
        NONE.load(Ordering::SeqCst) as i64,
    );
    say(
        b"  together they have 40 ticks or more ",
        (all >= 40).into(),
    );
    say(
        b"  and no more than there were milliseconds ",
        (all <= most).into(),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            events();
            timers();
        }
        _ => no_such_part(),
    }
}
