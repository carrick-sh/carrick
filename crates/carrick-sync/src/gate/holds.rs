//! How often each kind of wait holds a lock. There is one CPU, so whatever would wake a sleeper happens as the sleeper leaves it, and the
//! numbers are the same each time. The holds of whoever wakes aren't counted.
use super::*;
use crate::{DrainList, MaySleep, ObjectL, RawLock};
use std::{
    boxed::Box,
    cell::{Cell, RefCell, UnsafeCell},
    sync::atomic::{AtomicPtr, AtomicU64},
};

std::thread_local! {
    static HOLDS: Cell<u32> = const { Cell::new(0) };
    static LIST: DrainList = const { DrainList::new() };
    /// What happens once the thread sleeps.
    static MEANWHILE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static CLOCK: &'static Timers<Counts> = Box::leak(Box::new(Gate::new(Clock::new(Ticks(0)))));
}
struct Counts;
struct Held;
impl RawLock for Held {
    const ONE: bool = false;
    fn new() -> Self {
        Held
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        HOLDS.set(HOLDS.get() + 1);
        f()
    }
    fn has_a_line(&self) -> bool {
        unreachable!("there is one CPU")
    }
}
// SAFETY: there's one CPU, and whoever sleeps goes on when `MEANWHILE` is over.
unsafe impl Platform for Counts {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = Held;
    type Seat = ();
    unsafe fn switch_away<H: MaySleep>(_: &(), _: &mut At<'_, H>, park: impl FnOnce() -> bool) {
        if park() {
            let before = HOLDS.get();
            MEANWHILE.take().expect("somebody wakes it")();
            HOLDS.set(before)
        }
    }
    unsafe fn queue(_: *const (), _: &mut At<'_, Drain>) {}
    fn nudge(_: &()) {
        unreachable!("nobody is told anything")
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        LIST.with(f)
    }
    fn clock() -> &'static Timers<Counts> {
        CLOCK.with(|clock| *clock)
    }
    fn time_was_set(_: &Timers<Counts>, _: AlarmIs) {}
    fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {}
    fn try_again(_: u32) -> bool {
        false
    }
}
fn top() -> At<'static, Top> {
    // SAFETY: nothing is held where this is called.
    unsafe { At::enter() }
}

struct Bytes(u32);
impl State for Bytes {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "bytes";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0 > 0
    }
    fn take(&mut self, _: &(), _: &()) {
        self.0 -= 1
    }
}
type Pipe = Gate<Bytes, ObjectL, Counts>;
/// A gate that is there until the test's process ends.
fn pipe(bytes: u32) -> &'static Pipe {
    Box::leak(Box::new(Gate::new(Bytes(bytes))))
}
fn holds(meanwhile: impl FnOnce() + 'static, wait: impl FnOnce(&Current<'_, Counts>)) -> u32 {
    let word = Word::new(());
    // SAFETY: this is its thread.
    let me = unsafe { Current::new(&word) };
    MEANWHILE.set(Some(Box::new(meanwhile)));
    HOLDS.set(0);
    wait(&me);
    let holds = HOLDS.take();
    MEANWHILE.set(None);
    holds
}
fn comes(to: &'static Pipe) -> impl FnOnce() {
    move || to.with(&mut top(), |bytes, _| bytes.0 += 1)
}
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
const SOON: Until = Until {
    deadline: Some(Ticks(5)),
    ..FOREVER
};

/// These numbers are exact. If a change moves one, it says why. The time of a sleep costs two more: it joins the clock's queue, and leaves it.
#[test]
fn each_wait_holds_a_lock_so_often() {
    let there = pipe(1);
    let n = holds(comes(there), |me| {
        there.wait(&mut top(), me, (), FOREVER).unwrap()
    });
    assert_eq!(n, 1, "a read of what is there");

    let empty = pipe(0);
    let read = |until| {
        holds(comes(empty), |me| {
            empty.wait(&mut top(), me, (), until).unwrap()
        })
    };
    assert_eq!(read(FOREVER), 2, "a read that sleeps");
    assert_eq!(read(SOON), 4, "a futex wait with a time");

    let time_is_up = || {
        let clock: &'static Timers<Counts> = Counts::clock();
        assert_eq!(clock.tick(&mut top(), Ticks(5)), NextTime::Nobody);
    };
    let n = holds(time_is_up, |me| {
        assert!(matches!(
            wait_any(&mut top(), me, &[], SOON),
            Err(Ended::TimedOut)
        ))
    });
    assert_eq!(n, 2, "a sleep");

    let poll = |set: [&'static Pipe; 2], won| {
        holds(comes(set[1]), |me| {
            let (x, y) = (
                pin!(Watch::new(set[0], me, ())),
                pin!(Watch::new(set[1], me, ())),
            );
            let came = wait_any(&mut top(), me, &[x.as_ref(), y.as_ref()], FOREVER);
            assert_eq!(came.unwrap(), won)
        })
    };
    assert_eq!(poll([pipe(0), pipe(0)], 1), 4, "a poll of two that sleeps");
    assert_eq!(
        poll([pipe(0), pipe(1)], 1),
        4,
        "a poll of two, and the second has something"
    );
    assert_eq!(
        poll([pipe(1), pipe(0)], 0),
        2,
        "a poll of two, and the first has something"
    );
}
