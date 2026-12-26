//! Sleepers at a number in memory, beside those who change it, wake them and move them: futex(2).
//!
//! It runs Linux's own `futex/table.rs`, compiled in here by its path. The number is loom's, and a program stores it without any order. So
//! only the gate's lock says what a sleeper sees. Which number a sleeper means is no matter here: it's `crates/carrick-guest-linux/src/futex.rs`
//! that finds out, and programs in the ladder ask about that.
use super::{
    instead::wrong,
    platform::{Loom, World, cpu, go, join, top, whole},
};
use carrick_arch::Refused;
use carrick_linux_abi::{FromArg, FutexBits, FutexNumber};
use carrick_sync::{Alerts, Ended, Until};
use carrick_wire::Ticks;
use core::convert::Infallible;
use loom::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::{boxed::Box, sync::Arc};
use table::{Awake, Moves, Sleeps, Table};

#[path = "../../../carrick-guest-linux/src/futex/table.rs"]
#[expect(dead_code, reason = "`with_secret` is for the kernel's random secret")]
mod table;

scenarios! {
    a_store_then_a_wake = a_store_then_a_wake::<ONE>, None;
    a_wake_a_time_and_a_kill = a_wake_a_time_and_a_kill::<ONE>, Some(3);
    a_wake_is_a_moment = a_wake_is_a_moment::<ONE>, None;
    a_wake_never_wakes_the_same_thread_twice = a_wake_never_wakes_the_same_thread_twice::<ONE>, None;
    a_move_beside_a_store = a_move_beside_a_store::<ONE>, None;
    a_moved_one_is_woken_there = a_moved_one_is_woken_there::<ONE>, Some(3);
}

/// Two numbers, by the names that their sleepers have.
const HERE: u32 = 1;
const THERE: u32 = 2;
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
/// Until the first CPU's clock ticks.
const SOON: Until = Until {
    deadline: Some(Ticks(5)),
    accept: Alerts::NONE,
};

/// The shipping table of futexes, and a number in a program's memory.
struct Memory<const ONE: bool> {
    table: Table<u32, Loom<ONE>>,
    number: AtomicU32,
    world: Arc<World<ONE>>,
}
fn bits(raw: u64) -> FutexBits {
    FutexBits::from_arg(raw).expect("some bits")
}
/// How a sleep has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slept {
    Woken,
    AnotherNumber,
    TooLong,
    Killed,
}
impl<const ONE: bool> Memory<ONE> {
    fn new() -> Arc<Self> {
        let Ok(table) = Table::new([1, 2], || {
            Ok::<_, Infallible>(&*Box::leak(Box::new(table::empty_rack())))
        });
        Arc::new(Memory {
            table,
            number: AtomicU32::new(0),
            world: World::new(),
        })
    }
    fn stores(&self, number: u32) {
        self.number.store(number, Relaxed)
    }
    /// FUTEX_WAIT_BITSET.
    fn sleeps(&self, who: usize, expected: u32, bits: FutexBits, until: Until) -> Slept {
        let me = self.world.me(who);
        let look = || Ok::<_, Refused>(FutexNumber(self.number.load(Relaxed)));
        let whom = Sleeps { key: HERE, bits };
        let expected = FutexNumber(expected);
        match self
            .table
            .sleep(&mut top(), &me, whom, until, expected, look)
        {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(Ended::TimedOut)) => Slept::TooLong,
            Ok(Err(Ended::Killed(_))) => Slept::Killed,
            Err(Awake::AnotherNumber) => Slept::AnotherNumber,
            other => panic!("{other:?}"),
        }
    }
    /// FUTEX_WAKE_BITSET.
    fn wakes(&self, key: u32, bits: FutexBits, most: u32) -> u32 {
        self.table.wake(&mut top(), Sleeps { key, bits }, most)
    }
    /// FUTEX_CMP_REQUEUE from here to there, of all who sleep. `None` if another number is there.
    fn moves(&self, expected: u32) -> Option<u32> {
        let how = Moves {
            from: HERE,
            to: THERE,
            wakes: 0,
            moves: u32::MAX,
        };
        let look = || match self.number.load(Relaxed) {
            now if now == expected => Ok(()),
            _ => Err(Awake::AnotherNumber),
        };
        match self.table.requeue(&mut top(), &how, look) {
            Ok(moved) => Some(moved),
            Err(Awake::AnotherNumber) => None,
            Err(why) => panic!("{why:?}"),
        }
    }
}

/// Somebody stores another number, and then wakes one. The sleeper either sees that number, or it's woken. It never sleeps on.
fn a_store_then_a_wake<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let sleeper = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    it.stores(1);
    let woken = it.wakes(HERE, FutexBits::ANY, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "{woken} woken");
}
/// Two sleep, and one is woken. Meanwhile the time of the one is over, and somebody kills the other. As many are awake as the wake says, and
/// never more than one.
fn a_wake_a_time_and_a_kill<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let one = go!([it] it.sleeps(0, 0, FutexBits::ANY, SOON));
    let other = go!([it] it.sleeps(1, 0, FutexBits::ANY, FOREVER));
    let woken = it.wakes(HERE, FutexBits::ANY, 1);
    assert!(woken <= 1, "one was to be woken, and it says {woken}");
    it.world.tick();
    it.world.word[1].kill(&mut top());
    let slept = [join(one), join(other)];
    let awake = slept.iter().filter(|slept| **slept == Slept::Woken).count();
    assert_eq!(awake, woken as usize, "{slept:?}, and {woken} were woken");
}
/// A wake for two finds one sleeper, or none. Whoever comes later sleeps, for all that was left of it.
fn a_wake_is_a_moment<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let one = go!([it] it.sleeps(0, 0, FutexBits::ANY, SOON));
    let first = it.wakes(HERE, FutexBits::ANY, 2);
    it.world.tick();
    let slept = join(one);
    let awake = u32::from(slept == Slept::Woken);
    assert_eq!(awake, first, "{slept:?}, and {first} were woken");
}
/// A thread sleeps, and as soon as it is woken it sleeps at the same number again. A wake for two still wakes it at most once.
fn a_wake_never_wakes_the_same_thread_twice<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let sleeper = go!([it] {
        let first = it.sleeps(0, 0, FutexBits::ANY, SOON);
        if first == Slept::Woken {
            let second = it.sleeps(0, 0, FutexBits::ANY, SOON);
            assert_ne!(second, Slept::Woken, "woken twice by one call");
        }
        first
    });
    let woken = it.wakes(HERE, FutexBits::ANY, 2);
    assert!(woken <= 1, "one thread was woken {woken} times");
    it.world.tick();
    let first = join(sleeper);
    assert_eq!(u32::from(first == Slept::Woken), woken);
}
/// Somebody moves all who sleep, if the number is still the old one. Another one stores a new number and then sleeps, expecting that. It is
/// never moved.
fn a_move_beside_a_store<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let later = go!([it] {
        it.stores(1);
        it.sleeps(0, 1, FutexBits::ANY, SOON)
    });
    let moved = it.moves(0);
    assert!(
        moved.is_none_or(|moved| moved == 0),
        "it has moved one who came later"
    );
    it.world.tick();
    assert_eq!(join(later), Slept::TooLong);
}
/// One sleeps, and is moved. From then on it's woken there and not here, and with its own bits.
fn a_moved_one_is_woken_there<const ONE: bool>() {
    let it = Memory::<ONE>::new();
    let sleeper = go!([it] it.sleeps(0, 0, bits(1), FOREVER));
    let moved = it.moves(0).expect("nobody changes the number");
    assert_eq!(it.wakes(THERE, bits(2), 1), 0, "it has other bits");
    assert_eq!(
        it.wakes(THERE, bits(3), 1),
        moved,
        "whoever has moved is there"
    );
    if moved == 0 {
        // Not one who comes later is lost.
        it.stores(1);
        it.wakes(HERE, FutexBits::ANY, 1);
    } else {
        assert_eq!(it.wakes(HERE, FutexBits::ANY, 1), 0, "it is there twice");
    }
    let slept = join(sleeper);
    assert!(moved == 0 || slept == Slept::Woken, "{slept:?}");
}
