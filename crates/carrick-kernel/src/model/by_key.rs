//! Those who sleep by a key, beside others who change what they look at, wake them and move them.
//!
//! It runs the kernel's own `sleepers.rs`. What a sleeper looks at is a number here. It's loom's, and a program stores it without any order. So
//! only the gate's lock says what a sleeper sees. What a personality makes of a key is no matter here: its own scenarios and programs ask
//! about that. One sleeper is woken or moved in each hold ([`WOKEN_AT_ONCE`](carrick_mem::Sys::WOKEN_AT_ONCE)).
use super::platform::{Loom, Seat, World, cpu, go, join, set_wait_once, top, whole};
use crate::{
    HowMany, Moves, RACKS, Rack, Secret, SleepMark, Sleepers, WALL_CLOCK_ALERT, WakeTwo, Whom,
};
use carrick_sync::{Alerts, At, Current, Ended, RearmEnd, Top, Until, Word};
use carrick_wire::{Ticks, wrong};
use core::{
    convert::Infallible,
    ops::ControlFlow::{Break, Continue},
};
use loom::sync::atomic::{
    AtomicU32, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::{boxed::Box, sync::Arc, vec::Vec};

scenarios! {
    a_store_then_a_wake = a_store_then_a_wake::<SHIPS>, None;
    a_store_to_a_new_page = a_store_to_a_new_page::<SHIPS>, None;
    one_held_up_sees_the_change = one_held_up_sees_the_change::<SHIPS>, None;
    a_wake_a_time_and_a_kill = a_wake_a_time_and_a_kill::<SHIPS>, Some(3);
    a_wake_is_a_moment = a_wake_is_a_moment::<SHIPS>, None;
    a_wake_never_wakes_the_same_thread_twice = a_wake_never_wakes_the_same_thread_twice::<SHIPS>, None;
    a_move_beside_a_store = a_move_beside_a_store::<SHIPS>, None;
    a_moved_one_is_woken_there = a_moved_one_is_woken_there::<SHIPS>, Some(3);
    a_time_ends_beside_a_move = a_time_ends_beside_a_move::<SHIPS>, Some(3);
    a_wake_at_two_beside_a_move = a_wake_at_two_beside_a_move::<SHIPS>, Some(3);
    a_wake_all_beside_a_move = a_wake_all_beside_a_move::<SHIPS>, Some(2);
    a_wake_op_all_beside_a_move = a_wake_op_all_beside_a_move::<SHIPS>, Some(2);
    two_moves_in_opposite_directions = two_moves_in_opposite_directions::<SHIPS>, Some(2);
    a_killed_waker_finishes_and_passes_the_turn = a_killed_waker_finishes_and_passes_the_turn::<SHIPS>, Some(2);
    a_move_holds_the_second_gates_turn = a_move_holds_the_second_gates_turn::<SHIPS>, Some(2);
    two_turns_keep_one_order = two_turns_keep_one_order::<SHIPS>, Some(2);
    a_wake_counts_a_rearming_sleeper = a_wake_counts_a_rearming_sleeper::<SHIPS>, Some(2);
    a_requeue_moves_a_rearming_sleeper = a_requeue_moves_a_rearming_sleeper::<SHIPS>, Some(2);
}

/// Three numbers, by the names that their sleepers have.
const HERE: u32 = 1;
const THERE: u32 = 2;
const OTHER: u32 = 3;
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
/// Until the first CPU's clock ticks.
const SOON: Until = Until {
    deadline: Some(Ticks(5)),
    accept: Alerts::NONE,
};

/// The shipping table, and a number in a program's memory.
struct Memory<const SHIPS: bool> {
    table: Sleepers<u32, Bits, Loom<SHIPS>>,
    /// Backing storage for `table`'s racks; dropped after `table` once all threads in the run have joined.
    _racks: Box<[Rack<u32, Bits, Loom<SHIPS>>]>,
    number: AtomicU32,
    entered: AtomicU32,
    world: Arc<World<SHIPS>>,
    more: [Word<Loom<SHIPS>>; 2],
}
/// They meet if one of them is the same.
#[derive(Clone, Copy, Debug)]
struct Bits(u32);
impl SleepMark for Bits {
    const ALL: Bits = Bits(u32::MAX);
    fn meets(self, others: Bits) -> bool {
        self.0 & others.0 != 0
    }
}
/// Why nobody slept.
struct AnotherNumber;
/// How a sleep has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slept {
    Woken,
    AnotherNumber,
    TooLong,
    Killed,
}
impl<const SHIPS: bool> Memory<SHIPS> {
    fn new() -> Arc<Self> {
        // One contiguous heap allocation so gate addresses have a deterministic order across loom runs,
        // and owned by `Memory` so each loom iteration frees it instead of leaking.
        let mut racks = Vec::with_capacity(RACKS);
        for _ in 0..RACKS {
            racks.push(Rack::empty());
        }
        let racks = racks.into_boxed_slice();
        let base = racks.as_ptr();
        let mut idx = 0usize;
        let Ok(table) = Sleepers::new(Secret::new([1, 2]), || {
            // SAFETY: `racks` is boxed at a fixed heap address and lives in `Memory` until every thread of this run has joined.
            let rack: &'static Rack<u32, Bits, Loom<SHIPS>> = unsafe { &*base.add(idx) };
            idx += 1;
            Ok::<_, Infallible>(rack)
        });
        Arc::new(Memory {
            table,
            _racks: racks,
            number: AtomicU32::new(0),
            entered: AtomicU32::new(0),
            world: World::new(),
            more: [(); 2].map(|_| Word::new(Seat::new())),
        })
    }
    fn me(&self, who: usize) -> Current<'_, Loom<SHIPS>> {
        if who < self.world.word.len() {
            self.world.me(who)
        } else {
            // SAFETY: each scenario gives each thread its own number.
            unsafe { Current::new(&self.more[who - self.world.word.len()]) }
        }
    }
    fn kill(&self, who: usize) {
        if who < self.world.word.len() {
            self.world.word[who].kill(&mut top());
        } else {
            self.more[who - self.world.word.len()].kill(&mut top());
        }
    }
    fn stores(&self, number: u32) {
        self.number.store(number, Relaxed)
    }
    fn sleeps_at(&self, who: usize, key: u32, expected: u32, bits: Bits, until: Until) -> Slept {
        let me = self.me(who);
        let look = || {
            if self.number.load(Relaxed) != expected {
                return Err(AnotherNumber);
            }
            self.entered.fetch_add(1, Release);
            Ok(())
        };
        let whom = Whom { key, mark: bits };
        match self.table.sleep(&mut top(), &me, whom, until, look) {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(Ended::TimedOut)) => Slept::TooLong,
            Ok(Err(Ended::Killed(_))) => Slept::Killed,
            Ok(Err(Ended::Attention(why))) => panic!("{why:?}"),
            Err(AnotherNumber) => Slept::AnotherNumber,
        }
    }
    fn sleeps_after(&self, who: usize, need: u32, key: u32) -> Slept {
        if self.entered.load(Acquire) < need {
            return Slept::AnotherNumber;
        }
        self.sleeps_at(who, key, 0, Bits::ALL, FOREVER)
    }
    /// Sleeps at `HERE` while the number is 0, and sleeps on if the wall clock is set.
    fn sleeps_on(&self, who: usize) -> Slept {
        let me = self.me(who);
        let until = Until {
            deadline: None,
            accept: Alerts::NONE.with(WALL_CLOCK_ALERT),
        };
        let whom = Whom {
            key: HERE,
            mark: Bits::ALL,
        };
        let look = || {
            if self.number.load(Relaxed) != 0 {
                return Err(AnotherNumber);
            }
            self.entered.fetch_add(1, Release);
            Ok(())
        };
        let rearm = |_: &mut At<'_, Top>, ended| match ended {
            Ended::Attention(a)
                if a.alerts().has(WALL_CLOCK_ALERT)
                    && a.alerts().without(WALL_CLOCK_ALERT) == Alerts::NONE =>
            {
                let _ = me.word().take_alert(WALL_CLOCK_ALERT);
                Continue(None)
            }
            other @ (Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => Break(other),
        };
        let slept = (self.table).sleep_rearm(&mut top(), &me, whom, until, look, rearm);
        match slept {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(RearmEnd::BeforeQueue(why) | RearmEnd::AfterQueue(why))) => match why {
                Ended::TimedOut => Slept::TooLong,
                Ended::Killed(_) => Slept::Killed,
                Ended::Attention(_) => Slept::AnotherNumber,
            },
            Err(AnotherNumber) => Slept::AnotherNumber,
        }
    }
    /// Sleeps at `HERE`.
    fn sleeps(&self, who: usize, expected: u32, bits: Bits, until: Until) -> Slept {
        self.sleeps_at(who, HERE, expected, bits, until)
    }
    /// As thread `who`.
    fn wakes_as(&self, who: usize, key: u32, bits: Bits, most: u32) -> u32 {
        let me = self.me(who);
        let whom = Whom { key, mark: bits };
        let HowMany(woken) = self.table.wake(&mut top(), &me, whom, HowMany(most));
        woken
    }
    fn wakes(&self, key: u32, bits: Bits, most: u32) -> u32 {
        self.wakes_as(2, key, bits, most)
    }
    /// By two keys, and the second is meant too.
    fn wakes_at_two_as(
        &self,
        who: usize,
        first: u32,
        second: u32,
        wakes_first: u32,
        wakes_second: u32,
    ) -> u32 {
        let me = self.me(who);
        let how = WakeTwo {
            first,
            second,
            wakes_first: HowMany(wakes_first),
            wakes_second: HowMany(wakes_second),
        };
        let Ok(HowMany(woken)) = self
            .table
            .wake_at_two(&mut top(), &me, &how, || Ok::<_, Infallible>(true));
        woken
    }
    fn wakes_at_two(&self, first: u32, second: u32, wakes_first: u32, wakes_second: u32) -> u32 {
        self.wakes_at_two_as(2, first, second, wakes_first, wakes_second)
    }
    /// Moves from `from` to `to`, of all who sleep. `None` if another number is there.
    fn moves_between(&self, who: usize, from: u32, to: u32, expected: u32) -> Option<u32> {
        let me = self.me(who);
        let how = Moves {
            from,
            to,
            wakes: HowMany(0),
            moves: HowMany::ALL,
        };
        let look = || match self.number.load(Relaxed) {
            now if now == expected => Ok(()),
            _ => Err(AnotherNumber),
        };
        match self.table.requeue(&mut top(), &me, &how, look) {
            Ok(HowMany(moved)) => Some(moved),
            Err(AnotherNumber) => None,
        }
    }
    /// Moves from here to there, of all who sleep. `None` if another number is there.
    fn moves(&self, expected: u32) -> Option<u32> {
        self.moves_between(3, HERE, THERE, expected)
    }
}

/// Somebody stores another number, and then wakes one. The sleeper either sees that number, or it's woken. It never sleeps on.
fn a_store_then_a_wake<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    it.stores(1);
    let woken = it.wakes(HERE, Bits::ALL, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "{woken} woken");
}
/// Row 14 of `SLICE4.md` section 5: a number's page moves to a second home (as on a copy-on-write
/// fault), and the writer flushes the sleeper's CPU translation before the wake.
/// The sleeper reads through its CPU's translation and either sees `1` (`AnotherNumber`) or is
/// woken (`Woken`).
fn a_store_to_a_new_page<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let homes = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
    let tlb = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let (h, t) = (homes.clone(), tlb.clone());
    let sleeper = go!([it] {
        let me = it.me(0);
        let look = || {
            let home = t[0].load(Acquire);
            match h[home].load(Relaxed) {
                0 => Ok(()),
                _ => Err(AnotherNumber),
            }
        };
        let whom = Whom {
            key: HERE,
            mark: Bits::ALL,
        };
        match it
            .table
            .sleep(&mut top(), &me, whom, FOREVER, look)
        {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(Ended::TimedOut)) => Slept::TooLong,
            Ok(Err(Ended::Killed(_))) => Slept::Killed,
            Ok(Err(Ended::Attention(why))) => panic!("{why:?}"),
            Err(AnotherNumber) => Slept::AnotherNumber,
        }
    });
    let old = homes[0].load(Relaxed);
    homes[1].store(old, Relaxed);
    homes[1].store(1, Release);
    tlb[1].store(1, Release);
    if !wrong!(AStoreToANewPageSkipsFlush) {
        tlb[0].store(1, Release);
    }
    let woken = it.wakes(HERE, Bits::ALL, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "{woken} woken");
}
/// The same if the sleeper is held up once, as `every_wait_may_take_a_while` does it. That is no reason to sleep at the old number.
fn one_held_up_sees_the_change<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        set_wait_once();
        it.sleeps(0, 0, Bits::ALL, FOREVER)
    });
    it.stores(1);
    let woken = it.wakes(HERE, Bits::ALL, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "held up, and {woken} woken");
}
/// Two sleep, and one is woken. Meanwhile the time of the one is over, and somebody kills the other. As many are awake as the wake says, and
/// never more than one.
fn a_wake_a_time_and_a_kill<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let one = go!([it] it.sleeps(0, 0, Bits::ALL, SOON));
    let other = go!([it] it.sleeps(1, 0, Bits::ALL, FOREVER));
    let woken = it.wakes(HERE, Bits::ALL, 1);
    assert!(woken <= 1, "one was to be woken, and it says {woken}");
    it.world.tick();
    it.world.word[1].kill(&mut top());
    let slept = [join(one), join(other)];
    let awake = slept.iter().filter(|slept| **slept == Slept::Woken).count();
    assert_eq!(awake, woken as usize, "{slept:?}, and {woken} were woken");
}
/// A wake for two finds one sleeper, or none. Whoever comes later sleeps, for all that was left of it.
fn a_wake_is_a_moment<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let one = go!([it] it.sleeps(0, 0, Bits::ALL, SOON));
    let first = it.wakes(HERE, Bits::ALL, 2);
    it.world.tick();
    let slept = join(one);
    let awake = u32::from(slept == Slept::Woken);
    assert_eq!(awake, first, "{slept:?}, and {first} were woken");
}
/// A thread sleeps, and as soon as it is woken it sleeps at the same number again. A wake for two still wakes it at most once.
fn a_wake_never_wakes_the_same_thread_twice<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        let first = it.sleeps(0, 0, Bits::ALL, SOON);
        if first == Slept::Woken {
            let second = it.sleeps(0, 0, Bits::ALL, SOON);
            assert_ne!(second, Slept::Woken, "woken twice by one call");
        }
        first
    });
    let woken = it.wakes(HERE, Bits::ALL, 2);
    assert!(woken <= 1, "one thread was woken {woken} times");
    it.world.tick();
    let first = join(sleeper);
    assert_eq!(u32::from(first == Slept::Woken), woken);
}
/// Somebody moves all who sleep, if the number is still the old one. Another one stores a new number and then sleeps, expecting that. It is
/// never moved.
fn a_move_beside_a_store<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let later = go!([it] {
        it.stores(1);
        it.sleeps(0, 1, Bits::ALL, SOON)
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
fn a_moved_one_is_woken_there<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, Bits(1), FOREVER));
    let moved = it.moves(0).expect("nobody changes the number");
    assert_eq!(it.wakes(THERE, Bits(2), 1), 0, "it has other bits");
    assert_eq!(
        it.wakes(THERE, Bits(3), 1),
        moved,
        "whoever has moved is there"
    );
    if moved == 0 {
        // Not one who comes later is lost.
        it.stores(1);
        it.wakes(HERE, Bits::ALL, 1);
    } else {
        assert_eq!(it.wakes(HERE, Bits::ALL, 1), 0, "it is there twice");
    }
    let slept = join(sleeper);
    assert!(moved == 0 || slept == Slept::Woken, "{slept:?}");
}
/// One sleeps with a time, and is moved just as that ends. Nobody wakes it, so only its time can end the sleep, and nothing of it is left at
/// either number. In the old carrick the clock looked for it at the first number, and then forgot its time (#3245).
fn a_time_ends_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, Bits::ALL, SOON));
    let mover = go!([it] it.moves(0).expect("nobody changes the number"));
    it.world.tick();
    let moved = join(mover);
    assert!(moved <= 1, "one sleeps, and it has moved {moved}");
    let slept = join(sleeper);
    assert_eq!(slept, Slept::TooLong, "nobody has woken it");
    let left = [HERE, THERE].map(|key| it.wakes(key, Bits::ALL, 1));
    assert_eq!(left, [0; 2], "it is awake, and still in a queue");
}
/// A wake-op is one step across both numbers. Beside it somebody moves the sleeper from its second number to its first.
fn a_wake_at_two_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, Bits::ALL, SOON));
    // Moving from here to here changes nothing, and says whether it sleeps already.
    let how = Moves {
        from: HERE,
        to: HERE,
        wakes: HowMany(0),
        moves: HowMany::ALL,
    };
    let Ok(HowMany(asleep)) = it
        .table
        .requeue(&mut top(), &it.me(2), &how, || Ok::<_, Infallible>(()));
    if asleep == 0 {
        it.world.tick();
        join(sleeper);
        return;
    }
    let mover = go!([it] it.moves(0));
    let woken = it.wakes_at_two(THERE, HERE, 1, 1);
    let moved = join(mover);
    assert_eq!(
        woken, 1,
        "it slept before both calls, moved {moved:?}, and the wake-op found {woken}"
    );
    it.world.tick();
    assert_eq!(join(sleeper), Slept::Woken);
}
/// With `WOKEN_AT_ONCE = 1`, `WAKE(HERE, all)` beside `REQUEUE(HERE -> OTHER, all)` on two sleepers (two portions): either both are woken or
/// both are moved. Never a split in the middle.
fn a_wake_all_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let mover = go!([it] it.moves_between(3, HERE, OTHER, 0).expect("no store"));
    let woken = it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
    let moved = join(mover);
    assert!(
        woken == 2 || woken == 0,
        "all or none: woken {woken}, moved {moved}"
    );
    assert_eq!(woken + moved, 2, "every sleeper accounted for");
    it.wakes_as(2, OTHER, Bits::ALL, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `WOKEN_AT_ONCE = 1`, `WAKE_AT_TWO(THERE, HERE, all, all)` beside `REQUEUE(HERE -> OTHER, all)` on two sleepers (two portions): both are
/// woken or both are moved.
fn a_wake_op_all_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let mover = go!([it] it.moves_between(3, HERE, OTHER, 0).expect("no store"));
    let woken = it.wakes_at_two_as(2, THERE, HERE, u32::MAX, u32::MAX);
    let moved = join(mover);
    assert!(
        woken == 2 || woken == 0,
        "all or none: woken {woken}, moved {moved}"
    );
    assert_eq!(woken + moved, 2, "every sleeper accounted for");
    it.wakes_as(2, OTHER, Bits::ALL, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `WOKEN_AT_ONCE = 1`, two moves in opposite directions (`HERE -> THERE` and `THERE -> HERE`) never deadlock and leave both sleepers at one
/// number.
fn two_moves_in_opposite_directions<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps_at(0, HERE, 0, Bits::ALL, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, THERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
        it.wakes_as(2, THERE, Bits::ALL, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let rev = go!([it] it.moves_between(3, THERE, HERE, 0).expect("no store"));
    let _fwd = it.moves_between(2, HERE, THERE, 0).expect("no store");
    let _rev = join(rev);
    let w_here = it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
    let w_there = it.wakes_as(2, THERE, Bits::ALL, u32::MAX);
    assert!(
        (w_here == 2 && w_there == 0) || (w_here == 0 && w_there == 2),
        "both end at one key: here {w_here}, there {w_there}"
    );
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// A caller that is killed between two portions of `WAKE(HERE, all)` still finishes both portions and passes the turn on.
fn a_killed_waker_finishes_and_passes_the_turn<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let waker = go!([it] it.wakes_as(2, HERE, Bits::ALL, u32::MAX));
    it.kill(2);
    let moved = it.moves_between(3, HERE, OTHER, 0).expect("no store");
    let woken = join(waker);
    assert!(
        woken == 2 || woken == 0,
        "killed waker still finishes all or none: woken {woken}, moved {moved}"
    );
    assert_eq!(woken + moved, 2);
    it.wakes_as(3, OTHER, Bits::ALL, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `WOKEN_AT_ONCE = 1`, `REQUEUE(HERE -> OTHER, all)` in two portions beside `WAKE(OTHER, all)`: the move holds the second gate's turn too,
/// so the wake at `OTHER` finds either both sleepers or neither.
fn a_move_holds_the_second_gates_turn<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, Bits::ALL, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let mover = go!([it] it.moves_between(3, HERE, OTHER, 0).expect("no store"));
    let woken = it.wakes_as(2, OTHER, Bits::ALL, u32::MAX);
    let moved = join(mover);
    assert_eq!(moved, 2);
    assert!(woken == 0 || woken == 2, "all or none there: {woken}");
    it.wakes_as(2, OTHER, Bits::ALL, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `WOKEN_AT_ONCE = 1`, a two-portion `WAKE(HERE, 2)` on one sleeper holds `HERE`'s turn while two opposite moves (`HERE -> THERE` and
/// `THERE -> HERE`) both enter `take_two_turns`. Taking the two turns in address order never deadlocks.
fn two_turns_keep_one_order<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, Bits::ALL, FOREVER));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 1 {
        it.stores(1);
        it.wakes_as(1, HERE, Bits::ALL, u32::MAX);
        join(s0);
        return;
    }
    let one = go!([it] it.moves_between(2, HERE, THERE, 0));
    let two = go!([it] it.moves_between(3, THERE, HERE, 0));
    it.wakes_as(1, HERE, Bits::ALL, 2);
    join(one);
    join(two);
    it.wakes_as(1, HERE, Bits::ALL, u32::MAX);
    it.wakes_as(1, THERE, Bits::ALL, u32::MAX);
    assert_eq!(join(s0), Slept::Woken);
}
/// A wake that meets a `wait_with_rearm` sleeper after `WALL_CLOCK_ALERT` and before `rearm_in_place`
/// must count it as woken (`woken == 1`) rather than returning `0` while the sleeper wakes.
fn a_wake_counts_a_rearming_sleeper<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps_on(0));
    loom::thread::yield_now();
    if it.entered.load(Acquire) == 0 {
        it.stores(1);
        it.wakes_as(1, HERE, Bits::ALL, 1);
        let _ = join(sleeper);
        return;
    }
    let wall = go!([it] {
        it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT);
    });
    let woken = it.wakes_as(2, HERE, Bits::ALL, 1);
    join(wall);
    let end = join(sleeper);
    match end {
        Slept::Woken => assert_eq!(woken, 1, "a wake must count a rearming sleeper as woken"),
        Slept::AnotherNumber => assert_eq!(woken, 0, "before-queue alert never entered queue"),
        other @ (Slept::TooLong | Slept::Killed) => panic!("unexpected end: {other:?}"),
    }
}
/// A move that meets a `wait_with_rearm` sleeper after `WALL_CLOCK_ALERT` and before `rearm_in_place`
/// must move it to `THERE` (`moved == 1`) so a subsequent wake on `THERE` wakes it (`woken == 1`).
fn a_requeue_moves_a_rearming_sleeper<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps_on(0));
    loom::thread::yield_now();
    if it.entered.load(Acquire) == 0 {
        it.stores(1);
        it.wakes_as(1, HERE, Bits::ALL, 1);
        let _ = join(sleeper);
        return;
    }
    let wall = go!([it] {
        it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT);
    });
    let moved = it.moves_between(2, HERE, THERE, 0).expect("no store");
    let woken = it.wakes_as(2, THERE, Bits::ALL, 1);
    join(wall);
    let end = join(sleeper);
    match end {
        Slept::Woken => {
            assert_eq!(moved, 1, "a move must move a rearming sleeper");
            assert_eq!(woken, 1, "a wake at THERE must count the moved sleeper");
        }
        Slept::AnotherNumber => {
            assert_eq!(moved, 0, "before-queue alert never entered queue");
            assert_eq!(woken, 0, "before-queue alert never entered queue");
        }
        other @ (Slept::TooLong | Slept::Killed) => panic!("unexpected end: {other:?}"),
    }
}
