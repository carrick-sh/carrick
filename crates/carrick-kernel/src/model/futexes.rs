//! Sleepers at a number in memory, beside those who change it, wake them and move them: futex(2).
//!
//! It runs Linux's own `futex/table.rs`, compiled in here by its path. The number is loom's, and a program stores it without any order. So
//! only the gate's lock says what a sleeper sees. Which number a sleeper means is no matter here: it's `crates/carrick-guest-linux/src/futex.rs`
//! that finds out, and programs in the ladder ask about that.
use super::{
    instead::{fewer_in_the_model, wrong},
    platform::{Loom, Seat, World, cpu, go, join, set_wait_once, top, whole},
};
use carrick_arch::Refused;
use carrick_linux_abi::{FromArg, FutexBits, FutexNumber, RobustList};
use carrick_sync::{Alerts, Current, Ended, Until, Word};
use carrick_wire::Ticks;
use core::convert::Infallible;
use loom::sync::atomic::{
    AtomicU32, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::{boxed::Box, sync::Arc, vec::Vec};
use table::{Awake, Moves, RetryLook, Table, WaitEnd, WakeTwo, Want};

#[path = "../../../carrick-guest-linux/src/futex/table.rs"]
#[expect(dead_code, reason = "`with_secret` and `wake_one` are for the kernel")]
mod table;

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
    a_wall_alert_before_queue_reads_the_number_again = a_wall_alert_before_queue_reads_the_number_again::<SHIPS>, Some(2);
    a_wake_counts_a_rearming_sleeper = a_wake_counts_a_rearming_sleeper::<SHIPS>, Some(2);
    a_requeue_moves_a_rearming_sleeper = a_requeue_moves_a_rearming_sleeper::<SHIPS>, Some(2);
    two_at_a_word_that_dies = two_at_a_word_that_dies::<SHIPS>, Some(3);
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

/// The shipping table of futexes, and a number in a program's memory.
struct Memory<const SHIPS: bool> {
    table: Table<u32, Loom<SHIPS>>,
    /// Backing storage for `table`'s racks; dropped after `table` once all threads in the run have joined.
    _racks: Box<[table::Rack<u32, Loom<SHIPS>>]>,
    number: AtomicU32,
    entered: AtomicU32,
    world: Arc<World<SHIPS>>,
    more: [Word<Loom<SHIPS>>; 2],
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
impl<const SHIPS: bool> Memory<SHIPS> {
    fn new() -> Arc<Self> {
        // One contiguous heap allocation so gate addresses have a deterministic order across loom runs,
        // and owned by `Memory` so each loom iteration frees it instead of leaking.
        let mut racks = Vec::with_capacity(table::RACKS);
        for _ in 0..table::RACKS {
            racks.push(table::empty_rack());
        }
        let racks = racks.into_boxed_slice();
        let base = racks.as_ptr();
        let mut idx = 0usize;
        let Ok(table) = Table::new([1, 2], || {
            // SAFETY: `racks` is boxed at a fixed heap address and lives in `Memory` until every thread of this run has joined.
            let rack: &'static table::Rack<u32, Loom<SHIPS>> = unsafe { &*base.add(idx) };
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
    /// FUTEX_WAIT_BITSET on `key`.
    fn sleeps_at(
        &self,
        who: usize,
        key: u32,
        expected: u32,
        bits: FutexBits,
        until: Until,
    ) -> Slept {
        let me = self.me(who);
        let look = || {
            let n = self.number.load(Relaxed);
            if n == expected {
                self.entered.fetch_add(1, Release);
            }
            Ok::<_, Refused>(FutexNumber(n))
        };
        let whom = Want { key, bits };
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
    fn sleeps_after(&self, who: usize, need: u32, key: u32) -> Slept {
        if self.entered.load(Acquire) < need {
            return Slept::AnotherNumber;
        }
        self.sleeps_at(who, key, 0, FutexBits::ANY, FOREVER)
    }
    /// FUTEX_WAIT_BITSET on `HERE`.
    fn sleeps(&self, who: usize, expected: u32, bits: FutexBits, until: Until) -> Slept {
        self.sleeps_at(who, HERE, expected, bits, until)
    }
    /// FUTEX_WAKE_BITSET as thread `who`.
    fn wakes_as(&self, who: usize, key: u32, bits: FutexBits, most: u32) -> u32 {
        let me = self.me(who);
        self.table.wake(&mut top(), &me, Want { key, bits }, most)
    }
    /// FUTEX_WAKE_BITSET.
    fn wakes(&self, key: u32, bits: FutexBits, most: u32) -> u32 {
        self.wakes_as(2, key, bits, most)
    }
    /// FUTEX_WAKE_OP across two numbers, with a condition that holds.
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
            wakes_first,
            wakes_second,
        };
        let Ok(woken) = self
            .table
            .wake_op(&mut top(), &me, &how, || Ok::<_, Infallible>(true));
        woken
    }
    fn wakes_at_two(&self, first: u32, second: u32, wakes_first: u32, wakes_second: u32) -> u32 {
        self.wakes_at_two_as(2, first, second, wakes_first, wakes_second)
    }
    /// FUTEX_CMP_REQUEUE from `from` to `to`, of all who sleep. `None` if another number is there.
    fn moves_between(&self, who: usize, from: u32, to: u32, expected: u32) -> Option<u32> {
        let me = self.me(who);
        let how = Moves {
            from,
            to,
            wakes: 0,
            moves: u32::MAX,
        };
        let look = || match self.number.load(Relaxed) {
            now if now == expected => Ok(()),
            _ => Err(Awake::AnotherNumber),
        };
        match self.table.requeue(&mut top(), &me, &how, look) {
            Ok(moved) => Some(moved),
            Err(Awake::AnotherNumber) => None,
            Err(why) => panic!("{why:?}"),
        }
    }
    /// FUTEX_CMP_REQUEUE from here to there, of all who sleep. `None` if another number is there.
    fn moves(&self, expected: u32) -> Option<u32> {
        self.moves_between(3, HERE, THERE, expected)
    }
}

/// Somebody stores another number, and then wakes one. The sleeper either sees that number, or it's woken. It never sleeps on.
fn a_store_then_a_wake<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    it.stores(1);
    let woken = it.wakes(HERE, FutexBits::ANY, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "{woken} woken");
}
/// Row 14 of `SLICE4.md` section 5: a futex word moves to a second home (as on a copy-on-write
/// fault), and the writer flushes the sleeper's CPU translation before calling the real futex wake.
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
            Ok::<_, Refused>(FutexNumber(h[home].load(Relaxed)))
        };
        let whom = Want {
            key: HERE,
            bits: FutexBits::ANY,
        };
        match it
            .table
            .sleep(&mut top(), &me, whom, FOREVER, FutexNumber(0), look)
        {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(Ended::TimedOut)) => Slept::TooLong,
            Ok(Err(Ended::Killed(_))) => Slept::Killed,
            Err(Awake::AnotherNumber) => Slept::AnotherNumber,
            other => panic!("{other:?}"),
        }
    });
    let old = homes[0].load(Relaxed);
    homes[1].store(old, Relaxed);
    homes[1].store(1, Release);
    tlb[1].store(1, Release);
    if !wrong!(AStoreToANewPageSkipsFlush) {
        tlb[0].store(1, Release);
    }
    let woken = it.wakes(HERE, FutexBits::ANY, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "{woken} woken");
}
/// The same if the sleeper is held up once, as `every_wait_may_take_a_while` does it. That is no reason to sleep at the old number.
fn one_held_up_sees_the_change<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        set_wait_once();
        it.sleeps(0, 0, FutexBits::ANY, FOREVER)
    });
    it.stores(1);
    let woken = it.wakes(HERE, FutexBits::ANY, 1);
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(join(sleeper), want, "held up, and {woken} woken");
}
/// Two sleep, and one is woken. Meanwhile the time of the one is over, and somebody kills the other. As many are awake as the wake says, and
/// never more than one.
fn a_wake_a_time_and_a_kill<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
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
fn a_wake_is_a_moment<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let one = go!([it] it.sleeps(0, 0, FutexBits::ANY, SOON));
    let first = it.wakes(HERE, FutexBits::ANY, 2);
    it.world.tick();
    let slept = join(one);
    let awake = u32::from(slept == Slept::Woken);
    assert_eq!(awake, first, "{slept:?}, and {first} were woken");
}
/// A thread sleeps, and as soon as it is woken it sleeps at the same number again. A wake for two still wakes it at most once.
fn a_wake_never_wakes_the_same_thread_twice<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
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
fn a_move_beside_a_store<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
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
fn a_moved_one_is_woken_there<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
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
/// One sleeps with a time, and is moved just as that ends. Nobody wakes it, so only its time can end the sleep, and nothing of it is left at
/// either number. In the old carrick the clock looked for it at the first number, and then forgot its time (#3245).
fn a_time_ends_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, FutexBits::ANY, SOON));
    let mover = go!([it] it.moves(0).expect("nobody changes the number"));
    it.world.tick();
    let moved = join(mover);
    assert!(moved <= 1, "one sleeps, and it has moved {moved}");
    let slept = join(sleeper);
    assert_eq!(slept, Slept::TooLong, "nobody has woken it");
    let left = [HERE, THERE].map(|key| it.wakes(key, FutexBits::ANY, 1));
    assert_eq!(left, [0; 2], "it is awake, and still in a queue");
}
/// A wake-op is one step across both numbers. Beside it somebody moves the sleeper from its second number to its first.
fn a_wake_at_two_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] it.sleeps(0, 0, FutexBits::ANY, SOON));
    // Moving from here to here changes nothing, and says whether it sleeps already.
    let how = Moves {
        from: HERE,
        to: HERE,
        wakes: 0,
        moves: u32::MAX,
    };
    let asleep = it
        .table
        .requeue(&mut top(), &it.me(2), &how, || Ok(()))
        .expect("no look");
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
/// With `AT_ONCE = 1`, `WAKE(HERE, all)` beside `REQUEUE(HERE -> OTHER, all)` on two sleepers (two portions): either both are woken or
/// both are moved. Never a split in the middle.
fn a_wake_all_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let mover = go!([it] it.moves_between(3, HERE, OTHER, 0).expect("no store"));
    let woken = it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
    let moved = join(mover);
    assert!(
        woken == 2 || woken == 0,
        "all or none: woken {woken}, moved {moved}"
    );
    assert_eq!(woken + moved, 2, "every sleeper accounted for");
    it.wakes_as(2, OTHER, FutexBits::ANY, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `AT_ONCE = 1`, `WAKE_OP(THERE, HERE, all, all)` beside `REQUEUE(HERE -> OTHER, all)` on two sleepers (two portions): both are
/// woken or both are moved.
fn a_wake_op_all_beside_a_move<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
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
    it.wakes_as(2, OTHER, FutexBits::ANY, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `AT_ONCE = 1`, two moves in opposite directions (`HERE -> THERE` and `THERE -> HERE`) never deadlock and leave both sleepers at one
/// number.
fn two_moves_in_opposite_directions<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps_at(0, HERE, 0, FutexBits::ANY, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, THERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
        it.wakes_as(2, THERE, FutexBits::ANY, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let rev = go!([it] it.moves_between(3, THERE, HERE, 0).expect("no store"));
    let _fwd = it.moves_between(2, HERE, THERE, 0).expect("no store");
    let _rev = join(rev);
    let w_here = it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
    let w_there = it.wakes_as(2, THERE, FutexBits::ANY, u32::MAX);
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
    let s0 = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let waker = go!([it] it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX));
    it.kill(2);
    let moved = it.moves_between(3, HERE, OTHER, 0).expect("no store");
    let woken = join(waker);
    assert!(
        woken == 2 || woken == 0,
        "killed waker still finishes all or none: woken {woken}, moved {moved}"
    );
    assert_eq!(woken + moved, 2);
    it.wakes_as(3, OTHER, FutexBits::ANY, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `AT_ONCE = 1`, `REQUEUE(HERE -> OTHER, all)` in two portions beside `WAKE(OTHER, all)`: the move holds the second gate's turn too,
/// so the wake at `OTHER` finds either both sleepers or neither.
fn a_move_holds_the_second_gates_turn<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    let s1 = go!([it] it.sleeps_after(1, 1, HERE));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 2 {
        it.stores(1);
        it.wakes_as(2, HERE, FutexBits::ANY, u32::MAX);
        for s in [s0, s1] {
            join(s);
        }
        return;
    }
    let mover = go!([it] it.moves_between(3, HERE, OTHER, 0).expect("no store"));
    let woken = it.wakes_as(2, OTHER, FutexBits::ANY, u32::MAX);
    let moved = join(mover);
    assert_eq!(moved, 2);
    assert!(woken == 0 || woken == 2, "all or none there: {woken}");
    it.wakes_as(2, OTHER, FutexBits::ANY, u32::MAX);
    for s in [s0, s1] {
        assert_eq!(join(s), Slept::Woken);
    }
}
/// With `AT_ONCE = 1`, a two-portion `WAKE(HERE, 2)` on one sleeper holds `HERE`'s turn while two opposite moves (`HERE -> THERE` and
/// `THERE -> HERE`) both enter `take_two_turns`. Taking the two turns in address order never deadlocks.
fn two_turns_keep_one_order<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new();
    let s0 = go!([it] it.sleeps(0, 0, FutexBits::ANY, FOREVER));
    loom::thread::yield_now();
    if it.entered.load(Acquire) < 1 {
        it.stores(1);
        it.wakes_as(1, HERE, FutexBits::ANY, u32::MAX);
        join(s0);
        return;
    }
    let one = go!([it] it.moves_between(2, HERE, THERE, 0));
    let two = go!([it] it.moves_between(3, THERE, HERE, 0));
    it.wakes_as(1, HERE, FutexBits::ANY, 2);
    join(one);
    join(two);
    it.wakes_as(1, HERE, FutexBits::ANY, u32::MAX);
    it.wakes_as(1, THERE, FutexBits::ANY, u32::MAX);
    assert_eq!(join(s0), Slept::Woken);
}
/// P0: a wall-clock alert arrives before the sleeper enters the futex queue, while another thread stores a new
/// number and wakes. The retry must read the number again (EAGAIN) instead of sleeping forever.
fn a_wall_alert_before_queue_reads_the_number_again<const SHIPS: bool>() {
    use crate::WALL_CLOCK_ALERT;
    use core::ops::ControlFlow::{Break, Continue};
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        let mut at = top();
        let me = it.me(0);
        let mut retry = RetryLook::Read;
        loop {
            let prev_look = core::mem::replace(&mut retry, RetryLook::Read);
            let look = || {
                if prev_look == RetryLook::Skip {
                    Ok(FutexNumber(0))
                } else {
                    Ok(FutexNumber(it.number.load(Relaxed)))
                }
            };
            let until = Until {
                deadline: None,
                accept: Alerts::NONE.with(WALL_CLOCK_ALERT),
            };
            let res = it.table.sleep_rearm(
                &mut at,
                &me,
                Want {
                    key: HERE,
                    bits: FutexBits::ANY,
                },
                until,
                FutexNumber(0),
                prev_look,
                look,
                |_, ended| match ended {
                    Ended::Attention(a)
                        if a.alerts().has(WALL_CLOCK_ALERT)
                            && a.alerts().without(WALL_CLOCK_ALERT) == Alerts::NONE =>
                    {
                        let _ = me.word().take_alert(WALL_CLOCK_ALERT);
                        Continue(None)
                    }
                    other @ (Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => {
                        Break(other)
                    }
                },
            );
            match res {
                Ok(WaitEnd::Woken) => return Slept::Woken,
                Ok(WaitEnd::TimedOut) => return Slept::TooLong,
                Ok(WaitEnd::Ended {
                    why: Ended::Killed(_),
                    ..
                }) => return Slept::Killed,
                Ok(WaitEnd::Ended {
                    why: Ended::Attention(_),
                    retry: next,
                }) => {
                    let _ = me.word().take_attention();
                    retry = next;
                }
                Ok(WaitEnd::Ended {
                    why: Ended::TimedOut,
                    ..
                }) => return Slept::TooLong,
                Err(Awake::AnotherNumber) => return Slept::AnotherNumber,
                Err(Awake::Refused) => unreachable!("model look never faults"),
            }
        }
    });
    let wall = go!([it] {
        it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT);
    });
    it.stores(1);
    it.wakes_as(2, HERE, FutexBits::ANY, 1);
    join(wall);
    let end = join(sleeper);
    assert!(
        matches!(end, Slept::Woken | Slept::AnotherNumber),
        "sleeper must either be woken or see the new number: {end:?}"
    );
}
/// P1 4: a `FUTEX_WAKE` that meets a `wait_with_rearm` sleeper after `WALL_CLOCK_ALERT` and before `rearm_in_place`
/// must count it as woken (`woken == 1`) rather than returning `0` while the sleeper wakes.
fn a_wake_counts_a_rearming_sleeper<const SHIPS: bool>() {
    use crate::WALL_CLOCK_ALERT;
    use core::ops::ControlFlow::{Break, Continue};
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        let mut at = top();
        let me = it.me(0);
        let until = Until {
            deadline: None,
            accept: Alerts::NONE.with(WALL_CLOCK_ALERT),
        };
        let res = it.table.sleep_rearm(
            &mut at,
            &me,
            Want {
                key: HERE,
                bits: FutexBits::ANY,
            },
            until,
            FutexNumber(0),
            RetryLook::Read,
            || {
                let n = it.number.load(Relaxed);
                if n == 0 {
                    it.entered.fetch_add(1, Release);
                }
                Ok(FutexNumber(n))
            },
            |_, ended| match ended {
                Ended::Attention(a)
                    if a.alerts().has(WALL_CLOCK_ALERT)
                        && a.alerts().without(WALL_CLOCK_ALERT) == Alerts::NONE =>
                {
                    let _ = me.word().take_alert(WALL_CLOCK_ALERT);
                    Continue(None)
                }
                other @ (Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => Break(other),
            },
        );
        match res {
            Ok(WaitEnd::Woken) => Slept::Woken,
            Ok(
                WaitEnd::TimedOut
                | WaitEnd::Ended {
                    why: Ended::TimedOut,
                    ..
                },
            ) => Slept::TooLong,
            Ok(WaitEnd::Ended {
                why: Ended::Killed(_),
                ..
            }) => Slept::Killed,
            Ok(WaitEnd::Ended {
                why: Ended::Attention(_),
                ..
            }) => Slept::AnotherNumber,
            Err(Awake::AnotherNumber) => Slept::AnotherNumber,
            Err(Awake::Refused) => unreachable!("model look never faults"),
        }
    });
    loom::thread::yield_now();
    if it.entered.load(Acquire) == 0 {
        it.stores(1);
        it.wakes_as(1, HERE, FutexBits::ANY, 1);
        let _ = join(sleeper);
        return;
    }
    let wall = go!([it] {
        it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT);
    });
    let woken = it.wakes_as(2, HERE, FutexBits::ANY, 1);
    join(wall);
    let end = join(sleeper);
    match end {
        Slept::Woken => assert_eq!(
            woken, 1,
            "FUTEX_WAKE must count a rearming sleeper as woken"
        ),
        Slept::AnotherNumber => assert_eq!(woken, 0, "before-queue alert never entered queue"),
        other @ (Slept::TooLong | Slept::Killed) => panic!("unexpected end: {other:?}"),
    }
}
/// P1 4: a `FUTEX_REQUEUE` that meets a `wait_with_rearm` sleeper after `WALL_CLOCK_ALERT` and before `rearm_in_place`
/// must move it to `THERE` (`moved == 1`) so a subsequent wake on `THERE` wakes it (`woken == 1`).
fn a_requeue_moves_a_rearming_sleeper<const SHIPS: bool>() {
    use crate::WALL_CLOCK_ALERT;
    use core::ops::ControlFlow::{Break, Continue};
    let it = Memory::<SHIPS>::new();
    let sleeper = go!([it] {
        let mut at = top();
        let me = it.me(0);
        let until = Until {
            deadline: None,
            accept: Alerts::NONE.with(WALL_CLOCK_ALERT),
        };
        let res = it.table.sleep_rearm(
            &mut at,
            &me,
            Want {
                key: HERE,
                bits: FutexBits::ANY,
            },
            until,
            FutexNumber(0),
            RetryLook::Read,
            || {
                let n = it.number.load(Relaxed);
                if n == 0 {
                    it.entered.fetch_add(1, Release);
                }
                Ok(FutexNumber(n))
            },
            |_, ended| match ended {
                Ended::Attention(a)
                    if a.alerts().has(WALL_CLOCK_ALERT)
                        && a.alerts().without(WALL_CLOCK_ALERT) == Alerts::NONE =>
                {
                    let _ = me.word().take_alert(WALL_CLOCK_ALERT);
                    Continue(None)
                }
                other @ (Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => Break(other),
            },
        );
        match res {
            Ok(WaitEnd::Woken) => Slept::Woken,
            Ok(
                WaitEnd::TimedOut
                | WaitEnd::Ended {
                    why: Ended::TimedOut,
                    ..
                },
            ) => Slept::TooLong,
            Ok(WaitEnd::Ended {
                why: Ended::Killed(_),
                ..
            }) => Slept::Killed,
            Ok(WaitEnd::Ended {
                why: Ended::Attention(_),
                ..
            }) => Slept::AnotherNumber,
            Err(Awake::AnotherNumber) => Slept::AnotherNumber,
            Err(Awake::Refused) => unreachable!("model look never faults"),
        }
    });
    loom::thread::yield_now();
    if it.entered.load(Acquire) == 0 {
        it.stores(1);
        it.wakes_as(1, HERE, FutexBits::ANY, 1);
        let _ = join(sleeper);
        return;
    }
    let wall = go!([it] {
        it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT);
    });
    let moved = it.moves_between(2, HERE, THERE, 0).expect("no store");
    let woken = it.wakes_as(2, THERE, FutexBits::ANY, 1);
    join(wall);
    let end = join(sleeper);
    match end {
        Slept::Woken => {
            assert_eq!(moved, 1, "FUTEX_REQUEUE must move a rearming sleeper");
            assert_eq!(woken, 1, "FUTEX_WAKE on THERE must count the moved sleeper");
        }
        Slept::AnotherNumber => {
            assert_eq!(moved, 0, "before-queue alert never entered queue");
            assert_eq!(woken, 0, "before-queue alert never entered queue");
        }
        other @ (Slept::TooLong | Slept::Killed) => panic!("unexpected end: {other:?}"),
    }
}
/// Row 18 of `SLICE4.md` section 5: the owner of a robust mutex dies and marks its word
/// `FUTEX_OWNER_DIED` (preserving `FUTEX_WAITERS`, matching `farewell.rs::handle_futex_death`)
/// before waking a waiter that has just looked at the word and is about to wait. In every order
/// the waiter either sees the death mark or sleeps and is woken.
fn two_at_a_word_that_dies<const SHIPS: bool>() {
    const OWNER: u32 = 2;
    let it = Memory::<SHIPS>::new();
    let initial = OWNER | RobustList::FUTEX_WAITERS;
    it.stores(initial);
    let waiter = go!([it] it.sleeps(0, initial, FutexBits::ANY, FOREVER));
    let mark_after = wrong!(MarkAfterWake);
    let mut woken = 0;
    let mut uval = it.number.load(Relaxed);
    loop {
        if (uval & RobustList::FUTEX_TID_MASK) == OWNER {
            let waiters = uval & RobustList::FUTEX_WAITERS;
            let nval = waiters | RobustList::FUTEX_OWNER_DIED;
            if mark_after && waiters != 0 {
                woken = it.wakes_as(1, HERE, FutexBits::ANY, 1);
            }
            if let Err(was) = it.number.compare_exchange(uval, nval, AcqRel, Acquire) {
                uval = was;
                continue;
            }
            if !mark_after && waiters != 0 {
                woken = it.wakes_as(1, HERE, FutexBits::ANY, 1);
            }
        }
        break;
    }
    let slept = join(waiter);
    let final_word = it.number.load(Acquire);
    assert_ne!(
        final_word & RobustList::FUTEX_OWNER_DIED,
        0,
        "owner death mark must be set: {final_word:#x}"
    );
    let want = [Slept::AnotherNumber, Slept::Woken][woken as usize];
    assert_eq!(slept, want, "{woken} woken, word {final_word:#x}");
}
