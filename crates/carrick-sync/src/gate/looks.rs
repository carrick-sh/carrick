//! Many wait at one gate, one thing happens after the other, and this counts whom somebody looks at. Loom tries every order of a few
//! threads. Here a thousand wait, and each comes, goes and is told in a random order that a seed gives.
//!
//! Nobody ever sleeps. A thread that is told something before it has left its CPU only reads it later.
use super::*;
use crate::{Alert, ChangeL, DrainList, Keep, MaySleep, Node, ObjectL, Observer, RawLock};
use std::{
    boxed::Box,
    cell::{Cell, UnsafeCell},
    mem::ManuallyDrop,
    ops::Deref,
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicPtr, AtomicU64},
    },
    vec::Vec,
};

std::thread_local! {
    static LOOKS: Cell<u32> = const { Cell::new(0) };
    static PAUSES: Cell<u32> = const { Cell::new(0) };
    static INSERT_STEPS: Cell<usize> = const { Cell::new(0) };
    /// How many timers have rung.
    static RUNG: Cell<usize> = const { Cell::new(0) };
    static LIST: DrainList = const { DrainList::new() };
}
/// Somebody compared one place during a sorted queue insertion.
pub(crate) fn insert_step() {
    INSERT_STEPS.set(INSERT_STEPS.get() + 1);
}
/// How many sorted insertion comparisons that takes on this thread.
fn insert_steps(f: impl FnOnce()) -> usize {
    INSERT_STEPS.set(0);
    f();
    INSERT_STEPS.take()
}
/// How many looks that takes.
fn looks(f: impl FnOnce()) -> u32 {
    LOOKS.set(0);
    f();
    LOOKS.take()
}

// ---- a machine with one CPU, where nobody sleeps ------------------------------------------------

struct Alone;
struct Held(Cell<bool>);
impl RawLock for Held {
    const ONE: bool = false;
    fn new() -> Self {
        Held(Cell::new(false))
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        assert!(!self.0.replace(true), "it is held already");
        let r = f();
        self.0.set(false);
        r
    }
    fn has_a_line(&self) -> bool {
        unreachable!("there is one CPU")
    }
}
// SAFETY: there's one CPU, and nobody parks.
unsafe impl Platform for Alone {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock<L: Spin> = Held;
    type Seat = ();
    unsafe fn switch_away<H: MaySleep>(_: &(), _: &mut At<'_, H>, _: impl FnOnce() -> bool) {
        unreachable!("somebody sleeps")
    }
    unsafe fn queue(_: *const (), _: &mut At<'_, Drain>) {
        unreachable!("somebody slept")
    }
    fn nudge(_: &()) {}
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        LIST.with(f)
    }
    fn clock() -> &'static Timers<Alone> {
        unreachable!("somebody asks for a clock")
    }
    fn time_was_set(_: &Timers<Alone>, _: AlarmIs) {}
    fn pauses_in_a_wait(_: &mut At<'_, ChangeL>) {
        PAUSES.set(PAUSES.get() + 1)
    }
    fn try_again(_: u32) -> bool {
        false
    }
    fn looks_at_one() {
        LOOKS.set(LOOKS.get() + 1)
    }
}
fn top() -> At<'static, Top> {
    // SAFETY: nothing is held where this is called.
    unsafe { At::enter() }
}

const TOLD: Alert = Alert::new(1);

/// It stays where it is, because the queue leads to it.
type Sleeps<T, L> = Pin<Box<Sleeper<T, L>>>;
/// A thread that waits at a gate, and hasn't left its CPU.
struct Sleeper<T: State, L: Spin> {
    word: Word<Alone>,
    place: Place<T, L, Alone>,
}
impl<T: State, L: Spin> Sleeper<T, L> {
    fn new() -> Sleeps<T, L> {
        Box::pin(Sleeper {
            word: Word::new(()),
            place: Place::new(),
        })
    }
    fn place(self: Pin<&Self>) -> Pin<&Place<T, L, Alone>> {
        // SAFETY: the place is pinned with its sleeper.
        unsafe { self.map_unchecked(|it| &it.place) }
    }
    /// False if it had nothing to wait for.
    fn waits(self: Pin<&Self>, gate: &Gate<T, L, Alone>, want: T::Want) -> bool {
        let it = self.get_ref();
        it.word.arm(Alerts::NONE.with(TOLD)).unwrap();
        // SAFETY: nobody else is this thread.
        let me = unsafe { Current::new(&it.word) };
        // SAFETY: whoever drops it calls `goes` before that.
        !unsafe {
            it.word.joins(&self.place());
            gate.join(&mut top(), &me, Source::Gate, self.place(), want)
        }
    }
    /// Its wait is over from now on, and it still stands in the queue.
    fn is_told(&self) {
        self.word.post(&mut top(), TOLD)
    }
    /// It leaves the queue, and says whether it got what it wanted.
    fn goes(self: Pin<&Self>) -> bool {
        // SAFETY: nobody else is this thread.
        let me = unsafe { Current::new(&self.get_ref().word) };
        let got = leaves(&me, self.place(), &mut top()).is_some();
        let (_, _) = self.word.disarm();
        self.word.take_attention();
        got
    }
}

// ---- how many looks -----------------------------------------------------------------------------

/// If the test fails, whoever waits stays where it is. Otherwise the gate and each place would stop once more, and nobody would hear
/// why it failed.
struct Kept<T>(ManuallyDrop<T>);
impl<T> Kept<T> {
    fn new(it: T) -> Self {
        Kept(ManuallyDrop::new(it))
    }
}
impl<T> Deref for Kept<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T> Drop for Kept<T> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            // SAFETY: nobody uses it after this.
            unsafe { ManuallyDrop::drop(&mut self.0) }
        }
    }
}

const MANY: usize = 1_000;

/// A word of a program, by its number, and how many more of those who wait for it may go.
#[derive(Default)]
struct Bucket {
    key: u32,
    left: u32,
}
impl State for Bucket {
    type Shared = ();
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "a futex";
    fn ready(&self, _: &(), key: &u32) -> bool {
        self.left > 0 && self.key == *key
    }
    fn take(&mut self, _: &(), _: &u32) {
        self.left -= 1
    }
    fn is_over(&self) -> bool {
        self.left == 0
    }
}
type Futex = Gate<Bucket, ObjectL, Alone>;
/// How many it has woken.
fn wake(at: &Futex, key: u32, most: u32) -> u32 {
    let arm = |b: &mut Bucket| *b = Bucket { key, left: most };
    most - at.pulse(&mut top(), arm, |b| std::mem::take(&mut b.left))
}

/// A thousand sleep at one futex. Whoever wakes one, looks at one.
#[test]
fn a_wake_of_one_looks_at_few() {
    let futex = Kept::new(Futex::new(Bucket::default()));
    let all: Vec<_> = (0..MANY).map(|_| Sleeper::new()).collect();
    let all = Kept::new(all);
    let on_the_way = looks(|| {
        for one in all.iter() {
            assert!(one.as_ref().waits(&futex, 1), "nobody has woken it")
        }
    });
    assert_eq!(on_the_way, 0, "looks at others on the way to sleep");
    for most in [1, 1, 10] {
        let n = looks(|| assert_eq!(wake(&futex, 1, most), most));
        assert!(n <= most, "{n} looks to wake {most}");
    }
    // Nobody waits for this one, and only a look at everybody can tell.
    let n = looks(|| assert_eq!(wake(&futex, 2, 1), 0));
    let there = MANY as u32 - 12;
    assert!(n <= there, "{n} looks at {there}");
    all.iter().for_each(|one| one.is_told());
    let gone = all.iter().filter(|one| one.as_ref().goes()).count();
    assert_eq!(gone, 12);
}

/// A table's gate in small. Whoever waits for the turn stands before those who sleep, and only a walk gets at the sleepers.
struct Turned {
    turn_held: bool,
    crowd: Crowd,
}
impl Turned {
    fn new() -> Turned {
        Turned {
            turn_held: false,
            // SAFETY: nobody here takes it out of its state.
            crowd: unsafe { Crowd::new() },
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wants {
    Sleeps(u32),
    Turn,
}
impl State for Turned {
    type Shared = ();
    type Want = Wants;
    type Got = ();
    const NAME: &'static str = "a futex, or its turn";
    fn crowd(&self) -> Option<&Crowd> {
        Some(&self.crowd)
    }
    fn stands_before(want: &Wants) -> bool {
        *want == Wants::Turn
    }
    fn ready(&self, _: &(), want: &Wants) -> bool {
        *want == Wants::Turn && !self.turn_held
    }
    fn take(&mut self, _: &(), want: &Wants) {
        if *want == Wants::Turn {
            self.turn_held = true
        }
    }
    fn is_over(&self) -> bool {
        self.turn_held
    }
}
type Table = Gate<Turned, ObjectL, Alone>;
fn all_sleep(table: &Table) -> Kept<Vec<Sleeps<Turned, ObjectL>>> {
    let all = Kept::new((0..MANY).map(|_| Sleeper::new()).collect::<Vec<_>>());
    for one in all.iter() {
        let sleeps = one.as_ref().waits(table, Wants::Sleeps(1));
        assert!(sleeps, "nobody has woken it")
    }
    all
}

/// A thousand sleep in a table. Whoever comes looks at nobody, and whoever gives the turn on looks at the one who gets it.
#[test]
fn nobody_looks_at_the_crowd() {
    let table = Kept::new(Table::new(Turned::new()));
    let mut all = None;
    let on_the_way = looks(|| all = Some(all_sleep(&table)));
    let all = all.expect("they sleep");
    assert_eq!(on_the_way, 0, "looks at others on the way to sleep");
    let idle = looks(|| table.with(&mut top(), |_, _| ()));
    assert_eq!(idle, 0, "a hold that changes nothing looks at somebody");
    let waits = Kept::new([Sleeper::new(), Sleeper::new()]);
    table.with(&mut top(), |it, _| it.turn_held = true);
    for one in waits.iter() {
        assert!(one.as_ref().waits(&table, Wants::Turn), "somebody has it")
    }
    let held = looks(|| table.with(&mut top(), |_, _| ()));
    assert_eq!(held, 0, "a hold that has no turn to give looks at the line");
    for one in waits.iter() {
        let n = looks(|| table.with(&mut top(), |it, _| it.turn_held = false));
        assert_eq!(n, 1, "looks to give the turn on");
        assert!(one.as_ref().goes(), "they get it in the order they came")
    }
    all.iter().for_each(|one| one.is_told());
    assert_eq!(all.iter().filter(|one| one.as_ref().goes()).count(), 0);
}

/// Somebody wants the last one of a thousand. No hold looks at more than it may, and none looks at anybody twice, although the one where it
/// would go on leaves each time.
#[test]
fn a_walk_goes_on_where_it_stopped() {
    const AT_ONCE: u32 = 64;
    let table = Kept::new(Table::new(Turned::new()));
    // SAFETY: the gate goes last, when nobody waits any more.
    let table: &'static Table = unsafe { &*ptr::from_ref(&*table) };
    let all = all_sleep(table);
    let last = Kept::new(Sleeper::new());
    assert!(last.as_ref().waits(table, Wants::Sleeps(2)), "it sleeps");
    let mut left = ToFind { wakes: 1, moves: 0 };
    let (mut from, mut met, mut gone) = (Begins::AtTheFront, 0, Vec::new());
    loop {
        let mut end = Walked::NotAll;
        let n = looks(|| {
            end = table.hold_two(table, &mut top(), AT_ONCE, |both| {
                both.walk(Side::One, from, &mut left, |_, want| match want {
                    Wants::Sleeps(2) => Meets::This(*want),
                    Wants::Sleeps(_) | Wants::Turn => Meets::NotThis,
                })
            })
        });
        assert!(n <= AT_ONCE, "one hold looks at {n}");
        met += n;
        if end == Walked::ToItsEnd {
            break;
        }
        from = Begins::WhereItStopped;
        let next = met as usize + gone.len();
        assert!(next < MANY, "a walk gets no further");
        gone.push(next);
        let next = &all[next];
        next.is_told();
        assert!(!next.as_ref().goes(), "nobody has woken it")
    }
    assert_eq!(left, ToFind::default(), "it hasn't found the last one");
    let looked_at = MANY + 1 - gone.len();
    assert_eq!(met as usize, looked_at, "looks at each of them once");
    assert!(last.as_ref().goes(), "it's woken");
    for (_, one) in (all.iter().enumerate()).filter(|(nr, _)| !gone.contains(nr)) {
        one.is_told();
        assert!(!one.as_ref().goes(), "nobody has woken it")
    }
}

/// Two sleep in each of two tables, and somebody waits for each one's turn. One hold walks along both, and may look at three.
#[test]
fn two_walks_share_what_a_hold_may_look_at() {
    const AT_ONCE: u32 = 3;
    const NOBODYS: Wants = Wants::Sleeps(2);
    let tables = Kept::new([(); 2].map(|()| Table::new(Turned::new())));
    // SAFETY: the gates go last, when nobody waits any more.
    let [one, other]: &'static [Table; 2] = unsafe { &*ptr::from_ref(&*tables) };
    let all = Kept::new([(); 6].map(|()| Sleeper::new()));
    for (table, its) in [one, other].into_iter().zip(all.chunks(3)) {
        table.with(&mut top(), |it, _| it.turn_held = true);
        let wants = [Wants::Turn, Wants::Sleeps(1), Wants::Sleeps(1)];
        for (one, want) in its.iter().zip(wants) {
            assert!(one.as_ref().waits(table, want), "it waits")
        }
    }
    let meets = |_: &Turned, want: &Wants| match want {
        want if *want == NOBODYS => Meets::This(NOBODYS),
        Wants::Sleeps(_) | Wants::Turn => Meets::NotThis,
    };
    let walk = |sides: &[(Side, Begins)]| {
        let mut ends = Vec::new();
        let n = looks(|| {
            one.hold_two(other, &mut top(), AT_ONCE, |both| {
                for (side, from) in sides {
                    let mut left = ToFind { wakes: 1, moves: 0 };
                    ends.push(both.walk(*side, *from, &mut left, meets))
                }
            })
        });
        (n, ends)
    };
    let front = Begins::AtTheFront;
    let alone = walk(&[(Side::One, front)]);
    assert_eq!(
        alone,
        (2, [Walked::ToItsEnd].into()),
        "a walk looks at the line"
    );
    let first = walk(&[(Side::One, front), (Side::Other, front)]);
    let ends = [Walked::ToItsEnd, Walked::NotAll];
    assert_eq!(first, (AT_ONCE, ends.into()), "looks of the first hold");
    let second = walk(&[(Side::Other, Begins::WhereItStopped)]);
    assert_eq!(
        second,
        (1, [Walked::ToItsEnd].into()),
        "looks of the second hold"
    );
    for one in all.iter() {
        one.is_told();
        assert!(!one.as_ref().goes(), "nobody has woken it")
    }
}

/// A sorted queue stops at the first non-ready waiter even when 1,000 non-ready waiters sit behind it.
#[test]
fn a_sorted_queue_stops_at_the_first_not_ready() {
    #[derive(Default)]
    struct Versioned {
        latest: u32,
        walking: bool,
    }
    impl State for Versioned {
        type Shared = ();
        type Want = u32;
        type Got = ();
        const NAME: &'static str = "a sorted queue";
        const SORTED: bool = true;
        fn cmp_want(a: &u32, b: &u32) -> core::cmp::Ordering {
            a.cmp(b)
        }
        fn ready(&self, _: &(), want: &u32) -> bool {
            *want < self.latest
        }
        fn take(&mut self, _: &(), _: &u32) {}
        fn is_over(&self) -> bool {
            !self.walking
        }
    }
    let gate: Kept<Gate<Versioned, ObjectL, Alone>> = Kept::new(Gate::new(Versioned::default()));
    let all: Kept<Vec<_>> = Kept::new((0..MANY).map(|_| Sleeper::new()).collect());
    for one in all.iter() {
        assert!(one.as_ref().waits(&gate, 1), "not ready yet");
    }
    let n = looks(|| {
        gate.with(&mut top(), |v, _| {
            v.latest = 1;
            v.walking = true;
        });
    });
    assert_eq!(
        n, 1,
        "sorted settle scanned past the first non-ready waiter"
    );
    all.iter().for_each(|one| one.is_told());
    assert_eq!(all.iter().filter(|one| one.as_ref().goes()).count(), 0);
}

/// Enrolling a late waiter with an older version via `enrol_if` rejects it in 0 insert steps
/// instead of walking backwards past all newer waiters.
#[test]
fn a_late_old_waiter_does_not_walk_a_sorted_queue() {
    use std::sync::Arc;

    #[derive(Default)]
    struct Versioned {
        latest: u32,
    }
    impl State for Versioned {
        type Shared = ();
        type Want = u32;
        type Got = ();
        const NAME: &'static str = "a sorted queue";
        const SORTED: bool = true;
        fn cmp_want(a: &u32, b: &u32) -> core::cmp::Ordering {
            a.cmp(b)
        }
        fn ready(&self, _: &(), _want: &u32) -> bool {
            // Simulate a walk paused between chunks: nobody wakes yet.
            false
        }
        fn take(&mut self, _: &(), _: &u32) {}
        fn is_over(&self) -> bool {
            true
        }
    }
    struct Ref<T>(Arc<T>);
    impl<T> Clone for Ref<T> {
        fn clone(&self) -> Self {
            Ref(self.0.clone())
        }
    }
    impl<T> Deref for Ref<T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.0
        }
    }
    // SAFETY: `Arc::into_raw`/`Arc::from_raw` keep the object pinned in place.
    unsafe impl<T: Send + Sync> crate::Keep<T> for Ref<T> {
        fn into_raw(self) -> ptr::NonNull<T> {
            // SAFETY: `Arc::into_raw` is always non-null.
            unsafe { ptr::NonNull::new_unchecked(Arc::into_raw(self.0).cast_mut()) }
        }
        unsafe fn from_raw(raw: ptr::NonNull<T>) -> Self {
            // SAFETY: paired with `into_raw`.
            Ref(unsafe { Arc::from_raw(raw.as_ptr()) })
        }
    }
    struct Waiter(Node<Versioned, ObjectL, Alone>);
    impl Observer<Versioned> for Waiter {
        type Ref = Ref<Waiter>;
        fn granted(_: &Ref<Waiter>, _: &mut At<'_, Drain>, (): ()) {}
    }

    let gate: Gate<Versioned, ObjectL, Alone> = Gate::new(Versioned { latest: 1 });
    let mut at = top();
    let old = Ref(Arc::new(Waiter(Node::new())));
    gate.enrol(&mut at, &old, |w: &Waiter| &w.0, 0);
    let newer: Vec<_> = (0..MANY)
        .map(|_| {
            let w = Ref(Arc::new(Waiter(Node::new())));
            gate.enrol(&mut at, &w, |w: &Waiter| &w.0, 1);
            w
        })
        .collect();

    // A stale waiter (version 0 < latest 1) checked via `enrol_if` does not enter or walk.
    let late = Ref(Arc::new(Waiter(Node::new())));
    let mut inserted = true;
    let stale_steps = insert_steps(|| {
        inserted = gate.enrol_if(
            &mut at,
            &late,
            |w: &Waiter| &w.0,
            0,
            |v, want| *want >= v.latest,
        );
    });
    assert!(!inserted, "stale waiter must not be inserted");
    assert_eq!(stale_steps, 0, "stale waiter must take 0 insert steps");
    assert_eq!(gate.withdraw(&mut at, &late.0.0), None);

    // A current waiter (version 1 == latest 1) inserts at the tail in O(1) steps.
    let fresh = Ref(Arc::new(Waiter(Node::new())));
    let mut inserted = false;
    let fresh_steps = insert_steps(|| {
        inserted = gate.enrol_if(
            &mut at,
            &fresh,
            |w: &Waiter| &w.0,
            1,
            |v, want| *want >= v.latest,
        );
    });
    assert!(inserted, "current waiter must be inserted");
    assert!(
        fresh_steps <= 2,
        "current waiter took {fresh_steps} insert steps (limit 2)"
    );

    // Without `enrol_if`, inserting version 0 walks past every newer waiter.
    let unguarded = Ref(Arc::new(Waiter(Node::new())));
    let unguarded_steps = insert_steps(|| {
        gate.enrol(&mut at, &unguarded, |w: &Waiter| &w.0, 0);
    });
    assert!(
        unguarded_steps >= MANY,
        "expected unguarded stale insert to walk past {MANY} newer waiters, got {unguarded_steps}"
    );

    let _ = gate.withdraw(&mut at, &old.0.0);
    let _ = gate.withdraw(&mut at, &fresh.0.0);
    let _ = gate.withdraw(&mut at, &unguarded.0.0);
    for w in &newer {
        let _ = gate.withdraw(&mut at, &w.0.0);
    }
}

// ---- against a list -----------------------------------------------------------------------------

struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = (self.0.wrapping_mul(6_364_136_223_846_793_005))
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}
const FEW: usize = 40;
/// Miri takes 1,000 times as long, and looks at each step for what no other run can see.
const ROUNDS: u32 = if cfg!(miri) { 60 } else { 4_000 };

/// Who waits in a queue, as a list says it.
#[derive(Clone, Copy, Debug, PartialEq)]
struct One<W> {
    who: usize,
    wants: W,
    /// Its wait is over, and it hasn't left yet.
    is_told: bool,
}
/// Two gates and those who wait there, and the same once more as simple lists.
struct TwoGates<T: State, L: Spin> {
    /// Each in a box of its own, because those who wait lead to it, and nobody else may borrow it alone meanwhile.
    gates: Kept<[Box<Gate<T, L, Alone>>; 2]>,
    all: Kept<Vec<Sleeps<T, L>>>,
    lists: [Vec<One<T::Want>>; 2],
    /// Whoever is in no queue any more and hasn't gone on yet, and whether it has what it wanted.
    out: Vec<(usize, bool)>,
    free: Vec<usize>,
}
impl<T: State, L: Spin> TwoGates<T, L>
where
    T::Want: PartialEq,
{
    fn new(state: impl Fn() -> T) -> Self {
        TwoGates {
            gates: Kept::new([(); 2].map(|()| Box::new(Gate::new(state())))),
            all: Kept::new((0..FEW).map(|_| Sleeper::new()).collect()),
            lists: [Vec::new(), Vec::new()],
            out: Vec::new(),
            free: (0..FEW).collect(),
        }
    }
    fn gate(&self, at: usize) -> &'static Gate<T, L, Alone> {
        // SAFETY: the gates go last, when nobody waits any more.
        unsafe { &*ptr::from_ref(&*self.gates[at]) }
    }
    /// Somebody who is free waits at this gate, and the list has it `behind` so many. `None` if it needn't wait.
    fn waits(&mut self, at: usize, wants: T::Want, behind: Option<usize>, random: &mut Random) {
        if self.free.is_empty() {
            return;
        }
        let who = self
            .free
            .swap_remove(random.below(self.free.len() as u64) as usize);
        let waits = self.all[who].as_ref().waits(self.gate(at), wants);
        assert_eq!(waits, behind.is_some(), "does {wants:?} wait?");
        match behind {
            Some(behind) => self.lists[at].insert(
                behind,
                One {
                    who,
                    wants,
                    is_told: false,
                },
            ),
            None => self.out.push((who, true)),
        }
    }
    /// Somebody's wait ends early, and it may leave the queue at once or later.
    fn is_told(&mut self, at: usize, random: &mut Random) {
        let n = self.lists[at].len();
        if n == 0 {
            return;
        }
        let i = random.below(n as u64) as usize;
        let one = &mut self.lists[at][i];
        self.all[one.who].is_told();
        one.is_told = true;
        if random.below(2) == 0 {
            let one = self.lists[at].remove(i);
            assert!(
                !self.all[one.who].as_ref().goes(),
                "it has something, and was told"
            );
            self.free.push(one.who)
        }
    }
    /// Up to `most` whose want `pick` changes go to the other gate, where `behind` says how many are ahead, or to the back of this one.
    fn moves(
        &mut self,
        (from, to): (usize, usize),
        most: u32,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
        behind: impl Fn(&[One<T::Want>], &T::Want) -> usize,
    ) {
        let moved = (self.gate(from)).moves_some(self.gate(to), &mut top(), most, &pick);
        let mut n = 0;
        for one in self.lists[from].clone() {
            if n == most {
                break;
            }
            let Some(wants) = pick(&one.wants) else {
                continue;
            };
            self.lists[from].retain(|it| it.who != one.who);
            if one.is_told {
                self.out.push((one.who, false));
                continue;
            }
            let at = behind(&self.lists[to], &wants);
            self.lists[to].insert(at, One { wants, ..one });
            n += 1
        }
        assert_eq!(moved, n, "how many have moved")
    }
    /// Those at the front of the list that may go, by `goes`.
    fn go(&mut self, at: usize, mut goes: impl FnMut(&One<T::Want>) -> bool) {
        let (mut stay, out) = (Vec::new(), &mut self.out);
        for one in self.lists[at].drain(..) {
            if goes(&one) {
                out.push((one.who, !one.is_told))
            } else {
                stay.push(one)
            }
        }
        self.lists[at] = stay
    }
    /// The queues are as the lists, and some of those who are out go on.
    fn check(&mut self, random: &mut Random) {
        for (gate, list) in self.gates.iter().zip(&self.lists) {
            let queue = gate.hold_raw(&mut top(), |w, _| {
                let (mut next, mut all) = (w.queue.first(), Vec::new());
                while let Some(place) = next {
                    let who = self.all.iter().position(|it| ptr::eq(&it.place, place));
                    // SAFETY: we hold the lock, and it is in our queue.
                    let (_, wants) = unsafe { place.waiter() };
                    all.push((who.unwrap(), wants));
                    next = w.queue.after(place)
                }
                all
            });
            let list: Vec<_> = list.iter().map(|one| (one.who, one.wants)).collect();
            assert!(
                queue == list,
                "the queue is {queue:?}, and should be {list:?}"
            )
        }
        while !self.out.is_empty() && random.below(3) != 0 {
            let (who, got) = self
                .out
                .swap_remove(random.below(self.out.len() as u64) as usize);
            assert_eq!(self.all[who].as_ref().goes(), got, "has it got something?");
            self.free.push(who)
        }
    }
    /// Everybody goes. The gates stay where they are until then.
    fn ends(&mut self) {
        for one in self.lists.iter().flatten() {
            self.all[one.who].is_told();
        }
        self.out.extend(
            self.lists
                .iter_mut()
                .flat_map(|it| it.drain(..))
                .map(|one| (one.who, false)),
        );
        for (who, got) in self.out.drain(..) {
            assert_eq!(self.all[who].as_ref().goes(), got, "has it got something?")
        }
    }
}

/// Times come, end early, move to another clock and are due, and each queue is as a list that is sorted by hand. Many are equal.
#[test]
fn clocks_do_as_a_list_does() {
    for seed in 0..12 {
        let mut random = Random(seed);
        let mut both = TwoGates::new(|| Clock::new(Ticks(0)));
        let mut now = [0, 0];
        // From many equal times to hardly any.
        let far = [3, 20, 1_000][seed as usize % 3];
        let behind = |list: &[One<Ticks>], when: &Ticks| {
            list.iter().filter(|one| one.wants <= *when).count()
        };
        for _ in 0..ROUNDS {
            let at = random.below(2) as usize;
            match random.below(10) {
                0..=4 => {
                    let when = Ticks(now[at] + random.below(far));
                    let waits = (when.0 > now[at]).then(|| behind(&both.lists[at], &when));
                    both.waits(at, when, waits, &mut random)
                }
                5 | 6 => both.is_told(at, &mut random),
                7 => {
                    let (most, odd) = (random.below(6) as u32, random.below(2));
                    // Whoever moves to a clock has a time that is still to come there: only a tick lets those go who stand in its queue.
                    let there = now[1 - at];
                    let pick = |when: &Ticks| {
                        (when.0 % 2 == odd).then_some(Ticks(there + 1 + when.0 % far))
                    };
                    both.moves((at, 1 - at), most, pick, behind);
                    both.go(1 - at, |one| one.wants.0 <= now[1 - at])
                }
                _ => {
                    now[at] += random.below(far / 2 + 2);
                    let next = ticks(both.gate(at), now[at]);
                    both.go(at, |one| one.wants.0 <= now[at]);
                    let first = both.lists[at].first();
                    assert_eq!(
                        next,
                        first.map_or(NextTime::Nobody, |one| NextTime::At(one.wants)),
                        "which time is next"
                    )
                }
            }
            both.check(&mut random)
        }
        both.ends()
    }
}

/// The same for the words of programs, where nobody looks at the rest once a wake has found all that it wanted.
#[test]
fn futexes_do_as_a_list_does() {
    for seed in 0..12 {
        let mut random = Random(seed);
        let mut both = TwoGates::<Bucket, ObjectL>::new(Bucket::default);
        let last = |list: &[One<u32>], _: &u32| list.len();
        for _ in 0..ROUNDS {
            let (at, key, most) = (
                random.below(2) as usize,
                random.below(3) as u32,
                random.below(4) as u32,
            );
            match random.below(8) {
                0..=3 => {
                    let behind = Some(both.lists[at].len());
                    both.waits(at, key, behind, &mut random)
                }
                4 => both.is_told(at, &mut random),
                5 => {
                    let (to, new) = (random.below(2) as usize, random.below(3) as u32);
                    // It would meet those again whom it has just moved. A table that allows that has to know them.
                    if (at, key) != (to, new) {
                        both.moves((at, to), most, |it| (*it == key).then_some(new), last)
                    }
                }
                _ => {
                    let (woken, mut n) = (wake(both.gate(at), key, most), 0);
                    both.go(at, |one| {
                        let goes = n < most && one.wants == key;
                        n += u32::from(goes && !one.is_told);
                        goes
                    });
                    assert_eq!(woken, n, "how many it has woken")
                }
            }
            both.check(&mut random)
        }
        both.ends()
    }
}

// ---- objects ------------------------------------------------------------------------------------

/// An object that waits, and does nothing with what it gets. Its count is an `Arc`'s.
struct Still(Node<Bucket, ObjectL, Alone>);
#[derive(Clone)]
struct Counted(Arc<Still>);
impl Deref for Counted {
    type Target = Still;
    fn deref(&self) -> &Still {
        &self.0
    }
}
// SAFETY: an `Arc` neither moves nor drops what it has while there is a clone.
unsafe impl Keep<Still> for Counted {
    fn into_raw(self) -> NonNull<Still> {
        NonNull::from(ManuallyDrop::new(self).0.as_ref())
    }
    unsafe fn from_raw(raw: NonNull<Still>) -> Self {
        // SAFETY: `into_raw` has kept one count of an `Arc`, and this takes it.
        Counted(unsafe { Arc::from_raw(raw.as_ptr()) })
    }
}
impl Observer<Bucket> for Still {
    type Ref = Counted;
    fn granted(_: &Counted, _: &mut At<'_, Drain>, _: ()) {}
}

/// A thousand objects wait at one gate, and some threads between them. Whoever leaves is asked whether it's in this queue at all, and that is
/// one look, wherever it stands: from the back, from the front, and from the middle.
#[test]
fn whoever_leaves_looks_at_one() {
    let futex = Kept::new(Futex::new(Bucket::default()));
    let new = |_| Counted(Arc::new(Still(Node::new())));
    let all = Kept::new((0..MANY).map(new).collect::<Vec<_>>());
    let threads = Kept::new((0..MANY / 100).map(|_| Sleeper::new()).collect::<Vec<_>>());
    let joins = |one: &Counted| futex.enrol(&mut top(), one, |it: &Still| &it.0, 1);
    let mut others = threads.iter();
    // The first one of all is a thread.
    for (n, one) in all.iter().enumerate() {
        if n.is_multiple_of(100) {
            let thread = others.next().expect("one for each hundred");
            assert!(thread.as_ref().waits(&futex, 1), "nobody has woken it")
        }
        joins(one)
    }
    let (front, back) = all.split_at(MANY / 2);
    let (most, left) = (Cell::new(0), Cell::new(0));
    let leaves = |one: &Counted| {
        let n = looks(|| {
            let got = futex.withdraw(&mut top(), &(**one).0);
            assert!(got.is_none(), "nobody has given it anything")
        });
        most.set(n.max(most.get()));
        left.set(left.get() + 1)
    };
    back.iter().rev().step_by(2).for_each(leaves);
    front.iter().step_by(2).for_each(leaves);
    // The first thread goes, and then whoever is first is an object.
    let (first, rest) = threads.split_first().expect("ten of them");
    first.is_told();
    assert!(!first.as_ref().goes());
    front.iter().skip(1).step_by(2).for_each(leaves);
    back.iter().rev().skip(1).step_by(2).for_each(leaves);
    assert_eq!(
        (left.get(), most.get()),
        (MANY, 1),
        "how many left, and looks for one"
    );
    // Only threads are left, and it is one more time the turn of an object.
    joins(&all[0]);
    leaves(&all[0]);
    assert_eq!(most.get(), 1, "looks behind those who are left");
    for one in rest {
        one.is_told();
        assert!(!one.as_ref().goes())
    }
}

/// Many sleep until later at one clock, and each came for a later time than the one before. One comes for a time before theirs, one for a time after,
/// and some for a time in between. Each looks at 18 at most to find its place, and at one more to see whether that one may go.
#[test]
fn whoever_comes_to_a_long_clock_looks_at_few() {
    const MANY: u64 = 7_000;
    let clock = Kept::new(Timers::<Alone>::new(Clock::new(Ticks(0))));
    let all = Kept::new((0..MANY).map(|_| Sleeper::new()).collect::<Vec<_>>());
    for (one, time) in all.iter().zip(1..) {
        assert!(one.as_ref().waits(&clock, Ticks(10 * time)))
    }
    let most = [1, 10, 10 * MANY / 2, 10 * MANY / 3 + 1, 10 * MANY + 1].map(|time| {
        let new = Sleeper::new();
        let looks = looks(|| assert!(new.as_ref().waits(&clock, Ticks(time))));
        new.is_told();
        assert!(!new.as_ref().goes());
        looks
    });
    let most = most.into_iter().max();
    assert!(most <= Some(19), "how many it looks at: {most:?}");
    for one in all.iter() {
        one.is_told();
        assert!(!one.as_ref().goes())
    }
}

/// So many looks one hold may take: 6,000 steps, and each look is 6 (`STEPS_IN_ONE_HOLD` in `carrick-mem`).
const LOOKS_IN_ONE_HOLD: u32 = 1_000;
struct Bell(Node<Clock, TimerL, Alone>);
#[derive(Clone)]
struct CountedBell(Arc<Bell>);
impl Deref for CountedBell {
    type Target = Bell;
    fn deref(&self) -> &Bell {
        &self.0
    }
}
// SAFETY: as for `Counted`.
unsafe impl Keep<Bell> for CountedBell {
    fn into_raw(self) -> NonNull<Bell> {
        NonNull::from(ManuallyDrop::new(self).0.as_ref())
    }
    unsafe fn from_raw(raw: NonNull<Bell>) -> Self {
        // SAFETY: as for `Counted`.
        CountedBell(unsafe { Arc::from_raw(raw.as_ptr()) })
    }
}
impl Timed for Bell {
    type P = Alone;
    type Ref = CountedBell;
    fn owed(&self) -> Option<&Owed<Alone>> {
        None
    }
    fn time_is_over(_: &CountedBell, _: &mut At<'_, Drain>, _: Ticks) {
        RUNG.set(RUNG.get() + 1)
    }
}
/// 1,000 and then 10,000 timers wait at one clock, all for the same time, and one for an earlier one.
fn many_timers(test: impl Fn(usize, &Timers<Alone>, &[CountedBell])) {
    for many in [1_000, 10_000] {
        let clock = Kept::new(Timers::<Alone>::new(Clock::new(Ticks(0))));
        let new = |_| CountedBell(Arc::new(Bell(Node::new())));
        let all = Kept::new((0..many + 2).map(new).collect::<Vec<_>>());
        sets(&clock, &all[0], 10);
        all[1..=many]
            .iter()
            .for_each(|one| sets(&clock, one, 1_000));
        test(many, &clock, &all);
        let _ = ticks(&clock, 1_000);
        RUNG.set(0)
    }
}
fn sets(clock: &Timers<Alone>, bell: &CountedBell, time: u64) {
    clock.enrol_timer(&mut top(), bell, |it: &Bell| &it.0, Ticks(time));
    hears()
}
/// Those who were granted hear of it.
fn hears() {
    LIST.with(|list| list.run(&mut top().lend()));
}
/// The clock shows `now`, and its CPU goes on until nobody is left who is due.
fn ticks(clock: &Timers<Alone>, now: u64) -> NextTime {
    loop {
        let next = clock.tick(&mut top(), Ticks(now));
        hears();
        if next != NextTime::ARest {
            return next;
        }
    }
}
/// All of them are due at one tick, and each hold lets some go. Nobody else does: neither one that comes, whether it's due already or not, nor one
/// that leaves.
#[test]
fn many_that_are_due_go_in_portions() {
    many_timers(|many, clock, all| {
        let (new, mut holds) = (&all[many + 1], 0);
        loop {
            let before = RUNG.get();
            let mut next = NextTime::Nobody;
            let looks = looks(|| next = clock.tick(&mut top(), Ticks(1_000)));
            hears();
            assert!(
                looks <= LOOKS_IN_ONE_HOLD,
                "{looks} looks in one hold, with {many} that are due"
            );
            assert!(RUNG.get() > before, "a portion of nobody");
            holds += 1;
            if next == NextTime::Nobody {
                break;
            }
            assert_eq!(next, NextTime::ARest);
            let rung = RUNG.get();
            sets(clock, new, 900);
            assert_eq!(RUNG.get(), rung + 1, "who goes as a due one comes");
            sets(clock, new, 1_001);
            assert_eq!(RUNG.get(), rung + 1, "who goes as a later one comes");
            assert!(clock.withdraw(&mut top(), &(**new).0).is_none());
            hears();
            assert_eq!(RUNG.get(), rung + 1, "who goes as one leaves");
            let thread = Sleeper::new();
            assert!(!thread.as_ref().waits(clock, Ticks(900)), "it's due");
            assert!(thread.as_ref().goes());
            hears();
            assert_eq!(RUNG.get(), rung + 1, "who goes as a due sleeper comes")
        }
        // Each of the others that came while there was a rest has rung once.
        assert_eq!(RUNG.get(), many + 1 + holds - 1, "how many have rung")
    })
}
/// Up to 256 that are due at once are no rest. One tick lets them all go, and looks at each once and at the one behind them.
#[test]
fn a_few_that_are_due_go_at_once() {
    for (due, next, looked) in [
        (1, NextTime::At(Ticks(9)), 2),
        (256, NextTime::At(Ticks(9)), 257),
        (257, NextTime::ARest, 257),
    ] {
        let clock = Kept::new(Timers::<Alone>::new(Clock::new(Ticks(0))));
        let new = |_| CountedBell(Arc::new(Bell(Node::new())));
        let all = Kept::new((0..=due).map(new).collect::<Vec<_>>());
        let (last, all) = all.split_last().expect("one more");
        all.iter().for_each(|one| sets(&clock, one, 5));
        sets(&clock, last, 9);
        let mut said = NextTime::Nobody;
        let looks = looks(|| said = clock.tick(&mut top(), Ticks(5)));
        assert_eq!((said, looks), (next, looked), "with {due} that are due");
        let _ = ticks(&clock, 9);
        RUNG.set(0)
    }
}
/// A time between those of many others is found within one hold's limit.
#[test]
fn a_time_between_many_is_found_in_one_hold() {
    many_timers(|many, clock, all| {
        let looks = looks(|| sets(clock, &all[many + 1], 500));
        assert!(
            looks <= LOOKS_IN_ONE_HOLD,
            "{looks} looks in one hold, among {many}"
        )
    })
}

/// A queue in the order of what they want: whoever wants less goes in front of those who are there.
#[derive(Default)]
struct InOrder;
impl State for InOrder {
    type Shared = ();
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "a queue in order";
    const SORTED: bool = true;
    fn cmp_want(a: &u32, b: &u32) -> core::cmp::Ordering {
        a.cmp(b)
    }
    fn ready(&self, _: &(), _: &u32) -> bool {
        false
    }
    fn take(&mut self, _: &(), _: &u32) {}
}
/// An object of that queue.
struct Placed(Node<InOrder, ObjectL, Alone>);
#[derive(Clone)]
struct CountedToo(Arc<Placed>);
impl Deref for CountedToo {
    type Target = Placed;
    fn deref(&self) -> &Placed {
        &self.0
    }
}
// SAFETY: as for `Counted`.
unsafe impl Keep<Placed> for CountedToo {
    fn into_raw(self) -> NonNull<Placed> {
        NonNull::from(ManuallyDrop::new(self).0.as_ref())
    }
    unsafe fn from_raw(raw: NonNull<Placed>) -> Self {
        // SAFETY: `into_raw` has kept one count of an `Arc`, and this takes it.
        CountedToo(unsafe { Arc::from_raw(raw.as_ptr()) })
    }
}
impl Observer<InOrder> for Placed {
    type Ref = CountedToo;
    fn granted(_: &CountedToo, _: &mut At<'_, Drain>, _: ()) {}
}
/// An object waits, and a thread goes to the front of the queue. The object is still in it.
#[test]
fn an_object_leaves_behind_a_new_first_one() {
    let gate = Kept::new(Gate::<InOrder, ObjectL, Alone>::new(InOrder));
    let object = CountedToo(Arc::new(Placed(Node::new())));
    let thread = Kept::new([Sleeper::new()]);
    gate.enrol(&mut top(), &object, |it: &Placed| &it.0, 2);
    assert!(thread[0].as_ref().waits(&gate, 1), "it doesn't come");
    let got = gate.withdraw(&mut top(), &object.0.0);
    assert!(got.is_none(), "nobody has given it anything");
    thread[0].is_told();
    assert!(!thread[0].as_ref().goes(), "nobody has given it anything")
}

// ---- portions -----------------------------------------------------------------------------------

/// Which numbers are up. Whoever waits for one of them takes nothing.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Up(u64);
impl State for Up {
    type Shared = Rounds;
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "what is up";
    fn ready(&self, _: &Rounds, n: &u32) -> bool {
        self.0 & (1 << n) != 0
    }
    fn take(&mut self, _: &Rounds, _: &u32) {}
}
impl InRounds for Up {
    const A_PORTION: usize = 1;
}
impl OnlyLooks for Up {}

/// A thousand wait at one gate for what doesn't come. One hold looks at a portion of them, and a change at each of them once. Whoever only reads,
/// or writes what is there already, looks at nobody, and nor does an older change once there is a newer one.
#[test]
fn a_hold_looks_at_a_portion() {
    let gate = Kept::new(Gate::<Up, ObjectL, Alone>::new(Up::default()));
    let all = Kept::new((0..=MANY).map(|_| Sleeper::new()).collect::<Vec<_>>());
    let (late, all) = all.split_last().expect("more than a thousand");
    for one in all {
        assert!(one.as_ref().waits(&gate, 0), "it doesn't come")
    }
    let portion = u32::try_from(Up::A_PORTION).expect("a few");
    let mut first = Round::default();
    let n = looks(|| first = gate.changes(&mut top(), |up| up.0 = 2));
    assert_eq!(n, portion, "looks of a change");
    let mut again = Round::default();
    let n = looks(|| {
        again = gate.changes(&mut top(), |up| up.0 = 2);
        assert!(gate.reads(&mut top()) == Up(2));
    });
    assert_eq!(n, 0, "looks where nothing changes");
    assert!(again.is_over(), "that was no change");
    PAUSES.set(0);
    let rest = looks(|| gate.goes_on(&mut top(), first));
    let every = u32::try_from(MANY).expect("a few");
    assert_eq!(
        PAUSES.get(),
        every.div_ceil(portion) - 1,
        "pauses of a whole round"
    );
    assert_eq!(rest + portion, every, "looks of a whole round");
    // Somebody comes who has looked just now.
    assert!(late.as_ref().waits(&gate, 0), "it doesn't come");
    let old = gate.changes(&mut top(), |up| up.0 = 4);
    let mut end = Round::default();
    let new = gate.changes(&mut top(), |up| up.0 = 8);
    let n = looks(|| end = gate.a_portion(&mut top(), old));
    assert_eq!(n, 0, "looks of an older change");
    assert!(end.is_over(), "there is a newer one");
    gate.goes_on(&mut top(), new);
    for one in all.iter().chain([late]) {
        one.is_told();
        assert!(!one.as_ref().goes(), "nobody has given it anything")
    }
}
/// A newer change comes after each portion, a thousand times. The one at the back is reached all the same, because each begins where the one
/// before has stopped.
#[test]
fn whoever_stands_at_the_back_is_reached() {
    let gate = Kept::new(Gate::<Up, ObjectL, Alone>::new(Up::default()));
    let all = Kept::new((0..MANY).map(|_| Sleeper::new()).collect::<Vec<_>>());
    let (last, others) = all.split_last().expect("a thousand");
    for one in others {
        assert!(one.as_ref().waits(&gate, 0), "it doesn't come")
    }
    assert!(last.as_ref().waits(&gate, 1), "it hasn't come yet");
    for n in 0..MANY / Up::A_PORTION {
        let next = 2 | u64::from(n.is_multiple_of(2)) << 2;
        let _: Round = gate.changes(&mut top(), |up| up.0 = next);
    }
    assert!(last.as_ref().goes(), "nobody has looked at the last one");
    for one in others {
        one.is_told();
        assert!(!one.as_ref().goes(), "nobody has given it anything")
    }
}
/// Everybody has been looked at, and then all go. They go in the order in which they came.
#[test]
fn a_round_keeps_the_order() {
    let gate = Kept::new(Gate::<Up, ObjectL, Alone>::new(Up::default()));
    let all = Kept::new((0..8).map(|_| Sleeper::new()).collect::<Vec<_>>());
    for one in all.iter() {
        assert!(one.as_ref().waits(&gate, 0), "it hasn't come yet")
    }
    for next in [2, 4] {
        let round = gate.changes(&mut top(), |up| up.0 = next);
        gate.goes_on(&mut top(), round)
    }
    let mut round = gate.changes(&mut top(), |up| up.0 = 1);
    for one in all.iter() {
        assert!(one.as_ref().goes(), "it's the next one's turn");
        round = gate.a_portion(&mut top(), round)
    }
    assert!(round.is_over(), "somebody is left")
}
