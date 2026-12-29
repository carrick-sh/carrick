//! Threads that sleep by a key, and whoever wakes or moves them without a long hold (#5337). These scenarios came before the code: they say
//! whether its plan can stand.
//!
//! **What is new in the plan.** Many keys share one queue. Today a wake looks at everybody in it in one hold, also at those who sleep with
//! another key. Here each hold looks at a few places, and the next one goes on where this one has stopped. Its rules:
//!
//! 1. The queue knows where the walk goes on. Whoever leaves that very place moves it on to the next one, in the hold in which they leave.
//! 2. There is one such place, so there is one walk at a time. A walk that doesn't end in its first hold takes the *turn* in that hold, and
//!    lets go of it in its last one. Whoever finds the turn taken waits for it, and hasn't done anything yet.
//! 3. A walk ends at the first one who came after it had begun. So it ends, however fast others come.
//! 4. Those who wait for the turn stand in a line of their own. Whoever lets go of the turn gives it to the first of them, and looks at
//!    no sleeper.
//! 5. A sleeper looks at the number in the hold that puts it into the queue.
//! 6. A sleep can end by a time or a kill without the queue's lock. The place stays there until its thread has had the lock. Such a one is
//!    taken out by a walk, and doesn't count.
//!
//! The queue here is a sketch: a list of places under one lock of loom's, and a word for each sleeper that says how its sleep ended.
//!
//! **What this leaves out.** Moves between two queues: a move here goes to another key in the same one. `futexes.rs` has the order of two
//! turns, and that stays. How a thread sleeps and is woken: the gates' own scenarios have that. What a thread does that has to end while it
//! waits for the turn: no kill ends that wait, because whoever has the turn waits for nobody.
use carrick_wire::wrong;
use loom::{
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    thread::spawn,
};
use std::{collections::VecDeque, sync::Arc, vec, vec::Vec};

carrick_model::scenarios! {
    a_store_then_a_long_wake = store_then_wake, None;
    the_place_leaves_where_a_walk_goes_on = the_place_leaves, None;
    nobody_is_woken_twice_by_one_walk = nobody_twice, None;
    a_walk_beside_a_move = walk_beside_move, None;
    two_walks_find_each_their_own = two_walks, None;
    three_want_the_turn = three_walks, Some(2);
    a_wake_of_one_beside_a_time = one_beside_a_time, None;
}

/// So many places does one hold look at.
const LOOKS: usize = 1;

/// By what somebody sleeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Here,
    There,
    /// Of those who are only in the way.
    Others,
}
/// Who sleeps. It's also the name of its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Who(usize);
/// How a sleep has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Woken,
    TimeIsOver,
}
/// A thread's word. Whoever changes it first decides how the sleep ends.
struct Word(AtomicU32);
impl Word {
    const SLEEPS: u32 = 0;
    fn claim(&self, end: End) -> bool {
        let new = match end {
            End::Woken => 1,
            End::TimeIsOver => 2,
        };
        self.0
            .compare_exchange(Self::SLEEPS, new, Relaxed, Relaxed)
            .is_ok()
    }
}
/// How many walks had begun when somebody came.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Epoch(u32);
#[derive(Clone, Copy)]
struct Place {
    who: Who,
    key: Key,
    born: Epoch,
}
struct Queue {
    places: Vec<Place>,
    epoch: Epoch,
    /// Where the walk that has the turn goes on. `None` is behind the last one.
    goes_on: Option<Who>,
    turn_held: bool,
    /// Who waits for the turn, by a number that each draws.
    line: VecDeque<usize>,
    drawn: usize,
    /// So many places has this hold looked at.
    looks: usize,
}
impl Queue {
    fn at(&self, who: Who) -> Option<usize> {
        self.places.iter().position(|place| place.who == who)
    }
    fn behind(&self, who: Who) -> Option<Who> {
        let at = self.at(who).expect("the walk goes on at one who has left");
        self.places.get(at + 1).map(|place| place.who)
    }
    fn joins(&mut self, who: Who, key: Key) {
        let born = self.epoch;
        self.places.push(Place { who, key, born })
    }
    fn leaves(&mut self, who: Who) {
        let Some(at) = self.at(who) else { return };
        if self.goes_on == Some(who) && !wrong!(AWalkGoesOnAtOneWhoLeft) {
            self.goes_on = self.behind(who)
        }
        self.places.remove(at);
    }
    /// The turn goes to the first who waits for it, and otherwise it's free.
    fn hands_on(&mut self) {
        if wrong!(TheTurnsLineIsTheQueue) && !self.line.is_empty() {
            self.looks += self.places.len()
        }
        self.turn_held = self.line.pop_front().is_some()
    }
}
/// What a walk does with those that it finds.
#[derive(Clone, Copy)]
enum What {
    Wakes { most: usize },
    MovesTo(Key),
}

struct Sleepers {
    queue: Mutex<Queue>,
    /// The turn has gone on.
    turn: Condvar,
    words: Vec<Word>,
    number: AtomicU32,
}
impl Sleepers {
    /// Those who sleep already, in this order.
    fn new(all: &[Key]) -> Arc<Sleepers> {
        let mut queue = Queue {
            places: vec![],
            epoch: Epoch(0),
            goes_on: None,
            turn_held: false,
            line: VecDeque::new(),
            drawn: 0,
            looks: 0,
        };
        for (nr, key) in all.iter().enumerate() {
            queue.joins(Who(nr), *key)
        }
        Arc::new(Sleepers {
            queue: Mutex::new(queue),
            turn: Condvar::new(),
            // And two who come later.
            words: (0..all.len() + 2)
                .map(|_| Word(AtomicU32::new(Word::SLEEPS)))
                .collect(),
            number: AtomicU32::new(0),
        })
    }
    fn hold(&self) -> MutexGuard<'_, Queue> {
        let mut queue = self.queue.lock().unwrap();
        queue.looks = 0;
        queue
    }
    /// Ends a hold, which has looked at a few at most.
    fn opens(&self, queue: MutexGuard<'_, Queue>) {
        assert!(
            queue.looks <= LOOKS,
            "one hold has looked at {}",
            queue.looks
        );
        drop(queue)
    }
    /// It goes to sleep if the number is still 0. False if it isn't.
    fn sleeps(&self, who: Who, key: Key) -> bool {
        let looks = || self.number.load(Relaxed) == 0;
        let early = wrong!(ASketchLooksBeforeTheLock).then(looks);
        let mut queue = self.hold();
        let stays = early.unwrap_or_else(looks);
        if stays {
            queue.joins(who, key)
        }
        self.opens(queue);
        stays
    }
    fn is_awake(&self, who: Who) -> bool {
        self.words[who.0].0.load(Relaxed) != Word::SLEEPS
    }
    /// Its time is over. Then its thread leaves the queue.
    fn time_is_over(&self, who: Who) -> bool {
        let ended = self.words[who.0].claim(End::TimeIsOver);
        let mut queue = self.hold();
        queue.leaves(who);
        self.opens(queue);
        ended
    }
    /// How many it has woken or moved.
    fn walks(&self, key: Key, what: What) -> usize {
        let mut queue = self.hold();
        let mut has_the_turn = false;
        if queue.turn_held && !wrong!(AWalkSkipsTheTurn) {
            let mine = queue.drawn;
            queue.drawn += 1;
            queue.line.push_back(mine);
            while queue.line.contains(&mine) {
                queue = self.turn.wait(queue).unwrap()
            }
            queue.looks = 0;
            has_the_turn = true;
        }
        queue.epoch.0 += 1;
        let cut = queue.epoch;
        queue.goes_on = queue.places.first().map(|place| place.who);
        let longest = queue.places.len() + 3;
        let mut found = 0;
        for _ in 0..longest {
            let is_over = self.looks_at_some(&mut queue, key, what, cut, &mut found);
            if is_over {
                if has_the_turn {
                    queue.hands_on();
                    self.turn.notify_all()
                }
                self.opens(queue);
                return found;
            }
            if !wrong!(AWalkKeepsNoTurn) {
                queue.turn_held = true;
                has_the_turn = true
            }
            self.opens(queue);
            queue = self.hold();
            if wrong!(EachHoldBeginsAtTheFront) {
                queue.goes_on = queue.places.first().map(|place| place.who)
            }
        }
        panic!("a walk doesn't come to its end")
    }
    /// One hold's part. True if nobody is left for this walk.
    fn looks_at_some(
        &self,
        queue: &mut Queue,
        key: Key,
        what: What,
        cut: Epoch,
        found: &mut usize,
    ) -> bool {
        let most = match what {
            What::Wakes { most } => most,
            What::MovesTo(_) => usize::MAX,
        };
        while *found < most {
            let Some(who) = queue.goes_on else {
                return true;
            };
            if queue.looks == LOOKS && !wrong!(OneHoldLooksAtAll) {
                return false;
            }
            queue.looks += 1;
            let at = queue.at(who).expect("the walk goes on at one who has left");
            let place = queue.places[at];
            if place.born >= cut && !wrong!(AWalkFollowsWhoComesLater) {
                return true;
            }
            queue.goes_on = queue.behind(who);
            if place.key != key {
                continue;
            }
            queue.leaves(who);
            match what {
                What::Wakes { .. } => {
                    if self.words[who.0].claim(End::Woken) || wrong!(AWakeCountsWhoHasGone) {
                        *found += 1
                    }
                }
                What::MovesTo(to) => {
                    if !self.is_awake(who) {
                        queue.joins(who, to);
                        *found += 1
                    }
                }
            }
        }
        true
    }
    fn wakes(&self, key: Key, most: usize) -> usize {
        self.walks(key, What::Wakes { most })
    }
    /// Nobody has the turn or waits for it, and all who are awake have left.
    fn is_quiet(&self) {
        let queue = self.hold();
        assert!(
            !queue.turn_held && queue.line.is_empty(),
            "somebody has kept the turn"
        );
    }
}
/// A CPU of its own does this.
macro_rules! go {
    ($all:ident, $what:expr) => {{
        let $all = $all.clone();
        spawn(move || $what)
    }};
}

/// Somebody stores another number and then wakes all. Two others stand in front of the sleeper. It sees the new number, or it's woken.
fn store_then_wake() {
    let all = Sleepers::new(&[Key::Others, Key::Others]);
    let me = Who(2);
    let sleeper = go!(all, all.sleeps(me, Key::Here));
    all.number.store(1, Relaxed);
    let woken = all.wakes(Key::Here, usize::MAX);
    let slept = sleeper.join().unwrap();
    assert_eq!(usize::from(slept), woken, "a sleeper is missed");
    all.is_quiet()
}
/// The walk stands at somebody whose time ends just then, or at the one behind.
fn the_place_leaves() {
    let all = Sleepers::new(&[Key::Others, Key::Others, Key::Here]);
    let one = go!(all, all.time_is_over(Who(0)));
    let other = go!(all, all.time_is_over(Who(1)));
    let woken = all.wakes(Key::Here, 1);
    assert_eq!(woken, 1, "a sleeper is missed");
    assert!(one.join().unwrap() && other.join().unwrap());
    all.is_quiet()
}
/// Somebody is woken and sleeps again at once, with the same key. The same wake never finds it a second time.
fn nobody_twice() {
    let all = Sleepers::new(&[Key::Here, Key::Others]);
    let again = go!(all, {
        if all.is_awake(Who(0)) {
            // It sleeps with another word here, so that its first end can still be read.
            all.sleeps(Who(2), Key::Here);
        }
    });
    let woken = all.wakes(Key::Here, usize::MAX);
    assert_eq!(woken, 1, "one thread is woken more than once");
    again.join().unwrap();
    all.is_quiet()
}
/// Two sleep behind another one. One CPU wakes all, and one moves all. Each of them finds both, or none.
fn walk_beside_move() {
    let all = Sleepers::new(&[Key::Others, Key::Here, Key::Here]);
    let mover = go!(all, all.walks(Key::Here, What::MovesTo(Key::There)));
    let woken = all.wakes(Key::Here, usize::MAX);
    let moved = mover.join().unwrap();
    assert!(
        [(2, 0), (0, 2)].contains(&(woken, moved)),
        "all or none: {woken} woken, {moved} moved"
    );
    assert_eq!(all.wakes(Key::There, usize::MAX), moved);
    all.is_quiet()
}
/// Two walks begin at the same moment, for two keys.
fn two_walks() {
    let all = Sleepers::new(&[Key::Others, Key::Here, Key::There]);
    let other = go!(all, all.wakes(Key::There, 1));
    let woken = all.wakes(Key::Here, 1);
    let found = [woken, other.join().unwrap()];
    assert_eq!(found, [1, 1], "a sleeper is missed");
    all.is_quiet()
}
/// One has the turn, and two wait for it.
fn three_walks() {
    let all = Sleepers::new(&[Key::Others, Key::Here, Key::There]);
    let one = go!(all, all.wakes(Key::There, 1));
    let other = go!(all, all.wakes(Key::Others, 1));
    let woken = all.wakes(Key::Here, 1);
    let found = [woken, one.join().unwrap(), other.join().unwrap()];
    assert_eq!(found, [1; 3], "a sleeper is missed");
    all.is_quiet()
}
/// Two sleep, and one is to be woken. The time of the first one ends meanwhile. Then it's the other one's wake.
fn one_beside_a_time() {
    let all = Sleepers::new(&[Key::Others, Key::Here, Key::Here]);
    let time = go!(all, all.time_is_over(Who(1)));
    let woken = all.wakes(Key::Here, 1);
    let by_time = time.join().unwrap();
    let awake = [Who(1), Who(2)].map(|who| usize::from(all.is_awake(who)));
    let by_wake = awake[0] + awake[1] - usize::from(by_time);
    assert_eq!(
        (woken, by_wake),
        (1, 1),
        "a wake is lost on one who has gone"
    );
    all.is_quiet()
}
