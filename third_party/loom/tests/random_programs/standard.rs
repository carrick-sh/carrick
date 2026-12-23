//! What C++ allows, worked out from the text of the standard, for programs without branches.
//!
//! The rules are those of the draft at <https://eel.is/c++draft>: [intro.races] 4, 5, 7, 8 and 10 to
//! 14, [atomics.order] 2, 3, 4 and 11, [atomics.fences] 2 to 4. Rust's atomics follow them.
//!
//! One thing is left out, as in loom: a thread's load never changes places with a later store of its
//! own. So there is no cycle of "comes before in its thread" and "is read by". That also covers a
//! read-modify-write that goes ahead of a store which the load would have to see.
use super::program::{Op, ATOMICS};
use super::run::Outcome;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering::{self, *};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Load,
    Store,
    ReadModifyWrite,
    Fence,
    PlainRead,
    PlainWrite,
}

#[derive(Clone, Copy, Debug)]
struct Event {
    /// `None` for what was there at the start.
    thread: Option<usize>,
    kind: Kind,
    /// Which atomic. The lock is one more.
    place: usize,
    order: Ordering,
    /// The event whose value it has read.
    from: usize,
    /// The value that it writes.
    value: u32,
}

const LOCK: usize = ATOMICS;
const PLACES: usize = ATOMICS + 1;

impl Event {
    fn reads(&self) -> bool {
        matches!(self.kind, Kind::Load | Kind::ReadModifyWrite)
    }
    fn writes(&self) -> bool {
        matches!(self.kind, Kind::Store | Kind::ReadModifyWrite)
    }
    fn is_atomic(&self) -> bool {
        self.reads() || self.writes()
    }
    fn is_plain(&self) -> bool {
        matches!(self.kind, Kind::PlainRead | Kind::PlainWrite)
    }
    fn acquires(&self) -> bool {
        matches!(self.order, Acquire | AcqRel | SeqCst) && self.kind != Kind::Store
    }
    fn releases(&self) -> bool {
        matches!(self.order, Release | AcqRel | SeqCst) && self.kind != Kind::Load
    }
    fn is_seq_cst(&self) -> bool {
        self.order == SeqCst && self.thread.is_some()
    }
    fn is_seq_cst_fence(&self) -> bool {
        self.is_seq_cst() && self.kind == Kind::Fence
    }
}

/// Which event comes before which. Bit `b` of row `a`: `a` before `b`.
#[derive(Clone)]
struct Before(Vec<u32>);

impl Before {
    fn from(events: usize, like: impl Fn(usize, usize) -> bool) -> Before {
        let row = |a| {
            (0..events)
                .filter(|&b| like(a, b))
                .fold(0, |row, b| row | 1 << b)
        };
        Before((0..events).map(row).collect())
    }
    fn has(&self, a: usize, b: usize) -> bool {
        self.0[a] >> b & 1 == 1
    }
    fn add(&mut self, a: usize, b: usize) {
        self.0[a] |= 1 << b;
    }
    /// With all that follows from it.
    fn closed(mut self) -> Before {
        for through in 0..self.0.len() {
            for a in 0..self.0.len() {
                if self.has(a, through) {
                    self.0[a] |= self.0[through];
                }
            }
        }
        self
    }
    /// Once it is closed: does anything come before itself?
    fn has_a_cycle(&self) -> bool {
        (0..self.0.len()).any(|a| self.has(a, a))
    }
}

/// Every outcome. `None` stands for a race: then C++ allows anything.
pub fn allowed(program: &[Vec<Op>]) -> BTreeSet<Option<Outcome>> {
    let mut all = Executions {
        program,
        tried: BTreeSet::new(),
        outcomes: BTreeSet::new(),
    };
    let start = |place| Event {
        thread: None,
        kind: Kind::Store,
        place,
        order: Relaxed,
        from: 0,
        value: 0,
    };
    let events: Vec<_> = (0..PLACES).map(start).collect();
    let nothing = vec![Vec::new(); program.len()];
    all.extend(&events, &nothing);
    all.outcomes
}

struct Executions<'a> {
    program: &'a [Vec<Op>],

    /// For each thread, what its events have read from. That is all that tells two executions apart.
    tried: BTreeSet<Vec<Vec<Name>>>,

    outcomes: BTreeSet<Option<Outcome>>,
}

/// An event by its thread and its number there. The order in which we add events doesn't change it.
type Name = Option<(Option<usize>, usize)>;

impl Executions<'_> {
    /// Adds one more event, of each thread, in every way.
    fn extend(&mut self, events: &[Event], names: &[Vec<Name>]) {
        if !self.tried.insert(names.to_vec()) {
            return;
        }

        let mut complete = true;
        for (thread, ops) in self.program.iter().enumerate() {
            let Some(&op) = ops.get(names[thread].len()) else {
                continue;
            };
            complete = false;
            for event in ways(op, thread, events) {
                let name = |i: usize| {
                    let same = |e: &&Event| e.thread == events[i].thread;
                    (events[i].thread, events[..i].iter().filter(same).count())
                };
                let mut events = events.to_vec();
                let mut names = names.to_vec();
                names[thread].push(event.reads().then(|| name(event.from)));
                events.push(event);
                self.extend(&events, &names);
            }
        }
        if complete {
            self.judge(events);
        }
    }

    /// Everybody has read something. Is that consistent, and what comes out?
    fn judge(&mut self, events: &[Event]) {
        let n = events.len();
        let sequenced = Before::from(n, |a, b| match (events[a].thread, events[b].thread) {
            (None, Some(_)) => true,
            (Some(one), Some(other)) => one == other && a < b,
            _ => false,
        });
        let synchronizes = synchronizes(events, &sequenced);
        let happens =
            Before::from(n, |a, b| sequenced.has(a, b) || synchronizes.has(a, b)).closed();
        // [intro.races] 12: strongly happens before.
        let strongly = Before::from(n, |a, d| {
            let between = |b, c| sequenced.has(a, b) && happens.has(b, c) && sequenced.has(c, d);
            sequenced.has(a, d)
                || synchronizes.has(a, d) && events[a].is_seq_cst() && events[d].is_seq_cst()
                || (0..n).any(|b| (0..n).any(|c| between(b, c)))
        })
        .closed();

        for modified in modification_orders(events, &happens) {
            if !is_coherent(events, &happens, &modified)
                || swaps_a_load_with_a_store(events, &sequenced, &modified)
                || !has_one_order_of_all_seq_cst(events, &happens, &strongly, &modified)
            {
                continue;
            }
            let races = |a: usize, b: usize| {
                let one_writes = [a, b].iter().any(|&e| events[e].kind == Kind::PlainWrite);
                let both = events[a].is_plain() && events[b].is_plain();
                both && one_writes && !happens.has(a, b) && !happens.has(b, a)
            };
            if (0..n).any(|a| (0..a).any(|b| races(a, b))) {
                self.outcomes.insert(None);
                return;
            }
            let outcome = self.outcome(events, &happens, &modified);
            self.outcomes.insert(Some(outcome));
        }
    }

    fn outcome(&self, events: &[Event], happens: &Before, modified: &[usize]) -> Outcome {
        let saw = |thread: usize| {
            let own = (0..events.len()).filter(|&e| events[e].thread == Some(thread));
            let ops = self.program[thread].iter();
            own.zip(ops)
                .filter_map(|(e, op)| match op {
                    Op::Load(..) | Op::Add(..) => Some(events[events[e].from].value),
                    Op::Swap(..) => {
                        let hit = u32::from(events[e].writes());
                        Some(10_000 * hit + events[events[e].from].value)
                    }
                    // Each write adds one.
                    Op::Read => {
                        let earlier =
                            |w: &usize| events[*w].kind == Kind::PlainWrite && happens.has(*w, e);
                        Some((0..events.len()).filter(earlier).count() as u32)
                    }
                    _ => None,
                })
                .collect()
        };
        let last = |place| {
            let writes =
                (0..events.len()).filter(|&e| events[e].writes() && events[e].place == place);
            events[writes.max_by_key(|&e| modified[e]).unwrap()].value
        };
        let mut outcome: Outcome = (0..self.program.len()).map(saw).collect();
        outcome.push((0..ATOMICS).map(last).collect());
        outcome
    }
}

/// The events that this operation can be, one for each value that it may read.
fn ways(op: Op, thread: usize, events: &[Event]) -> Vec<Event> {
    let one = |kind, place, order, value| {
        vec![Event {
            thread: Some(thread),
            kind,
            place,
            order,
            from: 0,
            value,
        }]
    };
    let reading = |place, event: &dyn Fn(u32) -> Option<(Kind, Ordering, u32)>| {
        let written = |e: &(usize, &Event)| e.1.writes() && e.1.place == place;
        let read = |(from, e): (usize, &Event)| {
            let (kind, order, value) = event(e.value)?;
            Some(Event {
                thread: Some(thread),
                kind,
                place,
                order,
                from,
                value,
            })
        };
        let all = events.iter().enumerate();
        all.filter(written).filter_map(read).collect::<Vec<_>>()
    };

    match op {
        Op::Load(at, order) => reading(at, &|_| Some((Kind::Load, order, 0))),
        Op::Store(at, value, order) => one(Kind::Store, at, order, value),
        Op::Add(at, order) => reading(at, &|old| Some((Kind::ReadModifyWrite, order, old + 100))),
        Op::Swap(at, old, new, order) => reading(at, &|found| {
            Some(if found == old {
                (Kind::ReadModifyWrite, order, new)
            } else {
                (Kind::Load, Relaxed, 0)
            })
        }),
        Op::Fence(order) => one(Kind::Fence, 0, order, 0),
        Op::Read => one(Kind::PlainRead, 0, Relaxed, 0),
        Op::Write => one(Kind::PlainWrite, 0, Relaxed, 0),
        // A lock is taken when it is free, and letting go of it frees it.
        Op::Lock => reading(LOCK, &|old| {
            (old == 0).then_some((Kind::ReadModifyWrite, Acquire, 1))
        }),
        Op::Unlock => one(Kind::Store, LOCK, Release, 0),
        other => panic!("the standard's memory model has no {other:?}"),
    }
}

/// [atomics.order] 2 and [atomics.fences] 2 to 4. A release sequence is its first store and the
/// read-modify-writes that follow it, [intro.races] 5.
fn synchronizes(events: &[Event], sequenced: &Before) -> Before {
    let n = events.len();
    let mut all = Before::from(n, |_, _| false);
    let fence_beside = |f: usize| events[f].kind == Kind::Fence;

    for read in (0..n).filter(|&e| events[e].reads()) {
        let takes = |b: usize| {
            b == read && events[b].acquires()
                || fence_beside(b) && events[b].acquires() && sequenced.has(read, b)
        };
        let mut head = events[read].from;
        loop {
            let gives = |a: usize| {
                a == head && events[a].releases()
                    || fence_beside(a) && events[a].releases() && sequenced.has(a, head)
            };
            for a in (0..n).filter(|&a| gives(a)) {
                (0..n)
                    .filter(|&b| a != b && takes(b))
                    .for_each(|b| all.add(a, b));
            }
            if events[head].kind != Kind::ReadModifyWrite {
                break;
            }
            head = events[head].from;
        }
    }
    all
}

/// Every order of the writes to each place, as the number of each write in its own. A
/// read-modify-write follows at once what it has read, [atomics.order] 10. What happens before comes
/// before, [intro.races] 14.
fn modification_orders(events: &[Event], happens: &Before) -> Vec<Vec<usize>> {
    let mut all = vec![vec![0; events.len()]];
    for place in 0..PLACES {
        let writes: Vec<usize> = (0..events.len())
            .filter(|&e| events[e].writes() && events[e].place == place)
            .collect();
        let mut orders = vec![vec![writes[0]]];
        for _ in 1..writes.len() {
            let longer = |order: Vec<usize>| {
                let last = *order.last().unwrap();
                let fits = |w: &usize| {
                    let rmw = events[*w].kind == Kind::ReadModifyWrite;
                    !order.contains(w)
                        && (!rmw || events[*w].from == last)
                        && !order.iter().any(|&earlier| happens.has(*w, earlier))
                };
                let next: Vec<_> = writes.iter().copied().filter(fits).collect();
                next.into_iter().map(move |w| [&order[..], &[w]].concat())
            };
            orders = orders.into_iter().flat_map(longer).collect();
        }
        let with = |numbers: Vec<usize>| {
            let orders = &orders;
            orders
                .iter()
                .map(move |order| {
                    let mut numbers = numbers.clone();
                    order.iter().enumerate().for_each(|(i, &w)| numbers[w] = i);
                    numbers
                })
                .collect::<Vec<_>>()
        };
        all = all.into_iter().flat_map(with).collect();
    }
    all
}

/// The number of the write that an event has made, or has read.
fn seen(events: &[Event], modified: &[usize], e: usize) -> usize {
    modified[if events[e].writes() {
        e
    } else {
        events[e].from
    }]
}

/// The four coherence rules, [intro.races] 15 to 18.
fn is_coherent(events: &[Event], happens: &Before, modified: &[usize]) -> bool {
    let pairs = (0..events.len()).flat_map(|a| (0..events.len()).map(move |b| (a, b)));
    pairs
        .filter(|&(a, b)| events[a].is_atomic() && events[b].is_atomic())
        .filter(|&(a, b)| events[a].place == events[b].place && happens.has(a, b))
        .all(|(a, b)| {
            let before = seen(events, modified, a);
            if events[b].reads() {
                modified[events[b].from] >= before
            } else {
                modified[b] > before
            }
        })
}

/// See the top of this file.
fn swaps_a_load_with_a_store(events: &[Event], sequenced: &Before, modified: &[usize]) -> bool {
    let mut order = sequenced.clone();
    for (e, event) in events.iter().enumerate().filter(|(_, e)| e.reads()) {
        order.add(event.from, e);
        if event.kind == Kind::ReadModifyWrite {
            let later = |w: &usize| {
                events[*w].writes() && events[*w].place == event.place && modified[*w] > modified[e]
            };
            (0..events.len())
                .filter(later)
                .for_each(|w| order.add(e, w));
        }
    }
    order.closed().has_a_cycle()
}

/// [atomics.order] 3 and 4.
fn has_one_order_of_all_seq_cst(
    events: &[Event],
    happens: &Before,
    strongly: &Before,
    modified: &[usize],
) -> bool {
    let n = events.len();
    let sc = |e: usize| events[e].is_seq_cst();
    let fence = |e: usize| events[e].is_seq_cst_fence();
    let mut order = Before::from(n, |a, b| sc(a) && sc(b) && strongly.has(a, b));

    for a in (0..n).filter(|&e| events[e].is_atomic()) {
        for b in (0..n).filter(|&e| events[e].is_atomic()) {
            if a == b || events[a].place != events[b].place {
                continue;
            }
            // Coherence-ordered before.
            let from = |e: usize| modified[events[e].from];
            let before = match (events[a].writes(), events[b].writes()) {
                (true, true) => modified[a] < modified[b],
                (true, false) => modified[a] <= from(b),
                (false, true) => from(a) < modified[b],
                (false, false) => from(a) < from(b),
            };
            if !before {
                continue;
            }
            let first = |x: &usize| *x == a && sc(a) || fence(*x) && happens.has(*x, a);
            let second = |y: &usize| *y == b && sc(b) || fence(*y) && happens.has(b, *y);
            for x in (0..n).filter(first) {
                (0..n).filter(second).for_each(|y| order.add(x, y));
            }
        }
    }
    !order.closed().has_a_cycle()
}
