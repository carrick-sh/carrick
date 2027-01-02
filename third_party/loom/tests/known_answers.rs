#![deny(warnings, rust_2018_idioms)]
//! Small programs whose possible outcomes we know, by hand, from the C++ memory model. The model has
//! to reach each of them, and nothing else. `random_programs` does the same with many more programs,
//! whose outcomes a second program works out.
//!
//! loom 0.7.3 fails 23 of these 30.

use loom::cell::UnsafeCell;
use loom::sync::atomic::{fence, AtomicU32, Ordering::*};
use loom::sync::{mpsc, Condvar, Mutex, RwLock};
use loom::thread;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex as StdMutex};

struct Shared {
    x: AtomicU32,
    y: AtomicU32,
    lock: Mutex<()>,
    rw: RwLock<()>,
}

/// What a thread does. It returns what it has seen.
type Body = fn(&Shared) -> u32;

/// Everything that the threads can see, with the last value of `x` at the end. The first body runs
/// on the thread that has started the others.
fn outcomes<const N: usize>(limit: Option<usize>, bodies: [Body; N]) -> BTreeSet<Vec<u32>> {
    let all = Arc::new(StdMutex::new(BTreeSet::new()));
    let seen = all.clone();

    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = limit;
    builder.check(move || {
        let shared = Arc::new(Shared {
            x: AtomicU32::new(0),
            y: AtomicU32::new(0),
            lock: Mutex::new(()),
            rw: RwLock::new(()),
        });
        let others: Vec<_> = bodies[1..]
            .iter()
            .map(|&body| {
                let shared = shared.clone();
                thread::spawn(move || body(&shared))
            })
            .collect();

        let mut saw = vec![bodies[0](&shared)];
        saw.extend(others.into_iter().map(|other| other.join().unwrap()));
        saw.push(shared.x.load(SeqCst));
        seen.lock().unwrap().insert(saw);
    });

    let all = all.lock().unwrap().clone();
    all
}

#[track_caller]
fn check<const N: usize, const M: usize, const K: usize>(
    what: &str,
    limit: Option<usize>,
    bodies: [Body; N],
    want: [[u32; M]; K],
) {
    let got = outcomes(limit, bodies);
    let want: BTreeSet<Vec<u32>> = want.iter().map(|one| one.to_vec()).collect();
    let missing: Vec<_> = want.difference(&got).collect();
    let extra: Vec<_> = got.difference(&want).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{what}: the model doesn't reach {missing:?}, and reaches {extra:?}, which can't be"
    );
}

/// A read-modify-write may take a value that isn't the newest, and then comes before every later one.
/// Nothing orders the two stores here, and arm64 may make them visible in the other order.
#[test]
fn a_read_modify_write_may_take_an_old_value() {
    let sends: Body = |s| {
        s.x.store(1, Relaxed);
        s.y.store(1, Relaxed);
        0
    };
    let takes: Body = |s| 10 * s.y.load(Relaxed) + s.x.swap(2, Relaxed);
    let want = [[0, 0, 1], [0, 1, 2], [0, 10, 1], [0, 11, 2]];
    check("load, swap", None, [sends, takes], want);
}

/// The newest value isn't always the one that was stored last. A read-modify-write that took an old one
/// comes before the store that it missed.
#[test]
fn whoever_has_it_alone_finds_the_newest_value() {
    type Look = fn(&mut AtomicU32) -> u32;
    fn at_the_end(look: Look) -> BTreeSet<(u32, u32)> {
        let all = Arc::new(StdMutex::new(BTreeSet::new()));
        let seen = all.clone();
        loom::model(move || {
            let shared = loom::sync::Arc::new(AtomicU32::new(0));
            let other = {
                let shared = shared.clone();
                thread::spawn(move || shared.store(1, Relaxed))
            };
            let took = shared.swap(2, Relaxed);
            other.join().unwrap();
            let mut alone = loom::sync::Arc::try_unwrap(shared).unwrap();
            let last = look(&mut alone);
            assert_eq!(alone.load(Relaxed), last, "it changes afterwards");
            seen.lock().unwrap().insert((took, last));
        });
        let all = all.lock().unwrap().clone();
        all
    }
    let looks: [(&str, Look); 2] = [
        ("with_mut", |x| x.with_mut(|x| *x)),
        // SAFETY: nobody else has it.
        ("unsync_load", |x| unsafe { x.unsync_load() }),
    ];
    for (what, look) in looks {
        let got = at_the_end(look);
        assert_eq!(got, BTreeSet::from([(0, 1), (1, 2)]), "{what}");
    }
}

/// If nothing says which of two stores is newer, either may be. Here they always run in the same order.
#[test]
fn whoever_has_it_alone_finds_either_of_two() {
    for alone in [false, true] {
        let all = Arc::new(StdMutex::new(BTreeSet::new()));
        let seen = all.clone();
        loom::model(move || {
            let s = Arc::new((AtomicU32::new(0), AtomicU32::new(0)));
            let (one, two) = (s.clone(), s.clone());
            let first = thread::spawn(move || {
                one.0.store(1, Relaxed);
                one.1.store(1, Relaxed);
            });
            let second = thread::spawn(move || {
                let later = two.1.load(Relaxed);
                two.0.store(2, Relaxed);
                later
            });
            first.join().unwrap();
            let later = second.join().unwrap();
            let mut s = Arc::try_unwrap(s).unwrap();
            // SAFETY: nobody else has it.
            let last = if alone {
                s.0.with_mut(|x| *x)
            } else {
                unsafe { s.0.unsync_load() }
            };
            assert_eq!(s.0.load(Relaxed), last, "it changes afterwards");
            seen.lock().unwrap().insert((later, last));
        });
        let want = BTreeSet::from([(0, 1), (0, 2), (1, 1), (1, 2)]);
        assert_eq!(*all.lock().unwrap(), want, "with_mut: {alone}");
    }
}

/// An acquire fence takes over what was before the stores that its own thread has read, and no others.
#[test]
fn an_acquire_fence_knows_only_what_its_thread_has_read() {
    let writes: Body = |s| {
        s.y.store(1, Relaxed);
        s.x.store(1, Release);
        0
    };
    let hands_on: Body = |s| {
        let old = s.x.load(Relaxed);
        s.x.store(2, Release);
        old
    };
    let reads: Body = |s| {
        let new = s.x.load(Acquire);
        fence(Acquire);
        10 * new + s.y.load(Relaxed)
    };
    let got = outcomes(None, [writes, hands_on, reads]);
    let old = got.contains(&vec![0, 1, 20, 2]);
    assert!(old, "it doesn't reach [0, 1, 20, 2], only {got:?}");
}

/// Whoever reads what a read-modify-write has made of a `Release` store also knows what came before that
/// store, whatever the ordering of the read-modify-write.
#[test]
fn a_read_modify_write_goes_on_with_a_release() {
    let sends: Body = |s| {
        s.y.store(1, Relaxed);
        s.x.store(1, Release);
        0
    };
    let adds: Body = |s| s.x.fetch_add(1, Relaxed);
    let reads: Body = |s| both(s.x.load(Acquire), s.y.load(Relaxed));
    let got = outcomes(None, [sends, adds, reads]);
    assert!(got.contains(&vec![0, 1, 21, 2]), "{got:?}");
    assert!(
        !got.contains(&vec![0, 1, 20, 2]),
        "it sees 2 without the message: {got:?}"
    );
}

/// The table of carrick#4444, and three more of the kind.
#[test]
fn a_thread_that_reads_before_it_writes_hides_nobody() {
    let load: Body = |s| s.x.load(Relaxed);

    let rows: [(&str, Body, [[u32; 3]; 2]); 6] = [
        (
            "store",
            |s| {
                s.x.store(1, Relaxed);
                0
            },
            [[0, 0, 1], [1, 0, 1]],
        ),
        (
            "load, store",
            |s| {
                let _ = s.x.load(Relaxed);
                s.x.store(1, Relaxed);
                0
            },
            [[0, 0, 1], [1, 0, 1]],
        ),
        (
            "fetch_add",
            |s| s.x.fetch_add(1, Relaxed),
            [[0, 0, 1], [1, 0, 1]],
        ),
        (
            "load, fetch_add",
            |s| {
                let _ = s.x.load(Relaxed);
                s.x.fetch_add(1, Relaxed)
            },
            [[0, 0, 1], [1, 0, 1]],
        ),
        (
            "load, compare_exchange",
            |s| {
                let old = s.x.load(Relaxed);
                s.x.compare_exchange(old, 1, SeqCst, Relaxed).unwrap()
            },
            [[0, 0, 1], [1, 0, 1]],
        ),
        // SAFETY: loom checks that nobody writes meanwhile, and nobody does.
        (
            "unsync_load, store",
            |s| {
                let _ = unsafe { s.x.unsync_load() };
                s.x.store(1, Relaxed);
                0
            },
            [[0, 0, 1], [1, 0, 1]],
        ),
    ];
    for (what, body, want) in rows {
        check(what, None, [load, body], want);
    }
}

#[test]
fn of_two_readers_each_can_come_first() {
    let load: Body = |s| s.x.load(SeqCst);
    let store: Body = |s| {
        s.x.store(1, SeqCst);
        0
    };
    check(
        "two readers and a writer",
        None,
        [load, load, store],
        [[0, 0, 0, 1], [0, 1, 0, 1], [1, 0, 0, 1], [1, 1, 0, 1]],
    );
}

const fn both(a: u32, b: u32) -> u32 {
    10 * a + b
}

/// Coherence, store buffering, message passing, and a chain of three.
#[test]
fn loads_and_stores_are_seen_in_the_usual_ways() {
    check(
        "a thread never sees an older value than before",
        None,
        [
            |s| {
                s.x.store(1, Relaxed);
                0
            },
            |s| both(s.x.load(Relaxed), s.x.load(Relaxed)),
        ],
        [[0, 0, 1], [0, 1, 1], [0, 11, 1]],
    );

    let all = [[0, 0, 1], [0, 1, 1], [1, 0, 1], [1, 1, 1]];
    check(
        "store buffering: each may miss the other's store",
        None,
        [
            |s| {
                s.x.store(1, Release);
                s.y.load(Acquire)
            },
            |s| {
                s.y.store(1, Release);
                s.x.load(Acquire)
            },
        ],
        all,
    );
    check(
        "store buffering with full fences: one of them sees it",
        None,
        [
            |s| {
                s.x.store(1, Relaxed);
                fence(SeqCst);
                s.y.load(Relaxed)
            },
            |s| {
                s.y.store(1, Relaxed);
                fence(SeqCst);
                s.x.load(Relaxed)
            },
        ],
        [[0, 1, 1], [1, 0, 1], [1, 1, 1]],
    );

    check(
        "message passing, relaxed: the flag without the message",
        None,
        [
            |s| {
                s.x.store(1, Relaxed);
                s.y.store(1, Relaxed);
                0
            },
            |s| both(s.y.load(Relaxed), s.x.load(Relaxed)),
        ],
        [[0, 0, 1], [0, 1, 1], [0, 10, 1], [0, 11, 1]],
    );
    check(
        "message passing: whoever sees the flag sees the message",
        None,
        [
            |s| {
                s.x.store(1, Relaxed);
                s.y.store(1, Release);
                0
            },
            |s| both(s.y.load(Acquire), s.x.load(Relaxed)),
        ],
        [[0, 0, 1], [0, 1, 1], [0, 11, 1]],
    );

    check(
        "a chain of three: the last one sees what the first one did",
        None,
        [
            |s| {
                s.x.store(1, Release);
                0
            },
            |s| {
                let x = s.x.load(Acquire);
                s.y.store(x + 1, Release);
                x
            },
            |s| both(s.y.load(Acquire), s.x.load(Relaxed)),
        ],
        // The second has seen 0 or 1. The third sees nothing of it, or that and `x`.
        [
            [0, 0, 0, 1],
            [0, 0, 1, 1],
            [0, 0, 10, 1],
            [0, 0, 11, 1],
            [0, 1, 0, 1],
            [0, 1, 1, 1],
            [0, 1, 21, 1],
        ],
    );
}

/// C++ also allows that both see 1. loom runs each thread in the order in which it is written, so it
/// never tries that. Neither 0.7.3 nor our copy does.
#[test]
fn load_buffering_is_not_tried() {
    check(
        "load buffering",
        None,
        [
            |s| {
                let y = s.y.load(Relaxed);
                s.x.store(1, Relaxed);
                y
            },
            |s| {
                let x = s.x.load(Relaxed);
                s.y.store(1, Relaxed);
                x
            },
        ],
        [[0, 0, 1], [0, 1, 1], [1, 0, 1]],
    );
}

/// A read-modify-write takes the last value, and nothing comes between. So a store beside it is
/// never lost.
#[test]
fn a_store_beside_a_read_modify_write_is_not_lost() {
    check(
        "store, fetch_add",
        None,
        [
            |s| {
                s.x.store(1, Relaxed);
                0
            },
            |s| s.x.fetch_add(4, Relaxed),
        ],
        [[0, 0, 1], [0, 1, 5]],
    );
}

/// One that fails is only a load. So it may even see what another has taken.
#[test]
fn a_compare_exchange_that_fails_may_see_an_old_value() {
    let fails: Body = |s| {
        let y = s.y.load(Relaxed);
        both(y, s.x.compare_exchange(7, 8, SeqCst, Relaxed).unwrap_err())
    };
    let stores: Body = |s| {
        s.x.store(1, Relaxed);
        s.y.store(1, Relaxed);
        0
    };
    let adds: Body = |s| {
        s.x.fetch_add(1, Relaxed);
        s.y.store(1, Relaxed);
        0
    };
    let want = [[0, 0, 1], [0, 1, 1], [0, 10, 1], [0, 11, 1]];
    check("beside a store", None, [stores, fails], want);
    check("beside a fetch_add", None, [adds, fails], want);
}

/// Where a full fence stands among the others matters, even if its own thread does nothing after it.
#[test]
fn a_fence_is_a_step() {
    fn row(first: Body) -> BTreeSet<Vec<u32>> {
        outcomes(
            None,
            [
                first,
                |s| {
                    let y = s.y.load(Relaxed);
                    // The third one learns of this only through the fences.
                    s.y.store(y + 1, Relaxed);
                    y
                },
                |s| {
                    let y = s.y.load(Relaxed);
                    fence(SeqCst);
                    both(y, s.x.load(Relaxed))
                },
            ],
        )
    }
    let got = row(|s| {
        s.x.store(1, Relaxed);
        s.y.store(1, Relaxed);
        fence(SeqCst);
        0
    });
    // The second one has overwritten what the first wrote before its fence, and the third saw that.
    // It may still miss `x`, if its own fence came first.
    let has = |x| got.contains(&vec![0, 1, both(2, x), 1]);
    assert!(has(1), "no fence came last: {got:?}");
    assert!(has(0), "no fence came first: {got:?}");
}

/// The limit counts how often a thread loses its CPU. When a thread can't go on, somebody else runs,
/// and which one is free.
#[test]
fn a_limit_does_not_count_a_switch_from_a_thread_that_waits() {
    check(
        "limit 0",
        Some(0),
        [
            |_| 0, // It waits for the others at once.
            |s| s.x.load(SeqCst),
            |s| {
                s.x.store(1, SeqCst);
                0
            },
        ],
        [[0, 0, 0, 1], [0, 1, 0, 1]],
    );
}

/// The first thread can lose its CPU while it holds the lock. The other one then runs until it needs
/// the lock itself, and waiting there costs no switch.
#[test]
fn a_thread_can_run_until_it_needs_a_lock_that_is_held() {
    check(
        "limit 1",
        Some(1),
        [
            |s| {
                drop(s.lock.lock().unwrap());
                both(s.x.fetch_add(1, SeqCst), s.x.load(SeqCst))
            },
            |s| {
                let before = s.x.fetch_add(1, SeqCst);
                let _held = s.lock.lock().unwrap();
                both(before, s.x.load(SeqCst))
            },
        ],
        // The second row is the one that needs it.
        [[12, 1, 2], [12, 2, 2], [1, 12, 2], [2, 12, 2]],
    );
}

/// Whoever yields lets somebody else go first, but not everybody and not to the end.
#[test]
fn a_thread_that_has_yielded_can_still_come_before_a_later_step() {
    check(
        "yield, fetch_add",
        None,
        [
            |s| {
                s.y.fetch_add(1, Relaxed);
                s.x.fetch_add(1, Relaxed)
            },
            |s| {
                thread::yield_now();
                s.x.fetch_add(4, Relaxed)
            },
        ],
        [[0, 1, 5], [4, 0, 5]],
    );
}

/// Two things that C++ allows and nobody tries, because of `yield_now`. A loop that waits would
/// otherwise go round far more often.
#[test]
fn what_a_yield_leaves_out() {
    // Whoever yields lets somebody else make a step first, even if that is the step that would have to
    // come later.
    check(
        "the first load comes before what follows a yield",
        None,
        [
            |s| s.x.load(Relaxed),
            |s| {
                thread::yield_now();
                s.x.store(1, Relaxed);
                0
            },
        ],
        [[0, 0, 1]], // Not [1, 0, 1].
    );

    // Whoever has seen a value and yielded doesn't see it again, once there is a newer one.
    let sends: Body = |s| {
        s.x.store(1, Relaxed);
        s.y.store(1, Relaxed);
        0
    };
    let old = |got: &BTreeSet<Vec<u32>>| got.contains(&vec![0, 10, 1]);
    let looks_twice: Body = |s| {
        let first = s.x.load(Relaxed);
        100 * first + both(s.y.load(Relaxed), s.x.load(Relaxed))
    };
    let yields_between: Body = |s| {
        let first = s.x.load(Relaxed);
        thread::yield_now();
        100 * first + both(s.y.load(Relaxed), s.x.load(Relaxed))
    };
    assert!(old(&outcomes(None, [sends, looks_twice])));
    assert!(!old(&outcomes(None, [sends, yields_between])));
}

/// Whoever gives way may be left for free, and may also go on while nobody else makes a step.
#[test]
fn whoever_gives_way_may_go_on() {
    // With the lock nobody sees an old value, so only the order says what it finds.
    let looks: Body = |s| {
        let _held = s.lock.lock().unwrap();
        s.x.load(SeqCst)
    };
    let gives_way: Body = |s| {
        for i in 1..=3 {
            let held = s.lock.lock().unwrap();
            s.x.store(i, SeqCst);
            drop(held);
            thread::give_way()
        }
        0
    };
    let after_each = [[0, 1, 3], [0, 2, 3], [0, 3, 3]];
    check("limit 0", Some(0), [gives_way, looks], after_each);
    let all = [[0, 0, 3], [0, 1, 3], [0, 2, 3], [0, 3, 3]];
    check("no limit", None, [gives_way, looks], all);
    check("limit 1", Some(1), [gives_way, looks], all);
}

/// Nobody can go on as a thread gives way for the second time. Then it wakes one, and that one may go on
/// at once, for free.
#[test]
fn an_offer_stands_until_somebody_can_take_it() {
    let all = Arc::new(StdMutex::new(BTreeSet::new()));
    let seen = all.clone();
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(0);
    builder.check(move || {
        let (value, seen) = (Arc::new(Mutex::new(0)), seen.clone());
        let its = value.clone();
        let other = thread::spawn(move || {
            thread::park();
            seen.lock().unwrap().insert(*its.lock().unwrap());
        });
        thread::give_way();
        thread::give_way();
        other.thread().unpark();
        for i in 1..=2 {
            *value.lock().unwrap() = i
        }
        other.join().unwrap();
    });
    let got = all.lock().unwrap().clone();
    assert_eq!(got, BTreeSet::from([0, 2]), "what the other one finds");
}

/// The others go on, and a third one has made no step, while a thread yields four times. At the fifth
/// time that one goes first.
#[test]
fn a_thread_may_yield_four_times_while_another_does_nothing() {
    fn yields(times: u32, s: &Shared) -> u32 {
        (0..times).for_each(|_| thread::yield_now());
        s.x.store(1, Relaxed);
        0
    }
    let looks: Body = |s| s.x.load(Relaxed);
    let goes_on: Body = |s| {
        (0..6).for_each(|i| s.y.store(i, Relaxed));
        0
    };
    check(
        "four yields",
        None,
        [looks, |s| yields(4, s), goes_on],
        [[0, 0, 0, 1], [1, 0, 0, 1]],
    );
    check(
        "five yields",
        None,
        [looks, |s| yields(5, s), goes_on],
        [[0, 0, 0, 1]],
    );
}

/// Each `swap` that finds the lock shut leaves a value of its own, just after the one that it took, and so
/// before the other thread's unlock. After a yield it has to go on from there, or it would never end.
#[test]
fn a_spin_lock_with_swap_ends() {
    let locks: Body = |s| {
        while s.x.swap(1, Acquire) == 1 {
            thread::yield_now();
        }
        let seen = s.y.load(Relaxed);
        s.y.store(seen + 1, Relaxed);
        s.x.store(0, Release);
        seen
    };
    check("swap", None, [locks, locks], [[0, 1, 0], [1, 0, 0]]);
}

/// The one that has to wait does so only until the other has made one step. All of its yields can come
/// before that step.
#[test]
fn whoever_has_waited_can_still_come_before_a_later_step() {
    check(
        "five yields, fetch_add",
        None,
        [
            |s| {
                s.y.load(Relaxed);
                s.x.fetch_add(1, Relaxed)
            },
            |s| {
                (0..5).for_each(|_| thread::yield_now());
                s.x.fetch_add(4, Relaxed)
            },
            |s| {
                (0..6).for_each(|_| drop(s.rw.read().unwrap()));
                0
            },
        ],
        [[0, 1, 0, 5], [4, 0, 0, 5]],
    );
}

/// A thread that waits for others, because it has yielded so often, may still have to come before what one
/// of them did. With a limit, only an earlier point of the search leads there. Found with random programs.
#[test]
fn whoever_has_to_wait_is_still_in_the_search() {
    let stores: Body = |s| {
        (0..2).for_each(|_| thread::yield_now());
        s.y.store(2, Relaxed);
        thread::yield_now();
        s.x.store(1, Relaxed);
        0
    };
    let waits: Body = |s| {
        (0..5).for_each(|_| thread::yield_now());
        let first = s.x.load(Relaxed);
        thread::yield_now();
        both(first, s.x.load(Relaxed))
    };
    let adds: Body = |s| s.y.fetch_add(10, Relaxed);
    let got = outcomes(Some(0), [|_| 0, adds, stores, waits, |s| s.y.load(Relaxed)]);
    let there = got.contains(&vec![0, 2, 0, 0, 12, 1]);
    assert!(there, "it doesn't reach [0, 2, 0, 0, 12, 1], only {got:?}");
}

#[test]
fn whoever_only_tries_a_lock_can_fail() {
    let hold: Body = |s| {
        drop(s.lock.lock().unwrap());
        0
    };
    let read: Body = |s| {
        drop(s.rw.read().unwrap());
        0
    };
    let write: Body = |s| {
        drop(s.rw.write().unwrap());
        0
    };
    let either = [[0, 0, 0], [1, 0, 0]];
    check(
        "try_lock",
        None,
        [|s| s.lock.try_lock().is_ok().into(), hold],
        either,
    );
    check(
        "try_write",
        None,
        [|s| s.rw.try_write().is_ok().into(), read],
        either,
    );
    check(
        "try_read",
        None,
        [|s| s.rw.try_read().is_ok().into(), write],
        either,
    );
    check(
        "try_read beside a reader",
        None,
        [|s| s.rw.try_read().is_ok().into(), read],
        [[1, 0, 0]],
    );
}

#[test]
fn whoever_only_looks_for_a_message_can_find_one_or_none() {
    let seen = Arc::new(StdMutex::new(BTreeSet::new()));
    let all = seen.clone();
    loom::model(move || {
        let (tx, rx) = mpsc::channel();
        let sender = thread::spawn(move || tx.send(1).unwrap());
        all.lock().unwrap().insert(rx.try_recv().ok());
        sender.join().unwrap();
    });
    let seen = seen.lock().unwrap();
    let both = BTreeSet::from([None, Some(1)]);
    assert!(*seen == both, "try_recv: only {seen:?}");
}

/// One thread drops its own before or after the other counts, whichever of them is ahead.
#[test]
fn a_count_can_come_before_or_after_a_drop() {
    use loom::sync::Arc as Counted;
    for we_count in [true, false] {
        let seen = Arc::new(StdMutex::new(BTreeSet::new()));
        let all = seen.clone();
        loom::model(move || {
            let one = Counted::new(());
            // Dropped at the end. If the thread that counts dropped it, that would be a step as well, and
            // enough of a reason to try the other order.
            let kept = Arc::new(one.clone());
            let count = {
                let (kept, all) = (kept.clone(), all.clone());
                move || {
                    all.lock().unwrap().insert(Counted::strong_count(&kept));
                }
            };
            if we_count {
                let other = thread::spawn(move || drop(one));
                count();
                other.join().unwrap();
            } else {
                let other = thread::spawn(count);
                drop(one);
                other.join().unwrap();
            }
            drop(kept);
        });
        let seen = seen.lock().unwrap();
        assert!(
            *seen == BTreeSet::from([1, 2]),
            "strong_count: only {seen:?}"
        );
    }
}

/// Whoever sees that the other has let go doesn't yet see what it did before. `strong_count` is a relaxed
/// load.
#[test]
fn a_count_brings_nothing_with_it() {
    use loom::sync::Arc as Counted;
    let race = std::panic::catch_unwind(|| {
        loom::model(|| {
            let one = Counted::new(UnsafeCell::new(0));
            let two = one.clone();
            let other = thread::spawn(move || {
                // SAFETY: it isn't. That is the point.
                two.with_mut(|p| unsafe { *p = 1 });
                drop(two);
            });
            if Counted::strong_count(&one) == 1 {
                // SAFETY: as above.
                let _ = one.with(|p| unsafe { *p });
            }
            other.join().unwrap();
        });
    });
    assert!(race.is_err(), "nobody saw the race behind the count");
}

/// Whoever lets go last drops the value, and that may be either of them.
#[test]
fn either_of_two_can_be_the_last_to_drop() {
    use loom::sync::Arc as Counted;
    struct Value(thread::ThreadId, Arc<StdMutex<BTreeSet<bool>>>);
    impl Drop for Value {
        fn drop(&mut self) {
            let by_main = thread::current().id() == self.0;
            self.1.lock().unwrap().insert(by_main);
        }
    }
    let seen = Arc::new(StdMutex::new(BTreeSet::new()));
    let all = seen.clone();
    loom::model(move || {
        let one = Counted::new(Value(thread::current().id(), all.clone()));
        let two = one.clone();
        let other = thread::spawn(move || drop(two));
        drop(one);
        other.join().unwrap();
    });
    let seen = seen.lock().unwrap();
    assert!(
        *seen == BTreeSet::from([false, true]),
        "the last to drop is main: only {seen:?}"
    );
}

/// Nobody waits yet, so it wakes nobody. Then the other one waits for ever.
#[test]
fn a_notification_can_come_too_early() {
    let stuck = std::panic::catch_unwind(|| {
        loom::model(|| {
            let shared = Arc::new((Mutex::new(()), Condvar::new()));
            let other = {
                let shared = shared.clone();
                thread::spawn(move || shared.1.notify_one())
            };
            let held = shared.0.lock().unwrap();
            drop(shared.1.wait(held).unwrap());
            other.join().unwrap();
        });
    });
    assert!(stuck.is_err(), "nobody missed the notification");
}

/// The token brings with it what came before it. And a token doesn't end a `join`.
#[test]
fn a_token_ends_a_park_and_nothing_else() {
    let seen = Arc::new(StdMutex::new(BTreeSet::new()));
    let all = seen.clone();
    loom::model(move || {
        let x = Arc::new(AtomicU32::new(0));
        let main = thread::current();
        let sleeper = {
            let (x, all) = (x.clone(), all.clone());
            thread::spawn(move || {
                main.unpark();
                let before = x.load(Relaxed);
                thread::park();
                all.lock().unwrap().insert((before, x.load(Relaxed)));
            })
        };
        x.store(1, Relaxed);
        sleeper.thread().unpark();
        sleeper.join().unwrap();
    });
    assert_eq!(*seen.lock().unwrap(), BTreeSet::from([(0, 1), (1, 1)]));
}

/// What a thread may read that has perhaps seen the flag, but learns nothing else from it.
fn count_to(last: u32) -> BTreeSet<(u32, u32)> {
    let seen = Arc::new(StdMutex::new(BTreeSet::new()));
    let all = seen.clone();
    loom::model(move || {
        let shared = Arc::new((AtomicU32::new(0), AtomicU32::new(0)));
        let writer = {
            let shared = shared.clone();
            thread::spawn(move || {
                (1..=last).for_each(|i| shared.0.store(i, Relaxed));
                shared.1.store(1, Relaxed);
            })
        };
        let flag = shared.1.load(Relaxed);
        all.lock().unwrap().insert((flag, shared.0.load(Relaxed)));
        writer.join().unwrap();
    });
    let seen = seen.lock().unwrap().clone();
    seen
}

#[test]
fn no_value_is_forgotten() {
    let any = |flag| (0..=20).map(move |x| (flag, x));
    assert_eq!(count_to(20), any(0).chain(any(1)).collect());
}

/// Better than going on as if it had tried everything.
#[test]
#[should_panic(expected = "Model leaves outcomes out")]
fn a_model_with_too_many_values_stops() {
    count_to(40);
}

/// The first thread writes only if it sees the flag, and the flag doesn't say that the other one has
/// finished with the cell.
#[test]
fn a_race_is_found_if_only_one_order_shows_it() {
    let race = std::panic::catch_unwind(|| {
        loom::model(|| {
            let shared = Arc::new((UnsafeCell::new(0), AtomicU32::new(0)));
            let other = {
                let shared = shared.clone();
                thread::spawn(move || {
                    // SAFETY: it isn't. That is the point.
                    let _ = shared.0.with(|p| unsafe { *p });
                    let _ = shared.1.load(Relaxed);
                    shared.1.store(1, Relaxed);
                })
            };
            if shared.1.load(Relaxed) == 1 {
                // SAFETY: as above.
                shared.0.with_mut(|p| unsafe { *p = 1 });
            }
            other.join().unwrap();
        });
    });
    assert!(race.is_err(), "nobody saw the race");
}
