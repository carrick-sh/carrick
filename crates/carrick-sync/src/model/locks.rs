//! Spinlocks inside each other, and locks whose holder may sleep.
use super::{
    platform::*,
    scenarios, stops,
    threads::{Event, FOREVER, Nothing, SOON, Tokens, add},
};
use crate::*;
use loom::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

scenarios! {
    spinlock = spinlock(), None;
    spinlock_somebody_new = spinlock_somebody_new(), Some(8);
    threads_queue_after_the_outer_lock = threads_queue_after_the_outer_lock(), Some(5);
    a_level_inside_another = a_level_inside_another(), None;
    an_object_inside_another_lock = an_object_inside_another_lock(), None;
    mutex = mutex(0, 3), Some(3);
    mutex_tries_first = mutex(1, 3), Some(3);
    mutex_killed = mutex_killed(), Some(3);
    mutex_killed_while_it_is_held = mutex_killed_while_it_is_held(), Some(3);
    mutex_gives_up = mutex_gives_up(), None;
    mutex_hears_a_signal = mutex_hears_a_signal(), Some(3);
    mutex_kill_meets_handover = mutex_kill_meets_handover(), Some(4);
    mutex_prompt_stays_through_kill = mutex_prompt_stays_through_kill(), Some(4);
    two_turns_cross = two_turns_cross(), Some(3);
    killed_at_the_second_turn = killed_at_the_second_turn(), Some(3);
    the_second_turn_meets_a_kill = the_second_turn_meets_a_kill(), Some(2);
    rw_mutex = rw_mutex(), Some(3);
    // Bounded after RwWord added atomic steps on the fast path; unbounded exceeded 5 minutes.
    readers_share = readers_share(), Some(3);
    readers_behind_a_writer = readers_behind_a_writer(), Some(2);
    rw_mutex_two_upgrades = rw_mutex_two_upgrades(), Some(3);
    rw_mutex_upgrade_beside_writer = rw_mutex_upgrade_beside_writer(), Some(2);
    rw_mutex_upgrade_beside_reader = rw_mutex_upgrade_beside_reader(), Some(3);
    rw_mutex_upgrade_killed = rw_mutex_upgrade_killed(), Some(3);
    rw_mutex_write_release_vs_parked = rw_mutex_write_release_vs_parked(), Some(2);
    rw_mutex_upgrade_beside_reader_and_writer = rw_mutex_upgrade_beside_reader_and_writer(), Some(2);
    rw_mutex_upgrade_beside_two_readers = rw_mutex_upgrade_beside_two_readers(), Some(2);
    rw_mutex_try_write_beside_reader = rw_mutex_try_write_beside_reader(), Some(2);
    rw_mutex_late_beside_fast_writer = rw_mutex_late_beside_fast_writer(), Some(3);
    rw_mutex_readers_granted_beside_fast_leave = rw_mutex_readers_granted_beside_fast_leave(), Some(2);
    rw_mutex_audit_inflight_last_reader = rw_mutex_audit_inflight_last_reader(), Some(3);
    rw_mutex_fast_path_checks_checker = rw_mutex_fast_path_checks_checker(), None;
    rw_mutex_tries_before_queue = rw_mutex_mix(1, [Does::Write, Does::Read, Does::Upgrade]), Some(2);
    rw_mutex_writer_beside_two_upgrades = rw_mutex_mix(0, [Does::Write, Does::Upgrade, Does::Upgrade]), Some(2);
}
stops! {
    written_before_the_first_hold = written_before_the_first_hold(), "Causality violation";
}

/// The lock itself.
fn spinlock<const SHIPS: bool>() {
    let l = Arc::new(SpinLock::<Loom<SHIPS>>::new());
    let data = Arc::new(Mem::new(0));
    let bump = |l: &SpinLock<Loom<SHIPS>>, d: &Mem<u32>| {
        // SAFETY: nothing else is held, and loom checks who uses `data`.
        unsafe { l.hold_with(|_| loom::thread::yield_now(), || d.with(|d| *d += 1)) }
    };
    let t = go!([l, data] bump(&l, &data));
    bump(&l, &data);
    join(t);
    bump(&l, &data);
    // SAFETY: as above.
    data.with(|d| assert_eq!(unsafe { *d }, 3));
    assert!(l.is_as_new(), "a number is left behind");
}
/// Two levels that may be under one lock. Whoever has the outer one takes the inner one too, beside somebody who takes only that.
fn a_level_inside_another<const SHIPS: bool>() {
    let outer = Arc::new(Locked::<_, FamilyL, Loom<SHIPS>>::new(Nothing));
    let inner = Arc::new(Locked::<u32, SignalsL, Loom<SHIPS>>::new(0));
    let t = go!([outer, inner] {
        outer.with(&mut top(), |_, at| inner.hold(at, |n, _| *n += 1))
    });
    inner.hold(&mut top(), |n, _| *n += 1);
    join(t);
    inner.hold(&mut top(), |n, _| assert_eq!(*n, 2));
}
/// An object has a lock of its own. Whoever has one of the kernel's takes the object's too, beside somebody who takes only that, and one of
/// the kernel's after it. The other way round doesn't build, and the mistakes show why.
fn an_object_inside_another_lock<const SHIPS: bool>() {
    let kernels = Arc::new(Locked::<u32, SignalsL, Loom<SHIPS>>::new(0));
    let object = Arc::new(Locked::<u32, ObjectL, Loom<SHIPS>>::new(0));
    let t = go!([kernels, object] kernels.hold(&mut top(), |n, at| {
        *n += 1;
        object.hold(at, |n, _| *n += 1)
    }));
    let mut comes_after = true;
    object.hold(&mut top(), |n, at| {
        *n += 1;
        if wrong!(TheKernelsLockAfterAnObjects) {
            comes_after = false;
            kernels.hold(&mut at.claims::<Drain>(), |n, _| *n += 1)
        }
        if wrong!(AnObjectsTokenIsTheKernels) {
            comes_after = false;
            kernels.hold(&mut at.claims::<FamilyL>(), |n, _| *n += 1)
        }
    });
    if comes_after {
        kernels.hold(&mut top(), |n, _| *n += 1)
    }
    join(t);
    let n = kernels.hold(&mut top(), |n, at| *n + object.hold(at, |n, _| *n));
    assert_eq!(n, 4)
}
/// A CPU writes something without any lock, says so with a flag that promises nothing, and takes the lock for the first time. Another one
/// that sees the flag and has the lock before it knows nothing of what was written. So this is a race, and loom must say so.
fn written_before_the_first_hold<const SHIPS: bool>() {
    // The raw lock. A `SpinLock` has numbers of its own, and another CPU could come in there.
    let l = Arc::new(Lock::<SHIPS, SignalsL>::new());
    let (data, written) = (Arc::new(Mem::new(0)), Arc::new(AtomicBool::new(false)));
    let t = go!([l, data, written] {
        // SAFETY: loom checks who uses `data`.
        data.with(|d| unsafe { *d = 1 });
        written.store(true, Relaxed);
        // SAFETY: nothing else is held.
        unsafe { l.hold(|| ()) }
    });
    if written.load(Relaxed) {
        // SAFETY: as above.
        unsafe { l.hold(|| data.read(|d| assert_eq!(*d, 1))) }
    }
    join(t);
}
/// Each wants it again at once. So one comes to a lock that is left to the other, and holds back.
fn spinlock_somebody_new<const SHIPS: bool>() {
    let l = Arc::new(SpinLock::<Loom<SHIPS>>::new());
    let data = Arc::new(Mem::new(0));
    let bump_twice = |l: &SpinLock<Loom<SHIPS>>, d: &Mem<u32>| {
        for _ in 0..2 {
            // SAFETY: as above.
            unsafe { l.hold_with(|_| loom::thread::yield_now(), || d.with(|d| *d += 1)) }
        }
    };
    let t = go!([l, data] bump_twice(&l, &data));
    bump_twice(&l, &data);
    join(t);
    // SAFETY: as above.
    data.with(|d| assert_eq!(unsafe { *d }, 4));
    assert!(l.is_as_new(), "a number is left behind");
}

struct Count(u32);
impl Law for Count {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A grant and a kill while another spinlock is held. The threads are queued once that opens, and
/// then they want it.
fn threads_queue_after_the_outer_lock<const SHIPS: bool>() {
    let (w, g, never) = (
        World::<SHIPS>::new(),
        gate(Tokens::<false>(0)),
        gate(Event(None)),
    );
    let outer = Arc::new(Locked::<Count, MembersL, Loom<SHIPS>>::new(Count(0)));
    let granted = go!([w, g, outer] {
        let n = g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap();
        outer.with(&mut top(), |c, _| c.0 += n)
    });
    let killed = go!([w, never, outer] {
        assert!(never.wait(&mut top(), &w.me(1), (), FOREVER).is_err());
        outer.with(&mut top(), |c, _| c.0 += 1)
    });
    outer.with(&mut top(), |_, at| {
        g.with(at, |s, _| s.0 += 1);
        w.word[1].kill(at);
    });
    join(granted);
    join(killed);
    outer.with(&mut top(), |c, _| assert_eq!(c.0, 2));
}

fn mutex<const SHIPS: bool>(tries: u32, threads: usize) {
    set_tries(tries);
    let w = World::<SHIPS>::new();
    let m = Arc::new(Mutex::<u32, NameL, Loom<SHIPS>>::new(0));
    let bump = |w: &World<SHIPS>, m: &Mutex<u32, NameL, Loom<SHIPS>>, i| {
        m.with(&mut top(), &w.me(i), FOREVER, |n, _| *n += 1)
            .unwrap()
    };
    let t: std::vec::Vec<_> = (1..threads).map(|i| go!([w, m] bump(&w, &m, i))).collect();
    bump(&w, &m, 0);
    t.into_iter().for_each(join);
    let n = m.with(&mut top(), &w.me(0), FOREVER, |n, _| *n).unwrap();
    assert_eq!(n as usize, threads);
}
/// The holder sleeps. Whoever waits for the lock is killed, and doesn't get it. The next one does.
fn mutex_killed<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let m = Arc::new(Mutex::<u32, NameL, Loom<SHIPS>>::new(0));
    let holder = go!([w, g, m] {
        m.with(&mut top(), &w.me(0), FOREVER, |n, at| {
            *n += g.wait(at, &w.me(0), 1, FOREVER).unwrap()
        })
        .unwrap()
    });
    let killed = go!([w, m] {
        match m.with(&mut top(), &w.me(1), FOREVER, |n, _| *n += 1) {
            Ok(()) => 1,
            Err(Ended::Killed(_)) => 0,
            Err(e) => panic!("{e:?}"),
        }
    });
    w.kill(1);
    add(&g);
    let n = m.with(&mut top(), &w.me(2), FOREVER, |n, _| *n).unwrap();
    join(holder);
    let went = join(killed);
    let end = m.with(&mut top(), &w.me(2), FOREVER, |n, _| *n).unwrap();
    assert_eq!(end, 1 + went);
    assert!(n <= end);
}
/// Above, the lock is free in the end, and whoever waits may get it before it sees the kill. Here only the kill
/// can end the wait.
fn mutex_killed_while_it_is_held<const SHIPS: bool>() {
    let ended = while_it_is_held::<SHIPS>(FOREVER, |w| w.kill(1));
    assert!(matches!(ended, Ended::Killed(_)), "{ended:?}")
}
/// The time is over while somebody else has the lock, and sleeps.
fn mutex_gives_up<const SHIPS: bool>() {
    let ended = while_it_is_held::<SHIPS>(SOON, |w| w.tick());
    assert!(matches!(ended, Ended::TimedOut), "{ended:?}")
}
/// A signal comes then, and the wait accepts it.
fn mutex_hears_a_signal<const SHIPS: bool>() {
    const SIG: Alert = Alert::new(1);
    let until = Until {
        accept: Alerts::NONE.with(SIG),
        ..FOREVER
    };
    let ended = while_it_is_held::<SHIPS>(until, |w| w.word[1].post(&mut top(), SIG));
    assert!(matches!(ended, Ended::Attention(_)), "{ended:?}")
}
/// How a wait for the lock ends. The holder sleeps inside until it has, so nothing but `end` can end it.
fn while_it_is_held<const SHIPS: bool>(until: Until, end: impl FnOnce(&World<SHIPS>)) -> Ended {
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = Arc::new(Mutex::<u32, NameL, Loom<SHIPS>>::new(0));
    let holder = go!([w, m, inside] {
        m.with(&mut top(), &w.me(0), FOREVER, |_, at| {
            inside.wait(at, &w.me(0), (), FOREVER).unwrap()
        })
        .unwrap()
    });
    until_parked(1);
    let waits = go!([w, m] m.with(&mut top(), &w.me(1), until, |_, _| ()));
    end(&w);
    let ended = join(waits).expect_err("somebody else had it all the time");
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(holder);
    ended
}
type Turns<const SHIPS: bool> = Mutex<u32, StreamL, Loom<SHIPS>>;
/// Each of two threads needs both turns, and names them in another order. Both get them, and nobody is in between.
fn two_turns_cross<const SHIPS: bool>() {
    set_tries(0);
    let w = World::<SHIPS>::new();
    let [a, b] = [5, 0].map(|n| Arc::new(Turns::<SHIPS>::new(n)));
    let moves = |w: &World<SHIPS>, from: &Turns<SHIPS>, to: &Turns<SHIPS>, n, i| {
        from.with_both(to, &mut top(), &w.me(i), FOREVER, |from, to, _| {
            assert_eq!(*from + *to, 5, "something is in neither");
            (*from, *to) = (*from - n, *to + n)
        })
        .unwrap()
    };
    // Whichever comes first, neither has to go below nothing.
    b.with_both(&a, &mut top(), &w.me(0), FOREVER, |b, a, _| {
        (*b, *a) = (2, 3)
    })
    .unwrap();
    let t = go!([w, a, b] moves(&w, &a, &b, 1, 1));
    moves(&w, &b, &a, 2, 0);
    join(t);
    let both = a.with_both(&b, &mut top(), &w.me(0), FOREVER, |a, b, _| (*a, *b));
    assert_eq!(both.unwrap(), (4, 1))
}
/// Somebody has one of two turns for long, and a second thread is killed as it needs both. It has neither then, and a third one gets the other.
fn killed_at_the_second_turn<const SHIPS: bool>() {
    set_tries(0);
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let [a, b] = [0, 0].map(|n| Arc::new(Turns::<SHIPS>::new(n)));
    let holder = go!([w, b, inside] {
        b.with(&mut top(), &w.me(0), FOREVER, |_, at| {
            inside.wait(at, &w.me(0), (), FOREVER).unwrap()
        })
        .unwrap()
    });
    until_parked(1);
    let killed = go!([w, a, b] {
        // By the order of the two, the free one comes first.
        a.with_both(&b, &mut top(), &w.me(1), FOREVER, |a, _, _| *a += 1)
    });
    w.kill(1);
    let ended = join(killed).expect_err("somebody else had it all the time");
    assert!(matches!(ended, Ended::Killed(_)), "{ended:?}");
    let n = a.with(&mut top(), &w.me(2), FOREVER, |a, _| *a).unwrap();
    assert_eq!(n, 0, "it has only one of the two, and did its work");
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(holder);
}
/// Somebody sleeps at the second of two turns, and is killed at the moment in which it gets that one. Either it has both and does its work, or it has neither.
/// The next one gets both in any case.
fn the_second_turn_meets_a_kill<const SHIPS: bool>() {
    set_tries(0);
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let [a, b] = [0, 0].map(|n| Arc::new(Turns::<SHIPS>::new(n)));
    let holder = go!([w, b, inside] {
        b.with(&mut top(), &w.me(0), FOREVER, |_, at| {
            inside.wait(at, &w.me(0), (), FOREVER).unwrap()
        })
        .unwrap()
    });
    until_parked(1);
    let killed = go!([w, a, b] {
        // By the order of the two, `b` comes second.
        let does = |a: &mut u32, b: &mut u32, _: &mut At<'_, StreamL>| (*a, *b) = (*a + 1, *b + 1);
        a.with_both(&b, &mut top(), &w.me(1), FOREVER, does).is_ok() as u32
    });
    until_parked(2);
    let kills = go!([w] w.kill(1));
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(holder);
    join(kills);
    let done = join(killed);
    let both = a.with_both(&b, &mut top(), &w.me(2), FOREVER, |a, b, _| (*a, *b));
    assert_eq!(both.unwrap(), (done, done), "both or neither")
}
fn rw_mutex<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<[u32; 2], LayoutL, Loom<SHIPS>>::new([0, 0]));
    let readers =
        [1, 2].map(|i| go!([w, m] m.read(&mut top(), &w.me(i), |v, _| assert_eq!(v[0], v[1]))));
    m.write(&mut top(), &w.me(0), |v, _| {
        v[0] += 1;
        v[1] += 1
    });
    let _ = readers.map(join);
    m.read(&mut top(), &w.me(0), |v, _| assert_eq!(*v, [1, 1]));
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// One reader waits, inside, for another that has to get in.
fn readers_share<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<(), LayoutL, Loom<SHIPS>>::new(()));
    let first = go!([w, g, m] {
        m.read(&mut top(), &w.me(0), |_, at| g.wait_prompt(at, &w.me(0), ()))
    });
    m.read(&mut top(), &w.me(1), |_, at| {
        g.with(at, |e, _| e.0 = Some(1))
    });
    m.write(&mut top(), &w.me(1), |_, _| ());
    assert_eq!(join(first), 1);
}
/// A reader inside, a writer queued, then a second reader. The second reader must not spin while
/// the writer is queued, and the writer goes before it.
fn readers_behind_a_writer<const SHIPS: bool>() {
    set_tries(1);
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let done = Arc::new(loom::sync::atomic::AtomicBool::new(false));
    let first = go!([w, m, inside] {
        m.read(&mut top(), &w.me(0), |_, at| {
            inside.wait_prompt(at, &w.me(0), ())
        })
    });
    until_parked(1);
    let writer = go!([w, m] m.write(&mut top(), &w.me(1), |v, _| *v += 1));
    until_parked(2);
    let second = go!([w, m, done] {
        let v = m.read(&mut top(), &w.me(2), |v, _| *v);
        done.store(true, loom::sync::atomic::Ordering::SeqCst);
        assert!(
            !carrick_model::did("retries"),
            "try_briefly spun while a writer was queued"
        );
        v
    });
    while !parked(3) && !done.load(loom::sync::atomic::Ordering::SeqCst) {
        loom::thread::yield_now()
    }
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(first);
    join(writer);
    assert_eq!(join(second), 1, "a reader overtook a queued writer");
}
/// Two readers both hold the lock and both want to upgrade to write. Neither waits while holding
/// a read turn, at most one upgrades in place, and both writes happen cleanly.
fn rw_mutex_two_upgrades<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let up = |w: &World<SHIPS>, m: &RwMutex<u32, LayoutL, Loom<SHIPS>>, i| {
        m.read_or_write(
            &mut top(),
            &w.me(i),
            &mut (),
            |v, _, _| Err(*v),
            |v, _, _, how| {
                if let Upgrade::Kept(seen) = how {
                    assert_eq!(*v, seen, "Kept saw a stale value");
                }
                *v += 1;
            },
        )
    };
    let a = go!([w, m] up(&w, &m, 0));
    up(&w, &m, 1);
    join(a);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 2);
}
/// A sole reader upgrades in place while a writer is queued; once the upgraded write finishes,
/// the waiting writer gets its turn right after.
fn rw_mutex_upgrade_beside_writer<const SHIPS: bool>() {
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let upgrader = go!([w, m, inside] {
        m.read_or_write(
            &mut top(),
            &w.me(0),
            &mut (),
            |v, at, _| {
                inside.wait_prompt(at, &w.me(0), ());
                Err(*v)
            },
            |v, _, _, how| {
                assert!(matches!(how, Upgrade::Kept(0)), "sole reader must upgrade in place");
                *v += 1;
            },
        )
    });
    until_parked(1);
    let writer = go!([w, m] m.write(&mut top(), &w.me(1), |v, _| *v += 10));
    until_parked(2);
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(upgrader);
    join(writer);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 11);
}
/// A reader upgrading via `read_or_write` races with a new reader arriving concurrently.
fn rw_mutex_upgrade_beside_reader<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let reader = go!([w, m] m.read(&mut top(), &w.me(0), |v, _| *v));
    m.read_or_write(
        &mut top(),
        &w.me(1),
        &mut (),
        |v, _, _| Err(*v),
        |v, _, _, how| {
            if let Upgrade::Kept(seen) = how {
                assert_eq!(*v, seen, "Kept saw a stale value");
            }
            *v += 1;
        },
    );
    let seen = join(reader);
    assert!(seen <= 1);
    assert_eq!(m.read(&mut top(), &w.me(1), |v, _| *v), 1);
}
/// A thread waiting to upgrade in `read_or_write` is killed while waiting; because `LayoutL` is
/// prompt, the upgrade still finishes and the kill stays pending.
fn rw_mutex_upgrade_killed<const SHIPS: bool>() {
    let (w, inside) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let holder = go!([w, m, inside] {
        m.read(&mut top(), &w.me(0), |_, at| {
            inside.wait_prompt(at, &w.me(0), ())
        })
    });
    until_parked(1);
    let upgrader = go!([w, m] {
        m.read_or_write(
            &mut top(),
            &w.me(1),
            &mut (),
            |v, _, _| Err(*v),
            |v, _, _, _| *v += 1,
        )
    });
    w.kill(1);
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(holder);
    join(upgrader);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 1);
    let killed = gate(Event(None)).wait(&mut top(), &w.me(1), (), FOREVER);
    assert!(matches!(killed, Err(Ended::Killed(_))), "{killed:?}");
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// Two writers and a reader racing; exercises fast-path write release vs a queued waiter.
fn rw_mutex_write_release_vs_parked<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let w1 = go!([w, m] m.write(&mut top(), &w.me(0), |v, _| *v += 1));
    let r1 = go!([w, m] m.read(&mut top(), &w.me(1), |v, _| *v));
    m.write(&mut top(), &w.me(2), |v, _| *v += 1);
    join(w1);
    let _ = join(r1);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 2);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// An upgrade beside a reader and a queued writer; exercises non-sole upgrade dropping its read
/// turn and settling any queued writer before re-acquiring write.
fn rw_mutex_upgrade_beside_reader_and_writer<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let sync = Arc::new((loom::sync::Mutex::new(0u8), loom::sync::Condvar::new()));
    let mut handles = None;
    m.read_or_write(
        &mut top(),
        &w.me(2),
        &mut handles,
        |v, _, slot| {
            let s = sync.clone();
            let r1 = go!([w, m, s] {
                m.read(&mut top(), &w.me(0), |v, _| {
                    let mut g = s.0.lock().unwrap();
                    *g = 1;
                    s.1.notify_one();
                    while *g < 2 {
                        g = s.1.wait(g).unwrap();
                    }
                    *v
                })
            });
            let mut g = sync.0.lock().unwrap();
            while *g < 1 {
                g = sync.1.wait(g).unwrap();
            }
            let w1 = go!([w, m] m.write(&mut top(), &w.me(1), |v, _| *v += 1));
            *g = 2;
            sync.1.notify_one();
            drop(g);
            *slot = Some((r1, w1));
            Err(*v)
        },
        |v, _, _, how| {
            if let Upgrade::Kept(seen) = how {
                assert_eq!(*v, seen, "Kept saw a stale value");
            }
            *v += 1;
        },
    );
    let (r1, w1) = handles.unwrap();
    let _ = join(r1);
    join(w1);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 2);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// An upgrade beside two readers; catches an upgrade that checks sole-reader status without `PARKED`.
fn rw_mutex_upgrade_beside_two_readers<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let r1 = go!([w, m] m.read(&mut top(), &w.me(0), |v, _| *v));
    let r2 = go!([w, m] m.read(&mut top(), &w.me(1), |v, _| *v));
    m.read_or_write(
        &mut top(),
        &w.me(2),
        &mut (),
        |v, _, _| Err(*v),
        |v, _, _, how| {
            if let Upgrade::Kept(seen) = how {
                assert_eq!(*v, seen, "Kept saw a stale value");
            }
            *v += 1;
        },
    );
    let _ = join(r1);
    let _ = join(r2);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 1);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// `Gate::try_now` for a write beside a fast reader; catches a hold that looks and takes without `PARKED`.
fn rw_mutex_try_write_beside_reader<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let r1 = go!([w, m] m.read(&mut top(), &w.me(0), |v, _| *v));
    let wrote = m.try_write(&mut top(), |v, _| *v += 1).is_some() as u32;
    let _ = join(r1);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), wrote);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// A `Goes::Late` reader queues even when free while a fast writer arrives; catches `LateForgetsParked`
/// and `ParkedClearedBeforeLastGrant`.
fn rw_mutex_late_beside_fast_writer<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    #[cfg(carrick_planted)]
    let flag = Arc::new(loom::sync::atomic::AtomicBool::new(false));
    #[cfg(carrick_planted)]
    set_late_flag(flag.clone());
    let late_reader = go!([w, m] {
        set_wait_once();
        m.read(&mut top(), &w.me(0), |v, _| *v)
    });
    #[cfg(carrick_planted)]
    let fast_writer = go!([w, m, flag] {
        let was_late = flag.load(loom::sync::atomic::Ordering::Acquire);
        m.write(&mut top(), &w.me(1), |v, _| *v += 1);
        was_late
    });
    #[cfg(not(carrick_planted))]
    let fast_writer = go!([w, m] {
        m.write(&mut top(), &w.me(1), |v, _| *v += 1);
        false
    });
    let seen = join(late_reader);
    let was_late = join(fast_writer);
    if was_late {
        assert_eq!(seen, 0, "fast writer overtook late reader");
    }
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 1);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// A queued reader is granted by `settle` while a concurrent fast reader leaves (`GrantLoadsAndStores`).
fn rw_mutex_readers_granted_beside_fast_leave<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let r1 = go!([w, m] {
        let _ = m.read(&mut top(), &w.me(0), |v, _| *v);
        m.read(&mut top(), &w.me(0), |v, _| *v)
    });
    let r2 = go!([w, m] m.read(&mut top(), &w.me(1), |v, _| *v));
    m.write(&mut top(), &w.me(2), |v, _| *v += 1);
    let _ = join(r1);
    let _ = join(r2);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 1);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// A gate hold ends with `audit` while a fast reader is between `sub(1)` and entering the gate.
fn rw_mutex_audit_inflight_last_reader<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let r1 = go!([w, m] m.read(&mut top(), &w.me(0), |v, _| *v));
    let looker = go!([m] m.looks_in_vain(&mut top()));
    m.write(&mut top(), &w.me(1), |v, _| *v += 1);
    let _ = join(r1);
    join(looker);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), 1);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
/// The lock is handed to a thread at the moment it is killed. Either way the next one gets it.
fn mutex_kill_meets_handover<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(Mutex::<u32, NameL, Loom<SHIPS>>::new(0));
    let bump = |w: &World<SHIPS>, m: &Mutex<u32, NameL, Loom<SHIPS>>, i| {
        m.with(&mut top(), &w.me(i), FOREVER, |n, _| *n += 1)
            .is_ok() as u32
    };
    let a = go!([w, m] bump(&w, &m, 0));
    let b = go!([w, m] bump(&w, &m, 1));
    w.kill(1);
    let c = bump(&w, &m, 2);
    let sum = join(a) + join(b) + c;
    let n = m.with(&mut top(), &w.me(2), FOREVER, |n, _| *n).unwrap();
    assert_eq!(n, sum);
    assert!(sum >= 2);
}
/// A leaving thread waits on `ChangeL` with `with_prompt` while killed before enrol, during enrol,
/// or during handover. Neither the turn nor the kill is lost.
fn mutex_prompt_stays_through_kill<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = Arc::new(Mutex::<u32, ChangeL, Loom<SHIPS>>::new(0));
    let holder = go!([w, m] {
        let _ = m.with(&mut top(), &w.me(0), FOREVER, |n, _| *n += 1);
    });
    let leaving = go!([w, m] {
        m.with_prompt(&mut top(), &w.me(1), |n, _| *n += 1);
    });
    w.kill(1);
    join(holder);
    join(leaving);
    let n = m.with_prompt(&mut top(), &w.me(2), |n, _| *n);
    assert_eq!(
        n, 2,
        "both holder and killed leaving thread took their turn"
    );
    assert!(w.word[1].alive().is_err(), "the kill was not lost");
}
fn parked(n: usize) -> bool {
    let me = std::format!("ThreadId({n})");
    carrick_model::story()
        .iter()
        .any(|(who, did)| *did == "parks" && *who == me)
}
fn until_parked(n: usize) {
    while !parked(n) {
        loom::thread::yield_now()
    }
}
/// Every uncontended `RwMutex` fast path notifies the debug idle `Checker` (`Platform::fast_path_check`).
fn rw_mutex_fast_path_checks_checker<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let m = RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0);
    let before = fast_checks();
    let _ = m.read(&mut top(), &w.me(0), |v, _| *v);
    assert!(
        fast_checks() > before,
        "fast path did not call fast_path_check"
    );
    let before = fast_checks();
    m.write(&mut top(), &w.me(0), |v, _| *v += 1);
    assert!(
        fast_checks() > before,
        "fast path did not call fast_path_check"
    );
    let before = fast_checks();
    assert_eq!(m.try_read(&mut top(), |v, _| *v), Some(1));
    assert!(
        fast_checks() > before,
        "fast path did not call fast_path_check"
    );
    let before = fast_checks();
    assert!(m.try_write(&mut top(), |v, _| *v += 1).is_some());
    assert!(
        fast_checks() > before,
        "fast path did not call fast_path_check"
    );
    let before = fast_checks();
    m.read_or_write(
        &mut top(),
        &w.me(0),
        &mut (),
        |v, _, _| Err(*v),
        |v, _, _, _| *v += 1,
    );
    assert!(
        fast_checks() > before,
        "fast path did not call fast_path_check"
    );
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
#[derive(Clone, Copy)]
enum Does {
    Read,
    Write,
    Upgrade,
}
fn does<const SHIPS: bool>(
    w: &World<SHIPS>,
    m: &RwMutex<u32, LayoutL, Loom<SHIPS>>,
    i: usize,
    what: Does,
) -> u32 {
    match what {
        Does::Read => {
            let _ = m.read(&mut top(), &w.me(i), |v, _| *v);
            0
        }
        Does::Write => {
            m.write(&mut top(), &w.me(i), |v, _| *v += 1);
            1
        }
        Does::Upgrade => {
            m.read_or_write(
                &mut top(),
                &w.me(i),
                &mut (),
                |v, _, _| Err(*v),
                |v, _, _, how| {
                    if let Upgrade::Kept(seen) = how {
                        assert_eq!(*v, seen, "Kept saw a stale value");
                    }
                    *v += 1;
                },
            );
            1
        }
    }
}
/// Three threads mixing read, write, and upgrade, optionally trying before queueing.
fn rw_mutex_mix<const SHIPS: bool>(tries: u32, all: [Does; 3]) {
    let w = World::<SHIPS>::new();
    set_tries(tries);
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<SHIPS>>::new(0));
    let [a, b, c] = all;
    let x = go!([w, m] does(&w, &m, 0, a));
    let y = go!([w, m] does(&w, &m, 1, b));
    let sum = does(&w, &m, 2, c) + join(x) + join(y);
    assert_eq!(m.read(&mut top(), &w.me(0), |v, _| *v), sum);
    assert_eq!(m.word_at_rest(), 0, "the word at the end");
}
