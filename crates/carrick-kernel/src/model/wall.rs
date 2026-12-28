//! Loom scenarios for [`WallWaiters`]: a new wall-clock setting beside somebody going to sleep,
//! two settings arriving while one walk is in progress, a kill in the middle of a walk, and a
//! walk across more than one chunk of 32 sleepers.
use super::platform::{Loom, Ref, Seat, drain, top, whole};
use crate::time::WallWaiters;
use carrick_sync::{At, Current, Drain, Ended, Gate, Node, ObjectL, Observer, Until, Word};
use carrick_wire::WallVersion;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use loom::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::SeqCst},
};
use loom::thread;

scenarios! {
    a_setting_beside_going_to_sleep = setting_beside_sleep::<SHIPS>, Some(2), Some(2);
    two_settings_in_one_walk = two_settings::<SHIPS>, Some(2), Some(2);
    a_kill_in_the_middle_of_a_walk = kill_during_walk::<SHIPS>, Some(2), Some(2);
    out_of_order_versions_wake_in_order = out_of_order_versions::<SHIPS>, Some(2), Some(2);
    arming_beside_two_settings = arming_two_settings::<SHIPS>, Some(3), Some(3);
}

/// A sleeper computes its deadline with setting 0 and sleeps on `WallWaiters` while the waker
/// advances to setting 1. In every order, the sleeper wakes.
fn setting_beside_sleep<const SHIPS: bool>() {
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let version = Arc::new(AtomicU32::new(0));
    let (g, v) = (gate.clone(), version.clone());
    let waker = thread::spawn(move || {
        let mut at = top();
        v.store(1, SeqCst);
        WallWaiters::wake_older(
            &g,
            &mut at,
            || WallVersion(v.load(SeqCst)),
            |_| thread::yield_now(),
        );
    });
    let mut at = top();
    let seen = WallVersion(version.load(SeqCst));
    let word = Word::<Loom<SHIPS>>::new(Seat::new());
    // SAFETY: `word` belongs to this thread for the duration of the wait.
    let me = unsafe { Current::new(&word) };
    let woke = if seen == WallVersion(1) {
        Ok(())
    } else {
        gate.wait(&mut at, &me, seen, Until::default())
    };
    assert!(woke.is_ok(), "sleeper missed the new setting: {woke:?}");
    waker.join().unwrap();
}

/// Two sleepers (versions 0 and 1) while a single waker walks for setting 1 and setting 2 arrives
/// in the middle. Both older sleepers wake; a third sleeper that already has version 2 stays
/// untouched.
fn two_settings<const SHIPS: bool>() {
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let version = Arc::new(AtomicU32::new(0));
    let (g1, v1) = (gate.clone(), version.clone());
    let s1 = thread::spawn(move || {
        let mut at = top();
        let word = Word::<Loom<SHIPS>>::new(Seat::new());
        // SAFETY: `word` belongs to this thread.
        let me = unsafe { Current::new(&word) };
        let woke = g1.wait(&mut at, &me, WallVersion(0), Until::default());
        assert!(woke.is_ok(), "sleeper 0 missed wake: {woke:?}");
        assert!(v1.load(SeqCst) >= 1);
    });
    let (g2, v2) = (gate.clone(), version.clone());
    let s2 = thread::spawn(move || {
        let mut at = top();
        let word = Word::<Loom<SHIPS>>::new(Seat::new());
        // SAFETY: `word` belongs to this thread.
        let me = unsafe { Current::new(&word) };
        let woke = g2.wait(&mut at, &me, WallVersion(1), Until::default());
        assert!(woke.is_ok(), "sleeper 1 missed wake: {woke:?}");
        assert_eq!(v2.load(SeqCst), 2);
    });
    let mut at = top();
    version.store(1, SeqCst);
    WallWaiters::wake_older(
        &gate,
        &mut at,
        || WallVersion(version.load(SeqCst)),
        |_| thread::yield_now(),
    );
    version.store(2, SeqCst);
    WallWaiters::wake_older(
        &gate,
        &mut at,
        || WallVersion(version.load(SeqCst)),
        |_| thread::yield_now(),
    );
    s1.join().unwrap();
    s2.join().unwrap();
    assert!(
        gate.try_now(&mut at, &WallVersion(2)).is_none(),
        "newest version must not be woken"
    );
}

/// A kill arrives concurrently with a wall-clock walk. The sleeper ends cleanly either by wake or
/// by kill, with no lost wake and no stuck waiter.
fn kill_during_walk<const SHIPS: bool>() {
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let version = Arc::new(AtomicU32::new(0));
    let word = Arc::new(Word::<Loom<SHIPS>>::new(Seat::new()));
    let (g, v) = (gate.clone(), version.clone());
    let waker = thread::spawn(move || {
        let mut at = top();
        v.store(1, SeqCst);
        WallWaiters::wake_older(
            &g,
            &mut at,
            || WallVersion(v.load(SeqCst)),
            |_| thread::yield_now(),
        );
    });
    let w_kill = word.clone();
    let killer = thread::spawn(move || {
        let mut at = top();
        w_kill.kill(&mut at);
    });
    let mut at = top();
    // SAFETY: `word` is waited on only by this thread.
    let me = unsafe { Current::new(&word) };
    let woke = gate.wait(&mut at, &me, WallVersion(0), Until::default());
    assert!(
        matches!(woke, Ok(()) | Err(Ended::Killed(_))),
        "unexpected wait result: {woke:?}"
    );
    waker.join().unwrap();
    killer.join().unwrap();
}

/// Newer sleepers enroll before older ones while `latest` is still 0. Keeping the queue sorted
/// by `WallVersion` ensures `wake_older` wakes only older sleepers and never overlooks a late
/// older sleeper sitting behind a newer one.
fn out_of_order_versions<const SHIPS: bool>() {
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let version = Arc::new(AtomicU32::new(0));
    let (g2, v2) = (gate.clone(), version.clone());
    let (g1, v1) = (gate.clone(), version.clone());
    let g0 = gate.clone();
    let t2 = thread::spawn(move || {
        let mut at = top();
        let word = Word::<Loom<SHIPS>>::new(Seat::new());
        // SAFETY: `word` belongs to this thread.
        let me = unsafe { Current::new(&word) };
        let woke = g2.wait(&mut at, &me, WallVersion(2), Until::default());
        assert!(woke.is_ok(), "version 2 sleeper missed wake: {woke:?}");
        assert_eq!(v2.load(SeqCst), 3, "version 2 sleeper woke early");
    });
    let t1 = thread::spawn(move || {
        let mut at = top();
        let word = Word::<Loom<SHIPS>>::new(Seat::new());
        // SAFETY: `word` belongs to this thread.
        let me = unsafe { Current::new(&word) };
        let woke = g1.wait(&mut at, &me, WallVersion(1), Until::default());
        assert!(woke.is_ok(), "version 1 sleeper missed wake: {woke:?}");
        assert!(v1.load(SeqCst) >= 2, "version 1 sleeper woke early");
    });
    let t0 = thread::spawn(move || {
        let mut at = top();
        let word = Word::<Loom<SHIPS>>::new(Seat::new());
        // SAFETY: `word` belongs to this thread.
        let me = unsafe { Current::new(&word) };
        let woke = g0.wait(&mut at, &me, WallVersion(0), Until::default());
        assert!(woke.is_ok(), "version 0 sleeper missed wake: {woke:?}");
    });
    let mut at = top();
    version.store(1, SeqCst);
    WallWaiters::wake_older(
        &gate,
        &mut at,
        || WallVersion(version.load(SeqCst)),
        |_| thread::yield_now(),
    );
    t0.join().unwrap();
    version.store(2, SeqCst);
    WallWaiters::wake_older(
        &gate,
        &mut at,
        || WallVersion(version.load(SeqCst)),
        |_| thread::yield_now(),
    );
    t1.join().unwrap();
    version.store(3, SeqCst);
    WallWaiters::wake_older(
        &gate,
        &mut at,
        || WallVersion(version.load(SeqCst)),
        |_| thread::yield_now(),
    );
    t2.join().unwrap();
}

struct Counted {
    woken: Arc<AtomicUsize>,
    node: Node<WallWaiters, ObjectL, Loom<true>>,
}
impl Observer<WallWaiters> for Counted {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, _: ()) {
        this.woken.fetch_add(1, Relaxed);
    }
}

/// 40 older sleepers (> CHUNK = 32) and 2 newer sleepers: the walk pauses between chunks, wakes
/// all 40 older sleepers, and leaves the 2 newer sleepers asleep.
#[test]
fn a_walk_wakes_more_than_one_chunk() {
    loom::model(|| {
        whole(|| {
            let mut at = top();
            let gate = Gate::<WallWaiters, ObjectL, Loom<true>>::new(WallWaiters::new());
            let woken = Arc::new(AtomicUsize::new(0));
            let newer = Arc::new(AtomicUsize::new(0));
            let mut old_nodes = Vec::new();
            for _ in 0..40 {
                let c = Ref::new(Counted {
                    woken: woken.clone(),
                    node: Node::new(),
                });
                gate.enrol(&mut at, &c, |it: &Counted| &it.node, WallVersion(0));
                old_nodes.push(c);
            }
            let mut new_nodes = Vec::new();
            for _ in 0..2 {
                let c = Ref::new(Counted {
                    woken: newer.clone(),
                    node: Node::new(),
                });
                gate.enrol(&mut at, &c, |it: &Counted| &it.node, WallVersion(1));
                new_nodes.push(c);
            }
            let mut pauses = 0usize;
            WallWaiters::wake_older(
                &gate,
                &mut at,
                || WallVersion(1),
                |_| {
                    drain();
                    pauses += 1;
                },
            );
            drain();
            let got_woken = woken.load(Relaxed);
            let got_newer = newer.load(Relaxed);
            for c in old_nodes.iter().chain(&new_nodes) {
                let _ = gate.withdraw(&mut at, &c.node);
            }
            drain();
            assert_eq!(got_woken, 40, "all 40 sleepers wake");
            assert_eq!(got_newer, 0, "newer sleepers stay asleep");
            assert!(pauses >= 1, "walk paused between chunks of 32");
        });
    });
}

/// Two settings arrive while a thread arms itself via [`WallWaiters::arm_wait`]. Whenever the
/// gate refuses a stale version, `arm_wait` re-reads instead of queueing with an old version; in
/// every order, the thread either reads setting 2 or is woken after queueing.
fn arming_two_settings<const SHIPS: bool>() {
    struct Armed<const SHIPS: bool> {
        woken: Arc<AtomicUsize>,
        node: Node<WallWaiters, ObjectL, Loom<SHIPS>>,
    }
    impl<const SHIPS: bool> Observer<WallWaiters> for Armed<SHIPS> {
        type Ref = Ref<Self>;
        fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, (): ()) {
            this.woken.fetch_add(1, Relaxed);
        }
    }
    let gate = Arc::new(Gate::<WallWaiters, ObjectL, Loom<SHIPS>>::new(
        WallWaiters::new(),
    ));
    let version = Arc::new(AtomicU32::new(0));
    let (g, v) = (gate.clone(), version.clone());
    let waker = thread::spawn(move || {
        super::platform::cpu(|| {
            let mut at = top();
            for to in 1..=2 {
                v.store(to, SeqCst);
                WallWaiters::wake_older(
                    &g,
                    &mut at,
                    || WallVersion(v.load(SeqCst)),
                    |_| thread::yield_now(),
                );
            }
        });
    });
    let mut at = top();
    let woken = Arc::new(AtomicUsize::new(0));
    let c = Ref::new(Armed::<SHIPS> {
        woken: woken.clone(),
        node: Node::new(),
    });
    let seen = WallWaiters::arm_wait(
        &gate,
        &mut at,
        &c,
        |it: &Armed<SHIPS>| &it.node,
        || {
            let seen = version.load(SeqCst);
            Ok((WallVersion(seen), seen))
        },
    );
    waker.join().expect("waker");
    drain();
    let n = woken.load(Relaxed);
    let _ = gate.withdraw(&mut at, &c.node);
    drain();
    assert!(
        seen == 2 || n == 1,
        "missed a setting: seen {seen}, woken {n}"
    );
}
