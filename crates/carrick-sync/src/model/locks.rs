//! Spinlocks inside each other, and locks whose holder may sleep.
use super::{
    platform::*,
    scenarios,
    threads::{Event, FOREVER, SOON, Tokens, add},
};
use crate::{story, *};
use std::sync::Arc;

scenarios! {
    spinlock = spinlock(), None;
    threads_queue_after_the_outer_lock = threads_queue_after_the_outer_lock(), Some(5);
    mutex = mutex(0, 3), Some(3);
    mutex_tries_first = mutex(1, 3), Some(3);
    mutex_killed = mutex_killed(), Some(3);
    mutex_gives_up = mutex_gives_up(), Some(3);
    mutex_hears_a_signal = mutex_hears_a_signal(), Some(3);
    mutex_kill_meets_handover = mutex_kill_meets_handover(), Some(4);
    rw_mutex = rw_mutex(), Some(3);
    readers_share = readers_share(), None;
    readers_behind_a_writer = readers_behind_a_writer(), Some(2);
}

/// The lock itself.
fn spinlock<const ONE: bool>() {
    let l = Arc::new(SpinLock::<Loom<ONE>>::new());
    let data = Arc::new(Mem::new(0));
    let bump = |l: &SpinLock<Loom<ONE>>, d: &Mem<u32>| {
        // SAFETY: nothing else is held, and loom checks who uses `data`.
        unsafe { l.hold_with(|_| loom::thread::yield_now(), || d.with(|d| *d += 1)) }
    };
    let t = go!([l, data] bump(&l, &data));
    bump(&l, &data);
    join(t);
    bump(&l, &data);
    // SAFETY: as above.
    data.with(|d| assert_eq!(unsafe { *d }, 3));
}

struct Count(u32);
impl Law for Count {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A grant and a kill while another spinlock is held. The threads are queued once that opens, and
/// then they want it.
fn threads_queue_after_the_outer_lock<const ONE: bool>() {
    let (w, g, never) = (
        World::<ONE>::new(),
        gate(Tokens::<false>(0)),
        gate(Event(None)),
    );
    let outer = Arc::new(Locked::<Count, MembersL, Loom<ONE>>::new(Count(0)));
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

fn mutex<const ONE: bool>(tries: u32, threads: usize) {
    set_tries(tries);
    let w = World::<ONE>::new();
    let m = Arc::new(Mutex::<u32, NameL, Loom<ONE>>::new(0));
    let bump = |w: &World<ONE>, m: &Mutex<u32, NameL, Loom<ONE>>, i| {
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
fn mutex_killed<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let m = Arc::new(Mutex::<u32, NameL, Loom<ONE>>::new(0));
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
fn rw_mutex<const ONE: bool>() {
    let w = World::<ONE>::new();
    let m = Arc::new(RwMutex::<[u32; 2], LayoutL, Loom<ONE>>::new([0, 0]));
    let readers =
        [1, 2].map(|i| go!([w, m] m.read(&mut top(), &w.me(i), |v, _| assert_eq!(v[0], v[1]))));
    m.write(&mut top(), &w.me(0), |v, _| {
        v[0] += 1;
        v[1] += 1
    });
    let _ = readers.map(join);
    m.read(&mut top(), &w.me(0), |v, _| assert_eq!(*v, [1, 1]));
}
/// One reader waits, inside, for another that has to get in.
fn readers_share<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<(), LayoutL, Loom<ONE>>::new(()));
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
fn readers_behind_a_writer<const ONE: bool>() {
    set_tries(1);
    let (w, inside) = (World::<ONE>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<ONE>>::new(0));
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
            !story::did("retries"),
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
/// The lock is handed to a thread at the moment it is killed. Either way the next one gets it.
fn mutex_kill_meets_handover<const ONE: bool>() {
    let w = World::<ONE>::new();
    let m = Arc::new(Mutex::<u32, NameL, Loom<ONE>>::new(0));
    let bump = |w: &World<ONE>, m: &Mutex<u32, NameL, Loom<ONE>>, i| {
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
fn parked(n: usize) -> bool {
    let me = std::format!("ThreadId({n})");
    story::story()
        .iter()
        .any(|(who, did)| *did == "parks" && *who == me)
}
fn until_parked(n: usize) {
    while !parked(n) {
        loom::thread::yield_now()
    }
}

/// The holder sleeps for as long as the scenario likes. Whoever waits for the lock has a deadline.
fn mutex_gives_up<const ONE: bool>() {
    while_it_is_held::<ONE>(SOON, |w| w.tick(), |e| matches!(e, Ended::TimedOut))
}
/// Or it accepts a signal, and gets one.
fn mutex_hears_a_signal<const ONE: bool>() {
    const SIG: Alert = Alert::new(1);
    let until = Until { deadline: None, accept: Alerts::NONE.with(SIG) };
    while_it_is_held::<ONE>(until, |w| w.word[1].post(&mut top(), SIG), |e| matches!(e, Ended::Attention(_)))
}
fn while_it_is_held<const ONE: bool>(until: Until, end: fn(&World<ONE>), right: fn(Ended) -> bool) {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let m = Arc::new(Mutex::<u32, NameL, Loom<ONE>>::new(0));
    let holder = go!([w, g, m] {
        m.with(&mut top(), &w.me(0), FOREVER, |_, at| g.wait(at, &w.me(0), 1, FOREVER).unwrap()).unwrap()
    });
    until_parked(1);
    let waits = go!([w, m] m.with(&mut top(), &w.me(1), until, |_, _| ()));
    end(&w);
    assert!(right(join(waits).expect_err("it was held all the time")));
    add(&g);
    join(holder);
}
