//! The reviewer's second set.
use super::{platform::*, scenarios, threads::*};
use crate::{mistake::did, *};
use std::{pin::pin, sync::{Arc, atomic::{AtomicU32 as Plain, Ordering::*}}};
scenarios! {
    object_enrols_at_a_ready_fifo_gate = object_enrols_at_a_ready_fifo_gate(), None;
    object_enrols_as_a_fifo_gate_becomes_ready = object_enrols_as_a_fifo_gate_becomes_ready(), None;
    object_enrols_behind_a_dead_head = object_enrols_behind_a_dead_head(), Some(4);
    thread_joins_behind_a_dead_head = thread_joins_behind_a_dead_head(), Some(4);
    one_watch_twice = one_watch_twice(), None;
    old_result_of_a_watch_that_never_joined = old_result_of_a_watch_that_never_joined(), None;
    timers_moved_by_hand = timers_moved_by_hand(), None;
    timers_in_any_order = timers_in_any_order(), None;
    timers_set_and_cancelled = timers_set_and_cancelled(), None;
    earlier_timer_while_ticking = earlier_timer_while_ticking(), None;
    take_lets_somebody_go_try_now = take_lets_somebody_go(0), None;
    take_lets_somebody_go_wait = take_lets_somebody_go(1), None;
    take_lets_somebody_go_any = take_lets_somebody_go(2), None;
    head_object_withdrawn = head_object_withdrawn(), Some(4);
    head_any_leaves = head_any_leaves(), Some(3);
}
struct Wants<const ONE: bool> { node: Node<Tokens<true>, ObjectL, Loom<ONE>>, got: Arc<Plain> }
impl<const ONE: bool> Observer<Tokens<true>> for Wants<ONE> { type Ref = Ref<Self>; fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) { this.got.fetch_add(got, SeqCst); } }
fn wants<const ONE: bool>() -> (Ref<Wants<ONE>>, Arc<Plain>) { let got = Arc::new(Plain::new(0)); (Ref::new(Wants { node: Node::new(), got: got.clone() }), got) }
/// "If the gate is ready for it already, it is granted at once."
fn object_enrols_at_a_ready_fifo_gate<const ONE: bool>() {
    let (g, (o, got)) = (gate(Tokens::<true>(1)), wants::<ONE>());
    g.enrol(&mut top(), &o, |o: &Wants<ONE>| &o.node, 1);
    let mut out = std::string::String::new();
    let waits = g.check(&mut top(), &o.node, &mut out);
    drain();
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(n, 1, "O6: a ready gate was missed, and the idle check says {waits:?}: {out}");
}
fn object_enrols_as_a_fifo_gate_becomes_ready<const ONE: bool>() {
    let (g, (o, got)) = (gate(Tokens::<true>(0)), wants::<ONE>());
    let t = go!([g] add(&g));
    g.enrol(&mut top(), &o, |o: &Wants<ONE>| &o.node, 1);
    join(t);
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(n, 1, "O6: a ready gate was missed");
}
/// A thread at the head is killed, and an object joins behind it before it has left.
fn object_enrols_behind_a_dead_head<const ONE: bool>() {
    let (w, g, (o, got)) = (World::<ONE>::new(), gate(Tokens::<true>(1)), wants::<ONE>());
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    while !mistake::story().iter().any(|(_, d)| *d == "parks") { loom::thread::yield_now() }
    let k = go!([w] w.kill(0));
    g.enrol(&mut top(), &o, |o: &Wants<ONE>| &o.node, 1);
    assert!(!join(big));
    join(k);
    drain();
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(n, 1, "O6: forgotten behind a dead head");
}
fn thread_joins_behind_a_dead_head<const ONE: bool>() {
    let (w, g, never) = (World::<ONE>::new(), gate(Tokens::<true>(1)), gate(Event(None)));
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    while !mistake::story().iter().any(|(_, d)| *d == "parks") { loom::thread::yield_now() }
    let k = go!([w] w.kill(0));
    let me = w.me(1);
    let (x, y) = (pin!(Watch::new(&**g, &me, 1)), pin!(Watch::new(&**never, &me, ())));
    assert_eq!(wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], FOREVER).unwrap(), 0);
    assert!(!join(big));
    join(k);
}
/// Safe code may list one watch twice. The kernel may stop, but nothing may be raced over.
fn one_watch_twice<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let t = go!([g] add(&g));
    let me = w.me(0);
    let x = pin!(Watch::new(&**g, &me, 1));
    let _ = wait_any(&mut top(), &me, &[x.as_ref(), x.as_ref()], FOREVER);
    join(t);
}
/// `y` won the first time, and nobody fetched it. The second time `x` is there at once.
fn old_result_of_a_watch_that_never_joined<const ONE: bool>() {
    let (w, a, b) = (World::<ONE>::new(), gate(Tokens::<false>(0)), gate(Tokens::<false>(1)));
    let me = w.me(0);
    let (x, y) = (pin!(Watch::new(&**a, &me, 1)), pin!(Watch::new(&**b, &me, 1)));
    let set = [x.as_ref() as std::pin::Pin<&dyn Watched<_>>, y.as_ref()];
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 1);
    add(&a);
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 0);
    let got = (x.as_ref().got(), y.as_ref().got());
    assert_eq!(got, (Some(1), None), "an old result was dropped only at the wait after next");
}
struct Alarm<const ONE: bool> { node: Node<Clock, TimerL, Loom<ONE>>, fired: Arc<Plain> }
impl<const ONE: bool> Observer<Clock> for Alarm<ONE> { type Ref = Ref<Self>; fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, _: ()) { this.fired.fetch_add(1, SeqCst); } }
fn alarm<const ONE: bool>() -> (Ref<Alarm<ONE>>, Arc<Plain>) { let fired = Arc::new(Plain::new(0)); (Ref::new(Alarm { node: Node::new(), fired: fired.clone() }), fired) }
/// Clocks are gates, and safe code may requeue between gates that live for ever.
fn timers_moved_by_hand<const ONE: bool>() {
    let (w, never) = (World::<ONE>::new(), gate(Event(None)));
    let (a, _) = alarm::<ONE>();
    let t = go!([w, never] matches!(never.wait(&mut top(), &w.me(0), (), SOON), Err(Ended::TimedOut)));
    while !mistake::story().iter().any(|(_, d)| *d == "parks") { loom::thread::yield_now() }
    w.clock(1).enrol(&mut top(), &a, |a: &Alarm<ONE>| &a.node, Instant(100));
    // SAFETY: the world outlives the call. In the kernel `Platform::clock` gives these without `unsafe`.
    let (from, to): (&'static Timers<_>, &'static Timers<_>) = unsafe { (&*std::ptr::from_ref(w.clock(0)), &*std::ptr::from_ref(w.clock(1))) };
    let _ = from.pulse_and_requeue(to, &mut top(), 1, |_| Ok::<_, ()>(()), |d| Some(*d), |_| ());
    let next = to.tick(&mut top(), Instant(5));
    let late = mistake::story().iter().all(|(_, d)| *d != "the clock claims a thread");
    if late { to.tick(&mut top(), Instant(100)); }
    join(t);
    let _ = to.withdraw(&mut top(), &a.node);
    assert!(!late, "a timer due at 5 didn't fire at 5, and the next alarm is {next:?}");
}
fn timers_in_any_order<const ONE: bool>() {
    for order in [[5, 7, 9], [9, 7, 5], [7, 9, 5], [7, 5, 9], [5, 9, 7], [9, 5, 7], [5, 5, 7], [7, 5, 5], [5, 7, 5]] {
        let w = World::<ONE>::new();
        let all = order.map(|t| { let a = alarm::<ONE>(); w.clock(0).enrol(&mut top(), &a.0, |a: &Alarm<ONE>| &a.node, Instant(t)); (t, a) });
        for now in 1..10 {
            let next = w.clock(0).tick(&mut top(), Instant(now));
            drain();
            for (t, (_, fired)) in &all { assert_eq!(fired.load(SeqCst), (*t <= now) as u32, "{order:?} at {now}") }
            assert_eq!(next, order.iter().filter(|t| **t > now).min().map(|t| Instant(*t)), "{order:?} at {now}");
        }
    }
}
/// The one in the middle, the first and the last are cancelled in turn, and set again elsewhere.
fn timers_set_and_cancelled<const ONE: bool>() {
    for gone in 0..4 { for back in [1, 4, 6, 8, 20] {
        let w = World::<ONE>::new();
        let at = [3, 5, 5, 9];
        let all = at.map(|t| { let a = alarm::<ONE>(); w.clock(0).enrol(&mut top(), &a.0, |a: &Alarm<ONE>| &a.node, Instant(t)); a });
        assert!(w.clock(0).withdraw(&mut top(), &all[gone].0.node).is_none());
        w.clock(0).enrol(&mut top(), &all[gone].0, |a: &Alarm<ONE>| &a.node, Instant(back));
        let mut at = at; at[gone] = back;
        for now in 1..22 {
            w.clock(0).tick(&mut top(), Instant(now)); drain();
            for (t, (_, fired)) in at.iter().zip(&all) { assert_eq!(fired.load(SeqCst), (*t <= now) as u32) }
        }
    } }
}
/// A thread sets an earlier deadline as another CPU's tick looks for the next one.
fn earlier_timer_while_ticking<const ONE: bool>() {
    let (w, never) = (World::<ONE>::new(), gate(Event(None)));
    let (a, fired) = alarm::<ONE>();
    w.clock(0).enrol(&mut top(), &a, |a: &Alarm<ONE>| &a.node, Instant(9));
    let t = go!([w, never] never.wait(&mut top(), &w.me(0), (), SOON).is_err());
    w.tick();
    assert!(join(t));
    assert_eq!(fired.load(SeqCst), 0);
    w.clock(0).tick(&mut top(), Instant(9)); drain();
    assert_eq!(fired.load(SeqCst), 1);
}
/// What somebody takes without waiting lets a sleeper go: it empties the slot that a writer waits for.
fn take_lets_somebody_go<const ONE: bool>(how: u32) {
    let (w, g) = (World::<ONE>::new(), gate(Pass { full: true, flag: true }));
    let writer = go!([w, g] g.wait(&mut top(), &w.me(0), false, FOREVER).unwrap());
    let me = w.me(1);
    match how {
        0 => assert!(g.try_now(&mut top(), &true).is_some()),
        1 => g.wait(&mut top(), &me, true, FOREVER).unwrap(),
        _ => { let x = pin!(Watch::new(&**g, &me, true)); wait_any(&mut top(), &me, &[x.as_ref()], FOREVER).unwrap(); }
    }
    join(writer);
}
/// The head is an object that wants two. It is withdrawn, and the thread behind it goes.
fn head_object_withdrawn<const ONE: bool>() {
    let (w, g, (o, _)) = (World::<ONE>::new(), gate(Tokens::<true>(1)), wants::<ONE>());
    g.enrol(&mut top(), &o, |o: &Wants<ONE>| &o.node, 2);
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    assert!(g.withdraw(&mut top(), &o.node).is_none());
    join(t);
}
/// The head waits in two gates, and the other one wins.
fn head_any_leaves<const ONE: bool>() {
    let (w, g, h) = (World::<ONE>::new(), gate(Tokens::<true>(1)), gate(Event(None)));
    let big = go!([w, g, h] { let me = w.me(0); let (x, y) = (pin!(Watch::new(&**g, &me, 2)), pin!(Watch::new(&**h, &me, ()))); wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], FOREVER).unwrap() });
    let small = go!([w, g] g.wait(&mut top(), &w.me(1), 1, FOREVER).unwrap());
    h.with(&mut top(), |e, _| e.0 = Some(1));
    assert_eq!(join(big), 1);
    join(small);
    let _ = did("");
}
