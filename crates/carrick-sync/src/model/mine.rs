//! The reviewer's scenarios.
use super::{platform::*, scenarios, threads::*};
use crate::{mistake::did, *};
use loom::sync::atomic::AtomicU32;
use std::{pin::pin, sync::{Arc, atomic::{AtomicU32 as Plain, Ordering::*}}};

scenarios! {
    watch_used_again = watch_used_again(), None;
    watch_used_again_other_wins = watch_used_again_other_wins(), None;
    refused_alert_carries = refused_alert_carries(false), None;
    refused_any_alert_carries = refused_alert_carries(true), None;
    alert_that_wakes_carries = alert_that_wakes_carries(), None;
    kill_seen_by_alive_carries = kill_seen_by_alive_carries(), None;
    attention_alone_carries = attention_alone_carries(), None;
    first_in_line_is_served_first = first_in_line_is_served_first(), Some(3);
    readers_behind_a_writer = readers_behind_a_writer(), Some(3);
    object_lets_an_earlier_waiter_go = object_lets_an_earlier_waiter_go(), None;
    kill_comes_first = kill_comes_first(), None;
    requeues_cross = requeues_cross(), Some(3);
    again_at_another_gate = again_at_another_gate(), Some(4);
    again_then_freed = again_then_freed(), Some(4);
    object_and_killed_thread_in_line = object_and_killed_thread_in_line(), Some(3);
    withdrawn_twice = withdrawn_twice(), None;
    served_in_order = served_in_order(), Some(3);
    two_posts_and_a_grant = two_posts_and_a_grant(), Some(3);
    post_and_grant_under_outer = post_and_grant_under_outer(), Some(3);
    any_requeue_kill_timer = any_requeue_kill_timer(), Some(2);
    object_and_thread_two_grants_withdraw = object_and_thread_two_grants_withdraw(), Some(3);
    timer_moves_cpu = timer_moves_cpu(), Some(3);
    mutex_kill_meets_handover = mutex_kill_meets_handover(), Some(4);
}
const SIG: Alert = Alert::new(1);
const LISTEN: Until = Until { deadline: None, accept: Alerts::NONE.with(SIG) };

/// The caller only wants to know which one it was, and never fetches the result. Then it waits again.
fn watch_used_again<const ONE: bool>() {
    let (w, a) = (World::<ONE>::new(), gate(Tokens::<false>(1)));
    let me = w.me(0);
    let x = pin!(Watch::new(&**a, &me, 1));
    assert_eq!(wait_any(&mut top(), &me, &[x.as_ref()], SOON).unwrap(), 0);
    w.tick();
    // Nothing is there now, and the time is over.
    let r = wait_any(&mut top(), &me, &[x.as_ref()], SOON);
    assert!(matches!(r, Err(Ended::TimedOut)), "{r:?}");
}
fn watch_used_again_other_wins<const ONE: bool>() {
    let (w, a, b) = (World::<ONE>::new(), gate(Tokens::<false>(1)), gate(Tokens::<false>(0)));
    let me = w.me(0);
    let (x, y) = (pin!(Watch::new(&**a, &me, 1)), pin!(Watch::new(&**b, &me, 1)));
    let set = [x.as_ref() as std::pin::Pin<&dyn Watched<_>>, y.as_ref()];
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 0);
    add(&b);
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 1);
}
/// I13, as the README says it: whoever sees an alert sees what its poster did before.
fn refused_alert_carries<const ONE: bool>(any: bool) {
    let (w, g) = (World::<ONE>::new(), gate(Event(None)));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, news] {
        let me = w.me(0);
        let r = if any {
            let x = pin!(Watch::new(&**g, &me, ()));
            wait_any(&mut top(), &me, &[x.as_ref()], LISTEN).map(|_| ())
        } else {
            g.wait(&mut top(), &me, (), LISTEN).map(|_| ())
        };
        let Err(Ended::Attention(a)) = r else { panic!() };
        assert!(a.alerts().has(SIG));
        assert_eq!(news.load(Relaxed), 1, "I13: the alert came without its news");
    });
    news.store(1, Relaxed);
    w.word[0].post(&mut top(), SIG);
    join(t)
}
/// The same when it did sleep, for `disarm`.
fn alert_that_wakes_carries<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Event(None)));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, news] {
        let r = g.wait(&mut top(), &w.me(0), (), LISTEN);
        assert!(r.is_err());
        if did("arms") && !did("can't park, already claimed") && did("parks") {
            assert_eq!(news.load(Relaxed), 1, "I13: woken by an alert without its news");
        }
        if did("can't park, already claimed") {
            assert_eq!(news.load(Relaxed), 1, "I13: claimed while arming, without its news");
        }
    });
    news.store(1, Relaxed);
    w.word[0].post(&mut top(), SIG);
    join(t)
}
fn kill_seen_by_alive_carries<const ONE: bool>() {
    let w = World::<ONE>::new();
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, news] {
        if w.word[0].alive().is_err() {
            assert_eq!(news.load(Relaxed), 1, "I13: the kill came without its news");
        }
    });
    news.store(1, Relaxed);
    w.kill(0);
    join(t)
}
/// Two CPUs move waiters in opposite directions.
fn requeues_cross<const ONE: bool>() {
    let (a, b) = (gate::<_, ONE>(Bucket::default()), gate::<_, ONE>(Bucket::default()));
    let t = go!([a, b] { requeue(&a, 1, &b, 2, 1); });
    requeue(&b, 2, &a, 1, 1);
    join(t);
}

struct Hop<const ONE: bool> { node: Node<Event, ObjectL, Loom<ONE>>, got: Arc<Plain>, calls: Arc<Plain> }
impl<const ONE: bool> Observer<Event> for Hop<ONE> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) {
        no_lock_is_held("`granted` runs");
        this.got.fetch_add(got, SeqCst);
        this.calls.fetch_add(1, SeqCst);
    }
}
fn hop<const ONE: bool>() -> (Ref<Hop<ONE>>, Arc<Plain>, Arc<Plain>) {
    let (got, calls) = (Arc::new(Plain::new(0)), Arc::new(Plain::new(0)));
    (Ref::new(Hop { node: Node::new(), got: got.clone(), calls: calls.clone() }), got, calls)
}
/// Its errand is on one CPU's list. It is withdrawn, joins another gate, and a third CPU grants it there.
fn again_at_another_gate<const ONE: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (h, got, calls) = hop::<ONE>();
    a.enrol(&mut top(), &h, |h: &Hop<ONE>| &h.node, ());
    let t = go!([a] a.with(&mut top(), |e, _| e.0 = Some(1)));
    let u = go!([b] b.with(&mut top(), |e, _| e.0 = Some(2)));
    let back = a.withdraw(&mut top(), &h.node);
    let early = calls.load(SeqCst);
    let _ = early;
    b.enrol_or_not(&h, &a, back);
    join(t);
    join(u);
    let _ = b.withdraw(&mut top(), &h.node);
    let (n, c) = (got.load(SeqCst), calls.load(SeqCst));
    match back {
        Some(1) => assert_eq!((n, c), (2, 1), "O1: the second gate's result"),
        None => assert!(matches!((n, c), (2, 1) | (3, 2)), "O1: {n} in {c}"),
        _ => panic!(),
    }
}
trait EnrolOrNot<const ONE: bool> { fn enrol_or_not(&self, h: &Ref<Hop<ONE>>, a: &G<Event, ONE>, back: Option<u32>); }
impl<const ONE: bool> EnrolOrNot<ONE> for G<Event, ONE> {
    fn enrol_or_not(&self, h: &Ref<Hop<ONE>>, a: &G<Event, ONE>, _: Option<u32>) {
        // After a withdraw the node waits for nothing, whatever it returned.
        let _ = a;
        self.enrol(&mut top(), h, |h: &Hop<ONE>| &h.node, ());
    }
}
/// As above, but nobody else keeps the object: the errand on the first CPU's list frees it, perhaps
/// while the third CPU is still granting.
fn again_then_freed<const ONE: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (h, _, calls) = hop::<ONE>();
    a.enrol(&mut top(), &h, |h: &Hop<ONE>| &h.node, ());
    let t = go!([a] a.with(&mut top(), |e, _| e.0 = Some(1)));
    let back = a.withdraw(&mut top(), &h.node);
    b.enrol(&mut top(), &h, |h: &Hop<ONE>| &h.node, ());
    drop(h);
    drain();
    let u = go!([b] b.with(&mut top(), |e, _| e.0 = Some(2)));
    join(t);
    join(u);
    // The late call for the first gate is allowed only if nothing came back.
    let c = calls.load(SeqCst);
    assert!(if back.is_some() { c == 1 } else { c == 1 || c == 2 }, "{c}");
}
struct Wants<const ONE: bool> { node: Node<Tokens<true>, ObjectL, Loom<ONE>>, got: Arc<Plain> }
impl<const ONE: bool> Observer<Tokens<true>> for Wants<ONE> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) { this.got.fetch_add(got, SeqCst); }
}
/// First in line: a thread that wants two and is killed. Behind it an object that wants one.
fn object_and_killed_thread_in_line<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<true>(0)));
    let got = Arc::new(Plain::new(0));
    let o = Ref::new(Wants::<ONE> { node: Node::new(), got: got.clone() });
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    let k = go!([w] w.kill(0));
    g.enrol(&mut top(), &o, |o: &Wants<ONE>| &o.node, 1);
    add(&g);
    assert!(!join(big));
    join(k);
    assert_eq!((got.load(SeqCst), left(&g)), (1, 0), "O6: the object behind was forgotten");
}
/// Three want a turn in a FIFO gate. Whoever queued first is served first.
fn served_in_order<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<true>(0)));
    let order = Arc::new(Plain::new(0));
    let first = go!([w, g, order] { g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap(); order.fetch_add(1, SeqCst) });
    while !mistake::story().iter().any(|(_, did)| *did == "parks") { loom::thread::yield_now() }
    let second = go!([w, g, order] { g.wait(&mut top(), &w.me(1), 1, FOREVER).unwrap(); order.fetch_add(1, SeqCst) });
    add(&g);
    assert_eq!(join(first), 0, "the second in line was served first");
    add(&g);
    join(second);
}
/// Two alerts, one accepted, and a token. The wait ends once.
fn two_posts_and_a_grant<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let other = Alert::new(2);
    let t = go!([w, g] match g.wait(&mut top(), &w.me(0), 1, LISTEN) {
        Ok(n) => n,
        Err(Ended::Attention(a)) => { assert!(a.alerts().has(SIG)); 0 }
        Err(e) => panic!("{e:?}"),
    });
    let p = go!([w] { w.word[0].post(&mut top(), other); w.word[0].post(&mut top(), SIG) });
    add(&g);
    let got = join(t);
    join(p);
    assert_eq!(got + left(&g), 1);
}
struct Nothing;
impl Law for Nothing { fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {} }
/// One CPU, under an outer lock, both grants and posts to the same sleeper, while another kills it.
fn post_and_grant_under_outer<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let outer = Arc::new(Locked::<Nothing, FamilyL, Loom<ONE>>::new(Nothing));
    let t = go!([w, g] match g.wait(&mut top(), &w.me(0), 1, LISTEN) { Ok(n) => n, Err(_) => 0 });
    let k = go!([w] w.kill(0));
    outer.with(&mut top(), |_, at| {
        w.word[0].post(at, SIG);
        g.with(at, |s, at| { s.0 += 1; w.word[0].post(at, SIG) });
    });
    let got = join(t);
    join(k);
    assert_eq!(got + left(&g), 1, "I4");
}
/// Everything that can end a wait, at once, for a thread in two queues that a third gate may adopt.
fn any_requeue_kill_timer<const ONE: bool>() {
    let w = World::<ONE>::new();
    let (f, g, h) = (gate(Bucket::default()), gate(Bucket::default()), gate(Tokens::<false>(0)));
    let t = go!([w, f, g, h] {
        let me = w.me(0);
        let (x, y) = (pin!(Watch::new(&**f, &me, 1)), pin!(Watch::new(&**h, &me, 1)));
        let r = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], SOON);
        drop(g);
        (r.is_ok() && x.as_ref().got().is_some(), y.as_ref().got().unwrap_or(0))
    });
    let c = go!([w] { w.tick(); w.kill(0) });
    requeue(&f, 1, &g, 2, 1);
    add(&h);
    let woken = wake(&g, 2, 1);
    let (x, y) = join(t);
    join(c);
    assert_eq!((woken, y + left(&h)), (x as u32, 1));
}
struct One<const ONE: bool> { node: Node<Tokens<false>, ObjectL, Loom<ONE>>, got: Arc<Plain> }
impl<const ONE: bool> Observer<Tokens<false>> for One<ONE> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) { this.got.fetch_add(got, SeqCst); }
}
/// A thread and an object on one gate, two grants, and the object is withdrawn meanwhile.
fn object_and_thread_two_grants_withdraw<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let got = Arc::new(Plain::new(0));
    let o = Ref::new(One::<ONE> { node: Node::new(), got: got.clone() });
    g.enrol(&mut top(), &o, |o: &One<ONE>| &o.node, 1);
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    let a = go!([g] g.with(&mut top(), |s, _| s.0 += 2));
    let back = g.withdraw(&mut top(), &o.node).unwrap_or(0);
    assert_eq!(join(t), 1, "the thread was overlooked");
    join(a);
    assert_eq!(1 + back + got.load(SeqCst) + left(&g), 2, "I4");
}
/// An object's timer is set on one CPU and cancelled on another that remembers the clock.
fn timer_moves_cpu<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        w.word[0].seat().moves_to.set(1);
        let a = g.wait(&mut top(), &w.me(0), 1, SOON).is_ok();
        w.word[0].seat().moves_to.set(0);
        let b = g.wait(&mut top(), &w.me(0), 1, SOON).is_ok();
        a as u32 + b as u32
    });
    let c = go!([w] { w.tick(); w.clock(1).tick(&mut top(), Instant(5)); });
    add(&g);
    let got = join(t);
    join(c);
    assert_eq!(got + left(&g), 1);
}
/// The lock is handed to a thread at the moment it is killed. Either way the next one gets it.
fn mutex_kill_meets_handover<const ONE: bool>() {
    let w = World::<ONE>::new();
    let m = Arc::new(Mutex::<u32, NameL, Loom<ONE>>::new(0));
    let bump = |w: &World<ONE>, m: &Mutex<u32, NameL, Loom<ONE>>, i| m.with(&mut top(), &w.me(i), FOREVER, |n, _| *n += 1).is_ok() as u32;
    let a = go!([w, m] bump(&w, &m, 0));
    let b = go!([w, m] bump(&w, &m, 1));
    w.kill(1);
    let c = bump(&w, &m, 2);
    let sum = join(a) + join(b) + c;
    let n = m.with(&mut top(), &w.me(2), FOREVER, |n, _| *n).unwrap();
    assert_eq!(n, sum);
    assert!(sum >= 2);
}

/// On the way back to user mode a thread takes its alerts without having waited.
fn attention_alone_carries<const ONE: bool>() {
    let w = World::<ONE>::new();
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, news] {
        if w.word[0].take_attention().has(SIG) {
            assert_eq!(news.load(Relaxed), 1, "I13: the alert came without its news");
        }
    });
    news.store(1, Relaxed);
    w.word[0].post(&mut top(), SIG);
    join(t)
}

/// Loom's number of a thread is the order in which they were started, from 0.
fn parked(n: usize) -> bool {
    let me = std::format!("ThreadId({n})");
    mistake::story().iter().any(|(who, did)| *did == "parks" && *who == me)
}
fn until_parked(n: usize) { while !parked(n) { loom::thread::yield_now() } }
/// I10 for those who queue: the first wants two, the second one. One token is for nobody.
fn first_in_line_is_served_first<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Tokens::<true>(0)));
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).unwrap());
    until_parked(1);
    let small = go!([w, g] g.wait(&mut top(), &w.me(1), 1, FOREVER).unwrap());
    until_parked(2);
    add(&g);
    assert_eq!(left(&g), 1, "I10: the second in line overtook the first");
    add(&g);
    assert_eq!(join(big), 2);
    add(&g);
    join(small);
}
/// Two readers inside. A writer queues, then a third reader. The first to leave lets nobody in, and then the
/// writer goes before the third.
fn readers_behind_a_writer<const ONE: bool>() {
    let (w, inside) = (World::<ONE>::new(), gate(Event(None)));
    let m = Arc::new(RwMutex::<u32, LayoutL, Loom<ONE>>::new(0));
    let first = go!([w, m, inside] m.read(&mut top(), &w.me(0), |_, at| inside.wait_prompt(at, &w.me(0), ())));
    until_parked(1);
    let writer = go!([w, m] m.write(&mut top(), &w.me(1), |v, _| *v += 1));
    until_parked(2);
    let third = go!([w, m] m.read(&mut top(), &w.me(2), |v, _| *v));
    inside.with(&mut top(), |e, _| e.0 = Some(1));
    join(first);
    join(writer);
    assert_eq!(join(third), 1, "a reader overtook a queued writer");
}
struct Put<const ONE: bool> { node: Node<Pass, ObjectL, Loom<ONE>> }
impl<const ONE: bool> Observer<Pass> for Put<ONE> { type Ref = Ref<Self>; fn granted(_: &Ref<Self>, _: &mut At<'_, Drain>, _: ()) {} }
/// `two_passes`, but the second one is an object. What it takes lets the thread before it go.
fn object_lets_an_earlier_waiter_go<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Pass { full: true, flag: false }));
    let writer = go!([w, g] g.wait(&mut top(), &w.me(0), false, FOREVER).unwrap());
    until_parked(1);
    let reader = Ref::new(Put::<ONE> { node: Node::new() });
    g.enrol(&mut top(), &reader, |p: &Put<ONE>| &p.node, true);
    g.with(&mut top(), |s, _| s.flag = true);
    join(writer);
}
/// Both are posted. The thread hears of the kill.
fn kill_comes_first<const ONE: bool>() {
    let (w, g) = (World::<ONE>::new(), gate(Event(None)));
    w.word[0].post(&mut top(), SIG);
    w.kill(0);
    let r = g.wait(&mut top(), &w.me(0), (), LISTEN);
    assert!(matches!(r, Err(Ended::Killed(_))), "{r:?}");
}

/// `Again` to `Withdrawn`: its errand is on another CPU's list through two withdraws. Then a third wait.
fn withdrawn_twice<const ONE: bool>() {
    let g = gate(Tokens::<false>(0));
    let got = Arc::new(Plain::new(0));
    let o = Ref::new(One::<ONE> { node: Node::new(), got: got.clone() });
    let enrol = || g.enrol(&mut top(), &o, |o: &One<ONE>| &o.node, 1);
    enrol();
    let t = go!([g] add(&g));
    let mut back = g.withdraw(&mut top(), &o.node).unwrap_or(0);
    enrol();
    back += g.withdraw(&mut top(), &o.node).unwrap_or(0);
    enrol();
    add(&g);
    join(t);
    drain();
    let _ = g.withdraw(&mut top(), &o.node).map(|n| back += n);
    assert_eq!(back + got.load(SeqCst) + left(&g), 2, "O1: a token was lost or made up");
}
