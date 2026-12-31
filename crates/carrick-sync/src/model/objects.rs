//! Objects that wait. The README has the invariants (O1 to O8) and the steps of a node.
use super::{
    platform::*,
    scenarios, stops,
    threads::{Event, FOREVER, Pass, Peeks, SOON, Tokens, add, left},
};
use crate::*;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    vec::Vec,
};

scenarios! {
    object_granted_once = granted_once(), None;
    object_withdrawn_while_granted = withdrawn_while_granted(), None;
    object_withdrawn_from_another_cpus_list = withdrawn_from_another_cpus_list(), None;
    object_withdrawn_and_dropped = withdrawn_and_dropped(), None;
    object_enrols_again_from_granted = enrols_again_from_granted(), None;
    object_kept_alive_while_enrolled = kept_alive_while_enrolled(), None;
    object_dropped_during_a_grant = dropped_during_a_grant(), None;
    object_enrols_as_it_becomes_ready = enrols_as_it_becomes_ready(), None;
    object_beside_a_thread = beside_a_thread(), None;
    object_first_in_line = first_in_line(), None;
    gate_dropped_after_the_grant = gate_dropped_after_the_grant(), None;
    object_moves_between_gates = moves_between_gates(), None;
    object_timer = timer(), None;
    object_timer_set_again_as_it_fires = timer_set_again(false), None;
    object_timer_set_again_as_its_counter_goes_on = timer_set_again(true), None;
    object_timer_moves_to_another_clock = timer_moves(), None;
    clock_says_what_is_next = clock_says_what_is_next(), None;
    clock_says_that_there_is_an_earlier_time = clock_says_that_there_is_an_earlier_time(), None;
    clock_never_goes_back = clock_never_goes_back(), None;
    a_rest_beside_one_that_leaves = a_rest_beside_one_that_leaves(), None;
    objects_in_a_row = in_a_row(), None;
    object_before_idle = before_idle(), None;
    object_on_three_cpus = on_three_cpus(), None;
    object_idle_check = idle_check(), None;
    object_checked_at_any_moment = checked_at_any_moment(), None;
    object_lets_an_earlier_waiter_go = object_lets_an_earlier_waiter_go(), None;
    again_at_another_gate = again_at_another_gate(), Some(4);
    again_then_freed = again_then_freed(), Some(4);
    object_and_killed_thread_in_line = object_and_killed_thread_in_line(), Some(3);
    withdrawn_twice = withdrawn_twice(), None;
    object_and_thread_two_grants_withdraw = object_and_thread_two_grants_withdraw(), Some(3);
    object_enrols_at_a_ready_fifo_gate = object_enrols_at_a_ready_fifo_gate(), None;
    object_enrols_as_a_fifo_gate_becomes_ready = object_enrols_as_a_fifo_gate_becomes_ready(), None;
    object_enrols_behind_a_dead_head = object_enrols_behind_a_dead_head(), Some(4);
    head_object_withdrawn = head_object_withdrawn(), Some(4);
    timers_moved_by_hand = timers_moved_by_hand(), None;
    timers_in_any_order = timers_in_any_order(), None;
    equal_timers_in_the_order_they_came = equal_timers_in_the_order_they_came(), None;
    timers_set_and_cancelled = timers_set_and_cancelled(), None;
    earlier_timer_while_ticking = earlier_timer_while_ticking(), None;
}
stops! {
    gate_dropped_with_an_object_enrolled = gate_dropped(),
        "O4: a gate went away while something waited for it";
    object_enrolled_twice = enrolled_twice(), "O2: a node was enrolled twice";
    object_withdrawn_from_the_wrong_gate = wrong_gate(),
        "O4: a node waits at another address than this gate's";
    gate_moved_with_a_node_in_it = gate_moved(false),
        "O4: a node waits at another address than this gate's";
    gate_moved_and_then_withdrawn_from = gate_moved(true),
        "O4: a node waits at another address than this gate's";
    gate_replaced_with_a_node_in_it = gate_replaced(true),
        "O4: a node isn't in this gate's queue";
    gate_replaced_and_checked = gate_replaced(false),
        "O4: a node isn't in this gate's queue";
    object_requeued = requeued(false), "an object can't be moved to another gate";
    object_requeued_reversed = requeued(true), "an object can't be moved to another gate";
}

type Bag = Tokens<false>;
/// Takes one token at a time, `turns` times, and says what became of them.
struct Taker<const SHIPS: bool> {
    bag: G<Bag, SHIPS>,
    node: Node<Bag, ObjectL, Loom<SHIPS>>,
    turns: AtomicU32,
    log: Arc<Log>,
}
#[derive(Default)]
struct Log {
    got: AtomicU32,
    calls: AtomicU32,
}
impl<const SHIPS: bool> Taker<SHIPS> {
    fn new(bag: &G<Bag, SHIPS>, turns: u32) -> (Ref<Self>, Arc<Log>) {
        let log = Arc::new(Log::default());
        let taker = Taker {
            bag: bag.clone(),
            node: Node::new(),
            turns: AtomicU32::new(turns),
            log: log.clone(),
        };
        (Ref::new(taker), log)
    }
    fn enrol<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>) {
        this.bag.enrol(at, this, |t: &Self| &t.node, 1)
    }
    fn withdraw(&self) -> Option<u32> {
        self.bag.withdraw(&mut top(), &self.node)
    }
}
impl<const SHIPS: bool> Observer<Bag> for Taker<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: u32) {
        no_lock_is_held("O5: `granted` runs");
        this.log.got.fetch_add(got, SeqCst);
        this.log.calls.fetch_add(1, SeqCst);
        if this.turns.fetch_sub(1, SeqCst) > 1 {
            Self::enrol(this, at)
        }
    }
}
impl Log {
    fn got(&self) -> u32 {
        self.got.load(SeqCst)
    }
    fn calls(&self) -> u32 {
        self.calls.load(SeqCst)
    }
}

/// O1, O3: two changes on two CPUs, and an object that wants one.
fn granted_once<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    add(&bag);
    join(t);
    assert_eq!(
        (log.calls(), log.got(), left(&bag)),
        (1, 1, 1),
        "O1: not granted once"
    );
}
/// O1: a withdraw at any moment around the grant, and around the errand. One of them has the result.
fn withdrawn_while_granted<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    let back = taker.withdraw();
    join(t);
    assert!(
        log.calls() == 0 || back.is_none(),
        "O1: a result was handed over twice"
    );
    let all = back.unwrap_or(0) + log.got() + left(&bag);
    assert_eq!(all, 1, "O1: a token was lost or made up");
    assert_eq!(taker.withdraw(), None, "O1: a result came out of nothing");
}
/// O3: withdrawn while the errand is on another CPU's list, then enrolled and granted again before it
/// has run.
fn withdrawn_from_another_cpus_list<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    if let Some(back) = taker.withdraw() {
        assert_eq!(back, 1);
        Taker::enrol(&taker, &mut top());
        add(&bag);
        join(t);
        assert_eq!(
            (log.calls(), log.got(), left(&bag)),
            (1, 1, 0),
            "O1: the second grant"
        );
    } else {
        join(t);
        assert_eq!(log.got() + left(&bag), 1, "O1: a token was lost or made up");
    }
}
/// O2: after a withdraw, the caller lets go of the object. Its errand may still be on a list.
fn withdrawn_and_dropped<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    let back = taker.withdraw();
    drop(taker);
    drain();
    join(t);
    assert_eq!(back.unwrap_or(0) + log.got() + left(&bag), 1);
}
/// O1: it waits again from inside `granted`. The two calls may overlap.
fn enrols_again_from_granted<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 2);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    add(&bag);
    join(t);
    assert_eq!(
        (log.calls(), log.got(), left(&bag)),
        (2, 2, 0),
        "O1: a grant was lost"
    );
}
/// O2: nobody but the node holds the object.
fn kept_alive_while_enrolled<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 2);
    Taker::enrol(&taker, &mut top());
    drop(taker);
    drain();
    let t = go!([bag] add(&bag));
    add(&bag);
    join(t);
    assert_eq!(log.calls(), 2);
}
/// O2: the last other reference goes at any moment around the grant.
fn dropped_during_a_grant<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    drop(taker);
    drain();
    join(t);
    assert_eq!(log.calls(), 1);
}
/// O6: it enrols just as the token comes.
fn enrols_as_it_becomes_ready<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    let t = go!([bag] add(&bag));
    Taker::enrol(&taker, &mut top());
    join(t);
    assert_eq!(
        (log.calls(), left(&bag)),
        (1, 0),
        "O6: a ready gate was missed"
    );
}
/// O6: an object and a thread wait for one gate. Each gets one token.
fn beside_a_thread<const SHIPS: bool>() {
    let (w, bag) = (World::<SHIPS>::new(), gate(Tokens(0)));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let sleeper = go!([w, bag] bag.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    let t = go!([bag] add(&bag));
    add(&bag);
    assert_eq!(join(sleeper), 1);
    join(t);
    assert_eq!((log.calls(), left(&bag)), (1, 0));
}

/// Wants two at once, in a FIFO gate.
struct Big<const SHIPS: bool> {
    node: Node<Tokens<true>, ObjectL, Loom<SHIPS>>,
    log: Arc<Log>,
}
impl<const SHIPS: bool> Observer<Tokens<true>> for Big<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) {
        this.log.got.fetch_add(got, SeqCst);
    }
}
/// O6: the object is first in line, and gives up. The thread behind it goes.
fn first_in_line<const SHIPS: bool>() {
    let (w, bag) = (World::<SHIPS>::new(), gate(Tokens::<true>(0)));
    let log = Arc::new(Log::default());
    let big = Ref::new(Big::<SHIPS> {
        node: Node::new(),
        log: log.clone(),
    });
    bag.enrol(&mut top(), &big, |b: &Big<SHIPS>| &b.node, 2);
    let small = go!([w, bag] bag.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    let t = go!([bag] add(&bag));
    let back = bag.withdraw(&mut top(), &big.node);
    assert_eq!(back, None, "it was one short");
    assert_eq!(join(small), 1);
    join(t);
    assert_eq!((log.got(), left(&bag)), (0, 0));
}

/// Waits for up to two events in turn, with one node. It doesn't keep their gates.
struct Loner<const SHIPS: bool> {
    node: Node<Event, ObjectL, Loom<SHIPS>>,
    next: Option<G<Event, SHIPS>>,
    log: Arc<Log>,
}
impl<const SHIPS: bool> Loner<SHIPS> {
    fn new(next: Option<G<Event, SHIPS>>) -> (Ref<Self>, Arc<Log>) {
        let log = Arc::new(Log::default());
        (
            Ref::new(Loner {
                node: Node::new(),
                next,
                log: log.clone(),
            }),
            log,
        )
    }
}
impl<const SHIPS: bool> Observer<Event> for Loner<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: u32) {
        this.log.got.fetch_add(got, SeqCst);
        if this.log.calls.fetch_add(1, SeqCst) == 0
            && let Some(next) = &this.next
        {
            next.enrol(at, this, |l: &Self| &l.node, ())
        }
    }
}
fn open<const SHIPS: bool>(g: &G<Event, SHIPS>, n: u32) {
    g.with(&mut top(), |e, _| e.0 = Some(n))
}
/// O4: after the withdraw nobody waits for the gate, so it goes. The errand is still on a list.
fn gate_dropped_after_the_grant<const SHIPS: bool>() {
    let g = gate(Event(None));
    let (loner, log) = Loner::<SHIPS>::new(None);
    g.enrol(&mut top(), &loner, |l: &Loner<SHIPS>| &l.node, ());
    let granter = g.clone();
    let t = loom::thread::spawn(move || {
        cpu(|| {
            open(&granter, 1);
            drop(granter)
        })
    });
    let back = g.withdraw(&mut top(), &loner.node);
    drop(g);
    join(t);
    assert!(back.is_none() || log.calls() == 0);
}
/// One node, two gates, one after the other.
fn moves_between_gates<const SHIPS: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (loner, log) = Loner::<SHIPS>::new(Some(b.clone()));
    a.enrol(&mut top(), &loner, |l: &Loner<SHIPS>| &l.node, ());
    let t = go!([a] open(&a, 1));
    open(&b, 2);
    join(t);
    assert_eq!((log.calls(), log.got()), (2, 3));
}

/// A timer that isn't a wait. It keeps its owner until it fires, or is cancelled.
struct Alarm<const SHIPS: bool> {
    node: Node<Clock, TimerL, Loom<SHIPS>>,
    log: Arc<Log>,
}
impl<const SHIPS: bool> Timed for Alarm<SHIPS> {
    type P = Loom<SHIPS>;
    type Ref = Ref<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, _: &mut At<'_, Drain>, _: Ticks) {
        this.log.calls.fetch_add(1, SeqCst);
    }
}
/// O1: cancelled as it fires, then set again for later.
fn timer<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let log = Arc::new(Log::default());
    let alarm = Ref::new(Alarm::<SHIPS> {
        node: Node::new(),
        log: log.clone(),
    });
    let set = |t| {
        w.clock(0)
            .enrol_timer(&mut top(), &alarm, |a: &Alarm<SHIPS>| &a.node, Ticks(t))
    };
    set(5);
    let t = go!([w] w.tick());
    let cancelled = w.clock(0).withdraw(&mut top(), &alarm.node).is_some();
    set(9);
    join(t);
    let early = log.calls();
    assert!(
        early <= 1 && !(cancelled && early == 1),
        "O1: it fired, and was cancelled"
    );
    let _ = w.ticks(0, 9);
    drain();
    assert_eq!(log.calls(), early + 1, "O1: the second timer");
}

/// As a personality would write a timer: what it is set to is under a lock of its own.
struct Timer<const SHIPS: bool> {
    node: Node<Clock, TimerL, Loom<SHIPS>>,
    set: Locked<Setting, MembersL, Loom<SHIPS>>,
    /// The hardware's.
    now: AtomicU32,
    owed: Owed<Loom<SHIPS>>,
}
#[derive(Default)]
struct Setting {
    when: Option<u32>,
    fired: std::vec::Vec<u32>,
    /// Each time that is over was noted first.
    is_noted: bool,
}
impl Law for Setting {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<const SHIPS: bool> Timed for Timer<SHIPS> {
    type P = Loom<SHIPS>;
    type Ref = Ref<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        Some(&self.owed)
    }
    fn time_is_over(this: &Ref<Self>, at: &mut At<'_, Drain>, Ticks(now): Ticks) {
        this.set.with(at, |s, _| {
            let now = if wrong!(ATimerLooksForItself) {
                this.now.load(SeqCst).into()
            } else {
                now
            };
            let fires = s.when.is_some_and(|w| now >= u64::from(w)) || wrong!(TrustsALateCall);
            let Some(when) = s.when.take_if(|_| fires) else {
                return;
            };
            s.fired.push(when);
            // Whoever has this lock next sees that the time is over.
            let noted = this.owed.latest();
            s.is_noted &= noted.is_some_and(|noted| noted.0 >= when.into())
        })
    }
}
/// It is set to 9 just as it fires for 5. The call for 5 may come after that, though the withdraw
/// returned nothing.
fn timer_set_again<const SHIPS: bool>(counter_goes_on: bool) {
    let w = World::<SHIPS>::new();
    let timer = Ref::new(Timer::<SHIPS> {
        node: Node::new(),
        set: Locked::new(Setting {
            is_noted: true,
            ..Setting::default()
        }),
        now: AtomicU32::new(0),
        owed: Owed::new(),
    });
    timer.owed.is_wanted();
    let set = |when| {
        timer.set.with(&mut top(), |s, at| {
            let _ = w.clock(0).withdraw(at, &timer.node);
            s.when = Some(when);
            let when = Ticks(when as u64);
            w.clock(0)
                .enrol_timer(at, &timer, |t: &Timer<SHIPS>| &t.node, when)
        })
    };
    let time = |timer: &Timer<SHIPS>, w: &World<SHIPS>, now| {
        timer.now.store(now, SeqCst);
        let _ = w.ticks(0, now as u64);
        drain()
    };
    set(5);
    let t = go!([w, timer] time(&timer, &w, 5));
    set(9);
    if counter_goes_on {
        // The clock hasn't said so yet.
        timer.now.store(9, SeqCst)
    }
    join(t);
    let (early, is_noted) = timer
        .set
        .with(&mut top(), |s, _| (s.fired.clone(), s.is_noted));
    let fired_early = early.contains(&9) && !counter_goes_on;
    assert!(!fired_early, "it fired at 5 for 9");
    assert!(
        is_noted,
        "a timer says that its time is over, and nobody has noted it"
    );
    // By its counter it might, but it doesn't go by that.
    assert!(early.is_empty() || early == [5], "it fired at 5 for 9");
    time(&timer, &w, 9);
    let last = timer.set.with(&mut top(), |s, _| s.fired.pop());
    assert_eq!(last, Some(9));
}

/// One that rings, and is set again only when somebody has heard it, as an interval timer of Linux's.
struct Bell<const SHIPS: bool> {
    timer: crate::Timer<Loom<SHIPS>>,
    set: Locked<Setting, MembersL, Loom<SHIPS>>,
}
impl<const SHIPS: bool> Timed for Bell<SHIPS> {
    type P = Loom<SHIPS>;
    type Ref = Ref<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, at: &mut At<'_, Drain>, Ticks(now): Ticks) {
        this.set.with(at, |s, _| {
            if s.when.is_some_and(|w| now >= w.into()) {
                s.fired.extend(s.when.take())
            }
        })
    }
}
impl<const SHIPS: bool> Bell<SHIPS> {
    fn rings_at(this: &Ref<Self>, when: Option<u32>) {
        this.set.with(&mut top(), |s, at| {
            s.when = when;
            match when {
                Some(when) => crate::Timer::set(at, this, |b: &Self| &b.timer, Ticks(when.into())),
                None => this.timer.stop(at),
            }
        })
    }
    /// All that it has rung for, in that order.
    fn rang(&self) -> Vec<u32> {
        self.set.with(&mut top(), |s, _| s.fired.clone())
    }
}
/// It rings for 5 at the first CPU, whose call may be late. Meanwhile it is set to 6 on the second one, and that comes too. The late call
/// finds a new time then, and that one isn't its own. Whoever hears it sets it again, at the first CPU. Then it is stopped from the second.
fn timer_moves<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let bell = Ref::new(Bell::<SHIPS> {
        timer: crate::Timer::new(),
        set: Locked::new(Setting::default()),
    });
    // It has never been at a clock.
    Bell::rings_at(&bell, None);
    Bell::rings_at(&bell, Some(5));
    let second = go!([w, bell] {
        has_the_second_clock();
        Bell::rings_at(&bell, Some(6));
        let _ = w.ticks(1, 6);
        drain()
    });
    let _ = w.ticks(0, 5);
    drain();
    if !bell.rang().is_empty() {
        Bell::rings_at(&bell, Some(9))
    }
    join(second);
    let rang = bell.rang();
    assert!(
        [&[][..], &[5], &[6], &[5, 6]].contains(&&rang[..]),
        "it rang for a time that was gone: {rang:?}"
    );
    let last = go!([bell] {
        has_the_second_clock();
        Bell::rings_at(&bell, None)
    });
    join(last);
    let _ = w.ticks(0, 9);
    drain();
    assert_eq!(bell.rang(), rang, "it was stopped, and rang")
}

/// The alarm is set for the earliest deadline that is left, not for the oldest wait.
fn clock_says_what_is_next<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let _alarms = [9, 5].map(|t| {
        let alarm = Ref::new(Alarm::<SHIPS> {
            node: Node::new(),
            log: Arc::default(),
        });
        w.clock(0)
            .enrol_timer(&mut top(), &alarm, |a: &Alarm<SHIPS>| &a.node, Ticks(t));
        alarm
    });
    let next = [1, 5, 9].map(|now| w.ticks(0, now));
    assert_eq!(
        next,
        [
            NextTime::At(Ticks(5)),
            NextTime::At(Ticks(9)),
            NextTime::Nobody
        ]
    );
}
/// Whoever sets the alarm hears of each time that is still to come, and comes before all others there. He
/// hears of nothing else.
fn clock_says_that_there_is_an_earlier_time<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let _ = w.ticks(0, 2);
    let mut said = Vec::new();
    let _alarms = [7, 9, 5, 5, 6, 3, 2, 1].map(|t| {
        let alarm = alarm::<SHIPS>().0;
        let before = earlier_times();
        w.clock(0)
            .enrol_timer(&mut top(), &alarm, |a: &Alarm<SHIPS>| &a.node, Ticks(t));
        if earlier_times() > before {
            said.push(t)
        }
        alarm
    });
    // All of them go, before the clock does.
    let _ = w.ticks(0, 9);
    drain();
    assert_eq!(said, [7, 5, 3], "which times are earlier than all others");
}
fn earlier_times() -> usize {
    let story = carrick_model::story();
    let said = story.iter().filter(|(_, did)| *did == "an earlier time");
    said.count()
}
/// A clock never goes back: a timer set for a time already passed fires immediately.
fn clock_never_goes_back<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let log = Arc::new(Log::default());
    let alarm = Ref::new(Alarm::<SHIPS> {
        node: Node::new(),
        log: log.clone(),
    });
    let _ = w.ticks(0, 5);
    let _ = w.ticks(0, 3);
    w.clock(0)
        .enrol_timer(&mut top(), &alarm, |a: &Alarm<SHIPS>| &a.node, Ticks(4));
    drain();
    assert_eq!(log.calls(), 1, "the clock went backwards");
}

/// Two are due and go one by one. Another CPU takes the second one back meanwhile, and a third one comes between the two, due already. So the third
/// may go before the second, and nobody is forgotten.
fn a_rest_beside_one_that_leaves<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    fn node<const SHIPS: bool>(a: &Alarm<SHIPS>) -> &Node<Clock, TimerL, Loom<SHIPS>> {
        &a.node
    }
    let [(first, one), (second, two), (third, three)] = [(); 3].map(|()| alarm::<SHIPS>());
    for (alarm, when) in [(&first, 4), (&second, 5)] {
        w.clock(0).enrol_timer(&mut top(), alarm, node, Ticks(when))
    }
    let leaves = go!([w, second] w.clock(0).withdraw(&mut top(), &second.node).is_some());
    let next = w.clock(0).tick(&mut top(), Ticks(5));
    drain();
    assert_eq!(one.calls(), 1, "what is due first goes first");
    (w.clock(0)).enrol_timer(&mut top(), &third, node, Ticks(5));
    drain();
    assert_eq!(three.calls(), 1, "whoever is due goes as it comes");
    if next == NextTime::ARest {
        let last = w.ticks(0, 5);
        assert_eq!(last, NextTime::Nobody, "nobody is left")
    }
    drain();
    let took_it_back = join(leaves);
    drain();
    assert!(
        !took_it_back || two.calls() == 0,
        "O1: a result was handed over twice"
    );
    // Whoever is forgotten stands in the queue still, and the clock doesn't go away then (O4).
}

/// Passes on what it gets.
struct Link<const SHIPS: bool> {
    from: G<Bag, SHIPS>,
    to: G<Bag, SHIPS>,
    node: Node<Bag, ObjectL, Loom<SHIPS>>,
}
impl<const SHIPS: bool> Observer<Bag> for Link<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: u32) {
        this.to.with(at, |t, _| t.0 += got);
        this.from.enrol(at, this, |l: &Self| &l.node, 1);
    }
}
impl<const SHIPS: bool> Link<SHIPS> {
    fn new(from: &G<Bag, SHIPS>, to: &G<Bag, SHIPS>) -> Ref<Self> {
        let link = Ref::new(Link {
            from: from.clone(),
            to: to.clone(),
            node: Node::new(),
        });
        from.enrol(&mut top(), &link, |l: &Self| &l.node, 1);
        link
    }
    fn end(&self) {
        assert_eq!(self.from.withdraw(&mut top(), &self.node), None);
    }
}
/// O3: several errands on one list, and each waits again while the list runs.
fn in_a_row<const SHIPS: bool>() {
    let (a, b) = (gate(Tokens(0)), gate(Tokens(0)));
    let links = [Link::<SHIPS>::new(&a, &b), Link::new(&a, &b)];
    let t = go!([a] a.with(&mut top(), |t, _| t.0 += 2));
    a.with(&mut top(), |t, _| t.0 += 1);
    join(t);
    assert_eq!((left(&a), left(&b)), (0, 3), "O3: an errand was lost");
    links.iter().for_each(|l| l.end());
}
/// O7: a CPU's clock ticks while it is idle. That grants an object, whose errand grants another,
/// which wakes a thread. All of it is done before the CPU is idle again.
fn before_idle<const SHIPS: bool>() {
    let (w, a, b, c) = (
        World::<SHIPS>::new(),
        gate(Tokens(0)),
        gate(Tokens(0)),
        gate(Tokens(0)),
    );
    let links = [Link::<SHIPS>::new(&a, &b), Link::new(&b, &c)];
    let sleeper = go!([w, c] c.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    let idle = go!([a] {
        // The interrupt.
        add(&a);
        // Then it runs its list once, and sleeps. `cpu` would do so too, but only at the very end.
        drain();
        loom::thread::yield_now()
    });
    assert_eq!(join(sleeper), 1);
    join(idle);
    links.iter().for_each(|l| l.end());
}

/// Two CPUs grant it, while a third withdraws it and enrols it again. It waits twice by itself.
fn on_three_cpus<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 2);
    Taker::enrol(&taker, &mut top());
    let t = [0, 1].map(|_| go!([bag] add(&bag)));
    let first = taker.withdraw();
    if first.is_some() {
        Taker::enrol(&taker, &mut top())
    }
    let _ = t.map(join);
    let last = taker.withdraw();
    assert_eq!(last, None, "O1: everything was drained");
    let all = first.unwrap_or(0) + log.got() + left(&bag);
    assert_eq!(all, 2, "O1: a token was lost or made up");
    // It was free at the first withdraw, or else it waited to the end.
    assert_eq!(log.calls(), log.got());
}

/// O4: the object still waits for it. Nothing keeps a gate for an object, so the kernel stops.
fn gate_dropped<const SHIPS: bool>() {
    let g = gate(Event(None));
    let (loner, _) = Loner::<SHIPS>::new(None);
    g.enrol(&mut top(), &loner, |l: &Loner<SHIPS>| &l.node, ());
    drop(g)
}
/// O4: safe code can move a gate that it owns. The queue moves with it, so a grant still works (and
/// the queue check alone keeps `withdraw`/`check` memory-safe). As a rule, we still stop because
/// the node's saved address no longer matches.
fn gate_moved<const SHIPS: bool>(withdraw: bool) {
    let g = Grave::new(Gate::<Bag, ObjectL, Loom<SHIPS>>::new(Tokens(0)));
    let nodes = [(); 2].map(|_| Ref::new(Still::<SHIPS>(Node::new())));
    for n in &nodes {
        g.enrol(&mut top(), n, |s: &Still<SHIPS>| &s.0, 1)
    }
    let g = g.moved();
    g.with(&mut top(), |t, _| t.0 = 1);
    let mut out = std::string::String::new();
    let first = g.check(&mut top(), &nodes[0].0, &mut out);
    assert_eq!(first, Waits::Overlooked, "it has its token");
    if withdraw {
        let _ = g.withdraw(&mut top(), &nodes[1].0);
    } else {
        let _ = g.check(&mut top(), &nodes[1].0, &mut out);
    }
    // Reached only when a planted mistake skips the address check.
    g.with(&mut top(), |t, _| t.0 = 1);
    drain();
}
/// O4: safe code can replace or swap a gate at the same address. The node's saved address still
/// matches, so both `withdraw` and `check` must look for the node in this gate's own queue.
fn gate_replaced<const SHIPS: bool>(withdraw: bool) {
    let mut g = Gate::<Bag, ObjectL, Loom<SHIPS>>::new(Tokens(0));
    let nodes = [(); 3].map(|_| Ref::new(Still::<SHIPS>(Node::new())));
    for n in &nodes {
        g.enrol(&mut top(), n, |s: &Still<SHIPS>| &s.0, 1)
    }
    let other = Ref::new(Still::<SHIPS>(Node::new()));
    let replacement = Gate::new(Tokens(0));
    replacement.enrol(&mut top(), &other, |s: &Still<SHIPS>| &s.0, 1);
    let old = std::mem::replace(&mut g, replacement);
    let mut out = std::string::String::new();
    if withdraw {
        let _ = g.withdraw(&mut top(), &nodes[1].0);
    } else {
        let _ = g.check(&mut top(), &nodes[1].0, &mut out);
    }
    // Reached only when a planted mistake skips the queue check.
    g.with(&mut top(), |t, _| t.0 = 1);
    old.with(&mut top(), |t, _| t.0 = 3);
    drain();
}
/// It does nothing with what it gets.
struct Still<const SHIPS: bool>(Node<Bag, ObjectL, Loom<SHIPS>>);
impl<const SHIPS: bool> Observer<Bag> for Still<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(_: &Ref<Self>, _: &mut At<'_, Drain>, _: u32) {}
}
fn enrolled_twice<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, _) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    Taker::enrol(&taker, &mut top());
}
fn wrong_gate<const SHIPS: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (loner, _) = Loner::<SHIPS>::new(None);
    a.enrol(&mut top(), &loner, |l: &Loner<SHIPS>| &l.node, ());
    b.withdraw(&mut top(), &loner.node);
}
fn requeued<const SHIPS: bool>(reversed: bool) {
    let (a, b) = if reversed {
        let b = gate(Tokens(0));
        let a = gate(Tokens(0));
        (a, b)
    } else {
        (gate(Tokens(0)), gate(Tokens(0)))
    };
    let (_taker, _) = Taker::<SHIPS>::new(&a, 1);
    Taker::enrol(&_taker, &mut top());
    // SAFETY: both outlive the call.
    let (from, to): (&'static Gate<_, _, _>, &'static Gate<_, _, _>) =
        unsafe { (&*std::ptr::from_ref(&**a), &*std::ptr::from_ref(&**b)) };
    from.moves_some(to, &mut top(), 1, |n| Some(*n));
}

/// Waits for what its gate can't see.
struct Blind<const SHIPS: bool> {
    node: Node<Peeks, ObjectL, Loom<SHIPS>>,
}
impl<const SHIPS: bool> Observer<Peeks> for Blind<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(_: &Ref<Self>, _: &mut At<'_, Drain>, _: ()) {}
}
/// Asking is safe while another CPU grants it, though the answer may be old by then.
fn checked_at_any_moment<const SHIPS: bool>() {
    let bag = gate(Tokens(0));
    let (taker, log) = Taker::<SHIPS>::new(&bag, 1);
    Taker::enrol(&taker, &mut top());
    let t = go!([bag] add(&bag));
    let mut out = std::string::String::new();
    let waits = bag.check(&mut top(), &taker.node, &mut out);
    let said = match waits {
        Waits::Rightly => "tokens (1)",
        Waits::Overlooked => "nothing: it was granted, and it never ran",
        Waits::No => "",
    };
    assert_eq!(out, said);
    join(t);
    assert_eq!(log.calls(), 1);
}
/// O8, and what the idle check says of each stage.
fn idle_check<const SHIPS: bool>() {
    let flag = Arc::new(AtomicU32::new(0));
    let g = gate::<_, SHIPS>(Peeks(flag.clone()));
    let blind = Ref::new(Blind::<SHIPS> { node: Node::new() });
    let check = || {
        let mut out = std::string::String::new();
        let waits = g.check(&mut top(), &blind.node, &mut out);
        (waits, out, enrolled_here())
    };
    assert_eq!(check(), (Waits::No, "".into(), 0));
    g.enrol(&mut top(), &blind, |b: &Blind<SHIPS>| &b.node, "at it");
    assert_eq!(check(), (Waits::Rightly, "a peek (\"at it\")".into(), 1));
    flag.store(1, SeqCst);
    let text = "a peek (\"at it\"), which is there";
    assert_eq!(check(), (Waits::Overlooked, text.into(), 1));
    g.with(&mut top(), |_, _| ());
    let text = "nothing: it was granted, and it never ran";
    assert_eq!(check(), (Waits::Overlooked, text.into(), 0));
    assert!(g.withdraw(&mut top(), &blind.node).is_some());
    assert_eq!(check(), (Waits::No, "".into(), 0));
    drain();
    assert_eq!(check(), (Waits::No, "".into(), 0));
}

struct Put<const SHIPS: bool> {
    node: Node<Pass, ObjectL, Loom<SHIPS>>,
}
impl<const SHIPS: bool> Observer<Pass> for Put<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(_: &Ref<Self>, _: &mut At<'_, Drain>, _: ()) {}
}
/// `two_passes`, but the second waiter is an object. What it takes lets the thread before it go.
fn object_lets_an_earlier_waiter_go<const SHIPS: bool>() {
    let (w, g) = (
        World::<SHIPS>::new(),
        gate(Pass {
            full: true,
            flag: false,
        }),
    );
    let writer = go!([w, g] g.wait(&mut top(), &w.me(0), false, FOREVER).unwrap());
    while !carrick_model::story()
        .iter()
        .any(|(who, did)| *did == "parks" && *who == "ThreadId(1)")
    {
        loom::thread::yield_now()
    }
    let reader = Ref::new(Put::<SHIPS> { node: Node::new() });
    g.enrol(&mut top(), &reader, |p: &Put<SHIPS>| &p.node, true);
    g.with(&mut top(), |s, _| s.flag = true);
    join(writer);
}

struct Hop<const SHIPS: bool> {
    node: Node<Event, ObjectL, Loom<SHIPS>>,
    got: Arc<AtomicU32>,
    calls: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Event> for Hop<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) {
        no_lock_is_held("`granted` runs");
        this.got.fetch_add(got, SeqCst);
        this.calls.fetch_add(1, SeqCst);
    }
}
fn hop<const SHIPS: bool>() -> (Ref<Hop<SHIPS>>, Arc<AtomicU32>, Arc<AtomicU32>) {
    let (got, calls) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    (
        Ref::new(Hop {
            node: Node::new(),
            got: got.clone(),
            calls: calls.clone(),
        }),
        got,
        calls,
    )
}
/// Its errand is on one CPU's list. It is withdrawn, joins another gate, and a third CPU grants it
/// there.
fn again_at_another_gate<const SHIPS: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (h, got, calls) = hop::<SHIPS>();
    a.enrol(&mut top(), &h, |h: &Hop<SHIPS>| &h.node, ());
    let t = go!([a] a.with(&mut top(), |e, _| e.0 = Some(1)));
    let u = go!([b] b.with(&mut top(), |e, _| e.0 = Some(2)));
    let back = a.withdraw(&mut top(), &h.node);
    // After a withdraw the node waits for nothing, whatever it returned.
    b.enrol(&mut top(), &h, |h: &Hop<SHIPS>| &h.node, ());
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
/// As above, but nobody else keeps the object: the errand on the first CPU's list frees it,
/// perhaps while the third CPU is still granting.
fn again_then_freed<const SHIPS: bool>() {
    let (a, b) = (gate(Event(None)), gate(Event(None)));
    let (h, _, calls) = hop::<SHIPS>();
    a.enrol(&mut top(), &h, |h: &Hop<SHIPS>| &h.node, ());
    let t = go!([a] a.with(&mut top(), |e, _| e.0 = Some(1)));
    let back = a.withdraw(&mut top(), &h.node);
    b.enrol(&mut top(), &h, |h: &Hop<SHIPS>| &h.node, ());
    drop(h);
    drain();
    let u = go!([b] b.with(&mut top(), |e, _| e.0 = Some(2)));
    join(t);
    join(u);
    // The late call for the first gate is allowed only if nothing came back.
    let c = calls.load(SeqCst);
    assert!(
        if back.is_some() {
            c == 1
        } else {
            c == 1 || c == 2
        },
        "{c}"
    );
}
struct Wants<const SHIPS: bool> {
    node: Node<Tokens<true>, ObjectL, Loom<SHIPS>>,
    got: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Tokens<true>> for Wants<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) {
        this.got.fetch_add(got, SeqCst);
    }
}
/// First in line: a thread that wants two and is killed. Behind it an object that wants one.
fn object_and_killed_thread_in_line<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<true>(0)));
    let got = Arc::new(AtomicU32::new(0));
    let o = Ref::new(Wants::<SHIPS> {
        node: Node::new(),
        got: got.clone(),
    });
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    let k = go!([w] w.kill(0));
    g.enrol(&mut top(), &o, |o: &Wants<SHIPS>| &o.node, 1);
    add(&g);
    assert!(!join(big));
    join(k);
    assert_eq!(
        (got.load(SeqCst), left(&g)),
        (1, 0),
        "O6: the object behind was forgotten"
    );
}
struct One<const SHIPS: bool> {
    node: Node<Tokens<false>, ObjectL, Loom<SHIPS>>,
    got: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Tokens<false>> for One<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: u32) {
        this.got.fetch_add(got, SeqCst);
    }
}
/// `Again` to `Withdrawn`: its errand is on another CPU's list through two withdraws. Then a third
/// wait.
fn withdrawn_twice<const SHIPS: bool>() {
    let g = gate(Tokens::<false>(0));
    let got = Arc::new(AtomicU32::new(0));
    let o = Ref::new(One::<SHIPS> {
        node: Node::new(),
        got: got.clone(),
    });
    let enrol = || g.enrol(&mut top(), &o, |o: &One<SHIPS>| &o.node, 1);
    enrol();
    let t = go!([g] add(&g));
    let mut back = g.withdraw(&mut top(), &o.node).unwrap_or(0);
    enrol();
    back += g.withdraw(&mut top(), &o.node).unwrap_or(0);
    enrol();
    add(&g);
    join(t);
    drain();
    if let Some(n) = g.withdraw(&mut top(), &o.node) {
        back += n;
    }
    assert_eq!(
        back + got.load(SeqCst) + left(&g),
        2,
        "O1: a token was lost or made up"
    );
}
/// A thread and an object on one gate, two grants, and the object is withdrawn meanwhile.
fn object_and_thread_two_grants_withdraw<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let got = Arc::new(AtomicU32::new(0));
    let o = Ref::new(One::<SHIPS> {
        node: Node::new(),
        got: got.clone(),
    });
    g.enrol(&mut top(), &o, |o: &One<SHIPS>| &o.node, 1);
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    let a = go!([g] g.with(&mut top(), |s, _| s.0 += 2));
    let back = g.withdraw(&mut top(), &o.node).unwrap_or(0);
    assert_eq!(join(t), 1, "the thread was overlooked");
    join(a);
    assert_eq!(1 + back + got.load(SeqCst) + left(&g), 2, "I4");
}
fn wants<const SHIPS: bool>() -> (Ref<Wants<SHIPS>>, Arc<AtomicU32>) {
    let got = Arc::new(AtomicU32::new(0));
    (
        Ref::new(Wants {
            node: Node::new(),
            got: got.clone(),
        }),
        got,
    )
}
fn alarm<const SHIPS: bool>() -> (Ref<Alarm<SHIPS>>, Arc<Log>) {
    let log = Arc::new(Log::default());
    (
        Ref::new(Alarm {
            node: Node::new(),
            log: log.clone(),
        }),
        log,
    )
}
/// If a FIFO gate is ready for an object already, it is granted at once.
fn object_enrols_at_a_ready_fifo_gate<const SHIPS: bool>() {
    let (g, (o, got)) = (gate(Tokens::<true>(1)), wants::<SHIPS>());
    g.enrol(&mut top(), &o, |o: &Wants<SHIPS>| &o.node, 1);
    let mut out = std::string::String::new();
    let waits = g.check(&mut top(), &o.node, &mut out);
    drain();
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(
        n, 1,
        "O6: a ready gate was missed, and the idle check says {waits:?}: {out}"
    );
}
fn object_enrols_as_a_fifo_gate_becomes_ready<const SHIPS: bool>() {
    let (g, (o, got)) = (gate(Tokens::<true>(0)), wants::<SHIPS>());
    let t = go!([g] add(&g));
    g.enrol(&mut top(), &o, |o: &Wants<SHIPS>| &o.node, 1);
    join(t);
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(n, 1, "O6: a ready gate was missed");
}
/// A thread at the head is killed, and an object joins behind it before it has left.
fn object_enrols_behind_a_dead_head<const SHIPS: bool>() {
    let (w, g, (o, got)) = (
        World::<SHIPS>::new(),
        gate(Tokens::<true>(1)),
        wants::<SHIPS>(),
    );
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    while !carrick_model::story().iter().any(|(_, d)| *d == "parks") {
        loom::thread::yield_now()
    }
    let k = go!([w] w.kill(0));
    g.enrol(&mut top(), &o, |o: &Wants<SHIPS>| &o.node, 1);
    assert!(!join(big));
    join(k);
    drain();
    let n = got.load(SeqCst);
    let _ = g.withdraw(&mut top(), &o.node);
    assert_eq!(n, 1, "O6: forgotten behind a dead head");
}
/// The head is an object that wants two. It is withdrawn, and the thread behind it goes.
fn head_object_withdrawn<const SHIPS: bool>() {
    let (w, g, (o, _)) = (
        World::<SHIPS>::new(),
        gate(Tokens::<true>(1)),
        wants::<SHIPS>(),
    );
    g.enrol(&mut top(), &o, |o: &Wants<SHIPS>| &o.node, 2);
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    assert!(g.withdraw(&mut top(), &o.node).is_none());
    join(t);
}
/// Clocks are gates, and safe code may requeue between gates that live for ever.
fn timers_moved_by_hand<const SHIPS: bool>() {
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let (a, _) = alarm::<SHIPS>();
    let t = go!([w, never] {
        matches!(
            never.wait(&mut top(), &w.me(0), (), SOON),
            Err(Ended::TimedOut)
        )
    });
    while !carrick_model::story().iter().any(|(_, d)| *d == "parks") {
        loom::thread::yield_now()
    }
    w.clock(1)
        .enrol_timer(&mut top(), &a, |a: &Alarm<SHIPS>| &a.node, Ticks(100));
    // SAFETY: the world outlives the call. In the kernel `Platform::clock` gives these safely.
    let (from, to): (&'static Timers<_>, &'static Timers<_>) = unsafe {
        (
            &*std::ptr::from_ref(w.clock(0)),
            &*std::ptr::from_ref(w.clock(1)),
        )
    };
    from.moves_some(to, &mut top(), 1, |d| Some(*d));
    let next = w.ticks(1, 5);
    let late = carrick_model::story()
        .iter()
        .all(|(_, d)| *d != "the clock claims a thread");
    if late {
        let _ = w.ticks(1, 100);
    }
    join(t);
    let _ = to.withdraw(&mut top(), &a.node);
    assert!(
        !late,
        "a timer due at 5 didn't fire at 5, and the next alarm is {next:?}"
    );
}
fn timers_in_any_order<const SHIPS: bool>() {
    for order in [
        [5, 7, 9],
        [9, 7, 5],
        [7, 9, 5],
        [7, 5, 9],
        [5, 9, 7],
        [9, 5, 7],
        [5, 5, 7],
        [7, 5, 5],
        [5, 7, 5],
    ] {
        let w = World::<SHIPS>::new();
        let all = order.map(|t| {
            let a = alarm::<SHIPS>();
            w.clock(0)
                .enrol_timer(&mut top(), &a.0, |a: &Alarm<SHIPS>| &a.node, Ticks(t));
            (t, a)
        });
        for now in 1..10 {
            let next = w.ticks(0, now);
            drain();
            for (t, (_, log)) in &all {
                assert_eq!(log.calls(), (*t <= now) as u32, "{order:?} at {now}")
            }
            assert_eq!(
                next,
                (order.iter().filter(|t| **t > now).min())
                    .map_or(NextTime::Nobody, |t| NextTime::At(Ticks(*t))),
                "{order:?} at {now}"
            );
        }
    }
}
/// A timer that says which one it is when it fires.
struct Numbered<const SHIPS: bool> {
    node: Node<Clock, TimerL, Loom<SHIPS>>,
    number: usize,
    fired: Arc<Mutex<Vec<usize>>>,
}
impl<const SHIPS: bool> Timed for Numbered<SHIPS> {
    type P = Loom<SHIPS>;
    type Ref = Ref<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, _: &mut At<'_, Drain>, _: Ticks) {
        this.fired.lock().unwrap().push(this.number);
    }
}
/// Those with equal deadlines fire first come, first served, wherever the others stand.
fn equal_timers_in_the_order_they_came<const SHIPS: bool>() {
    for deadlines in [
        [5, 5, 5, 5],
        [3, 5, 5, 5],
        [5, 3, 5, 5],
        [5, 5, 3, 5],
        [5, 5, 5, 3],
        [9, 5, 5, 5],
        [5, 9, 5, 5],
        [5, 5, 9, 5],
        [5, 9, 5, 9],
        [9, 5, 9, 5],
    ] {
        let w = World::<SHIPS>::new();
        let fired = Arc::new(Mutex::new(Vec::new()));
        for (number, deadline) in deadlines.into_iter().enumerate() {
            let timer = Ref::new(Numbered::<SHIPS> {
                node: Node::new(),
                number,
                fired: fired.clone(),
            });
            w.clock(0).enrol_timer(
                &mut top(),
                &timer,
                |t: &Numbered<SHIPS>| &t.node,
                Ticks(deadline),
            );
        }
        // All of them are due, so the queue's order is the order in which they fire.
        let _ = w.ticks(0, 9);
        drain();
        let mut want: Vec<usize> = (0..deadlines.len()).collect();
        want.sort_by_key(|number| deadlines[*number]); // keeps the order of equal ones
        assert_eq!(*fired.lock().unwrap(), want, "{deadlines:?}");
    }
}
/// The one in the middle, the first and the last are cancelled in turn, and set again elsewhere.
fn timers_set_and_cancelled<const SHIPS: bool>() {
    for gone in 0..4 {
        for back in [1, 4, 6, 8, 20] {
            let w = World::<SHIPS>::new();
            let at = [3, 5, 5, 9];
            let all = at.map(|t| {
                let a = alarm::<SHIPS>();
                w.clock(0)
                    .enrol_timer(&mut top(), &a.0, |a: &Alarm<SHIPS>| &a.node, Ticks(t));
                a
            });
            assert!(w.clock(0).withdraw(&mut top(), &all[gone].0.node).is_none());
            w.clock(0).enrol_timer(
                &mut top(),
                &all[gone].0,
                |a: &Alarm<SHIPS>| &a.node,
                Ticks(back),
            );
            let mut at = at;
            at[gone] = back;
            for now in 1..22 {
                let _ = w.ticks(0, now);
                drain();
                for (t, (_, log)) in at.iter().zip(&all) {
                    assert_eq!(log.calls(), (*t <= now) as u32)
                }
            }
        }
    }
}
/// A thread sets an earlier deadline as another CPU's tick looks for the next one.
fn earlier_timer_while_ticking<const SHIPS: bool>() {
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let (a, log) = alarm::<SHIPS>();
    w.clock(0)
        .enrol_timer(&mut top(), &a, |a: &Alarm<SHIPS>| &a.node, Ticks(9));
    let t = go!([w, never] never.wait(&mut top(), &w.me(0), (), SOON).is_err());
    w.tick();
    assert!(join(t));
    assert_eq!(log.calls(), 0);
    let _ = w.ticks(0, 9);
    drain();
    assert_eq!(log.calls(), 1);
}
