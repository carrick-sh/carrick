//! Threads that wait. The first 25 come from the prototype (#4403).
use super::{platform::*, scenarios, stops};
use crate::*;
use carrick_model::did;
use loom::sync::atomic::AtomicU32;
use std::{
    convert::Infallible,
    pin::pin,
    sync::{
        Arc,
        atomic::{
            AtomicU32 as Plain,
            Ordering::{Relaxed, SeqCst},
        },
    },
};

scenarios! {
    timeout = timeout(), None;
    next_wait = next_wait(), Some(5);
    kill = kill(), Some(4);
    signal = signal(), Some(4);
    stop_continue = stop_then(false, false), Some(3);
    stop_kill = stop_then(true, false), Some(2);
    stop_race = stop_then(false, true), Some(2);
    wake_one = wake_one(), Some(5);
    wake_all = wake_all(), Some(3);
    futex = futex(FOREVER), None;
    futex_deadline = futex(SOON), Some(5);
    a_wake_that_is_over = a_wake_that_is_over(), Some(2);
    requeue_timed_out = requeue_timed_out(false), Some(4);
    requeue_timed_out_reversed = requeue_timed_out(true), Some(4);
    requeue_deadline = requeue_deadline(false), Some(4);
    requeue_deadline_reversed = requeue_deadline(true), Some(4);
    requeue_same_gate = requeue_same_gate(), Some(4);
    requeues_cross = requeues_cross(false), Some(3);
    requeues_cross_reversed = requeues_cross(true), Some(3);
    requeue_addresses_flip = requeue_addresses_flip(), Some(3);
    any = any(), Some(5);
    any_kill = any_kill(), Some(5);
    any_of_three = any_of_three(), Some(3);
    own_gate_and_a_set = own_gate_and_a_set(), Some(3);
    own_gate_beside_a_ready_watch = own_gate_beside_a_ready_watch(), Some(4);
    own_gate_and_a_kill = own_gate_and_a_kill(), Some(3);
    own_gate_and_only_a_kill = own_gate_and_only_a_kill(), None;
    own_gate_and_only_a_time = own_gate_and_only_a_time(), None;
    own_gate_and_a_signal = own_gate_and_a_signal(), None;
    own_gate_forgets_what_is_old = own_gate_forgets_what_is_old(), None;
    a_set_gives_another_watch = a_set_gives_another_watch(), None;
    a_long_wait_gives_way = a_long_wait_gives_way(), None;
    whoever_lines_up_is_heard = whoever_lines_up_is_heard(false), None;
    whoever_lines_up_among_several_is_heard = whoever_lines_up_is_heard(true), None;
    any_ready_and_signalled = any_ready_and_signalled(), None;
    watch_used_again = watch_used_again(), None;
    watch_used_again_other_wins = watch_used_again_other_wins(), None;
    reply = reply(), Some(5);
    prompt = prompt(), Some(4);
    fifo_quits = fifo_quits(), Some(4);
    first_in_line_is_served_first = first_in_line_is_served_first(), Some(3);
    served_in_order = served_in_order(), Some(3);
    two_passes = two_passes(), Some(5);
    exec_exit = exec(false), Some(5);
    exec_exit_group = exec(true), Some(3);

    user_mode = user_mode(), None;
    user_mode_on_another_cpu = user_mode_on_another_cpu(), None;
    user_mode_on_its_first_turn = user_mode_on_its_first_turn(), None;
    alert_carries = alert_carries(), None;
    refused_alert_carries = refused_alert_carries(false), None;
    refused_any_alert_carries = refused_alert_carries(true), None;
    alert_that_wakes_carries = alert_that_wakes_carries(), None;
    kill_seen_by_alive_carries = kill_seen_by_alive_carries(), None;
    attention_alone_carries = attention_alone_carries(), None;
    kill_comes_first = kill_comes_first(), None;
    two_posts_and_a_grant = two_posts_and_a_grant(), Some(3);
    post_and_grant_under_outer = post_and_grant_under_outer(), Some(3);
    any_requeue_kill_timer = any_requeue_kill_timer(false), Some(2);
    any_requeue_kill_timer_reversed = any_requeue_kill_timer(true), Some(2);
    a_signal_beside_a_sleep = an_alert_beside_a_sleep(false), None;
    a_kill_beside_a_sleep = an_alert_beside_a_sleep(true), None;
    clock_of_another_cpu = clock_of_another_cpu(), Some(5);
    thread_timer_moves_cpu = thread_timer_moves_cpu(), Some(3);
    any_after_a_requeue = any_after_a_requeue(false), Some(3);
    any_after_a_requeue_reversed = any_after_a_requeue(true), Some(3);
    any_killed = any_killed(), None;
    idle_check = idle_check(), None;
    idle_check_finds_a_claimed_thread = idle_check_finds_a_lost_wake(true), None;
    idle_check_finds_a_told_thread = idle_check_finds_a_lost_wake(false), None;
    thread_joins_behind_a_dead_head = thread_joins_behind_a_dead_head(), Some(4);
    old_result_of_a_watch_that_never_joined = old_result_of_a_watch_that_never_joined(), None;
    take_lets_somebody_go_try_now = take_lets_somebody_go(0), None;
    take_lets_somebody_go_wait = take_lets_somebody_go(1), None;
    take_lets_somebody_go_any = take_lets_somebody_go(2), None;
    moved_to_a_ready_gate = moved_to_a_ready_gate(), None;
    moved_within_a_ready_gate = moved_within_a_ready_gate(), None;
    requeue_wakes_too = requeue_wakes_too(), None;
}
stops! {
    one_watch_twice = one_watch_twice(), "a wait has one watch twice";
    one_watch_granted_and_listed_again = one_watch_granted_and_listed_again(), "a wait has one watch twice";
}

// ---- things to wait for -------------------------------------------------------------------------

/// A count. With `FIFO`, a waiter for two isn't overtaken by a waiter for one.
pub struct Tokens<const FIFO: bool>(pub u32);
impl<const FIFO: bool> State for Tokens<FIFO> {
    type Shared = ();
    type Want = u32;
    type Got = u32;
    const NAME: &'static str = "tokens";
    const FIFO: bool = FIFO;
    fn ready(&self, _: &(), n: &u32) -> bool {
        self.0 >= *n
    }
    fn take(&mut self, _: &(), n: &u32) -> u32 {
        self.0 -= n;
        *n
    }
}

/// Set once. Everybody goes.
pub struct Event(pub Option<u32>);
impl State for Event {
    type Shared = ();
    type Want = ();
    type Got = u32;
    const NAME: &'static str = "an event";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0.is_some()
    }
    fn take(&mut self, _: &(), _: &()) -> u32 {
        self.0.unwrap()
    }
}
impl Prompt for Event {}

/// One futex hash bucket. A wake is a budget that lasts for one lock hold.
#[derive(Default)]
struct Bucket {
    key: u32,
    budget: u32,
    woken: u32,
    /// The end of a test: everybody goes.
    open: bool,
}
impl State for Bucket {
    type Shared = ();
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "a futex";
    fn ready(&self, _: &(), key: &u32) -> bool {
        self.open || self.budget > 0 && self.key == *key
    }
    fn take(&mut self, _: &(), _: &u32) {
        self.budget -= !self.open as u32;
        self.woken += 1;
    }
    fn is_over(&self) -> bool {
        !self.open && (self.budget == 0 || wrong!(OverTooSoon))
    }
}
impl Bucket {
    fn arm(&mut self, key: u32, budget: u32) {
        *self = Bucket {
            key,
            budget,
            ..Bucket::default()
        }
    }
    fn done(&mut self) -> u32 {
        self.budget = 0;
        self.woken
    }
}
type Futex<const SHIPS: bool> = G<Bucket, SHIPS>;
fn wake<const SHIPS: bool>(f: &Futex<SHIPS>, key: u32, n: u32) -> u32 {
    f.pulse(&mut top(), |b| b.arm(key, n), Bucket::done)
}
fn gate_pair<const SHIPS: bool>(reversed: bool) -> (Futex<SHIPS>, Futex<SHIPS>) {
    if reversed {
        let g = gate(Bucket::default());
        let f = gate(Bucket::default());
        (f, g)
    } else {
        let f = gate(Bucket::default());
        let g = gate(Bucket::default());
        (f, g)
    }
}
fn requeue<const SHIPS: bool>(
    from: &Futex<SHIPS>,
    a: u32,
    to: &Futex<SHIPS>,
    b: u32,
    n: u32,
) -> u32 {
    // SAFETY: the scenario keeps both until every thread has stopped, which is all that is needed.
    let (from, to): (&'static Gate<_, _, _>, &'static Gate<_, _, _>) =
        unsafe { (&*std::ptr::from_ref(&***from), &*std::ptr::from_ref(&***to)) };
    let pick = |k: &u32| (*k == a).then_some(b);
    from.moves_some(to, &mut top(), n, pick)
}

/// One slot: a writer waits for it to be empty, a reader for the flag.
pub struct Pass {
    pub full: bool,
    pub flag: bool,
}
impl State for Pass {
    type Shared = ();
    type Want = bool;
    type Got = ();
    const NAME: &'static str = "a pass";
    fn ready(&self, _: &(), reader: &bool) -> bool {
        if *reader {
            self.full && self.flag
        } else {
            !self.full
        }
    }
    fn take(&mut self, _: &(), reader: &bool) {
        self.full = !*reader
    }
}

/// The threads of a process (`core.md` 7.1), as far as exec needs them.
struct Members {
    count: u32,
    ending: bool,
}
impl State for Members {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "the members";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.count == 1 && !self.ending
    }
    fn take(&mut self, _: &(), _: &()) {}
}

/// Stop state of a process, and what its parent waits for (`core.md` 8, S10).
#[derive(Default)]
struct Job {
    members: u32,
    stopped: u32,
    stop: bool,
    killed: bool,
    reported: bool,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum JobWant {
    /// A stopped thread waits to go on.
    Go,
    /// The parent waits for "it stopped" (false) or "it ended" (true).
    News,
}
impl State for Job {
    type Shared = ();
    type Want = JobWant;
    type Got = bool;
    const NAME: &'static str = "a job";
    fn ready(&self, _: &(), w: &JobWant) -> bool {
        let all_stopped = self.stop && !self.killed && self.stopped == self.members;
        match w {
            JobWant::Go => !self.stop,
            JobWant::News => self.members == 0 || all_stopped && !self.reported,
        }
    }
    fn take(&mut self, _: &(), w: &JobWant) -> bool {
        match w {
            JobWant::Go => self.stopped -= 1,
            JobWant::News => self.reported = self.members != 0,
        }
        self.members == 0
    }
}

pub const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
pub const SOON: Until = Until {
    deadline: Some(Ticks(5)),
    accept: Alerts::NONE,
};
const SIG: Alert = Alert::new(1);
const LISTEN: Until = Until {
    deadline: None,
    accept: Alerts::NONE.with(SIG),
};

impl<const SHIPS: bool> World<SHIPS> {
    pub fn kill(&self, i: usize) {
        self.word[i].kill(&mut top())
    }
    fn signal(&self, i: usize) {
        self.word[i].post(&mut top(), SIG)
    }
}
/// One more token.
pub fn add<const FIFO: bool, const SHIPS: bool>(g: &G<Tokens<FIFO>, SHIPS>) {
    g.with(&mut top(), |s, _| s.0 += 1)
}
pub fn left<const FIFO: bool, const SHIPS: bool>(g: &G<Tokens<FIFO>, SHIPS>) -> u32 {
    g.with(&mut top(), |s, _| s.0)
}

// ---- from the prototype -------------------------------------------------------------------------

/// A grant against a deadline. The token is either returned or still there.
fn timeout<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, SOON));
    let c = go!([w] w.tick());
    add(&g);
    let got = match join(t) {
        Ok(n) => n,
        Err(Ended::TimedOut) => 0,
        Err(e) => panic!("{e:?}"),
    };
    join(c);
    assert_eq!(got + left(&g), 1, "I4: a token was lost or made up");
}
/// The same, and then a second wait that has no deadline.
fn next_wait<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        let _ = g.wait(&mut top(), &w.me(0), 1, SOON);
        g.wait(&mut top(), &w.me(0), 1, FOREVER)
    });
    let c = go!([w] w.tick());
    add(&g);
    add(&g);
    assert_eq!(join(t).unwrap(), 1);
    join(c);
}
/// A grant against a kill. After the kill no wait succeeds by sleeping.
fn kill<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        let mut got = 0;
        loop {
            match g.wait(&mut top(), &w.me(0), 1, FOREVER) {
                Ok(n) => got += n,
                Err(Ended::Killed(_)) => break got,
                Err(e) => panic!("{e:?}"),
            }
        }
    });
    let k = go!([w] w.kill(0));
    add(&g);
    let got = join(t);
    join(k);
    assert_eq!(got + left(&g), 1, "I4: a token was lost or made up");
}
/// S3: a signal with a handler, and one that turns out to be nothing. The handler must run.
fn signal<const SHIPS: bool>() {
    let (w, pipe) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let pending = gate::<_, SHIPS>(Tokens::<false>(0));
    let t = go!([w, pipe, pending] loop {
        match pipe.wait(&mut top(), &w.me(0), 1, LISTEN) {
            Err(Ended::Attention(_)) => {
                let look = || pending.try_now(&mut top(), &1).is_some();
                let early = wrong!(LooksThenClears) && look();
                w.word[0].take_attention();
                if early || !wrong!(LooksThenClears) && look() {
                    break; // EINTR, and the handler runs
                }
            }
            other => panic!("{other:?}"),
        }
    });
    let nothing = go!([w] w.signal(0));
    add(&pending);
    w.signal(0);
    join(t);
    join(nothing);
}
/// S10: a process of two threads is stopped, then continued or killed, while its parent waits.
/// One thread reads a pipe. The other exits, perhaps during the stop.
fn stop_then<const SHIPS: bool>(kill: bool, race: bool) {
    let (w, pipe) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let job = gate::<_, SHIPS>(Job {
        members: 2,
        ..Job::default()
    });
    let took = Arc::new(Plain::new(0));
    let reader = go!([w, pipe, job, took] {
        let me = w.me(0);
        let mut read = false;
        // Returns false if the thread must die.
        let attend = || {
            let stop = |j: &mut Job, _: &mut At<ObjectL>| {
                if !j.stop {
                    return Err(());
                }
                j.stopped += 1;
                Ok(())
            };
            !matches!(job.wait_unless(&mut top(), &me, JobWant::Go, FOREVER, stop), Ok(Err(_)))
        };
        let lives = loop {
            let on = match pipe.wait(&mut top(), &me, 1, LISTEN) {
                Ok(_) => {
                    took.store(1, SeqCst);
                    read = true;
                    true
                }
                Err(Ended::Attention(_)) => {
                    w.word[0].take_attention();
                    attend()
                }
                Err(_) => false,
            };
            // The way back to user mode.
            let on = on && loop {
                if w.word[0].alive().is_err() {
                    break false;
                }
                if w.word[0].take_attention() == Alerts::NONE {
                    break true;
                }
                if !attend() {
                    break false;
                }
            };
            if !on || read {
                break on;
            }
        };
        job.with(&mut top(), |j, _| {
            assert!(!lives || !j.reported, "I11: user code ran in a stopped process");
            j.members -= 1
        });
        lives
    });
    let other = go!([pipe, job] {
        if race {
            add(&pipe)
        }
        job.with(&mut top(), |j, _| j.members -= 1)
    });
    job.with(&mut top(), |j, _| j.stop = true);
    w.signal(0);
    let ended = job
        .wait(&mut top(), &w.me(2), JobWant::News, FOREVER)
        .unwrap();
    if !ended {
        let before = took.load(SeqCst);
        if !race {
            add(&pipe)
        }
        if kill {
            job.with(&mut top(), |j, _| j.killed = true);
            w.kill(0);
        } else {
            job.with(&mut top(), |j, _| (j.stop, j.reported) = (false, false));
        }
        assert!(
            job.wait(&mut top(), &w.me(2), JobWant::News, FOREVER)
                .unwrap()
        );
        assert!(
            !kill || took.load(SeqCst) == before,
            "I11: a stopped process took input"
        );
    }
    assert_eq!(join(reader), !kill || ended);
    join(other);
}
/// Two waiters, two single wakes.
fn wake_one<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = [0, 1].map(|i| go!([w, g] g.wait(&mut top(), &w.me(i), 1, FOREVER)));
    add(&g);
    add(&g);
    let _ = t.map(|t| assert_eq!(join(t).unwrap(), 1));
}
/// Two waiters, one event. One of them waits again at once, and another thread wakes it.
fn wake_all<const SHIPS: bool>() {
    let (w, g, h) = (World::<SHIPS>::new(), gate(Event(None)), gate(Event(None)));
    let t = [0, 1].map(|i| {
        go!([w, g, h] {
            assert_eq!(g.wait(&mut top(), &w.me(i), (), FOREVER).unwrap(), 1);
            assert!(i == 1 || h.wait(&mut top(), &w.me(i), (), FOREVER).unwrap() == 2);
        })
    });
    let again = go!([h] h.with(&mut top(), |s, _| s.0 = Some(2)));
    g.with(&mut top(), |s, _| s.0 = Some(1));
    let _ = t.map(join);
    join(again);
}
/// Change the word, wake one; against a check of the word, and a deadline. The counts are exact.
fn futex<const SHIPS: bool>(until: Until) {
    let (w, f) = (World::<SHIPS>::new(), gate(Bucket::default()));
    let word = Arc::new(AtomicU32::new(0));
    let t = go!([w, f, word] {
        let same = |_: &mut Bucket, _: &mut At<ObjectL>| {
            if word.load(Relaxed) == 0 { Ok(()) } else { Err("EAGAIN") }
        };
        matches!(f.wait_unless(&mut top(), &w.me(0), 9, until, same), Ok(Ok(())))
    });
    let c = go!([w] if until.deadline.is_some() { w.tick() });
    word.store(1, Relaxed);
    let woken = wake(&f, 9, 1);
    let slept_ok = join(t);
    join(c);
    assert_eq!(woken, slept_ok as u32, "I9: the wake count is wrong");
}
/// One wake and two sleepers, and one of them is killed at that moment. Then the other one gets it, before it's over.
fn a_wake_that_is_over<const SHIPS: bool>() {
    let (w, f) = (World::<SHIPS>::new(), gate(Bucket::default()));
    let sleeps = Arc::new(Plain::new(0));
    let t = [0, 1].map(|i| {
        go!([w, f, sleeps] {
            // Under the gate's lock, so whoever wakes later finds it in the queue.
            let queues = |_: &mut Bucket, _: &mut At<ObjectL>| {
                sleeps.fetch_or(1 << i, Relaxed);
                Ok::<_, Infallible>(())
            };
            let Ok(end) = f.wait_unless(&mut top(), &w.me(i), 9, FOREVER, queues);
            end.is_ok() as u32
        })
    });
    let k = go!([w] w.kill(0));
    let sleeps = f.with(&mut top(), |_, _| sleeps.load(Relaxed) & 2 != 0);
    let woken = wake(&f, 9, 1);
    assert!(
        woken == 1 || !sleeps,
        "I9: somebody sleeps, and the wake found nobody"
    );
    f.with(&mut top(), |b, _| b.open = true);
    let ok: u32 = t.map(join).iter().sum();
    join(k);
    let all = f.with(&mut top(), |b, _| b.woken);
    assert_eq!(all, ok, "I9: the wake counts don't add up");
}
/// S5: move one of two waiters, one of whose deadlines may have fired, then wake one there.
fn requeue_timed_out<const SHIPS: bool>(reversed: bool) {
    let w = World::<SHIPS>::new();
    let (f, g) = gate_pair(reversed);
    let t = [SOON, FOREVER].map(|until| {
        let i = until.deadline.is_none() as usize;
        go!([w, f, g](f.wait(&mut top(), &w.me(i), 1, until).is_ok() as u32, g).0)
    });
    w.tick();
    let expired = did("the clock claims a thread");
    let moved = requeue(&f, 1, &g, 2, 1);
    let woken = wake(&g, 2, 1);
    assert!(
        !expired || woken == moved,
        "I9: a waiter that had timed out was moved"
    );
    f.with(&mut top(), |b, _| b.open = true);
    let ok: u32 = t.map(join).iter().sum();
    let rest = f.with(&mut top(), |b, _| b.woken);
    assert_eq!(woken + rest, ok, "I9: the wake counts don't add up");
}
/// The deadline fires at any moment around a move. It still applies.
fn requeue_deadline<const SHIPS: bool>(reversed: bool) {
    let w = World::<SHIPS>::new();
    let (f, g) = gate_pair(reversed);
    let t = go!([w, f, g](f.wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32, g).0);
    let c = go!([w] w.tick());
    requeue(&f, 1, &g, 2, 1);
    let woken = wake(&g, 2, 1) + wake(&f, 1, 1);
    assert_eq!(woken, join(t), "I9: the wake counts don't add up");
    join(c);
}
/// Both words in one bucket.
fn requeue_same_gate<const SHIPS: bool>() {
    let (w, f) = (World::<SHIPS>::new(), gate(Bucket::default()));
    let t = go!([w, f] f.wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32);
    let c = go!([w] w.tick());
    let moved = requeue(&f, 1, &f, 2, 1);
    let woken = wake(&f, 2, 1);
    assert!(woken <= moved);
    assert_eq!(woken, join(t), "I9: the wake counts don't add up");
    join(c);
}
/// Two sources, each with one token, and a thread that takes one at a time from either.
fn any<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let (a, b) = (gate(Tokens::<false>(0)), gate(Tokens::<false>(0)));
    let t = go!([w, a, b] for _ in 0..2 {
        let me = w.me(0);
        let (x, y) = (pin!(Watch::new(&**a, &me, 1)), pin!(Watch::new(&**b, &me, 1)));
        let i = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], FOREVER).unwrap();
        let got = [x.as_ref().got(), y.as_ref().got()];
        assert_eq!(got, [(i == 0).then_some(1), (i == 1).then_some(1)]);
    });
    let u = go!([a] add(&a));
    add(&b);
    join(t);
    join(u);
}
/// One source, a deadline and a kill, through `wait_any`.
fn any_kill<const SHIPS: bool>() {
    let (w, a) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, a] {
        let me = w.me(0);
        let x = pin!(Watch::new(&**a, &me, 1));
        let r = wait_any(&mut top(), &me, &[x.as_ref()], SOON);
        assert_eq!(x.as_ref().got().is_some(), r.is_ok());
        r.is_ok() as u32
    });
    let c = go!([w] { w.tick(); w.kill(0) });
    add(&a);
    let got = join(t);
    join(c);
    assert_eq!(got + left(&a), 1, "I4: a token was lost or made up");
}
/// A thread joins three gates and lets others run between them. The second one gets something meanwhile, the thread is killed, and its time
/// ends. It leaves all that it has joined, and nothing is lost.
fn any_of_three<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let (never, a) = (gate(Event(None)), gate(Tokens::<false>(0)));
    let t = go!([w, never, a] {
        let me = w.me(0);
        let x = pin!(Watch::new(&**never, &me, ()));
        let (y, z) = (Either::This(Watch::new(&**a, &me, 1)), Either::That(Watch::new(&**never, &me, ())));
        // Both are of one type, as in a list.
        let _ = [&y, &z];
        let (y, z) = (pin!(y), pin!(z));
        let r = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref(), z.as_ref()], SOON);
        assert!(matches!(r, Ok(1) | Err(_)));
        r.is_ok() as u32
    });
    let c = go!([w] { w.tick(); w.kill(0) });
    add(&a);
    let got = join(t);
    join(c);
    assert_eq!(got + left(&a), 1, "I4: a token was lost or made up");
}
/// Lists for `wait_or_any`.
struct Two<'a, const SHIPS: bool>([std::pin::Pin<&'a dyn Watched<Loom<SHIPS>>>; 2]);
impl<const SHIPS: bool> WatchSet<Loom<SHIPS>> for Two<'_, SHIPS> {
    fn nth(&self, n: usize) -> Option<std::pin::Pin<&dyn Watched<Loom<SHIPS>>>> {
        self.0.get(n).copied()
    }
}
/// Waits for a token at `own`, and at `a` and `b` too. Says who won: 0 is its own gate. Each result must be where the answer says, and nowhere
/// else.
fn any_token<const SHIPS: bool>(
    me: &Current<'_, Loom<SHIPS>>,
    own: &G<Tokens<false>, SHIPS>,
    [a, b]: [&G<Tokens<false>, SHIPS>; 2],
    until: Until,
) -> Result<usize, Ended> {
    let (x, y) = (
        pin!(Watch::new(&***a, me, 1)),
        pin!(Watch::new(&***b, me, 1)),
    );
    let set = Two([x.as_ref(), y.as_ref()]);
    // Whoever holds a file's position may wait so too.
    let mut at = top();
    let Ok(won) = own.wait_or_any(&mut at.lend::<PositionL>(), me, until, &set, |_, _| {
        Ok::<_, Infallible>(1)
    });
    let won = won.map(|won| match won {
        Won::This(got) => {
            assert_eq!(got, 1);
            0
        }
        Won::Another(nth) => nth + 1,
    });
    let got = [x.as_ref().got(), y.as_ref().got()];
    let won_is = |n| matches!(won, Ok(w) if w == n).then_some(1);
    assert_eq!(got, [won_is(1), won_is(2)], "somebody else has the result");
    won
}
/// One thread waits at its own gate and at two others. Its own gate and the last one get a token each.
fn own_gate_and_a_set<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a, b] = [(); 3].map(|()| gate(Tokens::<false>(0)));
    let t = go!([w, own, a, b] for _ in 0..2 {
        any_token(&w.me(0), &own, [&a, &b], FOREVER).unwrap();
    });
    let u = go!([b] add(&b));
    add(&own);
    join(t);
    join(u);
    assert_eq!((left(&own), left(&a), left(&b)), (0, 0, 0));
}
/// The last one of the set has something as the thread joins it, and its own gate gets something at any moment: also behind the hold in which the
/// thread has queued there, and before it joins the set.
fn own_gate_beside_a_ready_watch<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a] = [(); 2].map(|()| gate(Tokens::<false>(0)));
    let b = gate(Tokens::<false>(1));
    let t = go!([w, own, a, b] any_token(&w.me(0), &own, [&a, &b], FOREVER).unwrap());
    add(&own);
    let won = join(t);
    let left = (left(&own), left(&a), left(&b));
    match won {
        0 => assert_eq!(left, (0, 0, 1)),
        2 => assert_eq!(left, (1, 0, 0)),
        _ => panic!("{won} had nothing"),
    }
}
/// The same with nothing there at first, and a kill and a time that ends.
fn own_gate_and_a_kill<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a, b] = [(); 3].map(|()| gate(Tokens::<false>(0)));
    let t = go!([w, own, a, b] any_token(&w.me(0), &own, [&a, &b], SOON).is_ok() as u32);
    let c = go!([w] { w.tick(); w.kill(0) });
    add(&own);
    add(&a);
    let got = join(t);
    join(c);
    assert_eq!(
        got + left(&own) + left(&a),
        2,
        "I4: a token was lost or made up"
    );
}
/// Nobody ever gives anything. The thread has no time and listens to nothing, so only the kill can end this wait.
fn own_gate_and_only_a_kill<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a, b] = [(); 3].map(|()| gate(Tokens::<false>(0)));
    let t = go!([w, own, a, b] {
        let ended = any_token(&w.me(0), &own, [&a, &b], FOREVER);
        matches!(ended, Err(Ended::Killed(_))) as u32
    });
    w.kill(0);
    assert_eq!(join(t), 1, "it ended without the kill")
}
/// The same without a kill, and only a time that ends.
fn own_gate_and_only_a_time<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a, b] = [(); 3].map(|()| gate(Tokens::<false>(0)));
    let t = go!([w, own, a, b] {
        let ended = any_token(&w.me(0), &own, [&a, &b], SOON);
        matches!(ended, Err(Ended::TimedOut)) as u32
    });
    w.tick();
    assert_eq!(join(t), 1, "it ended before its time")
}
/// A signal waits already as the wait begins. Every gate is asked before it counts, and the thread can wait again afterwards.
fn own_gate_and_a_signal<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [own, a, b] = [(); 3].map(|()| gate(Tokens::<false>(0)));
    let me = w.me(0);
    w.signal(0);
    let waits = || any_token(&me, &own, [&a, &b], LISTEN);
    assert!(matches!(waits(), Err(Ended::Attention(_))));
    add(&b);
    assert_eq!(waits().unwrap(), 2, "a pending signal hid a ready watch");
    add(&a);
    add(&b);
    assert_eq!(waits().unwrap(), 1, "the first of the set comes first");
    add(&own);
    assert_eq!(waits().unwrap(), 0, "its own gate comes first");
    assert_eq!((left(&own), left(&a), left(&b)), (0, 0, 1));
}
/// A watch has a result that nobody has fetched. However the next wait ends, it's gone, also if that wait never got as far as this watch.
fn own_gate_forgets_what_is_old<const SHIPS: bool>() {
    for ends in ["refused", "its own gate", "a signal"] {
        let w = World::<SHIPS>::new();
        let [own, a] = [(); 2].map(|()| gate(Tokens::<false>(0)));
        let b = gate(Tokens::<false>(1));
        let me = w.me(0);
        let (x, y) = (
            pin!(Watch::new(&**a, &me, 1)),
            pin!(Watch::new(&**b, &me, 1)),
        );
        let set = Two([x.as_ref(), y.as_ref()]);
        let waits = |refuses: bool| {
            own.wait_or_any(&mut top(), &me, LISTEN, &set, |_, _| {
                if refuses { Err(()) } else { Ok(1) }
            })
        };
        assert!(matches!(waits(false), Ok(Ok(Won::Another(1)))));
        match ends {
            "refused" => assert!(waits(true).is_err()),
            "its own gate" => {
                add(&own);
                assert!(matches!(waits(false), Ok(Ok(Won::This(1)))))
            }
            _ => {
                w.signal(0);
                assert!(matches!(waits(false), Ok(Err(Ended::Attention(_)))))
            }
        }
        assert_eq!(y.as_ref().got(), None, "an old result, after {ends}");
    }
}
/// It goes through its list twice: it joins, and leaves. Each time it lets others go on between two watches, however
/// long the list is. So nobody has to wait for all of it.
fn a_long_wait_gives_way<const SHIPS: bool>() {
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let last = gate(Event(Some(5)));
    let me = w.me(0);
    let (x, y) = (
        pin!(Watch::new(&**never, &me, ())),
        pin!(Watch::new(&**never, &me, ())),
    );
    let z = pin!(Watch::new(&**last, &me, ()));
    let before = pauses();
    let came = wait_any(
        &mut top(),
        &me,
        &[x.as_ref(), y.as_ref(), z.as_ref()],
        FOREVER,
    );
    assert_eq!(came.expect("nobody ends it"), 2);
    assert_eq!(pauses() - before, 4, "how often a long wait gives way");
}
/// Water, if somebody fetches it. Whoever does that sleeps here too, until somebody is thirsty.
struct Well {
    wanted: bool,
    full: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtTheWell {
    Fetches,
    Drinks,
}
impl State for Well {
    type Shared = ();
    type Want = AtTheWell;
    type Got = ();
    const NAME: &'static str = "a well";
    fn ready(&self, _: &(), who: &AtTheWell) -> bool {
        match who {
            AtTheWell::Fetches => self.wanted,
            AtTheWell::Drinks => self.full,
        }
    }
    fn take(&mut self, _: &(), who: &AtTheWell) {
        match who {
            AtTheWell::Fetches => self.wanted = false,
            AtTheWell::Drinks => self.full = false,
        }
    }
    fn comes(&mut self, who: &AtTheWell) -> bool {
        self.wanted |= *who == AtTheWell::Drinks;
        self.wanted
    }
}
/// Nobody fetches anything before somebody waits for it.
fn whoever_lines_up_is_heard<const SHIPS: bool>(among_several: bool) {
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let well = gate(Well {
        wanted: false,
        full: false,
    });
    let t = go!([w, well] {
        well.wait(&mut top(), &w.me(0), AtTheWell::Fetches, FOREVER).unwrap();
        well.with(&mut top(), |well, _| well.full = true)
    });
    let me = w.me(1);
    if among_several {
        let x = pin!(Watch::new(&**well, &me, AtTheWell::Drinks));
        let y = pin!(Watch::new(&**never, &me, ()));
        let first = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], FOREVER);
        assert_eq!(first.unwrap(), 0)
    } else {
        well.wait(&mut top(), &me, AtTheWell::Drinks, FOREVER)
            .unwrap()
    }
    join(t)
}
/// Nothing comes, and there is no deadline. So only the kill can end it.
fn any_killed<const SHIPS: bool>() {
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let t = go!([w, never] {
        let me = w.me(0);
        let x = pin!(Watch::new(&**never, &me, ()));
        let r = wait_any(&mut top(), &me, &[x.as_ref()], FOREVER);
        assert!(matches!(r, Err(Ended::Killed(_))));
    });
    w.kill(0);
    join(t);
}
/// `ppoll` with a ready descriptor and a signal already pending returns the descriptor.
fn any_ready_and_signalled<const SHIPS: bool>() {
    let (w, a) = (World::<SHIPS>::new(), gate(Event(Some(1))));
    w.signal(0);
    let me = w.me(0);
    let x = pin!(Watch::new(&**a, &me, ()));
    let r = wait_any(&mut top(), &me, &[x.as_ref()], LISTEN);
    assert!(
        matches!(r, Ok(0)),
        "a pending signal hid a ready descriptor"
    );
}
/// A host reply that may come before the wait, or after the waiter was killed and let go.
fn reply<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    // Loom's own `Arc` checks who uses the gate last.
    let call = loom::sync::Arc::new(Gate::<_, ObjectL, Loom<SHIPS>>::new(Event(None)));
    let t = go!([w, call] {
        let r = call.wait(&mut top(), &w.me(0), (), FOREVER);
        assert!(matches!(r, Ok(7) | Err(Ended::Killed(_))));
        drop(call)
    });
    let k = go!([w] w.kill(0));
    call.with(&mut top(), |s, _| s.0 = Some(7));
    drop(call);
    join(t);
    join(k);
}
/// A killed thread waits for what is prompt, and then dies.
fn prompt<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let (call, never) = (gate(Event(None)), gate(Event(None)));
    let t = go!([w, call, never] {
        assert_eq!(call.wait_prompt(&mut top(), &w.me(0), ()), 7);
        let r = never.wait(&mut top(), &w.me(0), (), FOREVER);
        assert!(matches!(r, Err(Ended::Killed(_))));
    });
    let k = go!([w] w.kill(0));
    call.with(&mut top(), |s, _| s.0 = Some(7));
    join(t);
    join(k);
}
/// The first in a FIFO queue wants two, gets tired, and leaves. The one behind it wants one.
fn fifo_quits<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<true>(0)));
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, SOON));
    let small = go!([w, g] g.wait(&mut top(), &w.me(1), 1, FOREVER));
    add(&g);
    w.tick();
    assert!(matches!(join(big), Err(Ended::TimedOut)));
    assert_eq!(join(small).unwrap(), 1);
}
/// The second waiter's take lets the first one go.
fn two_passes<const SHIPS: bool>() {
    let (w, g) = (
        World::<SHIPS>::new(),
        gate(Pass {
            full: true,
            flag: false,
        }),
    );
    let t = [false, true]
        .map(|reader| go!([w, g] g.wait(&mut top(), &w.me(reader as usize), reader, FOREVER)));
    g.with(&mut top(), |s, _| s.flag = true);
    let _ = t.map(|t| join(t).unwrap());
}
/// S2: one thread execs. One sibling sleeps in a pipe. Another exits, or ends the process.
fn exec<const SHIPS: bool>(ends: bool) {
    let (w, pipe) = (World::<SHIPS>::new(), gate(Event(None)));
    let m = gate::<_, SHIPS>(Members {
        count: 3,
        ending: false,
    });
    let leave = |m: &G<Members, SHIPS>| m.with(&mut top(), |m, _| m.count -= 1);
    let sleeper = go!([w, pipe, m] {
        let r = pipe.wait(&mut top(), &w.me(1), (), FOREVER);
        assert!(matches!(r, Err(Ended::Killed(_))));
        leave(&m)
    });
    let other = go!([w, m] {
        if ends {
            m.with(&mut top(), |m, _| m.ending = true);
            w.kill(0);
            w.kill(1);
        }
        leave(&m)
    });
    w.kill(1);
    match m.wait(&mut top(), &w.me(0), (), FOREVER) {
        Ok(()) => assert!(!ends),
        Err(e) => assert!(ends && matches!(e, Ended::Killed(_))),
    }
    join(sleeper);
    join(other);
}

// ---- new ----------------------------------------------------------------------------------------

/// I13: a thread in user mode, which only an interrupt can fetch, is told something.
fn user_mode<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let t = go!([w] {
        let word = &w.word[0];
        // It looks with interrupts off. One that comes after that ends user mode at once.
        while word.take_attention() == Alerts::NONE {
            word.seat().user_mode()
        }
        while word.alive().is_ok() {
            word.seat().user_mode()
        }
    });
    w.word[0].seat().is_on(t.thread());
    w.signal(0);
    w.kill(0);
    join(t)
}
/// I13: the same, just when the thread has slept, and goes on at another CPU.
fn user_mode_on_another_cpu<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        let word = &w.word[0];
        word.seat().moves_to.set(1);
        // Or the kill ends its wait.
        let _ = g.wait(&mut top(), &w.me(0), 1, FOREVER);
        while word.alive().is_ok() {
            word.seat().user_mode()
        }
    });
    w.word[0].seat().is_on(t.thread());
    add(&g);
    w.kill(0);
    join(t)
}
/// I13: the same for a thread that has never slept. When one wakes, it writes to its own word, and whoever kills
/// it later sees its new CPU by that. Here only the two fences are there to help.
fn user_mode_on_its_first_turn<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let t = go!([w] {
        let word = &w.word[0];
        word.seat().goes_on(1);
        while word.alive().is_ok() {
            word.seat().user_mode()
        }
    });
    w.word[0].seat().is_on(t.thread());
    w.kill(0);
    join(t)
}
/// I13: what the poster did before shows, even without a lock around it.
fn alert_carries<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, news] {
        // Either in the wait, or before it.
        let _ = g.wait(&mut top(), &w.me(0), (), LISTEN);
        assert!(w.word[0].take_attention().has(SIG));
        assert_eq!(news.load(Relaxed), 1, "I13: the alert came without its news");
    });
    news.store(1, Relaxed);
    w.signal(0);
    join(t)
}
/// I13: what an alert is about is written under one of the kernel's locks, and the alert is posted there. The thread sleeps at a gate, which
/// has a lock of its own. So nothing but the thread's word carries the news from one to the other: it may find the alert before it has taken
/// any lock that the poster had.
fn an_alert_beside_a_sleep<const SHIPS: bool>(kill: bool) {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    let sent = Arc::new(Locked::<u32, SignalsL, Loom<SHIPS>>::new(0));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, sent, news] {
        let ended = g.wait(&mut top(), &w.me(0), (), LISTEN).expect_err("only the alert ends it");
        assert_eq!(matches!(ended, Ended::Killed(_)), kill, "{ended:?}");
        assert_eq!(news.load(Relaxed), 1, "I13: the alert came without its news");
        // As a thread takes a signal.
        sent.hold(&mut top(), |sent, _| assert_eq!(*sent, 1, "what the alert is about"))
    });
    sent.hold(&mut top(), |sent, at| {
        *sent = 1;
        news.store(1, Relaxed);
        if kill {
            w.word[0].kill(at)
        } else {
            w.word[0].post(at, SIG)
        }
    });
    join(t)
}
/// A thread joins one CPU's clock, and wakes on another CPU.
fn clock_of_another_cpu<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        w.word[0].seat().moves_to.set(1);
        let first = g.wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32;
        first + g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap()
    });
    let c = go!([w] w.tick());
    add(&g);
    add(&g);
    let got = join(t);
    join(c);
    assert_eq!(got + left(&g), 2, "I4: a token was lost or made up");
}
/// A watch whose waiter was moved to another gate is used again, on its own gate.
fn any_after_a_requeue<const SHIPS: bool>(reversed: bool) {
    let w = World::<SHIPS>::new();
    let (f, g) = gate_pair(reversed);
    let t = go!([w, f, g] {
        let me = w.me(0);
        let x = pin!(Watch::new(&**f, &me, 1));
        let first = wait_any(&mut top(), &me, &[x.as_ref()], SOON).is_ok();
        wait_any(&mut top(), &me, &[x.as_ref()], FOREVER).unwrap();
        drop(g);
        first as u32 + 1
    });
    let c = go!([w] w.tick());
    requeue(&f, 1, &g, 2, 1);
    let woken = wake(&g, 2, 1);
    f.with(&mut top(), |b, _| b.open = true);
    let ok = join(t);
    join(c);
    let rest = f.with(&mut top(), |b, _| b.woken);
    assert_eq!(ok, woken + rest, "I9: the wake counts don't add up");
}

/// Its `ready` looks at something that isn't its own, which is just what it may not do.
pub struct Peeks(pub Arc<Plain>);
impl State for Peeks {
    type Shared = ();
    type Want = &'static str;
    type Got = ();
    const NAME: &'static str = "a peek";
    fn ready(&self, _: &(), _: &&'static str) -> bool {
        self.0.load(SeqCst) == 1
    }
    fn take(&mut self, _: &(), _: &&'static str) {}
}
/// Asks about a thread once it sleeps, and nobody else runs. It has waited before, and nobody may look at that
/// place any more. Of those where it waits now, the check looks at the peek before the tokens.
fn idle_check<const SHIPS: bool>() {
    let (w, flag) = (World::<SHIPS>::new(), Arc::new(Plain::new(0)));
    let (peek, tokens) = (gate(Peeks(flag.clone())), gate(Tokens::<false>(0)));
    // It joins the first gate. Then the second has something for it, so it never sleeps.
    let (me, there) = (w.me(0), gate(Event(Some(1))));
    let (old, now) = (
        pin!(Watch::new(&**tokens, &me, 3)),
        pin!(Watch::new(&**there, &me, ())),
    );
    assert_eq!(
        wait_any(&mut top(), &me, &[old.as_ref(), now.as_ref()], FOREVER).unwrap(),
        1
    );
    let t = go!([w, peek, tokens] {
        let me = w.me(0);
        let (x, y) = (pin!(Watch::new(&**tokens, &me, 2)), pin!(Watch::new(&**peek, &me, "at it")));
        let _ = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], SOON);
    });
    while !did_anyone("parks") {
        loom::thread::yield_now()
    }
    // Acquires what the thread did before it slept, as the last CPU to go idle does. The wait doesn't accept
    // it, so the thread sleeps on.
    w.signal(0);
    let check = || {
        let mut out = std::string::String::new();
        // SAFETY: the only other thread sleeps.
        let waits = unsafe { w.word[0].check(&mut top().lend(), &mut out) };
        (waits, out)
    };
    let says = |waits, text: &str| {
        let (is, said) = check();
        assert_eq!(said, text, "it doesn't say what the thread waits for");
        assert_eq!(is, waits, "nobody saw that a wake was lost");
    };
    let text = "the clock (Ticks(5)), or a peek (\"at it\"), or tokens (2)";
    says(Waits::Rightly, text);
    flag.store(1, SeqCst);
    let text = "the clock (Ticks(5)), or a peek (\"at it\"), which is there, or tokens (2)";
    says(Waits::Overlooked, text);
    flag.store(0, SeqCst);
    // SAFETY: as above.
    let other = unsafe { w.word[1].check(&mut top().lend(), &mut std::string::String::new()) };
    assert_eq!(other, Waits::No);
    w.tick();
    join(t);
}
/// Something has ended a sleeping thread's wait, and the thread never went on. The plainest wake that can get lost.
fn idle_check_finds_a_lost_wake<const SHIPS: bool>(claimed: bool) {
    const SIG: Alert = Alert::new(1);
    let (w, never) = (World::<SHIPS>::new(), gate(Event(None)));
    let until = Until {
        accept: Alerts::NONE.with(SIG),
        ..SOON
    };
    let t = go!([w, never] {
        assert!(never.wait(&mut top(), &w.me(0), (), until).is_err())
    });
    until_parked(1);
    let text = if claimed {
        assert!(w.word[0].claim(Source::Clock));
        "nothing: its wait is over, and it never ran again"
    } else {
        w.word[0].only_note(SIG);
        "nothing: it was told something that ends its wait"
    };
    let mut out = std::string::String::new();
    // SAFETY: the only other thread sleeps.
    let waits = unsafe { w.word[0].check(&mut top().lend(), &mut out) };
    assert_eq!(waits, Waits::Overlooked, "nobody saw that a wake was lost");
    assert_eq!(out, text);
    if claimed {
        crate::drain::queue_woken::<_, Loom<SHIPS>>(&mut top())
    } else {
        w.tick()
    }
    join(t)
}
fn did_anyone(what: &str) -> bool {
    carrick_model::story().iter().any(|(_, did)| *did == what)
}
fn until_parked(n: usize) {
    let me = std::format!("ThreadId({n})");
    while !carrick_model::story()
        .iter()
        .any(|(who, did)| *did == "parks" && *who == me)
    {
        loom::thread::yield_now()
    }
}

/// The caller only wants to know which gate won, and never fetches the result. Then it waits
/// again with a deadline.
fn watch_used_again<const SHIPS: bool>() {
    let (w, a) = (World::<SHIPS>::new(), gate(Tokens::<false>(1)));
    let me = w.me(0);
    let x = pin!(Watch::new(&**a, &me, 1));
    assert_eq!(wait_any(&mut top(), &me, &[x.as_ref()], SOON).unwrap(), 0);
    w.tick();
    // Nothing is there now, and the time is over.
    let r = wait_any(&mut top(), &me, &[x.as_ref()], SOON);
    assert!(matches!(r, Err(Ended::TimedOut)), "{r:?}");
}
/// Same, with several gates: the other gate wins on the second wait.
fn watch_used_again_other_wins<const SHIPS: bool>() {
    let (w, a, b) = (
        World::<SHIPS>::new(),
        gate(Tokens::<false>(1)),
        gate(Tokens::<false>(0)),
    );
    let me = w.me(0);
    let (x, y) = (
        pin!(Watch::new(&**a, &me, 1)),
        pin!(Watch::new(&**b, &me, 1)),
    );
    let set = [x.as_ref() as std::pin::Pin<&dyn Watched<_>>, y.as_ref()];
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 0);
    add(&b);
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 1);
}
/// I13: an alert that refuses a wait must carry what its poster did before.
fn refused_alert_carries<const SHIPS: bool>(any: bool) {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, news] {
        let me = w.me(0);
        let r = if any {
            let x = pin!(Watch::new(&**g, &me, ()));
            wait_any(&mut top(), &me, &[x.as_ref()], LISTEN).map(|_| ())
        } else {
            g.wait(&mut top(), &me, (), LISTEN).map(|_| ())
        };
        let Err(Ended::Attention(a)) = r else {
            panic!()
        };
        assert!(a.alerts().has(SIG));
        assert_eq!(news.load(Relaxed), 1, "I13: the alert came without its news");
    });
    news.store(1, Relaxed);
    w.word[0].post(&mut top(), SIG);
    join(t)
}
/// The same when the thread slept or was claimed while arming, for `disarm`.
fn alert_that_wakes_carries<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    let news = Arc::new(AtomicU32::new(0));
    let t = go!([w, g, news] {
        let r = g.wait(&mut top(), &w.me(0), (), LISTEN);
        assert!(r.is_err());
        if did("arms") && !did("can't park, already claimed") && did("parks") {
            assert_eq!(
                news.load(Relaxed),
                1,
                "I13: woken by an alert without its news"
            );
        }
        if did("can't park, already claimed") {
            assert_eq!(
                news.load(Relaxed),
                1,
                "I13: claimed while arming, without its news"
            );
        }
    });
    news.store(1, Relaxed);
    w.word[0].post(&mut top(), SIG);
    join(t)
}
fn kill_seen_by_alive_carries<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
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
/// On the way back to user mode a thread takes its alerts without having waited.
fn attention_alone_carries<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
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
/// Both are posted. The thread hears of the kill.
fn kill_comes_first<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Event(None)));
    w.word[0].post(&mut top(), SIG);
    w.kill(0);
    let r = g.wait(&mut top(), &w.me(0), (), LISTEN);
    assert!(matches!(r, Err(Ended::Killed(_))), "{r:?}");
}
/// I10 for two waiters who both queue: the first wants two, the second one. One token is for
/// nobody.
fn first_in_line_is_served_first<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<true>(0)));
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
/// Two waiters in a FIFO gate. Whoever queued first is served first.
fn served_in_order<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<true>(0)));
    let order = Arc::new(Plain::new(0));
    let first = go!([w, g, order] {
        g.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap();
        order.fetch_add(1, SeqCst)
    });
    until_parked(1);
    let second = go!([w, g, order] {
        g.wait(&mut top(), &w.me(1), 1, FOREVER).unwrap();
        order.fetch_add(1, SeqCst)
    });
    until_parked(2);
    add(&g);
    assert_eq!(join(first), 0, "the second in line was served first");
    add(&g);
    join(second);
}
/// Two CPUs move waiters in opposite directions.
fn requeues_cross<const SHIPS: bool>(reversed: bool) {
    let (a, b) = gate_pair::<SHIPS>(reversed);
    let t = go!([a, b] {
        requeue(&a, 1, &b, 2, 1);
    });
    requeue(&b, 2, &a, 1, 1);
    join(t);
}
/// Two gates created in one order whose addresses alternate across replays. Under loom `hold_pair`
/// must keep the same order across replays rather than following addresses.
fn requeue_addresses_flip<const SHIPS: bool>() {
    use std::{boxed::Box, mem::MaybeUninit, sync::atomic::AtomicBool};
    static FLIP: AtomicBool = AtomicBool::new(false);
    let f_at = FLIP.fetch_xor(true, Relaxed) as usize;
    struct Pair<const SHIPS: bool> {
        slots: [MaybeUninit<Gate<Bucket, ObjectL, Loom<SHIPS>>>; 2],
        f_at: usize,
    }
    impl<const SHIPS: bool> Pair<SHIPS> {
        fn f(&self) -> &Gate<Bucket, ObjectL, Loom<SHIPS>> {
            // SAFETY: both slots are initialized before `Pair` is shared.
            unsafe { self.slots[self.f_at].assume_init_ref() }
        }
        fn g(&self) -> &Gate<Bucket, ObjectL, Loom<SHIPS>> {
            // SAFETY: both slots are initialized before `Pair` is shared.
            unsafe { self.slots[1 - self.f_at].assume_init_ref() }
        }
    }
    impl<const SHIPS: bool> Drop for Pair<SHIPS> {
        fn drop(&mut self) {
            // SAFETY: both slots are initialized below and dropped once here.
            unsafe {
                self.slots[0].assume_init_drop();
                self.slots[1].assume_init_drop();
            }
        }
    }
    let mut pair = Box::new(Pair::<SHIPS> {
        slots: [const { MaybeUninit::uninit() }; 2],
        f_at,
    });
    // Always create `f` before `g` so `f`'s creation key stays smaller on every replay.
    pair.slots[f_at].write(Gate::new(Bucket::default()));
    pair.slots[1 - f_at].write(Gate::new(Bucket::default()));
    let pair: Arc<Pair<SHIPS>> = Arc::from(pair);
    let w = World::<SHIPS>::new();
    let t = go!([w, pair] pair.f().wait(&mut top(), &w.me(0), 1, SOON).is_ok() as u32);
    let c = go!([w] w.tick());
    // SAFETY: `pair` stays alive until after `join(t)` and `join(c)`.
    let (f, g): (&'static Gate<_, _, _>, &'static Gate<_, _, _>) = unsafe {
        (
            &*std::ptr::from_ref(pair.f()),
            &*std::ptr::from_ref(pair.g()),
        )
    };
    let pick = |k: &u32| (*k == 1).then_some(2);
    f.moves_some(g, &mut top(), 1, pick);
    let woken = g.pulse(&mut top(), |b| b.arm(2, 1), Bucket::done)
        + f.pulse(&mut top(), |b| b.arm(1, 1), Bucket::done);
    assert_eq!(woken, join(t), "I9: the wake counts don't add up");
    join(c);
}
/// Two alerts, one accepted, and a token. The wait ends once.
fn two_posts_and_a_grant<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let other = Alert::new(2);
    let t = go!([w, g] match g.wait(&mut top(), &w.me(0), 1, LISTEN) {
        Ok(n) => n,
        Err(Ended::Attention(a)) => {
            assert!(a.alerts().has(SIG));
            0
        }
        Err(e) => panic!("{e:?}"),
    });
    let p = go!([w] {
        w.word[0].post(&mut top(), other);
        w.word[0].post(&mut top(), SIG)
    });
    add(&g);
    let got = join(t);
    join(p);
    assert_eq!(got + left(&g), 1);
}
pub struct Nothing;
impl Law for Nothing {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// One CPU, under an outer lock, both grants and posts to the same sleeper, while another kills it.
fn post_and_grant_under_outer<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let outer = Arc::new(Locked::<Nothing, FamilyL, Loom<SHIPS>>::new(Nothing));
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 1, LISTEN).unwrap_or_default());
    let k = go!([w] w.kill(0));
    outer.with(&mut top(), |_, at| {
        w.word[0].post(at, SIG);
        g.with(at, |s, at| {
            s.0 += 1;
            w.word[0].post(at, SIG)
        });
    });
    let got = join(t);
    join(k);
    assert_eq!(got + left(&g), 1, "I4");
}
/// Everything that can end a wait, at once, for a thread in two queues that a third gate may adopt.
fn any_requeue_kill_timer<const SHIPS: bool>(reversed: bool) {
    let w = World::<SHIPS>::new();
    let (f, g) = gate_pair(reversed);
    let h = gate(Tokens::<false>(0));
    let t = go!([w, f, g, h] {
        let me = w.me(0);
        let (x, y) = (pin!(Watch::new(&**f, &me, 1)), pin!(Watch::new(&**h, &me, 1)));
        let r = wait_any(&mut top(), &me, &[x.as_ref(), y.as_ref()], SOON);
        drop(g);
        (
            r.is_ok() && x.as_ref().got().is_some(),
            y.as_ref().got().unwrap_or(0),
        )
    });
    let c = go!([w] {
        w.tick();
        w.kill(0)
    });
    requeue(&f, 1, &g, 2, 1);
    add(&h);
    let woken = wake(&g, 2, 1);
    let (x, y) = join(t);
    join(c);
    assert_eq!((woken, y + left(&h)), (x as u32, 1));
}
/// A thread moves between CPUs across two timed waits and leaves each clock it joined.
fn thread_timer_moves_cpu<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([w, g] {
        w.word[0].seat().moves_to.set(1);
        let a = g.wait(&mut top(), &w.me(0), 1, SOON).is_ok();
        w.word[0].seat().moves_to.set(0);
        let b = g.wait(&mut top(), &w.me(0), 1, SOON).is_ok();
        a as u32 + b as u32
    });
    let c = go!([w] {
        w.tick();
        let _ = w.ticks(1, 5);
    });
    add(&g);
    let got = join(t);
    join(c);
    assert_eq!(got + left(&g), 1);
}
/// A thread joins a FIFO gate behind a killed head before the head has left.
fn thread_joins_behind_a_dead_head<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<true>(1)));
    let big = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).is_ok());
    while !did_anyone("parks") {
        loom::thread::yield_now()
    }
    let k = go!([w] w.kill(0));
    assert_eq!(g.wait(&mut top(), &w.me(1), 1, FOREVER).unwrap(), 1);
    assert!(!join(big));
    join(k);
}
/// Safe code may list one watch twice. The kernel stops.
fn one_watch_twice<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let me = w.me(0);
    let x = pin!(Watch::new(&**g, &me, 1));
    let _ = wait_any(&mut top(), &me, &[x.as_ref(), x.as_ref()], FOREVER);
}
/// The same, and it's granted between its two joins. Either the wait is over before the second one, or the kernel stops. Nothing may race with
/// that grant.
///
/// The set gives the second one only once the token is there. A model ends at its first stop, so without that it may never come to this order.
fn one_watch_granted_and_listed_again<const SHIPS: bool>() {
    struct Twice<'a, const SHIPS: bool>(std::pin::Pin<&'a dyn Watched<Loom<SHIPS>>>);
    impl<const SHIPS: bool> WatchSet<Loom<SHIPS>> for Twice<'_, SHIPS> {
        fn nth(&self, n: usize) -> Option<std::pin::Pin<&dyn Watched<Loom<SHIPS>>>> {
            // Loom doesn't know of the story, so this hides no race.
            while n == 1 && !did_anyone("has added") {
                loom::thread::yield_now()
            }
            (n < 2).then_some(self.0)
        }
    }
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(0)));
    let t = go!([g] {
        add(&g);
        carrick_model::note("has added")
    });
    let me = w.me(0);
    let x = pin!(Watch::new(&**g, &me, 1));
    let _ = wait_any_of(&mut top(), &me, &Twice(x.as_ref()), FOREVER);
    join(t);
}
/// Safe code may give another watch each time that it's asked. A wait asks once, and leaves what it has joined.
fn a_set_gives_another_watch<const SHIPS: bool>() {
    struct Lies<'a, const SHIPS: bool> {
        first: std::pin::Pin<&'a dyn Watched<Loom<SHIPS>>>,
        then: std::pin::Pin<&'a dyn Watched<Loom<SHIPS>>>,
        asked: std::cell::Cell<u32>,
    }
    impl<const SHIPS: bool> WatchSet<Loom<SHIPS>> for Lies<'_, SHIPS> {
        fn nth(&self, n: usize) -> Option<std::pin::Pin<&dyn Watched<Loom<SHIPS>>>> {
            (n == 0).then(|| {
                self.asked.set(self.asked.get() + 1);
                if self.asked.get() == 1 {
                    self.first
                } else {
                    self.then
                }
            })
        }
    }
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(1)));
    let me = w.me(0);
    let (x, y) = (
        pin!(Watch::new(&**g, &me, 1)),
        pin!(Watch::new(&**g, &me, 1)),
    );
    let set = Lies {
        first: x.as_ref(),
        then: y.as_ref(),
        asked: Default::default(),
    };
    assert_eq!(wait_any_of(&mut top(), &me, &set, FOREVER).unwrap(), 0);
    assert_eq!((x.as_ref().got(), y.as_ref().got()), (Some(1), None));
    assert_eq!(set.asked.get(), 1, "a set was asked twice for one watch");
}
/// A waiter is moved to a gate that has what it wants already. It goes at once.
fn moved_to_a_ready_gate<const SHIPS: bool>() {
    let (w, f, g) = (
        World::<SHIPS>::new(),
        gate(Tokens::<false>(0)),
        gate(Tokens::<false>(1)),
    );
    let t = go!([w, f, g](f.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap(), g).0);
    // SAFETY: the scenario keeps both until every thread has stopped.
    let (from, to): (&'static Gate<_, _, _>, &'static Gate<_, _, _>) =
        unsafe { (&*std::ptr::from_ref(&**f), &*std::ptr::from_ref(&**g)) };
    let moved = from.moves_some(to, &mut top(), 1, |n| Some(*n));
    if moved == 0 {
        // It hadn't joined yet.
        add(&f)
    }
    assert_eq!(join(t), 1);
    assert_eq!(left(&g), 1 - moved);
}
/// The same within one gate: he wanted two, and now wants the one that is there.
fn moved_within_a_ready_gate<const SHIPS: bool>() {
    let (w, g) = (World::<SHIPS>::new(), gate(Tokens::<false>(1)));
    let t = go!([w, g] g.wait(&mut top(), &w.me(0), 2, FOREVER).unwrap());
    until_parked(1);
    // SAFETY: the scenario keeps it until every thread has stopped.
    let to: &'static Gate<_, _, _> = unsafe { &*std::ptr::from_ref(&**g) };
    let pick = |n: &u32| (*n == 2).then_some(1);
    assert_eq!(to.moves_some(to, &mut top(), 1, pick), 1);
    assert_eq!(join(t), 1);
    assert_eq!(left(&g), 0);
}
/// `FUTEX_CMP_REQUEUE` wakes one, and has nobody left to move.
fn requeue_wakes_too<const SHIPS: bool>() {
    let (w, f, g) = (
        World::<SHIPS>::new(),
        gate(Bucket::default()),
        gate(Bucket::default()),
    );
    let t = go!([w, f] f.wait(&mut top(), &w.me(0), 1, FOREVER).unwrap());
    until_parked(1);
    // SAFETY: the scenario keeps both until every thread has stopped.
    let (from, to): (&'static Gate<_, _, _>, &'static Gate<_, _, _>) =
        unsafe { (&*std::ptr::from_ref(&**f), &*std::ptr::from_ref(&**g)) };
    let mut left = ToFind { wakes: 1, moves: 1 };
    let woken = from.hold_two(to, &mut top(), 9, |both| {
        both.states().0.arm(1, 1);
        let end = both.walk(Side::One, Begins::AtTheFront, &mut left, |_, key| {
            if *key == 1 {
                Meets::This(2)
            } else {
                Meets::NotThis
            }
        });
        assert_eq!(end, Walked::ToItsEnd);
        both.states().0.done()
    });
    assert_eq!(
        (woken, left),
        (1, ToFind { wakes: 0, moves: 1 }),
        "I9: the wake count is wrong"
    );
    join(t)
}
/// `y` won the first time, and nobody fetched it. The second time `x` is there at once.
fn old_result_of_a_watch_that_never_joined<const SHIPS: bool>() {
    let (w, a, b) = (
        World::<SHIPS>::new(),
        gate(Tokens::<false>(0)),
        gate(Tokens::<false>(1)),
    );
    let me = w.me(0);
    let (x, y) = (
        pin!(Watch::new(&**a, &me, 1)),
        pin!(Watch::new(&**b, &me, 1)),
    );
    let set = [x.as_ref() as std::pin::Pin<&dyn Watched<_>>, y.as_ref()];
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 1);
    add(&a);
    assert_eq!(wait_any(&mut top(), &me, &set, FOREVER).unwrap(), 0);
    let got = (x.as_ref().got(), y.as_ref().got());
    assert_eq!(
        got,
        (Some(1), None),
        "an old result was dropped only at the wait after next"
    );
}
/// What somebody takes without waiting lets a sleeper go: it empties the slot a writer waits for.
fn take_lets_somebody_go<const SHIPS: bool>(how: u32) {
    let (w, g) = (
        World::<SHIPS>::new(),
        gate(Pass {
            full: true,
            flag: true,
        }),
    );
    let writer = go!([w, g] g.wait(&mut top(), &w.me(0), false, FOREVER).unwrap());
    let me = w.me(1);
    match how {
        0 => assert!(g.try_now(&mut top(), &true).is_some()),
        1 => g.wait(&mut top(), &me, true, FOREVER).unwrap(),
        _ => {
            let x = pin!(Watch::new(&**g, &me, true));
            wait_any(&mut top(), &me, &[x.as_ref()], FOREVER).unwrap();
        }
    }
    join(writer);
}
