//! Somebody hears once a process has used so much CPU time (`docs/design/SLICE5.md`, 5.8, "Layer b"). The goals, the gates, the run queue and
//! the account are the real ones. Each loom thread is a CPU, and the time stands still while they meet.
//!
//! In the end each CPU does what it has been called for. After that nothing comes by itself but the time that a CPU has reckoned. So whoever
//! still works must have such a time, if anybody still waits.
//!
//! **What it can't see:** a goal that is read late. It isn't loom's, because the run queue's own code has the account. [`Goals::any`] says why
//! that is no loss.
//!
//! [`Goals::any`]: crate::bells::Goals::any
use super::platform::{Loom, Ref, cpu, drain, go, join, top, whole};
use crate::{
    bells::{Bells, Ropes, sets},
    sched::{Joins, RunQueue, Seat},
    worked::{Account, Leaves, Share},
};
use carrick_sync::{
    At, Drain, Goal, Law, Level, Locked, Meter, Node, Observer, Rang, SignalsL, TimerL, WhichWork,
};
use carrick_wire::{CpuId, Ticks};
use loom::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering::SeqCst},
};
use std::{array, cell::Cell, ptr::NonNull};

scenarios! {
    somebody_asks_beside_a_turn = asks_beside_a_turn::<SHIPS>, None;
    somebody_asks_beside_a_ring = asks_beside_a_ring::<SHIPS>, None;
    two_ask_at_once = two_ask::<SHIPS>, None;
    two_work_and_two_times_come = two_times::<SHIPS>, None;
    a_turn_begins_beside_a_ring = turn_beside_a_ring::<SHIPS>, None;
    one_that_rings_asks_again = asks_again::<SHIPS>, None;
    one_asks_again_beside_a_turn = asks_again_beside_a_turn::<SHIPS>, None;
}

struct Machine<const SHIPS: bool> {
    queue: Mutex<RunQueue>,
    account: Account,
    bells: Bells<Loom<SHIPS>>,
    now: Cell<Ticks>,
    called: [AtomicBool; 2],
    /// When each CPU looks again. It's the CPU's own until all have come to rest.
    again: [Cell<Option<Ticks>>; 2],
    threads: [(Seat, Share<core::sync::atomic::AtomicU64>); 2],
}
// SAFETY: loom runs one thread at a time. The time changes while there is only one, and `again` is each CPU's own.
unsafe impl<const SHIPS: bool> Sync for Machine<SHIPS> {}
// SAFETY: as above.
unsafe impl<const SHIPS: bool> Send for Machine<SHIPS> {}

/// A CPU of this machine.
struct OnCpu<'m, const SHIPS: bool>(&'m Machine<SHIPS>, usize);
impl<const SHIPS: bool> Ropes for OnCpu<'_, SHIPS> {
    fn queue<H: Level, R>(&self, _: &mut At<'_, H>, f: impl FnOnce(&RunQueue) -> R) -> R {
        f(&self.0.queue.lock().unwrap())
    }
    fn here(&self) -> CpuId {
        CpuId(self.1 as u32)
    }
    fn now(&self) -> Ticks {
        self.0.now.get()
    }
    fn least(&self) -> Ticks {
        Ticks(1)
    }
    fn calls(&self, CpuId(cpu): CpuId) {
        self.0.called[cpu as usize].store(true, SeqCst)
    }
}
impl<const SHIPS: bool> OnCpu<'_, SHIPS> {
    fn seat(&self) -> &Seat {
        &self.0.threads[self.1].0
    }
    /// It gets its thread, as a CPU of the kernel does.
    fn begins(&self) {
        {
            let mut queue = self.0.queue.lock().unwrap();
            // SAFETY: the machine keeps its threads.
            unsafe { queue.put_at(NonNull::from(self.seat()), Joins::AtTheEnd, || Ticks(0)) };
            let taken = queue.take(self.here(), self.now());
            assert_eq!(taken, Some(NonNull::from(self.seat())))
        }
        if self.0.account.goals.any() {
            self.looks()
        }
    }
    fn ends(&self) {
        self.0
            .queue
            .lock()
            .unwrap()
            .lets_go(self.seat(), Leaves::ToSleep, || self.now())
    }
    fn looks(&self) {
        let again = (self.0.bells).looks(&mut top().lend::<Drain>(), self, &self.0.account);
        self.0.again[self.1].set(again)
    }
    /// It does what others want of it.
    fn catches_up(&self) {
        if self.0.called[self.1].swap(false, SeqCst) {
            self.looks()
        }
        drain()
    }
}
impl<const SHIPS: bool> Machine<SHIPS> {
    /// These CPUs have had a thread of the process since the beginning.
    fn new(works: &[usize]) -> Arc<Self> {
        let new = Arc::new(Machine {
            queue: Mutex::new(RunQueue::new(2)),
            account: Account::new(),
            bells: Bells::new(),
            now: Cell::new(Ticks(0)),
            called: array::from_fn(|_| AtomicBool::new(false)),
            again: array::from_fn(|_| Cell::new(None)),
            threads: [0b01, 0b10].map(|only| (Seat::saved(only), Share::new())),
        });
        for (seat, share) in &new.threads {
            // SAFETY: the machine keeps all of them until its last thread has gone.
            unsafe { seat.worked().is_for(&new.account, share) }
        }
        for n in works {
            new.on(*n).begins()
        }
        new
    }
    fn on(&self, n: usize) -> OnCpu<'_, SHIPS> {
        OnCpu(self, n)
    }
    fn it_is(&self, now: u64) {
        self.now.set(Ticks(now))
    }
    /// The CPU asks for a time.
    fn asks(&self, n: usize, who: &Ref<Waits<SHIPS>>, when: u64) {
        who.set
            .with(&mut top(), |set, at| self.sets(n, who, set, at, when))
    }
    /// The same for whoever has the lock of its timer already.
    fn sets(
        &self,
        n: usize,
        who: &Ref<Waits<SHIPS>>,
        set: &mut Set,
        at: &mut At<'_, SignalsL>,
        when: u64,
    ) {
        set.0 = Some(Ticks(when));
        let gate = self.bells.gate(WhichWork::All);
        let ask = gate.enrol_for::<Waits<SHIPS>, _>(
            at,
            who,
            |who| &who.node,
            Goal {
                of: WhichWork::All,
                when: Ticks(when),
            },
        );
        sets(at, &self.on(n), &self.account, WhichWork::All, ask)
    }
    /// All CPUs have done what they were about to. Now nothing comes but what somebody has been called for, and what a CPU has reckoned.
    fn is_at_rest(&self, waiting: &[&Ref<Waits<SHIPS>>]) {
        while self.called.iter().any(|called| called.load(SeqCst)) {
            (0..2).for_each(|n| self.on(n).catches_up());
        }
        drain();
        let first = (waiting.iter())
            .filter_map(|who| who.set.with(&mut top(), |set, _| set.0))
            .min();
        let on = self.account.on();
        let Ticks(used) = (self.queue.lock().unwrap())
            .usage(&self.account, || self.now.get())
            .time
            .all();
        let goal = self.account.goals.at(WhichWork::All);
        let Some(Ticks(first)) = first else {
            assert!(goal.is_none(), "the goal stays at a time that is over");
            return;
        };
        let goal = goal.expect("somebody waits, and there is no goal");
        assert!(
            goal <= Ticks(first),
            "the goal is later than the first time"
        );
        assert!(
            goal >= Ticks(first),
            "the goal stays at a time that is over"
        );
        for cpu in on.each() {
            let Ticks(again) = self.again[cpu.0 as usize]
                .get()
                .expect("a CPU works on, and never looks again");
            let left = (first - used).div_ceil(2);
            assert!(again <= self.now.get().0 + left, "a CPU looks too late")
        }
    }
    fn is_over(&self, waiting: &[&Ref<Waits<SHIPS>>]) {
        for who in waiting {
            who.set.with(&mut top(), |set, at| {
                set.0 = None;
                let _it_has_rung = self.bells.gate(WhichWork::All).withdraw(at, &who.node);
            })
        }
    }
}

struct Set(Option<Ticks>);
impl Law for Set {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A timer of the process.
struct Waits<const SHIPS: bool> {
    set: Locked<Set, SignalsL, Loom<SHIPS>>,
    node: Node<Meter, TimerL, Loom<SHIPS>>,
    rung: Cell<u32>,
    /// It comes again and again, so long after the time before. Whoever lets it go sets it again at once, as `ITIMER_PROF` with an interval does.
    again: Option<(Arc<Machine<SHIPS>>, u64)>,
}
// SAFETY: loom runs one thread at a time, and `rung` changes under the lock.
unsafe impl<const SHIPS: bool> Sync for Waits<SHIPS> {}
impl<const SHIPS: bool> Waits<SHIPS> {
    fn new() -> Ref<Self> {
        Self::with(None)
    }
    fn every(machine: &Arc<Machine<SHIPS>>, every: u64) -> Ref<Self> {
        Self::with(Some((machine.clone(), every)))
    }
    fn with(again: Option<(Arc<Machine<SHIPS>>, u64)>) -> Ref<Self> {
        Ref::new(Waits {
            set: Locked::new(Set(None)),
            node: Node::new(),
            rung: Cell::new(0),
            again,
        })
    }
}
impl<const SHIPS: bool> Observer<Meter> for Waits<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, rang: Rang) {
        this.set.with(at, |set, at| {
            let when = set.0.take().expect("it rings twice");
            assert!(when <= rang.used, "it rings too early");
            this.rung.set(this.rung.get() + 1);
            if let Some((machine, every)) = &this.again {
                let _it_has_rung = machine.bells.gate(rang.of).withdraw(at, &this.node);
                // Setting a goal doesn't look at whose CPU this is.
                machine.sets(0, this, set, at, when.0 + every)
            }
        })
    }
}

/// One CPU begins a turn of the process just as another one asks. That one runs no thread of it.
fn asks_beside_a_turn<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[]);
    let who = Waits::new();
    let turn = go!([machine] {
        machine.on(1).begins();
        machine.on(1).catches_up()
    });
    machine.asks(0, &who, 10);
    join(turn);
    machine.is_at_rest(&[&who]);
    machine.is_over(&[&who])
}
/// Both work. The first CPU rings for a time that has come, and the second one asks for a later one.
fn asks_beside_a_ring<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0, 1]);
    let (rings, later) = (Waits::new(), Waits::new());
    machine.asks(0, &rings, 10);
    (0..2).for_each(|n| machine.on(n).catches_up());
    machine.it_is(5);
    let asks = go!([machine, later] {
        machine.asks(1, &later, 30);
        machine.on(1).catches_up()
    });
    machine.on(0).looks();
    machine.on(0).catches_up();
    join(asks);
    machine.is_at_rest(&[&rings, &later]);
    assert_eq!(rings.rung.get(), 1, "its time has come");
    machine.is_over(&[&rings, &later])
}
/// The time that comes first counts, whoever has the last word.
fn two_ask<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0, 1]);
    let (early, late) = (Waits::new(), Waits::new());
    let asks = go!([machine, late] {
        machine.asks(1, &late, 30);
        machine.on(1).catches_up()
    });
    machine.asks(0, &early, 20);
    machine.on(0).catches_up();
    join(asks);
    machine.is_at_rest(&[&early, &late]);
    machine.is_over(&[&early, &late])
}
/// Both work, and look at one moment: a time has come. Another one is still to come. While one CPU rings there is no goal, and the other one may look
/// just then.
fn two_times<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0, 1]);
    let (first, second) = (Waits::new(), Waits::new());
    machine.asks(0, &first, 10);
    machine.asks(0, &second, 30);
    (0..2).for_each(|n| machine.on(n).catches_up());
    machine.it_is(5);
    let other = go!([machine] {
        machine.on(1).looks();
        machine.on(1).catches_up()
    });
    machine.on(0).looks();
    machine.on(0).catches_up();
    join(other);
    machine.is_at_rest(&[&first, &second]);
    assert_eq!(first.rung.get(), 1, "its time has come");
    machine.is_over(&[&first, &second])
}
/// The first CPU rings, and its thread goes to sleep. The second one begins a turn meanwhile. From then on it's the only one that works.
fn turn_beside_a_ring<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0]);
    let (first, second) = (Waits::new(), Waits::new());
    machine.asks(0, &first, 10);
    machine.asks(0, &second, 30);
    machine.on(0).catches_up();
    machine.it_is(10);
    let turn = go!([machine] {
        machine.on(1).begins();
        machine.on(1).catches_up()
    });
    machine.on(0).looks();
    machine.on(0).ends();
    join(turn);
    machine.is_at_rest(&[&first, &second]);
    assert_eq!(first.rung.get(), 1, "its time has come");
    machine.is_over(&[&first, &second])
}
/// Both work, and look at one moment: a time has come. Whichever CPU lets the timer go asks for its next time, and both go by that.
fn asks_again<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0, 1]);
    let who = Waits::every(&machine, 20);
    machine.asks(0, &who, 10);
    (0..2).for_each(|n| machine.on(n).catches_up());
    machine.it_is(5);
    let other = go!([machine] {
        machine.on(1).looks();
        machine.on(1).catches_up()
    });
    machine.on(0).looks();
    machine.on(0).catches_up();
    join(other);
    machine.is_at_rest(&[&who]);
    assert_eq!(who.rung.get(), 1, "its time has come");
    machine.is_over(&[&who])
}
/// The first CPU lets it go, and its thread goes to sleep. The second one begins a turn meanwhile, and finds the next time or is called for it.
fn asks_again_beside_a_turn<const SHIPS: bool>() {
    let machine = Machine::<SHIPS>::new(&[0]);
    let who = Waits::every(&machine, 20);
    machine.asks(0, &who, 10);
    machine.on(0).catches_up();
    machine.it_is(10);
    let turn = go!([machine] {
        machine.on(1).begins();
        machine.on(1).catches_up()
    });
    machine.on(0).looks();
    machine.on(0).catches_up();
    machine.on(0).ends();
    join(turn);
    machine.is_at_rest(&[&who]);
    assert_eq!(who.rung.get(), 1, "its time has come");
    machine.is_over(&[&who])
}
