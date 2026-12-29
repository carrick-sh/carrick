//! A program moves another one off a CPU, and waits there until it has gone: [`RunQueue::visits`]. This is the run queue of `sched.rs`
//! itself. Each loom thread is a CPU, and does what `Desk::turn`, `restrict` and `leaves` do with it.
//!
//! What must hold: once the call has returned, the other program does nothing more of its own on the CPU that it was kept from, unless
//! somebody has given that back. And each call returns.
//!
//! **What it can't see:** a sleep, and a long call. A thread that sleeps or ends lets go of its CPU in the same way as one that gives way.
//! An alarm that is set always rings.
use crate::{
    sched::{Joins, PutAction, Question, Rest, RunQueue, Seat, Wakes},
    worked::Leaves,
};
use carrick_wire::{CpuId, Ticks};
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{Thread, current, park, spawn, yield_now},
};
use std::{
    ptr::NonNull,
    sync::{Arc, OnceLock},
};

carrick_model::scenarios! {
    one_that_computes_is_moved = one_that_computes, Some(3);
    one_that_is_on_its_way_is_moved = one_on_its_way, Some(3);
    two_move_each_other = two_each_other, Some(3);
    a_third_cpu_has_nothing_to_do = beside_an_idle_cpu, Some(1);
    two_move_the_same_one = two_the_same, Some(1);
    somebody_gives_the_cpu_back = given_back, Some(1);
    whoever_waits_is_moved_too = the_visitor_is_moved, Some(1);
    whoever_waits_is_killed = the_visitor_is_killed, Some(1);
}

const ONLY_0: u64 = 0b001;
const ONLY_1: u64 = 0b010;
const ONLY_2: u64 = 0b100;
const ZERO_AND_ONE: u64 = 0b011;
const ALL: u64 = 0b111;

/// What a program does.
#[derive(Clone, Copy)]
enum Does {
    /// It computes until all calls have returned.
    Computes,
    /// It calls once, and ends.
    Moves { whom: usize, to: u64 },
    /// It ends the other one.
    Kills(usize),
}
struct Program {
    seat: Seat,
    does: Does,
}
/// Where a program is in what it does.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Begins,
    /// It has moved the other one, and waited on this CPU.
    HasBeenOn(usize),
    /// It goes back to where it may run, and then its call is over.
    GoesBack,
}
struct Seen {
    /// So many calls are to come back.
    calls: usize,
    steps: Vec<Step>,
    /// How often this program has been moved. The queue's lock is held too.
    moves: Vec<usize>,
    /// The last call that moved this program has returned, and it may only run here.
    told: Vec<u64>,
    killed: Vec<bool>,
}
struct Machine<const CPUS: usize> {
    queue: Mutex<RunQueue>,
    pending: [AtomicBool; CPUS],
    names: OnceLock<Vec<Thread>>,
    gate: Mutex<()>,
    programs: Vec<Program>,
    seen: Mutex<Seen>,
}
/// How a thread leaves its CPU.
enum Left {
    GivesWay,
    Visits { whom: usize, on: CpuId },
    Gone,
}

impl<const CPUS: usize> Machine<CPUS> {
    fn new(programs: &[(u64, Does)]) -> Arc<Self> {
        let is_call = |(_, does): &&(u64, Does)| !matches!(does, Does::Computes);
        Arc::new(Machine {
            queue: Mutex::new(RunQueue::new(CPUS as u32)),
            pending: [(); CPUS].map(|()| AtomicBool::new(false)),
            names: OnceLock::new(),
            gate: Mutex::new(()),
            programs: (programs.iter())
                .map(|(may_run_on, does)| Program {
                    seat: Seat::saved(*may_run_on),
                    does: *does,
                })
                .collect(),
            seen: Mutex::new(Seen {
                calls: programs.iter().filter(is_call).count(),
                steps: vec![Step::Begins; programs.len()],
                moves: vec![0; programs.len()],
                told: vec![u64::MAX; programs.len()],
                killed: vec![false; programs.len()],
            }),
        })
    }
    /// The first programs have a CPU each already, and the others wait in the queue. This thread is CPU 0.
    fn begins_with(self: &Arc<Self>, running: usize) {
        let mut queue = self.queue.lock().unwrap();
        for n in 0..self.programs.len() {
            let seat = NonNull::from(&self.programs[n].seat);
            // SAFETY: it is saved, and only this puts it there. Nobody sleeps yet.
            let _nobody = unsafe { queue.put(seat, Joins::AtTheEnd) };
            if n < running {
                let taken = queue.take(CpuId(n as u32), Ticks(0));
                assert_eq!(taken, Some(seat), "each CPU has its program");
            }
        }
        drop(queue);
        let gate = self.gate.lock().unwrap();
        let (mut names, mut others) = (vec![current()], Vec::new());
        for id in 1..CPUS {
            let machine = self.clone();
            let cpu = spawn(move || {
                drop(machine.gate.lock().unwrap());
                machine.cpu(id, (id < running).then_some(id))
            });
            names.push(cpu.thread().clone());
            others.push(cpu)
        }
        assert!(self.names.set(names).is_ok(), "they have names already");
        drop(gate);
        self.cpu(0, (running > 0).then_some(0));
        others.into_iter().for_each(|other| other.join().unwrap());
        assert_eq!(self.seen.lock().unwrap().calls, 0, "a call never returned");
    }
    fn is_over(&self) -> bool {
        self.seen.lock().unwrap().calls == 0
    }
    fn wake(&self, cpu: CpuId) {
        self.pending[cpu.0 as usize].store(true, SeqCst);
        self.names.get().expect("no CPU runs before that")[cpu.0 as usize].unpark()
    }
    fn hears(&self, id: usize) -> bool {
        self.pending[id].swap(false, SeqCst)
    }
    fn waits(&self, id: usize) {
        if !self.pending[id].fetch_or(false, SeqCst) && !self.is_over() {
            park()
        }
    }
    /// `Desk::turn` and `Desk::next`.
    fn cpu(&self, id: usize, mut has: Option<usize>) {
        let cpu = CpuId(id as u32);
        loop {
            let mut alarm = false;
            let n = match has.take() {
                Some(n) => n,
                None if self.is_over() => return,
                None => {
                    self.hears(id);
                    let (seat, rings) = {
                        let mut queue = self.queue.lock().unwrap();
                        (queue.take(cpu, Ticks(0)), queue.needs_alarm(cpu))
                    };
                    alarm = rings;
                    let Some(seat) = seat else {
                        self.sleeps(id);
                        continue;
                    };
                    (self.programs.iter())
                        .position(|program| seat == NonNull::from(&program.seat))
                        .expect("one of ours")
                }
            };
            let left = self.run(n, id, alarm);
            let seat = NonNull::from(&self.programs[n].seat);
            let mut queue = self.queue.lock().unwrap();
            let wakes = match left {
                Left::GivesWay => {
                    // SAFETY: it has just left this CPU, and only this puts it there.
                    unsafe { queue.put(seat, Joins::AtTheEnd) }
                }
                Left::Visits { whom, on } => {
                    let is_killed = self.seen.lock().unwrap().killed[n];
                    let of = &self.programs[whom].seat;
                    // SAFETY: as above, and the machine keeps its programs.
                    if is_killed || !unsafe { queue.visits(seat, of, on, || Ticks(0)) } {
                        has = Some(n)
                    }
                    None
                }
                Left::Gone => {
                    // SAFETY: the machine keeps its programs.
                    queue.lets_go(unsafe { seat.as_ref() }, Leaves::ForGood, || Ticks(0));
                    None
                }
            };
            drop(queue);
            wakes.into_iter().for_each(|cpu| self.wake(cpu));
        }
    }
    fn sleeps(&self, id: usize) {
        let cpu = CpuId(id as u32);
        let rest = (self.queue.lock().unwrap()).sleep(
            cpu,
            Wakes::IfAnotherWants,
            0,
            |_: CpuId| false,
            Question::No,
        );
        if rest == Rest::No {
            return;
        }
        while !self.pending[id].fetch_or(false, SeqCst) && !self.is_over() {
            park()
        }
        self.queue.lock().unwrap().awake(cpu)
    }
    fn run(&self, n: usize, id: usize, alarm: bool) -> Left {
        self.programs[n].seat.is_on(CpuId(id as u32));
        match self.programs[n].does {
            Does::Computes => self.computes(n, id, alarm),
            Does::Kills(whom) => {
                self.seen.lock().unwrap().killed[whom] = true;
                let seat = NonNull::from(&self.programs[whom].seat);
                // SAFETY: the machine keeps its programs.
                let (looks, wakes) = unsafe { self.queue.lock().unwrap().hurry(seat) };
                assert!(wakes.is_none(), "nobody owes a wake here");
                if looks {
                    (0..CPUS).for_each(|cpu| self.wake(CpuId(cpu as u32)))
                }
                self.is_done()
            }
            Does::Moves { whom, to } => self.moves(n, id, whom, to),
        }
    }
    /// The last look before the program, and then a step of its own.
    fn computes(&self, n: usize, id: usize, mut alarm: bool) -> Left {
        loop {
            if self.hears(id) || alarm {
                match self.looks(n, id) {
                    None => {
                        // Or two programs could take turns for ever, and no other CPU would come.
                        yield_now();
                        return Left::GivesWay;
                    }
                    Some(pays) => alarm = pays == PutAction::ArmOwnSlice,
                }
            }
            {
                let seen = self.seen.lock().unwrap();
                assert!(
                    seen.told[n] & 1 << id != 0,
                    "a call has returned, and the program goes on where it may not"
                );
                if seen.calls == 0 {
                    return Left::Gone;
                }
            }
            if !alarm {
                self.waits(id)
            }
        }
    }
    fn looks(&self, n: usize, id: usize) -> Option<PutAction> {
        let mut queue = self.queue.lock().unwrap();
        queue.leaves(CpuId(id as u32), &self.programs[n].seat)
    }
    /// `sched_setaffinity` for somebody else. The CPU may put it down twice before it returns.
    fn moves(&self, n: usize, id: usize, whom: usize, to: u64) -> Left {
        let (step, killed) = {
            let seen = self.seen.lock().unwrap();
            (seen.steps[n], seen.killed[n])
        };
        if killed {
            return self.is_done();
        }
        let next = match step {
            Step::Begins => {
                let seat = NonNull::from(&self.programs[whom].seat);
                let (wakes, still_on, nth) = {
                    let mut queue = self.queue.lock().unwrap();
                    let mut seen = self.seen.lock().unwrap();
                    seen.moves[whom] += 1;
                    seen.told[whom] = u64::MAX;
                    // SAFETY: the machine keeps its programs.
                    let (wakes, still_on) = unsafe { queue.moves(seat, to, CpuId(id as u32)) };
                    (wakes, still_on, seen.moves[whom])
                };
                wakes.into_iter().for_each(|cpu| self.wake(cpu));
                match still_on {
                    Some(on) => {
                        self.seen.lock().unwrap().steps[n] = Step::HasBeenOn(nth);
                        return Left::Visits { whom, on };
                    }
                    None => Step::HasBeenOn(nth),
                }
            }
            step @ (Step::HasBeenOn(_) | Step::GoesBack) => step,
        };
        let queue = self.queue.lock().unwrap();
        let may_stay = queue.may_run_on(&self.programs[n].seat, CpuId(id as u32));
        let mut seen = self.seen.lock().unwrap();
        if let Step::HasBeenOn(nth) = next
            && seen.moves[whom] == nth
        {
            seen.told[whom] = to
        }
        if !may_stay {
            assert!(
                next != Step::GoesBack,
                "it goes back to a CPU that it may not have"
            );
            seen.steps[n] = Step::GoesBack;
            return Left::GivesWay;
        }
        drop((queue, seen));
        self.is_done()
    }
    fn is_done(&self) -> Left {
        let mut seen = self.seen.lock().unwrap();
        seen.calls -= 1;
        let is_last = seen.calls == 0;
        drop(seen);
        if is_last {
            let names = self.names.get().expect("no CPU runs before that");
            names.iter().for_each(Thread::unpark);
        }
        Left::Gone
    }
}

/// It has CPU 0, and the caller has the other one.
fn one_that_computes() {
    Machine::<2>::new(&[(ZERO_AND_ONE, Does::Computes), (ONLY_1, moves(0, ONLY_1))]).begins_with(2)
}
fn moves(whom: usize, to: u64) -> Does {
    Does::Moves { whom, to }
}
/// It waits for a CPU, or CPU 0 has just taken it.
fn one_on_its_way() {
    let machine = Machine::<2>::new(&[(ONLY_1, moves(1, ONLY_1)), (ZERO_AND_ONE, Does::Computes)]);
    machine.begins_with(0)
}
/// Each sends the other one to its own CPU.
fn two_each_other() {
    Machine::<2>::new(&[(ONLY_0, moves(1, ONLY_0)), (ONLY_1, moves(0, ONLY_1))]).begins_with(2)
}
/// CPU 2 could take whoever waits for CPU 0.
fn beside_an_idle_cpu() {
    Machine::<3>::new(&[(ZERO_AND_ONE, Does::Computes), (ALL, moves(0, ONLY_1))]).begins_with(2)
}
fn two_the_same() {
    Machine::<3>::new(&[
        (ALL, Does::Computes),
        (ONLY_1, moves(0, ONLY_1)),
        (ONLY_2, moves(0, ONLY_2)),
    ])
    .begins_with(3)
}
fn given_back() {
    Machine::<3>::new(&[
        (ZERO_AND_ONE, Does::Computes),
        (ONLY_1, moves(0, ONLY_1)),
        (ONLY_2, moves(0, ZERO_AND_ONE)),
    ])
    .begins_with(3)
}
/// The first caller goes to CPU 0. Meanwhile somebody says where it may run afterwards.
fn the_visitor_is_moved() {
    Machine::<3>::new(&[
        (ZERO_AND_ONE, Does::Computes),
        (ONLY_1, moves(0, ONLY_1)),
        (ONLY_2, moves(1, ONLY_2)),
    ])
    .begins_with(3)
}
fn the_visitor_is_killed() {
    Machine::<3>::new(&[
        (ZERO_AND_ONE, Does::Computes),
        (ONLY_1, moves(0, ONLY_1)),
        (ONLY_2, Does::Kills(1)),
    ])
    .begins_with(3)
}
