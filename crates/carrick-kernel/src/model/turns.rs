//! Who gets a CPU: the run queue of `sched.rs` itself, between CPUs that take threads out, sleep, are interrupted and hear their
//! alarm. Each loom thread is a CPU, and the last one makes the calls. There are no stacks, spaces or gates here.
//!
//! A program can also wake others in a call. Then its CPU may owe the wake (#5236), and pays before the program goes on. After each hold
//! of the queue the rules about that are checked: [`RunQueue::check_nobody_is_left`] and [`RunQueue::check_its_wait`].
//!
//! **What it can't see:** how long a slice is, and what a CPU does between two looks at the queue. An alarm that is set always rings.
use crate::sched::{Arrival, Goes, Joins, PutAction, Question, Rest, RunQueue, Seat, Wakes};
use carrick_wire::CpuId;
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{Thread, current, park, spawn, yield_now},
};
use std::{
    mem,
    ptr::NonNull,
    sync::{Arc, OnceLock},
};

carrick_model::scenarios! {
    a_thread_is_moved_wherever_it_is = moved_wherever_it_is, Some(2);
    a_thread_is_woken_beside_its_move = woken_beside_its_move, Some(1);
    a_bound_thread_ends_the_turn_of_a_common_one = bound_beside_common, Some(2);
    two_bound_threads_share_their_cpu = two_bound, Some(2);
    an_arrival_beside_a_slices_end = arrival_beside_slices_end, Some(1);
    a_kill_beside_a_move = kill_beside_move, Some(1);
    an_idle_cpu_beside_two_of_three = idle_beside_two_of_three, Some(1);
    a_late_interrupt = late_interrupt, Some(1);
    a_new_thread_beside_a_move = new_thread_beside_move, Some(1);
    the_waker_sleeps = waker_sleeps, Some(3);
    the_waker_goes_on = waker_goes_on, Some(3);
    one_wakes_two_beside_two_sleepers = one_wakes_two, Some(1);
    two_wakers_owe = two_owe, Some(1);
    the_owed_one_is_killed_as_a_cpu_comes = owed_is_killed, Some(1);
    a_bound_one_goes_before_the_owed_one = bound_before_owed, Some(1);
    a_waker_sleeps_and_the_other_may_not_run_there = woken_is_bound, Some(3);
    an_interrupt_beside_a_debt = interrupt_beside_debt, Some(1);
    the_waker_is_moved_off_its_cpu = waker_is_moved, Some(1);
    a_cpu_runs_out_of_work_beside_a_debt = idle_beside_debt, Some(1);
    the_owed_one_is_moved = owed_is_moved, Some(1);
    the_owed_one_may_run_on_two_of_three = owed_for_two_of_three, Some(1);
    an_arrival_beside_a_turn_that_has_just_begun = arrival_beside_a_new_turn, Some(2);
    a_kill_beside_a_turn_that_has_just_begun = kill_beside_a_new_turn, Some(1);
}

const BOTH: u64 = 0b11;
const ONLY_0: u64 = 0b01;
const ONLY_1: u64 = 0b10;
const ZERO_AND_ONE: u64 = 0b011;

/// A program that computes, and ends by itself only once this is so.
#[derive(Clone, Copy)]
enum Until {
    /// It has been moved, and is where it may be.
    Moved,
    /// So many programs have had a turn.
    HadATurn(usize),
    /// The same, and it gets on in each turn only once an alarm has rung: `turn.rs`.
    GetsOnLate(usize),
    /// It runs once and never gives way before ending (checks that a late interrupt doesn't end its turn).
    NoSpuriousYield,
    /// First it wakes the next `who` programs of the list, in one call, and then `HadATurn`.
    HasWoken { who: usize, all: usize },
    /// It wakes the next one, and sleeps in the same call.
    WakesAndSleeps,
    /// The same, and it also wakes the one after that, which goes first.
    WakesTwoAndSleeps,
}
struct Program {
    seat: Seat,
    until: Until,
    runs: AtomicBool,
    had_a_turn: AtomicBool,
    killed: AtomicBool,
    /// Used wherever the seat's own CPU number is, which isn't loom's. Without it loom doesn't try both orders.
    has_come: AtomicBool,
}
struct Machine<const CPUS: usize> {
    queue: Mutex<RunQueue>,
    /// [`CpuHead::pending`](carrick_arch::CpuHead::pending).
    pending: [AtomicBool; CPUS],
    /// Written before any CPU begins, so no order depends on it.
    names: OnceLock<Vec<Thread>>,
    /// Whoever holds it keeps the CPUs from their first step.
    gate: Mutex<()>,
    programs: Vec<Program>,
    /// What the programs see in their memory. Behind a lock, because loom lets a load find an old value for ever.
    memory: Mutex<Seen<CPUS>>,
}
/// What a CPU has to do before its program goes on, after a call.
#[derive(Default)]
struct Before {
    owes: bool,
    alarm: bool,
}
#[derive(PartialEq)]
enum Look {
    Leaves,
    Stays { alarm: bool },
}
struct Seen<const CPUS: usize> {
    moved: bool,
    had_a_turn: usize,
    left: usize,
    /// If this is there, the machine is over once so many programs have had a turn: no debt is left then.
    enough: Option<usize>,
    spurious_yields: usize,
    /// These CPUs sleep, and only an interrupt or the end concerns them.
    asleep: [bool; CPUS],
}
impl<const CPUS: usize> Seen<CPUS> {
    fn is_over(&self) -> bool {
        self.left == 0 || self.enough.is_some_and(|enough| self.had_a_turn >= enough)
    }
}
impl<const CPUS: usize> Machine<CPUS> {
    fn new(programs: &[(u64, Until)]) -> Arc<Machine<CPUS>> {
        let programs: Vec<_> = (programs.iter())
            .map(|(may_run_on, until)| Program {
                seat: Seat::saved(*may_run_on),
                until: *until,
                runs: AtomicBool::new(false),
                had_a_turn: AtomicBool::new(false),
                killed: AtomicBool::new(false),
                has_come: AtomicBool::new(false),
            })
            .collect();
        Arc::new(Machine {
            queue: Mutex::new(RunQueue::new(CPUS as u32)),
            pending: [(); CPUS].map(|()| AtomicBool::new(false)),
            names: OnceLock::new(),
            gate: Mutex::new(()),
            memory: Mutex::new(Seen {
                moved: false,
                had_a_turn: 0,
                left: programs.len(),
                enough: None,
                spurious_yields: 0,
                asleep: [false; CPUS],
            }),
            programs,
        })
    }
    /// All CPUs do their work, and this one makes the calls.
    fn whole(self: &Arc<Self>, calls: impl FnOnce()) {
        let gate = self.gate.lock().unwrap();
        let cpus: Vec<_> = (0..CPUS)
            .map(|id| {
                let machine = self.clone();
                spawn(move || {
                    drop(machine.gate.lock().unwrap());
                    machine.cpu(id)
                })
            })
            .collect();
        self.are(cpus.iter().map(|cpu| cpu.thread().clone()).collect());
        drop(gate);
        calls();
        cpus.into_iter().for_each(|cpu| cpu.join().unwrap());
        assert_eq!(self.memory.lock().unwrap().left, 0, "a program never ended");
    }
    fn are(&self, names: Vec<Thread>) {
        assert!(self.names.set(names).is_ok(), "they have names already")
    }
    /// As [`whole`](Self::whole), but it begins in the middle: these programs have a CPU each, from the first CPU on, and the others
    /// sleep. So nearly all orders are about what comes after that. If there are calls, the next CPU makes them, and then looks for work
    /// like the others. This thread is CPU 0. It's over once each program has had a turn and the calls are done: no debt is left then.
    fn from_the_middle(self: &Arc<Self>, running: &[usize], calls: Option<fn(&Self)>) {
        for (id, n) in running.iter().enumerate() {
            let cpu = CpuId(id as u32);
            let seat = NonNull::from(&self.programs[*n].seat);
            // SAFETY: it is saved, and only this puts it there. No CPU sleeps yet, and this one takes it now.
            let _nobody = self.hold(|queue| unsafe { queue.put(seat, Joins::AtTheEnd) });
            let taken = self.hold(|queue| queue.takes(cpu).0);
            assert_eq!(taken, Some(seat), "each CPU has its program");
        }
        let first_asleep = running.len() + usize::from(calls.is_some());
        for id in first_asleep..CPUS {
            let rest = self.hold(|queue| {
                queue.sleep(
                    CpuId(id as u32),
                    Wakes::IfAnotherWants,
                    0,
                    |_| false,
                    Question::No,
                )
            });
            assert!(rest != Rest::No, "nobody waits yet")
        }
        // The arrivals above have interrupted a CPU, and it has looked since.
        for (id, n) in running.iter().enumerate() {
            assert!(self.looks(*n, id, Arrival::MayEndIt) == Look::Stays { alarm: false })
        }
        let enough = Some(self.programs.len());
        self.memory.lock().unwrap().enough = enough.filter(|_| calls.is_none());
        let goes_on = move |machine: &Self, id: usize, first: Option<usize>| {
            match (first, calls) {
                (Some(n), _) => machine.has(n, id, false),
                (None, Some(calls)) if id + 1 == first_asleep => {
                    calls(machine);
                    machine.memory.lock().unwrap().enough = enough;
                    machine.memory_changed()
                }
                (None, _) => machine.sleeps(id),
            }
            machine.cpu(id)
        };
        let first = |id: usize| running.get(id).copied();
        let gate = self.gate.lock().unwrap();
        let (mut others, mut names) = (Vec::new(), vec![current()]);
        for id in 1..CPUS {
            let (machine, first) = (self.clone(), first(id));
            let cpu = spawn(move || {
                drop(machine.gate.lock().unwrap());
                goes_on(&machine, id, first)
            });
            names.push(cpu.thread().clone());
            others.push(cpu)
        }
        self.are(names);
        drop(gate);
        goes_on(self, 0, first(0));
        others.into_iter().for_each(|other| other.join().unwrap());
        assert!(
            self.memory.lock().unwrap().is_over(),
            "a program never ended"
        );
    }
    /// As `Arch::wake`.
    fn wake(&self, cpu: CpuId) {
        self.pending[cpu.0 as usize].store(true, SeqCst);
        self.names()[cpu.0 as usize].unpark()
    }
    fn names(&self) -> &[Thread] {
        self.names.get().expect("no CPU runs before that")
    }
    /// The same as `hears`, and it stays so. Loom lets a mere load find an old value for ever.
    fn is_interrupted(&self, id: usize) -> bool {
        self.pending[id].fetch_or(false, SeqCst)
    }
    /// Has anybody interrupted this CPU since it last asked?
    fn hears(&self, id: usize) -> bool {
        self.pending[id].swap(false, SeqCst)
    }
    /// A program that computes sees what others write, and needs no interrupt for that.
    fn memory_changed(&self) {
        let (is_over, asleep) = {
            let seen = self.memory.lock().unwrap();
            (seen.is_over(), seen.asleep)
        };
        for (cpu, sleeps) in self.names().iter().zip(asleep) {
            if is_over || !sleeps {
                cpu.unpark()
            }
        }
    }
    fn queue(&self, n: usize) {
        let joins = if self.programs[n].killed.load(SeqCst) {
            Joins::AtTheFront
        } else {
            Joins::AtTheEnd
        };
        self.queue_as(n, joins)
    }
    fn queue_as(&self, n: usize, joins: Joins) {
        let seat = NonNull::from(&self.programs[n].seat);
        // SAFETY: it is saved, and only this puts it there.
        let wakes = self.hold(|queue| unsafe { queue.put(seat, joins) });
        wakes.into_iter().for_each(|cpu| self.wake(cpu))
    }
    /// The queue, for one hold.
    fn hold<R>(&self, f: impl FnOnce(&mut RunQueue) -> R) -> R {
        let mut queue = self.queue.lock().unwrap();
        let r = f(&mut queue);
        queue.check_nobody_is_left();
        for program in &self.programs {
            queue.check_its_wait(&program.seat)
        }
        r
    }
    /// Program `n` is on this CPU, and wakes the next `who` of them in a call.
    fn call(&self, n: usize, who: usize, id: usize) -> Before {
        let mut before = Before::default();
        for other in n + 1..=n + who {
            if self.programs[other].killed.load(SeqCst) {
                self.queue(other);
                continue;
            }
            let seat = NonNull::from(&self.programs[other].seat);
            let cpu = CpuId(id as u32);
            let action = self.hold(|queue| {
                let owes = queue.owes_a_wake(cpu);
                // SAFETY: it sleeps, and only this wakes it.
                let action = unsafe { queue.put_by_call(seat, cpu) };
                // One that was killed since is owed no more.
                let owes_too = matches!(action, PutAction::Owes { .. });
                assert!(!(owes && owes_too), "a CPU owes two wakes");
                action
            });
            match action {
                PutAction::Wake(cpu) => self.wake(cpu),
                PutAction::ArmOwnSlice => before.alarm = true,
                PutAction::Owes { .. } => before.owes = true,
                PutAction::Nothing => {}
            }
        }
        before
    }
    /// The last look before the program. Says whether it leaves, or whether its CPU sets an alarm.
    fn looks(&self, n: usize, id: usize, arrival: Arrival) -> Look {
        let seat = &self.programs[n].seat;
        let cpu = CpuId(id as u32);
        let pays = self.hold(|queue| {
            let may_stay = queue.may_run_on(seat, cpu) && !queue.others_wait_for(cpu);
            if arrival == Arrival::HasToWait
                && let Goes::StaysForNow(pays) = queue.goes(cpu, seat, arrival)
            {
                assert!(
                    !queue.a_prompt_one_is_first(cpu),
                    "a killed thread waits for somebody else's turn"
                );
                assert!(
                    queue.needs_alarm(cpu),
                    "a thread waits, and nobody comes for it"
                );
                return Some((pays, true));
            }
            let pays = queue.leaves(cpu, seat);
            assert!(
                pays.is_some() || !may_stay,
                "a program leaves its CPU for the one that it has woken"
            );
            pays.map(|pays| (pays, false))
        });
        match pays {
            None => Look::Leaves,
            Some((PutAction::Wake(other), waits)) => {
                self.wake(other);
                Look::Stays { alarm: waits }
            }
            Some((pays, waits)) => Look::Stays {
                alarm: waits || pays == PutAction::ArmOwnSlice,
            },
        }
    }
    fn restrict(&self, n: usize, to: u64) {
        let seat = NonNull::from(&self.programs[n].seat);
        let wakes = self.hold(|queue| {
            self.programs[n].has_come.load(SeqCst);
            // SAFETY: the machine keeps its programs.
            unsafe { queue.restrict(seat, to) }
        });
        wakes.into_iter().for_each(|cpu| self.wake(cpu));
        self.memory.lock().unwrap().moved = true;
        self.memory_changed()
    }
    fn kill(&self, n: usize) {
        self.programs[n].killed.store(true, SeqCst);
        let seat = NonNull::from(&self.programs[n].seat);
        // SAFETY: the machine keeps its programs.
        let (looks, wakes) = self.hold(|queue| unsafe { queue.hurry(seat) });
        wakes.into_iter().for_each(|cpu| self.wake(cpu));
        if looks {
            // In the real kernel, `hurry` sets `came` on the calling CPU or wakes an allowed CPU.
            for cpu in 0..CPUS {
                self.wake(CpuId(cpu as u32));
            }
        }
        self.memory_changed()
    }
    /// `Desk::turn` and `Desk::next`.
    fn cpu(&self, id: usize) {
        let cpu = CpuId(id as u32);
        while !self.memory.lock().unwrap().is_over() {
            self.hears(id);
            let (seat, alarm, wakes) = self.hold(|queue| {
                let (seat, wakes) = queue.takes(cpu);
                assert!(
                    !queue.owes_a_wake(cpu),
                    "a CPU has another thread, and still owes the last one's wake"
                );
                if let Some(seat) = seat {
                    // SAFETY: the machine keeps its programs.
                    let may = queue.may_run_on(unsafe { seat.as_ref() }, cpu);
                    let n = (self.programs.iter())
                        .position(|program| seat == NonNull::from(&program.seat))
                        .expect("one of ours");
                    // Killed threads go to the common line regardless of their mask (point 7).
                    if !self.programs[n].killed.load(SeqCst) {
                        assert!(may, "a CPU takes a thread that may not run there");
                    }
                }
                (seat, queue.needs_alarm(cpu), wakes)
            });
            wakes.into_iter().for_each(|cpu| self.wake(cpu));
            if let Some(seat) = seat {
                let n = (self.programs.iter())
                    .position(|program| seat == NonNull::from(&program.seat))
                    .expect("one of ours");
                self.has(n, id, alarm);
                continue;
            }
            let nobody_waits = |_| false;
            let rest = self.hold(|queue| {
                queue.sleep(cpu, Wakes::IfAnotherWants, 0, nobody_waits, Question::No)
            });
            if rest == Rest::No {
                continue;
            }
            self.sleeps(id)
        }
    }
    fn sleeps(&self, id: usize) {
        let is_over = || {
            let mut seen = self.memory.lock().unwrap();
            seen.asleep[id] = true;
            seen.is_over()
        };
        while !self.is_interrupted(id) && !is_over() {
            park()
        }
        self.memory.lock().unwrap().asleep[id] = false;
        self.hold(|queue| queue.awake(CpuId(id as u32)))
    }
    /// It has this CPU now, and then goes behind the others, or has ended.
    fn has(&self, n: usize, id: usize, alarm: bool) {
        if self.run(n, id, alarm) {
            self.queue(n)
        }
    }
    /// Says whether it goes behind the others. If not, it has ended.
    fn run(&self, n: usize, id: usize, mut alarm: bool) -> bool {
        let program = &self.programs[n];
        assert!(!program.runs.swap(true, SeqCst), "two CPUs run one thread");
        program.has_come.swap(true, SeqCst);
        program.seat.is_on(CpuId(id as u32));
        let is_first = !program.had_a_turn.swap(true, SeqCst);
        if is_first {
            self.memory.lock().unwrap().had_a_turn += 1;
            self.memory_changed()
        }
        // It wakes the others once, on its first turn.
        let Before {
            mut owes,
            alarm: set,
        } = match program.until {
            Until::HasWoken { who, .. } if is_first => self.call(n, who, id),
            Until::WakesAndSleeps | Until::WakesTwoAndSleeps => {
                self.call(n, 1, id);
                if let Until::WakesTwoAndSleeps = program.until {
                    self.queue_as(n + 2, Joins::AtTheFront)
                }
                program.runs.store(false, SeqCst);
                self.memory.lock().unwrap().left -= 1;
                self.memory_changed();
                return false;
            }
            Until::Moved
            | Until::HadATurn(_)
            | Until::GetsOnLate(_)
            | Until::NoSpuriousYield
            | Until::HasWoken { .. } => Before::default(),
        };
        alarm |= set;
        let mut arrival = if matches!(program.until, Until::GetsOnLate(_)) {
            Arrival::HasToWait
        } else {
            Arrival::MayEndIt
        };
        let gives_way = loop {
            // Each turn has at least one step, however short a slice is.
            let ends = if program.killed.load(SeqCst) || self.memory.lock().unwrap().is_over() {
                true
            } else {
                match program.until {
                    Until::Moved => {
                        // In this order, or it would be asked about a place that it had before.
                        let moved = self.memory.lock().unwrap().moved;
                        let queue = self.queue.lock().unwrap();
                        moved && queue.may_run_on(&program.seat, CpuId(id as u32))
                    }
                    Until::HasWoken { all, .. } | Until::HadATurn(all) | Until::GetsOnLate(all) => {
                        self.memory.lock().unwrap().had_a_turn >= all
                    }
                    Until::WakesAndSleeps | Until::WakesTwoAndSleeps => unreachable!("it sleeps"),
                    Until::NoSpuriousYield => {
                        // Must finish its turn even if a late interrupt arrives while nobody waits.
                        let moved = self.memory.lock().unwrap().moved;
                        if moved {
                            if self.hears(id)
                                && self.looks(n, id, Arrival::MayEndIt) == Look::Leaves
                            {
                                self.memory.lock().unwrap().spurious_yields += 1;
                                break true;
                            }
                            true
                        } else {
                            false
                        }
                    }
                }
            };
            if ends {
                break false;
            }
            // A debt goes into the program with an alarm. That may ring at any time.
            if mem::take(&mut owes) {
                alarm = true;
                yield_now();
                continue;
            }
            // `may_go_on`: the last look before the program.
            if self.hears(id) || alarm {
                match self.looks(n, id, mem::replace(&mut arrival, Arrival::MayEndIt)) {
                    Look::Leaves => {
                        // Or two programs could take turns for ever, and no other CPU would come.
                        yield_now();
                        break true;
                    }
                    // The old one has rung.
                    Look::Stays { alarm: set } => alarm = set,
                }
                if alarm {
                    continue;
                }
            }
            if !self.is_interrupted(id) {
                park()
            }
        };
        program.runs.store(false, SeqCst);
        if !gives_way {
            self.memory.lock().unwrap().left -= 1;
            self.memory_changed()
        }
        gives_way
    }
}

/// It is on its way to a CPU, waits for one, has just been taken, or runs. It ends only on CPU 1.
fn moved_wherever_it_is() {
    let machine = Machine::<2>::new(&[(BOTH, Until::Moved)]);
    // So whoever asks where it was last hears of a CPU that it may keep.
    machine.programs[0].seat.is_on(CpuId(1));
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(0, ONLY_1)
    })
}
/// It sleeps, and somebody wakes it just then.
fn woken_beside_its_move() {
    let machine = Machine::<2>::new(&[(BOTH, Until::Moved)]);
    machine.whole(|| {
        let waker = machine.clone();
        let waker = spawn(move || waker.queue(0));
        machine.restrict(0, ONLY_1);
        waker.join().unwrap()
    })
}
/// The common one may have CPU 1, and computes until the other has had a turn. Only CPU 1 may give it one.
fn bound_beside_common() {
    let machine = Machine::<2>::new(&[(BOTH, Until::HadATurn(2)), (ONLY_1, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1)
    })
}
/// Both may come while CPU 1 is on its way for the first. Whoever takes that one sets the alarm for the other.
fn two_bound() {
    let machine = Machine::<2>::new(&[(ONLY_1, Until::HadATurn(2)), (ONLY_1, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1)
    })
}
/// CPU 0's slice alarm rings and finds nobody waiting, concurrently with another thread arriving for CPU 0.
fn arrival_beside_slices_end() {
    let machine = Machine::<2>::new(&[(ONLY_0, Until::HadATurn(2)), (ONLY_0, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        // Simulate CPU 0's slice alarm ringing while the second thread arrives concurrently.
        let trigger = machine.clone();
        let alarm_thread = spawn(move || trigger.wake(CpuId(0)));
        machine.queue(1);
        alarm_thread.join().unwrap()
    })
}
/// A thread arrives for CPU 0 just as a program has got that, and has done nothing yet. The program keeps it until the CPU's alarm has rung, and
/// the alarm is always set.
fn arrival_beside_a_new_turn() {
    let machine =
        Machine::<2>::new(&[(ONLY_0, Until::GetsOnLate(2)), (ONLY_0, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1)
    })
}
/// The same, and the one that arrives is killed. It's the next one then, whatever the program has done.
fn kill_beside_a_new_turn() {
    let machine =
        Machine::<2>::new(&[(ONLY_0, Until::GetsOnLate(2)), (ONLY_0, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1);
        machine.kill(1)
    })
}
/// A thread bound to CPU 1 is killed concurrently with being moved to CPU 0 while a program computes on CPU 1.
fn kill_beside_move() {
    let machine = Machine::<2>::new(&[(ONLY_1, Until::HadATurn(2)), (ONLY_1, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1);
        let killer = machine.clone();
        let kill_thread = spawn(move || killer.kill(1));
        machine.restrict(1, ONLY_0);
        kill_thread.join().unwrap()
    })
}
/// On 3 CPUs, T may use CPUs 0 and 1 (not 2). CPU 0 runs program 0 while T waits; CPU 1 takes T (or steals its front before sleeping).
fn idle_beside_two_of_three() {
    let machine = Machine::<3>::new(&[
        (ONLY_0, Until::HadATurn(2)),
        (ZERO_AND_ONE, Until::HadATurn(2)),
    ]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1);
    })
}
/// A late interrupt arrives on CPU 0 after the moved thread already left; CPU 0's next thread keeps its turn if nobody waits.
fn late_interrupt() {
    let machine = Machine::<2>::new(&[(ONLY_0, Until::Moved), (ONLY_0, Until::NoSpuriousYield)]);
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(0, ONLY_1);
        machine.queue(1);
    });
    assert_eq!(
        machine.memory.lock().unwrap().spurious_yields,
        0,
        "a late interrupt must not end a turn when nobody waits"
    );
}
/// A new thread inherits its maker's mask BEFORE it is published, so a concurrent move of the new thread wins.
fn new_thread_beside_move() {
    let machine = Machine::<2>::new(&[(BOTH, Until::Moved)]);
    machine.whole(|| {
        // Maker copies its mask (`BOTH`) before publishing (queuing) the thread; mover then restricts it to `ONLY_1`.
        let mover = machine.clone();
        let move_thread = spawn(move || mover.restrict(0, ONLY_1));
        machine.queue(0);
        move_thread.join().unwrap();
    });
    let queue = machine.queue.lock().unwrap();
    assert!(
        queue.may_run_on(&machine.programs[0].seat, CpuId(1))
            && !queue.may_run_on(&machine.programs[0].seat, CpuId(0)),
        "the move's mask must win over the maker's mask"
    );
}
/// The waker sleeps in the call in which it wakes the other one. Its CPU takes that one, or another CPU has done so already.
fn waker_sleeps() {
    let machine = Machine::<2>::new(&[(BOTH, Until::WakesAndSleeps), (BOTH, Until::HadATurn(2))]);
    machine.whole(|| machine.queue(0))
}
/// The waker computes until the other one has had a turn. That one needs the other CPU, and nobody else sets an alarm here.
fn waker_goes_on() {
    let woken = Until::HasWoken { who: 1, all: 2 };
    let machine = Machine::<2>::new(&[(BOTH, woken), (BOTH, Until::HadATurn(2))]);
    machine.whole(|| machine.queue(0))
}
const ALL_THREE: u64 = 0b111;
/// The debts beside three CPUs once more, cut to what happens around them, so that two forced switches are in reach. Each further one
/// takes 30 to 85 times as long.
///
/// **What none of them shows** with two: two wakers that both owe and both go on. Here the second one sleeps.
mod middle {
    use super::*;
    carrick_model::scenarios! {
        one_wakes_two_beside_two_sleepers = one_wakes_two, Some(2);
        two_wakers_owe = two_owe, Some(2);
        the_owed_one_is_killed = owed_is_killed, Some(2);
        a_bound_one_goes_before_the_owed_one = bound_before_owed, Some(2);
        an_interrupt_beside_a_debt = interrupt_beside_debt, Some(2);
        the_waker_is_moved_off_its_cpu = waker_is_moved, Some(2);
        a_cpu_runs_out_of_work_beside_a_debt = idle_beside_debt, Some(2);
        the_owed_one_is_moved = owed_is_moved, Some(2);
        the_owed_one_may_run_on_two_of_three = owed_for_two_of_three, Some(2);
    }
    fn one_wakes_two() {
        two_are_woken().from_the_middle(&[0], None)
    }
    fn two_owe() {
        two_wake(Until::WakesAndSleeps).from_the_middle(&[0, 2], None)
    }
    fn owed_is_killed() {
        two_are_woken().from_the_middle(&[0], Some(|machine| machine.kill(1)))
    }
    fn bound_before_owed() {
        one_is_bound().from_the_middle(&[0], None)
    }
    fn interrupt_beside_debt() {
        one_is_woken(Until::HadATurn(1))
            .from_the_middle(&[0], Some(|machine| machine.wake(CpuId(0))))
    }
    fn waker_is_moved() {
        one_is_woken(Until::HadATurn(2))
            .from_the_middle(&[0], Some(|machine| machine.restrict(0, 0b100)))
    }
    fn idle_beside_debt() {
        one_ends(ALL_THREE).from_the_middle(&[0, 2], None)
    }
    fn owed_is_moved() {
        one_is_woken(Until::Moved)
            .from_the_middle(&[0], Some(|machine| machine.restrict(1, ONLY_1)))
    }
    fn owed_for_two_of_three() {
        one_ends(ZERO_AND_ONE).from_the_middle(&[0, 2], None)
    }
}
/// The first one wakes both others in one call.
fn two_are_woken() -> Arc<Machine<3>> {
    let woken = Until::HasWoken { who: 2, all: 3 };
    let ends = Until::HadATurn(3);
    Machine::new(&[(ALL_THREE, woken), (ALL_THREE, ends), (ALL_THREE, ends)])
}
/// The first one wakes the other, which ends like this.
fn one_is_woken(ends: Until) -> Arc<Machine<3>> {
    let woken = Until::HasWoken { who: 1, all: 2 };
    Machine::new(&[(ALL_THREE, woken), (ALL_THREE, ends)])
}
/// The first and the third wake one each. The first computes until all have had a turn, and the third does this.
fn two_wake(then: Until) -> Arc<Machine<3>> {
    let woken = Until::HasWoken { who: 1, all: 4 };
    let ends = Until::HadATurn(1);
    Machine::new(&[
        (ALL_THREE, woken),
        (ALL_THREE, ends),
        (ALL_THREE, then),
        (ALL_THREE, ends),
    ])
}
/// The first one sleeps in the call in which it wakes the second and the third, which may run only here.
fn one_is_bound() -> Arc<Machine<3>> {
    Machine::new(&[
        (ONLY_0, Until::WakesTwoAndSleeps),
        (ALL_THREE, Until::HadATurn(3)),
        (ONLY_0, Until::HadATurn(3)),
    ])
}
/// The first one wakes the second, and both may run there. The third one just ends.
fn one_ends(there: u64) -> Arc<Machine<3>> {
    let woken = Until::HasWoken { who: 1, all: 3 };
    Machine::new(&[
        (there, woken),
        (there, Until::HadATurn(3)),
        (ALL_THREE, Until::HadATurn(1)),
    ])
}
/// The first one is owed, and the second crosses. The CPU that comes for the second must not take the first and leave the second to nobody.
fn one_wakes_two() {
    let machine = two_are_woken();
    machine.whole(|| machine.queue(0))
}
/// Two programs on two CPUs each wake one, beside a third CPU.
fn two_owe() {
    let machine = two_wake(Until::HasWoken { who: 1, all: 4 });
    machine.whole(|| {
        machine.queue(0);
        machine.queue(2)
    })
}
/// One is owed, and a CPU comes for the other one. Just then the owed one is killed, and goes before that one.
///
/// If a third CPU sleeps beside them, it has to be woken as well. That takes a fourth CPU here, and too many orders for each run. So the
/// queue's own test `a_kill_pays_for_the_owed_one` has it.
fn owed_is_killed() {
    let machine = two_are_woken();
    machine.whole(|| {
        machine.queue(0);
        machine.kill(1)
    })
}
/// The waker's call also wakes one that may run only here and goes first. Then the waker sleeps, and its CPU takes that one.
fn bound_before_owed() {
    let machine = one_is_bound();
    machine.whole(|| machine.queue(0))
}
/// The waker sleeps, and the one that it has woken may run only on the other CPU.
fn woken_is_bound() {
    let machine = Machine::<2>::new(&[
        (ONLY_0, Until::WakesAndSleeps),
        (ONLY_1, Until::HadATurn(2)),
    ]);
    machine.whole(|| machine.queue(0))
}
/// An interrupt that is no alarm comes for the waker's CPU. It stays there: only the owed one waits, and that one gets another CPU.
fn interrupt_beside_debt() {
    let machine = one_is_woken(Until::HadATurn(1));
    machine.whole(|| {
        machine.queue(0);
        machine.wake(CpuId(0))
    });
}
/// The waker may no longer be on its CPU. It leaves its debt there.
fn waker_is_moved() {
    let machine = one_is_woken(Until::HadATurn(2));
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(0, 0b100)
    })
}
/// Another CPU has a program that ends. It looks for the next one at any moment of the debt.
fn idle_beside_debt() {
    let machine = one_ends(ALL_THREE);
    machine.whole(|| {
        machine.queue(2);
        machine.queue(0)
    })
}
/// The owed one may run on the waker's CPU and on one other, and the third CPU runs out of work meanwhile. It can't help.
fn owed_for_two_of_three() {
    let machine = one_ends(ZERO_AND_ONE);
    machine.whole(|| {
        machine.queue(2);
        machine.queue(0)
    })
}
/// The owed one is moved, to a CPU that isn't the waker's or to that one alone.
fn owed_is_moved() {
    let machine = one_is_woken(Until::Moved);
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(1, ONLY_1)
    })
}
