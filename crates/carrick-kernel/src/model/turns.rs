//! Who gets a CPU: the run queue of `sched.rs` itself, between CPUs that take threads out, sleep, are interrupted and hear their
//! alarm. Each loom thread is a CPU, and the last one makes the calls. There are no stacks, spaces or gates here.
//!
//! A program can also wake others in a call. Then its CPU may owe the wake (#5236), and pays before the program goes on. After each hold
//! of the queue the rules about that are checked: [`RunQueue::check_nobody_is_left`] and [`RunQueue::check_its_wait`].
//!
//! **What it can't see:** how long a slice is, and what a CPU does between two looks at the queue. An alarm that is set always rings.
use crate::sched::{Joins, PutAction, Rest, RunQueue, Seat, Wakes};
use carrick_wire::CpuId;
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{Thread, park, spawn, yield_now},
};
use std::{mem, ptr::NonNull, sync::Arc};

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
    the_waker_sleeps = waker_sleeps, Some(2);
    the_waker_goes_on = waker_goes_on, Some(2);
    one_wakes_two_beside_two_sleepers = one_wakes_two, Some(1);
    two_wakers_owe = two_owe, Some(1);
    the_owed_one_is_killed_as_a_cpu_comes = owed_is_killed, Some(1);
    a_bound_one_goes_before_the_owed_one = bound_before_owed, Some(1);
    a_waker_sleeps_and_the_other_may_not_run_there = woken_is_bound, Some(2);
    an_interrupt_beside_a_debt = interrupt_beside_debt, Some(1);
    the_waker_is_moved_off_its_cpu = waker_is_moved, Some(1);
    a_cpu_runs_out_of_work_beside_a_debt = idle_beside_debt, Some(1);
    the_owed_one_is_moved = owed_is_moved, Some(1);
    the_owed_one_may_run_on_two_of_three = owed_for_two_of_three, Some(1);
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
    pending: [Mutex<bool>; CPUS],
    cpus: Mutex<Vec<Thread>>,
    programs: Vec<Program>,
    /// What the programs see in their memory. Behind a lock, because loom lets a load find an old value for ever.
    memory: Mutex<Seen>,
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
struct Seen {
    moved: bool,
    had_a_turn: usize,
    left: usize,
    spurious_yields: usize,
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
            pending: [(); CPUS].map(|()| Mutex::new(false)),
            cpus: Mutex::new(Vec::new()),
            memory: Mutex::new(Seen {
                moved: false,
                had_a_turn: 0,
                left: programs.len(),
                spurious_yields: 0,
            }),
            programs,
        })
    }
    /// All CPUs do their work, and this one makes the calls.
    fn whole(self: &Arc<Self>, calls: impl FnOnce()) {
        let cpus: Vec<_> = (0..CPUS)
            .map(|id| {
                let machine = self.clone();
                spawn(move || machine.cpu(id))
            })
            .collect();
        *self.cpus.lock().unwrap() = cpus.iter().map(|cpu| cpu.thread().clone()).collect();
        calls();
        // A CPU that began to wait before we knew its name looks once more.
        self.memory_changed();
        cpus.into_iter().for_each(|cpu| cpu.join().unwrap());
        assert_eq!(self.memory.lock().unwrap().left, 0, "a program never ended");
    }
    /// As `Arch::wake`.
    fn wake(&self, cpu: CpuId) {
        *self.pending[cpu.0 as usize].lock().unwrap() = true;
        if let Some(cpu) = self.cpus.lock().unwrap().get(cpu.0 as usize) {
            cpu.unpark()
        }
    }
    /// Has anybody interrupted this CPU since it last asked?
    fn hears(&self, id: usize) -> bool {
        mem::take(&mut *self.pending[id].lock().unwrap())
    }
    /// A program that computes sees what others write, and needs no interrupt for that.
    fn memory_changed(&self) {
        self.cpus.lock().unwrap().iter().for_each(Thread::unpark)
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
            // SAFETY: it sleeps, and only this wakes it.
            match self.hold(|queue| unsafe { queue.put_by_call(seat, CpuId(id as u32)) }) {
                PutAction::Wake(cpu) => self.wake(cpu),
                PutAction::ArmOwnSlice => before.alarm = true,
                PutAction::Owes { .. } => {
                    assert!(!before.owes, "a CPU owes two wakes");
                    before.owes = true
                }
                PutAction::Nothing => {}
            }
        }
        before
    }
    /// The last look before the program. Says whether it leaves, or whether its CPU sets an alarm.
    fn looks(&self, n: usize, id: usize) -> Look {
        let seat = &self.programs[n].seat;
        let cpu = CpuId(id as u32);
        let pays = self.hold(|queue| {
            let may_stay = queue.may_run_on(seat, cpu) && !queue.others_wait_for(cpu);
            let pays = queue.leaves(cpu, seat);
            assert!(
                pays.is_some() || !may_stay,
                "a program leaves its CPU for the one that it has woken"
            );
            pays
        });
        match pays {
            None => Look::Leaves,
            Some(PutAction::Wake(other)) => {
                self.wake(other);
                Look::Stays { alarm: false }
            }
            Some(pays) => Look::Stays {
                alarm: pays == PutAction::ArmOwnSlice,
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
        while self.memory.lock().unwrap().left != 0 {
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
                if self.run(n, id, alarm) {
                    self.queue(n)
                }
                continue;
            }
            let nobody_waits = |_| false;
            let rest = self.hold(|queue| queue.sleep(cpu, Wakes::IfAnotherWants, 0, nobody_waits));
            if rest == Rest::No {
                continue;
            }
            while !*self.pending[id].lock().unwrap() && self.memory.lock().unwrap().left != 0 {
                park()
            }
            self.hold(|queue| queue.awake(cpu))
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
            Until::Moved | Until::HadATurn(_) | Until::NoSpuriousYield | Until::HasWoken { .. } => {
                Before::default()
            }
        };
        alarm |= set;
        let gives_way = loop {
            // Each turn has at least one step, however short a slice is.
            let ends = if program.killed.load(SeqCst) {
                true
            } else {
                match program.until {
                    Until::Moved => {
                        // In this order, or it would be asked about a place that it had before.
                        let moved = self.memory.lock().unwrap().moved;
                        let queue = self.queue.lock().unwrap();
                        moved && queue.may_run_on(&program.seat, CpuId(id as u32))
                    }
                    Until::HasWoken { all, .. } | Until::HadATurn(all) => {
                        self.memory.lock().unwrap().had_a_turn >= all
                    }
                    Until::WakesAndSleeps | Until::WakesTwoAndSleeps => unreachable!("it sleeps"),
                    Until::NoSpuriousYield => {
                        // Must finish its turn even if a late interrupt arrives while nobody waits.
                        let moved = self.memory.lock().unwrap().moved;
                        if moved {
                            if self.hears(id) && self.looks(n, id) == Look::Leaves {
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
                match self.looks(n, id) {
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
            if !*self.pending[id].lock().unwrap() {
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
/// The first one is owed, and the second crosses. The CPU that comes for the second must not take the first and leave the second to nobody.
fn one_wakes_two() {
    let woken = Until::HasWoken { who: 2, all: 3 };
    let ends = Until::HadATurn(3);
    let machine = Machine::<3>::new(&[(ALL_THREE, woken), (ALL_THREE, ends), (ALL_THREE, ends)]);
    machine.whole(|| machine.queue(0))
}
/// Two programs on two CPUs each wake one, beside a third CPU.
fn two_owe() {
    let woken = Until::HasWoken { who: 1, all: 4 };
    let ends = Until::HadATurn(1);
    let machine = Machine::<3>::new(&[
        (ALL_THREE, woken),
        (ALL_THREE, ends),
        (ALL_THREE, woken),
        (ALL_THREE, ends),
    ]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(2)
    })
}
/// One is owed, and a CPU comes for the other one. Just then the owed one is killed, and goes before that one.
fn owed_is_killed() {
    let woken = Until::HasWoken { who: 2, all: 3 };
    let ends = Until::HadATurn(3);
    let machine = Machine::<3>::new(&[(ALL_THREE, woken), (ALL_THREE, ends), (ALL_THREE, ends)]);
    machine.whole(|| {
        machine.queue(0);
        machine.kill(1)
    })
}
/// The waker's call also wakes one that may run only here and goes first. Then the waker sleeps, and its CPU takes that one.
fn bound_before_owed() {
    let machine = Machine::<3>::new(&[
        (ONLY_0, Until::WakesTwoAndSleeps),
        (ALL_THREE, Until::HadATurn(3)),
        (ONLY_0, Until::HadATurn(3)),
    ]);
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
    let woken = Until::HasWoken { who: 1, all: 2 };
    let machine = Machine::<3>::new(&[(ALL_THREE, woken), (ALL_THREE, Until::HadATurn(1))]);
    machine.whole(|| {
        machine.queue(0);
        machine.wake(CpuId(0))
    });
}
/// The waker may no longer be on its CPU. It leaves its debt there.
fn waker_is_moved() {
    let woken = Until::HasWoken { who: 1, all: 2 };
    let machine = Machine::<3>::new(&[(ALL_THREE, woken), (ALL_THREE, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(0, 0b100)
    })
}
/// Another CPU has a program that ends. It looks for the next one at any moment of the debt.
fn idle_beside_debt() {
    let woken = Until::HasWoken { who: 1, all: 3 };
    let machine = Machine::<3>::new(&[
        (ALL_THREE, woken),
        (ALL_THREE, Until::HadATurn(3)),
        (ALL_THREE, Until::HadATurn(1)),
    ]);
    machine.whole(|| {
        machine.queue(2);
        machine.queue(0)
    })
}
/// The owed one may run on the waker's CPU and on one other, and the third CPU runs out of work meanwhile. It can't help.
fn owed_for_two_of_three() {
    let woken = Until::HasWoken { who: 1, all: 3 };
    let machine = Machine::<3>::new(&[
        (ZERO_AND_ONE, woken),
        (ZERO_AND_ONE, Until::HadATurn(3)),
        (ALL_THREE, Until::HadATurn(1)),
    ]);
    machine.whole(|| {
        machine.queue(2);
        machine.queue(0)
    })
}
/// The owed one is moved, to a CPU that isn't the waker's or to that one alone.
fn owed_is_moved() {
    let woken = Until::HasWoken { who: 1, all: 2 };
    let machine = Machine::<3>::new(&[(ALL_THREE, woken), (ALL_THREE, Until::Moved)]);
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(1, ONLY_1)
    })
}
