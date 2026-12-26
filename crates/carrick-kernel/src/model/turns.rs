//! Who gets a CPU: the run queue of `sched.rs` itself, between CPUs that take threads out, sleep, are interrupted and hear their
//! alarm. Each loom thread is a CPU, and the last one makes the calls. There are no stacks, spaces or gates here.
//!
//! **What it can't see:** how long a slice is, and what a CPU does between two looks at the queue. An alarm that is set always rings.
use crate::sched::{Joins, Rest, RunQueue, Seat, Wakes};
use carrick_wire::CpuId;
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{Thread, park, spawn},
};
use std::{ptr::NonNull, sync::Arc};

carrick_model::scenarios! {
    a_thread_is_moved_wherever_it_is = moved_wherever_it_is, Some(2);
    a_thread_is_woken_beside_its_move = woken_beside_its_move, Some(2);
    a_bound_thread_ends_the_turn_of_a_common_one = bound_beside_common, Some(2);
    two_bound_threads_share_their_cpu = two_bound, Some(2);
    an_arrival_beside_a_slices_end = arrival_beside_slices_end, Some(2);
    a_kill_beside_a_move = kill_beside_move, Some(2);
    an_idle_cpu_beside_two_of_three = idle_beside_two_of_three, Some(2);
    a_late_interrupt = late_interrupt, Some(2);
    a_new_thread_beside_a_move = new_thread_beside_move, Some(2);
}

const BOTH: u64 = 0b11;
const ONLY_0: u64 = 0b01;
const ONLY_1: u64 = 0b10;
const ZERO_AND_ONE: u64 = 0b011;
const ALL_THREE: u64 = 0b111;

/// A program that computes, and ends by itself only once this is so.
#[derive(Clone, Copy)]
enum Until {
    /// It has been moved, and is where it may be.
    Moved,
    /// So many programs have had a turn.
    HadATurn(usize),
    /// It runs once and never gives way before ending (checks that a late interrupt doesn't end its turn).
    NoSpuriousYield,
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
    cpus: Mutex<Vec<Thread>>,
    programs: Vec<Program>,
    /// What the programs see in their memory. Behind a lock, because loom lets a load find an old value for ever.
    memory: Mutex<Seen>,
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
            pending: [(); CPUS].map(|()| AtomicBool::new(false)),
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
        self.pending[cpu.0 as usize].store(true, SeqCst);
        if let Some(cpu) = self.cpus.lock().unwrap().get(cpu.0 as usize) {
            cpu.unpark()
        }
    }
    /// A program that computes sees what others write, and needs no interrupt for that.
    fn memory_changed(&self) {
        self.cpus.lock().unwrap().iter().for_each(Thread::unpark)
    }
    fn queue(&self, n: usize) {
        let seat = NonNull::from(&self.programs[n].seat);
        let joins = if self.programs[n].killed.load(SeqCst) {
            Joins::AtTheFront
        } else {
            Joins::AtTheEnd
        };
        // SAFETY: it is saved, and only this puts it there.
        let wakes = unsafe { self.queue.lock().unwrap().put(seat, joins) };
        wakes.into_iter().for_each(|cpu| self.wake(cpu))
    }
    fn restrict(&self, n: usize, to: u64) {
        let seat = NonNull::from(&self.programs[n].seat);
        let wakes = {
            let mut queue = self.queue.lock().unwrap();
            self.programs[n].has_come.load(SeqCst);
            // SAFETY: the machine keeps its programs.
            unsafe { queue.restrict(seat, to) }
        };
        wakes.into_iter().for_each(|cpu| self.wake(cpu));
        self.memory.lock().unwrap().moved = true;
        self.memory_changed()
    }
    fn kill(&self, n: usize) {
        self.programs[n].killed.store(true, SeqCst);
        let seat = NonNull::from(&self.programs[n].seat);
        let looks = {
            let mut queue = self.queue.lock().unwrap();
            // SAFETY: the machine keeps its programs.
            unsafe { queue.hurry(seat) }
        };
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
            self.pending[id].store(false, SeqCst);
            let (seat, alarm) = {
                let mut queue = self.queue.lock().unwrap();
                let seat = queue.take(cpu);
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
                (seat, queue.needs_alarm(cpu))
            };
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
            let rest =
                (self.queue.lock().unwrap()).sleep(cpu, Wakes::IfAnotherWants, 0, nobody_waits);
            if rest == Rest::No {
                continue;
            }
            while !self.pending[id].load(SeqCst) && self.memory.lock().unwrap().left != 0 {
                park()
            }
            self.queue.lock().unwrap().awake(cpu)
        }
    }
    /// Says whether it goes behind the others. If not, it has ended.
    fn run(&self, n: usize, id: usize, mut alarm: bool) -> bool {
        let program = &self.programs[n];
        assert!(!program.runs.swap(true, SeqCst), "two CPUs run one thread");
        program.has_come.swap(true, SeqCst);
        program.seat.is_on(CpuId(id as u32));
        if !program.had_a_turn.swap(true, SeqCst) {
            self.memory.lock().unwrap().had_a_turn += 1;
            self.memory_changed()
        }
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
                    Until::HadATurn(all) => self.memory.lock().unwrap().had_a_turn == all,
                    Until::NoSpuriousYield => {
                        // Must finish its turn even if a late interrupt arrives while nobody waits.
                        let moved = self.memory.lock().unwrap().moved;
                        if moved {
                            let cpu = CpuId(id as u32);
                            if self.pending[id].swap(false, SeqCst) {
                                if self.queue.lock().unwrap().goes(cpu, &program.seat) {
                                    self.memory.lock().unwrap().spurious_yields += 1;
                                    break true;
                                }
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
            // `may_go_on`: the last look before the program.
            if self.pending[id].swap(false, SeqCst) || alarm {
                let cpu = CpuId(id as u32);
                if self.queue.lock().unwrap().goes(cpu, &program.seat) {
                    break true;
                }
                alarm = false // it has rung
            }
            if !self.pending[id].load(SeqCst) {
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
    let machine = Machine::<2>::new(&[
        (ONLY_0, Until::HadATurn(2)),
        (ONLY_0, Until::HadATurn(2)),
    ]);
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
    let machine = Machine::<2>::new(&[
        (ONLY_1, Until::HadATurn(2)),
        (ONLY_1, Until::HadATurn(2)),
    ]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1);
        let killer = machine.clone();
        let kill_thread = spawn(move || killer.kill(1));
        machine.restrict(1, ONLY_0);
        kill_thread.join().unwrap()
    })
}
/// On 3 CPUs, T may use CPUs 0 and 1 (not 2). Both 0 and 1 are busy, then 1 becomes idle and steals T's front.
fn idle_beside_two_of_three() {
    let machine = Machine::<3>::new(&[
        (ONLY_0, Until::HadATurn(2)),
        (ZERO_AND_ONE, Until::HadATurn(2)),
        (ALL_THREE, Until::HadATurn(2)),
    ]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1);
        machine.queue(2);
    })
}
/// A late interrupt arrives on CPU 0 after the moved thread already left; CPU 0's next thread keeps its turn if nobody waits.
fn late_interrupt() {
    let machine = Machine::<2>::new(&[
        (ONLY_0, Until::Moved),
        (ONLY_0, Until::NoSpuriousYield),
    ]);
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
