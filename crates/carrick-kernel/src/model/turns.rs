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
}

const CPUS: usize = 2;
const BOTH: u64 = 0b11;
const ONLY_1: u64 = 0b10;

/// A program that computes, and ends by itself only once this is so.
#[derive(Clone, Copy)]
enum Until {
    /// It has been moved, and is where it may be.
    Moved,
    /// So many programs have had a turn.
    HadATurn(usize),
}
struct Program {
    seat: Seat,
    until: Until,
    runs: AtomicBool,
    had_a_turn: AtomicBool,
    /// Used wherever the seat's own CPU number is, which isn't loom's. Without it loom doesn't try both orders.
    has_come: AtomicBool,
}
struct Machine {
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
}
impl Machine {
    fn new(programs: &[(u64, Until)]) -> Arc<Machine> {
        let programs: Vec<_> = (programs.iter())
            .map(|(may_run_on, until)| Program {
                seat: Seat::saved(*may_run_on),
                until: *until,
                runs: AtomicBool::new(false),
                had_a_turn: AtomicBool::new(false),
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
        // SAFETY: it is saved, and only this puts it there.
        let wakes = unsafe { self.queue.lock().unwrap().put(seat, Joins::AtTheEnd) };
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
                    assert!(may, "a CPU takes a thread that may not run there");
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
            let ends = match program.until {
                Until::Moved => {
                    // In this order, or it would be asked about a place that it had before.
                    let moved = self.memory.lock().unwrap().moved;
                    let queue = self.queue.lock().unwrap();
                    moved && queue.may_run_on(&program.seat, CpuId(id as u32))
                }
                Until::HadATurn(all) => self.memory.lock().unwrap().had_a_turn == all,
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
    let machine = Machine::new(&[(BOTH, Until::Moved)]);
    // So whoever asks where it was last hears of a CPU that it may keep.
    machine.programs[0].seat.is_on(CpuId(1));
    machine.whole(|| {
        machine.queue(0);
        machine.restrict(0, ONLY_1)
    })
}
/// It sleeps, and somebody wakes it just then.
fn woken_beside_its_move() {
    let machine = Machine::new(&[(BOTH, Until::Moved)]);
    machine.whole(|| {
        let waker = machine.clone();
        let waker = spawn(move || waker.queue(0));
        machine.restrict(0, ONLY_1);
        waker.join().unwrap()
    })
}
/// The common one may have CPU 1, and computes until the other has had a turn. Only CPU 1 may give it one.
fn bound_beside_common() {
    let machine = Machine::new(&[(BOTH, Until::HadATurn(2)), (ONLY_1, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1)
    })
}
/// Both may come while CPU 1 is on its way for the first. Whoever takes that one sets the alarm for the other.
fn two_bound() {
    let machine = Machine::new(&[(ONLY_1, Until::HadATurn(2)), (ONLY_1, Until::HadATurn(2))]);
    machine.whole(|| {
        machine.queue(0);
        machine.queue(1)
    })
}
