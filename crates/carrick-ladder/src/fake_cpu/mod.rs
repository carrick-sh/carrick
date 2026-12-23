//! A CPU made of host threads, so that neutral crates run as ordinary tests.
//!
//! **There is one machine in a process,** and it is never freed: start each test through
//! [`alone`](crate::alone::alone). What belongs to a CPU is in the machine's record of that CPU, or in
//! [`Fake`]'s. A host thread knows only which CPU it has now.
//!
//! [`Fake::run`] starts a machine with one thread for each CPU, and [`FakeCpu::boot`] one with a kernel.
mod memory;
mod programs;
mod threads;

pub use crate::one_each::OneEach as Fake;
pub use memory::{FakeFlush, FakePte, FakeRoot};
pub use programs::FakeRegs;

use crate::one_each::{Errands, OwnSeat, errands};
use carrick_arch::*;
use carrick_machine::{GuestRam, RAM_BASE};
#[cfg(carrick_planted)]
use carrick_sync::DrainList;
use carrick_sync::{At, Current, Top, Word};
use carrick_wire::{MAX_CPUS, wrong};
use std::{
    cell::Cell,
    panic, process,
    ptr::NonNull,
    sync::{Condvar, Mutex, MutexGuard, OnceLock, atomic::Ordering::SeqCst},
    thread,
    time::{Duration, Instant},
};

pub struct Setup {
    pub cpus: u32,
    /// In whole blocks of 2 MiB.
    pub ram: u64,
    /// What a CPU of [`Fake`] does at a drain point. A kernel has its own.
    pub drain: Errands,
}

pub struct Machine {
    ram: GuestRam,
    /// The kernel's stacks. Only a test runs on one, if it wants to see how deep it went.
    stacks: OnceLock<GuestRam>,
    started: Instant,
    cpus: Vec<One>,
    power: Mutex<Power>,
    /// Somebody has set an alarm.
    clock: Condvar,
    /// A CPU has finished, or halted.
    finished: Condvar,
    threads: threads::Threads,
}
struct One {
    head: CpuHead,
    woken: Condvar,
}
/// What decides whether a CPU goes on.
struct Power {
    idle: [bool; MAX_CPUS],
    alarms: [Option<Ticks>; MAX_CPUS],
    /// How many have done what [`Fake::run`] gave them.
    finished: usize,
    /// What the first one that halted said.
    halted: Option<HaltCode>,
}

static MACHINE: OnceLock<Machine> = OnceLock::new();
std::thread_local!(static HERE: Cell<Option<CpuId>> = const { Cell::new(None) });

#[cfg(carrick_planted)]
std::thread_local!(pub(crate) static OF_THIS_THREAD: DrainList = const { DrainList::new() });

fn machine() -> &'static Machine {
    MACHINE.get().expect("this process has no machine yet")
}
fn here() -> CpuId {
    HERE.get().expect("this host thread has no CPU")
}

impl Machine {
    /// The machine, with no CPU running yet. From here on, a thread that has a CPU and panics ends the
    /// process at once, as a kernel that stops ends its machine.
    fn new(setup: &Setup) -> &'static Machine {
        assert!((1..=MAX_CPUS as u32).contains(&setup.cpus));
        let new = Machine {
            ram: GuestRam::new(RAM_BASE, setup.ram).expect("RAM in whole blocks"),
            stacks: OnceLock::new(),
            started: Instant::now(),
            cpus: (0..setup.cpus)
                .map(|cpu| One {
                    head: CpuHead::new(CpuId(cpu)),
                    woken: Condvar::new(),
                })
                .collect(),
            power: Mutex::new(Power {
                idle: [false; MAX_CPUS],
                alarms: [None; MAX_CPUS],
                finished: 0,
                halted: None,
            }),
            clock: Condvar::new(),
            finished: Condvar::new(),
            threads: threads::Threads::default(),
        };
        let first = MACHINE.set(new).is_ok();
        assert!(first, "one machine for each process: use `alone`");
        let say = panic::take_hook();
        panic::set_hook(Box::new(move |why| {
            say(why);
            if HERE.get().is_some() {
                process::exit(101)
            }
        }));
        thread::spawn(|| machine().tick());
        machine()
    }
    /// For a test's host side.
    pub fn ram(&self) -> &GuestRam {
        &self.ram
    }
    fn stacks(&self) -> &GuestRam {
        let len = (FakeCpu::STACKS * KernelStack::LEN) as u64;
        self.stacks
            .get_or_init(|| GuestRam::new(Gpa(0), len).expect("room for the stacks"))
    }
    fn cpu(&self, cpu: CpuId) -> &One {
        let one = self.cpus.get(cpu.0 as usize);
        one.unwrap_or_else(|| panic!("there is no CPU {}", cpu.0))
    }
    fn power(&self) -> MutexGuard<'_, Power> {
        self.power.lock().expect("a panic ends the process")
    }
    fn now(&self) -> Ticks {
        Ticks(self.started.elapsed().as_nanos() as u64)
    }

    fn interrupt(&self, cpu: CpuId, why: u32) {
        let one = self.cpu(cpu);
        if wrong!(OnlySleepersAreWoken) && !self.power().idle[cpu.0 as usize] {
            return;
        }
        one.head.pending.fetch_or(why, SeqCst);
        // It looks and falls asleep in one step, under this lock. So it has either seen that, or hears us.
        drop(self.power());
        one.woken.notify_one()
    }
    fn idle(&self, cpu: CpuId) {
        let one = self.cpu(cpu);
        let mut power = self.power();
        while one.head.pending.load(SeqCst) == 0 {
            power.idle[cpu.0 as usize] = true;
            self.somebody_goes_on(&power);
            power = one.woken.wait(power).expect("a panic ends the process");
            power.idle[cpu.0 as usize] = false;
        }
    }
    /// A wake that got lost shows here at once, and not when the test has run for too long.
    fn somebody_goes_on(&self, power: &Power) {
        let sleeps =
            |cpu: &One| power.idle[cpu.head.id.0 as usize] && cpu.head.pending.load(SeqCst) == 0;
        let stuck = power.finished < self.cpus.len()
            && power.alarms.iter().all(Option::is_none)
            && self.cpus.iter().all(sleeps);
        assert!(!stuck, "every CPU is idle, and nothing will wake one");
    }
    /// The hardware's clock, on a thread of its own: an alarm also interrupts a CPU that is busy.
    fn tick(&self) -> ! {
        let mut power = self.power();
        loop {
            let now = self.now();
            for (alarm, one) in power.alarms.iter_mut().zip(&self.cpus) {
                if alarm.is_some_and(|at| at <= now) {
                    *alarm = None;
                    one.head.pending.fetch_or(CpuHead::ALARM, SeqCst);
                    one.woken.notify_one()
                }
            }
            let next = power.alarms.iter().flatten().min();
            let wait = next.map_or(Duration::MAX, |at| Duration::from_nanos(at.0 - now.0));
            power = self
                .clock
                .wait_timeout(power, wait)
                .expect("a panic ends the process")
                .0;
        }
    }
}

impl Fake {
    /// Starts a machine in which every CPU does `cpu` once, all at the same time. Returns when they have
    /// all done it. From then on they only do what they get from each other.
    pub fn run(
        setup: Setup,
        cpu: impl Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync,
    ) -> &'static Machine {
        let machine = Machine::new(&setup);
        let end = Gpa(RAM_BASE.0 + setup.ram);
        let body = Lent::new(&cpu);
        for id in (0..setup.cpus).map(CpuId) {
            let run = move || {
                HERE.set(Some(id));
                // SAFETY: the first thing that each CPU does, and nobody has used the RAM.
                let mut at = unsafe { Fake::enter(id, RAM_BASE..end, setup.drain) };
                let word = Word::new(OwnSeat::default());
                // SAFETY: it's this thread's, which never ends.
                let me = unsafe { Current::new(&word) };
                // SAFETY: `Fake::run` returns only once every CPU has finished, so `cpu` is still there.
                unsafe { body.run(id, &mut at, &me) };
                errands(&mut at.lend());
                machine.power().finished += 1;
                machine.finished.notify_one();
                loop {
                    FakeCpu::idle();
                    FakeCpu::cpu().pending.swap(0, SeqCst);
                    errands(&mut at.lend())
                }
            };
            let name = format!("cpu {}", id.0);
            let new = thread::Builder::new().name(name).spawn(run);
            new.expect("a host thread for each CPU");
        }
        let left = |power: &mut Power| power.finished < machine.cpus.len();
        let done = machine.finished.wait_while(machine.power(), left);
        drop(done.expect("a panic ends the process"));
        machine
    }
}

/// What the CPUs do once. A pointer, because a reference in a host thread's closure would have to be good for
/// as long as that thread runs, which is for ever.
#[derive(Clone, Copy)]
struct Lent {
    what: *const (),
    call: unsafe fn(*const (), CpuId, &mut At<'_, Top>, &Current<'_, Fake>),
}
// SAFETY: `new` wants something that every thread may use.
unsafe impl Send for Lent {}
impl Lent {
    fn new<F: Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync>(what: &F) -> Lent {
        unsafe fn call<F: Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>)>(
            what: *const (),
            id: CpuId,
            at: &mut At<'_, Top>,
            me: &Current<'_, Fake>,
        ) {
            // SAFETY: `new` made it from an `F`, and the caller knows that it's still there.
            unsafe { (*what.cast::<F>())(id, at, me) }
        }
        Lent {
            what: (&raw const *what).cast(),
            call: call::<F>,
        }
    }
    /// # Safety
    /// What `new` got is still there.
    unsafe fn run(self, id: CpuId, at: &mut At<'_, Top>, me: &Current<'_, Fake>) {
        // SAFETY: the caller's.
        unsafe { (self.call)(self.what, id, at, me) }
    }
}

pub struct FakeCpu;
impl FakeCpu {
    /// Another host thread has this CPU while `f` runs, and this one waits. Whatever belongs to the CPU is
    /// there too.
    pub fn on_another_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
        let cpu = here();
        HERE.set(None);
        let run = || {
            HERE.set(Some(cpu));
            f()
        };
        let back = thread::scope(|s| s.spawn(run).join());
        HERE.set(Some(cpu));
        back.expect("a panic ends the process")
    }
}
// SAFETY: `cpu` finds the record of the CPU that this host thread has, and only one thread has it at a time.
// `window` is where the RAM is, for ever. A flush answers for itself in `memory`.
unsafe impl Arch for FakeCpu {
    type Regs = FakeRegs;
    type Extra = ();
    type Pte = FakePte;
    type Root = FakeRoot;
    type Flush = FakeFlush;

    fn enter_user(regs: &mut FakeRegs) -> Trap {
        programs::enter_user(regs)
    }
    fn save_extra(_: &mut ()) {}
    fn load_extra(_: &()) {}
    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's.
        unsafe { threads::switch(from, to) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        threads::prepare_stack(s, entry, arg)
    }
    const STACKS: usize = 1024;
    /// A stack is beside RAM, so it needs none of these frames, and no table either.
    unsafe fn map_stack(
        place: usize,
        _: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        // SAFETY: the place is the caller's alone, and nobody ever gives the memory back.
        let stack = unsafe { KernelStack::new(Self::stack_at(place)) };
        (stack, Some(table))
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        assert!(
            place < Self::STACKS,
            "there is no place {place} for a stack"
        );
        // SAFETY: inside the mapping.
        unsafe { machine().stacks().mapping().0.add(place * KernelStack::LEN) }
    }
    unsafe fn new_root(table: Frame) -> FakeRoot {
        // SAFETY: the caller's.
        unsafe { memory::new_root(table) }
    }
    unsafe fn activate(root: &FakeRoot) {
        // SAFETY: the caller's.
        unsafe { memory::activate(root) }
    }
    fn activate_kernel() {
        memory::activate_kernel()
    }
    fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
        memory::flush(root, range)
    }
    /// No CPU remembers that nothing was there.
    fn publish_entries() {}
    /// It keeps no copy of any code.
    fn publish_code(_: Frame) {}
    fn window(frame: Frame) -> NonNull<u8> {
        let ram = &machine().ram;
        let (start, len) = ram.mapping();
        let at = frame.start().0.checked_sub(ram.base().0);
        let at = at.filter(|at| *at < len);
        let at = at.unwrap_or_else(|| panic!("{frame:?} is outside RAM"));
        // SAFETY: inside the mapping.
        unsafe { start.add(at as usize) }
    }
    unsafe fn copy_user(to: *mut u8, from: *const u8, len: usize) -> usize {
        // SAFETY: the caller's.
        unsafe { memory::copy_user(to, from, len) }
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        memory::user_u32(at, op)
    }
    fn cpu() -> &'static CpuHead {
        &machine().cpu(here()).head
    }
    /// Nanoseconds since the machine was made.
    fn now() -> Ticks {
        machine().now()
    }
    fn alarm(at: Option<Ticks>) {
        let alarm = &mut machine().power().alarms[here().0 as usize];
        if wrong!(TheOldAlarmStays) && alarm.is_some() {
            return;
        }
        *alarm = at;
        machine().clock.notify_one()
    }
    fn idle() {
        machine().idle(here())
    }
    fn wake(cpu: CpuId) {
        machine().interrupt(cpu, CpuHead::WAKE)
    }
    fn doorbell() {
        threads::doorbell()
    }
    fn halt(code: HaltCode) -> ! {
        threads::halt(code)
    }
}
