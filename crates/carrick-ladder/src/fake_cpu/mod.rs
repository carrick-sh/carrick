//! A CPU made of host threads, so that neutral crates run as ordinary tests.
//!
//! **There is one machine in a process,** and it is never freed: start each test through
//! [`alone`](crate::alone::alone). What belongs to a CPU is in the machine's record of that CPU, or in
//! [`Fake`]'s. A host thread knows only which CPU it has now.
//!
//! [`Fake::run`] starts a machine with one thread for each CPU, and [`FakeCpu::boot`] one with a kernel.
//!
//! **It promises no more than a real CPU.** Under Miri, `wake`, `idle` and `alarm` order only what
//! [`Arch`] says, so Miri finds an order that the kernel forgot. In an ordinary run the lock on `Power`
//! orders everything that goes through it. There, a wake that got lost stops the machine at once.
mod book;
mod host;
mod memory;
mod programs;
mod threads;

pub use crate::one_each::OneEach as Fake;
pub use host::{Asked, Host, stops_at, total};
pub use memory::{
    FakeFlush, FakePte, FakeRoot, at_a_roots_end, entry_becomes, frame_at, may_run,
    page_among_tables,
};
pub use programs::{FakeExtra, FakeRegs, Step, at_next_fault};

use crate::{
    alone,
    one_each::{Errands, OwnSeat, errands},
    toy::map_pages,
};
use carrick_arch::*;
use carrick_machine::{GuestRam, ImageFile, Images, RAM_BASE};
use carrick_mem::{ImageBytes, Space};
#[cfg(carrick_planted)]
use carrick_sync::DrainList;
use carrick_sync::{At, Current, Level, Top, Word};
use carrick_wire::{BootRecord, MAX_CPUS, REACH, WallTime, image::Soon, index, wrong};
use std::{
    cell::Cell,
    env,
    fs::File,
    mem,
    ops::Range,
    panic, process,
    ptr::{self, NonNull},
    sync::{
        Condvar, Mutex, MutexGuard, OnceLock, RwLock,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release, SeqCst},
        },
    },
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
impl Setup {
    /// What the kernel gets: all but the last frames, so that the end isn't a round number.
    pub fn free(&self) -> Range<Gpa> {
        RAM_BASE..Gpa(RAM_BASE.0 + self.ram - 212 * PAGE as u64)
    }
}

pub struct Machine {
    ram: GuestRam,
    /// Behind RAM, as on every machine. This process can't write there, so neither can a CPU.
    images: Images,
    /// The kernel's stacks. Only a test runs on one, if it wants to see how deep it went.
    stacks: OnceLock<GuestRam>,
    /// For each frame, whether [`Arch::map_stack`] has kept it.
    kept: Vec<AtomicBool>,
    /// For each frame, what was in it when somebody last published it as code. First RAM's, and then those of the images.
    code: [OnceLock<GuestRam>; 2],
    /// For each frame that is a page table, what CPUs find in it.
    found: OnceLock<GuestRam>,
    spaces: Mutex<memory::Spaces>,
    /// See [`FakeCpu::dawdle`].
    dawdles: AtomicBool,
    /// Which stretches of its images the kernel has said that it wants soon, in order.
    wishes: Mutex<Vec<Soon>>,
    /// See [`FakeCpu::hears_wishes`].
    hears_wishes: AtomicBool,
    started: Instant,
    /// So many ticks have been left out: [`FakeCpu::skip_to`].
    skipped: AtomicU64,
    /// So many ticks it takes to get to a program while the clock stands: [`Host::the_way_out_takes`].
    the_way_out_takes: AtomicU64,
    /// So many times in a row an alarm has rung on that way.
    rang_on_the_way: AtomicUsize,
    /// What time it is, while the clock stands still: `Some(Ticks(1))` from the start unless `CARRICK_FAKE_CLOCK=run`, or `None` while the clock runs.
    /// Whoever looks at the clock has this lock from the first step to the last, and so has the host while it stops it.
    /// Without that a CPU could look in between, and time would go back for it.
    stands: RwLock<Option<Ticks>>,
    /// The latest time that a CPU has seen. The thread that rings the alarms looks at the clock too, and that doesn't count.
    #[cfg(carrick_planted)]
    seen: AtomicU64,
    /// Whether the clock started running because `CARRICK_FAKE_CLOCK=run` was set.
    clock_from_env: bool,
    /// Whether a clock thread rang an alarm while `clock_from_env` was set.
    env_alarm_rang: AtomicBool,
    /// Lifecycle of the clock threads; serializes starting and stopping the clock.
    clock: Mutex<ClockState>,
    cpus: Vec<One>,
    /// How many have done what [`Fake::run`] gave them.
    finished: AtomicUsize,
    power: Mutex<Power>,
    /// See [`Machine::is_over`]. Or there is something for the [`Host`] to do.
    over: Condvar,
    threads: threads::Threads,
    /// What the loader wrote for the kernel, if that one has a [`Host`].
    hosted: OnceLock<&'static BootRecord>,
    /// The [`Host`] wants CPUs to stop somewhere, and `Power` knows where.
    holds: AtomicBool,
}
/// Lifecycle of the fake CPU's clock threads, guarded by [`Machine::clock`].
enum ClockState {
    Standing,
    Running,
    Stopped,
}
struct One {
    head: CpuHead,
    user: Mutex<memory::User>,
    /// How often it was told to run a program.
    entered: AtomicUsize,
    /// How often it has come back from one.
    left: AtomicUsize,
    /// Odd while a [`Host`] holds it, and once it has halted.
    stops: AtomicUsize,
    /// What a trap doesn't save. It is relaxed, because it's a register and no memory.
    extra: AtomicU64,
    woken: Condvar,
    /// How many interrupts have come.
    #[cfg(carrick_planted)]
    rang: AtomicUsize,
    /// Odd while it sleeps. The CPU only adds to it, so it tells the CPU nothing.
    naps: AtomicUsize,
    /// Its counter is so far behind the machine's: [`Host::falls_behind`].
    behind: AtomicU64,
    /// Only the CPU and its own clock use this lock, so it tells no CPU anything about another.
    alarm: Mutex<Option<Ticks>>,
    /// There is a new alarm.
    clock: Condvar,
}
/// Where a CPU is: on its way through the kernel, in a program, asleep, or held by a test. It isn't the same if it has been somewhere else meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stay {
    entered: usize,
    left: usize,
    naps: usize,
    stops: usize,
}
impl Stay {
    /// No test holds a CPU between two steps that belong together. So one that is held has done what it had begun.
    fn is_in_the_kernel(self) -> bool {
        self.entered == self.left && self.naps.is_multiple_of(2) && self.stops.is_multiple_of(2)
    }
}
impl One {
    /// It's relaxed, so it tells no CPU anything about what another one has done.
    fn stay(&self) -> Stay {
        Stay {
            entered: self.entered.load(Relaxed),
            left: self.left.load(Relaxed),
            naps: self.naps.load(Relaxed),
            stops: self.stops.load(Relaxed),
        }
    }
    /// What its own counter says when the machine's is there.
    fn says(&self, now: Ticks) -> Ticks {
        Ticks(now.0 - self.behind.load(Relaxed))
    }
    fn alarm(&self) -> MutexGuard<'_, Option<Ticks>> {
        self.alarm.lock().expect("a panic ends the process")
    }
}
/// Who sleeps. Under Miri no CPU touches it until it halts, unless the kernel has a [`Host`].
struct Power {
    idle: [bool; MAX_CPUS],
    /// Where the [`Host`] wants CPUs to stop, and who has.
    holds: Vec<u64>,
    held: [Option<u64>; MAX_CPUS],
    /// Who has halted, and what it said.
    halted: Vec<(CpuId, HaltCode)>,
    /// Without a [`Host`], nothing ever comes here.
    inbox: host::Inbox,
    /// Pool addresses of anonymous shared `MemObject`s created so far, for reuse assertions.
    zero_objects: Vec<usize>,
    /// Number of threads told in each non-empty `Members::tells_more` hold so far.
    told_in_holds: Vec<usize>,
}
impl Power {
    fn has_halted(&self, one: &One) -> bool {
        self.halted.iter().any(|(cpu, _)| *cpu == one.head.id)
    }
    fn has_failed(&self) -> bool {
        let failed = self.halted.iter().any(|(_, code)| *code != HaltCode::DONE);
        failed && !wrong!(AFindingWaitsForTheOthers)
    }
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
/// The test itself has found that something is wrong with its machine. The CPUs may still use what the test
/// lent them, so this must end the process, as if one of them had stopped, and not only the test.
fn stop(why: &str) -> ! {
    HERE.set(Some(CpuId(0)));
    panic!("{why}")
}

/// A bit less than [`alone`](crate::alone::alone) gives a test, so that the machine can still say why.
const LIMIT: Duration = Duration::from_secs(alone::LIMIT.as_secs() - 10);
/// If so many ways out in a row are interrupted, the next one will be too. In a kernel that is right it's a few: each look is twice as far away as
/// the last.
const FOR_EVER: usize = 1_000;

impl Machine {
    /// The machine, with no CPU running yet. From here on, a thread that has a CPU and panics ends the
    /// process at once, as a kernel that stops ends its machine.
    fn new(setup: &Setup) -> &'static Machine {
        assert!((1..=MAX_CPUS as u32).contains(&setup.cpus));
        // Miri takes all of `code` at once, and not only what somebody touches. So there, only a few images fit.
        let reach = match cfg!(miri) {
            true => RAM_BASE.0 + setup.ram + (64 << 20),
            false => REACH,
        };
        let new = Machine {
            ram: GuestRam::new(RAM_BASE, setup.ram).expect("RAM in whole blocks"),
            images: Images::after(setup.ram, reach).expect("room behind RAM"),
            stacks: OnceLock::new(),
            kept: (0..setup.ram / PAGE as u64)
                .map(|_| AtomicBool::new(false))
                .collect(),
            code: [const { OnceLock::new() }; 2],
            found: OnceLock::new(),
            spaces: Mutex::default(),
            dawdles: AtomicBool::new(false),
            wishes: Mutex::default(),
            hears_wishes: AtomicBool::new(false),
            started: Instant::now(),
            skipped: AtomicU64::new(0),
            the_way_out_takes: AtomicU64::new(0),
            rang_on_the_way: AtomicUsize::new(0),
            stands: RwLock::new(
                if env::var_os("CARRICK_FAKE_CLOCK").is_some_and(|v| v == "run") {
                    None
                } else {
                    Some(Ticks(1))
                },
            ),
            #[cfg(carrick_planted)]
            seen: AtomicU64::new(0),
            clock_from_env: env::var_os("CARRICK_FAKE_CLOCK").is_some_and(|v| v == "run"),
            env_alarm_rang: AtomicBool::new(false),
            clock: Mutex::new(ClockState::Standing),
            cpus: (0..setup.cpus)
                .map(|cpu| One {
                    head: CpuHead::new(CpuId(cpu)),
                    user: Mutex::default(),
                    entered: AtomicUsize::new(0),
                    left: AtomicUsize::new(0),
                    stops: AtomicUsize::new(0),
                    extra: AtomicU64::new(FakeExtra::LEFT_OVER),
                    woken: Condvar::new(),
                    #[cfg(carrick_planted)]
                    rang: AtomicUsize::new(0),
                    naps: AtomicUsize::new(0),
                    behind: AtomicU64::new(0),
                    alarm: Mutex::new(None),
                    clock: Condvar::new(),
                })
                .collect(),
            finished: AtomicUsize::new(0),
            power: Mutex::new(Power {
                idle: [false; MAX_CPUS],
                holds: Vec::new(),
                held: [None; MAX_CPUS],
                halted: Vec::new(),
                inbox: host::Inbox::default(),
                zero_objects: Vec::new(),
                told_in_holds: Vec::new(),
            }),
            over: Condvar::new(),
            threads: threads::Threads::new(setup.cpus),
            hosted: OnceLock::new(),
            holds: AtomicBool::new(false),
        };
        let first = MACHINE.set(new).is_ok();
        assert!(first, "one machine for each process: use `alone`");
        let say = panic::take_hook();
        panic::set_hook(Box::new(move |why| {
            let a_cpu = HERE.get().is_some();
            if a_cpu && wrong!(TheFirstHaltEndsIt) {
                // As if the process had ended before.
                return;
            }
            say(why);
            if a_cpu {
                process::exit(101)
            }
        }));
        if machine().stands().is_none() {
            machine().let_the_clock_run();
        }
        machine()
    }
    fn let_the_clock_run(&self) {
        #[cfg(carrick_planted)]
        let saw_standing_before_lock = wrong!(AClockStartsInTwoSteps) && self.stands().is_some();
        #[cfg(carrick_planted)]
        if saw_standing_before_lock {
            static FIRST: AtomicBool = AtomicBool::new(false);
            if !FIRST.swap(true, SeqCst) {
                // Wait briefly for the other CPU to start the clock; go on if nobody comes.
                let until = Instant::now() + Duration::from_secs(1);
                while self.stands().is_some() && Instant::now() < until {
                    thread::yield_now();
                }
            }
        }
        let mut state = self.clock.lock().expect("a panic ends the process");
        #[cfg(carrick_planted)]
        if saw_standing_before_lock && matches!(*state, ClockState::Running) {
            panic!("a clock that was stopped cannot run again");
        }
        match *state {
            ClockState::Running => {}
            ClockState::Stopped => panic!("a clock that was stopped cannot run again"),
            ClockState::Standing => {
                *self.stands.write().expect("a panic ends the process") = None;
                *state = ClockState::Running;
                for one in &machine().cpus {
                    thread::spawn(|| machine().tick(one));
                }
            }
        }
    }
    /// For a test's host side.
    pub fn ram(&self) -> &GuestRam {
        &self.ram
    }
    /// Where the kernel finds images.
    fn image_area(&self) -> Range<Gpa> {
        let first = self.images.base();
        first..Gpa(first.0 + self.images.room())
    }
    /// The kernel may look at it from now on. As on a real machine, all that is left of the file here is its mapping. Miri has
    /// none.
    pub fn map_image(&self, file: &File) -> Range<Gpa> {
        let image = ImageFile::open(file).expect("a file of whole blocks");
        let len = image.mapping().1;
        let first = self.images.add(image, |_, _, _| Ok(()));
        let first = first.expect("room for it");
        first..Gpa(first.0 + len)
    }
    /// Which of RAM's frames it is, counted from 0.
    fn number(&self, frame: Frame) -> usize {
        let first = self.ram.base().0 / PAGE as u64;
        let number = frame.0.checked_sub(first).map(index);
        let number = number.filter(|n| *n < self.kept.len());
        number.unwrap_or_else(|| panic!("{frame:?} is outside RAM"))
    }
    /// Below each stack is a gap as long as itself.
    fn stacks(&self) -> &GuestRam {
        let len = (FakeCpu::STACKS * 2 * KernelStack::LEN) as u64;
        self.stacks
            .get_or_init(|| GuestRam::new(Gpa(0), len).expect("room for the stacks"))
    }
    /// Where this CPU's code for a frame is.
    fn code_of(&self, frame: Frame) -> NonNull<u8> {
        let [of_ram, of_images] = &self.code;
        let (all, first) = if self.is_an_images(frame) {
            let all = of_images.get_or_init(|| thinly_used(self.images.room()));
            (all, self.images.base())
        } else {
            (
                of_ram.get_or_init(|| self.as_long_as_ram()),
                self.ram.base(),
            )
        };
        // SAFETY: it's as long as what the frame is in.
        unsafe { all.mapping().0.add(index(frame.start().0 - first.0)) }
    }
    fn is_an_images(&self, frame: Frame) -> bool {
        self.image_area().contains(&frame.start())
    }
    fn found(&self) -> &GuestRam {
        self.found.get_or_init(|| self.as_long_as_ram())
    }
    fn as_long_as_ram(&self) -> GuestRam {
        thinly_used(self.ram.mapping().1)
    }
    fn cpu(&self, cpu: CpuId) -> &One {
        let one = self.cpus.get(cpu.0 as usize);
        one.unwrap_or_else(|| panic!("there is no CPU {}", cpu.0))
    }
    fn power(&self) -> MutexGuard<'_, Power> {
        self.power.lock().expect("a panic ends the process")
    }
    /// What time it is, if the [`Host`] has stopped the clock. Then no alarm rings.
    fn stands(&self) -> Option<Ticks> {
        *self.stands.read().expect("a panic ends the process")
    }
    fn now(&self) -> Ticks {
        let stands = self.stands.read().expect("a panic ends the process");
        stands.unwrap_or_else(|| self.runs())
    }
    /// What the running clock says. Whoever asks has the lock of [`stands`](Machine::stands).
    fn runs(&self) -> Ticks {
        let since = self.started.elapsed();
        let part = u64::from(since.subsec_nanos()) * FakeCpu::HZ / NANOS;
        Ticks(since.as_secs() * FakeCpu::HZ + part + self.skipped.load(Relaxed))
    }

    fn wake(&self, cpu: CpuId) {
        let one = self.cpu(cpu);
        if wrong!(OnlySleepersAreWoken) && !self.power().idle[cpu.0 as usize] {
            return;
        }
        // As on a real CPU, only whoever finds it empty sends an interrupt. `Release`, because nobody promises
        // that whoever wakes a CPU sees what that one, or another waker, did.
        if one.head.pending.fetch_or(CpuHead::WAKE, Release) == 0 {
            self.interrupt(one)
        }
    }
    /// It has something new in `pending`.
    fn interrupt(&self, one: &One) {
        if cfg!(miri) {
            return;
        }
        // It looks and falls asleep in one step, under this lock. So it has either seen that, or hears us.
        drop(self.power());
        one.woken.notify_one();
        #[cfg(carrick_planted)]
        one.rang.fetch_add(1, SeqCst);
    }
    fn idle(&self, one: &One) {
        one.naps.fetch_add(1, Release);
        self.sleep(one);
        one.naps.fetch_add(1, Release);
    }
    fn sleep(&self, one: &One) {
        let asleep = || one.head.pending.load(SeqCst) == 0;
        if cfg!(miri) {
            while asleep() {
                thread::yield_now()
            }
            return;
        }
        let me = one.head.id.0 as usize;
        let mut power = self.power();
        loop {
            #[cfg(carrick_planted)]
            let before = one.rang.load(SeqCst);
            if !asleep() {
                break;
            }
            power.idle[me] = true;
            self.look_around(&power);
            #[cfg(carrick_planted)]
            if wrong!(AWakeFallsInTheGap) {
                drop(power);
                while one.rang.load(SeqCst) == before {
                    thread::yield_now()
                }
                power = self.power();
            }
            power = one.woken.wait(power).expect("a panic ends the process");
            power.idle[me] = false;
        }
    }
    /// If the last CPU falls asleep before the machine is over, a wake got lost. That shows here at once, and
    /// not when the test has run for too long.
    fn look_around(&self, power: &Power) {
        // The alarms come first. A clock takes its alarm away and says so in `pending` in one step, so
        // whoever finds no alarm here finds that there.
        let alarm = self.stands().is_none() && self.cpus.iter().any(|one| one.alarm().is_some());
        if self.is_over(power) || self.hosted.get().is_some() {
            self.over.notify_one()
        } else if self.all_rest(power) {
            assert!(alarm, "every CPU is idle, and nothing will wake one")
        }
    }
    /// Every CPU has finished, or at least one has halted. And each has done what the others left to it, and
    /// sleeps or has halted too. Until then it may still stop, and that is the result. An alarm that is yet to
    /// come doesn't count, but one whose time has come does.
    ///
    /// If one has found that something is wrong, nobody waits for the others. They may be waiting for that one.
    fn is_over(&self, power: &Power) -> bool {
        if power.has_failed() {
            return true;
        }
        // The alarms come first here too.
        let due = |one: &One| one.alarm().is_some_and(|at| at <= self.now());
        let due = self.cpus.iter().any(due) && !wrong!(ADueAlarmIsLost);
        self.ends(power) && (!due && self.all_rest(power) || wrong!(TheLastErrandIsLost))
    }
    fn ends(&self, power: &Power) -> bool {
        self.all_finished() || !power.halted.is_empty()
    }
    /// Each has halted, or sleeps, or is held. None of them does anything by itself.
    fn all_rest(&self, power: &Power) -> bool {
        if !power.halted.is_empty() && wrong!(TheFirstHaltEndsIt) {
            return true;
        }
        let rests = |one: &One| {
            let me = one.head.id.0 as usize;
            let sleeps = power.idle[me] && one.head.pending.load(SeqCst) == 0;
            sleeps || power.held[me].is_some() || power.has_halted(one)
        };
        self.cpus.iter().all(rests)
    }
    /// Every CPU rests, and only a host can change that. If the clock stands still, that goes for alarms too.
    fn waits_for_a_host(&self, power: &Power) -> bool {
        // The alarms come first, as in `look_around`, except on a CPU that the host is holding.
        let alarm = self.stands().is_none()
            && self
                .cpus
                .iter()
                .enumerate()
                .any(|(i, one)| power.held[i].is_none() && one.alarm().is_some());
        let all_rest = if cfg!(miri) {
            self.all_asleep(power)
        } else {
            self.all_rest(power)
        };
        !alarm && all_rest
    }
    fn all_finished(&self) -> bool {
        self.finished.load(Acquire) == self.cpus.len()
    }
    fn wait_until_over(&self) {
        let over = |power: &Power| {
            if cfg!(miri) {
                power.has_failed() || self.ends(power) && self.all_asleep(power)
            } else {
                self.is_over(power)
            }
        };
        drop(self.wait_while(|power| !over(power)))
    }
    /// For a test's side, which has no CPU. Under Miri nobody says that something has changed, so it looks again
    /// and again.
    fn wait_while(&self, goes_on: impl Fn(&Power) -> bool) -> MutexGuard<'_, Power> {
        if cfg!(miri) {
            loop {
                let power = self.power();
                if !goes_on(&power) {
                    return power;
                }
                drop(power);
                thread::yield_now()
            }
        }
        let goes_on = |power: &mut Power| goes_on(power);
        let over = self.over.wait_timeout_while(self.power(), LIMIT, goes_on);
        let (power, late) = over.expect("a panic ends the process");
        if late.timed_out() {
            let what = |one: &One| match one.head.id {
                id if power.has_halted(one) => format!("CPU {} has halted", id.0),
                id if power.idle[id.0 as usize] => format!("CPU {} sleeps", id.0),
                id => format!("CPU {} runs", id.0),
            };
            let all: Vec<String> = self.cpus.iter().map(what).collect();
            stop(&format!("after {LIMIT:?}, {}", all.join(", ")))
        }
        power
    }
    /// Only for Miri. If nobody has moved between two looks, all were asleep at once. An alarm may still be due.
    fn all_asleep(&self, power: &Power) -> bool {
        let rests = |one: &One| {
            let held = power.held[one.head.id.0 as usize].is_some();
            held || power.has_halted(one)
        };
        let look = || -> Option<Vec<usize>> {
            let nap = |one: &One| {
                let empty = one.head.pending.load(SeqCst) == 0;
                let nap = one.naps.load(Acquire);
                (empty && nap % 2 == 1).then_some(nap)
            };
            let others = self.cpus.iter().filter(|one| !rests(one));
            others.map(nap).collect()
        };
        look().is_some_and(|naps| look() == Some(naps))
    }
    /// Under a mistake, nobody waits for this thread any more. So it never goes on. If it did, the test could
    /// still see what it does next before the process has ended, and then the mistake would go unnoticed.
    #[cfg(carrick_planted)]
    fn too_late(&self) -> ! {
        // `run` may not have looked since the last CPU finished.
        drop(self.power());
        self.over.notify_one();
        loop {
            thread::park()
        }
    }
    /// The time of this alarm has come.
    fn ring(&self, one: &One, mut alarm: MutexGuard<'_, Option<Ticks>>) {
        *alarm = None;
        one.head.pending.fetch_or(CpuHead::ALARM, Release);
        drop(alarm);
        self.interrupt(one);
        let _power = self.power();
        self.over.notify_one();
    }
    /// A CPU is about to be in its program. If that [takes time](Host::the_way_out_takes), it's later now, and its alarm may ring before the
    /// program has done anything.
    fn goes_out(&self, one: &One) {
        let takes = self.the_way_out_takes.load(Relaxed);
        if takes == 0 {
            return;
        }
        let mut stands = self.stands.write().expect("a panic ends the process");
        let Some(Ticks(before)) = *stands else {
            return;
        };
        let now = Ticks(before + takes);
        *stands = Some(now);
        drop(stands);
        let alarm = one.alarm();
        if alarm.is_some_and(|at| at <= one.says(now)) {
            if self.rang_on_the_way.fetch_add(1, Relaxed) >= FOR_EVER {
                stop("no program ever begins: an alarm rings on each way out")
            }
            self.ring(one, alarm)
        } else {
            self.rang_on_the_way.store(0, Relaxed)
        }
    }
    /// A CPU's clock, on a thread of its own: an alarm also interrupts a CPU that is busy.
    fn tick(&self, one: &One) {
        let mut alarm = one.alarm();
        loop {
            if self.stands().is_some() {
                return;
            }
            let now = self.now();
            if alarm.is_some_and(|at| at <= now) {
                #[cfg(carrick_planted)]
                if wrong!(ADueAlarmIsLost) {
                    drop(alarm);
                    self.too_late()
                }
                self.ring(one, alarm);
                if self.clock_from_env {
                    self.env_alarm_rang.store(true, Relaxed);
                    self.note_slice_ended();
                }
                alarm = one.alarm();
                continue;
            }
            let wait = alarm.map_or(Duration::MAX, |at| {
                let (ticks, hz) = (at.0 - now.0, FakeCpu::HZ);
                // Rounded up, for it may not come before its time.
                let part = (ticks % hz * NANOS).div_ceil(hz);
                Duration::from_secs(ticks / hz) + Duration::from_nanos(part)
            });
            let next = one.clock.wait_timeout(alarm, wait);
            alarm = next.expect("a panic ends the process").0;
        }
    }
}
/// Records once per test process when a slice ends under `CARRICK_FAKE_CLOCK=run`, so
/// `scripts/short-slices.sh` fails if no running clock ended a slice.
impl Machine {
    fn note_slice_ended(&self) {
        static ENDED: AtomicBool = AtomicBool::new(false);
        if !self.clock_from_env
            || self.stands().is_some()
            || !self.env_alarm_rang.load(Relaxed)
            || ENDED.load(Relaxed)
        {
            return;
        }
        let Some(record) = self.hosted.get() else {
            return;
        };
        if carrick_machine::counts(&self.ram, record)[carrick_wire::Count::SliceEnd as usize] == 0 {
            return;
        }
        if !ENDED.swap(true, Relaxed)
            && let Some(path) = env::var_os("CARRICK_FAKE_CLOCK_LOG")
        {
            let _written = std::fs::write(path, b"1").is_ok();
        }
    }
}

impl Fake {
    /// Starts a machine in which every CPU does `cpu` once, all at the same time. Returns when they have
    /// all done it, and what they got from each other too.
    pub fn run(
        setup: Setup,
        cpu: impl Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync,
    ) -> &'static Machine {
        let machine = Machine::new(&setup);
        let body = Lent::new(&cpu);
        for id in (0..setup.cpus).map(CpuId) {
            let (free, images) = (setup.free(), machine.image_area());
            let run = move || {
                HERE.set(Some(id));
                // SAFETY: the first thing that each CPU does, and nobody has used the RAM.
                let mut at = unsafe { Fake::enter(id, free, images, setup.drain) };
                let word = Word::new(OwnSeat::default());
                WORDS[index(id.0.into())].store((&raw const word).cast_mut(), Release);
                // SAFETY: it's this thread's, which never ends.
                let me = unsafe { Current::new(&word) };
                // SAFETY: `Fake::run` returns only once every CPU has finished, and never unwinds, so `cpu` is
                // still there.
                unsafe { body.run(id, &mut at, &me) };
                errands(&mut at.lend());
                machine.finished.fetch_add(1, Release);
                loop {
                    FakeCpu::idle();
                    #[cfg(carrick_planted)]
                    if wrong!(TheLastErrandIsLost) {
                        machine.too_late()
                    }
                    FakeCpu::cpu().pending.swap(0, SeqCst);
                    errands(&mut at.lend())
                }
            };
            let name = format!("cpu {}", id.0);
            let new = thread::Builder::new().name(name).spawn(run);
            if let Err(why) = new {
                stop(&format!("no host thread for CPU {}: {why}", id.0))
            }
        }
        machine.wait_until_over();
        if !machine.power().halted.is_empty() {
            stop("a CPU has halted, and what it should do isn't done")
        }
        machine
    }
}

/// Of the thread on each CPU of [`Fake::run`]. That thread never ends.
static WORDS: [AtomicPtr<Word<Fake>>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];
impl Fake {
    /// Kills the thread that another CPU has, as when its process ends.
    pub fn kill<H: Level>(at: &mut At<'_, H>, cpu: CpuId) {
        // SAFETY: null, or the thread's own, which stays.
        let word = unsafe { WORDS[index(cpu.0.into())].load(Acquire).as_ref() };
        word.expect("that CPU has begun").kill(at)
    }
    /// Does `f` as a program with a space of its own. In it are `pages` that it may read and write, and behind them
    /// a hole. `f` gets their first address.
    pub fn with_pages<R>(
        at: &mut At<'_, Top>,
        me: &Current<'_, Fake>,
        pages: usize,
        f: impl FnOnce(&mut At<'_, Top>, &Space<Fake>, UserVa) -> R,
    ) -> R {
        let space = Space::new(at).expect("memory for a space");
        let start = UserVa::new(1 << 22).expect("a program's address");
        let pages = Pages(pages);
        let rights = Rights {
            write: true,
            execute: false,
        };
        map_pages(&space, at, me, VaRange { start, pages }, rights).expect("memory for its list");
        // SAFETY: `space` stays until `deactivate`.
        unsafe { space.activate() };
        let done = f(at, &space, start);
        Space::<Fake>::deactivate();
        done
    }
}

/// Which of a thread's next requests for frames find none. The heap asks for one when it has no spare piece.
#[derive(Clone, Copy, Debug)]
pub enum Refuse {
    /// Only this one, counted from 0. So whoever tries again gets it.
    Only(u32),
    /// This one and all after it, as when memory has really run out.
    From(u32),
}
std::thread_local! {
    /// And how many it has asked for since.
    static REFUSE: Cell<Option<(Refuse, u32)>> = const { Cell::new(None) };
}
impl Refuse {
    /// Does `f` on this thread, and says too whether it came to a request that was refused.
    pub fn during<R>(self, f: impl FnOnce() -> R) -> (R, bool) {
        REFUSE.set(Some((self, 0)));
        let done = f();
        let asked = REFUSE.take().map_or(0, |(_, asked)| asked);
        let (Refuse::Only(first) | Refuse::From(first)) = self;
        (done, asked > first)
    }
    /// Does `f` on this thread, and refuses it nothing. Says how many it has asked for, so that a test knows which are the last.
    pub fn nothing<R>(f: impl FnOnce() -> R) -> (R, u32) {
        REFUSE.set(Some((Refuse::From(u32::MAX), 0)));
        let done = f();
        (done, REFUSE.take().map_or(0, |(_, asked)| asked))
    }
}
pub(crate) fn may_allocate() -> bool {
    let Some((refuse, n)) = REFUSE.get() else {
        return true;
    };
    REFUSE.set(Some((refuse, n + 1)));
    match refuse {
        Refuse::Only(which) => n != which,
        Refuse::From(first) => n < first,
    }
}

std::thread_local! {
    /// How often the kernel has looked at a frame on this thread, and before which look a test wants something.
    static LOOKS: Cell<(u32, u32)> = const { Cell::new((0, u32::MAX)) };
    static THEN: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}
/// Does `f` on this thread, and `then` in the middle of it: before the kernel looks at a frame for the `n`th time,
/// counted from 0. So a test can stop it at any page, also where nothing is counted. Returns too how often it looked.
pub fn at_look<R>(n: u32, then: impl FnOnce() + 'static, f: impl FnOnce() -> R) -> (R, u32) {
    THEN.set(Some(Box::new(then)));
    LOOKS.set((0, n));
    let done = f();
    let (looks, _) = LOOKS.replace((0, u32::MAX));
    THEN.set(None);
    (done, looks)
}
/// How often this CPU's kernel has looked at a frame by now. In the middle of an [`at_look`] it's how often since that began.
pub fn looks_so_far() -> u32 {
    LOOKS.get().0
}
/// Where a frame is. Only the kernel's own looks count. Nobody can write to an image's.
fn place(frame: Frame) -> NonNull<u8> {
    if machine().is_an_images(frame) {
        let there = machine().images.rest(frame.start());
        let there =
            there.unwrap_or_else(|| panic!("{frame:?} is outside RAM, and no image is there"));
        return NonNull::from(there).cast();
    }
    let number = machine().number(frame);
    // SAFETY: inside the mapping.
    unsafe { machine().ram.mapping().0.add(number * PAGE) }
}
fn looks() {
    let (now, then) = LOOKS.get();
    LOOKS.set((now.wrapping_add(1), then));
    if now == then
        && let Some(then) = THEN.take()
    {
        then()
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

/// See [`boot_without_pockets`](crate::hosted::boot_without_pockets).
pub(crate) static HAS_NO_POCKETS: AtomicBool = AtomicBool::new(false);
/// See [`FakeCpu::has_few_owners`]. 0 if no test has said anything.
static FEWER_OWNERS: AtomicU32 = AtomicU32::new(0);

pub struct FakeCpu;
const NANOS: u64 = 1_000_000_000;
impl FakeCpu {
    /// How many ticks a second has. It isn't one for each nanosecond, for a kernel that takes one for the other
    /// would be right only here.
    pub const HZ: u64 = 24_000_000;
    /// What the wall clock said when the counter was 0. It's always the same, so no test hangs on the host's clock.
    pub const WALL: WallTime = WallTime(1_600_000_000_123_456_789);
    /// Lets the clock run on this machine, spawning per-CPU clock threads once.
    /// By default the clock stands still on the fake CPU.
    pub fn let_the_clock_run() {
        machine().let_the_clock_run()
    }
    /// From now on, every CPU stops for a moment between finding a program's page and using it. On a real one,
    /// an interrupt of the host may come there.
    pub fn dawdle() {
        machine().dawdles.store(true, Relaxed)
    }
    /// It's this time now, or later, and the clock goes on from there. Every alarm that is due by then has rung when this
    /// returns. So a test can set one that never comes by itself, and have it ring when everybody is where the test wants them.
    pub fn skip_to(time: Ticks) {
        let left = time.0.saturating_sub(FakeCpu::now().0);
        machine().skipped.fetch_add(left, Relaxed);
        for one in &machine().cpus {
            let alarm = one.alarm();
            if alarm.is_some_and(|at| at <= FakeCpu::now()) {
                machine().ring(one, alarm)
            }
        }
    }
    /// From now on a page or a list of pages may have so many owners, and one more is refused.
    pub fn has_few_owners(most: OwnerCount) {
        FEWER_OWNERS.store(most.0, Relaxed)
    }
    /// From now on the host can bring many pages of an image at once, and wants to hear of them. Without this it says that there is
    /// no use in it, as most do. The pages are all there in any case, so it brings none.
    pub fn hears_wishes() {
        machine().hears_wishes.store(true, Relaxed)
    }
    /// The stretches that the kernel has named since somebody last asked, in order, whatever the host said to that.
    pub fn wishes() -> Vec<Soon> {
        mem::take(&mut *machine().wishes.lock().expect("a panic ends the process"))
    }
    /// [`Machine::map_image`], for a test that is itself in the machine.
    pub fn map_image(file: &File) -> Range<Gpa> {
        machine().map_image(file)
    }
    /// The same, and the kernel hears where.
    pub fn image(file: &File) -> ImageBytes {
        let there = FakeCpu::map_image(file);
        let len = there.end.0 - there.start.0;
        // SAFETY: it was mapped just now.
        let image = unsafe { ImageBytes::new::<Fake>(there.start, len) };
        image.expect("it's in its area")
    }
    /// Whether this CPU has an alarm that is yet to ring. Once this says no, the last one has rung, and the CPU finds that in
    /// `pending`.
    pub fn has_an_alarm() -> bool {
        machine().cpu(here()).alarm().is_some()
    }
    /// Whether this CPU is in [`idle`](Arch::idle) just now. It tells the caller nothing else about that CPU.
    pub fn sleeps(cpu: CpuId) -> bool {
        machine().cpu(cpu).naps.load(Relaxed) % 2 == 1
    }
    /// The same, and it stays there until somebody wakes it or its alarm rings. A CPU to which something has come already is in `idle` for a
    /// moment only. It takes that away after it has left, so this looks there first.
    pub fn sleeps_on(cpu: CpuId) -> bool {
        machine().cpu(cpu).head.pending.load(SeqCst) == 0 && Self::sleeps(cpu)
    }
    /// This host thread is CPU `cpu` while `f` runs. That one has to be asleep. It's as if it had gone on, though nothing has woken it, for
    /// a test of what stops a CPU that does.
    pub fn as_if_on<R>(cpu: CpuId, f: impl FnOnce() -> R) -> R {
        assert!(Self::sleeps(cpu), "{cpu:?} does something itself");
        let me = HERE.replace(Some(cpu));
        let done = f();
        HERE.set(me);
        done
    }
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
/// How often a CPU has taken a spinlock: the kernel's, or an object's own.
static LOCKS: AtomicU64 = AtomicU64::new(0);
/// How often that was the kernel's.
static KERNELS_LOCKS: AtomicU64 = AtomicU64::new(0);
/// The most places in a gate's queue that a CPU has looked at in one hold, since somebody asked last.
static MOST_LOOKS: AtomicU64 = AtomicU64::new(0);
std::thread_local! {
    /// How many this CPU has looked at since it took its last spinlock.
    static LOOKS_IN_THIS_HOLD: Cell<u64> = const { Cell::new(0) };
}
/// The frames of the stack at each place, until a flush after its end is over.
static STACK_AT: [StackAt; FakeCpu::STACKS] = [const { Mutex::new(None) }; FakeCpu::STACKS];
type StackAt = Mutex<Option<[Frame; KernelStack::PAGES]>>;
fn lock(at: &StackAt) -> MutexGuard<'_, Option<[Frame; KernelStack::PAGES]>> {
    at.lock().expect("a panic ends the process")
}
std::thread_local!(static AT_FLUSH: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) });
/// Does `f` on this thread, and `then` in the middle of its first flush of stacks: no CPU can use them any more, and one may
/// still know them.
pub fn at_stack_flush<R>(then: impl FnOnce() + 'static, f: impl FnOnce() -> R) -> R {
    AT_FLUSH.set(Some(Box::new(then)));
    let done = f();
    assert!(AT_FLUSH.take().is_none(), "there was no flush of stacks");
    done
}
/// No CPU knows the stacks at these places any more.
fn stacks_are_gone(places: Vec<usize>) {
    if let Some(then) = AT_FLUSH.take() {
        then()
    }
    for place in places {
        let pages = lock(&STACK_AT[place]).take();
        for frame in pages.expect("there was a stack at this place") {
            machine().kept[machine().number(frame)].store(false, Relaxed)
        }
    }
}
/// So much room beside RAM or the images. Few of its pages are ever used, and far apart: one for each image that a test
/// starts, for example. Linux likes to give a whole block of 2 MiB for the first of them, and a test with 380 images had
/// 790 MB instead of 29 (#5543). So it's asked for small pages.
fn thinly_used(len: u64) -> GuestRam {
    let room = GuestRam::new(Gpa(0), len).expect("room beside a machine");
    // A Mac doesn't do that, and Miri has no mappings.
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let (at, len) = room.mapping();
        // SAFETY: the whole mapping just made. This changes nothing that is in it.
        let done = unsafe { libc::madvise(at.as_ptr().cast(), index(len), libc::MADV_NOHUGEPAGE) };
        // A Linux built without large blocks doesn't know the word, and needn't.
        let why = std::io::Error::last_os_error();
        let fine = done == 0 || why.raw_os_error() == Some(libc::EINVAL);
        assert!(fine, "{why}");
    }
    room
}
/// What may be done with the memory of a stack.
///
/// # Safety
/// It is one's whole place, or the gap below it. Whoever uses it can do so afterwards.
#[cfg(not(miri))]
unsafe fn may(lowest: *mut u8, what: libc::c_int) {
    // SAFETY: the caller's.
    let done = unsafe { libc::mprotect(lowest.cast(), KernelStack::LEN, what) };
    assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
}

// SAFETY: `cpu` finds the record of the CPU that this host thread has, and only one thread has it at a time.
// `window` is where the RAM is, for ever. A flush answers for itself in `memory`.
unsafe impl Arch for FakeCpu {
    type Regs = FakeRegs;
    type Extra = FakeExtra;
    type Pte = FakePte;
    type Root = FakeRoot;
    type Flush = FakeFlush;

    fn enter_user(regs: &mut FakeRegs) -> Left {
        memory::barrier();
        machine().goes_out(machine().cpu(here()));
        let trap = programs::enter_user(regs);
        machine().cpu(here()).left.fetch_add(1, Relaxed);
        Left {
            trap,
            cause: programs::cause_of(trap),
        }
    }
    fn save_extra(out: &mut FakeExtra) {
        programs::save_extra(out)
    }
    fn load_extra(from: &FakeExtra) {
        programs::load_extra(from)
    }
    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's.
        unsafe { threads::switch(from, to) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        threads::prepare_stack(s, entry, arg)
    }
    const STACKS: usize = 1024;
    /// A stack is beside RAM. But as on a real CPU, nobody else may use its frames meanwhile, and one table for every 64
    /// places is gone for good.
    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        const PLACES: usize = 64;
        machine().stop_if_held(Host::NEW_STACK, 1);
        static TABLES: [AtomicBool; FakeCpu::STACKS / PLACES] =
            [const { AtomicBool::new(false) }; FakeCpu::STACKS / PLACES];
        let lowest = Self::stack_at(place);
        let there = lock(&STACK_AT[place]).replace(pages);
        assert!(there.is_none(), "there is a stack at place {place} already");
        let unused = TABLES[place / PLACES].swap(true, Relaxed) || wrong!(NoStackKeepsATable);
        for frame in pages.into_iter().chain((!unused).then_some(table)) {
            let again = machine().kept[machine().number(frame)].swap(true, Relaxed);
            let fine = !again || wrong!(AFrameIsInTwoStacks);
            assert!(fine, "{frame:?} belongs to a stack already");
        }
        // Miri says itself who uses what.
        #[cfg(not(miri))]
        // SAFETY: the gap below this stack, which nobody uses.
        unsafe {
            let gap = lowest.sub(KernelStack::LEN).as_ptr();
            may(gap, libc::PROT_NONE);
            may(lowest.as_ptr(), libc::PROT_READ | libc::PROT_WRITE);
        }
        // SAFETY: the place was free, and it's the caller's until `unmap_stack`.
        let stack = unsafe { KernelStack::new(lowest) };
        (stack, unused.then_some(table))
    }
    /// From here on nobody can use it. But its frames and its place stay taken until the flush is over.
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES] {
        let pages = *lock(&STACK_AT[place]);
        #[cfg(not(miri))]
        // SAFETY: the caller's.
        unsafe {
            may(Self::stack_at(place).as_ptr(), libc::PROT_NONE)
        }
        pages.expect("there is a stack at this place")
    }
    fn flush_stacks(places: &[usize]) -> FakeFlush {
        FakeFlush::Stacks(places.to_vec())
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        assert!(
            place < Self::STACKS,
            "there is no place {place} for a stack"
        );
        // SAFETY: inside the mapping.
        unsafe {
            let first = machine().stacks().mapping().0;
            first.add((2 * place + 1) * KernelStack::LEN)
        }
    }
    /// It has none. It runs on its host thread's stack, and that one is the host's to watch.
    fn own_stack_use(_: CpuId) -> StackUse {
        StackUse {
            deepest: 0,
            len: KernelStack::LEN,
        }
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
    /// As x86-64 does it. A CPU of ours forgets this page's entry once that has refused something, and no other.
    fn may_write_now(root: &FakeRoot, page: UserVa) -> Told {
        memory::may_write_now(root, page);
        Told::Nobody
    }
    fn publish_entries() {
        memory::publish_entries()
    }
    /// Half by half if it doesn't begin at a multiple of 8. A fake program can't read there anyhow.
    fn store_halves(to: &[AtomicU32; 2], value: u64) {
        machine().stop_if_held(Host::SHOWS_THE_TIME + u64::from(here().0), 1);
        let whole = to.as_ptr().cast::<AtomicU64>();
        if whole.is_aligned() {
            // SAFETY: the same 8 bytes, all of atomics, and they begin where one of these may.
            return unsafe { &*whole }.store(value, Relaxed);
        }
        let [low, high] = to;
        low.store(value as u32, Relaxed);
        high.store((value >> 32) as u32, Relaxed)
    }
    fn publish_code(frame: Frame) {
        memory::publish_code(frame)
    }
    fn window(frame: Frame) -> NonNull<u8> {
        looks();
        if !machine().is_an_images(frame) {
            let kept = &machine().kept[machine().number(frame)];
            assert!(!kept.load(Relaxed), "{frame:?} is still a stack's");
        }
        place(frame)
    }
    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
        // SAFETY: the caller's.
        unsafe { memory::read_user(to, from, len) }
    }
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
        // SAFETY: the caller's.
        unsafe { memory::write_user(to, from, len) }
    }
    unsafe fn write_user_bytes(to: UserVa, from: &[u8]) -> usize {
        memory::write_user_bytes(to, from)
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        memory::user_u32(at, op)
    }
    fn cpu() -> &'static CpuHead {
        &machine().cpu(here()).head
    }
    /// Since the machine was made.
    fn now() -> Ticks {
        let now = machine().now();
        #[cfg(carrick_planted)]
        machine().seen.fetch_max(now.0, Relaxed);
        machine().cpu(here()).says(now)
    }
    /// One that is set after the last one was due, and before the CPU has looked at `pending`, is always lost here.
    /// On arm64 that depends on when the interrupt comes, because it turns the timer off. If the clock stands still, it
    /// hasn't come, and then the new alarm stays and the last one never rings.
    fn alarm(at: Option<Ticks>) {
        let cpu = if wrong!(OneAlarmForAll) {
            CpuId(0)
        } else {
            here()
        };
        let one = machine().cpu(cpu);
        let mut alarm = one.alarm();
        if wrong!(TheOldAlarmStays) && alarm.is_some() {
            return;
        }
        let pending = &one.head.pending;
        let was_due = alarm.is_some_and(|old| old <= Self::now());
        if was_due && machine().stands().is_none() {
            pending.fetch_or(CpuHead::ALARM, Relaxed);
        }
        let rings = pending.load(Relaxed) & CpuHead::ALARM != 0 && !wrong!(ANewAlarmAlwaysStays);
        *alarm = at.filter(|_| !rings);
        one.clock.notify_one()
    }
    fn idle() {
        machine().idle(machine().cpu(here()));
        machine().stop_if_held(Host::WOKEN + u64::from(here().0), 1)
    }
    fn wake(cpu: CpuId) {
        machine().stop_if_held(Host::WAKES + u64::from(here().0), 1);
        machine().wake(cpu)
    }
    fn wanted_soon(which: Soon) -> Hears {
        let mut wishes = machine().wishes.lock().expect("a panic ends the process");
        wishes.push(which);
        if machine().hears_wishes.load(Relaxed) {
            Hears::ThisOne
        } else {
            Hears::Nothing
        }
    }
    fn doorbell() {
        host::doorbell()
    }
    fn halt(code: HaltCode) -> ! {
        threads::halt(code)
    }
    fn may_have_pockets() -> bool {
        !HAS_NO_POCKETS.load(Relaxed)
    }
    fn has_the_lock(of: LockOf) {
        LOCKS.fetch_add(1, Relaxed);
        LOOKS_IN_THIS_HOLD.set(0);
        if of == LockOf::TheKernel {
            KERNELS_LOCKS.fetch_add(1, Relaxed);
        }
    }
    fn looks_at_one() {
        let looks = LOOKS_IN_THIS_HOLD.get() + 1;
        LOOKS_IN_THIS_HOLD.set(looks);
        MOST_LOOKS.fetch_max(looks, Relaxed);
    }
    fn in_fork() {
        machine().stop_if_held(Host::IN_FORK, 1)
    }
    fn after_copy() {
        machine().stop_if_held(Host::AFTER_COPY, 1)
    }
    fn zero_object_at(addr: usize) {
        machine().power().zero_objects.push(addr)
    }
    fn after_clear_tid() {
        machine().stop_if_held(Host::AFTER_CLEAR_TID, 1)
    }
    fn after_the_last_count() {
        machine().stop_if_held(Host::AFTER_THE_LAST_COUNT, 1)
    }
    fn before_a_limit_changes() {
        machine().stop_if_held(Host::LIMITS + u64::from(here().0), 1)
    }
    fn told_in_one_hold(count: usize) {
        machine().power().told_in_holds.push(count)
    }
    fn fewer_owners() -> Option<OwnerCount> {
        Some(OwnerCount(FEWER_OWNERS.load(Relaxed))).filter(|most| most.0 > 0)
    }
}
