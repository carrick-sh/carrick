//! What an embedder sees.
use crate::{
    backend::{self, Vm},
    jobs::Board,
    link::Link,
    lock,
};
use carrick_machine::{
    Backend, BadKernel, Bell, CpuCount, CpuError, CreateError, KernelFile, Roster, Start, VmConfig,
    Wreck,
};
use carrick_wire::{Count, End, JobId, PersonalityName, StartError};
use std::{
    fmt, io,
    mem::take,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

/// What runs in the machine: a kernel, and the kinds of program that it knows.
#[derive(Clone)]
pub struct System {
    file: Vec<u8>,
}
impl System {
    pub fn from_kernel_file(bytes: Vec<u8>) -> System {
        System { file: bytes }
    }
}

/// A running machine. The last clone to go stops it, whatever its programs are doing, and waits until its
/// threads have ended.
#[derive(Clone)]
pub struct Machine(Arc<Up>);
struct Up {
    board: Arc<Board>,
    link: Arc<Link>,
    /// One for each CPU.
    threads: Mutex<Vec<JoinHandle<()>>>,
}
impl Machine {
    /// Two CPUs and 1 GiB. It returns when the kernel is up.
    pub fn new(system: System) -> Result<Machine, Error> {
        Machine::builder(system).start()
    }
    pub fn builder(system: System) -> Builder {
        Builder {
            system,
            cpus: 2,
            memory: 1 << 30,
            seed: None,
        }
    }
    /// Returns as soon as the kernel has the program. What became of it is for [`Running`] to say.
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error> {
        let job = self.0.board.launch(&what.into())?;
        Ok(Running {
            board: self.0.board.clone(),
            job,
        })
    }
    /// How often the host refused to run a CPU for a moment, and it was tried again. A few aren't a problem.
    pub fn entry_refusals(&self) -> u64 {
        self.0.link.entry_refusals()
    }
    /// Programs may go on for `grace`. Then the kernel ends them, and the machine stops. When this returns,
    /// nothing is left of it but the memory that other clones keep. They answer [`Error::Stopped`] from
    /// now on.
    pub fn shutdown(self, grace: Duration) -> Result<(), ShutdownError> {
        self.shutdown_counted(grace).map(drop)
    }
    /// For exact tests.
    #[doc(hidden)]
    pub fn shutdown_counted(self, grace: Duration) -> Result<Counts, ShutdownError> {
        let up = &self.0;
        up.board.stop(grace).map_err(ShutdownError::Failed)?;
        up.join();
        let (doorbells, stops) = up.board.doorbells_and_stops();
        Ok(Counts {
            kernel: up.link.counts(),
            doorbells,
            stops,
        })
    }
}
impl Up {
    /// Every CPU leaves, or has left.
    fn join(&self) {
        let threads = take(&mut *lock(&self.threads));
        for thread in threads {
            // `Link::run` catches a panic, and the machine's error has its words.
            let ended = thread.join();
            debug_assert!(ended.is_ok(), "a CPU's thread panicked on its way out");
        }
    }
}
impl Drop for Up {
    fn drop(&mut self) {
        self.board.leave();
        self.link.kick_all();
        self.join();
    }
}

/// How to start a machine.
pub struct Builder {
    system: System,
    cpus: u32,
    memory: u64,
    seed: Option<[u8; 32]>,
}
impl Builder {
    /// Each is a thread of this process.
    pub fn cpus(mut self, n: u32) -> Builder {
        self.cpus = n;
        self
    }
    /// Whole blocks of 2 MiB. The host finds memory only for what is used.
    pub fn memory(mut self, bytes: u64) -> Builder {
        self.memory = bytes;
        self
    }
    /// All of the machine's chance comes from it. Without one, the host's own.
    pub fn seed(mut self, seed: [u8; 32]) -> Builder {
        self.seed = Some(seed);
        self
    }
    /// Returns when the kernel is up.
    pub fn start(self) -> Result<Machine, Error> {
        self.start_with(|link| link)
    }
    /// What a CPU rings may be something else in a test.
    fn start_with(self, bell: impl FnOnce(Arc<Link>) -> Arc<dyn Bell>) -> Result<Machine, Error> {
        let kernel = KernelFile::parse(&self.system.file, Vm::MACHINE).map_err(Error::BadKernel)?;
        let cpus = CpuCount::new(self.cpus).ok_or_else(|| {
            let what = format!("a machine can't have {} CPUs", self.cpus);
            Error::Host(io::Error::new(io::ErrorKind::InvalidInput, what))
        })?;
        let seed = match self.seed {
            Some(seed) => seed,
            None => chance().map_err(Error::Host)?,
        };
        let board = Arc::new(Board::new(cpus.get()));
        let link = Arc::new(Link::new(board.clone()));
        let ram = self.memory;
        let (vm, facts) = backend::create(&VmConfig { cpus, ram }, bell(link.clone()))?;
        let start = Start {
            cpus,
            facts: &facts,
            seed,
            own: 0,
        };
        let loaded = kernel.load(vm.ram(), &start).map_err(Error::BadKernel)?;
        let vm = Arc::new(vm);
        link.connect(vm.clone(), loaded.record);

        let (roster, seats) = Roster::new(cpus);
        let threads = seats.into_iter().filter_map(|seat| {
            let id = seat.id();
            let (vm, entry) = (vm.clone(), loaded.entry.clone());
            let (its_link, its_roster) = (link.clone(), roster.clone());
            let life = move || its_link.run(vm, &its_roster, seat, &entry);
            let thread = thread::Builder::new().name(format!("carrick CPU {}", id.0));
            match thread.spawn(life) {
                Ok(thread) => Some(thread),
                Err(why) => {
                    roster.abort(id, CpuError(why));
                    link.left(&roster);
                    None
                }
            }
        });
        let threads = Mutex::new(threads.collect());
        // From here on it belongs to the CPUs' threads.
        drop(vm);
        let machine = Machine(Arc::new(Up {
            board,
            link,
            threads,
        }));
        machine.0.board.is_up()?;
        Ok(machine)
    }
}
fn chance() -> io::Result<[u8; 32]> {
    let mut seed = [0; 32];
    // SAFETY: it fills in this many bytes, or fails.
    match unsafe { libc::getentropy(seed.as_mut_ptr().cast(), seed.len()) } {
        0 => Ok(seed),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What to run.
pub struct LaunchSpec {
    /// Which kind of program it is. The kernel file says which it knows.
    pub personality: PersonalityName,
    /// Only the personality can read it.
    pub payload: Vec<u8>,
    pub stdout: Stdio,
    pub stderr: Stdio,
}
/// Where a program's output goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdio {
    /// Nowhere.
    Null,
    /// Into [`Output`]. All of it stays in this process's memory until somebody asks.
    Captured,
}

/// A program that was started. If this goes, the program goes on, and what it writes from then on is
/// refused.
pub struct Running {
    /// Not the machine: nobody has to let go of this for the machine to stop.
    board: Arc<Board>,
    job: JobId,
}
impl Running {
    /// Waits until the program has loaded, or never will.
    pub fn loaded(&self) -> Result<(), Error> {
        self.board.loaded(self.job)
    }
    /// Waits until the program has ended, and all of its output is here.
    pub fn wait(&self) -> Result<End, Error> {
        self.board.ended(self.job)
    }
    pub fn wait_with_output(self) -> Result<Output, Error> {
        let end = self.wait()?;
        let [stdout, stderr] = self.board.take_output(self.job);
        Ok(Output {
            end,
            stdout,
            stderr,
        })
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.board.forget(self.job);
    }
}
/// How a program ended, and what it wrote. Both are empty unless they were [`Stdio::Captured`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub end: End,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
/// What happened in a machine's life. Exact, because it has stopped.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct Counts {
    /// In the order of `carrick_wire::Count`.
    pub kernel: [u64; Count::ALL],
    /// How often a CPU called for the host.
    pub doorbells: u64,
    /// How often a CPU came back from running the guest.
    pub stops: u64,
}

#[derive(Debug)]
pub enum Error {
    /// This host has none that we know, or it is switched off.
    NoHypervisor,
    /// The hypervisor is there, and this process may not use it. On a Mac the program must be signed for it.
    NoPermission,
    /// The host has no more machines to give. On a Mac each process has one at a time.
    TooManyMachines,
    /// Its hypervisor can't do something that we need.
    HostLacks(&'static str),
    /// This isn't a kernel file, or not one for us.
    BadKernel(BadKernel),
    /// The kernel takes no payload that is longer than this.
    TooBig { most: usize },
    /// The program never ran.
    NotStarted(StartError),
    /// The machine is broken, and everything in it is gone. This is all that is left of it.
    Kernel(Arc<Wreck>),
    /// The machine has been stopped.
    Stopped,
    /// The host refused something.
    Host(io::Error),
}
impl From<CreateError> for Error {
    fn from(why: CreateError) -> Error {
        match why {
            CreateError::Absent => Error::NoHypervisor,
            CreateError::Denied => Error::NoPermission,
            CreateError::Busy => Error::TooManyMachines,
            CreateError::Lacks(what) => Error::HostLacks(what),
            CreateError::Host(why) => Error::Host(why),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoHypervisor => f.write_str("this host has no hypervisor that we can use"),
            Error::NoPermission => f.write_str("this process may not use the hypervisor"),
            Error::TooManyMachines => f.write_str("no more machines can be started here"),
            Error::HostLacks(what) => write!(f, "this host's hypervisor lacks {what}"),
            Error::BadKernel(why) => write!(f, "the kernel file is no good: {why:?}"),
            Error::TooBig { most } => write!(f, "the payload has more than {most} bytes"),
            Error::NotStarted(why) => write!(f, "the program didn't start: {why:?}"),
            Error::Kernel(wreck) => write!(f, "the machine broke down: {wreck}"),
            Error::Stopped => f.write_str("the machine has been stopped"),
            Error::Host(why) => write!(f, "the host refused: {why}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Host(why) => Some(why),
            Error::NoHypervisor
            | Error::NoPermission
            | Error::TooManyMachines
            | Error::HostLacks(_)
            | Error::BadKernel(_)
            | Error::TooBig { .. }
            | Error::NotStarted(_)
            | Error::Kernel(_)
            | Error::Stopped => None,
        }
    }
}

/// This clone of the machine is gone all the same.
#[derive(Debug)]
pub enum ShutdownError {
    /// It didn't stop because it was asked to: it was stopped before, or broke down.
    Failed(Error),
}
impl fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ShutdownError::Failed(why) = self;
        write!(f, "the machine didn't stop as it was asked to: {why}")
    }
}
impl std::error::Error for ShutdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let ShutdownError::Failed(why) = self;
        Some(why)
    }
}

#[cfg(all(
    test,
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
mod tests {
    use super::*;
    use carrick_machine::CpuId;
    use std::{
        cell::RefCell,
        sync::atomic::{AtomicBool, Ordering::Relaxed},
    };

    fn builder() -> Builder {
        let kernel = carrick_bare::build_kernel("carrick-bare", "peer");
        Machine::builder(System::from_kernel_file(kernel)).memory(64 << 20)
    }
    /// It has nothing to do, so it never ends.
    fn nothing() -> LaunchSpec {
        LaunchSpec {
            personality: carrick_bare::peer::PERSONALITY,
            payload: Vec::new(),
            stdout: Stdio::Captured,
            stderr: Stdio::Captured,
        }
    }
    /// A Mac's process has one machine at a time.
    static ONE: Mutex<()> = Mutex::new(());

    /// Rings so many times, and then falls off.
    struct Loose(Arc<Link>, Mutex<u32>);
    impl Bell for Loose {
        fn ring(&self, cpu: CpuId) {
            let left = lock(&self.1).checked_sub(1);
            *lock(&self.1) = left.expect("the bell fell off");
            self.0.ring(cpu);
        }
    }
    fn fell_off(why: Error) {
        let Error::Kernel(wreck) = why else {
            panic!("{why}")
        };
        let words = "the thread of CPU 0 panicked: the bell fell off";
        assert_eq!(wreck.why, words);
    }

    /// It panics on a CPU's own thread, inside `Cpu::run`, so no stop ever tells of it.
    #[test]
    fn a_panic_in_the_bell_is_an_error() {
        let _one = lock(&ONE);
        let start = |rings| builder().start_with(|link| Arc::new(Loose(link, Mutex::new(rings))));
        // Before the kernel is up.
        fell_off(start(0).err().expect("nobody has rung"));
        // And with a program in it. Once that has begun, the kernel rings for the next command.
        let machine = start(1).expect("one ring is enough");
        let program = machine.run(nothing()).expect("it was launched");
        fell_off(program.wait().expect_err("nobody has rung"));
        let ShutdownError::Failed(why) = machine.shutdown(Duration::ZERO).expect_err("it broke");
        fell_off(why);
    }

    #[test]
    fn a_dropped_reply_is_an_error() {
        let _one = lock(&ONE);
        let machine = builder().start().expect("a machine");
        machine.0.board.drop_the_question();
        let Err(Error::Kernel(wreck)) = machine.run(nothing()) else {
            panic!("it asks again")
        };
        let words = wreck.to_string();
        assert!(words.contains("left: Some(Unanswered)"), "{words}");
    }

    /// A CPU's thread that has rung takes a while to go.
    struct Slow(Arc<Link>, Arc<AtomicBool>);
    struct LastOfAll(Arc<AtomicBool>);
    impl Drop for LastOfAll {
        fn drop(&mut self) {
            thread::sleep(Duration::from_millis(50));
            self.0.store(true, Relaxed);
        }
    }
    impl Bell for Slow {
        fn ring(&self, cpu: CpuId) {
            thread_local!(static ITS: RefCell<Option<LastOfAll>> = const { RefCell::new(None) });
            ITS.with_borrow_mut(|its| *its = its.take().or(Some(LastOfAll(self.1.clone()))));
            self.0.ring(cpu);
        }
    }
    #[test]
    fn shutdown_waits_for_every_thread() {
        let _one = lock(&ONE);
        let gone = Arc::new(AtomicBool::new(false));
        let machine = builder().start_with(|link| Arc::new(Slow(link, gone.clone())));
        let machine = machine.expect("a machine");
        // Another clone is still there, so it isn't the last one's drop that waits.
        let other = machine.clone();
        machine.shutdown(Duration::ZERO).expect("it stops");
        assert!(gone.load(Relaxed), "a CPU's thread is still there");
        drop(other);
    }

    /// Else a machine that runs for months would keep a little of every program.
    #[test]
    fn a_program_that_is_over_is_forgotten() {
        use carrick_wire::{News, Offer, StreamId};
        let _one = lock(&ONE);
        let machine = builder().start().expect("a machine");
        // The kernel's side of it, without the kernel.
        let board = &machine.0.board;
        let over = News::Ended(End {
            how: carrick_wire::How::Exited,
            code: 0,
        });
        for _ in 0..3 {
            // Whoever started it goes last, and then first.
            let program = machine.run(nothing()).expect("it was launched");
            let job = program.job;
            assert_eq!(board.sizes(), [1, 2, 0]);
            board.report(job, News::Loaded).expect("it was launched");
            board.report(job, over).expect("it was loaded");
            assert_eq!(board.sizes(), [1, 0, 0]);
            program.wait().expect("it has ended");
            drop(program);
            assert_eq!(board.sizes(), [0, 0, 0]);

            let program = machine.run(nothing()).expect("it was launched");
            let job = program.job;
            let offer = Offer(job.0 * 2);
            board.open(StreamId(9), offer).expect("it was offered");
            drop(program);
            assert_eq!(board.sizes(), [1, 1, 1]);
            board.report(job, News::Loaded).expect("it was launched");
            board.report(job, over).expect("it was loaded");
            assert_eq!(board.sizes(), [0, 0, 1]);
            board.close(StreamId(9)).expect("it is open");
            assert_eq!(board.sizes(), [0, 0, 0]);
        }
        machine.shutdown(Duration::ZERO).expect("it stops");
    }
}
