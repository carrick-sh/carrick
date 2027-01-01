//! What an embedder sees.
use crate::{
    backend::{self, Vm},
    clock::{Clock, Wall},
    images::{Images, Place},
    jobs::{Board, Launched, Theirs, Until},
    link::{Inside, Link},
    lock,
    reactor::read_until,
    stdio::Lent,
    threads,
};
use carrick_machine::{
    Backend, BadKernel, Bell, CpuCount, CpuError, CreateError, KernelFile, LoadError, MapError,
    Noted, Roster, Start, VmConfig, Wreck, wall_at_zero,
};
use carrick_wire::{Count, End, JobId, MostThreads, PersonalityName, StartError, Stumbling, wrong};
use std::{
    borrow::Cow,
    fmt,
    fs::File,
    io::{self, PipeReader, PipeWriter},
    mem::take,
    sync::{Arc, Mutex, Weak},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

/// What runs in the machine: a kernel, and the kinds of program that it knows.
#[derive(Clone)]
pub struct System {
    file: Cow<'static, [u8]>,
}
impl System {
    /// `bytes` is the whole file, as a `Vec` or as bytes that are part of your program. Nobody looks at it before a machine
    /// starts, and a bad one is [`Error::BadKernel`] then.
    pub fn from_kernel_file(bytes: impl Into<Cow<'static, [u8]>>) -> System {
        System { file: bytes.into() }
    }
}

/// A running machine. The last clone to go stops it, whatever its programs are doing, and waits until its
/// threads have ended, but for one that hangs in a write to what we were lent. It has nobody to tell, so it has no limit either: if the
/// host itself may hang, call [`Machine::shutdown`] or [`Machine::give_up`] first. They leave nothing to wait for. So keep a clone for as
/// long as a program should run.
///
/// After a `fork`, the child has none of its threads. All that the child may do is become another program. Until
/// then it has both ends of each [`Stdio::Piped`]. So somebody who has taken one finds its end only after that, and
/// if they drop it, the program hears of that only after that. The same goes for [`Stdin::Piped`], and there the
/// program may wait for the end of its input. Nothing else waits for the child. Once [`Running::wait`] has returned, all that will ever come from the program is in the pipe.
#[derive(Clone)]
pub struct Machine(Arc<Up>);
struct Up {
    board: Arc<Board>,
    link: Arc<Link>,
    images: Images,
    /// One for each CPU.
    threads: Mutex<Vec<JoinHandle<()>>>,
    clock: Mutex<Option<Clock>>,
}
impl Machine {
    /// Two CPUs and 1 GiB. As [`Builder::start`], it returns when the kernel is up.
    pub fn new(system: System, within: Duration) -> Result<Machine, Error> {
        Machine::builder(system).start(within)
    }
    /// The same machine, to be changed before it starts.
    pub fn builder(system: System) -> Builder {
        Builder {
            system,
            cpus: 2,
            memory: 1 << 30,
            seed: None,
            kick_signal: None,
            wall: Box::new(SystemTime::now),
        }
    }
    /// Returns as soon as the kernel has the program. What became of it is for [`Running`] to say, which
    /// doesn't keep the machine.
    ///
    /// It waits for the kernel, for as long as that takes. [`Machine::shutdown`] or [`Machine::give_up`] on another thread ends that.
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error> {
        let what = what.into();
        let image = what.image.as_deref();
        let image = image.map(|file| self.image_at(file)).transpose()?;
        let new = self.0.board.launch(what, image)?;
        let Launched { job, stdin, output } = new;
        Ok(Running {
            board: self.0.board.clone(),
            job,
            stdin: Mutex::new(stdin),
            output,
        })
    }
    /// Every program of an image uses the same one.
    fn image_at(&self, file: &File) -> Result<Place, Error> {
        let place = self.0.images.place(file, &self.0.link);
        // Without a machine there's nothing to map it into, and the board knows why.
        place.unwrap_or_else(|| Err(self.0.board.over()))
    }
    /// How often the host refused to run a CPU for a moment, and it was tried again. A few aren't a problem.
    pub fn entry_refusals(&self) -> u64 {
        self.0.link.entry_refusals()
    }
    /// How often the host couldn't read a page of an image that the machine would have used soon. It should be 0. If it isn't, somebody has cut
    /// a file short while a machine uses it, or a disk or some memory of the host is broken.
    ///
    /// The machine goes on. It ends only if a program uses such a page, and says so then.
    pub fn image_misses(&self) -> u64 {
        self.0.link.image_misses()
    }
    /// How often this has happened so far. For a test that has to know it while a program still runs, and may never end.
    #[doc(hidden)]
    pub fn count_so_far(&self, what: Count) -> u64 {
        let all = self.0.link.counts();
        all.get(what as usize).copied().unwrap_or_default()
    }
    /// What each CPU has noted last, for a test that has to know what they did at the same moment.
    #[doc(hidden)]
    pub fn trace(&self) -> Vec<Vec<Noted>> {
        self.0.link.trace()
    }
    /// A copy of the guest's memory, for a test that looks for what shouldn't be there.
    #[doc(hidden)]
    pub fn memory(&self) -> Option<Vec<u8>> {
        self.0.link.memory()
    }
    /// For the tools that look at the kernel from outside. `None` before it is there.
    #[doc(hidden)]
    pub fn inside(&self) -> Option<Inside> {
        self.0.link.inside()
    }
    /// How often the kernel has done each [`Count`] until now. Exact once every CPU sleeps, as when
    /// [`Stumbling::is_quiet_after`] says so.
    #[doc(hidden)]
    pub fn counts(&self) -> [u64; Count::ALL] {
        self.0.link.counts()
    }
    /// Why this machine is no more, and `None` as long as it runs. For a test that looks into its memory for something that the
    /// kernel tells nobody: that would never come, and nobody would wake the test.
    #[doc(hidden)]
    pub fn over_by_now(&self) -> Option<Error> {
        self.0.board.over_by_now()
    }
    /// For a test that has something happen in the kernel that hardly ever does. `None` in every build but one with
    /// `--cfg carrick_planted`.
    #[doc(hidden)]
    pub fn stumbling(&self) -> Option<&Stumbling> {
        self.0.link.stumbling()
    }
    /// Programs may go on for `grace`. Then the kernel ends them, as [`Running::kill`] does, and what they wrote to
    /// [`Stdio::Inherit`] has the same time again to go out. When this returns, nothing is left of the machine but the
    /// memory that other clones keep. They answer [`Error::Stopped`] from now on.
    ///
    /// What doesn't go out in that time is lost, and with no `grace` that may be nearly all of it. Nobody hears of that,
    /// not from [`Kept::cut`] either: this process has lent that output, and doesn't look at it.
    ///
    /// `within` is for the machine itself. If the kernel hasn't halted so long after its programs' time, the machine is ended without it, as
    /// [`Machine::give_up`] does, and this is [`ShutdownError::Failed`]. So it returns after twice `grace` and twice `within` at most.
    /// [`Duration::MAX`] is no limit.
    ///
    /// A kernel that is well needs only a moment. But whoever writes a number here also says what happens if the host hangs: the machine ends,
    /// and doesn't wait any longer for what the host still does for it.
    pub fn shutdown(self, grace: Duration, within: Duration) -> Result<(), ShutdownError> {
        self.shutdown_counted(grace, within).map(drop)
    }
    /// Ends a machine that no longer answers, without asking its kernel. Whoever waits for something in it, on
    /// whichever thread, gets the same error as this returns. It says what the CPUs were doing, and what everybody waited for ([`Wreck::stood`]).
    ///
    /// Each CPU is called back from the guest, and has `within` to come. One whose thread hangs in the host's own kernel can't. The
    /// machine is over without it then, and [`Wreck::left_behind`] names it. [`Duration::MAX`] is no limit.
    ///
    /// Only a [`shutdown`](Machine::shutdown) or a [`start`](Builder::start) whose time is up does this by itself. A program that takes long
    /// never ends a machine, and neither does a [`kill`](Running::kill). A thread that hangs in a write to what this process has lent goes
    /// once somebody takes it, as with [`ShutdownError::Stuck`].
    pub fn give_up(&self, within: Duration) -> Error {
        self.0
            .end_now("the embedder has given up on it".into(), within)
            .0
    }
    /// For a test that may hang. It doesn't keep the machine.
    #[doc(hidden)]
    pub fn watched(&self) -> Watched {
        if wrong!(AWatchKeepsTheMachine) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            std::mem::forget(self.0.clone());
        }
        Watched(Arc::downgrade(&self.0))
    }
    /// For exact tests.
    #[doc(hidden)]
    pub fn shutdown_counted(
        self,
        grace: Duration,
        within: Duration,
    ) -> Result<Counts, ShutdownError> {
        let up = &self.0;
        let within = if wrong!(AStopHasNoLimit) {
            Duration::MAX
        } else {
            within
        };
        let hang = match up.board.stop(grace, within) {
            Ok(()) => up.join(Until::after(within)),
            Err(Error::NoAnswer) => {
                let why = format!("the kernel didn't answer within {within:?}");
                match up.end_now(why, within) {
                    // It has halted just now.
                    (Error::Stopped, hang) => hang,
                    (why, _) => return Err(ShutdownError::Failed(why)),
                }
            }
            Err(why) => {
                // Or somebody else is just stopping it, and sees to that.
                if up.board.over_by_now().is_some() {
                    up.join(Until::after(within));
                }
                return Err(ShutdownError::Failed(why));
            }
        };
        if !hang.is_empty() && !wrong!(StuckInSilence) {
            return Err(ShutdownError::Stuck(hang));
        }
        Ok(Counts {
            kernel: up.link.counts(),
            doorbells: up.board.doorbells(),
            exits: up.link.exits(),
        })
    }
}
/// A machine, for as long as somebody else has it.
#[doc(hidden)]
pub struct Watched(Weak<Up>);
impl Watched {
    /// What everybody waits for, without asking anybody to do anything. Then as [`Machine::give_up`].
    pub fn gives_up(&self, within: Duration, mut says: impl FnMut(String)) {
        let Some(up) = self.0.upgrade() else {
            return says("the machine has gone".into());
        };
        // Each thing that it says ends with a line of JSON, for a program. This one is all there is until every CPU has left.
        let stood = up.link.stands();
        let json = stood.json("as it stood before we asked its CPUs to leave");
        says(format!("{stood}\n{json}"));
        let why = Machine(up).give_up(within);
        let Error::Kernel(wreck) = &why else {
            return says(why.to_string());
        };
        // How it stood has been said. Only the JSON has it once more, as it was when the CPUs were asked.
        let json = wreck.json();
        let mut wreck = Wreck::clone(wreck);
        wreck.stood = None;
        says(format!("{wreck}\n{json}"))
    }
}
impl Up {
    /// Without asking the kernel. This is why, unless there is a better reason. All threads have `within` to leave. Says which hang in
    /// something that we were lent.
    fn end_now(&self, why: String, within: Duration) -> (Error, Vec<Lent>) {
        // Before anybody is kicked, or answers.
        let stood = if wrong!(NobodySaysHowItStood) {
            None
        } else {
            Some(self.link.stands())
        };
        self.board.note_late(why, stood);
        if !wrong!(GivingUpWaitsForTheKernel) {
            self.link.kick_all();
        }
        let until = if wrong!(GivingUpWaitsForEachCpu) {
            Until::DONE
        } else {
            Until::after(within)
        };
        let mut why = self.board.over_in_time(until);
        if matches!(why, Error::NoAnswer) {
            self.board.leave_behind(self.link.crashes());
            why = self.board.over();
        }
        (why, self.join(until))
    }
    /// The machine is over, or is about to be. Waits for the CPUs' threads, unless it ended without one of them: then all of them stay until
    /// that one leaves. The clock's thread has until then. Says which threads hang in something that we were lent.
    fn join(&self, until: Until) -> Vec<Lent> {
        // Whoever comes second waits for the first, so that nothing is left for either.
        let mut threads = lock(&self.threads);
        let all = take(&mut *threads);
        let threads = (!wrong!(SecondDoesntWait)).then_some(threads);
        if !self.board.has_left_some_behind() {
            all.into_iter().for_each(joins);
        }
        let threads = threads.filter(|_| !wrong!(SecondLeavesALentStream));
        // Nobody waits for one that hangs in what we were lent, so this takes no time that the second one may not have.
        let mut hang = self.board.end_lenders();
        // The clock may take the first one's whole time, and the second one may have less.
        let _first = wrong!(TheFirstOnesTimeIsForAll).then_some(threads);
        #[cfg(carrick_planted)]
        if wrong!(TheClocksThreadStays) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            std::mem::forget(lock(&self.clock).take());
            return hang;
        }
        if let Some(clock) = &mut *lock(&self.clock) {
            clock.ends()
        }
        let has_gone = self.board.clock_has_gone(if wrong!(AStopWaitsForTheClock) {
            Until::DONE
        } else {
            until
        });
        if has_gone {
            // Here too, the second waits for the first.
            let mut clock = lock(&self.clock);
            clock.take().map(Clock::thread).into_iter().for_each(joins);
        }
        if !has_gone {
            hang.push(Lent::WallClock);
        }
        hang
    }
}
/// It has nothing left to do, or is about to have nothing.
fn joins(thread: JoinHandle<()>) {
    // `threads::spawn` catches a panic, and the machine's error has its words. If the caller is on its
    // way out of a panic too, a second one would end the whole process.
    let good = thread.join().is_ok() || thread::panicking();
    debug_assert!(good, "a thread of ours panicked on its way out");
}
impl Drop for Up {
    fn drop(&mut self) {
        self.board.leave();
        self.link.kick_all();
        self.join(Until::DONE);
    }
}

/// How to start a machine.
pub struct Builder {
    system: System,
    cpus: u32,
    memory: u64,
    seed: Option<[u8; 32]>,
    kick_signal: Option<i32>,
    wall: Wall,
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
    /// What time it is for the machine's programs. Without one, that is what the host's own clock says, [`SystemTime::now`].
    ///
    /// The machine asks once a second, on a thread of its own, so it has to answer at once. If its own clock is up to 100 ms ahead or behind,
    /// that goes a little slower or faster for a second. If it's further away, it jumps. A program's monotonic clock doesn't go by this.
    ///
    /// If it hangs, so does no program. Whoever ends the machine waits for it as long as they said, and hears so then: [`Lent::WallClock`].
    /// Two have no such limit, and wait until it answers: the drop of the last [`Machine`] if nobody has ended that before, and
    /// [`Builder::start`] if the kernel breaks down while it starts.
    pub fn wall_clock(mut self, says: impl Fn() -> SystemTime + Send + 'static) -> Builder {
        self.wall = Box::new(says);
        self
    }
    /// KVM needs a signal to stop a CPU, and no handler for it ever runs. It must be a standard one, from 1 to
    /// 31, that nobody else here uses, not with `sigwait` or `signalfd` either. Without this it is `SIGSTKFLT`. If
    /// it is to be ignored, that has to be so before the machine starts: whoever begins with it later can lose a
    /// kick, and then the machine doesn't stop. On a Mac no signal is needed.
    pub fn kick_signal(mut self, signal: i32) -> Builder {
        self.kick_signal = Some(signal);
        self
    }
    /// Returns when the kernel is up. If it isn't after `within`, the machine is stopped, and the error says
    /// what its CPUs were doing. They have the same time again to leave.
    pub fn start(self, within: Duration) -> Result<Machine, Error> {
        self.start_with(within, |link| link)
    }
    /// What a CPU rings may be something else in a test.
    fn start_with(
        self,
        within: Duration,
        bell: impl FnOnce(Arc<Link>) -> Arc<dyn Bell>,
    ) -> Result<Machine, Error> {
        let start = Instant::now();
        let kernel = KernelFile::parse(&self.system.file, Vm::MACHINE).map_err(Error::BadKernel)?;
        let cpus = CpuCount::new(self.cpus).ok_or_else(|| {
            let what = format!("a machine can't have {} CPUs", self.cpus);
            Error::Host(io::Error::new(io::ErrorKind::InvalidInput, what))
        })?;
        let seed = match self.seed {
            Some(seed) => seed,
            None => chance().map_err(Error::Host)?,
        };
        let link = Link::new(cpus.get());
        let board = link.board().clone();
        let ram = self.memory;
        let (cfg, bell) = (VmConfig { cpus, ram }, bell(link.clone()));
        // Apple's library starts a thread of its own for this.
        let made = threads::deaf(|| backend::create(&cfg, self.kick_signal, bell));
        let (vm, facts) = made.map_err(Error::Host)??;
        let initial_wall = wall_at_zero(facts.counter_hz, || vm.now(), &self.wall);
        let first = Start {
            cpus,
            facts: &facts,
            seed,
            wall: initial_wall,
            own: 0,
        };
        let loaded = kernel.load(vm.ram(), &first)?;
        let vm = Arc::new(vm);
        link.connect(vm.clone(), loaded.record);

        let (roster, seats) = Roster::new(cpus);
        let threads = seats.into_iter().filter_map(|seat| {
            let id = seat.id();
            let (vm, entry) = (vm.clone(), loaded.entry.clone());
            let (its_link, its_roster) = (link.clone(), roster.clone());
            let life = move |(link, roster): &mut (Arc<Link>, Arc<Roster>)| {
                link.run(vm, roster, seat, &entry)
            };
            let last = |(link, roster): (Arc<Link>, Arc<Roster>)| link.left(&roster);
            let (name, its) = (format!("carrick CPU {}", id.0), (its_link, its_roster));
            match threads::spawn(name, board.alarm(), its, life, last) {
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
        let up = Up {
            board,
            link,
            images: Images::default(),
            threads,
            clock: Mutex::default(),
        };
        match Clock::start(
            up.link.clone(),
            up.board.clone(),
            initial_wall,
            self.wall,
            up.board.alarm(),
        ) {
            Ok(clock) => *lock(&up.clock) = Some(clock),
            Err(_) if wrong!(NoClockThreadIsFine) => {}
            // If there is no thread for a CPU either, the error says that.
            Err(why) => {
                return Err(up
                    .end_now(format!("its clock has no thread: {why}"), within)
                    .0);
            }
        }
        if up.board.is_up(within.saturating_sub(start.elapsed()))? {
            return Ok(Machine(Arc::new(up)));
        }
        Err(up
            .end_now(format!("the kernel wasn't up in {within:?}"), within)
            .0)
    }
}
fn chance() -> io::Result<[u8; 32]> {
    let mut seed = [0; 32];
    let all = if wrong!(HalfASeed) { 16 } else { seed.len() };
    // SAFETY: it fills in this many bytes, or fails.
    match unsafe { libc::getentropy(seed.as_mut_ptr().cast(), all) } {
        0 => Ok(seed),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What to run. More may come, so begin with [`LaunchSpec::new`].
pub struct LaunchSpec {
    /// Which kind of program it is. The kernel file says which it knows.
    pub personality: PersonalityName,
    /// Only the personality can read it.
    pub payload: Vec<u8>,
    /// Its descriptor 0, if it is a Linux program.
    pub stdin: Stdin,
    /// Its descriptor 1.
    pub stdout: Stdio,
    /// Its descriptor 2.
    pub stderr: Stdio,
    /// The files that it starts with: a packed image, as `carrick-linux` makes them. Programs of the same file share it, and
    /// none of them can change it. A Linux program is itself one of its files.
    ///
    /// The machine maps the file, and keeps it mapped until it stops, also after the last program of the image, and if the launch
    /// fails. All images of a machine have 16 GiB together.
    ///
    /// **Nobody may write to the file or shorten it in all that time.** That can end this whole process. The file may be
    /// deleted. If the machine ended without one of its CPUs ([`Wreck::left_behind`]), the file stays mapped until the host lets go of that one.
    pub image: Option<Arc<File>>,
    /// So many threads and processes may it have together with all that it starts, as with Docker's `--pids-limit`. A process counts as one, and each
    /// thread beside its first as one more. `None` is no limit.
    ///
    /// Whoever wants one more hears no. For a Linux program that's EAGAIN.
    pub most_threads: Option<MostThreads>,
}
impl LaunchSpec {
    /// Nobody hears what it says.
    pub fn new(personality: PersonalityName, payload: Vec<u8>) -> LaunchSpec {
        LaunchSpec {
            personality,
            payload,
            stdin: Stdin::Null,
            stdout: Stdio::Null,
            stderr: Stdio::Null,
            image: None,
            most_threads: None,
        }
    }
}
/// What an embedder would like of a program: [`Running::ask`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// To stop what it's doing, as with Ctrl-C. For Linux it's SIGINT.
    Interrupt,
    /// To end. For Linux it's SIGTERM.
    Finish,
}
/// Where a program's input comes from. What the program has started reads from the same one, and each byte goes to whoever is
/// first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stdin {
    /// Nowhere. The program finds the end at once.
    #[default]
    Null,
    /// These, and then the end.
    Bytes(Vec<u8>),
    /// A pipe, for [`Running::take_stdin`]. The program waits for what you write there, and finds the end once you drop it. If
    /// nobody has taken it, [`Running::wait`] drops it.
    ///
    /// While the pipe is full, your write waits for the program. That one may wait in turn, until somebody reads what it prints: so
    /// write on one thread, and read on another. Once neither the program nor what it has started has its input open any
    /// more, or the machine is over, a write fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe), also one that is waiting. If the
    /// program has run, that is so by the time that [`Running::wait`] returns. If it never started, that may take a moment longer. It
    /// never sends a signal.
    ///
    /// It takes two descriptors, and what [`Stdio::Piped`] says of Macs goes for this one too: if another process has got your end,
    /// the program finds the end of its input only once that one is over.
    Piped,
    /// This process's own standard input, as it is when the program is launched. Each byte goes to whoever is first: this program,
    /// another one of any machine, or somebody else who reads it.
    ///
    /// While no program wants any, it's left alone. But once one does, all that is there goes to it, up to 64 KiB. What it hasn't
    /// read by its end is lost.
    ///
    /// Once [`Running::wait`] has returned, nothing more is taken for this program. That goes for anybody who goes on after its end
    /// with the same input too: they still get what had come by then, and after that an error.
    ///
    /// If somebody else reads the same input at that moment, a thread of ours may already be in a read. What that brings is kept for
    /// the next program of this machine that inherits the same input (each input keeps its own leftover bytes). While any program of
    /// this machine still holds that input, those leftover bytes stay without a fixed limit across inputs. Once no program holds an
    /// input any more, at most 16 such idle inputs keep leftover bytes at once, and ones that a stopped program had already begun to
    /// read are the last to lose theirs; if more than 16 idle inputs accumulate leftover bytes before a later program inherits the
    /// oldest one, the oldest idle bytes are dropped and that later program doesn't see them. Without a next program, leftover bytes
    /// are lost. And if the read has brought no bytes but the end, such as a Ctrl-D, the next program doesn't hear of that.
    ///
    /// Two borrowed inputs count as the same only if carrick can tell for certain:
    ///
    /// - **On Linux:** the same pipe or FIFO, the same named terminal device, or descriptors the host confirms share one open file
    ///   description (such as duplicates of an open regular file, socket, or pseudoterminal master).
    /// - **On a Mac:** the same pipe or FIFO, the same pseudoterminal master, or the same named terminal device when its device name
    ///   identifies one terminal. Regular files, Unix sockets, and other descriptors are not matched on a Mac, so if a program is
    ///   stopped during a read of a regular file or a Unix socket, its leftover bytes are lost (as on real Linux).
    ///
    /// On both Linux and a Mac, `/dev/tty` and the same terminal opened by its own device name count as two inputs. Whenever
    /// carrick can't tell for certain, the two descriptors are treated as separate inputs: each waits in its own line, and leftover
    /// bytes read for one are never handed to the other.
    ///
    /// If this is a terminal, the program doesn't notice. It sees a pipe, and Ctrl-D is its end for good.
    Inherit,
}
/// Where a program's output goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdio {
    /// Nowhere. The program doesn't notice: every write works.
    Null,
    /// Into [`Output`]. The first `most` bytes stay in this process's memory until somebody asks. If the
    /// program goes on, it finds that nobody reads any more, as from a pipe that was closed.
    Captured {
        /// In bytes. The output and the errors of a program each have so much for themselves.
        most: usize,
    },
    /// Into a pipe, for [`Running::take_stdout`] and [`Running::take_stderr`]. While it is full, the program waits
    /// for whoever reads it. So read it before you [`wait`](Running::wait) for the program, or let
    /// [`Running::wait_with_output`] do both.
    ///
    /// Each takes two descriptors. A Mac gives a process no more than 256 unless it asks for them. Nor can it make a
    /// pipe that is closed on `exec` from the start: if you start another process at that very moment, that one
    /// keeps it, and whoever has taken it finds its end only once that process is over. As after a `fork`, nothing
    /// else waits for that ([`Machine`]).
    Piped,
    /// Where this process's own goes, as it is when the program is launched. If standard output and error go to the
    /// same place (including `> log 2>&1` and `>> log 2>> log`, a pipe, a terminal, or a Unix socket), what the program writes
    /// to both keeps its order (but not on a Mac, if that is a TCP connection). All programs share one thread for each of the
    /// two. So while a write hangs in what was your standard output once, nothing goes to the new one.
    ///
    /// If nobody reads it any more, the program hears of that. On a Mac your process does too, as after a write of
    /// its own: `SIGPIPE` goes to the whole process there, and ends it unless you ignore the signal or handle it. A
    /// program in Rust ignores it from the start, and one in C has to ask for that. The same goes for `SIGXFSZ`, if
    /// this is a file that has grown to your limit, and that one Rust doesn't ignore. Or take [`Stdio::Piped`] and
    /// write the bytes yourself: our own pipes never send a signal.
    Inherit,
}

/// A program that was started. If this goes, the program goes on, and what it writes from then on is refused,
/// unless that goes to [`Stdio::Inherit`] or into a pipe that somebody has taken. If the machine goes, so does the
/// program.
#[must_use = "without it, nobody hears how the program ends"]
pub struct Running {
    /// Not the machine: nobody has to let go of this for the machine to stop.
    board: Arc<Board>,
    job: JobId,
    /// Until somebody takes it, or waits for the program's end.
    stdin: Mutex<Option<PipeWriter>>,
    /// Standard output and error.
    output: [Theirs; 2],
}
impl Running {
    /// Waits until the program has loaded, or never will. A [`Machine::shutdown`] or [`Machine::give_up`] on another
    /// thread ends that.
    pub fn loaded(&self) -> Result<(), Error> {
        self.board.loaded(self.job)
    }
    /// Waits until the program has ended, and all of its output has arrived: in this process's memory, in the pipe,
    /// or where this process's own goes. So this waits for whoever reads that. What it has started is over
    /// by then too: the program is process 1 of its container, and the rest ends with it, as in Docker.
    ///
    /// If its input is [`Stdin::Piped`] and nobody has taken that, the program finds its end now.
    ///
    /// There is no limit: a program may run for as long as it likes. [`Machine::shutdown`] or [`Machine::give_up`] on another thread ends
    /// the wait, and the machine with it. To end only the program, there is [`kill`](Running::kill).
    pub fn wait(&self) -> Result<End, Error> {
        self.end_input();
        self.board.ended(self.job)
    }
    /// Ends the program, wherever it is, and all that it has started. If it's over already, nothing happens.
    ///
    /// Returns once the kernel has done it. [`wait`](Running::wait) says what became of the program: it was killed, or
    /// it had ended by itself before that, whichever was first.
    ///
    /// From then on nobody waits for whoever reads a [`Stdio::Piped`] of the program, or of what it has started. What
    /// it wrote is in the pipe, as far as that had room. The rest is lost, and [`Kept::cut`] says so. What goes to
    /// [`Stdio::Inherit`] still goes out, however long that takes, and `wait` waits for it. Only the end of the machine
    /// cuts that short.
    ///
    /// If the kernel hasn't said that it's done after `within`, this is [`Error::NoAnswer`], and nothing else happens: the machine
    /// and its other programs go on, and the program is still to be killed. `wait` says when it's over, and a second `kill` waits for the
    /// same one. [`Duration::MAX`] is no limit. If you give up on the kernel, there is [`Machine::shutdown`], or [`Machine::give_up`].
    pub fn kill(&self, within: Duration) -> Result<(), Error> {
        self.board.kill(self.job, within)
    }
    /// Asks the program to stop what it's doing, or to end. The program decides what comes of it. If it's over already, nothing
    /// happens.
    ///
    /// Returns once the kernel has told it, and not when it has done anything. A Linux program that hasn't said what it does then goes
    /// on, because it's process 1 of its container, as in Docker. So whoever wants it to end asks, waits for as long as they like, and
    /// then [kills](Running::kill) it.
    ///
    /// The kernel may take long to hear of it. If it takes longer than `within`, that's [`Error::NoAnswer`], and the program is still asked once
    /// the kernel comes to it.
    pub fn ask(&self, what: Ask, within: Duration) -> Result<(), Error> {
        self.board.ask(self.job, what, within)
    }
    /// Nobody writes any more what the program reads, unless somebody has taken that.
    fn end_input(&self) {
        if !wrong!(NobodyEndsTheInput) {
            drop(lock(&self.stdin).take())
        }
    }
    /// What you write there is the program's standard input, if that is [`Stdin::Piped`] and nobody has it yet.
    pub fn take_stdin(&mut self) -> Option<PipeWriter> {
        lock(&self.stdin).take()
    }
    /// The program's standard output, if it is [`Stdio::Piped`] and nobody has it yet. It ends once the program has
    /// let go of it, and all that it has started, or with the machine.
    ///
    /// Expect many small reads, however large your buffer is. What a program writes comes at once, and not when there is
    /// enough of it. So one that prints short lines without a pause can take hundreds of thousands of reads for a few
    /// million lines. If you do something costly with each of them, such as to draw or to send, collect some first.
    pub fn take_stdout(&mut self) -> Option<PipeReader> {
        let [stdout, _] = &mut self.output;
        stdout.take()
    }
    /// The same for its standard error.
    pub fn take_stderr(&mut self) -> Option<PipeReader> {
        let [_, stderr] = &mut self.output;
        stderr.take()
    }
    /// With all that it wrote until its end, as far as it is [`Stdio::Captured`], or [`Stdio::Piped`] and nobody has
    /// taken the pipe. This reads both pipes meanwhile, however much that is, and keeps all of it in this process's memory.
    /// For a program that may print without a limit, take [`Stdio::Captured`], which has one.
    ///
    /// It returns once the program is over, and all that it has started, or the machine.
    ///
    /// For pipes this needs two descriptors of its own. If the host has none, that's [`Error::Host`], and the output is
    /// lost: this has gone then, as if you had dropped it. Whoever may run out of them takes the pipes and reads them.
    pub fn wait_with_output(mut self) -> Result<Output, Error> {
        if wrong!(NobodyReadsAndNobodyKnows) {
            self.wait()?;
        }
        self.end_input();
        let pipes = self.output.each_mut().map(Theirs::reader);
        let [stdout, stderr] = if pipes.iter().any(Option::is_some) {
            let over = self.board.when_over(self.job).map_err(Error::Host)?;
            read_until(over, pipes).map_err(Error::Host)?
        } else {
            Default::default()
        };
        let end = self.wait()?;
        let [out, err] = &self.output;
        let written = |its: &Theirs, bytes| match its {
            Theirs::Memory(pipe) => take(&mut *lock(&pipe.kept)),
            Theirs::Pipe(_, known) => Kept {
                bytes,
                cut: known.has_lost(),
            },
            Theirs::Nothing => Kept::default(),
        };
        Ok(Output {
            end,
            stdout: written(out, stdout),
            stderr: written(err, stderr),
        })
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.board.forget(self.job, &self.output);
    }
}
/// How a program ended, and what it wrote. What was neither [`Stdio::Captured`] nor in a pipe that we have read has
/// no bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// Whether it ended by itself, and with which code.
    pub end: End,
    /// Empty, and not `cut`, if it went to [`Stdio::Null`] or [`Stdio::Inherit`].
    pub stdout: Kept,
    /// The same for its standard error.
    pub stderr: Kept,
}
/// What a program wrote, from its first byte on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// As the program wrote them. Nobody has looked whether they are text.
    pub bytes: Vec<u8>,
    /// It wrote more than that, and the rest is lost: it was more than [`Stdio::Captured`] allows, or this process had
    /// no memory left, or a [`Stdio::Piped`] was full when the program was killed or the machine stopped. If you have
    /// taken that pipe, `bytes` is empty, and this is about what came through the pipe. It says nothing about
    /// [`Stdio::Inherit`].
    pub cut: bool,
}
/// What happened in a machine's life. Exact, because it has stopped.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counts {
    /// In the order of `carrick_wire::Count`.
    pub kernel: [u64; Count::ALL],
    /// How often a CPU called for the host.
    pub doorbells: u64,
    /// How often a CPU came back from the guest, whatever for: once for each doorbell, and once to halt. A signal for
    /// its thread would be one more.
    pub exits: u64,
}

/// Why something couldn't be done. After [`Error::Kernel`] and [`Error::Stopped`] the machine is gone for good. With the
/// others that come from a running machine, it goes on.
#[derive(Debug)]
pub enum Error {
    /// This host has none that we know, or it is switched off.
    NoHypervisor,
    /// The hypervisor is there, and this process may not use it. On a Mac the program must be signed for it.
    NoPermission,
    /// This process has a machine already, and on a Mac each process has one at a time. Once
    /// [`Machine::shutdown`] has returned, the next one can start.
    OneMachinePerProcess,
    /// The host has no more machines to give.
    TooManyMachines,
    /// Somebody in this process handles the signal that KVM needs to stop a CPU.
    SignalInUse(i32),
    /// No machine can have so much memory here. This is the most.
    TooMuchMemory {
        /// In bytes, for [`Builder::memory`].
        most: u64,
    },
    /// This kernel can't start in so little memory, with so many CPUs. This is the least.
    TooLittleMemory {
        /// In bytes, for [`Builder::memory`].
        least: u64,
    },
    /// Its hypervisor can't do something that we need.
    HostLacks(&'static str),
    /// This isn't a kernel file, or not one for us.
    BadKernel(BadKernel),
    /// The kernel takes no payload that is longer than this.
    TooBig {
        /// In bytes. For a Linux program, that is its arguments, its environment and the folder that it begins in, together.
        most: usize,
    },
    /// The file isn't a packed image: those are whole blocks of 2 MiB. Or it has another length than when this machine mapped
    /// it. Nobody has looked at its bytes for this: whether they are an image is for the kernel to say.
    BadImage,
    /// This image doesn't fit into the machine beside the others that it has. Together they can have so much.
    ImagesTooBig {
        /// In bytes.
        most: u64,
    },
    /// The program never ran.
    NotStarted(StartError),
    /// The machine is broken, and everything in it is gone. This is all that is left of it.
    Kernel(Arc<Wreck>),
    /// The machine has been stopped.
    Stopped,
    /// The kernel hasn't done it in the time that it had. It may still do it, and the machine goes on.
    NoAnswer,
    /// The host refused something.
    Host(io::Error),
}
impl From<LoadError> for Error {
    fn from(why: LoadError) -> Error {
        match why {
            LoadError::BadKernel(why) => Error::BadKernel(why),
            LoadError::TooLittleMemory { least } => Error::TooLittleMemory { least },
        }
    }
}
impl From<CreateError> for Error {
    fn from(why: CreateError) -> Error {
        match why {
            CreateError::Absent => Error::NoHypervisor,
            CreateError::Denied => Error::NoPermission,
            CreateError::OnePerProcess => Error::OneMachinePerProcess,
            CreateError::Busy => Error::TooManyMachines,
            CreateError::SignalInUse(signal) => Error::SignalInUse(signal),
            CreateError::TooMuch { most } => Error::TooMuchMemory { most },
            CreateError::Lacks(what) => Error::HostLacks(what),
            CreateError::Host(why) => Error::Host(why),
        }
    }
}
impl From<MapError> for Error {
    fn from(why: MapError) -> Error {
        match why {
            MapError::NotWhole => Error::BadImage,
            MapError::NoRoom { most } => Error::ImagesTooBig { most },
            MapError::Host(why) => Error::Host(why),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoHypervisor => f.write_str("this host has no hypervisor that we can use"),
            Error::NoPermission => f.write_str("this process may not use the hypervisor"),
            Error::OneMachinePerProcess => f.write_str("this process has a machine already"),
            Error::TooManyMachines => f.write_str("no more machines can be started here"),
            Error::SignalInUse(signal) => {
                write!(
                    f,
                    "a handler in this process has signal {signal}, which we need"
                )
            }
            Error::TooMuchMemory { most } => {
                write!(f, "a machine can have at most {most} bytes of memory here")
            }
            Error::TooLittleMemory { least } => {
                write!(f, "this machine needs at least {least} bytes of memory")
            }
            Error::HostLacks(what) => write!(f, "this host's hypervisor lacks {what}"),
            Error::BadKernel(why) => write!(f, "the kernel file is no good: {why:?}"),
            Error::TooBig { most } => write!(f, "the payload has more than {most} bytes"),
            Error::BadImage => {
                f.write_str("the image isn't whole blocks of 2 MiB, or its length has changed")
            }
            Error::ImagesTooBig { most } => {
                write!(
                    f,
                    "all images of this machine can have {most} bytes together"
                )
            }
            Error::NotStarted(why) => write!(f, "the program didn't start: {why:?}"),
            Error::Kernel(wreck) => write!(f, "the machine broke down: {wreck}"),
            Error::Stopped => f.write_str("the machine has been stopped"),
            Error::NoAnswer => f.write_str("the kernel hasn't done it in time"),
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
            | Error::OneMachinePerProcess
            | Error::TooManyMachines
            | Error::SignalInUse(_)
            | Error::TooMuchMemory { .. }
            | Error::TooLittleMemory { .. }
            | Error::HostLacks(_)
            | Error::BadKernel(_)
            | Error::TooBig { .. }
            | Error::BadImage
            | Error::ImagesTooBig { .. }
            | Error::NotStarted(_)
            | Error::Kernel(_)
            | Error::Stopped
            | Error::NoAnswer => None,
        }
    }
}

/// This clone of the machine is gone all the same.
#[derive(Debug)]
pub enum ShutdownError {
    /// The machine has stopped, and its memory is free. But a thread is still in a write to what this process has
    /// lent, because nobody has taken it in time, or in a read because somebody else was faster. The thread ends as soon as somebody does. Without any `grace` this
    /// may only mean that the write isn't over yet. If it's in [`Lent::WallClock`], the machine's memory stays until then.
    Stuck(Vec<Lent>),
    /// It didn't stop because it was asked to: it was stopped before, or broke down, or its kernel didn't answer in time.
    Failed(Error),
}
impl fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShutdownError::Stuck(all)
                if all.contains(&Lent::Stdin) || all.contains(&Lent::WallClock) =>
            {
                write!(
                    f,
                    "the machine has stopped, but a thread still hangs in our {all:?}"
                )
            }
            ShutdownError::Stuck(all) => {
                write!(
                    f,
                    "the machine has stopped, but nobody has read our {all:?} in time"
                )
            }
            ShutdownError::Failed(why) => {
                write!(f, "the machine didn't stop as it was asked to: {why}")
            }
        }
    }
}
impl std::error::Error for ShutdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ShutdownError::Failed(why) => Some(why),
            ShutdownError::Stuck(_) => None,
        }
    }
}

#[cfg(all(
    test,
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
mod tests {
    use super::*;
    use crate::{
        jobs::Pipe,
        stdio::{Lenders, OwnOutput},
    };
    use carrick_bare::{
        HangLimit,
        peer::{COMMAND_LEN, Step, data},
        zeros,
    };
    use carrick_machine::{CpuId, RAM_BASE};
    use carrick_wire::{MOST_BYTES, Offer, Racy, Request, Slot, Span, StreamId, bytes_of};
    use std::{
        env, fs, process,
        sync::{
            LazyLock,
            mpsc::{Receiver, RecvTimeoutError, Sender, channel},
        },
    };

    const RAM: u64 = 64 << 20;
    /// Far longer than any test takes.
    const LIMIT: HangLimit = HangLimit::secs(20);
    /// How long the kernel has to answer. More than the whole test has, so that one that hangs always ends in the same words.
    const ANSWERS: HangLimit = HangLimit::secs(40);

    static KERNEL: LazyLock<Vec<u8>> =
        LazyLock::new(|| carrick_bare::build_kernel("carrick-bare", "peer"));
    fn builder() -> Builder {
        Machine::builder(System::from_kernel_file(KERNEL.clone())).memory(RAM)
    }
    fn machine() -> Machine {
        builder().start(LIMIT.time() / 2).expect("a machine")
    }
    /// Whatever the seed is, programs get random bytes that differ. So nobody else notices one that is easy to
    /// guess. That a byte is the same in all of these by chance happens once in 2^72 runs, for one place.
    #[test]
    fn every_byte_of_a_seed_is_random() {
        let [first, others @ ..] = [(); 10].map(|()| chance().expect("the host has some"));
        for (place, byte) in first.iter().enumerate() {
            let changes = others.iter().any(|other| other[place] != *byte);
            assert!(changes, "byte {place} of a seed is always {byte}");
        }
    }
    /// It has nothing to do, so it never ends.
    fn nothing() -> LaunchSpec {
        LaunchSpec {
            stdout: Stdio::Captured { most: 1 << 30 },
            stderr: Stdio::Captured { most: 1 << 30 },
            ..LaunchSpec::new(carrick_bare::peer::PERSONALITY, Vec::new())
        }
    }
    /// The kernel sends so many times as much as one request can, all with one doorbell. It begins when the
    /// next program is launched.
    fn flood(times: u32) -> LaunchSpec {
        #[repr(align(128))]
        struct Bytes([u8; 128]);
        let (stream, offer) = (StreamId(2), Offer(1));
        let (at, len) = (RAM_BASE, MOST_BYTES);
        let (ring, first) = (Span { at, len }, 0);
        let into = Span {
            at: data(RAM_BASE.0 + RAM),
            len: COMMAND_LEN,
        };
        let all = [
            Request::NextCommand { into },
            Request::Open { stream, offer },
        ];
        let send = Request::Send {
            stream,
            ring,
            first,
        };
        let all = (all.into_iter()).chain((0..times).map(|_| send));
        let mut steps = Vec::new();
        let mut step = |what, n, bytes| steps.push(Step { what, n, bytes });
        for (request, n) in all.zip(10..) {
            let mut slot = Bytes([0; 128]);
            let place = Racy::of(&mut slot.0);
            let place = place.view::<Slot>(0).expect("aligned");
            place.ask(&request);
            place.wrote(len.into());
            step(Step::WRITE, n, slot.0);
            step(Step::PUSH, n, [0; 128]);
            if let Request::NextCommand { .. } = request {
                step(Step::RING, 0, [0; 128]);
                step(Step::WAIT, 1, [0; 128]);
            }
        }
        step(Step::RING, 0, [0; 128]);
        LaunchSpec {
            payload: steps.iter().flat_map(bytes_of).copied().collect(),
            ..nothing()
        }
    }
    fn alone(test: impl FnOnce() + Send + 'static) {
        // A build that waits for another one isn't what the test is timed for.
        LazyLock::force(&KERNEL);
        carrick_bare::alone(LIMIT, test)
    }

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
        let words = "the thread carrick CPU 0 panicked: the bell fell off";
        assert_eq!(wreck.why, words);
    }

    /// It panics on a CPU's own thread, inside `Cpu::run`, so no stop ever tells of it.
    #[test]
    fn a_panic_in_the_bell_is_an_error() {
        alone(|| {
            let start = |rings| {
                builder().start_with(LIMIT.time(), |link| {
                    Arc::new(Loose(link, Mutex::new(rings)))
                })
            };
            // Before the kernel is up.
            fell_off(start(0).err().expect("nobody has rung"));
            // And with a program in it. Once that has begun, the kernel rings for the next command.
            let machine = start(1).expect("one ring is enough");
            let program = machine.run(nothing()).expect("it was launched");
            fell_off(program.wait().expect_err("nobody has rung"));
            match machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect_err("it broke")
            {
                ShutdownError::Failed(why) => fell_off(why),
                stuck => panic!("{stuck}"),
            }
        });
    }

    /// The same goes for the threads that write the programs' output. Whoever waits hears which it was.
    #[test]
    fn a_panic_on_any_thread_is_an_error() {
        alone(|| {
            for (of, name) in [
                (None, "carrick pipes"),
                (Some(OwnOutput::Stdout), "carrick Stdout"),
                (Some(OwnOutput::Stderr), "carrick Stderr"),
            ] {
                eprintln!("{name}:");
                let machine = machine();
                let program = machine.run(nothing()).expect("it was launched");
                machine.0.board.break_the_thread(of);
                let words = format!("the thread {name} panicked: these bytes are in RAM");
                let why = program.wait().expect_err("a thread is broken").to_string();
                assert!(why.contains(&words), "{why}");
                match machine
                    .shutdown(Duration::ZERO, ANSWERS.time())
                    .expect_err("it broke")
                {
                    ShutdownError::Failed(why) => {
                        assert!(why.to_string().contains(&words), "{why}")
                    }
                    stuck => panic!("{stuck}"),
                }
            }
        });
    }

    /// As from a kernel that never asks for a program.
    #[test]
    fn a_machine_has_until_then_to_start() {
        struct Deaf;
        impl Bell for Deaf {
            fn ring(&self, _: CpuId) {}
        }
        alone(|| {
            // The CPUs have the same time to leave after that.
            let within = Duration::from_secs(2);
            let why = builder().start_with(within, |_| Arc::new(Deaf)).err();
            let Some(Error::Kernel(wreck)) = why else {
                panic!("nobody has heard the kernel: {why:?}")
            };
            assert_eq!(wreck.why, "the kernel wasn't up in 2s");
            assert_eq!(wreck.registers.len(), 2, "{wreck}");
            // And it's gone, so the next one can start.
            machine()
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    /// If the clock's thread can't start, the machine refuses and stops its CPUs so the next one can start.
    #[test]
    fn a_machine_without_a_clock_thread_stops() {
        alone(|| {
            crate::clock::refuse_next_start();
            let why = builder().start(LIMIT.time() / 2).err();
            let Some(Error::Kernel(wreck)) = why else {
                panic!("a machine started without its clock thread: {why:?}")
            };
            assert!(
                wreck.why.starts_with("its clock has no thread:"),
                "{}",
                wreck.why
            );
            // And it's gone, so the next one can start.
            machine()
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    /// The kernel sees 512 GiB, and the CPU may address less.
    #[test]
    fn a_machine_can_have_so_much_memory_and_no_more() {
        alone(|| {
            let with = |bytes| builder().memory(bytes).start(LIMIT.time() / 2);
            let most = |bytes| match with(bytes).err() {
                Some(Error::TooMuchMemory { most }) => most,
                other => panic!("{bytes:#x} bytes: {other:?}"),
            };
            let all = most(1 << 52);
            assert_eq!(most(all + (2 << 20)), all);
            let machine = with(all).expect("a kernel can have that much");
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    /// Whoever has a handler for a signal finds out which one it is. Only KVM needs one.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn a_signal_with_a_handler_is_refused_by_name() {
        extern "C" fn nothing(_: i32) {}
        let handle = |how: usize| {
            // SAFETY: zeros are a good one, but for what we fill in.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = how;
            // SAFETY: the handler does nothing, and nobody else here uses this signal.
            let done = unsafe { libc::sigaction(libc::SIGSTKFLT, &action, std::ptr::null_mut()) };
            assert_eq!(done, 0, "{}", io::Error::last_os_error());
        };
        alone(move || {
            handle(nothing as extern "C" fn(i32) as usize);
            let why = builder().start(LIMIT.time() / 2).err();
            handle(libc::SIG_DFL);
            assert!(
                matches!(why, Some(Error::SignalInUse(libc::SIGSTKFLT))),
                "{why:?}"
            );
            machine()
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_second_machine_is_refused_by_name() {
        alone(|| {
            let first = machine();
            let why = builder().start(LIMIT.time() / 2).err();
            assert!(matches!(why, Some(Error::OneMachinePerProcess)), "{why:?}");
            first
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
            machine()
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    /// Where its standard output is kept.
    fn memory(program: &Running) -> &Arc<Pipe> {
        match &program.output[0] {
            Theirs::Memory(pipe) => pipe,
            Theirs::Nothing | Theirs::Pipe(..) => panic!("nobody keeps it"),
        }
    }
    /// Until a CPU's thread is about to copy the program's output, and waits for us to let go of it.
    fn somebody_copies(machine: &Machine, program: &Running) {
        while Arc::strong_count(memory(program)) == 1 {
            if let Some(why) = machine.over_by_now() {
                panic!("the machine has stopped: {why}")
            }
            thread::yield_now();
        }
    }
    /// While a CPU's thread copies, the others and the embedder go on.
    #[test]
    fn a_long_copy_holds_up_nobody() {
        alone(|| {
            let machine = machine();
            let program = machine.run(flood(1)).expect("it was launched");
            let copying = lock(&memory(&program).kept);
            let _next = machine.run(nothing()).expect("it was launched");
            somebody_copies(&machine, &program);
            assert!(!machine.0.board.is_stopping());
            drop(copying);
        });
    }

    /// The kernel has sent 200 MiB, and the first of them is on its way. When the machine goes or breaks,
    /// nobody needs the rest.
    #[test]
    fn a_flood_ends_with_the_machine() {
        alone(|| {
            for breaks in [false, true] {
                let machine = machine();
                let program = machine.run(flood(200)).expect("it was launched");
                let copying = lock(&memory(&program).kept);
                let _next = machine.run(nothing()).expect("it was launched");
                somebody_copies(&machine, &program);
                // A drop waits for the CPUs, and one of them waits for us.
                let gone = thread::spawn(move || {
                    if breaks {
                        machine.0.link.fail("it broke".into());
                        return Some(machine);
                    }
                    drop(machine);
                    None
                });
                while !program.board.is_ending() {
                    thread::yield_now();
                }
                drop(copying);
                program.wait().expect_err("there is no machine any more");
                let kept = lock(&memory(&program).kept);
                let more = kept.bytes.len() - MOST_BYTES as usize;
                assert_eq!(more, 0, "so many bytes came after the end");
                assert!(!kept.cut);
                drop(gone.join().expect("it stops"));
            }
        });
    }

    /// However many programs an image has, the host maps it once. Another file has a place of its own.
    #[test]
    fn one_image_is_mapped_once() {
        alone(|| {
            let machine = machine();
            let [one, again] = zeros(2 << 20);
            let [other, another] = zeros(4 << 20);
            let at = |file| machine.image_at(file).expect("there's room").at;
            let first = at(&one);
            assert_eq!(at(&one), first, "the same image is there twice");
            assert_eq!(at(&again), first, "the same image is there twice");
            let second = at(&other);
            assert_ne!(second, first, "two images are in one place");
            assert_eq!([at(&one), at(&another)], [first, second]);
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }
    /// Nothing starts then. The machine goes on, and has room for a good one.
    #[test]
    fn a_file_that_is_no_image_is_an_error() {
        alone(|| {
            let machine = machine();
            let with = |len| {
                let [file, _] = zeros(len);
                let image = Some(Arc::new(file));
                machine.run(LaunchSpec { image, ..nothing() })
            };
            for len in [0, 1 << 20, (2 << 20) + 1] {
                let why = with(len).err();
                assert!(matches!(why, Some(Error::BadImage)), "{len:#x}: {why:?}");
            }
            let Some(Error::ImagesTooBig { most }) = with(32 << 30).err() else {
                panic!("a machine has room for 32 GiB of images")
            };
            assert!(most <= 16 << 30, "{most:#x}");
            drop(with(2 << 20).expect("it was launched"));
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }
    /// Whoever changes a file that is mapped breaks a promise. If the length tells, the next launch does too.
    #[test]
    fn a_file_that_has_changed_is_an_error() {
        alone(|| {
            let machine = machine();
            let path = env::temp_dir().join(format!("carrick-changes-{}", process::id()));
            let mut new = File::options();
            let file = new.read(true).write(true).create_new(true).open(&path);
            let file = file.expect("a new file");
            fs::remove_file(path).expect("its name");
            file.set_len(2 << 20).expect("a file with a hole");
            machine.image_at(&file).expect("there's room");
            // A longer one takes nothing away from the machine.
            file.set_len(4 << 20).expect("a longer hole");
            let why = machine.image_at(&file).err();
            assert!(
                matches!(why, Some(Error::BadImage)),
                "it has another length, and is taken: {why:?}"
            );
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }
    /// And not a wait, or a file that stays mapped with nobody to unmap it.
    #[test]
    fn a_stopped_machine_takes_no_image() {
        alone(|| {
            let machine = machine();
            let other = machine.clone();
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
            let why = other.image_at(&zeros(2 << 20)[0]).err();
            assert!(matches!(why, Some(Error::Stopped)), "{why:?}");
        });
    }

    #[test]
    fn a_dropped_reply_is_an_error() {
        alone(|| {
            let machine = machine();
            machine.0.board.drop_the_question();
            let Err(Error::Kernel(wreck)) = machine.run(nothing()) else {
                panic!("it asks again")
            };
            let words = wreck.to_string();
            assert!(words.contains("left: Some(Unanswered)"), "{words}");
        });
    }

    /// The kernel hasn't heard of it, and goes on.
    #[test]
    fn a_machine_that_has_started_too_much() {
        alone(|| {
            let machine = machine();
            machine.0.board.use_up_the_numbers();
            for _ in 0..2 {
                let why = machine.run(nothing()).err().expect("no number is left");
                assert!(matches!(why, Error::Host(_)), "{why}");
            }
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }

    /// Not only the last clone's drop does.
    #[test]
    fn shutdown_waits_for_every_thread() {
        alone(|| {
            let machine = machine();
            let other = machine.clone();
            assert_eq!(lock(&other.0.threads).len(), 2);
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
            let left = take(&mut *lock(&other.0.threads));
            assert!(left.is_empty(), "nobody waited for {left:?}");
        });
    }

    /// Whoever comes second finds no thread to join, and the first still waits for one.
    #[test]
    fn the_second_to_give_up_waits_too() {
        alone(|| {
            let machine = machine();
            let (goes, gone) = channel::<()>();
            // As if one of the CPUs' threads had much to do on its way out.
            let slow = thread::spawn(move || {
                gone.recv().expect_err("nobody sends anything");
            });
            lock(&machine.0.threads).push(slow);
            let (tell, hear) = channel();
            let both = [0; 2].map(|_| {
                let (machine, tell) = (machine.clone(), tell.clone());
                thread::spawn(move || {
                    machine.give_up(ANSWERS.time());
                    tell.send(()).expect("it hears that");
                })
            });
            let early = hear.recv_timeout(Duration::from_millis(200));
            assert_eq!(early, Err(RecvTimeoutError::Timeout), "a thread is left");
            drop(goes);
            for one in both {
                one.join().expect("it gave up");
            }
        });
    }

    /// The CPUs have left, and the first still waits for the thread of a lent stream.
    #[test]
    fn the_second_waits_for_a_lent_stream_too() {
        alone(|| {
            let machine = machine();
            let (goes, gone) = channel::<()>();
            let slow = thread::spawn(move || {
                gone.recv().expect_err("nobody sends anything");
            });
            machine.0.board.lends(Lenders::with_a_slow_one(slow));
            let (tell, hear) = channel();
            let both = [0; 2].map(|_| {
                let (machine, tell) = (machine.clone(), tell.clone());
                thread::spawn(move || {
                    machine.give_up(LIMIT.time());
                    tell.send(()).expect("it hears that");
                })
            });
            let early = hear.recv_timeout(Duration::from_millis(200));
            let left = "the thread of a lent stream is left";
            assert_eq!(early, Err(RecvTimeoutError::Timeout), "{left}");
            drop(goes);
            for one in both {
                one.join().expect("it gave up");
            }
        });
    }

    /// A CPU's second ring never comes back, as if the host waited for a disk there. No kick gets a thread out of that.
    struct Keeps {
        link: Arc<Link>,
        rings: Mutex<u32>,
        /// Says that it is in there, and goes with the machine.
        there: Sender<()>,
        /// The disk answers once the other end has gone.
        disk: Mutex<Receiver<()>>,
    }
    impl Bell for Keeps {
        fn ring(&self, cpu: CpuId) {
            let second = {
                let mut rings = lock(&self.rings);
                *rings += 1;
                *rings == 2
            };
            if second {
                self.there.send(()).expect("the test is there");
                lock(&self.disk).recv().expect_err("nobody sends anything");
            }
            self.link.ring(cpu);
        }
    }
    /// The stop comes back without that CPU and names it. Whoever else waits hears the same. Later the host lets go of it, and only then all
    /// of the machine goes. What everybody has heard stays.
    #[test]
    fn a_stop_ends_without_a_cpu_that_the_host_keeps() {
        alone(|| {
            let ((there, in_there), (answers, disk)) = (channel(), channel());
            let bell = |link| -> Arc<dyn Bell> {
                Arc::new(Keeps {
                    link,
                    rings: Mutex::new(0),
                    there,
                    disk: Mutex::new(disk),
                })
            };
            // With another one, it would depend on the host whether that one is back in time.
            let machine = builder().cpus(1).start_with(LIMIT.time() / 2, bell);
            let machine = machine.expect("one ring is enough");
            let program = machine.run(nothing()).expect("it was launched");
            in_there.recv().expect("the kernel rings for the next one");
            let waits = thread::spawn(move || program.wait().expect_err("it never ends"));
            let other = machine.clone();
            let within = Duration::from_millis(100);
            let why = machine.shutdown(Duration::ZERO, within);
            let wreck = |why| {
                let Error::Kernel(wreck) = why else {
                    panic!("it is no wreck: {why}")
                };
                wreck
            };
            let ShutdownError::Failed(why) = why.expect_err("nobody misses a CPU") else {
                panic!("nobody has lent it anything")
            };
            let first = wreck(why);
            assert_eq!(first.why, "the kernel didn't answer within 100ms");
            assert_eq!(first.left_behind, [CpuId(0)], "nobody says which CPU");
            let same = |why| Arc::ptr_eq(&first, &wreck(why));
            assert!(same(waits.join().expect("no panic")));
            assert!(same(other.give_up(within)));

            // Its bell goes with it.
            drop(answers);
            in_there.recv().expect_err("it rings no more");
            let after = other.over_by_now().expect("it's over");
            assert!(same(after), "the end has changed");
        });
    }
    /// A machine whose clock is asked, and never answers. It does once the sender has gone, and then the receiver hears that the clock has.
    fn with_a_clock_that_hangs() -> (Machine, Sender<()>, Receiver<()>) {
        let ((there, in_there), (answers, never)) = (channel(), channel::<()>());
        let machine = builder().wall_clock(move || {
            // Whoever starts the machine asks first.
            if thread::current().name() == Some(crate::clock::NAME) {
                there.send(()).expect("the test is there");
                never.recv().expect_err("nobody sends anything");
            }
            SystemTime::now()
        });
        let machine = machine.start(LIMIT.time() / 2).expect("a machine");
        in_there.recv().expect("it asks once a second");
        (machine, answers, in_there)
    }
    /// The embedder's clock is asked, and never answers. The machine has stopped all the same, and whoever stops it hears of that thread.
    #[test]
    fn a_stop_ends_without_a_clock_that_hangs() {
        alone(|| {
            let (machine, answers, in_there) = with_a_clock_that_hangs();
            // No program has to end, so all of the first time is the kernel's, and only the clock has so little.
            let why = machine.shutdown(LIMIT.time(), Duration::from_millis(100));
            assert_eq!(
                why.expect_err("nobody says that a thread hangs")
                    .to_string(),
                "the machine has stopped, but a thread still hangs in our [WallClock]"
            );
            // The thread goes, and the embedder's clock with it.
            drop(answers);
            in_there.recv().expect_err("it asks no more");
        });
    }
    /// One has no limit and waits for that clock. Another one has little time, and is back after it.
    #[test]
    fn each_has_its_own_time() {
        alone(|| {
            let (machine, answers, in_there) = with_a_clock_that_hangs();
            let other = machine.clone();
            let first = thread::spawn(move || other.give_up(Duration::MAX));
            // From then on it's the first, whoever else comes.
            while (machine.0.threads.try_lock()).is_ok_and(|threads| !threads.is_empty()) {
                thread::yield_now()
            }
            let (tell, hear) = channel();
            let second = thread::spawn(move || {
                machine.give_up(Duration::from_millis(100));
                tell.send(()).expect("the test is there");
            });
            hear.recv_timeout(LIMIT.time() / 2)
                .expect("the second one waits as long as the first");
            second.join().expect("no panic");
            // The other one has heard that nobody waits any longer.
            first.join().expect("no panic");
            drop(answers);
            in_there.recv().expect_err("it asks no more");
        });
    }

    /// Else a machine that runs for months would keep a little of every program.
    #[test]
    fn a_program_that_is_over_is_forgotten() {
        use carrick_wire::News;
        alone(|| {
            let machine = machine();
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
                let reply = crate::link::fake::Kernel::new().reply_to(1);
                assert!(board.close(StreamId(9), 1, reply).is_ok(), "it is open");
                assert_eq!(board.sizes(), [0, 0, 0]);
            }
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .expect("it stops");
        });
    }
}
