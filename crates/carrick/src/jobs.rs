//! What the embedder and the kernel want from each other: programs, their output, and an end.
//!
//! One lock for all of it, and one condition for whoever waits. Nobody does anything slow under it, so what a
//! program writes has a lock of its own.
use crate::{
    Ask, Error, Kept, LaunchSpec, Lent, Stdin, Stdio,
    images::Place,
    input::Source,
    link::{Bad, Batch, GuestBuf, OnlyOne, ReplyTo, Room},
    lock,
    question::{Answer, Asking, Ended, Killing, Question},
    reactor::{Feed, Known, Near, Reactor, Wake, Woken, refused},
    stdio::{Desk, InputPlace, Lenders, OutputPlace, OwnOutput, own_input},
    threads::{Alarm, words},
};
use carrick_machine::{CpuError, CpuId, Crash, RegisterFile, Stand, Wreck};
use carrick_wire::{
    Command, End, HostError, JobId, News, Offer, Reply, StartError, StreamId, Verb, wrong,
};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    fs::File,
    io::{self, PipeReader, PipeWriter},
    mem::{replace, take},
    os::fd::OwnedFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Everything that has been asked for, and what became of it.
pub(crate) struct Board {
    now: Mutex<Now>,
    changed: Condvar,
    /// For each thread of the machine.
    alarm: Alarm,
}
struct Now {
    /// The kernel's [`NextCommand`](carrick_wire::Request::NextCommand). It keeps one out all the time.
    asking: Option<Question>,
    /// How often it has asked.
    asked: u64,
    /// The kernel has heard of this kill, and hasn't asked since.
    told: Option<Told>,
    /// By their number. A program stays until it is over and its [`Running`](crate::Running) has gone.
    jobs: BTreeMap<u32, Job>,
    last_job: u32,
    /// By their number, until the kernel opens them, or until their program is over.
    offers: BTreeMap<u32, Sink>,
    last_offer: u32,
    /// By the number that the kernel gave them.
    streams: BTreeMap<u32, Sink>,
    /// It is there from the first program on that wants a pipe.
    reactor: Option<(Arc<Reactor>, JoinHandle<()>)>,
    lenders: Lenders,

    /// Nobody starts a program any more.
    stopping: bool,
    /// The kernel is to hear that it should halt, after all kills.
    stop_wanted: bool,
    /// The kernel has got it, and so has ended every program that it was told to kill.
    stop_told: bool,
    /// The host has moved the wall clock ahead while another command was in flight.
    wall_changed: bool,
    /// Every CPU is to leave, and nobody has asked the kernel.
    leaving: bool,
    /// What went wrong first.
    fault: Option<String>,
    /// The embedder waits no longer for the kernel. Any other reason is a better one.
    late: Option<Late>,
    registers: Vec<(CpuId, RegisterFile)>,
    cpus: u32,
    /// These have left the guest for good.
    out: Vec<CpuId>,
    /// How many CPUs' threads are still there.
    here: u32,
    /// The machine ended without these. Then no CPU's thread is waited for: each of them stays until all have left.
    left_behind: Vec<CpuId>,
    clock: ClockThread,
    over: Option<Over>,

    doorbells: u64,
}
/// The thread that asks the embedder what time it is. It may hang in there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClockThread {
    Gone,
    Here,
    /// Whoever ended the machine had no more time for it.
    LeftBehind,
}
/// It's there for as long as this is, and the last of all that it has.
pub(crate) struct ClockIsHere(Arc<Board>);
impl ClockIsHere {
    pub fn new(board: Arc<Board>) -> ClockIsHere {
        board.now().clock = ClockThread::Here;
        ClockIsHere(board)
    }
    pub fn board(&self) -> &Board {
        &self.0
    }
}
impl Drop for ClockIsHere {
    fn drop(&mut self) {
        self.0.now().clock = ClockThread::Gone;
        self.0.changed.notify_all();
    }
}
#[derive(Clone)]
struct Late {
    why: String,
    /// What everybody waited for then.
    stood: Option<Stand>,
}
/// Why there is no machine any more.
enum Over {
    Stopped,
    /// One of its CPUs couldn't be made, so none ever ran.
    NoCpu(CpuId, io::Error),
    Wreck(Arc<Wreck>),
}
impl Over {
    fn error(&self) -> Error {
        match self {
            Over::Stopped => Error::Stopped,
            Over::NoCpu(cpu, why) => {
                let words = format!("CPU {} couldn't be made: {why}", cpu.0);
                Error::Host(io::Error::new(why.kind(), words))
            }
            Over::Wreck(wreck) => Error::Kernel(wreck.clone()),
        }
    }
}
struct Job {
    state: State,
    kill: Kill,
    asks: EachAsk,
    /// Somebody can still ask what became of it.
    wanted: bool,
    /// Whoever reads its pipes sleeps there, and not at `changed`. They hear when it's over, or the machine is.
    reader: Option<Wake>,
}
/// What the kernel has heard and hasn't said yet that it's done.
enum Told {
    Kill(Killing),
    Ask(Asking),
}
/// How often a program was to be asked for one thing. Whoever wants that remembers which time was theirs. Several that come before the kernel has
/// asked are one, as the program's signals are.
#[derive(Clone, Copy, Debug, Default)]
struct Asks {
    wanted: u64,
    told: u64,
    done: u64,
}
#[derive(Clone, Copy, Debug, Default)]
struct EachAsk {
    interrupt: Asks,
    finish: Asks,
}
impl EachAsk {
    fn of(&mut self, what: Ask) -> &mut Asks {
        match what {
            Ask::Interrupt => &mut self.interrupt,
            Ask::Finish => &mut self.finish,
        }
    }
    fn next(&self) -> Option<Ask> {
        let all = [(Ask::Interrupt, self.interrupt), (Ask::Finish, self.finish)];
        let next = all.into_iter().find(|(_, asks)| {
            asks.wanted > asks.told && !(asks.told > 0 && wrong!(ASecondAskIsForgotten))
        });
        next.map(|(what, _)| what)
    }
}
/// How far a kill has come. The board remembers it, and not whoever called: that one may have gone when it is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kill {
    NotAsked,
    /// The kernel hears of it as soon as it asks.
    Wanted,
    /// It has heard, and hasn't said yet that it's done.
    Told,
    Done,
}
#[derive(Clone, Copy, Debug)]
enum State {
    Launched,
    Loaded,
    NotStarted(StartError),
    Ended(End),
}
impl State {
    fn is_over(self) -> bool {
        match self {
            State::Launched | State::Loaded => false,
            State::NotStarted(_) | State::Ended(_) => true,
        }
    }
}
/// Whose output, and where it goes. Or whose input, and where it comes from.
struct Sink {
    job: JobId,
    to: To,
    /// How many times the host has taken something for it, and hasn't answered yet.
    sending: u32,
    /// The kernel uses it no more, and wants to hear when all of that has been answered.
    closing: bool,
    /// How many requests about it have come, its `Open` among them. It may wrap, as the kernel's own number does.
    asked: u32,
}
impl Sink {
    /// How many requests came before the last one.
    fn come(&self) -> u32 {
        let itself = if wrong!(ACloseCountsItself) { 0 } else { 1 };
        self.asked.wrapping_sub(itself)
    }
}
/// How many of `after` requests haven't come yet, if so many have. Both numbers may have wrapped, and then the later one is the
/// smaller.
fn missing(after: u32, come: u32) -> i32 {
    after.wrapping_sub(come).cast_signed()
}
enum To {
    /// Its other end is the [`Running`](crate::Running), which may have gone.
    Memory(Weak<Pipe>),
    Thread(Way),
    /// The program reads it.
    Program(Input),
}
/// A program's input. The kernel may close it while a `Recv` is out, and that one may even come later than the `Close`.
struct Input {
    from: Arc<Source>,
    /// Whether a `Recv` waits for its answer.
    out: Arc<AtomicBool>,
    /// How many threads have a `Recv` in hand: they are about to bring bytes, to hand it to whoever does, or to answer one that is cut.
    busy: u32,
    /// The kernel uses it no more. It hears so once so many requests have come, each of them answered or handed on.
    closing: Option<(u32, ReplyTo)>,
}
impl Input {
    fn new(from: Source) -> Input {
        Input {
            from: Arc::new(from),
            out: Arc::default(),
            busy: 0,
            closing: None,
        }
    }
}
/// To the thread that writes it.
#[derive(Clone)]
pub(crate) enum Way {
    Pipe(Arc<Reactor>, Arc<Near>),
    Lent(Arc<Desk>, Arc<File>),
}
impl Way {
    pub fn send(self, batch: Batch) {
        match self {
            Way::Pipe(reactor, to) => reactor.send(to, batch),
            Way::Lent(desk, to) => {
                // If it took more, that write could hang, and nobody would hear of what has gone. Perhaps those were a
                // program's last words, and the kernel waits with its end until it does.
                let (from, reply) = batch.once();
                desk.send(to, from, reply)
            }
        }
    }
    pub fn close(self, reply: ReplyTo) {
        match self {
            Way::Pipe(reactor, to) => reactor.close(to, reply),
            Way::Lent(desk, to) => desk.close(to, reply),
        }
    }
}
/// How long somebody waits.
#[derive(Clone, Copy)]
pub(crate) struct Until(Option<Instant>);
impl Until {
    /// For as long as it takes.
    pub const DONE: Until = Until(None);
    /// More than a clock can count is as long as it takes.
    pub fn after(time: Duration) -> Until {
        Until(Instant::now().checked_add(time))
    }
    /// Whichever is over first.
    fn or(self, other: Until) -> Until {
        Until(self.0.into_iter().chain(other.0).min())
    }
}
/// What becomes of some bytes.
pub(crate) enum Sent<'a> {
    /// They have been taken, or never will be.
    Here(Reply, Sending<'a>),
    /// Somebody else answers.
    There(Way),
}
/// Where one output of a program goes. What is slow about it is done, and nobody has it yet.
enum Fresh {
    Nowhere,
    Memory(usize),
    Pipe(Near, PipeReader),
    Lent(OwnOutput, File),
    /// Where standard output goes.
    Same,
}
impl Fresh {
    fn both(spec: &LaunchSpec) -> io::Result<[Fresh; 2]> {
        let one = |how, lent: OwnOutput| -> io::Result<Fresh> {
            Ok(match how {
                Stdio::Null => Fresh::Nowhere,
                Stdio::Captured { most } => Fresh::Memory(most),
                Stdio::Piped => {
                    let (ours, theirs) = Near::new()?;
                    Fresh::Pipe(ours, theirs)
                }
                Stdio::Inherit => Fresh::Lent(lent, lent.file()?),
            })
        };
        let all = [
            one(spec.stdout, OwnOutput::Stdout)?,
            one(spec.stderr, OwnOutput::Stderr)?,
        ];
        Ok(match all {
            // One stream, so that what goes to either keeps its order.
            [Fresh::Lent(lent, out), Fresh::Lent(_, err)]
                if OutputPlace::same(&out, &err)? && !wrong!(OnePlaceTwoStreams) =>
            {
                [Fresh::Lent(lent, out), Fresh::Same]
            }
            all => all,
        })
    }
}
/// Where its input comes from, likewise.
enum FreshInput {
    Nowhere,
    Bytes(Vec<u8>),
    Pipe(Feed, PipeWriter),
    Lent(File, InputPlace),
}
impl FreshInput {
    fn new(stdin: Stdin) -> io::Result<FreshInput> {
        Ok(match stdin {
            Stdin::Null => FreshInput::Nowhere,
            Stdin::Bytes(all) => FreshInput::Bytes(all),
            Stdin::Piped => {
                let (ours, theirs) = Feed::new()?;
                FreshInput::Pipe(ours, theirs)
            }
            Stdin::Inherit => {
                let file = own_input()?;
                let place = InputPlace::of(&file)?;
                FreshInput::Lent(file, place)
            }
        })
    }
}
/// The embedder's end of one output.
pub(crate) enum Theirs {
    Nothing,
    Memory(Arc<Pipe>),
    /// The reader is here until somebody takes it.
    Pipe(Option<PipeReader>, Arc<Known>),
}

impl Theirs {
    pub fn reader(&mut self) -> Option<&mut PipeReader> {
        match self {
            Theirs::Pipe(reader, _) => reader.as_mut(),
            Theirs::Nothing | Theirs::Memory(_) => None,
        }
    }
    pub fn take(&mut self) -> Option<PipeReader> {
        match self {
            Theirs::Pipe(reader, _) => reader.take(),
            Theirs::Nothing | Theirs::Memory(_) => None,
        }
    }
}

/// Bytes that are on their way. Whoever closes the stream waits until this goes.
pub(crate) struct Sending<'a> {
    board: &'a Board,
    stream: StreamId,
}
impl Drop for Sending<'_> {
    fn drop(&mut self) {
        let mut now = self.board.now();
        if let Some(sink) = now.streams.get_mut(&self.stream.0) {
            sink.sending = sink.sending.saturating_sub(1);
            if sink.closing {
                self.board.changed.notify_all();
            }
        }
    }
}
/// Keeps what one stream of a program says, up to a limit.
pub(crate) struct Pipe {
    most: usize,
    /// Once it is cut, this end is closed.
    pub kept: Mutex<Kept>,
}
impl Pipe {
    fn new(most: usize) -> Arc<Pipe> {
        Arc::new(Pipe {
            most,
            kept: Mutex::default(),
        })
    }
    fn send(&self, from: &GuestBuf) -> Reply {
        let mut kept = lock(&self.kept);
        if kept.cut {
            return refused(HostError::Closed);
        }
        let all = from.len() as usize;
        let room = if wrong!(KeepsEverything) {
            all
        } else {
            self.most.saturating_sub(kept.bytes.len())
        };
        let (count, error) = match from.append_to(&mut kept.bytes, room) {
            Ok(count) if count == all => (count, None),
            Ok(count) => (count, Some(HostError::Closed)),
            // This process has no memory left for it.
            Err(_) => (0, Some(HostError::Failed)),
        };
        kept.cut = error.is_some() && !wrong!(CutInSilence);
        Reply {
            count: count as u64,
            error,
        }
    }
}

pub(crate) const TAKEN: Reply = Reply {
    count: 0,
    error: None,
};

impl Board {
    pub fn new(cpus: u32, alarm: Alarm) -> Board {
        Board {
            now: Mutex::new(Now {
                asking: None,
                asked: 0,
                told: None,
                jobs: BTreeMap::new(),
                last_job: 0,
                offers: BTreeMap::new(),
                last_offer: 0,
                streams: BTreeMap::new(),
                reactor: None,
                lenders: Lenders::default(),
                stopping: false,
                stop_wanted: false,
                stop_told: false,
                wall_changed: false,
                leaving: false,
                fault: None,
                late: None,
                registers: Vec::new(),
                cpus,
                out: Vec::new(),
                here: cpus,
                left_behind: Vec::new(),
                clock: ClockThread::Gone,
                over: None,
                doorbells: 0,
            }),
            changed: Condvar::new(),
            alarm,
        }
    }
    pub fn alarm(&self) -> &Alarm {
        &self.alarm
    }
    fn now(&self) -> MutexGuard<'_, Now> {
        lock(&self.now)
    }
    /// Until `ready` has an answer, or there's no machine to wait for. Or until the time is up, and that's [`Error::NoAnswer`].
    fn wait<T>(
        &self,
        until: Until,
        mut ready: impl FnMut(&mut Now) -> Option<T>,
    ) -> Result<T, Error> {
        let or_over = |now: &mut Now| {
            let answer = ready(now).map(Ok);
            answer.or_else(|| now.over.as_ref().map(|over| Err(over.error())))
        };
        self.in_time(until, or_over).unwrap_or(Err(Error::NoAnswer))
    }
    /// Until `ready` has an answer, whether there's a machine or not. `None` if the time is up. Whatever has come by then counts.
    fn in_time<T>(&self, until: Until, mut ready: impl FnMut(&mut Now) -> Option<T>) -> Option<T> {
        let mut now = self.now();
        loop {
            let left = (until.0).map(|end| end.saturating_duration_since(Instant::now()));
            let is_up = left == Some(Duration::ZERO);
            if is_up && wrong!(TheTimeCountsMoreThanTheAnswer) {
                return None;
            }
            if let Some(answer) = ready(&mut now) {
                return Some(answer);
            }
            now = match left {
                None => (self.changed.wait(now)).unwrap_or_else(PoisonError::into_inner),
                Some(_) if is_up => return None,
                Some(left) => {
                    let again = self.changed.wait_timeout(now, left);
                    again.unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
    }
    /// Without the lock, because it copies.
    fn goes(&self, answer: Option<Answer>) {
        // Only a `Stop` ends them all.
        if let Some(ended) = answer.and_then(Answer::goes) {
            let mut now = self.now();
            now.stop_told = true;
            if !wrong!(NobodyHurries) {
                now.let_go(&ended);
            }
            self.changed.notify_all();
        }
    }
}

/// The embedder's side.
impl Board {
    /// The kernel is up when it asks for its first command. False if it hasn't within that time.
    pub fn is_up(&self, within: Duration) -> Result<bool, Error> {
        let within = if wrong!(StartHasNoEnd) {
            Duration::MAX
        } else {
            within
        };
        let quiet = |now: &mut Now| now.asking.is_none() && now.over.is_none();
        let now = self
            .changed
            .wait_timeout_while(self.now(), within, quiet)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        match &now.over {
            Some(over) => Err(over.error()),
            None => Ok(now.asking.is_some()),
        }
    }
    /// Waits until every CPU has left, or whoever ended the machine has gone on without one. Says why there is no machine any more.
    pub fn over(&self) -> Error {
        self.over_in_time(Until::DONE)
    }
    /// The same, or [`Error::NoAnswer`] if there still is one when the time is up.
    pub fn over_in_time(&self, until: Until) -> Error {
        match self.wait(until, |_| None::<Infallible>) {
            Err(why) => why,
        }
    }
    /// The same, if they have, and `None` as long as one is there. It waits for nobody.
    pub fn over_by_now(&self) -> Option<Error> {
        self.now().over.as_ref().map(Over::error)
    }
    /// It waits for the kernel to ask, which it does again as soon as it has read a command.
    pub fn launch(&self, mut spec: LaunchSpec, image: Option<Place>) -> Result<Launched, Error> {
        let input = FreshInput::new(take(&mut spec.stdin)).map_err(Error::Host)?;
        let spec = &spec;
        let mut fresh = Some((input, Fresh::both(spec).map_err(Error::Host)?));
        let (launched, command, question) = self.wait(Until::DONE, |now| {
            if now.stopping {
                return Some(Err(Error::Stopped));
            }
            // A CPU that was left behind may come back and ask.
            if let Some(over) = now.over.as_ref().filter(|_| !wrong!(ALateCpuTakesALaunch)) {
                return Some(Err(over.error()));
            }
            let most = now.asking.as_ref()?.room();
            if spec.payload.len() > most {
                return Some(Err(Error::TooBig { most }));
            }
            let (launched, command) = match now.launch(spec, image, fresh.take()?, &self.alarm) {
                Ok(new) => new,
                // The kernel goes on asking.
                Err(why) => return Some(Err(why)),
            };
            let question = now.asking.take()?;
            Some(Ok((launched, command, question)))
        })??;
        // Nobody else has to wait for this copy.
        question.launch(&command, &spec.payload);
        Ok(launched)
    }
    pub fn loaded(&self, job: JobId) -> Result<(), Error> {
        self.wait(Until::DONE, |now| match now.jobs.get(&job.0)?.state {
            State::Launched => None,
            State::NotStarted(why) => Some(Err(Error::NotStarted(why))),
            State::Loaded | State::Ended(_) => Some(Ok(())),
        })?
    }
    pub fn ended(&self, job: JobId) -> Result<End, Error> {
        self.wait(Until::DONE, |now| match now.jobs.get(&job.0)?.state {
            State::Launched | State::Loaded => None,
            State::NotStarted(why) => Some(Err(Error::NotStarted(why))),
            State::Ended(end) => Some(Ok(end)),
        })?
    }
    /// Has the kernel end this program, unless it's over. It hears of that when it asks, and once it asks again, it has done it.
    ///
    /// If that takes longer than `within`, the kill stays asked, and nothing else changes.
    pub fn kill(&self, job: JobId, within: Duration) -> Result<(), Error> {
        let answer = {
            let mut now = self.now();
            if now.stopping && wrong!(NoKillInTheGrace) {
                return Err(Error::Stopped);
            }
            now.wants_killed(job);
            now.answers()
        };
        self.goes(answer);
        // First of all: there may be no kernel any more that could ask.
        let done = self.wait(Until::after(within), |now| {
            now.has_killed(job).then_some(())
        });
        if matches!(done, Err(Error::NoAnswer)) {
            let mut now = self.now();
            if wrong!(OnlyWhoeverKillsLetsGo) {
                now.told = None;
            }
            if wrong!(AKillGivesUpTheMachine) {
                now.leaving = true;
            }
        }
        done?;
        if wrong!(AKillCutsWhatWasLent) {
            self.cut_lent()
        }
        Ok(())
    }
    /// Has the kernel ask this program, unless it's over. It hears of that as of a kill, and the program may go on all the same.
    ///
    /// If that takes longer than `within`, the program is still asked once the kernel comes to it.
    pub fn ask(&self, job: JobId, what: Ask, within: Duration) -> Result<(), Error> {
        let (nth, answer) = {
            let mut now = self.now();
            (now.wants_asked(job, what), now.answers())
        };
        self.goes(answer);
        self.wait(Until::after(within), |now| {
            now.has_asked(job, what, nth).then_some(())
        })
    }
    /// For whoever reads the program's pipes, and so can't wait here. It is woken when the program is over, or the
    /// machine. All that the program wrote is in its pipes by then.
    pub fn when_over(&self, job: JobId) -> io::Result<Woken> {
        let (wake, woken) = Wake::new()?;
        let mut now = self.now();
        let machine_over = now.over.is_some();
        match now.jobs.get_mut(&job.0) {
            Some(it) if !machine_over && !it.state.is_over() => it.reader = Some(wake),
            _ => wake.wake(),
        }
        Ok(woken)
    }
    /// Nobody will ask for this one again, or read the pipes that are still in here. A child that this process has
    /// forked may have those too, so it isn't enough that ours go.
    pub fn forget(&self, job: JobId, output: &[Theirs]) {
        let mut now = self.now();
        for its in output {
            if let (Theirs::Pipe(Some(_), known), Some((reactor, _))) = (its, &now.reactor)
                && !wrong!(WaitsForWhoeverHasGone)
            {
                reactor.let_go(known);
            }
        }
        if let Some(it) = now.jobs.get_mut(&job.0) {
            it.wanted = false;
            now.clear(job);
        }
    }
    /// Programs may go on for `grace`. Then the kernel has the same time again and `within` to end them and halt. What they wrote to
    /// something that we were lent has that first time to go out, from when the kernel has ended them all. Before that, a program that
    /// still runs could see that its write is cut.
    ///
    /// [`Error::NoAnswer`] if the kernel hasn't halted by then.
    pub fn stop(&self, grace: Duration, within: Duration) -> Result<(), Error> {
        let mut now = self.now();
        if let Some(over) = &now.over {
            return Err(over.error());
        }
        if replace(&mut now.stopping, true) {
            return Err(Error::Stopped);
        }
        // Whoever waits to start a program hears of it.
        self.changed.notify_all();
        drop(self.changed.wait_timeout_while(now, grace, |now| {
            now.over.is_none() && now.jobs.values().any(|job| !job.state.is_over())
        }));
        let answer = {
            let mut now = self.now();
            if let Some(over) = &now.over {
                return Err(over.error());
            }
            if !wrong!(StopKillsNobody) {
                now.wants_all_killed();
            }
            now.stop_wanted = true;
            now.answers()
        };
        let again = if wrong!(NoSecondGrace) {
            Duration::ZERO
        } else {
            grace
        };
        let halted = if wrong!(AStopWaitsForTheKernel) {
            Until::DONE
        } else {
            Until::after(grace.saturating_add(within))
        };
        self.goes(answer);
        let told = self.wait(halted, |now| {
            (now.stop_told || wrong!(TheCutOvertakesTheKills)).then_some(())
        });
        if told.is_ok() {
            self.over_in_time(Until::after(again).or(halted));
            // If the kernel has halted by now, nothing is left to cut.
            self.cut_lent();
        }
        let why = self.over_in_time(halted);
        if matches!(why, Error::Stopped) {
            Ok(())
        } else {
            Err(why)
        }
    }
    /// The kernel hears that nobody takes what is still on its way to what we were lent.
    fn cut_lent(&self) {
        let desks = self.now().lenders.desks();
        desks.iter().for_each(|desk| desk.cut());
    }
    /// As if somebody had been lent these.
    #[cfg(test)]
    pub fn lends(&self, lenders: Lenders) {
        self.now().lenders = lenders
    }
    /// Every CPU has left. The threads that write to what we were lent end, but for those that hang in it. Says
    /// which.
    pub fn end_lenders(&self) -> Vec<Lent> {
        let lenders = take(&mut self.now().lenders);
        lenders.end()
    }
    /// The time is up, and a CPU's thread is still there. Everybody hears that the machine is over, and nobody waits for that thread.
    pub fn leave_behind(&self, crashes: Vec<Crash>) {
        {
            let mut now = self.now();
            if now.over.is_some() {
                return;
            }
            let all = || (0..now.cpus).map(CpuId);
            let mut kept: Vec<_> = all().filter(|cpu| !now.out.contains(cpu)).collect();
            if kept.is_empty() {
                // They have all left the guest, and one of them hangs on its way out.
                kept = all().collect();
            }
            now.left_behind = kept;
        }
        self.end(None, crashes);
    }
    pub fn has_left_some_behind(&self) -> bool {
        !self.now().left_behind.is_empty()
    }
    /// True once the clock's thread has gone. False if the time is up before that, for whoever else waits for it too: from then on nobody does.
    pub fn clock_has_gone(&self, until: Until) -> bool {
        let ends = |now: &mut Now| match now.clock {
            ClockThread::Here => None,
            ClockThread::Gone => Some(true),
            ClockThread::LeftBehind => Some(false),
        };
        self.in_time(until, ends).unwrap_or_else(|| {
            let mut now = self.now();
            // It may have gone just now.
            if now.clock == ClockThread::Here && !wrong!(TheNextOneWaitsForTheClock) {
                now.clock = ClockThread::LeftBehind;
                self.changed.notify_all();
            }
            now.clock == ClockThread::Gone
        })
    }
    /// Without asking the kernel. Whoever calls it kicks the CPUs after that.
    pub fn leave(&self) {
        let mut now = self.now();
        now.stopping = true;
        now.leaving = true;
    }
    /// How often a CPU rang.
    pub fn doorbells(&self) -> u64 {
        self.now().doorbells
    }
}
/// A program, and the embedder's ends of its streams.
pub(crate) struct Launched {
    pub job: JobId,
    /// If its input is a pipe.
    pub stdin: Option<PipeWriter>,
    /// Standard output and error.
    pub output: [Theirs; 2],
}
impl Now {
    /// The kernel may answer to this command from now on.
    fn launch(
        &mut self,
        spec: &LaunchSpec,
        image: Option<Place>,
        (input, fresh): (FreshInput, [Fresh; 2]),
        alarm: &Alarm,
    ) -> Result<(Launched, Command), Error> {
        let next = |last: &mut u32| -> Result<u32, Error> {
            let all_used = || Error::Host(io::Error::other("this machine has started too much"));
            *last = last.checked_add(1).ok_or_else(all_used)?;
            Ok(*last)
        };
        let job = JobId(next(&mut self.last_job)?);
        let mut offers = [Offer::NONE; 2];
        let mut theirs = [Theirs::Nothing, Theirs::Nothing];
        let mut sinks = Vec::new();
        let sink = |to| Sink {
            job,
            to,
            sending: 0,
            closing: false,
            asked: 0,
        };
        let (from, stdin) = match input {
            FreshInput::Nowhere => (None, None),
            FreshInput::Bytes(all) => (Some(Source::bytes(all)), None),
            FreshInput::Pipe(feed, writer) => {
                let from = Source::Pipe(self.reactor(alarm)?, Arc::new(feed));
                (Some(from), Some(writer))
            }
            FreshInput::Lent(file, place) => {
                let tap = self.lenders.tap(alarm).map_err(Error::Host)?;
                let loan = tap.lend_placed(file, place).map_err(Error::Host)?;
                (Some(Source::Lent(tap, loan)), None)
            }
        };
        let mut reads = Offer::NONE;
        if let Some(from) = from {
            reads = Offer(next(&mut self.last_offer)?);
            sinks.push((reads.0, sink(To::Program(Input::new(from)))));
        }
        let mut before = Offer::NONE;
        for ((fresh, offer), theirs) in fresh.into_iter().zip(&mut offers).zip(&mut theirs) {
            let to = match fresh {
                Fresh::Nowhere => continue,
                Fresh::Same => {
                    *offer = before;
                    continue;
                }
                Fresh::Memory(most) => {
                    let pipe = Pipe::new(most);
                    let to = To::Memory(Arc::downgrade(&pipe));
                    *theirs = Theirs::Memory(pipe);
                    to
                }
                Fresh::Pipe(near, reader) => {
                    *theirs = Theirs::Pipe(Some(reader), near.known.clone());
                    To::Thread(Way::Pipe(self.reactor(alarm)?, Arc::new(near)))
                }
                Fresh::Lent(_, file) if wrong!(OurOutputIsAPipe) => {
                    let near = Arc::new(Near::from(PipeWriter::from(OwnedFd::from(file))));
                    To::Thread(Way::Pipe(self.reactor(alarm)?, near))
                }
                Fresh::Lent(lent, file) => {
                    let desk = self.lenders.desk(lent, alarm).map_err(Error::Host)?;
                    To::Thread(Way::Lent(desk, Arc::new(file)))
                }
            };
            *offer = Offer(next(&mut self.last_offer)?);
            before = *offer;
            sinks.push((offer.0, sink(to)));
        }
        self.offers.extend(sinks);
        let command = Command {
            verb: Verb::Launch as u32,
            job,
            personality: spec.personality,
            stdio: [reads, offers[0], offers[1]],
            // It fits, so it isn't longer than this.
            payload: u32::try_from(spec.payload.len()).unwrap_or(u32::MAX),
            image: image.map_or(0, |image| image.at.0),
            image_len: image.map_or(0, |image| image.len),
            most_threads: spec.most_threads.into(),
            _spare: 0,
        };
        let new = Job {
            state: State::Launched,
            kill: Kill::NotAsked,
            asks: EachAsk::default(),
            wanted: true,
            reader: None,
        };
        self.jobs.insert(job.0, new);
        let launched = Launched {
            job,
            stdin,
            output: theirs,
        };
        Ok((launched, command))
    }
    fn reactor(&mut self, alarm: &Alarm) -> Result<Arc<Reactor>, Error> {
        if let Some((reactor, _)) = &self.reactor {
            return Ok(reactor.clone());
        }
        let new = Reactor::start(alarm).map_err(Error::Host)?;
        Ok(self.reactor.insert(new).0.clone())
    }
    fn has_failed(&self) -> bool {
        self.fault.is_some() || self.late.is_some()
    }
    /// Or nobody knows it any more, because nobody needs it.
    fn is_over(&self, job: JobId) -> bool {
        let its = self.jobs.get(&job.0);
        its.is_none_or(|it| it.state.is_over())
    }
    /// The kernel is to kill this program, unless it's over, or somebody has asked for that already.
    fn wants_killed(&mut self, job: JobId) {
        if self.is_over(job) && !wrong!(KillsWhatIsOver) {
            return;
        }
        if let Some(it) = self.jobs.get_mut(&job.0)
            && (it.kill == Kill::NotAsked || wrong!(AKillIsToldTwice))
        {
            it.kill = Kill::Wanted;
        }
    }
    /// One by one, because the kernel says when it has ended one. After a `Stop` it says nothing. Nobody starts another one any more.
    fn wants_all_killed(&mut self) {
        let mut all: Vec<_> = self.jobs.keys().map(|&job| JobId(job)).collect();
        all.retain(|&job| !self.is_over(job));
        if wrong!(AStopKillsOne) {
            all.truncate(1);
        }
        all.into_iter().for_each(|job| self.wants_killed(job));
    }
    /// The kernel has done it, or there is nothing to do.
    fn has_killed(&self, job: JobId) -> bool {
        let kill = self.jobs.get(&job.0).map(|it| it.kill);
        kill == Some(Kill::Done)
            || self.is_over(job) && !wrong!(KillsWhatIsOver)
            || kill == Some(Kill::Told) && wrong!(KillReturnsTooEarly)
    }
    /// The next one to be killed, unless it has ended meanwhile.
    fn next_kill(&self) -> Option<JobId> {
        let wanted = self.jobs.iter().filter(|(_, it)| {
            it.kill == Kill::Wanted && (!it.state.is_over() || wrong!(KillsWhatIsOver))
        });
        wanted.map(|(&job, _)| JobId(job)).next()
    }
    /// Which time this is for that program.
    fn wants_asked(&mut self, job: JobId, what: Ask) -> u64 {
        let Some(it) = self.jobs.get_mut(&job.0) else {
            return 0;
        };
        let asks = it.asks.of(what);
        asks.wanted = asks.wanted.saturating_add(1);
        asks.wanted
    }
    /// The kernel has told the program, or that one is over.
    fn has_asked(&mut self, job: JobId, what: Ask, nth: u64) -> bool {
        let is_over = self.is_over(job);
        let asks = self.jobs.get_mut(&job.0).map(|it| *it.asks.of(what));
        let has_heard =
            |asks: Asks| asks.done >= nth || asks.told >= nth && wrong!(AnAskReturnsTooEarly);
        is_over || asks.is_none_or(has_heard)
    }
    /// The next one to be asked, unless it has ended meanwhile, and what for.
    fn next_ask(&self) -> Option<(JobId, Ask)> {
        let all = self.jobs.iter().filter(|(_, it)| !it.state.is_over());
        let mut all = all.filter_map(|(&job, it)| Some((JobId(job), it.asks.next()?)));
        all.next()
    }
    /// The answer to the kernel's question, if it has asked and somebody wants something of it. So a question stays only for as long as
    /// nobody does. Kills and what a program is asked go before the `Stop`: after that one the kernel asks no more, and nobody would hear that they are done.
    fn answers(&mut self) -> Option<Answer> {
        if self.late.is_some() || self.over.is_some() {
            return None;
        }
        let question = self.asking.take()?;
        if self.wall_changed && !self.stopping {
            self.wall_changed = false;
            return Some(question.wall_clock());
        }
        let hides = self.stop_wanted && wrong!(AStopOvertakesTheKills);
        if let Some(job) = self.next_kill().filter(|_| !hides) {
            if let Some(it) = self.jobs.get_mut(&job.0) {
                it.kill = Kill::Told;
            }
            let (killing, answer) = question.kill(job);
            self.told = Some(Told::Kill(killing));
            return Some(answer);
        }
        if let Some((job, what)) = self.next_ask() {
            if let Some(it) = self.jobs.get_mut(&job.0) {
                let asks = it.asks.of(what);
                asks.told = asks.wanted;
            }
            let (asking, answer) = question.ask(job, what);
            self.told = Some(Told::Ask(asking));
            return Some(answer);
        }
        if take(&mut self.stop_wanted) {
            return Some(question.stop());
        }
        self.asking = Some(question);
        None
    }
    /// The kernel has asked again. So it has done what it was told. If that was a kill, the program has ended, and nobody waits for whoever reads
    /// its pipes, also if whoever killed it has gone.
    fn what_it_was_told_is_done(&mut self) {
        let killing = match &self.told {
            None => return,
            Some(Told::Kill(killing)) => killing,
            Some(Told::Ask(asking)) => {
                if asking.done(self.asked) {
                    if let Some(it) = self.jobs.get_mut(&asking.job.0) {
                        let asks = it.asks.of(asking.what);
                        asks.done = asks.told;
                    }
                    self.told = None
                }
                return;
            }
        };
        let (job, Some(ended)) = (killing.job(), killing.done(self.asked)) else {
            return;
        };
        self.told = None;
        if let Some(it) = self.jobs.get_mut(&job.0)
            && it.kill == Kill::Told
        {
            it.kill = Kill::Done;
        }
        if !wrong!(TheDeadWaitForAReader) {
            self.let_go(&match wrong!(AKillLetsGoOfAll) {
                true => Ended::with_the_machine(),
                false => ended,
            });
        }
    }
    /// Nobody waits any more for whoever reads the pipes of these. What fits still goes, the rest is lost, and
    /// [`Known::has_lost`] says so. The only way to do this for a program, and there is none back.
    fn let_go(&self, ended: &Ended) {
        let all = self.offers.values().chain(self.streams.values());
        for sink in all.filter(|sink| ended.has(sink.job)) {
            if let To::Thread(Way::Pipe(reactor, near)) = &sink.to {
                reactor.let_go(&near.known)
            }
        }
    }
    /// The stream that a request is about, if the kernel may use it. It counts the request.
    fn stream(&mut self, id: StreamId) -> Result<&mut Sink, String> {
        let sink = self.streams.get_mut(&id.0).filter(|it| !it.closing);
        let sink = sink.ok_or_else(|| format!("uses stream {}, which isn't open", id.0))?;
        sink.asked = sink.asked.wrapping_add(1);
        Ok(sink)
    }
    /// If the kernel has closed this input, and all that it had asked before that has come and is answered or handed on, nobody
    /// needs it any more.
    fn has_closed(&mut self, id: StreamId) -> Option<(Arc<Source>, ReplyTo)> {
        let sink = self.streams.get_mut(&id.0)?;
        let come = sink.come();
        let To::Program(input) = &mut sink.to else {
            return None;
        };
        let all_here = |after| {
            let missing = missing(after, come);
            if wrong!(ACloseWaitsForAnAnswerOnItsWay) {
                return missing < 0;
            }
            missing <= 0 || wrong!(AnInputClosesBeforeAllHasCome)
        };
        let is_quiet = input.busy == 0 || wrong!(TheCloseIsAnsweredFirst);
        let (_, reply) = (input.closing).take_if(|(after, _)| all_here(*after) && is_quiet)?;
        let from = input.from.clone();
        self.streams.remove(&id.0);
        Some((from, reply))
    }
    /// Once a program is over, the host itself closes what it was lent, and doesn't wait for the kernel's `Close`. A program outside
    /// of this job that has the same input finds it closed too. Whoever gets these has to answer them, and then say of each stream that
    /// it [`is_done`](Board::is_done).
    fn takes_back(&mut self, job: JobId) -> Vec<(StreamId, Vec<Room>)> {
        if !self.is_over(job) || wrong!(TheEndLeavesItLent) {
            return Vec::new();
        }
        let its = self.streams.iter_mut().filter(|(_, sink)| sink.job == job);
        let its = its.filter_map(|(&id, sink)| match &mut sink.to {
            To::Program(input) => {
                if !wrong!(TheEndForgetsTheClose) {
                    input.busy = input.busy.saturating_add(1)
                }
                Some((StreamId(id), input.from.takes_back()))
            }
            To::Memory(_) | To::Thread(_) => None,
        });
        its.collect()
    }
    /// Lets go of whatever nobody needs of a program that is over.
    fn clear(&mut self, job: JobId) {
        let Some(it) = self.jobs.get(&job.0).filter(|it| it.state.is_over()) else {
            return;
        };
        if !it.wanted {
            self.jobs.remove(&job.0);
        }
        self.offers.retain(|_, sink| sink.job != job);
    }
}

/// The kernel's side. An error is what no correct kernel does, in words that follow "the kernel".
impl Board {
    pub fn wants_command(&self, into: GuestBuf, reply: ReplyTo) -> Result<(), Bad> {
        let mut now = self.now();
        if now.asking.is_some() {
            return Err(Bad {
                why: "asks for two commands at once".into(),
                reply: Some(reply),
            });
        }
        now.asked = now.asked.wrapping_add(1);
        let question = Question::new(into, reply, now.asked).map_err(|reply| Bad {
            why: "asks for a command, and has no room for one".into(),
            reply: Some(reply),
        })?;
        now.asking = Some(question);
        // Whatever a late kernel still says, nobody hears it.
        if now.late.is_some() && !wrong!(ALateCpuIsHeard) {
            return Ok(());
        }
        now.what_it_was_told_is_done();
        let answer = now.answers();
        self.changed.notify_all();
        drop(now);
        self.goes(answer);
        Ok(())
    }
    /// Tells the kernel that the host has moved the wall clock ahead. Never blocks shutdown.
    pub fn wall_clock_changed(&self) {
        let mut now = self.now();
        if now.stopping || now.over.is_some() {
            return;
        }
        now.wall_changed = now.asking.is_some() || !wrong!(BoardForgetsWallJump);
        let answer = now.answers();
        drop(now);
        self.goes(answer);
    }
    pub fn open(&self, stream: StreamId, offer: Offer) -> Result<Reply, String> {
        let mut now = self.now();
        if now.streams.contains_key(&stream.0) {
            return Err(format!("opens stream {}, which is open already", stream.0));
        }
        let Some(mut sink) = now.offers.remove(&offer.0) else {
            return Err(format!("opens {}, which nobody offers", offer.0));
        };
        sink.asked = 1;
        now.streams.insert(stream.0, sink);
        Ok(TAKEN)
    }
    /// The kernel forgets a stream, and hears of it once everything before that has its answer.
    ///
    /// `after` requests about it went out before this one. An output closes only once the kernel has an answer to each of them, so
    /// all have come. An input can't wait for that, because the answer may never come. So one of its requests may still lie in
    /// another CPU's outbox, and then whoever brings that one answers this one too. Nobody waits for it here: that CPU may need this
    /// one before it gets to it.
    ///
    /// If another CPU's thread still copies for an output, this waits: for one copy of each at most.
    pub fn close(&self, stream: StreamId, after: u32, reply: ReplyTo) -> Result<(), Bad> {
        let mut now = self.now();
        let bad = |why, reply| {
            let reply = Some(reply);
            Err(Bad { why, reply })
        };
        let sink = match now.stream(stream) {
            Ok(sink) => sink,
            Err(why) => return bad(why, reply),
        };
        let come = sink.come();
        // An input has one `Recv` out at a time, and that one may still be on its way.
        let most = match sink.to {
            To::Program(_) => 1,
            To::Memory(_) | To::Thread(_) => 0,
        };
        let missing = missing(after, come);
        let too_early = missing > most && !wrong!(ClosesBeforeAllHasCome);
        // More have come than the kernel knows of.
        if too_early || missing < 0 && !wrong!(ACloseMayForgetSome) {
            let why = format!(
                "closes stream {} after {after} requests, and {come} have come",
                stream.0
            );
            return bad(why, reply);
        }
        match &mut sink.to {
            To::Program(input) => {
                if input.closing.is_some() {
                    return bad(format!("closes stream {} twice", stream.0), reply);
                }
                input.closing = Some((after, reply));
                let closed = now.has_closed(stream);
                drop(now);
                if let Some((from, reply)) = closed {
                    from.close(reply)
                }
                return Ok(());
            }
            To::Thread(way) => {
                let way = way.clone();
                now.streams.remove(&stream.0);
                drop(now);
                way.close(reply);
                return Ok(());
            }
            To::Memory(_) => sink.closing = true,
        }
        let sending = |now: &mut Now| {
            let sink = now.streams.get(&stream.0);
            sink.is_some_and(|sink| sink.sending > 0) && !wrong!(CloseOvertakesSend)
        };
        let now = self.changed.wait_while(now, sending);
        let mut now = now.unwrap_or_else(PoisonError::into_inner);
        now.streams.remove(&stream.0);
        drop(now);
        reply.send(TAKEN);
        Ok(())
    }
    /// The kernel wants bytes for a program, and has one of these out at a time for each input. If it has closed the stream meanwhile,
    /// on another CPU, it gets none.
    pub fn recv(&self, stream: StreamId, mut room: Room) -> Result<(), Bad> {
        let bad = |why, room: Room| {
            let reply = Some(room.into_reply());
            Err(Bad { why, reply })
        };
        let from = {
            let mut now = self.now();
            let sink = match now.stream(stream) {
                Ok(sink) => sink,
                Err(why) => return bad(why, room),
            };
            if wrong!(ARecvDoesntCount) {
                sink.asked = sink.asked.wrapping_sub(1)
            }
            let come = sink.come();
            let To::Program(input) = &mut sink.to else {
                let why = format!("asks for bytes of stream {}, which is an output", stream.0);
                return bad(why, room);
            };
            if let Some((after, _)) = &input.closing
                && missing(*after, come) < 0
                && !wrong!(ARecvAfterTheLast)
            {
                let why = format!(
                    "asks for bytes of stream {}, which it has closed after {after} requests",
                    stream.0
                );
                return bad(why, room);
            }
            let only = OnlyOne::of(&input.out);
            if only.is_none() && !wrong!(TwoRecvsAtOnce) {
                let why = format!(
                    "asks for bytes of stream {} while it waits for some",
                    stream.0
                );
                return bad(why, room);
            }
            room.only = only;
            input.busy = input.busy.saturating_add(1);
            input.closing.is_none().then(|| input.from.clone())
        };
        // Without the lock, because a soft CPU may wait for another one until the bytes are there.
        match from {
            Some(from) => from.recv(room),
            None => room.answer(refused(HostError::Closed)),
        }
        self.is_done(stream);
        Ok(())
    }
    /// Whoever had a `Recv` of this input in hand has answered it or handed it on. If a `Close` has waited only for that, it's answered
    /// here.
    fn is_done(&self, stream: StreamId) {
        let closed = {
            let mut now = self.now();
            if let Some(sink) = now.streams.get_mut(&stream.0)
                && let To::Program(input) = &mut sink.to
            {
                input.busy = input.busy.saturating_sub(1)
            }
            now.has_closed(stream)
        };
        if let Some((from, reply)) = closed {
            from.close(reply)
        }
    }
    /// Copies up to [`MOST_BYTES`](carrick_wire::MOST_BYTES), and only a `Close` of this stream has to wait for
    /// that. The answer goes out before the [`Sending`] does.
    pub fn send(&self, stream: StreamId, from: &GuestBuf) -> Result<Sent<'_>, String> {
        let mut now = self.now();
        let sink = now.stream(stream)?;
        let pipe = match &sink.to {
            To::Thread(way) => return Ok(Sent::There(way.clone())),
            To::Memory(pipe) => pipe.upgrade(),
            To::Program(_) => {
                return Err(format!("sends to stream {}, which is an input", stream.0));
            }
        };
        sink.sending = sink.sending.saturating_add(1);
        let _held = wrong!(CopiesUnderTheLock).then_some(now);
        let sending = Sending {
            board: self,
            stream,
        };
        let reply = pipe.map_or(refused(HostError::Closed), |pipe| pipe.send(from));
        Ok(Sent::Here(reply, sending))
    }
    pub fn report(&self, job: JobId, news: News) -> Result<Reply, String> {
        let mut now = self.now();
        // As above. Everybody hears how the machine ended, and nothing else after that.
        if now.late.is_some() && !wrong!(ALateCpuIsHeard) {
            return Ok(TAKEN);
        }
        let Some(it) = now.jobs.get_mut(&job.0) else {
            return Err(format!("reports on job {}, which nobody started", job.0));
        };
        it.state = match (it.state, news) {
            (State::Launched, News::Loaded) => State::Loaded,
            (State::Launched, News::NotStarted(why)) => State::NotStarted(why),
            (State::Loaded, News::Ended(end)) => State::Ended(end),
            (before, news) => {
                return Err(format!(
                    "reports {news:?} on job {}, which is {before:?}",
                    job.0
                ));
            }
        };
        if let Some(reader) = &it.reader
            && it.state.is_over()
            && !wrong!(ReadersMissTheProgramsEnd)
        {
            reader.wake();
        }
        let cut = now.takes_back(job);
        now.clear(job);
        self.changed.notify_all();
        drop(now);
        for (stream, cut) in cut {
            for room in cut {
                room.answer(refused(HostError::Closed))
            }
            self.is_done(stream)
        }
        Ok(TAKEN)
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
impl Board {
    /// Programs, offers and streams that it still knows.
    pub fn sizes(&self) -> [usize; 3] {
        let now = self.now();
        [now.jobs.len(), now.offers.len(), now.streams.len()]
    }
    /// It has given every number to a program already.
    pub fn use_up_the_numbers(&self) {
        self.now().last_job = u32::MAX;
    }
    /// The thread for the pipes panics, or the one for what we lend: these bytes aren't in any RAM.
    pub fn break_the_thread(&self, of: Option<OwnOutput>) {
        let way = match of {
            None => {
                let (near, _) = Near::new().unwrap();
                Way::Pipe(self.now().reactor(&self.alarm).unwrap(), Arc::new(near))
            }
            Some(lent) => {
                let desk = self.now().lenders.desk(lent, &self.alarm).unwrap();
                Way::Lent(desk, Arc::new(lent.file().unwrap()))
            }
        };
        let kernel = crate::link::fake::Kernel::new();
        way.send(kernel.no_bytes(1));
    }
    /// Lets go of the kernel's question without a word.
    pub fn drop_the_question(&self) {
        let asked = self.now().asking.take();
        assert!(asked.is_some(), "it hasn't asked");
    }
}

/// What the CPUs' threads say.
impl Board {
    pub fn count_doorbell(&self) {
        let mut now = self.now();
        now.doorbells = now.doorbells.saturating_add(1);
    }
    pub fn is_stopping(&self) -> bool {
        self.now().stopping
    }
    pub fn has_failed(&self) -> bool {
        self.now().has_failed()
    }
    /// Whatever the kernel still sends, nobody needs it.
    pub fn is_ending(&self) -> bool {
        let now = self.now();
        now.leaving || now.has_failed()
    }
    /// The embedder waits no longer. Whoever calls it kicks the CPUs after that. The first one counts.
    pub fn note_late(&self, why: String, stood: Option<Stand>) {
        self.now().late.get_or_insert(Late { why, stood });
    }
    /// This CPU never goes back to the guest.
    pub fn is_out(&self, cpu: CpuId) {
        self.now().out.push(cpu);
    }
    /// What everybody waits for, for people. It takes nobody's word but the kernel's requests and our own answers.
    pub fn stands(&self) -> Vec<String> {
        let now = self.now();
        let mut all = Vec::new();
        for (id, job) in &now.jobs {
            let kill = match job.kill {
                Kill::NotAsked | Kill::Done => "",
                Kill::Wanted => ", and the kernel hasn't heard yet that it's to be killed",
                Kill::Told => ", and the kernel hasn't said yet that it's killed",
            };
            all.push(format!("program {id}: {:?}{kill}", job.state));
        }
        let place = |to: &To| match to {
            To::Memory(_) => "to memory",
            To::Thread(Way::Pipe(..)) => "to a pipe",
            To::Thread(Way::Lent(..)) => "to a file of this process",
            To::Program(input) => input.from.is_from(),
        };
        for (id, sink) in &now.offers {
            let (job, place) = (sink.job.0, place(&sink.to));
            let what = match sink.to {
                To::Program(_) => "input",
                To::Memory(_) | To::Thread(_) => "output",
            };
            all.push(format!(
                "{what} {id} of program {job}, {place}: the kernel hasn't opened it"
            ))
        }
        for (id, sink) in &now.streams {
            let (job, place, sending) = (sink.job.0, place(&sink.to), sink.sending);
            if let To::Program(input) = &sink.to {
                let waits = if input.out.load(Relaxed) {
                    ", and the kernel waits for bytes"
                } else {
                    ""
                };
                // A `Close` waits for them too.
                let in_hand = match input.busy {
                    0 => String::new(),
                    1 => ", and a thread has a request in hand".to_owned(),
                    busy => format!(", and {busy} threads have a request in hand"),
                };
                let closing = match &input.closing {
                    Some((after, _)) => {
                        let come = sink.come();
                        format!(
                            ", and the kernel wants to close it after {after} requests, of which {come} have come"
                        )
                    }
                    None => String::new(),
                };
                all.push(format!(
                    "stream {id} of program {job}, {place}: open{waits}{in_hand}{closing}"
                ));
                continue;
            }
            let closing = if sink.closing {
                ", and the kernel wants to close it"
            } else {
                ""
            };
            all.push(format!(
                "stream {id} of program {job}, {place}: open, and {sending} pieces are being written{closing}"
            ))
        }
        let asks = if now.asking.is_some() {
            "asks"
        } else {
            "doesn't ask"
        };
        let stopping = if now.stopping {
            ", and it's to stop"
        } else {
            ""
        };
        all.push(format!("the kernel {asks} for the next command{stopping}"));
        all
    }
    /// The first one counts, and the others follow from it.
    pub fn note_fault(&self, why: String) {
        let mut now = self.now();
        now.fault.get_or_insert(why);
    }
    pub fn keep_registers(&self, cpu: CpuId, all: RegisterFile) {
        self.now().registers.push((cpu, all));
    }
    /// True if others are still there.
    pub fn one_has_left(&self) -> bool {
        let mut now = self.now();
        now.here = now.here.saturating_sub(1);
        now.here > 0
    }
    /// The last step of the last CPU's thread, which calls [`Board::end`]. If it panics on the way there, everybody
    /// hears of that, or of what was wrong before. Or they would wait for ever.
    pub fn end_with(&self, last: impl FnOnce()) {
        if wrong!(NobodyCatchesTheLastStep) {
            return last();
        }
        if let Err(panic) = catch_unwind(AssertUnwindSafe(last)) {
            let why = words(panic.as_ref());
            self.note_fault(format!("the last CPU's thread panicked: {why}"));
            self.end(None, Vec::new());
        }
    }
    /// All have left, or the machine ends without some. Whoever waits for anything hears of it. If all have left, the last words of the
    /// programs are in their pipes by then. If a CPU comes back later and is the last one, this runs once more, and nobody hears anything else.
    pub fn end(&self, no_cpu: Option<(CpuId, CpuError)>, crashes: Vec<Crash>) {
        let mut now = self.now();
        // Without this, nothing starts any more. Its answer isn't among the last words: nobody waits for that.
        let asking = now.asking.take();
        if !wrong!(TheEndLetsGoOfNobody) {
            now.let_go(&Ended::with_the_machine());
        }
        let reactor = now.reactor.take();
        let all_have_left = now.left_behind.is_empty();
        let sinks =
            (!wrong!(ReadersFindNoEnd)).then(|| [take(&mut now.offers), take(&mut now.streams)]);
        drop(now);
        let last_words = move || {
            // Nobody else asks the reactor for anything. It writes what fits, closes the pipes, and ends.
            drop(sinks);
            if let Some((reactor, thread)) = reactor {
                drop(reactor);
                // It writes into the guest's memory too, and that may wait for a CPU (`GuestRam::wrote`). So if one is left behind, nobody
                // waits for this thread either, and the last words may come a little after the end.
                if all_have_left {
                    drop(thread.join());
                }
            }
        };
        if wrong!(OverBeforeTheLastWords) {
            drop(thread::spawn(last_words));
        } else {
            last_words();
        }

        let mut now = self.now();
        let registers = take(&mut now.registers);
        let left_behind = now.left_behind.clone();
        let late = now.late.clone();
        let (late, stood) = late
            .map(|late| (Some(late.why), late.stood))
            .unwrap_or_default();
        let wreck = |why| {
            Over::Wreck(Arc::new(Wreck {
                why,
                crashes,
                registers,
                stood,
                left_behind: if wrong!(NobodyNamesTheCpu) {
                    Vec::new()
                } else {
                    left_behind
                },
            }))
        };
        // They stay, in case we panic and come again. The thread for the pipes may have panicked just now.
        let over = match (now.fault.clone(), no_cpu, late) {
            (Some(why), _, _) => wreck(why),
            (None, Some((cpu, CpuError(why))), _) => Over::NoCpu(cpu, why),
            (None, None, Some(late)) => wreck(late),
            (None, None, None) if now.stopping => Over::Stopped,
            (None, None, None) => wreck("every CPU has left, and nobody said why".into()),
        };
        if wrong!(TheLastCpuSaysItAgain) {
            now.over = None;
        }
        now.over.get_or_insert(over);
        let hears = all_have_left || !wrong!(OnlyWhoeverStopsItHears);
        let readers = now.jobs.values().filter_map(|job| job.reader.as_ref());
        if !wrong!(ReadersMissTheMachinesEnd) {
            readers.for_each(Wake::wake);
        }
        drop(now);
        if hears {
            self.changed.notify_all();
        }
        // It answers, and there is nobody left to hear it.
        drop(asking);
    }
}

/// Without a machine: who waits, and who tells them.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::fake::Kernel, reactor::dont_block};
    use carrick_machine::{GuestRam, RAM_BASE};
    use carrick_wire::{How, MOST_BYTES, PersonalityName, Span};
    use std::{
        hint::spin_loop,
        io::{Read, Write},
        sync::mpsc,
        thread,
        time::Instant,
    };

    const ROUNDS: u32 = 100;
    const JOB: JobId = JobId(1);

    /// With one program in it, that has been launched.
    fn board() -> Arc<Board> {
        let board = Board::new(1, crate::threads::no_alarm());
        launched(&board, JOB);
        Arc::new(board)
    }
    fn launched(board: &Board, job: JobId) {
        let new = Job {
            state: State::Launched,
            kill: Kill::NotAsked,
            asks: EachAsk::default(),
            wanted: true,
            reader: None,
        };
        board.now().jobs.insert(job.0, new);
    }
    /// What somebody waits for, on a thread of its own.
    struct Waits<T>(mpsc::Receiver<T>, JoinHandle<()>);
    impl<T: Send + 'static> Waits<T> {
        fn new(board: &Arc<Board>, wait: impl FnOnce(&Board) -> T + Send + 'static) -> Waits<T> {
            let (board, (tell, news)) = (board.clone(), mpsc::channel());
            let its = thread::spawn(move || drop(tell.send(wait(&board))));
            Waits(news, its)
        }
        /// It has what it waited for, or has broken down.
        fn is_over(&self) -> bool {
            self.1.is_finished()
        }
        fn hears(self) -> T {
            let news = self.0.recv_timeout(Duration::from_secs(20));
            news.expect("nobody told it")
        }
        /// Time enough for a wrong answer. A right one never comes that early.
        fn hears_early(&self) -> Option<T> {
            self.0.recv_timeout(Duration::from_millis(200)).ok()
        }
    }
    /// A little longer in each round, from before the others wait until after that.
    fn later(round: u32) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_micros(5) * round {
            spin_loop();
        }
    }
    fn launch(board: &Board) -> Result<Launched, Error> {
        let nobody = PersonalityName::of(b"nobody");
        board.launch(LaunchSpec::new(nobody, Vec::new()), None)
    }

    #[test]
    fn a_report_is_heard_at_once() {
        let end = End {
            how: How::Exited,
            code: 3,
        };
        for round in 0..ROUNDS {
            let board = board();
            let loaded = Waits::new(&board, |board| board.loaded(JOB));
            let ended = Waits::new(&board, |board| board.ended(JOB));
            later(round);
            board.report(JOB, News::Loaded).unwrap();
            loaded.hears().unwrap();
            board.report(JOB, News::Ended(end)).unwrap();
            assert_eq!(ended.hears().unwrap(), end);
        }
    }

    /// Whoever reads the pipes meanwhile hears of it too, once, whichever is over, and if it was before they asked.
    #[test]
    fn a_reader_hears_that_it_is_over() {
        let end = News::Ended(End {
            how: How::Exited,
            code: 3,
        });
        let not = News::NotStarted(StartError::NoMemory);
        for (what, news) in [
            ("the program is over", vec![News::Loaded, end]),
            ("it never started", vec![not]),
            ("the machine is over", vec![]),
        ] {
            let board = board();
            let mut early = board.when_over(JOB).unwrap();
            assert!(!early.empty(), "nothing is over yet");
            for news in &news {
                board.report(JOB, *news).unwrap();
            }
            if news.is_empty() {
                board.end(None, Vec::new());
            }
            assert!(early.empty(), "nobody says that {what}");
            assert!(!early.empty(), "it hears that twice");
            let mut late = board.when_over(JOB).unwrap();
            assert!(late.empty(), "nobody says later that {what}");
        }
    }

    /// The kernel doesn't ask for anything, and the program in it goes on.
    #[test]
    fn nothing_starts_once_it_stops() {
        for round in 0..ROUNDS {
            let board = board();
            let first = Waits::new(&board, launch);
            later(round);
            let stop = Waits::new(&board, |board| board.stop(Duration::MAX, Duration::MAX));
            assert!(matches!(first.hears(), Err(Error::Stopped)));
            let next = Waits::new(&board, launch);
            assert!(matches!(next.hears(), Err(Error::Stopped)));
            let again = Waits::new(&board, |board| board.stop(Duration::ZERO, Duration::MAX));
            assert!(matches!(again.hears(), Err(Error::Stopped)));

            // It hears of the end too, and not only of the program's.
            board.end(None, Vec::new());
            assert!(matches!(stop.hears(), Err(Error::Stopped)));
        }
    }

    /// The kernel has carried out a kill once it asks for the next command.
    #[test]
    fn a_kill_returns_once_it_is_done() {
        returns_once_it_is_done(|board| board.kill(JOB, Duration::MAX))
    }
    /// The same for what the embedder asks a program. So whatever it does next, the program has heard of that before.
    #[test]
    fn an_ask_returns_once_it_is_done() {
        returns_once_it_is_done(|board| board.ask(JOB, Ask::Finish, Duration::MAX))
    }
    fn returns_once_it_is_done(tells: fn(&Board) -> Result<(), Error>) {
        for round in 0..ROUNDS {
            let (board, kernel) = (board(), Kernel::new());
            let asks = || {
                let (into, reply) = (kernel.bytes(0, &[0; 4096]), kernel.reply_to(0));
                assert!(board.wants_command(into, reply).is_ok());
            };
            asks();
            let done = Arc::new(AtomicBool::new(false));
            let its = done.clone();
            let kills = Waits::new(&board, move |board| {
                tells(board).unwrap();
                its.load(Relaxed)
            });
            kernel.hears();
            later(round);
            done.store(true, Relaxed);
            asks();
            assert!(kills.hears(), "the kernel hasn't carried it out yet");
        }
    }

    /// The program waits for whoever reads its pipe, and nobody does. The answer that it waits for goes to slot 2 for the
    /// first one, and to slot 4 for the second.
    fn full(board: &Board, kernel: &Kernel, job: JobId) -> (Arc<Known>, PipeReader) {
        let (first, second) = (2 * job.0 - 1, 2 * job.0);
        let (near, reader) = Near::new().unwrap();
        let known = near.known.clone();
        let way = Way::Pipe(board.now().reactor(&board.alarm).unwrap(), Arc::new(near));
        way.clone().send(kernel.sends(first, &[b'x'; 1 << 20]));
        assert!(matches!(kernel.hears(), (slot, 1.., None) if slot == first));
        way.clone().send(kernel.sends(second, b"it waits"));
        let sink = Sink {
            job,
            to: To::Thread(way),
            sending: 0,
            closing: false,
            asked: 1,
        };
        board.now().streams.insert(6 + job.0, sink);
        (known, reader)
    }
    const LOST: (u32, u64, Option<HostError>) = (2, 0, Some(HostError::Closed));

    /// If a program heard first that nobody reads any more, it might go by itself.
    #[test]
    fn the_kernel_ends_a_program_before_its_pipe_goes() {
        for stops in [false, true] {
            let (board, kernel) = (board(), Kernel::new());
            let (known, _reader) = full(&board, &kernel, JOB);
            let asks = || {
                let (into, reply) = (kernel.bytes(0, &[0; 4096]), kernel.reply_to(0));
                assert!(board.wants_command(into, reply).is_ok());
            };
            asks();
            let ends = Waits::new(&board, move |board| match stops {
                true => board.stop(Duration::ZERO, Duration::MAX),
                false => board.kill(JOB, Duration::MAX),
            });
            assert_eq!(kernel.hears().0, 0, "its pipe goes first");
            let verb = kernel.command().verb;
            assert_eq!(
                verb,
                Verb::Kill as u32,
                "only after a kill the kernel says that it's done"
            );
            let early = kernel.hears_within(Duration::from_millis(200));
            assert_eq!(early, None, "the kernel hasn't ended it yet");
            asks();
            let mut all = vec![kernel.hears()];
            if stops {
                all.push(kernel.hears());
                assert_eq!(kernel.command().verb, Verb::Stop as u32);
                board.end(None, Vec::new());
            }
            assert!(all.contains(&LOST), "{all:?}");
            assert!(known.has_lost());
            ends.hears().unwrap();
        }
    }
    /// Three programs wait for whoever reads their pipes. One is killed, and the others go on waiting. Then the machine
    /// stops, and the kernel hears of each of those before it hears that. It has killed the first one already.
    #[test]
    fn a_kill_is_for_one_and_a_stop_for_each() {
        const OTHERS: [JobId; 2] = [JobId(2), JobId(3)];
        let (board, kernel) = (board(), Kernel::new());
        OTHERS.iter().for_each(|&job| launched(&board, job));
        let _readers = [JOB, OTHERS[0], OTHERS[1]].map(|job| full(&board, &kernel, job));
        let asks = || asks(&board, &kernel);
        asks();
        let kills = Waits::new(&board, |board| board.kill(JOB, Duration::MAX));
        assert_eq!(kernel.hears().0, 0);
        asks();
        kills.hears().unwrap();
        assert_eq!(kernel.hears(), LOST);
        let early = kernel.hears_within(Duration::from_millis(200));
        assert_eq!(early, None, "the others go on");

        // Nobody has reported their ends.
        let stops = Waits::new(&board, |board| board.stop(Duration::ZERO, Duration::MAX));
        let mut killed = Vec::new();
        loop {
            // The answers to the others' bytes may come in between.
            while kernel.hears().0 != 0 {}
            let command = kernel.command();
            if command.verb == Verb::Stop as u32 {
                break;
            }
            assert_eq!(command.verb, Verb::Kill as u32);
            killed.push(command.job);
            asks();
        }
        assert_eq!(killed, OTHERS, "each is killed before the stop");
        board.end(None, Vec::new());
        stops.hears().unwrap();
    }
    fn asks(board: &Board, kernel: &Kernel) {
        let (into, reply) = (kernel.bytes(0, &[0; 4096]), kernel.reply_to(0));
        assert!(board.wants_command(into, reply).is_ok());
    }
    /// Whoever kills a program has no more time, whether the kernel has heard of it by then or not. The machine goes on, and so does
    /// the kill: once it is done, nobody waits for whoever reads the program's pipe.
    #[test]
    fn a_kill_that_is_late_is_done_all_the_same() {
        const SHORT: Duration = Duration::from_millis(50);
        for has_heard in [false, true] {
            let (board, kernel) = (board(), Kernel::new());
            launched(&board, JobId(2));
            let _readers = [JOB, JobId(2)].map(|job| full(&board, &kernel, job));
            if has_heard {
                asks(&board, &kernel)
            }
            let kills = Waits::new(&board, |board| board.kill(JOB, SHORT));
            assert!(matches!(kills.hears(), Err(Error::NoAnswer)));
            let goes_on = !board.is_ending() && !board.is_stopping();
            assert!(goes_on, "a kill that took too long has ended the machine");
            // This one waits for the same kill.
            let again = Waits::new(&board, |board| board.kill(JOB, Duration::MAX));
            if !has_heard {
                asks(&board, &kernel)
            }
            assert_eq!(kernel.hears().0, 0);
            let command = kernel.command();
            assert_eq!((command.verb, command.job), (Verb::Kill as u32, JOB));
            assert!(again.hears_early().is_none(), "the kernel hasn't done it");
            asks(&board, &kernel);
            let hears = kernel.hears_within(Duration::from_secs(20));
            assert_eq!(
                hears,
                Some(LOST),
                "the program's end waits for whoever reads its pipe"
            );
            again.hears().unwrap();
            let early = kernel.hears_within(Duration::from_millis(200));
            assert_eq!(early, None, "the other one goes on");
        }
    }
    /// Whoever asks a program has no more time, and the program hears of it all the same. Another one asks while the kernel is about to tell it. That
    /// may be too late for this time, so it's told again.
    #[test]
    fn an_ask_that_is_late_is_heard_and_so_is_the_next() {
        let (board, kernel) = (board(), Kernel::new());
        let late = board.ask(JOB, Ask::Finish, Duration::ZERO);
        assert!(matches!(late, Err(Error::NoAnswer)));
        let hears = || {
            let heard = kernel.hears_within(Duration::from_secs(20));
            assert_eq!(heard.map(|(slot, ..)| slot), Some(0), "an ask is lost");
            let command = kernel.command();
            assert_eq!((command.verb, command.job), (Verb::Finish as u32, JOB));
        };
        asks(&board, &kernel);
        hears();
        let second = Waits::new(&board, |board| board.ask(JOB, Ask::Finish, Duration::MAX));
        assert!(second.hears_early().is_none(), "that was the one before");
        asks(&board, &kernel);
        hears();
        assert!(second.hears_early().is_none(), "the kernel hasn't done it");
        asks(&board, &kernel);
        second.hears().unwrap();
    }
    /// The program has ended, and there is no time at all.
    #[test]
    fn an_answer_counts_when_the_time_is_up() {
        let board = board();
        let end = End {
            how: How::Exited,
            code: 3,
        };
        for news in [News::Loaded, News::Ended(end)] {
            board.report(JOB, news).unwrap();
        }
        let killed = board.kill(JOB, Duration::ZERO);
        assert!(killed.is_ok(), "it is over, and the time counts more");
    }
    /// The program has ended, and then the machine. Nobody could answer any more, and nobody has to.
    #[test]
    fn whoever_is_over_needs_no_kill() {
        let board = board();
        let end = End {
            how: How::Exited,
            code: 3,
        };
        for news in [News::Loaded, News::Ended(end)] {
            board.report(JOB, news).unwrap();
        }
        board.end(None, Vec::new());
        let killed = board.kill(JOB, Duration::MAX);
        killed.expect("it's over already");
    }
    /// Somebody kills a program, and the kernel has heard that. Then the machine stops.
    #[test]
    fn a_stop_beside_a_kill_kills_once() {
        let (board, kernel) = (board(), Kernel::new());
        asks(&board, &kernel);
        let kills = Waits::new(&board, |board| board.kill(JOB, Duration::MAX));
        assert_eq!(kernel.hears().0, 0);
        let stops = Waits::new(&board, |board| board.stop(Duration::ZERO, Duration::MAX));
        while !board.now().stop_wanted {
            thread::yield_now()
        }
        asks(&board, &kernel);
        assert_eq!(kernel.hears().0, 0);
        let verb = kernel.command().verb;
        assert_eq!(verb, Verb::Stop as u32, "it hears of the same kill twice");
        kills.hears().unwrap();
        board.end(None, Vec::new());
        stops.hears().unwrap();
    }
    /// Nobody has asked the kernel, or it hasn't done what it was told. Its programs are over all the same.
    #[test]
    fn the_end_of_the_machine_lets_go_of_every_pipe() {
        let (board, kernel) = (board(), Kernel::new());
        let (known, _reader) = full(&board, &kernel, JOB);
        let (into, reply) = (kernel.bytes(0, &[0; 4096]), kernel.reply_to(0));
        assert!(board.wants_command(into, reply).is_ok());
        let kills = Waits::new(&board, |board| board.kill(JOB, Duration::MAX));
        assert_eq!(kernel.hears().0, 0);
        board.end(None, Vec::new());
        assert_eq!(kernel.hears(), LOST, "it waits for whoever reads it");
        assert!(known.has_lost(), "nobody knows that it is lost");
        kills.hears().unwrap_err();
    }

    /// One CPU closes a stream while the thread of another still copies what the program wrote last.
    #[test]
    fn a_close_waits_for_the_bytes() {
        let stream = StreamId(2);
        let board = board();
        let pipe = Pipe::new(MOST_BYTES as usize);
        let its = Arc::downgrade(&pipe);
        let sink = Sink {
            job: JOB,
            to: To::Memory(its),
            sending: 0,
            closing: false,
            asked: 1,
        };
        board.now().streams.insert(stream.0, sink);
        let answered = Arc::new(AtomicBool::new(false));

        let copying = lock(&pipe.kept);
        let its = answered.clone();
        let sends = Waits::new(&board, move |board| {
            let ram = GuestRam::new(RAM_BASE, 2 << 20).unwrap();
            let (at, len) = (RAM_BASE, MOST_BYTES);
            let from = GuestBuf::of(Arc::new(ram), Span { at, len });
            let Sent::Here(reply, _sending) = board.send(stream, &from).unwrap() else {
                panic!("nobody else writes it")
            };
            its.store(true, Relaxed);
            reply
        });
        while Arc::strong_count(&pipe) == 1 {
            thread::yield_now();
        }
        let kernel = Kernel::new();
        let reply = kernel.reply_to(1);
        let closes = Waits::new(&board, move |board| {
            assert!(board.close(stream, 2, reply).is_ok());
            answered.load(Relaxed)
        });
        // Until it waits, or has been wrong. If the host has refused it, the stream stays open for ever.
        let is_open = |sink: &Sink| !sink.closing;
        while board.now().streams.get(&stream.0).is_some_and(is_open) && !closes.is_over() {
            thread::yield_now();
        }
        // Meanwhile nobody else may use it.
        let reply = kernel.reply_to(2);
        let again = Waits::new(&board, move |board| board.close(stream, 2, reply).is_err());
        assert!(again.hears(), "it was closed twice");
        drop(copying);
        assert!(closes.hears(), "it was closed before its bytes came");
        let (count, error) = (MOST_BYTES.into(), None);
        assert_eq!(sends.hears(), Reply { count, error });
        assert_eq!(lock(&pipe.kept).bytes.len(), MOST_BYTES as usize);
        assert_eq!(board.now().streams.len(), 0);
    }

    /// It says how many requests came before it. If one is still on its way, the host mustn't forget the stream. And if more have
    /// come, the kernel has lost count.
    #[test]
    fn a_close_says_how_many_came_before_it() {
        let stream = StreamId(2);
        for (come, after, wrong) in [
            (1, 1, false),
            (2, 2, false),
            (1, 2, true),
            (3, 5, true),
            (2, 1, true),
            (1, 0, true),
            // The kernel's number has wrapped, and the host's hasn't yet. Then the other way round.
            (u32::MAX, 0, true),
            (0, u32::MAX, true),
            (0, 0, false),
        ] {
            let board = board();
            let sink = Sink {
                job: JOB,
                to: To::Memory(Weak::new()),
                sending: 0,
                closing: false,
                asked: come,
            };
            board.now().streams.insert(stream.0, sink);
            let closed = board.close(stream, after, Kernel::new().reply_to(1));
            let what = format!("{come} have come, and it says {after}");
            assert_eq!(closed.is_err(), wrong, "{what}");
            let known = board.now().streams.contains_key(&stream.0);
            assert_eq!(known, wrong, "{what}");
        }

        // The host counts each kind of request itself.
        let (board, kernel, offer) = (board(), Kernel::new(), Offer(3));
        let sink = Sink {
            job: JOB,
            to: To::Program(Input::new(Source::bytes(Vec::new()))),
            sending: 0,
            closing: false,
            asked: 0,
        };
        board.now().offers.insert(offer.0, sink);
        board.open(INPUT, offer).expect("somebody offers it");
        let room = kernel.stream(1, 16).room(0, 16);
        assert!(board.recv(INPUT, room).is_ok());
        let closed = board.close(INPUT, 2, kernel.reply_to(2));
        assert!(closed.is_ok());
        assert!(!is_open(&board), "it waits after an `Open` and a `Recv`");
    }

    const INPUT: StreamId = StreamId(2);
    /// The program reads these bytes, and so many requests about that have come.
    fn reads(board: &Board, bytes: &[u8], asked: u32) {
        reads_from(board, Source::bytes(bytes.to_vec()), asked)
    }
    fn reads_from(board: &Board, from: Source, asked: u32) {
        let sink = Sink {
            job: JOB,
            to: To::Program(Input::new(from)),
            sending: 0,
            closing: false,
            asked,
        };
        board.now().streams.insert(INPUT.0, sink);
    }
    fn is_open(board: &Board) -> bool {
        board.now().streams.contains_key(&INPUT.0)
    }
    const CLOSED: Option<HostError> = Some(HostError::Closed);

    /// A `Close` comes from one CPU, and says that a `Recv` is still in another one's outbox. The host waits for that, and holds up
    /// nobody meanwhile. The late one gets no bytes, and its answer goes first.
    #[test]
    fn a_close_waits_for_a_recv_that_is_still_to_come() {
        // Both numbers may wrap in between.
        for open in [1, u32::MAX] {
            let (board, kernel) = (board(), Kernel::new());
            reads(&board, b"nobody gets these", open);
            let after = open.wrapping_add(1);
            assert!(board.close(INPUT, after, kernel.reply_to(1)).is_ok());
            assert!(
                is_open(&board),
                "the stream is gone, and a `Recv` is to come"
            );
            let ring = kernel.stream(2, 64);
            assert!(board.recv(INPUT, ring.room(0, 64)).is_ok());
            assert_eq!(kernel.hears(), (2, 0, CLOSED));
            assert_eq!(kernel.hears(), (1, 0, None));
            assert!(!is_open(&board));
        }
    }
    /// All that the `Close` counts has come. So the host waits for nothing, although the kernel may not have seen the last answer.
    /// More than the one that may be out beside it can't be missing.
    #[test]
    fn an_input_closes_at_once_or_waits_or_is_nonsense() {
        for (missing, is_wrong, waits) in [(0, false, false), (1, false, true), (2, true, true)] {
            let (board, kernel) = (board(), Kernel::new());
            reads(&board, b"", 5);
            let closed = board.close(INPUT, 5 + missing, kernel.reply_to(1));
            assert_eq!(closed.is_err(), is_wrong, "{missing} are missing");
            assert_eq!(is_open(&board), waits, "{missing} are missing");
            if !is_wrong && waits {
                let again = board.close(INPUT, 5 + missing, kernel.reply_to(2));
                assert!(again.is_err(), "it was closed twice")
            }
        }
    }
    /// One CPU's thread brings bytes, and another one's comes with the `Close`. That one goes on at once, and whoever brings the
    /// bytes answers both.
    #[test]
    fn a_close_beside_a_recv_that_copies() {
        let (board, kernel) = (board(), Kernel::new());
        reads(&board, b"bytes", 1);
        let ring = kernel.stream(2, 64);
        let room = ring.room(0, 64);
        let held = kernel.holds_up_answers();
        let brings = Waits::new(&board, move |board| board.recv(INPUT, room).is_ok());
        while ring.holds(0, 5) != b"bytes" {
            thread::yield_now()
        }
        let reply = kernel.reply_to(1);
        let closes = Waits::new(&board, move |board| board.close(INPUT, 2, reply).is_ok());
        assert!(closes.hears());
        assert!(
            is_open(&board),
            "the `Close` has its answer, and the `Recv` hasn't"
        );
        // Its `Close` was to be the last. The first `Recv` is out no more once its answer is on its way, so that's not what is wrong.
        let state = || {
            let now = board.now();
            let sink = &now.streams[&INPUT.0];
            let To::Program(input) = &sink.to else {
                panic!("it's an input")
            };
            (sink.asked, input.out.load(Relaxed))
        };
        while state().1 {
            thread::yield_now()
        }
        let room = kernel.stream(3, 64).room(0, 64);
        let one_more = Waits::new(&board, move |board| {
            board.recv(INPUT, room).err().map(|bad| bad.why)
        });
        while state().0 == 3 {
            thread::yield_now()
        }
        drop(held);
        let why = one_more.hears();
        let why = why.expect("a `Recv` that the `Close` didn't count");
        assert_eq!(
            why,
            "asks for bytes of stream 2, which it has closed after 2 requests"
        );
        assert!(brings.hears());
        let mut heard = [(); 3].map(|()| kernel.hears());
        // The one that is refused has a thread of its own. The other two come in this order.
        heard.sort_by_key(|(slot, ..)| *slot == 3);
        let unanswered = Some(HostError::Unanswered);
        assert_eq!(heard, [(2, 5, None), (1, 0, None), (3, 0, unanswered)]);
        assert!(!is_open(&board));
    }
    /// Each `Recv` gets as much as it has room for, around the end of the ring too. Then the end, as often as somebody asks.
    #[test]
    fn bytes_that_are_here_already() {
        let (board, kernel) = (board(), Kernel::new());
        reads(&board, b"0123456789", 1);
        let ring = kernel.stream(1, 8);
        let mut first = 0;
        for (room, wanted) in [(8, "01234567"), (3, "89"), (8, ""), (8, "")] {
            assert!(board.recv(INPUT, ring.room(first, room)).is_ok());
            let count = wanted.len() as u64;
            assert_eq!(kernel.hears(), (1, count, None));
            assert_eq!(
                ring.holds(first, wanted.len()),
                wanted.as_bytes(),
                "what lies in the ring"
            );
            // The next one begins near the end of the ring.
            first += if first == 0 { 14 } else { count }
        }
        let output = StreamId(3);
        let sink = Sink {
            job: JOB,
            to: To::Memory(Weak::new()),
            sending: 0,
            closing: false,
            asked: 1,
        };
        board.now().streams.insert(output.0, sink);
        assert!(
            board.recv(output, ring.room(0, 8)).is_err(),
            "it reads an output"
        );
        assert!(
            board.send(INPUT, &kernel.bytes(0, b"x")).is_err(),
            "it writes to an input"
        );
    }

    /// The program reads what comes out of a pipe that this process has lent it.
    fn borrows(board: &Board) -> (File, PipeWriter) {
        let (reader, writer) = io::pipe().unwrap();
        let ours = File::from(OwnedFd::from(reader));
        let tap = board.now().lenders.tap(&board.alarm).unwrap();
        let theirs = tap.lend(ours.try_clone().unwrap()).unwrap();
        reads_from(board, Source::Lent(tap, theirs), 1);
        (ours, writer)
    }
    /// The program is over, or never began, and its input is still open. The host closes it then: what waits for bytes is answered,
    /// and so is whatever comes later. The `Close` works as always.
    #[test]
    fn the_end_of_a_program_closes_what_it_was_lent() {
        let over = News::Ended(End {
            how: How::Exited,
            code: 0,
        });
        let never = News::NotStarted(StartError::BadProgram);
        for (news, waits) in [
            (&[News::Loaded, over][..], true),
            (&[News::Loaded, over], false),
            (&[never], false),
        ] {
            let (board, kernel) = (board(), Kernel::new());
            let (mut lent, mut writer) = borrows(&board);
            let ring = kernel.stream(1, 16);
            let mut asked = 1;
            if waits {
                assert!(board.recv(INPUT, ring.room(0, 16)).is_ok());
                asked += 1
            }
            for news in news {
                board.report(JOB, *news).unwrap();
            }
            // Before anybody can hear of the end.
            let cut = waits.then_some((1, 0, CLOSED));
            assert_eq!(kernel.hears_within(Duration::ZERO), cut, "it still waits");
            let end = board.ended(JOB);
            assert_eq!(end.is_err(), news == [never]);
            writer.write_all(b"for somebody else").unwrap();
            assert!(board.recv(INPUT, ring.room(0, 16)).is_ok());
            assert_eq!(kernel.hears(), (1, 0, CLOSED), "it is closed by now");
            dont_block(&lent).unwrap();
            let mut left = Vec::new();
            lent.read_to_end(&mut left).unwrap_err();
            assert_eq!(left, b"for somebody else");
            let closed = board.close(INPUT, asked + 1, kernel.reply_to(2));
            assert!(closed.is_ok());
            assert_eq!(kernel.hears(), (2, 0, None));
            assert!(!is_open(&board));
            board.now().lenders = Lenders::default();
        }
    }
    /// The program is over while its input is still open and a `Recv` waits there. One CPU brings that news, and the host cuts the `Recv`.
    /// Before it has answered that, another CPU brings the `Close`. This one goes on at once, and the `Recv` has its answer first all the
    /// same.
    #[test]
    fn a_close_beside_the_end_of_the_program() {
        let (board, kernel) = (board(), Kernel::new());
        let (_lent, _writer) = borrows(&board);
        let ring = kernel.stream(1, 16);
        assert!(board.recv(INPUT, ring.room(0, 16)).is_ok());
        board.report(JOB, News::Loaded).unwrap();
        let held = kernel.holds_up_answers();
        let over = News::Ended(End {
            how: How::Exited,
            code: 0,
        });
        let ends = Waits::new(&board, move |board| board.report(JOB, over).is_ok());
        while !board.now().is_over(JOB) {
            thread::yield_now()
        }
        let reply = kernel.reply_to(2);
        let closes = Waits::new(&board, move |board| board.close(INPUT, 2, reply).is_ok());
        assert!(closes.hears());
        assert!(
            is_open(&board),
            "the `Close` has its answer, and the `Recv` hasn't"
        );
        let stands = board.stands().join("\n");
        let why = "from a file of this process: open, and a thread has a request in hand, \
                   and the kernel wants to close it after 2 requests, of which 2 have come";
        assert!(stands.contains(why), "nobody says {why:?}: {stands}");
        drop(held);
        assert!(ends.hears());
        assert_eq!(kernel.hears(), (1, 0, CLOSED));
        assert_eq!(kernel.hears(), (2, 0, None));
        assert!(!is_open(&board));
        board.now().lenders = Lenders::default();
    }
    /// The kernel has one `Recv` out at a time for each input. A second one makes no sense, wherever the bytes come from. Once the first
    /// has its answer, the next one may come.
    #[test]
    fn a_second_recv_beside_the_first() {
        for is_lent in [true, false] {
            let (board, kernel) = (board(), Kernel::new());
            let mut writer = if is_lent {
                borrows(&board).1
            } else {
                let (feed, writer) = Feed::new().unwrap();
                let reactor = board.now().reactor(&board.alarm).unwrap();
                reads_from(&board, Source::Pipe(reactor, Arc::new(feed)), 1);
                writer
            };
            let [first, second] = [1, 2].map(|slot| kernel.stream(slot, 16));
            for word in [&b"one"[..], b"two"] {
                assert!(board.recv(INPUT, first.room(0, 16)).is_ok());
                let Err(Bad { why, reply }) = board.recv(INPUT, second.room(0, 16)) else {
                    panic!("two are out at once")
                };
                assert_eq!(why, "asks for bytes of stream 2 while it waits for some");
                drop(reply);
                assert_eq!(kernel.hears(), (2, 0, Some(HostError::Unanswered)));
                writer.write_all(word).unwrap();
                assert_eq!(kernel.hears(), (1, 3, None));
                assert_eq!(first.holds(0, 3), word)
            }
        }
    }

    /// The machine goes while the pipes' thread still has something to write. Whoever hears that it's over finds that
    /// in the pipe, and needn't wait for the pipe's end.
    #[test]
    fn the_last_words_come_before_the_end() {
        let (board, kernel) = (board(), Kernel::new());
        let (near, mut reader) = Near::new().unwrap();
        dont_block(&reader).unwrap();
        let reactor = board.now().reactor(&board.alarm).unwrap();
        let near = Arc::new(near);
        // It waits with its first answer, so it comes to the second only after that.
        let first = kernel.holds_up_answers();
        for (slot, says) in [(1, b"it "), (2, b"ok?")] {
            reactor.send(near.clone(), kernel.sends(slot, says));
        }
        drop(reactor);
        let hears = Waits::new(&board, move |board| {
            board.ended(JOB).unwrap_err();
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap_err();
            all
        });
        let ends = Waits::new(&board, |board| board.end(None, Vec::new()));
        let early = hears.hears_early();
        assert_eq!(early, None, "it's over before its last words have gone");
        drop(first);
        assert_eq!(hears.hears(), b"it ok?");
        ends.hears();
    }

    /// The caller gave the kernel too little time, but that isn't what was wrong.
    #[test]
    fn a_kernel_that_is_late_may_have_a_reason() {
        let ends = |fault: Option<&str>, no_cpu: Option<&'static str>| {
            let board = board();
            board.note_late("too late".into(), None);
            if let Some(why) = fault {
                board.note_fault(why.into());
            }
            let no_cpu = no_cpu.map(|why| (CpuId(3), CpuError(io::Error::other(why))));
            board.end(no_cpu, Vec::new());
            board.ended(JOB).unwrap_err().to_string()
        };
        assert!(ends(None, None).contains("too late"));
        assert!(ends(None, Some("no room")).contains("CPU 3 couldn't be made: no room"));
        assert!(ends(Some("it broke"), None).contains("it broke"));
    }

    /// It has programs, and doesn't ask. Or it has asked, heard of a kill, and doesn't ask again. The stop comes back, and says so.
    #[test]
    fn a_stop_ends_without_the_kernel() {
        for has_asked in [false, true] {
            let (board, kernel) = (board(), Kernel::new());
            if has_asked {
                asks(&board, &kernel)
            }
            let within = Duration::from_millis(50);
            let stops = Waits::new(&board, move |board| board.stop(Duration::ZERO, within));
            assert!(matches!(stops.hears(), Err(Error::NoAnswer)));
            // Nobody else has given up on it.
            assert!(board.over_by_now().is_none());
        }
    }
    /// The machine is to stop, and the kernel hasn't ended the program yet. Its writes to what we were lent aren't cut before that, or it
    /// could see that. They are after it.
    #[test]
    fn nothing_is_cut_while_a_program_may_run() {
        for ends in [false, true] {
            let (board, kernel) = (board(), Kernel::new());
            let (mut reader, writer) = io::pipe().unwrap();
            let file = Arc::new(File::from(OwnedFd::from(writer)));
            let desk = board.now().lenders.desk(OwnOutput::Stdout, &board.alarm);
            let desk = desk.unwrap();
            let sends = |slot: u32, bytes: &[u8]| {
                let from = kernel.bytes(u64::from(slot) << 20, bytes);
                desk.send(file.clone(), from, kernel.reply_to(slot))
            };
            asks(&board, &kernel);
            if ends {
                // This one has begun, and can't end.
                sends(1, &[b'x'; 1 << 20]);
                reader.read_exact(&mut [0]).unwrap();
                let stops = Waits::new(&board, |board| board.stop(Duration::ZERO, Duration::MAX));
                assert_eq!(kernel.hears().0, 0, "the kill");
                asks(&board, &kernel);
                assert_eq!(kernel.hears().0, 0, "the stop");
                assert_eq!(kernel.hears(), (1, 0, CLOSED));
                board.end(None, Vec::new());
                stops.hears().unwrap();
            } else {
                let within = Duration::from_millis(50);
                let why = board.stop(Duration::ZERO, within).unwrap_err();
                assert!(matches!(why, Error::NoAnswer), "{why}");
                assert_eq!(kernel.hears().0, 0, "the kill");
                sends(1, b"it still runs");
                assert_eq!(kernel.hears(), (1, 13, None), "a program sees the cut");
            }
            drop(reader);
        }
    }
    /// One CPU has left the guest, and the other one hangs in the host. Everybody hears the same end, which names that one. Then it comes
    /// back with a request, and leaves too. Nobody hears anything else.
    #[test]
    fn the_end_without_a_cpu_never_changes() {
        let board = Board::new(2, crate::threads::no_alarm());
        launched(&board, JOB);
        let board = Arc::new(board);
        let waits = Waits::new(&board, |board| board.ended(JOB));
        assert!(waits.hears_early().is_none(), "nothing has ended yet");
        board.note_late("too late".into(), None);
        board.is_out(CpuId(1));
        board.leave_behind(Vec::new());
        let wreck = |why| match why {
            Err(Error::Kernel(wreck)) => wreck,
            other => panic!("a CPU is heard after the end: {other:?}"),
        };
        let first = wreck(waits.hears());
        assert_eq!(first.why, "too late");
        assert_eq!(first.left_behind, [CpuId(0)], "nobody says which CPU");

        let end = End {
            how: How::Exited,
            code: 3,
        };
        for news in [News::Loaded, News::Ended(end)] {
            assert_eq!(board.report(JOB, news).unwrap(), TAKEN);
        }
        let later = wreck(board.ended(JOB));
        assert!(Arc::ptr_eq(&first, &later), "the end has changed");
        assert!(board.one_has_left());
        assert!(!board.one_has_left());
        board.end(None, Vec::new());
        let last = wreck(board.ended(JOB));
        assert!(Arc::ptr_eq(&first, &last), "the end has changed");
    }
    /// The machine is over without a CPU. That one comes back and asks for a command, and somebody wants to start a program just then.
    #[test]
    fn nothing_starts_after_the_end() {
        let (board, kernel) = (board(), Kernel::new());
        board.note_late("too late".into(), None);
        board.leave_behind(Vec::new());
        asks(&board, &kernel);
        let why = launch(&board)
            .err()
            .expect("a program starts after the end");
        assert!(
            matches!(&why, Error::Kernel(wreck) if wreck.why == "too late"),
            "{why}"
        );
    }
    /// The clock's thread is in the embedder's code and stays there. Whoever has time waits for it, and after that nobody does.
    #[test]
    fn a_clock_that_hangs_holds_up_nobody() {
        let board = board();
        let clock = ClockIsHere::new(board.clone());
        let forever = Waits::new(&board, |board| board.clock_has_gone(Until::DONE));
        assert!(forever.hears_early().is_none(), "it's still there");
        let short = Duration::from_millis(50);
        let gives_up = Waits::new(&board, move |board| {
            board.clock_has_gone(Until::after(short))
        });
        assert!(!gives_up.hears(), "it hasn't gone");
        assert!(!forever.hears(), "it hasn't gone");
        assert!(!board.clock_has_gone(Until::DONE));
        drop(clock);
        assert!(board.clock_has_gone(Until::DONE));
    }

    /// The last CPU's thread panics before it has told anybody.
    #[test]
    fn a_panic_in_the_last_step_is_heard() {
        for before in [None, Some("it broke")] {
            let board = board();
            let ended = Waits::new(&board, |board| board.ended(JOB));
            if let Some(why) = before {
                board.note_fault(why.into());
            }
            let last = board.clone();
            let last = thread::spawn(move || last.end_with(|| panic!("on purpose")));
            let caught = last.join().is_ok();
            let why = ended.hears().unwrap_err().to_string();
            assert!(why.contains(before.unwrap_or("on purpose")), "{why}");
            assert!(caught);
        }
    }

    #[test]
    fn the_first_fault_counts() {
        let board = board();
        board.note_fault("the first".into());
        board.note_fault("what came of it".into());
        board.end(None, Vec::new());
        let Err(Error::Kernel(wreck)) = board.ended(JOB) else {
            panic!("it broke")
        };
        assert_eq!(wreck.why, "the first");
    }

    /// If the host moves the wall clock while another command is in flight (nobody is asking for a command yet),
    /// the board remembers it and replies with `Verb::WallClock` as soon as the kernel asks again.
    #[test]
    fn wall_clock_change_waits_for_next_command() {
        let (board, kernel) = (board(), Kernel::new());
        board.wall_clock_changed();
        let (into, reply) = (kernel.bytes(0, &[0; 4096]), kernel.reply_to(0));
        assert!(board.wants_command(into, reply).is_ok());
        let got = kernel.hears_within(Duration::from_millis(200));
        assert!(got.is_some(), "board forgot a pending wall-clock change");
        assert_eq!(
            kernel.command().verb,
            Verb::WallClock as u32,
            "board forgot a pending wall-clock change"
        );
    }
}
