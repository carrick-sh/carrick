//! What the embedder and the kernel want from each other: programs, their output, and an end.
//!
//! One lock for all of it, and one condition for whoever waits. Nobody does anything slow under it, so what a
//! program writes has a lock of its own.
use crate::{
    Error, Kept, LaunchSpec, Lent, Stdio,
    link::{Bad, GuestBuf, ReplyTo},
    lock,
    reactor::{Known, Near, Reactor, Wake, Woken, refused},
    stdio::{Desk, Lenders, are_one},
};
use carrick_machine::{CpuError, CpuId, Crash, RegisterFile, Wreck};
use carrick_wire::{
    Command, End, HostError, JobId, News, Offer, PersonalityName, Reply, StartError, StreamId,
    Verb, bytes_of, wrong,
};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    fs::File,
    io::{self, PipeReader},
    mem::{replace, take},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak},
    thread::{self, JoinHandle},
    time::Duration,
};

/// Everything that has been asked for, and what became of it.
pub(crate) struct Board {
    now: Mutex<Now>,
    changed: Condvar,
}
struct Now {
    /// The kernel's [`NextCommand`](carrick_wire::Request::NextCommand). It keeps one out all the time.
    asking: Option<(GuestBuf, ReplyTo)>,
    /// How often it has asked.
    asked: u64,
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
    /// Every CPU is to leave, and nobody has asked the kernel.
    leaving: bool,
    /// What went wrong first.
    fault: Option<String>,
    /// The embedder waits no longer for the kernel. Any other reason is a better one.
    late: Option<String>,
    registers: Vec<(CpuId, RegisterFile)>,
    /// How many CPUs' threads are still there.
    here: u32,
    over: Option<Over>,

    doorbells: u64,
    stops: u64,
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
    /// Somebody can still ask what became of it.
    wanted: bool,
    /// Whoever reads its pipes sleeps there, and not at `changed`. They hear when it's over, or the machine is.
    reader: Option<Wake>,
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
/// Whose output, and where it goes.
struct Sink {
    job: JobId,
    to: To,
    /// How many times the host has taken something for it, and hasn't answered yet.
    sending: u32,
    /// The kernel uses it no more, and wants to hear when all of that has been answered.
    closing: bool,
}
enum To {
    /// Its other end is the [`Running`](crate::Running), which may have gone.
    Memory(Weak<Pipe>),
    Thread(Way),
}
/// To the thread that writes it.
#[derive(Clone)]
pub(crate) enum Way {
    Pipe(Arc<Reactor>, Arc<Near>),
    Lent(Arc<Desk>, Arc<File>),
}
impl Way {
    pub fn send(self, from: GuestBuf, reply: ReplyTo) {
        match self {
            Way::Pipe(reactor, to) => reactor.send(to, from, reply),
            Way::Lent(desk, to) => desk.send(to, from, reply),
        }
    }
    pub fn close(self, reply: ReplyTo) {
        match self {
            Way::Pipe(reactor, to) => reactor.close(to, reply),
            Way::Lent(desk, _) => desk.close(reply),
        }
    }
}
/// What becomes of some bytes.
pub(crate) enum Sent<'a> {
    /// They have been taken, or never will be.
    Here(Reply, Sending<'a>),
    /// Somebody else answers.
    There(Way, GuestBuf),
}
/// Where one output of a program goes. What is slow about it is done, and nobody has it yet.
enum Fresh {
    Nowhere,
    Memory(usize),
    Pipe(Near, PipeReader),
    Lent(Lent, File),
    /// Where standard output goes.
    Same,
}
impl Fresh {
    fn both(spec: &LaunchSpec) -> io::Result<[Fresh; 2]> {
        let one = |how, lent: Lent| -> io::Result<Fresh> {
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
            one(spec.stdout, Lent::Stdout)?,
            one(spec.stderr, Lent::Stderr)?,
        ];
        Ok(match all {
            // One stream, so that what goes to either keeps its order.
            [Fresh::Lent(lent, out), Fresh::Lent(_, err)]
                if are_one(&out, &err)? && !wrong!(OnePlaceTwoStreams) =>
            {
                [Fresh::Lent(lent, out), Fresh::Same]
            }
            all => all,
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
    pub fn new(cpus: u32) -> Board {
        Board {
            now: Mutex::new(Now {
                asking: None,
                asked: 0,
                jobs: BTreeMap::new(),
                last_job: 0,
                offers: BTreeMap::new(),
                last_offer: 0,
                streams: BTreeMap::new(),
                reactor: None,
                lenders: Lenders::default(),
                stopping: false,
                leaving: false,
                fault: None,
                late: None,
                registers: Vec::new(),
                here: cpus,
                over: None,
                doorbells: 0,
                stops: 0,
            }),
            changed: Condvar::new(),
        }
    }
    fn now(&self) -> MutexGuard<'_, Now> {
        lock(&self.now)
    }
    /// Until `ready` has an answer, or there's no machine to wait for.
    fn wait<T>(&self, mut ready: impl FnMut(&mut Now) -> Option<T>) -> Result<T, Error> {
        let mut now = self.now();
        loop {
            if let Some(answer) = ready(&mut now) {
                return Ok(answer);
            }
            if let Some(over) = &now.over {
                return Err(over.error());
            }
            let again = self.changed.wait(now);
            now = again.unwrap_or_else(PoisonError::into_inner);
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
    /// Waits until every CPU has left, and says why they have.
    pub fn over(&self) -> Error {
        match self.wait(|_| None::<Infallible>) {
            Err(why) => why,
        }
    }
    /// It waits for the kernel to ask, which it does again as soon as it has read a command.
    pub fn launch(&self, spec: &LaunchSpec) -> Result<Launched, Error> {
        let mut fresh = Some(Fresh::both(spec).map_err(Error::Host)?);
        let (launched, command, (into, reply)) = self.wait(|now| {
            if now.stopping {
                return Some(Err(Error::Stopped));
            }
            let room = now.asking.as_ref()?.0.len() as usize;
            let most = room.saturating_sub(size_of::<Command>());
            if spec.payload.len() > most {
                return Some(Err(Error::TooBig { most }));
            }
            let (launched, command) = match now.launch(spec, fresh.take()?) {
                Ok(new) => new,
                // The kernel goes on asking.
                Err(why) => return Some(Err(why)),
            };
            let asked = now.asking.take()?;
            Some(Ok((launched, command, asked)))
        })??;
        // Nobody else has to wait for this copy. There is room for it, as we have seen.
        if let Some(count) = into.fill([bytes_of(&command), &spec.payload]) {
            reply.send(Reply { count, error: None });
        }
        Ok(launched)
    }
    pub fn loaded(&self, job: JobId) -> Result<(), Error> {
        self.wait(|now| match now.jobs.get(&job.0)?.state {
            State::Launched => None,
            State::NotStarted(why) => Some(Err(Error::NotStarted(why))),
            State::Loaded | State::Ended(_) => Some(Ok(())),
        })?
    }
    pub fn ended(&self, job: JobId) -> Result<End, Error> {
        self.wait(|now| match now.jobs.get(&job.0)?.state {
            State::Launched | State::Loaded => None,
            State::NotStarted(why) => Some(Err(Error::NotStarted(why))),
            State::Ended(end) => Some(Ok(end)),
        })?
    }
    /// Has the kernel end this program, unless it's over. As for a launch, it waits for the kernel to ask. And
    /// then until it asks again, because by then it has done it.
    pub fn kill(&self, job: JobId) -> Result<(), Error> {
        let question = self.wait(|now| {
            if now.stopping && wrong!(NoKillInTheGrace) {
                return Some(Err(Error::Stopped));
            }
            // First of all: there may be no kernel any more that could ask.
            if now.jobs.get(&job.0)?.state.is_over() && !wrong!(KillsWhatIsOver) {
                return Some(Ok(None));
            }
            let question = now.asking.take()?;
            Some(Ok(Some((question, now.asked))))
        })??;
        let Some((question, before)) = question else {
            return Ok(());
        };
        tell(question, Verb::Kill, job);
        self.wait(|now| (now.asked != before || wrong!(KillReturnsTooEarly)).then_some(()))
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
    /// Programs may go on for `grace`. Then the kernel ends them, and halts. What they wrote to something that
    /// we were lent has the same time again to go out.
    pub fn stop(&self, grace: Duration) -> Result<(), Error> {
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
        let asked = self.wait(|now| {
            let asked = now.asking.take()?;
            // From the moment on in which the kernel hears of it, nobody waits for whoever reads a pipe.
            if let Some((reactor, _)) = &now.reactor {
                reactor.hurry();
            }
            Some(asked)
        })?;
        if wrong!(NoSecondGrace) {
            self.cut_lent();
        }
        tell(asked, Verb::Stop, JobId(0));
        let goes_on = |now: &mut Now| now.over.is_none();
        drop((self.changed).wait_timeout_while(self.now(), grace, goes_on));
        // If the kernel has halted by now, nothing is left to cut.
        self.cut_lent();
        let why = self.over();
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
    /// Every CPU has left. The threads that write to what we were lent end, but for those that hang in it. Says
    /// which.
    pub fn end_lenders(&self) -> Vec<Lent> {
        let lenders = take(&mut self.now().lenders);
        lenders.end()
    }
    /// Without asking the kernel. Whoever calls it kicks the CPUs after that.
    pub fn leave(&self) {
        let mut now = self.now();
        now.stopping = true;
        now.leaving = true;
    }
    /// How often a CPU rang, and how often one came back from running the guest.
    pub fn doorbells_and_stops(&self) -> (u64, u64) {
        let now = self.now();
        (now.doorbells, now.stops)
    }
}
/// A command that is only about a job, or about none.
fn tell((into, reply): (GuestBuf, ReplyTo), verb: Verb, job: JobId) {
    let command = Command {
        verb: verb as u32,
        job,
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
    };
    // `wants_command` has made sure that there is room.
    if let Some(count) = into.fill([bytes_of(&command), &[]]) {
        reply.send(Reply { count, error: None });
    }
}
/// A program, and where its standard output and error go.
type Launched = (JobId, [Theirs; 2]);
impl Now {
    /// The kernel may answer to this command from now on.
    fn launch(
        &mut self,
        spec: &LaunchSpec,
        fresh: [Fresh; 2],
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
                    To::Thread(Way::Pipe(self.reactor()?, Arc::new(near)))
                }
                Fresh::Lent(lent, file) => {
                    let desk = self.lenders.desk(lent).map_err(Error::Host)?;
                    To::Thread(Way::Lent(desk, Arc::new(file)))
                }
            };
            *offer = Offer(next(&mut self.last_offer)?);
            before = *offer;
            let sink = Sink {
                job,
                to,
                sending: 0,
                closing: false,
            };
            sinks.push((offer.0, sink));
        }
        self.offers.extend(sinks);
        let command = Command {
            verb: Verb::Launch as u32,
            job,
            personality: spec.personality,
            // Nobody can lend a standard input yet.
            stdio: [Offer::NONE, offers[0], offers[1]],
            // It fits, so it isn't longer than this.
            payload: u32::try_from(spec.payload.len()).unwrap_or(u32::MAX),
        };
        let new = Job {
            state: State::Launched,
            wanted: true,
            reader: None,
        };
        self.jobs.insert(job.0, new);
        Ok(((job, theirs), command))
    }
    fn reactor(&mut self) -> Result<Arc<Reactor>, Error> {
        if let Some((reactor, _)) = &self.reactor {
            return Ok(reactor.clone());
        }
        let new = Reactor::start().map_err(Error::Host)?;
        Ok(self.reactor.insert(new).0.clone())
    }
    fn has_failed(&self) -> bool {
        self.fault.is_some() || self.late.is_some()
    }
    /// The stream, if the kernel may use it.
    fn stream(&mut self, id: StreamId) -> Result<&mut Sink, String> {
        let sink = self.streams.get_mut(&id.0).filter(|it| !it.closing);
        sink.ok_or_else(|| format!("uses stream {}, which isn't open", id.0))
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
        let why = if now.asking.is_some() {
            "asks for two commands at once"
        } else if (into.len() as usize) < size_of::<Command>() {
            "asks for a command, and has no room for one"
        } else {
            now.asking = Some((into, reply));
            now.asked = now.asked.wrapping_add(1);
            self.changed.notify_all();
            return Ok(());
        };
        Err(Bad {
            why: why.into(),
            reply: Some(reply),
        })
    }
    pub fn open(&self, stream: StreamId, offer: Offer) -> Result<Reply, String> {
        let mut now = self.now();
        if now.streams.contains_key(&stream.0) {
            return Err(format!("opens stream {}, which is open already", stream.0));
        }
        let Some(sink) = now.offers.remove(&offer.0) else {
            return Err(format!("opens {}, which nobody offers", offer.0));
        };
        now.streams.insert(stream.0, sink);
        Ok(TAKEN)
    }
    /// If another CPU's thread still copies for this stream, it waits: for one copy of each at most. Whoever is in
    /// the way answers instead.
    pub fn close(&self, stream: StreamId) -> Result<Option<Way>, String> {
        let mut now = self.now();
        let sink = now.stream(stream)?;
        if let To::Thread(way) = &sink.to {
            let way = way.clone();
            now.streams.remove(&stream.0);
            return Ok(Some(way));
        }
        sink.closing = true;
        let sending = |now: &mut Now| {
            let sink = now.streams.get(&stream.0);
            sink.is_some_and(|sink| sink.sending > 0) && !wrong!(CloseOvertakesSend)
        };
        let now = self.changed.wait_while(now, sending);
        let mut now = now.unwrap_or_else(PoisonError::into_inner);
        now.streams.remove(&stream.0);
        Ok(None)
    }
    /// Nobody can lend a stream that has anything to read yet.
    pub fn recv(&self, stream: StreamId) -> Result<Reply, String> {
        self.now().stream(stream)?;
        Ok(refused(HostError::Unsupported))
    }
    /// Copies up to [`MOST_BYTES`](carrick_wire::MOST_BYTES), and only a `Close` of this stream has to wait for
    /// that. The answer goes out before the [`Sending`] does.
    pub fn send(&self, stream: StreamId, from: GuestBuf) -> Result<Sent<'_>, String> {
        let mut now = self.now();
        let sink = now.stream(stream)?;
        let pipe = match &sink.to {
            To::Thread(way) => return Ok(Sent::There(way.clone(), from)),
            To::Memory(pipe) => pipe.upgrade(),
        };
        sink.sending = sink.sending.saturating_add(1);
        let _held = wrong!(CopiesUnderTheLock).then_some(now);
        let sending = Sending {
            board: self,
            stream,
        };
        let reply = pipe.map_or(refused(HostError::Closed), |pipe| pipe.send(&from));
        Ok(Sent::Here(reply, sending))
    }
    pub fn report(&self, job: JobId, news: News) -> Result<Reply, String> {
        let mut now = self.now();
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
        now.clear(job);
        self.changed.notify_all();
        Ok(TAKEN)
    }
}

#[cfg(all(
    test,
    any(
        all(target_os = "linux", target_arch = "x86_64"),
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
    /// A CPU came back from the guest.
    pub fn count_stop(&self) {
        let mut now = self.now();
        now.stops = now.stops.saturating_add(1);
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
    /// The embedder waits no longer. Whoever calls it kicks the CPUs after that.
    pub fn note_late(&self, why: String) {
        self.now().late = Some(why);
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
    /// All have left. Whoever waits for anything hears of it, and by then the last words of the programs are in
    /// their pipes.
    pub fn end(&self, no_cpu: Option<(CpuId, CpuError)>, crashes: Vec<Crash>) {
        let mut now = self.now();
        let registers = take(&mut now.registers);
        let wreck = |why| {
            Over::Wreck(Arc::new(Wreck {
                why,
                crashes,
                registers,
            }))
        };
        let over = match (now.fault.take(), no_cpu, now.late.take()) {
            (Some(why), _, _) => wreck(why),
            (None, Some((cpu, CpuError(why))), _) => Over::NoCpu(cpu, why),
            (None, None, Some(late)) => wreck(late),
            (None, None, None) if now.stopping => Over::Stopped,
            (None, None, None) => wreck("every CPU has left, and nobody said why".into()),
        };
        // Without this, nothing starts any more.
        let asking = now.asking.take();
        let reactor = now.reactor.take();
        let sinks =
            (!wrong!(ReadersFindNoEnd)).then(|| [take(&mut now.offers), take(&mut now.streams)]);
        drop(now);
        let last_words = || {
            // It answers, and there is nobody left to hear it.
            drop(asking);
            // Nobody else asks the reactor for anything. It closes the pipes, waits for nobody, and ends.
            drop(sinks);
            if let Some((reactor, thread)) = reactor {
                drop(reactor);
                drop(thread.join());
            }
        };
        if wrong!(OverBeforeTheLastWords) {
            drop(thread::spawn(last_words));
        } else {
            last_words();
        }

        let mut now = self.now();
        now.over = Some(over);
        let readers = now.jobs.values().filter_map(|job| job.reader.as_ref());
        if !wrong!(ReadersMissTheMachinesEnd) {
            readers.for_each(Wake::wake);
        }
        drop(now);
        self.changed.notify_all();
    }
}

/// Without a machine: who waits, and who tells them.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::fake::Kernel, reactor::dont_block};
    use carrick_machine::{GuestRam, RAM_BASE};
    use carrick_wire::{How, MOST_BYTES, Span};
    use std::{
        hint::spin_loop,
        io::Read,
        sync::{
            atomic::{AtomicBool, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::Instant,
    };

    const ROUNDS: u32 = 100;
    const JOB: JobId = JobId(1);

    /// With one program in it, that has been launched.
    fn board() -> Arc<Board> {
        let board = Board::new(1);
        let job = Job {
            state: State::Launched,
            wanted: true,
            reader: None,
        };
        board.now().jobs.insert(JOB.0, job);
        Arc::new(board)
    }
    /// What somebody waits for, on a thread of its own.
    struct Waits<T>(mpsc::Receiver<T>);
    impl<T: Send + 'static> Waits<T> {
        fn new(board: &Arc<Board>, wait: impl FnOnce(&Board) -> T + Send + 'static) -> Waits<T> {
            let (board, (tell, news)) = (board.clone(), mpsc::channel());
            thread::spawn(move || tell.send(wait(&board)));
            Waits(news)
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
        board.launch(&LaunchSpec::new(nobody, Vec::new()))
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
            let stop = Waits::new(&board, |board| board.stop(Duration::MAX));
            assert!(matches!(first.hears(), Err(Error::Stopped)));
            let next = Waits::new(&board, launch);
            assert!(matches!(next.hears(), Err(Error::Stopped)));
            let again = Waits::new(&board, |board| board.stop(Duration::ZERO));
            assert!(matches!(again.hears(), Err(Error::Stopped)));

            // It hears of the end too, and not only of the program's.
            board.end(None, Vec::new());
            assert!(matches!(stop.hears(), Err(Error::Stopped)));
        }
    }

    /// The kernel has carried out a kill once it asks for the next command.
    #[test]
    fn a_kill_returns_once_it_is_done() {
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
                board.kill(JOB).unwrap();
                its.load(Relaxed)
            });
            kernel.hears();
            later(round);
            done.store(true, Relaxed);
            asks();
            assert!(kills.hears(), "the kernel hasn't carried it out yet");
        }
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
        };
        board.now().streams.insert(stream.0, sink);
        let answered = Arc::new(AtomicBool::new(false));

        let copying = lock(&pipe.kept);
        let its = answered.clone();
        let sends = Waits::new(&board, move |board| {
            let ram = GuestRam::new(RAM_BASE, 2 << 20).unwrap();
            let (at, len) = (RAM_BASE, MOST_BYTES);
            let from = GuestBuf::of(Arc::new(ram), Span { at, len });
            let Sent::Here(reply, _sending) = board.send(stream, from).unwrap() else {
                panic!("nobody else writes it")
            };
            its.store(true, Relaxed);
            reply
        });
        while Arc::strong_count(&pipe) == 1 {
            thread::yield_now();
        }
        let closes = Waits::new(&board, move |board| {
            board.close(stream).unwrap();
            answered.load(Relaxed)
        });
        // Until it waits, or has been wrong.
        let is_open = |sink: &Sink| !sink.closing;
        while board.now().streams.get(&stream.0).is_some_and(is_open) {
            thread::yield_now();
        }
        // Meanwhile nobody else may use it.
        let again = Waits::new(&board, move |board| board.close(stream));
        assert!(again.hears().is_err(), "it was closed twice");
        drop(copying);
        assert!(closes.hears(), "it was closed before its bytes came");
        let (count, error) = (MOST_BYTES.into(), None);
        assert_eq!(sends.hears(), Reply { count, error });
        assert_eq!(lock(&pipe.kept).bytes.len(), MOST_BYTES as usize);
        assert_eq!(board.now().streams.len(), 0);
    }

    /// The machine goes while the pipes' thread still has something to write. Whoever hears that it's over finds that
    /// in the pipe, and needn't wait for the pipe's end.
    #[test]
    fn the_last_words_come_before_the_end() {
        let (board, kernel) = (board(), Kernel::new());
        let (near, mut reader) = Near::new().unwrap();
        dont_block(&reader).unwrap();
        let reactor = board.now().reactor().unwrap();
        let near = Arc::new(near);
        // It waits with its first answer, so it comes to the second only after that.
        let first = kernel.holds_up_answers();
        for (slot, says) in [(1, b"it "), (2, b"ok?")] {
            let from = kernel.bytes(u64::from(slot) << 20, says);
            reactor.send(near.clone(), from, kernel.reply_to(slot));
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
            board.note_late("too late".into());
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
}
