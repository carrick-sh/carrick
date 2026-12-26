//! The pipes that we made. One thread writes to those for output and reads from those for input, and never waits for a single
//! one.
//!
//! ```text
//! a CPU's thread: put a request into `asks`, then a byte into `wake`
//! this thread:    empty `wake`, then empty `asks`, then write what fits and read what is there, then `poll`
//! ```
//! In this order nothing is left lying. Whatever comes after the look at `asks` has its byte in `wake`, so
//! `poll` returns at once.
//!
//! **Nobody here waits for a pipe to end.** We never know who else has its ends: a child that this process has
//! forked has both, on a Mac so may any process that was started while we made it, and what a program has started
//! keeps its output open. So whoever sleeps in `poll` is woken by a byte ([`Wake`]), and what one end has to know of
//! the other it learns from [`Known`].
use crate::{
    link::{Batch, ReplyTo, Room},
    threads::{self, Alarm},
};
use carrick_wire::{HostError, Reply, wrong};
#[cfg(target_os = "macos")]
use std::ptr;
use std::{
    collections::VecDeque,
    io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write},
    mem::{ManuallyDrop, take},
    os::fd::{AsRawFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{self, Receiver, Sender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Our end of the pipe into which one program's output goes. When it goes, the reader finds the end, unless
/// somebody else has it too.
pub(crate) struct Near {
    file: PipeWriter,
    pub known: Arc<Known>,
}
impl Near {
    /// And the end that is the embedder's.
    pub fn new() -> io::Result<(Near, PipeReader)> {
        let (theirs, file) = new_pipe()?;
        if !wrong!(FullPipeStopsEverybody) {
            dont_block(&file)?;
        }
        Ok((Near::from(file), theirs))
    }
}
impl From<PipeWriter> for Near {
    fn from(file: PipeWriter) -> Near {
        let known = Arc::default();
        Near { file, known }
    }
}
/// Our end of the pipe into which an embedder writes what one program reads. When it goes, whoever writes hears that nobody
/// reads any more.
pub(crate) struct Feed(PipeReader);
impl Feed {
    /// And the end that is the embedder's.
    pub fn new() -> io::Result<(Feed, PipeWriter)> {
        let (file, theirs) = new_pipe()?;
        if !wrong!(EmptyPipeStopsEverybody) {
            dont_block(&file)?;
        }
        Ok((Feed(file), theirs))
    }
}
/// What the ends of such a pipe know of each other.
#[derive(Default)]
pub(crate) struct Known {
    /// Nobody waits for its reader any more. What doesn't fit is lost.
    let_go: AtomicBool,
    /// The kernel has heard of some bytes that nobody takes them.
    lost: AtomicBool,
}
impl Known {
    /// Of all that the program wrote before its end, once that has been reported.
    pub fn has_lost(&self) -> bool {
        self.lost.load(Relaxed)
    }
}

/// Wakes the one that has the other end of it, and sleeps in `poll`. It takes a byte, because the end of this may
/// never come.
pub(crate) struct Wake(PipeWriter);
pub(crate) struct Woken(PipeReader);
impl Wake {
    pub fn new() -> io::Result<(Wake, Woken)> {
        let (woken, wake) = new_pipe()?;
        dont_block(&woken)?;
        Ok((Wake(wake), Woken(woken)))
    }
    pub fn wake(&self) {
        // There is always room: whoever sleeps empties it before it does anything else.
        drop((&self.0).write(&[0]));
    }
}
impl AsRawFd for Woken {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
impl Woken {
    /// Whether anybody has woken us since the last look.
    pub fn empty(&mut self) -> bool {
        let mut woken = false;
        while matches!(self.0.read(&mut [0; 64]), Ok(1..)) {
            woken = true;
        }
        woken
    }
}

/// How anybody asks this thread for something. When the last of these goes, it says so, and the thread ends.
pub(crate) struct Reactor {
    asks: Sender<Ask>,
    wake: Wake,
}
enum Ask {
    Do(Arc<Near>, Errand),
    Recv(Arc<Feed>, Room),
    /// The kernel uses this input no more.
    HangUp(Arc<Feed>, ReplyTo),
    /// At every pipe again.
    Look,
    /// Nothing comes after this. What fits still goes.
    End,
}
/// Something that the kernel wants to hear of.
struct Errand {
    /// Until it's answered.
    what: Option<What>,
    known: Arc<Known>,
}
enum What {
    Send(Batch),
    /// The kernel uses this stream no more.
    Close(ReplyTo),
}
impl Errand {
    fn answer(mut self, error: Option<HostError>) {
        if error.is_some_and(is_loss) {
            self.is_lost();
        }
        match self.what.take() {
            Some(What::Send(batch)) => batch.answer(error),
            Some(What::Close(reply)) => reply.send(went(Ok(0))),
            None => {}
        }
    }
    /// Before the kernel hears of it, and can say that the program is over.
    fn is_lost(&self) {
        if !wrong!(LostInSilence) {
            self.known.lost.store(true, Relaxed);
        }
    }
}
/// Whatever the reason is.
fn is_loss(why: HostError) -> bool {
    why == HostError::Closed || !wrong!(OnlyAReaderThatGoesIsALoss)
}
/// Nobody will do it any more, because the thread has gone. The kernel hears of that from the [`ReplyTo`].
impl Drop for Errand {
    fn drop(&mut self) {
        if matches!(self.what, Some(What::Send(_))) && !wrong!(DroppedInSilence) {
            self.is_lost();
        }
    }
}
impl Reactor {
    pub fn start(alarm: &Alarm) -> io::Result<(Arc<Reactor>, JoinHandle<()>)> {
        let (asks, asked) = mpsc::channel();
        let (wake, woken) = Wake::new()?;
        let desk = Desk {
            asked,
            woken,
            lines: Vec::new(),
            thirsty: Vec::new(),
            alarm: alarm.clone(),
        };
        let thread = threads::spawn("carrick pipes".into(), alarm, desk, Desk::run, drop)?;
        Ok((Arc::new(Reactor { asks, wake }), thread))
    }
    pub fn send(&self, to: Arc<Near>, batch: Batch) {
        self.put(to, What::Send(batch));
    }
    /// The answer comes after those to all that was sent before, and none of them waits for the reader any more.
    pub fn close(&self, to: Arc<Near>, reply: ReplyTo) {
        self.put(to, What::Close(reply));
    }
    /// Answers as soon as there is something, or the end.
    pub fn recv(&self, from: Arc<Feed>, room: Room) {
        self.ask(Ask::Recv(from, room))
    }
    /// Nobody brings bytes for this one any more. A [`recv`](Reactor::recv) that still waits for some is answered before this is.
    pub fn hang_up(&self, from: Arc<Feed>, reply: ReplyTo) {
        self.ask(Ask::HangUp(from, reply))
    }
    fn put(&self, to: Arc<Near>, what: What) {
        let (what, known) = (Some(what), to.known.clone());
        self.ask(Ask::Do(to, Errand { what, known }));
    }
    /// From now on, this pipe takes what fits, and refuses the rest. There are two reasons for it: its program has been
    /// ended, and then the board wants an `Ended` first, or its reader has gone for good.
    pub fn let_go(&self, of: &Known) {
        of.let_go.store(true, Relaxed);
        self.ask(Ask::Look);
    }
    fn ask(&self, what: Ask) {
        // The thread is there for as long as this is. If it weren't, the reply would come from its drop.
        drop(self.asks.send(what));
        self.wake.wake();
    }
}
impl Drop for Reactor {
    fn drop(&mut self) {
        if !wrong!(AChildHoldsUpTheEnd) {
            self.ask(Ask::End);
        }
    }
}
struct Desk {
    asked: Receiver<Ask>,
    woken: Woken,
    /// Those with something left to do.
    lines: Vec<Line>,
    /// Those that the kernel wants bytes of.
    thirsty: Vec<Thirst>,
    alarm: Alarm,
}
struct Thirst {
    from: Arc<Feed>,
    room: Room,
    /// The last look found nothing, and `poll` hasn't said since then that there is something.
    is_dry: bool,
}
impl Thirst {
    /// `None` once it's answered.
    fn go_on(self) -> Option<Thirst> {
        if self.is_dry {
            return Some(self);
        }
        match self.room.read_from(&self.from.0) {
            Err(why) if why.kind() == ErrorKind::WouldBlock => Some(Thirst {
                is_dry: true,
                ..self
            }),
            done => {
                self.room.answer(went(done));
                None
            }
        }
    }
}
struct Line {
    to: Arc<Near>,
    errands: VecDeque<Errand>,
    /// The last try found no room, and `poll` hasn't said since then that there is some. Each try copies a whole piece,
    /// so nobody tries in vain.
    is_full: bool,
}
impl Desk {
    fn run(&mut self) {
        let mut bytes = Vec::new();
        loop {
            if !wrong!(LooksBeforeItEmpties) {
                self.woken.empty();
            }
            let over = loop {
                match self.asked.try_recv() {
                    Ok(Ask::Do(to, errand)) => self.take(to, errand),
                    Ok(Ask::Recv(from, room)) => self.thirsty.push(Thirst {
                        from,
                        room,
                        is_dry: false,
                    }),
                    Ok(Ask::HangUp(from, reply)) => self.hang_up(from, reply),
                    Ok(Ask::Look) => {}
                    Err(TryRecvError::Empty) => break false,
                    Ok(Ask::End) | Err(TryRecvError::Disconnected) => break true,
                }
            };
            if over && wrong!(LastWordsAreLost) {
                return;
            }
            if wrong!(LooksBeforeItEmpties) {
                let_others_run();
                self.woken.empty();
            }
            if over && !wrong!(TheEndTrustsTheLastTry) {
                // Somebody may have read since then.
                self.lines.iter_mut().for_each(|line| line.is_full = false);
            }
            (self.lines).retain_mut(|line| line.go_on(&mut bytes, &self.alarm));
            if over {
                // Every reader finds the end now.
                return;
            }
            let thirsty = take(&mut self.thirsty).into_iter();
            self.thirsty = thirsty.filter_map(Thirst::go_on).collect();
            if wrong!(AnInputNeverSleeps) && !self.thirsty.is_empty() {
                self.thirsty.iter_mut().for_each(|one| one.is_dry = false);
                continue;
            }
            if wrong!(PipesNeverSleep) && !self.lines.is_empty() {
                self.lines.iter_mut().for_each(|line| line.is_full = false);
                continue;
            }
            let full = self.lines.iter().map(|line| line.to.file.as_raw_fd());
            let dry = self.thirsty.iter().map(|one| one.from.0.as_raw_fd());
            let woken = [self.woken.0.as_raw_fd()];
            let mut ready = until_ready(full, dry.chain(woken)).into_iter();
            for (line, is_ready) in self.lines.iter_mut().zip(&mut ready) {
                line.is_full = !is_ready || wrong!(FullForEver);
            }
            for (one, is_ready) in self.thirsty.iter_mut().zip(ready) {
                one.is_dry = !is_ready || wrong!(DryForEver);
            }
        }
    }
    fn hang_up(&mut self, from: Arc<Feed>, reply: ReplyTo) {
        let its = |one: &mut Thirst| Arc::ptr_eq(&one.from, &from);
        for one in self.thirsty.extract_if(.., its) {
            one.room.answer(refused(HostError::Closed))
        }
        // Before the kernel hears of it.
        if wrong!(TheInputStaysOpen) {
            let _stays = ManuallyDrop::new(from);
        } else {
            drop(from);
        }
        reply.send(went(Ok(0)))
    }
    fn take(&mut self, to: Arc<Near>, errand: Errand) {
        let is_this = |line: &&mut Line| Arc::ptr_eq(&line.to, &to);
        if let Some(line) = self.lines.iter_mut().find(is_this) {
            line.errands.push_back(errand);
        } else {
            let errands = [errand].into();
            self.lines.push(Line {
                to,
                errands,
                is_full: false,
            });
        }
    }
}
impl Line {
    /// As far as there is room. False once nothing is left to do.
    fn go_on(&mut self, bytes: &mut Vec<u8>, alarm: &Alarm) -> bool {
        // Nothing comes after a `Close`.
        let is_close = |last: &Errand| matches!(last.what, Some(What::Close(_)));
        let closes = self.errands.back().is_some_and(is_close);
        let known = &self.to.known;
        let waits = !known.let_go.load(Relaxed) && (!closes || wrong!(CloseWaitsForAReader));
        if self.is_full && waits && !wrong!(TriesWhatIsFull) {
            return true;
        }
        self.is_full = false;
        while let Some(errand) = self.errands.front_mut() {
            let became = match &mut errand.what {
                // Nothing goes after a gap.
                Some(What::Send(_)) if self.is_full && !wrong!(TriesAllThatIsRefused) => {
                    Became::Full
                }
                Some(What::Send(batch)) => write_all(&self.to.file, batch, bytes),
                Some(What::Close(_)) | None => Became::Answer(None),
            };
            self.is_full |= matches!(became, Became::Full);
            let error = match became {
                Became::Full if waits => return true,
                Became::Full => Some(HostError::Closed),
                Became::Answer(error) => error,
                Became::Nonsense(why) => {
                    // First the machine hears of it, and then the kernel gets an answer, as with a panic.
                    alarm(format!("the kernel {why}"));
                    self.errands.pop_front();
                    continue;
                }
            };
            if let Some(errand) = self.errands.pop_front() {
                errand.answer(error);
            }
        }
        false
    }
}
/// What became of a batch.
enum Became {
    /// It's time to answer, perhaps because of an error.
    Answer(Option<HostError>),
    /// There is no room, and nothing has gone. So nobody misses an answer if it waits for the reader.
    Full,
    /// The kernel says something that can't be.
    Nonsense(String),
}
/// Writes what is there, and then what has come meanwhile.
fn write_all(mut to: impl Write, batch: &mut Batch, bytes: &mut Vec<u8>) -> Became {
    loop {
        let done = batch.copy_to(bytes);
        let done = done.and_then(|()| write_some(&mut to, bytes));
        if done
            .as_ref()
            .is_err_and(|why| why.kind() == ErrorKind::WouldBlock)
        {
            let has_an_answer = batch.has_gone() && !wrong!(AnAnswerWaitsForAReader);
            return if has_an_answer {
                Became::Answer(None)
            } else {
                Became::Full
            };
        }
        let Reply { count, error } = went(done);
        match batch.went(count) {
            Ok(true) => {}
            Ok(false) => return Became::Answer(error),
            Err(_) if wrong!(NonsenseIsJustNoMore) => return Became::Answer(error),
            Err(why) => return Became::Nonsense(why),
        }
    }
}

/// None at all are an error, if there are any: no kernel would know what to do with that.
pub(crate) fn write_some(mut to: impl Write, bytes: &[u8]) -> io::Result<usize> {
    loop {
        match to.write(bytes) {
            Err(why) if why.kind() == ErrorKind::Interrupted => {}
            Ok(0) if !bytes.is_empty() => return Err(ErrorKind::WriteZero.into()),
            done => return done,
        }
    }
}
/// What comes into these until `over`, whichever brings something. Whoever wakes us then has seen to it that all of
/// it is in there, so nobody needs their ends. Nobody else reads them.
pub(crate) fn read_until(
    mut over: Woken,
    pipes: [Option<&mut PipeReader>; 2],
) -> io::Result<[Vec<u8>; 2]> {
    for pipe in pipes.iter().flatten() {
        dont_block(*pipe)?;
    }
    let mut all = pipes.map(|pipe| (pipe, Vec::new()));
    loop {
        // Before the last look, or what comes in between would stay there.
        let mut is_over = !wrong!(OverAfterTheLastLook) && over.empty();
        for (pipe, bytes) in &mut all {
            let Some(from) = pipe else { continue };
            // What has come before an error is in there.
            match from.read_to_end(bytes) {
                Ok(_) => *pipe = None,
                Err(why) if why.kind() == ErrorKind::WouldBlock => {}
                Err(why) => return Err(why),
            }
        }
        if wrong!(OverAfterTheLastLook) {
            let_others_run();
            is_over = over.empty();
        }
        let open = all.iter().filter_map(|(pipe, _)| pipe.as_ref());
        let open: Vec<_> = open.map(|pipe| pipe.as_raw_fd()).collect();
        if open.is_empty() || is_over && !wrong!(WaitsForThePipesEnd) {
            return Ok(all.map(|(_, bytes)| bytes));
        }
        until_ready([], open.into_iter().chain([over.0.as_raw_fd()]));
    }
}
/// Time enough for them to do something, even if they have to share a CPU with us. For a mistake that lasts only a
/// moment.
fn let_others_run() {
    let start = Instant::now();
    while start.elapsed() < Duration::from_micros(50) {
        thread::yield_now();
    }
}
/// What the kernel hears about a write or a read.
pub(crate) fn went(done: io::Result<usize>) -> Reply {
    match done {
        Ok(count) => Reply {
            count: count as u64,
            error: None,
        },
        Err(why) if why.kind() == ErrorKind::BrokenPipe => refused(HostError::Closed),
        Err(_) => refused(HostError::Failed),
    }
}
pub(crate) fn refused(why: HostError) -> Reply {
    Reply {
        count: 0,
        error: Some(why),
    }
}

/// Nobody hears a signal if we write to it and its reader has gone.
fn new_pipe() -> io::Result<(PipeReader, PipeWriter)> {
    let (reader, writer) = io::pipe()?;
    // On Linux the signal is for the thread that writes, and ours are deaf. On a Mac it's for the whole process.
    #[cfg(target_os = "macos")]
    // SAFETY: it sets a flag of a file that is open. Nobody else has this end.
    if unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((reader, writer))
}
/// Our own descriptors only: whoever has the other end doesn't notice.
pub(crate) fn dont_block(file: &impl AsRawFd) -> io::Result<()> {
    let file = file.as_raw_fd();
    // SAFETY: these two only read and set flags of a file that is open.
    unsafe {
        let flags = libc::fcntl(file, libc::F_GETFL);
        if flags < 0 || libc::fcntl(file, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
/// Heap-allocated descriptor bitset for macOS `select$DARWIN_EXTSN`, sized in 32-bit words (`__int32_t` in Darwin's
/// `fd_set`) with no 1,024-descriptor cap.
#[cfg(any(test, target_os = "macos"))]
struct FdSet {
    words: Vec<u32>,
}
#[cfg(any(test, target_os = "macos"))]
impl FdSet {
    /// Minimum number of 32-bit words (`FD_SETSIZE / 32`, matching `size_of::<libc::fd_set>()`).
    const MIN_WORDS: usize = 32;

    fn for_nfds(nfds: usize) -> FdSet {
        let words = nfds.div_ceil(32).max(Self::MIN_WORDS);
        FdSet {
            words: vec![0; words],
        }
    }
    fn bit_position(fd: RawFd) -> Option<(usize, u32)> {
        let fd = u32::try_from(fd).ok()?;
        let index = usize::try_from(fd.checked_shr(5)?).ok()?;
        let mask = 1u32.checked_shl(fd & 31)?;
        Some((index, mask))
    }
    fn set(&mut self, fd: RawFd) {
        if let Some((index, mask)) = Self::bit_position(fd)
            && let Some(word) = self.words.get_mut(index)
        {
            *word |= mask;
        }
    }
    fn contains(&self, fd: RawFd) -> bool {
        Self::bit_position(fd)
            .and_then(|(index, mask)| self.words.get(index).map(|&word| (word & mask) != 0))
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    fn as_mut_ptr(&mut self) -> *mut libc::fd_set {
        self.words.as_mut_ptr().cast()
    }
}
#[cfg(target_os = "macos")]
const _: () = {
    assert!(align_of::<libc::fd_set>() == align_of::<u32>());
    assert!(size_of::<libc::fd_set>() == 128);
};
/// Highest non-negative descriptor in `room` and `bytes` plus one, or `0` if none; `None` if `max_fd + 1` overflows.
#[cfg(any(test, target_os = "macos"))]
fn nfds_of(room: &[RawFd], bytes: &[RawFd]) -> Option<libc::c_int> {
    let highest = room
        .iter()
        .chain(bytes.iter())
        .copied()
        .filter(|&fd| fd >= 0)
        .max();
    match highest {
        Some(fd) => fd.checked_add(1),
        None => Some(0),
    }
}
#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Darwin's `_DARWIN_UNLIMITED_SELECT` entry point (`__DARWIN_EXTSN_C(select)` in `<sys/_select.h>`), which lifts
    /// the 1,024-descriptor `FD_SETSIZE` cap when callers pass heap-allocated bitsets sized for `nfds`.
    #[link_name = "select$DARWIN_EXTSN"]
    fn darwin_select(
        nfds: libc::c_int,
        readfds: *mut libc::fd_set,
        writefds: *mut libc::fd_set,
        errorfds: *mut libc::fd_set,
        timeout: *mut libc::timeval,
    ) -> libc::c_int;
}
/// Whether a readiness check should sleep until a descriptor is ready or return immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Patience {
    /// Sleep until at least one descriptor is ready.
    Wait,
    /// Report which descriptors are ready right now without sleeping.
    Now,
}
/// Until one of these has room, or one of those has something to read. Or its other end has gone. Says of each whether
/// it's so, in this order.
///
/// On macOS, `poll(2)` (and `kqueue(2)`) never report EOF when the last writer of a named pipe closes, whereas
/// `select(2)` reports it immediately, both before and while waiting (#5112). So macOS waits with
/// `select$DARWIN_EXTSN` and heap-allocated bitsets so more than 1,024 open descriptors don't fail with `EINVAL`.
pub(crate) fn until_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
) -> Vec<bool> {
    wait_ready(room, bytes, Patience::Wait)
}
/// Like [`until_ready`], without sleeping if none of the descriptors are ready yet.
pub(crate) fn try_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
) -> Vec<bool> {
    wait_ready(room, bytes, Patience::Now)
}
fn wait_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
    patience: Patience,
) -> Vec<bool> {
    #[cfg(target_os = "macos")]
    if !wrong!(MacUsesPoll) {
        select_ready(room, bytes, patience)
    } else {
        poll_ready(room, bytes, patience)
    }
    #[cfg(not(target_os = "macos"))]
    poll_ready(room, bytes, patience)
}
fn poll_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
    patience: Patience,
) -> Vec<bool> {
    let on = |events| {
        move |fd| libc::pollfd {
            fd,
            events,
            revents: 0,
        }
    };
    let bytes = bytes.into_iter().map(on(libc::POLLIN));
    let room = room.into_iter().map(on(libc::POLLOUT));
    let mut all: Vec<_> = room.chain(bytes).collect();
    // There are never so many.
    let len = libc::nfds_t::try_from(all.len()).unwrap_or(0);
    let timeout = match patience {
        Patience::Wait => -1,
        Patience::Now => 0,
    };
    // SAFETY: there are as many of them, and it changes nothing else.
    let failed = unsafe { libc::poll(all.as_mut_ptr(), len, timeout) } < 0;
    // Then nobody knows, and the caller has to try each.
    let is_ready = |one: &libc::pollfd| failed || one.revents != 0;
    all.iter().map(is_ready).collect()
}
#[cfg(target_os = "macos")]
fn select_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
    patience: Patience,
) -> Vec<bool> {
    let room: Vec<RawFd> = room.into_iter().collect();
    let bytes: Vec<RawFd> = bytes.into_iter().collect();
    let total = room.len().saturating_add(bytes.len());
    let Some(nfds) = nfds_of(&room, &bytes) else {
        return vec![true; total];
    };
    let Ok(nfds_usize) = usize::try_from(nfds) else {
        return vec![true; total];
    };
    let mut write_set = (!room.is_empty()).then(|| {
        let mut set = FdSet::for_nfds(nfds_usize);
        for &fd in &room {
            set.set(fd);
        }
        set
    });
    let mut read_set = (!bytes.is_empty()).then(|| {
        let mut set = FdSet::for_nfds(nfds_usize);
        for &fd in &bytes {
            set.set(fd);
        }
        set
    });
    let read_ptr = read_set.as_mut().map_or(ptr::null_mut(), FdSet::as_mut_ptr);
    let write_ptr = write_set
        .as_mut()
        .map_or(ptr::null_mut(), FdSet::as_mut_ptr);
    let mut zero = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let timeout_ptr = match patience {
        Patience::Wait => ptr::null_mut(),
        Patience::Now => &raw mut zero,
    };
    let rc = if wrong!(MacSelectStopsAt1024) {
        // SAFETY: `read_ptr` and `write_ptr` are either null or heap-allocated bitsets of at least
        // `size_of::<libc::fd_set>()` bytes covering `0..nfds`; `errorfds` is null and `timeout_ptr` is null or `&mut zero`.
        unsafe { libc::select(nfds, read_ptr, write_ptr, ptr::null_mut(), timeout_ptr) }
    } else {
        // SAFETY: `read_ptr` and `write_ptr` are either null or heap-allocated bitsets sized for `nfds`
        // (and at least `size_of::<libc::fd_set>()` bytes); `errorfds` is null and `timeout_ptr` is null or `&mut zero`.
        unsafe { darwin_select(nfds, read_ptr, write_ptr, ptr::null_mut(), timeout_ptr) }
    };
    let failed = rc < 0;
    let mut ready = Vec::with_capacity(total);
    for &fd in &room {
        ready.push(failed || write_set.as_ref().is_some_and(|set| set.contains(fd)));
    }
    for &fd in &bytes {
        ready.push(failed || read_set.as_ref().is_some_and(|set| set.contains(fd)));
    }
    ready
}
/// Whether `fd` is currently ready for reading or hangup without waiting.
#[cfg(test)]
pub(crate) fn is_readable_now(fd: RawFd) -> bool {
    #[cfg(target_os = "macos")]
    if !wrong!(MacUsesPoll) {
        let nfds = fd.checked_add(1).expect("descriptor number");
        let mut read_set = FdSet::for_nfds(usize::try_from(nfds).expect("non-negative descriptor"));
        read_set.set(fd);
        let mut zero = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        // SAFETY: `read_set` is heap-allocated and sized for `nfds`; `zero` is a valid zero timeout.
        let rc = unsafe {
            darwin_select(
                nfds,
                read_set.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut zero,
            )
        };
        assert!(rc >= 0, "select: {}", io::Error::last_os_error());
        return read_set.contains(fd);
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` points to one valid `pollfd` for an open descriptor.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    assert!(rc >= 0, "poll: {}", io::Error::last_os_error());
    pfd.revents != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::fake::Kernel;
    const CLOSED: Option<HostError> = Some(HostError::Closed);
    /// More than any pipe holds.
    const MUCH: usize = 1 << 20;

    struct Pipes {
        kernel: Kernel,
        reactor: Arc<Reactor>,
        thread: JoinHandle<()>,
    }
    fn pipes() -> Pipes {
        pipes_with(threads::no_alarm())
    }
    fn pipes_with(alarm: Alarm) -> Pipes {
        let kernel = Kernel::new();
        let (reactor, thread) = Reactor::start(&alarm).unwrap();
        Pipes {
            kernel,
            reactor,
            thread,
        }
    }
    fn pipe() -> (Arc<Near>, PipeReader) {
        let (near, reader) = Near::new().unwrap();
        (Arc::new(near), reader)
    }
    impl Pipes {
        fn send(&self, to: &Arc<Near>, slot: u32, bytes: &[u8]) {
            (self.reactor).send(to.clone(), self.kernel.sends(slot, bytes));
        }
        /// Says how much was in there.
        fn fill(&self, to: &Arc<Near>) -> usize {
            self.send(to, 0, &[b'x'; MUCH]);
            let (0, count, None) = self.kernel.hears() else {
                panic!("a new pipe takes something")
            };
            count as usize
        }
    }

    /// Only the one that is full waits. Each answer comes after those before it.
    #[test]
    fn a_full_pipe_stops_nobody_else() {
        let pipes = pipes();
        let ((full, mut reader), (free, mut other)) = (pipe(), pipe());
        let there = pipes.fill(&full);
        assert!(there < MUCH, "a pipe that holds {there} bytes");
        assert!(!full.known.has_lost(), "the kernel sends the rest again");
        // In this order.
        pipes.send(&full, 1, b"one ");
        pipes.send(&full, 2, b"two");
        pipes.send(&free, 3, b"three");
        assert_eq!(pipes.kernel.hears(), (3, 5, None), "it waits for another");

        let mut all = vec![0; there + 7];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all[there..], *b"one two");
        assert_eq!(pipes.kernel.hears(), (1, 4, None));
        assert_eq!(pipes.kernel.hears(), (2, 3, None));
        pipes.reactor.close(full, pipes.kernel.reply_to(4));
        assert_eq!(pipes.kernel.hears(), (4, 0, None));
        assert_eq!(reader.read_to_end(&mut all).unwrap(), 0);

        // Nobody asks for anything any more, and one pipe is still open.
        drop((free, pipes.reactor));
        pipes.thread.join().unwrap();
        other.read_to_end(&mut all).unwrap();
        assert_eq!(all[there + 7..], *b"three");
    }
    /// A program that wants bytes waits for whoever writes them, and nobody else waits with it. The end comes as often as the kernel
    /// asks for it.
    #[test]
    fn an_empty_pipe_stops_nobody_else() {
        let pipes = pipes();
        let ((empty, mut writer), (free, mut other)) = (Feed::new().unwrap(), Feed::new().unwrap());
        let (empty, free) = (Arc::new(empty), Arc::new(free));
        let [its, more] = [1, 2].map(|slot| pipes.kernel.stream(slot, 16));
        let recv = |from: &Arc<Feed>, room| pipes.reactor.recv(from.clone(), room);
        recv(&empty, its.room(0, 16));
        for word in [&b"one"[..], b"two"] {
            other.write_all(word).unwrap();
            recv(&free, more.room(0, 16));
            assert_eq!(pipes.kernel.hears(), (2, 3, None), "it waits for another");
            assert_eq!(more.holds(0, 3), word);
        }
        let (out, reader) = pipe();
        pipes.send(&out, 3, b"x");
        assert_eq!(pipes.kernel.hears(), (3, 1, None), "it waits for another");
        drop(reader);

        writer.write_all(b"late").unwrap();
        assert_eq!(pipes.kernel.hears(), (1, 4, None));
        assert_eq!(its.holds(0, 4), b"late");
        writer.write_all(b"the last ones").unwrap();
        drop(writer);
        recv(&empty, its.room(4, 16));
        assert_eq!(pipes.kernel.hears(), (1, 13, None), "round the ring's end");
        assert_eq!(its.holds(4, 13), b"the last ones");
        for _ in 0..2 {
            recv(&empty, its.room(17, 16));
            assert_eq!(pipes.kernel.hears(), (1, 0, None), "the end");
        }
    }
    /// The program has gone, and nobody has written yet. The `Recv` has its answer before the `Close` does, and by then whoever
    /// writes finds that nobody reads.
    #[test]
    fn a_hang_up_cuts_a_recv() {
        for waits in [true, false] {
            let pipes = pipes();
            let (feed, mut writer) = Feed::new().unwrap();
            let feed = Arc::new(feed);
            let stream = pipes.kernel.stream(1, 16);
            if waits {
                pipes.reactor.recv(feed.clone(), stream.room(0, 16));
            } else {
                writer.write_all(b"nobody reads this").unwrap();
            }
            pipes.reactor.hang_up(feed, pipes.kernel.reply_to(2));
            if waits {
                assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
            }
            assert_eq!(pipes.kernel.hears(), (2, 0, None));
            let why = writer.write_all(b"x").expect_err("somebody still has it");
            assert_eq!(why.kind(), ErrorKind::BrokenPipe);
        }
    }
    /// Each try copies all that waits, so there is none before somebody reads: not when another program writes, however
    /// often, and not when more comes for the same pipe.
    #[test]
    fn a_full_pipe_is_tried_once() {
        let pipes = pipes();
        let ((full, mut reader), (free, _other)) = (pipe(), pipe());
        let there = pipes.fill(&full);
        let [first, second] = [(1, &b"one "[..]), (2, b"two")].map(|(slot, bytes)| {
            let batch = pipes.kernel.sends(slot, bytes);
            let copies = batch.copies.clone();
            pipes.reactor.send(full.clone(), batch);
            copies
        });
        for _ in 0..1000 {
            pipes.send(&free, 3, b"x");
            assert_eq!(pipes.kernel.hears(), (3, 1, None));
        }
        let copies = [&first, &second].map(|copies| copies.load(Relaxed));
        assert_eq!(copies, [1, 0], "copies, and nobody has read");

        reader.read_exact(&mut vec![0; there]).unwrap();
        assert_eq!(pipes.kernel.hears(), (1, 4, None));
        assert_eq!(pipes.kernel.hears(), (2, 3, None));
        let mut all = [0; 7];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all, *b"one two");
        let copies = [&first, &second].map(|copies| copies.load(Relaxed));
        assert_eq!(copies, [2, 1], "copies, and somebody has read once");
    }
    /// One try says it for all of them. A close behind them still works.
    #[test]
    fn once_let_go_one_try_is_enough() {
        let pipes = pipes();
        let ((full, _reader), (free, _other)) = (pipe(), pipe());
        pipes.fill(&full);
        let copies = [1, 2, 3].map(|slot| {
            let batch = pipes.kernel.sends(slot, b"it waits");
            let copies = batch.copies.clone();
            pipes.reactor.send(full.clone(), batch);
            copies
        });
        // The thread has tried the first before it answers this.
        pipes.send(&free, 4, b"free");
        assert_eq!(pipes.kernel.hears(), (4, 4, None));
        pipes.reactor.let_go(&full.known);
        for slot in 1..=3 {
            assert_eq!(pipes.kernel.hears(), (slot, 0, CLOSED));
        }
        let copies = copies.map(|copies| copies.load(Relaxed));
        assert_eq!(copies, [2, 0, 0], "copies for a pipe that is full");
        pipes.reactor.close(full, pipes.kernel.reply_to(5));
        assert_eq!(pipes.kernel.hears(), (5, 0, None));
    }
    /// A pipe was full, somebody reads, and the end comes before the thread has heard of that.
    #[test]
    fn the_end_tries_once_more() {
        let kernel = Kernel::new();
        let (near, mut reader) = pipe();
        let (asks, asked) = mpsc::channel();
        let (_wake, woken) = Wake::new().unwrap();
        let errand = Errand {
            what: Some(What::Send(kernel.sends(1, b"it fits"))),
            known: near.known.clone(),
        };
        let line = Line {
            to: near,
            errands: [errand].into(),
            is_full: true,
        };
        let mut desk = Desk {
            asked,
            woken,
            lines: vec![line],
            thirsty: Vec::new(),
            alarm: threads::no_alarm(),
        };
        asks.send(Ask::End).unwrap();
        desk.run();
        drop(desk);
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"it fits", "there was room, and it's lost");
        assert_eq!(kernel.hears(), (1, 7, None));
    }
    /// A program that writes on while the host is at what it wrote before.
    struct Meanwhile<F>(Vec<u8>, F);
    impl<F: FnMut()> Write for Meanwhile<F> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend(bytes);
            (self.1)();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    /// It writes its second line while the host is at the first, and the third while it's at the second. No line waits
    /// for the next one, and one answer is enough for all of them.
    #[test]
    fn what_comes_meanwhile_needs_no_request() {
        let kernel = Kernel::new();
        let mut stream = kernel.stream(1, 64);
        stream.write(b"one ");
        let mut batch = stream.send(0);
        let mut lines = [&b"two "[..], b"three"].into_iter();
        let mut to = Meanwhile(vec![], || {
            lines.next().into_iter().for_each(|l| stream.write(l))
        });
        let became = write_all(&mut to, &mut batch, &mut vec![]);
        assert!(matches!(became, Became::Answer(None)));
        assert_eq!(to.0, b"one two three", "it doesn't look again");
        assert_eq!(kernel.hears_within(Duration::ZERO), None, "it's too early");
        batch.answer(None);
        assert_eq!(kernel.hears(), (1, 13, None));
    }
    /// It never stops, and whoever waits for room in the same stream gets it only with an answer. So do the other pipes
    /// get their turn.
    #[test]
    fn a_batch_ends_after_half_a_ring() {
        let kernel = Kernel::new();
        let mut stream = kernel.stream(1, 16);
        stream.write(b"abc");
        let mut batch = stream.send(0);
        let mut times = 0;
        let mut to = Meanwhile(vec![], || {
            times += 1;
            assert!(times < 100, "nobody else ever gets a turn");
            stream.write(b"abc")
        });
        write_all(&mut to, &mut batch, &mut vec![]);
        batch.answer(None);
        assert_eq!(kernel.hears(), (1, 9, None));
        assert_eq!(to.0, b"abcabcabc");
    }
    /// It writes one byte at a time, each while the host is at the one before. Half a ring of those would be 32,768
    /// writes, and no other pipe gets its turn before that.
    #[test]
    fn a_batch_ends_after_so_many_looks() {
        const LOOKS: usize = 1024;
        let kernel = Kernel::new();
        let mut stream = kernel.stream(1, 64 << 10);
        stream.write(b"x");
        let mut batch = stream.send(0);
        let mut to = Meanwhile(vec![], || stream.write(b"x"));
        write_all(&mut to, &mut batch, &mut vec![]);
        batch.answer(None);
        let writes = to.0.len();
        assert_eq!(writes, LOOKS, "so many writes, and nobody else had a turn");
        assert_eq!(kernel.hears(), (1, LOOKS as u64, None));
    }
    /// The bytes lie around the end of their ring, and there is room for the first of the two pieces, to the byte. The
    /// kernel hears of that one, though nobody reads. Only the other one waits.
    #[test]
    fn what_has_gone_waits_for_no_reader() {
        let pipes = pipes();
        let (near, mut reader) = pipe();
        // Linux gives room back by the page, and a pipe has 16 of them.
        let mut all = vec![0; pipes.fill(&near)];
        let room = all.len() / 16;
        reader.read_exact(&mut all[..room]).unwrap();
        let mut stream = pipes.kernel.stream(1, MUCH);
        let first = (MUCH - room) as u64;
        stream.claim(first);
        stream.write(&vec![b'1'; room]);
        stream.write(b"the rest");
        (pipes.reactor).send(near.clone(), stream.send(first));
        assert_eq!(pipes.kernel.hears(), (1, room as u64, None));
        (pipes.reactor).send(near, stream.send(MUCH as u64));
        let early = pipes.kernel.hears_within(Duration::from_millis(50));
        assert_eq!(early, None, "there is no room");
        reader.read_exact(&mut all).unwrap();
        assert!(all.ends_with(&vec![b'1'; room]));
        assert_eq!(pipes.kernel.hears(), (1, 8, None));
        reader.read_exact(&mut all[..8]).unwrap();
        assert_eq!(all[..8], *b"the rest");
    }
    /// The first look was good, and the next one finds more than the ring can hold. That's no kernel to go on with.
    #[test]
    fn nonsense_at_a_later_look_ends_the_machine() {
        let (tell, hears) = mpsc::channel();
        let pipes = pipes_with(Arc::new(move |why| tell.send(why).unwrap()));
        let (near, mut reader) = pipe();
        dont_block(&reader).unwrap();
        let mut stream = pipes.kernel.stream(1, 64);
        stream.write(b"good");
        let batch = stream.send(0);
        stream.claim(4 + 65);
        (pipes.reactor).send(near.clone(), batch);
        assert_eq!(
            pipes.kernel.hears(),
            (1, 0, Some(HostError::Unanswered)),
            "it goes on with such a kernel"
        );
        assert_eq!(
            hears.try_recv().unwrap(),
            "the kernel has less than nothing in a ring of 64 bytes, or more than fits"
        );
        assert!(near.known.has_lost(), "nobody says that it is lost");
        let mut all = [0; 9];
        assert_eq!(reader.read(&mut all).unwrap(), 4);
        // Nobody else hears anything of it.
        let (other, _reader) = pipe();
        pipes.send(&other, 2, b"good");
        assert_eq!(pipes.kernel.hears(), (2, 4, None));
    }
    /// Something else has just woken the thread. In each round this comes a little later: before it looks, while it
    /// does, and once it sleeps again.
    #[test]
    fn nothing_is_left_lying() {
        let pipes = pipes();
        let (near, mut reader) = pipe();
        for round in 0..20_000 {
            pipes.reactor.let_go(&Known::default());
            let start = Instant::now();
            while start.elapsed() < Duration::from_nanos(100) * (round % 400) {
                std::hint::spin_loop();
            }
            pipes.send(&near, 1, b"x");
            assert_eq!(pipes.kernel.hears(), (1, 1, None));
            reader.read_exact(&mut [0]).unwrap();
        }
    }
    /// The kernel lets go of a stream with something in it still on its way.
    #[test]
    fn a_close_waits_for_no_reader() {
        let pipes = pipes();
        let (full, mut reader) = pipe();
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        pipes.reactor.close(full, pipes.kernel.reply_to(2));
        assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(pipes.kernel.hears(), (2, 0, None));
        let mut all = Vec::new();
        assert_eq!(reader.read_to_end(&mut all).unwrap(), there);
    }
    #[test]
    fn a_reader_that_goes_is_no_reader() {
        let pipes = pipes();
        let ((full, reader), (quiet, other)) = (pipe(), pipe());
        pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        drop(reader);
        assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
        drop(other);
        pipes.send(&quiet, 2, b"it doesn't");
        assert_eq!(pipes.kernel.hears(), (2, 0, CLOSED));
    }
    /// It isn't the reader's fault, and what came is missing something all the same.
    #[test]
    fn a_write_that_fails_is_a_loss() {
        let pipes = pipes();
        let only_to_read = std::fs::File::open("/dev/null").unwrap();
        let file = PipeWriter::from(std::os::fd::OwnedFd::from(only_to_read));
        let known = Arc::<Known>::default();
        let near = Near {
            file,
            known: known.clone(),
        };
        pipes.send(&Arc::new(near), 1, b"it fails");
        assert_eq!(pipes.kernel.hears(), (1, 0, Some(HostError::Failed)));
        assert!(known.has_lost(), "nobody says that it is lost");
    }
    /// What fits still goes, before and after that. For the others, nothing changes.
    #[test]
    fn once_let_go_nobody_waits_for_a_reader() {
        let pipes = pipes();
        let ((full, mut reader), (free, mut other)) = (pipe(), pipe());
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        // The thread has tried the one before it answers this. So now only a wake can tell it to try again.
        pipes.send(&free, 4, b"free ");
        assert_eq!(pipes.kernel.hears(), (4, 5, None));
        pipes.reactor.let_go(&full.known);
        assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
        pipes.send(&full, 2, b"it won't");
        assert_eq!(pipes.kernel.hears(), (2, 0, CLOSED));
        pipes.send(&free, 3, b"it fits");
        assert_eq!(pipes.kernel.hears(), (3, 7, None));

        let mut all = Vec::new();
        drop((full, free));
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), there);
        other.read_to_end(&mut all).unwrap();
        assert_eq!(all[there..], *b"free it fits");
    }
    /// Somebody still reads just then, a little further in each round. Whatever the kernel hears that it went has
    /// come, and of the rest we know that it's lost.
    #[test]
    fn once_let_go_nothing_is_lost_in_silence() {
        let mut lost = 0;
        for round in 0..400 {
            let pipes = pipes();
            let (near, mut reader) = pipe();
            let there = pipes.fill(&near);
            // It goes as a whole, or not at all.
            pipes.send(&near, 1, &[b'y'; 512]);
            let reads = thread::spawn(move || {
                let mut all = Vec::new();
                reader.read_to_end(&mut all).unwrap();
                all.len()
            });
            let start = Instant::now();
            while start.elapsed() < Duration::from_nanos(500) * round {
                std::hint::spin_loop();
            }
            pipes.reactor.let_go(&near.known);
            let (1, count, error) = pipes.kernel.hears() else {
                panic!("it was sent once")
            };
            let known = near.known.clone();
            drop(near);
            assert_eq!(reads.join().unwrap(), there + count as usize);
            assert_eq!(
                (count == 0, error.is_some()),
                (known.has_lost(), known.has_lost())
            );
            lost += usize::from(known.has_lost());
        }
        println!("{lost} of 400 were lost");
    }
    /// The machine is over, and nobody reads. Every reader finds the end all the same.
    #[test]
    fn the_end_waits_for_nobody() {
        let pipes = pipes();
        let (full, mut reader) = pipe();
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        pipes.reactor.let_go(&full.known);
        drop((full, pipes.reactor));
        pipes.thread.join().unwrap();
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), there);
        assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
    }
    /// The thread panics, with something for another pipe still to write. The machine hears of that before the kernel
    /// has any answer, and whoever reads either pipe hears that something is missing. So it is for all that comes later.
    #[test]
    fn a_panic_loses_nothing_in_silence() {
        let (tell, hears) = mpsc::channel();
        let (goes, waits) = mpsc::channel::<()>();
        let waits = std::sync::Mutex::new(waits);
        let pipes = pipes_with(Arc::new(move |why| {
            tell.send(why).unwrap();
            waits.lock().unwrap().recv().unwrap();
        }));
        let ((full, mut reader), (other, _)) = (pipe(), pipe());
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        (pipes.reactor).send(other.clone(), pipes.kernel.no_bytes(2));
        let why = hears.recv_timeout(Duration::from_secs(20));
        let why = why.expect("nobody hears of the panic");
        assert!(
            why.starts_with("the thread carrick pipes panicked: "),
            "{why}"
        );
        let early = pipes.kernel.hears_within(Duration::from_millis(50));
        assert_eq!(early, None, "the kernel goes on before the machine stops");
        goes.send(()).unwrap();

        const NOBODY: Option<HostError> = Some(HostError::Unanswered);
        let mut both = [pipes.kernel.hears(), pipes.kernel.hears()];
        both.sort_by_key(|(slot, ..)| *slot);
        assert_eq!(both, [(1, 0, NOBODY), (2, 0, NOBODY)]);
        let lost = [&full, &other].map(|near| near.known.has_lost());
        assert_eq!(lost, [true; 2], "nobody says that it is lost");
        let (late, _reader) = pipe();
        pipes.send(&late, 3, b"too late");
        assert_eq!(pipes.kernel.hears(), (3, 0, NOBODY));
        assert!(late.known.has_lost(), "nobody says that it is lost");
        pipes.thread.join().unwrap();
        drop(full);
        assert_eq!(reader.read_to_end(&mut Vec::new()).unwrap(), there);
    }
    /// They may say why it broke. The thread sleeps when they come, and the end comes right behind them.
    #[test]
    fn the_last_words_still_go() {
        for round in 0..200 {
            let pipes = pipes();
            let (near, mut reader) = pipe();
            pipes.send(&near, 1, b"it broke");
            drop((near, pipes.reactor));
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            assert_eq!(all, b"it broke", "the last words of round {round} are lost");
            pipes.thread.join().unwrap();
        }
    }
    /// The last bytes come right before the word that it's over, and once the reader has taken all that was there. In
    /// each round this is a little later. We still have our end of the pipe, so it never ends.
    #[test]
    fn whatever_came_before_the_end_is_read() {
        for round in 0..2_000 {
            let (near, mut reader) = Near::new().unwrap();
            let (wake, woken) = Wake::new().unwrap();
            let pipe = reader.try_clone().unwrap();
            assert_eq!(write_some(&near.file, b"first, ").unwrap(), 7);
            let reads = thread::spawn(move || read_until(woken, [None, Some(&mut reader)]));
            // A reader that hasn't begun would find everything at once, whatever it does wrong.
            while unread(&pipe) > 0 {
                thread::yield_now();
            }
            let start = Instant::now();
            while start.elapsed() < Duration::from_nanos(200) * (round % 400) {
                std::hint::spin_loop();
            }
            assert_eq!(write_some(&near.file, b"last").unwrap(), 4);
            wake.wake();
            let [none, all] = reads.join().unwrap().unwrap();
            assert_eq!(none, b"");
            assert_eq!(
                all, b"first, last",
                "the last bytes of round {round} stay there"
            );
        }
    }
    /// So many bytes wait in this pipe.
    fn unread(pipe: &PipeReader) -> libc::c_int {
        let mut count = 0;
        // SAFETY: it writes one number, and `count` is one.
        let done = unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &raw mut count) };
        assert_eq!(done, 0, "{}", io::Error::last_os_error());
        count
    }
    #[test]
    fn a_write_that_moves_nothing_is_an_error() {
        /// Is interrupted so many times, and then takes so much.
        struct Takes(u32, usize);
        impl Write for Takes {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                match self.0.checked_sub(1) {
                    Some(left) => {
                        self.0 = left;
                        Err(ErrorKind::Interrupted.into())
                    }
                    None => Ok(self.1),
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(write_some(Takes(2, 3), b"four").unwrap(), 3);
        assert_eq!(write_some(Takes(0, 0), b"").unwrap(), 0);
        let nothing = went(write_some(Takes(0, 0), b"four"));
        assert_eq!((nothing.count, nothing.error), (0, Some(HostError::Failed)));
    }

    /// Removes a temporary named pipe on drop so failed runs leave nothing behind.
    struct TempFifo(std::path::PathBuf);
    impl TempFifo {
        fn new(tag: &str) -> TempFifo {
            use std::{
                ffi::CString,
                os::unix::ffi::OsStrExt,
                sync::atomic::{AtomicU64, Ordering},
            };
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("carrick-reactor-{tag}-{}-{n}", std::process::id()));
            drop(std::fs::remove_file(&path));
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_path` is NUL-terminated and creates a temporary FIFO for this test.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
            assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
            TempFifo(path)
        }
    }
    impl Drop for TempFifo {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.0));
        }
    }
    fn clear_nonblock(file: &std::fs::File) {
        let fd = file.as_raw_fd();
        // SAFETY: `F_GETFL` and `F_SETFL` operate on an open descriptor owned by this test.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
            assert_eq!(
                libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK),
                0,
                "F_SETFL: {}",
                io::Error::last_os_error()
            );
        }
    }
    /// Opens both ends of a named pipe: the writer is non-blocking, and the reader blocks unless `reader_nonblock`.
    fn open_fifo_pair(fifo: &TempFifo, reader_nonblock: bool) -> (std::fs::File, std::fs::File) {
        use std::{fs::File, os::unix::fs::OpenOptionsExt};
        let reader = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo.0)
            .unwrap();
        let writer = File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo.0)
            .unwrap();
        if !reader_nonblock {
            clear_nonblock(&reader);
        }
        (reader, writer)
    }
    fn fill_until_would_block(writer: &mut impl Write) {
        let buf = [b'x'; 4096];
        loop {
            match writer.write(&buf) {
                Ok(0) => panic!("write returned 0 before filling the pipe"),
                Ok(_) => {}
                Err(why) if why.kind() == ErrorKind::WouldBlock => return,
                Err(why) if why.kind() == ErrorKind::Interrupted => {}
                Err(why) => panic!("unexpected write error while filling pipe: {why}"),
            }
        }
    }
    /// Runs `until_ready` on a helper thread with an extra quiet wake descriptor so a hang times out cleanly and a
    /// syscall failure that marks every descriptor ready is caught immediately.
    struct WaitingReady {
        wake: Wake,
        heard: Receiver<Vec<bool>>,
        thread: Option<JoinHandle<()>>,
    }
    impl WaitingReady {
        fn start(room: Vec<RawFd>, mut bytes: Vec<RawFd>) -> WaitingReady {
            let (wake, woken) = Wake::new().unwrap();
            bytes.push(woken.as_raw_fd());
            let (begun, started) = mpsc::channel();
            let (tell, heard) = mpsc::channel();
            let thread = thread::spawn(move || {
                let _woken = woken;
                let _ = begun.send(());
                let ready = until_ready(room, bytes);
                let _ = tell.send(ready);
            });
            started.recv().unwrap();
            WaitingReady {
                wake,
                heard,
                thread: Some(thread),
            }
        }
        fn still_waiting(&self, limit: Duration) -> bool {
            matches!(
                self.heard.recv_timeout(limit),
                Err(mpsc::RecvTimeoutError::Timeout)
            )
        }
        fn finish_within(mut self, limit: Duration) -> Option<Vec<bool>> {
            match self.heard.recv_timeout(limit) {
                Ok(mut ready) => {
                    self.thread.take().unwrap().join().unwrap();
                    let woken_ready = ready.pop().unwrap();
                    assert!(
                        !woken_ready,
                        "until_ready failed and marked the quiet wake descriptor ready"
                    );
                    Some(ready)
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.wake.wake();
                    self.thread.take().unwrap().join().unwrap();
                    None
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("until_ready helper thread panicked")
                }
            }
        }
    }
    impl Drop for WaitingReady {
        fn drop(&mut self) {
            if let Some(thread) = self.thread.take() {
                self.wake.wake();
                drop(thread.join());
            }
        }
    }

    /// `until_ready` hears the end of a named pipe whether the last writer left before the wait or leaves while
    /// `until_ready` is waiting, with or without prior data, and for both blocking and non-blocking readers.
    #[test]
    fn until_ready_hears_a_named_pipes_end() {
        const WAIT: Duration = Duration::from_secs(3);
        for nonblock in [false, true] {
            // End before wait, nothing written.
            {
                let fifo = TempFifo::new("eof-before-empty");
                let (mut reader, writer) = open_fifo_pair(&fifo, nonblock);
                drop(writer);
                let ready =
                    WaitingReady::start(vec![], vec![reader.as_raw_fd()]).finish_within(WAIT);
                assert_eq!(
                    ready,
                    Some(vec![true]),
                    "until_ready didn't hear a named pipe's end before the wait (empty, nonblock={nonblock})"
                );
                assert_eq!(reader.read(&mut [0]).unwrap(), 0);
            }
            // End before wait, after bytes were written and read out.
            {
                let fifo = TempFifo::new("eof-before-data");
                let (mut reader, mut writer) = open_fifo_pair(&fifo, nonblock);
                writer.write_all(b"hello").unwrap();
                drop(writer);
                let mut got = [0u8; 5];
                reader.read_exact(&mut got).unwrap();
                assert_eq!(&got, b"hello");
                let ready =
                    WaitingReady::start(vec![], vec![reader.as_raw_fd()]).finish_within(WAIT);
                assert_eq!(
                    ready,
                    Some(vec![true]),
                    "until_ready didn't hear a named pipe's end before the wait (after data, nonblock={nonblock})"
                );
                assert_eq!(reader.read(&mut [0]).unwrap(), 0);
            }
            // End while waiting.
            {
                let fifo = TempFifo::new("eof-during");
                let (mut reader, writer) = open_fifo_pair(&fifo, nonblock);
                let waiting = WaitingReady::start(vec![], vec![reader.as_raw_fd()]);
                assert!(
                    waiting.still_waiting(Duration::from_millis(50)),
                    "until_ready returned before the named pipe's writer closed (nonblock={nonblock})"
                );
                drop(writer);
                let ready = waiting.finish_within(WAIT);
                assert_eq!(
                    ready,
                    Some(vec![true]),
                    "until_ready didn't hear a named pipe's end while waiting (nonblock={nonblock})"
                );
                assert_eq!(reader.read(&mut [0]).unwrap(), 0);
            }
        }
    }

    /// `until_ready` hears when the reader of a full named pipe leaves, both before and during the wait.
    #[test]
    fn until_ready_hears_a_named_pipe_outputs_closed_reader() {
        const WAIT: Duration = Duration::from_secs(3);
        // Reader closed before wait.
        {
            let fifo = TempFifo::new("out-before");
            let (reader, mut writer) = open_fifo_pair(&fifo, true);
            fill_until_would_block(&mut writer);
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([writer.as_raw_fd()], [woken.as_raw_fd()]),
                vec![false, true],
                "a full named pipe must not look writable while its reader is open"
            );
            drop(reader);
            let ready = WaitingReady::start(vec![writer.as_raw_fd()], vec![]).finish_within(WAIT);
            assert_eq!(
                ready,
                Some(vec![true]),
                "until_ready didn't hear a named pipe output's closed reader before the wait"
            );
            assert_eq!(
                writer.write(b"x").unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        }
        // Reader closed while waiting.
        {
            let fifo = TempFifo::new("out-during");
            let (reader, mut writer) = open_fifo_pair(&fifo, true);
            fill_until_would_block(&mut writer);
            let waiting = WaitingReady::start(vec![writer.as_raw_fd()], vec![]);
            assert!(
                waiting.still_waiting(Duration::from_millis(50)),
                "until_ready returned before the named pipe's reader closed"
            );
            drop(reader);
            let ready = waiting.finish_within(WAIT);
            assert_eq!(
                ready,
                Some(vec![true]),
                "until_ready didn't hear a named pipe output's closed reader while waiting"
            );
            assert_eq!(
                writer.write(b"x").unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        }
    }

    /// Ordinary pipes, pseudoterminals, Unix sockets, and TCP sockets report readiness and hang-up through `until_ready`.
    #[test]
    fn until_ready_works_for_pipe_terminal_and_socket() {
        use std::{
            net::{TcpListener, TcpStream},
            os::unix::net::UnixStream,
        };
        const WAIT: Duration = Duration::from_secs(3);

        // Ordinary pipe: data, writer close while waiting, full write, space freed, reader close while waiting.
        {
            let (mut reader, mut writer) = new_pipe().unwrap();
            dont_block(&writer).unwrap();
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([], [reader.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true]
            );
            writer.write_all(b"p").unwrap();
            assert_eq!(
                WaitingReady::start(vec![], vec![reader.as_raw_fd()]).finish_within(WAIT),
                Some(vec![true])
            );
            let mut one = [0u8; 1];
            reader.read_exact(&mut one).unwrap();
            assert_eq!(&one, b"p");
            let waiting = WaitingReady::start(vec![], vec![reader.as_raw_fd()]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(writer);
            assert_eq!(waiting.finish_within(WAIT), Some(vec![true]));
            assert_eq!(reader.read(&mut one).unwrap(), 0);

            let (mut reader, mut writer) = new_pipe().unwrap();
            dont_block(&writer).unwrap();
            fill_until_would_block(&mut writer);
            assert_eq!(
                until_ready([writer.as_raw_fd()], [woken.as_raw_fd()]),
                vec![false, true]
            );
            let mut drain = [0u8; 4096];
            reader.read_exact(&mut drain).unwrap();
            assert_eq!(
                WaitingReady::start(vec![writer.as_raw_fd()], vec![]).finish_within(WAIT),
                Some(vec![true])
            );
            fill_until_would_block(&mut writer);
            let waiting = WaitingReady::start(vec![writer.as_raw_fd()], vec![]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(reader);
            assert_eq!(waiting.finish_within(WAIT), Some(vec![true]));
        }

        // Pseudoterminal: data from master, then master hang-up while waiting.
        {
            let (mut master, mut slave, _path) = crate::stdio::tests::pty_pair();
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([], [slave.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true]
            );
            master.write_all(b"hi\n").unwrap();
            assert_eq!(
                WaitingReady::start(vec![], vec![slave.as_raw_fd()]).finish_within(WAIT),
                Some(vec![true])
            );
            let mut got = [0u8; 16];
            let n = slave.read(&mut got).unwrap();
            assert!(n > 0);
            assert_eq!(
                until_ready([], [slave.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true]
            );
            let waiting = WaitingReady::start(vec![], vec![slave.as_raw_fd()]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(master);
            assert_eq!(
                waiting.finish_within(WAIT),
                Some(vec![true]),
                "until_ready didn't hear a terminal's master close"
            );
        }

        // Unix stream socket: data, peer close while waiting, and writability.
        {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([], [a.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true]
            );
            assert_eq!(
                WaitingReady::start(vec![a.as_raw_fd()], vec![]).finish_within(WAIT),
                Some(vec![true])
            );
            b.write_all(b"u").unwrap();
            assert_eq!(
                WaitingReady::start(vec![], vec![a.as_raw_fd()]).finish_within(WAIT),
                Some(vec![true])
            );
            let mut one = [0u8; 1];
            a.read_exact(&mut one).unwrap();
            assert_eq!(&one, b"u");
            let waiting = WaitingReady::start(vec![], vec![a.as_raw_fd()]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(b);
            assert_eq!(waiting.finish_within(WAIT), Some(vec![true]));
            assert_eq!(a.read(&mut one).unwrap(), 0);
        }

        // Loopback TCP socket: data, peer close while waiting, and writability.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([], [server.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true]
            );
            assert_eq!(
                WaitingReady::start(vec![server.as_raw_fd()], vec![]).finish_within(WAIT),
                Some(vec![true])
            );
            client.write_all(b"t").unwrap();
            assert_eq!(
                WaitingReady::start(vec![], vec![server.as_raw_fd()]).finish_within(WAIT),
                Some(vec![true])
            );
            let mut one = [0u8; 1];
            server.read_exact(&mut one).unwrap();
            assert_eq!(&one, b"t");
            let waiting = WaitingReady::start(vec![], vec![server.as_raw_fd()]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(client);
            assert_eq!(waiting.finish_within(WAIT), Some(vec![true]));
            assert_eq!(server.read(&mut one).unwrap(), 0);
        }
    }

    /// Descriptors past `FD_SETSIZE` (1,024) work for both reading and writing without failing with `EINVAL`.
    #[test]
    fn until_ready_works_past_1024_descriptors() {
        use std::os::fd::{FromRawFd, OwnedFd};
        const TARGET_FD: RawFd = 1050;
        const NEED_LIMIT: libc::rlim_t = 2048;
        const WAIT: Duration = Duration::from_secs(3);

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid `rlimit` out-parameter.
        let got = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
        assert_eq!(got, 0, "getrlimit: {}", io::Error::last_os_error());
        if limit.rlim_cur < NEED_LIMIT {
            let target = NEED_LIMIT.min(limit.rlim_max);
            assert!(
                target > TARGET_FD as libc::rlim_t,
                "RLIMIT_NOFILE hard limit ({}) is too low for a descriptor past 1024",
                limit.rlim_max
            );
            limit.rlim_cur = target;
            // SAFETY: `limit` holds valid soft/hard `RLIMIT_NOFILE` bounds.
            let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
            assert_eq!(
                set,
                0,
                "setrlimit(RLIMIT_NOFILE, {target}): {}",
                io::Error::last_os_error()
            );
        }
        let dup_above = |fd: RawFd| -> OwnedFd {
            // SAFETY: `fd` is an open descriptor owned by this test.
            let high = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, TARGET_FD) };
            assert!(
                high >= TARGET_FD,
                "F_DUPFD_CLOEXEC({TARGET_FD}): {}",
                io::Error::last_os_error()
            );
            // SAFETY: `high` is a newly duplicated descriptor owned exclusively by us.
            unsafe { OwnedFd::from_raw_fd(high) }
        };

        // Read side: named pipe reader at fd >= 1050.
        {
            let fifo = TempFifo::new("high-fd-read");
            let (reader, writer) = open_fifo_pair(&fifo, false);
            let high_reader = dup_above(reader.as_raw_fd());
            drop(reader);
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([], [high_reader.as_raw_fd(), woken.as_raw_fd()]),
                vec![false, true],
                "a read descriptor past 1024 broke select"
            );
            let waiting = WaitingReady::start(vec![], vec![high_reader.as_raw_fd()]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(writer);
            assert_eq!(
                waiting.finish_within(WAIT),
                Some(vec![true]),
                "a named pipe's end past 1024 wasn't heard"
            );
        }

        // Write side: full named pipe writer at fd >= 1050 alongside a low read descriptor.
        {
            let fifo = TempFifo::new("high-fd-write");
            let (reader, mut writer) = open_fifo_pair(&fifo, true);
            fill_until_would_block(&mut writer);
            let high_writer = dup_above(writer.as_raw_fd());
            drop(writer);
            let (wake, woken) = Wake::new().unwrap();
            wake.wake();
            assert_eq!(
                until_ready([high_writer.as_raw_fd()], [woken.as_raw_fd()]),
                vec![false, true],
                "a write descriptor past 1024 broke select"
            );
            let waiting = WaitingReady::start(vec![high_writer.as_raw_fd()], vec![]);
            assert!(waiting.still_waiting(Duration::from_millis(50)));
            drop(reader);
            assert_eq!(
                waiting.finish_within(WAIT),
                Some(vec![true]),
                "a named pipe output's closed reader past 1024 wasn't heard"
            );
        }
    }

    /// `FdSet` and `nfds_of` handle word boundaries, negative descriptors, and descriptors past 1,024 cleanly.
    #[test]
    fn fd_set_handles_boundaries_and_descriptors_past_1024() {
        assert_eq!(nfds_of(&[], &[]), Some(0));
        assert_eq!(nfds_of(&[-1, -5], &[-2]), Some(0));
        assert_eq!(nfds_of(&[0], &[]), Some(1));
        assert_eq!(nfds_of(&[3, 1024], &[7]), Some(1025));
        assert_eq!(nfds_of(&[RawFd::MAX], &[]), None);

        let fds = [0, 1, 31, 32, 63, 64, 1023, 1024, 1050, 4095];
        let mut set = FdSet::for_nfds(4096);
        assert_eq!(set.words.len(), 128);
        for &fd in &fds {
            assert!(!set.contains(fd));
            set.set(fd);
            assert!(set.contains(fd));
        }
        set.set(-1);
        set.set(4096);
        assert!(!set.contains(-1));
        assert!(!set.contains(4096));
        assert!(!set.contains(2));
        assert!(!set.contains(1025));
        for &fd in &fds {
            assert!(set.contains(fd));
        }

        let small = FdSet::for_nfds(1);
        assert_eq!(small.words.len(), FdSet::MIN_WORDS);
    }
}
