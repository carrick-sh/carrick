//! The pipes that we made. One thread writes to all of them, and never waits for a single reader.
//!
//! ```text
//! a CPU's thread: put a request into `asks`, then a byte into `wake`
//! this thread:    empty `wake`, then empty `asks`, then write what fits, then `poll`
//! ```
//! In this order nothing is left lying. Whatever comes after the look at `asks` has its byte in `wake`, so
//! `poll` returns at once.
//!
//! **Nobody here waits for a pipe to end.** We never know who else has its ends: a child that this process has
//! forked has both, on a Mac so may any process that was started while we made it, and what a program has started
//! keeps its output open. So whoever sleeps in `poll` is woken by a byte ([`Wake`]), and what one end has to know of
//! the other it learns from [`Known`].
use crate::{
    link::{GuestBuf, ReplyTo},
    threads::{self, Alarm},
};
use carrick_wire::{HostError, Reply, wrong};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write},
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
        let known = Arc::default();
        Ok((Near { file, known }, theirs))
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
    /// At every pipe again.
    Look,
    /// Nothing comes after this. What fits still goes.
    End,
}
/// Something that the kernel wants to hear of.
struct Errand {
    /// Without bytes, the kernel uses this stream no more.
    from: Option<GuestBuf>,
    /// Until it's answered.
    reply: Option<ReplyTo>,
    known: Arc<Known>,
}
impl Errand {
    fn answer(mut self, done: Reply) {
        if done.error.is_some_and(is_loss) {
            self.is_lost();
        }
        if let Some(reply) = self.reply.take() {
            reply.send(done);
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
        if self.reply.is_some() && self.from.is_some() && !wrong!(DroppedInSilence) {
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
        };
        let thread = threads::spawn("carrick pipes".into(), alarm, desk, Desk::run, drop)?;
        Ok((Arc::new(Reactor { asks, wake }), thread))
    }
    pub fn send(&self, to: Arc<Near>, from: GuestBuf, reply: ReplyTo) {
        self.put(to, Some(from), reply);
    }
    /// The answer comes after those to all that was sent before, and none of them waits for the reader any more.
    pub fn close(&self, to: Arc<Near>, reply: ReplyTo) {
        self.put(to, None, reply);
    }
    fn put(&self, to: Arc<Near>, from: Option<GuestBuf>, reply: ReplyTo) {
        let (reply, known) = (Some(reply), to.known.clone());
        self.ask(Ask::Do(to, Errand { from, reply, known }));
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
}
struct Line {
    to: Arc<Near>,
    errands: VecDeque<Errand>,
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
            (self.lines).retain_mut(|line| line.go_on(&mut bytes));
            if over {
                // Every reader finds the end now.
                return;
            }
            if wrong!(PipesNeverSleep) && !self.lines.is_empty() {
                continue;
            }
            let full = self.lines.iter().map(|line| line.to.file.as_raw_fd());
            until_ready(full, [self.woken.0.as_raw_fd()]);
        }
    }
    fn take(&mut self, to: Arc<Near>, errand: Errand) {
        let is_this = |line: &&mut Line| Arc::ptr_eq(&line.to, &to);
        if let Some(line) = self.lines.iter_mut().find(is_this) {
            line.errands.push_back(errand);
        } else {
            let errands = [errand].into();
            self.lines.push(Line { to, errands });
        }
    }
}
impl Line {
    /// As far as there is room. False once nothing is left to do.
    fn go_on(&mut self, bytes: &mut Vec<u8>) -> bool {
        // Nothing comes after a `Close`.
        let closes = self.errands.back().is_some_and(|last| last.from.is_none());
        let known = &self.to.known;
        let waits = !known.let_go.load(Relaxed) && (!closes || wrong!(CloseWaitsForAReader));
        while let Some(Errand { from, .. }) = self.errands.front() {
            let done = from.as_ref().map_or(Ok(0), |from| {
                from.copy_to(bytes)?;
                write_some(&self.to.file, bytes)
            });
            let is_full = |why: &io::Error| why.kind() == ErrorKind::WouldBlock;
            let done = if !done.as_ref().is_err_and(is_full) {
                went(done)
            } else if waits {
                return true;
            } else {
                refused(HostError::Closed)
            };
            if let Some(errand) = self.errands.pop_front() {
                errand.answer(done);
            }
        }
        false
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
/// What the kernel hears about a write.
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
/// Until one of these has room, or one of those has something to read. Or its other end has gone.
pub(crate) fn until_ready(
    room: impl IntoIterator<Item = RawFd>,
    bytes: impl IntoIterator<Item = RawFd>,
) {
    let on = |events| {
        move |fd| libc::pollfd {
            fd,
            events,
            revents: 0,
        }
    };
    let bytes = bytes.into_iter().map(on(libc::POLLIN));
    let room = room.into_iter().map(on(libc::POLLOUT));
    let mut all: Vec<_> = bytes.chain(room).collect();
    // There are never so many. The caller looks at all of them in any case.
    let len = libc::nfds_t::try_from(all.len()).unwrap_or(0);
    // SAFETY: there are as many of them, and it changes nothing else.
    unsafe { libc::poll(all.as_mut_ptr(), len, -1) };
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
            let from = self.kernel.bytes(u64::from(slot) << 20, bytes);
            (self.reactor).send(to.clone(), from, self.kernel.reply_to(slot));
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
        pipes.send(&free, 4, b"");
        assert_eq!(pipes.kernel.hears(), (4, 0, None));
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
        assert_eq!(all[there..], *b"it fits");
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
        let (none, reply) = (pipes.kernel.no_bytes(), pipes.kernel.reply_to(2));
        pipes.reactor.send(other.clone(), none, reply);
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
    /// The last bytes come right before the word that it's over. In each round this is a little later. We still have
    /// our end of the pipe, so it never ends.
    #[test]
    fn whatever_came_before_the_end_is_read() {
        for round in 0..2_000 {
            let (near, mut reader) = Near::new().unwrap();
            let (wake, woken) = Wake::new().unwrap();
            let reads = thread::spawn(move || read_until(woken, [None, Some(&mut reader)]));
            let start = Instant::now();
            while start.elapsed() < Duration::from_nanos(200) * (round % 400) {
                std::hint::spin_loop();
            }
            assert_eq!(write_some(&near.file, b"last").unwrap(), 4);
            wake.wake();
            let [none, all] = reads.join().unwrap().unwrap();
            assert_eq!(none, b"");
            assert_eq!(all, b"last", "the last bytes of round {round} stay there");
        }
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
}
