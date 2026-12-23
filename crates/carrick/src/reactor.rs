//! The pipes that we made. One thread writes to all of them, and never waits for a single reader.
//!
//! ```text
//! a CPU's thread: put a request into `asks`, then a byte into `wake`
//! this thread:    empty `wake`, then empty `asks`, then write what fits, then `poll`
//! ```
//! In this order nothing is left lying. Whatever comes after the look at `asks` has its byte in `wake`, so
//! `poll` returns at once.
use crate::{
    link::{Batch, ReplyTo},
    threads,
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

/// Our end of the pipe into which one program's output goes. When it goes, the reader finds the end.
pub(crate) struct Near(PipeWriter);
impl Near {
    /// And the end that is the embedder's.
    pub fn new() -> io::Result<(Near, PipeReader)> {
        let (theirs, file) = new_pipe()?;
        if !wrong!(FullPipeStopsEverybody) {
            dont_block(&file)?;
        }
        Ok((Near(file), theirs))
    }
}

/// How anybody asks this thread for something. When the last of these goes, it says so, and the thread ends. The end
/// of `wake` wouldn't do for that: a child that this process has forked may still have it.
pub(crate) struct Reactor {
    asks: Sender<Ask>,
    wake: PipeWriter,
    /// Nobody waits for a reader any more. What doesn't fit is lost.
    hurry: Arc<AtomicBool>,
}
enum Ask {
    Do(Arc<Near>, Errand),
    /// At every pipe again.
    Look,
    /// Nothing comes after this. What fits still goes.
    End,
}
/// Something that the kernel wants to hear of.
enum Errand {
    Send(Batch),
    /// The kernel uses this stream no more.
    Close(ReplyTo),
}
impl Errand {
    fn answer(self) {
        match self {
            Errand::Send(batch) => batch.answer(),
            Errand::Close(reply) => reply.send(went(Ok(0))),
        }
    }
}
impl Reactor {
    pub fn start() -> io::Result<(Arc<Reactor>, JoinHandle<()>)> {
        let (asks, asked) = mpsc::channel();
        let (woken, wake) = new_pipe()?;
        dont_block(&woken)?;
        let hurry = Arc::default();
        let desk = Desk {
            asked,
            woken,
            hurry: Arc::clone(&hurry),
            lines: Vec::new(),
        };
        let thread = threads::spawn("carrick pipes".into(), move || desk.run())?;
        Ok((Arc::new(Reactor { asks, wake, hurry }), thread))
    }
    pub fn send(&self, to: Arc<Near>, batch: Batch) {
        self.ask(Ask::Do(to, Errand::Send(batch)));
    }
    /// The answer comes after those to all that was sent before, and none of them waits for the reader any more.
    pub fn close(&self, to: Arc<Near>, reply: ReplyTo) {
        self.ask(Ask::Do(to, Errand::Close(reply)));
    }
    /// From now on, each pipe takes what fits, and refuses the rest.
    pub fn hurry(&self) {
        self.hurry.store(!wrong!(NobodyHurries), Relaxed);
        self.ask(Ask::Look);
    }
    fn ask(&self, what: Ask) {
        // The thread is there for as long as this is. If it weren't, the reply would come from its drop.
        drop(self.asks.send(what));
        // There is always room: the thread never waits for anybody but here.
        drop((&self.wake).write(&[0]));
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
    woken: PipeReader,
    hurry: Arc<AtomicBool>,
    /// Those with something left to do.
    lines: Vec<Line>,
}
struct Line {
    to: Arc<Near>,
    errands: VecDeque<Errand>,
}
impl Desk {
    fn run(mut self) {
        let mut bytes = Vec::new();
        loop {
            if !wrong!(LooksBeforeItEmpties) {
                self.empty();
            }
            let over = loop {
                match self.asked.try_recv() {
                    Ok(Ask::Do(to, errand)) => self.take(to, errand),
                    Ok(Ask::Look) => {}
                    Err(TryRecvError::Empty) => break false,
                    Ok(Ask::End) | Err(TryRecvError::Disconnected) => break true,
                }
            };
            if over {
                self.hurry.store(true, Relaxed);
                if wrong!(LastWordsAreLost) {
                    return;
                }
            }
            if wrong!(LooksBeforeItEmpties) {
                // Time enough for somebody to ask, even if they have to share a CPU with us.
                let start = Instant::now();
                while start.elapsed() < Duration::from_micros(50) {
                    thread::yield_now();
                }
                self.empty();
            }
            (self.lines).retain_mut(|line| line.go_on(&self.hurry, &mut bytes));
            if over {
                // Every reader finds the end now.
                return;
            }
            let full = self.lines.iter().map(|line| line.to.0.as_raw_fd());
            until_ready(full, [self.woken.as_raw_fd()]);
        }
    }
    fn empty(&mut self) {
        while matches!(self.woken.read(&mut [0; 64]), Ok(1..)) {}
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
    fn go_on(&mut self, hurry: &AtomicBool, bytes: &mut Vec<u8>) -> bool {
        // Nothing comes after a `Close`.
        let closes = matches!(self.errands.back(), Some(Errand::Close(_)));
        let hurry = hurry.load(Relaxed) || closes && !wrong!(CloseWaitsForAReader);
        while let Some(errand) = self.errands.front_mut() {
            if let Errand::Send(batch) = errand {
                while let Some(piece) = batch.next() {
                    let done = piece.copy_to(bytes);
                    let done = done.and_then(|()| write_some(&self.to.0, bytes));
                    let is_full = |why: &io::Error| why.kind() == ErrorKind::WouldBlock;
                    let done = if !done.as_ref().is_err_and(is_full) {
                        went(done)
                    } else if batch.has_some() {
                        went(Ok(0))
                    } else if hurry {
                        refused(HostError::Closed)
                    } else {
                        return true;
                    };
                    batch.took(piece.len(), done);
                }
            }
            if let Some(errand) = self.errands.pop_front() {
                errand.answer();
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
/// Both to their ends, whichever brings something. Nobody else has these.
pub(crate) fn read_all(pipes: [Option<PipeReader>; 2]) -> io::Result<[Vec<u8>; 2]> {
    let mut all = pipes.map(|pipe| (pipe, Vec::new()));
    for pipe in all.iter().filter_map(|(pipe, _)| pipe.as_ref()) {
        dont_block(pipe)?;
    }
    loop {
        for (pipe, bytes) in &mut all {
            let Some(from) = pipe else { continue };
            // What has come before an error is in there.
            match from.read_to_end(bytes) {
                Ok(_) => *pipe = None,
                Err(why) if why.kind() == ErrorKind::WouldBlock => {}
                Err(why) => return Err(why),
            }
        }
        let open = all.iter().filter_map(|(pipe, _)| pipe.as_ref());
        let open: Vec<_> = open.map(AsRawFd::as_raw_fd).collect();
        if open.is_empty() {
            return Ok(all.map(|(_, bytes)| bytes));
        }
        until_ready([], open);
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
        let kernel = Kernel::new();
        let (reactor, thread) = Reactor::start().unwrap();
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
    /// The bytes lie in two pieces, and one answer is enough for both. So it looks again before it answers.
    #[test]
    fn a_pipe_takes_all_that_waits() {
        let pipes = pipes();
        let (near, mut reader) = pipe();
        (pipes.reactor).send(near, pipes.kernel.sends_around(1, *b"abc"));
        assert_eq!(pipes.kernel.hears(), (1, 3, None));
        let mut all = [0; 3];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all, *b"abc");
    }
    /// Something else has just woken the thread. In each round this comes a little later: before it looks, while it
    /// does, and once it sleeps again.
    #[test]
    fn nothing_is_left_lying() {
        let pipes = pipes();
        let (near, mut reader) = pipe();
        for round in 0..20_000 {
            pipes.reactor.hurry();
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
    /// What fits still goes, before and after that.
    #[test]
    fn in_a_hurry_nobody_waits_for_a_reader() {
        let pipes = pipes();
        let ((full, mut reader), (free, mut other)) = (pipe(), pipe());
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        // The thread has tried the one before it answers this. So now only a wake can tell it to try again.
        pipes.send(&free, 4, b"");
        assert_eq!(pipes.kernel.hears(), (4, 0, None));
        pipes.reactor.hurry();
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
    /// The machine is over, and nobody reads. Every reader finds the end all the same.
    #[test]
    fn the_end_waits_for_nobody() {
        let pipes = pipes();
        let (full, mut reader) = pipe();
        let there = pipes.fill(&full);
        pipes.send(&full, 1, b"it waits");
        drop((full, pipes.reactor));
        pipes.thread.join().unwrap();
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), there);
        assert_eq!(pipes.kernel.hears(), (1, 0, CLOSED));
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
