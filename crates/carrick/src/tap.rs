//! This process's own standard input, lent to its programs.
//!
//! Others read it too, so we may not change it, and a read of it may wait for as long as it likes. One thread does that for all
//! programs. It sleeps in `poll`, and reads only if somebody wants bytes and there are some. What nobody wants stays where it is.
//!
//! ```text
//! in line --there is something--> the thread reads --> filled --> answered
//!       \------------------------------\--------------cut-------> answered: `Closed`
//! ```
//! The thread reads into memory of its own. So once a request is cut, a read that hangs holds nothing of the machine. It can hang
//! if somebody else was faster. What it has read for a request that was cut, the next program gets first.
use crate::{
    link::{ReplyTo, Room},
    lock,
    reactor::{Wake, Woken, refused, until_ready, went},
    stdio::are_one,
};
use carrick_wire::{HostError, wrong};
use std::{
    fs::File,
    io::{self, ErrorKind, Read},
    mem::take,
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

pub(crate) struct Tap {
    now: Mutex<Now>,
    wake: Wake,
}
/// What one program was lent: this process's input, under a descriptor of its own.
pub(crate) struct Loan {
    file: File,
    /// It is taken back, and the program gets nothing from it any more. Only for whoever has the lock of [`Tap`].
    is_over: AtomicBool,
}
impl Loan {
    pub fn of(file: File) -> Arc<Loan> {
        let is_over = AtomicBool::new(false);
        Arc::new(Loan { file, is_over })
    }
}
#[derive(Default)]
struct Now {
    /// The first one that wants something gets it. The board sees to it that a program is in here once at most.
    line: Vec<Wish>,
    /// They were read for a program that is gone.
    rest: Option<Rest>,
    /// Bytes go into this one's memory, or its answer is on its way.
    filling: Option<Filling>,
    /// The thread is in a read.
    reading: bool,
    /// From now on, nobody gets anything any more.
    over: bool,
}
struct Wish {
    of: Arc<Loan>,
    room: Room,
}
struct Rest {
    of: Arc<Loan>,
    bytes: Vec<u8>,
}
struct Filling {
    of: Arc<Loan>,
    /// The kernel has closed the input meanwhile. It hears so after the other answer.
    closed: Option<ReplyTo>,
}
impl Now {
    /// Nobody can cut it after this. The thread calls [`Tap::is_filled`] once it has its answer.
    fn takes(&mut self, of: &Arc<Loan>) -> Option<Room> {
        let place = self.line.iter().position(|one| Arc::ptr_eq(&one.of, of))?;
        let Wish { of, room } = self.line.remove(place);
        self.filling = Some(Filling { of, closed: None });
        Some(room)
    }
}

impl Tap {
    pub fn new() -> io::Result<(Arc<Tap>, Woken)> {
        let (wake, woken) = Wake::new()?;
        let now = Mutex::default();
        Ok((Arc::new(Tap { now, wake }), woken))
    }
    /// The kernel has one of these out at a time for each program.
    pub fn recv(&self, of: Arc<Loan>, room: Room) {
        let mut now = lock(&self.now);
        let is_over = of.is_over.load(Relaxed) && !wrong!(ALateRecvIsServed);
        if now.over || is_over {
            drop(now);
            return room.answer(refused(HostError::Closed));
        }
        now.line.push(Wish { of, room });
        drop(now);
        self.wake.wake()
    }
    /// The program gets nothing more. Whoever calls this answers all that still waited for something, with [`HostError::Closed`]. If the
    /// thread has read something already and is just handing it over, that still comes.
    pub fn takes_back(&self, of: &Arc<Loan>) -> Vec<Room> {
        let mut now = lock(&self.now);
        of.is_over.store(true, Relaxed);
        // The kernel may have the bytes that we are still busy with, and have asked for more.
        if now.filling.is_some() && wrong!(ACloseSeesOnlyTheFirst) {
            return Vec::new();
        }
        let its = |one: &mut Wish| Arc::ptr_eq(&one.of, of);
        let most = if wrong!(ACloseCutsOne) { 1 } else { usize::MAX };
        let cut = now.line.extract_if(.., its).take(most);
        cut.map(|one| one.room).collect()
    }
    /// The program needs its input no more. This never waits for whoever writes that.
    pub fn hang_up(&self, of: &Arc<Loan>, reply: ReplyTo) {
        for room in self.takes_back(of) {
            room.answer(refused(HostError::Closed))
        }
        let mut now = lock(&self.now);
        if let Some(filling) = &mut now.filling
            && Arc::ptr_eq(&filling.of, of)
            && !wrong!(TheCloseOvertakesTheBytes)
        {
            return filling.closed = Some(reply);
        }
        drop(now);
        reply.send(went(Ok(0)))
    }
    /// The thread's life, until [`end`](Tap::end).
    pub fn run(&self, woken: &mut Woken) {
        let mut bytes = Vec::new();
        loop {
            woken.empty();
            let wants: Vec<_> = {
                let now = lock(&self.now);
                if now.over {
                    return;
                }
                let line = now.line.iter();
                line.map(|one| (one.of.clone(), one.room.len())).collect()
            };
            if wants.iter().any(|(of, _)| self.gives_the_rest(of)) {
                continue;
            }
            let files = wants.iter().map(|(of, _)| of.file.as_raw_fd());
            let ready = until_ready([], files.chain([woken.as_raw_fd()]));
            let ready = wants.into_iter().zip(ready).find(|(_, is_ready)| *is_ready);
            if let Some(((of, most), _)) = ready {
                self.read(&of, most, &mut bytes)
            }
        }
    }
    /// If some of the same input was read for somebody who is gone.
    fn gives_the_rest(&self, of: &Arc<Loan>) -> bool {
        let mut now = lock(&self.now);
        let same = |rest: &mut Rest| are_one(&rest.of.file, &of.file).unwrap_or(false);
        let Some(mut rest) = now.rest.take_if(same) else {
            return false;
        };
        let Some(room) = now.takes(of) else {
            now.rest = Some(rest);
            return false;
        };
        drop(now);
        let count = room.fill(&rest.bytes);
        rest.bytes.drain(..count);
        let left = Some(rest).filter(|rest| !rest.bytes.is_empty() && !wrong!(TheRestIsLost));
        self.is_filled(left);
        true
    }
    /// One read for this one, of `most` bytes. It may take for ever.
    fn read(&self, of: &Arc<Loan>, most: usize, bytes: &mut Vec<u8>) {
        let kept = {
            let mut now = lock(&self.now);
            // If it has been cut since we looked, nobody wants these bytes.
            let is_there = now.line.iter().any(|one| Arc::ptr_eq(&one.of, of));
            if !is_there && !wrong!(TakesWhatNobodyWants) {
                return;
            }
            now.reading = true;
            wrong!(AHangingReadHoldsTheMachine)
                .then(|| now.takes(of))
                .flatten()
        };
        bytes.resize(most, 0);
        let done = loop {
            match (&of.file).read(bytes) {
                Err(why) if why.kind() == ErrorKind::Interrupted => {}
                done => break done,
            }
        };
        let some = done.as_ref().map_or(0, |&count| count);
        let some = bytes.get(..some).unwrap_or_default();
        let room = {
            let mut now = lock(&self.now);
            now.reading = false;
            // Somebody was faster, and whoever shares it has seen to it that this doesn't hang.
            if (done.as_ref()).is_err_and(|why| why.kind() == ErrorKind::WouldBlock) {
                return;
            }
            let room = kept.or_else(|| now.takes(of));
            if room.is_none() && !some.is_empty() && !wrong!(AKillTakesTheInput) {
                let (of, bytes) = (of.clone(), some.to_vec());
                now.rest = Some(Rest { of, bytes })
            }
            room
        };
        let Some(room) = room else {
            return;
        };
        match done {
            Ok(_) => _ = room.fill(some),
            why => room.answer(went(why)),
        }
        self.is_filled(None)
    }
    fn is_filled(&self, rest: Option<Rest>) {
        let closed = {
            let mut now = lock(&self.now);
            now.rest = rest.or(now.rest.take());
            now.filling.take().and_then(|filling| filling.closed)
        };
        if let Some(reply) = closed {
            reply.send(went(Ok(0)))
        }
    }
    /// Nobody gets anything any more, and the thread ends. False if it's in a read, and then nobody waits for it.
    pub fn end(&self) -> bool {
        let (line, hangs) = {
            let mut now = lock(&self.now);
            now.over = true;
            let hangs = now.reading && !wrong!(AHangingReadInSilence);
            (take(&mut now.line), hangs)
        };
        for one in line {
            one.room.answer(refused(HostError::Closed))
        }
        self.wake.wake();
        !hangs
    }
    /// The last that the thread does. If it has panicked, somebody may still wait for it.
    pub fn leave(&self) {
        lock(&self.now).reading = false;
        self.end();
        self.is_filled(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::fake::Kernel, reactor::dont_block};
    use std::{
        io::{PipeWriter, Write, pipe},
        os::fd::OwnedFd,
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    const CLOSED: Option<HostError> = Some(HostError::Closed);

    fn lent() -> (Arc<Loan>, PipeWriter) {
        let (reader, writer) = pipe().unwrap();
        (Loan::of(File::from(OwnedFd::from(reader))), writer)
    }
    /// As another program has it.
    fn again(one: &Loan) -> Arc<Loan> {
        Loan::of(one.file.try_clone().unwrap())
    }
    /// What is there now, and nobody has read. Nobody blocks at this pipe any more.
    fn left_in(one: &Loan) -> Vec<u8> {
        dont_block(&one.file).unwrap();
        let (mut file, mut left) = (&one.file, Vec::new());
        let why = file.read_to_end(&mut left).expect_err("it isn't closed");
        assert_eq!(why.kind(), ErrorKind::WouldBlock);
        left
    }
    struct Lending {
        kernel: Kernel,
        tap: Arc<Tap>,
        thread: Option<JoinHandle<()>>,
    }
    impl Lending {
        fn new() -> Lending {
            let (tap, mut woken) = Tap::new().unwrap();
            let its = tap.clone();
            let thread = thread::spawn(move || its.run(&mut woken));
            Lending {
                thread: Some(thread),
                ..Lending::without_a_thread(tap)
            }
        }
        fn without_a_thread(tap: Arc<Tap>) -> Lending {
            let (kernel, thread) = (Kernel::new(), None);
            Lending {
                kernel,
                tap,
                thread,
            }
        }
        /// A program with a ring of 16 bytes wants some.
        fn recv(&self, slot: u32, of: &Arc<Loan>) {
            let room = self.kernel.stream(slot, 16).room(0, 16);
            self.tap.recv(of.clone(), room)
        }
        fn hang_up(&self, slot: u32, of: &Arc<Loan>) {
            self.tap.hang_up(of, self.kernel.reply_to(slot))
        }
        fn has(&self, slot: u32, bytes: &[u8]) {
            let heard = self.kernel.hears();
            assert_eq!(heard, (slot, bytes.len() as u64, None));
            let there = self.kernel.stream(slot, 16).holds(0, bytes.len());
            assert_eq!(there, bytes);
        }
        /// The thread has looked at all that was there before this, because it answers this after that.
        fn has_looked(&self) {
            let (other, mut its) = lent();
            self.recv(7, &other);
            its.write_all(b"x").unwrap();
            self.has(7, b"x")
        }
        fn ends(mut self) {
            assert!(self.tap.end(), "it hangs in a read");
            let thread = self.thread.take().unwrap();
            thread.join().unwrap()
        }
    }

    /// Two programs read from one place and a third from another. Each gets what is there for it, as soon as there is some, and
    /// whoever asked first is first.
    #[test]
    fn whoever_is_first_gets_it() {
        let lending = Lending::new();
        let ((one, mut writer), (other, mut its)) = (lent(), lent());
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.recv(3, &other);
        its.write_all(b"its").unwrap();
        lending.has(3, b"its");
        writer.write_all(b"first").unwrap();
        lending.has(1, b"first");
        writer.write_all(b"second").unwrap();
        lending.has(2, b"second");
        writer.write_all(b"nobody wants").unwrap();
        lending.hang_up(4, &one);
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        let early = lending.kernel.hears_within(Duration::from_millis(50));
        assert_eq!(early, None);
        assert_eq!(left_in(&same), b"nobody wants", "it's left alone");
        drop(writer);
        lending.recv(2, &same);
        lending.has(2, b"");
        lending.ends()
    }
    /// `poll` looks at descriptors one after the other, so it can report only the second in line as ready. The first one with that
    /// input still gets the bytes.
    #[test]
    fn the_second_descriptor_serves_the_first() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lent();
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        writer.write_all(b"first").unwrap();
        tap.read(&same, 16, &mut Vec::new());
        assert_eq!(
            lending.kernel.hears(),
            (1, 5, None),
            "the second in line got it first"
        );
        assert_eq!(lending.kernel.stream(1, 16).holds(0, 5), b"first");
        writer.write_all(b"second").unwrap();
        tap.read(&same, 16, &mut Vec::new());
        lending.has(2, b"second");
    }
    /// A program has gone while it waited. Whatever comes after that isn't ours to take.
    #[test]
    fn a_wait_can_be_cut() {
        let lending = Lending::new();
        let (file, mut writer) = lent();
        lending.recv(1, &file);
        // Time enough for the thread to sleep. The answer is the same if it doesn't yet.
        assert_eq!(lending.kernel.hears_within(Duration::from_millis(50)), None);
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (2, 0, None));
        writer.write_all(b"for somebody else").unwrap();
        lending.has_looked();
        assert_eq!(left_in(&file), b"for somebody else", "it's left alone");
        lending.ends()
    }
    /// A thread that is in a read, and nothing comes.
    fn hangs(tap: &Arc<Tap>, file: &Arc<Loan>) -> JoinHandle<()> {
        let (its, of) = (tap.clone(), file.clone());
        let hangs = thread::spawn(move || its.read(&of, 16, &mut Vec::new()));
        let since = Instant::now();
        while !lock(&tap.now).reading {
            assert!(since.elapsed() < Duration::from_secs(20), "it never reads");
            thread::yield_now()
        }
        hangs
    }
    /// The machine is over, and nobody waits for the thread. Whoever has stopped the machine hears of it.
    #[test]
    fn a_read_that_hangs_is_no_secret() {
        let (tap, _) = Tap::new().unwrap();
        let (file, mut writer) = lent();
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let hangs = hangs(&tap, &file);
        assert!(!tap.end(), "nobody hears that it hangs");
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        writer.write_all(b"late").unwrap();
        hangs.join().unwrap();
        assert!(tap.end(), "it doesn't hang any more")
    }
    /// `poll` has seen something, somebody else has taken it, and the read hangs. The kernel hears of the end all the same, and
    /// nobody keeps its memory. What comes at last is for the next program that reads the same.
    #[test]
    fn a_read_that_hangs_can_be_cut() {
        let (tap, _) = Tap::new().unwrap();
        let (file, mut writer) = lent();
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let hangs = hangs(&tap, &file);
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (2, 0, None));
        let ram = lending.kernel.ram();
        drop(lending);
        assert!(ram.upgrade().is_none(), "guest memory is still there");

        writer.write_all(b"more than one read").unwrap();
        hangs.join().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((other, _), same) = (lent(), again(&file));
        for (slot, of) in [(1, &other), (2, &same)] {
            lending.recv(slot, of);
            assert_eq!(tap.gives_the_rest(of), slot == 2, "whose bytes they are")
        }
        lending.has(2, b"more than one re");
        assert!(!tap.gives_the_rest(&same), "nobody has asked again");
        assert_eq!(left_in(&file), b"ad");
    }
    /// The next program has less room than there is. So it asks again.
    #[test]
    fn the_rest_comes_in_pieces() {
        let lending = Lending::new();
        let (file, mut writer) = lent();
        let bytes = b"read for a program that has gone".to_vec();
        let of = again(&file);
        lock(&lending.tap.now).rest = Some(Rest { of, bytes });
        writer.write_all(b"new").unwrap();
        for some in [&b"read for a progr"[..], b"am that has gone", b"new"] {
            lending.recv(1, &file);
            lending.has(1, some)
        }
        lending.ends()
    }
    /// The kernel closes an input while its last bytes are being copied. It hears of the bytes first.
    #[test]
    fn a_close_comes_after_the_bytes() {
        let (tap, _) = Tap::new().unwrap();
        let (file, _writer) = lent();
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let room = lock(&tap.now).takes(&file).unwrap();
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        room.fill(b"last");
        tap.is_filled(None);
        lending.has(1, b"last");
        assert_eq!(lending.kernel.hears(), (2, 0, None));
    }
    /// The program has got its bytes and asks for more, and then it's killed. All that is faster than the thread, which hasn't
    /// got back yet from handing over the first ones.
    #[test]
    fn a_close_cuts_whoever_asked_again() {
        let (tap, _) = Tap::new().unwrap();
        let (file, _writer) = lent();
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let room = lock(&tap.now).takes(&file).unwrap();
        room.fill(b"some");
        lending.has(1, b"some");
        lending.recv(2, &file);
        lending.hang_up(3, &file);
        let next = lending.kernel.hears_within(Duration::ZERO);
        assert_eq!(next, Some((2, 0, CLOSED)), "nobody answers the second one");
        tap.is_filled(None);
        assert_eq!(lending.kernel.hears(), (3, 0, None));
    }
    /// The board lets only one into the line for each input. If there are two all the same, a `Close` answers both.
    #[test]
    fn a_close_cuts_all_that_wait() {
        let lending = Lending::new();
        let (file, mut writer) = lent();
        lending.recv(1, &file);
        lending.recv(2, &file);
        lending.hang_up(3, &file);
        for slot in [1, 2] {
            assert_eq!(lending.kernel.hears(), (slot, 0, CLOSED));
        }
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for somebody else").unwrap();
        lending.has_looked();
        assert_eq!(left_in(&file), b"for somebody else", "it's left alone");
        lending.ends()
    }
    /// The thread panics, or the machine is given up. Nobody waits for it any more, and the end isn't what they hear.
    #[test]
    fn whoever_waits_hears_that_it_is_over() {
        let lending = Lending::new();
        let (file, _writer) = lent();
        lending.recv(1, &file);
        let tap = lending.tap.clone();
        tap.leave();
        lending.recv(2, &file);
        for slot in [1, 2] {
            assert_eq!(lending.kernel.hears(), (slot, 0, CLOSED));
        }
        lending.ends()
    }
    /// Whoever shares it has made it so, and still has it so after that.
    #[test]
    fn a_lent_pipe_that_never_blocks() {
        let lending = Lending::new();
        let (file, mut writer) = lent();
        dont_block(&file.file).unwrap();
        lending.recv(1, &file);
        // Somebody else was faster.
        lending.tap.read(&file, 16, &mut Vec::new());
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        writer.write_all(b"late").unwrap();
        lending.has(1, b"late");
        lending.ends()
    }
    /// It isn't the end, or half of something would look like all of it.
    #[test]
    fn a_file_that_gives_nothing() {
        let lending = Lending::new();
        let folder = Loan::of(File::open(std::env::temp_dir()).unwrap());
        lending.recv(1, &folder);
        let failed = Some(HostError::Failed);
        assert_eq!(lending.kernel.hears(), (1, 0, failed));
        lending.ends()
    }
}
