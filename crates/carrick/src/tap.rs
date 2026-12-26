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
    reactor::{Wake, Woken, is_ready, refused, until_ready, went},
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
    /// The first in line that wants the same input as `ready` and is ready too, or `ready` itself.
    fn first_for(&self, ready: &Arc<Loan>) -> Option<&Wish> {
        let same = |one: &&Wish| {
            if Arc::ptr_eq(&one.of, ready) {
                return true;
            }
            if wrong!(TheSecondGetsItFirst) || !are_one(&one.of.file, &ready.file).unwrap_or(false)
            {
                return false;
            }
            if wrong!(TakesAnUnreadyFirst) {
                return true;
            }
            is_ready(one.of.file.as_raw_fd())
        };
        self.line.iter().find(same)
    }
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
                now.line.iter().map(|one| one.of.clone()).collect()
            };
            if wants.iter().any(|of| self.gives_the_rest(of)) {
                continue;
            }
            let files = wants.iter().map(|of| of.file.as_raw_fd());
            let ready = until_ready([], files.chain([woken.as_raw_fd()]));
            let ready = wants.into_iter().zip(ready).find(|(_, is_ready)| *is_ready);
            if let Some((of, _)) = ready {
                self.read(&of, &mut bytes)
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
    /// One read for the first in line that wants the same input as `ready`. It may take for ever.
    fn read(&self, ready: &Arc<Loan>, bytes: &mut Vec<u8>) {
        let (of, most, kept) = {
            let mut now = lock(&self.now);
            let (of, most) = match now.first_for(ready) {
                Some(wish) => (wish.of.clone(), wish.room.len()),
                // If it has been cut since we looked, nobody wants these bytes.
                None if wrong!(TakesWhatNobodyWants) => (ready.clone(), 1),
                None => return,
            };
            now.reading = true;
            let kept = wrong!(AHangingReadHoldsTheMachine)
                .then(|| now.takes(&of))
                .flatten();
            (of, most, kept)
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
            let room = kept.or_else(|| now.takes(&of));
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
    /// A pseudoterminal master from `posix_openpt` and its open slave.
    fn lent_pty() -> (Arc<Loan>, File) {
        let (master, slave, _path) = crate::stdio::tests::pty_pair();
        (Loan::of(master), slave)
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
            self.recv_most(slot, of, 16)
        }
        fn recv_most(&self, slot: u32, of: &Arc<Loan>, most: u32) {
            let room = self.kernel.stream(slot, 16).room(0, most);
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
        tap.read(&same, &mut Vec::new());
        assert_eq!(
            lending.kernel.hears(),
            (1, 5, None),
            "the second in line got it first"
        );
        assert_eq!(lending.kernel.stream(1, 16).holds(0, 5), b"first");
        writer.write_all(b"second").unwrap();
        tap.read(&same, &mut Vec::new());
        lending.has(2, b"second");
    }
    /// Another input ahead in line isn't touched, and a read takes no more than the first waiter has room for.
    #[test]
    fn the_second_descriptor_skips_another_input_and_fits_the_first() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((other, _its), (one, mut writer)) = (lent(), lent());
        let same = again(&one);
        lending.recv(1, &other);
        lending.recv_most(2, &one, 4);
        lending.recv(3, &same);
        writer.write_all(b"first_and_more").unwrap();
        tap.read(&same, &mut Vec::new());
        lending.has(2, b"firs");
        lending.hang_up(4, &same);
        assert_eq!(lending.kernel.hears(), (3, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        assert_eq!(
            left_in(&one),
            b"t_and_more",
            "only what the first asked for"
        );
    }
    /// Whichever program in line has given up before `read` looks, what is still waiting gets the bytes, and once nobody waits
    /// for that input, nothing is read from it.
    #[test]
    fn a_gone_waiter_leaves_its_input_to_whoever_is_next() {
        // The first gives up while the second still waits.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lent();
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for second").unwrap();
        tap.read(&one, &mut Vec::new());
        lending.has(2, b"for second");

        // The second gives up after `poll` saw it, while the first still waits.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lent();
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &same);
        assert_eq!(lending.kernel.hears(), (2, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for first").unwrap();
        tap.read(&same, &mut Vec::new());
        lending.has(1, b"for first");

        // Both give up while another input stays in line: nobody reads what nobody wants.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((one, mut writer), (other, _its)) = (lent(), lent());
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.recv(3, &other);
        lending.hang_up(4, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        lending.hang_up(5, &same);
        assert_eq!(lending.kernel.hears(), (2, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (5, 0, None));
        writer.write_all(b"nobody wants").unwrap();
        tap.read(&same, &mut Vec::new());
        tap.read(&one, &mut Vec::new());
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        assert_eq!(left_in(&one), b"nobody wants", "it's left alone");
    }
    /// Two opens of the same regular file have positions of their own, so reading through the first waiter's descriptor leaves
    /// the second open untouched. Two clones of one open share a position, and still go in order.
    #[test]
    fn the_same_file_opened_twice_keeps_its_own_place() {
        let path = std::env::temp_dir().join(format!("carrick-tap-twice-{}", std::process::id()));
        let mut created = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        created.write_all(b"0123456789").unwrap();
        drop(created);
        let mut first_file = File::open(&path).unwrap();
        let second_file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut skipped = [0; 5];
        first_file.read_exact(&mut skipped).unwrap();
        assert_eq!(&skipped, b"01234");

        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, two) = (Loan::of(first_file), Loan::of(second_file));
        lending.recv_most(1, &one, 5);
        lending.recv_most(2, &two, 5);
        tap.read(&two, &mut Vec::new());
        lending.has(1, b"56789");
        tap.read(&two, &mut Vec::new());
        lending.has(2, b"01234");

        // Now two clones of `two`, sharing its position at byte 5.
        let two_again = again(&two);
        lending.recv_most(3, &two, 2);
        lending.recv_most(4, &two_again, 3);
        tap.read(&two_again, &mut Vec::new());
        lending.has(3, b"56");
        tap.read(&two_again, &mut Vec::new());
        lending.has(4, b"789");
    }
    /// A writer that writes its last bytes and closes, or closes an empty pipe, still answers the first waiter first.
    #[test]
    fn a_closed_writer_still_serves_the_first() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());

        let (one, mut writer) = lent();
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        writer.write_all(b"last").unwrap();
        drop(writer);
        tap.read(&same, &mut Vec::new());
        lending.has(1, b"last");
        tap.read(&same, &mut Vec::new());
        lending.has(2, b"");

        let (one, writer) = lent();
        let same = again(&one);
        lending.recv(3, &one);
        lending.recv(4, &same);
        drop(writer);
        tap.read(&same, &mut Vec::new());
        lending.has(3, b"");
        tap.read(&same, &mut Vec::new());
        lending.has(4, b"");
    }
    /// Two terminals opened through `/dev/ptmx` share a device and inode number on Linux, yet are separate inputs. Bytes for the
    /// second must go to the second while the first goes on waiting.
    #[test]
    fn two_terminals_from_ptmx_are_not_one() {
        let mut lending = Lending::new();
        let ((first, mut first_slave), (second, mut second_slave)) = (lent_pty(), lent_pty());
        lending.recv(1, &first);
        lending.recv(2, &second);
        second_slave.write_all(b"second").unwrap();
        let Some(heard) = lending.kernel.hears_within(Duration::from_secs(2)) else {
            // Unblock the tap thread if it hung reading from the first terminal, so the test ends cleanly.
            let hung = !lending.tap.end();
            drop(first_slave.write_all(b"x"));
            drop(second_slave.write_all(b"x"));
            drop((first_slave, second_slave));
            if let Some(thread) = lending.thread.take() {
                drop(thread.join());
            }
            panic!("the second terminal hung behind the first (reading={hung})");
        };
        assert_eq!(
            heard,
            (2, 6, None),
            "the second terminal didn't get its bytes"
        );
        assert_eq!(lending.kernel.stream(2, 16).holds(0, 6), b"second");
        lending.has_looked();
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        first_slave.write_all(b"first").unwrap();
        lending.has(1, b"first");
        lending.ends()
    }
    /// Leftover bytes read for a gone waiter stay away from another descriptor that only shares an inode, such as another
    /// `/dev/ptmx` master or another open of `/dev/null`.
    #[test]
    fn leftover_bytes_dont_cross_shared_inodes() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((first, _first_slave), (second, _second_slave)) = (lent_pty(), lent_pty());
        lock(&tap.now).rest = Some(Rest {
            of: first.clone(),
            bytes: b"from first".to_vec(),
        });
        lending.recv(1, &second);
        assert!(
            !tap.gives_the_rest(&second),
            "another input with the same inode got its leftover bytes"
        );
        let first_again = again(&first);
        lending.recv(2, &first_again);
        assert!(tap.gives_the_rest(&first_again));
        lending.has(2, b"from first");

        let (null_one, null_two) = (
            Loan::of(File::open("/dev/null").unwrap()),
            Loan::of(File::open("/dev/null").unwrap()),
        );
        lock(&tap.now).rest = Some(Rest {
            of: null_one,
            bytes: b"from null".to_vec(),
        });
        lending.recv(3, &null_two);
        assert!(
            !tap.gives_the_rest(&null_two),
            "another input with the same inode got its leftover bytes"
        );
    }
    /// Even when `are_one` says two waiters share an input, `read` switches to the first only if `poll` with timeout 0 says it
    /// is ready too; otherwise it reads the descriptor that `poll` named.
    #[test]
    fn an_unready_first_waiter_is_skipped() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lent();
        let same = again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        let reader = hangs(&tap, &same);
        writer.write_all(b"second").unwrap();
        reader.join().unwrap();
        assert_eq!(
            lending.kernel.hears(),
            (2, 6, None),
            "took an unready first waiter"
        );
        assert_eq!(lending.kernel.stream(2, 16).holds(0, 6), b"second");
        writer.write_all(b"first").unwrap();
        tap.read(&one, &mut Vec::new());
        lending.has(1, b"first");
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
        let hangs = thread::spawn(move || its.read(&of, &mut Vec::new()));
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
    /// Two different inputs each have a hanging read cut, leaving leftover bytes behind. Each next program gets its own
    /// input's leftover bytes once and in order, before any new bytes from that input.
    #[test]
    fn two_inputs_each_keep_their_own_rest() {
        let (tap, mut woken) = Tap::new().unwrap();
        let (first, mut first_writer) = lent();
        let (second, mut second_writer) = lent();
        {
            let cut = Lending::without_a_thread(tap.clone());
            cut.recv_most(1, &first, 32);
            let hangs_first = hangs(&tap, &first);
            cut.hang_up(2, &first);
            assert_eq!(cut.kernel.hears(), (1, 0, CLOSED));
            assert_eq!(cut.kernel.hears(), (2, 0, None));
            first_writer
                .write_all(b"first-part-1|first-part-2")
                .unwrap();
            hangs_first.join().unwrap();

            cut.recv_most(3, &second, 32);
            let hangs_second = hangs(&tap, &second);
            cut.hang_up(4, &second);
            assert_eq!(cut.kernel.hears(), (3, 0, CLOSED));
            assert_eq!(cut.kernel.hears(), (4, 0, None));
            second_writer
                .write_all(b"second-part-1|second-part-2")
                .unwrap();
            hangs_second.join().unwrap();
        }

        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..Lending::without_a_thread(tap)
        };
        first_writer.write_all(b"first-fresh").unwrap();
        second_writer.write_all(b"second-fresh").unwrap();

        let (first_next, second_next) = (again(&first), again(&second));
        let expect = |slot: u32, of: &Arc<Loan>, bytes: &[u8]| {
            lending.recv(slot, of);
            let heard = lending.kernel.hears();
            assert_eq!(
                heard,
                (slot, bytes.len() as u64, None),
                "each input keeps its own leftover bytes"
            );
            let there = lending.kernel.stream(slot, 16).holds(0, bytes.len());
            assert_eq!(there, bytes, "each input keeps its own leftover bytes");
        };
        expect(1, &first_next, b"first-part-1|fir");
        expect(2, &second_next, b"second-part-1|se");
        expect(1, &first_next, b"st-part-2");
        expect(2, &second_next, b"cond-part-2");
        let (first_third, second_third) = (again(&first), again(&second));
        expect(3, &first_third, b"first-fresh");
        expect(4, &second_third, b"second-fresh");
        lending.ends()
    }
    /// Choosing which waiting program gets bytes next makes no host call that depends on how many wait.
    #[test]
    fn choosing_who_is_next_makes_no_host_call() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let mut _kernels = Vec::new();
        let mut _others = Vec::new();
        for _ in 0..16 {
            let extra = Kernel::new();
            let (other, writer) = lent();
            tap.recv(other.clone(), extra.stream(1, 16).room(0, 16));
            _kernels.push(extra);
            _others.push((other, writer));
        }
        let (one, mut writer) = lent();
        lending.recv(1, &one);
        let mut last = one.clone();
        for _ in 0..8 {
            let extra = Kernel::new();
            let clone = again(&one);
            tap.recv(clone.clone(), extra.stream(1, 16).room(0, 16));
            last = clone;
            _kernels.push(extra);
        }
        writer.write_all(b"first").unwrap();
        let ((), calls) = crate::stdio::count_host_calls(|| tap.read(&last, &mut Vec::new()));
        lending.has(1, b"first");
        assert_eq!(
            calls, 0,
            "choosing who is next asked the host for waiting descriptors"
        );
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
        lending.tap.read(&file, &mut Vec::new());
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
