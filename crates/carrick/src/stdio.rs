//! What this process lends to its programs: its own standard output and error, and its input ([`Tap`]).
//!
//! Others use the outputs too, so we may not change them, and a write may block for as long as it likes. Each has a
//! thread of its own for that. A request waits in line, is written, or is cut short:
//!
//! ```text
//! in line --its turn--> being written --the write returns--> answered
//!       \-------------------\----------------cut-----------> answered: `Closed`
//! ```
//! The thread writes from a copy. So once a request is cut, a write that hangs holds nothing of the machine.
use crate::{
    link::{GuestBuf, ReplyTo},
    lock,
    reactor::{Woken, refused, until_ready, went, write_some},
    tap::Tap,
    threads::{self, Alarm},
};
use carrick_wire::{HostError, wrong};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, ErrorKind, stderr, stdin, stdout},
    mem::take,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    sync::{Arc, Condvar, Mutex, PoisonError},
    thread::JoinHandle,
};

/// Something of this process that its programs may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    /// Its standard input, as it was when the first program borrowed it.
    Stdin,
    /// Its standard output, as it was when the first program borrowed it.
    Stdout,
    /// Its standard error, likewise.
    Stderr,
}
/// One of its two outputs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum OwnOutput {
    Stdout,
    Stderr,
}
impl OwnOutput {
    /// As it is now. If the embedder puts something else in its place, this program keeps the old one.
    pub fn file(self) -> io::Result<File> {
        let own = match self {
            OwnOutput::Stdout => stdout().as_fd().try_clone_to_owned(),
            OwnOutput::Stderr => stderr().as_fd().try_clone_to_owned(),
        };
        own.map(File::from)
    }
}
/// The same for its input.
pub(crate) fn own_input() -> io::Result<File> {
    stdin().as_fd().try_clone_to_owned().map(File::from)
}
/// Both lead to the same terminal, pipe or file. On a Mac each TCP socket has the number 0, so nobody can say it of
/// two of those.
pub(crate) fn are_one(one: &File, other: &File) -> io::Result<bool> {
    let (one, other) = (one.metadata()?, other.metadata()?);
    Ok((one.dev(), one.ino()) == (other.dev(), other.ino()) && one.ino() != 0)
}

/// One for each, from the first program on that borrows it.
#[derive(Default)]
pub(crate) struct Lenders {
    stdin: Option<(Arc<Tap>, JoinHandle<()>)>,
    stdout: Option<Lender>,
    stderr: Option<Lender>,
}
impl Lenders {
    pub fn tap(&mut self, alarm: &Alarm) -> io::Result<Arc<Tap>> {
        if let Some((tap, _)) = &self.stdin {
            return Ok(tap.clone());
        }
        let (tap, woken) = Tap::new()?;
        let (life, last) = (
            |(its, woken): &mut (Arc<Tap>, Woken)| its.run(woken),
            |(its, _): (Arc<Tap>, Woken)| its.leave(),
        );
        let name = format!("carrick {:?}", Lent::Stdin);
        let thread = threads::spawn(name, alarm, (tap.clone(), woken), life, last)?;
        Ok(self.stdin.insert((tap, thread)).0.clone())
    }
    pub fn desk(&mut self, which: OwnOutput, alarm: &Alarm) -> io::Result<Arc<Desk>> {
        let its = match which {
            OwnOutput::Stdout => &mut self.stdout,
            OwnOutput::Stderr => &mut self.stderr,
        };
        if let Some(there) = its {
            return Ok(there.desk.clone());
        }
        Ok(its.insert(Lender::start(which, alarm)?).desk.clone())
    }
    pub fn desks(&self) -> Vec<Arc<Desk>> {
        let there = [&self.stdout, &self.stderr].into_iter().flatten();
        there.map(|lender| lender.desk.clone()).collect()
    }
    /// The machine is over. These are still in a read or a write, and go as soon as that lets go of them.
    pub fn end(self) -> Vec<Lent> {
        let reads = (self.stdin).is_some_and(|(tap, thread)| !tap.end() || thread.join().is_err());
        let writes = |lender: Option<Lender>| lender.is_some_and(|lender| !lender.end());
        let all = [
            (Lent::Stdin, reads),
            (Lent::Stdout, writes(self.stdout)),
            (Lent::Stderr, writes(self.stderr)),
        ];
        let hang = all.into_iter().filter(|(_, hangs)| *hangs);
        hang.map(|(which, _)| which).collect()
    }
}
/// The thread for one of them.
struct Lender {
    desk: Arc<Desk>,
    thread: JoinHandle<()>,
}
#[derive(Default)]
pub(crate) struct Desk {
    now: Mutex<Now>,
    changed: Condvar,
}
#[derive(Default)]
struct Now {
    line: VecDeque<Errand>,
    /// Who hears about the write that the thread is in. Nobody any more, if it was cut.
    writing: Option<ReplyTo>,
    /// The thread is in a write, whoever hears of it.
    busy: bool,
    /// From now on, nothing is written any more.
    cut: bool,
    over: bool,
}
struct Errand {
    /// Without them, the kernel uses this stream no more.
    write: Option<(Arc<File>, GuestBuf)>,
    reply: ReplyTo,
}

impl Desk {
    pub fn send(&self, to: Arc<File>, from: GuestBuf, reply: ReplyTo) {
        let write = Some((to, from));
        self.put(Errand { write, reply });
    }
    /// The answer comes after those to all that was sent before.
    pub fn close(&self, reply: ReplyTo) {
        let write = None;
        self.put(Errand { write, reply });
    }
    fn put(&self, errand: Errand) {
        let mut now = lock(&self.now);
        if now.cut {
            drop(now);
            errand.cut();
        } else {
            now.line.push_back(errand);
            self.changed.notify_all();
        }
    }
    /// Nobody waits for whoever reads this any more.
    pub fn cut(&self) {
        let (line, writing) = {
            let mut now = lock(&self.now);
            now.cut = true;
            (take(&mut now.line), now.writing.take())
        };
        match writing {
            Some(reply) if wrong!(CutWaitsForTheWrite) => lock(&self.now).writing = Some(reply),
            Some(reply) => reply.send(refused(HostError::Closed)),
            None => {}
        }
        line.into_iter().for_each(Errand::cut);
    }
    fn run(&self) {
        let mut bytes = Vec::new();
        while let Some((to, from)) = self.next() {
            self.write(&to, from, &mut bytes);
        }
    }
    /// The last that the thread does. If it has panicked, somebody may still wait for it.
    fn leave(&self) {
        if wrong!(AnOrphanedLine) {
            return;
        }
        lock(&self.now).busy = false;
        self.cut();
    }
    fn write(&self, to: &File, from: GuestBuf, bytes: &mut Vec<u8>) {
        let copied = from.copy_to(bytes);
        // It has all of the guest's memory with it, and the write may hang for ever.
        let _kept = wrong!(AHangKeepsTheMemory).then_some(from);
        let done = match copied {
            // If it was cut before the copy, these may be somebody else's bytes.
            Ok(()) if lock(&self.now).writing.is_none() && !wrong!(WritesWhatWasCut) => Ok(0),
            Ok(()) => write(to, bytes),
            Err(why) => Err(why),
        };
        let mut now = lock(&self.now);
        now.busy = false;
        let reply = now.writing.take();
        drop(now);
        if let Some(reply) = reply {
            reply.send(went(done));
        }
    }
    /// What to write. None once the machine is over.
    fn next(&self) -> Option<(Arc<File>, GuestBuf)> {
        let mut now = lock(&self.now);
        loop {
            match now.line.pop_front() {
                Some(Errand { write, reply }) => match write {
                    Some(write) => {
                        now.writing = Some(reply);
                        now.busy = true;
                        return Some(write);
                    }
                    None => reply.send(went(Ok(0))),
                },
                None if now.over => return None,
                None => {
                    let again = self.changed.wait(now);
                    now = again.unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
    }
}
impl Errand {
    fn cut(self) {
        // To let go of a stream always works.
        let done = self.write.map(|_| refused(HostError::Closed));
        let done = done.or_else(|| wrong!(CutRefusesAClose).then_some(refused(HostError::Closed)));
        self.reply.send(done.unwrap_or(went(Ok(0))));
    }
}
/// However long it takes.
fn write(to: &File, bytes: &[u8]) -> io::Result<usize> {
    loop {
        match write_some(to, bytes) {
            // Somebody has made it so, and we leave it like that.
            Err(why) if why.kind() == ErrorKind::WouldBlock && wrong!(LentNeverSleeps) => {}
            Err(why) if why.kind() == ErrorKind::WouldBlock => {
                until_ready([to.as_raw_fd()], []);
            }
            done => return done,
        }
    }
}
impl Lender {
    fn start(which: OwnOutput, alarm: &Alarm) -> io::Result<Lender> {
        let desk = Arc::<Desk>::default();
        let its = desk.clone();
        let (life, last) = (
            |its: &mut Arc<Desk>| its.run(),
            |its: Arc<Desk>| its.leave(),
        );
        let thread = threads::spawn(format!("carrick {which:?}"), alarm, its, life, last)?;
        Ok(Lender { desk, thread })
    }
    /// False if the thread is in a write. Then nobody waits for it.
    fn end(self) -> bool {
        self.desk.cut();
        let mut now = lock(&self.desk.now);
        now.over = true;
        self.desk.changed.notify_all();
        let hangs = now.busy && !wrong!(TheEndWaitsForAHang);
        drop(now);
        !hangs && self.thread.join().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::fake::Kernel;
    use std::{
        io::{PipeReader, Read, pipe},
        net::{TcpListener, TcpStream},
        os::fd::OwnedFd,
        time::Duration,
    };

    const CLOSED: Option<HostError> = Some(HostError::Closed);
    /// More than any pipe holds.
    const MUCH: usize = 1 << 20;

    fn lent() -> (Arc<File>, PipeReader) {
        let (reader, writer) = pipe().unwrap();
        (Arc::new(File::from(OwnedFd::from(writer))), reader)
    }
    struct Lending {
        kernel: Kernel,
        lender: Lender,
    }
    impl Lending {
        fn new() -> Lending {
            Lending::with(threads::no_alarm())
        }
        fn with(alarm: Alarm) -> Lending {
            let kernel = Kernel::new();
            let lender = Lender::start(OwnOutput::Stdout, &alarm).unwrap();
            Lending { kernel, lender }
        }
        fn send(&self, to: &Arc<File>, slot: u32, bytes: &[u8]) {
            let from = self.kernel.bytes(u64::from(slot) << 20, bytes);
            let desk = &self.lender.desk;
            desk.send(to.clone(), from, self.kernel.reply_to(slot));
        }
        fn close(&self, slot: u32) {
            self.lender.desk.close(self.kernel.reply_to(slot));
        }
        /// The thread hangs in a write, because this has begun and can't end.
        fn hang(&self, to: &Arc<File>, reader: &mut PipeReader) {
            self.send(to, 0, &[b'x'; MUCH]);
            reader.read_exact(&mut [0]).unwrap();
        }
    }

    #[test]
    fn everything_goes_out_in_its_order() {
        let lending = Lending::new();
        let ((file, mut reader), (other, mut its)) = (lent(), lent());
        lending.hang(&file, &mut reader);
        lending.send(&file, 1, b"one ");
        lending.send(&other, 2, b"two");
        lending.close(3);
        let mut all = vec![0; MUCH - 1 + 4];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all[MUCH - 1..], *b"one ");
        assert_eq!(lending.kernel.hears(), (0, MUCH as u64, None));
        assert_eq!(lending.kernel.hears(), (1, 4, None));
        assert_eq!(lending.kernel.hears(), (2, 3, None));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        assert!(lending.lender.end(), "it has nothing to do");
        drop((file, other));
        assert_eq!(reader.read_to_end(&mut all).unwrap(), 0);
        its.read_exact(&mut all[..3]).unwrap();
        assert_eq!(all[..3], *b"two");
    }
    /// The kernel hears of all of it at once, though the write goes on.
    #[test]
    fn a_write_that_hangs_can_be_cut() {
        let lending = Lending::new();
        let (file, mut reader) = lent();
        lending.hang(&file, &mut reader);
        lending.send(&file, 1, b"behind it");
        lending.close(2);
        lending.lender.desk.cut();
        assert_eq!(lending.kernel.hears(), (0, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        // Whoever refuses this stops the kernel.
        assert_eq!(lending.kernel.hears(), (2, 0, None), "a close always works");
        // And so is everything that comes later.
        lending.send(&file, 3, b"too late");
        lending.close(4);
        assert_eq!(lending.kernel.hears(), (3, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (4, 0, None));

        // Our copy of the kernel is the last to have it.
        let ram = lending.kernel.ram();
        drop(lending.kernel);
        assert!(ram.upgrade().is_none(), "guest memory is still there");
        assert!(!lending.lender.end(), "it hangs");
        // The thread has the last one. It goes once somebody reads.
        drop(file);
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, [b'x'; MUCH - 1], "and nothing that was cut");
    }
    /// The thread panics, and nobody waits for it: not for that write, nor for those behind it and all that come later.
    /// Nor does it count as one that hangs.
    #[test]
    fn a_panic_holds_up_nobody() {
        let (tell, hears) = std::sync::mpsc::channel();
        let lending = Lending::with(Arc::new(move |why| tell.send(why).unwrap()));
        let (file, mut reader) = lent();
        // So the next two are both in line before the thread comes to them.
        lending.hang(&file, &mut reader);
        let (none, reply) = lending.kernel.no_bytes(1).once();
        lending.lender.desk.send(file.clone(), none, reply);
        lending.send(&file, 2, b"behind it");
        reader.read_exact(&mut vec![0; MUCH - 1]).unwrap();
        let why = hears.recv_timeout(Duration::from_secs(20));
        let why = why.expect("nobody hears of the panic");
        assert!(
            why.starts_with("the thread carrick Stdout panicked: "),
            "{why}"
        );
        assert_eq!(lending.kernel.hears(), (0, MUCH as u64, None));
        for slot in [1, 2] {
            assert_eq!(lending.kernel.hears(), (slot, 0, CLOSED));
        }
        lending.send(&file, 3, b"too late");
        assert_eq!(lending.kernel.hears(), (3, 0, CLOSED));
        assert!(lending.lender.end(), "it doesn't hang");
    }
    /// The machine was given up, so nobody has cut anything before.
    #[test]
    fn the_end_cuts_what_still_waits() {
        let lending = Lending::new();
        let (file, mut reader) = lent();
        lending.hang(&file, &mut reader);
        lending.send(&file, 1, b"behind it");
        drop(file);
        assert!(!lending.lender.end(), "it hangs");
        let early = lending.kernel.hears_within(Duration::ZERO);
        assert_eq!(early, Some((0, 0, CLOSED)), "the write goes on for nobody");
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, [b'x'; MUCH - 1], "and nothing that was cut");
    }
    /// Once the kernel has heard that nobody takes them, it may use their place for others.
    #[test]
    fn a_cut_just_before_the_copy() {
        let kernel = Kernel::new();
        let desk = Desk::default();
        let (file, mut reader) = lent();
        desk.send(file, kernel.bytes(0, b"mine"), kernel.reply_to(1));
        let (to, from) = desk.next().unwrap();
        desk.cut();
        assert_eq!(kernel.hears(), (1, 0, CLOSED));
        kernel.bytes(0, b"your");
        desk.write(&to, from, &mut Vec::new());
        drop(to);
        let mut all = String::new();
        reader.read_to_string(&mut all).unwrap();
        assert_eq!(all, "", "somebody else's bytes");
    }
    /// Whoever shares it has made it so, and still has it so after that.
    #[test]
    fn a_lent_pipe_that_never_blocks() {
        let lending = Lending::new();
        let (reader, writer) = pipe().unwrap();
        let mut reader = reader;
        crate::reactor::dont_block(&writer).unwrap();
        let file = Arc::new(File::from(OwnedFd::from(writer)));
        lending.send(&file, 0, &[b'x'; MUCH]);
        let (0, there, None) = lending.kernel.hears() else {
            panic!("a new pipe takes something")
        };
        assert!(there < MUCH as u64, "a pipe that holds {there} bytes");
        lending.send(&file, 1, b"it waits");
        // Time enough for a wrong answer. A right one never comes before somebody reads.
        let early = lending.kernel.hears_within(Duration::from_millis(200));
        assert_eq!(early, None, "nobody has read anything");
        drop(file);
        let mut all = vec![0; there as usize + 8];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all[there as usize..], *b"it waits");
        assert_eq!(lending.kernel.hears(), (1, 8, None));
    }
    #[test]
    fn a_reader_that_goes_is_no_reader() {
        let lending = Lending::new();
        let (file, reader) = lent();
        drop(reader);
        lending.send(&file, 1, b"anybody?");
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
    }
    /// The kernel hears that it was no reader's fault.
    #[test]
    fn a_file_that_takes_nothing() {
        let lending = Lending::new();
        let file = Arc::new(File::open("/dev/null").unwrap());
        lending.send(&file, 1, b"only to read");
        assert_eq!(lending.kernel.hears(), (1, 0, Some(HostError::Failed)));
    }
    #[test]
    fn one_place_or_two() {
        let ((one, _), (other, _)) = (lent(), lent());
        assert!(are_one(&one, &one.try_clone().unwrap()).unwrap());
        assert!(!are_one(&one, &other).unwrap());

        let listens = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listens.local_addr().unwrap();
        let [one, other] = [(); 2].map(|()| TcpStream::connect(to).unwrap());
        let [one, other] = [one, other].map(|it| File::from(OwnedFd::from(it)));
        assert!(!are_one(&one, &other).unwrap(), "two connections");
    }
}
