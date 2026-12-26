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
        unix::fs::{FileTypeExt, MetadataExt},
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
#[cfg(test)]
thread_local! {
    static HOST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn note_host_call() {
    HOST_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
}
#[cfg(test)]
pub(crate) fn count_host_calls<T>(f: impl FnOnce() -> T) -> (T, usize) {
    HOST_CALLS.with(|calls| {
        let before = calls.get();
        let out = f();
        (out, calls.get().saturating_sub(before))
    })
}
/// Both lead to the same terminal, pipe or file. Says `false` for cloning devices such as `/dev/ptmx`, anonymous
/// descriptors such as `eventfd`, and anything else whose identity can't be told apart safely.
pub(crate) fn are_one(one: &File, other: &File) -> io::Result<bool> {
    #[cfg(test)]
    note_host_call();
    let (a, b) = (one.metadata()?, other.metadata()?);
    if wrong!(SharedInodesAreOne) {
        return Ok((a.dev(), a.ino()) == (b.dev(), b.ino()) && a.ino() != 0);
    }
    if (a.dev(), a.ino()) != (b.dev(), b.ino())
        || a.file_type() != b.file_type()
        || a.rdev() != b.rdev()
    {
        return Ok(false);
    }
    if same_open_file(one, other) {
        return Ok(true);
    }
    let kind = a.file_type();
    if kind.is_char_device() {
        return Ok(same_terminal(one, other, a.ino()));
    }
    if a.ino() == 0 {
        return Ok(false);
    }
    Ok(kind.is_file() || kind.is_fifo() || kind.is_socket())
}
/// Whether two open descriptors refer to the exact same open file description.
#[cfg(target_os = "linux")]
fn same_open_file(one: &File, other: &File) -> bool {
    const F_DUPFD_QUERY: libc::c_int = 1027;
    const KCMP_FILE: libc::c_long = 0;
    let (a, b) = (one.as_raw_fd(), other.as_raw_fd());
    if a == b {
        return true;
    }
    // SAFETY: `F_DUPFD_QUERY` only inspects whether two open descriptors share one open file description.
    let same = unsafe { libc::fcntl(a, F_DUPFD_QUERY, b) };
    if same >= 0 {
        return same == 1;
    }
    let (Ok(fa), Ok(fb)) = (libc::c_ulong::try_from(a), libc::c_ulong::try_from(b)) else {
        return false;
    };
    // SAFETY: `getpid` returns this process's ID and has no preconditions.
    let pid = libc::c_long::from(unsafe { libc::getpid() });
    // SAFETY: `SYS_kcmp` with `KCMP_FILE` only compares two open descriptors of this process.
    unsafe { libc::syscall(libc::SYS_kcmp, pid, pid, KCMP_FILE, fa, fb) == 0 }
}
#[cfg(not(target_os = "linux"))]
fn same_open_file(one: &File, other: &File) -> bool {
    one.as_raw_fd() == other.as_raw_fd()
}
/// Character devices can clone per-open state (like `/dev/ptmx` or `/dev/net/tun`), so only known terminals match.
fn same_terminal(one: &File, other: &File, ino: u64) -> bool {
    match (pty_master(one), pty_master(other)) {
        (Some(a), Some(b)) => a == b,
        (Some(_), None) | (None, Some(_)) => false,
        (None, None) => ino != 0 && is_tty(one) && is_tty(other),
    }
}
fn is_tty(file: &File) -> bool {
    // SAFETY: `isatty` only inspects whether an open descriptor refers to a terminal.
    unsafe { libc::isatty(file.as_raw_fd()) == 1 }
}
#[cfg(target_os = "linux")]
fn pty_master(file: &File) -> Option<libc::c_uint> {
    let mut number: libc::c_uint = 0;
    // SAFETY: `file` is open and `TIOCGPTN` writes a `c_uint` pseudoterminal number.
    let ok = unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGPTN, &mut number) };
    (ok == 0).then_some(number)
}
#[cfg(target_os = "macos")]
fn pty_master(file: &File) -> Option<[u8; 128]> {
    let mut name = [0u8; 128];
    // SAFETY: `file` is open and `TIOCPTYGNAME` writes a NUL-terminated slave path into 128 bytes.
    let ok = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            libc::c_ulong::from(libc::TIOCPTYGNAME),
            name.as_mut_ptr(),
        )
    };
    if ok != 0 {
        return None;
    }
    let len = name.iter().position(|&b| b == 0)?;
    if let Some(tail) = name.get_mut(len..) {
        tail.fill(0);
    }
    Some(name)
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pty_master(_file: &File) -> Option<()> {
    None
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
pub(crate) mod tests {
    use super::*;
    use crate::link::fake::Kernel;
    use std::{
        ffi::{CStr, CString, OsStr},
        io::{PipeReader, Read, pipe},
        net::{TcpListener, TcpStream},
        os::{
            fd::{FromRawFd, OwnedFd, RawFd},
            unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream},
        },
        path::PathBuf,
        time::Duration,
    };

    const CLOSED: Option<HostError> = Some(HostError::Closed);
    /// More than any pipe holds.
    const MUCH: usize = 1 << 20;

    fn lent() -> (Arc<File>, PipeReader) {
        let (reader, writer) = pipe().unwrap();
        (Arc::new(File::from(OwnedFd::from(writer))), reader)
    }
    #[cfg(target_os = "linux")]
    fn pty_slave_path(master: RawFd) -> PathBuf {
        let mut buf = [0 as libc::c_char; 128];
        // SAFETY: `master` is an open pseudoterminal master and `buf` has `buf.len()` bytes.
        let rc = unsafe { libc::ptsname_r(master, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(rc, 0, "ptsname_r: {}", io::Error::last_os_error());
        // SAFETY: `ptsname_r` succeeded and NUL-terminated `buf`.
        let name = unsafe { CStr::from_ptr(buf.as_ptr()) };
        PathBuf::from(OsStr::from_bytes(name.to_bytes()))
    }
    #[cfg(target_os = "macos")]
    fn pty_slave_path(master: RawFd) -> PathBuf {
        let mut buf = [0u8; 128];
        // SAFETY: `master` is an open pseudoterminal master and `TIOCPTYGNAME` writes a NUL-terminated path into 128 bytes.
        let rc = unsafe {
            libc::ioctl(
                master,
                libc::c_ulong::from(libc::TIOCPTYGNAME),
                buf.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "TIOCPTYGNAME: {}", io::Error::last_os_error());
        let name = CStr::from_bytes_until_nul(&buf).unwrap();
        PathBuf::from(OsStr::from_bytes(name.to_bytes()))
    }
    /// A pseudoterminal master from `posix_openpt`, its open slave, and the slave's path.
    pub(crate) fn pty_pair() -> (File, File, PathBuf) {
        // SAFETY: `posix_openpt` opens a fresh pseudoterminal master and returns a new fd or -1.
        let raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(raw >= 0, "posix_openpt: {}", io::Error::last_os_error());
        // SAFETY: `raw` is a valid, newly opened file descriptor owned by us.
        let master = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        let fd = master.as_raw_fd();
        // SAFETY: `fd` is an open pseudoterminal master owned by `master`.
        let granted = unsafe { libc::grantpt(fd) };
        assert_eq!(granted, 0, "grantpt: {}", io::Error::last_os_error());
        // SAFETY: `fd` is an open pseudoterminal master owned by `master`.
        let unlocked = unsafe { libc::unlockpt(fd) };
        assert_eq!(unlocked, 0, "unlockpt: {}", io::Error::last_os_error());
        let path = pty_slave_path(fd);
        let slave = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&path)
            .unwrap();
        (master, slave, path)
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
        let pid = std::process::id();

        // Pipes: clones match, distinct pipes don't.
        let ((one, _), (other, _)) = (lent(), lent());
        assert!(are_one(&one, &one.try_clone().unwrap()).unwrap());
        assert!(!are_one(&one, &other).unwrap());

        // Named pipes (FIFOs): same FIFO opened twice or cloned matches, two FIFOs don't.
        let fifo_a = std::env::temp_dir().join(format!("carrick-stdio-fifo-a-{pid}"));
        let fifo_b = std::env::temp_dir().join(format!("carrick-stdio-fifo-b-{pid}"));
        for path in [&fifo_a, &fifo_b] {
            drop(std::fs::remove_file(path));
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_path` is NUL-terminated and creates a temporary FIFO for this test.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
            assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
        }
        let open_fifo = |path: &PathBuf| {
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap()
        };
        let (fifo_a1, fifo_a2, fifo_b1) =
            (open_fifo(&fifo_a), open_fifo(&fifo_a), open_fifo(&fifo_b));
        std::fs::remove_file(&fifo_a).unwrap();
        std::fs::remove_file(&fifo_b).unwrap();
        assert!(are_one(&fifo_a1, &fifo_a1.try_clone().unwrap()).unwrap());
        assert!(
            are_one(&fifo_a1, &fifo_a2).unwrap(),
            "same fifo opened twice"
        );
        assert!(!are_one(&fifo_a1, &fifo_b1).unwrap(), "two fifos");

        // Regular files: cloned or opened twice by name matches, two files don't.
        let path_a = std::env::temp_dir().join(format!("carrick-stdio-file-a-{pid}"));
        let path_b = std::env::temp_dir().join(format!("carrick-stdio-file-b-{pid}"));
        drop(std::fs::remove_file(&path_a));
        drop(std::fs::remove_file(&path_b));
        let file_a1 = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path_a)
            .unwrap();
        let file_a2 = File::open(&path_a).unwrap();
        let file_b1 = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path_b)
            .unwrap();
        std::fs::remove_file(&path_a).unwrap();
        std::fs::remove_file(&path_b).unwrap();
        assert!(are_one(&file_a1, &file_a1.try_clone().unwrap()).unwrap());
        assert!(
            are_one(&file_a1, &file_a2).unwrap(),
            "same file opened twice"
        );
        assert!(!are_one(&file_a1, &file_b1).unwrap(), "two regular files");

        // Terminals: one slave opened twice by name or cloned matches; two slaves or master vs slave don't.
        let (master_a, slave_a1, slave_a_path) = pty_pair();
        let slave_a2 = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&slave_a_path)
            .unwrap();
        let (_master_b, slave_b, _slave_b_path) = pty_pair();
        assert!(
            are_one(&slave_a1, &slave_a1.try_clone().unwrap()).unwrap(),
            "cloned terminal slave"
        );
        assert!(
            are_one(&slave_a1, &slave_a2).unwrap(),
            "one terminal opened twice by its name"
        );
        assert!(
            !are_one(&slave_a1, &slave_b).unwrap(),
            "two terminal slaves"
        );
        assert!(
            are_one(&master_a, &master_a.try_clone().unwrap()).unwrap(),
            "cloned ptmx master"
        );
        assert!(
            !are_one(&master_a, &slave_a1).unwrap(),
            "ptmx master and its slave"
        );

        // Sockets: distinct connections or socketpair ends don't match; clones match on Linux.
        let listens = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listens.local_addr().unwrap();
        let [one, other] = [(); 2].map(|()| TcpStream::connect(to).unwrap());
        let [one, other] = [one, other].map(|it| File::from(OwnedFd::from(it)));
        assert!(!are_one(&one, &other).unwrap(), "two connections");
        let (unix_a, unix_b) = UnixStream::pair().unwrap();
        let [unix_a, unix_b] = [unix_a, unix_b].map(|it| File::from(OwnedFd::from(it)));
        assert!(
            !are_one(&unix_a, &unix_b).unwrap(),
            "two ends of a unix pair"
        );
        #[cfg(target_os = "linux")]
        {
            assert!(
                are_one(&one, &one.try_clone().unwrap()).unwrap(),
                "cloned tcp socket"
            );
            assert!(
                are_one(&unix_a, &unix_a.try_clone().unwrap()).unwrap(),
                "cloned unix socket"
            );
        }

        // Directories opened twice are not treated as one input.
        let dir_a = File::open(std::env::temp_dir()).unwrap();
        let dir_b = File::open(std::env::temp_dir()).unwrap();
        assert!(
            !are_one(&dir_a, &dir_b).unwrap(),
            "two opens of a directory"
        );
    }
    /// Two descriptors that share a device and inode number without referring to one input (cloning devices like `/dev/ptmx`,
    /// non-terminal character devices like `/dev/null`, and anonymous descriptors like `eventfd`) must not count as one.
    #[test]
    fn files_that_share_an_inode_are_not_one() {
        let ((first_master, _first_slave, _), (second_master, _second_slave, _)) =
            (pty_pair(), pty_pair());
        assert!(
            !are_one(&first_master, &second_master).unwrap(),
            "different files with the same inode look like one"
        );
        assert!(
            are_one(&first_master, &first_master.try_clone().unwrap()).unwrap(),
            "cloned ptmx master"
        );

        let (null_one, null_two) = (
            File::open("/dev/null").unwrap(),
            File::open("/dev/null").unwrap(),
        );
        assert!(
            !are_one(&null_one, &null_two).unwrap(),
            "different files with the same inode look like one"
        );

        #[cfg(target_os = "linux")]
        {
            let new_eventfd = || {
                // SAFETY: `eventfd` opens a fresh eventfd and returns a new fd or -1.
                let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
                assert!(raw >= 0, "eventfd: {}", io::Error::last_os_error());
                // SAFETY: `raw` is a newly opened fd owned by us.
                File::from(unsafe { OwnedFd::from_raw_fd(raw) })
            };
            let new_timerfd = || {
                // SAFETY: `timerfd_create` opens a fresh timerfd and returns a new fd or -1.
                let raw = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC) };
                assert!(raw >= 0, "timerfd_create: {}", io::Error::last_os_error());
                // SAFETY: `raw` is a newly opened fd owned by us.
                File::from(unsafe { OwnedFd::from_raw_fd(raw) })
            };
            let new_epoll = || {
                // SAFETY: `epoll_create1` opens a fresh epoll fd and returns a new fd or -1.
                let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
                assert!(raw >= 0, "epoll_create1: {}", io::Error::last_os_error());
                // SAFETY: `raw` is a newly opened fd owned by us.
                File::from(unsafe { OwnedFd::from_raw_fd(raw) })
            };

            let (ev_one, ev_two) = (new_eventfd(), new_eventfd());
            assert!(
                !are_one(&ev_one, &ev_two).unwrap(),
                "different files with the same inode look like one"
            );
            let ev_clone = ev_one.try_clone().unwrap();
            assert_eq!(
                are_one(&ev_one, &ev_clone).unwrap(),
                same_open_file(&ev_one, &ev_clone),
                "cloned eventfd"
            );

            let (timer_one, timer_two) = (new_timerfd(), new_timerfd());
            assert!(
                !are_one(&timer_one, &timer_two).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !are_one(&ev_one, &timer_one).unwrap(),
                "different files with the same inode look like one"
            );

            let (ep_one, ep_two) = (new_epoll(), new_epoll());
            assert!(
                !are_one(&ep_one, &ep_two).unwrap(),
                "different files with the same inode look like one"
            );

            let null_clone = null_one.try_clone().unwrap();
            assert_eq!(
                are_one(&null_one, &null_clone).unwrap(),
                same_open_file(&null_one, &null_clone),
                "cloned /dev/null"
            );
        }
    }
}
