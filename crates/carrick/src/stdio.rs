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
    /// What [`Builder::wall_clock`](crate::Builder::wall_clock) was given. As long as a thread is in there, the machine's memory stays.
    WallClock,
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

/// Which host branch classifies descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Host {
    #[cfg(target_os = "linux")]
    Linux,
    #[cfg(any(test, not(target_os = "linux")))]
    Other,
}
impl Host {
    const fn current() -> Host {
        #[cfg(target_os = "linux")]
        {
            Host::Linux
        }
        #[cfg(not(target_os = "linux"))]
        {
            Host::Other
        }
    }
}
/// Device and inode number of a pipe or named pipe (FIFO).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PipePlace {
    dev: u64,
    ino: u64,
}
/// Identity of a concrete terminal device.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TerminalPlace {
    dev: u64,
    ino: u64,
    rdev: u64,
    tty: libc::c_uint,
}
/// Identity of a concrete terminal device.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TerminalPlace {
    dev: u64,
    ino: u64,
    rdev: u64,
}
/// Slave path of a pseudoterminal master on macOS.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PtyMasterName([u8; 128]);
/// Device and inode number of a regular file, socket, or Linux open-file group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileNode {
    dev: u64,
    ino: u64,
}
/// An input identity that can be compared by value once worked out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InputKey {
    Pipe(PipePlace),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Terminal(TerminalPlace),
    #[cfg(target_os = "macos")]
    PtyMaster(PtyMasterName),
}
/// What a lent input refers to, worked out once when it is borrowed.
///
/// Strict rule for inputs: two descriptors get a matching place only if it is certain they refer to the same input;
/// anything else is [`InputPlace::Unique`] and stays separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InputPlace {
    /// Matched directly by value.
    Known(InputKey),
    /// Matched only when the host confirms two descriptors share one open file description.
    #[cfg(target_os = "linux")]
    OpenFile(FileNode),
    /// Treated as its own input; can never be matched by another loan.
    Unique,
}
impl InputPlace {
    /// Works out which lent input `file` refers to.
    pub(crate) fn of(file: &File) -> io::Result<InputPlace> {
        InputPlace::of_for(file, Host::current())
    }
    fn of_for(file: &File, host: Host) -> io::Result<InputPlace> {
        #[cfg(test)]
        note_host_call();
        let meta = file.metadata()?;
        if wrong!(SharedInodesAreOne) {
            return Ok(match meta.ino() {
                0 => InputPlace::Unique,
                ino => InputPlace::Known(InputKey::Pipe(PipePlace {
                    dev: meta.dev(),
                    ino,
                })),
            });
        }
        let kind = meta.file_type();
        let (dev, ino, rdev) = (meta.dev(), meta.ino(), meta.rdev());
        if kind.is_fifo() && ino != 0 {
            return Ok(if can_read(file) {
                InputPlace::Known(InputKey::Pipe(PipePlace { dev, ino }))
            } else {
                InputPlace::Unique
            });
        }
        if kind.is_char_device()
            && let Some(place) = input_terminal_place(file, dev, ino, rdev, host)
        {
            return Ok(place);
        }
        match host {
            #[cfg(target_os = "linux")]
            Host::Linux => Ok(InputPlace::OpenFile(FileNode { dev, ino })),
            #[cfg(any(test, not(target_os = "linux")))]
            Host::Other => {
                let _ = (dev, ino, rdev);
                Ok(InputPlace::Unique)
            }
        }
    }
    /// Whether two lent inputs are known for certain to be one input stream.
    pub(crate) fn same(one: &File, other: &File) -> io::Result<bool> {
        InputPlace::same_for(one, other, Host::current())
    }
    fn same_for(one: &File, other: &File, host: Host) -> io::Result<bool> {
        let (a, b) = (
            InputPlace::of_for(one, host)?,
            InputPlace::of_for(other, host)?,
        );
        Ok(match (a, b) {
            (InputPlace::Unique, _) | (_, InputPlace::Unique) => {
                one.as_raw_fd() == other.as_raw_fd()
            }
            #[cfg(target_os = "linux")]
            (InputPlace::OpenFile(a), InputPlace::OpenFile(b)) => {
                a == b && same_open_file(one, other)
            }
            (a, b) => a == b,
        })
    }
}
/// An output identity that can be compared by value once worked out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputKey {
    File(FileNode),
    Socket(FileNode),
    Pipe(PipePlace),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Terminal(TerminalPlace),
    #[cfg(target_os = "linux")]
    PtyMaster(libc::c_uint),
    #[cfg(target_os = "macos")]
    PtyMaster(PtyMasterName),
}
/// What a lent output refers to, used to keep stdout and stderr ordered when both go to one place.
///
/// Unlike [`InputPlace`], outputs hold no leftover bytes, so regular files (both `> log 2>&1` and `>> log 2>> log`)
/// and sockets match by device and inode on both Linux and macOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputPlace {
    Known(OutputKey),
    #[cfg(target_os = "linux")]
    OpenFile(FileNode),
    Unique,
}
impl OutputPlace {
    /// Whether two lent outputs go to the same terminal, pipe, socket, or regular file.
    pub(crate) fn same(one: &File, other: &File) -> io::Result<bool> {
        OutputPlace::same_for(one, other, Host::current())
    }
    fn of_for(file: &File, host: Host) -> io::Result<OutputPlace> {
        let meta = file.metadata()?;
        if wrong!(SharedInodesAreOne) {
            return Ok(match meta.ino() {
                0 => OutputPlace::Unique,
                ino => OutputPlace::Known(OutputKey::File(FileNode {
                    dev: meta.dev(),
                    ino,
                })),
            });
        }
        let kind = meta.file_type();
        let (dev, ino, rdev) = (meta.dev(), meta.ino(), meta.rdev());
        if kind.is_file() && ino != 0 {
            return Ok(OutputPlace::Known(OutputKey::File(FileNode { dev, ino })));
        }
        if kind.is_socket() && ino != 0 {
            return Ok(OutputPlace::Known(OutputKey::Socket(FileNode { dev, ino })));
        }
        if kind.is_fifo() && ino != 0 {
            return Ok(if can_write(file) {
                OutputPlace::Known(OutputKey::Pipe(PipePlace { dev, ino }))
            } else {
                OutputPlace::Unique
            });
        }
        if kind.is_char_device()
            && let Some(place) = output_terminal_place(file, dev, ino, rdev, host)
        {
            return Ok(place);
        }
        match host {
            #[cfg(target_os = "linux")]
            Host::Linux => Ok(OutputPlace::OpenFile(FileNode { dev, ino })),
            #[cfg(any(test, not(target_os = "linux")))]
            Host::Other => {
                let _ = (dev, ino, rdev);
                Ok(OutputPlace::Unique)
            }
        }
    }
    fn same_for(one: &File, other: &File, host: Host) -> io::Result<bool> {
        if wrong!(OutputsUseStrictRule) {
            return InputPlace::same_for(one, other, host);
        }
        let (a, b) = (
            OutputPlace::of_for(one, host)?,
            OutputPlace::of_for(other, host)?,
        );
        Ok(match (a, b) {
            (OutputPlace::Unique, _) | (_, OutputPlace::Unique) => {
                one.as_raw_fd() == other.as_raw_fd()
            }
            #[cfg(target_os = "linux")]
            (OutputPlace::OpenFile(a), OutputPlace::OpenFile(b)) => {
                a == b && same_open_file(one, other)
            }
            (a, b) => a == b,
        })
    }
}
fn access_mode(file: &File) -> Option<libc::c_int> {
    // SAFETY: `F_GETFL` only inspects the open file's status flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    if (flags & libc::O_PATH) != 0 {
        return None;
    }
    Some(flags & libc::O_ACCMODE)
}
fn can_read(file: &File) -> bool {
    matches!(access_mode(file), Some(libc::O_RDONLY | libc::O_RDWR))
}
fn can_write(file: &File) -> bool {
    matches!(access_mode(file), Some(libc::O_WRONLY | libc::O_RDWR))
}
/// Whether two open descriptors refer to the exact same open file description.
#[cfg(target_os = "linux")]
pub(crate) fn same_open_file(one: &File, other: &File) -> bool {
    #[cfg(test)]
    note_host_call();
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
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_tty(file: &File) -> bool {
    // SAFETY: `isatty` only inspects whether an open descriptor refers to a terminal.
    unsafe { libc::isatty(file.as_raw_fd()) == 1 }
}
#[cfg(target_os = "linux")]
fn input_terminal_place(
    file: &File,
    dev: u64,
    ino: u64,
    rdev: u64,
    host: Host,
) -> Option<InputPlace> {
    if pty_master_number(file).is_some() {
        return Some(match host {
            Host::Linux => InputPlace::OpenFile(FileNode { dev, ino }),
            #[cfg(test)]
            Host::Other => InputPlace::Unique,
        });
    }
    if ino == 0 || !is_tty(file) {
        return None;
    }
    let tty = terminal_device(file)?;
    Some(InputPlace::Known(InputKey::Terminal(TerminalPlace {
        dev,
        ino,
        rdev,
        tty,
    })))
}
#[cfg(target_os = "linux")]
fn output_terminal_place(
    file: &File,
    dev: u64,
    ino: u64,
    rdev: u64,
    host: Host,
) -> Option<OutputPlace> {
    if let Some(ptn) = pty_master_number(file) {
        return Some(OutputPlace::Known(OutputKey::PtyMaster(ptn)));
    }
    if ino == 0 || !is_tty(file) {
        return None;
    }
    let tty = match host {
        Host::Linux => terminal_device(file)?,
        #[cfg(test)]
        Host::Other => 0,
    };
    Some(OutputPlace::Known(OutputKey::Terminal(TerminalPlace {
        dev,
        ino,
        rdev,
        tty,
    })))
}
#[cfg(target_os = "linux")]
fn pty_master_number(file: &File) -> Option<libc::c_uint> {
    let mut number: libc::c_uint = 0;
    // SAFETY: `file` is open and `TIOCGPTN` writes a `c_uint` pseudoterminal number.
    let ok = unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGPTN, &mut number) };
    (ok == 0).then_some(number)
}
#[cfg(target_os = "linux")]
fn terminal_device(file: &File) -> Option<libc::c_uint> {
    let mut dev: libc::c_uint = 0;
    // SAFETY: `file` is open and `TIOCGDEV` writes its terminal device number into `dev`.
    let ok = unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGDEV, &mut dev) };
    (ok == 0).then_some(dev)
}
#[cfg(target_os = "macos")]
fn input_terminal_place(
    file: &File,
    dev: u64,
    ino: u64,
    rdev: u64,
    _host: Host,
) -> Option<InputPlace> {
    if let Some(name) = pty_master_name(file) {
        return Some(InputPlace::Known(InputKey::PtyMaster(name)));
    }
    if ino == 0 || !is_tty(file) || !is_concrete_terminal(file) {
        return None;
    }
    Some(InputPlace::Known(InputKey::Terminal(TerminalPlace {
        dev,
        ino,
        rdev,
    })))
}
#[cfg(target_os = "macos")]
fn output_terminal_place(
    file: &File,
    dev: u64,
    ino: u64,
    rdev: u64,
    _host: Host,
) -> Option<OutputPlace> {
    if let Some(name) = pty_master_name(file) {
        return Some(OutputPlace::Known(OutputKey::PtyMaster(name)));
    }
    if ino == 0 || !is_tty(file) {
        return None;
    }
    Some(OutputPlace::Known(OutputKey::Terminal(TerminalPlace {
        dev,
        ino,
        rdev,
    })))
}
#[cfg(target_os = "macos")]
fn pty_master_name(file: &File) -> Option<PtyMasterName> {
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
    Some(PtyMasterName(name))
}
#[cfg(target_os = "macos")]
fn is_concrete_terminal(file: &File) -> bool {
    let mut buf = [0u8; 256];
    // SAFETY: `file` is open and `ttyname_r` writes a NUL-terminated device name into `buf`.
    let rc = unsafe {
        libc::ttyname_r(
            file.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc != 0 {
        return false;
    }
    let Ok(name) = std::ffi::CStr::from_bytes_until_nul(&buf) else {
        return false;
    };
    let bytes = name.to_bytes();
    bytes.starts_with(b"/dev/") && bytes != b"/dev/tty" && bytes != b"/dev/console"
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn input_terminal_place(
    _file: &File,
    _dev: u64,
    _ino: u64,
    _rdev: u64,
    _host: Host,
) -> Option<InputPlace> {
    None
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn output_terminal_place(
    _file: &File,
    _dev: u64,
    _ino: u64,
    _rdev: u64,
    _host: Host,
) -> Option<OutputPlace> {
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
    /// One whose thread is over when this one is.
    #[cfg(test)]
    pub fn with_a_slow_one(thread: JoinHandle<()>) -> Lenders {
        let desk = Arc::default();
        Lenders {
            stdout: Some(Lender { desk, thread }),
            ..Lenders::default()
        }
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
    /// The stream whose write is in hand, until its answer has gone out.
    answering: Option<Arc<File>>,
    /// Who hears about the write that the thread is in. Nobody any more, if it was cut.
    writing: Option<ReplyTo>,
    /// The thread is in a write, whoever hears of it.
    busy: bool,
    /// From now on, nothing is written any more.
    cut: bool,
    over: bool,
}
impl Now {
    /// Where a `Close` of `to` has to stand: behind the last write of `to` still here, or `None` if there is none.
    fn close_place(&self, to: &Arc<File>) -> Option<usize> {
        let in_line = self
            .line
            .iter()
            .rposition(|errand| errand.from.is_some() && Arc::ptr_eq(&errand.to, to));
        if let Some(last) = in_line {
            return Some(last.saturating_add(1));
        }
        let in_hand = self
            .answering
            .as_ref()
            .is_some_and(|one| Arc::ptr_eq(one, to));
        in_hand.then_some(0)
    }
}
struct Errand {
    to: Arc<File>,
    /// Without them, the kernel uses this stream no more.
    from: Option<GuestBuf>,
    reply: ReplyTo,
}

impl Desk {
    pub fn send(&self, to: Arc<File>, from: GuestBuf, reply: ReplyTo) {
        self.put(Errand {
            to,
            from: Some(from),
            reply,
        });
    }
    /// Answered at once if nothing of `to` is in line, and otherwise after what `to` sent before.
    pub fn close(&self, to: Arc<File>, reply: ReplyTo) {
        let mut now = lock(&self.now);
        if now.cut {
            drop(now);
            Errand {
                to,
                from: None,
                reply,
            }
            .cut();
            return;
        }
        let place = if wrong!(CloseStandsBehindOtherStreams) {
            Some(now.line.len())
        } else {
            now.close_place(&to)
        };
        let place = place.filter(|_| !wrong!(CloseOvertakesOwnWrite));
        match place {
            Some(at) => {
                now.line.insert(
                    at,
                    Errand {
                        to,
                        from: None,
                        reply,
                    },
                );
                self.changed.notify_all();
            }
            None => {
                drop(now);
                reply.send(went(Ok(0)));
            }
        }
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
        let mut now = lock(&self.now);
        now.busy = false;
        now.answering = None;
        drop(now);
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
        if reply.is_none() {
            now.answering = None;
        }
        drop(now);
        if let Some(reply) = reply {
            reply.send(went(done));
            lock(&self.now).answering = None;
        }
    }
    /// What to write. None once the machine is over.
    fn next(&self) -> Option<(Arc<File>, GuestBuf)> {
        let mut now = lock(&self.now);
        loop {
            match now.line.pop_front() {
                Some(Errand { to, from, reply }) => match from {
                    Some(from) => {
                        now.answering = Some(to.clone());
                        now.writing = Some(reply);
                        now.busy = true;
                        return Some((to, from));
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
        let done = self.from.map(|_| refused(HostError::Closed));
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
        fn close(&self, to: &Arc<File>, slot: u32) {
            self.lender
                .desk
                .close(to.clone(), self.kernel.reply_to(slot));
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
        lending.close(&other, 3);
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
    /// A failed start doesn't stand in line behind other streams.
    #[test]
    fn a_close_passes_another_streams_stuck_write() {
        let lending = Lending::new();
        let ((file, mut reader), (other, _), (third, _)) = (lent(), lent(), lent());
        lending.hang(&file, &mut reader);
        lending.close(&other, 1);
        assert_eq!(
            lending.kernel.hears_within(Duration::ZERO),
            Some((1, 0, None)),
            "a close with nothing in line waits behind another stream"
        );
        lending.send(&file, 2, b"tail");
        lending.close(&third, 3);
        assert_eq!(
            lending.kernel.hears_within(Duration::ZERO),
            Some((3, 0, None)),
            "a close with nothing in line waits behind another stream"
        );
        let mut all = vec![0; MUCH - 1 + 4];
        reader.read_exact(&mut all).unwrap();
        assert_eq!(all[MUCH - 1..], *b"tail");
        assert_eq!(lending.kernel.hears(), (0, MUCH as u64, None));
        assert_eq!(lending.kernel.hears(), (2, 4, None));
        assert!(lending.lender.end(), "it has nothing to do");
    }
    /// What a stream itself wrote still goes out before its `Close` is answered, in order.
    #[test]
    fn a_close_waits_for_its_own_stuck_write() {
        let lending = Lending::new();
        let ((file, mut reader), (other, mut other_reader), (third, mut third_reader)) =
            (lent(), lent(), lent());
        lending.hang(&file, &mut reader);
        lending.send(&other, 1, &[b'y'; MUCH]);
        lending.close(&file, 2);
        assert_eq!(
            lending.kernel.hears_within(Duration::from_millis(200)),
            None,
            "a close passed its own stuck write"
        );
        let mut first = vec![0; MUCH - 1];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(lending.kernel.hears(), (0, MUCH as u64, None));
        assert_eq!(
            lending.kernel.hears(),
            (2, 0, None),
            "a close waited behind another stream once its own write ended"
        );
        // `other`'s write is now stuck in hand; queue `third`'s write and close behind it.
        other_reader.read_exact(&mut [0]).unwrap();
        lending.send(&third, 3, b"mine");
        lending.close(&third, 4);
        assert_eq!(
            lending.kernel.hears_within(Duration::from_millis(200)),
            None,
            "a close passed its own stuck write"
        );
        other_reader.read_exact(&mut first).unwrap();
        assert_eq!(lending.kernel.hears(), (1, MUCH as u64, None));
        assert_eq!(lending.kernel.hears(), (3, 4, None));
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        let mut got = [0; 4];
        third_reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"mine");
        assert!(lending.lender.end(), "it has nothing to do");
    }
    /// The kernel hears of all of it at once, though the write goes on.
    #[test]
    fn a_write_that_hangs_can_be_cut() {
        let lending = Lending::new();
        let (file, mut reader) = lent();
        lending.hang(&file, &mut reader);
        lending.send(&file, 1, b"behind it");
        lending.close(&file, 2);
        lending.lender.desk.cut();
        assert_eq!(lending.kernel.hears(), (0, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        // Whoever refuses this stops the kernel.
        assert_eq!(lending.kernel.hears(), (2, 0, None), "a close always works");
        // And so is everything that comes later.
        lending.send(&file, 3, b"too late");
        lending.close(&file, 4);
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

        // Pipes: clones match, distinct pipes and opposite ends don't.
        let ((one, reader), (other, _)) = (lent(), lent());
        assert!(OutputPlace::same(&one, &one.try_clone().unwrap()).unwrap());
        assert!(!OutputPlace::same(&one, &other).unwrap());
        let reader = File::from(OwnedFd::from(reader));
        assert!(InputPlace::same(&reader, &reader.try_clone().unwrap()).unwrap());
        assert!(
            !InputPlace::same(&reader, &one).unwrap(),
            "read and write ends of a pipe"
        );
        assert!(
            !OutputPlace::same(&reader, &one).unwrap(),
            "read and write ends of a pipe"
        );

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
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap()
        };
        let (fifo_a1, fifo_a2, fifo_b1) =
            (open_fifo(&fifo_a), open_fifo(&fifo_a), open_fifo(&fifo_b));
        let fifo_a_ro = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_a)
            .unwrap();
        std::fs::remove_file(&fifo_a).unwrap();
        std::fs::remove_file(&fifo_b).unwrap();
        assert!(OutputPlace::same(&fifo_a1, &fifo_a1.try_clone().unwrap()).unwrap());
        assert!(
            OutputPlace::same(&fifo_a1, &fifo_a2).unwrap(),
            "same fifo opened twice"
        );
        assert!(
            InputPlace::same(&fifo_a1, &fifo_a_ro).unwrap(),
            "same fifo opened for reading"
        );
        assert!(!OutputPlace::same(&fifo_a1, &fifo_b1).unwrap(), "two fifos");
        assert!(!InputPlace::same(&fifo_a1, &fifo_b1).unwrap(), "two fifos");

        // Regular files: outputs match by inode (both clones and separate opens); inputs match only one open file on Linux.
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
        let file_a1_clone = file_a1.try_clone().unwrap();
        let file_a2 = File::open(&path_a).unwrap();
        let file_b1 = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path_b)
            .unwrap();
        std::fs::remove_file(&path_a).unwrap();
        std::fs::remove_file(&path_b).unwrap();
        assert!(OutputPlace::same(&file_a1, &file_a1_clone).unwrap());
        assert!(
            OutputPlace::same(&file_a1, &file_a2).unwrap(),
            "same file opened twice as output"
        );
        assert!(
            !OutputPlace::same(&file_a1, &file_b1).unwrap(),
            "two regular files"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            InputPlace::same(&file_a1, &file_a1_clone).unwrap(),
            same_open_file(&file_a1, &file_a1_clone),
            "cloned regular file as input"
        );
        assert!(
            !InputPlace::same_for(&file_a1, &file_a1_clone, Host::Other).unwrap(),
            "cloned regular file is separate on Mac branch for inputs"
        );
        assert!(
            !InputPlace::same(&file_a1, &file_a2).unwrap(),
            "separate opens of one regular file stay separate inputs"
        );
        assert!(
            !InputPlace::same(&file_a1, &file_b1).unwrap(),
            "two regular files"
        );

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
            OutputPlace::same(&slave_a1, &slave_a1.try_clone().unwrap()).unwrap(),
            "cloned terminal slave"
        );
        assert!(
            InputPlace::same(&slave_a1, &slave_a1.try_clone().unwrap()).unwrap(),
            "cloned terminal slave"
        );
        assert!(
            OutputPlace::same(&slave_a1, &slave_a2).unwrap(),
            "one terminal opened twice by its name"
        );
        assert!(
            InputPlace::same(&slave_a1, &slave_a2).unwrap(),
            "one terminal opened twice by its name"
        );
        assert!(
            !OutputPlace::same(&slave_a1, &slave_b).unwrap(),
            "two terminal slaves"
        );
        assert!(
            !InputPlace::same(&slave_a1, &slave_b).unwrap(),
            "two terminal slaves"
        );
        let master_clone = master_a.try_clone().unwrap();
        assert!(
            OutputPlace::same(&master_a, &master_clone).unwrap(),
            "cloned ptmx master as output"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            InputPlace::same(&master_a, &master_clone).unwrap(),
            same_open_file(&master_a, &master_clone),
            "cloned ptmx master as input"
        );
        #[cfg(target_os = "macos")]
        assert!(
            InputPlace::same(&master_a, &master_clone).unwrap(),
            "cloned ptmx master as input"
        );
        assert!(
            !OutputPlace::same(&master_a, &slave_a1).unwrap(),
            "ptmx master and its slave"
        );
        assert!(
            !InputPlace::same(&master_a, &slave_a1).unwrap(),
            "ptmx master and its slave"
        );

        // Sockets: distinct connections or socketpair ends don't match; clones match for outputs (and on Linux for inputs).
        let listens = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listens.local_addr().unwrap();
        let [one, other] = [(); 2].map(|()| TcpStream::connect(to).unwrap());
        let [one, other] = [one, other].map(|it| File::from(OwnedFd::from(it)));
        assert!(!OutputPlace::same(&one, &other).unwrap(), "two connections");
        assert!(!InputPlace::same(&one, &other).unwrap(), "two connections");
        let (unix_a, unix_b) = UnixStream::pair().unwrap();
        let [unix_a, unix_b] = [unix_a, unix_b].map(|it| File::from(OwnedFd::from(it)));
        assert!(
            !OutputPlace::same(&unix_a, &unix_b).unwrap(),
            "two ends of a unix pair"
        );
        assert!(
            !InputPlace::same(&unix_a, &unix_b).unwrap(),
            "two ends of a unix pair"
        );
        let unix_clone = unix_a.try_clone().unwrap();
        assert!(
            OutputPlace::same(&unix_a, &unix_clone).unwrap(),
            "cloned unix socket as output"
        );
        assert!(
            OutputPlace::same_for(&unix_a, &unix_clone, Host::Other).unwrap(),
            "cloned unix socket as output on Mac branch"
        );
        assert!(
            !InputPlace::same_for(&unix_a, &unix_clone, Host::Other).unwrap(),
            "cloned unix socket stays separate on Mac branch for inputs"
        );
        #[cfg(target_os = "linux")]
        {
            let one_clone = one.try_clone().unwrap();
            assert!(
                OutputPlace::same(&one, &one_clone).unwrap(),
                "cloned tcp socket as output"
            );
            assert_eq!(
                InputPlace::same(&one, &one_clone).unwrap(),
                same_open_file(&one, &one_clone),
                "cloned tcp socket as input"
            );
            assert_eq!(
                InputPlace::same(&unix_a, &unix_clone).unwrap(),
                same_open_file(&unix_a, &unix_clone),
                "cloned unix socket as input"
            );
        }

        // Directories opened twice are not treated as one stream.
        let dir_a = File::open(std::env::temp_dir()).unwrap();
        let dir_b = File::open(std::env::temp_dir()).unwrap();
        assert!(
            !OutputPlace::same(&dir_a, &dir_b).unwrap(),
            "two opens of a directory"
        );
        assert!(
            !InputPlace::same(&dir_a, &dir_b).unwrap(),
            "two opens of a directory"
        );
    }
    /// Two descriptors that share a device and inode number without referring to one stream (cloning devices like `/dev/ptmx`,
    /// non-terminal character devices like `/dev/null`, and anonymous descriptors like `eventfd`) must not count as one.
    #[test]
    fn files_that_share_an_inode_are_not_one() {
        let ((first_master, _first_slave, _), (second_master, _second_slave, _)) =
            (pty_pair(), pty_pair());
        assert!(
            !OutputPlace::same(&first_master, &second_master).unwrap(),
            "different files with the same inode look like one"
        );
        assert!(
            !InputPlace::same(&first_master, &second_master).unwrap(),
            "different files with the same inode look like one"
        );
        let first_clone = first_master.try_clone().unwrap();
        assert!(
            OutputPlace::same(&first_master, &first_clone).unwrap(),
            "cloned ptmx master"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            InputPlace::same(&first_master, &first_clone).unwrap(),
            same_open_file(&first_master, &first_clone),
            "cloned ptmx master"
        );
        #[cfg(target_os = "macos")]
        assert!(
            InputPlace::same(&first_master, &first_clone).unwrap(),
            "cloned ptmx master"
        );

        let (null_one, null_two) = (
            File::open("/dev/null").unwrap(),
            File::open("/dev/null").unwrap(),
        );
        assert!(
            !OutputPlace::same(&null_one, &null_two).unwrap(),
            "different files with the same inode look like one"
        );
        assert!(
            !InputPlace::same(&null_one, &null_two).unwrap(),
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
                !OutputPlace::same(&ev_one, &ev_two).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !InputPlace::same(&ev_one, &ev_two).unwrap(),
                "different files with the same inode look like one"
            );
            let ev_clone = ev_one.try_clone().unwrap();
            assert_eq!(
                OutputPlace::same(&ev_one, &ev_clone).unwrap(),
                same_open_file(&ev_one, &ev_clone),
                "cloned eventfd"
            );
            assert_eq!(
                InputPlace::same(&ev_one, &ev_clone).unwrap(),
                same_open_file(&ev_one, &ev_clone),
                "cloned eventfd"
            );

            let (timer_one, timer_two) = (new_timerfd(), new_timerfd());
            assert!(
                !OutputPlace::same(&timer_one, &timer_two).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !InputPlace::same(&timer_one, &timer_two).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !OutputPlace::same(&ev_one, &timer_one).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !InputPlace::same(&ev_one, &timer_one).unwrap(),
                "different files with the same inode look like one"
            );

            let (ep_one, ep_two) = (new_epoll(), new_epoll());
            assert!(
                !OutputPlace::same(&ep_one, &ep_two).unwrap(),
                "different files with the same inode look like one"
            );
            assert!(
                !InputPlace::same(&ep_one, &ep_two).unwrap(),
                "different files with the same inode look like one"
            );

            let null_clone = null_one.try_clone().unwrap();
            assert_eq!(
                OutputPlace::same(&null_one, &null_clone).unwrap(),
                same_open_file(&null_one, &null_clone),
                "cloned /dev/null"
            );
            assert_eq!(
                InputPlace::same(&null_one, &null_clone).unwrap(),
                same_open_file(&null_one, &null_clone),
                "cloned /dev/null"
            );
        }
    }
    /// `> log 2>&1` (cloned open file) and `>> log 2>> log` (same file opened twice) stay one output stream on both
    /// Linux and macOS (`Host::Other`), while inputs stay strict.
    #[test]
    fn outputs_to_one_file_are_one_stream() {
        let pid = std::process::id();
        let path_a = std::env::temp_dir().join(format!("carrick-stdio-out-a-{pid}"));
        let path_b = std::env::temp_dir().join(format!("carrick-stdio-out-b-{pid}"));
        drop(std::fs::remove_file(&path_a));
        drop(std::fs::remove_file(&path_b));
        let write_one = File::options()
            .write(true)
            .create_new(true)
            .open(&path_a)
            .unwrap();
        let write_clone = write_one.try_clone().unwrap();
        let append_one = File::options().append(true).open(&path_a).unwrap();
        let append_two = File::options().append(true).open(&path_a).unwrap();
        let read_one = File::open(&path_a).unwrap();
        let read_two = File::open(&path_a).unwrap();
        let other_file = File::options()
            .write(true)
            .create_new(true)
            .open(&path_b)
            .unwrap();
        std::fs::remove_file(&path_a).unwrap();
        std::fs::remove_file(&path_b).unwrap();

        let (unix_a, unix_b) = UnixStream::pair().unwrap();
        let [unix_a, unix_b] = [unix_a, unix_b].map(|it| File::from(OwnedFd::from(it)));
        let unix_clone = unix_a.try_clone().unwrap();

        #[cfg(target_os = "linux")]
        let hosts = [("linux", Host::Linux), ("mac-branch", Host::Other)];
        #[cfg(not(target_os = "linux"))]
        let hosts = [("current", Host::current())];

        for (label, host) in hosts {
            assert!(
                OutputPlace::same_for(&write_one, &write_clone, host).unwrap(),
                "{label}: outputs to the same file became two streams (> log 2>&1)"
            );
            assert!(
                OutputPlace::same_for(&append_one, &append_two, host).unwrap(),
                "{label}: outputs to the same file became two streams (>> log 2>> log)"
            );
            assert!(
                !OutputPlace::same_for(&write_one, &other_file, host).unwrap(),
                "{label}: two distinct output files matched as one stream"
            );
            assert!(
                OutputPlace::same_for(&unix_a, &unix_clone, host).unwrap(),
                "{label}: cloned unix socket output became two streams"
            );
            assert!(
                !OutputPlace::same_for(&unix_a, &unix_b, host).unwrap(),
                "{label}: two ends of a unix pair matched as one output stream"
            );
            assert!(
                !InputPlace::same_for(&read_one, &read_two, host).unwrap(),
                "{label}: separate opens of one file must stay separate inputs"
            );
        }
        assert!(
            !InputPlace::same_for(&read_one, &read_one.try_clone().unwrap(), Host::Other).unwrap(),
            "mac-branch: cloned regular file must stay separate inputs"
        );
        assert!(
            !InputPlace::same_for(&unix_a, &unix_clone, Host::Other).unwrap(),
            "mac-branch: cloned unix socket must stay separate inputs"
        );
    }

    /// A lent non-blocking named pipe whose reader leaves reports `Closed`, both when full and waiting and before a write.
    #[test]
    fn a_named_pipe_whose_reader_has_gone_ends_the_write() {
        const WAIT: Duration = Duration::from_secs(3);
        let make_fifo = |tag: &str| {
            let path =
                std::env::temp_dir().join(format!("carrick-stdio-{tag}-{}", std::process::id()));
            drop(std::fs::remove_file(&path));
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_path` is NUL-terminated and creates a temporary FIFO for this test.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
            assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
            let reader = File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap();
            let writer = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap();
            std::fs::remove_file(&path).unwrap();
            (reader, Arc::new(writer))
        };

        // Reader leaves while a write to the full non-blocking FIFO is waiting in `until_ready`.
        {
            let lending = Lending::new();
            let (reader, writer) = make_fifo("fifo-out-during");
            lending.send(&writer, 0, &[b'x'; MUCH]);
            let (0, there, None) = lending.kernel.hears() else {
                panic!("a new named pipe takes something")
            };
            assert!(there < MUCH as u64, "a named pipe that holds {there} bytes");
            lending.send(&writer, 1, b"waits");
            assert_eq!(
                lending.kernel.hears_within(Duration::from_millis(50)),
                None,
                "nobody has read or closed the named pipe"
            );
            drop(reader);
            let got = lending.kernel.hears_within(WAIT);
            assert_eq!(
                got,
                Some((1, 0, CLOSED)),
                "a lent named pipe output didn't hear that its reader went"
            );
            assert!(lending.lender.end(), "it has nothing left to do");
        }

        // Reader is already gone before the write starts.
        {
            let lending = Lending::new();
            let (reader, writer) = make_fifo("fifo-out-before");
            drop(reader);
            lending.send(&writer, 2, b"gone");
            assert_eq!(
                lending.kernel.hears_within(WAIT),
                Some((2, 0, CLOSED)),
                "a lent named pipe output didn't report a reader that left before the write"
            );
            assert!(lending.lender.end(), "it has nothing left to do");
        }
    }
}
