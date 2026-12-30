//! Hears of each call that a program in a container makes, and lets it through: seccomp_unotify(2). Or it does something about one of
//! them: [`Does`].
//!
//! **Nothing of ours is beside the program.** It is process 1, all others are its own, and its signals reach nobody else. So
//! `refuses calls` makes the filter and sends its descriptor out here, through a Unix socket that only this container has.
//! `sendmsg` with that socket is the one call that its filter lets through unheard. The socket is gone once the program starts.
//!
//! If nobody listened any more, Linux would refuse each call with ENOSYS, and the program would go on with that. So the descriptor
//! stays open until the container has been ended.

use crate::folder::Folder;
use carrick_wire::wrong;
use std::{
    collections::BTreeMap,
    fs, io,
    mem::zeroed,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    ptr, thread,
    time::{Duration, Instant},
};

/// So long somebody waits for `refuses` to come. Docker makes the container in that time, which can take seconds on a busy machine.
const COMES: Duration = Duration::from_secs(120);
/// So long somebody listens to a program that comes to an end. `pingpong` takes longest: each of its 480,000 calls wakes the listener,
/// and on one of GitHub's machines 40 s weren't enough. Docker's own limit for a run is a little longer, so the listener says what was
/// wrong.
pub const TO_THE_END: Duration = Duration::from_secs(110);
/// And so long to one of `refused::MILLIONS`. Nobody waits for its end.
pub const A_WHILE: Duration = Duration::from_secs(40);

/// More than Linux has calls. To any number from here on it says ENOSYS anyway, so nobody has to refuse it that.
const CALLS: u32 = 1024;

/// The socket of one container.
#[derive(Debug)]
pub struct Ear {
    folder: Folder,
    socket: UnixListener,
    /// So long it waits for somebody to come.
    comes: Duration,
}
/// The calls that somebody made, of those that Linux may have.
#[derive(Debug)]
pub struct Heard {
    /// Each one's number, and how often it came.
    pub calls: BTreeMap<u32, u32>,
    /// How many came from another process than the first. Only [`Does::Kills`] counts them.
    pub of_others: u32,
    /// It still made calls when the time was over.
    pub late: bool,
    /// The call that was refused, or before which somebody was killed. None if that one never came.
    pub hit: Option<u32>,
}
/// What the listener does beside listening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    Nothing,
    /// Linux doesn't have this call: whoever makes it hears ENOSYS.
    Without(u32),
    /// There is no memory for this call when it comes for this time, the first being 1: ENOMEM.
    NoMemory {
        call: u32,
        time: u32,
    },
    /// Whoever isn't the first process and makes this one of all their calls is killed before it, with all its threads. The first is 1. With 0
    /// nobody is, and their calls are only counted.
    Kills {
        time: u32,
    },
    /// The same, but it's held before that call until somebody has made this one too, and that has been let through. Otherwise that caller may
    /// still wait for the listener, who does nothing else until the kill is done.
    KillsOnce {
        time: u32,
        heard: u32,
    },
}
/// Whom the listener wants to be ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whom {
    /// All of the container.
    All,
    /// The process with this number in the container.
    One(u32),
}

/// The container ended before whoever killed one of its processes could say how it went. This can be because of that kill: if the first
/// process ends when it loses a child, Linux ends all others too, and whoever killed the child is one of them (#5205).
pub fn cut_off(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, why)
}
fn was_cut_off(why: &io::Error) -> bool {
    why.kind() == io::ErrorKind::ConnectionAborted
}

/// `ear` listens for so long to what `run` starts, which gets the path of the socket. The time begins when the program does. `run` comes
/// back once nobody of the container is there any more. The program finds `input` on its descriptor 0, or the null device. `end` has to
/// end the container, as in [`Ear::listen`], or one process of it. If the container ended before it knew about that one, it says so with
/// [`cut_off`].
pub fn while_it_runs<T>(
    ear: Ear,
    most: Duration,
    does: Does,
    input: Option<OwnedFd>,
    end: impl Fn(Whom) -> io::Result<()> + Send,
    run: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<(T, Heard)> {
    let socket = ear.path();
    thread::scope(|scope| {
        let hears = scope.spawn(|| ear.listen(most, does, input, end));
        let ran = run(&socket);
        // If `refuses` never called, nobody will any more. This tells the listener, who would wait for the whole time otherwise. If it did
        // call, the socket is gone.
        if !wrong!(NobodyHangsUp) {
            drop(UnixStream::connect(&socket))
        }
        let heard = hears.join().expect("the listener doesn't panic");
        // If the container never came, only `run` knows why. If the listener failed, that is why the program ended as it did.
        if wrong!(TheReasonIsLost) {
            let heard = heard?;
            return Ok((ran?, heard));
        }
        Ok((ran?, heard?))
    })
}

impl Ear {
    pub fn new() -> io::Result<Ear> {
        let folder = Folder::new("ear")?;
        let socket = UnixListener::bind(folder.join("socket"))?;
        Ok(Ear {
            folder,
            socket,
            comes: COMES,
        })
    }
    pub fn path(&self) -> PathBuf {
        self.folder.join("socket")
    }
    /// Listens until all processes of the container have ended. If that takes longer than `most` from the moment when it came, or
    /// something goes wrong, `end` has to end them. Until it has, they wait, and none hears an answer.
    pub fn listen(
        self,
        most: Duration,
        does: Does,
        input: Option<OwnedFd>,
        end: impl Fn(Whom) -> io::Result<()>,
    ) -> io::Result<Heard> {
        let begins = Instant::now();
        let comes = if wrong!(DockersTimeCountsToo) {
            most
        } else {
            self.comes
        };
        let ends_all = || match end(Whom::All) {
            // If it has ended by itself, there is nothing to end.
            Ok(()) | Err(_) => {}
        };
        let filter = (self.filter(begins + comes)).inspect_err(|_| ends_all())?;
        let begins = if wrong!(DockersTimeCountsToo) {
            begins
        } else {
            Instant::now()
        };
        let heard = hear(&filter, begins + most, does, input, |whom| {
            end(Whom::One(whom))
        });
        if !matches!(&heard, Ok(heard) if !heard.late) {
            // Without it the program would hear ENOSYS.
            let still = Some(filter).filter(|_| !wrong!(TheListenerLetsGoFirst));
            ends_all();
            drop(still)
        }
        heard
    }
    /// Takes one descriptor, from the first one who comes. Then nobody can come any more.
    fn filter(self, until: Instant) -> io::Result<OwnedFd> {
        if waits(self.socket.as_raw_fd(), until)?.is_none() {
            return Err(io::Error::other("`refuses` hasn't called"));
        }
        let (caller, _) = self.socket.accept()?;
        if waits(caller.as_raw_fd(), until)?.is_none() {
            return Err(io::Error::other("`refuses` has sent no descriptor"));
        }
        a_descriptor(&caller)
    }
}

/// What poll(2) says of it, or `None` if the time is over first.
fn waits(whom: RawFd, until: Instant) -> io::Result<Option<i16>> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        let mut poll = libc::pollfd {
            fd: whom,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: it is one `pollfd`, and it outlives the call.
        match unsafe { libc::poll(&raw mut poll, 1, left.as_millis() as i32 + 1) } {
            0 => {}
            1 => return Ok(Some(poll.revents)),
            _ => match io::Error::last_os_error() {
                why if why.kind() == io::ErrorKind::Interrupted => {}
                why => return Err(why),
            },
        }
    }
}

/// The one that comes with the next byte: unix(7) and cmsg(3).
fn a_descriptor(from: &UnixStream) -> io::Result<OwnedFd> {
    let mut byte = 0u8;
    let mut data = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    // Aligned as a `cmsghdr`, and with room for one descriptor.
    let mut control = [0u64; 4];
    // SAFETY: all of it is numbers and pointers, and those may be 0.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut data;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: the message and all that it points to outlive the call.
    let got = unsafe { libc::recvmsg(from.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) };
    // SAFETY: Linux has filled in the message.
    let first = unsafe { libc::CMSG_FIRSTHDR(&raw const message).as_ref() };
    // SAFETY: a number is all that this asks about.
    let one = unsafe { libc::CMSG_LEN(size_of::<RawFd>() as u32) } as usize;
    match first {
        Some(head)
            if got == 1
                && head.cmsg_level == libc::SOL_SOCKET
                && head.cmsg_type == libc::SCM_RIGHTS
                && head.cmsg_len == one =>
        {
            // SAFETY: behind this head is one descriptor, aligned, because the head is. It is new, and nobody else has it.
            Ok(unsafe {
                let it = libc::CMSG_DATA(head).cast::<RawFd>();
                OwnedFd::from_raw_fd(*it)
            })
        }
        _ => Err(io::Error::other(
            "`refuses` ended before it sent a descriptor",
        )),
    }
}

/// Lets every call through but those that it has to do something about, and counts them.
fn hear(
    filter: &OwnedFd,
    until: Instant,
    does: Does,
    mut input: Option<OwnedFd>,
    kill: impl Fn(u32) -> io::Result<()>,
) -> io::Result<Heard> {
    let mut hit = None;
    let mut calls = BTreeMap::new();
    let mut of_others = 0;
    let mut who = Who::default();
    // This one is to be killed, and waits here for a call of somebody else.
    let mut held = None;
    // The first one is the `execveat` with which `refuses` becomes the program.
    let mut started = false;
    let late = loop {
        match waits(filter.as_raw_fd(), until)? {
            None => break true,
            Some(ready) if ready & libc::POLLIN != 0 => {}
            // Nobody has this filter any more.
            Some(_) => break false,
        }
        // SAFETY: all of it is numbers. Linux wants them to be 0.
        let mut heard: libc::seccomp_notif = unsafe { zeroed() };
        if !tell(filter, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut heard)? {
            continue;
        }
        let call = heard.data.nr as u32;
        if started && call < CALLS {
            *calls.entry(call).or_insert(0) += 1
        }
        let refuses = match does {
            _ if !started => None,
            Does::Without(without) if call == without && !wrong!(NobodyIsRefused) => {
                Some(libc::ENOSYS)
            }
            Does::NoMemory { call: its, time }
                if call == its && calls.get(&its) == Some(&time) && !wrong!(MemoryNeverRunsOut) =>
            {
                Some(libc::ENOMEM)
            }
            Does::Nothing
            | Does::Without(_)
            | Does::NoMemory { .. }
            | Does::Kills { .. }
            | Does::KillsOnce { .. } => None,
        };
        let kills = match does {
            Does::Kills { time } => Some((time, None)),
            Does::KillsOnce { time, heard } => Some((time, Some(heard))),
            Does::Nothing | Does::Without(_) | Does::NoMemory { .. } => None,
        };
        let is_due = |calls: &BTreeMap<_, _>| {
            let first = kills.and_then(|(_, first)| first);
            first.is_none_or(|first| calls.contains_key(&first))
        };
        if let Some((time, _)) = kills
            && let Some(other) = who.is_not_the_first(filter, &heard)?
        {
            of_others += 1;
            if of_others == time && !wrong!(NobodyIsKilled) {
                if is_due(&calls) {
                    hit = is_killed(filter, &heard, &kill, other)?
                } else {
                    held = Some((heard, other))
                }
                continue;
            }
        }
        started = true;
        // Nobody else keeps it, so whoever writes into it hears when the program has gone.
        if let Some(input) = input.take().filter(|_| !wrong!(WhoIsHeardHasNoInput)) {
            becomes_its_input(filter, heard.id, &input)?
        }
        let mut answer = libc::seccomp_notif_resp {
            id: heard.id,
            val: 0,
            error: 0,
            flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
        };
        if let Some(why) = refuses {
            (answer.error, answer.flags) = (-why, 0)
        }
        // Whoever was killed meanwhile has heard nothing.
        let hears = tell(filter, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut answer)?;
        if refuses.is_some() && hears {
            hit = Some(call)
        }
        if let Some((heard, other)) = held.take_if(|_| is_due(&calls)) {
            hit = is_killed(filter, &heard, &kill, other)?
        }
    };
    Ok(Heard {
        calls,
        of_others,
        late,
        hit,
    })
}
/// Kills whoever waits with this call. Says before which call that was, or `None` if somebody else was faster.
fn is_killed(
    filter: &OwnedFd,
    heard: &libc::seccomp_notif,
    kill: &impl Fn(u32) -> io::Result<()>,
    whom: u32,
) -> io::Result<Option<u32>> {
    let call = Some(heard.data.nr as u32);
    match kill(whom) {
        // It hears no answer any more.
        Ok(()) => Ok(call),
        Err(why) if still_waits(filter, heard)? => Err(why),
        // It was held here until its container ended, so it never made this call.
        Err(why) if was_cut_off(&why) && !wrong!(ACutKillTookNothing) => Ok(call),
        // Somebody else had ended it before we came.
        Err(_) => Ok(None),
    }
}
/// Whether whoever made this call is still there, and hears its answer.
fn still_waits(filter: &OwnedFd, heard: &libc::seccomp_notif) -> io::Result<bool> {
    let mut id = heard.id;
    tell(filter, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id)
}
/// Tells the run's first process from all others.
#[derive(Default)]
struct Who {
    /// At which place of the line `NStgid` the run's numbers are, counted from 0, and the first process's number there.
    /// In a container that is 1; directly on the host it is whoever became the program.
    first: Option<(usize, u32)>,
}
impl Who {
    /// The number that a caller has in its run, if it isn't the first process and still waits for its answer. A process has one number
    /// in each namespace that it is in, and the innermost comes last: proc_pid_status(5).
    fn is_not_the_first(
        &mut self,
        filter: &OwnedFd,
        heard: &libc::seccomp_notif,
    ) -> io::Result<Option<u32>> {
        // If it isn't there any more, the check below says so.
        let status = fs::read_to_string(format!("/proc/{}/status", heard.pid)).unwrap_or_default();
        if !still_waits(filter, heard)? {
            return Ok(None);
        }
        let numbers = status.lines().find_map(|line| line.strip_prefix("NStgid:"));
        let numbers: Vec<_> = numbers.map_or(Vec::new(), |its| its.split_whitespace().collect());
        let at = self
            .first
            .map_or(numbers.len().saturating_sub(1), |(at, _)| at);
        let its = numbers.get(at).and_then(|its| its.parse().ok());
        let its = its.ok_or_else(|| io::Error::other(format!("whose call is it? {status}")))?;
        let (_, first) = *self.first.get_or_insert((at, its));
        Ok(Some(its).filter(|&its| its != first))
    }
}
/// Whoever waits with this call finds it on its descriptor 0, and not what was there: seccomp_unotify(2).
fn becomes_its_input(filter: &OwnedFd, id: u64, input: &OwnedFd) -> io::Result<()> {
    let mut gives = libc::seccomp_notif_addfd {
        id,
        flags: libc::SECCOMP_ADDFD_FLAG_SETFD as u32,
        srcfd: input.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: 0,
    };
    // Whoever was killed meanwhile needs none.
    tell(filter, libc::SECCOMP_IOCTL_NOTIF_ADDFD, &mut gives)?;
    Ok(())
}
/// `false` if whoever made the call has been killed, or a signal has ended its wait.
fn tell<T>(filter: &OwnedFd, what: libc::Ioctl, with: &mut T) -> io::Result<bool> {
    // SAFETY: each `what` above has the `T` that seccomp_unotify(2) gives it, and it outlives the call.
    if unsafe { libc::ioctl(filter.as_raw_fd(), what, ptr::from_mut(with)) } == 0 {
        return Ok(true);
    }
    let why = io::Error::last_os_error();
    match why.raw_os_error() {
        Some(libc::ENOENT | libc::EINTR) => Ok(false),
        _ => Err(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{PipeWriter, Write, pipe},
        sync::atomic::{AtomicU32, Ordering::Relaxed},
        thread,
    };

    /// As `refuses` does it, with any descriptor.
    fn send(to: PathBuf, what: &impl AsRawFd) {
        let socket = UnixStream::connect(to).expect("somebody is there");
        let mut byte = 0u8;
        let mut data = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let head = (libc::SCM_RIGHTS as u64) << 32 | libc::SOL_SOCKET as u64;
        let mut control = [20, head, what.as_raw_fd() as u64];
        // SAFETY: all of it is numbers and pointers, and those may be 0.
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        // SAFETY: the message and all that it points to outlive the call.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
        assert_eq!(sent, 1, "{}", io::Error::last_os_error());
    }
    /// Listens to a pipe as if it was a filter, for so long. `write` has its other end before, and says whether that stays. Says how often
    /// the program was ended.
    fn listens(most: u64, write: impl Fn(&mut PipeWriter) -> bool) -> (io::Result<Heard>, u32) {
        let ear = Ear::new().expect("a socket");
        let (filter, mut other) = pipe().expect("a pipe");
        let other = write(&mut other).then_some(other);
        let to = ear.path();
        let sends = thread::spawn(move || send(to, &filter));
        let ended = AtomicU32::new(0);
        let heard = ear.listen(Duration::from_millis(most), Does::Nothing, None, |_| {
            ended.fetch_add(1, Relaxed);
            let mut poll = libc::pollfd {
                fd: other.as_ref().expect("it stays").as_raw_fd(),
                events: 0,
                revents: 0,
            };
            // SAFETY: it is one `pollfd`, and it outlives the call.
            unsafe { libc::poll(&raw mut poll, 1, 0) };
            // Linux tells whoever writes to a pipe that nobody can read it any more.
            assert_eq!(poll.revents, 0, "the filter went before the program");
            Ok(())
        });
        sends.join().expect("it was sent");
        (heard, ended.into_inner())
    }

    /// If the filter went first, the program would go on, and hear ENOSYS for each call.
    #[test]
    fn a_filter_stays_until_the_program_has_been_ended() {
        let (heard, ended) = listens(300, |_| true);
        assert!(heard.expect("only the time is over").late);
        assert_eq!(ended, 1);
        // It isn't a filter, so nobody can take a call from it.
        let (heard, ended) = listens(60_000, |other| other.write_all(b"call").is_ok());
        heard.expect_err("this isn't a call");
        assert_eq!(ended, 1);
    }
    /// It has no time at all, so only what comes before it could have used it up. That is how long Docker takes to make a container.
    #[test]
    fn a_programs_time_begins_when_it_comes() {
        let ear = Ear::new().expect("a socket");
        let (filter, _stays) = pipe().expect("a pipe");
        // It's there before anybody listens.
        send(ear.path(), &filter);
        let ended = AtomicU32::new(0);
        let end = |_| {
            ended.fetch_add(1, Relaxed);
            Ok(())
        };
        let heard = ear.listen(Duration::ZERO, Does::Nothing, None, end);
        let heard = heard.expect("it had all the time it needed to come");
        assert!(heard.late);
        assert_eq!(ended.into_inner(), 1);
    }
    #[test]
    fn a_program_that_has_ended_is_left_alone() {
        let (heard, ended) = listens(60_000, |_| false);
        let heard = heard.expect("nothing went wrong");
        assert!(!heard.late && heard.calls.is_empty(), "{heard:?}");
        assert_eq!(ended, 0);
    }
    /// Docker's reason is what counts, and nobody waits for the listener's time to be over.
    #[test]
    fn a_container_that_never_comes_says_why() {
        let why = |run: fn() -> io::Result<()>| {
            let mut ear = Ear::new().expect("a socket");
            ear.comes = Duration::from_secs(20);
            while_it_runs(ear, COMES, Does::Nothing, None, |_| Ok(()), |_| run())
                .expect_err("nobody has called")
                .to_string()
        };
        // `refuses` ran and ended without a word.
        assert_eq!(
            why(|| Ok(())),
            "`refuses` ended before it sent a descriptor"
        );
        assert_eq!(
            why(|| Err(io::Error::other("no such image"))),
            "no such image"
        );
    }
    /// The program never came, or something else ended first.
    #[test]
    fn without_a_filter_the_run_is_broken() {
        let mut ear = Ear::new().expect("a socket");
        ear.comes = Duration::from_millis(50);
        let ended = AtomicU32::new(0);
        let end = |_| {
            ended.fetch_add(1, Relaxed);
            Ok(())
        };
        ear.listen(Duration::from_secs(60), Does::Nothing, None, end)
            .expect_err("nobody has called");
        let ear = Ear::new().expect("a socket");
        drop(UnixStream::connect(ear.path()).expect("somebody is there"));
        ear.listen(Duration::from_secs(60), Does::Nothing, None, end)
            .expect_err("nothing was sent");
        assert_eq!(ended.into_inner(), 2);
    }
}
