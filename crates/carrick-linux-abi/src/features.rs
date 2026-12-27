//! The parts of Linux that a program can do without, and which of them it has. Each is on or off, and nothing else.
//!
//! The list below is the only one: the numbers that the door asks about, what an embedder can switch off, and the table in
//! `DESIGN.md` all come from it or are compared with it. What every program needs isn't in it: processes, threads, memory,
//! signals, plain files and pipes.
use crate::Errno;
use carrick_wire::{index, record, wrong};
use core::{error::Error, fmt};

/// Everything that belongs to one feature.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// What an embedder calls it.
    pub name: &'static str,
    /// One sentence.
    pub what: &'static str,
    /// Without these it can't be on.
    pub needs: &'static [Feature],
    /// Its calls. If it's off, they answer ENOSYS: unimplemented(2) says so of a call that Linux hasn't got, and that some
    /// are there only if it was built with them.
    pub calls: &'static [Numbered],
    /// What it adds to calls that aren't its own.
    pub flags: &'static [Flag],
    /// Its files, which aren't there if it's off.
    pub files: &'static [&'static str],
}
/// A call and its numbers.
///
/// Bare: `x86_64` and `aarch64` are the call's numbers on each CPU.
#[derive(Clone, Copy, Debug)]
pub struct Numbered {
    /// As its man page has it.
    pub name: &'static str,
    /// Every one of them is there on x86-64.
    pub x86_64: u32,
    /// `None` if only x86-64 has it.
    pub aarch64: Option<u32>,
}
/// A flag, a command, an address family, or an operation that `io_uring` does without the call of its own. The same one is
/// here once for each call that takes it. Whoever writes the call asks [`Features::has`] before it takes one of these.
#[derive(Clone, Copy, Debug)]
pub struct Flag {
    /// Which call takes it.
    pub call: &'static str,
    /// As the call's man page has it.
    pub name: &'static str,
    /// What the call says to it if the feature is off. `None` if no man page tells, so somebody has to ask a real Linux.
    pub refusal: Option<Errno>,
}

macro_rules! features {
    ($($(#[doc = $what:literal])+ $feature:ident = $name:literal {
        needs: $($needs:ident)*;
        both: $($both:ident $both_x86:literal $both_arm:literal,)*;
        x86_64: $($only:ident $only_x86:literal,)*;
        flags: $($call:ident $flag:ident $refusal:ident,)*;
        files: $($file:literal,)*;
    })+) => {
        /// One of the switches.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Feature { $($(#[doc = $what])+ $feature,)+ }
        impl Feature {
            /// In the order of the table in `docs/linux.md`.
            pub const ALL: &[Feature] = &[$(Feature::$feature,)+];
            /// Its name, what it is, and what belongs to it.
            pub const fn entry(self) -> &'static Entry {
                match self {
                    $(Feature::$feature => const { &Entry {
                        name: $name,
                        what: concat!($($what),+).trim_ascii(),
                        needs: &[$(Feature::$needs,)*],
                        calls: &[
                            $(Numbered {
                                name: stringify!($both),
                                x86_64: $both_x86,
                                aarch64: Some($both_arm),
                            },)*
                            $(Numbered { name: stringify!($only), x86_64: $only_x86, aarch64: None },)*
                        ],
                        flags: &[$(Flag {
                            call: stringify!($call),
                            name: stringify!($flag),
                            refusal: features!(@refusal $refusal),
                        },)*],
                        files: &[$($file,)*],
                    } },)+
                }
            }
            /// Bare: a call's number, on its way into the table.
            #[deny(unreachable_patterns, reason = "a number that two features have")]
            const fn on_x86_64(number: usize) -> Option<Feature> {
                match number {
                    $($($both_x86 => Some(Feature::$feature),)* $($only_x86 => Some(Feature::$feature),)*)+
                    _ => None,
                }
            }
            /// Bare: a call's number, on its way into the table.
            #[deny(unreachable_patterns, reason = "a number that two features have")]
            const fn on_aarch64(number: usize) -> Option<Feature> {
                match number {
                    $($($both_arm => Some(Feature::$feature),)*)+
                    _ => None,
                }
            }
        }
    };
    (@refusal open) => { None };
    (@refusal $errno:ident) => { Some(Errno::$errno) };
}
// `open` is a refusal that no man page tells.
features! {
    /// Sockets, between programs and to other machines.
    Sockets = "sockets" {
        needs: ;
        both: socket 41 198, connect 42 203, accept 43 202, sendto 44 206, recvfrom 45 207, sendmsg 46 211,
            recvmsg 47 212, shutdown 48 210, bind 49 200, listen 50 201, getsockname 51 204, getpeername 52 205,
            socketpair 53 199, setsockopt 54 208, getsockopt 55 209, accept4 288 242, recvmmsg 299 243,
            sendmmsg 307 269,;
        x86_64: ;
        flags: io_uring_enter IORING_OP_SOCKET open, io_uring_enter IORING_OP_BIND open,
            io_uring_enter IORING_OP_LISTEN open, io_uring_enter IORING_OP_ACCEPT open,
            io_uring_enter IORING_OP_CONNECT open, io_uring_enter IORING_OP_SHUTDOWN open,
            io_uring_enter IORING_OP_SEND open, io_uring_enter IORING_OP_SENDMSG open,
            io_uring_enter IORING_OP_SEND_ZC open, io_uring_enter IORING_OP_SENDMSG_ZC open,
            io_uring_enter IORING_OP_RECV open, io_uring_enter IORING_OP_RECVMSG open,
            io_uring_enter IORING_OP_RECV_ZC open,;
        files: "/proc/sys/net/core/somaxconn",;
    }
    /// Sockets of the internet: TCP and UDP, over IPv4 and IPv6.
    Internet = "internet" {
        needs: Sockets;
        both: ;
        x86_64: ;
        flags: socket AF_INET EAFNOSUPPORT, socket AF_INET6 EAFNOSUPPORT, io_uring_enter AF_INET EAFNOSUPPORT,
            io_uring_enter AF_INET6 EAFNOSUPPORT,;
        files: "/proc/net/igmp6",;
    }
    /// Terminals, and pairs of them that a program makes itself.
    Terminals = "terminals" {
        needs: ;
        both: ;
        x86_64: ;
        flags: ;
        files: "/dev/ptmx", "/dev/pts", "/dev/tty", "/dev/tty0",;
    }
    /// Waiting for many descriptors with epoll.
    Epoll = "epoll" {
        needs: ;
        both: epoll_ctl 233 21, epoll_pwait 281 22, epoll_create1 291 20, epoll_pwait2 441 441,;
        x86_64: epoll_create 213, epoll_wait 232,;
        flags: io_uring_enter IORING_OP_EPOLL_CTL open, io_uring_enter IORING_OP_EPOLL_WAIT open,;
        files: ;
    }
    /// Counters, signals and timers that are descriptors.
    EventFds = "event-fds" {
        needs: ;
        both: timerfd_create 283 85, timerfd_settime 286 86, timerfd_gettime 287 87, signalfd4 289 74, eventfd2 290 19,;
        x86_64: signalfd 282, eventfd 284,;
        flags: ;
        files: ;
    }
    /// Processes as descriptors.
    PidFds = "pidfds" {
        needs: ;
        both: pidfd_send_signal 424 424, pidfd_open 434 434, pidfd_getfd 438 438,;
        x86_64: ;
        flags: clone CLONE_PIDFD open, clone3 CLONE_PIDFD open, waitid P_PIDFD open, io_uring_enter P_PIDFD open,;
        files: ;
    }
    /// News of changed files.
    Inotify = "inotify" {
        needs: ;
        both: inotify_add_watch 254 27, inotify_rm_watch 255 28, inotify_init1 294 26,;
        x86_64: inotify_init 253,;
        flags: ;
        files: "/proc/sys/fs/inotify",;
    }
    /// Locks on files, whole or in part.
    FileLocks = "file-locks" {
        needs: ;
        both: flock 73 32,;
        x86_64: ;
        flags: fcntl F_GETLK EINVAL, fcntl F_SETLK EINVAL, fcntl F_SETLKW EINVAL, fcntl F_OFD_GETLK EINVAL,
            fcntl F_OFD_SETLK EINVAL, fcntl F_OFD_SETLKW EINVAL,;
        files: "/proc/locks",;
    }
    /// Files by a handle instead of a name.
    FileHandles = "file-handles" {
        needs: ;
        both: name_to_handle_at 303 264, open_by_handle_at 304 265,;
        x86_64: ;
        flags: ;
        files: ;
    }
    /// Looking into another process and steering it, as a debugger does.
    Ptrace = "ptrace" {
        needs: ;
        both: ptrace 101 117, process_vm_readv 310 270, process_vm_writev 311 271,;
        x86_64: ;
        flags: clone CLONE_PTRACE open, clone3 CLONE_PTRACE open,;
        files: "/proc/<pid>/mem",;
    }
    /// Filters for a program's own calls.
    Seccomp = "seccomp" {
        needs: ;
        both: seccomp 317 277,;
        x86_64: ;
        flags: prctl PR_SET_SECCOMP EINVAL, prctl PR_GET_SECCOMP open,;
        files: "/proc/sys/kernel/seccomp",;
    }
    /// Calls that go through a ring in shared memory.
    IoUring = "io-uring" {
        needs: ;
        both: io_uring_setup 425 425, io_uring_enter 426 426, io_uring_register 427 427,;
        x86_64: ;
        flags: ;
        files: ;
    }
    /// Shared memory, semaphores and messages of System V.
    SysvIpc = "sysv-ipc" {
        needs: ;
        both: shmget 29 194, shmat 30 196, shmctl 31 195, semget 64 190, semop 65 193, semctl 66 191, shmdt 67 197,
            msgget 68 186, msgsnd 69 189, msgrcv 70 188, msgctl 71 187, semtimedop 220 192,;
        x86_64: ;
        flags: clone CLONE_NEWIPC EINVAL, clone CLONE_SYSVSEM open, clone3 CLONE_NEWIPC EINVAL,
            clone3 CLONE_SYSVSEM open, unshare CLONE_NEWIPC EINVAL, unshare CLONE_SYSVSEM open,;
        files: "/proc/sysvipc",;
    }
    /// Groups of processes with limits, and their files.
    Cgroups = "cgroups" {
        needs: ;
        both: ;
        x86_64: ;
        flags: clone CLONE_NEWCGROUP open, clone3 CLONE_NEWCGROUP open, clone3 CLONE_INTO_CGROUP open,
            unshare CLONE_NEWCGROUP open,;
        files: "/proc/<pid>/cgroup", "/proc/cgroups", "/sys/fs/cgroup",;
    }
    /// Short pieces of code that begin again if another thread gets the CPU.
    Rseq = "rseq" {
        needs: ;
        both: rseq 334 293,;
        x86_64: ;
        flags: ;
        files: ;
    }
}

/// Whose each call is, by its number on one CPU. The door asks this about every call, so it's one look into a table. As a
/// `match` it took a second jump beside the door's own.
pub(crate) struct Owners([Option<Feature>; Owners::LEN]);
impl Owners {
    /// Behind the last number that a feature has, on both CPUs. If it's too small, `each_call_is_its_features` says so.
    const LEN: usize = 442;
    /// Bare: a call's number, and this makes the type of whose it is.
    #[inline]
    pub(crate) fn of(&self, number: u32) -> Option<Feature> {
        *self.0.get(index(number.into()))?
    }
}
/// A call's number is its place, and `$of` says whose it is.
macro_rules! owners {
    ($of:path) => {{
        let mut all = [None; Owners::LEN];
        let mut rest: &mut [Option<Feature>] = &mut all;
        let mut number = 0;
        while let [first, others @ ..] = rest {
            *first = $of(number);
            number = number.wrapping_add(1);
            rest = others;
        }
        Owners(all)
    }};
}
pub(crate) static X86_64: Owners = owners!(Feature::on_x86_64);
pub(crate) static AARCH64: Owners = owners!(Feature::on_aarch64);

impl Feature {
    /// `None` if there is no such feature.
    pub fn named(name: &str) -> Option<Feature> {
        let mut all = Feature::ALL.iter().copied();
        all.find(|feature| feature.entry().name == name)
    }
    /// Its place in a [`Features`].
    ///
    /// Bare: one bit.
    const fn bit(self) -> u64 {
        1u64.wrapping_shl(self as u32)
    }
}

/// Which features a program has, and its children after it. Whatever one of these needs is there too.
///
/// It can only be made whole, from what is off. So nobody can switch one on again:
/// ```compile_fail,E0423
/// let _ = carrick_linux_abi::Features(0);
/// ```
/// The default is everything but [`Feature::Rseq`]. It works, but no C library has run with it on every backend yet, and one asks for it at
/// each start. So a program finds a Linux that was built without it, which is nothing new to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features(
    /// Those that are off.
    u64,
);
/// Something would be on without what it needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingNeed {
    /// This one is on.
    pub feature: Feature,
    /// And this one is off.
    pub needs: Feature,
}
impl fmt::Display for MissingNeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [feature, needs] = [self.feature, self.needs].map(|one| one.entry().name);
        write!(f, "`{feature}` needs `{needs}`, which is off")
    }
}
impl Error for MissingNeed {}

impl Default for Features {
    fn default() -> Features {
        if wrong!(RseqIsOnAtFirst) {
            return Features::EVERYTHING;
        }
        Features(Feature::Rseq.bit())
    }
}
impl Features {
    /// What nobody has written yet is on too. If a program asks for that, carrick counts it as missing.
    pub const EVERYTHING: Features = Features(0);

    /// The default, but these are off too. What only they need stays on. But if something that is still on needs one of them, that is an
    /// error, so nothing goes off that nobody has named.
    pub fn without(off: impl IntoIterator<Item = Feature>) -> Result<Features, MissingNeed> {
        let Features(first) = Features::default();
        let off = off.into_iter().fold(first, |all, one| all | one.bit());
        Features(off).whole()
    }
    /// Whether it is on. That doesn't say that carrick has any of it yet: `docs/linux.md` does.
    #[inline]
    pub const fn has(self, feature: Feature) -> bool {
        self.0 & feature.bit() == 0
    }
    fn whole(self) -> Result<Features, MissingNeed> {
        let on = Feature::ALL.iter().filter(|feature| self.has(**feature));
        for &feature in on {
            for &needs in feature.entry().needs {
                if !self.has(needs) && !wrong!(ANeedIsForgotten) {
                    return Err(MissingNeed { feature, needs });
                }
            }
        }
        Ok(self)
    }
}

record! {
    /// [`Features`] as the host sends them. Any number may be there.
    pub(crate) struct FeatureWord(u64);
}
impl From<Features> for FeatureWord {
    fn from(features: Features) -> FeatureWord {
        FeatureWord(features.0)
    }
}
impl FeatureWord {
    /// `None` if it switches off something that isn't in the list, or leaves something without what it needs.
    pub(crate) fn features(self) -> Option<Features> {
        let all = Feature::ALL.iter().fold(0, |all, one| all | one.bit());
        let known = self.0 & !all == 0 || wrong!(AnUnknownFeatureIsOff);
        let whole = Features(self.0).whole().ok()?;
        known.then_some(whole)
    }
}
