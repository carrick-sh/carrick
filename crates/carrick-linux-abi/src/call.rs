//! Linux's calls: each CPU's numbers for them, and what they answer.
//!
//! What Linux does differently on its two CPUs is in this crate, and nobody outside it knows of any other
//! difference: the numbers, the order of `clone`'s arguments, `struct stat`, a few flags of an open file, and how long a
//! stack for signals has to be.
use crate::{
    AlarmLeft, AltstackBounds, AltstackRestoreCheck, ClockTicks, Errno, EventArm, EventRecord,
    EventX86, Fd, FileInfo, Gives, Group, HandlerEntry, Pid, Position, RestorerPolicy, Seconds,
    Session, SigCode, Signal, StatArm, StatX86, Tid, TimerSlack, frame,
};
use carrick_arch::UserVa;
use carrick_wire::{low_half, wrong};
use core::fmt::{self, Debug, Formatter};

/// Declares [`Call`], and how `{:?}` writes each: from a table. With a derived `Debug` there is a `match` with an arm for each
/// call, and `clippy::large_stack_frames` adds up what all of them have on the stack.
macro_rules! calls {
    ($($(#[$says:meta])* $name:ident,)+) => {
        /// A Linux system call that has a place in the kernel, whether or not it does anything there yet.
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum Call {
            $($(#[$says])* $name,)+
            Unknown(
                /// Bare: the call's number, which is no call of ours.
                u32,
            ),
        }
        impl Debug for Call {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                const NAMES: &[(Call, &str)] = &[$((Call::$name, stringify!($name)),)+];
                match (self, NAMES.iter().find(|(call, _)| call == self)) {
                    (_, Some((_, name))) => f.write_str(name),
                    (Call::Unknown(number), None) => write!(f, "Unknown({number})"),
                    (_, None) => f.write_str("a call without a name"),
                }
            }
        }
    };
}
calls! {
    // Processes and threads.
    Clone,
    /// `clone` with its arguments in a record.
    Clone3,
    /// Only x86-64 has it.
    Fork,
    /// Only x86-64 has it.
    Vfork,
    Execve,
    Wait4,
    Waitid,
    Exit,
    ExitGroup,
    Getpid,
    Getppid,
    Gettid,
    Setpgid,
    Getpgid,
    /// Only x86-64 has it.
    Getpgrp,
    Setsid,
    Getsid,
    SchedYield,
    // Descriptors.
    Read,
    Write,
    Readv,
    Writev,
    Close,
    CloseRange,
    Fstat,
    Dup,
    /// Only x86-64 has it.
    Dup2,
    Dup3,
    Fcntl,
    /// Only x86-64 has it.
    Poll,
    Ppoll,
    Umask,
    /// Only x86-64 has it.
    Pipe,
    Pipe2,
    // Files by their paths.
    /// Only x86-64 has it.
    Open,
    Openat,
    Lseek,
    Pread64,
    Pwrite64,
    /// Only its length changes, by its path and by a descriptor.
    Truncate,
    Ftruncate,
    Fsync,
    Fdatasync,
    Chdir,
    Fchdir,
    Getcwd,
    /// Only x86-64 has it.
    Readlink,
    Readlinkat,
    // What changes a folder or a file's attributes.
    /// Only x86-64 has it.
    Creat,
    /// Only x86-64 has it.
    Mkdir,
    Mkdirat,
    /// Only x86-64 has it.
    Mknod,
    Mknodat,
    /// Only x86-64 has it.
    Rmdir,
    /// Only x86-64 has it.
    Unlink,
    Unlinkat,
    /// Only x86-64 has it.
    Symlink,
    Symlinkat,
    /// Only x86-64 has it.
    Link,
    Linkat,
    /// Only x86-64 has it.
    Rename,
    Renameat,
    Renameat2,
    /// Only x86-64 has it.
    Chmod,
    Fchmod,
    Fchmodat,
    Fchmodat2,
    /// Only x86-64 has it.
    Chown,
    Fchown,
    /// Only x86-64 has it.
    Lchown,
    Fchownat,
    /// Only x86-64 has it.
    Utime,
    /// Only x86-64 has it.
    Utimes,
    /// Only x86-64 has it.
    Futimesat,
    Utimensat,
    Sync,
    Setxattr,
    Lsetxattr,
    Fsetxattr,
    Getxattr,
    Lgetxattr,
    Fgetxattr,
    Listxattr,
    Llistxattr,
    Flistxattr,
    Removexattr,
    Lremovexattr,
    Fremovexattr,
    // Memory.
    Brk,
    Mmap,
    Munmap,
    Mprotect,
    Mremap,
    Madvise,
    Mincore,
    // What a file is, and what a folder has in it.
    /// Only x86-64 has it.
    Stat,
    /// Only x86-64 has it.
    Lstat,
    Newfstatat,
    Statx,
    /// Only x86-64 has it.
    Access,
    Faccessat,
    Faccessat2,
    Getdents64,
    Fadvise64,
    Ioctl,
    Statfs,
    Fstatfs,
    // Signals.
    Kill,
    Tkill,
    Tgkill,
    RtSigaction,
    RtSigprocmask,
    RtSigreturn,
    RtSigpending,
    RtSigsuspend,
    /// Only x86-64 has it.
    Pause,
    Sigaltstack,
    RtSigtimedwait,
    RtSigqueueinfo,
    RtTgsigqueueinfo,
    // Waiting for many descriptors, and what a descriptor can stand for beside a file.
    /// Only x86-64 has it.
    Select,
    Pselect6,
    /// Only x86-64 has it.
    Eventfd,
    Eventfd2,
    /// Only x86-64 has it.
    EpollCreate,
    EpollCreate1,
    EpollCtl,
    /// Only x86-64 has it.
    EpollWait,
    EpollPwait,
    EpollPwait2,
    /// Only x86-64 has it.
    Signalfd,
    Signalfd4,
    PidfdOpen,
    PidfdSendSignal,
    // Times that come by themselves, and how much time somebody has had.
    /// Only x86-64 has it.
    Alarm,
    Setitimer,
    Getitimer,
    TimerfdCreate,
    TimerfdSettime,
    TimerfdGettime,
    Times,
    // What a C library does before `main`.
    /// Only x86-64 has it.
    ArchPrctl,
    SetTidAddress,
    Futex,
    SetRobustList,
    GetRobustList,
    Rseq,
    Prctl,
    Prlimit64,
    Getrandom,
    Uname,
    // Who it is, what time it is, and what the machine has.
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Setuid,
    Setgid,
    Getgroups,
    ClockGettime,
    ClockGetres,
    Gettimeofday,
    /// Only x86-64 has it.
    Time,
    Nanosleep,
    ClockNanosleep,
    RestartSyscall,
    SchedSetaffinity,
    SchedGetaffinity,
    Getcpu,
    Sysinfo,
    /// How long it has worked, and how much memory it had.
    Getrusage,
    // Sockets.
    Socket,
    Bind,
    Listen,
    /// Without flags.
    Accept,
    Accept4,
    Connect,
    Getsockname,
    Getpeername,
    Setsockopt,
    Getsockopt,
    Sendto,
    Recvfrom,
    Shutdown,
}

/// One CPU's numbers. Whatever isn't here is unknown on it.
macro_rules! numbers {
    ($($name:ident = $number:literal => $call:ident,)+) => {
        $(pub const $name: u32 = $number;)+
        /// Every call that this CPU has a number for.
        pub const CALLS: &[(u32, Call)] = &[$(($name, Call::$call),)+];
        /// Bare: a call's number, and this makes a [`Call`] of it.
        const fn named(number: u32) -> Call {
            match number {
                $($name => Call::$call,)+
                other => Call::Unknown(other),
            }
        }
    };
}

pub mod x86_64 {
    use super::Call;
    use crate::{Feature, features};
    use carrick_wire::low_half;

    numbers! {
        SYS_READ = 0 => Read,
        SYS_WRITE = 1 => Write,
        SYS_OPEN = 2 => Open,
        SYS_CLOSE = 3 => Close,
        SYS_STAT = 4 => Stat,
        SYS_FSTAT = 5 => Fstat,
        SYS_LSTAT = 6 => Lstat,
        SYS_POLL = 7 => Poll,
        SYS_LSEEK = 8 => Lseek,
        SYS_MMAP = 9 => Mmap,
        SYS_MPROTECT = 10 => Mprotect,
        SYS_MUNMAP = 11 => Munmap,
        SYS_BRK = 12 => Brk,
        SYS_RT_SIGACTION = 13 => RtSigaction,
        SYS_RT_SIGPROCMASK = 14 => RtSigprocmask,
        SYS_RT_SIGRETURN = 15 => RtSigreturn,
        SYS_IOCTL = 16 => Ioctl,
        SYS_PREAD64 = 17 => Pread64,
        SYS_PWRITE64 = 18 => Pwrite64,
        SYS_READV = 19 => Readv,
        SYS_WRITEV = 20 => Writev,
        SYS_ACCESS = 21 => Access,
        SYS_PIPE = 22 => Pipe,
        SYS_SELECT = 23 => Select,
        SYS_SCHED_YIELD = 24 => SchedYield,
        SYS_MREMAP = 25 => Mremap,
        SYS_MINCORE = 27 => Mincore,
        SYS_MADVISE = 28 => Madvise,
        SYS_DUP = 32 => Dup,
        SYS_DUP2 = 33 => Dup2,
        SYS_PAUSE = 34 => Pause,
        SYS_NANOSLEEP = 35 => Nanosleep,
        SYS_GETITIMER = 36 => Getitimer,
        SYS_ALARM = 37 => Alarm,
        SYS_SETITIMER = 38 => Setitimer,
        SYS_GETPID = 39 => Getpid,
        SYS_SOCKET = 41 => Socket,
        SYS_CONNECT = 42 => Connect,
        SYS_ACCEPT = 43 => Accept,
        SYS_SENDTO = 44 => Sendto,
        SYS_RECVFROM = 45 => Recvfrom,
        SYS_SHUTDOWN = 48 => Shutdown,
        SYS_BIND = 49 => Bind,
        SYS_LISTEN = 50 => Listen,
        SYS_GETSOCKNAME = 51 => Getsockname,
        SYS_GETPEERNAME = 52 => Getpeername,
        SYS_SETSOCKOPT = 54 => Setsockopt,
        SYS_GETSOCKOPT = 55 => Getsockopt,
        SYS_CLONE = 56 => Clone,
        SYS_FORK = 57 => Fork,
        SYS_VFORK = 58 => Vfork,
        SYS_EXECVE = 59 => Execve,
        SYS_EXIT = 60 => Exit,
        SYS_WAIT4 = 61 => Wait4,
        SYS_KILL = 62 => Kill,
        SYS_UNAME = 63 => Uname,
        SYS_FCNTL = 72 => Fcntl,
        SYS_FSYNC = 74 => Fsync,
        SYS_FDATASYNC = 75 => Fdatasync,
        SYS_TRUNCATE = 76 => Truncate,
        SYS_FTRUNCATE = 77 => Ftruncate,
        SYS_GETCWD = 79 => Getcwd,
        SYS_CHDIR = 80 => Chdir,
        SYS_FCHDIR = 81 => Fchdir,
        SYS_RENAME = 82 => Rename,
        SYS_MKDIR = 83 => Mkdir,
        SYS_RMDIR = 84 => Rmdir,
        SYS_CREAT = 85 => Creat,
        SYS_LINK = 86 => Link,
        SYS_UNLINK = 87 => Unlink,
        SYS_SYMLINK = 88 => Symlink,
        SYS_READLINK = 89 => Readlink,
        SYS_CHMOD = 90 => Chmod,
        SYS_FCHMOD = 91 => Fchmod,
        SYS_CHOWN = 92 => Chown,
        SYS_FCHOWN = 93 => Fchown,
        SYS_LCHOWN = 94 => Lchown,
        SYS_UMASK = 95 => Umask,
        SYS_GETTIMEOFDAY = 96 => Gettimeofday,
        SYS_GETRUSAGE = 98 => Getrusage,
        SYS_SYSINFO = 99 => Sysinfo,
        SYS_TIMES = 100 => Times,
        SYS_GETUID = 102 => Getuid,
        SYS_GETGID = 104 => Getgid,
        SYS_SETUID = 105 => Setuid,
        SYS_SETGID = 106 => Setgid,
        SYS_GETEUID = 107 => Geteuid,
        SYS_GETEGID = 108 => Getegid,
        SYS_SETPGID = 109 => Setpgid,
        SYS_GETPPID = 110 => Getppid,
        SYS_GETPGRP = 111 => Getpgrp,
        SYS_SETSID = 112 => Setsid,
        SYS_GETGROUPS = 115 => Getgroups,
        SYS_GETPGID = 121 => Getpgid,
        SYS_GETSID = 124 => Getsid,
        SYS_RT_SIGPENDING = 127 => RtSigpending,
        SYS_RT_SIGTIMEDWAIT = 128 => RtSigtimedwait,
        SYS_RT_SIGQUEUEINFO = 129 => RtSigqueueinfo,
        SYS_RT_SIGSUSPEND = 130 => RtSigsuspend,
        SYS_SIGALTSTACK = 131 => Sigaltstack,
        SYS_UTIME = 132 => Utime,
        SYS_MKNOD = 133 => Mknod,
        SYS_STATFS = 137 => Statfs,
        SYS_FSTATFS = 138 => Fstatfs,
        SYS_PRCTL = 157 => Prctl,
        SYS_ARCH_PRCTL = 158 => ArchPrctl,
        SYS_SYNC = 162 => Sync,
        SYS_GETTID = 186 => Gettid,
        SYS_SETXATTR = 188 => Setxattr,
        SYS_LSETXATTR = 189 => Lsetxattr,
        SYS_FSETXATTR = 190 => Fsetxattr,
        SYS_GETXATTR = 191 => Getxattr,
        SYS_LGETXATTR = 192 => Lgetxattr,
        SYS_FGETXATTR = 193 => Fgetxattr,
        SYS_LISTXATTR = 194 => Listxattr,
        SYS_LLISTXATTR = 195 => Llistxattr,
        SYS_FLISTXATTR = 196 => Flistxattr,
        SYS_REMOVEXATTR = 197 => Removexattr,
        SYS_LREMOVEXATTR = 198 => Lremovexattr,
        SYS_FREMOVEXATTR = 199 => Fremovexattr,
        SYS_TKILL = 200 => Tkill,
        SYS_TIME = 201 => Time,
        SYS_FUTEX = 202 => Futex,
        SYS_SCHED_SETAFFINITY = 203 => SchedSetaffinity,
        SYS_SCHED_GETAFFINITY = 204 => SchedGetaffinity,
        SYS_EPOLL_CREATE = 213 => EpollCreate,
        SYS_GETDENTS64 = 217 => Getdents64,
        SYS_SET_TID_ADDRESS = 218 => SetTidAddress,
        SYS_RESTART_SYSCALL = 219 => RestartSyscall,
        SYS_FADVISE64 = 221 => Fadvise64,
        SYS_CLOCK_GETTIME = 228 => ClockGettime,
        SYS_CLOCK_GETRES = 229 => ClockGetres,
        SYS_CLOCK_NANOSLEEP = 230 => ClockNanosleep,
        SYS_EXIT_GROUP = 231 => ExitGroup,
        SYS_EPOLL_WAIT = 232 => EpollWait,
        SYS_EPOLL_CTL = 233 => EpollCtl,
        SYS_TGKILL = 234 => Tgkill,
        SYS_UTIMES = 235 => Utimes,
        SYS_WAITID = 247 => Waitid,
        SYS_OPENAT = 257 => Openat,
        SYS_MKDIRAT = 258 => Mkdirat,
        SYS_MKNODAT = 259 => Mknodat,
        SYS_FCHOWNAT = 260 => Fchownat,
        SYS_FUTIMESAT = 261 => Futimesat,
        SYS_NEWFSTATAT = 262 => Newfstatat,
        SYS_UNLINKAT = 263 => Unlinkat,
        SYS_RENAMEAT = 264 => Renameat,
        SYS_LINKAT = 265 => Linkat,
        SYS_SYMLINKAT = 266 => Symlinkat,
        SYS_READLINKAT = 267 => Readlinkat,
        SYS_FCHMODAT = 268 => Fchmodat,
        SYS_FACCESSAT = 269 => Faccessat,
        SYS_PSELECT6 = 270 => Pselect6,
        SYS_PPOLL = 271 => Ppoll,
        SYS_SET_ROBUST_LIST = 273 => SetRobustList,
        SYS_GET_ROBUST_LIST = 274 => GetRobustList,
        SYS_UTIMENSAT = 280 => Utimensat,
        SYS_EPOLL_PWAIT = 281 => EpollPwait,
        SYS_SIGNALFD = 282 => Signalfd,
        SYS_TIMERFD_CREATE = 283 => TimerfdCreate,
        SYS_EVENTFD = 284 => Eventfd,
        SYS_TIMERFD_SETTIME = 286 => TimerfdSettime,
        SYS_TIMERFD_GETTIME = 287 => TimerfdGettime,
        SYS_ACCEPT4 = 288 => Accept4,
        SYS_SIGNALFD4 = 289 => Signalfd4,
        SYS_EVENTFD2 = 290 => Eventfd2,
        SYS_EPOLL_CREATE1 = 291 => EpollCreate1,
        SYS_DUP3 = 292 => Dup3,
        SYS_PIPE2 = 293 => Pipe2,
        SYS_RT_TGSIGQUEUEINFO = 297 => RtTgsigqueueinfo,
        SYS_PRLIMIT64 = 302 => Prlimit64,
        SYS_GETCPU = 309 => Getcpu,
        SYS_RENAMEAT2 = 316 => Renameat2,
        SYS_GETRANDOM = 318 => Getrandom,
        SYS_STATX = 332 => Statx,
        SYS_RSEQ = 334 => Rseq,
        SYS_PIDFD_SEND_SIGNAL = 424 => PidfdSendSignal,
        SYS_PIDFD_OPEN = 434 => PidfdOpen,
        SYS_CLONE3 = 435 => Clone3,
        SYS_CLOSE_RANGE = 436 => CloseRange,
        SYS_FACCESSAT2 = 439 => Faccessat2,
        SYS_EPOLL_PWAIT2 = 441 => EpollPwait2,
        SYS_FCHMODAT2 = 452 => Fchmodat2,
    }
    /// Highest address accepted by zero-length `write` on Linux x86-64 (one page below `2^47`):
    /// `edges` observed `write(1, 0x7fff_ffff_f000, 0) == 0` and
    /// `write(1, 0x7fff_ffff_ffff, 0) == -EFAULT` on Linux 6.12.115.
    pub const USER_END: u64 = 0x0000_7fff_ffff_f000;

    /// What `rax` asks for, by its low 32 bits, and the arguments in the order that everybody else knows. That
    /// is this CPU's own.
    ///
    /// Verified on Linux 6.12.115 (x86-64): `rax = 1 | (1 << 32)` and `1 | (1 << 63)` both execute
    /// `write`, while `1 | (1 << 31)` returns `-ENOSYS`.
    ///
    /// Bare: the register with the call's number, and this makes a [`Call`] of it.
    #[inline]
    pub fn call<T>(number: u64, args: [T; 6]) -> (Call, [T; 6]) {
        (named(low_half(number)), args)
    }
    /// Whose call `rax` asks for, by the same 32 bits. `None` if every program has it, or if nobody knows it. Whether anybody
    /// has written it yet makes no difference.
    ///
    /// Bare: the register with the call's number, and this makes a [`Feature`] of it.
    #[inline]
    pub fn feature(number: u64) -> Option<Feature> {
        features::X86_64.of(low_half(number))
    }
}

pub mod aarch64 {
    use super::Call;
    use crate::{Feature, features};
    use carrick_wire::{low_half, wrong};

    numbers! {
        SYS_SETXATTR = 5 => Setxattr,
        SYS_LSETXATTR = 6 => Lsetxattr,
        SYS_FSETXATTR = 7 => Fsetxattr,
        SYS_GETXATTR = 8 => Getxattr,
        SYS_LGETXATTR = 9 => Lgetxattr,
        SYS_FGETXATTR = 10 => Fgetxattr,
        SYS_LISTXATTR = 11 => Listxattr,
        SYS_LLISTXATTR = 12 => Llistxattr,
        SYS_FLISTXATTR = 13 => Flistxattr,
        SYS_REMOVEXATTR = 14 => Removexattr,
        SYS_LREMOVEXATTR = 15 => Lremovexattr,
        SYS_FREMOVEXATTR = 16 => Fremovexattr,
        SYS_GETCWD = 17 => Getcwd,
        SYS_EVENTFD2 = 19 => Eventfd2,
        SYS_EPOLL_CREATE1 = 20 => EpollCreate1,
        SYS_EPOLL_CTL = 21 => EpollCtl,
        SYS_EPOLL_PWAIT = 22 => EpollPwait,
        SYS_DUP = 23 => Dup,
        SYS_DUP3 = 24 => Dup3,
        SYS_FCNTL = 25 => Fcntl,
        SYS_IOCTL = 29 => Ioctl,
        SYS_MKNODAT = 33 => Mknodat,
        SYS_MKDIRAT = 34 => Mkdirat,
        SYS_UNLINKAT = 35 => Unlinkat,
        SYS_SYMLINKAT = 36 => Symlinkat,
        SYS_LINKAT = 37 => Linkat,
        SYS_RENAMEAT = 38 => Renameat,
        SYS_STATFS = 43 => Statfs,
        SYS_FSTATFS = 44 => Fstatfs,
        SYS_TRUNCATE = 45 => Truncate,
        SYS_FTRUNCATE = 46 => Ftruncate,
        SYS_FACCESSAT = 48 => Faccessat,
        SYS_CHDIR = 49 => Chdir,
        SYS_FCHDIR = 50 => Fchdir,
        SYS_FCHMOD = 52 => Fchmod,
        SYS_FCHMODAT = 53 => Fchmodat,
        SYS_FCHOWNAT = 54 => Fchownat,
        SYS_FCHOWN = 55 => Fchown,
        SYS_OPENAT = 56 => Openat,
        SYS_CLOSE = 57 => Close,
        SYS_PIPE2 = 59 => Pipe2,
        SYS_GETDENTS64 = 61 => Getdents64,
        SYS_LSEEK = 62 => Lseek,
        SYS_READ = 63 => Read,
        SYS_WRITE = 64 => Write,
        SYS_READV = 65 => Readv,
        SYS_WRITEV = 66 => Writev,
        SYS_PREAD64 = 67 => Pread64,
        SYS_PWRITE64 = 68 => Pwrite64,
        SYS_PSELECT6 = 72 => Pselect6,
        SYS_PPOLL = 73 => Ppoll,
        SYS_SIGNALFD4 = 74 => Signalfd4,
        SYS_READLINKAT = 78 => Readlinkat,
        SYS_NEWFSTATAT = 79 => Newfstatat,
        SYS_FSTAT = 80 => Fstat,
        SYS_SYNC = 81 => Sync,
        SYS_FSYNC = 82 => Fsync,
        SYS_FDATASYNC = 83 => Fdatasync,
        SYS_TIMERFD_CREATE = 85 => TimerfdCreate,
        SYS_TIMERFD_SETTIME = 86 => TimerfdSettime,
        SYS_TIMERFD_GETTIME = 87 => TimerfdGettime,
        SYS_UTIMENSAT = 88 => Utimensat,
        SYS_EXIT = 93 => Exit,
        SYS_EXIT_GROUP = 94 => ExitGroup,
        SYS_WAITID = 95 => Waitid,
        SYS_SET_TID_ADDRESS = 96 => SetTidAddress,
        SYS_FUTEX = 98 => Futex,
        SYS_SET_ROBUST_LIST = 99 => SetRobustList,
        SYS_GET_ROBUST_LIST = 100 => GetRobustList,
        SYS_NANOSLEEP = 101 => Nanosleep,
        SYS_GETITIMER = 102 => Getitimer,
        SYS_SETITIMER = 103 => Setitimer,
        SYS_CLOCK_GETTIME = 113 => ClockGettime,
        SYS_CLOCK_GETRES = 114 => ClockGetres,
        SYS_CLOCK_NANOSLEEP = 115 => ClockNanosleep,
        SYS_SCHED_SETAFFINITY = 122 => SchedSetaffinity,
        SYS_SCHED_GETAFFINITY = 123 => SchedGetaffinity,
        SYS_SCHED_YIELD = 124 => SchedYield,
        SYS_RESTART_SYSCALL = 128 => RestartSyscall,
        SYS_KILL = 129 => Kill,
        SYS_TKILL = 130 => Tkill,
        SYS_TGKILL = 131 => Tgkill,
        SYS_SIGALTSTACK = 132 => Sigaltstack,
        SYS_RT_SIGSUSPEND = 133 => RtSigsuspend,
        SYS_RT_SIGACTION = 134 => RtSigaction,
        SYS_RT_SIGPROCMASK = 135 => RtSigprocmask,
        SYS_RT_SIGPENDING = 136 => RtSigpending,
        SYS_RT_SIGTIMEDWAIT = 137 => RtSigtimedwait,
        SYS_RT_SIGQUEUEINFO = 138 => RtSigqueueinfo,
        SYS_RT_SIGRETURN = 139 => RtSigreturn,
        SYS_SETGID = 144 => Setgid,
        SYS_SETUID = 146 => Setuid,
        SYS_TIMES = 153 => Times,
        SYS_SETPGID = 154 => Setpgid,
        SYS_GETPGID = 155 => Getpgid,
        SYS_GETSID = 156 => Getsid,
        SYS_SETSID = 157 => Setsid,
        SYS_GETGROUPS = 158 => Getgroups,
        SYS_UNAME = 160 => Uname,
        SYS_GETRUSAGE = 165 => Getrusage,
        SYS_UMASK = 166 => Umask,
        SYS_PRCTL = 167 => Prctl,
        SYS_GETCPU = 168 => Getcpu,
        SYS_GETTIMEOFDAY = 169 => Gettimeofday,
        SYS_GETPID = 172 => Getpid,
        SYS_GETPPID = 173 => Getppid,
        SYS_GETUID = 174 => Getuid,
        SYS_GETEUID = 175 => Geteuid,
        SYS_GETGID = 176 => Getgid,
        SYS_GETEGID = 177 => Getegid,
        SYS_GETTID = 178 => Gettid,
        SYS_SYSINFO = 179 => Sysinfo,
        SYS_SOCKET = 198 => Socket,
        SYS_BIND = 200 => Bind,
        SYS_LISTEN = 201 => Listen,
        SYS_ACCEPT = 202 => Accept,
        SYS_CONNECT = 203 => Connect,
        SYS_GETSOCKNAME = 204 => Getsockname,
        SYS_GETPEERNAME = 205 => Getpeername,
        SYS_SENDTO = 206 => Sendto,
        SYS_RECVFROM = 207 => Recvfrom,
        SYS_SETSOCKOPT = 208 => Setsockopt,
        SYS_GETSOCKOPT = 209 => Getsockopt,
        SYS_SHUTDOWN = 210 => Shutdown,
        SYS_ACCEPT4 = 242 => Accept4,
        SYS_BRK = 214 => Brk,
        SYS_MUNMAP = 215 => Munmap,
        SYS_MREMAP = 216 => Mremap,
        SYS_CLONE = 220 => Clone,
        SYS_EXECVE = 221 => Execve,
        SYS_MMAP = 222 => Mmap,
        SYS_FADVISE64 = 223 => Fadvise64,
        SYS_MPROTECT = 226 => Mprotect,
        SYS_MINCORE = 232 => Mincore,
        SYS_MADVISE = 233 => Madvise,
        SYS_RT_TGSIGQUEUEINFO = 240 => RtTgsigqueueinfo,
        SYS_WAIT4 = 260 => Wait4,
        SYS_PRLIMIT64 = 261 => Prlimit64,
        SYS_RENAMEAT2 = 276 => Renameat2,
        SYS_GETRANDOM = 278 => Getrandom,
        SYS_STATX = 291 => Statx,
        SYS_RSEQ = 293 => Rseq,
        SYS_PIDFD_SEND_SIGNAL = 424 => PidfdSendSignal,
        SYS_PIDFD_OPEN = 434 => PidfdOpen,
        SYS_CLONE3 = 435 => Clone3,
        SYS_CLOSE_RANGE = 436 => CloseRange,
        SYS_FACCESSAT2 = 439 => Faccessat2,
        SYS_EPOLL_PWAIT2 = 441 => EpollPwait2,
        SYS_FCHMODAT2 = 452 => Fchmodat2,
    }
    /// End of user space (`2^48`) on Linux arm64: `edges` observed `write(1, 1 << 48, 0) == 0`
    /// and `write(1, 1 << 49, 0) == -EFAULT` on Linux 7.0.0-1020-azure (`ubuntu-24.04-arm`).
    pub const USER_END: u64 = 0x0001_0000_0000_0000;

    /// What `x8` asks for, by its low 32 bits, and the arguments in the order that everybody else knows, which
    /// is x86-64's.
    ///
    /// Only `clone` has another one here: its last two arguments change places. clone(2), "C library/kernel
    /// differences".
    ///
    /// Verified on real Linux (`ubuntu-24.04-arm`, `native-arm64`): `x8 = 64 | (1 << 32)` executes
    /// `write`, while `64 | (1 << 31)` returns `-ENOSYS`.
    ///
    /// Bare: the register with the call's number, and this makes a [`Call`] of it.
    #[inline]
    pub fn call<T>(number: u64, args: [T; 6]) -> (Call, [T; 6]) {
        let call = named(low_half(number));
        let args = match args {
            [flags, stack, parent, tls, child, none]
                if call == Call::Clone && !wrong!(ArmsArgumentsAsOnX86) =>
            {
                [flags, stack, parent, child, tls, none]
            }
            same => same,
        };
        (call, args)
    }
    /// Whose call `x8` asks for, by the same 32 bits. `None` if every program has it, or if nobody knows it. Whether anybody
    /// has written it yet makes no difference.
    ///
    /// Bare: the register with the call's number, and this makes a [`Feature`] of it.
    #[inline]
    pub fn feature(number: u64) -> Option<Feature> {
        features::AARCH64.of(low_half(number))
    }
}

/// What else Linux does differently on its two CPUs, for whoever doesn't know which one it is.
pub trait Cpu: Copy + Debug + Eq + 'static {
    /// What fstat(2) writes.
    type Stat: Gives + From<FileInfo>;
    /// What epoll_ctl(2) reads and epoll_wait(2) writes: `struct epoll_event`.
    type Event: EventRecord;
    /// Flags of an open file: open(2).
    const O_DIRECT: u32;
    const O_LARGEFILE: u32;
    const O_DIRECTORY: u32;
    const O_NOFOLLOW: u32;
    /// `MINSIGSTKSZ`, in bytes. A handler's frame is longer on arm64. sigaltstack(2) answers ENOMEM to less.
    const SHORTEST_SIGNAL_STACK: u64;
    /// The lowest address that a program without privileges may map: `/proc/sys/vm/mmap_min_addr` in proc_sys_vm(5). It's a
    /// setting, and this is what Ubuntu and Debian have.
    const LOWEST: UserVa;
    /// Bits of an address that munmap(2) and mprotect(2) don't look at.
    const MARK: u64;
    /// `MAP_32BIT` in mmap(2), or nothing.
    const MAP_32BIT: u32;
    /// The flags of mmap(2) that only this CPU has, as far as `MAP_SHARED_VALIDATE` lets them pass. x86-64 has [`Cpu::MAP_32BIT`] and
    /// one more, which means nothing here.
    const MAP_FLAGS: u32;
    /// The sizes of large pages, as powers of two, and first the one that a program gets if it names none: mmap(2) and Linux's
    /// `hugetlbpage.rst`.
    const LARGE_PAGES: &'static [u32];
    /// Whether a signal frame placed on an alternate stack must stay at or above `ss_sp`.
    const ALTSTACK_BOUNDS: AltstackBounds;
    /// What happens to vector registers and flags when entering a signal handler.
    const HANDLER_ENTRY: HandlerEntry;
    /// What happens when a signal action has no `SA_RESTORER` flag.
    const RESTORER_POLICY: RestorerPolicy;
    /// Which stack pointer `rt_sigreturn` checks when restoring `uc_stack`.
    const ALTSTACK_ON_SIGRETURN: AltstackRestoreCheck;
    /// `si_code` reported in SIGSEGV when `rt_sigreturn` fails to read or validate a frame.
    const SIGRETURN_FAULT_CODE: SigCode;
    /// `AT_MINSIGSTKSZ`, in bytes.
    const LONGEST_FRAME: usize;
    /// Contiguous bytes needed in the thread's frame buffer.
    const FRAME_ROOM: usize;
    /// How much of `siginfo_t` `waitid` requires inside the user half before writing (#5040).
    const WAITID_BOUNDS: WaitidBounds;
}
/// How much of `siginfo_t` `waitid` requires to lie inside the user half before writing (#5040).
///
/// Real Linux 7.0 (`records_at_the_end`): x86-64 checks each written `u32` field (within the first 28 bytes)
/// individually; arm64 checks all 128 bytes of `siginfo_t` up front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitidBounds {
    /// Only the 28 bytes that `waitid` writes (`SigWhat` and `SigChild`), number by number.
    WrittenParts,
    /// All 128 bytes of `SigInfo` must fit in the user half up front, or nothing is written.
    WholeSigInfo,
}
/// Linux's [`Cpu::LOWEST`].
///
/// Bare: an address as Linux says it, and this makes a [`UserVa`] of it.
const fn lowest(at: u64) -> UserVa {
    match UserVa::new(at) {
        Some(at) => at,
        None => UserVa::LOWEST,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X86_64 {}
impl Cpu for X86_64 {
    type Stat = StatX86;
    type Event = EventX86;
    const O_DIRECT: u32 = 0o40000;
    const O_LARGEFILE: u32 = 0o100000;
    const O_DIRECTORY: u32 = 0o200000;
    const O_NOFOLLOW: u32 = 0o400000;
    const SHORTEST_SIGNAL_STACK: u64 = 2048;
    const LOWEST: UserVa = lowest(0x1_0000);
    const MARK: u64 = 0;
    const MAP_32BIT: u32 = 0x40;
    const MAP_FLAGS: u32 = Self::MAP_32BIT | 0x80;
    const LARGE_PAGES: &'static [u32] = &[21, 30];
    const ALTSTACK_BOUNDS: AltstackBounds = AltstackBounds::Checked;
    const HANDLER_ENTRY: HandlerEntry = HandlerEntry::ResetVectorsAndDirection;
    const RESTORER_POLICY: RestorerPolicy = RestorerPolicy::FaultWithout;
    const ALTSTACK_ON_SIGRETURN: AltstackRestoreCheck = AltstackRestoreCheck::BeforeRestore;
    const SIGRETURN_FAULT_CODE: SigCode = SigCode::KERNEL;
    const LONGEST_FRAME: usize = frame::x86_64::LONGEST_FRAME;
    const FRAME_ROOM: usize = frame::x86_64::FRAME_LEN;
    const WAITID_BOUNDS: WaitidBounds = WaitidBounds::WrittenParts;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aarch64 {}
impl Cpu for Aarch64 {
    type Stat = StatArm;
    type Event = EventArm;
    const O_DIRECT: u32 = 0o200000;
    const O_LARGEFILE: u32 = 0o400000;
    const O_DIRECTORY: u32 = 0o40000;
    const O_NOFOLLOW: u32 = 0o100000;
    const SHORTEST_SIGNAL_STACK: u64 = 5120;
    const LOWEST: UserVa = lowest(0x8000);
    const MARK: u64 = 0xff << 56;
    const MAP_32BIT: u32 = 0;
    const MAP_FLAGS: u32 = 0;
    const LARGE_PAGES: &'static [u32] = &[21, 16, 25, 30];
    const ALTSTACK_BOUNDS: AltstackBounds = AltstackBounds::MemoryOnly;
    const HANDLER_ENTRY: HandlerEntry = HandlerEntry::KeepVectorsAndFlags;
    const RESTORER_POLICY: RestorerPolicy = RestorerPolicy::WayBack;
    const ALTSTACK_ON_SIGRETURN: AltstackRestoreCheck = AltstackRestoreCheck::AfterRestore;
    const SIGRETURN_FAULT_CODE: SigCode = SigCode::SEGV_ACCERR;
    const LONGEST_FRAME: usize = frame::aarch64::LONGEST_FRAME;
    const FRAME_ROOM: usize = frame::aarch64::FRAME_LEN;
    const WAITID_BOUNDS: WaitidBounds = WaitidBounds::WholeSigInfo;
}

pub(crate) mod only_here {
    pub trait OnlyHere {}
}
/// What a number that a program passes can mean.
///
/// Only this crate can say that something is one. So whoever has an argument gets one of these types out of it,
/// and never the number:
/// ```compile_fail,E0277
/// struct Bare(u64);
/// impl carrick_linux_abi::FromArg for Bare {
///     fn from_arg(raw: u64) -> Option<Self> { Some(Bare(raw)) }
/// }
/// ```
pub trait FromArg: Sized + only_here::OnlyHere {
    /// `None` if it means nothing. What Linux answers then depends on the call.
    ///
    /// Bare: a register, and this makes the type of it.
    fn from_arg(raw: u64) -> Option<Self>;
}
/// The same for a type that any number is one of. So there is no error to choose, and whoever reads one gets it.
pub trait FromAnyArg: only_here::OnlyHere {
    /// Bare: a register, and this makes the type of it.
    fn from_any_arg(raw: u64) -> Self;
}
/// `None` if it's outside the user half. Whether anything is there is for somebody else.
///
/// Some calls only keep an address, and look at it later or never: `set_robust_list`, and the `tls` of `clone`. Linux
/// takes any number there and gives the same one back, so that is a [`Word`](crate::Word).
impl only_here::OnlyHere for Option<UserVa> {}
impl FromAnyArg for Option<UserVa> {
    fn from_any_arg(raw: u64) -> Option<UserVa> {
        if wrong!(HalfOfAnAddress) {
            return UserVa::new(low_half(raw).into());
        }
        UserVa::new(raw)
    }
}

/// How many bytes a call has moved: `write`, `writev`, `read` and `getrandom`. It's bounded at Linux's `0x7fff_f000`
/// limit so a success can never collide with a negated [`Errno`]. read(2) has that in its "Notes".
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteCount(u32);

impl ByteCount {
    pub const MAX: usize = 0x7fff_f000;

    /// Returns `None` if `count` exceeds [`Self::MAX`].
    ///
    /// Bare: a count of bytes, and this makes the type of it.
    pub const fn new(count: usize) -> Option<ByteCount> {
        if count <= Self::MAX {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded to 0..=0x7fff_f000 above"
            )]
            Some(ByteCount(count as u32))
        } else {
            None
        }
    }

    /// Caps `count` at [`Self::MAX`], matching Linux `write`.
    ///
    /// Bare: a count of bytes, and this makes the type of it.
    pub const fn capped(count: usize) -> ByteCount {
        if count > Self::MAX {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Self::MAX is 0x7fff_f000, which fits in u32"
            )]
            ByteCount(Self::MAX as u32)
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded to <= 0x7fff_f000 above"
            )]
            ByteCount(count as u32)
        }
    }

    /// Bare: a count of bytes.
    pub const fn get(self) -> usize {
        self.0 as usize
    }
}

/// The return value of a Linux system call.
///
/// Cannot be constructed directly:
/// ```compile_fail,E0423
/// let _ = carrick_linux_abi::Answer(0);
/// ```
///
/// Cannot be constructed from an unbounded `usize`:
/// ```compile_fail,E0277
/// let _ = carrick_linux_abi::Answer::from(usize::MAX);
/// ```
/// Nor from any other bare number:
/// ```compile_fail,E0277
/// let _ = carrick_linux_abi::Answer::from(0u32);
/// ```
/// ```compile_fail,E0624
/// let _ = carrick_linux_abi::Answer::number(0);
/// ```
///
/// The only minus sign in this crate is where an [`Errno`] becomes one (NUMBER). So it is a very large number, and
/// nothing else that becomes an answer is nearly as large. Only the [`Seconds`] of a clock that shows a time just before 1970 are, and a
/// [`TimerSlack`] of centuries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer(u64);

impl Answer {
    /// For the syscall return register (`rax` on x86-64, `x0` on arm64).
    ///
    /// Bare: what goes into that register.
    pub const fn register(self) -> u64 {
        self.0
    }
    /// For a type of this crate that is an answer. None can be mistaken for an error, because it's only 32 bits.
    ///
    /// Bare: what such a type is made of.
    pub(crate) const fn number(n: u32) -> Answer {
        Answer(n as u64)
    }
}

impl From<Errno> for Answer {
    fn from(e: Errno) -> Self {
        Answer(u64::from(e.code()).wrapping_neg())
    }
}
impl From<ByteCount> for Answer {
    fn from(count: ByteCount) -> Self {
        Answer::number(count.0)
    }
}
/// A call that worked and has nothing to say answers 0.
impl From<()> for Answer {
    fn from((): ()) -> Self {
        Answer::number(0)
    }
}
impl From<AlarmLeft> for Answer {
    fn from(left: AlarmLeft) -> Self {
        Answer::number(left.0)
    }
}
/// What rt_sigtimedwait(2) has taken.
impl From<Signal> for Answer {
    fn from(taken: Signal) -> Self {
        Answer::number(taken.get().into())
    }
}
impl From<Pid> for Answer {
    fn from(who: Pid) -> Self {
        Answer::number(who.get())
    }
}
impl From<Tid> for Answer {
    fn from(who: Tid) -> Self {
        Answer::number(who.get())
    }
}
impl From<Group> for Answer {
    fn from(group: Group) -> Self {
        group.maker().into()
    }
}
impl From<Session> for Answer {
    fn from(session: Session) -> Self {
        session.maker().into()
    }
}
/// 0 is nobody: a parent outside the container (getppid(2)), or no child that has ended (`WNOHANG` in wait(2)).
impl From<Option<Pid>> for Answer {
    fn from(who: Option<Pid>) -> Self {
        who.map_or(().into(), Answer::from)
    }
}
impl From<Fd> for Answer {
    fn from(fd: Fd) -> Self {
        Answer::number(fd.get())
    }
}
impl From<UserVa> for Answer {
    fn from(at: UserVa) -> Self {
        Answer(at.get())
    }
}
/// At most 2^63 - 1, so nobody takes it for an error.
impl From<Position> for Answer {
    fn from(at: Position) -> Self {
        Answer(at.get())
    }
}
impl From<Seconds> for Answer {
    fn from(Seconds(at): Seconds) -> Self {
        Answer(at)
    }
}
impl From<TimerSlack> for Answer {
    fn from(TimerSlack(late): TimerSlack) -> Self {
        Answer(late)
    }
}
impl From<ClockTicks> for Answer {
    fn from(ticks: ClockTicks) -> Self {
        Answer(ticks.get())
    }
}
