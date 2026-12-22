//! Guest-safe Linux syscall numbering and wait-option domains.
#![no_std]

use bitflags::bitflags;

mod capability;
mod errno;
/// Opaque 64-bit guest `epoll_event.data` token.
///
/// Carrick carries this value verbatim between guest `epoll_ctl` and
/// `epoll_wait` without interpreting, packing, or mutating its bits.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::hash::Hash,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
#[repr(transparent)]
pub struct EpollUserData([u8; 8]);

impl EpollUserData {
    pub const ZERO: Self = Self([0; 8]);

    pub const fn from_guest(raw: u64) -> Self {
        Self::from_le_bytes(raw.to_le_bytes())
    }

    pub const fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.0
    }

    pub const fn raw(self) -> u64 {
        u64::from_le_bytes(self.to_le_bytes())
    }
}

/// Linux epoll_event wire strides; x86_64 packs the u64 payload at byte four.
pub const LINUX_AARCH64_EPOLL_EVENT_BYTES: u64 = 16;
/// Packed Linux x86_64 epoll_event wire stride.
pub const LINUX_X8664_EPOLL_EVENT_BYTES: u64 = 12;

// Linux terminal and file-description ioctls, shared by ring staging and the carrier.
pub const LINUX_TCGETS: u64 = 0x5401;
pub const LINUX_TCSETS: u64 = 0x5402;
pub const LINUX_TCSETSW: u64 = 0x5403;
pub const LINUX_TCSETSF: u64 = 0x5404;
pub const LINUX_TCGETA: u64 = 0x5405;
pub const LINUX_TCSETA: u64 = 0x5406;
pub const LINUX_TCSETAW: u64 = 0x5407;
pub const LINUX_TCSETAF: u64 = 0x5408;
pub const LINUX_TCGETS2: u64 = 0x802c_542a;
pub const LINUX_TCSETS2: u64 = 0x402c_542b;
pub const LINUX_TCSETSW2: u64 = 0x402c_542c;
pub const LINUX_TCSETSF2: u64 = 0x402c_542d;
pub const LINUX_TIOCGWINSZ: u64 = 0x5413;
pub const LINUX_TIOCSWINSZ: u64 = 0x5414;
pub const LINUX_FIONREAD: u64 = 0x541B;
pub const LINUX_FIONBIO: u64 = 0x5421;

/// Size of the Linux kernel-ABI `struct termios` for TCGETS/TCSETS on
/// aarch64. It's `c_iflag/c_oflag/c_cflag/c_lflag` (4 u32s = 16 bytes)
/// plus `c_line` (1 byte) and `c_cc[19]` (19 bytes) = **36 bytes**.
///
/// The `c_ispeed`/`c_ospeed` fields belong to `struct termios2` (TCGETS2),
/// a separate ioctl. Writing 44 bytes for TCGETS overflows the
/// caller's stack-allocated buffer by 8, corrupts the stack canary,
/// and trips `__stack_chk_fail` later in any glibc program that calls
/// `isatty()` (which goes through tcgetattr → TCGETS) — i.e. ls, dpkg,
/// etc. Use [`LINUX_TERMIOS_KERNEL_SIZE`] explicitly for those ioctls.
pub const LINUX_TERMIOS_KERNEL_SIZE: usize = 36;
/// Size of the Linux termios2 record, including input and output speeds.
pub const LINUX_TERMIOS2_SIZE: usize = 44;
/// Size of the older Linux termio record, including trailing padding.
pub const LINUX_TERMIO_SIZE: usize = 18;

pub mod ipc;
mod net;
pub use net::{
    LINUX_AF_ALG, LINUX_AF_BLUETOOTH, LINUX_AF_CAN, LINUX_AF_INET, LINUX_AF_INET6,
    LINUX_AF_NETLINK, LINUX_AF_PACKET, LINUX_AF_QIPCRTR, LINUX_AF_RDS, LINUX_AF_TIPC,
    LINUX_AF_UNIX, LINUX_AF_UNSPEC, LINUX_AF_VSOCK, LINUX_IPPROTO_ICMPV6, LINUX_MMSGHDR_BYTES,
    LINUX_MSGHDR_BYTES, LINUX_NETLINK_MAX_LINKS, LINUX_SOCK_DGRAM, LINUX_SOCK_RAW, LINUX_SOCK_RDM,
    LINUX_SOCK_SEQPACKET, LINUX_SOCK_STREAM, LINUX_SOCKADDR_STORAGE_BYTES,
};
mod stat;
pub use stat::{
    LINUX_PAGE_SIZE, LINUX_S_IFBLK, LINUX_S_IFCHR, LINUX_S_IFDIR, LINUX_S_IFIFO, LINUX_S_IFLNK,
    LINUX_S_IFMT, LINUX_S_IFREG, LINUX_S_IFSOCK, LINUX_STATX_ALL, LINUX_STATX_ATIME,
    LINUX_STATX_BASIC_STATS, LINUX_STATX_BLOCKS, LINUX_STATX_BTIME, LINUX_STATX_CTIME,
    LINUX_STATX_DIOALIGN, LINUX_STATX_GID, LINUX_STATX_INO, LINUX_STATX_MNT_ID,
    LINUX_STATX_MNT_ID_UNIQUE, LINUX_STATX_MODE, LINUX_STATX_MTIME, LINUX_STATX_NLINK,
    LINUX_STATX_RESERVED, LINUX_STATX_SIZE, LINUX_STATX_TYPE, LINUX_STATX_UID, LinuxPipeIdentity,
    LinuxSocketIdentity, LinuxStat, LinuxStatFields, LinuxStatx, LinuxStatxTimestamp,
    LinuxX8664Stat, linux_blocks_512, linux_dev_major, linux_dev_minor, linux_synthetic_inode,
};
pub mod syscall_x86_64;

/// futex(2) command and option domains, shared by decoding and observation.
pub const LINUX_FUTEX_WAIT: u64 = 0;
pub const LINUX_FUTEX_WAKE: u64 = 1;
pub const LINUX_FUTEX_WAIT_BITSET: u64 = 9;
pub const LINUX_FUTEX_WAKE_BITSET: u64 = 10;
pub const LINUX_FUTEX_PRIVATE_FLAG: u64 = 128;
pub const LINUX_FUTEX_CLOCK_REALTIME: u64 = 256;
pub const LINUX_FUTEX_CMD_MASK: u64 = !(LINUX_FUTEX_PRIVATE_FLAG | LINUX_FUTEX_CLOCK_REALTIME);

/// Linux directory descriptor selecting the calling task's working directory.
pub const LINUX_AT_FDCWD: u64 = (-100_i64) as u64;
/// `unlinkat` removes a directory rather than a non-directory entry.
pub const LINUX_AT_REMOVEDIR: u64 = 0x200;
/// `linkat` follows a final source symlink.
pub const LINUX_AT_SYMLINK_FOLLOW: u64 = 0x400;
pub const LINUX_AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const LINUX_UTIME_NOW: i64 = (1 << 30) - 1;
pub const LINUX_UTIME_OMIT: i64 = (1 << 30) - 2;
pub const LINUX_RENAME_NOREPLACE: u64 = 1;
pub const LINUX_RENAME_EXCHANGE: u64 = 2;
pub const LINUX_RENAME_WHITEOUT: u64 = 4;
pub use capability::{
    CAP_AUDIT_CONTROL, CAP_AUDIT_READ, CAP_AUDIT_WRITE, CAP_BLOCK_SUSPEND, CAP_BPF,
    CAP_CHECKPOINT_RESTORE, CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER,
    CAP_FSETID, CAP_IPC_LOCK, CAP_IPC_OWNER, CAP_KILL, CAP_LAST_CAP, CAP_LEASE,
    CAP_LINUX_IMMUTABLE, CAP_MAC_ADMIN, CAP_MAC_OVERRIDE, CAP_MKNOD, CAP_NET_ADMIN,
    CAP_NET_BIND_SERVICE, CAP_NET_BROADCAST, CAP_NET_RAW, CAP_PERFMON, CAP_SETFCAP, CAP_SETGID,
    CAP_SETPCAP, CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_CHROOT, CAP_SYS_MODULE,
    CAP_SYS_NICE, CAP_SYS_PACCT, CAP_SYS_PTRACE, CAP_SYS_RAWIO, CAP_SYS_RESOURCE, CAP_SYS_TIME,
    CAP_SYS_TTY_CONFIG, CAP_SYSLOG, CAP_WAKE_ALARM, LinuxCapabilitySet,
};
pub use errno::{
    LINUX_E2BIG, LINUX_EACCES, LINUX_EAGAIN, LINUX_EBADF, LINUX_ECHILD, LINUX_EEXIST, LINUX_EFAULT,
    LINUX_EFBIG, LINUX_EIDRM, LINUX_EINTR, LINUX_EINVAL, LINUX_EIO, LINUX_EMFILE, LINUX_EMSGSIZE,
    LINUX_ENAMETOOLONG, LINUX_ENODEV, LINUX_ENOENT, LINUX_ENOMEM, LINUX_ENOMSG, LINUX_ENOSPC,
    LINUX_ENOSYS, LINUX_ENOTDIR, LINUX_ENOTTY, LINUX_EOPNOTSUPP, LINUX_EPERM, LINUX_EPIPE,
    LINUX_ERANGE, LINUX_ESPIPE, LINUX_ESRCH, LINUX_ETIMEDOUT, LinuxErrno,
};

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxPollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// One poll result field; the input fields remain owned by the caller.
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub struct PollReventsOutput {
    record: carrick_guest_arch::GuestVa,
    bytes: [u8; 2],
}

impl PollReventsOutput {
    pub fn new(record: carrick_guest_arch::GuestVa, revents: i16) -> Self {
        Self {
            record,
            bytes: revents.to_ne_bytes(),
        }
    }

    pub fn unit(&self) -> Result<(carrick_guest_arch::GuestVa, &[u8; 2]), LinuxErrno> {
        let address = self
            .record
            .checked_add(core::mem::offset_of!(LinuxPollFd, revents) as u64)
            .ok_or(LINUX_EFAULT)?;
        Ok((address, &self.bytes))
    }
}

mod signal;
pub use signal::{
    AARCH64_EL0_USER_PSTATE_MASK, CARRICK_X8664_XSTATE_TRAILER_MAGIC,
    CARRICK_X8664_XSTATE_TRAILER_VERSION, CarrickX8664XstateTrailer, LINUX_AARCH64_ESR_MAGIC,
    LINUX_AARCH64_SIGCONTEXT_RESERVED_BYTES, LINUX_BUS_ADRALN, LINUX_BUS_ADRERR,
    LINUX_CLD_CONTINUED, LINUX_CLD_DUMPED, LINUX_CLD_EXITED, LINUX_CLD_KILLED, LINUX_CLD_STOPPED,
    LINUX_FPSIMD_MAGIC, LINUX_ILL_ILLOPC, LINUX_KERNEL_SIGSET_SIZE, LINUX_POLL_MSG,
    LINUX_RT_SIGSET_SIZE, LINUX_SA_NOCLDSTOP, LINUX_SA_NOCLDWAIT, LINUX_SA_NODEFER,
    LINUX_SA_ONSTACK, LINUX_SA_RESETHAND, LINUX_SA_RESTART, LINUX_SA_RESTORER, LINUX_SA_SIGINFO,
    LINUX_SEGV_ACCERR, LINUX_SEGV_MAPERR, LINUX_SI_KERNEL, LINUX_SI_MESGQ, LINUX_SI_QUEUE,
    LINUX_SI_TIMER, LINUX_SI_TKILL, LINUX_SI_USER, LINUX_SIG_DFL, LINUX_SIG_IGN, LINUX_SIGABRT,
    LINUX_SIGALRM, LINUX_SIGBUS, LINUX_SIGCHLD, LINUX_SIGCONT, LINUX_SIGFPE, LINUX_SIGHUP,
    LINUX_SIGILL, LINUX_SIGINFO_SIZE, LINUX_SIGINT, LINUX_SIGIO, LINUX_SIGKILL, LINUX_SIGPIPE,
    LINUX_SIGPROF, LINUX_SIGPWR, LINUX_SIGQUIT, LINUX_SIGRETURN_TRAMPOLINE_BASE, LINUX_SIGSEGV,
    LINUX_SIGSET_WORDS, LINUX_SIGSTKFLT, LINUX_SIGSTOP, LINUX_SIGSYS, LINUX_SIGTERM, LINUX_SIGTRAP,
    LINUX_SIGTSTP, LINUX_SIGTTIN, LINUX_SIGTTOU, LINUX_SIGURG, LINUX_SIGUSR1, LINUX_SIGUSR2,
    LINUX_SIGVTALRM, LINUX_SIGWINCH, LINUX_SIGXCPU, LINUX_SIGXFSZ, LINUX_SS_AUTODISARM,
    LINUX_SS_DISABLE, LINUX_SS_ONSTACK, LINUX_TRAP_BRKPT, LINUX_TRAP_HWBKPT, LINUX_TRAP_TRACE,
    LINUX_UCONTEXT_SIGMASK_PAD_BYTES, LINUX_X8664_USER_CS, LINUX_X8664_USER_DS, LinuxFpsimdContext,
    LinuxSigaction, LinuxSigaltstack, LinuxSiginfo, LinuxSignalContext, LinuxSignalStack,
    LinuxUcontext, X8664_FP_XSTATE_MAGIC1, X8664_FP_XSTATE_MAGIC2, X8664_FP_XSTATE_MAGIC2_SIZE,
    X8664_FP_XSTATE_SW_BYTES_OFFSET, X8664_RTSIGFRAME_FPSTATE_OFFSET, X8664_XFEATURE_PKRU,
    X8664_XSAVE_AREA_MAX_LEN, X8664_XSAVE_HEADER_LEN, X8664_XSAVE_LEGACY_LEN, X8664_XSAVE_MIN_LEN,
    X8664Fpstate, X8664FpxSwBytes, X8664Rtsigframe, X8664Sigcontext, X8664Ucontext,
    X8664XsaveHeader,
};

/// Canonical numbers served by the shared guest lifecycle owner.
pub mod nr {
    /// Linux interval timer programming (also the owner of x86 alarm).
    pub const SETITIMER: CanonicalNr = CanonicalNr(103);
    use super::CanonicalNr;

    pub const CAPGET: CanonicalNr = CanonicalNr(90);
    pub const CAPSET: CanonicalNr = CanonicalNr(91);
    pub const PERSONALITY: CanonicalNr = CanonicalNr(92);
    pub const EXIT_GROUP: CanonicalNr = CanonicalNr(94);
    pub const FUTEX: CanonicalNr = CanonicalNr(98);
    pub const SCHED_SETAFFINITY: CanonicalNr = CanonicalNr(122);
    pub const SCHED_GETAFFINITY: CanonicalNr = CanonicalNr(123);
    pub const SCHED_GET_PRIORITY_MAX: CanonicalNr = CanonicalNr(125);
    pub const SCHED_GET_PRIORITY_MIN: CanonicalNr = CanonicalNr(126);
    pub const SCHED_RR_GET_INTERVAL: CanonicalNr = CanonicalNr(127);
    pub const SET_TID_ADDRESS: CanonicalNr = CanonicalNr(96);
    pub const GET_ROBUST_LIST: CanonicalNr = CanonicalNr(100);
    pub const SETREGID: CanonicalNr = CanonicalNr(143);
    pub const SETGID: CanonicalNr = CanonicalNr(144);
    pub const SETREUID: CanonicalNr = CanonicalNr(145);
    pub const SETUID: CanonicalNr = CanonicalNr(146);
    pub const SETRESUID: CanonicalNr = CanonicalNr(147);
    pub const GETRESUID: CanonicalNr = CanonicalNr(148);
    pub const SETRESGID: CanonicalNr = CanonicalNr(149);
    pub const GETRESGID: CanonicalNr = CanonicalNr(150);
    pub const SETFSUID: CanonicalNr = CanonicalNr(151);
    pub const SETFSGID: CanonicalNr = CanonicalNr(152);
    pub const SETPGID: CanonicalNr = CanonicalNr(154);
    pub const GETPGID: CanonicalNr = CanonicalNr(155);
    pub const GETSID: CanonicalNr = CanonicalNr(156);
    pub const SETSID: CanonicalNr = CanonicalNr(157);
    pub const GETGROUPS: CanonicalNr = CanonicalNr(158);
    pub const SETGROUPS: CanonicalNr = CanonicalNr(159);
    pub const UNAME: CanonicalNr = CanonicalNr(160);
    pub const SETHOSTNAME: CanonicalNr = CanonicalNr(161);
    pub const SETDOMAINNAME: CanonicalNr = CanonicalNr(162);
    pub const GETRLIMIT: CanonicalNr = CanonicalNr(163);
    pub const SETRLIMIT: CanonicalNr = CanonicalNr(164);
    pub const GETRUSAGE: CanonicalNr = CanonicalNr(165);
    pub const UMASK: CanonicalNr = CanonicalNr(166);
    pub const PRCTL: CanonicalNr = CanonicalNr(167);
    pub const GETPPID: CanonicalNr = CanonicalNr(173);
    pub const GETUID: CanonicalNr = CanonicalNr(174);
    pub const GETEUID: CanonicalNr = CanonicalNr(175);
    pub const GETGID: CanonicalNr = CanonicalNr(176);
    pub const GETEGID: CanonicalNr = CanonicalNr(177);
    pub const SYSINFO: CanonicalNr = CanonicalNr(179);
    pub const MQ_OPEN: CanonicalNr = CanonicalNr(180);
    pub const MQ_UNLINK: CanonicalNr = CanonicalNr(181);
    pub const MQ_TIMEDSEND: CanonicalNr = CanonicalNr(182);
    pub const MQ_TIMEDRECEIVE: CanonicalNr = CanonicalNr(183);
    pub const MQ_NOTIFY: CanonicalNr = CanonicalNr(184);
    pub const MQ_GETSETATTR: CanonicalNr = CanonicalNr(185);
    pub const MSGGET: CanonicalNr = CanonicalNr(186);
    pub const MSGCTL: CanonicalNr = CanonicalNr(187);
    pub const MSGRCV: CanonicalNr = CanonicalNr(188);
    pub const MSGSND: CanonicalNr = CanonicalNr(189);
    pub const SEMGET: CanonicalNr = CanonicalNr(190);
    pub const SEMCTL: CanonicalNr = CanonicalNr(191);
    pub const SEMTIMEDOP: CanonicalNr = CanonicalNr(192);
    pub const SEMOP: CanonicalNr = CanonicalNr(193);
    pub const SHMGET: CanonicalNr = CanonicalNr(194);
    pub const SHMCTL: CanonicalNr = CanonicalNr(195);
    pub const SHMAT: CanonicalNr = CanonicalNr(196);
    pub const SHMDT: CanonicalNr = CanonicalNr(197);
    pub const WAIT4: CanonicalNr = CanonicalNr(260);
    pub const WAITID: CanonicalNr = CanonicalNr(95);
    pub const PPOLL: CanonicalNr = CanonicalNr(73);
    pub const RESTART_SYSCALL: CanonicalNr = CanonicalNr(128);
    pub const SIGNALFD4: CanonicalNr = CanonicalNr(74);
    pub const TIMERFD_CREATE: CanonicalNr = CanonicalNr(85);
    pub const TIMERFD_SETTIME: CanonicalNr = CanonicalNr(86);
    pub const TIMERFD_GETTIME: CanonicalNr = CanonicalNr(87);
    pub const GETITIMER: CanonicalNr = CanonicalNr(102);
    pub const TIMER_CREATE: CanonicalNr = CanonicalNr(107);
    pub const TIMER_GETTIME: CanonicalNr = CanonicalNr(108);
    pub const TIMER_GETOVERRUN: CanonicalNr = CanonicalNr(109);
    pub const TIMER_SETTIME: CanonicalNr = CanonicalNr(110);
    pub const TIMER_DELETE: CanonicalNr = CanonicalNr(111);
    pub const KILL: CanonicalNr = CanonicalNr(129);
    pub const TKILL: CanonicalNr = CanonicalNr(130);
    pub const TGKILL: CanonicalNr = CanonicalNr(131);
    pub const SIGALTSTACK: CanonicalNr = CanonicalNr(132);
    pub const RT_SIGSUSPEND: CanonicalNr = CanonicalNr(133);
    pub const RT_SIGACTION: CanonicalNr = CanonicalNr(134);
    pub const RT_SIGPENDING: CanonicalNr = CanonicalNr(136);
    pub const RT_SIGTIMEDWAIT: CanonicalNr = CanonicalNr(137);
    pub const RT_SIGQUEUEINFO: CanonicalNr = CanonicalNr(138);
    pub const RT_SIGRETURN: CanonicalNr = CanonicalNr(139);
    pub const CLONE: CanonicalNr = CanonicalNr(220);
    pub const EXECVE: CanonicalNr = CanonicalNr(221);
    pub const RT_TGSIGQUEUEINFO: CanonicalNr = CanonicalNr(240);
    pub const PRLIMIT64: CanonicalNr = CanonicalNr(261);
    pub const EXECVEAT: CanonicalNr = CanonicalNr(281);
    pub const TIMER_GETTIME64: CanonicalNr = CanonicalNr(408);
    pub const TIMER_SETTIME64: CanonicalNr = CanonicalNr(409);
    pub const TIMERFD_GETTIME64: CanonicalNr = CanonicalNr(410);
    pub const TIMERFD_SETTIME64: CanonicalNr = CanonicalNr(411);
    pub const PIDFD_SEND_SIGNAL: CanonicalNr = CanonicalNr(424);
    pub const CLONE3: CanonicalNr = CanonicalNr(435);
}

pub const LINUX_CLONE_THREAD: u64 = 0x0001_0000;

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTimeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl LinuxTimeval {
    pub const fn new(tv_sec: i64, tv_usec: i64) -> Self {
        Self { tv_sec, tv_usec }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTimezone {
    pub tz_minuteswest: i32,
    pub tz_dsttime: i32,
}

impl LinuxTimezone {
    pub const fn utc() -> Self {
        Self {
            tz_minuteswest: 0,
            tz_dsttime: 0,
        }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTms {
    pub tms_utime: i64,
    pub tms_stime: i64,
    pub tms_cutime: i64,
    pub tms_cstime: i64,
}

impl LinuxTms {
    pub const fn zeroed() -> Self {
        Self {
            tms_utime: 0,
            tms_stime: 0,
            tms_cutime: 0,
            tms_cstime: 0,
        }
    }
}

pub const LINUX_CLK_TCK: i64 = 100;

/// Linux `clockid_t` values (`include/uapi/linux/time.h`). Shared by the
/// host dispatcher and the ring sleep owner so both classify one clock set.
pub const LINUX_CLOCK_REALTIME: u64 = 0;
pub const LINUX_CLOCK_MONOTONIC: u64 = 1;
pub const LINUX_CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
pub const LINUX_CLOCK_THREAD_CPUTIME_ID: u64 = 3;
pub const LINUX_CLOCK_MONOTONIC_RAW: u64 = 4;
pub const LINUX_CLOCK_REALTIME_COARSE: u64 = 5;
pub const LINUX_CLOCK_MONOTONIC_COARSE: u64 = 6;
pub const LINUX_CLOCK_BOOTTIME: u64 = 7;
pub const LINUX_CLOCK_REALTIME_ALARM: u64 = 8;
pub const LINUX_CLOCK_BOOTTIME_ALARM: u64 = 9;
pub const LINUX_CLOCK_TAI: u64 = 11;
/// A negative (dynamic) `clockid_t` is `~pid << 3 | bits`: the low two bits
/// select the CPU clock (`CPUCLOCK_WHICH`), bit 2 makes it per-thread, and
/// the low three bits equal to `CLOCKFD` name a posix-clock file descriptor.
pub const LINUX_CLOCK_CPU_WHICH_MASK: u32 = 0b011;
pub const LINUX_CLOCK_CPU_PERTHREAD: u32 = 0b100;
pub const LINUX_CLOCK_FD: u32 = 0b011;
/// The syscall resolution and the coarse clock grid, also used by the ARM vDSO.
pub const LINUX_CLOCK_RESOLUTION_NSEC: i64 = 1_000_000;

/// Carrick's clock resolution, for every clock id [`linux_clock_read`] knows.
pub const fn linux_clock_resolution_ns(clock_id: i32) -> Option<i64> {
    match linux_clock_read(clock_id as u32 as u64) {
        Some(_) => Some(LINUX_CLOCK_RESOLUTION_NSEC),
        None => None,
    }
}

/// The time base one `clock_gettime(2)` clock id reads.
///
/// The one classification the host dispatcher and both ring entries share,
/// so a clock id cannot be valid on one path and EINVAL on another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxClockRead {
    /// `CLOCK_REALTIME`, `CLOCK_REALTIME_ALARM` and `CLOCK_TAI`. Carrick keeps
    /// the TAI offset at 0, Linux's default (a native 6.12 probe reads
    /// TAI - REALTIME = 0 s).
    Realtime,
    /// `CLOCK_REALTIME_COARSE`: the wall clock on the coarse grid.
    RealtimeCoarse,
    /// `CLOCK_MONOTONIC` and `CLOCK_MONOTONIC_RAW`.
    Monotonic,
    /// `CLOCK_MONOTONIC_COARSE`: the monotonic clock on the coarse grid.
    MonotonicCoarse,
    /// `CLOCK_BOOTTIME` and `CLOCK_BOOTTIME_ALARM`.
    Boottime,
    /// A CPU-time clock: the static `CLOCK_PROCESS_CPUTIME_ID` and
    /// `CLOCK_THREAD_CPUTIME_ID`, or a dynamic `~pid << 3 | bits` id.
    Cpu(LinuxCpuClock),
}

/// Which CPU time a CPU clock samples (`CPUCLOCK_WHICH`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxCpuSample {
    /// User plus system time.
    Prof,
    /// User time only.
    Virt,
    /// Scheduler runtime: what the static CPU-time ids and
    /// `clock_getcpuclockid(3)`/`pthread_getcpuclockid(3)` name.
    Sched,
}

/// One CPU-time clock.
///
/// The id's pid field is private: a venue reaches the task a clock reads
/// only through [`LinuxCpuClock::owner`], which applies Linux's caller rule,
/// so no venue can resolve the caller's own tid as some other process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxCpuClock {
    /// A thread's clock, not its process's.
    pub per_thread: bool,
    pub sample: LinuxCpuSample,
    /// The pid or tid a dynamic id names. `None` names the caller: the
    /// static ids, and a dynamic id whose pid field is 0.
    target: Option<core::num::NonZeroU32>,
}

/// The task a CPU clock reads, resolved against the calling thread's tid in
/// its own pid namespace ([`LinuxCpuClock::owner`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxCpuClockOwner {
    /// The calling thread: the static `CLOCK_THREAD_CPUTIME_ID`, a
    /// per-thread id with pid field 0, or one naming the caller's own tid.
    CallerThread,
    /// The calling thread's process: the static `CLOCK_PROCESS_CPUTIME_ID`,
    /// a process id with pid field 0, or one naming the caller's own tid,
    /// leader or not.
    CallerProcess,
    /// Another thread by tid. It reads only a live thread of the caller's
    /// own thread group; any other tid is EINVAL.
    Thread(core::num::NonZeroU32),
    /// Another process by pid: a thread-group leader, live or an unreaped
    /// zombie. Any other tid, a sibling's non-leader tid included, is EINVAL.
    Process(core::num::NonZeroU32),
}

impl LinuxCpuClock {
    /// The id names its caller without a tid: a static CPU-time id, or a
    /// dynamic id whose pid field is 0.
    pub const fn names_caller_implicitly(self) -> bool {
        self.target.is_none()
    }

    /// The task this clock reads when `caller_tid` asks.
    ///
    /// Linux (clock_gettime(2), clock_getcpuclockid(3); a native Linux 6.12
    /// x86_64 probe): a process clock encoded with the caller's own tid reads
    /// the caller's process, even from a non-leader thread, where
    /// `clock_getcpuclockid(3)` refuses that tid with ESRCH. The same tid
    /// from any other thread names no process and is EINVAL.
    pub const fn owner(self, caller_tid: core::num::NonZeroU32) -> LinuxCpuClockOwner {
        match (self.target, self.per_thread) {
            (Some(tid), true) if tid.get() != caller_tid.get() => LinuxCpuClockOwner::Thread(tid),
            (Some(pid), false) if pid.get() != caller_tid.get() => LinuxCpuClockOwner::Process(pid),
            (_, true) => LinuxCpuClockOwner::CallerThread,
            (_, false) => LinuxCpuClockOwner::CallerProcess,
        }
    }
}

/// Classify a `clockid_t` as Linux does for `clock_gettime(2)`, or `None`
/// for an id that is EINVAL before the clock or the output is touched.
///
/// `clockid_t` is a C int: Linux never sees the upper half of the register
/// (a native probe of `0x1_0000_0001` reads `CLOCK_MONOTONIC`). Source:
/// clock_gettime(2), clock_getcpuclockid(3) and a native Linux 6.12 x86_64
/// errno probe: ids 10, 12 and up are EINVAL; a dynamic id whose low three
/// bits are `CLOCKFD` names a posix-clock device, and carrick has none, so
/// it is EINVAL as it is natively for a non-clock fd; a CPU clock with
/// `CPUCLOCK_WHICH` 3 is EINVAL.
pub const fn linux_clock_read(clock_id: u64) -> Option<LinuxClockRead> {
    let id = clock_id as u32 as i32;
    if id < 0 {
        let bits = id as u32;
        let sample = match bits & LINUX_CLOCK_CPU_WHICH_MASK {
            0 => LinuxCpuSample::Prof,
            1 => LinuxCpuSample::Virt,
            2 => LinuxCpuSample::Sched,
            // CLOCKFD, or an invalid per-thread `CPUCLOCK_WHICH`.
            _ => return None,
        };
        // `~pid << 3`: an arithmetic shift recovers `~pid`.
        let pid = !(id >> 3) as u32;
        return Some(LinuxClockRead::Cpu(LinuxCpuClock {
            per_thread: bits & LINUX_CLOCK_CPU_PERTHREAD != 0,
            sample,
            target: core::num::NonZeroU32::new(pid),
        }));
    }
    Some(match id as u64 {
        LINUX_CLOCK_REALTIME | LINUX_CLOCK_REALTIME_ALARM | LINUX_CLOCK_TAI => {
            LinuxClockRead::Realtime
        }
        LINUX_CLOCK_REALTIME_COARSE => LinuxClockRead::RealtimeCoarse,
        LINUX_CLOCK_MONOTONIC | LINUX_CLOCK_MONOTONIC_RAW => LinuxClockRead::Monotonic,
        LINUX_CLOCK_MONOTONIC_COARSE => LinuxClockRead::MonotonicCoarse,
        LINUX_CLOCK_BOOTTIME | LINUX_CLOCK_BOOTTIME_ALARM => LinuxClockRead::Boottime,
        LINUX_CLOCK_PROCESS_CPUTIME_ID | LINUX_CLOCK_THREAD_CPUTIME_ID => {
            LinuxClockRead::Cpu(LinuxCpuClock {
                per_thread: id as u64 == LINUX_CLOCK_THREAD_CPUTIME_ID,
                sample: LinuxCpuSample::Sched,
                target: None,
            })
        }
        _ => return None,
    })
}

/// `clock_nanosleep`/`timer_settime` absolute-deadline flag.
pub const LINUX_TIMER_ABSTIME: u64 = 0x1;

/// Linux SCHED_* policy values (kernel ABI, not the libc-internal names).
/// From include/uapi/linux/sched.h. Value 4 is intentionally skipped
/// (reserved for the never-merged SCHED_ISO).
pub const LINUX_SCHED_OTHER: i32 = 0; // a.k.a. SCHED_NORMAL
pub const LINUX_SCHED_FIFO: i32 = 1;
pub const LINUX_SCHED_RR: i32 = 2;
pub const LINUX_SCHED_BATCH: i32 = 3;
pub const LINUX_SCHED_IDLE: i32 = 5;
pub const LINUX_SCHED_DEADLINE: i32 = 6;
pub const LINUX_SCHED_RESET_ON_FORK: i32 = 0x4000_0000;

pub const LINUX_SCHED_RR_TIMESLICE_MS: u64 = 100;
pub const LINUX_SCHED_OTHER_SLICE_NANOS: u64 = 2_000_000;

/// Wire bytes of `LinuxTimespec { tv_sec: 0, tv_nsec: 2_000_000 }` (2 ms)
/// reported for SCHED_OTHER tasks in sched_rr_get_interval.
pub const LINUX_SCHED_OTHER_SLICE_BYTES: [u8; 16] = {
    let mut b = [0u8; 16];
    let nsec_b = (LINUX_SCHED_OTHER_SLICE_NANOS as i64).to_ne_bytes();
    let mut i = 0;
    while i < 8 {
        b[8 + i] = nsec_b[i];
        i += 1;
    }
    b
};

pub const LINUX_PRIO_PROCESS: u64 = 0;
pub const LINUX_PRIO_PGRP: u64 = 1;
pub const LINUX_PRIO_USER: u64 = 2;

pub const LINUX_IOPRIO_WHO_PROCESS: u64 = 1;
pub const LINUX_IOPRIO_WHO_PGRP: u64 = 2;
pub const LINUX_IOPRIO_WHO_USER: u64 = 3;

pub const LINUX_IOPRIO_CLASS_NONE: u32 = 0;
pub const LINUX_IOPRIO_CLASS_RT: u32 = 1;
pub const LINUX_IOPRIO_CLASS_BE: u32 = 2;
pub const LINUX_IOPRIO_CLASS_IDLE: u32 = 3;

pub use carrick_guest_arch::CanonicalNr;

/// The guest ISA's own ("native"/raw) syscall number as trapped, BEFORE
/// normalization — kept alongside [`CanonicalNr`] for seccomp filtering and
/// diagnostics that must speak the guest's numbering.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, serde::Serialize, serde::Deserialize)]
pub struct NativeNr(pub u64);

impl NativeNr {
    /// The bare guest-native number (what the guest put in its syscall
    /// register), for seccomp `seccomp_data.nr` and diagnostics.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Linux `pollfd.events` and `pollfd.revents` ABI bits shared by the inner
/// kernel and host dispatcher. The guest may request any combination; ERR,
/// HUP, and NVAL are returned independently of requested bits.
pub const LINUX_POLLIN: i16 = 0x0001;
pub const LINUX_POLLPRI: i16 = 0x0002;
pub const LINUX_POLLOUT: i16 = 0x0004;
pub const LINUX_POLLERR: i16 = 0x0008;
pub const LINUX_POLLHUP: i16 = 0x0010;
pub const LINUX_POLLNVAL: i16 = 0x0020;
pub const LINUX_POLLRDNORM: i16 = 0x0040;
pub const LINUX_POLLRDBAND: i16 = 0x0080;
pub const LINUX_POLLWRNORM: i16 = 0x0100;
pub const LINUX_POLLWRBAND: i16 = 0x0200;
pub const LINUX_POLLRDHUP: i16 = 0x2000;
pub const LINUX_O_CLOEXEC: u64 = 0o2000000;

/// Linux poll interest/result bits after decoding the wire `i16` field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct PollEvents(i16);

impl PollEvents {
    pub const fn from_bits(bits: i16) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> i16 {
        self.0
    }
}

/// Ordinals for the carrick-internal ("private") normalized x86 syscall
/// numbers below. Each public constant derives its value from THIS enum's
/// sequential discriminants via [`private_x86_number`], so two entries can
/// never share a number — the compiler rejects duplicate discriminants and
/// sequential assignment leaves no hand-numbered gaps to fat-finger (alarm(2)
/// briefly shared 0x2a with epoll_create by exactly that mistake, silently
/// dispatching guest alarm() as epoll_create). Append new entries at the END;
/// values are internal-only and may shift, every consumer goes through the
/// named constants.
#[derive(Clone, Copy)]
enum PrivateX86Ordinal {
    Dup2,
    Stat,
    Fstat,
    Lstat,
    Newfstatat,
    Unsupported,
    Utime,
    Utimes,
    Poll,
    Select,
    EpollCreate,
    Alarm,
    Time,
    Pause,
}

/// The private numbers grow DOWN from `u64::MAX - 0x20`, far outside any real
/// Linux syscall-number range on any ISA.
const fn private_x86_number(ordinal: PrivateX86Ordinal) -> u64 {
    u64::MAX - 0x20 - ordinal as u64
}

/// Carrick-internal normalized syscall number for x86_64 `dup2(2)`.
///
/// The asm-generic/canonical table has `dup3(2)` but no `dup2(2)`, and using
/// canonical number 33 would collide with `mknodat(2)`. Keep this outside the
/// Linux syscall-number range so x86 normalization can preserve `dup2` semantics
/// without weakening canonical `dup3(oldfd, oldfd, flags)` handling.
pub const CARRICK_PRIVATE_X86_DUP2: u64 = private_x86_number(PrivateX86Ordinal::Dup2);
/// Carrick-internal normalized syscall number for x86_64 `stat(2)`.
///
/// The path lookup is equivalent to `newfstatat(AT_FDCWD, path, flags=0)`, but
/// the guest-visible output buffer is x86_64's 144-byte `struct stat`, not the
/// canonical asm-generic/aarch64 layout. Keep it private so the dispatcher can
/// select the x86 ABI writer without changing canonical `newfstatat`.
pub const CARRICK_PRIVATE_X86_STAT: u64 = private_x86_number(PrivateX86Ordinal::Stat);
/// Carrick-internal normalized syscall number for x86_64 `fstat(2)`.
///
/// Canonical syscall 80 is also named `fstat`, but it writes the
/// asm-generic/aarch64 `struct stat` layout. x86_64 legacy `fstat` needs the
/// same fd lookup with a LinuxX8664Stat writer.
pub const CARRICK_PRIVATE_X86_FSTAT: u64 = private_x86_number(PrivateX86Ordinal::Fstat);
/// Carrick-internal normalized syscall number for x86_64 `lstat(2)`.
///
/// Semantically this is `newfstatat(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW)` with
/// x86_64's legacy `struct stat` output layout.
pub const CARRICK_PRIVATE_X86_LSTAT: u64 = private_x86_number(PrivateX86Ordinal::Lstat);
/// Carrick-internal normalized syscall number for x86_64 `newfstatat(2)`.
///
/// The arguments match canonical `newfstatat`, but x86_64 still expects the
/// legacy 144-byte `struct stat` output layout.
pub const CARRICK_PRIVATE_X86_NEWFSTATAT: u64 = private_x86_number(PrivateX86Ordinal::Newfstatat);
/// Carrick-internal sink for unsupported x86_64 syscalls after normalization.
///
/// Leaving an x86-only number unchanged is unsafe: the canonical asm-generic
/// dispatcher may implement a different syscall at that numeric slot (for
/// example x86_64 `mkdir`=83 collides with canonical `fdatasync`=83). Normalize
/// unsupported x86 syscalls to this out-of-range number so they return ENOSYS
/// instead of mis-dispatching with the wrong argument shape.
pub const CARRICK_PRIVATE_X86_UNSUPPORTED: u64 = private_x86_number(PrivateX86Ordinal::Unsupported);
/// Carrick-internal normalized syscall number for x86_64 `utime(2)`.
///
/// `utime(path, *utimbuf)` differs from canonical `utimensat(dfd, path,
/// two `timespec` values, flags)` in BOTH arg0 (path vs dirfd) AND struct layout (16-byte
/// `utimbuf{actime,modtime}` in whole seconds vs 32-byte `timespec[2]`). A plain
/// `Direct(88)` would mis-dispatch the path pointer into the dirfd slot and feed
/// the wrong struct, so it routes to a private handler that converts utimbuf ->
/// `timespec[2]` (tv_nsec=0) then calls `utimensat(AT_FDCWD, path, &times, 0)`.
pub const CARRICK_PRIVATE_X86_UTIME: u64 = private_x86_number(PrivateX86Ordinal::Utime);
/// Carrick-internal normalized syscall number for x86_64 `utimes(2)`.
///
/// `utimes(path, *timeval[2])` carries microsecond timevals; the private handler
/// converts `timeval[2]` -> `timespec[2]` (tv_nsec = tv_usec*1000) then calls
/// `utimensat(AT_FDCWD, path, &times, flags=0)`. Out-of-range tv_usec
/// (outside `0..=999999`) -> -EINVAL; an unreadable guest pointer -> -EFAULT.
pub const CARRICK_PRIVATE_X86_UTIMES: u64 = private_x86_number(PrivateX86Ordinal::Utimes);
/// Carrick-internal normalized syscall number for x86_64 `poll(2)`.
///
/// x86_64 `poll(fds, nfds, timeout_ms)` carries an INT timeout (milliseconds:
/// -1 blocks, 0 returns now). The asm-generic/aarch64 canonical has only
/// `ppoll(fds, nfds, *timespec, ...)` whose 3rd arg is a POINTER (0 = NULL =
/// block forever) — so folding `poll` into `ppoll` mis-reads a `poll(.,.,0)`
/// non-blocking probe as an infinite wait (musl's startup `poll([0,1,2],3,0)`
/// then wedges the guest). This private number routes `poll` to the ppoll
/// handler's poll branch, which reads arg2 as `timeout_ms` and uses no sigmask.
pub const CARRICK_PRIVATE_X86_POLL: u64 = private_x86_number(PrivateX86Ordinal::Poll);
/// Carrick-internal normalized syscall number for x86_64 `select(2)`.
///
/// x86_64 `select(nfds, r, w, e, *timeval)` carries a `*timeval` timeout
/// (tv_sec + tv_usec). The asm-generic/aarch64 canonical has only `pselect6`,
/// whose timeout is a `*timespec` (tv_sec + tv_nsec) plus a sigmask — folding
/// select in would mis-read the timeval's tv_usec as tv_nsec. This private
/// number routes select to the pselect6 handler's select branch, which reads
/// the timeout as a timeval and uses no sigmask.
pub const CARRICK_PRIVATE_X86_SELECT: u64 = private_x86_number(PrivateX86Ordinal::Select);
/// Carrick-internal normalized syscall number for x86_64 legacy `epoll_create(2)`.
///
/// x86_64 exposes `epoll_create(size)` as syscall 213; asm-generic/aarch64 has
/// only `epoll_create1(flags)`. The `size` hint has been ignored since 2.6.8
/// BUT the kernel still rejects `size <= 0` with EINVAL — a check that is lost if
/// we fold straight into `epoll_create1(0)` (epoll-ltp / epoll_create02 assert
/// the EINVAL). This private number routes the legacy call to a handler that
/// validates `size` and then creates the instance.
pub const CARRICK_PRIVATE_X86_EPOLL_CREATE: u64 =
    private_x86_number(PrivateX86Ordinal::EpollCreate);
/// Carrick-internal normalized syscall number for x86_64 `alarm(2)`.
///
/// x86_64 exposes legacy `alarm(seconds)` as syscall 37, while asm-generic has
/// no canonical `alarm` entry. Route it privately so glibc/CPython can use the
/// same interval-timer state and SIGALRM delivery path as `setitimer`.
pub const CARRICK_PRIVATE_X86_ALARM: u64 = private_x86_number(PrivateX86Ordinal::Alarm);
/// Carrick-internal normalized syscall number for x86_64 `time(2)`.
///
/// x86_64 exposes legacy `time(time_t *)` as syscall 201, while asm-generic
/// implements libc `time()` through newer clock syscalls and has no canonical
/// entry. The private handler returns realtime seconds and optionally writes
/// the same 64-bit `time_t` through the guest pointer.
pub const CARRICK_PRIVATE_X86_TIME: u64 = private_x86_number(PrivateX86Ordinal::Time);
/// Carrick-internal normalized syscall number for x86_64 `pause(2)`.
///
/// x86_64 exposes `pause()` as syscall 34; asm-generic has none (aarch64 libcs
/// build it from `rt_sigsuspend` or an empty `ppoll`). It is `rt_sigsuspend`
/// with the caller's current mask, which lives in the ring and not in user
/// memory, so the ring routes this private number to the suspend owner.
pub const CARRICK_PRIVATE_X86_PAUSE: u64 = private_x86_number(PrivateX86Ordinal::Pause);

// Every CARRICK_PRIVATE_X86_* number must be UNIQUE: a collision silently
// routes one syscall through another's handler (alarm(2) briefly shared
// 0x2a with epoll_create, so guest alarm() returned fresh epoll FDS — LTP
// alarm02's "invalid retval 4/5/6"). Compile-time, like the SIG* table.
const _: () = {
    const PRIVATE_X86: [u64; 14] = [
        CARRICK_PRIVATE_X86_DUP2,
        CARRICK_PRIVATE_X86_STAT,
        CARRICK_PRIVATE_X86_FSTAT,
        CARRICK_PRIVATE_X86_LSTAT,
        CARRICK_PRIVATE_X86_NEWFSTATAT,
        CARRICK_PRIVATE_X86_UNSUPPORTED,
        CARRICK_PRIVATE_X86_UTIME,
        CARRICK_PRIVATE_X86_UTIMES,
        CARRICK_PRIVATE_X86_POLL,
        CARRICK_PRIVATE_X86_SELECT,
        CARRICK_PRIVATE_X86_EPOLL_CREATE,
        CARRICK_PRIVATE_X86_ALARM,
        CARRICK_PRIVATE_X86_TIME,
        CARRICK_PRIVATE_X86_PAUSE,
    ];
    let mut i = 0;
    while i < PRIVATE_X86.len() {
        let mut j = i + 1;
        while j < PRIVATE_X86.len() {
            assert!(
                PRIVATE_X86[i] != PRIVATE_X86[j],
                "duplicate CARRICK_PRIVATE_X86 syscall number"
            );
            j += 1;
        }
        i += 1;
    }
};

pub const LINUX_WNOHANG: u64 = 1;
pub const LINUX_WUNTRACED: u64 = 2;
pub const LINUX_WSTOPPED: u64 = 2;
pub const LINUX_WEXITED: u64 = 4;
pub const LINUX_WCONTINUED: u64 = 8;
pub const LINUX_WNOWAIT: u64 = 0x0100_0000;
pub const LINUX_WAITID_STATE_MASK: u64 = LINUX_WEXITED | LINUX_WSTOPPED | LINUX_WCONTINUED;
pub const LINUX_WCLONE: u64 = 0x8000_0000;
pub const LINUX_WALL: u64 = 0x4000_0000;
pub const LINUX_WNOTHREAD: u64 = 0x2000_0000;
pub const LINUX_WAITID_SUPPORTED_FLAGS: u64 = LINUX_WAITID_STATE_MASK
    | LINUX_WNOHANG
    | LINUX_WNOWAIT
    | LINUX_WCLONE
    | LINUX_WALL
    | LINUX_WNOTHREAD;
pub const LINUX_WAIT4_SUPPORTED_FLAGS: u64 = LINUX_WNOHANG
    | LINUX_WUNTRACED
    | LINUX_WCONTINUED
    | LINUX_WCLONE
    | LINUX_WALL
    | LINUX_WNOTHREAD;
bitflags! {
    /// `wait4`/`waitid` option bits. WSTOPPED is `waitid`'s alias for
    /// WUNTRACED (same value, 2). Each syscall accepts a DIFFERENT subset —
    /// see [`LinuxWaitOptions::WAITID_SUPPORTED`] /
    /// [`LinuxWaitOptions::WAIT4_SUPPORTED`]; unknown bits are EINVAL there,
    /// preserved via those exact masks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LinuxWaitOptions: u64 {
        const WNOHANG = LINUX_WNOHANG;
        const WUNTRACED = LINUX_WUNTRACED;
        /// `waitid` spelling of WUNTRACED (identical bit).
        const WSTOPPED = LINUX_WSTOPPED;
        const WEXITED = LINUX_WEXITED;
        const WCONTINUED = LINUX_WCONTINUED;
        const WNOWAIT = LINUX_WNOWAIT;
        const WNOTHREAD = LINUX_WNOTHREAD;
        const WALL = LINUX_WALL;
        const WCLONE = LINUX_WCLONE;
    }

}

impl LinuxWaitOptions {
    /// The `waitid` state selectors (WEXITED | WSTOPPED | WCONTINUED); at
    /// least one must be set or the call is EINVAL.
    pub const WAITID_STATE_MASK: Self = Self::from_bits_retain(LINUX_WAITID_STATE_MASK);
    /// Exactly [`LINUX_WAITID_SUPPORTED_FLAGS`]: any option bit outside this
    /// set is EINVAL for `waitid`.
    pub const WAITID_SUPPORTED: Self = Self::from_bits_retain(LINUX_WAITID_SUPPORTED_FLAGS);
    /// Exactly [`LINUX_WAIT4_SUPPORTED_FLAGS`]: any option bit outside this
    /// set is EINVAL for `wait4`.
    pub const WAIT4_SUPPORTED: Self = Self::from_bits_retain(LINUX_WAIT4_SUPPORTED_FLAGS);
}

/// Linux 64-bit rusage contains two timevals and fourteen signed counters.
pub const LINUX_RUSAGE_BYTES: usize = 144;

pub const LINUX_MREMAP_MAYMOVE: u64 = 0x01;
pub const LINUX_MREMAP_FIXED: u64 = 0x02;
pub const LINUX_MREMAP_DONTUNMAP: u64 = 0x04;

bitflags! {
    /// `mremap(2)` flag bits. The wire word stays raw at the syscall seam;
    /// `from_bits_retain` keeps unknown bits so the dispatcher's EINVAL
    /// validation still sees them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LinuxMremapFlags: u64 {
        const MAYMOVE = LINUX_MREMAP_MAYMOVE;
        const FIXED = LINUX_MREMAP_FIXED;
        const DONTUNMAP = LINUX_MREMAP_DONTUNMAP;
    }
}

pub const LINUX_MADV_NORMAL: u64 = 0;
pub const LINUX_MADV_RANDOM: u64 = 1;
pub const LINUX_MADV_SEQUENTIAL: u64 = 2;
pub const LINUX_MADV_WILLNEED: u64 = 3;
pub const LINUX_MADV_DONTNEED: u64 = 4;
pub const LINUX_MADV_FREE: u64 = 8;
// Fork-inheritance hints and policy controls.
pub const LINUX_MADV_DONTFORK: u64 = 10;
pub const LINUX_MADV_DOFORK: u64 = 11;
pub const LINUX_MADV_WIPEONFORK: u64 = 18;
pub const LINUX_MADV_KEEPONFORK: u64 = 19;

// Transparent-huge-page advisory hints. carrick presents 4 KiB guest pages and
// cannot promote a range to a huge page, but these advices are purely advisory:
// real Linux returns 0 for them whenever THP is built in (the common
// `always`/`madvise` modes), so accepting them as a success no-op matches the
// kernel and keeps allocators (Go runtime, jemalloc, glibc) from treating a
// spurious EINVAL as a hard error.
// Core-dump inclusion hints. Unlike the THP hints below these are NOT no-ops:
// `MADV_DONTDUMP` must actually keep the range's contents out of a core dump,
// which carrick honours through `VmaDumpPolicy`.
pub const LINUX_MADV_DONTDUMP: u64 = 16;
pub const LINUX_MADV_DODUMP: u64 = 17;
pub const LINUX_MADV_HUGEPAGE: u64 = 14;
pub const LINUX_MADV_NOHUGEPAGE: u64 = 15;
pub const LINUX_MADV_COLLAPSE: u64 = 25;

#[cfg(test)]
mod clock_read_tests {
    use super::*;
    use core::num::NonZeroU32;

    /// `~pid << 3 | bits`, as clock_getcpuclockid(3) builds it.
    fn dynamic(pid: u32, bits: u32) -> u64 {
        ((!(pid as i32) << 3) as u32 | bits) as u64
    }

    #[test]
    fn static_ids_follow_linux() {
        use LinuxClockRead as R;
        for (id, read) in [
            (LINUX_CLOCK_REALTIME, Some(R::Realtime)),
            (LINUX_CLOCK_MONOTONIC, Some(R::Monotonic)),
            (LINUX_CLOCK_MONOTONIC_RAW, Some(R::Monotonic)),
            (LINUX_CLOCK_REALTIME_COARSE, Some(R::RealtimeCoarse)),
            (LINUX_CLOCK_MONOTONIC_COARSE, Some(R::MonotonicCoarse)),
            (LINUX_CLOCK_BOOTTIME, Some(R::Boottime)),
            (LINUX_CLOCK_REALTIME_ALARM, Some(R::Realtime)),
            (LINUX_CLOCK_BOOTTIME_ALARM, Some(R::Boottime)),
            (LINUX_CLOCK_TAI, Some(R::Realtime)),
            (10, None),
            (12, None),
            (16, None),
            // The upper half of the register is not part of `clockid_t`.
            (0x1_0000_0001, Some(R::Monotonic)),
        ] {
            assert_eq!(linux_clock_read(id), read, "clock id {id:#x}");
        }
        for (id, per_thread) in [
            (LINUX_CLOCK_PROCESS_CPUTIME_ID, false),
            (LINUX_CLOCK_THREAD_CPUTIME_ID, true),
        ] {
            assert_eq!(
                linux_clock_read(id),
                Some(R::Cpu(LinuxCpuClock {
                    per_thread,
                    sample: LinuxCpuSample::Sched,
                    target: None,
                }))
            );
        }
    }

    #[test]
    fn a_cpu_clock_naming_the_callers_own_tid_reads_the_caller() {
        use LinuxCpuClockOwner as O;
        let cpu = |id| match linux_clock_read(id) {
            Some(LinuxClockRead::Cpu(cpu)) => cpu,
            other => panic!("clock id {id:#x} read {other:?}"),
        };
        let worker = NonZeroU32::new(43).unwrap();
        let leader = NonZeroU32::new(42).unwrap();
        // A non-leader's own tid as a process clock names its process,
        // exactly as its tgid and pid field 0 do.
        assert_eq!(cpu(dynamic(43, 2)).owner(worker), O::CallerProcess);
        assert_eq!(cpu(dynamic(0, 2)).owner(worker), O::CallerProcess);
        assert_eq!(cpu(dynamic(42, 2)).owner(worker), O::Process(leader));
        // The same tid from another thread names no process.
        assert_eq!(cpu(dynamic(43, 2)).owner(leader), O::Process(worker));
        assert_eq!(cpu(dynamic(43, 6)).owner(worker), O::CallerThread);
        assert_eq!(cpu(dynamic(43, 6)).owner(leader), O::Thread(worker));
        assert_eq!(
            cpu(LINUX_CLOCK_PROCESS_CPUTIME_ID).owner(worker),
            O::CallerProcess
        );
        assert_eq!(
            cpu(LINUX_CLOCK_THREAD_CPUTIME_ID).owner(worker),
            O::CallerThread
        );
    }

    #[test]
    fn dynamic_ids_name_their_task_and_sample() {
        for (bits, per_thread, sample) in [
            (0, false, LinuxCpuSample::Prof),
            (1, false, LinuxCpuSample::Virt),
            (2, false, LinuxCpuSample::Sched),
            (4, true, LinuxCpuSample::Prof),
            (6, true, LinuxCpuSample::Sched),
        ] {
            for (pid, target) in [(0, None), (4242, NonZeroU32::new(4242))] {
                let id = dynamic(pid, bits);
                assert_eq!(
                    linux_clock_read(id),
                    Some(LinuxClockRead::Cpu(LinuxCpuClock {
                        per_thread,
                        sample,
                        target,
                    })),
                    "clock id {id:#x}"
                );
                // A sign-extended register names the same clock.
                assert_eq!(
                    linux_clock_read(id as u32 as i32 as u64),
                    linux_clock_read(id)
                );
            }
        }
        // CLOCKFD, and a per-thread clock with CPUCLOCK_WHICH 3 (-1).
        assert_eq!(linux_clock_read(dynamic(3, LINUX_CLOCK_FD)), None);
        assert_eq!(linux_clock_read(u64::MAX), None);
        assert_eq!(linux_clock_resolution_ns(-1), None);
        assert_eq!(
            linux_clock_resolution_ns(dynamic(0, 2) as u32 as i32),
            Some(LINUX_CLOCK_RESOLUTION_NSEC)
        );
    }
}
