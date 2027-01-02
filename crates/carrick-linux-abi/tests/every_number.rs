//! Checks every Linux constant in `carrick-linux-abi` against the `libc` crate and real Linux.
//!
//! Run on x86-64 in `checks` and on arm64 in `native-arm64`.

use carrick_linux_abi::{Answer, ByteCount, Call, aarch64, x86_64};

/// Verifies both CPUs' syscall decoders handle bits 31, 32 and 63 regardless of host architecture.
#[test]
fn both_cpus_decode_the_low_32_bits() {
    let on_x86 = |number| x86_64::call(number, [(); 6]).0;
    let on_arm = |number| aarch64::call(number, [(); 6]).0;
    for (call, write, exit_group) in [
        (
            &on_x86 as &dyn Fn(u64) -> Call,
            x86_64::SYS_WRITE,
            x86_64::SYS_EXIT_GROUP,
        ),
        (&on_arm, aarch64::SYS_WRITE, aarch64::SYS_EXIT_GROUP),
    ] {
        assert_eq!(call(u64::from(write)), Call::Write);
        assert_eq!(call(u64::from(exit_group)), Call::ExitGroup);
        for bit in [32, 63] {
            assert_eq!(call(u64::from(write) | (1 << bit)), Call::Write);
            assert_eq!(call(u64::from(exit_group) | (1 << bit)), Call::ExitGroup);
        }
        assert_eq!(
            call(u64::from(write) | (1 << 31)),
            Call::Unknown(write | (1 << 31))
        );
    }

    assert_eq!(ByteCount::MAX, 0x7fff_f000);
    assert_eq!(
        ByteCount::new(ByteCount::MAX).map(ByteCount::get),
        Some(0x7fff_f000)
    );
    assert_eq!(ByteCount::new(ByteCount::MAX + 1), None);
    assert_eq!(ByteCount::capped(ByteCount::MAX + 1).get(), 0x7fff_f000);
    assert_eq!(ByteCount::capped(usize::MAX).get(), 0x7fff_f000);
    assert_eq!(
        Answer::from(ByteCount::capped(usize::MAX)).register(),
        0x7fff_f000
    );
}

/// clone(2), "C library/kernel differences": on arm64 its last two arguments change places. No other call does
/// that, and we have them all in x86-64's order. `tests/records.rs` asks real Linux.
#[test]
fn each_cpu_has_its_own_order() {
    for (number, call) in x86_64::CALLS {
        let (same, args) = x86_64::call((*number).into(), [1, 2, 3, 4, 5, 6]);
        assert_eq!((same, args), (*call, [1, 2, 3, 4, 5, 6]), "on x86-64");
    }
    for (number, call) in aarch64::CALLS {
        let (same, args) = aarch64::call((*number).into(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(same, *call);
        if same == Call::Clone {
            assert_eq!(args, [1, 2, 3, 5, 4, 6], "clone on arm64");
        } else {
            assert_eq!(args, [1, 2, 3, 4, 5, 6], "{call:?} on arm64");
        }
    }
}

/// Our numbers beside those of the `libc` crate, for the CPU that this runs on.
#[cfg(target_os = "linux")]
mod libcs {
    use carrick_linux_abi::*;
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::{Aarch64 as Host, aarch64 as host};
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::{X86_64 as Host, x86_64 as host};
    use carrick_wire::bytes_of;

    macro_rules! same {
        ($of:ident: $($ours:ident $theirs:ident,)+) => {
            [$((stringify!($ours), $of::$ours, libc::$theirs),)+]
        };
    }
    #[test]
    fn every_call() {
        let both = same! { host:
            SYS_READ SYS_read, SYS_WRITE SYS_write, SYS_CLOSE SYS_close, SYS_FSTAT SYS_fstat,
            SYS_MMAP SYS_mmap, SYS_MPROTECT SYS_mprotect, SYS_MUNMAP SYS_munmap, SYS_BRK SYS_brk,
            SYS_RT_SIGACTION SYS_rt_sigaction, SYS_RT_SIGPROCMASK SYS_rt_sigprocmask,
            SYS_RT_SIGRETURN SYS_rt_sigreturn,
            SYS_OPENAT SYS_openat, SYS_LSEEK SYS_lseek, SYS_PREAD64 SYS_pread64, SYS_PWRITE64 SYS_pwrite64, SYS_TRUNCATE SYS_truncate,
            SYS_FTRUNCATE SYS_ftruncate, SYS_FSYNC SYS_fsync, SYS_FDATASYNC SYS_fdatasync, SYS_CHDIR SYS_chdir, SYS_FCHDIR SYS_fchdir,
            SYS_GETCWD SYS_getcwd, SYS_READLINKAT SYS_readlinkat,
            SYS_READV SYS_readv, SYS_WRITEV SYS_writev, SYS_SCHED_YIELD SYS_sched_yield, SYS_DUP SYS_dup,
            SYS_GETPID SYS_getpid, SYS_CLONE SYS_clone, SYS_CLONE3 SYS_clone3, SYS_EXECVE SYS_execve, SYS_EXIT SYS_exit,
            SYS_WAIT4 SYS_wait4,
            SYS_KILL SYS_kill, SYS_UNAME SYS_uname, SYS_FCNTL SYS_fcntl, SYS_UMASK SYS_umask, SYS_PRCTL SYS_prctl,
            SYS_GETPPID SYS_getppid, SYS_SIGALTSTACK SYS_sigaltstack, SYS_GETTID SYS_gettid,
            SYS_SETPGID SYS_setpgid, SYS_GETPGID SYS_getpgid, SYS_SETSID SYS_setsid, SYS_GETSID SYS_getsid,
            SYS_TKILL SYS_tkill, SYS_TGKILL SYS_tgkill, SYS_RT_SIGPENDING SYS_rt_sigpending,
            SYS_RT_SIGSUSPEND SYS_rt_sigsuspend, SYS_SET_TID_ADDRESS SYS_set_tid_address,
            SYS_FUTEX SYS_futex,
            SYS_EXIT_GROUP SYS_exit_group, SYS_WAITID SYS_waitid, SYS_PPOLL SYS_ppoll,
            SYS_SET_ROBUST_LIST SYS_set_robust_list, SYS_GET_ROBUST_LIST SYS_get_robust_list,
            SYS_DUP3 SYS_dup3, SYS_PIPE2 SYS_pipe2, SYS_PRLIMIT64 SYS_prlimit64,
            SYS_GETRANDOM SYS_getrandom, SYS_RSEQ SYS_rseq, SYS_CLOSE_RANGE SYS_close_range,
            SYS_CLOCK_GETRES SYS_clock_getres, SYS_CLOCK_GETTIME SYS_clock_gettime,
            SYS_GETTIMEOFDAY SYS_gettimeofday, SYS_NANOSLEEP SYS_nanosleep, SYS_CLOCK_NANOSLEEP SYS_clock_nanosleep,
            SYS_RESTART_SYSCALL SYS_restart_syscall,
            SYS_FACCESSAT SYS_faccessat, SYS_FACCESSAT2 SYS_faccessat2, SYS_FADVISE64 SYS_fadvise64,
            SYS_GETDENTS64 SYS_getdents64, SYS_GETEGID SYS_getegid, SYS_GETEUID SYS_geteuid, SYS_GETGID SYS_getgid,
            SYS_GETUID SYS_getuid, SYS_IOCTL SYS_ioctl, SYS_MADVISE SYS_madvise, SYS_MREMAP SYS_mremap,
            SYS_NEWFSTATAT SYS_newfstatat,
            SYS_SCHED_SETAFFINITY SYS_sched_setaffinity, SYS_SCHED_GETAFFINITY SYS_sched_getaffinity,
            SYS_GETCPU SYS_getcpu, SYS_SETGID SYS_setgid, SYS_SETUID SYS_setuid,
            SYS_STATX SYS_statx, SYS_SYSINFO SYS_sysinfo, SYS_GETRUSAGE SYS_getrusage,
            SYS_STATFS SYS_statfs, SYS_FSTATFS SYS_fstatfs, SYS_MINCORE SYS_mincore, SYS_GETGROUPS SYS_getgroups,
            SYS_SOCKET SYS_socket, SYS_GETPEERNAME SYS_getpeername,
            SYS_CONNECT SYS_connect, SYS_ACCEPT SYS_accept, SYS_ACCEPT4 SYS_accept4, SYS_BIND SYS_bind,
            SYS_LISTEN SYS_listen, SYS_GETSOCKNAME SYS_getsockname, SYS_SETSOCKOPT SYS_setsockopt,
            SYS_GETSOCKOPT SYS_getsockopt, SYS_SENDTO SYS_sendto, SYS_RECVFROM SYS_recvfrom,
            SYS_SHUTDOWN SYS_shutdown,
            SYS_RT_SIGTIMEDWAIT SYS_rt_sigtimedwait, SYS_RT_SIGQUEUEINFO SYS_rt_sigqueueinfo,
            SYS_RT_TGSIGQUEUEINFO SYS_rt_tgsigqueueinfo, SYS_PSELECT6 SYS_pselect6, SYS_EVENTFD2 SYS_eventfd2,
            SYS_EPOLL_CREATE1 SYS_epoll_create1, SYS_EPOLL_CTL SYS_epoll_ctl, SYS_EPOLL_PWAIT SYS_epoll_pwait,
            SYS_EPOLL_PWAIT2 SYS_epoll_pwait2, SYS_SIGNALFD4 SYS_signalfd4, SYS_PIDFD_OPEN SYS_pidfd_open,
            SYS_PIDFD_SEND_SIGNAL SYS_pidfd_send_signal, SYS_SETITIMER SYS_setitimer, SYS_GETITIMER SYS_getitimer,
            SYS_TIMERFD_CREATE SYS_timerfd_create, SYS_TIMERFD_SETTIME SYS_timerfd_settime,
            SYS_TIMERFD_GETTIME SYS_timerfd_gettime, SYS_TIMES SYS_times,
            SYS_MKDIRAT SYS_mkdirat, SYS_MKNODAT SYS_mknodat, SYS_UNLINKAT SYS_unlinkat, SYS_SYMLINKAT SYS_symlinkat, SYS_LINKAT SYS_linkat, SYS_RENAMEAT SYS_renameat, SYS_RENAMEAT2 SYS_renameat2, SYS_FCHMOD SYS_fchmod, SYS_FCHMODAT SYS_fchmodat, SYS_FCHMODAT2 SYS_fchmodat2,
            SYS_FCHOWN SYS_fchown, SYS_FCHOWNAT SYS_fchownat, SYS_UTIMENSAT SYS_utimensat, SYS_SYNC SYS_sync, SYS_SETXATTR SYS_setxattr,
            SYS_LSETXATTR SYS_lsetxattr, SYS_FSETXATTR SYS_fsetxattr, SYS_GETXATTR SYS_getxattr,
            SYS_LGETXATTR SYS_lgetxattr, SYS_FGETXATTR SYS_fgetxattr, SYS_LISTXATTR SYS_listxattr,
            SYS_LLISTXATTR SYS_llistxattr, SYS_FLISTXATTR SYS_flistxattr, SYS_REMOVEXATTR SYS_removexattr,
            SYS_LREMOVEXATTR SYS_lremovexattr, SYS_FREMOVEXATTR SYS_fremovexattr,
        };
        // On arm64 the crate hasn't got these either.
        #[cfg(target_arch = "aarch64")]
        let more = [];
        #[cfg(target_arch = "x86_64")]
        let more = same! { host:
            SYS_POLL SYS_poll, SYS_PIPE SYS_pipe, SYS_DUP2 SYS_dup2, SYS_FORK SYS_fork, SYS_VFORK SYS_vfork,
            SYS_PAUSE SYS_pause, SYS_ARCH_PRCTL SYS_arch_prctl, SYS_GETPGRP SYS_getpgrp, SYS_OPEN SYS_open,
            SYS_READLINK SYS_readlink, SYS_STAT SYS_stat, SYS_LSTAT SYS_lstat, SYS_ACCESS SYS_access, SYS_TIME SYS_time,
            SYS_SELECT SYS_select, SYS_ALARM SYS_alarm, SYS_EPOLL_CREATE SYS_epoll_create, SYS_EPOLL_WAIT SYS_epoll_wait,
            SYS_SIGNALFD SYS_signalfd, SYS_EVENTFD SYS_eventfd,
            SYS_CREAT SYS_creat, SYS_MKDIR SYS_mkdir, SYS_MKNOD SYS_mknod, SYS_RMDIR SYS_rmdir, SYS_UNLINK SYS_unlink, SYS_SYMLINK SYS_symlink, SYS_LINK SYS_link, SYS_RENAME SYS_rename, SYS_CHMOD SYS_chmod, SYS_CHOWN SYS_chown,
            SYS_LCHOWN SYS_lchown, SYS_UTIME SYS_utime, SYS_UTIMES SYS_utimes, SYS_FUTIMESAT SYS_futimesat,
        };
        let all = [&both[..], &more[..]].concat();
        for (name, ours, theirs) in &all {
            assert_eq!(i64::from(*ours), *theirs, "{name}");
            // `SYS_RT_SIGACTION` is `RtSigaction`.
            let words = name.split('_').skip(1);
            let word = |word: &str| word[..1].to_owned() + &word[1..].to_lowercase();
            let (call, _) = host::call((*ours).into(), [(); 6]);
            assert_eq!(format!("{call:?}"), words.map(word).collect::<String>());
        }
        let mut compared: Vec<_> = all.iter().map(|(_, ours, _)| *ours).collect();
        let mut there: Vec<_> = host::CALLS.iter().map(|(number, _)| *number).collect();
        compared.sort();
        there.sort();
        assert_eq!(there, compared, "a call that nobody compares");
    }
    #[test]
    fn every_error() {
        for (name, ours, theirs) in same! { Errno:
            EPERM EPERM, ENOENT ENOENT, ESRCH ESRCH, EINTR EINTR, EIO EIO, E2BIG E2BIG, ENOEXEC ENOEXEC,
            EBADF EBADF, ECHILD ECHILD, EAGAIN EAGAIN, ENOMEM ENOMEM, EACCES EACCES, EFAULT EFAULT,
            EBUSY EBUSY, EEXIST EEXIST, EINVAL EINVAL, EMFILE EMFILE, ENOTTY ENOTTY, ETXTBSY ETXTBSY, EPIPE EPIPE,
            ENXIO ENXIO, ENOTDIR ENOTDIR, EISDIR EISDIR, ESPIPE ESPIPE, EROFS EROFS, ERANGE ERANGE,
            ELOOP ELOOP, ENAMETOOLONG ENAMETOOLONG, ENOSYS ENOSYS, EAFNOSUPPORT EAFNOSUPPORT,
            EOPNOTSUPP EOPNOTSUPP,
        } {
            let answer = Answer::from(ours).register();
            assert_eq!(answer, (-i64::from(theirs)) as u64, "{name}");
        }
    }
    #[test]
    fn every_signal() {
        let all = same! { Signal:
            SIGHUP SIGHUP, SIGINT SIGINT, SIGQUIT SIGQUIT, SIGILL SIGILL, SIGTRAP SIGTRAP,
            SIGABRT SIGABRT, SIGBUS SIGBUS, SIGFPE SIGFPE, SIGKILL SIGKILL, SIGUSR1 SIGUSR1,
            SIGSEGV SIGSEGV, SIGUSR2 SIGUSR2, SIGPIPE SIGPIPE, SIGALRM SIGALRM, SIGTERM SIGTERM,
            SIGSTKFLT SIGSTKFLT, SIGCHLD SIGCHLD, SIGCONT SIGCONT, SIGSTOP SIGSTOP,
            SIGTSTP SIGTSTP, SIGTTIN SIGTTIN, SIGTTOU SIGTTOU, SIGURG SIGURG, SIGXCPU SIGXCPU,
            SIGXFSZ SIGXFSZ, SIGVTALRM SIGVTALRM, SIGPROF SIGPROF, SIGWINCH SIGWINCH, SIGIO SIGIO,
            SIGPWR SIGPWR, SIGSYS SIGSYS,
        };
        for (name, ours, theirs) in all {
            assert_eq!(i32::from(ours.get()), theirs, "{name}");
        }
    }
    /// A flag has no number that anybody can read, but it has bytes.
    #[test]
    fn every_flag() {
        for (name, ours, theirs) in same! { Access: Read O_RDONLY, Write O_WRONLY, Both O_RDWR, } {
            let how = Answer::from(OpenFlags::<Host>::new(ours));
            assert_eq!(how.register(), theirs as u64, "{name}");
        }
        type Open = OpenFlag<Host>;
        for (name, ours, theirs) in same! { Open:
            APPEND O_APPEND, NONBLOCK O_NONBLOCK, DIRECT O_DIRECT, CLOEXEC O_CLOEXEC, ASYNC O_ASYNC,
            NOATIME O_NOATIME, DIRECTORY O_DIRECTORY, NOFOLLOW O_NOFOLLOW, CREAT O_CREAT, EXCL O_EXCL,
            TRUNC O_TRUNC, PATH O_PATH, DATA_SYNC O_DSYNC,
        } {
            // The access that is 0.
            let how = Answer::from(OpenFlags::new(Access::Read).with(ours));
            assert_eq!(how.register(), theirs as u64, "{name}");
        }
        // These two each have two bits.
        for (name, ours, theirs) in [
            (
                "O_TMPFILE",
                [Open::NAMELESS, Open::DIRECTORY],
                libc::O_TMPFILE,
            ),
            ("O_SYNC", [Open::FILE_SYNC, Open::DATA_SYNC], libc::O_SYNC),
        ] {
            let how = ours
                .into_iter()
                .fold(OpenFlags::new(Access::Read), OpenFlags::with);
            assert_eq!(Answer::from(how).register(), theirs as u64, "{name}");
        }
        // For a 64-bit program the crate says 0, because a C library needn't ask for it. `tests/records.rs` asks
        // Linux what LARGEFILE is.
        for (name, ours, theirs) in same! { PollEvent:
            IN POLLIN, PRI POLLPRI, OUT POLLOUT, ERR POLLERR, HUP POLLHUP, NVAL POLLNVAL,
            RDNORM POLLRDNORM, RDBAND POLLRDBAND, WRNORM POLLWRNORM, WRBAND POLLWRBAND,
            RDHUP POLLRDHUP,
        } {
            assert_eq!(
                bytes_of(&PollEvents::from(ours)),
                bytes_of(&(theirs as u16)),
                "{name}"
            );
        }
        for (name, ours, theirs) in same! { SigActionFlag:
            NOCLDSTOP SA_NOCLDSTOP, NOCLDWAIT SA_NOCLDWAIT, SIGINFO SA_SIGINFO, ONSTACK SA_ONSTACK,
            RESTART SA_RESTART, NODEFER SA_NODEFER, RESETHAND SA_RESETHAND,
        } {
            assert_eq!(
                bytes_of(&SigActionFlags::from(ours)),
                bytes_of(&(theirs as u32 as u64)),
                "{name}"
            );
        }
        for (name, ours, theirs) in same! { SigStackFlag:
            ONSTACK SS_ONSTACK, DISABLE SS_DISABLE,
        } {
            assert_eq!(
                bytes_of(&SigStackFlags::from(ours)),
                bytes_of(&(theirs as u32)),
                "{name}"
            );
        }
        for (name, ours, theirs) in same! { SigAction: DEFAULT SIG_DFL, IGNORE SIG_IGN, } {
            assert_eq!(ours, Word::from(theirs as u64), "{name}");
        }
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn every_number_is_linuxs() {
    #[cfg(target_os = "linux")]
    {
        use carrick_linux_abi::{ExitCode, Fd};

        assert_eq!(Answer::from(ByteCount::capped(0)).register(), 0);
        assert_eq!(Answer::from(ByteCount::capped(7)).register(), 7);

        assert_eq!(Fd::STDIN.get(), u32::try_from(libc::STDIN_FILENO).unwrap());
        assert_eq!(
            Fd::STDOUT.get(),
            u32::try_from(libc::STDOUT_FILENO).unwrap()
        );
        assert_eq!(
            Fd::STDERR.get(),
            u32::try_from(libc::STDERR_FILENO).unwrap()
        );

        // SAFETY: zero-initialized utsname is valid and filled by uname(2).
        let mut uts: libc::utsname = unsafe { core::mem::zeroed() };
        // SAFETY: valid mutable pointer to utsname.
        assert_eq!(unsafe { libc::uname(&mut uts) }, 0);
        // SAFETY: uname(2) NUL-terminates release and machine.
        let release = unsafe { core::ffi::CStr::from_ptr(uts.release.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: uname(2) NUL-terminates release and machine.
        let machine = unsafe { core::ffi::CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        eprintln!("linux kernel={release} machine={machine}");

        #[cfg(target_arch = "x86_64")]
        {
            let byte = b"";
            let raw_syscall = |nr: u64, fd: u64, at: u64| -> i64 {
                let ret: i64;
                // SAFETY: invoking write(fd, at, 0) via Linux x86-64 syscall ABI.
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        inlateout("rax") nr => ret,
                        in("rdi") fd,
                        in("rsi") at,
                        in("rdx") 0usize,
                        lateout("rcx") _,
                        lateout("r11") _,
                        options(nostack),
                    );
                }
                ret
            };
            let empty = byte.as_ptr() as u64;
            let high32 = raw_syscall(u64::from(x86_64::SYS_WRITE) | (1u64 << 32), 1, empty);
            let high63 = raw_syscall(u64::from(x86_64::SYS_WRITE) | (1u64 << 63), 1, empty);
            let bit31 = raw_syscall(u64::from(x86_64::SYS_WRITE) | (1u64 << 31), 1, empty);
            let fd_high32 = raw_syscall(u64::from(x86_64::SYS_WRITE), 1 | (1u64 << 32), empty);
            eprintln!(
                "x86_64 raw syscall: nr|(1<<32)={high32} nr|(1<<63)={high63} nr|(1<<31)={bit31} fd|(1<<32)={fd_high32}"
            );
            assert_eq!(high32, 0);
            assert_eq!(high63, 0);
            assert_eq!(bit31, -i64::from(libc::ENOSYS));
            assert_eq!(fd_high32, 0);
            // `USER_END` is accepted on both 4-level (2^47) and 5-level (2^56) kernels.
            // `USER_END + 1` faults only when user space ends at 2^47; probe 1<<48 with
            // `MAP_FIXED_NOREPLACE` (ENOMEM means 4-level).
            assert_eq!(
                raw_syscall(u64::from(x86_64::SYS_WRITE), 1, x86_64::USER_END),
                0
            );
            let probe_addr = (1u64 << 48) as *mut libc::c_void;
            // SAFETY: `MAP_FIXED_NOREPLACE` cannot replace any existing mapping; `PROT_NONE` touches no memory.
            let mapped = unsafe {
                libc::mmap(
                    probe_addr,
                    4096,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            let five_level = if mapped == libc::MAP_FAILED {
                // SAFETY: `__errno_location` returns this thread's valid errno slot after `MAP_FAILED`.
                match unsafe { *libc::__errno_location() } {
                    libc::ENOMEM => false,
                    libc::EEXIST => true,
                    other => {
                        panic!("unexpected errno {other} from mmap(1<<48) on kernel={release}")
                    }
                }
            } else {
                // SAFETY: unmaps the single `PROT_NONE` page created above.
                assert_eq!(unsafe { libc::munmap(mapped, 4096) }, 0);
                true
            };
            let want_past = if five_level {
                0
            } else {
                -i64::from(libc::EFAULT)
            };
            assert_eq!(
                raw_syscall(u64::from(x86_64::SYS_WRITE), 1, x86_64::USER_END + 1),
                want_past,
                "write(1, USER_END + 1, 0) differed (five_level={five_level}; kernel={release})"
            );
        }

        #[cfg(target_arch = "aarch64")]
        {
            let byte = b"";
            let raw_syscall = |nr: u64, fd: u64, at: u64| -> i64 {
                let ret: i64;
                // SAFETY: invoking write(fd, at, 0) via Linux aarch64 syscall ABI.
                unsafe {
                    core::arch::asm!(
                        "svc #0",
                        in("x8") nr,
                        inlateout("x0") fd as i64 => ret,
                        in("x1") at,
                        in("x2") 0usize,
                        options(nostack),
                    );
                }
                ret
            };
            let empty = byte.as_ptr() as u64;
            let high32 = raw_syscall(u64::from(aarch64::SYS_WRITE) | (1u64 << 32), 1, empty);
            let high63 = raw_syscall(u64::from(aarch64::SYS_WRITE) | (1u64 << 63), 1, empty);
            let bit31 = raw_syscall(u64::from(aarch64::SYS_WRITE) | (1u64 << 31), 1, empty);
            let fd_high32 = raw_syscall(u64::from(aarch64::SYS_WRITE), 1 | (1u64 << 32), empty);
            eprintln!(
                "aarch64 raw syscall: nr|(1<<32)={high32} nr|(1<<63)={high63} nr|(1<<31)={bit31} fd|(1<<32)={fd_high32}"
            );
            assert_eq!(high32, 0);
            assert_eq!(high63, 0);
            assert_eq!(bit31, -i64::from(libc::ENOSYS));
            assert_eq!(fd_high32, 0);
            for (at, want) in [
                (aarch64::USER_END, 0),
                (aarch64::USER_END + 1, -i64::from(libc::EFAULT)),
            ] {
                assert_eq!(raw_syscall(u64::from(aarch64::SYS_WRITE), 1, at), want);
            }
        }

        assert_eq!(Fd::new(0), Some(Fd::STDIN));
        assert_eq!(Fd::new(1 | (1u64 << 32)), Some(Fd::STDOUT));
        assert_eq!(Fd::new(i32::MAX as u64).map(Fd::get), Some(i32::MAX as u32));
        assert_eq!(Fd::new(0x8000_0000), None);
        assert_eq!(Fd::new(u32::MAX as u64), None);
        assert_eq!(Fd::new(u64::MAX), None);

        // Verify Linux exit_group keeps only the low 8 bits on both x86-64 and arm64.
        for (raw, want) in [(263u64, 7), (7u64 | (1u64 << 32), 7), (u64::MAX, 255)] {
            // SAFETY: the forked child immediately calls raw exit_group without touching host state.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                #[cfg(target_arch = "x86_64")]
                // SAFETY: invoking raw exit_group(raw) in the forked child.
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        in("rax") u64::from(x86_64::SYS_EXIT_GROUP),
                        in("rdi") raw,
                        options(noreturn, nostack),
                    );
                }
                #[cfg(target_arch = "aarch64")]
                // SAFETY: invoking raw exit_group(raw) in the forked child.
                unsafe {
                    core::arch::asm!(
                        "svc #0",
                        in("x8") u64::from(aarch64::SYS_EXIT_GROUP),
                        in("x0") raw,
                        options(noreturn, nostack),
                    );
                }
            }
            let mut wstatus: libc::c_int = 0;
            // SAFETY: waiting on the forked child pid with a valid mutable status slot.
            let waited = unsafe { libc::waitpid(pid, &mut wstatus, 0) };
            assert_eq!(waited, pid);
            assert!(libc::WIFEXITED(wstatus));
            assert_eq!(libc::WEXITSTATUS(wstatus), want);
            assert_eq!(
                libc::WEXITSTATUS(wstatus),
                i32::from(ExitCode::from_arg(raw).get())
            );
        }
    }
}
