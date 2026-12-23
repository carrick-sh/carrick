//! Checks every Linux constant in `carrick-linux-abi` against the `libc` crate and real Linux.
//!
//! Run on x86-64 in `checks` and on arm64 in `native-arm64`.

use carrick_linux_abi::{Answer, Call, WriteCount, aarch64, x86_64};

/// Verifies both CPUs' syscall decoders handle bits 31, 32 and 63 regardless of host architecture.
#[test]
fn both_cpus_decode_the_low_32_bits() {
    for (call, write, exit_group) in [
        (
            x86_64::call as fn(u64) -> Call,
            x86_64::SYS_WRITE,
            x86_64::SYS_EXIT_GROUP,
        ),
        (aarch64::call, aarch64::SYS_WRITE, aarch64::SYS_EXIT_GROUP),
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

    assert_eq!(WriteCount::MAX, 0x7fff_f000);
    assert_eq!(
        WriteCount::new(WriteCount::MAX).map(WriteCount::get),
        Some(0x7fff_f000)
    );
    assert_eq!(WriteCount::new(WriteCount::MAX + 1), None);
    assert_eq!(WriteCount::capped(WriteCount::MAX + 1).get(), 0x7fff_f000);
    assert_eq!(WriteCount::capped(usize::MAX).get(), 0x7fff_f000);
    assert_eq!(
        Answer::from(WriteCount::capped(usize::MAX)).register(),
        0x7fff_f000
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn every_number_is_linuxs() {
    #[cfg(target_os = "linux")]
    {
        use carrick_linux_abi::{Errno, ExitCode, Fd, Signal};

        for (errno, want) in [
            (Errno::EIO, libc::EIO),
            (Errno::EBADF, libc::EBADF),
            (Errno::EFAULT, libc::EFAULT),
            (Errno::EPIPE, libc::EPIPE),
            (Errno::ENOSYS, libc::ENOSYS),
        ] {
            assert_eq!(Answer::from(errno).register(), (-i64::from(want)) as u64);
        }
        assert_eq!(Answer::from(WriteCount::capped(0)).register(), 0);
        assert_eq!(Answer::from(WriteCount::capped(7)).register(), 7);

        for (signal, want) in [
            (Signal::SIGILL, libc::SIGILL),
            (Signal::SIGTRAP, libc::SIGTRAP),
            (Signal::SIGBUS, libc::SIGBUS),
            (Signal::SIGFPE, libc::SIGFPE),
            (Signal::SIGKILL, libc::SIGKILL),
            (Signal::SIGSEGV, libc::SIGSEGV),
        ] {
            assert_eq!(i32::from(signal.get()), want);
        }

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
            assert_eq!(i64::from(x86_64::SYS_WRITE), libc::SYS_write);
            assert_eq!(i64::from(x86_64::SYS_EXIT_GROUP), libc::SYS_exit_group);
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
            assert_eq!(i64::from(aarch64::SYS_WRITE), libc::SYS_write);
            assert_eq!(i64::from(aarch64::SYS_EXIT_GROUP), libc::SYS_exit_group);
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
