//! Checks every Linux constant in `carrick-linux-abi` against the `libc` crate on real Linux.
//!
//! Run on x86-64 in `checks` and on arm64 in `native-arm64`.

#[cfg(target_os = "linux")]
#[test]
fn every_number_is_linuxs() {
    use carrick_linux_abi::{Answer, Call, Errno, Fd, Signal, aarch64, x86_64};

    assert_eq!(i32::from(Errno::EIO.code()), libc::EIO);
    assert_eq!(i32::from(Errno::EBADF.code()), libc::EBADF);
    assert_eq!(i32::from(Errno::EFAULT.code()), libc::EFAULT);
    assert_eq!(i32::from(Errno::EPIPE.code()), libc::EPIPE);
    assert_eq!(i32::from(Errno::ENOSYS.code()), libc::ENOSYS);

    assert_eq!(i32::from(Signal::SIGKILL.get()), libc::SIGKILL);
    assert_eq!(i32::from(Signal::SIGSEGV.get()), libc::SIGSEGV);

    assert_eq!(x86_64::ELF_MACHINE, u32::from(libc::EM_X86_64));
    assert_eq!(aarch64::ELF_MACHINE, u32::from(libc::EM_AARCH64));

    assert_eq!(Fd::STDIN.get(), u32::try_from(libc::STDIN_FILENO).unwrap());
    assert_eq!(
        Fd::STDOUT.get(),
        u32::try_from(libc::STDOUT_FILENO).unwrap()
    );
    assert_eq!(
        Fd::STDERR.get(),
        u32::try_from(libc::STDERR_FILENO).unwrap()
    );

    for errno in [
        Errno::EIO,
        Errno::EBADF,
        Errno::EFAULT,
        Errno::EPIPE,
        Errno::ENOSYS,
    ] {
        let want = (-i64::from(errno.code())) as u64;
        assert_eq!(Answer::from(errno).register(), want);
    }
    assert_eq!(Answer::from(0usize).register(), 0);
    assert_eq!(Answer::from(7usize).register(), 7);

    // SAFETY: zero-initialized utsname is valid and filled by uname(2).
    let mut uts: libc::utsname = unsafe { core::mem::zeroed() };
    // SAFETY: valid mutable pointer to utsname.
    assert_eq!(unsafe { libc::uname(&mut uts) }, 0);
    let release = unsafe { core::ffi::CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let machine = unsafe { core::ffi::CStr::from_ptr(uts.machine.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    eprintln!("linux kernel={release} machine={machine}");

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(i64::from(x86_64::SYS_WRITE), libc::SYS_write);
        assert_eq!(i64::from(x86_64::SYS_EXIT_GROUP), libc::SYS_exit_group);
        assert_eq!(x86_64::call(u64::from(x86_64::SYS_WRITE)), Call::Write);
        assert_eq!(
            x86_64::call(u64::from(x86_64::SYS_EXIT_GROUP)),
            Call::ExitGroup
        );
        // Probe raw syscall instruction width on this real Linux x86-64 kernel.
        // Observed on 6.12.115+deb13.1-cloud-amd64: bit 32 and bit 63 execute SYS_write;
        // bit 31 returns -ENOSYS.
        let byte = b"";
        let raw_syscall = |nr: u64, fd: u64| -> i64 {
            let ret: i64;
            // SAFETY: invoking write(fd, byte, 0) via Linux x86-64 syscall ABI.
            unsafe {
                core::arch::asm!(
                    "syscall",
                    inlateout("rax") nr => ret,
                    in("rdi") fd,
                    in("rsi") byte.as_ptr(),
                    in("rdx") 0usize,
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack),
                );
            }
            ret
        };
        let high32 = raw_syscall(u64::from(x86_64::SYS_WRITE) | (1u64 << 32), 1);
        let bit31 = raw_syscall(u64::from(x86_64::SYS_WRITE) | (1u64 << 31), 1);
        let fd_high32 = raw_syscall(u64::from(x86_64::SYS_WRITE), 1 | (1u64 << 32));
        eprintln!(
            "x86_64 raw syscall: nr|(1<<32)={high32} nr|(1<<31)={bit31} fd|(1<<32)={fd_high32}"
        );
        assert_eq!(high32, 0);
        assert_eq!(bit31, -i64::from(libc::ENOSYS));
        assert_eq!(fd_high32, 0);
        assert_eq!(
            x86_64::call(u64::from(x86_64::SYS_WRITE) | (1u64 << 32)),
            Call::Write
        );
        assert_eq!(
            x86_64::call(u64::from(x86_64::SYS_WRITE) | (1u64 << 31)),
            Call::Unknown(x86_64::SYS_WRITE | (1u32 << 31))
        );
    }

    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(i64::from(aarch64::SYS_WRITE), libc::SYS_write);
        assert_eq!(i64::from(aarch64::SYS_EXIT_GROUP), libc::SYS_exit_group);
        assert_eq!(aarch64::call(u64::from(aarch64::SYS_WRITE)), Call::Write);
        assert_eq!(
            aarch64::call(u64::from(aarch64::SYS_EXIT_GROUP)),
            Call::ExitGroup
        );
        // Probe raw svc #0 syscall width on this real Linux arm64 kernel.
        let byte = b"";
        let raw_syscall = |nr: u64, fd: u64| -> i64 {
            let ret: i64;
            // SAFETY: invoking write(fd, byte, 0) via Linux aarch64 syscall ABI.
            unsafe {
                core::arch::asm!(
                    "svc #0",
                    in("x8") nr,
                    inlateout("x0") fd as i64 => ret,
                    in("x1") byte.as_ptr(),
                    in("x2") 0usize,
                    options(nostack),
                );
            }
            ret
        };
        let high32 = raw_syscall(u64::from(aarch64::SYS_WRITE) | (1u64 << 32), 1);
        let bit31 = raw_syscall(u64::from(aarch64::SYS_WRITE) | (1u64 << 31), 1);
        let fd_high32 = raw_syscall(u64::from(aarch64::SYS_WRITE), 1 | (1u64 << 32));
        eprintln!(
            "aarch64 raw syscall: nr|(1<<32)={high32} nr|(1<<31)={bit31} fd|(1<<32)={fd_high32}"
        );
        assert_eq!(high32, 0, "arm64 kernel did not ignore bit 32 of x8");
        assert_eq!(bit31, -i64::from(libc::ENOSYS));
        assert_eq!(fd_high32, 0, "arm64 kernel did not ignore bit 32 of fd");
    }

    assert_eq!(Fd::new(0), Some(Fd::STDIN));
    assert_eq!(Fd::new(1 | (1u64 << 32)), Some(Fd::STDOUT));
    assert_eq!(Fd::new(i32::MAX as u64).map(Fd::get), Some(i32::MAX as u32));
    assert_eq!(Fd::new(0x8000_0000), None);
    assert_eq!(Fd::new(u32::MAX as u64), None);
    assert_eq!(Fd::new(u64::MAX), None);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn every_number_is_linuxs() {
    eprintln!(
        "skipped on {}: libc constants differ from Linux outside Linux",
        std::env::consts::OS
    );
}
