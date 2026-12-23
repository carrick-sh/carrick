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
            let paging = detect_x86_paging(&release);
            let user_end = expected_x86_user_end(paging.mode);
            eprintln!(
                "x86_64 paging={} expected_user_end={user_end:#x}",
                paging.describe()
            );
            for (at, want) in [(user_end, 0), (user_end + 1, -i64::from(libc::EFAULT))] {
                let got = raw_syscall(u64::from(x86_64::SYS_WRITE), 1, at);
                assert_eq!(
                    got,
                    want,
                    "write(1, {at:#x}, 0) differed (paging={}; kernel={release})",
                    paging.describe()
                );
            }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86PagingMode {
    FourLevel,
    FiveLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MmapProbe {
    Mapped,
    AlreadyExists,
    OutOfRange,
    UnexpectedErrno(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct X86PagingInfo {
    mode: X86PagingMode,
    cpu_la57: bool,
    address_sizes: String,
}

impl X86PagingInfo {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn describe(&self) -> String {
        let kind = match self.mode {
            X86PagingMode::FourLevel => "4-level (2^47)",
            X86PagingMode::FiveLevel => "5-level (la57, 2^56)",
        };
        format!(
            "{kind}; cpu la57={}; address sizes: {}",
            self.cpu_la57, self.address_sizes
        )
    }
}

/// Expected highest zero-length `write` address (`TASK_SIZE_MAX`) for each x86-64 paging mode.
/// 4-level stays equal to `x86_64::USER_END` (`2^47 - 4096`).
///
/// DERIVED (not yet observed on a real 5-level host): 5-level expects `2^56 - 4096` per
/// `docs.kernel.org` x86_64 5-level paging layout.
fn expected_x86_user_end(mode: X86PagingMode) -> u64 {
    match mode {
        X86PagingMode::FourLevel => x86_64::USER_END,
        X86PagingMode::FiveLevel => 0x00ff_ffff_ffff_f000,
    }
}

fn parse_cpuinfo_and_classify(cpuinfo: &str, probe: MmapProbe) -> Result<X86PagingInfo, String> {
    let mut cpu_la57 = None;
    let mut address_sizes = None;
    for line in cpuinfo.lines() {
        if line.trim().is_empty() && (cpu_la57.is_some() || address_sizes.is_some()) {
            break;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "flags" => cpu_la57 = Some(val.split_whitespace().any(|flag| flag == "la57")),
            "address sizes" => address_sizes = Some(val.trim().to_owned()),
            _ => {}
        }
    }
    let cpu_la57 = cpu_la57.ok_or_else(|| "missing `flags` line in /proc/cpuinfo".to_owned())?;
    let address_sizes = address_sizes.unwrap_or_else(|| "unknown".to_owned());
    let mode = match (cpu_la57, probe) {
        (_, MmapProbe::OutOfRange) => X86PagingMode::FourLevel,
        (true, MmapProbe::Mapped | MmapProbe::AlreadyExists) => X86PagingMode::FiveLevel,
        (false, MmapProbe::Mapped | MmapProbe::AlreadyExists) => {
            return Err(format!(
                "kernel allowed mmap at 1<<48 ({probe:?}) even though /proc/cpuinfo lacks `la57` (address sizes: {address_sizes})"
            ));
        }
        (_, MmapProbe::UnexpectedErrno(errno)) => {
            return Err(format!(
                "unexpected errno {errno} from mmap(1<<48, MAP_FIXED_NOREPLACE); cpu la57={cpu_la57}, address sizes: {address_sizes}"
            ));
        }
    };
    Ok(X86PagingInfo {
        mode,
        cpu_la57,
        address_sizes,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn detect_x86_paging(kernel: &str) -> X86PagingInfo {
    const PROBE_ADDR: u64 = 1 << 48;
    const PAGE_SIZE: usize = 4096;

    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_else(|e| panic!("read /proc/cpuinfo failed on kernel={kernel}: {e}"));
    // SAFETY: `MAP_FIXED_NOREPLACE` cannot replace any existing mapping and `PROT_NONE` touches no memory.
    let ptr = unsafe {
        libc::mmap(
            PROBE_ADDR as *mut libc::c_void,
            PAGE_SIZE,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    let probe = if ptr == libc::MAP_FAILED {
        // SAFETY: `__errno_location` returns this thread's valid errno slot after `MAP_FAILED`.
        let errno = unsafe { *libc::__errno_location() };
        match errno {
            libc::ENOMEM => MmapProbe::OutOfRange,
            libc::EEXIST => MmapProbe::AlreadyExists,
            other => MmapProbe::UnexpectedErrno(other),
        }
    } else {
        assert_eq!(
            ptr as u64, PROBE_ADDR,
            "MAP_FIXED_NOREPLACE returned unexpected address {ptr:p}"
        );
        // SAFETY: unmaps the single PROT_NONE page created immediately above.
        assert_eq!(unsafe { libc::munmap(ptr, PAGE_SIZE) }, 0);
        MmapProbe::Mapped
    };
    parse_cpuinfo_and_classify(&cpuinfo, probe).unwrap_or_else(|e| {
        panic!("failed to determine x86-64 paging mode on kernel={kernel}: {e}")
    })
}

#[test]
fn x86_user_end_depends_on_kernel_paging_mode() {
    let no_la57 = "processor\t: 0\nflags\t\t: fpu sse lm\naddress sizes\t: 48 bits physical, 48 bits virtual\n";
    let with_la57 = "processor\t: 0\nflags\t\t: fpu la57 lm\naddress sizes\t: 52 bits physical, 57 bits virtual\n";

    let four = parse_cpuinfo_and_classify(no_la57, MmapProbe::OutOfRange).unwrap();
    assert_eq!(four.mode, X86PagingMode::FourLevel);
    assert_eq!(expected_x86_user_end(four.mode), x86_64::USER_END);
    assert_eq!(expected_x86_user_end(four.mode), 0x0000_7fff_ffff_f000);

    let no5lvl = parse_cpuinfo_and_classify(with_la57, MmapProbe::OutOfRange).unwrap();
    assert_eq!(no5lvl.mode, X86PagingMode::FourLevel);
    assert!(no5lvl.cpu_la57);
    assert_eq!(expected_x86_user_end(no5lvl.mode), x86_64::USER_END);

    let five = parse_cpuinfo_and_classify(with_la57, MmapProbe::Mapped).unwrap();
    assert_eq!(five.mode, X86PagingMode::FiveLevel);
    assert_eq!(expected_x86_user_end(five.mode), (1u64 << 56) - 4096);

    assert_eq!(
        parse_cpuinfo_and_classify(with_la57, MmapProbe::AlreadyExists)
            .unwrap()
            .mode,
        X86PagingMode::FiveLevel
    );
    assert!(parse_cpuinfo_and_classify(no_la57, MmapProbe::Mapped).is_err());
    assert!(parse_cpuinfo_and_classify(with_la57, MmapProbe::UnexpectedErrno(22)).is_err());
}
