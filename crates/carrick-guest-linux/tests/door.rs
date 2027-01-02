//! What a program passes in its registers, and what we make of it. The numbers and the answers are those of
//! `edges` and `limits` in the ladder, which run on real Linux on both CPUs.
use carrick_arch::{UserRegs, UserVa};
use carrick_guest_linux::{
    Arg, Argument, Dup3Fds, LinuxRegs, RoomForALink, RoomForAPath, pieces_of,
};
use carrick_linux_abi::{
    Aarch64, Access, Answer, ByteCount, Call, Errno, Fd, Feature, FromArg, Group, Iovec, Limit,
    OpenFlag, OpenFlags, Pid, PollFd, Position, ReadyCount, Rlimit, Session, Signal, SignalSet,
    Tid, Whom, Word, X86_64, aarch64, x86_64,
};
use carrick_mem::UserRange;
use carrick_wire::{Record, bytes_of};
use std::fmt::Debug;

type X86 = carrick_cpu_x86::Regs;
type Arm = carrick_cpu_arm64::Regs;
/// In no register that a call has anything to do with.
const OTHER: u64 = 0xbad_0bad_0bad;

fn x86(call: u64, [a, b, c, d, e, f]: [u64; 6]) -> X86 {
    X86 {
        rax: call,
        rdi: a,
        rsi: b,
        rdx: c,
        r10: d,
        r8: e,
        r9: f,
        rbx: OTHER,
        rcx: OTHER,
        rbp: OTHER,
        r11: OTHER,
        r12: OTHER,
        rsp: OTHER,
        rip: OTHER,
        ..X86::default()
    }
}
fn arm(call: u64, args: [u64; 6]) -> Arm {
    let nowhere = UserVa::new(0).unwrap();
    let mut regs = Arm::start(nowhere, nowhere);
    regs.general.fill(OTHER);
    regs.general[..6].copy_from_slice(&args);
    regs.general[8] = call;
    regs
}
/// As the door does it.
#[expect(clippy::disallowed_methods, reason = "this looks at just that")]
fn call_of(regs: &impl LinuxRegs) -> (Call, [Arg; 6]) {
    regs.call()
}
#[expect(
    clippy::disallowed_methods,
    reason = "what the door should make of a program's numbers"
)]
fn range_of(at: u64, len: usize) -> Option<UserRange> {
    UserRange::new(at, len)
}
/// The same on both CPUs. `call` has a number for each.
fn both(call: [u64; 2], args: [u64; 6]) -> [(Call, [Arg; 6]); 2] {
    [call_of(&x86(call[0], args)), call_of(&arm(call[1], args))]
}
const WRITE: [u64; 2] = [1, 64];
const EXIT_GROUP: [u64; 2] = [231, 94];

#[test]
fn each_argument_has_its_own_register() {
    for (call, args) in both(WRITE, [10, 11, 12, 13, 14, 15]) {
        assert_eq!(call, Call::Write);
        let numbers = args.map(|arg| arg.fd().unwrap().get());
        assert_eq!(numbers, [10, 11, 12, 13, 14, 15]);
    }
    for (call, [code, ..]) in both(EXIT_GROUP, [1 << 32 | 263, 0, 0, 0, 0, 0]) {
        assert_eq!(call, Call::ExitGroup);
        assert_eq!(code.exit_code().get(), 7);
    }
    // Both number their calls themselves.
    assert_eq!(
        both([64, 1], [0; 6]).map(|(call, _)| call),
        [Call::Unknown(64), Call::Unknown(1)]
    );
}
/// Each CPU has its own register for the call's number, and its own numbers. The other registers name no call.
#[test]
fn a_call_is_its_features_on_both_cpus() {
    const ARGS: [u64; 6] = [OTHER; 6];
    for &feature in Feature::ALL {
        for call in feature.entry().calls {
            let regs = x86(call.x86_64.into(), ARGS);
            assert_eq!(regs.feature(), Some(feature), "{} on x86-64", call.name);
            if let Some(number) = call.aarch64 {
                let regs = arm(number.into(), ARGS);
                assert_eq!(regs.feature(), Some(feature), "{} on arm64", call.name);
            }
        }
    }
    let [on_x86, on_arm] = WRITE;
    assert_eq!(x86(on_x86, ARGS).feature(), None, "write on x86-64");
    assert_eq!(arm(on_arm, ARGS).feature(), None, "write on arm64");
}
/// The first two rows are those of slices 1 and 2 in DESIGN.md, D7. The table hasn't got the first four of the third
/// row, but #4438 has them. The last has a place because it belongs to a feature: it comes in slice 4. The fourth row is
/// #4698's.
const SLICE: [&str; 22] = [
    "write exit_group",
    "read close brk mmap munmap mprotect arch_prctl set_tid_address set_robust_list prlimit64 getrandom uname \
     fstat writev clone wait4 waitid exit getpid getppid gettid pipe2 dup dup2 dup3 fcntl rt_sigaction \
     rt_sigprocmask kill sched_yield umask poll ppoll sigaltstack execve",
    "fork pipe tkill get_robust_list rseq close_range readv",
    "tgkill rt_sigpending",
    // The table has these in slice 5. They came with whole families: SLICE2.md, 2.6.
    "setpgid getpgid getpgrp setsid getsid",
    // And this one in slice 3. A part of it came with signals: SLICE2.md, 2.7.
    "prctl",
    // Slice 3: files by their paths.
    "open openat lseek pread64 chdir fchdir getcwd readlink readlinkat",
    // The programs of slice 3 make these, and the table has some in later slices: SLICE3.md, 3.1.
    "stat lstat newfstatat statx access faccessat faccessat2 getdents64 fadvise64 ioctl madvise mremap getuid geteuid \
     getgid getegid setuid setgid clock_gettime clock_getres gettimeofday time sched_getaffinity sysinfo",
    // The table has this one in slice 4. The C library wakes others in a program with one thread too.
    "futex",
    // This one too: glibc and dash start programs with it (#4922).
    "vfork",
    // Slice 5: signal handlers (#4825).
    "rt_sigreturn rt_sigsuspend pause",
    // Debian's own programs ask these, and the table has some in later slices (#5051).
    "statfs fstatfs getgroups socket getpeername mincore",
    // Slice 4: sleeping (#5146).
    "nanosleep clock_nanosleep restart_syscall",
    // Slice 4: turns, affinity and what somebody has used (#5146, 4.7).
    "sched_setaffinity getcpu getrusage",
    // Slice 4: glibc makes its threads with this one, and starts its programs (#5146, 4.10).
    "clone3",
    // Slice 5: the rest of it. Nobody has written these yet, and each has its place (#5400, 5.F).
    "rt_sigtimedwait rt_sigqueueinfo rt_tgsigqueueinfo select pselect6 eventfd eventfd2 epoll_create epoll_create1 \
     epoll_ctl epoll_wait epoll_pwait epoll_pwait2 alarm setitimer getitimer timerfd_create \
     timerfd_settime timerfd_gettime times signalfd signalfd4 pidfd_open pidfd_send_signal",
    // Slice 6: names, and what is known of a file. `sync` and the lists are what `tar` and `cp` ask beside that (#5819, 6.4).
    "creat mkdir mkdirat mknod mknodat rmdir unlink unlinkat chmod fchmod fchmodat fchmodat2 chown fchown lchown fchownat utime utimes \
     futimesat utimensat sync listxattr llistxattr flistxattr",
    // Slice 6: bytes into a file, and how long it is (#5819, 6.4).
    "pwrite64 truncate ftruncate fsync fdatasync",
    // Slice 6: links, and more than one name (#5819, 6.5).
    "symlink symlinkat link linkat rename renameat renameat2",
    // Slice 6: bytes from one open file to another (#5819, 6.8).
    "copy_file_range sendfile splice tee",
    // Slice 6: shared mappings of a file that write (#5819, 6.4).
    "msync",
    // Slice 8: streams over the machine's own network, N5 of NETWORK.md (#5840).
    "bind listen accept accept4 connect getsockname setsockopt getsockopt sendto recvfrom shutdown",
];
/// syscalls(2) says of each that arm64 hasn't got it.
const ONLY_X86: [&str; 34] = [
    "access",
    "alarm",
    "arch_prctl",
    "chmod",
    "chown",
    "creat",
    "dup2",
    "epoll_create",
    "epoll_wait",
    "eventfd",
    "fork",
    "futimesat",
    "getpgrp",
    "lchown",
    "link",
    "lstat",
    "mkdir",
    "mknod",
    "open",
    "pause",
    "pipe",
    "poll",
    "readlink",
    "rename",
    "rmdir",
    "select",
    "signalfd",
    "stat",
    "symlink",
    "time",
    "unlink",
    "utime",
    "utimes",
    "vfork",
];

/// The names are ours, and the numbers are compared with the `libc` crate's in `carrick-linux-abi`.
#[test]
fn every_call_of_the_slice_has_a_place() {
    let named = |name: &str| {
        let words = name.split('_');
        let word = |word: &str| word[..1].to_uppercase() + &word[1..];
        words.map(word).collect::<String>()
    };
    let slice: Vec<_> = SLICE
        .iter()
        .flat_map(|row| row.split_whitespace())
        .collect();
    let on_arm: Vec<_> = slice
        .iter()
        .filter(|name| !ONLY_X86.contains(name))
        .collect();

    let sorted = |mut names: Vec<String>| {
        names.sort();
        names
    };
    let there = |calls: &[(u32, Call)]| calls.iter().map(|(_, call)| format!("{call:?}")).collect();
    let want = |names: &[&str]| names.iter().map(|name| named(name)).collect();
    let on_arm: Vec<_> = on_arm.into_iter().copied().collect();
    assert_eq!(
        sorted(there(x86_64::CALLS)),
        sorted(want(&slice)),
        "on x86-64"
    );
    assert_eq!(
        sorted(there(aarch64::CALLS)),
        sorted(want(&on_arm)),
        "on arm64"
    );

    // Each argument says its own place, as x86-64 has them.
    let places = |args: [Arg; 6]| args.map(|arg| arg.exit_code().get());
    for (number, want) in x86_64::CALLS {
        let (call, args) = call_of(&x86((*number).into(), [1, 2, 3, 4, 5, 6]));
        assert_eq!(call, *want);
        assert_eq!(places(args), [1, 2, 3, 4, 5, 6], "{call:?}'s arguments");
    }
    for (number, want) in aarch64::CALLS {
        // clone(2) says so, and of no other call.
        let clones = *want == Call::Clone;
        let registers = [
            1,
            2,
            3,
            if clones { 5 } else { 4 },
            if clones { 4 } else { 5 },
            6,
        ];
        let (call, args) = call_of(&arm((*number).into(), registers));
        assert_eq!(call, *want);
        assert_eq!(places(args), [1, 2, 3, 4, 5, 6], "{call:?}'s arguments");
    }
}
#[test]
fn an_answer_changes_one_register() {
    let (some, last) = (
        UserVa::new(0x40_0000).unwrap(),
        UserVa::new(UserVa::END - 1).unwrap(),
    );
    let answers: [(Answer, u64); 17] = [
        (ByteCount::new(12).unwrap().into(), 12),
        (Errno::EFAULT.into(), 14u64.wrapping_neg()),
        (().into(), 0),
        (Pid::new(1234).unwrap().into(), 1234),
        (Tid::new(1235).unwrap().into(), 1235),
        (Tid::first_of(Pid::new(1236).unwrap()).into(), 1236),
        (Some(Pid::FIRST).into(), 1),
        (Group::made_by(Pid::new(1237).unwrap()).into(), 1237),
        (Session::made_by(Pid::new(1238).unwrap()).into(), 1238),
        // `wait4` when nobody has ended yet, and `getppid` when nobody is there.
        (None::<Pid>.into(), 0),
        (Fd::new(3).unwrap().into(), 3),
        (ReadyCount(2).into(), 2),
        (some.into(), 0x40_0000),
        (last.into(), 0x7fff_ffff_efff),
        // The last place that a file can have is no error.
        (
            Position::new(i64::MAX as u64).unwrap().into(),
            i64::MAX as u64,
        ),
        (
            OpenFlags::<X86_64>::new(Access::Write)
                .with(OpenFlag::DIRECT)
                .into(),
            0o40001,
        ),
        (
            OpenFlags::<Aarch64>::new(Access::Write)
                .with(OpenFlag::DIRECT)
                .into(),
            0o200001,
        ),
    ];
    for (answer, number) in answers {
        let args = [1, 2, 3, 4, 5, 6];
        let (mut x, mut a) = (x86(1, args), arm(64, args));
        x.answer(answer);
        a.answer(answer);
        assert_eq!(x, x86(number, args));
        assert_eq!(a, arm(64, [number, 2, 3, 4, 5, 6]));
    }
}

/// `tests/order.rs` asks real Linux.
#[test]
fn dup3_wants_two_descriptors() {
    const HIGH: u64 = 1 << 32;
    for (old, new, want) in [
        (3, 4, Ok((3, 4))),
        (HIGH | 3, 4, Ok((3, 4))),
        (3, 3, Err(Errno::EINVAL)),
        (3, HIGH | 3, Err(Errno::EINVAL)),
        (u64::MAX, u64::MAX, Err(Errno::EINVAL)),
        (u64::MAX, u64::MAX - 1, Err(Errno::EBADF)),
        (3, u64::MAX, Err(Errno::EBADF)),
    ] {
        for (_, [old, new, ..]) in both(WRITE, [old, new, 0, 0, 0, 0]) {
            let got = Dup3Fds::read([old, new]).map(|fds| (fds.old.get(), fds.new.get()));
            assert_eq!(got, want, "dup3's two");
        }
    }
}

#[test]
fn a_descriptor_is_the_low_half() {
    const NONE: Result<u32, Errno> = Err(Errno::EBADF);
    for (number, fd) in [
        (0, Ok(0)),
        (1, Ok(1)),
        (0x7fff_ffff, Ok(0x7fff_ffff)),
        (u64::MAX, NONE),
        (0xffff_ffff, NONE),
        (0x8000_0000, NONE),
        (1 | 1 << 31, NONE),
        (1 | 1 << 32, Ok(1)),
        (1 | 1 << 63, Ok(1)),
    ] {
        for (_, [arg, ..]) in both(WRITE, [number, 0, 0, 0, 0, 0]) {
            assert_eq!(arg.fd().map(|fd| fd.get()), fd, "{number:#x}");
        }
    }
}
#[test]
fn a_buffer_is_all_in_the_user_half() {
    const TOP: u64 = 0x7fff_ffff_f000;
    assert_eq!(TOP, UserVa::END);
    let (some, kernel) = (0x40_0000, 0xffff_ffff_ffff_f000);
    for (at, len, good) in [
        (some, 8192, true),
        // Whether anything is there comes later.
        (0, 0, true),
        (0, 1, true),
        (0xdead_beef, 1, true),
        (kernel, 0, false),
        (kernel, 1, false),
        (some, u64::MAX, false),
        (some, 1 << 63, false),
        (some, i64::MAX as u64, false),
        // Up to the very top, and one byte further.
        (some, TOP - some, true),
        (some, TOP - some + 1, false),
        (TOP - 1, 1, true),
        (TOP, 0, true),
        (TOP, 1, false),
        // On arm64 Linux takes the first four of these, and we don't: our programs have 47 bits on both CPUs.
        (TOP + 1, 0, false),
        ((1 << 47) - 1, 0, false),
        (1 << 47, 0, false),
        (1 << 48, 0, false),
        (u64::MAX, 0, false),
        (u64::MAX, 1, false),
        (1, u64::MAX, false),
    ] {
        for (_, [_, buffer, count, ..]) in both(WRITE, [1, at, len, 0, 0, 0]) {
            let want = good.then(|| range_of(at, len as usize).unwrap());
            let want = want.ok_or(Errno::EFAULT);
            assert_eq!(
                buffer.buffer_of_read_or_write(count),
                want,
                "{len:#x} bytes at {at:#x}"
            );
        }
    }
}

/// getcwd(2) and readlink(2). Linux 7.0.14 (x86-64) said the same.
#[test]
fn a_path_has_room_or_not() {
    const TOP: u64 = UserVa::END;
    let at = |from, len| Ok(range_of(from, len).unwrap());
    let (small, fault, invalid) = (Err(Errno::ERANGE), Err(Errno::EFAULT), Err(Errno::EINVAL));
    // For a path of 10 bytes, with its zero.
    for (from, len, cwd, link) in [
        (4096, 10, at(4096, 10), at(4096, 10)),
        (4096, 9, small, at(4096, 9)),
        (4096, 0, small, invalid),
        // Only the bytes that are written have to be there.
        (TOP - 10, 4096, at(TOP - 10, 10), at(TOP - 10, 10)),
        (TOP - 9, 4096, fault, fault),
        (TOP - 9, 9, small, at(TOP - 9, 9)),
        (u64::MAX, 9, small, fault),
        // One has a long length, and the other one an `int`.
        (4096, u64::MAX, at(4096, 10), invalid),
        (4096, 1 << 32, at(4096, 10), invalid),
        (4096, 1 << 31, at(4096, 10), invalid),
        (4096, 1 << 32 | 4, at(4096, 10), at(4096, 4)),
        (u64::MAX, 0, small, invalid),
    ] {
        for (_, [place, n, ..]) in both(WRITE, [from, len, 0, 0, 0, 0]) {
            let got = RoomForAPath::read([place, n]).whole(10);
            assert_eq!(got, cwd, "getcwd, {len:#x} bytes at {from:#x}");
        }
        for (_, [place, n, ..]) in both(WRITE, [from, len, 0, 0, 0, 0]) {
            let got = RoomForALink::read([place, n]).and_then(|room| room.first(10));
            assert_eq!(got, link, "readlink, {len:#x} bytes at {from:#x}");
        }
    }
}

#[test]
fn an_address_is_in_the_user_half() {
    for (number, good) in [
        (0, true),
        (1, true),
        (0x7fff_0000_1000, true),
        (UserVa::END - 1, true),
        (UserVa::END, false),
        (1 << 47, false),
        (1 << 63 | 0x1000, false),
        (0xffff_8000_0000_1234, false),
        (u64::MAX, false),
    ] {
        for arg in one(number) {
            let got = arg.address().map(UserVa::get);
            assert_eq!(got, good.then_some(number), "{number:#x}");
        }
        // Some calls only keep it, whatever it is.
        for arg in one(number) {
            assert_eq!(bytes_of(&arg.word()), bytes_of(&number), "{number:#x}");
        }
    }
}
/// `tests/linux.rs` asks real Linux for these two as well.
#[test]
fn a_length_is_read_as_its_call_does() {
    const MOST: u64 = ByteCount::MAX as u64;
    const TOP: u64 = UserVa::END;
    let at = |from, len| Ok(range_of(from, len as usize).unwrap());
    let bad = Err(Errno::EFAULT);
    for (from, len, whole, capped) in [
        (4096, 0, at(4096, 0), at(4096, 0)),
        (4096, 100, at(4096, 100), at(4096, 100)),
        (4096, MOST + 1, at(4096, MOST + 1), at(4096, MOST)),
        (4096, 1 << 62, bad, at(4096, MOST)),
        (4096, u64::MAX, bad, at(4096, MOST)),
        (TOP - MOST, 1 << 62, bad, at(TOP - MOST, MOST)),
        // What is left after the cut is still too much here.
        (TOP - 4096, 1 << 62, bad, bad),
        (TOP + 1, 0, bad, bad),
        (u64::MAX, 1, bad, bad),
    ] {
        for (_, [place, n, ..]) in both(WRITE, [from, len, 0, 0, 0, 0]) {
            let got = place.buffer_of_read_or_write(n);
            assert_eq!(got, whole, "write, {len:#x} bytes at {from:#x}");
        }
        for (_, [place, n, ..]) in both(WRITE, [from, len, 0, 0, 0, 0]) {
            let got = place.buffer_of_getrandom(n);
            assert_eq!(got, capped, "getrandom, {len:#x} bytes at {from:#x}");
        }
    }
}
#[test]
fn writev_looks_at_all_its_pieces_first() {
    const MOST: u64 = ByteCount::MAX as u64;
    const KERNELS: u64 = 0xffff_8000_0000_0000;
    let (bad, negative) = (Err(Errno::EFAULT), Err(Errno::EINVAL));
    const LONG: u64 = 1 << 46;
    /// Where each begins, and how long it is.
    type Pieces = &'static [(u64, u64)];
    let rows: &[(&str, Pieces, Result<Pieces, Errno>)] = &[
        ("none", &[], Ok(&[])),
        ("two", &[(4096, 5), (1, 0)], Ok(&[(4096, 5), (1, 0)])),
        ("a negative length", &[(4096, u64::MAX)], negative),
        (
            "and a bad address",
            &[(KERNELS, 1), (4096, 1 << 63)],
            negative,
        ),
        ("alone", &[(4096, 1 << 62)], Ok(&[(4096, MOST)])),
        ("in company", &[(4096, 0), (4096, 1 << 62)], bad),
        ("a bad address", &[(4096, 1), (KERNELS, 0)], bad),
        ("behind the limit", &[(4096, LONG), (KERNELS, 1)], bad),
        (
            "together",
            &[(4096, 6), (8192, LONG), (1, 3)],
            Ok(&[(4096, 6), (8192, MOST - 6), (1, 0)]),
        ),
    ];
    for (what, pieces, want) in rows {
        let of = |&(base, len): &(u64, u64)| Iovec {
            base: Word::from(base),
            len: Word::from(len),
        };
        let all: Vec<_> = pieces.iter().map(of).collect();
        let got = pieces_of(&all).map(|parts| parts.collect::<Vec<_>>());
        let range = |&(from, len): &(u64, u64)| range_of(from, len as usize).unwrap();
        let want = want.map(|parts| parts.iter().map(range).collect::<Vec<_>>());
        assert_eq!(got, want, "{what}: {pieces:x?}");
    }
}

/// One argument, on both CPUs.
fn one(number: u64) -> [Arg; 2] {
    both(WRITE, [number, 0, 0, 0, 0, 0]).map(|(_, [arg, ..])| arg)
}
#[test]
fn a_number_that_means_nothing_is_the_calls_own_error() {
    // Each is used up by whoever reads it, so each gets one of its own.
    fn both_say<T: FromArg + Copy + PartialEq + Debug>(n: u64, or: Errno, want: Result<T, Errno>) {
        assert_eq!(one(n).map(|arg| arg.read(or)), [want, want]);
    }
    both_say(0, Errno::ESRCH, Ok(Whom::OwnGroup));
    both_say(0, Errno::EINVAL, Ok(None::<Signal>));
    both_say::<Signal>(0, Errno::EINVAL, Err(Errno::EINVAL));
    both_say::<Tid>(0, Errno::EINVAL, Err(Errno::EINVAL));
    both_say::<Whom>(1 << 31, Errno::ESRCH, Err(Errno::ESRCH));
    both_say::<Fd>(1 << 31, Errno::EBADF, Err(Errno::EBADF));
}
/// `tests/linux.rs` asks real Linux for all of these. It reads the low half of a count.
#[test]
fn each_call_counts_its_records_in_its_own_way() {
    let at = |from, len| Ok(range_of(from, len).unwrap());
    const TOP: u64 = UserVa::END;
    const HIGH: u64 = 1 << 32;
    let (bad, many) = (Err(Errno::EFAULT), Err(Errno::EINVAL));
    let open = Rlimit {
        soft: Limit(1000),
        hard: Limit(4096),
    };
    for (from, count, pieces, polled) in [
        (4096, 0, at(0, 0), at(4096, 0)),
        // Without any, only `poll` looks at the address.
        (u64::MAX, 0, at(0, 0), bad),
        (u64::MAX, HIGH, at(0, 0), bad),
        (4096, 3, at(4096, 48), at(4096, 24)),
        (4096, HIGH | 3, at(4096, 48), at(4096, 24)),
        (4096, 1 << 60 | 1, at(4096, 16), at(4096, 8)),
        // So many that their length begins again at 0.
        (4096, 1 << 60, at(0, 0), at(4096, 0)),
        (TOP - 32, 2, at(TOP - 32, 32), at(TOP - 32, 16)),
        (TOP - 32, 3, bad, at(TOP - 32, 24)),
        (TOP - 32, 5, bad, bad),
        (4096, 1000, at(4096, 16_000), at(4096, 8000)),
        (4096, 1001, at(4096, 16_016), many),
        (4096, 1024, at(4096, 16_384), many),
        (4096, 1025, many, many),
        // Too many comes before a bad address.
        (u64::MAX, 1000, bad, bad),
        (u64::MAX, 1025, many, many),
        (u64::MAX, 1 << 31, many, many),
        (4096, u64::MAX, many, many),
    ] {
        for (_, [place, n, ..]) in both(WRITE, [from, count, 0, 0, 0, 0]) {
            assert_eq!(place.pieces(n), pieces, "{count} pieces at {from:#x}");
        }
        for (_, [place, n, ..]) in both(WRITE, [from, count, 0, 0, 0, 0]) {
            let got = place.polled(n, open);
            assert_eq!(got, polled, "{count} descriptors at {from:#x}");
        }
    }
    // As many as there can be, and their length is still right.
    let no_limit = Rlimit {
        soft: Limit::INFINITY,
        hard: Limit::INFINITY,
    };
    let ([most, _], [from, _]) = (one(u32::MAX.into()), one(4096));
    let all = from.polled(most, no_limit);
    assert_eq!(all, at(4096, 8 * u32::MAX as usize));
}
/// `rt_sigaction` and its sisters look at all 64 bits. `tests/records.rs` in `carrick-linux-abi` asks Linux.
#[test]
fn a_length_is_that_of_our_record() {
    fn good<T: Record>(len: u64) -> bool {
        let [x, a] = one(len).map(|arg| arg.length_of::<T>());
        assert_eq!(x, a);
        assert!(x.is_ok() || x == Err(Errno::EINVAL));
        x.is_ok()
    }
    for len in [0, 7, 9, 16, 128, 1 << 32 | 8, u64::MAX] {
        assert!(!good::<SignalSet>(len), "{len:#x}");
    }
    assert!(good::<SignalSet>(8) && good::<PollFd>(8) && good::<Rlimit>(16));
}

/// A program finds the CPU's name on its first stack, and uname(2) will tell it the same.
#[cfg(target_os = "linux")]
#[test]
fn the_cpu_has_the_name_that_linux_gives_it() {
    use std::{ffi::CStr, mem::MaybeUninit};
    #[cfg(target_arch = "x86_64")]
    type Ours = X86;
    #[cfg(target_arch = "aarch64")]
    type Ours = Arm;

    let mut uname = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: it fills in all of it, or says that it didn't.
    let uname = unsafe {
        assert_eq!(libc::uname(uname.as_mut_ptr()), 0);
        uname.assume_init()
    };
    // SAFETY: text that ends with a zero, in both places. The first stack stays as long as we do.
    let names = unsafe {
        let platform = libc::getauxval(libc::AT_PLATFORM) as *const libc::c_char;
        [platform, uname.machine.as_ptr()].map(|name| CStr::from_ptr(name))
    };
    assert_eq!(names, [Ours::PLATFORM; 2]);
}

/// Checks that `door.rs` keeps one `use crate::...;` per line (sorted) and keeps `Call::*` arms
/// strictly sorted inside each `door_dispatch!` group so concurrent PRs adding calls do not clash.
fn check_door_order(source: &str) -> Result<usize, String> {
    let mut prev_use: Option<&str> = None;
    for (idx, line) in source.lines().enumerate() {
        let no = idx + 1;
        if let Some(rest) = line.strip_prefix("use crate::") {
            if rest.contains('{') {
                return Err(format!(
                    "line {no}: keep one `use crate::...;` per line: {line}"
                ));
            }
            if let Some(before) = prev_use
                && rest <= before
            {
                return Err(format!(
                    "line {no}: `use crate::{rest}` is out of order after `use crate::{before}`"
                ));
            }
            prev_use = Some(rest);
        }
    }
    let Some((_, body)) = source.split_once("\ndoor_dispatch! {\n") else {
        return Err("door.rs has no `door_dispatch!` block".to_owned());
    };
    let mut cur_group: Option<&str> = None;
    let mut prev_call: Option<&str> = None;
    let mut calls = 0usize;
    let mut depth = 1usize;
    for (idx, line) in body.lines().enumerate() {
        let no = idx + 1;
        let trimmed = line.trim();
        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();
        if depth == 1 && cur_group.is_none() && trimmed.ends_with('{') {
            cur_group = Some(trimmed);
            prev_call = None;
            depth = depth + opens - closes;
            continue;
        }
        if depth == 2
            && let Some(group) = cur_group
            && let Some(rest) = trimmed.strip_prefix("Call::")
        {
            let name = rest
                .split(|c: char| !c.is_alphanumeric())
                .next()
                .unwrap_or("");
            if let Some(before) = prev_call
                && name <= before
            {
                return Err(format!(
                    "door_dispatch! line {no} in `{group}`: `Call::{name}` is out of order after `Call::{before}`"
                ));
            }
            prev_call = Some(name);
            calls += 1;
        }
        depth = depth.saturating_add(opens).saturating_sub(closes);
        if depth <= 1 {
            cur_group = None;
            prev_call = None;
        }
        if depth == 0 {
            break;
        }
    }
    Ok(calls)
}

#[test]
fn door_imports_and_groups_are_sorted() {
    let source = include_str!("../src/door.rs");
    let count = check_door_order(source).expect("door.rs must stay sorted");
    assert!(count >= 160, "expected full call list, got {count}");
    assert!(
        check_door_order("use crate::b;\nuse crate::a;\ndoor_dispatch! {\n}\n").is_err(),
        "unsorted imports must be refused"
    );
    assert!(
        check_door_order("use crate::{a, b};\ndoor_dispatch! {\n}\n").is_err(),
        "grouped crate imports must be refused"
    );
    assert!(
        check_door_order(
            "\ndoor_dispatch! {\n    direct(cx, me, passed) {\n        Call::Write => x,\n        Call::Read => y,\n    }\n}\n"
        )
        .is_err(),
        "unsorted call arms must be refused"
    );
    assert_eq!(
        check_door_order(
            "\ndoor_dispatch! {\n    group g(cx, me, passed) {\n        Call::A => {\n            x\n        }\n        Call::B => y,\n    }\n}\n"
        ),
        Ok(2),
        "multi-line block arm must not close its group"
    );
}
