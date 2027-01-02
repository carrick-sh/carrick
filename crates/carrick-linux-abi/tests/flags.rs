//! How a file is open, and records whose bits each say something. Linux is asked below.
use carrick_linux_abi::*;
use carrick_wire::{Cursor, Record, bytes_of};

const ACCESS: [(u64, Access, [bool; 2]); 4] = [
    (0, Access::Read, [true, false]),
    (1, Access::Write, [false, true]),
    (2, Access::Both, [true, true]),
    (3, Access::Neither, [false, false]),
];
/// Each flag with its number. Four of them differ between the CPUs: `O_DIRECT`, `O_LARGEFILE`, `O_DIRECTORY` and `O_NOFOLLOW`.
fn flags<C: Cpu>([direct, large, folder, no_follow]: [u64; 4]) -> [(OpenFlag<C>, u64); 16] {
    [
        (OpenFlag::APPEND, 0x400),
        (OpenFlag::NONBLOCK, 0x800),
        (OpenFlag::DIRECT, direct),
        (OpenFlag::LARGEFILE, large),
        (OpenFlag::CLOEXEC, 0x80000),
        (OpenFlag::ASYNC, 0x2000),
        (OpenFlag::NOATIME, 0x40000),
        (OpenFlag::DIRECTORY, folder),
        (OpenFlag::NOFOLLOW, no_follow),
        (OpenFlag::CREAT, 0x40),
        (OpenFlag::EXCL, 0x80),
        (OpenFlag::TRUNC, 0x200),
        (OpenFlag::PATH, 0x200000),
        (OpenFlag::NAMELESS, 0x400000),
        (OpenFlag::DATA_SYNC, 0x1000),
        (OpenFlag::FILE_SYNC, 0x100000),
    ]
}
fn open<C: Cpu>(number: u64) -> OpenFlags<C> {
    OpenFlags::from_any_arg(number)
}
fn number<C: Cpu>(flags: OpenFlags<C>) -> u64 {
    Answer::from(flags).register()
}

#[test]
fn a_file_is_open_for_reading_or_writing() {
    fn on<C: Cpu>() {
        for (raw, access, can) in ACCESS {
            // Neither a flag nor the upper half changes it.
            for more in [0, 0x400, 0xffff_fffc, 1 << 32, u64::MAX << 2] {
                let how = open::<C>(raw | more);
                assert_eq!(how.access(), access, "{raw} is {access:?}");
                assert_eq!([access.reads(), access.writes()], can, "{access:?}");
            }
            assert_eq!(number(OpenFlags::<C>::new(access)), raw, "{access:?}");
        }
    }
    on::<X86_64>();
    on::<Aarch64>();
}
#[test]
fn a_flag_is_set_or_not() {
    fn on<C: Cpu>(flags: [(OpenFlag<C>, u64); 16]) {
        let every = flags.iter().fold(0, |all, (_, bit)| all | bit);
        assert_eq!(
            number(open::<C>(every)),
            every,
            "some of {every:#x} got lost"
        );
        for (flag, bit) in flags {
            for access in 0..4 {
                let alone = open::<C>(access | bit);
                assert_eq!(number(alone), access | bit, "{bit:#x}");
                // What is in the upper half is no flag.
                assert_eq!(open(access | bit | 1 << 32 | bit << 32), alone);
                assert_eq!(number(open::<C>(access).with(flag)), access | bit);
                assert_eq!(number(alone.without(flag)), access, "without {bit:#x}");

                let others = open::<C>(access | every).without(flag);
                assert_eq!(number(others), access | every & !bit, "without {bit:#x}");
                for (other, _) in flags {
                    let same = other == flag;
                    assert_eq!(alone.has(other), same, "{alone:?} has {other:?}");
                    assert_eq!(others.has(other), !same, "{others:?} has {other:?}");
                }
            }
        }
        // Bits without a name stay, so that a call can refuse them.
        assert_eq!(number(open::<C>(u64::MAX)), 0xffff_ffff);
        let known = [OpenFlag::NONBLOCK, OpenFlag::CLOEXEC];
        for (raw, only) in [
            (0, true),
            (0x800, true),
            (0x80800, true),
            (0x80800 | 1 << 32, true),
            (0xc00, false),
            (1, false),
            (0x80002, false),
            (0x8000_0000, false),
        ] {
            assert_eq!(open::<C>(raw).is_only(&known), only, "{raw:#x}");
        }
        assert!(!open::<C>(0x800).is_only(&[]));
    }
    on(flags::<X86_64>([0x4000, 0x8000, 0x10000, 0x20000]));
    on(flags::<Aarch64>([0x10000, 0x20000, 0x4000, 0x8000]));
}

/// `linux_refuses_what_isnt_a_flag_of_the_call` asks Linux.
#[test]
fn a_call_knows_its_own_flags() {
    const CLOEXEC: u64 = 0x80000;
    fn pipe2<C: Cpu>(raw: u64) -> Option<OpenFlags<C>> {
        PipeFlags::from_arg(raw).map(PipeFlags::flags)
    }
    for raw in [0, 0x800, CLOEXEC, CLOEXEC | 0x800, 0x4800] {
        assert_eq!(pipe2::<X86_64>(raw), Some(open(raw)), "pipe2, {raw:#x}");
    }
    assert_eq!(pipe2::<Aarch64>(0x10000), Some(open(0x10000)));
    for raw in [1, 2, 0x400, 0x10000, 0x8000_0000, CLOEXEC | 1] {
        assert_eq!(pipe2::<X86_64>(raw), None, "pipe2, {raw:#x}");
    }
    assert_eq!(pipe2::<Aarch64>(0x4000), None);

    let dup3 = |raw| Dup3Flags::from_arg(raw).map(Dup3Flags::closes);
    for (raw, closes) in [(0, false), (CLOEXEC, true), (CLOEXEC | 1 << 32, true)] {
        assert_eq!(dup3(raw), Some(CloseOnExec(closes)), "dup3, {raw:#x}");
    }
    for raw in [1, 3, 0x800, CLOEXEC | 0x800, 0x8000_0000] {
        assert_eq!(dup3(raw), None, "dup3, {raw:#x}");
    }

    // All of the low half's bits, one by one, and what they are with the ones that Linux has.
    let known = |raw| GetrandomFlags::from_arg(raw).is_some();
    for bits in (0..8).chain((3..32).map(|bit| 1 << bit)) {
        let good = [0, 1, 2, 3, 4, 5].contains(&bits);
        for raw in [bits, bits | 1 << 32] {
            assert_eq!(known(raw), good, "getrandom, {raw:#x}");
        }
    }
}

fn read<T: Record>(bits: &impl Record) -> T {
    Cursor::new(bytes_of(bits)).take().unwrap()
}
#[test]
fn a_record_has_a_flag_or_not() {
    macro_rules! check {
        ($set:ident of $one:ident: $($flag:ident)+) => {{
            let all = [$($one::$flag),+];
            for one in all {
                let alone = $set::from(one);
                let mut others = $set::NONE;
                for other in all {
                    assert_eq!(alone.has(other), other == one, "{alone:?} has {other:?}");
                    assert!(!$set::NONE.has(other));
                    assert!($set::ALL.has(other));
                    if other != one {
                        others = others.with(other);
                        let two = one.with(other);
                        assert!(two.has(one) && two.has(other));
                        assert_eq!(two, alone.with(other));
                        assert_eq!(two.only(alone), alone, "only {one:?}");
                    }
                }
                assert!(!others.has(one), "{others:?} has {one:?}");
                assert_eq!(alone.only(others), $set::NONE, "only {others:?}");
                assert_eq!($set::ALL.only(others), others, "only {others:?}");
                assert_eq!(others.with(one), $set::ALL, "a flag that nobody tests");
            }
        }};
    }
    check!(PollEvents of PollEvent: IN PRI OUT ERR HUP NVAL RDNORM RDBAND WRNORM WRBAND RDHUP);
    check!(SigActionFlags of SigActionFlag:
        NOCLDSTOP NOCLDWAIT SIGINFO EXPOSE_TAGBITS RESTORER ONSTACK RESTART NODEFER RESETHAND);
    check!(SigStackFlags of SigStackFlag: ONSTACK DISABLE AUTODISARM);
}
const AUTODISARM: u32 = 1 << 31;
const STACKS: [(u32, Option<bool>); 10] = [
    (0, Some(false)),
    (1, Some(false)),
    (2, Some(true)),
    (3, None),
    (4, None),
    (1 << 30, None),
    (AUTODISARM, Some(false)),
    (AUTODISARM | 1, Some(false)),
    (AUTODISARM | 2, Some(true)),
    (AUTODISARM | 3, None),
];
#[test]
fn a_stack_is_wanted_or_not() {
    for (bits, disables) in STACKS {
        let flags: SigStackFlags = read(&bits);
        assert_eq!(flags.disables(), disables, "flags {bits:#x}");
    }
}

/// `a_thread_is_on_its_other_stack` asks real Linux the same. This one has its answers, so that a Mac asks them too.
#[test]
fn a_full_stack_isnt_in_use() {
    let stack = |flags| SigStack::new(Word::from(0x1_0000_u64), flags, Word::from(0x4000_u64));
    for (far, on_it) in [
        (-16_i64, false),
        (0, false),
        (16, true),
        (0x3ff0, true),
        (0x4000, true),
        (0x4010, false),
    ] {
        let sp = Word::from(0x1_0000_u64.wrapping_add_signed(far));
        let said = stack(SigStackFlags::NONE).is_under(sp);
        assert_eq!(said, on_it, "with sp {far} from its base");
        assert!(
            !stack(SigStackFlag::AUTODISARM.into()).is_under(sp),
            "it's given up while a handler runs, with sp {far} from its base"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::{Aarch64 as Host, aarch64 as host};
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::{X86_64 as Host, x86_64 as host};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// The error, or the answer.
    fn ask(call: u32, args: [u64; 3]) -> Result<u64, i32> {
        let [a, b, c] = args;
        // SAFETY: only numbers, or places that are there for as long as the call takes.
        match unsafe { libc::syscall(call.into(), a, b, c) } {
            -1 => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
            answer => Ok(answer as u64),
        }
    }

    #[test]
    fn linux_reads_and_writes_as_a_file_is_open() {
        for (raw, access, _) in ACCESS {
            // SAFETY: a new descriptor, which nobody else has.
            let null = unsafe {
                let fd = libc::open(c"/dev/null".as_ptr(), raw as i32);
                assert!(fd >= 0);
                OwnedFd::from_raw_fd(fd)
            };
            let fd = null.as_raw_fd() as u64;
            let how = ask(host::SYS_FCNTL, [fd, libc::F_GETFL as u64, 0]).unwrap();
            assert_eq!(open::<Host>(how).access(), access, "{how:#x}");
            let mut byte = 0u8;
            let at = (&raw mut byte).addr() as u64;
            let read = ask(host::SYS_READ, [fd, at, 1]) != Err(libc::EBADF);
            let write = ask(host::SYS_WRITE, [fd, at, 1]) != Err(libc::EBADF);
            assert_eq!(
                [read, write],
                [access.reads(), access.writes()],
                "{access:?}"
            );
        }
    }
    /// dup3(2) knows one flag, and pipe2(2) three. They say EINVAL to any other bit, and to an access.
    #[test]
    fn linux_refuses_what_isnt_a_flag_of_the_call() {
        let null = std::fs::File::open("/dev/null").expect("everybody's");
        let other = null.try_clone().unwrap();
        let [from, to] = [&null, &other].map(|file| file.as_raw_fd() as u64);
        for raw in (0..64).map(|bit| 1 << bit).chain([0, 3, 0x80001, 0x80800]) {
            let known = Dup3Flags::from_arg(raw).is_some();
            let want = if known { Ok(to) } else { Err(libc::EINVAL) };
            assert_eq!(ask(host::SYS_DUP3, [from, to, raw]), want, "{raw:#x}");
            // `O_EXCL` is for something that we don't have.
            if raw == libc::O_EXCL as u64 {
                continue;
            }
            // Nobody can write there, so there is no pipe to close afterwards.
            let known = PipeFlags::<Host>::from_arg(raw).is_some();
            let want = if known { libc::EFAULT } else { libc::EINVAL };
            assert_eq!(
                ask(host::SYS_PIPE2, [0, raw, 0]),
                Err(want),
                "pipe2, {raw:#x}"
            );
        }
    }
    /// In a thread of its own, because each has its own stack for signals.
    #[test]
    fn linux_knows_the_same_kinds_of_stack() {
        let all = || {
            let room = vec![0u64; 1 << 13];
            for (bits, disables) in STACKS {
                let [base, len] = [room.as_ptr().addr() as u64, 1 << 16].map(|n| read(&n));
                let new = SigStack::new(base, read(&bits), len);
                let took = ask(
                    host::SYS_SIGALTSTACK,
                    [(&raw const new).addr() as u64, 0, 0],
                );
                let want = disables.map(|_| 0).ok_or(libc::EINVAL);
                assert_eq!(took, want, "flags {bits:#x}");
            }
            let mut now = SigStack::new(Word::ZERO, SigStackFlags::NONE, Word::ZERO);
            let last = SigStack::new(Word::ZERO, SigStackFlag::DISABLE.into(), Word::ZERO);
            assert_eq!(
                ask(
                    host::SYS_SIGALTSTACK,
                    [(&raw const last).addr() as u64, 0, 0]
                ),
                Ok(0)
            );
            assert_eq!(
                ask(host::SYS_SIGALTSTACK, [0, (&raw mut now).addr() as u64, 0]),
                Ok(0)
            );
            assert!(now.flags.has(SigStackFlag::DISABLE));
        };
        std::thread::spawn(all).join().unwrap()
    }
}

const HIGH: u64 = 1 << 32;
type Range = (u64, u64, Option<(u32, u32)>);
/// `close_range`'s first and last, and what that means.
const RANGES: [Range; 7] = [
    (3, 3, Some((3, 3))),
    (3, 9, Some((3, 9))),
    (9, 8, None),
    (HIGH | 9, HIGH | 10, Some((9, 10))),
    (9, HIGH | 8, None),
    (2000, u64::MAX, Some((2000, 0x7fff_ffff))),
    (1 << 31, u64::MAX, Some((0x7fff_ffff, 0x7fff_ffff))),
];
#[test]
fn a_range_of_descriptors() {
    for (first, last, want) in RANGES {
        let got = FdRange::new(first, last).map(|got| (got.first.get(), got.last.get()));
        assert_eq!(got, want, "{first} to {last}");
    }
}
/// What it takes: whether that is only for the thread itself, and only once it runs another program.
const CLOSE_RANGE: [(u64, Option<(bool, bool)>); 8] = [
    (0, Some((false, false))),
    (1, None),
    (2, Some((true, false))),
    (4, Some((false, true))),
    (6, Some((true, true))),
    (8, None),
    (HIGH, Some((false, false))),
    (1 << 31, None),
];
#[test]
fn how_a_range_is_closed() {
    for (raw, want) in CLOSE_RANGE {
        let got = CloseRangeFlags::from_arg(raw);
        let got = got.map(|flags| (flags.only_for_itself, flags.only_on_exec));
        assert_eq!(got, want, "flags {raw:#x}");
    }
}
#[test]
fn what_fcntl_is_asked() {
    for (raw, want) in [
        (0, Some(FileCommand::Dup(CloseOnExec(false)))),
        (1, Some(FileCommand::CloseOnExec)),
        (2, Some(FileCommand::SetCloseOnExec)),
        (HIGH | 3, Some(FileCommand::Flags)),
        (4, Some(FileCommand::SetFlags)),
        (5, Some(FileCommand::Lock)),
        (7, Some(FileCommand::Lock)),
        (8, Some(FileCommand::Another)),
        // Only 32-bit programs have these.
        (12, None),
        (14, None),
        (38, Some(FileCommand::Lock)),
        (999, None),
        (1030, Some(FileCommand::Dup(CloseOnExec(true)))),
        (1031, Some(FileCommand::SetPipeSize)),
        (1032, Some(FileCommand::PipeSize)),
        (u64::MAX, None),
    ] {
        assert_eq!(FileCommand::from_arg(raw), want, "command {raw}");
    }
}
/// What a pipe makes of a size. Above the most, only the privileged hear a size, so nobody asks for one there.
///
/// All pipes of a user share a limit, and near it Linux refuses to make one bigger: pipe(7). So the answer would depend on what else
/// the user does. This asks Linux only for sizes that are wrong, and for one page, which makes no pipe bigger. What Linux makes of
/// larger ones is in the records of the ladder's `pages`.
#[test]
fn how_much_a_pipe_can_hold() {
    let page = Some(1);
    for (raw, pages) in [
        (0, page),
        (1, page),
        (4096, page),
        (4097, Some(2)),
        (8193, Some(4)),
        (1 << 20, Some(256)),
        (HIGH, page),
        (HIGH | 8192, Some(2)),
        (1 << 63, page),
        ((1 << 31) + 1, None),
        (HIGH - 1, None),
        (u64::MAX, None),
    ] {
        let size = PipeSize::from_arg(raw);
        assert_eq!(size.map(PipeSize::pages), pages, "{raw:#x}");
        #[cfg(target_os = "linux")]
        if pages.is_none() || pages == page {
            use std::{io, os::fd::AsRawFd};
            let (_reading, writing) = io::pipe().expect("a pipe");
            let command = libc::F_SETPIPE_SZ;
            // SAFETY: it's our own pipe, and no address is among the arguments.
            let says = unsafe { libc::syscall(libc::SYS_fcntl, writing.as_raw_fd(), command, raw) };
            let says = if says < 0 {
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINVAL)
                );
                None
            } else {
                Some(says as usize / 4096)
            };
            assert_eq!(says, pages, "Linux makes of {raw:#x}");
        }
    }
    assert_eq!(
        PipeSize::from_arg(1 << 31).map(PipeSize::pages),
        Some(1 << 19)
    );
    assert_eq!(PipeSize::from_arg(1 << 20), Some(PipeSize::MOST));
}
/// Nothing that Linux answers is a command that we call unknown. The other way round there may be more than one reason for
/// EINVAL. And its ranges are ours.
#[test]
#[cfg(target_os = "linux")]
fn linux_knows_no_other_commands() {
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64 as host;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64 as host;
    use std::{fs::File, io::Error, os::fd::AsRawFd};

    let null = File::open("/dev/null").unwrap();
    let fd = null.as_raw_fd() as u64;
    let mut known = 0;
    // Those that change something are ours by name.
    for command in (5..2048u64).filter(|n| *n != 1030) {
        // SAFETY: a null pointer is no place for Linux to write to.
        let answer = unsafe { libc::syscall(host::SYS_FCNTL.into(), fd, command, 0u64) };
        let unknown = answer == -1 && Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
        if !unknown {
            known += 1;
            let ours = FileCommand::from_arg(command);
            let known = matches!(
                ours,
                Some(
                    FileCommand::Another
                        | FileCommand::Lock
                        | FileCommand::PipeSize
                        | FileCommand::SetPipeSize
                )
            );
            assert!(known, "command {command}: {ours:?}");
        }
    }
    assert!(known > 10, "it knows only {known}");

    // Nobody here has a descriptor as high as 2000, so nothing is closed.
    for (first, last, want) in RANGES.map(|(first, last, want)| (first + 2000, last, want)) {
        let last = if want.is_some() {
            last.max(first)
        } else {
            1999
        };
        for (flags, good) in CLOSE_RANGE {
            // SAFETY: as above.
            let answer = unsafe { libc::syscall(host::SYS_CLOSE_RANGE.into(), first, last, flags) };
            let taken = FdRange::new(first, last).is_some() && good.is_some();
            assert_eq!(answer == 0, taken, "{first} to {last}, flags {flags:#x}");
        }
    }
}
