//! Whom a number means, which signals are in a set, what a thread can be called, and what a program may say about itself.
use carrick_linux_abi::*;
use carrick_wire::{Cursor, bytes_of};

fn pid(number: u32) -> Pid {
    Pid::new(number).expect("a process")
}
const LOWEST: u64 = i32::MIN as u32 as u64;

/// What kill(2) and wait(2) say. In registers there are 64 bits, and Linux looks at the low half.
#[test]
fn whom_a_number_means() {
    let group = |maker| Whom::Group(Group::made_by(pid(maker)));
    for (number, whom) in [
        (1i64, Some(Whom::One(Pid::FIRST))),
        (1234, Some(Whom::One(pid(1234)))),
        (0x7fff_ffff, Some(Whom::One(pid(0x7fff_ffff)))),
        (0, Some(Whom::OwnGroup)),
        (-1, Some(Whom::Everybody)),
        (-2, Some(group(2))),
        (-0x7fff_ffff, Some(group(0x7fff_ffff))),
        (i32::MIN.into(), None),
        // What is above says nothing.
        (1 << 32, Some(Whom::OwnGroup)),
        (1 << 32 | 5, Some(Whom::One(pid(5)))),
        (0xffff_ffff, Some(Whom::Everybody)),
        (0x8000_0000, None),
    ] {
        assert_eq!(Whom::from_arg(number as u64), whom, "{number} is {whom:?}");
    }
    assert_eq!(Group::made_by(pid(7)).maker().get(), 7);
}
/// The room for getgroups(2) is an `int`. Without any the program only asks how many there are.
#[test]
fn how_much_room_there_is_for_groups() {
    let count = GroupCount::of(&[Gid::from_arg(0).expect("root's")]).expect("one");
    for (raw, room) in [
        (0i64, Some((true, false))),
        (1, Some((false, true))),
        (2, Some((false, true))),
        (i32::MAX.into(), Some((false, true))),
        // What is above says nothing.
        (1 << 32, Some((true, false))),
        (1 << 32 | 1, Some((false, true))),
        (-1, None),
        (i32::MIN.into(), None),
    ] {
        let read = RoomForGroups::from_arg(raw as u64);
        let read = read.map(|room| (room.only_asks(), room.is_enough_for(count)));
        assert_eq!(read, room, "room for {raw} groups");
    }
}
const VM: u64 = 0x100;
const FS: u64 = 0x200;
const FILES: u64 = 0x400;
const SIGHAND: u64 = 0x800;
const PIDFD: u64 = 0x1000;
const VFORK: u64 = 0x4000;
const PARENT: u64 = 0x8000;
const THREAD: u64 = 0x1_0000;
const NEWNS: u64 = 0x2_0000;
const SETTLS: u64 = 0x8_0000;
const PARENT_SETTID: u64 = 0x10_0000;
const CHILD_CLEARTID: u64 = 0x20_0000;
const DETACHED: u64 = 0x40_0000;
const CHILD_SETTID: u64 = 0x100_0000;
/// `CLONE_PTRACE`, `CLONE_SYSVSEM`, `CLONE_DETACHED`, `CLONE_UNTRACED` and `CLONE_IO`.
const NOTHING: [u64; 5] = [0x2000, 0x4_0000, DETACHED, 0x80_0000, 0x8000_0000];
const SIGCHLD: u64 = 17;

/// What `raw` makes. Whom it tells is the same for all of them.
fn makes(raw: u64) -> Result<Makes, NotAsked> {
    let asked = CloneFlags::from_any_arg(raw).asked()?;
    let has = |flag| raw & flag != 0;
    let says = [
        asked.tells_the_parent,
        asked.tells_the_child,
        asked.clears_the_number,
        asked.sets_the_thread_pointer,
    ];
    let wants = [PARENT_SETTID, CHILD_SETTID, CHILD_CLEARTID, SETTLS].map(has);
    assert_eq!(says, wants, "what else {raw:#x} asks for");
    Ok(asked.makes)
}
#[test]
fn what_a_fork_asks_of_clone() {
    for (raw, sends) in [
        (SIGCHLD, Some(17)),
        // What is above says nothing.
        (1 << 32 | SIGCHLD, Some(17)),
        (1 << 63 | SIGCHLD, Some(17)),
        (0, None),
        (1 << 32, None),
        (SIGCHLD - 1, Some(16)),
        (64, Some(64)),
        // Real Linux makes these children too, and they send nothing.
        (65, None),
        (255, None),
        // glibc's `fork`, and the same without a signal.
        (CHILD_SETTID | CHILD_CLEARTID | SIGCHLD, Some(17)),
        (CHILD_SETTID | CHILD_CLEARTID, None),
        (PARENT_SETTID, None),
        (SETTLS, None),
    ] {
        for (shares, [shares_memory, shares_its_folder, shares_its_files, waits]) in [
            (0, [false, false, false, false]),
            (VM, [true, false, false, false]),
            (FS, [false, true, false, false]),
            (FILES, [false, false, true, false]),
            (VM | FILES, [true, false, true, false]),
            (VM | FS, [true, true, false, false]),
            (VFORK, [false, false, false, true]),
            (FILES | VFORK, [false, false, true, true]),
            (FS | VFORK, [false, true, false, true]),
            // vfork(2) says that it's this.
            (VM | VFORK, [true, false, false, true]),
        ] {
            let process = Makes::Process {
                shares_memory,
                shares_its_folder,
                shares_its_files,
                waits,
                at_its_end: sends.and_then(Signal::new),
            };
            let raw = raw | shares;
            assert_eq!(makes(raw), Ok(process), "{raw:#x}");
            // The number and the descriptor would have one place.
            if raw & PARENT_SETTID == 0 {
                assert_eq!(makes(raw | PIDFD), Ok(process), "{raw:#x}")
            }
            for nothing in NOTHING {
                let raw = raw | nothing;
                assert_eq!(makes(raw), Ok(process), "{raw:#x}")
            }
        }
    }
}
/// No mistake: checks the table of thread clone flag combinations in CloneFlags::makes; invalid combinations are covered by NoTwoFlagsAreRefused.
#[test]
fn what_a_thread_asks_of_clone() {
    const ALL: u64 = VM | FS | FILES | SIGHAND | THREAD;
    /// What glibc's `pthread_create` asks for, and musl's. The sources of musl have it, and glibc 2.41 has been watched.
    const GLIBC: u64 = 0x3d_0f00;
    const MUSL: u64 = 0x7d_0f00;
    // Whatever signal it names, it's a thread.
    for raw in [ALL, ALL | SIGCHLD, ALL | CHILD_SETTID, GLIBC, MUSL] {
        assert_eq!(makes(raw), Ok(Makes::Thread), "{raw:#x}")
    }
    // Its maker gets a descriptor of it, and it's the same thread.
    for raw in [ALL, ALL | PIDFD] {
        let asked = CloneFlags::from_any_arg(raw).asked().expect("a thread");
        let gives = (asked.makes, asked.gives_a_descriptor);
        assert_eq!(gives, (Makes::Thread, raw & PIDFD != 0), "{raw:#x}")
    }
    // Linux makes something of these.
    for raw in [
        ALL & !FS,
        ALL & !FILES,
        ALL | VFORK,
        ALL | PARENT,
        FILES | VM | SIGHAND,
        VM | SIGHAND,
        PARENT | SIGCHLD,
        NEWNS,
    ] {
        assert_eq!(makes(raw), Err(NotAsked::Unwritten), "{raw:#x}")
    }
}
/// The record `clone` has all of these, as EINVAL.
#[test]
fn flags_that_dont_go_together() {
    for raw in [
        SIGHAND,
        THREAD,
        THREAD | VM,
        THREAD | SIGHAND,
        PIDFD | DETACHED,
        PIDFD | PARENT_SETTID,
        // It's a mistake first, whatever else nobody has written.
        THREAD | PARENT,
    ] {
        assert_eq!(makes(raw), Err(NotAsked::Refused), "{raw:#x}")
    }
}
/// What a [`CloneRecord`] of `len` bytes comes to: what it makes, whether its handlers go, and where its stack begins.
fn by_record(words: [u64; 11], len: u64) -> Result<(Makes, bool, Option<u64>), Said> {
    let record: CloneRecord = Cursor::new(bytes_of(&words)).take().expect("88 bytes");
    let len = CloneRecordLen::new(len.into()).map_err(Said::Errno)?;
    let chosen = record.chosen_tids(len).map_err(Said::Errno)?;
    let (asked, stack) = record.asked(chosen).map_err(Said::NotAsked)?;
    Ok((asked.makes, asked.loses_its_handlers, stack.top()))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Errno(Errno),
    NotAsked(NotAsked),
}
/// The records `clone3` and `clone3-order` have what is refused here, and the program makes what isn't.
#[test]
fn what_a_record_asks_for() {
    const CLEAR_SIGHAND: u64 = 1 << 32;
    const INTO_CGROUP: u64 = 1 << 33;
    const EINVAL: Said = Said::Errno(Errno::EINVAL);
    const REFUSED: Said = Said::NotAsked(NotAsked::Refused);
    const UNWRITTEN: Said = Said::NotAsked(NotAsked::Unwritten);
    const STACK: u64 = 0x7000_0000;
    // The places of the fields.
    const FLAGS: usize = 0;
    const DESCRIPTOR: usize = 1;
    const ITS_NUMBER: usize = 3;
    const ENDS: usize = 4;
    const AT: usize = 5;
    const SIZE: usize = 6;
    const LIST: usize = 8;
    const COUNT: usize = 9;
    const CGROUP: usize = 10;
    let of = |sets: &[(usize, u64)]| {
        let mut words = [0; 11];
        words[ENDS] = SIGCHLD;
        for &(field, to) in sets {
            words[field] = to
        }
        words
    };
    let child = |shares_memory, waits, at_its_end| Makes::Process {
        shares_memory,
        shares_its_folder: false,
        shares_its_files: false,
        waits,
        at_its_end: Signal::new(at_its_end),
    };
    let copy = child(false, false, 17);
    let thread = VM | FS | FILES | SIGHAND | THREAD;
    let spawn = CLEAR_SIGHAND | VM | VFORK;
    for (sets, want) in [
        (&[][..], Ok((copy, false, None))),
        (&[(ENDS, 0)], Ok((child(false, false, 0), false, None))),
        (&[(ENDS, 64)], Ok((child(false, false, 64), false, None))),
        (&[(ENDS, 65)], Err(EINVAL)),
        (&[(ENDS, 1 << 32 | 17)], Err(EINVAL)),
        (
            &[(FLAGS, thread), (ENDS, 0)],
            Ok((Makes::Thread, false, None)),
        ),
        (&[(FLAGS, thread)], Err(REFUSED)),
        (&[(FLAGS, PARENT)], Err(REFUSED)),
        (&[(FLAGS, PARENT), (ENDS, 0)], Err(UNWRITTEN)),
        // What glibc's `posix_spawn` asks for.
        (
            &[(FLAGS, spawn), (AT, STACK), (SIZE, 0x9000)],
            Ok((child(true, true, 17), true, Some(STACK + 0x9000))),
        ),
        (&[(FLAGS, CLEAR_SIGHAND | VM | SIGHAND)], Err(REFUSED)),
        // Here the lowest byte is no signal, and its highest bit is a flag.
        (&[(FLAGS, 1)], Err(REFUSED)),
        (&[(FLAGS, 0x80)], Err(UNWRITTEN)),
        (&[(FLAGS, 0x80 | SIGCHLD)], Err(REFUSED)),
        (&[(FLAGS, DETACHED)], Err(REFUSED)),
        (&[(FLAGS, 1 << 34)], Err(REFUSED)),
        (&[(FLAGS, NEWNS)], Err(UNWRITTEN)),
        (&[(FLAGS, NEWNS | FS)], Err(REFUSED)),
        (&[(FLAGS, SIGHAND)], Err(REFUSED)),
        // Both go somewhere else, or it's a mistake, also if nobody has said where.
        (&[(FLAGS, PIDFD | PARENT_SETTID)], Err(REFUSED)),
        (
            &[
                (FLAGS, PIDFD | PARENT_SETTID),
                (DESCRIPTOR, 8),
                (ITS_NUMBER, 8),
            ],
            Err(REFUSED),
        ),
        (
            &[(FLAGS, PIDFD | PARENT_SETTID), (DESCRIPTOR, 8)],
            Ok((copy, false, None)),
        ),
        // A stack has both, and all of it is where a program can have something.
        (&[(AT, STACK)], Err(REFUSED)),
        (&[(SIZE, 1)], Err(REFUSED)),
        (&[(AT, STACK), (SIZE, u64::MAX)], Err(REFUSED)),
        (&[(AT, LOWEST << 32), (SIZE, 1)], Err(REFUSED)),
        // It's a mistake first, whatever else nobody has written.
        (&[(FLAGS, NEWNS), (AT, STACK)], Err(REFUSED)),
        (&[(LIST, 8), (COUNT, 1), (AT, STACK)], Err(REFUSED)),
        (&[(LIST, 8), (COUNT, 32)], Err(UNWRITTEN)),
        (&[(LIST, 8), (COUNT, 33)], Err(EINVAL)),
        (&[(LIST, 8), (COUNT, 1 << 32 | 1)], Err(EINVAL)),
        (&[(LIST, 8)], Err(EINVAL)),
        (&[(COUNT, 1)], Err(EINVAL)),
        (
            &[(FLAGS, INTO_CGROUP), (CGROUP, 5)],
            Err(Said::NotAsked(NotAsked::NoSuchCgroup)),
        ),
        (&[(FLAGS, INTO_CGROUP), (CGROUP, 1 << 31)], Err(EINVAL)),
        (&[(FLAGS, INTO_CGROUP | SIGHAND)], Err(REFUSED)),
        // Without the flag nobody looks.
        (&[(CGROUP, 1 << 31)], Ok((copy, false, None))),
    ] {
        assert_eq!(by_record(of(sets), 88), want, "{sets:x?}")
    }
    let cgroup = of(&[(FLAGS, INTO_CGROUP)]);
    assert_eq!(by_record(cgroup, 80), Err(EINVAL), "no room for a cgroup");
    for (len, want) in [
        (0, Err(EINVAL)),
        (63, Err(EINVAL)),
        (64, Ok((copy, false, None))),
        (4096, Ok((copy, false, None))),
        (4097, Err(Said::Errno(Errno::E2BIG))),
        (u64::MAX, Err(Said::Errno(Errno::E2BIG))),
    ] {
        assert_eq!(by_record(of(&[]), len), want, "{len} bytes")
    }
}
#[test]
fn a_process_or_a_thread_has_a_positive_number() {
    for (number, there, or_me) in [
        (0, None, Some(None)),
        (1, Some(1), Some(Some(1))),
        (0x7fff_ffff, Some(0x7fff_ffff), Some(Some(0x7fff_ffff))),
        (LOWEST, None, None),
        (u64::MAX, None, None),
        (1 << 32, None, Some(None)),
        (1 << 32 | 3, Some(3), Some(Some(3))),
    ] {
        assert_eq!(Tid::from_arg(number).map(Tid::get), there, "{number:#x}");
        let got = Option::<Tid>::from_arg(number);
        assert_eq!(got.map(|who| who.map(Tid::get)), or_me, "{number:#x}");
        let low = number as u32;
        assert_eq!(Pid::new(low).map(Pid::get), there, "{number:#x}");
        assert_eq!(Tid::new(low).map(Tid::get), there, "{number:#x}");
        let first = Pid::new(low).map(|process| Tid::first_of(process).get());
        assert_eq!(first, there, "{number:#x}");
    }
}
#[test]
fn a_signal_is_1_to_64() {
    for (number, there, or_none) in [
        (0, None, Some(None)),
        (1, Some(1), Some(Some(1))),
        (64, Some(64), Some(Some(64))),
        (65, None, None),
        (u64::MAX, None, None),
        (1 << 32, None, Some(None)),
        (1 << 32 | 9, Some(9), Some(Some(9))),
        (0x8000_0000, None, None),
    ] {
        assert_eq!(
            Signal::from_arg(number).map(Signal::get),
            there,
            "{number:#x}"
        );
        let got = Option::<Signal>::from_arg(number);
        assert_eq!(got.map(|one| one.map(Signal::get)), or_none, "{number:#x}");
    }
}

/// `poll` gets them so. Linux leaves a negative one out: `tests/records.rs` asks it.
#[test]
fn a_descriptor_in_memory_may_be_none() {
    for (number, there) in [
        (0u32, Some(0)),
        (0x7fff_ffff, Some(0x7fff_ffff)),
        (0x8000_0000, None),
        (u32::MAX, None),
    ] {
        let word: FdWord = Cursor::new(bytes_of(&number)).take().unwrap();
        assert_eq!(word.fd().map(Fd::get), there, "{number:#x}");
        if let Some(fd) = word.fd() {
            assert_eq!(FdWord::from(fd), word);
        }
    }
}

/// Signal 1 is bit 0, and 64 is bit 63. Linux is asked below.
#[test]
fn a_set_has_a_bit_for_each_signal() {
    let all = (1..=64).map(|n| Signal::new(n).unwrap());
    let mut so_far = SignalSet::EMPTY;
    for (signal, bit) in all.clone().zip(0..) {
        let one = SignalSet::from(signal);
        let (n, want) = (signal.get(), 1u64 << bit);
        assert_eq!(bytes_of(&one), bytes_of(&want), "signal {n} is bit {bit}");
        assert!(one.has(signal) && !so_far.has(signal), "signal {n}");
        so_far = so_far.with(one);
        assert!(all.clone().take(bit + 1).all(|before| so_far.has(before)));
        assert!(!so_far.without(one).has(signal));
    }
    assert_eq!(bytes_of(&so_far), [0xff; 8]);
}

const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
const WNOTHREAD: u64 = 1 << 29;
const WALL: u64 = 1 << 30;
const WCLONE: u64 = 1 << 31;
fn of_wait4(flags: u64) -> Option<WaitOptions> {
    WaitOptions::from_arg(flags)
}
fn of_waitid(flags: u64) -> Option<WaitOptions> {
    WaitidOptions::from_arg(flags).map(|WaitidOptions(how)| how)
}
/// wait(2). Linux is asked below which of them it takes.
#[test]
fn how_a_wait_goes() {
    let says = |how: WaitOptions| (how.at_once(), how.only_looks(), how.for_ends(), how.sees());
    // What `wait4` makes of it, and what `waitid` does.
    let plain = (false, false, true, Sees::Ordinary);
    let at_once = (true, false, true, Sees::Ordinary);
    for (flags, wait4, waitid) in [
        (0, Some(plain), None),
        (WNOHANG, Some(at_once), None),
        (WEXITED, None, Some(plain)),
        (WEXITED | WNOHANG, None, Some(at_once)),
        (
            WEXITED | WNOWAIT,
            None,
            Some((false, true, true, Sees::Ordinary)),
        ),
        (WNOWAIT, None, None),
        (
            WSTOPPED,
            Some(plain),
            Some((false, false, false, Sees::Ordinary)),
        ),
        (
            WCONTINUED | WNOHANG,
            Some(at_once),
            Some((true, false, false, Sees::Ordinary)),
        ),
        (WNOTHREAD, Some(plain), None),
        (
            WCLONE | WSTOPPED,
            Some((false, false, true, Sees::Clones)),
            Some((false, false, false, Sees::Clones)),
        ),
        (
            WALL | WSTOPPED,
            Some((false, false, true, Sees::All)),
            Some((false, false, false, Sees::All)),
        ),
        (WALL | WCLONE, Some((false, false, true, Sees::All)), None),
        (16, None, None),
    ] {
        for flags in [flags, 1 << 32 | flags] {
            assert_eq!(of_wait4(flags).map(says), wait4, "{flags:#x} for wait4");
            assert_eq!(of_waitid(flags).map(says), waitid, "{flags:#x} for waitid");
        }
    }
}

/// As `waitid` gets them.
fn waits_for(kind: u64, id: u64) -> Option<WaitsFor> {
    WaitKind::from_arg(kind).and_then(|kind| WaitsFor::new(kind, id.into()))
}
/// waitid(2). Its rules for a number aren't those of `wait4`. Linux is asked below.
#[test]
fn whom_waitid_means() {
    let one = |number| Some(WaitsFor::Children(Whom::One(pid(number))));
    let group = |maker| Some(WaitsFor::Children(Whom::Group(Group::made_by(pid(maker)))));
    let all = Some(WaitsFor::Children(Whom::Everybody));
    let own = Some(WaitsFor::Children(Whom::OwnGroup));
    let fd = |number| Fd::new(number).map(WaitsFor::Pidfd);
    for (id, wants) in [
        (0, [all, None, own, fd(0)]),
        (5, [all, one(5), group(5), fd(5)]),
        (1 << 32, [all, None, own, fd(0)]),
        (1 << 32 | 5, [all, one(5), group(5), fd(5)]),
        (u64::MAX, [all, None, None, None]),
        (LOWEST, [all, None, None, None]),
    ] {
        for (kind, want) in (0u64..).zip(wants) {
            for high in [0, 1 << 32] {
                let got = waits_for(kind | high, id);
                assert_eq!(got, want, "{kind} and {id:#x}");
            }
        }
        for kind in [4, u64::MAX, 1 << 31] {
            assert_eq!(waits_for(kind, id), None);
        }
    }
}

/// setpgid(2). Linux is asked below.
#[test]
fn whom_setpgid_means() {
    let to = |who: u32, group: u32| {
        Ok(ToGroup {
            who: Tid::new(who),
            group: Pid::new(group).map(Group::made_by),
        })
    };
    for (who, group, want) in [
        (0i64, 0i64, to(0, 0)),
        (5, 0, to(5, 0)),
        (0, 7, to(0, 7)),
        (5, 7, to(5, 7)),
        (5, -1, Err(Errno::EINVAL)),
        (0, i32::MIN.into(), Err(Errno::EINVAL)),
        (-1, 0, Err(Errno::EINVAL)),
        (-1, -1, Err(Errno::EINVAL)),
        (-1, 7, Err(Errno::ESRCH)),
        // What is above says nothing.
        (1 << 32 | 5, 1 << 32, to(5, 0)),
    ] {
        let got = ToGroup::new((who as u64).into(), (group as u64).into());
        assert_eq!(got, want, "{who} to {group}");
    }
}

/// PR_SET_NAME(2const). `a_name_is_cut_as_on_linux` asks Linux about more of them.
#[test]
fn a_name_has_15_letters_at_most() {
    for (text, name) in [
        (&b"fifteen letters\0"[..], b"fifteen letters\0"),
        (b"sixteen letters!\0", b"sixteen letters\0"),
        (b"x\0..............", b"x\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
    ] {
        let shown = text.escape_ascii();
        assert_eq!(bytes_of(&ThreadName::new(text)), name, "{shown}");
    }
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64 as host;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64 as host;

    /// The error, or 0.
    fn ask(call: u32, args: [u64; 4]) -> i32 {
        let [a, b, c, d] = args;
        // SAFETY: only numbers, or places that are there for as long as the call takes.
        match unsafe { libc::syscall(call.into(), a, b, c, d) } {
            -1 => std::io::Error::last_os_error().raw_os_error().unwrap(),
            _ => 0,
        }
    }
    /// Every signal number that means nothing to us means nothing to Linux, and so on.
    #[test]
    fn linux_reads_the_same_numbers() {
        // SAFETY: neither can fail.
        let (me, group) = unsafe { (libc::getpid(), libc::getpgrp()) };
        let me = me as u64;
        for signal in [0, 65, u64::MAX, 1 << 32, 1 << 32 | 65, 0x8000_0000] {
            let good = Option::<Signal>::from_arg(signal).is_some();
            let want = if good { 0 } else { libc::EINVAL };
            for (call, who) in [(host::SYS_KILL, me), (host::SYS_KILL, 1 << 32 | me)] {
                assert_eq!(ask(call, [who, signal, 0, 0]), want, "signal {signal:#x}");
            }
            // It looks at the thread first, and this one is the first of its process.
            assert_eq!(ask(host::SYS_TKILL, [me, signal, 0, 0]), want);
        }
        for signal in [0, 1, 9, 64, 65, u64::MAX, 1 << 32 | 10] {
            let good = Signal::from_arg(signal).is_some();
            let want = if good { 0 } else { libc::EINVAL };
            let look = ask(host::SYS_RT_SIGACTION, [signal, 0, 0, 8]);
            assert_eq!(look, want, "signal {signal:#x}");
        }
        // Nobody is there in any of these, so each says how it read the number.
        let nobody = 0x7fff_ffff;
        for (who, kill, wait) in [
            (nobody, libc::ESRCH, libc::ECHILD),
            (-(nobody as i64) as u64, libc::ESRCH, libc::ECHILD),
            (LOWEST, libc::ESRCH, libc::ESRCH),
            (-(group as i64) as u64, 0, libc::ECHILD),
            (0, 0, libc::ECHILD),
        ] {
            assert_eq!(ask(host::SYS_KILL, [who, 0, 0, 0]), kill, "{who:#x}");
            let wnohang = libc::WNOHANG as u64;
            assert_eq!(ask(host::SYS_WAIT4, [who, 0, wnohang, 0]), wait, "{who:#x}");
            let means = Whom::from_arg(who);
            assert_eq!(
                means.is_none(),
                wait == libc::ESRCH,
                "{who:#x} is {means:?}"
            );
        }
        for who in [0, u64::MAX, LOWEST] {
            assert!(Tid::from_arg(who).is_none());
            assert_eq!(ask(host::SYS_TKILL, [who, 0, 0, 0]), libc::EINVAL);
        }
        let files = libc::RLIMIT_NOFILE as u64;
        for (who, want) in [
            (0, 0),
            (me, 0),
            (nobody, libc::ESRCH),
            (u64::MAX, libc::ESRCH),
        ] {
            assert_eq!(ask(host::SYS_PRLIMIT64, [who, files, 0, 0]), want);
            let (mut head, mut len) = (0u64, 0u64);
            let [head, len] = [&mut head, &mut len].map(|to| (&raw mut *to).addr() as u64);
            let list = ask(host::SYS_GET_ROBUST_LIST, [who, head, len, 0]);
            assert_eq!(list, want, "{who:#x}");
        }
    }
    /// Nobody has such a high number, so whatever means something is ESRCH. What isn't is EINVAL, and that comes first.
    #[test]
    fn linux_reads_setpgid_as_we_do() {
        let nobody = 0x3fff_ffff;
        for who in [nobody, u64::MAX, LOWEST, 1 << 32 | nobody] {
            for group in [0, 1, u64::MAX, LOWEST, 1 << 32, 1 << 32 | 1] {
                let want = match ToGroup::new(who.into(), group.into()) {
                    Err(why) if why == Errno::EINVAL => libc::EINVAL,
                    _ => libc::ESRCH,
                };
                let says = ask(host::SYS_SETPGID, [who, group, 0, 0]);
                assert_eq!(says, want, "{who:#x} to {group:#x}");
            }
        }
        for call in [host::SYS_GETPGID, host::SYS_GETSID] {
            for (who, want) in [
                (0, 0),
                (1 << 32, 0),
                (nobody, libc::ESRCH),
                (u64::MAX, libc::ESRCH),
            ] {
                assert_eq!(ask(call, [who, 0, 0, 0]), want, "{who:#x}");
            }
        }
    }
    /// This process has no children. So whatever means something is ECHILD, or EBADF for a descriptor.
    #[test]
    fn linux_waits_for_whom_we_think() {
        for kind in [0, 1, 2, 3, 4, u64::MAX, 1 << 32, 1 << 32 | 1] {
            for id in [0, 5, 1 << 32, 1 << 32 | 5, u64::MAX, LOWEST, 0x7fff_ffff] {
                let want = match waits_for(kind, id) {
                    Some(WaitsFor::Children(_)) => libc::ECHILD,
                    Some(WaitsFor::Pidfd(_)) => libc::EBADF,
                    None => libc::EINVAL,
                };
                let options = (libc::WEXITED | libc::WNOHANG) as u64;
                // SAFETY: only numbers.
                let says =
                    unsafe { libc::syscall(host::SYS_WAITID.into(), kind, id, 0, options, 0) };
                let why = std::io::Error::last_os_error().raw_os_error();
                assert_eq!((says, why), (-1, Some(want)), "{kind:#x} and {id:#x}");
            }
        }
    }
    /// Each flag alone, and each two together. This process has no children, so whatever is allowed is ECHILD.
    #[test]
    fn linux_takes_the_same_options() {
        for one in 0..32 {
            for other in 0..32 {
                let flags = 1 << one | 1 << other;
                let wants = |good: Option<WaitOptions>| match good {
                    Some(_) => libc::ECHILD,
                    None => libc::EINVAL,
                };
                let all = u64::MAX;
                let says = ask(host::SYS_WAIT4, [all, 0, flags, 0]);
                assert_eq!(says, wants(of_wait4(flags)), "{flags:#x} for wait4");
                let says = ask(host::SYS_WAITID, [0, 0, 0, flags]);
                assert_eq!(says, wants(of_waitid(flags)), "{flags:#x} for waitid");
            }
        }
    }
    /// Nobody there comes before a signal that is none.
    #[test]
    fn linux_looks_for_the_target_first() {
        let nobody = 0x7fff_ffff;
        for call in [host::SYS_KILL, host::SYS_TKILL] {
            assert_eq!(ask(call, [nobody, 999, 0, 0]), libc::ESRCH);
        }
    }
    /// So it has a type of its own. A mix-up would show only once a process has a second thread.
    #[test]
    fn a_threads_number_is_no_process() {
        let me = std::process::id();
        let other = std::thread::spawn(move || {
            // SAFETY: it only answers.
            let raw = unsafe { libc::syscall(host::SYS_GETTID.into()) } as u64;
            let thread = Tid::from_arg(raw).expect("a thread");
            assert_ne!(thread, Tid::first_of(pid(me)));
            // These find it.
            assert_eq!(ask(host::SYS_TKILL, [raw, 0, 0, 0]), 0);
            let files = libc::RLIMIT_NOFILE as u64;
            assert_eq!(ask(host::SYS_PRLIMIT64, [raw, files, 0, 0]), 0);
            let (mut head, mut len) = (0u64, 0u64);
            let [head, len] = [&mut head, &mut len].map(|to| (&raw mut *to).addr() as u64);
            assert_eq!(ask(host::SYS_GET_ROBUST_LIST, [raw, head, len, 0]), 0);
            // It finds the thread's process.
            assert_eq!(ask(host::SYS_KILL, [raw, 0, 0, 0]), 0);
            // And this one finds nobody.
            let wnohang = libc::WNOHANG as u64;
            assert_eq!(ask(host::SYS_WAIT4, [raw, 0, wnohang, 0]), libc::ECHILD);
        });
        other.join().unwrap();
        // The first thread of a process has its number.
        assert_eq!(ask(host::SYS_TKILL, [me.into(), 0, 0, 0]), 0);
    }
    /// The C library says which signals a thread holds back, after Linux has taken our set.
    #[test]
    fn a_thread_holds_back_what_is_in_our_set() {
        std::thread::spawn(|| {
            for n in (1..=64).filter(|n| ![9, 19, 32, 33].contains(n)) {
                let one = SignalSet::from(Signal::new(n).unwrap());
                let set = (&raw const one).addr() as u64;
                let how = libc::SIG_SETMASK as u64;
                assert_eq!(ask(host::SYS_RT_SIGPROCMASK, [how, set, 0, 8]), 0);
                // SAFETY: Linux fills it in.
                let held = unsafe {
                    let mut now: libc::sigset_t = std::mem::zeroed();
                    libc::pthread_sigmask(0, std::ptr::null(), &mut now);
                    (1..=64)
                        .filter(|n| libc::sigismember(&now, *n) == 1)
                        .collect::<Vec<_>>()
                };
                assert_eq!(held, [n as i32]);
            }
        })
        .join()
        .unwrap()
    }
}
/// PR_SET_NO_NEW_PRIVS(2const): only 1, and only with zeros behind it. Of all of them every bit counts.
#[test]
fn a_process_can_only_say_no_to_new_rights() {
    for (raw, no, zero) in [
        (0, false, true),
        (1, true, false),
        (2, false, false),
        (1 << 32, false, false),
        (1 << 32 | 1, false, false),
        (u64::MAX, false, false),
    ] {
        let ours = MoreRights::from_arg(raw);
        assert_eq!(ours, no.then_some(MoreRights::Never), "{raw:#x}");
        assert_eq!(Zero::from_arg(raw).is_some(), zero, "{raw:#x} behind it");
    }
}
/// setuid(2) and setgid(2): -1 is nobody, in the low half. Whether one may become anybody else is another question.
#[test]
fn minus_1_is_nobody() {
    let high = 1 << 32;
    let last: u64 = u32::MAX.into();
    for (raw, nobody) in [
        (0, false),
        (1, false),
        (high, false),
        (last - 1, false),
        (last, true),
        (high | last, true),
        (u64::MAX, true),
    ] {
        assert_eq!(Uid::from_arg(raw).is_none(), nobody, "user {raw:#x}");
        assert_eq!(Gid::from_arg(raw).is_none(), nobody, "group {raw:#x}");
    }
}
/// sched_getaffinity(2): whole words, and at least one. How many bits that are has to fit in 32 bits.
#[test]
fn there_is_room_for_the_cpus_or_not() {
    let wraps = 1 << 29;
    let high = 1 << 32;
    for (len, enough) in [
        (0, false),
        (1, false),
        (7, false),
        (8, true),
        (12, false),
        (16, true),
        (4096, true),
        (wraps, false),
        (wraps + 4, false),
        (wraps + 8, true),
        (high - 8, true),
        (high, false),
        (high + 8, true),
        (u64::MAX - 7, true),
        (u64::MAX, false),
    ] {
        assert_eq!(RoomForCpus::from_arg(len).is_some(), enough, "{len:#x}");
    }
}
