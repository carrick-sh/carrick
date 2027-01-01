//! Every record against real Linux: it reads what we write, and writes what we read. Each call here is made with our
//! own number for it, on x86-64 in `checks` and on arm64 in `native-arm64`.
//!
//! The `libc` crate says where the fields are. Where a C library has a struct of its own, only Linux can say it.
#![cfg(target_os = "linux")]
use carrick_arch::CpuId;
use carrick_linux_abi::*;
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::{Aarch64 as Host, aarch64 as host};
#[cfg(target_arch = "x86_64")]
use carrick_linux_abi::{X86_64 as Host, x86_64 as host};
use carrick_wire::{Cursor, Record, WallTime, Writer, bytes_of};
use std::{
    ffi::CStr,
    fs::File,
    io::Read,
    mem::{offset_of, zeroed},
    ops::Range,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    time::Duration,
};

type Flags = OpenFlags<Host>;
type Flag = OpenFlag<Host>;
const SET: u64 = size_of::<SignalSet>() as u64;

/// Makes a call. The error is Linux's own number for it.
fn ask<const N: usize>(call: u32, args: [u64; N]) -> Result<u64, i32> {
    let mut all = [0; 6];
    all[..N].copy_from_slice(&args);
    let [a, b, c, d, e, f] = all;
    // SAFETY: whoever asks passes places that are there for as long as the call takes.
    let answer = unsafe { libc::syscall(call.into(), a, b, c, d, e, f) };
    match answer {
        -1 => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
        answer => Ok(answer as u64),
    }
}
/// Where something is that Linux reads.
fn at<T>(place: &T) -> u64 {
    (&raw const *place).expose_provenance() as u64
}
/// Where something is that Linux writes.
fn place<T>(there: &mut T) -> u64 {
    (&raw mut *there).expose_provenance() as u64
}
/// Lets Linux write somewhere, twice, over different bytes. Returns what it wrote, and which bytes those were.
fn writes(mut ask: impl FnMut(u64) -> Result<u64, i32>) -> ([u8; 512], Vec<Range<usize>>) {
    let [first, second] = [0xaa, 0x55].map(|before| {
        let mut bytes = [before; 512];
        ask(place(&mut bytes)).expect("Linux writes it");
        bytes
    });
    let mut runs: Vec<Range<usize>> = Vec::new();
    for n in 0..512 {
        if (first[n], second[n]) == (0xaa, 0x55) {
            continue;
        }
        match runs.last_mut() {
            Some(run) if run.end == n => run.end += 1,
            _ => runs.push(n..n + 1),
        }
    }
    (first, runs)
}
/// The same, where Linux writes all of a record and nothing else.
fn whole<T: Record>(ask: impl FnMut(u64) -> Result<u64, i32>) -> T {
    let (bytes, runs) = writes(ask);
    let all = 0..size_of::<T>();
    assert_eq!(runs, std::slice::from_ref(&all), "it's another record");
    Cursor::new(&bytes).take().unwrap()
}
/// A child that does this and nothing else. It may only make calls, because the test has other threads.
fn child(does: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only does what a child of a process with threads may.
    unsafe {
        match libc::fork() {
            0 => libc::_exit(does()),
            pid => {
                assert!(pid > 0);
                pid
            }
        }
    }
}
fn code_of(child: i32) -> i32 {
    let mut status = 0;
    // SAFETY: it's our own child, and nobody else waits for it.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "{status:#x}");
    libc::WEXITSTATUS(status)
}

fn length<T, Field>(_: fn(&T) -> &Field) -> usize {
    size_of::<Field>()
}
/// Where the `libc` crate has a field, how long it is there, and what we have put into it.
macro_rules! places {
    ($libc:ty, $ours:expr, { $($($field:ident).+ = $value:expr,)+ }) => {{
        let ours = $ours;
        let bytes = bytes_of(&ours);
        assert_eq!(bytes.len(), size_of::<$libc>(), stringify!($libc));
        let mut rest = bytes.to_vec();
        $(
            let at = offset_of!($libc, $($field).+);
            let len = length(|record: &$libc| &record.$($field).+);
            let mut from = Cursor::starting(bytes, at).unwrap();
            let there: u64 = match len {
                2 => from.take::<u16>().unwrap().into(),
                4 => from.take::<u32>().unwrap().into(),
                8 => from.take().unwrap(),
                len => panic!("{len} bytes"),
            };
            assert_eq!(there, $value, "{} at {at}", stringify!($($field).+));
            rest[at..at + len].fill(0);
        )+
        assert!(rest.iter().all(|byte| *byte == 0), "something else is there: {rest:?}");
    }};
}

fn info() -> FileInfo {
    let time = |n| TimeSpec::from(Duration::new(n, n as u32 + 1));
    FileInfo {
        device: Device(1),
        inode: Inode(2),
        mode: Mode(3),
        links: Links(4),
        user: Uid(5),
        group: Gid(6),
        is: Device(7),
        size: 8,
        at_once: 9,
        blocks: Blocks(10),
        accessed: time(11),
        modified: time(13),
        changed: time(15),
    }
}
#[test]
fn each_field_is_where_the_libc_crate_has_it() {
    places!(libc::stat, <Host as Cpu>::Stat::from(info()), {
        st_dev = 1, st_ino = 2, st_mode = 3, st_nlink = 4, st_uid = 5, st_gid = 6, st_rdev = 7,
        st_size = 8, st_blksize = 9, st_blocks = 10, st_atime = 11, st_atime_nsec = 12,
        st_mtime = 13, st_mtime_nsec = 14, st_ctime = 15, st_ctime_nsec = 16,
    });
    let [one, two, three] = [1, 2, 3].map(Word::from);
    places!(libc::timespec, TimeSpec::from(Duration::new(1, 2)), { tv_sec = 1, tv_nsec = 2, });
    places!(libc::timeval, TimeVal::from(WallTime(1_000_002_999)), { tv_sec = 1, tv_usec = 2, });
    places!(libc::rlimit64, Rlimit { soft: Limit(1), hard: Limit(2) }, { rlim_cur = 1, rlim_max = 2, });
    places!(libc::iovec, Iovec { base: one, len: two }, { iov_base = 1, iov_len = 2, });
    places!(libc::stack_t, SigStack::new(one, SigStackFlag::DISABLE.into(), three), {
        ss_sp = 1, ss_flags = 2, ss_size = 3,
    });
    let asked = PollFd {
        fd: Fd::STDERR.into(),
        events: PollEvent::IN.into(),
        revents: PollEvent::OUT.into(),
    };
    places!(libc::pollfd, asked, { fd = 2, events = 1, revents = 4, });
    // The crate hides the other fields, because each signal has its own. `waitid` fills them in below.
    let news = ChildNews::new(Pid::FIRST, Uid(0), Status::Signalled(Signal::SIGKILL));
    let ((at, what), _) = news.parts();
    let mut info = [0u8; size_of::<SigInfo>()];
    Writer::new(&mut info[at..]).put(&what).unwrap();
    places!(libc::siginfo_t, info, { si_signo = 17, si_errno = 0, si_code = 2, });
}

/// `STATX_BASIC_STATS`
const BASIC: u32 = 0x7ff;
/// What `stat` says too, and 0 for all the rest.
#[test]
fn statx_says_the_same_in_another_shape() {
    places!(libc::statx, Statx::from(info()), {
        stx_mask = BASIC.into(), stx_dev_major = 0, stx_dev_minor = 1, stx_ino = 2, stx_mode = 3,
        stx_nlink = 4, stx_uid = 5, stx_gid = 6, stx_rdev_major = 0, stx_rdev_minor = 7, stx_size = 8,
        stx_blksize = 9, stx_blocks = 10, stx_atime.tv_sec = 11, stx_atime.tv_nsec = 12,
        stx_mtime.tv_sec = 13, stx_mtime.tv_nsec = 14, stx_ctime.tv_sec = 15, stx_ctime.tv_nsec = 16,
    });
}
/// A name in a folder, and each part of what is before it.
#[test]
fn a_folders_entry_is_linuxs() {
    let folder = File::open(env!("CARGO_MANIFEST_DIR")).expect("our own");
    let mut room = [0u64; 512];
    let len = ask(
        host::SYS_GETDENTS64,
        [folder.as_raw_fd() as u64, place(&mut room), 4096],
    );
    let all = bytes_of(&room);
    let mut rest = &all[..len.expect("a list") as usize];
    let mut kinds = Vec::new();
    while !rest.is_empty() {
        let at = |at| Cursor::starting(rest, at).expect("a whole entry");
        let (inode, next): (Inode, u64) = (at(0).take().unwrap(), at(8).take().unwrap());
        let (len, kind): (u16, u8) = (at(16).take().unwrap(), at(18).take().unwrap());
        let name = CStr::from_bytes_until_nul(&rest[19..])
            .expect("a name")
            .count_bytes();
        assert_eq!(EntryHead::whole(name), len.into(), "for a name of {name}");
        let kind = match kind {
            libc::DT_DIR => FileKind::Folder,
            libc::DT_REG => FileKind::File,
            other => panic!("what is of kind {other}?"),
        };
        let next = Position::new(next).expect("a place");
        let ours = EntryHead::new(inode, next, name, kind).expect("a short name");
        assert_eq!(bytes_of(&ours), &rest[..size_of::<EntryHead>()]);
        kinds.push(kind);
        rest = &rest[usize::from(len)..]
    }
    assert!(kinds.contains(&FileKind::File) && kinds.contains(&FileKind::Folder));
}
/// A record says in 16 bits how long it is, and is a multiple of 8. No sum wraps before that is asked, however long the name is.
#[test]
fn no_entry_has_a_name_that_is_too_long() {
    let new = |name| EntryHead::new(Inode(1), Position::START, name, FileKind::File);
    let longest = usize::from(u16::MAX) - 7 - size_of::<EntryHead>() - 1;
    assert_eq!(EntryHead::whole(longest), 0xfff8);
    assert!(new(longest).is_some());
    let too_long = [longest + 1, usize::MAX - 27, usize::MAX - 20, usize::MAX];
    for name in too_long {
        assert!(new(name).is_none(), "for a name of {name}")
    }
}
/// In a mode, and in a list of a folder. Whatever else a mode says is no kind.
#[test]
fn each_kind_is_linuxs() {
    let all = [
        (libc::S_IFIFO, libc::DT_FIFO, FileKind::Pipe),
        (libc::S_IFCHR, libc::DT_CHR, FileKind::Characters),
        (libc::S_IFDIR, libc::DT_DIR, FileKind::Folder),
        (libc::S_IFBLK, libc::DT_BLK, FileKind::Blocks),
        (libc::S_IFREG, libc::DT_REG, FileKind::File),
        (libc::S_IFLNK, libc::DT_LNK, FileKind::Link),
        (libc::S_IFSOCK, libc::DT_SOCK, FileKind::Socket),
    ];
    for bits in 0..16 {
        let mode = bits << 12;
        let is = all.iter().find(|(linux, ..)| *linux == mode);
        let is = is.map(|(.., kind)| *kind);
        for rights in [0, 0o644, 0o7777] {
            assert_eq!(Mode(mode | rights).kind(), is, "{mode:#o} with {rights:o}");
            let more = [1 << 16, 1 << 31].map(|more| Mode(mode | rights | more).kind());
            assert_eq!(more, [None; 2], "{mode:#o} and more than a mode")
        }
    }
    for (_, linux, kind) in all {
        let head = EntryHead::new(Inode(1), Position::START, 1, kind).expect("a short name");
        assert_eq!(bytes_of(&head)[18], linux, "{kind:?} in a list");
    }
}
#[test]
fn a_device_without_hardware_has_a_number_of_its_own() {
    for nr in [0, 1, 0xff, 0x100, 0x101, 0xf_ffff] {
        let Device(ours) = Device::unnamed(nr);
        assert_eq!(ours, libc::makedev(0, nr as u32), "{nr:#x}");
    }
}

/// The `libc` crate hasn't got the first one. What it says is a setting of the machine: hwclock(8).
#[test]
fn the_older_calls_write_a_zone_and_a_number() {
    let _: TimeZone = whole(|to| ask(host::SYS_GETTIMEOFDAY, [0, to]));
    #[cfg(target_arch = "x86_64")]
    {
        let mut answers = Vec::new();
        let told: Seconds = whole(|to| {
            answers.push(ask(host::SYS_TIME, [to]));
            answers[answers.len() - 1]
        });
        // It has kept the first one.
        assert_eq!(answers[0], Ok(Answer::from(told).register()));
    }
}

#[test]
fn a_device_has_the_number_that_the_libc_crate_gives_it() {
    let (majors, minors) = ([0, 1, 0xff, 0xfff], [0, 3, 0xff, 0x100, 0xf_ffff]);
    for (major, minor) in majors
        .into_iter()
        .flat_map(|one| minors.map(|two| (one, two)))
    {
        let ours = Device::new(major, minor).expect("both fit");
        assert_eq!(ours, Device(libc::makedev(major, minor)), "{major}:{minor}");
        assert_eq!(ours.numbers(), [major, minor]);
    }
    let named = [
        (3, Device::NULL),
        (5, Device::ZERO),
        (7, Device::FULL),
        (8, Device::RANDOM),
        (9, Device::URANDOM),
    ];
    for (minor, device) in named {
        assert_eq!(Device::new(1, minor), Some(device), "1:{minor}");
    }
    for (major, minor) in [(1 << 12, 0), (0, 1 << 20)] {
        assert_eq!(Device::new(major, minor), None, "{major}:{minor}");
    }
}

#[test]
fn a_files_record_is_linuxs() {
    let mut kinds = Vec::new();
    let (pipe, _other) = std::io::pipe().expect("a pipe");
    for file in [
        File::open(env!("CARGO_MANIFEST_PATH")).expect("our own"),
        File::open("/dev/null").expect("everybody's"),
        File::open("/").expect("a folder"),
        OwnedFd::from(pipe).into(),
    ] {
        let linux = file.metadata().expect("std knows it");
        let time = |secs: i64, nanos: i64| {
            TimeSpec::from(Duration::new(secs as u64, nanos.try_into().unwrap()))
        };
        let ours = FileInfo {
            device: Device(linux.dev()),
            inode: Inode(linux.ino()),
            mode: Mode(linux.mode()),
            links: Links(linux.nlink() as u32),
            user: Uid(linux.uid()),
            group: Gid(linux.gid()),
            is: Device(linux.rdev()),
            size: linux.size(),
            at_once: linux.blksize() as u32,
            blocks: Blocks(linux.blocks()),
            accessed: time(linux.atime(), linux.atime_nsec()),
            modified: time(linux.mtime(), linux.mtime_nsec()),
            changed: time(linux.ctime(), linux.ctime_nsec()),
        };
        let fd = file.as_raw_fd() as u64;
        let stat: <Host as Cpu>::Stat = whole(|to| ask(host::SYS_FSTAT, [fd, to]));
        assert_eq!(bytes_of(&stat), bytes_of(&<Host as Cpu>::Stat::from(ours)));

        let (empty, flags) = (at(&0_u8), libc::AT_EMPTY_PATH as u64);
        let (theirs, _) = writes(|to| ask(host::SYS_STATX, [fd, empty, flags, BASIC.into(), to]));
        let filled: u32 = Cursor::new(&theirs).take().unwrap();
        // On some file systems that don't write down when a file was read (`noatime`), Linux leaves that one out.
        assert_eq!((filled | libc::STATX_ATIME) & BASIC, BASIC);
        // It says more than we do: which of the fields it has filled, attributes, and when the file was made. And behind the
        // device is what we leave out, such as the number of the mount.
        const END: usize = offset_of!(libc::statx, stx_dev_minor) + 4;
        const MORE: [Range<usize>; 4] = [
            0..4,
            offset_of!(libc::statx, stx_attributes)..offset_of!(libc::statx, stx_nlink),
            offset_of!(libc::statx, stx_attributes_mask)..offset_of!(libc::statx, stx_atime),
            offset_of!(libc::statx, stx_btime)..offset_of!(libc::statx, stx_ctime),
        ];
        let same = [&theirs, bytes_of(&Statx::from(ours))].map(|all| {
            let mut all = all[..END].to_vec();
            MORE.into_iter().for_each(|more| all[more].fill(0));
            all
        });
        assert_eq!(same[0], same[1], "statx");
        kinds.push(linux.mode() & libc::S_IFMT);
    }
    use libc::{S_IFCHR, S_IFDIR, S_IFIFO, S_IFREG};
    assert_eq!(kinds, [S_IFREG, S_IFCHR, S_IFDIR, S_IFIFO]);
}

#[test]
fn uname_writes_six_texts() {
    // SAFETY: it fills in all of it.
    let theirs = unsafe {
        let mut names: libc::utsname = zeroed();
        assert_eq!(libc::uname(&mut names), 0);
        names
    };
    let text = |field: &[libc::c_char]| {
        // SAFETY: each ends with a zero.
        UtsText::new(unsafe { CStr::from_ptr(field.as_ptr()) }).expect("it's short enough")
    };
    let ours = Utsname {
        system: text(&theirs.sysname),
        node: text(&theirs.nodename),
        release: text(&theirs.release),
        version: text(&theirs.version),
        machine: text(&theirs.machine),
        domain: text(&theirs.domainname),
    };
    assert_eq!(whole::<Utsname>(|to| ask(host::SYS_UNAME, [to])), ours);
    let long = |n| std::ffi::CString::new(vec![b'x'; n]).unwrap();
    assert!(UtsText::new(&long(64)).is_some());
    assert_eq!(UtsText::new(&long(65)), None);
}

/// Linux takes our record for a limit, and the C library reads it.
#[test]
fn a_limit_is_soft_and_hard() {
    let core = libc::RLIMIT_CORE as u64;
    let limits = Rlimit {
        soft: Limit(4096),
        hard: Limit(8192),
    };
    let both = child(|| {
        // SAFETY: room for one.
        unsafe {
            let mut now: libc::rlimit64 = zeroed();
            let set = ask(host::SYS_PRLIMIT64, [0, core, at(&limits), 0]);
            let got = libc::getrlimit64(libc::RLIMIT_CORE, &mut now);
            ((set, got, now.rlim_cur, now.rlim_max) != (Ok(0), 0, 4096, 8192)).into()
        }
    });
    assert_eq!(code_of(both), 0);
    whole::<Rlimit>(|to| ask(host::SYS_PRLIMIT64, [0, core, 0, to]));
    assert_eq!(Limit::INFINITY, Limit(libc::RLIM64_INFINITY));
}

#[test]
fn a_pipe_takes_pieces_and_says_when_it_is_ready() {
    let flags = Flags::new(Access::Read)
        .with(Flag::DIRECT)
        .with(Flag::NONBLOCK)
        .with(Flag::CLOEXEC);
    let bits = |flags: Flags| Answer::from(flags).register();
    let two: [FdWord; 2] = whole(|to| ask(host::SYS_PIPE2, [to, bits(flags)]));
    let [from, to] = two.map(|end| end.fd().expect("it's open").get());

    // How it is open. Whether it stays open in another program isn't part of that.
    let how = |fd: u32| ask(host::SYS_FCNTL, [fd.into(), libc::F_GETFL as u64]);
    // Only the end that is written to makes packets.
    assert_eq!(
        how(from),
        Ok(bits(Flags::new(Access::Read).with(Flag::NONBLOCK)))
    );
    let open = Flags::new(Access::Write).with(Flag::DIRECT);
    assert_eq!(how(to), Ok(bits(open.with(Flag::NONBLOCK))));
    let file = File::options().read(true).append(true).open("/dev/null");
    let null = file.expect("everybody's");
    let open = Flags::new(Access::Both)
        .with(Flag::APPEND)
        .with(Flag::LARGEFILE);
    assert_eq!(how(null.as_raw_fd() as u32), Ok(bits(open)));

    let piece = |from: &'static [u8]| Iovec {
        base: Word::from(from.as_ptr().expose_provenance() as u64),
        len: Word::from(from.len() as u64),
    };
    let ready = |fd: u32| {
        let word = |fd| Cursor::new(bytes_of(&fd)).take::<FdWord>().unwrap();
        let entry = |fd| PollFd {
            fd,
            events: PollEvent::IN.with(PollEvent::OUT),
            revents: PollEvent::PRI.into(),
        };
        let mut all = [word(u32::MAX), word(fd), word(i32::MAX as u32)].map(entry);
        let mut now = TimeSpec::from(Duration::ZERO);
        let count = ask(
            host::SYS_PPOLL,
            [place(&mut all), 3, place(&mut now), 0, SET],
        )
        .unwrap();
        // One that is no descriptor is left out, and one that isn't open is an answer.
        assert_eq!(all[0].revents, PollEvents::NONE);
        assert_eq!(all[2].revents, PollEvent::NVAL.into());
        (count, all[1].revents)
    };
    assert_eq!(ready(from), (1, PollEvents::NONE));
    assert_eq!(ready(to), (2, PollEvent::OUT.into()));
    let pieces = [piece(b"in three"), piece(b", "), piece(b"pieces")];
    assert_eq!(ask(host::SYS_WRITEV, [to.into(), at(&pieces), 3]), Ok(16));
    assert_eq!(ready(from), (2, PollEvent::IN.into()));
    // SAFETY: nobody else has it.
    let [mut from, _to] = [from, to].map(|end| unsafe { File::from_raw_fd(end as i32) });
    let mut text = [0; 32];
    assert_eq!(from.read(&mut text).unwrap(), 16);
    assert_eq!(&text[..16], b"in three, pieces");
}
/// In a child, because the other tests have children too, and those begin with copies of all that is open here.
#[test]
fn a_pipe_that_nobody_reads_says_so() {
    let as_we_say = child(|| {
        let mut ends = [Fd::STDIN; 2].map(FdWord::from);
        let made = ask(host::SYS_PIPE2, [place(&mut ends), 0]);
        let [Some(from), Some(to)] = ends.map(FdWord::fd) else {
            return 1;
        };
        let closed = ask(host::SYS_CLOSE, [from.get().into()]);
        let mut one = PollFd {
            fd: to.into(),
            events: PollEvent::OUT.into(),
            revents: PollEvents::NONE,
        };
        let mut now = TimeSpec::from(Duration::ZERO);
        let ready = ask(
            host::SYS_PPOLL,
            [place(&mut one), 1, place(&mut now), 0, SET],
        );
        let says = one.revents == PollEvent::OUT.with(PollEvent::ERR);
        ((made, closed, ready, says) != (Ok(0), Ok(0), Ok(1), true)).into()
    });
    assert_eq!(code_of(as_we_say), 0);
}

/// The C library's struct is another one, so it reads what Linux took from ours.
#[test]
fn an_action_is_the_kernels_own_record() {
    let signal = Signal::SIGUSR2;
    let number = u64::from(signal.get());
    let flags = SigActionFlag::RESTART.with(SigActionFlag::RESTORER);
    let ours = SigAction {
        handler: Word::from(0x1111),
        flags,
        restorer: Word::from(0x2222),
        mask: SignalSet::from(Signal::SIGINT).with(Signal::new(64).unwrap().into()),
    };
    assert_eq!(
        ask(host::SYS_RT_SIGACTION, [number, at(&ours), 0, SET]),
        Ok(0)
    );
    // SAFETY: room for one.
    let theirs = unsafe {
        let mut now: libc::sigaction = zeroed();
        assert_eq!(
            libc::sigaction(libc::SIGUSR2, std::ptr::null(), &mut now),
            0
        );
        now
    };
    assert_eq!(theirs.sa_sigaction, 0x1111);
    assert_eq!(theirs.sa_flags, libc::SA_RESTART | 0x0400_0000);
    assert_eq!(theirs.sa_restorer.map(|to| to as usize), Some(0x2222));
    for n in 1..=64 {
        // SAFETY: a set that Linux has filled in.
        let held = unsafe { libc::sigismember(&theirs.sa_mask, n) };
        assert_eq!(held == 1, [2, 64].contains(&n), "signal {n}");
    }
    let old = |to| ask(host::SYS_RT_SIGACTION, [number, 0, to, SET]);
    assert_eq!(whole::<SigAction>(old), ours);

    // SIGKILL and SIGSTOP can't be held back, and Linux forgets flags that it doesn't know.
    let all: SigAction = Cursor::new(&[0xff; 32]).take().unwrap();
    assert_eq!(
        ask(host::SYS_RT_SIGACTION, [number, at(&all), 0, SET]),
        Ok(0)
    );
    let kept = whole::<SigAction>(old);
    let never = SignalSet::from(Signal::SIGKILL).with(Signal::SIGSTOP.into());
    assert_eq!(kept.mask, all.mask.without(never));
    // Only ours, and all of ours. A program reads them back to hear which ones there are.
    assert_eq!(kept.flags, SigActionFlags::ALL);
    assert_eq!(all.flags.only(SigActionFlags::ALL), kept.flags);

    let nothing = SigAction {
        handler: SigAction::DEFAULT,
        flags: SigActionFlags::NONE,
        restorer: Word::ZERO,
        mask: SignalSet::EMPTY,
    };
    assert_eq!(
        ask(host::SYS_RT_SIGACTION, [number, at(&nothing), 0, SET]),
        Ok(0)
    );
}

/// Whoever passes a set says how long it is, in all 64 bits of the register. `ppoll` looks only if there is a set.
#[test]
fn a_set_is_8_bytes_long() {
    let set = SignalSet::EMPTY;
    for len in [0, 7, 8, 9, 16, 128, 1 << 32 | 8, u64::MAX] {
        let want = if len == SET { Ok(0) } else { Err(libc::EINVAL) };
        let mut now = TimeSpec::from(Duration::ZERO);
        let act = ask(host::SYS_RT_SIGACTION, [2, 0, 0, len]);
        let hold = ask(host::SYS_RT_SIGPROCMASK, [0, at(&set), 0, len]);
        let poll = ask(host::SYS_PPOLL, [0, 0, place(&mut now), at(&set), len]);
        assert_eq!([act, hold, poll], [want; 3], "{len:#x}");
        let without = ask(host::SYS_PPOLL, [0, 0, place(&mut now), 0, len]);
        assert_eq!(without, Ok(0), "{len:#x}");
    }
}

/// In a thread of its own, because each has its own stack for signals.
#[test]
fn another_stack_has_a_place_and_a_length() {
    std::thread::spawn(|| {
        let room = vec![0u8; 1 << 16];
        let [base, len] = [room.as_ptr().addr() as u64, 1 << 16].map(Word::from);
        let ask = |new: &SigStack| ask(host::SYS_SIGALTSTACK, [at(new), 0]);
        let now = || whole::<SigStack>(|to| self::ask(host::SYS_SIGALTSTACK, [0, to]));
        for flags in [SigStackFlags::NONE, SigStackFlag::AUTODISARM.into()] {
            let ours = SigStack::new(base, flags, len);
            assert_eq!(ask(&ours), Ok(0));
            assert_eq!(now(), ours);
        }
        // How short it may be depends on the CPU. The `libc` crate says so too.
        assert_eq!(Host::SHORTEST_SIGNAL_STACK, libc::MINSIGSTKSZ as u64);
        for len in [0, 1, 2047, 2048, 5119, 5120, 1 << 16] {
            let ours = SigStack::new(base, SigStackFlags::NONE, Word::from(len));
            let good = ours.is_long_enough::<Host>();
            let want = if good { Ok(0) } else { Err(libc::ENOMEM) };
            assert_eq!(ask(&ours), want, "{len} bytes");
        }
        // Linux forgets the place then, and doesn't look at the length.
        for len in [len, Word::ZERO] {
            let none = SigStack::new(base, SigStackFlag::DISABLE.into(), len);
            assert_eq!(ask(&none), Ok(0));
        }
        let none = SigStack::new(Word::ZERO, SigStackFlag::DISABLE.into(), Word::ZERO);
        assert_eq!(now(), none);
    })
    .join()
    .unwrap()
}

/// `waitid` writes 24 bytes in two places, and leaves the other 104 as they were.
#[test]
fn waitid_writes_two_parts() {
    // SAFETY: it can't fail.
    let me = Uid(unsafe { libc::getuid() });
    let hears = |pid: i32, options, want: &dyn Fn(Pid) -> ChildNews| {
        let args = |to| [libc::P_PID as u64, pid as u64, to, options as u64, 0];
        let (bytes, runs) = writes(|to| ask(host::SYS_WAITID, args(to)));
        let ((at, what), (behind, child)) = want(Pid::new(pid as u32).unwrap()).parts();
        assert_eq!((at..at + 12, behind..behind + 12), (0..12, 16..28));
        assert_eq!(runs, [0..12, 16..28]);
        assert_eq!(bytes[..12], *bytes_of(&what));
        assert_eq!(bytes[16..28], *bytes_of(&child));
    };
    let look = libc::WEXITED | libc::WNOWAIT;
    let code = ExitCode::new(7).unwrap();
    for (does, how) in [
        ((|| 7) as fn() -> i32, Status::Exited(code)),
        (
            // SAFETY: it ends the child.
            || unsafe { libc::raise(libc::SIGKILL) },
            Status::Signalled(Signal::SIGKILL),
        ),
    ] {
        let one = child(does);
        hears(one, look, &|pid| ChildNews::new(pid, me, how));
        // The crate finds the same fields there.
        let (code, status) = match how {
            Status::Exited(_) => (libc::CLD_EXITED, 7),
            Status::Signalled(_) => (libc::CLD_KILLED, 9),
        };
        // SAFETY: only numbers, and those of a child are there.
        unsafe {
            let mut info: libc::siginfo_t = zeroed();
            let args = [
                libc::P_PID as u64,
                one as u64,
                place(&mut info),
                look as u64,
                0,
            ];
            assert_eq!(ask(host::SYS_WAITID, args), Ok(0));
            assert_eq!((info.si_signo, info.si_code), (libc::SIGCHLD, code));
            assert_eq!((info.si_pid(), info.si_uid()), (one, me.0));
            assert_eq!(info.si_status(), status);
        }
        assert_eq!(ask(host::SYS_WAIT4, [one as u64, 0, 0, 0]), Ok(one as u64));
    }
    // It goes with this thread, or a red test would leave it there, and whoever reads what the test says would wait for it.
    // SAFETY: it waits until somebody kills it.
    let one = child(|| unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        libc::pause()
    });
    hears(one, look | libc::WNOHANG, &|_| ChildNews::NOBODY);
    // It stops and goes on, and each time a wait sleeps until it has.
    for (signal, asked, did) in [
        (
            libc::SIGSTOP,
            libc::WSTOPPED,
            ChildDid::Stopped(Signal::SIGSTOP),
        ),
        (libc::SIGCONT, libc::WCONTINUED, ChildDid::WentOn),
    ] {
        assert_eq!(ask(host::SYS_KILL, [one as u64, signal as u64]), Ok(0));
        hears(one, asked | libc::WNOWAIT, &|pid| {
            ChildNews::new(pid, me, did)
        });
        let mut status = 0;
        let how = match did {
            ChildDid::WentOn => libc::WCONTINUED,
            ChildDid::Ended(_) | ChildDid::Stopped(_) => libc::WUNTRACED,
        };
        // SAFETY: it writes one number.
        assert_eq!(unsafe { libc::waitpid(one, &mut status, how) }, one);
        assert_eq!(
            bytes_of(&WaitStatus::from(did)),
            bytes_of(&(status as u32)),
            "{did:?}"
        );
    }
    assert_eq!(ask(host::SYS_KILL, [one as u64, 9]), Ok(0));
    assert_eq!(ask(host::SYS_WAIT4, [one as u64, 0, 0, 0]), Ok(one as u64));
}

/// The child finds its number where `clone` was told to put it. In the wrong order, that would be where a thread's own
/// memory goes, and nobody wants that here.
#[test]
fn clone_takes_its_arguments_in_this_cpus_order() {
    // Each says which of our arguments comes in that register.
    let (call, ours) = host::call(host::SYS_CLONE.into(), [0usize, 1, 2, 3, 4, 5]);
    assert_eq!(call, Call::Clone);
    let nobody = Cursor::new(&[0; 4]).take::<ParentTid>().unwrap();
    let (mut parent, mut inside) = (nobody, 0i32);
    let (nothing, unused) = (0, 0x7777);
    let flags = libc::CLONE_PARENT_SETTID | libc::CLONE_CHILD_SETTID | libc::SIGCHLD;
    // As clone(2) has them on x86-64: flags, stack, parent_tid, child_tid, tls.
    let args = [
        flags as u64,
        nothing,
        place(&mut parent),
        place(&mut inside),
        unused,
        nothing,
    ];
    let mut registers = [0; 6];
    for (arg, register) in args.into_iter().zip(ours) {
        registers[register] = arg;
    }
    let answer = ask(host::SYS_CLONE, registers).expect("a child");
    // SAFETY: Linux writes both, and the child only makes calls.
    unsafe {
        if answer == 0 {
            let me = ask(host::SYS_GETPID, []);
            let there = inside as u64;
            libc::_exit((me != Ok(there)).into())
        }
        let child = Tid::from_arg(answer).expect("a thread");
        assert_eq!(parent, ParentTid::from(child));
    }
    assert_eq!(
        code_of(answer as i32),
        0,
        "the child didn't find its number"
    );
}

/// umask(2) keeps nine bits, and answers those from before. It's the whole process's, so a child asks.
#[test]
fn a_mask_has_nine_bits() {
    let same = child(|| {
        for raw in [0, 0o22, 0o777, 0o1777, 1 << 32 | 0o27, u64::MAX] {
            let set = ask(host::SYS_UMASK, [raw]);
            let before = set.and_then(|_| ask(host::SYS_UMASK, [0]));
            let ours = Some(Answer::from(Umask::from_any_arg(raw)).register());
            if before.ok() != ours {
                return 1;
            }
        }
        0
    });
    assert_eq!(code_of(same), 0);
}
/// PR_SET_DUMPABLE(2const): only 0 and 1, and all 64 bits count. Of the operation only the low half does.
#[test]
fn a_process_may_leave_a_core_or_not() {
    let raws = [0, 1, 2, 3, 1 << 32, 1 << 32 | 1, u64::MAX];
    for raw in raws {
        let linux = child(|| {
            let set = ask(host::SYS_PRCTL, [1 << 32 | 4, raw]);
            let now = ask(host::SYS_PRCTL, [1 << 32 | 3]);
            // A child begins with what this process has, and that is 1.
            set.map_or(2, |_| 0) | now.map_or(4, |now| now as i32)
        });
        let ours = Dumpable::from_arg(raw);
        let may = Answer::from(ours.unwrap_or(Dumpable::Yes)).register() as i32;
        let refused = if ours.is_none() { 2 } else { 0 };
        assert_eq!(code_of(linux), refused | may, "{raw:#x}");
    }
    for (raw, what) in [
        (3, Prctl::Dumpable),
        (1 << 32 | 3, Prctl::Dumpable),
        (4, Prctl::SetDumpable),
        (15, Prctl::SetName),
        (1 << 32 | 16, Prctl::Name),
        (38, Prctl::SetNoNewPrivs),
        (1 << 32 | 38, Prctl::SetNoNewPrivs),
        (39, Prctl::NoNewPrivs),
        (1 << 32, Prctl::Unknown),
        (u64::MAX, Prctl::Unknown),
    ] {
        assert_eq!(Prctl::from_any_arg(raw), what, "{raw:#x}");
    }
}
/// How much of a string is a thread's name. In `carrick-ladder`, `prctl` asks what happens at a hole.
#[test]
fn a_name_is_cut_as_on_linux() {
    let texts = [
        &b"\0................"[..],
        b"x\0...............",
        b"fifteen letters\0.",
        b"sixteen letters!\0",
        b"more than sixteen letters, by far\0",
        b" \n\x01\xff/\0...........",
    ];
    for text in texts {
        // It's the name of a thread, and this one has ended when the test goes on.
        let linux = std::thread::spawn(|| {
            let mut name = [0xaa_u8; 24];
            ask(host::SYS_PRCTL, [15, at(&text[0])]).expect("it's a name");
            ask(host::SYS_PRCTL, [16, place(&mut name)]).expect("there is room");
            name
        });
        let linux = linux.join().expect("it has said it");
        let (name, behind) = linux.split_at(16);
        assert_eq!(behind, [0xaa; 8], "Linux writes 16 bytes");
        let shown = text.escape_ascii();
        assert_eq!(bytes_of(&ThreadName::new(text)), name, "{shown}");
    }
}
/// PR_SET_NO_NEW_PRIVS(2const): only 1, and only with zeros behind it. Of all of them every bit counts. Each child asks for itself,
/// because nobody can take it back.
#[test]
fn linux_lets_a_process_only_say_no_to_new_rights() {
    const EINVAL: Result<u64, i32> = Err(libc::EINVAL);
    let raws = [0, 1, 2, 1 << 32, 1 << 32 | 1, u64::MAX];
    for raw in raws {
        let linux = child(|| {
            let set = ask(host::SYS_PRCTL, [38, raw, 0, 0, 0]) == Ok(0);
            let now = ask(host::SYS_PRCTL, [39, 0, 0, 0, 0]);
            i32::from(set) + now.map_or(4, |now| 2 * now as i32)
        });
        let ours = MoreRights::from_arg(raw);
        let now = Answer::from(ours.unwrap_or(MoreRights::Allowed)).register() as i32;
        let want = i32::from(ours.is_some()) + 2 * now;
        assert_eq!(code_of(linux), want, "{raw:#x}");
        for place in 1..=3 {
            let linux = child(|| {
                let mut args = [38, 1, 0, 0, 0];
                args[1 + place] = raw;
                (ask(host::SYS_PRCTL, args) == EINVAL).into()
            });
            let refused = i32::from(Zero::from_arg(raw).is_none());
            assert_eq!(code_of(linux), refused, "{raw:#x} at place {place}");
        }
    }
}
/// setuid(2) and setgid(2): -1 is nobody, in the low half. Whether one may become anybody else is another question.
#[test]
fn minus_1_is_nobody_to_linux() {
    const EINVAL: Result<u64, i32> = Err(libc::EINVAL);
    let high = 1 << 32;
    let nobody = u32::MAX.into();
    for raw in [0, 1, high, nobody - 1, nobody, high | nobody, u64::MAX] {
        let refused = |call| code_of(child(|| (ask(call, [raw]) == EINVAL).into())) == 1;
        let user = Uid::from_arg(raw).is_none();
        assert_eq!(user, refused(host::SYS_SETUID), "user {raw:#x}");
        let group = Gid::from_arg(raw).is_none();
        assert_eq!(group, refused(host::SYS_SETGID), "group {raw:#x}");
    }
}
/// sched_getaffinity(2). This machine may have more CPUs than one word has bits, and then it wants more room than ours do. So the
/// lengths are for as much as it wants.
#[test]
fn linux_has_room_for_the_cpus_or_not() {
    const WORD: usize = size_of::<CpuMask>();
    let mut words = [0u64; 1024];
    let mut works = |len: u64| {
        let to = words.as_mut_ptr().expose_provenance() as u64;
        let got = ask(host::SYS_SCHED_GETAFFINITY, [0, len, to]);
        assert!(
            matches!(got, Ok(_) | Err(libc::EINVAL)),
            "{len:#x}: {got:?}"
        );
        got.is_ok()
    };
    let more = (0..1023).find(|more| works((more + 1) * WORD as u64));
    let more = more.expect("it says how many it has") * WORD as u64;
    let wraps = 1 << 29;
    let high = 1 << 32;
    for (len, enough) in [
        (0, false),
        (1, false),
        (4, false),
        (7, false),
        (8, true),
        (9, false),
        (12, false),
        (16, true),
        (4096, true),
        (wraps, false),
        (wraps + 4, false),
        (wraps + 8, true),
        (3 * wraps, false),
        (high - 8, true),
        (high - 4, false),
        (high, false),
        (high + 8, true),
        (u64::MAX - 7, true),
        (u64::MAX, false),
    ] {
        assert_eq!(RoomForCpus::from_arg(len).is_some(), enough, "{len:#x}");
        // Nearly 2^32 bytes are enough for any machine, and more would be none again.
        let plenty = len as u32 > u32::MAX / 2;
        let theirs = if plenty { len } else { len + more };
        assert_eq!(works(theirs), enough, "Linux with {theirs:#x}");
    }
}
#[test]
fn a_mask_has_a_bit_for_each_cpu() {
    for (cpus, bits) in [
        (&[][..], 0),
        (&[0], 1),
        (&[0, 1], 3),
        (&[2, 0], 5),
        (&[63], 1u64 << 63),
    ] {
        let mask: CpuMask = cpus.iter().copied().map(CpuId).collect();
        assert_eq!(bytes_of(&mask), bytes_of(&bits), "{cpus:?}");
    }
}
#[test]
fn a_descriptor_has_one_flag() {
    let null = File::open("/dev/null").expect("everybody's");
    let fd = null.as_raw_fd() as u64;
    for raw in [0, 1, 2, 3, 0xffff_fffe, 1 << 32, 1 << 32 | 1, u64::MAX] {
        assert_eq!(ask(host::SYS_FCNTL, [fd, libc::F_SETFD as u64, raw]), Ok(0));
        let says = ask(host::SYS_FCNTL, [fd, libc::F_GETFD as u64]).unwrap();
        let ours = CloseOnExec::from_any_arg(raw);
        assert_eq!(Answer::from(ours).register(), says, "{raw:#x}");
        assert_eq!(ours.0, says == libc::FD_CLOEXEC as u64);
    }
}

/// The descriptor comes before the address, and so does whether there is a child. But a child that has ended is gone
/// although its status got lost.
#[test]
fn an_address_comes_last() {
    let bad = 0xffff_8000_0000_0000;
    let nobody = 0x7fff_ffff;
    assert_eq!(ask(host::SYS_FSTAT, [nobody, bad]), Err(libc::EBADF));
    assert_eq!(ask(host::SYS_WAIT4, [nobody, bad, 0, 0]), Err(libc::ECHILD));
    let one = child(|| 7) as u64;
    assert_eq!(ask(host::SYS_WAIT4, [one, bad, 0, 0]), Err(libc::EFAULT));
    assert_eq!(ask(host::SYS_WAIT4, [one, 0, 0, 0]), Err(libc::ECHILD));
}

/// `sp` may be where the stack ends, but not where it begins, and Linux takes any numbers for both.
#[test]
fn a_thread_is_on_its_other_stack() {
    /// Asks with another `sp`. No signal comes meanwhile that could use it.
    fn look(sp: u64, to: u64) -> u64 {
        let answer: u64;
        // SAFETY: the kernel doesn't look at what is there, and the old `sp` is back before anybody else does.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            std::arch::asm!("mov {old}, rsp", "mov rsp, {sp}", "syscall", "mov rsp, {old}",
                old = out(reg) _, sp = in(reg) sp, inlateout("rax") u64::from(host::SYS_SIGALTSTACK) => answer,
                in("rdi") 0, in("rsi") to, lateout("rcx") _, lateout("r11") _)
        }
        // SAFETY: as above.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            std::arch::asm!("mov {old}, sp", "mov sp, {sp}", "svc #0", "mov sp, {old}",
                old = out(reg) _, sp = in(reg) sp, in("x8") u64::from(host::SYS_SIGALTSTACK),
                inlateout("x0") 0u64 => answer, in("x1") to)
        }
        answer
    }
    std::thread::spawn(|| {
        const LEN: u64 = 1 << 16;
        let room = vec![0u8; 2 * LEN as usize];
        let base = at(&room[0]).next_multiple_of(16);
        for flags in [SigStackFlags::NONE, SigStackFlag::AUTODISARM.into()] {
            let ours = SigStack::new(Word::from(base), flags, Word::from(LEN));
            assert_eq!(ask(host::SYS_SIGALTSTACK, [at(&ours), 0]), Ok(0));
            for sp in [
                base - 16,
                base,
                base + 16,
                base + LEN - 16,
                base + LEN,
                base + LEN + 16,
            ] {
                let mut now = SigStack::NONE;
                assert_eq!(look(sp, place(&mut now)), 0);
                let far = sp.wrapping_sub(base).cast_signed();
                assert_eq!(ours.seen_from(Word::from(sp)), now, "{far} from its base");
            }
        }
        let none = SigStack::NONE;
        assert_eq!(ask(host::SYS_SIGALTSTACK, [at(&none), 0]), Ok(0));
        let mut now = none;
        assert_eq!(look(16, place(&mut now)), 0);
        assert_eq!(none.seen_from(Word::from(16)), now, "without one");
    })
    .join()
    .unwrap()
}

/// The `libc` crate has the names. And there are no others: Linux knows no number behind the last.
#[test]
fn each_limit_has_linuxs_number() {
    let theirs = [
        (Resource::Cpu, libc::RLIMIT_CPU),
        (Resource::FileSize, libc::RLIMIT_FSIZE),
        (Resource::Data, libc::RLIMIT_DATA),
        (Resource::Stack, libc::RLIMIT_STACK),
        (Resource::Core, libc::RLIMIT_CORE),
        (Resource::Rss, libc::RLIMIT_RSS),
        (Resource::Processes, libc::RLIMIT_NPROC),
        (Resource::OpenFiles, libc::RLIMIT_NOFILE),
        (Resource::LockedMemory, libc::RLIMIT_MEMLOCK),
        (Resource::AddressSpace, libc::RLIMIT_AS),
        (Resource::FileLocks, libc::RLIMIT_LOCKS),
        (Resource::PendingSignals, libc::RLIMIT_SIGPENDING),
        (Resource::MessageQueues, libc::RLIMIT_MSGQUEUE),
        (Resource::Nice, libc::RLIMIT_NICE),
        (Resource::RealtimePriority, libc::RLIMIT_RTPRIO),
        (Resource::RealtimeTime, libc::RLIMIT_RTTIME),
    ];
    for (n, (ours, theirs)) in theirs.into_iter().enumerate() {
        assert_eq!((ours.number(), n), (theirs, n), "{ours:?}");
        assert_eq!(Resource::ALL[n], ours, "in the order of their numbers");
    }
    for number in 0..100 {
        let good = Resource::from_arg(number).is_some();
        let want = if good { Ok(0) } else { Err(libc::EINVAL) };
        assert_eq!(
            ask(host::SYS_PRLIMIT64, [0, number, 0, 0]),
            want,
            "{number}"
        );
    }
}

/// How long the head of a list of robust locks is, as Linux says it.
#[test]
fn a_robust_lists_head_has_linuxs_length() {
    let (mut head, mut len) = (0u64, 0u64);
    let ask = ask(
        host::SYS_GET_ROBUST_LIST,
        [0, place(&mut head), place(&mut len)],
    );
    assert_eq!((ask, len), (Ok(0), size_of::<RobustList>() as u64));
}

/// fork(2) says this of the signals and the limits, umask(2) of the mask. No page says it of the robust list: a child has
/// none. The first of these that isn't so is the child's code.
#[test]
fn a_child_begins_with_what_its_parent_said() {
    let code = std::thread::spawn(|| {
        let room = vec![0u8; 1 << 16];
        let action = SigAction {
            handler: SigAction::IGNORE,
            flags: SigActionFlag::RESTART.into(),
            restorer: Word::ZERO,
            mask: Signal::SIGINT.into(),
        };
        let winch = u64::from(Signal::SIGWINCH.get());
        let held_back = SignalSet::from(Signal::SIGWINCH);
        let stack = SigStack::new(
            Word::from(at(&room[0])),
            SigStackFlags::NONE,
            Word::from(1 << 16),
        );
        let said = [
            ask(host::SYS_RT_SIGACTION, [winch, at(&action), 0, SET]),
            ask(host::SYS_RT_SIGPROCMASK, [0, at(&held_back), 0, SET]),
            ask(host::SYS_SIGALTSTACK, [at(&stack), 0]),
            ask(host::SYS_SET_ROBUST_LIST, [0x1234_5678, 24]),
        ];
        assert_eq!(said, [Ok(0); 4]);
        let mut limit = Rlimit {
            soft: Limit(0),
            hard: Limit(0),
        };
        let core = Resource::Core.number().into();
        let limit_of = |to| ask(host::SYS_PRLIMIT64, [0, core, 0, to]);
        limit_of(place(&mut limit)).expect("it's there");
        let its_code = || {
            let mut its = (action, SignalSet::EMPTY, SigStack::NONE, limit, [1u64; 2]);
            its.0.flags = SigActionFlags::NONE;
            its.3.hard = Limit(1);
            let asked = [
                ask(host::SYS_RT_SIGACTION, [winch, 0, place(&mut its.0), SET]),
                ask(host::SYS_RT_SIGPROCMASK, [0, 0, place(&mut its.1), SET]),
                ask(host::SYS_SIGALTSTACK, [0, place(&mut its.2)]),
                limit_of(place(&mut its.3)),
                ask(
                    host::SYS_GET_ROBUST_LIST,
                    [0, place(&mut its.4[0]), place(&mut its.4[1])],
                ),
            ];
            let same = [
                its.0 == action,
                its.1.has(Signal::SIGWINCH),
                its.2 == stack,
                its.3 == limit,
                its.4 == [0, 24],
                asked == [Ok(0); 5],
            ];
            let mut said = (1..).zip(same);
            said.find(|(_, same)| !same).map_or(0, |(n, _)| n)
        };
        // Not the C library's `fork`, which gives the child a robust list of its own.
        match ask(host::SYS_CLONE, [libc::SIGCHLD as u64, 0, 0, 0, 0]) {
            // SAFETY: it only ends.
            Ok(0) => unsafe { libc::_exit(its_code()) },
            pid => code_of(pid.expect("a child") as i32),
        }
    })
    .join()
    .unwrap();
    assert_eq!(code, 0);
}
