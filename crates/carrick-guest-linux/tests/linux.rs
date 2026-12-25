//! What a program passes, given to real Linux and to our [`Arg`]. Both have to read it alike, on x86-64 in `checks` and
//! on arm64 in `native-arm64`.
#![cfg(target_os = "linux")]
use carrick_arch::{PAGE, UserRegs, UserVa};
use carrick_guest_linux::{Arg, LinuxRegs, pieces_of};
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::aarch64 as host;
#[cfg(target_arch = "x86_64")]
use carrick_linux_abi::x86_64 as host;
use carrick_linux_abi::*;
use std::{
    fs::File,
    os::fd::AsRawFd,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

#[cfg(target_arch = "aarch64")]
type Regs = carrick_cpu_arm64::Regs;
#[cfg(target_arch = "x86_64")]
type Regs = carrick_cpu_x86::Regs;

/// In the kernel's half on both CPUs.
const KERNELS: u64 = 0xffff_8000_0000_0000;
const HIGH: u64 = 1 << 32;

/// What Linux leaves in the register for the answer.
fn linux<const N: usize>(call: u32, args: [u64; N]) -> u64 {
    let mut all = [0; 6];
    all[..N].copy_from_slice(&args);
    let [a, b, c, d, e, f] = all;
    // SAFETY: what Linux writes goes into our own `Room`, or into something that is there for as long as the call takes.
    match unsafe { libc::syscall(call.into(), a, b, c, d, e, f) } {
        -1 => {
            let why = std::io::Error::last_os_error().raw_os_error().unwrap();
            (why as u64).wrapping_neg()
        }
        answer => answer as u64,
    }
}
/// What a call that gets this far would leave there.
fn ours(got: Result<usize, Errno>) -> u64 {
    got.map_or_else(|why| Answer::from(why).register(), |n| n as u64)
}
fn arg(number: u64) -> Arg {
    let nowhere = UserVa::new(0).unwrap();
    let mut regs = Regs::start(nowhere, nowhere);
    #[cfg(target_arch = "aarch64")]
    (regs.general[0] = number);
    #[cfg(target_arch = "x86_64")]
    (regs.rdi = number);
    #[expect(
        clippy::disallowed_methods,
        reason = "there's no other way to an argument, and no program here"
    )]
    let (_, [first, ..]) = regs.call();
    first
}

/// Memory where our own programs have theirs. On arm64 this test's is higher up than a [`UserVa`] goes. Behind it
/// there is a hole.
struct Room(u64);
impl Room {
    const LEN: usize = 8 * PAGE;
    fn new() -> Room {
        static NEXT: AtomicU64 = AtomicU64::new(0x10_0000_0000);
        let hint = NEXT.fetch_add(1 << 30, Relaxed);
        // SAFETY: Linux picks the place if somebody has this one. The hole is the last page of our own.
        let at = unsafe {
            let (rights, kind) = (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            );
            let hint = std::ptr::without_provenance_mut(hint as usize);
            let at = libc::mmap(hint, Self::LEN + PAGE, rights, kind, -1, 0);
            assert_ne!(at, libc::MAP_FAILED);
            assert_eq!(libc::munmap(at.byte_add(Self::LEN), PAGE), 0);
            at.expose_provenance() as u64
        };
        assert!(at < 1 << 46, "a program of ours has no memory at {at:#x}");
        Room(at)
    }
    fn end(&self) -> u64 {
        self.0 + Self::LEN as u64
    }
    /// As many of these as it has room for.
    fn fill<T: Copy>(&self, with: T) {
        let first: *mut T = std::ptr::with_exposed_provenance_mut(self.0 as usize);
        for n in 0..Self::LEN / size_of::<T>() {
            // SAFETY: it's ours, begins at a page, and has room for so many.
            unsafe { first.add(n).write(with) }
        }
    }
}
fn null() -> File {
    let null = File::options().read(true).write(true).open("/dev/null");
    null.expect("everybody's")
}

/// Each piece has one byte, and each descriptor is ready. So Linux answers how many it has counted.
#[test]
fn linux_counts_records_as_we_do() {
    let (null, room) = (null(), Room::new());
    let fd = null.as_raw_fd() as u64;
    let most = 1000;
    // SAFETY: it reads one and writes one, and both are here. Nobody else in this process needs so many.
    let open = unsafe {
        let mut limit: libc::rlimit64 = std::mem::zeroed();
        assert_eq!(libc::getrlimit64(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = most;
        assert_eq!(libc::setrlimit64(libc::RLIMIT_NOFILE, &limit), 0);
        assert!(limit.rlim_max > 1024, "the hard one has to be another");
        Rlimit {
            soft: Limit(limit.rlim_cur),
            hard: Limit(limit.rlim_max),
        }
    };
    let counts = [
        0,
        1,
        3,
        999,
        1000,
        1001,
        1024,
        1025,
        1 << 31,
        HIGH - 1,
        HIGH,
        HIGH | 3,
        1 << 60,
        1 << 60 | 1,
        u64::MAX,
    ];
    for at in [room.0, KERNELS] {
        for count in counts {
            room.fill(Iovec {
                base: Word::from(room.0),
                len: Word::from(1),
            });
            let got = arg(at).pieces(arg(count));
            let got = got.map(|all| all.len() / size_of::<Iovec>());
            let says = linux(host::SYS_WRITEV, [fd, at, count]);
            assert_eq!(says, ours(got), "{count:#x} pieces at {at:#x}");
            // `/dev/null` has nothing to read, so all that is left are the errors.
            let says = linux(host::SYS_READV, [fd, at, count]);
            assert_eq!(
                says,
                ours(got.map(|_| 0)),
                "{count:#x} pieces to read at {at:#x}"
            );

            room.fill(PollFd {
                fd: Fd::new(fd).unwrap().into(),
                events: PollEvent::OUT.into(),
                revents: PollEvents::NONE,
            });
            let got = arg(at).polled(arg(count), open);
            let got = ours(got.map(|all| all.len() / size_of::<PollFd>()));
            let now = [0u64; 2];
            let now = (&raw const now).expose_provenance() as u64;
            let says = linux(host::SYS_PPOLL, [at, count, now, 0, 8]);
            assert_eq!(says, got, "{count:#x} descriptors at {at:#x}");
            #[cfg(target_arch = "x86_64")]
            assert_eq!(linux(host::SYS_POLL, [at, count, 0]), got, "{count:#x}");
        }
    }
}

/// A list in the kernel's half is no error, and Linux gives back the same number. So whoever keeps it wants a [`Word`].
#[test]
fn linux_keeps_an_address_that_it_never_looks_at() {
    let other = std::thread::spawn(|| {
        let kept = KERNELS | 0x1234;
        let list = || {
            let mut now = [0u64; 2];
            let [head, len] = &mut now;
            let [head, len] = [head, len].map(|to| (&raw mut *to).expose_provenance() as u64);
            assert_eq!(linux(host::SYS_GET_ROBUST_LIST, [0, head, len]), 0);
            now[0]
        };
        let before = list();
        assert_eq!(linux(host::SYS_SET_ROBUST_LIST, [kept, 24]), 0);
        let now = list();
        assert_eq!(linux(host::SYS_SET_ROBUST_LIST, [before, 24]), 0);
        assert_eq!((now, arg(kept).address()), (kept, None));
        assert_eq!(arg(kept).word(), Word::from(now));
    });
    other.join().unwrap()
}
/// `/dev/null` takes whatever is in the user half, and `/dev/zero` gives as much as there is room for.
#[test]
fn linux_reads_a_length_as_we_do() {
    let (null, room) = (null(), Room::new());
    let zero = File::open("/dev/zero").expect("everybody's");
    let [null, zero] = [&null, &zero].map(|file| file.as_raw_fd() as u64);
    // One page, and then the hole.
    let last = room.end() - PAGE as u64;
    let most = ByteCount::MAX as u64;
    let lengths = [
        0,
        1,
        PAGE as u64,
        most,
        most + 1,
        HIGH,
        HIGH | 1,
        1 << 62,
        1 << 63,
        u64::MAX,
    ];
    for at in [last, KERNELS] {
        for len in lengths {
            let got = arg(at).buffer_of_read_or_write(arg(len));
            let moves = got.map(|all| ByteCount::capped(all.len()).get());
            let says = linux(host::SYS_WRITE, [null, at, len]);
            assert_eq!(says, ours(moves), "write, {len:#x} bytes at {at:#x}");
            // Only one page is there, and neither of these says anything about the rest.
            let there = |n: usize| n.min(PAGE);
            let says = linux(host::SYS_READ, [zero, at, len]);
            assert_eq!(
                says,
                ours(got.map(|all| there(all.len()))),
                "read, {len:#x} bytes at {at:#x}"
            );

            let got = arg(at).buffer_of_getrandom(arg(len));
            let says = linux(host::SYS_GETRANDOM, [at, len, 0]);
            assert_eq!(
                says,
                ours(got.map(|all| there(all.len()))),
                "getrandom, {len:#x} bytes at {at:#x}"
            );
        }
    }
}
/// If there isn't room for `.`, that is EINVAL. The upper half of the length counts for nothing.
#[test]
fn linux_reads_the_room_for_names_as_we_do() {
    let (folder, room) = (File::open("/").expect("everybody's"), Room::new());
    let fd = folder.as_raw_fd() as u64;
    let least = EntryHead::whole(1);
    let half = 1 << 31;
    let lengths = [
        0,
        least as u64 - 1,
        least as u64,
        half - 1,
        half,
        half + PAGE as u64,
        HIGH - 1,
        HIGH,
        HIGH | half,
        HIGH | PAGE as u64,
        1 << 63 | PAGE as u64,
        u64::MAX,
    ];
    for len in lengths {
        assert_eq!(linux(host::SYS_LSEEK, [fd, 0, 0]), 0);
        let has_room = arg(room.0).room_for_names(arg(len)).len() >= least;
        let says = linux(host::SYS_GETDENTS64, [fd, room.0, len]);
        if has_room {
            assert!((24..Room::LEN as u64).contains(&says), "room for {len:#x}");
        } else {
            assert_eq!(says, ours(Err(Errno::EINVAL)), "room for {len:#x}");
        }
    }
}
#[test]
fn linux_reads_the_pieces_as_we_do() {
    let (null, room) = (null(), Room::new());
    let (fd, at) = (null.as_raw_fd() as u64, room.0);
    let long = 1 << 45;
    let lists: &[&[(u64, u64)]] = &[
        &[(at, 5)],
        &[(at, 1 << 62)],
        &[(at, u64::MAX)],
        &[(at, 1 << 63)],
        &[(KERNELS, 0)],
        &[(KERNELS, 1)],
        &[(KERNELS, u64::MAX)],
        &[(at, 0), (at, 1 << 62)],
        &[(at, 1 << 62), (at, 0)],
        &[(KERNELS, 0), (at, 1)],
        &[(at, 1), (KERNELS, 0)],
        &[(KERNELS, 1), (at, u64::MAX)],
        &[(at, u64::MAX), (KERNELS, 1)],
        &[(at, long), (at, long)],
        &[(at, 6), (at, long), (at, 3)],
        &[(at, long), (KERNELS, 1)],
        &[(at, long), (at, 1 << 62)],
        &[(at, long), (at, u64::MAX)],
    ];
    for list in lists {
        let of = |&(base, len): &(u64, u64)| Iovec {
            base: Word::from(base),
            len: Word::from(len),
        };
        let all: Vec<_> = list.iter().map(of).collect();
        let got = pieces_of(&all).map(|parts| parts.map(|part| part.len()).sum());
        let place = all.as_ptr().expose_provenance() as u64;
        let says = linux(host::SYS_WRITEV, [fd, place, all.len() as u64]);
        assert_eq!(says, ours(got), "{list:x?}");
        let says = linux(host::SYS_READV, [fd, place, all.len() as u64]);
        assert_eq!(says, ours(got.map(|_| 0)), "to read: {list:x?}");
    }
}
