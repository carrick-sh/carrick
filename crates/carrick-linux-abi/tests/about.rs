//! What a program can ask of a file beside its bytes. Linux is asked the same below.
use carrick_linux_abi::*;
use carrick_wire::bytes_of;

const HIGH: u64 = 1 << 32;
/// Each bit alone, some together, and with something in the upper half, where nobody looks.
fn some_flags() -> impl Iterator<Item = u64> {
    let some = [0, 0x100, 0x1100, 0x6000, 0x6100, 0x7900, 0x1300, 0x101];
    let all = some.into_iter().chain((0..32).map(|bit| 1 << bit));
    all.flat_map(|low| [low, HIGH | low, 0x100 << 32 | low])
}
/// The flags that a call knows, and what it makes of some.
type Knows = (&'static str, u64, fn(u64) -> Option<PathFlags>);
const CALLS: [Knows; 3] = [
    ("newfstatat", 0x7900, |raw| {
        StatFlags::from_arg(raw).map(|StatFlags(path)| path)
    }),
    ("statx", 0x7900, |raw| {
        StatxFlags::from_arg(raw).map(|StatxFlags(path)| path)
    }),
    ("faccessat2", 0x1300, |raw| {
        AccessFlags::from_arg(raw).map(|AccessFlags(path)| path)
    }),
];
/// Whether Linux takes them.
fn is_known(call: &str, known: u64, raw: u64) -> bool {
    let low = raw & 0xffff_ffff;
    low & !known == 0 && !(call == "statx" && low & 0x6000 == 0x6000)
}
#[test]
fn each_call_knows_its_own_flags_of_a_path() {
    for (call, known, read) in CALLS {
        for raw in some_flags() {
            let want = is_known(call, known, raw).then_some(PathFlags {
                follow: raw & 0x100 == 0,
                may_be_empty: raw & 0x1000 != 0,
            });
            assert_eq!(read(raw), want, "{call} with {raw:#x}");
        }
    }
    assert_eq!(StatFlags::from_arg(0), Some(StatFlags(PathFlags::NONE)));
}
/// link(2): its flag for a link is another one, and says the opposite. An empty path may be there too, and it knows nothing else.
#[test]
fn linkat_follows_only_if_asked() {
    for raw in some_flags() {
        let known = raw & 0xffff_ffff & !0x1400 == 0;
        let want = known.then_some(LinkFlags(PathFlags {
            follow: raw & 0x400 != 0,
            may_be_empty: raw & 0x1000 != 0,
        }));
        assert_eq!(LinkFlags::from_arg(raw), want, "linkat with {raw:#x}");
    }
    assert_eq!(LinkFlags::from_arg(0), Some(LinkFlags::NONE));
}
/// access(2): `X_OK` is 1, `W_OK` 2 and `R_OK` 4, and 0 is only whether it's there.
#[test]
fn what_access_asks() {
    for raw in 0..64 {
        let wanted = (raw < 8).then_some(Wanted {
            read: raw & 4 != 0,
            write: raw & 2 != 0,
            run: raw & 1 != 0,
        });
        assert_eq!(Wanted::from_arg(raw), wanted, "mode {raw}");
        assert_eq!(Wanted::from_arg(HIGH | raw), wanted, "mode {raw}, and more");
    }
    assert_eq!(Wanted::from_arg(1 << 31), None);
    assert_eq!(Wanted::from_arg(1), Some(Wanted::RUN));
    assert_eq!(Wanted::from_arg(0), Some(Wanted::default()));
}
#[test]
fn what_a_mode_says_of_the_kind() {
    let all = [FileKind::File, FileKind::Folder, FileKind::Link];
    let all = all.map(|kind| (kind, Mode(0o4755).of_a(kind)));
    for (kind, _) in all {
        for (other, mode) in all {
            assert_eq!(mode.is_a(kind), kind == other, "{mode:?} is {kind:?}")
        }
    }
}
/// What is in it says nothing, so nobody keeps it. Only the highest bit is wrong.
#[test]
fn a_mask_is_any_but_the_reserved_bit() {
    for (raw, good) in [
        (0, true),
        (0x7ff, true),
        (0x7fff_ffff, true),
        (1 << 31, false),
        (u64::MAX, false),
        (HIGH, true),
        (1 << 63, true),
    ] {
        assert_eq!(StatxMask::from_arg(raw).is_some(), good, "{raw:#x}")
    }
}
const ADVICE: [(u64, bool); 7] = [
    (0, true),
    (5, true),
    (6, false),
    (7, false),
    (HIGH | 3, true),
    (1 << 31, false),
    (u64::MAX, false),
];
#[test]
fn there_are_six_kinds_of_advice() {
    for (raw, good) in ADVICE {
        assert_eq!(FileAdvice::from_arg(raw).is_some(), good, "advice {raw:#x}")
    }
}
#[test]
fn what_ioctl_is_asked() {
    for (raw, want) in [
        (0x5450, Some(Control::CloseOnExec(CloseOnExec(false)))),
        (0x5451, Some(Control::CloseOnExec(CloseOnExec(true)))),
        (HIGH | 0x5421, Some(Control::Nonblocking)),
        (0x541b, Some(Control::Ready)),
        (0x5452, Some(Control::Another)),
        // FS_IOC_GETFSUUID, and five that keep blocks for a file or clear some.
        (0x8011_1500, Some(Control::Another)),
        (0x4030_5828, Some(Control::Another)),
        (0x4030_5829, Some(Control::Another)),
        (0x4030_582a, Some(Control::Another)),
        (0x4030_582b, Some(Control::Another)),
        (0x4030_5839, Some(Control::Another)),
        // TCGETS and TIOCGWINSZ: whoever asks whether this is a terminal.
        (0x5401, None),
        (0x5413, None),
        (0, None),
        (u64::MAX, None),
    ] {
        assert_eq!(Control::from_arg(raw), want, "{raw:#x}")
    }
    // Behind the end of a file it's less than 0, and of a large file it's what is left of it.
    for (count, said) in [
        (7, 7),
        (-7, -7_i32 as u32),
        (1 << 32 | 5, 5),
        (1 << 31, 1 << 31),
    ] {
        assert_eq!(
            bytes_of(&ControlNumber::new(count)),
            bytes_of(&said),
            "{count} bytes"
        )
    }
    for (count, on) in [(0, false), (1, true), (-1, true), (1 << 31, true)] {
        assert_eq!(ControlNumber::new(count).is_on(), on, "{count}")
    }
}

/// `each_kind_is_linuxs` has all kinds as Linux says them. Whatever is more than 16 bits is no mode, on any host.
#[test]
fn a_mode_has_no_more_bits() {
    assert_eq!(Mode(0o100_644).kind(), Some(FileKind::File));
    for more in 16..32 {
        let mode = 0o100_644 | 1 << more;
        assert_eq!(Mode(mode).kind(), None, "{mode:#o}");
    }
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64 as host;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64 as host;
    use std::{fs::File, io, os::fd::AsRawFd};

    /// The error, or 0.
    fn ask<const N: usize>(call: u32, args: [u64; N]) -> i32 {
        let mut all = [0; 6];
        all[..N].copy_from_slice(&args);
        let [a, b, c, d, e, f] = all;
        // SAFETY: whoever asks passes places that are there for as long as the call takes, or null.
        match unsafe { libc::syscall(call.into(), a, b, c, d, e, f) } {
            -1 => io::Error::last_os_error().raw_os_error().expect("a reason"),
            _ => 0,
        }
    }
    #[test]
    fn linux_knows_the_same_flags_modes_and_masks() {
        let mut room = [0u64; 64];
        let to = (&raw mut room).expose_provenance() as u64;
        let root = c"/".as_ptr().expose_provenance() as u64;
        let here = libc::AT_FDCWD as u64;
        for (call, known, _) in CALLS {
            for raw in some_flags() {
                let said = match call {
                    "newfstatat" => ask(host::SYS_NEWFSTATAT, [here, root, to, raw]),
                    "statx" => ask(host::SYS_STATX, [here, root, raw, 0x7ff, to]),
                    _ => ask(host::SYS_FACCESSAT2, [here, root, 0, raw]),
                };
                let want = [libc::EINVAL, 0][usize::from(is_known(call, known, raw))];
                assert_eq!(said, want, "{call} with {raw:#x}")
            }
        }
        for mode in (0..32).map(|bit| 1 << bit).chain([0, 7, 8, HIGH, HIGH | 8]) {
            let refuses = ask(host::SYS_FACCESSAT, [here, root, mode]) == libc::EINVAL;
            assert_eq!(refuses, Wanted::from_arg(mode).is_none(), "mode {mode:#x}")
        }
        for mask in (0..64).map(|bit| 1 << bit) {
            let refuses = ask(host::SYS_STATX, [here, root, 0, mask, to]) == libc::EINVAL;
            assert_eq!(
                refuses,
                StatxMask::from_arg(mask).is_none(),
                "mask {mask:#x}"
            )
        }
        let null = File::open("/dev/null").expect("everybody's");
        for (advice, good) in ADVICE {
            let said = ask(host::SYS_FADVISE64, [null.as_raw_fd() as u64, 0, 0, advice]);
            assert_eq!(
                said,
                [libc::EINVAL, 0][usize::from(good)],
                "advice {advice:#x}"
            )
        }
    }
    /// Among the numbers of terminals, where `ioctl` has those that every file knows, and the two lowest. The others would
    /// change something, or freeze a whole file system.
    #[test]
    fn linux_knows_no_other_question() {
        let (reading, writing) = io::pipe().expect("a pipe");
        let own = File::open(env!("CARGO_MANIFEST_PATH")).expect("our own");
        let folder = File::open("/").expect("a folder");
        let null = File::open("/dev/null").expect("everybody's");
        let all = [
            reading.as_raw_fd(),
            writing.as_raw_fd(),
            own.as_raw_fd(),
            folder.as_raw_fd(),
            null.as_raw_fd(),
        ];
        let mut known = 0;
        for what in (0..16).chain(0x5400..0x5500_u64) {
            // Null is no place, so nothing is written, and only close-on-exec changes.
            let said = all.map(|fd| ask(host::SYS_IOCTL, [fd as u64, what, 0]));
            if said.iter().any(|why| *why != libc::ENOTTY) {
                known += 1;
                let ours = Control::from_arg(what);
                assert!(ours.is_some(), "{what:#x}, and Linux says {said:?}")
            }
        }
        assert!(known > 5, "it knows only {known}")
    }
}
