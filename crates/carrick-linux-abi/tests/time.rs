//! Which times are none: timespec(3type) wants seconds from 0 on, and less than a second of nanoseconds.
use carrick_linux_abi::TimeSpec;
use carrick_wire::{Cursor, WallTime, bytes_of};
use std::time::Duration;

const TIMES: [(u64, u64, bool); 9] = [
    (0, 0, true),
    (0, 1, true),
    (0, 999_999_999, true),
    (0, 1_000_000_000, false),
    (0, 1 << 32, false),
    (0, u64::MAX, false),
    (u64::MAX, 0, false),
    (1 << 63, 0, false),
    (i64::MAX as u64, 0, true),
];
fn time(secs: u64, nanos: u64) -> TimeSpec {
    Cursor::new(bytes_of(&[secs, nanos]))
        .take()
        .expect("two numbers")
}
#[test]
fn a_time_has_less_than_a_second_of_nanoseconds() {
    for (secs, nanos, good) in TIMES {
        let want = good.then(|| Duration::new(secs, nanos as u32));
        assert_eq!(time(secs, nanos).duration(), want, "{secs} s, {nanos} ns");
        if let Some(there) = want {
            assert_eq!(TimeSpec::from(there), time(secs, nanos));
        }
    }
}

/// When a file was written, in nanoseconds since 1970, and as `stat` says it.
const FILES: [(i64, i64, u64); 7] = [
    (0, 0, 0),
    (1_500_000_000, 1, 500_000_000),
    (-1, -1, 999_999_999),
    (-1_000_000_000, -1, 0),
    (-1_500_000_000, -2, 500_000_000),
    (i64::MAX, 9_223_372_036, 854_775_807),
    (i64::MIN, -9_223_372_037, 145_224_192),
];
#[test]
fn a_time_before_1970_counts_forwards_too() {
    for (at, secs, nanos) in FILES {
        let said = TimeSpec::from(WallTime(at));
        assert_eq!(said, time(secs as u64, nanos), "{at} ns");
    }
}
/// It says the same of a file that was written then.
#[test]
#[cfg(target_os = "linux")]
fn linux_counts_forwards_too() {
    use std::{env, fs, os::unix::fs::MetadataExt, process, time::SystemTime};
    let path = env::temp_dir().join(format!("carrick-before-1970-{}", process::id()));
    let file = fs::File::create_new(&path).expect("room for a file");
    // The other two aren't the same on every file system.
    for (at, secs, nanos) in &FILES[..5] {
        let far = Duration::from_nanos(at.unsigned_abs());
        let then = if *at < 0 {
            SystemTime::UNIX_EPOCH - far
        } else {
            SystemTime::UNIX_EPOCH + far
        };
        file.set_modified(then).expect("it's ours");
        let there = file.metadata().expect("std knows it");
        assert_eq!(
            (there.mtime(), there.mtime_nsec() as u64),
            (*secs, *nanos),
            "{at} ns"
        );
    }
    fs::remove_file(path).expect("it's ours")
}

/// `ppoll` says EINVAL to the same ones.
#[test]
#[cfg(target_os = "linux")]
fn linux_refuses_the_same_times() {
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64 as host;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64 as host;
    use carrick_linux_abi::{Fd, FdWord, PollEvents, PollFd};

    fn place<T>(there: &mut T) -> u64 {
        (&raw mut *there).expose_provenance() as u64
    }
    for (secs, nanos, good) in TIMES {
        // It isn't open. That's an answer, so nobody waits.
        let mut one = PollFd {
            fd: FdWord::from(Fd::new(i32::MAX as u64).unwrap()),
            events: PollEvents::NONE,
            revents: PollEvents::NONE,
        };
        let mut time = time(secs, nanos);
        let (one, time) = (place(&mut one), place(&mut time));
        // SAFETY: both are there for as long as the call takes.
        let answer = unsafe { libc::syscall(host::SYS_PPOLL.into(), one, 1u64, time, 0u64, 8u64) };
        let why = std::io::Error::last_os_error().raw_os_error();
        let refused = answer == -1 && why == Some(libc::EINVAL);
        assert!(
            refused != good && (refused || answer == 1),
            "{secs} s, {nanos} ns"
        );
    }
}

#[test]
fn how_long_poll_waits() {
    use carrick_linux_abi::{FromAnyArg, Patience};
    for (raw, want) in [
        (0, Patience::None),
        (1 << 32, Patience::None),
        (5, Patience::For(Duration::from_millis(5))),
        (
            0x7fff_ffff,
            Patience::For(Duration::from_millis(0x7fff_ffff)),
        ),
        (0x8000_0000, Patience::Forever),
        (u64::MAX, Patience::Forever),
    ] {
        assert_eq!(Patience::from_any_arg(raw), want, "{raw:#x} ms");
    }
    assert_eq!(Patience::from(Duration::ZERO), Patience::None);
    let short = Duration::from_nanos(1);
    assert_eq!(Patience::from(short), Patience::For(short));
}
