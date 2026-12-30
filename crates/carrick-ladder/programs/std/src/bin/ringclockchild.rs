//! A forked child reads the clocks through RAW system calls, as its parent did before. No C library's wrapper is asked, so
//! nothing can answer without the kernel.
//!
//! Linux authority: clock_gettime(2), gettimeofday(2), times(2).
//!
//! The parent and the child each take two samples of raw
//! `clock_gettime(CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_PROCESS_CPUTIME_ID)`,
//! raw `gettimeofday` and raw `times`, burning at least 50 ms of process CPU
//! between them, and print one boolean per bound:
//!   * every call returns 0 (times: not -1) with a normalized field;
//!   * REALTIME and gettimeofday are a Unix time after 2020 and before 2100,
//!     and gettimeofday lies between two reads of REALTIME;
//!   * MONOTONIC advances by at least the CPU burned; REALTIME advances by
//!     MONOTONIC's step within one second. MONOTONIC is read before and after
//!     the others, so it doesn't matter if the machine stands still between;
//!   * PROCESS_CPUTIME advances by at least 50 ms and by no more than
//!     MONOTONIC's step plus one millisecond (one thread cannot outrun the
//!     wall clock);
//!   * `times` user+system advances by at least four 10 ms ticks, and its
//!     elapsed return never goes backwards.
use conformance_probes::{Child, errno, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const NANOS: i128 = 1_000_000_000;
const BURN_NS: i128 = 50_000_000;
const UNIX_2020: i64 = 1_577_836_800;
const UNIX_2100: i64 = 4_102_444_800;

/// One raw `clock_gettime`, or `None` when it failed or returned an
/// unnormalized timespec.
fn raw_clock(clock: libc::clockid_t) -> Option<i128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::syscall(libc::SYS_clock_gettime, clock as libc::c_long, &mut ts) };
    (rc == 0 && (0..NANOS as libc::c_long).contains(&ts.tv_nsec))
        .then(|| i128::from(ts.tv_sec) * NANOS + i128::from(ts.tv_nsec))
}

fn raw_gettimeofday() -> Option<i128> {
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_gettimeofday,
            &mut tv,
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    (rc == 0 && (0..1_000_000).contains(&tv.tv_usec))
        .then(|| i128::from(tv.tv_sec) * NANOS + i128::from(tv.tv_usec) * 1_000)
}

/// Raw `times`: (elapsed ticks, user + system ticks).
fn raw_times() -> Option<(i64, i64)> {
    let mut tms: libc::tms = unsafe { std::mem::zeroed() };
    let elapsed = unsafe { libc::syscall(libc::SYS_times, &mut tms) };
    (elapsed != -1).then(|| (elapsed as i64, (tms.tms_utime + tms.tms_stime) as i64))
}

struct Sample {
    /// Before all the others, and after them.
    monotonic: [i128; 2],
    /// Before `gettimeofday`, and after it.
    realtime: [i128; 2],
    gettimeofday: i128,
    cputime: i128,
    times: (i64, i64),
}

fn sample() -> Option<Sample> {
    let monotonic = raw_clock(libc::CLOCK_MONOTONIC)?;
    let realtime = raw_clock(libc::CLOCK_REALTIME)?;
    let gettimeofday = raw_gettimeofday()?;
    let realtime = [realtime, raw_clock(libc::CLOCK_REALTIME)?];
    let cputime = raw_clock(libc::CLOCK_PROCESS_CPUTIME_ID)?;
    let times = raw_times()?;
    let monotonic = [monotonic, raw_clock(libc::CLOCK_MONOTONIC)?];
    Some(Sample {
        monotonic,
        realtime,
        gettimeofday,
        cputime,
        times,
    })
}

/// Uses `BURN_NS` of CPU. If that clock stands still, it lasts for ever.
fn burn(first: &Sample) -> bool {
    let mut spins = 0u64;
    loop {
        for _ in 0..10_000 {
            spins = std::hint::black_box(spins.wrapping_add(1));
        }
        let Some(cpu) = raw_clock(libc::CLOCK_PROCESS_CPUTIME_ID) else {
            return false;
        };
        if cpu - first.cputime >= BURN_NS {
            return true;
        }
    }
}

/// Print one line per bound, prefixed with `who`.
fn check(who: &str) {
    let Some(first) = sample() else {
        println!("{who}_calls_ok=false errno={}", errno());
        return;
    };
    let burned = burn(&first);
    let Some(second) = sample() else {
        println!("{who}_calls_ok=false errno={}", errno());
        return;
    };
    let unix =
        |ns: i128| (i128::from(UNIX_2020) * NANOS..i128::from(UNIX_2100) * NANOS).contains(&ns);
    // At least, and at most.
    let least = second.monotonic[0] - first.monotonic[1];
    let most = second.monotonic[1] - first.monotonic[0];
    let cpu_step = second.cputime - first.cputime;
    let realtime_step = second.realtime[0] - first.realtime[0];
    // `gettimeofday` has only microseconds.
    let between =
        |one: &Sample| (one.realtime[0] - 1_000..=one.realtime[1]).contains(&one.gettimeofday);
    println!("{who}_calls_ok=true");
    for (name, holds) in [
        (
            "realtime_unix",
            unix(first.realtime[0]) && unix(second.realtime[0]),
        ),
        (
            "gettimeofday_unix",
            unix(first.gettimeofday) && unix(second.gettimeofday),
        ),
        (
            "gettimeofday_is_between_two_of_realtime",
            between(&first) && between(&second),
        ),
        ("burned", burned),
        ("monotonic_advances", most >= BURN_NS),
        (
            "realtime_follows_monotonic",
            (least - NANOS..most + NANOS).contains(&realtime_step),
        ),
        ("cputime_advances", cpu_step >= BURN_NS),
        ("cputime_within_wall", cpu_step <= most + 1_000_000),
        ("times_cpu_advances", second.times.1 - first.times.1 >= 4),
        ("times_elapsed_monotonic", second.times.0 >= first.times.0),
    ] {
        println!("{who}_{name}={holds}");
    }
}

fn main() {
    use std::io::Write;
    check("root");
    let _ = std::io::stdout().flush();
    unsafe {
        let pid = must(libc::fork());
        if pid == 0 {
            check("child");
            let flushed = std::io::stdout().flush().is_ok();
            libc::_exit(if flushed { 0 } else { 5 });
        }
        if pid < 0 {
            println!("fork_errno={}", errno());
            std::process::exit(1);
        }
        let status = Child::of(pid).ended();
        report!(
            child_exited = libc::WIFEXITED(status),
            child_exit = libc::WEXITSTATUS(status),
        );
    }
}
