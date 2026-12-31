//! Time / clock probe. Exercises clock_gettime/clock_getres/nanosleep/
//! clock_nanosleep/gettimeofday/times/getrusage/time syscalls and prints one
//! labelled line per observation.
//!
//! Deterministic only: NEVER print actual times, dates, durations, or tick
//! values — they vary per run. Print only relationships, booleans, and errnos
//! so the output is byte-identical across two runs on the same machine.

use std::mem::MaybeUninit;

/// Whether a sleep of a millisecond that began then has lasted that long.
fn a_millisecond_since(began: std::time::Instant) -> bool {
    began.elapsed() >= std::time::Duration::from_millis(1)
}

fn main() {
    // clock_gettime for several clocks: rc==0 and time > 0 (seconds or nanoseconds).
    for (name, id) in [
        ("realtime", libc::CLOCK_REALTIME),
        ("monotonic", libc::CLOCK_MONOTONIC),
        ("boottime", libc::CLOCK_BOOTTIME),
        ("process_cputime", libc::CLOCK_PROCESS_CPUTIME_ID),
    ] {
        let mut ts = MaybeUninit::<libc::timespec>::uninit();
        let rc = unsafe { libc::clock_gettime(id, ts.as_mut_ptr()) };
        if rc != 0 {
            println!("clock_gettime_{}=ERR:{}", name, errno());
        } else {
            let ts = unsafe { ts.assume_init() };
            let positive = ts.tv_sec > 0 || (ts.tv_sec == 0 && ts.tv_nsec > 0);
            println!("clock_gettime_{} rc={} positive={}", name, rc, positive);
        }
    }

    // Two successive CLOCK_MONOTONIC reads are non-decreasing (boolean).
    {
        let mut a = MaybeUninit::<libc::timespec>::uninit();
        let mut b = MaybeUninit::<libc::timespec>::uninit();
        let r1 = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, a.as_mut_ptr()) };
        let r2 = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, b.as_mut_ptr()) };
        if r1 != 0 || r2 != 0 {
            println!("clock_monotonic_nondecreasing=ERR:{}", errno());
        } else {
            let a = unsafe { a.assume_init() };
            let b = unsafe { b.assume_init() };
            let nondecreasing = (b.tv_sec, b.tv_nsec) >= (a.tv_sec, a.tv_nsec);
            println!("clock_monotonic_nondecreasing={}", nondecreasing);
        }
    }

    // CLOCK_BOOTTIME >= CLOCK_MONOTONIC: BOOTTIME counts suspend time on top of
    // MONOTONIC, so it is never behind. (Read MONOTONIC first so any elapsed
    // time during the two calls only helps the >= hold.) This invariant holds
    // on Linux and on carrick (which sources MONOTONIC from CLOCK_UPTIME_RAW
    // and BOOTTIME from the sleep-inclusive host CLOCK_MONOTONIC).
    {
        let mut m = MaybeUninit::<libc::timespec>::uninit();
        let mut bt = MaybeUninit::<libc::timespec>::uninit();
        let r1 = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, m.as_mut_ptr()) };
        let r2 = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, bt.as_mut_ptr()) };
        if r1 != 0 || r2 != 0 {
            println!("clock_boottime_ge_monotonic=ERR:{}", errno());
        } else {
            let m = unsafe { m.assume_init() };
            let bt = unsafe { bt.assume_init() };
            let ge = (bt.tv_sec, bt.tv_nsec) >= (m.tv_sec, m.tv_nsec);
            println!("clock_boottime_ge_monotonic={ge}");
        }
    }

    // clock_getres for REALTIME/MONOTONIC: res > 0 and <= 1 second (booleans).
    for (name, id) in [
        ("realtime", libc::CLOCK_REALTIME),
        ("monotonic", libc::CLOCK_MONOTONIC),
    ] {
        let mut res = MaybeUninit::<libc::timespec>::uninit();
        let rc = unsafe { libc::clock_getres(id, res.as_mut_ptr()) };
        if rc != 0 {
            println!("clock_getres_{}=ERR:{}", name, errno());
        } else {
            let res = unsafe { res.assume_init() };
            let positive = res.tv_sec > 0 || res.tv_nsec > 0;
            let at_most_one_sec = res.tv_sec < 1 || (res.tv_sec == 1 && res.tv_nsec == 0);
            println!(
                "clock_getres_{} positive={} le_one_sec={}",
                name, positive, at_most_one_sec
            );
        }
    }

    // nanosleep 1ms: rc==0, returned without EINTR, and not too early.
    {
        let req = libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        let mut rem = MaybeUninit::<libc::timespec>::uninit();
        let began = std::time::Instant::now();
        let rc = unsafe { libc::nanosleep(&req, rem.as_mut_ptr()) };
        if rc != 0 {
            let e = errno();
            println!("nanosleep rc=-1 errno={} no_eintr={}", e, e != libc::EINTR);
        } else {
            println!("nanosleep rc={} no_eintr=true", rc);
            println!("nanosleep_waited={}", a_millisecond_since(began));
        }
    }

    // clock_nanosleep(CLOCK_MONOTONIC, 0, 1ms): print rc.
    {
        let req = libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        let began = std::time::Instant::now();
        let rc =
            unsafe { libc::clock_nanosleep(libc::CLOCK_MONOTONIC, 0, &req, std::ptr::null_mut()) };
        // clock_nanosleep returns the error number directly (0 on success).
        println!("clock_nanosleep rc={}", rc);
        println!("clock_nanosleep_waited={}", a_millisecond_since(began));
    }

    // gettimeofday: rc and tv_sec>0 (boolean).
    {
        let mut tv = MaybeUninit::<libc::timeval>::uninit();
        let rc = unsafe { libc::gettimeofday(tv.as_mut_ptr(), std::ptr::null_mut()) };
        if rc != 0 {
            println!("gettimeofday=ERR:{}", errno());
        } else {
            let tv = unsafe { tv.assume_init() };
            println!("gettimeofday rc={} sec_positive={}", rc, tv.tv_sec > 0);
        }
    }

    // times(): rc>=0 (boolean). Do NOT print tick values.
    {
        let mut buf = MaybeUninit::<libc::tms>::uninit();
        let rc = unsafe { libc::times(buf.as_mut_ptr()) };
        if rc == -1 {
            println!("times=ERR:{}", errno());
        } else {
            println!("times rc_nonneg={}", rc >= 0);
        }
    }

    // getrusage(RUSAGE_SELF): rc==0 and ru_maxrss >= 0 (boolean). No values.
    {
        let mut ru = MaybeUninit::<libc::rusage>::uninit();
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
        if rc != 0 {
            println!("getrusage=ERR:{}", errno());
        } else {
            let ru = unsafe { ru.assume_init() };
            println!("getrusage rc={} maxrss_nonneg={}", rc, ru.ru_maxrss >= 0);
        }
    }

    // time(NULL): result > 1_700_000_000 (fixed past epoch; deterministic).
    {
        let t = unsafe { libc::time(std::ptr::null_mut()) };
        if t == -1 {
            println!("time=ERR:{}", errno());
        } else {
            println!("time_after_2023={}", t > 1_700_000_000);
        }
    }

    // DYNAMIC posix CPU-clock ids. clock_getcpuclockid(0,&id) returns a dynamic
    // (negative) per-PROCESS clock id; pthread_getcpuclockid(self,&id) returns a
    // dynamic per-THREAD id. clock_gettime() on either must succeed (rc==0) —
    // carrick previously only matched the STATIC CLOCK_* constants and rejected
    // these with EINVAL (CPython test_time.test_pthread_getcpuclockid). We print
    // only booleans: the getcpuclockid rc, that the id is dynamic (negative),
    // and that clock_gettime on it succeeds. (The actual time value is omitted —
    // it is not deterministic.)
    {
        let mut id: libc::clockid_t = 0;
        let rc = unsafe { libc::clock_getcpuclockid(0, &mut id) };
        if rc != 0 {
            println!("getcpuclockid_process=ERR:{}", rc);
        } else {
            let mut ts = MaybeUninit::<libc::timespec>::uninit();
            let g = unsafe { libc::clock_gettime(id, ts.as_mut_ptr()) };
            println!(
                "getcpuclockid_process rc=0 dynamic={} gettime_ok={}",
                (id as i64) < 0,
                g == 0
            );
        }
    }
    {
        let mut id: libc::clockid_t = 0;
        let rc = unsafe { pthread_getcpuclockid(libc::pthread_self(), &mut id) };
        if rc != 0 {
            println!("pthread_getcpuclockid_thread=ERR:{}", rc);
        } else {
            let mut ts = MaybeUninit::<libc::timespec>::uninit();
            let g = unsafe { libc::clock_gettime(id, ts.as_mut_ptr()) };
            println!(
                "pthread_getcpuclockid_thread rc=0 dynamic={} gettime_ok={}",
                (id as i64) < 0,
                g == 0
            );
        }
    }
}

// pthread_getcpuclockid is not bound by the libc crate for linux targets, so
// declare just this symbol (resolved by musl at link time). It fills *clk_id
// with the calling thread's dynamic per-thread CPU-clock id.
unsafe extern "C" {
    fn pthread_getcpuclockid(thread: libc::pthread_t, clk_id: *mut libc::clockid_t) -> libc::c_int;
}

/// Current errno value.
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}
