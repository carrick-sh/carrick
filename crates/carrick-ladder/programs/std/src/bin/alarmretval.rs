//! `alarm(2)` and `setitimer(ITIMER_REAL)` return-value semantics:
//! `alarm` returns seconds remaining on any previous alarm (0 when none),
//! `alarm(0)` cancels, and large values (`INT_MAX`) round-trip through
//! `ITIMER_REAL` without truncation.

use conformance_probes::must;
use std::time::{Duration, Instant};

fn main() {
    unsafe {
        let t0 = Instant::now();
        let r0 = libc::alarm(300);
        let r1 = libc::alarm(0);
        let dt1 = (t0.elapsed() + Duration::from_millis(500)).as_secs() as u32;

        let big = (u32::MAX / 4) as libc::c_uint;
        let t1 = Instant::now();
        let r2 = libc::alarm(big);
        let r3 = libc::alarm(0);
        let dt2 = (t1.elapsed() + Duration::from_millis(500)).as_secs() as u32;

        println!("fresh_alarm_returns_zero={}", r0 == 0);
        println!(
            "cancel_returns_remaining={}",
            r1 <= 300 && 300 - r1 <= dt1
        );
        println!("big_alarm_returns_zero={}", r2 == 0);
        println!("big_cancel_exact={}", r3 <= big && big - r3 <= dt2);
    }
    setitimer_roundtrip();
}

fn setitimer_roundtrip() {
    unsafe {
        let arm = libc::itimerval {
            it_interval: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            it_value: libc::timeval {
                tv_sec: 2_147_483_647,
                tv_usec: 0,
            },
        };
        let t = Instant::now();
        let rc0 = must(libc::setitimer(
            libc::ITIMER_REAL,
            &arm,
            std::ptr::null_mut(),
        ));
        let mut old: libc::itimerval = std::mem::zeroed();
        let disarm: libc::itimerval = std::mem::zeroed();
        let rc1 = must(libc::setitimer(libc::ITIMER_REAL, &disarm, &mut old));
        let dt = t.elapsed().as_secs() as i64;
        println!("setitimer_arm_ok={}", rc0 == 0);
        println!("setitimer_disarm_ok={}", rc1 == 0);
        println!(
            "old_value_sec_intmax={}",
            old.it_value.tv_sec <= 2_147_483_647 && 2_147_483_647 - old.it_value.tv_sec <= dt + 1
        );
        println!(
            "old_value_usec_range={}",
            (0..1_000_000).contains(&old.it_value.tv_usec)
        );
    }
}
