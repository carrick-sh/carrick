//! `alarm(2)` and `setitimer(ITIMER_REAL)` return-value semantics:
//! `alarm` returns seconds remaining on any previous alarm (0 when none),
//! `alarm(0)` cancels, and large values (`INT_MAX`) round-trip through
//! `ITIMER_REAL` without truncation.

use conformance_probes::must;

fn main() {
    unsafe {
        let r0 = libc::alarm(300);
        let r1 = libc::alarm(0);
        let big = (u32::MAX / 4) as libc::c_uint;
        let r2 = libc::alarm(big);
        let r3 = libc::alarm(0);
        println!("fresh_alarm_returns_zero={}", r0 == 0);
        println!("cancel_returns_remaining={}", r1 == 300);
        println!("big_alarm_returns_zero={}", r2 == 0);
        println!("big_cancel_exact={}", r3 == big);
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
        let rc0 = must(libc::setitimer(
            libc::ITIMER_REAL,
            &arm,
            std::ptr::null_mut(),
        ));
        let mut old: libc::itimerval = std::mem::zeroed();
        let disarm: libc::itimerval = std::mem::zeroed();
        let rc1 = must(libc::setitimer(libc::ITIMER_REAL, &disarm, &mut old));
        println!("setitimer_arm_ok={}", rc0 == 0);
        println!("setitimer_disarm_ok={}", rc1 == 0);
        println!(
            "old_value_sec_intmax={}",
            (2_147_483_645..=2_147_483_647).contains(&old.it_value.tv_sec)
        );
        println!(
            "old_value_usec_range={}",
            (0..1_000_000).contains(&old.it_value.tv_usec)
        );
    }
}
