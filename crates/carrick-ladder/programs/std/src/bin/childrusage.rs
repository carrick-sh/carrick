//! CPU usage belongs to a reaped guest child and becomes the parent's children usage.
use slice5::must;
use std::mem::zeroed;

#[path = "../slice5/mod.rs"]
mod slice5;

unsafe fn cpu_ns() -> i64 {
    let mut now: libc::timespec = zeroed();
    assert_eq!(
        libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut now),
        0
    );
    now.tv_sec * 1_000_000_000 + now.tv_nsec
}

fn main() {
    unsafe {
        let mut before: libc::rusage = zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_CHILDREN, &mut before), 0);
        let child = must(libc::fork());
        assert!(child >= 0);
        if child == 0 {
            let start = cpu_ns();
            let mut value = 1_u64;
            let mut self_usage: libc::rusage = zeroed();
            while (self_usage.ru_utime.tv_sec == 0 && self_usage.ru_utime.tv_usec == 0)
                && cpu_ns() - start < 500_000_000
            {
                for _ in 0..100_000 {
                    value =
                        std::hint::black_box(value.wrapping_mul(1664525).wrapping_add(1013904223));
                }
                assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut self_usage), 0);
            }
            libc::_exit(0);
        }
        let mut status = 0;
        let mut usage: libc::rusage = zeroed();
        assert_eq!(libc::wait4(child, &mut status, 0, &mut usage), child);
        assert_eq!(status, 0);
        let mut after: libc::rusage = zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_CHILDREN, &mut after), 0);
        println!(
            "wait4_utime_positive={}",
            usage.ru_utime.tv_sec > 0 || usage.ru_utime.tv_usec > 0
        );
        println!(
            "children_utime_positive_after_reap={}",
            after.ru_utime.tv_sec > 0 || after.ru_utime.tv_usec > 0
        );
        println!(
            "children_zero_before_reap={}",
            before.ru_utime.tv_sec == 0
                && before.ru_utime.tv_usec == 0
                && before.ru_stime.tv_sec == 0
                && before.ru_stime.tv_usec == 0
        );
    }
}
