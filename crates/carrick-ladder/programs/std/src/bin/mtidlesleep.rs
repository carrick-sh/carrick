//! A process whose two threads both sleep, and nothing else runs. Each sleeps for as long as it asked.
//!
//! The old carrick gave up its CPUs when nobody used them and built them again for every tick of its own clock. To count
//! that from outside, both threads used to sleep for 20 s. One second is enough to see that both wake, and not too soon.

use conformance_probes::report;
use std::time::{Duration, Instant};

fn slept_whole() -> bool {
    let start = Instant::now();
    let second = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::nanosleep(&second, std::ptr::null_mut()) };
    rc == 0 && start.elapsed() >= Duration::from_secs(1)
}

fn main() {
    let other = std::thread::spawn(slept_whole);
    report!(
        main_slept_whole = slept_whole(),
        other_slept_whole = other.join().unwrap(),
    );
}
