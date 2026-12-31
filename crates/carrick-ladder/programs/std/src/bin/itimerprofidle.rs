//! ITIMER_PROF CPU-time semantics. A profiler timer must tick while the process
//! consumes CPU, and must not tick while the process is idle in a blocking
//! sleep. So this uses the CPU until the first tick, and then sleeps. It is behind Go runtime/pprof's CPU sample magnitude
//! check: wall-clock timer delivery overcounts idle time.
//!
//! A busy host may take the CPU away right before or after the sleep, and a guest counts that as its own. So nothing here trusts in how
//! little CPU time a few steps use. The process reads that time itself, and a tick is right if there was enough of it.

use slice5::must;
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static PROF_TICKS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_prof(_sig: i32) {
    PROF_TICKS.fetch_add(1, Ordering::SeqCst);
}

fn install_prof_handler() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_prof as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        must(libc::sigaction(libc::SIGPROF, &sa, std::ptr::null_mut()));
    }
}

fn arm_prof(usec: i64) -> i32 {
    let it = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: usec,
        },
        it_value: libc::timeval {
            tv_sec: 0,
            tv_usec: usec,
        },
    };
    unsafe { libc::setitimer(libc::ITIMER_PROF, &it, std::ptr::null_mut()) }
}

fn disarm_prof() {
    let zero = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    unsafe {
        must(libc::setitimer(
            libc::ITIMER_PROF,
            &zero,
            std::ptr::null_mut(),
        ));
    }
}

fn ignore_prof() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_IGN;
        libc::sigemptyset(&mut sa.sa_mask);
        must(libc::sigaction(libc::SIGPROF, &sa, std::ptr::null_mut()));
    }
}

/// What this clock says, in nanoseconds.
fn clock(which: libc::clockid_t) -> i64 {
    unsafe {
        let mut now: libc::timespec = std::mem::zeroed();
        must(libc::clock_gettime(which, &mut now));
        now.tv_sec * 1_000_000_000 + now.tv_nsec
    }
}

/// How much CPU time is left until the next tick, in nanoseconds.
fn left() -> i64 {
    unsafe {
        let mut now: libc::itimerval = std::mem::zeroed();
        must(libc::getitimer(libc::ITIMER_PROF, &mut now));
        (now.it_value.tv_sec * 1_000_000 + now.it_value.tv_usec) * 1_000
    }
}

fn main() {
    install_prof_handler();

    PROF_TICKS.store(0, Ordering::SeqCst);
    let idle_arm_rc = arm_prof(100_000);
    // If the timer never ticks, this lasts for ever.
    while idle_arm_rc == 0 && PROF_TICKS.load(Ordering::SeqCst) == 0 {
        std::hint::spin_loop();
    }
    println!("prof_busy_ticks={}", idle_arm_rc == 0);
    // A sleep's end is fixed as the call begins. If the host takes the CPU before the thread has left it, that time is work and sleep at once.
    // So a sleep with much work proves nothing, and there is a longer one. If sleep counted as work, all three would have as much.
    let mut slept = false;
    let mut is_no_work = false;
    let mut ticks_are_right = true;
    for length in [250_000_000, 500_000_000, 1_000_000_000] {
        let had_worked = clock(libc::CLOCK_PROCESS_CPUTIME_ID);
        let until_a_tick = left();
        PROF_TICKS.store(0, Ordering::SeqCst);
        let req = libc::timespec {
            tv_sec: length / 1_000_000_000,
            tv_nsec: length % 1_000_000_000,
        };
        slept = unsafe { libc::nanosleep(&req, std::ptr::null_mut()) } == 0;
        let ticks = PROF_TICKS.load(Ordering::SeqCst);
        let worked = clock(libc::CLOCK_PROCESS_CPUTIME_ID) - had_worked;
        // Half is enough, because the timer and the clock may count in steps of their own. A sleep that isn't work has nearly nothing.
        ticks_are_right &= ticks == 0 || worked >= until_a_tick / 2;
        is_no_work = slept && worked < length / 2;
        if is_no_work || !ticks_are_right {
            break;
        }
    }
    disarm_prof();
    ignore_prof();

    println!("prof_idle_arm_rc_zero={}", idle_arm_rc == 0);
    println!("prof_idle_slept={slept}");
    println!("prof_idle_is_no_work={is_no_work}");
    println!("prof_idle_no_ticks_without_work={ticks_are_right}");
}
