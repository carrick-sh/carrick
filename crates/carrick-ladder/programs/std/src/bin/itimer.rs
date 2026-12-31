//! Interval-timer probe: `setitimer(2)` / `getitimer(2)` delivery of
//! `SIGALRM`, `SIGVTALRM`, and `SIGPROF` to a busy-waiting process (no
//! syscalls in the spin loop), and `ITIMER_REAL` in a forked child.
//!
//! Spins until the expected signals arrive with no wall-clock timeout of its
//! own, so a lost signal hangs rather than turning into a slow-machine flake.

use conformance_probes::{Child, must};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNT: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_timer(_sig: i32) {
    COUNT.fetch_add(1, Ordering::SeqCst);
}

fn install_handler(sig: i32) {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_timer as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        must(libc::sigemptyset(&mut sa.sa_mask));
        must(libc::sigaction(sig, &sa, std::ptr::null_mut()));
    }
}

fn arm(which: i32, usec: i64) -> i32 {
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
    unsafe { must(libc::setitimer(which, &it, std::ptr::null_mut())) }
}

fn disarm(which: i32) {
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
        must(libc::setitimer(which, &zero, std::ptr::null_mut()));
    }
}

/// Busy-waits (no syscalls) until `target` timer signals have arrived.
fn busy_wait_for(target: u32) {
    while COUNT.load(Ordering::SeqCst) < target {
        std::hint::spin_loop();
    }
}

fn main() {
    // 1. ITIMER_REAL -> SIGALRM delivered while busy-waiting.
    install_handler(libc::SIGALRM);
    COUNT.store(0, Ordering::SeqCst);
    let rc = arm(libc::ITIMER_REAL, 2000);
    busy_wait_for(3);
    disarm(libc::ITIMER_REAL);
    println!("itimer_real_arm_rc={rc}");

    // 2. getitimer readback: armed positive + interval kept, then disarmed zero.
    {
        let it = libc::itimerval {
            it_interval: libc::timeval {
                tv_sec: 7,
                tv_usec: 0,
            },
            it_value: libc::timeval {
                tv_sec: 7,
                tv_usec: 0,
            },
        };
        unsafe {
            must(libc::setitimer(
                libc::ITIMER_REAL,
                &it,
                std::ptr::null_mut(),
            ))
        };
        let mut got = MaybeUninit::<libc::itimerval>::uninit();
        let grc = unsafe { must(libc::getitimer(libc::ITIMER_REAL, got.as_mut_ptr())) };
        let got = unsafe { got.assume_init() };
        let armed_value_positive = got.it_value.tv_sec > 0 || got.it_value.tv_usec > 0;
        let interval_kept = got.it_interval.tv_sec == 7;
        disarm(libc::ITIMER_REAL);
        let mut z = MaybeUninit::<libc::itimerval>::uninit();
        unsafe { must(libc::getitimer(libc::ITIMER_REAL, z.as_mut_ptr())) };
        let z = unsafe { z.assume_init() };
        let disarmed_zero = z.it_value.tv_sec == 0 && z.it_value.tv_usec == 0;
        println!(
            "getitimer rc={grc} armed_positive={armed_value_positive} interval_kept={interval_kept} disarmed_zero={disarmed_zero}"
        );
    }

    // 3. ITIMER_VIRTUAL -> SIGVTALRM and ITIMER_PROF -> SIGPROF while spinning.
    for (name, which, sig) in [
        ("virtual", libc::ITIMER_VIRTUAL, libc::SIGVTALRM),
        ("prof", libc::ITIMER_PROF, libc::SIGPROF),
    ] {
        install_handler(sig);
        COUNT.store(0, Ordering::SeqCst);
        let rc = arm(which, 2000);
        busy_wait_for(2);
        disarm(which);
        println!("itimer_{name}_arm_rc={rc}");
    }

    // 4. Forked child arms ITIMER_REAL and busy-waits for 3 firings.
    install_handler(libc::SIGALRM);
    let child_ok = unsafe {
        let pid = must(libc::fork());
        if pid == 0 {
            COUNT.store(0, Ordering::SeqCst);
            arm(libc::ITIMER_REAL, 2000);
            busy_wait_for(3);
            disarm(libc::ITIMER_REAL);
            libc::_exit(0);
        }
        let status = Child::of(pid).ended();
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    };
    println!("itimer_fork_child_delivered={child_ok}");
}
