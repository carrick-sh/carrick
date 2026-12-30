//! Cross-process RT-signal (sigqueue) probe: parent sigqueue()s SIGRTMIN+payload
//! to a forked child; the child's SA_SIGINFO handler must see si_code==SI_QUEUE
//! (-1) and the si_value payload. macOS has no signals 32-64, so carrick must
//! deliver this via its internal explicit-signal ring (not a host kill).
//! Deterministic: prints rt_code, rt_value, correct=0/1.
use conformance_probes::Child;
use slice5::{block_signal, first, must};
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static CODE: AtomicI32 = AtomicI32::new(0);
static VAL: AtomicI64 = AtomicI64::new(-1);
const PAYLOAD: i64 = 0xCAFE;
extern "C" fn on_rt(_sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    if info.is_null() {
        return;
    }
    // si_code @ offset 8, si_value (sigval) @ offset 24 in the Linux siginfo_t.
    let p = info as *const u8;
    CODE.store(
        unsafe { std::ptr::read_unaligned(p.add(8) as *const i32) },
        Ordering::SeqCst,
    );
    VAL.store(
        unsafe { std::ptr::read_unaligned(p.add(24) as *const i64) },
        Ordering::SeqCst,
    );
}
fn main() {
    first::sigqueue();
    unsafe {
        let rt = libc::SIGRTMIN();
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_rt as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_SIGINFO;
        assert_eq!(libc::sigaction(rt, &sa, std::ptr::null_mut()), 0);
        // The child inherits this, so the signal comes only when it waits for it.
        assert!(block_signal(rt));

        let pid = must(libc::fork());
        if pid == 0 {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::sigsuspend(&none);
            let v = VAL.load(Ordering::SeqCst);
            let c = CODE.load(Ordering::SeqCst);
            println!(
                "rt_code={} rt_value=0x{:x} correct={}",
                c,
                v,
                ((v == PAYLOAD) && (c == -1)) as i32
            );
            libc::_exit(0);
        }
        // Time for it to wait. The signal is right too if it comes before.
        libc::usleep(50_000);
        let val = libc::sigval {
            sival_ptr: PAYLOAD as usize as *mut libc::c_void,
        };
        let sent = libc::sigqueue(pid, rt, val) == 0;
        if !sent {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
        let ended_well = Child::of(pid).ended() == 0;
        println!("rt_sent={sent}");
        println!("rt_child_ended_well={ended_well}");
    }
}
