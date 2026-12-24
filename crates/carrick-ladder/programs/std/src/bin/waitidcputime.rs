//! `waitid(2)` must roll a reaped child's CPU into the parent's child-time
//! totals exactly like `wait4`/`waitpid` does — Linux accounts a reaped child's
//! user/system CPU into `RUSAGE_CHILDREN` and `times()`'s `tms_cutime`/`tms_cstime`
//! regardless of WHICH wait syscall consumed the zombie.
//!
//! The old carrick did that in `wait4` and forgot it in `waitid`.
//!
//! Deterministic-by-design (mirrors `accounting.rs`): absolute CPU times vary
//! per machine and are NEVER printed. Each observation is reduced to a boolean
//! ("RUSAGE_CHILDREN increased after reaping a CPU-burning child"). The two
//! phases share one invariant: reaping a burner — via wait4 OR via waitid —
//! must make the parent's accumulated child CPU strictly increase.
//!
//! Also: `waitid(P_ALL, WNOHANG)` without any children is ECHILD.

use conformance_probes::{Child, must, report};

// waitid raw constants (idtype values / option bits aren't all exposed
// portably on aarch64-musl; waitidspec.rs uses the same literals).
const P_PID: libc::idtype_t = 1;
const P_ALL: libc::idtype_t = 0;
const WEXITED: libc::c_int = 4;
const WNOHANG: libc::c_int = 1;

/// Burn a FIXED amount of user CPU (no wall-clock dependency). Sized — like
/// accounting.rs's burn — so the accrued user time clears the accounting
/// granularity (microsecond `ru_utime`, 10 ms `times` tick) on both Docker and
/// carrick. Pure arithmetic with volatile accumulation: a memory-heavy loop
/// would measure carrick's fault-per-access guest memory, not the syscall.
fn burn_cpu(iters: u64) -> u64 {
    let mut acc: u64 = 1;
    for _ in 0..iters {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
        acc ^= acc >> 17;
    }
    acc
}

/// Total accumulated child user+system CPU (microseconds) as reported through
/// getrusage(RUSAGE_CHILDREN). On carrick this is sourced purely from the
/// child-time accumulators that wait4/waitid feed; on Linux it is the kernel's
/// reaped-child rollup. Either way it only moves when a child is reaped.
fn children_cpu_us() -> u64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut ru) } != 0 {
        return 0;
    }
    let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    us(ru.ru_utime) + us(ru.ru_stime)
}

/// Fork a child that burns CPU then exits 0. Returns the child pid.
unsafe fn spawn_burner() -> i32 {
    let pid = must(libc::fork());
    if pid == 0 {
        std::hint::black_box(burn_cpu(80_000_000));
        libc::_exit(0);
    }
    pid
}

/// Reap `pid` with waitid. True if it ended with 0.
unsafe fn waitid_reap(pid: i32) -> bool {
    let mut si: libc::siginfo_t = std::mem::zeroed();
    let rc = libc::waitid(P_PID, pid as libc::id_t, &mut si, WEXITED);
    rc == 0 && si.si_pid() == pid && si.si_code == libc::CLD_EXITED && si.si_status() == 0
}

fn main() {
    unsafe {
        // The control: with wait4.
        let before_a = children_cpu_us();
        let c1 = spawn_burner();
        let reaped_a = Child::of(c1).ended() == 0;
        let after_a = children_cpu_us();
        report!(
            wait4_reap_ok = reaped_a,
            wait4_child_added_cpu = after_a > before_a,
        );

        // The same with waitid, and only this child's time counts.
        let before_b = children_cpu_us();
        let c2 = spawn_burner();
        let reaped_b = waitid_reap(c2);
        let after_b = children_cpu_us();
        report!(
            waitid_reap_ok = reaped_b,
            waitid_child_added_cpu = after_b > before_b,
        );

        let mut si: libc::siginfo_t = std::mem::zeroed();
        let rc_c = libc::waitid(P_ALL, 0, &mut si, WEXITED | WNOHANG);
        let er = if rc_c == -1 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        report!(
            no_children_rc_neg_one = rc_c == -1,
            no_children_errno_echild = er == libc::ECHILD,
        );
    }
}
