//! A reaped child's CPU is charged to the PARENT'S CHILDREN accounts, never to
//! the parent itself.
//!
//! `times(2)` reports the calling process's own CPU in `tms_utime`/`tms_stime` and
//! the summed CPU of its *reaped* children in `tms_cutime`/`tms_cstime`;
//! `getrusage(2)` splits the same way across `RUSAGE_SELF` and `RUSAGE_CHILDREN`.
//! `make`, the shell's `time` and benchmark programs read the children's part.
//!
//! The first child uses 300 ms of CPU. The second one makes system calls until it
//! has used CPU in the kernel, and that must show in the children's SYSTEM time.
//!
//! It prints only orderings and signs, never durations.

use conformance_probes::report;
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

/// Makes system calls until some of the CPU went to the kernel. `getpid` is chosen because it is the cheapest
/// syscall that genuinely enters the kernel on aarch64 Linux: not vDSO-served,
/// no fd or memory state, and nothing for a compiler to elide. Called through
/// `syscall(2)` so glibc's `getpid` caching cannot turn it into a memory read.
/// Linux counts some of it after a few 100,000 calls. After ten million this gives up, and the parent sees that nothing is counted.
fn burn_system() {
    for _ in 0..100 {
        for _ in 0..100_000 {
            must(unsafe { libc::syscall(libc::SYS_getpid) });
        }
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { must(libc::getrusage(libc::RUSAGE_SELF, &mut usage)) };
        if usage.ru_stime.tv_sec > 0 || usage.ru_stime.tv_usec > 0 {
            break;
        }
    }
}

fn children_split_us() -> (i64, i64) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { must(libc::getrusage(libc::RUSAGE_CHILDREN, &mut usage)) } != 0 {
        return (-1, -1);
    }
    (
        usage.ru_utime.tv_sec as i64 * 1_000_000 + usage.ru_utime.tv_usec as i64,
        usage.ru_stime.tv_sec as i64 * 1_000_000 + usage.ru_stime.tv_usec as i64,
    )
}

/// Uses this many milliseconds of CPU.
fn burn_cpu(ms: u64) {
    let start = cpu_ms();
    let mut sink: u64 = 0;
    while cpu_ms().saturating_sub(start) < ms {
        // Enough work per clock read that the syscall/vDSO cost does not
        // dominate, and volatile so it cannot be optimised away.
        for i in 0..20_000_u64 {
            sink = sink.wrapping_add(i).rotate_left(1);
        }
        unsafe { std::ptr::read_volatile(&sink) };
    }
}

fn cpu_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { must(libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts)) };
    (ts.tv_sec as u64) * 1_000 + (ts.tv_nsec as u64) / 1_000_000
}

fn rusage_us(who: libc::c_int) -> i64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(who, &mut usage) } != 0 {
        return -1;
    }
    let user = usage.ru_utime.tv_sec as i64 * 1_000_000 + usage.ru_utime.tv_usec as i64;
    let system = usage.ru_stime.tv_sec as i64 * 1_000_000 + usage.ru_stime.tv_usec as i64;
    user + system
}

fn main() {
    unsafe {
        // Baseline the parent's own CPU before forking, so the comparison is
        // against work this process did, not against zero.
        let self_before_us = rusage_us(libc::RUSAGE_SELF);

        let child = must(libc::fork());
        if child == 0 {
            burn_cpu(300);
            libc::_exit(0);
        }
        if child < 0 {
            report!(fork_ok = false);
            return;
        }

        // The parent does nothing but block in wait4, so every microsecond the
        // child spends must show up in the children ledger and nowhere else.
        let mut status: libc::c_int = 0;
        let reaped = libc::waitpid(child, &mut status, 0);
        let exited_zero = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;

        let mut tms: libc::tms = std::mem::zeroed();
        let times_rc = libc::times(&mut tms);

        let self_after_us = rusage_us(libc::RUSAGE_SELF);
        let children_us = rusage_us(libc::RUSAGE_CHILDREN);
        let self_delta_us = self_after_us - self_before_us;

        let child_ticks = tms.tms_cutime as i64 + tms.tms_cstime as i64;
        let self_ticks = tms.tms_utime as i64 + tms.tms_stime as i64;

        // --- Second child: burn SYSTEM time, so the children ledger's system
        //     half is exercised on its own rather than hidden inside a sum.
        let (_, system_before_us) = children_split_us();
        let syscall_child = must(libc::fork());
        if syscall_child == 0 {
            burn_system();
            libc::_exit(0);
        }
        let mut syscall_status: libc::c_int = 0;
        let reaped_syscall_child = syscall_child > 0
            && libc::waitpid(syscall_child, &mut syscall_status, 0) == syscall_child;
        let (_, system_after_us) = children_split_us();

        report!(
            fork_ok = child > 0,
            reaped_the_child = reaped == child,
            child_exited_zero = exited_zero,
            times_rc_valid = times_rc != -1,
            // Linux: true. The child burned 300ms, so the children ledger must
            // have advanced past zero.
            times_children_nonzero = child_ticks > 0,
            // Linux: true. The parent only forked and blocked in wait4, so its
            // own ledger stays below the child's burn. On the bug the child's
            // CPU is inside the same host process and lands here instead.
            times_self_below_children = self_ticks < child_ticks,
            // Linux: true. Same split through the getrusage spelling.
            rusage_children_nonzero = children_us > 0,
            // Linux: true. RUSAGE_SELF must not absorb the child's burn.
            rusage_self_delta_below_children = self_delta_us < children_us,
            // Linux: true. The syscall-storm child was reaped.
            reaped_syscall_child = reaped_syscall_child,
            // Linux: true. The second child ends once some of its time went to the kernel,
            // so the children SYSTEM ledger must advance on its own. A
            // runtime that reports every child burn as USER — which summing
            // user+system cannot detect — reports false here.
            children_system_advanced = system_after_us > system_before_us,
            // Linux: true. The system half is a real, separately-tracked
            // quantity, not a copy of the user half.
            children_system_nonzero = system_after_us > 0,
        );
    }
}
