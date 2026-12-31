//! `rt_sigtimedwait(2)` interruption semantics:
//! 1. Empty-set wait interrupted by an unblocked caught signal -> handler runs, `EINTR`.
//! 2. Blocked wait-set signal dequeued with `si_code == SI_USER` and `si_pid == child`.
//! 3. Bounded empty-set wait with nothing pending -> `EAGAIN` after the full timeout.
//! 4. Default-ignored `SIGCHLD` from a dying child neither interrupts the wait nor shortens it.
//! 5. Blocked RT signal from an already-reaped child dequeued with `si_signo`, `si_code`, `si_pid`.
//! 6. Bad `siginfo_t` pointer when a wait-set signal arrives -> `EFAULT`.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{Child, errno, must};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static USR1_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_usr1(_sig: i32) {
    USR1_HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe fn rt_sigtimedwait(set: u64, timeout: Option<Duration>) -> (i64, i32) {
    let ts = timeout.map(|d| libc::timespec {
        tv_sec: d.as_secs() as i64,
        tv_nsec: d.subsec_nanos() as i64,
    });
    let ts_ptr = match &ts {
        Some(t) => t as *const libc::timespec,
        None => core::ptr::null(),
    };
    let rc = libc::syscall(
        libc::SYS_rt_sigtimedwait,
        &set as *const u64,
        core::ptr::null_mut::<libc::c_void>(),
        ts_ptr,
        8usize,
    ) as i64;
    (rc, if rc < 0 { errno() } else { 0 })
}

/// Returns true iff `pid` is currently blocked in `rt_sigtimedwait` according to
/// `/proc/<pid>/syscall` (so a delay in an earlier syscall never triggers an early signal).
/// Exits the child immediately if the parent is gone or has already reached `wait4`.
unsafe fn in_sigtimedwait(pid: i32) -> bool {
    let path = format!("/proc/{pid}/syscall\0");
    let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY);
    if fd < 0 {
        libc::_exit(1);
    }
    let mut buf = [0u8; 64];
    let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
    must(libc::close(fd));
    if n < 0 {
        libc::_exit(1);
    }
    if n == 0 {
        return false;
    }
    let line = &buf[..n as usize];
    let wait4 = format!("{} ", libc::SYS_wait4);
    if line.starts_with(wait4.as_bytes()) {
        libc::_exit(0);
    }
    let want = format!("{} ", libc::SYS_rt_sigtimedwait);
    line.starts_with(want.as_bytes())
}

/// Spawns a child that waits until the parent is sleeping in `rt_sigtimedwait`,
/// then sends `sig` (if nonzero) and exits.
unsafe fn fork_when_sleeping(sig: i32) -> (i32, Child) {
    let ppid = must(libc::getpid());
    let pid = must(libc::fork());
    if pid == 0 {
        loop {
            if in_sigtimedwait(ppid) && in_sigtimedwait(ppid) {
                break;
            }
            std::thread::yield_now();
        }
        if sig != 0 {
            must(libc::kill(ppid, sig));
        }
        libc::_exit(0);
    }
    (pid, Child::of(pid))
}

fn main() {
    unsafe {
        // Under Yama (Ubuntu / GitHub runners), a child may not read its
        // parent's /proc/<ppid>/syscall unless the parent allows it.
        const PR_SET_PTRACER: libc::c_int = 0x5961_6d61;
        let prc = libc::prctl(PR_SET_PTRACER, !0usize, 0usize, 0usize, 0usize);
        assert!(prc == 0 || errno() == libc::EINVAL);

        // Touch /proc/self/syscall, kill(self, 0), and a zero-timeout
        // rt_sigtimedwait in the parent first so that `refuses` rejecting
        // open/read/kill/rt_sigtimedwait fails immediately instead of
        // leaving parent and child deadlocked.
        let fd = must(libc::open(c"/proc/self/syscall".as_ptr(), libc::O_RDONLY));
        let mut probe = [0u8; 16];
        must(libc::read(fd, probe.as_mut_ptr().cast(), probe.len()));
        must(libc::close(fd));
        must(libc::kill(must(libc::getpid()), 0));
        let (_, probe_err) = rt_sigtimedwait(0, Some(Duration::ZERO));
        assert_eq!(probe_err, libc::EAGAIN);

        // Case 1: empty-set wait, unblocked caught SIGUSR1 -> handler runs and EINTR.
        slice5::install_handler(libc::SIGUSR1, on_usr1, 0);
        let (_, child) = fork_when_sleeping(libc::SIGUSR1);
        let (rc, err) = rt_sigtimedwait(0, None);
        let _ = child.ended();
        println!("eintr_on_caught_nonset={}", rc == -1 && err == libc::EINTR);
        println!("handler_ran={}", USR1_HITS.load(Ordering::SeqCst) == 1);

        // Case 2: blocked wait-set signal dequeued with SI_USER and child's pid.
        slice5::block_signal(libc::SIGUSR2);
        let (child_pid, child) = fork_when_sleeping(libc::SIGUSR2);
        let mut info = [0u8; 128];
        let set = 1u64 << (libc::SIGUSR2 - 1);
        let rc = libc::syscall(
            libc::SYS_rt_sigtimedwait,
            &set as *const u64,
            info.as_mut_ptr(),
            core::ptr::null::<libc::timespec>(),
            8usize,
        ) as i64;
        let si_code = i32::from_le_bytes(info[8..12].try_into().unwrap());
        let si_pid = i32::from_le_bytes(info[16..20].try_into().unwrap());
        let _ = child.ended();
        println!("waitset_signum_ok={}", rc == libc::SIGUSR2 as i64);
        println!("waitset_si_code_is_user={}", si_code == 0);
        println!("waitset_si_pid_is_child={}", si_pid == child_pid);

        // Case 3: bounded empty-set wait with nothing pending -> EAGAIN after full timeout.
        let began = Instant::now();
        let (rc, err) = rt_sigtimedwait(0, Some(Duration::from_millis(50)));
        println!("eagain_on_timeout={}", rc == -1 && err == libc::EAGAIN);
        println!(
            "timeout_waited={}",
            began.elapsed() >= Duration::from_millis(50)
        );

        // Case 4: default-ignored SIGCHLD from a dying child neither interrupts nor shortens wait.
        let (_, child) = fork_when_sleeping(0);
        let began = Instant::now();
        let (rc, err) = rt_sigtimedwait(0, Some(Duration::from_millis(100)));
        let waited = began.elapsed() >= Duration::from_millis(100);
        let _ = child.ended();
        println!(
            "sigchld_ignored_no_eintr={}",
            rc == -1 && err == libc::EAGAIN
        );
        println!("sigchld_ignored_waited={waited}");

        // Case 5: blocked RT signal from an already-reaped child.
        let rt = libc::SIGRTMIN() + 1;
        slice5::block_signal(rt);
        let ppid = must(libc::getpid());
        let child_pid = must(libc::fork());
        if child_pid == 0 {
            must(libc::kill(ppid, rt));
            libc::_exit(0);
        }
        let _ = Child::of(child_pid).ended();
        let mut info = [0u8; 128];
        let rc = libc::syscall(
            libc::SYS_rt_sigtimedwait,
            &(1u64 << (rt - 1)) as *const u64,
            info.as_mut_ptr(),
            core::ptr::null::<libc::timespec>(),
            8usize,
        ) as i64;
        let si_signo = i32::from_le_bytes(info[0..4].try_into().unwrap());
        let si_code = i32::from_le_bytes(info[8..12].try_into().unwrap());
        let si_pid = i32::from_le_bytes(info[16..20].try_into().unwrap());
        println!("rt_signum_ok={}", rc == rt as i64);
        println!("rt_si_signo_ok={}", si_signo == rt);
        println!("rt_si_code_is_user={}", si_code == 0);
        println!("rt_si_pid_is_child={}", si_pid == child_pid);

        // Case 6: EFAULT when `info` is a bad pointer and a wait-set signal arrives.
        let (_, child) = fork_when_sleeping(libc::SIGUSR2);
        let rc = libc::syscall(
            libc::SYS_rt_sigtimedwait,
            &(1u64 << (libc::SIGUSR2 - 1)) as *const u64,
            1usize as *mut libc::c_void,
            core::ptr::null::<libc::timespec>(),
            8usize,
        ) as i64;
        let e = if rc < 0 { errno() } else { 0 };
        let _ = child.ended();
        println!("bad_info_efault={}", rc == -1 && e == libc::EFAULT);

        println!("handler_total_ok={}", USR1_HITS.load(Ordering::SeqCst) == 1);
    }
}
