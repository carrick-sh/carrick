//! `rt_sigtimedwait(2)` interruption semantics:
//! 1. Empty-set wait interrupted by an unblocked caught signal -> handler runs, `EINTR`.
//! 2. Blocked wait-set signal dequeued with `si_code == SI_USER` and `si_pid == child`.
//! 3. Bounded empty-set wait with nothing pending -> `EAGAIN` after the full timeout.
//! 4. Default-ignored `SIGCHLD` from a dying child neither interrupts the wait nor shortens it.
//! 5. Blocked RT signal from an already-reaped child dequeued with `si_signo`, `si_code`, `si_pid`.
//! 6. Bad `siginfo_t` pointer when a wait-set signal arrives -> `EFAULT`.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{Child, errno, must, pipe2};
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

/// Spawns a child that waits until the parent is sleeping in `rt_sigtimedwait`,
/// then sends `sig` (if nonzero) and exits.
unsafe fn fork_when_sleeping(sig: i32) -> (i32, Child) {
    let ppid = must(libc::getpid());
    let (rfd, wfd) = pipe2();
    let pid = must(libc::fork());
    if pid == 0 {
        must(libc::close(rfd));
        let one = [1u8; 1];
        assert_eq!(must(libc::write(wfd, one.as_ptr().cast(), 1)), 1);
        must(libc::close(wfd));
        slice5::until_it_sleeps(ppid, ppid);
        if sig != 0 {
            must(libc::kill(ppid, sig));
        }
        libc::_exit(0);
    }
    must(libc::close(wfd));
    let mut b = [0u8; 1];
    assert_eq!(must(libc::read(rfd, b.as_mut_ptr().cast(), 1)), 1);
    must(libc::close(rfd));
    (pid, Child::of(pid))
}

fn main() {
    unsafe {
        // Touch /proc/self/stat and kill(self, 0) in the parent first so that
        // `refuses` rejecting open/read/kill fails immediately instead of
        // leaving the parent waiting in rt_sigtimedwait for a dead child.
        let fd = must(libc::open(c"/proc/self/stat".as_ptr(), libc::O_RDONLY));
        let mut probe = [0u8; 16];
        must(libc::read(fd, probe.as_mut_ptr().cast(), probe.len()));
        must(libc::close(fd));
        must(libc::kill(must(libc::getpid()), 0));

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
