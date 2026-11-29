//! #3326: the kernel writes a wait's answer into a process's own
//! copy-on-write pages after it forks. Go's `go` tool does this: it forks
//! its compile children and reaps each with `waitid`, whose `siginfo_t` (and
//! `wait4`'s status and rusage) lands on heap pages it shares copy-on-write
//! with a live child.
//!
//! The process writes every page of an anonymous map and forks a holder
//! child that stays alive, so every page is shared copy-on-write. Then, with
//! no user write to the map in between, it forks short-lived children and
//! reaps them with the outputs in the shared pages, each on its own page:
//! `waitid` with its `siginfo_t`, then `wait4` with its status and rusage.
//! Linux copies each page as the kernel writes it: every wait answers its
//! child, the outputs read back, and the holder still sees the bytes from
//! before the fork.
//!
//! On arm64 HVF main `8ca2444548` the copies answer EFAULT (the Go tool's
//! `waitid: bad address`).
//!
//! Deterministic: counts, errnos and booleans only.

use conformance_probes::report;

const PAGE: usize = 4096;
const BEFORE_FORK: u8 = 0xa5;
const EXIT_CODE: i32 = 7;
/// Output pages: siginfo, wait4 status, wait4 rusage. The holder's checks
/// skip them.
const PAGES: usize = 8;
const SIGINFO_PAGE: usize = 1;
const STATUS_PAGE: usize = 3;
const RUSAGE_PAGE: usize = 5;

fn send(fd: libc::c_int, word: u64) {
    let bytes = word.to_ne_bytes();
    let _ = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

fn receive(fd: libc::c_int) -> Option<u64> {
    let mut bytes = [0u8; 8];
    let mut have = 0;
    while have < bytes.len() {
        let rc = unsafe { libc::read(fd, bytes[have..].as_mut_ptr().cast(), bytes.len() - have) };
        if rc <= 0 {
            return None;
        }
        have += rc as usize;
    }
    Some(u64::from_ne_bytes(bytes))
}

/// Every page still holds every byte written before the fork.
fn holds_pre_fork_bytes(base: *const u8) -> bool {
    (0..PAGES * PAGE).all(|offset| unsafe { base.add(offset).read_volatile() } == BEFORE_FORK)
}

fn holder(base: *const u8, go: libc::c_int, report: libc::c_int) -> ! {
    let _ = receive(go);
    send(report, u64::from(holds_pre_fork_bytes(base)));
    unsafe { libc::_exit(0) }
}

fn exiting_child() -> libc::pid_t {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { libc::_exit(EXIT_CODE) }
    }
    pid
}

fn errno() -> i64 {
    i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

fn main() {
    let len = PAGES * PAGE;
    let map = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    let map_ok = map != libc::MAP_FAILED;
    if !map_ok {
        report!(map_ok = map_ok);
        return;
    }
    let base = map.cast::<u8>();
    for offset in 0..len {
        unsafe { base.add(offset).write_volatile(BEFORE_FORK) };
    }
    let mut go = [0i32; 2];
    let mut back = [0i32; 2];
    let pipes_ok =
        unsafe { libc::pipe(go.as_mut_ptr()) == 0 && libc::pipe(back.as_mut_ptr()) == 0 };
    let holder_pid = unsafe { libc::fork() };
    if holder_pid == 0 {
        holder(base, go[0], back[1]);
    }

    // The kernel's writes into the shared pages, with no user write between.
    let info = unsafe { base.add(SIGINFO_PAGE * PAGE) }.cast::<libc::siginfo_t>();
    let child = exiting_child();
    let waitid_rc = unsafe { libc::waitid(libc::P_PID, child as libc::id_t, info, libc::WEXITED) };
    let waitid_errno = if waitid_rc == 0 { 0 } else { errno() };
    let (si_signo, si_code, si_status, si_pid_matches) = if waitid_rc == 0 {
        let info = unsafe { &*info };
        (
            info.si_signo,
            info.si_code,
            unsafe { info.si_status() },
            unsafe { info.si_pid() } == child,
        )
    } else {
        (-1, -1, -1, false)
    };
    if waitid_rc != 0 {
        // Reap the child anyway so the next wait names only its own.
        unsafe { libc::waitpid(child, core::ptr::null_mut(), 0) };
    }

    let status = unsafe { base.add(STATUS_PAGE * PAGE) }.cast::<libc::c_int>();
    let usage = unsafe { base.add(RUSAGE_PAGE * PAGE) }.cast::<libc::rusage>();
    let child = exiting_child();
    let wait4_rc = unsafe { libc::wait4(child, status, 0, usage) };
    let wait4_errno = if wait4_rc == child { 0 } else { errno() };
    let wait4_named_child = wait4_rc == child;
    let wait4_status_exit = if wait4_named_child {
        let status = unsafe { status.read_volatile() };
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    } else {
        -1
    };
    if !wait4_named_child {
        unsafe { libc::waitpid(child, core::ptr::null_mut(), 0) };
    }

    send(go[1], 1);
    let holder_kept_pre_fork_bytes = receive(back[0]) == Some(1);
    let mut holder_status = 0;
    let reaped =
        holder_pid > 0 && unsafe { libc::waitpid(holder_pid, &mut holder_status, 0) } == holder_pid;
    let holder_exit = if reaped && libc::WIFEXITED(holder_status) {
        libc::WEXITSTATUS(holder_status)
    } else {
        -1
    };
    report!(
        map_ok = map_ok,
        pipes_ok = pipes_ok,
        // Linux: 0 and 0. Main: -1 and 14 (EFAULT).
        waitid_rc = waitid_rc,
        waitid_errno = waitid_errno,
        si_signo = si_signo,
        si_code = si_code,
        si_status = si_status,
        si_pid_matches = si_pid_matches,
        wait4_named_child = wait4_named_child,
        wait4_errno = wait4_errno,
        wait4_status_exit = wait4_status_exit,
        holder_kept_pre_fork_bytes = holder_kept_pre_fork_bytes,
        holder_exit = holder_exit,
    );
}
