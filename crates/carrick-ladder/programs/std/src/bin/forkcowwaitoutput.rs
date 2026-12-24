//! #3334 (found under #3326): the kernel writes a wait's answer into a
//! process's own copy-on-write pages after it forks. Go's `go` tool does
//! this: it forks its compile children and reaps each with
//! `waitid(WEXITED|WNOWAIT)` then `wait4`, and the outputs land on heap pages
//! it shares copy-on-write with a live child.
//!
//! The process writes every page of an anonymous map and forks a holder
//! child that stays alive, so every page is shared copy-on-write. Then, with
//! no user write to the map in between, it reaps short-lived children with
//! each output on its own still-shared page:
//!
//! - `waitid` on a child that has already exited (ready);
//! - `waitid` on a child that exits after the call parks (parked);
//! - `waitid(WEXITED|WNOWAIT)`, then `wait4` for the same child, as Go does;
//! - `waitid(WNOHANG)` on a child still running (no child ready: Linux
//!   zeroes `si_signo` and `si_pid`);
//! - `waitid` whose `siginfo_t` straddles two shared pages;
//! - `wait4` with its status and rusage, whose always-zero fields are
//!   checked.
//!
//! Linux copies each page as the kernel writes it: every wait answers its
//! child and the holder still sees the bytes from before the fork.
//!
//! On arm64 HVF main `8ca2444548` the copies answer EFAULT (the Go tool's
//! `waitid: bad address`).
//!
//! Deterministic: counts, errnos and booleans only.

use conformance_probes::{Child, must, report};

const PAGE: usize = 4096;
const BEFORE_FORK: u8 = 0xa5;
const EXIT_CODE: i32 = 7;
/// One output per page, every other page, so no copy touches a neighbour's
/// page. The straddling siginfo spans `STRADDLE_PAGE` and the next page.
const PAGES: usize = 24;
const READY_PAGE: usize = 1;
const PARKED_PAGE: usize = 3;
const NOWAIT_PAGE: usize = 5;
const NOWAIT_STATUS_PAGE: usize = 7;
const NOHANG_PAGE: usize = 9;
const STRADDLE_PAGE: usize = 11;
const STATUS_PAGE: usize = 15;
const RUSAGE_PAGE: usize = 17;
/// 128-byte siginfo: 64 bytes on each side of the boundary.
const STRADDLE_OFFSET: usize = (STRADDLE_PAGE + 1) * PAGE - 64;

fn send(fd: libc::c_int, word: u64) {
    let bytes = word.to_ne_bytes();
    let _ = unsafe { must(libc::write(fd, bytes.as_ptr().cast(), bytes.len())) };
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

/// A child that exits with `EXIT_CODE` once the `gate` pipe (read, write)
/// reads end of file, or at once when `gate` is `None`. The child closes
/// its own copy of the write end, so only the parent's side holds it.
fn exiting_child(gate: Option<[libc::c_int; 2]>) -> libc::pid_t {
    let pid = unsafe { must(libc::fork()) };
    if pid == 0 {
        if let Some([read, write]) = gate {
            unsafe { must(libc::close(write)) };
            let mut byte = 0u8;
            while unsafe { libc::read(read, (&mut byte as *mut u8).cast(), 1) } > 0 {}
        }
        unsafe { libc::_exit(EXIT_CODE) }
    }
    pid
}

fn errno() -> i64 {
    i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// The answer of one `waitid` on `child`: rc, errno, and whether the
/// siginfo names that child's exit with `EXIT_CODE`.
fn waitid_row(
    child: libc::pid_t,
    info: *mut libc::siginfo_t,
    flags: libc::c_int,
) -> (i32, i64, bool) {
    let rc = unsafe { libc::waitid(libc::P_PID, child as libc::id_t, info, flags) };
    let error = if rc == 0 { 0 } else { errno() };
    let named = rc == 0 && {
        let info = unsafe { &*info };
        info.si_signo == libc::SIGCHLD
            && info.si_code == libc::CLD_EXITED
            && unsafe { info.si_status() } == EXIT_CODE
            && unsafe { info.si_pid() } == child
    };
    (rc, error, named)
}

/// Waits for `child` with a status on the stack, which is private memory. True if it ended with `code`.
fn ended_with(child: libc::pid_t, code: i32) -> bool {
    let status = unsafe { Child::of(child).ended() };
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == code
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
    let holder_pid = unsafe { must(libc::fork()) };
    if holder_pid == 0 {
        holder(base, go[0], back[1]);
    }
    let at = |page: usize| unsafe { base.add(page * PAGE) };

    // Ready: the child has exited before the wait.
    let child = exiting_child(None);
    // Wait for the exit without reaping, on the stack.
    let mut probe: libc::siginfo_t = unsafe { core::mem::zeroed() };
    unsafe {
        libc::waitid(
            libc::P_PID,
            child as libc::id_t,
            &mut probe,
            libc::WEXITED | libc::WNOWAIT,
        )
    };
    let (ready_rc, ready_errno, ready_named) =
        waitid_row(child, at(READY_PAGE).cast(), libc::WEXITED);
    if ready_rc != 0 {
        ended_with(child, EXIT_CODE);
    }

    // Parked: the child exits only after the parent is in the wait. A
    // second child holds the gate's write end open until the parent's own
    // copy closes, so the gate reads end of file only after the parent
    // drops its copy, inside the wait's lifetime.
    let mut gate = [0i32; 2];
    let gate_ok = unsafe { libc::pipe(gate.as_mut_ptr()) } == 0;
    let child = exiting_child(Some(gate));
    let closer = unsafe { must(libc::fork()) };
    if closer == 0 {
        // Close the write end after a short delay, so the waiter parks.
        unsafe {
            must(libc::close(gate[0]));
            libc::usleep(100_000);
            must(libc::close(gate[1]));
            libc::_exit(0)
        }
    }
    unsafe {
        must(libc::close(gate[0]));
        must(libc::close(gate[1]));
    }
    let (parked_rc, parked_errno, parked_named) =
        waitid_row(child, at(PARKED_PAGE).cast(), libc::WEXITED);
    if parked_rc != 0 {
        ended_with(child, EXIT_CODE);
    }
    let closer_ended_well = ended_with(closer, 0);

    // Go's shape: WNOWAIT observes the exit, then wait4 reaps it.
    let child = exiting_child(None);
    let (nowait_rc, nowait_errno, nowait_named) =
        waitid_row(child, at(NOWAIT_PAGE).cast(), libc::WEXITED | libc::WNOWAIT);
    let nowait_status = at(NOWAIT_STATUS_PAGE).cast::<libc::c_int>();
    let nowait_wait4 = unsafe { libc::wait4(child, nowait_status, 0, core::ptr::null_mut()) };
    let nowait_wait4_errno = if nowait_wait4 == child { 0 } else { errno() };
    let nowait_wait4_exit = if nowait_wait4 == child {
        let status = unsafe { nowait_status.read_volatile() };
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    } else {
        ended_with(child, EXIT_CODE);
        -1
    };

    // WNOHANG with the child still running: Linux answers 0 and zeroes
    // si_signo and si_pid.
    let mut hold = [0i32; 2];
    let hold_ok = unsafe { libc::pipe(hold.as_mut_ptr()) } == 0;
    let child = exiting_child(Some(hold));
    unsafe { must(libc::close(hold[0])) };
    let info = at(NOHANG_PAGE).cast::<libc::siginfo_t>();
    let nohang_rc = unsafe {
        libc::waitid(
            libc::P_PID,
            child as libc::id_t,
            info,
            libc::WEXITED | libc::WNOHANG,
        )
    };
    let nohang_errno = if nohang_rc == 0 { 0 } else { errno() };
    let nohang_empty = nohang_rc == 0 && {
        let info = unsafe { &*info };
        info.si_signo == 0 && unsafe { info.si_pid() } == 0
    };
    unsafe { must(libc::close(hold[1])) };
    let nohang_child_ended_well = ended_with(child, EXIT_CODE);

    // A siginfo straddling two shared pages.
    let child = exiting_child(None);
    let (straddle_rc, straddle_errno, straddle_named) = waitid_row(
        child,
        unsafe { base.add(STRADDLE_OFFSET) }.cast(),
        libc::WEXITED,
    );
    if straddle_rc != 0 {
        ended_with(child, EXIT_CODE);
    }

    // wait4 with status and rusage on shared pages.
    let status_out = at(STATUS_PAGE).cast::<libc::c_int>();
    let usage = at(RUSAGE_PAGE).cast::<libc::rusage>();
    let child = exiting_child(None);
    let wait4_rc = unsafe { libc::wait4(child, status_out, 0, usage) };
    let wait4_errno = if wait4_rc == child { 0 } else { errno() };
    let wait4_named_child = wait4_rc == child;
    let wait4_status_exit = if wait4_named_child {
        let status = unsafe { status_out.read_volatile() };
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    } else {
        ended_with(child, EXIT_CODE);
        -1
    };
    // Linux keeps these fields zero; the page held 0xa5 bytes before.
    let rusage_written = wait4_named_child && {
        let usage = unsafe { &*usage };
        usage.ru_ixrss == 0 && usage.ru_idrss == 0 && usage.ru_isrss == 0
    };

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
        pipes_ok = pipes_ok && gate_ok && hold_ok,
        // Linux: 0, 0, true on every row. Main: -1 and 14 (EFAULT).
        ready_rc = ready_rc,
        ready_errno = ready_errno,
        ready_named = ready_named,
        parked_rc = parked_rc,
        parked_errno = parked_errno,
        parked_named = parked_named,
        closer_ended_well = closer_ended_well,
        nowait_rc = nowait_rc,
        nowait_errno = nowait_errno,
        nowait_named = nowait_named,
        nowait_wait4_errno = nowait_wait4_errno,
        nowait_wait4_exit = nowait_wait4_exit,
        nohang_rc = nohang_rc,
        nohang_errno = nohang_errno,
        nohang_empty = nohang_empty,
        nohang_child_ended_well = nohang_child_ended_well,
        straddle_rc = straddle_rc,
        straddle_errno = straddle_errno,
        straddle_named = straddle_named,
        wait4_named_child = wait4_named_child,
        wait4_errno = wait4_errno,
        wait4_status_exit = wait4_status_exit,
        rusage_written = rusage_written,
        holder_kept_pre_fork_bytes = holder_kept_pre_fork_bytes,
        holder_exit = holder_exit,
    );
}
