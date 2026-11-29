//! #2976: the kernel writes into a forked child's inherited copy-on-write
//! pages. The parent writes every page of an anonymous map, then forks. The
//! child has not written the map since the fork, so each page is still
//! shared copy-on-write when the kernel writes it: `clock_gettime` copies a
//! `timespec` into each 64 KiB chunk, and a handled `SA_ONSTACK` SIGUSR1
//! writes its signal frame onto an alternate stack in the same map (Go's
//! runtime makes the kernel do both: a `wait4` rusage and a preemption
//! signal on the gsignal stack). Linux copies each page as the kernel
//! writes it, so every copy answers 0, the handler runs, and the parent's
//! bytes stay its own.
//!
//! On arm64 HVF main the in-kernel copy-on-write supply refuses every MM but
//! the root: once the child's grant pool drains, a copy answers EFAULT and
//! the frame write forces SIGSEGV (Go's `sigcode=128` in `runtime.usleep`).
//!
//! Deterministic: counts, errnos and booleans only.

use conformance_probes::report;
use core::sync::atomic::{AtomicBool, Ordering};

const CHUNK: usize = 64 * 1024;
const COPIES: usize = 64;
const PARENT_BYTE: u8 = 0xa5;

static HANDLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    HANDLED.store(true, Ordering::SeqCst);
}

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

/// `clock_gettime` into each chunk at `offset`: (failures, first errno).
fn copy_out_all(base: *mut u8, offset: usize) -> (u64, u64) {
    let mut failures = 0u64;
    let mut first_errno = 0u64;
    for index in 0..COPIES {
        // The parent's byte at offset 0 shares each copied page.
        let target = unsafe { base.add(index * CHUNK + offset) };
        let rc = unsafe { libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC, target) };
        if rc != 0 {
            failures += 1;
            if first_errno == 0 {
                first_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u64;
            }
        }
    }
    (failures, first_errno)
}

/// The child's kernel writes. Each result is sent before the next step, so
/// a forced SIGSEGV leaves what came before it in the pipe.
fn child(base: *mut u8, report: libc::c_int) -> ! {
    // Built before any kernel write: the frame below meets the pool the
    // second pass leaves, with no user write of this child in between.
    // The alternate stack is the map's last two chunks, written only by the
    // parent before the fork.
    let stack = libc::stack_t {
        ss_sp: unsafe { base.add((COPIES + 1) * CHUNK) }.cast(),
        ss_flags: 0,
        ss_size: 2 * CHUNK,
    };
    let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
    action.sa_sigaction = on_usr1 as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };

    let (failures, first_errno) = copy_out_all(base, 8);
    send(report, failures);
    send(report, first_errno);

    // A second pass at offset 24 copies only pages the first left shared,
    // then the frame is written straight away.
    let _ = copy_out_all(base, 24);
    let stack_set = unsafe { libc::sigaltstack(&stack, core::ptr::null_mut()) } == 0;
    let handler_set =
        unsafe { libc::sigaction(libc::SIGUSR1, &action, core::ptr::null_mut()) } == 0;
    if stack_set && handler_set {
        // The calling thread by its tid, so the signal names no process id.
        unsafe { libc::syscall(libc::SYS_tkill, tid, libc::SIGUSR1) };
    }
    send(
        report,
        u64::from(stack_set && handler_set && HANDLED.load(Ordering::SeqCst)),
    );
    unsafe { libc::_exit(0) }
}

fn main() {
    let len = (COPIES + 3) * CHUNK;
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
    // Resident and written before the fork, so every page the child's
    // kernel writes is shared copy-on-write.
    for offset in (0..len).step_by(4096) {
        unsafe { base.add(offset).write_volatile(PARENT_BYTE) };
    }
    let mut fds = [0i32; 2];
    let pipe_ok = unsafe { libc::pipe(fds.as_mut_ptr()) } == 0;
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { libc::close(fds[0]) };
        child(base, fds[1]);
    }
    unsafe { libc::close(fds[1]) };
    let copy_failures = receive(fds[0]);
    let copy_errno = receive(fds[0]);
    let handler_ran = receive(fds[0]);
    let mut status = 0;
    let reaped = pid > 0 && unsafe { libc::waitpid(pid, &mut status, 0) } == pid;
    let child_signal = if reaped && libc::WIFSIGNALED(status) {
        libc::WTERMSIG(status)
    } else {
        0
    };
    let child_exit = if reaped && libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    // Two live processes: the child's kernel writes were private copies.
    let parent_bytes_kept = (0..len)
        .step_by(4096)
        .all(|offset| unsafe { base.add(offset).read_volatile() } == PARENT_BYTE)
        && (0..COPIES).all(|index| {
            (8..40).all(|byte| unsafe { base.add(index * CHUNK + byte).read_volatile() } == 0)
        });
    report!(
        map_ok = map_ok,
        pipe_ok = pipe_ok,
        copies = COPIES,
        // Linux: Some(0) and Some(0). Main: failures > 0, errno 14 (EFAULT).
        copy_failures = format!("{copy_failures:?}"),
        copy_errno = format!("{copy_errno:?}"),
        // Linux: Some(1). Main: None (the frame write forced SIGSEGV).
        handler_ran = format!("{handler_ran:?}"),
        child_signal = child_signal,
        child_exit = child_exit,
        parent_bytes_kept = parent_bytes_kept,
    );
}
