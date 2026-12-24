//! The kernel writes into a process's own copy-on-write pages after
//! it forks. Go's toolchain does this: the `go` tool forks its compile
//! children while the kernel writes a `wait4` rusage and preemption-signal
//! frames onto gsignal stacks in its heap.
//!
//! The process writes every page of an anonymous map, installs an
//! alternate stack in that map with an `SA_ONSTACK` SIGUSR1 handler, and
//! forks a holder child that stays alive. The fork shares every page
//! copy-on-write. Then the kernel writes into the parent's shared pages:
//! `clock_gettime` copies a `timespec` into each 64 KiB chunk, once inside
//! a page and once across the boundary of two shared pages (the copy needs
//! the later page too), and the signal frame goes onto the alternate stack,
//! with no user write in between. Linux copies each page as the kernel writes it: every copy
//! answers 0, the handler runs, and the holder still sees the bytes from
//! before the fork.
//!
//! Deterministic: counts, errnos and booleans only.

use conformance_probes::report;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const CHUNK: usize = 64 * 1024;
const COPIES: usize = 64;
const BEFORE_FORK: u8 = 0xa5;
/// A 16-byte `timespec` here spans the end of a chunk's second page and the
/// start of its third.
const STRADDLE: usize = 2 * 4096 - 8;

static HANDLED: AtomicBool = AtomicBool::new(false);
/// Where the handler had its own stack.
static HANDLED_AT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_usr1(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let here = 0u8;
    HANDLED_AT.store(&raw const here as usize, Ordering::SeqCst);
    HANDLED.store(true, Ordering::SeqCst);
}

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

/// Every page still holds what was written before the fork, and the bytes
/// the parent's kernel wrote after it are zero here.
fn holds_pre_fork_bytes(base: *const u8, len: usize) -> bool {
    (0..len)
        .step_by(4096)
        .all(|offset| unsafe { base.add(offset).read_volatile() } == BEFORE_FORK)
        && (0..COPIES).all(|index| {
            [8, STRADDLE].into_iter().all(|offset| {
                (offset..offset + 16)
                    .filter(|byte| byte % 4096 != 0)
                    .all(|byte| unsafe { base.add(index * CHUNK + byte).read_volatile() } == 0)
            })
        })
}

/// The holder keeps a second live process sharing the pages. It checks them
/// once the parent has written, then reports.
fn holder(base: *const u8, len: usize, go: libc::c_int, report: libc::c_int) -> ! {
    let _ = receive(go);
    send(report, u64::from(holds_pre_fork_bytes(base, len)));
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
    for offset in (0..len).step_by(4096) {
        unsafe { base.add(offset).write_volatile(BEFORE_FORK) };
    }
    // The alternate stack is the map's last two chunks; the fork shares
    // its pages, and nothing writes them before the frame does.
    let stack = libc::stack_t {
        ss_sp: unsafe { base.add((COPIES + 1) * CHUNK) }.cast(),
        ss_flags: 0,
        ss_size: 2 * CHUNK,
    };
    let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
    action.sa_sigaction = on_usr1 as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
    let stack_set = unsafe { libc::sigaltstack(&stack, core::ptr::null_mut()) } == 0;
    let handler_set =
        unsafe { libc::sigaction(libc::SIGUSR1, &action, core::ptr::null_mut()) } == 0;
    let mut go = [0i32; 2];
    let mut back = [0i32; 2];
    let pipes_ok =
        unsafe { libc::pipe(go.as_mut_ptr()) == 0 && libc::pipe(back.as_mut_ptr()) == 0 };
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let pid = unsafe { must(libc::fork()) };
    if pid == 0 {
        // If the parent has gone, nobody has this end any more, and the child hears that.
        unsafe { must(libc::close(go[1])) };
        holder(base, len, go[0], back[1]);
    }
    // And the other way round: if the child has gone, `receive` below hears that.
    unsafe { must(libc::close(back[1])) };

    // The kernel's writes into the parent's shared pages, with no user write
    // in between: a pass that drains the parent's copy-on-write grants
    // leaves none for the frame.
    let mut copy_failures = 0u64;
    let mut copy_errno = 0u64;
    let mut straddle_failures = 0u64;
    for (offset, failures) in [(8, &mut copy_failures), (STRADDLE, &mut straddle_failures)] {
        for index in 0..COPIES {
            let target = unsafe { base.add(index * CHUNK + offset) };
            let rc =
                unsafe { libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC, target) };
            if rc != 0 {
                *failures += 1;
                if copy_errno == 0 {
                    copy_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u64;
                }
            }
        }
    }
    // The calling thread by its tid, so the signal names no process id.
    unsafe { must(libc::syscall(libc::SYS_tkill, tid, libc::SIGUSR1)) };
    let handler_ran = HANDLED.load(Ordering::SeqCst);
    let first = stack.ss_sp as usize;
    let on_its_stack = (first..first + stack.ss_size).contains(&HANDLED_AT.load(Ordering::SeqCst));

    send(go[1], 1);
    let holder_kept_pre_fork_bytes = receive(back[0]) == Some(1);
    let mut status = 0;
    let reaped = pid > 0 && unsafe { libc::waitpid(pid, &mut status, 0) } == pid;
    let holder_exit = if reaped && libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    // The parent's own copies landed in its pages: a `timespec` from the
    // monotonic clock is never all zero.
    let parent_copies_landed = (0..COPIES).all(|index| {
        [8, STRADDLE].into_iter().all(|offset| {
            (offset..offset + 16)
                .any(|byte| unsafe { base.add(index * CHUNK + byte).read_volatile() } != 0)
        })
    });
    report!(
        map_ok = map_ok,
        pipes_ok = pipes_ok,
        altstack_set = stack_set,
        handler_set = handler_set,
        copies = COPIES,
        copy_failures = copy_failures,
        straddle_failures = straddle_failures,
        copy_errno = copy_errno,
        parent_copies_landed = parent_copies_landed,
        handler_ran = handler_ran,
        handler_on_the_alternate_stack = on_its_stack,
        holder_kept_pre_fork_bytes = holder_kept_pre_fork_bytes,
        holder_exit = holder_exit,
    );
}
