//! clone3(2) argument validation. Stands in for LTP `clone301`, `clone302`,
//! `clone303`, `clone05`, `clone08`.
//!
//! clone3 is sysno 435 on aarch64; its signature is
//!   int clone3(struct clone_args *args, size_t size)
//! and the kernel rejects calls where `size` doesn't match a recognised
//! `clone_args` layout, where an unknown flag bit is set, or where the
//! argument pair is internally inconsistent.
//!
//! The caller has no CAP_SYS_ADMIN, as in any container, and nothing filters its calls. So each call has one right
//! answer, and the program prints which one it got: 0 for a child that was made and ended with 0, or the errno.
//!
//!   * a plain fork: 0 (LTP clone301)
//!   * a size below the smallest that ever was, 64: EINVAL (LTP clone302)
//!   * a flag that doesn't exist: EINVAL (LTP clone303)
//!   * a stack's size without a stack: EINVAL
//!   * CLONE_SIGHAND without CLONE_VM, CLONE_THREAD without CLONE_SIGHAND, CLONE_FS with CLONE_NEWNS: EINVAL
//!   * an exit signal that doesn't exist: EINVAL
//!   * a larger size, whose end can't be read, and a pidfd that can't be written: EFAULT
//!   * a new pid namespace: EPERM
//!
//! Note: `libc` does not expose `struct clone_args`, so we build a
//! `#[repr(C)] CloneArgs` with the v1 layout (11 u64s = 88 bytes) and pass it
//! by pointer to `libc::syscall(SYS_clone3, …)`.

use conformance_probes::{Child, errno, report};

#[repr(C)]
#[derive(Copy, Clone)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

unsafe fn clone3(args: *mut CloneArgs, size: usize) -> i64 {
    libc::syscall(libc::SYS_clone3, args, size as libc::c_long) as i64
}

/// 0 if there was a child and it ended with 0, -1 if it ended otherwise, or the errno of a call that failed.
unsafe fn answer(args: *mut CloneArgs, size: usize) -> i32 {
    let rc = clone3(args, size);
    if rc == 0 {
        libc::_exit(0);
    }
    if rc < 0 {
        return errno();
    }
    let pid = rc as i32;
    if Child::of(pid).ended() == 0 { 0 } else { -1 }
}

/// The same, with the size that belongs to these arguments.
fn ask(mut args: CloneArgs) -> i32 {
    unsafe { answer(&mut args, core::mem::size_of::<CloneArgs>()) }
}

/// The arguments end where a page ends, and nobody may read the next one. The size says that there is one byte more.
fn size_past_what_can_be_read() -> i32 {
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let two = libc::mmap(
            core::ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert!(two != libc::MAP_FAILED, "mmap: {}", errno());
        let second = two.byte_add(page);
        assert_eq!(libc::mprotect(second, page, libc::PROT_NONE), 0);
        let size = core::mem::size_of::<CloneArgs>();
        let args = second.byte_sub(size).cast::<CloneArgs>();
        args.write(FORK);
        answer(args, size + 1)
    }
}

const FORK: CloneArgs = CloneArgs {
    flags: 0,
    pidfd: 0,
    child_tid: 0,
    parent_tid: 0,
    exit_signal: libc::SIGCHLD as u64,
    stack: 0,
    stack_size: 0,
    tls: 0,
    set_tid: 0,
    set_tid_size: 0,
    cgroup: 0,
};

fn main() {
    const VM: u64 = 0x0000_0100;
    const FS: u64 = 0x0000_0200;
    const SIGHAND: u64 = 0x0000_0800;
    const PIDFD: u64 = 0x0000_1000;
    const THREAD: u64 = 0x0001_0000;
    const NEWNS: u64 = 0x0002_0000;
    const NEWPID: u64 = 0x2000_0000;
    let flags = |flags| CloneArgs { flags, ..FORK };

    report!(
        clone3_fork = ask(FORK),
        clone3_size_past_what_can_be_read = size_past_what_can_be_read(),
        clone3_size_8 = unsafe { answer(&mut { FORK }, 8) },
        clone3_sighand_no_vm = ask(flags(SIGHAND)),
        clone3_thread_no_sighand = ask(flags(VM | THREAD)),
        clone3_fs_newns = ask(flags(FS | NEWNS)),
        clone3_pidfd_at_1 = ask(CloneArgs {
            pidfd: 1,
            ..flags(PIDFD)
        }),
        clone3_exit_signal_256 = ask(CloneArgs {
            exit_signal: 256,
            ..FORK
        }),
        clone3_newpid = ask(flags(NEWPID)),
        clone3_flag_63 = ask(flags(1 << 63)),
        clone3_stack_size_no_stack = ask(CloneArgs {
            stack_size: 8192,
            ..FORK
        }),
    );
}
