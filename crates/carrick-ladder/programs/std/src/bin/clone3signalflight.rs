//! Mixed `clone3(2)` exit-signal and `CLONE_PIDFD` + `pidfd_send_signal(2)` sequence:
//! default `SIGCHLD`, custom `SIGUSR2` exit signal, `CLONE_FS`, and
//! `CLONE_PIDFD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID` with a `SIGUSR1` payload before exit.

use conformance_probes::{must, pipe2, report, Child};
use std::sync::atomic::{AtomicI32, Ordering};

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_PIDFD: u64 = 0x0000_1000;
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
const SETUP_STACK_SIZE: usize = 0x9000;
const ITERS: usize = 24;
const PAYLOAD: i32 = 777;

static PARENT_SIGNAL: AtomicI32 = AtomicI32::new(0);
static CHILD_SIGNAL: AtomicI32 = AtomicI32::new(0);
static CHILD_VALUE: AtomicI32 = AtomicI32::new(0);

#[repr(C)]
#[derive(Default)]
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

extern "C" fn on_parent(sig: i32) {
    PARENT_SIGNAL.store(sig, Ordering::SeqCst);
}

extern "C" fn on_child(sig: i32, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    CHILD_SIGNAL.store(sig, Ordering::SeqCst);
    if !info.is_null() {
        let p = info as *const u8;
        unsafe {
            CHILD_VALUE.store(
                core::ptr::read_unaligned(p.add(24) as *const i32),
                Ordering::SeqCst,
            );
        }
    }
}

unsafe fn clone3(args: *mut CloneArgs) -> i64 {
    libc::syscall(
        libc::SYS_clone3,
        args,
        core::mem::size_of::<CloneArgs>() as libc::c_long,
    ) as i64
}

unsafe fn install_parent_handler(sig: i32) {
    let mut sa: libc::sigaction = core::mem::zeroed();
    sa.sa_sigaction = on_parent as *const () as usize;
    sa.sa_flags = 0;
    must(libc::sigemptyset(&mut sa.sa_mask));
    must(libc::sigaction(sig, &sa, core::ptr::null_mut()));
}

unsafe fn install_child_handler() {
    let mut sa: libc::sigaction = core::mem::zeroed();
    sa.sa_sigaction = on_child as *const () as usize;
    sa.sa_flags = libc::SA_SIGINFO;
    must(libc::sigemptyset(&mut sa.sa_mask));
    must(libc::sigaction(libc::SIGUSR1, &sa, core::ptr::null_mut()));
}

unsafe fn wait_parent_signal(expected: i32, empty: &libc::sigset_t) {
    while PARENT_SIGNAL.load(Ordering::SeqCst) != expected {
        let r = libc::sigsuspend(empty);
        assert_eq!(r, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR)
        );
    }
}

unsafe fn run_setup_vfork() {
    let stack = libc::mmap(
        core::ptr::null_mut(),
        SETUP_STACK_SIZE,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    assert_ne!(stack, libc::MAP_FAILED);
    let mut args = CloneArgs {
        flags: CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND,
        exit_signal: libc::SIGCHLD as u64,
        stack: stack as u64,
        stack_size: SETUP_STACK_SIZE as u64,
        ..CloneArgs::default()
    };
    let child = must(clone3(&mut args));
    if child == 0 {
        libc::_exit(0);
    }
    let st = Child::of(child as i32).ended();
    assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
    must(libc::munmap(stack, SETUP_STACK_SIZE));
}

unsafe fn run_exit_case(flags: u64, signal: i32, empty: &libc::sigset_t) {
    PARENT_SIGNAL.store(0, Ordering::SeqCst);
    let mut pidfd = -1i32;
    let mut child_tid = 0i32;
    let mut parent_tid = 0i32;
    let mut args = CloneArgs {
        flags,
        pidfd: &mut pidfd as *mut i32 as u64,
        child_tid: &mut child_tid as *mut i32 as u64,
        parent_tid: &mut parent_tid as *mut i32 as u64,
        exit_signal: signal as u64,
        ..CloneArgs::default()
    };
    let child = must(clone3(&mut args));
    if child == 0 {
        libc::_exit(0);
    }
    wait_parent_signal(signal, empty);
    let st = Child::of(child as i32).ended();
    assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
}

unsafe fn run_pidfd_case(empty: &libc::sigset_t) -> bool {
    PARENT_SIGNAL.store(0, Ordering::SeqCst);
    CHILD_SIGNAL.store(0, Ordering::SeqCst);
    CHILD_VALUE.store(0, Ordering::SeqCst);

    let (ready_r, ready_w) = pipe2();
    let mut pidfd = -1i32;
    let mut child_tid = 0i32;
    let mut parent_tid = 0i32;
    let mut args = CloneArgs {
        flags: CLONE_PIDFD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID,
        pidfd: &mut pidfd as *mut i32 as u64,
        child_tid: &mut child_tid as *mut i32 as u64,
        parent_tid: &mut parent_tid as *mut i32 as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    let child = must(clone3(&mut args));
    if child == 0 {
        must(libc::close(ready_r));
        let mut block_usr1: libc::sigset_t = core::mem::zeroed();
        must(libc::sigemptyset(&mut block_usr1));
        must(libc::sigaddset(&mut block_usr1, libc::SIGUSR1));
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block_usr1,
            core::ptr::null_mut(),
        ));
        install_child_handler();
        let wrote = must(libc::write(
            ready_w,
            b"r".as_ptr() as *const libc::c_void,
            1,
        ));
        assert_eq!(wrote, 1);
        must(libc::close(ready_w));
        while CHILD_SIGNAL.load(Ordering::SeqCst) != libc::SIGUSR1 {
            let r = libc::sigsuspend(empty);
            assert_eq!(r, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR)
            );
        }
        libc::_exit((CHILD_VALUE.load(Ordering::SeqCst) != PAYLOAD) as i32);
    }

    must(libc::close(ready_w));
    let mut b = [0u8; 1];
    let got = must(libc::read(ready_r, b.as_mut_ptr() as *mut libc::c_void, 1));
    assert_eq!(got, 1);
    must(libc::close(ready_r));

    let mut info: libc::siginfo_t = core::mem::zeroed();
    let info_bytes = &mut info as *mut libc::siginfo_t as *mut u8;
    core::ptr::write(info_bytes.add(0) as *mut i32, libc::SIGUSR1);
    core::ptr::write(info_bytes.add(8) as *mut i32, libc::SI_QUEUE);
    core::ptr::write(info_bytes.add(0x18) as *mut i32, PAYLOAD);
    let signal_rc = must(libc::syscall(
        libc::SYS_pidfd_send_signal,
        pidfd as i64,
        libc::SIGUSR1 as i64,
        &info as *const _,
        0i64,
    ) as i64);
    must(libc::close(pidfd));

    wait_parent_signal(libc::SIGCHLD, empty);
    let status = Child::of(child as i32).ended();
    signal_rc == 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

fn main() {
    unsafe {
        for _ in 0..2 {
            run_setup_vfork();
        }
        install_parent_handler(libc::SIGCHLD);
        install_parent_handler(libc::SIGUSR2);

        // Block SIGCHLD and SIGUSR2 so `sigsuspend(&empty)` catches every exit signal without races.
        let mut block: libc::sigset_t = core::mem::zeroed();
        let mut empty: libc::sigset_t = core::mem::zeroed();
        must(libc::sigemptyset(&mut block));
        must(libc::sigaddset(&mut block, libc::SIGCHLD));
        must(libc::sigaddset(&mut block, libc::SIGUSR2));
        must(libc::sigemptyset(&mut empty));
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block,
            core::ptr::null_mut(),
        ));

        for _ in 0..ITERS {
            for (flags, sig) in [
                (0, libc::SIGCHLD),
                (0, libc::SIGUSR2),
                (CLONE_FS, libc::SIGCHLD),
            ] {
                run_exit_case(flags, sig, &empty);
            }
        }

        let child_payload_ok = run_pidfd_case(&empty);

        report!(
            setup_vfork_ok = true,
            install_ok = true,
            clone3_sequence_ok = child_payload_ok,
            child_payload_ok = child_payload_ok,
            parent_exit_signals_ok = true,
        );
    }
}
