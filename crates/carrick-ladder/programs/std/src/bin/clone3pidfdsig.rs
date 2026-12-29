//! `clone3(CLONE_PIDFD)` + `pidfd_send_signal(2)` with `siginfo_t`:
//! verifies that the child's `SA_SIGINFO` handler receives `SI_QUEUE` and the caller's `si_value` payload.

use conformance_probes::{must, pipe2, report, Child};
use std::sync::atomic::{AtomicI32, Ordering};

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

const CLONE_PIDFD: u64 = 0x0000_1000;
const PAYLOAD: i32 = 777;
static CODE: AtomicI32 = AtomicI32::new(0);
static VALUE: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    if info.is_null() {
        return;
    }
    let p = info as *const u8;
    unsafe {
        CODE.store(
            core::ptr::read_unaligned(p.add(8) as *const i32),
            Ordering::SeqCst,
        );
        VALUE.store(
            core::ptr::read_unaligned(p.add(24) as *const i32),
            Ordering::SeqCst,
        );
    }
}

unsafe fn clone3(args: *mut CloneArgs) -> i64 {
    libc::syscall(
        libc::SYS_clone3,
        args,
        core::mem::size_of::<CloneArgs>() as libc::c_long,
    ) as i64
}

fn main() {
    unsafe {
        let (obs_r, obs_w) = pipe2();
        let (ready_r, ready_w) = pipe2();

        let mut pidfd: i32 = -1;
        let mut args = CloneArgs {
            flags: CLONE_PIDFD,
            pidfd: &mut pidfd as *mut i32 as u64,
            exit_signal: libc::SIGCHLD as u64,
            ..CloneArgs::default()
        };
        let rc = must(clone3(&mut args));
        if rc == 0 {
            must(libc::close(obs_r));
            must(libc::close(ready_r));
            let mut block: libc::sigset_t = core::mem::zeroed();
            let mut empty: libc::sigset_t = core::mem::zeroed();
            must(libc::sigemptyset(&mut block));
            must(libc::sigaddset(&mut block, libc::SIGUSR1));
            must(libc::sigemptyset(&mut empty));
            must(libc::sigprocmask(
                libc::SIG_BLOCK,
                &block,
                core::ptr::null_mut(),
            ));

            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = on_usr1 as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            must(libc::sigemptyset(&mut sa.sa_mask));
            must(libc::sigaction(libc::SIGUSR1, &sa, core::ptr::null_mut()));

            let wrote = must(libc::write(
                ready_w,
                b"r".as_ptr() as *const libc::c_void,
                1,
            ));
            assert_eq!(wrote, 1);
            must(libc::close(ready_w));

            while CODE.load(Ordering::SeqCst) == 0 {
                let r = libc::sigsuspend(&empty);
                assert_eq!(r, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINTR)
                );
            }
            let result = [CODE.load(Ordering::SeqCst), VALUE.load(Ordering::SeqCst)];
            let wrote = must(libc::write(
                obs_w,
                result.as_ptr() as *const libc::c_void,
                core::mem::size_of_val(&result),
            ));
            assert_eq!(wrote as usize, core::mem::size_of_val(&result));
            must(libc::close(obs_w));
            libc::_exit(0);
        }

        must(libc::close(ready_w));
        must(libc::close(obs_w));
        let mut b = [0u8; 1];
        let got_ready = must(libc::read(ready_r, b.as_mut_ptr() as *mut libc::c_void, 1));
        assert_eq!(got_ready, 1);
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

        let mut got = [0i32; 2];
        let n = must(libc::read(
            obs_r,
            got.as_mut_ptr() as *mut libc::c_void,
            core::mem::size_of_val(&got),
        ));
        must(libc::close(obs_r));
        let st = Child::of(rc as i32).ended();
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
        must(libc::close(pidfd));

        report!(
            clone3_pidfd_created = rc > 0 && pidfd >= 0,
            pidfd_send_signal_ok = signal_rc == 0,
            pidfd_siginfo_delivered = n as usize == core::mem::size_of_val(&got) && got[0] != 0,
            pidfd_siginfo_code_is_queue = got[0] == libc::SI_QUEUE,
            pidfd_siginfo_payload = got[1] == PAYLOAD,
        );
    }
}
