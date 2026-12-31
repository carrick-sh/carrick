//! MAP_SHARED|MAP_ANON coherence across nested fork + signal delivery:
//! the outer process maps a shared page, forks a test process, which forks a
//! signal-sender grandchild, takes EINTR in `rt_sigtimedwait`, then increments
//! the shared page.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{Child, errno, must, pipe2};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

static USR1_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_usr1(_sig: i32) {
    USR1_HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe fn rt_sigtimedwait_empty(timeout: Duration) -> (i64, i32) {
    let set = 0u64;
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as i64,
        tv_nsec: timeout.subsec_nanos() as i64,
    };
    let rc = libc::syscall(
        libc::SYS_rt_sigtimedwait,
        &set as *const u64,
        core::ptr::null_mut::<libc::c_void>(),
        &ts as *const libc::timespec,
        8usize,
    ) as i64;
    (rc, if rc < 0 { errno() } else { 0 })
}

fn main() {
    unsafe {
        slice5::install_handler(libc::SIGUSR1, on_usr1, 0);

        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANON,
            -1,
            0,
        );
        if page == libc::MAP_FAILED {
            println!("mmap_ok=false");
            return;
        }
        let slots = page as *mut u64; // [0]=pre-fork inc, [1]=post-fork inc, [2]=grandchild inc

        let test_proc = must(libc::fork());
        if test_proc == 0 {
            *slots.add(0) += 1;

            let me = must(libc::getpid());
            let (rfd, wfd) = pipe2();
            let sig_child = must(libc::fork());
            if sig_child == 0 {
                must(libc::close(wfd));
                let mut b = [0u8; 1];
                assert_eq!(must(libc::read(rfd, b.as_mut_ptr().cast(), 1)), 1);
                must(libc::close(rfd));
                slice5::until_it_sleeps(me, me);
                must(libc::kill(me, libc::SIGUSR1));
                *slots.add(2) += 1;
                libc::_exit(0);
            }
            must(libc::close(rfd));
            let one = [1u8; 1];
            assert_eq!(must(libc::write(wfd, one.as_ptr().cast(), 1)), 1);
            must(libc::close(wfd));

            let (rc, err) = rt_sigtimedwait_empty(Duration::from_secs(6));
            let eintr = rc == -1 && err == libc::EINTR;
            *slots.add(1) += 1;
            let own = core::ptr::read_volatile(slots.add(1));
            let _ = Child::of(sig_child).ended();
            libc::_exit((eintr as i32) | ((own == 1) as i32) << 1);
        }

        let status = Child::of(test_proc).ended();
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        };
        println!("test_proc_eintr={}", code >= 0 && code & 1 != 0);
        println!("own_after_fork={}", code >= 0 && code & 2 != 0);
        println!(
            "parent_sees_prefork={}",
            core::ptr::read_volatile(slots.add(0)) == 1
        );
        println!(
            "parent_sees_postfork={}",
            core::ptr::read_volatile(slots.add(1)) == 1
        );
        println!(
            "child_inc_seen={}",
            core::ptr::read_volatile(slots.add(2)) == 1
        );
        must(libc::munmap(page, 4096));
    }
}
