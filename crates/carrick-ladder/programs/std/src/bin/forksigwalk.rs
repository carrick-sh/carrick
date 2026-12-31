//! Repeated fork/reap cycles with `SIGCHLD` + `SIGUSR1` `SA_RESTART` handlers
//! while walking heap- and `.bss`-backed linked lists.
//!
//! Each child sends `SIGUSR1` to its parent (interrupting `wait4`, which must
//! restart under `SA_RESTART`) and exits 0. After each reap, the parent checks
//! that the child exited 0 and that every node in both lists is intact.

use std::sync::atomic::{AtomicU32, Ordering};

static USR1: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_chld(_: i32) {}
extern "C" fn on_usr1(_: i32) {
    USR1.fetch_add(1, Ordering::SeqCst);
}

#[repr(C)]
struct Node {
    data: u64,
    next: *mut Node,
    pad: [u64; 24],
}

const N: u64 = 48;
static mut GLOBAL_HEAD: *mut Node = std::ptr::null_mut();

unsafe fn install(sig: i32, h: extern "C" fn(i32), flags: i32) {
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = h as *const () as usize;
    sa.sa_flags = flags;
    libc::sigemptyset(&mut sa.sa_mask);
    if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
        libc::_exit(1);
    }
}

unsafe fn build_list() -> *mut Node {
    let mut head: *mut Node = std::ptr::null_mut();
    for i in (0..N).rev() {
        let node = Box::into_raw(Box::new(Node {
            data: 0xC0DE_0000 + i,
            next: head,
            pad: [0xABCD; 24],
        }));
        head = node;
    }
    head
}

unsafe fn list_intact(head: *mut Node) -> bool {
    let mut p = head;
    let mut idx = 0u64;
    while !p.is_null() {
        if idx > N {
            return false;
        }
        if (*p).data != 0xC0DE_0000 + idx || (*p).pad != [0xABCD; 24] {
            return false;
        }
        p = (*p).next;
        idx += 1;
    }
    idx == N
}

fn main() {
    unsafe {
        install(libc::SIGCHLD, on_chld, libc::SA_RESTART);
        install(libc::SIGUSR1, on_usr1, libc::SA_RESTART);
        let heap_head = build_list();
        GLOBAL_HEAD = build_list();
        let ppid = libc::getpid();
        if ppid < 1 {
            libc::_exit(1);
        }

        let mut heap_ok = true;
        let mut global_ok = true;
        let mut status_ok = true;

        for _ in 0..64 {
            let pid = libc::fork();
            if pid < 0 {
                libc::_exit(1);
            }
            if pid == 0 {
                libc::kill(ppid, libc::SIGUSR1);
                libc::_exit(0);
            }
            let mut st: libc::c_int = 0;
            let mut r = libc::wait4(pid, &mut st, 0, std::ptr::null_mut());
            if r == -1 && *libc::__errno_location() == libc::EINTR {
                status_ok = false;
                while r == -1 && *libc::__errno_location() == libc::EINTR {
                    r = libc::wait4(pid, &mut st, 0, std::ptr::null_mut());
                }
            }
            if r != pid || !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
                status_ok = false;
            }
            if !list_intact(heap_head) {
                heap_ok = false;
            }
            if !list_intact(GLOBAL_HEAD) {
                global_ok = false;
            }
            if !(heap_ok && global_ok && status_ok) {
                break;
            }
        }

        println!("heap_list_intact={heap_ok}");
        println!("global_list_intact={global_ok}");
        println!("wait_status_ok={status_ok}");
        println!("sigusr1_seen={}", USR1.load(Ordering::SeqCst) > 0);
    }
}
