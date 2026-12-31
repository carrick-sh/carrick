//! Two different signals that are pending at the same time both come: signal(7).
//!
//! The parent blocks SIGUSR1 and SIGUSR2, and a child sends one of each. A pipe says when both are sent. Then the parent
//! unblocks them, and each handler has to run once.
//!
//! The old carrick kept only the last signal of another process, so the first one was lost, and whoever waited for it
//! waited for ever.
use conformance_probes::Child;
use slice5::{first, is_pending, must};
use std::sync::atomic::{AtomicI32, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static G1: AtomicI32 = AtomicI32::new(0);
static G2: AtomicI32 = AtomicI32::new(0);

extern "C" fn h1(_s: libc::c_int) {
    G1.fetch_add(1, Ordering::SeqCst);
}
extern "C" fn h2(_s: libc::c_int) {
    G2.fetch_add(1, Ordering::SeqCst);
}

unsafe fn wr(fd: i32) {
    let b = [1u8];
    must(libc::write(fd, b.as_ptr() as *const libc::c_void, 1));
}
unsafe fn rd(fd: i32) {
    let mut b = [0u8; 1];
    must(libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1));
}

fn main() {
    first::kill();
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = h1 as *const () as usize;
        must(libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()));
        sa.sa_sigaction = h2 as *const () as usize;
        must(libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut()));

        let mut to_child = [0i32; 2];
        let mut to_parent = [0i32; 2];
        must(libc::pipe(to_child.as_mut_ptr()));
        must(libc::pipe(to_parent.as_mut_ptr()));
        let parent = libc::getpid();

        let pid = must(libc::fork());
        if pid == 0 {
            rd(to_child[0]); // wait until the parent has blocked both signals
            must(libc::kill(parent, libc::SIGUSR1));
            must(libc::kill(parent, libc::SIGUSR2));
            wr(to_parent[1]);
            libc::_exit(0);
        }

        // Block both, then let the child send them so BOTH are pending at once.
        let mut block: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGUSR1);
        libc::sigaddset(&mut block, libc::SIGUSR2);
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block,
            std::ptr::null_mut(),
        ));

        wr(to_child[1]); // parent has blocked both
        rd(to_parent[0]); // child has sent both → both are pending+blocked now

        let both_wait = is_pending(libc::SIGUSR1) && is_pending(libc::SIGUSR2);
        let early = G1.load(Ordering::SeqCst) + G2.load(Ordering::SeqCst);
        println!("both_wait={both_wait} handled_early={early}");

        // Now both have to come.
        must(libc::sigprocmask(
            libc::SIG_UNBLOCK,
            &block,
            std::ptr::null_mut(),
        ));
        // Both came before that call returned.

        let g1 = G1.load(Ordering::SeqCst);
        let g2 = G2.load(Ordering::SeqCst);
        println!("usr1={g1} usr2={g2}");
        println!("child_ended_well={}", Child::of(pid).ended() == 0);
    }
}
