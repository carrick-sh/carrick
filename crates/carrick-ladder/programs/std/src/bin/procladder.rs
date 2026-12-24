//! Many processes at once: a parent has eight children that live at the same time. Each says that it runs, and then waits in
//! `pause(2)`. The parent ends and reaps them all.
//!
//!   * ladder_forked_all: all forks succeeded
//!   * ladder_reaped_all: every forked child was SIGKILLed and reaped

use conformance_probes::{errno, pipe2, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const CHILDREN: usize = 8;

fn main() {
    let mut pids: Vec<i32> = Vec::with_capacity(CHILDREN);
    unsafe {
        let (hears, says) = pipe2();
        for _ in 0..CHILDREN {
            let pid = must(libc::fork());
            if pid == 0 {
                must(libc::write(says, b"I".as_ptr().cast(), 1));
                while libc::pause() == -1 && errno() == libc::EINTR {}
                libc::_exit(1);
            }
            if pid < 0 {
                break;
            }
            pids.push(pid);
        }
        let forked = pids.len();
        // Each says that it runs. Whether it sleeps in `pause` by then, or is still on its way there, SIGKILL has to end it.
        must(libc::close(says));
        for _ in &pids {
            let mut byte = 0u8;
            let here = must(libc::read(hears, (&raw mut byte).cast(), 1));
            assert_eq!(here, 1, "a child has ended by itself");
        }
        for &pid in &pids {
            must(libc::kill(pid, libc::SIGKILL));
        }
        let mut reaped = 0usize;
        for &pid in &pids {
            let mut status = 0i32;
            let ended = libc::waitpid(pid, &mut status, 0) == pid;
            if ended && libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL {
                reaped += 1;
            }
        }
        report!(
            ladder_forked_all = forked == CHILDREN,
            ladder_reaped_all = reaped == forked,
        );
    }
}
