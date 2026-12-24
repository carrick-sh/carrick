//! Many processes at once: a parent has eight children that live at the same time, each blocked in `pause(2)`, and then ends
//! and reaps them all.
//!
//!   * ladder_forked_all: all forks succeeded
//!   * ladder_reaped_all: every forked child was SIGKILLed and reaped

use conformance_probes::report;
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const CHILDREN: usize = 8;

fn main() {
    let mut pids: Vec<i32> = Vec::with_capacity(CHILDREN);
    unsafe {
        for _ in 0..CHILDREN {
            let pid = must(libc::fork());
            if pid == 0 {
                loop {
                    libc::pause();
                }
            }
            if pid < 0 {
                break;
            }
            pids.push(pid);
        }
        let forked = pids.len();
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
