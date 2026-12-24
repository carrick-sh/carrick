//! Many processes at once: a parent has eight children that live at the same time, each blocked in `pause(2)`, and then ends
//! and reaps them all.
//!
//!   * ladder_forked_all: all forks succeeded
//!   * ladder_reaped_all: every forked child was SIGKILLed and reaped

use conformance_probes::{errno, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const CHILDREN: usize = 8;

/// Comes back when the child sleeps, and a child here does that only in `pause`. Its state is the letter behind its name,
/// says proc_pid_stat(5).
fn until_it_sleeps(pid: i32) {
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("a child's state");
        let (_, behind) = stat.rsplit_once(") ").expect("the name is in brackets");
        match behind.as_bytes()[0] {
            b'S' => return,
            b'Z' | b'X' => panic!("a child has ended by itself"),
            _ => {}
        }
    }
}

fn main() {
    let mut pids: Vec<i32> = Vec::with_capacity(CHILDREN);
    unsafe {
        for _ in 0..CHILDREN {
            let pid = must(libc::fork());
            if pid == 0 {
                while libc::pause() == -1 && errno() == libc::EINTR {}
                libc::_exit(1);
            }
            if pid < 0 {
                break;
            }
            pids.push(pid);
        }
        let forked = pids.len();
        for &pid in &pids {
            until_it_sleeps(pid);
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
