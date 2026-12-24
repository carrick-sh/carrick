//! A thread calls `execve` while the group's leader waits in `vfork`.
//!
//! Linux ends the leader, although it waits, and the new program runs. The child of the `vfork` lives on and is still a
//! child of the process. In the old carrick the thread waited for the leader, and the leader for the child.
//!
//! The order is certain. The child says through one pipe that it runs, so the leader waits for it. Only then does the
//! thread call `execve`. The child reads from another pipe, and only the new program writes to that. If `execve` had to
//! wait for the child, this would never end.

use conformance_probes::{pipe2, report};
use std::ffi::CString;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

/// The child's ends of the two pipes.
static RUNS: AtomicI32 = AtomicI32::new(-1);
static GO: AtomicI32 = AtomicI32::new(-1);

unsafe fn receive(fd: i32) -> bool {
    let mut byte = 0u8;
    libc::read(fd, (&raw mut byte).cast(), 1) == 1
}

unsafe fn send(fd: i32) -> bool {
    libc::write(fd, [1u8].as_ptr().cast(), 1) == 1
}

/// Shares the memory of the leader, and later has it for itself. So it only makes calls.
extern "C" fn child(_: *mut libc::c_void) -> libc::c_int {
    unsafe {
        let ok = send(RUNS.load(SeqCst)) && receive(GO.load(SeqCst));
        libc::_exit(if ok { 42 } else { 1 })
    }
}

fn stage1(exe: &str) {
    let (child_runs, runs) = pipe2();
    let (go, let_go) = pipe2();
    RUNS.store(runs, SeqCst);
    GO.store(go, SeqCst);
    let words = [exe, "stage2", &let_go.to_string()].map(|word| CString::new(word).unwrap());
    std::thread::spawn(move || unsafe {
        assert!(receive(child_runs), "the child never ran");
        let argv = [
            words[0].as_ptr(),
            words[1].as_ptr(),
            words[2].as_ptr(),
            std::ptr::null(),
        ];
        libc::execve(argv[0], argv.as_ptr(), [std::ptr::null()].as_ptr());
        report!(stage1_thread_execve_failed = true);
        libc::_exit(1);
    });

    let mut stack = vec![0u8; 1 << 16];
    unsafe {
        let top = (stack.as_mut_ptr().add(stack.len()) as usize & !0xf) as *mut libc::c_void;
        let flags = libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD;
        let pid = libc::clone(child, top, flags, std::ptr::null_mut());
        // The leader ended inside that call.
        report!(stage1_leader_came_back = pid > 0);
        libc::_exit(1);
    }
}

fn stage2(let_go: i32) {
    unsafe {
        // Nobody has let the child go yet.
        let mut status = 0;
        let early = libc::waitpid(-1, &mut status, libc::WNOHANG);
        let told = send(let_go);
        let reaped = libc::waitpid(-1, &mut status, 0);
        report!(
            vfork_exec_stage2_reached = true,
            vfork_child_still_ran = early == 0,
            vfork_child_told = told,
            vfork_child_reaped =
                reaped > 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(2) {
        Some(let_go) => stage2(let_go.parse().unwrap()),
        None => stage1(&args[0]),
    }
}
