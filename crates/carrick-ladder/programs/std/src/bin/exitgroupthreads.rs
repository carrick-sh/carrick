//! exit_group(2) must terminate every thread in the process, including a live
//! sibling thread. Node's process.exit() relies on this after worker_threads
//! have existed; returning from only the main vCPU leaves the host process
//! alive as a WorkerThread.

use conformance_probes::{Child, must, report};
use std::{sync::mpsc, thread, time::Duration};

fn child() -> ! {
    let (started, starts) = mpsc::channel();
    let _sleeper = thread::spawn(move || {
        started.send(()).unwrap();
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    });
    starts.recv().unwrap();
    unsafe {
        libc::syscall(libc::SYS_exit_group, 37i32);
        libc::_exit(99);
    }
}

fn main() {
    unsafe {
        let pid = must(libc::fork());
        if pid == 0 {
            child();
        }
        let status = Child::of(pid).ended();
        report!(
            child_exited_normally = libc::WIFEXITED(status),
            child_exit_status_37 = libc::WEXITSTATUS(status) == 37,
        );
    }
}
