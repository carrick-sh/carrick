//! A process-wide exit_group(2) issued by the main thread must terminate live
//! sibling threads too. This catches runtimes that return from the main vCPU
//! loop while leaving host threads alive.
//!
//! The sibling never ends by itself. So if it outlives the call, the process does too, and whoever waits for it waits
//! forever.

use conformance_probes::report;
use std::{sync::mpsc, thread, time::Duration};

fn main() {
    let (started, starts) = mpsc::channel();
    let _sleeper = thread::spawn(move || {
        started.send(()).unwrap();
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    });
    report!(sibling_is_alive = starts.recv().is_ok());
    unsafe {
        // Not 0, which a process that just returns would have too.
        libc::syscall(libc::SYS_exit_group, 37i32);
        libc::_exit(99);
    }
}
