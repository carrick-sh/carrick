//! Eight processes live at once, each with two threads that wait for different things: one sleeps, again and again, and
//! the other reads from a pipe. A byte for each of them wakes the reader.
//!
//! The old carrick took a whole process off its CPUs when all its threads waited. If one of them waited for a file
//! descriptor, that was wrong, and the byte never woke it. Each child says when both of its threads are there. So no
//! sleep has to be long enough.

use conformance_probes::{Child, must, pipe2, report};
use std::{thread, time::Duration};

const CHILDREN: usize = 8;

unsafe fn child(read: i32, ready: i32) -> ! {
    let (started, starts) = std::sync::mpsc::channel();
    thread::spawn(move || {
        started.send(()).unwrap();
        loop {
            thread::sleep(Duration::from_millis(50));
        }
    });
    starts.recv().unwrap();
    let mut byte = 0u8;
    if libc::write(ready, [1u8].as_ptr().cast(), 1) != 1 {
        libc::_exit(2);
    }
    let rc = libc::read(read, (&raw mut byte).cast(), 1);
    libc::_exit(if rc == 1 && byte == 7 { 0 } else { 3 });
}

fn main() {
    let (all_ready, ready) = pipe2();
    let mut children = Vec::new();
    unsafe {
        for _ in 0..CHILDREN {
            let (read, write) = pipe2();
            let pid = must(libc::fork());
            if pid == 0 {
                must(libc::close(write));
                child(read, ready);
            }
            must(libc::close(read));
            if pid > 0 {
                children.push((pid, write));
            }
        }
        must(libc::close(ready));
        let mut said = 0;
        let mut byte = 0u8;
        while said < children.len() && libc::read(all_ready, (&raw mut byte).cast(), 1) == 1 {
            said += 1;
        }
        // Long enough for several of the short sleeps, with every reader in its call.
        thread::sleep(Duration::from_millis(200));
        for &(_, write) in &children {
            must(libc::write(write, [7u8].as_ptr().cast(), 1));
        }
        let well = |&&(pid, _): &&(i32, i32)| Child::of(pid).ended() == 0;
        report!(
            ladder_forked = children.len(),
            ladder_said_ready = said,
            ladder_children_ok = children.iter().filter(well).count(),
        );
    }
}
