//! When a process ends, its children get a new parent: init, PID 1 of their PID namespace.
//!
//! LTP's `getpid01` asks this, and shells and daemons count on it (the "double fork"). Here the orphan sees both of its
//! parents: it asks once while the first one is known to live, and once after that one has been reaped.

use conformance_probes::{Child, must, pipe2, report};

/// Sends `value` to whoever reads `fd`.
unsafe fn send(fd: i32, value: i32) {
    let bytes = value.to_ne_bytes();
    if libc::write(fd, bytes.as_ptr().cast(), 4) != 4 {
        libc::_exit(1);
    }
}

/// `None` if nobody can write any more.
unsafe fn receive(fd: i32) -> Option<i32> {
    let mut bytes = [0u8; 4];
    (libc::read(fd, bytes.as_mut_ptr().cast(), 4) == 4).then(|| i32::from_ne_bytes(bytes))
}

fn main() {
    let (answer, answers) = pipe2();
    let (go, gone) = pipe2();
    unsafe {
        let child = must(libc::fork());
        if child == 0 {
            let (asked, asks) = pipe2();
            let grandchild = must(libc::fork());
            if grandchild == 0 {
                must(libc::close(gone));
                // The parent waits for this, so it still lives.
                send(answers, libc::getppid());
                send(asks, 1);
                if receive(go).is_none() {
                    libc::_exit(1);
                }
                send(answers, libc::getppid());
                libc::_exit(0);
            }
            must(libc::close(asks));
            let first = receive(asked).is_some();
            libc::_exit(if grandchild > 0 && first { 0 } else { 1 });
        }
        must(libc::close(answers));
        let before = receive(answer);
        let child_ended_well = Child::of(child).ended() == 0;
        send(gone, 1);
        let after = receive(answer);
        report!(
            reparent_ppid_was_first_parent = before == Some(child),
            reparent_first_parent_ended_well = child_ended_well,
            reparent_grandchild_ppid_is_1 = after == Some(1),
        );
    }
}
