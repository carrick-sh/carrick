//! Orphan reparenting to the namespace init (pid_namespaces(7)).
//!
//! A child forks a grandchild and exits. We reap the child, so it is gone for certain, and only then does the grandchild
//! ask for its parent. That must be 1, the init of its PID namespace. The container's process 1 is this program, so we
//! can also reap the grandchild.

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
    let (go, gone) = pipe2();
    let (answer, answers) = pipe2();
    unsafe {
        let child = must(libc::fork());
        if child == 0 {
            let grandchild = must(libc::fork());
            if grandchild == 0 {
                must(libc::close(gone));
                let ok = receive(go).is_some();
                send(answers, if ok { libc::getppid() } else { -1 });
                libc::_exit(42);
            }
            libc::_exit(if grandchild > 0 { 0 } else { 1 });
        }
        must(libc::close(answers));
        let child_ended_well = Child::of(child).ended() == 0;
        must(libc::write(gone, 1i32.to_ne_bytes().as_ptr().cast(), 4));
        let ppid = receive(answer);
        let mut status = 0;
        let orphan = libc::wait4(-1, &mut status, 0, core::ptr::null_mut());
        report!(
            we_are_init = libc::getpid() == 1,
            child_ended_well = child_ended_well,
            grandchild_report_ok = ppid.is_some(),
            orphan_reparented_to_init = ppid == Some(1),
            init_reaped_orphan =
                orphan > 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42,
        );
    }
}
