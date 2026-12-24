//! fork+exec stdout pipe inheritance probe.
//!
//! Mirrors the child-process shape used by Node/libuv: create a CLOEXEC pipe,
//! fork, dup the write end onto stdout (dup2 must clear FD_CLOEXEC on fd 1),
//! close the original pipe fds, self-exec a marker mode that writes to stdout,
//! and have the parent read the bytes then EOF. A wrong fd lifetime shows up as EPIPE in
//! the exec'd child or as no bytes/EOF in the parent.

use conformance_probes::{Child, errno, must, report};
use std::ffi::CString;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--write-stdout") {
        let bytes = b"child-ok";
        let written = unsafe {
            libc::write(
                libc::STDOUT_FILENO,
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len(),
            )
        };
        std::process::exit(if written == bytes.len() as isize {
            0
        } else {
            103
        });
    }

    unsafe {
        let mut pipefd = [0i32; 2];
        if libc::pipe2(pipefd.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            report!(pipe_setup_ok = false);
            return;
        }
        report!(pipe_setup_ok = true);

        let pid = must(libc::fork());
        if pid == 0 {
            must(libc::close(pipefd[0]));
            if libc::dup2(pipefd[1], libc::STDOUT_FILENO) != libc::STDOUT_FILENO {
                libc::_exit(101);
            }
            let fd_flags = libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD);
            if fd_flags < 0 || (fd_flags & libc::FD_CLOEXEC) != 0 {
                libc::_exit(102);
            }
            must(libc::close(pipefd[1]));

            let exe = CString::new(std::env::args().next().unwrap_or_default()).unwrap();
            let mode = CString::new("--write-stdout").unwrap();
            let argv = [exe.as_ptr(), mode.as_ptr(), core::ptr::null()];
            let envp = [core::ptr::null()];
            libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }

        must(libc::close(pipefd[1]));
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        let last = loop {
            let n = libc::read(pipefd[0], buf.as_mut_ptr().cast(), buf.len());
            if n <= 0 {
                break n;
            }
            out.extend_from_slice(&buf[..n as usize]);
        };
        let read_errno = if last < 0 { errno() } else { 0 };
        must(libc::close(pipefd[0]));

        let status = Child::of(pid).ended();
        let exited = libc::WIFEXITED(status);
        let code = if exited {
            libc::WEXITSTATUS(status)
        } else {
            -1
        };

        report!(
            child_exited_zero = exited && code == 0,
            child_exit_code = code,
            parent_read_child_ok = out == b"child-ok",
            parent_read_eof = last == 0,
            parent_read_errno = read_errno,
        );
    }
}
