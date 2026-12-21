//! Event-driven witness for a run's existing diagnostic report.
//! A deadline only fails a stuck run; it never supplies the precondition.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct ReportWatch {
    fd: OwnedFd,
    path: PathBuf,
}

/// The existing soft-root diagnostic names the root separately from its
/// sibling; a blocked worker alone cannot release the SIGKILL fixture.
pub fn soft_root_has_host_wait(report: &str) -> bool {
    report
        .lines()
        .any(|line| line == "root read wait evidence: ZoneParkedObjectWait")
}

/// The diagnostic shows the root thread itself blocked on the host, off its
/// seat; a wait it parked in the ring reads otherwise.
pub fn soft_root_is_host_blocked(report: &str) -> bool {
    report
        .lines()
        .any(|line| line.starts_with("root thread ") && line.contains("Blocked"))
}

impl ReportWatch {
    pub fn new(path: &Path) -> Result<Self, String> {
        let parent = path.parent().ok_or("report has no parent directory")?;
        let parent = CString::new(parent.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        // SAFETY: inotify_init1 returns an owned descriptor or -1.
        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // SAFETY: raw is a fresh descriptor returned by inotify_init1.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: parent is NUL terminated and fd is an inotify descriptor.
        let watch = unsafe {
            libc::inotify_add_watch(
                fd.as_raw_fd(),
                parent.as_ptr(),
                libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO,
            )
        };
        if watch < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Self {
            fd,
            path: path.to_owned(),
        })
    }

    pub fn wait_for(
        &self,
        bound: Duration,
        matches: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        let deadline = Instant::now() + bound;
        loop {
            if let Ok(report) = std::fs::read_to_string(&self.path)
                && matches(&report)
            {
                return Ok(report);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "report {} never showed the required state",
                    self.path.display()
                ));
            }
            let mut fd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd points to one initialized pollfd and remains live.
            let ready = unsafe {
                libc::poll(
                    &mut fd,
                    1,
                    remaining.as_millis().min(i32::MAX as u128) as i32,
                )
            };
            if ready == 0 {
                return Err(format!(
                    "report {} never showed the required state",
                    self.path.display()
                ));
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.to_string());
            }
            let mut events = [0u8; 4096];
            // SAFETY: events is writable and fd remains live; the readiness event bounds the read.
            let read = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr().cast(),
                    events.len(),
                )
            };
            if read < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    return Err(error.to_string());
                }
            }
        }
    }
}

/// Build a `timeout --signal=KILL <seconds>s` command that re-executes the
/// current test binary on one exact test with piped stdio, so a runtime test
/// can watch a report file and release its child over stdin without creating
/// a host process directly inside `carrick-runtime/src`.
pub fn bounded_self_test_command(
    timeout_secs: u64,
    test_name: &str,
) -> std::io::Result<std::process::Command> {
    let mut command = std::process::Command::new("timeout");
    command
        .args(["--signal=KILL", &format!("{timeout_secs}s")])
        .arg(std::env::current_exe()?)
        .args(["--exact", test_name, "--nocapture"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::{bounded_self_test_command, soft_root_has_host_wait, soft_root_is_host_blocked};

    #[test]
    fn root_wait_report_requires_an_exact_settlement_verdict() {
        assert!(soft_root_has_host_wait(
            "root read wait evidence: ZoneParkedObjectWait\n"
        ));
        assert!(!soft_root_has_host_wait(
            "root read wait evidence: SchedulerHostWait\n"
        ));
        assert!(!soft_root_has_host_wait(
            "root thread: Running\nroot read wait evidence: Absent\n"
        ));
        assert!(!soft_root_has_host_wait(
            "root thread: Running\nroot read wait evidence: ZoneParkedFutexWait\n"
        ));
        assert!(!soft_root_has_host_wait(
            "root read wait evidence: ZoneParkedObjectWaitForeign\n"
        ));
    }

    #[test]
    fn root_host_block_report_requires_the_root_threads_own_line() {
        assert!(soft_root_is_host_blocked(
            "scheduler: x\nroot thread TaskKey(1): Some(Blocked)\n"
        ));
        assert!(!soft_root_is_host_blocked(
            "root thread TaskKey(1): Some(Running)\nbindings: Blocked\n"
        ));
    }

    #[test]
    fn bounded_self_test_command_targets_current_exe_with_kill_timeout() {
        let command = bounded_self_test_command(45, "example::exact_test").unwrap();
        assert_eq!(command.get_program(), "timeout");
        let args: Vec<_> = command.get_args().collect();
        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(
            args,
            vec![
                std::ffi::OsStr::new("--signal=KILL"),
                std::ffi::OsStr::new("45s"),
                current_exe.as_os_str(),
                std::ffi::OsStr::new("--exact"),
                std::ffi::OsStr::new("example::exact_test"),
                std::ffi::OsStr::new("--nocapture"),
            ]
        );
    }
}
