//! Native Linux records and runner helpers for verifying the committed ladder programs.

use crate::programs::{Spec, TargetArch};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Outputs up to this size are also stored verbatim in JSON for readable diffs.
const MAX_INLINE_OUTPUT: u64 = 64 * 1024;
/// Upper bound for one native program run (`lines` takes ~2 s on x86-64).
const RUN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
pub enum RecordStatus {
    Exited(u8),
    Signalled(i32),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeRecord {
    pub program: String,
    pub arch: String,
    pub program_sha256: String,
    pub kernel: String,
    pub status: RecordStatus,
    pub stdout_bytes: u64,
    pub stdout_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    pub stderr_bytes: u64,
    pub stderr_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunDigest {
    pub status: RecordStatus,
    pub stdout_bytes: u64,
    pub stdout_sha256: String,
    pub stdout: Option<String>,
    pub stderr_bytes: u64,
    pub stderr_sha256: String,
    pub stderr: Option<String>,
}

impl RunDigest {
    /// Of a run whose output is all here.
    pub fn of(status: RecordStatus, stdout: &[u8], stderr: &[u8]) -> RunDigest {
        let digest = |all| hash_stream(all).expect("memory can always be read");
        let (out, err) = (digest(stdout), digest(stderr));
        RunDigest {
            status,
            stdout_bytes: out.0,
            stdout_sha256: out.1,
            stdout: out.2,
            stderr_bytes: err.0,
            stderr_sha256: err.1,
            stderr: err.2,
        }
    }
}

#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
    Json(serde_json::Error),
    ProgramNameMismatch { expected: String, found: String },
    ArchMismatch { expected: String, found: String },
    ProgramMismatch { expected: String, found: String },
    OutputMismatch { detail: String },
    UnstableRuns { detail: String },
}

impl From<io::Error> for RecordError {
    fn from(err: io::Error) -> Self {
        RecordError::Io(err)
    }
}

impl From<serde_json::Error> for RecordError {
    fn from(err: serde_json::Error) -> Self {
        RecordError::Json(err)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn record_path(spec: &Spec, arch: TargetArch) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("native")
        .join(arch.name())
        .join(format!("{}.json", spec.name))
}

/// Parses a JSON record and rejects one written for another program, arch or binary digest.
pub fn parse_and_verify_program(
    json: &str,
    program_name: &str,
    arch: &str,
    program_bytes: &[u8],
) -> Result<NativeRecord, RecordError> {
    let record: NativeRecord = serde_json::from_str(json)?;
    if record.program != program_name {
        return Err(RecordError::ProgramNameMismatch {
            expected: program_name.to_owned(),
            found: record.program,
        });
    }
    if record.arch != arch {
        return Err(RecordError::ArchMismatch {
            expected: arch.to_owned(),
            found: record.arch,
        });
    }
    let found = sha256_hex(program_bytes);
    if record.program_sha256 != found {
        return Err(RecordError::ProgramMismatch {
            expected: record.program_sha256,
            found,
        });
    }
    for (stream, text, sha) in [
        ("stdout", &record.stdout, &record.stdout_sha256),
        ("stderr", &record.stderr, &record.stderr_sha256),
    ] {
        if let Some(text) = text {
            let actual = sha256_hex(text.as_bytes());
            if actual != *sha {
                return Err(RecordError::OutputMismatch {
                    detail: format!("{stream} text sha256 {actual} does not match recorded {sha}"),
                });
            }
        }
    }
    Ok(record)
}

pub fn load_and_verify_program(
    path: &Path,
    program_name: &str,
    arch: &str,
    program_bytes: &[u8],
) -> Result<NativeRecord, RecordError> {
    let json = fs::read_to_string(path)?;
    parse_and_verify_program(&json, program_name, arch, program_bytes)
}

pub fn record_from_run(
    spec: &Spec,
    arch: TargetArch,
    program_bytes: &[u8],
    kernel: String,
    run: &RunDigest,
) -> NativeRecord {
    NativeRecord {
        program: spec.name.to_owned(),
        arch: arch.name().to_owned(),
        program_sha256: sha256_hex(program_bytes),
        kernel,
        status: run.status,
        stdout_bytes: run.stdout_bytes,
        stdout_sha256: run.stdout_sha256.clone(),
        stdout: run.stdout.clone(),
        stderr_bytes: run.stderr_bytes,
        stderr_sha256: run.stderr_sha256.clone(),
        stderr: run.stderr.clone(),
    }
}

pub fn compare_run(
    record: &NativeRecord,
    kernel: &str,
    run: &RunDigest,
) -> Result<(), RecordError> {
    if record.kernel != kernel {
        eprintln!(
            "note: {} recorded on kernel {}, running on {}",
            record.program, record.kernel, kernel
        );
    }
    if record.status != run.status {
        return Err(RecordError::OutputMismatch {
            detail: format!("status expected {:?}, got {:?}", record.status, run.status),
        });
    }
    if carrick_wire::wrong!(OnlyTheEndIsCompared) {
        return Ok(());
    }
    if record.stdout_bytes != run.stdout_bytes || record.stdout_sha256 != run.stdout_sha256 {
        return Err(RecordError::OutputMismatch {
            detail: format!(
                "stdout expected {} bytes ({}), got {} bytes ({})",
                record.stdout_bytes, record.stdout_sha256, run.stdout_bytes, run.stdout_sha256
            ),
        });
    }
    if record.stdout.is_some() && record.stdout != run.stdout {
        return Err(RecordError::OutputMismatch {
            detail: format!(
                "stdout text expected {:?}, got {:?}",
                record.stdout, run.stdout
            ),
        });
    }
    if record.stderr_bytes != run.stderr_bytes || record.stderr_sha256 != run.stderr_sha256 {
        return Err(RecordError::OutputMismatch {
            detail: format!(
                "stderr expected {} bytes ({}), got {} bytes ({})",
                record.stderr_bytes, record.stderr_sha256, run.stderr_bytes, run.stderr_sha256
            ),
        });
    }
    if record.stderr.is_some() && record.stderr != run.stderr {
        return Err(RecordError::OutputMismatch {
            detail: format!(
                "stderr text expected {:?}, got {:?}",
                record.stderr, run.stderr
            ),
        });
    }
    Ok(())
}

/// Runs `executable` three times and requires all three runs to agree identically.
pub fn run_three_times(executable: &Path) -> Result<RunDigest, RecordError> {
    let first = run_once(executable)?;
    for attempt in 2..=3 {
        let next = run_once(executable)?;
        if next != first {
            return Err(RecordError::UnstableRuns {
                detail: format!("run {attempt} differed from run 1: {first:?} vs {next:?}"),
            });
        }
    }
    Ok(first)
}

#[cfg(unix)]
pub fn run_once(executable: &Path) -> io::Result<RunDigest> {
    run_once_with_timeout(executable, RUN_TIMEOUT)
}

#[cfg(unix)]
pub fn run_once_with_timeout(executable: &Path, timeout: Duration) -> io::Result<RunDigest> {
    use std::os::unix::process::ExitStatusExt;

    let mut child = Command::new(executable)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;

    enum Done {
        Stdout(io::Result<(u64, String, Option<String>)>),
        Stderr(io::Result<(u64, String, Option<String>)>),
        Exit(io::Result<std::process::ExitStatus>),
    }

    let (tx, rx) = mpsc::channel();
    let tx_out = tx.clone();
    thread::spawn(move || {
        let _ = tx_out.send(Done::Stdout(hash_stream(stdout)));
    });
    let tx_err = tx.clone();
    thread::spawn(move || {
        let _ = tx_err.send(Done::Stderr(hash_stream(stderr)));
    });
    thread::spawn(move || {
        let _ = tx.send(Done::Exit(child.wait()));
    });

    let deadline = Instant::now() + timeout;
    let mut out = None;
    let mut err = None;
    let mut exit = None;
    while out.is_none() || err.is_none() || exit.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        let msg = match rx.recv_timeout(left) {
            Ok(msg) => msg,
            Err(_) => {
                let mut waiting = Vec::new();
                if exit.is_none() {
                    waiting.push("exit");
                }
                if out.is_none() {
                    waiting.push("stdout");
                }
                if err.is_none() {
                    waiting.push("stderr");
                }
                if exit.is_none() {
                    let _ = Command::new("kill")
                        .args(["-KILL", &pid.to_string()])
                        .status();
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "{} (pid {pid}) timed out after {}ms waiting for {}",
                        executable.display(),
                        timeout.as_millis(),
                        waiting.join(", ")
                    ),
                ));
            }
        };
        match msg {
            Done::Stdout(res) => out = Some(res?),
            Done::Stderr(res) => err = Some(res?),
            Done::Exit(res) => exit = Some(res?),
        }
    }

    let out = out.ok_or_else(|| io::Error::other("missing stdout result"))?;
    let err = err.ok_or_else(|| io::Error::other("missing stderr result"))?;
    let status = exit.ok_or_else(|| io::Error::other("missing exit status"))?;
    let status = if let Some(code) = status.code() {
        RecordStatus::Exited(u8::try_from(code).map_err(|_| io::Error::other("bad exit code"))?)
    } else if let Some(sig) = status.signal() {
        RecordStatus::Signalled(sig)
    } else {
        return Err(io::Error::other(
            "process ended with neither code nor signal",
        ));
    };

    Ok(RunDigest {
        status,
        stdout_bytes: out.0,
        stdout_sha256: out.1,
        stdout: out.2,
        stderr_bytes: err.0,
        stderr_sha256: err.1,
        stderr: err.2,
    })
}

#[cfg(target_os = "linux")]
pub fn linux_kernel_release() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/osrelease")?
        .trim()
        .to_owned())
}

struct StreamDigest {
    hasher: Sha256,
    total: u64,
    inline: Vec<u8>,
    keep_inline: bool,
}

impl Write for StreamDigest {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.total = self
            .total
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::other("byte count overflow"))?;
        if self.keep_inline {
            if self.total <= MAX_INLINE_OUTPUT {
                self.inline.extend_from_slice(buf);
            } else {
                self.inline.clear();
                self.keep_inline = false;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hash_stream(mut reader: impl io::Read) -> io::Result<(u64, String, Option<String>)> {
    let mut sink = StreamDigest {
        hasher: Sha256::new(),
        total: 0,
        inline: Vec::new(),
        keep_inline: true,
    };
    io::copy(&mut reader, &mut sink)?;
    let digest = sink.hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    let text = if sink.keep_inline {
        String::from_utf8(sink.inline).ok()
    } else {
        None
    };
    Ok((sink.total, hex, text))
}
