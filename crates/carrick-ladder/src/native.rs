//! Native Linux records and runner helpers for verifying the committed ladder programs.

use crate::programs::{Spec, TargetArch};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
};

/// Outputs up to this size are also stored verbatim in JSON for readable diffs.
const MAX_INLINE_OUTPUT: u64 = 64 * 1024;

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

#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
    Json(serde_json::Error),
    ProgramNameMismatch { expected: String, found: String },
    ArchMismatch { expected: String, found: String },
    ProgramMismatch { expected: String, found: String },
    KernelMismatch { expected: String, found: String },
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
        return Err(RecordError::KernelMismatch {
            expected: record.kernel.clone(),
            found: kernel.to_owned(),
        });
    }
    if record.status != run.status {
        return Err(RecordError::OutputMismatch {
            detail: format!("status expected {:?}, got {:?}", record.status, run.status),
        });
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
    use std::os::unix::process::ExitStatusExt;

    let mut child = Command::new(executable)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;

    let (out, err) = thread::scope(|scope| {
        let out_t = scope.spawn(move || hash_stream(stdout));
        let err_t = scope.spawn(move || hash_stream(stderr));
        let out = out_t
            .join()
            .map_err(|_| io::Error::other("stdout thread panicked"))?;
        let err = err_t
            .join()
            .map_err(|_| io::Error::other("stderr thread panicked"))?;
        Ok::<_, io::Error>((out?, err?))
    })?;

    let status = child.wait()?;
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

fn hash_stream(mut reader: impl Read) -> io::Result<(u64, String, Option<String>)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    let mut inline = Vec::new();
    let mut keep_inline = true;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("byte count overflow"))?;
        if keep_inline {
            if total <= MAX_INLINE_OUTPUT {
                inline.extend_from_slice(chunk);
            } else {
                inline.clear();
                keep_inline = false;
            }
        }
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    let text = if keep_inline {
        String::from_utf8(inline).ok()
    } else {
        None
    };
    Ok((total, hex, text))
}
