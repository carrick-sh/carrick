//! Native Linux records and runner helpers for verifying the committed ladder programs.

use crate::programs::{self, Case, ProgramKind, START, TargetArch};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    sync::{
        atomic::{AtomicU32, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Outputs up to this size are also stored verbatim in JSON for readable diffs.
const MAX_INLINE_OUTPUT: u64 = 64 * 1024;
/// Far longer than any program takes. `lines` takes about 2 s on x86-64.
const RUN_TIMEOUT: Duration = Duration::from_secs(120);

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
    /// Behind its name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// The program that it ran itself, and that one's SHA-256.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub brings: BTreeMap<String, String>,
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
    ProgramNameMismatch {
        expected: String,
        found: String,
    },
    ArchMismatch {
        expected: String,
        found: String,
    },
    ProgramMismatch {
        expected: String,
        found: String,
    },
    /// Its arguments, its environment, or what it brings.
    CaseMismatch {
        expected: String,
        found: String,
    },
    OutputMismatch {
        detail: String,
    },
    UnstableRuns {
        detail: String,
    },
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

/// The record with this name. A plain run has its program's.
pub fn record_path(name: &str, arch: TargetArch) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("native")
        .join(arch.name())
        .join(format!("{name}.json"))
}
/// How a case is run, as its record has it: the arguments, the environment, and what it brings.
type How = (Vec<String>, Vec<String>, BTreeMap<String, String>);
fn how(case: &Case, arch: TargetArch) -> io::Result<How> {
    let strings = |all: &[&str]| all.iter().map(|&one| one.to_owned()).collect();
    let mut brings = BTreeMap::new();
    for other in case.brings {
        let (_, bytes) = programs::brought(other, arch)?;
        brings.insert((*other).to_owned(), sha256_hex(&bytes));
    }
    Ok((strings(case.args), strings(case.env), brings))
}
/// What real Linux said to this very case. A record of another program, or of other arguments, is an error.
pub fn record_of(case: &Case, arch: TargetArch) -> Result<NativeRecord, RecordError> {
    let program = programs::committed_bytes(case.spec(), arch)?;
    let path = record_path(case.name, arch);
    let record = load_and_verify_program(&path, case.program, arch.name(), &program)?;
    let ours = how(case, arch)?;
    let its = (
        record.args.clone(),
        record.env.clone(),
        record.brings.clone(),
    );
    if ours != its {
        return Err(RecordError::CaseMismatch {
            expected: format!("{ours:?}"),
            found: format!("{its:?}"),
        });
    }
    Ok(record)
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
    case: &Case,
    arch: TargetArch,
    kernel: String,
    run: &RunDigest,
) -> io::Result<NativeRecord> {
    let (args, env, brings) = how(case, arch)?;
    Ok(NativeRecord {
        program: case.program.to_owned(),
        arch: arch.name().to_owned(),
        program_sha256: sha256_hex(&programs::committed_bytes(case.spec(), arch)?),
        args,
        env,
        brings,
        kernel,
        status: run.status,
        stdout_bytes: run.stdout_bytes,
        stdout_sha256: run.stdout_sha256.clone(),
        stdout: run.stdout.clone(),
        stderr_bytes: run.stderr_bytes,
        stderr_sha256: run.stderr_sha256.clone(),
        stderr: run.stderr.clone(),
    })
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
    let of = |bytes, sha256, text| Output {
        bytes,
        sha256,
        text,
    };
    same_output(
        "stdout",
        of(record.stdout_bytes, &record.stdout_sha256, &record.stdout),
        of(run.stdout_bytes, &run.stdout_sha256, &run.stdout),
    )?;
    same_output(
        "stderr",
        of(record.stderr_bytes, &record.stderr_sha256, &record.stderr),
        of(run.stderr_bytes, &run.stderr_sha256, &run.stderr),
    )
}

/// Where two texts differ first.
pub fn first_diff_line(got: &str, want: &str) -> String {
    let got_lines: Vec<&str> = got.lines().collect();
    let want_lines: Vec<&str> = want.lines().collect();
    for (idx, (g, w)) in got_lines.iter().zip(want_lines.iter()).enumerate() {
        if g != w {
            return format!("line {}: want {w:?}, got {g:?}", idx + 1);
        }
    }
    format!(
        "line count differed: want {} lines, got {}",
        want_lines.len(),
        got_lines.len()
    )
}

/// What a program wrote to one stream. It has the text only if that is short.
struct Output<'a> {
    bytes: u64,
    sha256: &'a str,
    text: &'a Option<String>,
}

/// An error names the first line that differs, if both texts are here.
fn same_output(stream: &str, want: Output, got: Output) -> Result<(), RecordError> {
    let same = want.bytes == got.bytes && want.sha256 == got.sha256;
    if same && (want.text.is_none() || want.text == got.text) {
        return Ok(());
    }
    let line = match (want.text, got.text) {
        (Some(want), Some(got)) => first_diff_line(got, want),
        _ => "too long to have its text here".to_owned(),
    };
    Err(RecordError::OutputMismatch {
        detail: format!(
            "{stream}: {line}; want {} bytes ({}), got {} bytes ({})",
            want.bytes, want.sha256, got.bytes, got.sha256
        ),
    })
}

/// Every limit that Docker can set, so that none depends on the machine. `as` it can't, and there is none.
const LIMITS: [&str; 15] = [
    "core=0:-1",
    "cpu=-1",
    "data=-1",
    "fsize=-1",
    "locks=-1",
    "memlock=8388608",
    "msgqueue=819200",
    "nice=0",
    "nofile=1024:524288",
    "nproc=-1",
    "rss=-1",
    "rtprio=0",
    "rttime=-1",
    "sigpending=65536",
    "stack=8388608:-1",
];

/// Real Linux, as carrick runs a program: process 1 of a container that has the committed programs and nothing else.
/// `programs/surroundings.rs` asks for all that a program finds there.
///
/// It needs Docker, for a root that is one. In a user namespace nobody could drop the groups of whoever runs this.
/// Nothing comes from the internet. The image goes when this does.
pub struct Linux {
    image: String,
}
impl Linux {
    pub fn new(arch: TargetArch) -> io::Result<Linux> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Relaxed);
        let root = format!("carrick-ladder-root-{}-{number}", process::id());
        let root = std::env::temp_dir().join(root);
        fs::create_dir(&root)?;
        let put = |name: &str, runs, bytes: &[u8]| {
            let path = root.join(name);
            fs::write(&path, bytes)?;
            let mode = if runs { 0o755 } else { 0o644 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
        };
        for spec in programs::all().filter(|spec| spec.kind != ProgramKind::Toy) {
            if spec.is_for(arch) {
                put(spec.name, true, &programs::committed_bytes(spec, arch)?)?
            }
        }
        for plain in programs::PLAIN {
            put(plain.name, plain.runs, plain.bytes)?
        }
        let mut tar = Command::new("tar")
            // Everybody may read, and run what anybody may run. The folder may be entered.
            .args(["--create", "--owner=0", "--group=0", "--mode=u=rwX,go=rX"])
            .arg("--directory")
            .args([&root, Path::new(".")])
            .stdout(Stdio::piped())
            .spawn()?;
        let archive = tar
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("tar has no output"))?;
        let image = docker(Command::new("docker").args(["import", "-"]).stdin(archive))?;
        let tar = tar.wait()?;
        fs::remove_dir_all(root)?;
        if !tar.success() {
            return Err(io::Error::other(format!("tar: {tar}")));
        }
        Ok(Linux { image })
    }

    /// Runs it three times, and wants the same three times.
    pub fn run_three_times(&self, case: &Case) -> Result<RunDigest, RecordError> {
        let first = self.run(case, RUN_TIMEOUT)?;
        for attempt in 2..=3 {
            let next = self.run(case, RUN_TIMEOUT)?;
            if next != first {
                return Err(RecordError::UnstableRuns {
                    detail: format!("run {attempt} differed from run 1: {first:?} vs {next:?}"),
                });
            }
        }
        Ok(first)
    }

    /// Once. If it takes longer than `most`, that is an error, and the container is gone.
    pub fn run(&self, case: &Case, most: Duration) -> io::Result<RunDigest> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Relaxed);
        let name = format!("carrick-ladder-{}-{number}-{}", process::id(), case.name);
        let mut create = Command::new("docker");
        create
            .args([
                "create",
                "--name",
                &name,
                "--network",
                "none",
                "--read-only",
            ])
            .args(["--log-driver", "none"])
            // Linux has to answer, and not what Docker puts before it.
            .args(["--security-opt", "seccomp=unconfined"])
            .args(["--security-opt", "apparmor=unconfined"]);
        for limit in LIMITS {
            create.args(["--ulimit", limit]);
        }
        create
            .args([&self.image, &format!("/{}", START.name)])
            .args(case.env)
            .arg(format!("/{}", case.program))
            .args(case.args);
        // The time starts when there is a container. `docker run` can take seconds to make one, and until then there is
        // nothing to stop.
        docker(&mut create)?;
        let mut start = Command::new("docker");
        start.args(["start", "--attach", &name]);
        let run = watch(start, most);
        let why_not =
            docker(Command::new("docker").args(["inspect", "--format", "{{.State.Error}}", &name]));
        // This also ends what still runs.
        docker(Command::new("docker").args(["rm", "--force", &name]))?;
        let (run, why_not) = (run?, why_not?);
        let said = run.stderr.as_deref().unwrap_or_default();
        if !why_not.is_empty() {
            return Err(io::Error::other(format!(
                "{}: {why_not}: {said}",
                case.name
            )));
        }
        let status = status(run.status)
            .map_err(|why| io::Error::other(format!("{}: {why}: {said}", case.name)))?;
        Ok(RunDigest { status, ..run })
    }
}
impl Drop for Linux {
    fn drop(&mut self) {
        if let Err(why) = docker(Command::new("docker").args(["rmi", &self.image])) {
            eprintln!("the image stays behind: {why}")
        }
    }
}

/// What it says, without the newline.
fn docker(command: &mut Command) -> io::Result<String> {
    let ran = command.stderr(Stdio::inherit()).output()?;
    if !ran.status.success() {
        return Err(io::Error::other(format!("{command:?}: {}", ran.status)));
    }
    let said = String::from_utf8(ran.stdout).map_err(io::Error::other)?;
    Ok(said.trim_end().to_owned())
}

/// How process 1 ended, from the code that `docker start` ends with. That is 128 and the number of a signal if one
/// ended it. 125 to 127 are Docker's own, or say that `start` found no such program. So none of ours may end by
/// itself with 125 or more.
fn status(docker: RecordStatus) -> Result<RecordStatus, String> {
    match docker {
        RecordStatus::Exited(0..125) => Ok(docker),
        RecordStatus::Exited(code @ 129..=192) => {
            Ok(RecordStatus::Signalled(i32::from(code) - 128))
        }
        RecordStatus::Exited(code) => Err(format!("`docker start` ended with {code}")),
        RecordStatus::Signalled(signal) => Err(format!("signal {signal} ended `docker start`")),
    }
}

/// Runs a command, and reads both of its outputs. It is an error if that isn't over after `most`.
#[cfg(unix)]
fn watch(mut command: Command, most: Duration) -> io::Result<RunDigest> {
    use std::os::unix::process::ExitStatusExt;

    let mut child = command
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

    let deadline = Instant::now() + most;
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
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "after {} ms there is no {} yet: {command:?}",
                        most.as_millis(),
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
