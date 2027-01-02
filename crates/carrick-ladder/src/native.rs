//! Native Linux records and runner helpers for verifying the committed ladder programs.

use crate::{
    ask, crash,
    directly::{self, Unpacked},
    early::{self, Early, Image},
    facts::{Container, Mounted, Tasks},
    folder::Folder,
    images::{self, Official},
    layers::Unpacks,
    programs::{
        self, Case, Files, Finds, Form, Input, KEEPS_INPUT, KILLS_ONE, ProgramKind, REFUSES, START,
        Spec, TargetArch,
    },
    yardstick,
};
#[cfg(target_os = "linux")]
use crate::{
    listen::{self, Does, Ear, Heard, Whom},
    refused,
};
use carrick_wire::wrong;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    sync::{
        OnceLock,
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
    /// Empty for somebody else's program. That one is in the image, and [`Taken`] says which image that was.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program_sha256: String,
    /// Behind its name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// The program that it ran itself, and that one's SHA-256.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub brings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Input::is_nothing")]
    pub input: Input,
    pub kernel: String,
    /// Only for a program of a slice that hasn't begun: how it was run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken: Option<Taken>,
    pub status: RecordStatus,
    pub stdout_bytes: u64,
    pub stdout_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    pub stderr_bytes: u64,
    pub stderr_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    /// Which of its calls the program needs for this answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Refused>,
}

/// The calls that a program makes, by their numbers. Each was refused once: the program and its children ran on a Linux
/// that answers ENOSYS to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    /// Of all that this rests on, so that nobody can put it into the record of another program: `asks` makes it.
    pub by_sha256: String,
    /// Without it the program said something else than its record, as it should.
    pub noticed: Vec<u32>,
    /// Without it the program said the very same. Which may be here is in [`refused::EXCEPTIONS`].
    pub unnoticed: Vec<u32>,
    /// The program makes these only in some runs: when a thread gets that far before the end, or when it has to wait for a lock.
    /// Whether it notices one that is missing is chance too, so each of them needs its place in [`refused::EXCEPTIONS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sometimes: Vec<u32>,
}
impl Refused {
    /// All that anybody has heard of the program.
    pub fn calls(&self) -> Vec<u32> {
        let sometimes = if wrong!(SometimesIsNever) {
            &[]
        } else {
            &self.sometimes[..]
        };
        [&self.noticed[..], &self.unnoticed, sometimes].concat()
    }
    /// The same without these.
    pub fn without(&self, calls: &[u32]) -> Refused {
        let but = |all: &[u32]| {
            let all = all.iter().filter(|call| !calls.contains(call));
            all.copied().collect()
        };
        Refused {
            by_sha256: self.by_sha256.clone(),
            noticed: but(&self.noticed),
            unnoticed: but(&self.unnoticed),
            sometimes: but(&self.sometimes),
        }
    }
}

/// Says when real Linux has to be asked again: if the runner is another one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taken {
    /// Of the image's files and of how a container is made.
    pub runner_sha256: String,
    /// So many runs gave this answer, and none gave another one.
    pub runs: usize,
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
    /// Nobody has asked real Linux yet. This command does.
    NoRecordYet {
        ask: String,
    },
    /// Nobody has asked it what the program does without one of its calls, or that was another program.
    NothingRefused,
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
    /// The image, the container or the number of runs has changed since.
    TakenOtherwise {
        now: Taken,
        then: Option<Taken>,
    },
    UnstableRuns {
        detail: String,
    },
    /// It was run without this call, by its number, and didn't end.
    HangsWithout {
        call: u32,
        why: io::Error,
    },
    /// The program printed `"this program can't go on"`, so its run never finished its checks.
    CantGoOn {
        case: String,
    },
    /// It makes calls for so long that nobody heard the last ones.
    TooManyCalls,
    /// It said something else than its record while somebody listened, or ended in another way. A signal can end the wait for the
    /// listener, and then the call says EINTR. So maybe it didn't make all its calls.
    HeardOtherwise(Box<RecordError>),
    /// It printed something, and these are all calls that anybody heard.
    LostCalls(Vec<u32>),
}

impl RecordError {
    /// There is no record of what the program does now. So Linux has to be asked, and nobody has made a mistake. All the others say
    /// that something is wrong.
    pub fn is_a_gap(&self) -> bool {
        match self {
            RecordError::NoRecordYet { .. }
            | RecordError::NothingRefused
            | RecordError::ProgramMismatch { .. }
            | RecordError::CaseMismatch { .. }
            | RecordError::TakenOtherwise { .. } => true,
            RecordError::Io(_)
            | RecordError::Json(_)
            | RecordError::ProgramNameMismatch { .. }
            | RecordError::ArchMismatch { .. }
            | RecordError::OutputMismatch { .. }
            | RecordError::UnstableRuns { .. }
            | RecordError::HangsWithout { .. }
            | RecordError::TooManyCalls
            | RecordError::HeardOtherwise(_)
            | RecordError::LostCalls(_)
            | RecordError::CantGoOn { .. } => wrong!(AWrongRecordIsMissing),
        }
    }
    /// For the end of a log, where a digest helps nobody.
    pub fn in_words(&self) -> String {
        match self {
            RecordError::NoRecordYet { .. } => "nobody has asked Linux yet".to_owned(),
            RecordError::NothingRefused => {
                "nobody has asked yet what it does without its calls".to_owned()
            }
            RecordError::ProgramMismatch { .. } => {
                "the program has changed since its record".to_owned()
            }
            RecordError::CaseMismatch { expected, found } => {
                format!("it was run in another way for its record: {found}, and not {expected}")
            }
            RecordError::TakenOtherwise { .. } => {
                "the container has changed since its record".to_owned()
            }
            RecordError::CantGoOn { case } => {
                format!("{case} said `{CANT_GO_ON}` and did not finish")
            }
            RecordError::Io(_)
            | RecordError::Json(_)
            | RecordError::ProgramNameMismatch { .. }
            | RecordError::ArchMismatch { .. }
            | RecordError::OutputMismatch { .. }
            | RecordError::UnstableRuns { .. }
            | RecordError::HangsWithout { .. }
            | RecordError::TooManyCalls
            | RecordError::HeardOtherwise(_)
            | RecordError::LostCalls(_) => format!("{self:?}"),
        }
    }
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

/// Where all records are.
pub fn records_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("native")
}
/// The record with this name. A plain run has its program's.
pub fn record_path(name: &str, arch: TargetArch) -> PathBuf {
    records_dir().join(arch.name()).join(format!("{name}.json"))
}
/// The record for an older Linux release, beside the main one.
pub fn older_record_path(
    name: &str,
    version: crate::facts::OlderLinuxVersion,
    arch: TargetArch,
) -> PathBuf {
    records_dir()
        .join(arch.name())
        .join(format!("{name}-linux-{version}.json"))
}
/// The older Linux release whose record should be used when running `case` on `arch` and `kernel`, if any.
pub fn older_linux_for(
    case: &Case,
    arch: TargetArch,
    kernel: &str,
) -> Option<crate::facts::OlderLinuxVersion> {
    crate::facts::otherwise_on_linux(case.name)
        .iter()
        .find_map(|older| {
            if !older.archs.contains(&arch) {
                return None;
            }
            let matches = older.version.matches(kernel) || wrong!(OlderRecordOnAnyLinux);
            matches.then_some(older.version)
        })
}
/// The record path to compare real Linux on `kernel` against for `case`.
pub fn record_path_for_linux(case: &Case, arch: TargetArch, kernel: &str) -> PathBuf {
    match older_linux_for(case, arch, kernel) {
        Some(version) => older_record_path(case.name, version, arch),
        None => record_path(case.name, arch),
    }
}
/// The same for a slice that hasn't begun: [`early`]. They have a folder of their own, so that nobody takes one of
/// them for something that carrick can do.
pub fn early_record_path(name: &str, arch: TargetArch) -> PathBuf {
    records_dir()
        .join("recorded-only")
        .join(arch.name())
        .join(format!("{name}.json"))
}
/// Path to an older-Linux record for an early case (`recorded-only/<arch>/<case>-linux-<version>.json`).
pub fn early_older_record_path(
    name: &str,
    version: crate::facts::OlderLinuxVersion,
    arch: TargetArch,
) -> PathBuf {
    records_dir()
        .join("recorded-only")
        .join(arch.name())
        .join(format!("{name}-linux-{version}.json"))
}
fn program_sha256(case: &Case, arch: TargetArch) -> io::Result<String> {
    if case.is_ours {
        Ok(sha256_hex(&case.file(arch)?))
    } else {
        Ok(String::new())
    }
}
/// How a case is run, as its record has it: the arguments, the environment, what it brings, and its input.
type How = (Vec<String>, Vec<String>, BTreeMap<String, String>, Input);
fn how(case: &Case, arch: TargetArch) -> io::Result<How> {
    let strings = |all: &[&str]| all.iter().map(|&one| one.to_owned()).collect();
    let mut brings = BTreeMap::new();
    for other in case.brings {
        let (_, bytes) = programs::brought(other, arch)?;
        brings.insert((*other).to_owned(), sha256_hex(&bytes));
    }
    Ok((strings(case.args), strings(case.env), brings, case.input))
}
/// What real Linux said to this very case. A record of another program, or of other arguments, is an error.
pub fn record_of(case: &Case, arch: TargetArch) -> Result<NativeRecord, RecordError> {
    record_in(&kept(case, &record_path(case.name, arch))?, case, arch)
}
/// What real Linux on `kernel` said to `case`: the main record unless `case` names an older
/// Linux version that matches `kernel`.
pub fn record_of_on_linux(
    case: &Case,
    arch: TargetArch,
    kernel: &str,
) -> Result<NativeRecord, RecordError> {
    let Some(version) = older_linux_for(case, arch, kernel) else {
        return record_of(case, arch);
    };
    let path = older_record_path(case.name, version, arch);
    let record = record_in(&kept(case, &path)?, case, arch)?;
    if !version.matches(&record.kernel) {
        return Err(RecordError::OutputMismatch {
            detail: format!(
                "{} was recorded on kernel {:?}, not Linux {version}",
                path.display(),
                record.kernel
            ),
        });
    }
    Ok(record)
}
/// Compares one run of `case` on `arch` and `kernel` against the kept record (or calls `on_new`
/// if no record exists yet or a `Form::First` record has nothing refused yet). Used directly by
/// `tests/native.rs::agrees`, and tested on a fake Linux 6.12 kernel with a 7.0 run digest so
/// `AgreesIgnoresOlderLinux` watches `agrees`'s real record lookup on every machine.
pub fn ask_case(
    case: &Case,
    arch: TargetArch,
    kernel: &str,
    run: &RunDigest,
    on_new: impl FnOnce(&Case, NativeRecord, RecordError) -> Result<ask::Answer, RecordError>,
) -> Result<ask::Answer, RecordError> {
    let (form, recorded) = (case.form, case.recorded_as());
    let record = if wrong!(AgreesIgnoresOlderLinux) {
        record_of(&recorded, arch)
    } else {
        record_of_on_linux(&recorded, arch, kernel)
    };
    let record = match record {
        // It may say something else than its case does as process 1. So this is no record of that.
        Err(why) if why.is_a_gap() && form != recorded.form => return Ok(ask::Answer::Waits),
        Err(why) if why.is_a_gap() => {
            let observed = record_from_run(&recorded, arch, kernel.to_owned(), run)?;
            return on_new(&recorded, observed, why);
        }
        record => record?,
    };
    compare_run(&record, kernel, run)?;
    if form == Form::First && !is_asked(&record, arch)? {
        return on_new(&recorded, record, RecordError::NothingRefused);
    }
    Ok(ask::Answer::Same)
}
fn kept(case: &Case, path: &Path) -> Result<String, RecordError> {
    fs::read_to_string(path).map_err(|why| {
        if why.kind() != io::ErrorKind::NotFound {
            return why.into();
        }
        RecordError::NoRecordYet {
            ask: format!("{} {}", ask::COMMAND, case.program),
        }
    })
}
/// The same for a slice that hasn't begun. It is an error too if the record was taken in another way than `now`.
pub fn early_record_of(
    case: &Case,
    arch: TargetArch,
    now: &Taken,
) -> Result<NativeRecord, RecordError> {
    let json = kept(case, &early_record_path(case.name, arch))?;
    early_record_in(&json, case, arch, now)
}
/// The same for an older-Linux record of an early case.
pub fn early_older_record_of(
    case: &Case,
    version: crate::facts::OlderLinuxVersion,
    arch: TargetArch,
    now: &Taken,
) -> Result<NativeRecord, RecordError> {
    let json = kept(case, &early_older_record_path(case.name, version, arch))?;
    early_record_in(&json, case, arch, now)
}
/// What `early_record_of` wants of a record, for one that has no file yet.
pub fn early_record_in(
    json: &str,
    case: &Case,
    arch: TargetArch,
    now: &Taken,
) -> Result<NativeRecord, RecordError> {
    let record = record_in(json, case, arch)?;
    if record.taken.as_ref() == Some(now) || wrong!(AnotherRunnerIsTheSame) {
        return Ok(record);
    }
    Err(RecordError::TakenOtherwise {
        now: now.clone(),
        then: record.taken,
    })
}
/// What `record_of` wants of a record, for one that has no file yet.
pub fn record_in(json: &str, case: &Case, arch: TargetArch) -> Result<NativeRecord, RecordError> {
    let sha256 = program_sha256(case, arch)?;
    let record = parse_and_verify(json, case.program, arch.name(), &sha256)?;
    let ours = how(case, arch)?;
    let its = (
        record.args.clone(),
        record.env.clone(),
        record.brings.clone(),
        record.input,
    );
    if ours != its {
        return Err(RecordError::CaseMismatch {
            expected: format!("{ours:?}"),
            found: format!("{its:?}"),
        });
    }
    Ok(record)
}

/// The line a test program prints before exiting 1 when a prerequisite call failed.
pub const CANT_GO_ON: &str = "this program can't go on";

/// Returns whether a record's stdout or stderr contains [`CANT_GO_ON`].
pub fn says_cant_go_on(record: &NativeRecord) -> bool {
    [record.stdout.as_deref(), record.stderr.as_deref()]
        .into_iter()
        .flatten()
        .any(|text| text.contains(CANT_GO_ON))
}

/// Parses a JSON record and rejects one written for another program, arch or binary digest. What the program wrote has to
/// fit its size and its digest, and to be there as text unless it is long. So a program can't print a few bytes that are none.
pub fn parse_and_verify_program(
    json: &str,
    program_name: &str,
    arch: &str,
    program_bytes: &[u8],
) -> Result<NativeRecord, RecordError> {
    parse_and_verify(json, program_name, arch, &sha256_hex(program_bytes))
}
fn parse_and_verify(
    json: &str,
    program_name: &str,
    arch: &str,
    program_sha256: &str,
) -> Result<NativeRecord, RecordError> {
    let record: NativeRecord = serde_json::from_str(json)?;
    if record.program != program_name {
        return Err(RecordError::ProgramNameMismatch {
            expected: program_name.to_owned(),
            found: record.program,
        });
    }
    if record.arch != arch && !wrong!(ARecordFromTheWrongCpu) {
        return Err(RecordError::ArchMismatch {
            expected: arch.to_owned(),
            found: record.arch,
        });
    }
    if record.program_sha256 != program_sha256 {
        return Err(RecordError::ProgramMismatch {
            expected: record.program_sha256,
            found: program_sha256.to_owned(),
        });
    }
    let (out, err) = (&record.stdout, &record.stderr);
    for (stream, text, bytes, sha) in [
        ("stdout", out, record.stdout_bytes, &record.stdout_sha256),
        ("stderr", err, record.stderr_bytes, &record.stderr_sha256),
    ] {
        let wrong = match text {
            Some(text) => {
                let actual = sha256_hex(text.as_bytes());
                (text.len() as u64 != bytes || actual != *sha).then(|| {
                    format!(
                        "has {} bytes ({actual}), and the record says {bytes} ({sha})",
                        text.len()
                    )
                })
            }
            None if bytes > MAX_INLINE_OUTPUT || wrong!(NobodyMissesTheText) => None,
            None => Some(format!("has {bytes} bytes, and they aren't here as text")),
        };
        if let Some(wrong) = wrong {
            return Err(RecordError::OutputMismatch {
                detail: format!("{stream} {wrong}"),
            });
        }
    }
    if says_cant_go_on(&record) && !wrong!(ARecordThatCantGoOnIsTaken) {
        return Err(RecordError::CantGoOn {
            case: program_name.to_owned(),
        });
    }
    Ok(record)
}

pub fn record_from_run(
    case: &Case,
    arch: TargetArch,
    kernel: String,
    run: &RunDigest,
) -> io::Result<NativeRecord> {
    let (args, env, brings, input) = how(case, arch)?;
    Ok(NativeRecord {
        program: case.program.to_owned(),
        arch: arch.name().to_owned(),
        program_sha256: program_sha256(case, arch)?,
        args,
        env,
        brings,
        input,
        kernel,
        taken: None,
        status: run.status,
        stdout_bytes: run.stdout_bytes,
        stdout_sha256: run.stdout_sha256.clone(),
        stdout: run.stdout.clone(),
        stderr_bytes: run.stderr_bytes,
        stderr_sha256: run.stderr_sha256.clone(),
        stderr: run.stderr.clone(),
        refused: None,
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
    let of = |bytes, sha256, text| Output {
        bytes,
        sha256,
        text,
    };
    let differs = [
        (
            "stdout",
            of(record.stdout_bytes, &record.stdout_sha256, &record.stdout),
            of(run.stdout_bytes, &run.stdout_sha256, &run.stdout),
        ),
        (
            "stderr",
            of(record.stderr_bytes, &record.stderr_sha256, &record.stderr),
            of(run.stderr_bytes, &run.stderr_sha256, &run.stderr),
        ),
    ];
    let mut differs = differs
        .into_iter()
        .filter_map(|(stream, want, got)| how_it_differs(stream, want, got))
        .collect::<Vec<_>>();
    if record.status != run.status {
        // A program that can't go on says why in its last lines. Without them, nobody knows.
        if wrong!(OnlyItsEndIsSaid) {
            differs.clear()
        }
        let status = format!("status expected {:?}, got {:?}", record.status, run.status);
        differs.insert(0, status)
    } else if wrong!(OnlyTheEndIsCompared) {
        return Ok(());
    }
    if differs.is_empty() {
        return Ok(());
    }
    Err(RecordError::OutputMismatch {
        detail: differs.join("; "),
    })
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

/// The first line that differs and what comes right behind it, if both texts are here. Nothing if they are the same.
fn how_it_differs(stream: &str, want: Output, got: Output) -> Option<String> {
    let same = want.bytes == got.bytes && want.sha256 == got.sha256;
    if same && (want.text.is_none() || want.text == got.text) {
        return None;
    }
    let lines = match (want.text, got.text) {
        (Some(want), Some(got)) => {
            let same = (got.lines().zip(want.lines())).take_while(|(got, want)| got == want);
            let from_there = got.lines().skip(same.count()).take(5);
            let from_there = from_there.collect::<Vec<_>>().join("\n");
            format!(
                "{}. From there on it says {from_there:?}",
                first_diff_line(got, want)
            )
        }
        _ => "too long to have its text here".to_owned(),
    };
    Some(format!(
        "{stream}: {lines}; want {} bytes ({}), got {} bytes ({})",
        want.bytes, want.sha256, got.bytes, got.sha256
    ))
}

/// Every limit that Docker can set, so that none depends on the machine. `as` it can't, and there is none.
pub(crate) const LIMITS: [&str; 15] = [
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

/// How much memory a container may have, what the kernel needs for its processes included. The largest honest case takes 130 MB. A
/// program that goes wrong without one of its calls may not take the machine from the ones beside it.
const MEMORY: &str = "1g";

/// How often an early record's program runs, one after the other and then all at once.
const IN_TURN: usize = 10;
const AT_ONCE: usize = 10;
/// How long a program may go on without one of its calls. Those that end take as long as ever.
#[cfg(target_os = "linux")]
const REFUSED_TIMEOUT: Duration = Duration::from_secs(30);
/// A number that no call has. A program that is refused only this one has to say what its record says.
#[cfg(target_os = "linux")]
const NO_CALL: u32 = 99_999;

/// New records take long, and a job on GitHub that takes too long is ended before it has said a word. So a test begins
/// no new one after this time, and the next run goes on where it stopped.
const NEW_RECORDS: Duration = Duration::from_secs(300);
pub struct NewRecords {
    since: Instant,
    /// It ends when this goes.
    _talks: mpsc::Sender<()>,
}
impl NewRecords {
    /// As long as this is there, the log says once a minute who has the machine's memory. It has run out before.
    pub fn begin() -> NewRecords {
        let (talks, ends) = mpsc::channel::<()>();
        thread::spawn(move || {
            let minute = Duration::from_secs(60);
            while ends.recv_timeout(minute) == Err(mpsc::RecvTimeoutError::Timeout) {
                say_now(&who_has_the_memory())
            }
        });
        NewRecords {
            since: Instant::now(),
            _talks: talks,
        }
    }
    pub fn time_is_up(&self) -> bool {
        self.since.elapsed() > NEW_RECORDS
    }
}

/// A line of the log that is there at once. What a test prints comes when all of them have ended, and never if the job is
/// ended before. Nobody should have to make a record twice for that.
pub fn say_now(line: &str) {
    // Without a log there is nobody to tell.
    _ = io::stderr().write_all(format!("{line}\n").as_bytes());
}

/// What the list of a record's refused calls has to rest on now: `programs/refuses.rs`, how often somebody listened, the program, its arguments and its
/// environment, what it brings, and its input.
fn asks(record: &NativeRecord, arch: TargetArch) -> io::Result<String> {
    let refuses = sha256_hex(&programs::committed_bytes(&REFUSES, arch)?);
    let (args, env) = if wrong!(ArgumentsDontCount) {
        (&Vec::new(), &Vec::new())
    } else {
        (&record.args, &record.env)
    };
    // As JSON, so that no two of them can look the same.
    let all = (
        refuses,
        LISTENS,
        &record.program_sha256,
        args,
        env,
        &record.brings,
    );
    let mut all = serde_json::to_vec(&all)?;
    // Most have none, and their lists are older than the first one that has.
    if !record.input.is_nothing() {
        serde_json::to_writer(&mut all, &record.input)?
    }
    Ok(sha256_hex(&all))
}
/// Has this very program been refused its calls, by the `refuses` that is here? If not, Linux has to be asked again.
pub fn is_asked(record: &NativeRecord, arch: TargetArch) -> io::Result<bool> {
    let asks = asks(record, arch)?;
    let refused = record.refused.as_ref();
    Ok(refused.is_some_and(|refused| refused.by_sha256 == asks || wrong!(AnyListWillDo)))
}

/// What `docker create` gets for every container, and then these.
fn options(more: &[String]) -> Vec<String> {
    let mut all = [
        "--network",
        "none",
        "--read-only",
        "--log-driver",
        "none",
        // Linux has to answer, and not what Docker puts before it.
        "--security-opt",
        "seccomp=unconfined",
        "--security-opt",
        "apparmor=unconfined",
    ]
    .map(str::to_owned)
    .to_vec();
    all.extend(LIMITS.map(|limit| format!("--ulimit={limit}")));
    // With swap it could have more.
    let most = if wrong!(MemoryHasNoLimit) {
        "8g"
    } else {
        MEMORY
    };
    all.extend(["memory", "memory-swap"].map(|which| format!("--{which}={most}")));
    all.extend_from_slice(more);
    all
}
fn early_options() -> Vec<String> {
    vec![
        format!("--hostname={}", early::HOSTNAME),
        format!("--add-host={}", early::HOSTS),
        format!("--dns={}", early::DNS),
    ]
}
/// Those that real Linux can start.
fn runnable() -> impl Iterator<Item = &'static Spec> {
    programs::all().filter(|spec| match spec.kind {
        ProgramKind::Linux | ProgramKind::Std(_) => true,
        ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front => false,
    })
}

fn plain_files(root: &Path) -> io::Result<()> {
    let mut plain = programs::PLAIN.iter();
    plain.try_for_each(|plain| write(root, plain.name, plain.runs, plain.bytes))
}
/// The program, at this path of the root folder.
fn put(root: &Path, path: &str, spec: &Spec, arch: TargetArch) -> io::Result<()> {
    write(root, path, true, &programs::committed_bytes(spec, arch)?)
}
/// Everybody may read it, and run it if it `runs`.
#[expect(
    clippy::disallowed_methods,
    reason = "it goes into an image, and nobody runs it from here"
)]
fn write(root: &Path, path: &str, runs: bool, bytes: &[u8]) -> io::Result<()> {
    let path = root.join(path);
    fs::write(&path, bytes)?;
    let mode = if runs { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// One layer of an image: a tar archive, perhaps packed.
struct Layer {
    /// The digest of the archive itself. Docker checks it.
    unpacked: String,
    size: u64,
    bytes: Box<dyn io::Read>,
}
impl Layer {
    fn all(layers: &[Vec<yardstick::Entry>]) -> io::Result<Vec<Layer>> {
        layers.iter().map(|layer| Layer::of(layer)).collect()
    }
    /// As it came from a registry.
    fn packed(layer: &carrick_oci::Layer) -> Result<Layer, carrick_oci::Error> {
        Ok(Layer {
            unpacked: layer.unpacked().to_string(),
            size: layer.size(),
            bytes: Box::new(layer.open()?),
        })
    }
    /// All of an official image.
    fn official(arch: TargetArch, which: Official) -> io::Result<Vec<Layer>> {
        let store = images::store()?;
        let image = which.get(&store, arch)?;
        let layers = image.layers().iter().map(Layer::packed);
        layers.collect::<Result<_, _>>().map_err(io::Error::other)
    }
    fn of(entries: &[yardstick::Entry]) -> io::Result<Layer> {
        let bytes = yardstick::archive(entries)?;
        Ok(Layer {
            unpacked: format!("sha256:{}", sha256_hex(&bytes)),
            size: bytes.len() as u64,
            bytes: Box::new(io::Cursor::new(bytes)),
        })
    }
}

/// Real Linux, as carrick runs a program: process 1 of a container that has the committed programs and nothing else.
/// `programs/surroundings.rs` asks for all that a program finds there. On GitHub's machines most programs have no container, and find the
/// same: [`directly`].
///
/// It needs Docker, for a root that is one. In a user namespace nobody could drop the groups of whoever runs this.
/// Nothing comes from the internet. The image goes when this does.
pub struct Linux {
    image: String,
    /// The folder that our programs are in, with a slash at its end.
    ours: &'static str,
    /// What every container is made with.
    create: Vec<String>,
    /// For the cases that have [files](Files::Of).
    with_files: Option<Box<Linux>>,
    /// Which cases run without a container here.
    directly: Directly,
    /// Whoever kills a child in a container says so only once that container has ended.
    says_it_late: bool,
}
/// Whether a case may run without a container: [`directly`].
enum Directly {
    /// None. This image is there to find out what Docker does.
    Nobody,
    /// Those that need none, where that is possible. The files are unpacked for the first of them.
    WhoeverNeedsNone(OnceLock<Result<Unpacked, String>>),
}
/// How a case is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// As its facts say.
    AsItNeeds,
    InAContainer,
    WithoutAContainer,
}
impl Linux {
    pub fn new(arch: TargetArch) -> io::Result<Linux> {
        let mut linux = Linux::with(arch, runnable(), Vec::new(), plain_files)?;
        linux.with_files = Some(Box::new(Linux::with_files(arch, Form::First)?));
        Ok(linux.each_as_it_needs())
    }
    /// For the cases that must pass and have an image. As a child, each program's file is another one: [`Form::Child`].
    fn with_files(arch: TargetArch, form: Form) -> io::Result<Linux> {
        let cases = || programs::slice_2(arch).filter(|case| case.files != Files::NotAsked);
        if let Some(case) = cases().find(|case| case.files.image() != Image::Small) {
            let why = format!("{} must pass, and nobody makes its image", case.name);
            return Err(io::Error::other(why));
        }
        let mut programs: Vec<_> = cases().map(Case::spec).collect();
        programs.push(programs::named("runs_it"));
        programs.dedup_by_key(|spec| spec.name);
        Linux::small(arch, programs.into_iter(), |root| {
            cases()
                .try_for_each(|case| write(root, case.program, true, &case.as_a(form).file(arch)?))
        })
    }
    /// The same, but in the files of slice 2's cases each program forks first, and runs in a child:
    /// [`Form::Child`]. What such a program brings is as ever.
    pub fn with_children(arch: TargetArch) -> io::Result<Linux> {
        let mut linux = Linux::with(arch, runnable(), Vec::new(), |root| {
            for case in programs::slice_2(arch) {
                let file = case.in_a_child().file(arch)?;
                write(root, case.program, true, &file)?
            }
            plain_files(root)
        })?;
        linux.with_files = Some(Box::new(Linux::with_files(arch, Form::Child)?));
        Ok(linux.each_as_it_needs())
    }
    /// From now on whoever needs no container has none, where that is possible.
    fn each_as_it_needs(mut self) -> Linux {
        let with_files = self.with_files.take();
        self.with_files = with_files.map(|linux| Box::new(linux.each_as_it_needs()));
        self.directly = Directly::WhoeverNeedsNone(OnceLock::new());
        self
    }
    /// For the programs of a slice that hasn't begun, in their image. All find a name for the machine.
    pub fn early(arch: TargetArch, early: &Early) -> io::Result<Linux> {
        let linux = match early.image {
            Image::Small => Linux::small(arch, early.programs.iter(), |_| Ok(())),
            Image::Yardstick => {
                let ours = early
                    .programs
                    .iter()
                    .chain([&START, &REFUSES, &KEEPS_INPUT]);
                let ours = ours.map(|spec| yardstick::program(spec, arch));
                let mut layers = yardstick::layers(arch)?;
                layers.push(ours.collect::<io::Result<_>>()?);
                Linux::load(arch, Layer::all(&layers)?, &early_options())
            }
            Image::Official(which) => Linux::beside(arch, early, Layer::official(arch, which)?),
        };
        Ok(linux?.each_as_it_needs())
    }
    /// For any case whose image is the small one, with [`KILLS_ONE`], so that whoever listens can also kill. Nobody takes a record there.
    pub fn that_kills(arch: TargetArch) -> io::Result<Linux> {
        Linux::small(arch, runnable().chain(early::all()), |root| {
            put(root, KILLS_ONE.name, &KILLS_ONE, arch)?;
            plain_files(root)
        })
        .map(Linux::each_as_it_needs)
    }
    /// From now on whoever kills a child in a container comes back only once the container has ended, as it can happen on a busy machine.
    /// So the case has to end when it loses that child, without another call that somebody listens to.
    pub fn says_it_late(mut self) -> Linux {
        self.says_it_late = true;
        self
    }
    /// These programs and nobody else's, a few files, and then what `more` writes.
    fn small<'a>(
        arch: TargetArch,
        programs: impl Iterator<Item = &'a Spec>,
        more: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Linux> {
        let ours = programs.chain([&START, &REFUSES]);
        Linux::with(arch, ours, early_options(), |root| {
            for folder in early::FOLDERS {
                fs::create_dir(root.join(folder))?
            }
            for (path, text) in early::TEXTS {
                write(root, path, true, text.as_ref())?
            }
            for (path, program) in early::PROGRAMS {
                put(root, path, programs::named(program), arch)?
            }
            more(root)
        })
    }
    /// For `against-docker`: these programs at the root of an official image, or alone, and what else the timed one finds there.
    pub fn to_time(
        arch: TargetArch,
        which: Option<Official>,
        finds: Finds,
        ours: &[&'static Spec],
    ) -> io::Result<Linux> {
        let ours = ours.iter().map(|spec| yardstick::program(spec, arch));
        let mut ours = ours.collect::<io::Result<Vec<_>>>()?;
        match finds {
            Finds::OnlyItsOwn => {}
            Finds::TheLines => ours.push(yardstick::four_million_lines()),
        }
        let ours = Layer::of(&ours)?;
        let mut layers = which.map_or(Ok(Vec::new()), |which| Layer::official(arch, which))?;
        layers.push(ours);
        Linux::load(arch, layers, &[])
    }
    /// What Docker calls its image, for whoever runs a container of it in a way of their own.
    pub fn image(&self) -> &str {
        &self.image
    }
    /// Somebody else's image, and one more layer with our programs.
    fn beside(arch: TargetArch, early: &Early, mut layers: Vec<Layer>) -> io::Result<Linux> {
        let mut entries = vec![yardstick::folder("carrick")];
        let ours = early.cases(arch).filter_map(Case::ours);
        for spec in ours.chain([&START, &REFUSES]) {
            let entry = yardstick::program(spec, arch)?;
            entries.push(yardstick::Entry {
                path: [b"carrick/", &entry.path[..]].concat(),
                ..entry
            })
        }
        layers.push(Layer::of(&entries)?);
        let mut linux = Linux::load(arch, layers, &early_options())?;
        linux.ours = "/carrick/";
        Ok(linux)
    }
    /// How an early record is taken now in this image. It rests on this, and on its program.
    pub fn taken(arch: TargetArch, image: Image) -> io::Result<Taken> {
        let mut all = format!("{:?}", options(&early_options()));
        let others = match image {
            Image::Small => {
                let _ = write!(all, " {:?} {:?}", early::FOLDERS, early::TEXTS);
                early::PROGRAMS
            }
            Image::Yardstick => {
                for layer in Layer::all(&yardstick::layers(arch)?)? {
                    let _ = write!(all, " {}", layer.unpacked);
                }
                &[(KEEPS_INPUT.name, KEEPS_INPUT.name)]
            }
            Image::Official(which) => {
                let _ = write!(all, " {}", which.name(arch)?);
                &[]
            }
        };
        let first = [START.name, REFUSES.name].map(|name| (name, name));
        for (path, program) in others.iter().chain(&first) {
            let bytes = programs::committed_bytes(programs::named(program), arch)?;
            let _ = write!(all, " {path} {}", sha256_hex(&bytes));
        }
        Ok(Taken {
            runner_sha256: sha256_hex(all.as_bytes()),
            runs: IN_TURN + AT_ONCE,
        })
    }
    fn with<'a>(
        arch: TargetArch,
        ours: impl Iterator<Item = &'a Spec>,
        more: Vec<String>,
        files: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Linux> {
        crash::say_once()?;
        let root = Folder::new("root")?;
        for spec in ours.filter(|spec| spec.is_for(arch)) {
            put(&root, spec.name, spec, arch)?
        }
        files(&root)?;
        let mut tar = Command::new("tar")
            // Everybody may read, and run what anybody may run. The folder may be entered.
            .args(["--create", "--owner=0", "--group=0", "--mode=u=rwX,go=rX"])
            .arg("--directory")
            .args([&*root, Path::new(".")])
            .stdout(Stdio::piped())
            .spawn()?;
        let archive = tar
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("tar has no output"))?;
        let linux = Linux::import(archive.into(), &more)?;
        let tar = tar.wait()?;
        if !tar.success() {
            return Err(io::Error::other(format!("tar: {tar}")));
        }
        Ok(linux)
    }
    fn import(archive: Stdio, more: &[String]) -> io::Result<Linux> {
        Ok(Linux {
            image: docker(Command::new("docker").args(["import", "-"]).stdin(archive))?,
            ours: "/",
            create: options(more),
            with_files: None,
            directly: Directly::Nobody,
            says_it_late: false,
        })
    }
    /// An image of these layers, the lowest first. Docker puts them together, by its own rules.
    fn load(arch: TargetArch, layers: Vec<Layer>, more: &[String]) -> io::Result<Linux> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Relaxed);
        let image = format!("carrick-ladder-image:{}-{number}", process::id());
        let names: Vec<_> = (0..layers.len()).map(|n| format!("{n}.tar")).collect();
        let digests: Vec<_> = layers.iter().map(|layer| &layer.unpacked).collect();
        let cpu = match arch {
            TargetArch::X86_64 => "amd64",
            TargetArch::Aarch64 => "arm64",
        };
        let settings = json!({
            "architecture": cpu,
            "os": "linux",
            // Give each loaded image its own Docker image ID so concurrent `docker rmi` and
            // `docker load` of identical layers cannot race on one shared image (#5324).
            "config": { "Labels": { "carrick.image": &image } },
            "rootfs": { "type": "layers", "diff_ids": digests },
        });
        let list = json!([{ "Config": "settings.json", "RepoTags": [&image], "Layers": names }]);
        let folder = Folder::new("layers")?;
        let path = folder.join("tar");
        let mut out = tar::Builder::new(fs::File::create(&path)?);
        let mut add = |name: &str, size: u64, bytes: &mut dyn io::Read| {
            let mut head = tar::Header::new_gnu();
            head.set_mode(0o644);
            head.set_size(size);
            out.append_data(&mut head, name, bytes)
        };
        for (name, text) in [("settings.json", settings), ("manifest.json", list)] {
            let text = text.to_string();
            add(name, text.len() as u64, &mut text.as_bytes())?
        }
        for (name, mut layer) in names.iter().zip(layers) {
            add(name, layer.size, &mut layer.bytes)?
        }
        out.finish()?;
        docker(
            Command::new("docker")
                .args(["load", "--quiet"])
                .stdin(fs::File::open(path)?),
        )?;
        Ok(Linux {
            image,
            ours: "/",
            create: options(more),
            with_files: None,
            directly: Directly::Nobody,
            says_it_late: false,
        })
    }

    /// An image of these layers alone, the lowest first.
    pub fn of_layers(arch: TargetArch, layers: &[Vec<yardstick::Entry>]) -> io::Result<Linux> {
        Linux::load(arch, Layer::all(layers)?, &[])
    }
    /// `docker run` with this program, for what Docker does before a program runs. All else goes through [`Linux::run`], which has a limit from
    /// the moment that there is a container, and nothing of Docker's own.
    pub fn docker_run(&self, options: &[&str], command: &str) -> io::Result<RunDigest> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Relaxed);
        let name = format!("carrick-ladder-first-{}-{number}", process::id());
        let mut run = Command::new("docker");
        run.args(["run", "--network=none", "--read-only", "--name", &name])
            .args(options)
            .args([&self.image, command]);
        let run = watch(run, Input::Nothing, DOCKER_TIMEOUT);
        // Also if it still runs. With `--force` it's no mistake if there is none.
        docker(Command::new("docker").args(["rm", "--force", &name]))?;
        run
    }
    /// The whole image as one archive, put together by Docker. It also has the empty files and folders that Docker mounts something over.
    pub fn export(&self, to: &Path) -> io::Result<()> {
        let mut create = Command::new("docker");
        // Nobody starts it, so there doesn't have to be such a program.
        let container = docker(create.args(["create", &self.image, "/nothing"]))?;
        let mut export = Command::new("docker");
        let exported = docker(export.args(["export", "--output"]).arg(to).arg(&container));
        docker(Command::new("docker").args(["rm", &container]))?;
        exported.map(drop)
    }

    /// Runs it 20 times, and wants the same each time: 10 times in turn, and then 10 at once, so that they are in each
    /// other's way.
    pub fn run_often(&self, case: &Case) -> Result<RunDigest, RecordError> {
        #[cfg(target_os = "linux")]
        crash::refuse()?;
        let first = self.run(case, RUN_TIMEOUT)?;
        let same = |run: usize, next: io::Result<RunDigest>| {
            let next = next?;
            if next == first {
                return Ok(());
            }
            Err(RecordError::UnstableRuns {
                detail: format!("run {run} differed from run 1: {first:?} vs {next:?}"),
            })
        };
        for run in 2..=IN_TURN {
            same(run, self.run(case, RUN_TIMEOUT))?
        }
        thread::scope(|scope| {
            let all = [(); AT_ONCE].map(|()| scope.spawn(|| self.run(case, RUN_TIMEOUT)));
            // All of them have ended when this returns, also after an error.
            all.into_iter().enumerate().try_for_each(|(n, run)| {
                let run = run
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("panicked")));
                same(IN_TURN + 1 + n, run)
            })
        })?;
        Ok(first)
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

    /// Refuses it each of its calls, one after the other, and compares what it says with its record.
    #[cfg(target_os = "linux")]
    pub fn refuse_each(
        &self,
        case: &Case,
        arch: TargetArch,
        record: &NativeRecord,
    ) -> Result<Refused, RecordError> {
        let without = |call: u32| {
            if !matches!(case.input, Input::Counted(_) | Input::Sequences { .. }) {
                let refuses = [REFUSES.name, &call.to_string()];
                return self.run_by(Way::AsItNeeds, &refuses, case, REFUSED_TIMEOUT);
            }
            // Only whoever listens can bring these bytes: without them the program would always say something else.
            let (run, heard) = self.run_but(case, Does::Without(call), REFUSED_TIMEOUT)?;
            if heard.late {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(run)
        };
        crash::refuse()?;
        let begins = Instant::now();
        compare_run(record, &record.kernel, &without(NO_CALL)?)?;
        let one = begins.elapsed();
        let times = if refused::MILLIONS.contains(&case.name) {
            // One loop with one call: that is the same in each run.
            1
        } else {
            LISTENS
        };
        let (calls, sometimes) = listened(times, || {
            let (run, heard) = self.run_heard(case)?;
            all_calls(case.name, arch, record, &run, heard)
        })?;
        let end_without =
            |call: u32| without(call).map_err(|why| RecordError::HangsWithout { call, why });
        let mut refused = Refused {
            by_sha256: asks(record, arch)?,
            noticed: Vec::new(),
            unnoticed: Vec::new(),
            sometimes,
        };
        for call in calls {
            let list = match end_without(call) {
                Ok(run) if compare_run(record, &record.kernel, &run).is_ok() => {
                    &mut refused.unnoticed
                }
                Ok(_) => &mut refused.noticed,
                // Somebody else's program may hang.
                Err(RecordError::HangsWithout { why, .. })
                    if why.kind() == io::ErrorKind::TimedOut && !case.is_ours =>
                {
                    &mut refused.noticed
                }
                Err(why) => return Err(why),
            };
            list.push(call)
        }
        for &call in &refused.sometimes {
            if !comes(|| self.ends_without(case, record, call))? {
                eprintln!(
                    "{}: NOT CHECKED without {}: it is on the list, but in {LISTENS} more runs it never came",
                    case.name,
                    refused::name(call, arch)
                )
            }
        }
        eprintln!(
            "{}: one run took {:.1} s, and asking about its {} calls {:.1} s",
            case.name,
            one.as_secs_f32(),
            refused.calls().len(),
            begins.elapsed().as_secs_f32()
        );
        Ok(refused)
    }

    /// Runs it once and refuses it this call, if it makes it. Says whether it did. It has to end, and what it says then is its own
    /// business. If it didn't make the call, nothing was refused, and it has to say the same as ever.
    #[cfg(target_os = "linux")]
    fn ends_without(
        &self,
        case: &Case,
        record: &NativeRecord,
        call: u32,
    ) -> Result<bool, RecordError> {
        let hangs = |why| RecordError::HangsWithout { call, why };
        let (run, heard) = self
            .run_but(case, Does::Without(call), REFUSED_TIMEOUT)
            .map_err(hangs)?;
        if heard.late {
            return Err(hangs(io::ErrorKind::TimedOut.into()));
        }
        if heard.hit.is_none() {
            compare_run(record, &record.kernel, &run)
                .map_err(|why| RecordError::HeardOtherwise(Box::new(why)))?
        }
        Ok(heard.hit.is_some())
    }

    /// Once. If it takes longer than `most`, that is an error, and the container is gone.
    pub fn run(&self, case: &Case, most: Duration) -> io::Result<RunDigest> {
        self.run_as(Way::AsItNeeds, case, most)
    }
    /// Once in a container, though it needs none. Whoever takes a new record asks this too, so that it holds for both ways.
    pub fn run_in_a_container(&self, case: &Case) -> io::Result<RunDigest> {
        self.run_as(Way::InAContainer, case, RUN_TIMEOUT)
    }
    /// Once without one, though its facts say that it says something else then. It's an error if nobody may try that.
    pub fn run_without_a_container(&self, case: &Case, most: Duration) -> io::Result<RunDigest> {
        self.run_as(Way::WithoutAContainer, case, most)
    }
    /// An error if this case doesn't belong where its facts put it. `run` is what it said there. This asks only where a case may run
    /// without a container, and each question costs one run.
    ///
    /// - If it needs a container because it says something else without one, it has to do that. Else it's on the list for nothing.
    /// - If it needs none and its record is `new`, it has to say the same in one, as process 1 and [as a child without an
    ///   `execve`](Linux::says_the_same_as_a_child). Everywhere but on GitHub's machines it has one, and the record is for all of these.
    pub fn is_where_it_belongs(
        &self,
        case: &Case,
        run: &RunDigest,
        new: bool,
    ) -> Result<(), RecordError> {
        let is_possible = match &self.directly {
            Directly::Nobody => false,
            Directly::WhoeverNeedsNone(_) => directly::is_possible(),
        };
        let wrong = |detail: String| Err(RecordError::OutputMismatch { detail });
        match directly::needs_a_container(case) {
            _ if !is_possible => Ok(()),
            None if !new => Ok(()),
            None => {
                let there = self.run_in_a_container(case)?;
                if there == *run {
                    return self.says_the_same_as_a_child(case, run);
                }
                wrong(format!(
                    "in a container it says something else, so its facts have to say `container`, and why. If a call answered -{} \
                     here, it is `Container::Never`: {run:?} vs {there:?}",
                    directly::REFUSED
                ))
            }
            Some(
                Container::Never(_)
                | Container::WithARootToWrite(_)
                | Container::WithMounts(..)
                | Container::WithAtMost(..)
                | Container::Official,
            ) => Ok(()),
            // If it's here only because it is otherwise as process 1, its two records say that already.
            Some(Container::Otherwise(_)) if !directly::shows_whether_it_needs_one(case) => Ok(()),
            Some(Container::Otherwise(why)) => {
                match self.run_without_a_container(case, RUN_TIMEOUT) {
                    Ok(here) if here == *run => wrong(format!(
                        "it says the same without a container, so its facts don't have to say {why:?}"
                    )),
                    Ok(_) => Ok(()),
                    // Also if it never ends. Then `Container::Never` is the word for it.
                    Err(why) => Err(why.into()),
                }
            }
        }
    }
    /// An error if this case says something else than `run` as a child that is the program from its start: [`Form::Child`]. A direct run has
    /// always had an `execve`, and carrick is compared with the same record in this form too.
    pub fn says_the_same_as_a_child(
        &self,
        case: &Case,
        run: &RunDigest,
    ) -> Result<(), RecordError> {
        // Whoever comes from somebody else has no such file.
        if !case.is_ours || case.form != Form::First {
            return Ok(());
        }
        let child = case.in_a_child();
        let there = self.with_the_file_of(&child)?.run_in_a_container(&child)?;
        if there == *run || wrong!(AChildMaySayAnything) {
            return Ok(());
        }
        Err(RecordError::OutputMismatch {
            detail: format!(
                "as a child of process 1 it says something else, so its facts have to say `otherwise_in_a_child`, and why: \
                 {run:?} vs {there:?}"
            ),
        })
    }
    /// The same image, and in place of its program the file of this case in its form.
    fn with_the_file_of(&self, case: &Case) -> io::Result<Linux> {
        let linux = self.with_its_files(case);
        let arch = TargetArch::host()
            .ok_or_else(|| io::Error::other("no program of ours is for this CPU"))?;
        let folder = Folder::new("one-file")?;
        write(&folder, "file", true, &case.file(arch)?)?;
        let mut create = Command::new("docker");
        // Nobody ever starts this one.
        let container = docker(create.args(["create", &linux.image, "/nothing"]))?;
        let to = format!("{container}:{}{}", linux.ours, case.program);
        let copied = docker(
            Command::new("docker")
                .arg("cp")
                .arg(folder.join("file"))
                .arg(to),
        );
        // The same file in the same image, twice at once, would be one image for Docker, and whoever is first takes it away (#5324).
        let label = format!("LABEL carrick.image={container}");
        let mut commit = Command::new("docker");
        commit.args(["commit", "--change", &label, &container]);
        let image = copied.and_then(|_| docker(&mut commit));
        docker(Command::new("docker").args(["rm", &container]))?;
        Ok(Linux {
            image: image?,
            ours: linux.ours,
            create: linux.create.clone(),
            with_files: None,
            directly: Directly::Nobody,
            says_it_late: false,
        })
    }
    fn run_as(&self, way: Way, case: &Case, most: Duration) -> io::Result<RunDigest> {
        // `start` puts the null device where the input is. Without it Docker adds strings of its own to the environment, so no
        // program with counted bytes may ask for that. Letters come through number 3, which `keeps_input` has opened.
        let front: &[&str] = match case.input {
            Input::Nothing | Input::Letters => &[START.name],
            Input::Counted(_) | Input::Sequences { .. } => &[],
        };
        self.run_by(way, front, case, most)
    }
    /// Once, and somebody hears of each call. If it still makes some when nobody listens any more, it is ended.
    #[cfg(target_os = "linux")]
    pub fn run_heard(&self, case: &Case) -> io::Result<(RunDigest, Heard)> {
        let most = if refused::MILLIONS.contains(&case.name) {
            listen::A_WHILE
        } else {
            listen::TO_THE_END
        };
        self.run_but(case, Does::Nothing, most)
    }
    /// The same, and whoever listens does something about one of the calls.
    #[cfg(target_os = "linux")]
    pub fn run_but(
        &self,
        case: &Case,
        does: Does,
        most: Duration,
    ) -> io::Result<(RunDigest, Heard)> {
        let name = container(case);
        let directly = self.goes_directly(Way::AsItNeeds, case)?;
        let end = |whom| {
            if directly {
                let unpacked = self.with_its_files(case).unpacked()?;
                return match whom {
                    Whom::All => unpacked.end(&name),
                    Whom::One(whom) => unpacked.kill_one(&name, whom),
                };
            }
            match whom {
                Whom::All => docker(Command::new("docker").args(["kill", &name])).map(drop),
                Whom::One(whom) if self.says_it_late => {
                    kill_one(&name, whom)?;
                    // If it's no longer there, it has ended too.
                    drop(docker(Command::new("docker").args(["wait", &name])));
                    kill_one(&name, whom)
                }
                Whom::One(whom) => kill_one(&name, whom),
            }
        };
        // `refuses` puts the null device where Docker would have the input, so it's whoever listens that brings it. Only letters
        // come through Docker all the same, as number 3.
        let input = case.input.bytes().map(through_a_pipe).transpose()?;
        let through_docker = match case.input {
            Input::Letters => Input::Letters,
            Input::Nothing | Input::Counted(_) | Input::Sequences { .. } => Input::Nothing,
        };
        let (run, heard) = listen::while_it_runs(Ear::new()?, most, does, input, end, |socket| {
            let start = Start {
                name: &name,
                ear: Some(socket),
                first: &[REFUSES.name, "calls"],
                way: Way::AsItNeeds,
            };
            self.run_in(start, case, through_docker, RUN_TIMEOUT)
        })?;
        // When the time is over, it is `end` that kills it.
        let run = if heard.late {
            run
        } else {
            unless_killed(case, run)?
        };
        Ok((run, heard))
    }
    /// The same, but process 1 begins as this program with these arguments, and becomes the case's.
    fn run_by(
        &self,
        way: Way,
        first: &[&str],
        case: &Case,
        most: Duration,
    ) -> io::Result<RunDigest> {
        let input = case.input;
        let name = container(case);
        let start = Start {
            name: &name,
            ear: None,
            first,
            way,
        };
        let run = self.run_in(start, case, input, most)?;
        unless_killed(case, run)
    }
    /// **Everything that asks real Linux about a program comes through here,** and here its facts decide whether it has a container.
    fn run_in(
        &self,
        start: Start<'_>,
        case: &Case,
        input: Input,
        most: Duration,
    ) -> io::Result<RunDigest> {
        let linux = self.with_its_files(case);
        let mut words = Vec::new();
        if input == Input::Letters {
            words.push(format!("{}{}", linux.ours, KEEPS_INPUT.name))
        }
        words.extend(
            start
                .first
                .first()
                .map(|front| format!("{}{front}", linux.ours)),
        );
        words.extend(start.first.iter().skip(1).map(|&word| word.to_owned()));
        words.extend(case.env.iter().map(|&one| one.to_owned()));
        words.extend(case.started_in(linux.ours));
        let run = if self.goes_directly(start.way, case)? {
            linux.run_directly(&start, &words, case, input, most)?
        } else {
            linux.run_docker(&start, &words, case, input, most)?
        };
        let said = run.stderr.as_deref().unwrap_or_default();
        let status = status(run.status, case.is_ours)
            .map_err(|why| io::Error::other(format!("{}: {why}: {said}", case.name)))?;
        Ok(RunDigest { status, ..run })
    }
    /// The one whose image this case runs in.
    fn with_its_files(&self, case: &Case) -> &Linux {
        match &self.with_files {
            Some(linux) if matches!(case.files, Files::Of(_)) => linux,
            Some(_) | None => self,
        }
    }
    /// Whether this one has no container. It's an error if somebody wants that, and nobody may.
    fn goes_directly(&self, way: Way, case: &Case) -> io::Result<bool> {
        let may = match &self.directly {
            Directly::Nobody => false,
            Directly::WhoeverNeedsNone(_) => directly::is_possible(),
        };
        without_a_container(way, case, may)
    }
    /// The files of this image, unpacked for the first who asks.
    fn unpacked(&self) -> io::Result<&Unpacked> {
        let Directly::WhoeverNeedsNone(unpacked) = &self.directly else {
            return Err(io::Error::other("nobody has unpacked this image"));
        };
        let arch = TargetArch::host()
            .ok_or_else(|| io::Error::other("no program of ours is for this CPU"))?;
        let unpacked = unpacked.get_or_init(|| {
            Unpacked::new(arch, |to| self.export(to)).map_err(|why| why.to_string())
        });
        unpacked
            .as_ref()
            .map_err(|why| io::Error::other(why.clone()))
    }
    fn run_directly(
        &self,
        start: &Start<'_>,
        words: &[String],
        case: &Case,
        input: Input,
        most: Duration,
    ) -> io::Result<RunDigest> {
        let unpacked = self.unpacked()?;
        let ends = || unpacked.end(start.name);
        let starts = unpacked.starts(start.name, start.ear, words)?;
        let run = watch_and_end(starts, input, most, Some(&ends))?;
        if run.status == RecordStatus::Exited(directly::NO_MEMORY) {
            return Err(killed(case));
        }
        Ok(run)
    }
    fn run_docker(
        &self,
        start: &Start<'_>,
        words: &[String],
        case: &Case,
        input: Input,
        most: Duration,
    ) -> io::Result<RunDigest> {
        let interactive = (!input.is_nothing()).then_some("--interactive");
        let mut create = Command::new("docker");
        create
            .args(["create", "--name", start.name])
            .args(interactive)
            .args(&self.create);
        create.args(its_own_options(case));
        if let Some(ear) = start.ear {
            let to = directly::LISTENER;
            let ear = format!("type=bind,source={},target={to}", ear.display());
            create.args(["--mount", &ear]);
        }
        let mut begins = Command::new("docker");
        begins.args(["start", "--attach"]).args(interactive);
        create.arg(&self.image).args(words);
        // The time starts when there is a container. `docker run` can take seconds to make one, and until then there is
        // nothing to stop.
        docker(&mut create)?;
        begins.arg(start.name);
        let run = watch(begins, input, most);
        let state = "{{.State.OOMKilled}} {{.State.Error}}";
        let state = docker(Command::new("docker").args(["inspect", "--format", state, start.name]));
        // This also ends what still runs.
        docker(Command::new("docker").args(["rm", "--force", start.name]))?;
        // Memory first: if there was none left, that is why the program didn't end.
        let state = state?;
        let why_not = match state.strip_prefix("true") {
            Some(_) => return Err(killed(case)),
            None => state.trim_start_matches("false").trim_start(),
        };
        let run = run?;
        if !why_not.is_empty() {
            let said = run.stderr.as_deref().unwrap_or_default();
            return Err(io::Error::other(format!(
                "{}: {why_not}: {said}",
                case.name
            )));
        }
        Ok(run)
    }
}
/// What `docker create` gets for this case and for no other. Most get nothing.
fn its_own_options(case: &Case) -> Vec<String> {
    // The last word counts, and the one before it is `--read-only`.
    let writes = directly::may_write_its_root(case).then(|| "--read-only=false".to_owned());
    let mounts = directly::its_mounts(case).iter().map(Mounted::option);
    let everybodys = wrong!(EveryCaseFindsATree).then(|| "--tmpfs=/tmp".to_owned());
    let limit = directly::its_limit(case).filter(|_| !wrong!(ALimitIsNotPassedOn));
    let all = writes.into_iter().chain(mounts);
    let all = all.chain(limit.map(Tasks::option));
    all.chain(everybodys).collect()
}
/// Whether this case has no container if somebody starts it in this way. `may` says whether this machine runs any program without one. It's an
/// error if somebody wants that, and nobody may.
fn without_a_container(way: Way, case: &Case, may: bool) -> io::Result<bool> {
    let needs = directly::needs_a_container(case);
    match (way, needs) {
        (Way::InAContainer, _) => Ok(false),
        (Way::AsItNeeds, Some(Container::WithMounts(..)))
            if wrong!(TreesAreMountedInTheMachine) =>
        {
            Ok(may)
        }
        (Way::AsItNeeds, Some(Container::WithAtMost(..))) if wrong!(ALimitIsLeftToTheMachine) => {
            Ok(may)
        }
        (Way::AsItNeeds, needs) => Ok(may && needs.is_none()),
        (
            Way::WithoutAContainer,
            Some(
                needs @ (Container::Never(_)
                | Container::WithARootToWrite(_)
                | Container::WithMounts(..)
                | Container::WithAtMost(..)
                | Container::Official),
            ),
        ) => Err(io::Error::other(format!(
            "{} never runs without a container: {}",
            case.name,
            needs.why()
        ))),
        (Way::WithoutAContainer, None | Some(Container::Otherwise(_))) if may => Ok(true),
        (Way::WithoutAContainer, None | Some(Container::Otherwise(_))) => Err(io::Error::other(
            "only a machine of GitHub's runs programs without a container",
        )),
    }
}
/// How one run begins.
struct Start<'a> {
    /// What its container is called, or its cgroup.
    name: &'a str,
    /// The socket of whoever listens to it.
    ear: Option<&'a Path>,
    /// It begins as this program with these arguments, and becomes the case's.
    first: &'a [&'a str],
    way: Way,
}
/// Docker may say that the memory ran out only after it has said that the program has ended. But nobody inside of a container can
/// kill its process 1, and none of our programs in a child is ever killed. So this ending is no answer, whatever Docker says.
fn unless_killed(case: &Case, run: RunDigest) -> io::Result<RunDigest> {
    if run.status == RecordStatus::Signalled(9) && !wrong!(WhoIsKilledHasAnswered) {
        return Err(killed(case));
    }
    Ok(run)
}
fn killed(case: &Case) -> io::Error {
    io::Error::other(format!(
        "{} was killed: it took more than its {MEMORY} of memory, or somebody else ended it",
        case.name
    ))
}
/// So often somebody listens to a program before its list of calls is written down.
const LISTENS: usize = 5;
/// Whether a call that comes only sometimes came in one of these runs, so that it could be refused. The first such run is the last.
/// This repeats no run that went wrong: that is an error at once.
#[cfg(target_os = "linux")]
fn comes(mut run: impl FnMut() -> Result<bool, RecordError>) -> Result<bool, RecordError> {
    for _ in 0..LISTENS {
        if run()? || wrong!(OneRefusalIsEnough) {
            return Ok(true);
        }
    }
    Ok(false)
}
/// The calls that came each time that somebody listened, and those that came only sometimes. Both are in order.
#[cfg(target_os = "linux")]
fn listened(
    times: usize,
    mut listen: impl FnMut() -> Result<Vec<u32>, RecordError>,
) -> Result<(Vec<u32>, Vec<u32>), RecordError> {
    let times = if wrong!(OneRunSaysAllCalls) { 1 } else { times };
    let mut heard = BTreeMap::new();
    for _ in 0..times {
        for call in listen()?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
        {
            *heard.entry(call).or_insert(0) += 1
        }
    }
    let (always, sometimes): (Vec<_>, Vec<_>) = heard.into_iter().partition(|&(_, n)| n == times);
    let calls = |all: Vec<(u32, usize)>| all.into_iter().map(|(call, _)| call).collect();
    Ok((calls(always), calls(sometimes)))
}
/// The calls that somebody heard, if these are all that the program makes.
#[cfg(target_os = "linux")]
fn all_calls(
    case: &str,
    arch: TargetArch,
    record: &NativeRecord,
    run: &RunDigest,
    heard: Heard,
) -> Result<Vec<u32>, RecordError> {
    if heard.late {
        // It was ended, so it couldn't say all that it says.
        if !refused::MILLIONS.contains(&case) && !wrong!(AnybodyMayGoOn) {
            return Err(RecordError::TooManyCalls);
        }
    } else if !wrong!(NobodyComparesWhoIsHeard) {
        compare_run(record, &record.kernel, run)
            .map_err(|why| RecordError::HeardOtherwise(Box::new(why)))?
    }
    let calls: Vec<u32> = heard.calls.into_keys().collect();
    if record.stdout_bytes > 0 && refused::lost_the_last(&calls, arch) {
        return Err(RecordError::LostCalls(calls));
    }
    Ok(calls)
}
/// A name that no other container has.
fn container(case: &Case) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Relaxed);
    format!("carrick-ladder-{}-{number}-{}", process::id(), case.name)
}
impl Drop for Linux {
    fn drop(&mut self) {
        // An image can stand on another one of ours, which stays until its own owner goes.
        let mut removes = Command::new("docker");
        if let Err(why) = docker(removes.args(["rmi", "--no-prune", &self.image])) {
            eprintln!("the image stays behind: {why}")
        }
    }
}

/// How long Docker itself may take for one command.
const DOCKER_TIMEOUT: Duration = Duration::from_secs(120);
/// How this machine's Docker unpacks a layer. That is the kernel's doing, and `docker info` says it.
pub fn unpacks() -> io::Result<Unpacks> {
    let about = "{{.ServerVersion}} {{.Driver}} {{.DriverStatus}}";
    let about = docker(Command::new("docker").args(["info", "--format", about]))?;
    say_now(&format!("Docker {about}"));
    let has = |what| about.contains(" overlay2 ") && about.contains(what);
    if has("[Native Overlay Diff true]") {
        Ok(Unpacks::Alone)
    } else if has("[Native Overlay Diff false]") {
        Ok(Unpacks::Over)
    } else {
        let why = format!("nobody has asked a Docker like this one: {about}");
        Err(io::Error::other(why))
    }
}
/// What it says, without the newline. It is an error if it takes too long, so that we hear which command that was. If it fails, the
/// error has its reason.
fn docker(command: &mut Command) -> io::Result<String> {
    let ran = docker_ends(command)?;
    let why = String::from_utf8_lossy(&ran.stderr);
    let why = why.trim_end();
    if !ran.status.success() {
        let status = ran.status;
        return Err(io::Error::other(format!("{command:?}: {status}: {why}")));
    }
    if !why.is_empty() {
        say_now(why)
    }
    let said = String::from_utf8(ran.stdout).map_err(io::Error::other)?;
    Ok(said.trim_end().to_owned())
}
/// Kills one process of this container, from inside: [`KILLS_ONE`].
#[cfg(target_os = "linux")]
fn kill_one(container: &str, whom: u32) -> io::Result<()> {
    let kills = format!("/{}", KILLS_ONE.name);
    let mut command = Command::new("docker");
    command.args(["exec", container, &kills, &whom.to_string()]);
    let ran = docker_ends(&mut command)?;
    let why = String::from_utf8_lossy(&ran.stderr);
    let why = format!("{command:?}: {}: {}", ran.status, why.trim_end());
    match ran.status.code() {
        Some(0) => Ok(()),
        // The program itself says so, without a word: nobody has this number, or it's none that it may kill.
        Some(1 | 2) if ran.stderr.is_empty() => Err(io::Error::other(why)),
        // The program was killed with its container, or Docker found no container any more.
        _ => Err(listen::cut_off(why)),
    }
}
/// Waits until this command has ended, however it ends.
fn docker_ends(command: &mut Command) -> io::Result<process::Output> {
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || _ = tx.send(child.wait_with_output()));
    let ran = rx.recv_timeout(DOCKER_TIMEOUT);
    ran.map_err(|_| {
        let busy = how_busy();
        io::Error::other(format!("{command:?} doesn't end: {busy}"))
    })?
}

/// How process 1 ended, from the code that `docker start` ends with. That is 128 and the number of a signal if one
/// ended it. 125 to 127 are Docker's own, or say that `start` found no such program. So none of ours may end by
/// itself with 125 or more. Somebody else's may: a loader ends with 127 and dash with 255. Then Docker has no complaint of its own, and
/// whoever calls this has asked it.
///
/// The front of [`Form::Child`] says in the same way how its child ended, and so does the program that starts
/// the one of [`Form::Execed`].
pub fn status(said: RecordStatus, is_ours: bool) -> Result<RecordStatus, String> {
    match said {
        RecordStatus::Exited(0..125) => Ok(said),
        RecordStatus::Exited(code @ 129..=192) => {
            Ok(RecordStatus::Signalled(i32::from(code) - 128))
        }
        RecordStatus::Exited(code) if is_ours || code == 125 => {
            Err(format!("whoever waited for it ended with {code}"))
        }
        RecordStatus::Exited(_) => Ok(said),
        RecordStatus::Signalled(signal) => {
            Err(format!("signal {signal} ended whoever waited for it"))
        }
    }
}

/// What the machine says about itself, in one line. If something doesn't end, this tells whether the program is slow or everything.
fn how_busy() -> String {
    let files = [
        "/proc/loadavg",
        "/proc/pressure/cpu",
        "/proc/pressure/io",
        "/proc/pressure/memory",
    ];
    let said = files.map(|file| match std::fs::read_to_string(file) {
        Ok(text) => format!("{file} {}", text.lines().collect::<Vec<_>>().join(", ")),
        Err(why) => format!("{file} {why}"),
    });
    format!("{}; {}", said.join("; "), who_has_the_memory())
}
/// How much memory there is and how much of it is free, and who has the rest. A `tmpfs` and `/dev/shm` belong to no process, and
/// neither does what the kernel has for itself. proc_meminfo(5) calls these two `Shmem` and `Slab`.
fn who_has_the_memory() -> String {
    const LINES: [&str; 6] = [
        "MemTotal:",
        "MemFree:",
        "MemAvailable:",
        "AnonPages:",
        "Shmem:",
        "Slab:",
    ];
    let machine = std::fs::read_to_string("/proc/meminfo").map(|text| {
        let ours = |line: &&str| LINES.iter().any(|key| line.starts_with(key));
        let ours = text.lines().filter(ours);
        ours.map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(", ")
    });
    let machine = machine.unwrap_or_else(|why| why.to_string());
    let processes = match processes() {
        Ok(all) => {
            let largest = all.iter().take(3);
            let largest =
                largest.map(|one| format!("{} ({}) {} kB", one.name, one.number, one.kib));
            let largest = largest.collect::<Vec<_>>().join(", ");
            // Many small ones take as much as a large one.
            let mut names = BTreeMap::<&str, (u64, u32)>::new();
            for one in &all {
                let (kib, count) = names.entry(&one.name).or_default();
                *kib += one.kib;
                *count += 1
            }
            let say = |name: &str| {
                let (kib, count) = names.get(name).copied().unwrap_or_default();
                format!("{count} {name} {kib} kB")
            };
            let mut most: Vec<_> = names.keys().copied().collect();
            most.sort_unstable_by_key(|&name| std::cmp::Reverse(names[name]));
            let most: Vec<_> = most.into_iter().take(3).map(say).collect();
            let docker = DOCKERS.map(say);
            format!(
                "the largest processes: {largest}; together, by name: {}; Docker's: {}",
                most.join(", "),
                docker.join(", ")
            )
        }
        Err(why) => why.to_string(),
    };
    format!("/proc/meminfo {machine}; {processes}")
}
/// Docker's own processes, and the command. The kernel keeps 15 letters of a name, so the last one is `containerd-shim-runc-v2`.
const DOCKERS: [&str; 4] = ["dockerd", "docker", "containerd", "containerd-shim"];
struct Process {
    kib: u64,
    number: u32,
    name: String,
}
/// Each process of the machine that has memory. The largest comes first.
fn processes() -> io::Result<Vec<Process>> {
    let mut all = Vec::new();
    for process in std::fs::read_dir("/proc")? {
        let process = process?;
        // What has no number isn't a process, or it's `self`, which has a number of its own as well.
        let Ok(number) = process.file_name().to_string_lossy().parse() else {
            continue;
        };
        // Whoever has ended meanwhile has no memory.
        let Ok(status) = std::fs::read_to_string(process.path().join("status")) else {
            continue;
        };
        let value = |key| status.lines().find_map(|line| line.strip_prefix(key));
        let size = value("VmRSS:").and_then(|size| size.trim().strip_suffix(" kB"));
        let Some(kib) = size.and_then(|size| size.parse().ok()) else {
            continue;
        };
        let name = value("Name:").unwrap_or_default().trim().to_owned();
        all.push(Process { kib, number, name })
    }
    all.sort_unstable_by_key(|process| std::cmp::Reverse(process.kib));
    Ok(all)
}

/// What a program says, and somebody who answers it. The letters are `abc…zabc…`, from one answer to the next.
pub struct Conversation<R, W> {
    says: R,
    /// Nothing once it's closed.
    hears: Option<W>,
    /// The line that isn't at its end yet.
    line: Vec<u8>,
    given: usize,
}
impl<R, W: Write> Conversation<R, W> {
    pub fn new(says: R, hears: W) -> Conversation<R, W> {
        Conversation {
            says,
            hears: Some(hears),
            line: Vec::new(),
            given: 0,
        }
    }
    fn give(&mut self, count: usize) {
        let letters = (b'a'..=b'z').cycle().skip(self.given % 26).take(count);
        self.given += count;
        if let Some(hears) = &mut self.hears {
            // If the program has gone, its end says so.
            _ = hears.write_all(&letters.collect::<Vec<_>>());
        }
    }
    fn answer(&mut self) {
        let line = std::mem::take(&mut self.line);
        if line == b"the end" {
            self.hears = None
        }
        let count = line.strip_prefix(b"more ");
        let count = count.and_then(|count| str::from_utf8(count).ok()?.parse().ok());
        if let Some(count) = count {
            self.give(count)
        }
    }
}
impl<R: io::Read, W: Write> io::Read for Conversation<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.says.read(buf)?;
        for &byte in &buf[..len] {
            match byte {
                b'\n' => self.answer(),
                byte => self.line.push(byte),
            }
        }
        Ok(len)
    }
}

/// If the program ends before it has read everything, nobody takes the rest, and what it says shows whether that's right.
fn write_beside(mut to: impl Write + Send + 'static, input: Vec<u8>) {
    thread::spawn(move || _ = to.write_all(&input));
}
/// The end of a pipe that these bytes come out of, and then nothing more.
///
/// It belongs to whoever runs the tests. Docker's belongs to root, and so does carrick's (docs/linux.md). So a program that prints
/// whose its input is would say something else as soon as somebody listens, and no record of it could be taken.
#[cfg(target_os = "linux")]
fn through_a_pipe(input: Vec<u8>) -> io::Result<OwnedFd> {
    let (from, to) = io::pipe()?;
    write_beside(to, input);
    Ok(from.into())
}

/// Runs a command, gives it this input through a pipe, or the null device, and reads both of its outputs. It is an error if that
/// isn't over after `most`.
#[cfg(unix)]
fn watch(command: Command, input: Input, most: Duration) -> io::Result<RunDigest> {
    watch_and_end(command, input, most, None)
}
/// How somebody ends what `watch_and_end` runs. After that it has to go by itself.
type Ends<'a> = &'a dyn Fn() -> io::Result<()>;
/// If it takes too long and there is somebody who ends it, this comes back only after its process has gone.
fn watch_and_end(
    mut command: Command,
    input: Input,
    most: Duration,
    ends: Option<Ends<'_>>,
) -> io::Result<RunDigest> {
    use std::os::unix::process::ExitStatusExt;

    let mut child = command
        .stdin(match input {
            Input::Nothing => Stdio::null(),
            Input::Letters | Input::Counted(_) | Input::Sequences { .. } => Stdio::piped(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(all) = input.bytes() {
        write_beside(child.stdin.take().expect("a pipe"), all)
    }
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
    let hears = child.stdin.take();
    thread::spawn(move || {
        let read = match hears {
            Some(hears) => hash_stream(Conversation::new(stdout, hears)),
            None => hash_stream(stdout),
        };
        let _ = tx_out.send(Done::Stdout(read));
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
                let why = io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "after {} ms there is no {} yet: {command:?}: {}",
                        most.as_millis(),
                        waiting.join(", "),
                        how_busy()
                    ),
                );
                if let Some(ends) = ends {
                    ends()?;
                    while exit.is_none() {
                        let gone = |_| io::Error::other("nobody waits for its process");
                        if let Done::Exit(end) = rx.recv().map_err(gone)? {
                            exit = Some(end?)
                        }
                    }
                }
                return Err(why);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn what_doesnt_end_says_how_busy_the_machine_is() {
        let mut command = Command::new("sleep");
        command.arg("5");
        let why = watch(command, Input::Nothing, Duration::from_millis(10))
            .expect_err("it sleeps for longer");
        assert_eq!(why.kind(), io::ErrorKind::TimedOut);
        let why = why.to_string();
        assert!(why.contains("there is no exit"), "{why}");
        assert!(why.contains("/proc/loadavg "), "{why}");
        assert!(why.contains("MemAvailable"), "{why}");
        assert!(why.contains("the largest processes: "), "{why}")
    }
    /// If the memory is gone, this says who has it.
    #[test]
    fn the_largest_process_is_named() {
        const MUCH: u64 = 64 << 10;
        let mut has_much = vec![0u8; (MUCH as usize) << 10];
        has_much.fill(1);
        let all = processes().expect("/proc");
        assert!(all.is_sorted_by(|a, b| a.kib >= b.kib));
        let me = std::process::id();
        let mine: Vec<_> = all.iter().filter(|one| one.number == me).collect();
        assert_eq!(mine.len(), 1, "each process counts once");
        assert!(mine[0].kib >= MUCH, "{} kB", mine[0].kib);
        drop(has_much);
        let said = who_has_the_memory();
        for part in [
            "Shmem: ",
            "Slab: ",
            "the largest processes: ",
            "by name: ",
            " dockerd ",
        ] {
            assert!(said.contains(part), "{said}")
        }
    }

    /// The memory ran out, and Docker hasn't said so yet.
    #[test]
    fn who_is_killed_hasnt_answered() {
        let case = Case::plain("asks");
        let ends = |status| unless_killed(&case, RunDigest::of(status, b"", b""));
        let why = ends(RecordStatus::Signalled(9)).expect_err("somebody killed it");
        assert_eq!(why.to_string(), killed(&case).to_string());
        for status in [RecordStatus::Exited(9), RecordStatus::Signalled(11)] {
            assert_eq!(ends(status).expect("its own end").status, status);
        }
    }

    /// Records that are committed, of one program each time.
    fn records(names: &[&str]) -> Vec<NativeRecord> {
        let arch = TargetArch::X86_64;
        let of = |name: &&str| {
            let mut all = programs::recorded(arch);
            let case = all.find(|case| case.name == *name).expect("it is ours");
            record_of(&case, arch).expect("its record")
        };
        names.iter().map(of).collect()
    }
    #[test]
    fn a_list_is_of_one_case() {
        let asks = |record: &NativeRecord| asks(record, TargetArch::X86_64).expect("`refuses`");
        let two = records(&["wait4-groups", "wait4-clones"]);
        assert_eq!(two[0].program_sha256, two[1].program_sha256);
        assert_ne!(asks(&two[0]), asks(&two[1]), "it is another case");
        type Change = fn(&mut NativeRecord);
        let changes: [Change; 5] = [
            |other| other.program_sha256 = "0".into(),
            |other| other.args.push("x".into()),
            // The same word in another place.
            |other| other.env = std::mem::take(&mut other.args),
            |other| _ = other.brings.insert("x".into(), "0".into()),
            |other| _ = other.brings.insert("y".into(), "0".into()),
        ];
        let mut all: Vec<_> = changes
            .iter()
            .map(|change| {
                let mut other = two[0].clone();
                change(&mut other);
                asks(&other)
            })
            .collect();
        all.push(asks(&two[0]));
        all.sort();
        all.dedup();
        assert_eq!(all.len(), changes.len() + 1, "it is another case");
        // What Linux said is no part of it.
        let mut same = two[0].clone();
        (same.kernel, same.refused) = ("6.12".into(), None);
        assert_eq!(asks(&same), asks(&two[0]));
    }

    /// A thread that the end of the program overtakes makes its call only sometimes, and nobody may take that for a change.
    #[test]
    fn a_call_that_comes_only_sometimes_is_marked() {
        let runs = [
            vec![1, 56],
            vec![56, 1],
            vec![1, 56, 202],
            vec![1, 56],
            vec![1],
        ];
        let mut next = runs.iter().cloned();
        let heard = listened(LISTENS, || {
            Ok(next.next().expect("nobody listens more often"))
        });
        let heard = heard.expect("nothing went wrong");
        assert_eq!(heard, (vec![1], vec![56, 202]), "somebody listened once");
        // Carrick has to have those too before the case can pass.
        let refused = Refused {
            by_sha256: String::new(),
            noticed: vec![1],
            unnoticed: vec![12],
            sometimes: vec![56, 202],
        };
        assert_eq!(refused.calls(), [1, 12, 56, 202], "all that it makes");
        // What goes wrong in a later run counts too.
        let mut runs = 0;
        let why = listened(LISTENS, || {
            runs += 1;
            if runs == LISTENS {
                return Err(RecordError::TooManyCalls);
            }
            Ok(vec![1])
        });
        assert!(matches!(why, Err(RecordError::TooManyCalls)), "{why:?}");
    }

    /// If the program doesn't make the call this time, nobody knows yet whether it ends without it.
    #[test]
    fn a_call_that_comes_only_sometimes_is_really_refused() {
        let tries = |answers: &[Option<bool>]| {
            let mut runs = 0;
            let came = comes(|| {
                runs += 1;
                answers[runs - 1].ok_or(RecordError::TooManyCalls)
            });
            (came.ok(), runs)
        };
        let (yes, no, wrong) = (Some(true), Some(false), None);
        assert_eq!(tries(&[yes]), (Some(true), 1));
        assert_eq!(tries(&[no, no, yes]), (Some(true), 3), "it came late");
        assert_eq!(tries(&[no; LISTENS]), (Some(false), LISTENS));
        // Nobody tries again after a run that went wrong.
        assert_eq!(tries(&[wrong, yes]), (None, 1));
        assert_eq!(tries(&[no, wrong, yes]), (None, 2));
    }

    /// A signal can end the wait for the listener. Then a call says EINTR that never does so otherwise, and the program may go another way.
    #[test]
    fn only_who_said_the_same_was_heard() {
        let arch = TargetArch::X86_64;
        let record = &records(&["wait4"])[0];
        let (calls, text) = (vec![1, 61], record.stdout.clone().expect("it's short"));
        let run = |text: &str| RunDigest::of(record.status, text.as_bytes(), b"");
        let heard = |calls: &[u32], late| Heard {
            calls: calls.iter().map(|&call| (call, 1)).collect(),
            of_others: 0,
            late,
            hit: None,
        };
        let all = |case, run: &RunDigest, heard| all_calls(case, arch, record, run, heard);

        let same = all("wait4", &run(&text), heard(&calls, false));
        assert_eq!(same.expect("it said the same"), calls);
        let other = run(&format!("{text}and more\n"));
        let why = all("wait4", &other, heard(&calls, false));
        let why = why.expect_err("it said something else");
        assert!(matches!(why, RecordError::HeardOtherwise(_)), "{why:?}");
        let mut ended = run(&text);
        ended.status = RecordStatus::Exited(77);
        let why = all("wait4", &ended, heard(&calls, false));
        let why = why.expect_err("it said something else");
        assert!(matches!(why, RecordError::HeardOtherwise(_)), "{why:?}");

        // Only `calls` and `lines` may still go on when the time is over.
        let why = all("wait4", &run(&text), heard(&calls, true));
        let why = why.expect_err("it went on");
        assert!(matches!(why, RecordError::TooManyCalls), "{why:?}");
        for name in refused::MILLIONS.iter() {
            let some = all(name, &run(""), heard(&calls, true));
            assert_eq!(some.expect("it may go on"), calls);
        }
        let why = all("wait4", &run(&text), heard(&[61], false));
        assert!(matches!(why, Err(RecordError::LostCalls(_))), "{why:?}");
    }
}

#[cfg(test)]
mod every_case {
    use super::*;
    use crate::facts;

    const FORMS: [Form; 3] = [Form::First, Form::Child, Form::Execed];

    /// A case that asks for nothing special gets a container with the same words as ever.
    #[test]
    fn only_who_asks_for_it_gets_another_container() {
        let (mut plain, mut special) = (0, 0);
        for (its, form) in facts::cases().flat_map(|its| FORMS.map(|form| (its, form))) {
            let options = its_own_options(&its.case.as_a(form));
            let name = its.case.name;
            match its.container {
                Some(Container::WithMounts(all, _)) => {
                    special += 1;
                    assert_eq!(options.len(), all.len(), "the trees of {name}, {form:?}")
                }
                Some(Container::WithAtMost(most, _)) => {
                    special += 1;
                    assert_eq!(options, [most.option()], "the limit of {name}, {form:?}")
                }
                Some(Container::WithARootToWrite(_)) => {
                    special += 1;
                    assert_eq!(options, ["--read-only=false"], "{name}, {form:?}")
                }
                Some(Container::Never(_) | Container::Otherwise(_) | Container::Official)
                | None => {
                    plain += 1;
                    assert!(options.is_empty(), "{name} gets {options:?}, {form:?}")
                }
            }
        }
        assert!(plain > special && special > 0, "{plain} and {special}");
    }
    #[test]
    fn no_tree_is_ever_mounted_in_the_machine() {
        never_directly(|its| matches!(its, Container::WithMounts(..)));
        let hello = facts::cases().find(|its| its.case.name == "hello");
        let hello = hello.expect("a case of ours").case;
        let directly = without_a_container(Way::AsItNeeds, &hello, true);
        assert!(directly.expect("it's a question"), "hello needs none");
    }
    /// Nothing would stop such a program there, if it didn't count for itself.
    #[test]
    fn nobody_asks_for_a_limit_without_a_container() {
        never_directly(|its| matches!(its, Container::WithAtMost(..)));
        assert_eq!(Tasks::new(20).option(), "--pids-limit=20")
    }
    /// Also on a machine that runs programs without a container, and whoever asks for that.
    fn never_directly(is_one: fn(&Container) -> bool) {
        let may = true;
        let those = facts::cases().filter(|its| its.container.as_ref().is_some_and(is_one));
        let mut cases = 0;
        for (its, form) in those.flat_map(|its| FORMS.map(|form| (its, form))) {
            let case = its.case.as_a(form);
            for way in [Way::AsItNeeds, Way::InAContainer] {
                let directly = without_a_container(way, &case, may).expect("it's a question");
                assert!(!directly, "{} has no container, {form:?}", case.name)
            }
            without_a_container(Way::WithoutAContainer, &case, may)
                .expect_err("nobody may start it without one");
            cases += 1
        }
        assert!(cases > 0, "no case is one of those")
    }
}
