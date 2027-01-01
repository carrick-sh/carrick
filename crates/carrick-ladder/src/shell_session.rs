//! Nightly real-image shell session (Debian and Alpine): runs a fixed list of self-contained shell
//! lines in Docker (twice, to prove determinism) and on carrick (unmodified packed image, no
//! writable layer), attributes every difference to kernel `UnknownCall`s or error messages, and
//! reports what is `NEW` and `GONE` compared to the previous night.
//!
//! Any line that stops/crashes the kernel is NEVER named in the public log or saved cache: the
//! public log says only `N lines aren't shown here` followed by each line's identifier encrypted
//! with the nightly public key (`night-seed.pub.pem`, same RSA-OAEP-SHA256 format as
//! `random::night`).
use carrick_wire::wrong;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

/// RSA-OAEP-SHA256 padding arguments matching `random::night::PADDING`.
pub const OAEP_PADDING: [&str; 4] = [
    "-pkeyopt",
    "rsa_padding_mode:oaep",
    "-pkeyopt",
    "rsa_oaep_md:sha256",
];

/// Runs an `openssl` command with `input` on stdin and returns stdout.
///
/// # Errors
/// Returns an error if `openssl` cannot start or exits non-zero.
pub fn run_openssl(program: &mut Command, input: &[u8]) -> io::Result<Vec<u8>> {
    let mut child = program
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .map_or(Ok(()), |mut to| to.write_all(input));
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("openssl: {}", out.status)));
    }
    written?;
    Ok(out.stdout)
}

/// Which official image a line belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageName {
    Debian,
    Alpine,
}

impl ImageName {
    pub const ALL: [ImageName; 2] = [ImageName::Debian, ImageName::Alpine];

    pub const fn as_str(self) -> &'static str {
        match self {
            ImageName::Debian => "debian",
            ImageName::Alpine => "alpine",
        }
    }
}

impl fmt::Display for ImageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which image(s) should run a session line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhichImage {
    Both,
    Debian,
    Alpine,
}

impl WhichImage {
    pub const fn includes(self, image: ImageName) -> bool {
        matches!(
            (self, image),
            (WhichImage::Both, _)
                | (WhichImage::Debian, ImageName::Debian)
                | (WhichImage::Alpine, ImageName::Alpine)
        )
    }
}

/// One self-contained entry of the fixed nightly shell session.
///
/// Every entry starts in `/` and creates/cleans its own `/tmp/...` paths so that restarting the
/// shell after a hang or stop never poisons later lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLine {
    pub id: &'static str,
    pub which: WhichImage,
    pub script: &'static str,
}

/// The fixed nightly shell session for Debian and Alpine.
pub const SESSION: &[SessionLine] = &[
    // Pipelines
    SessionLine {
        id: "pipeline_sort_wc",
        which: WhichImage::Both,
        script: "printf 'b\\na\\nc\\n' | sort | wc -l | tr -d ' '",
    },
    SessionLine {
        id: "pipeline_grep_tr",
        which: WhichImage::Both,
        script: "printf '1\\n2\\n3\\n4\\n' | grep -v '^3$' | tr '\\n' ','; echo",
    },
    // Redirections
    SessionLine {
        id: "redirect_stderr_to_stdout",
        which: WhichImage::Both,
        script: "(echo out; echo err >&2) 2>&1 | sort",
    },
    SessionLine {
        id: "redirect_dev_null",
        which: WhichImage::Both,
        script: "echo hidden >/dev/null && echo visible",
    },
    SessionLine {
        id: "redirect_file_roundtrip",
        which: WhichImage::Both,
        script: "rm -f /tmp/c_redir && printf 'hello\\n' > /tmp/c_redir && cat /tmp/c_redir && rm -f /tmp/c_redir",
    },
    // Here-documents
    SessionLine {
        id: "heredoc_basic",
        which: WhichImage::Both,
        script: "cat <<'EOF'\nalpha\nbeta\nEOF",
    },
    // Globs
    SessionLine {
        id: "glob_etc_p",
        which: WhichImage::Both,
        script: "for f in /etc/p*; do echo \"$f\"; done | sort",
    },
    // ls, find, sort, grep
    SessionLine {
        id: "ls_etc_files",
        which: WhichImage::Both,
        script: "ls /etc/passwd /etc/group | sort",
    },
    SessionLine {
        id: "find_etc_passwd",
        which: WhichImage::Both,
        script: "find /etc -maxdepth 1 -name 'pass*' | sort",
    },
    SessionLine {
        id: "sort_numeric",
        which: WhichImage::Both,
        script: "printf '10\\n2\\n1\\n' | sort -n",
    },
    SessionLine {
        id: "grep_root_count",
        which: WhichImage::Both,
        script: "grep -c '^root:' /etc/passwd",
    },
    // tar
    SessionLine {
        id: "tar_create_list",
        which: WhichImage::Both,
        script: "rm -rf /tmp/c_tar /tmp/c_tar.tar && mkdir -p /tmp/c_tar && printf 'ok\\n' > /tmp/c_tar/f.txt && tar -cf /tmp/c_tar.tar -C /tmp/c_tar f.txt && tar -tf /tmp/c_tar.tar | sort && rm -rf /tmp/c_tar /tmp/c_tar.tar",
    },
    // Making, renaming, deleting files and folders
    SessionLine {
        id: "fs_mkdir_mv_rm",
        which: WhichImage::Both,
        script: "rm -rf /tmp/c_fs && mkdir -p /tmp/c_fs/sub && printf 'x\\n' > /tmp/c_fs/sub/a && mv /tmp/c_fs/sub/a /tmp/c_fs/sub/b && cat /tmp/c_fs/sub/b && rm /tmp/c_fs/sub/b && rmdir /tmp/c_fs/sub && rmdir /tmp/c_fs",
    },
    // Job control
    SessionLine {
        id: "job_control_bg_wait",
        which: WhichImage::Both,
        script: "(echo bg_ok) & wait; echo after_wait",
    },
    SessionLine {
        id: "job_control_monitor",
        which: WhichImage::Both,
        script: "sh -m -c 'true & wait; echo mon_ok'",
    },
    // Offline apt (Debian) and apk (Alpine)
    SessionLine {
        id: "apt_version_offline",
        which: WhichImage::Debian,
        script: "apt-get --version | head -n 1",
    },
    SessionLine {
        id: "apt_check_offline",
        which: WhichImage::Debian,
        script: "apt-get check >/dev/null && echo apt_ok",
    },
    SessionLine {
        id: "dpkg_query_base",
        which: WhichImage::Debian,
        script: "dpkg-query -W -f='${Package}\\n' base-files",
    },
    SessionLine {
        id: "apk_version_offline",
        which: WhichImage::Alpine,
        script: "apk --version | head -n 1",
    },
    SessionLine {
        id: "apk_info_busybox",
        which: WhichImage::Alpine,
        script: "apk info -e busybox",
    },
    // Multi-step stories (self-contained)
    SessionLine {
        id: "story_tar_roundtrip",
        which: WhichImage::Both,
        script: "rm -rf /tmp/c_s1 && mkdir -p /tmp/c_s1/src /tmp/c_s1/dst && printf 'one\\ntwo\\n' > /tmp/c_s1/src/a.txt && tar -cf /tmp/c_s1/p.tar -C /tmp/c_s1/src a.txt && tar -xf /tmp/c_s1/p.tar -C /tmp/c_s1/dst && cat /tmp/c_s1/dst/a.txt && rm -rf /tmp/c_s1",
    },
    SessionLine {
        id: "story_heredoc_sort_grep",
        which: WhichImage::Both,
        script: "rm -rf /tmp/c_s2 && mkdir -p /tmp/c_s2 && cat <<'EOF' > /tmp/c_s2/in\npear\napple\nbanana\nEOF\nsort /tmp/c_s2/in | grep -v '^banana$' > /tmp/c_s2/out && cat /tmp/c_s2/out && rm -rf /tmp/c_s2",
    },
];

/// Lines that apply to `image`, in session order.
pub fn lines_for(image: ImageName) -> Vec<SessionLine> {
    SESSION
        .iter()
        .copied()
        .filter(|line| line.which.includes(image))
        .collect()
}

/// Identifies one line in one image (e.g. `debian:pipeline_sort_wc`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LineId {
    pub image: ImageName,
    pub id: String,
}

impl LineId {
    pub fn new(image: ImageName, id: impl Into<String>) -> Self {
        Self {
            image,
            id: id.into(),
        }
    }
}

impl fmt::Display for LineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.image, self.id)
    }
}

/// How one line ended during a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    Exited(i32),
    Timeout,
    EndedEarly,
    KernelStop,
}

/// Recorded outcome of running one line in Docker or on carrick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineRun {
    pub status: RunStatus,
    pub stdout: String,
    pub stderr: String,
    /// Delta of `Count::UnknownCall` observed while this line ran (0 on Docker).
    pub unknown_calls: u64,
}

/// One line on which Docker disagreed with itself between its two nightly runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerFlake {
    pub line: LineId,
    pub first: LineRun,
    pub second: LineRun,
}

/// Verifies that Docker's two runs produced the exact same `(status, stdout, stderr)` for every line.
pub fn check_docker_consistency(
    first: &BTreeMap<LineId, LineRun>,
    second: &BTreeMap<LineId, LineRun>,
) -> Vec<DockerFlake> {
    let mut flakes = Vec::new();
    for (line, a) in first {
        match second.get(line) {
            Some(b) if a.status == b.status && a.stdout == b.stdout && a.stderr == b.stderr => {}
            Some(b) => flakes.push(DockerFlake {
                line: line.clone(),
                first: a.clone(),
                second: b.clone(),
            }),
            None => flakes.push(DockerFlake {
                line: line.clone(),
                first: a.clone(),
                second: LineRun {
                    status: RunStatus::EndedEarly,
                    stdout: String::new(),
                    stderr: "missing in second Docker run".to_owned(),
                    unknown_calls: 0,
                },
            }),
        }
    }
    flakes
}

/// One entry in the missing-items list, grouped by call or error message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapEntry {
    pub key: String,
    pub stopped: Vec<LineId>,
    /// Total `Count::UnknownCall` hits across `stopped` lines (0 for message-only entries).
    pub unknown_calls: u64,
}

/// A line that matched Docker's output and exit code, yet triggered unknown system call(s).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorksWithUnknown {
    pub line: LineId,
    pub unknown_calls: u64,
}

/// Publicly shareable summary of one night's run (never contains kernel-stop line names).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NightReport {
    pub gaps: Vec<GapEntry>,
    pub works_with_unknown: Vec<WorksWithUnknown>,
    pub stopped_count: usize,
}

/// Summary of what changed since the previous night.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NightDiff {
    pub has_previous: bool,
    pub new_items: Vec<(String, LineId)>,
    pub gone_items: Vec<(String, LineId)>,
    pub same_count: usize,
}

/// Extracts a concise, stable message key from carrick's differing stderr/status.
fn message_key(docker: &LineRun, carrick: &LineRun) -> String {
    if carrick.unknown_calls > 0 {
        return "unknown calls".to_owned();
    }
    match carrick.status {
        RunStatus::Timeout => return "timeout".to_owned(),
        RunStatus::EndedEarly => return "shell exited early".to_owned(),
        RunStatus::KernelStop => return "kernel stop".to_owned(),
        RunStatus::Exited(_) => {}
    }
    // Find the first non-empty stderr line on carrick that is not present in Docker's stderr.
    let docker_err_lines: BTreeSet<&str> = docker.stderr.lines().map(str::trim).collect();
    if let Some(err_line) = carrick
        .stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !docker_err_lines.contains(l))
    {
        // Strip leading `sh: 1: cmd: ...:` prefix to group by the underlying error phrase.
        if let Some((_, tail)) = err_line.rsplit_once(": ")
            && !tail.is_empty()
        {
            return tail.to_owned();
        }
        return err_line.to_owned();
    }
    format!(
        "output differs (exit {:?} vs {:?})",
        carrick.status, docker.status
    )
}

/// Compares Docker's oracle runs against carrick's runs.
///
/// Returns `(public_report, kernel_stop_lines)`. `kernel_stop_lines` are kept strictly separate
/// from `public_report` so they are never printed in plaintext or written to the cache.
pub fn summarize(
    docker: &BTreeMap<LineId, LineRun>,
    carrick: &BTreeMap<LineId, LineRun>,
) -> (NightReport, Vec<LineId>) {
    let mut by_key: BTreeMap<String, (Vec<LineId>, u64)> = BTreeMap::new();
    let mut works_with_unknown = Vec::new();
    let mut stopped_lines = Vec::new();
    let mut dropped_one = false;

    for (line, d) in docker {
        let Some(c) = carrick.get(line) else {
            let entry = by_key
                .entry("missing on carrick".to_owned())
                .or_insert_with(|| (Vec::new(), 0));
            entry.0.push(line.clone());
            continue;
        };
        if c.status == RunStatus::KernelStop {
            stopped_lines.push(line.clone());
            continue;
        }
        let matches = c.status == d.status && c.stdout == d.stdout && c.stderr == d.stderr;
        if matches {
            if c.unknown_calls > 0 {
                works_with_unknown.push(WorksWithUnknown {
                    line: line.clone(),
                    unknown_calls: c.unknown_calls,
                });
            }
            continue;
        }
        if wrong!(ShellDiffNotListed) && !dropped_one {
            dropped_one = true;
            continue;
        }
        let key = message_key(d, c);
        let entry = by_key.entry(key).or_insert_with(|| (Vec::new(), 0));
        entry.0.push(line.clone());
        entry.1 = entry.1.saturating_add(c.unknown_calls);
    }

    let mut gaps: Vec<GapEntry> = by_key
        .into_iter()
        .map(|(key, (mut stopped, unknown_calls))| {
            stopped.sort();
            GapEntry {
                key,
                stopped,
                unknown_calls,
            }
        })
        .collect();
    gaps.sort_by(|a, b| {
        b.stopped
            .len()
            .cmp(&a.stopped.len())
            .then_with(|| a.key.cmp(&b.key))
    });
    works_with_unknown.sort_by(|a, b| a.line.cmp(&b.line));
    stopped_lines.sort();

    let report = NightReport {
        gaps,
        works_with_unknown,
        stopped_count: stopped_lines.len(),
    };
    (report, stopped_lines)
}

fn flatten_gaps(report: &NightReport) -> BTreeSet<(String, LineId)> {
    let mut out = BTreeSet::new();
    for entry in &report.gaps {
        for line in &entry.stopped {
            out.insert((entry.key.clone(), line.clone()));
        }
    }
    out
}

/// Computes `NEW`, `GONE`, and `SAME` between the previous night's report and tonight's report.
pub fn diff_nights(previous: Option<&NightReport>, tonight: &NightReport) -> NightDiff {
    let now = flatten_gaps(tonight);
    let Some(prev_report) = previous else {
        return NightDiff {
            has_previous: false,
            new_items: now.into_iter().collect(),
            gone_items: Vec::new(),
            same_count: 0,
        };
    };
    let prev = flatten_gaps(prev_report);
    let new_items: Vec<_> = now.difference(&prev).cloned().collect();
    let gone_items: Vec<_> = prev.difference(&now).cloned().collect();
    let same_count = now.intersection(&prev).count();
    NightDiff {
        has_previous: true,
        new_items,
        gone_items,
        same_count,
    }
}

/// Prefix of an encrypted kernel-stopping line in the public log.
pub const STOPPED_ENCRYPTED_PREFIX: &str = "stopped line, encrypted: ";

/// Encrypts one stopped line identifier with the nightly public key (same RSA-OAEP-SHA256 + base64
/// format as `random::night::first_number`).
///
/// # Errors
/// Returns an error if `openssl` fails or the ciphertext is shorter than expected.
pub fn encrypt_stopped_line(line: &LineId, key: &Path) -> io::Result<String> {
    let text = line.to_string();
    let mut encrypts = Command::new("openssl");
    encrypts
        .args(["pkeyutl", "-encrypt", "-pubin", "-inkey"])
        .arg(key)
        .args(OAEP_PADDING);
    let secret = run_openssl(&mut encrypts, text.as_bytes())?;
    if secret.len() < 256 {
        return Err(io::Error::other("this is too short to be encrypted"));
    }
    let base64 = run_openssl(Command::new("openssl").args(["base64", "-A"]), &secret)?;
    let base64 = String::from_utf8(base64).map_err(io::Error::other)?;
    Ok(format!("{STOPPED_ENCRYPTED_PREFIX}{}", base64.trim_end()))
}

/// Classifies a line that exceeded its hang limit based on whether the kernel answered `kill`.
pub fn timeout_status(kill_answered: bool) -> RunStatus {
    if kill_answered || wrong!(ShellUnansweredKillIsTimeout) {
        RunStatus::Timeout
    } else {
        RunStatus::KernelStop
    }
}

/// Whether the kept file for the next night may be written.
pub fn should_write_kept(stopped_lines: &[LineId]) -> bool {
    stopped_lines.is_empty() || wrong!(ShellKeptWrittenWithHiddenLines)
}

/// Renders the public nightly log:
/// - If any line is left out, prints ONLY `N lines aren't shown here` and the encrypted lines.
/// - Otherwise prints `NEW` and `GONE` first, then the sorted missing-items list, then
///   `Works, but asked for something that is missing`.
///
/// # Errors
/// Returns an error if a line is left out and encryption fails (or no public key was provided).
pub fn format_public_log(
    diff: &NightDiff,
    tonight: &NightReport,
    stopped_lines: &[LineId],
    key: Option<&Path>,
) -> io::Result<String> {
    use std::fmt::Write as _;
    let mut out = String::new();

    if !stopped_lines.is_empty() && !wrong!(ShellListShownWithHiddenLines) {
        let _ = writeln!(out, "{} lines aren't shown here", stopped_lines.len());
        if wrong!(ShellStopShownInPublicLog) {
            for line in stopped_lines {
                let _ = writeln!(out, "  stopped: {line}");
            }
        } else {
            let key_path = key.ok_or_else(|| {
                io::Error::other(
                    "a line is left out, and no --key public key was given to encrypt it",
                )
            })?;
            for line in stopped_lines {
                let encrypted = encrypt_stopped_line(line, key_path)?;
                let _ = writeln!(out, "{encrypted}");
            }
        }
        return Ok(out);
    }

    if !diff.has_previous {
        let _ = writeln!(
            out,
            "No previous list yet (first night or empty cache); baseline has {} stopped line(s).",
            diff.new_items.len()
        );
    } else {
        let _ = writeln!(
            out,
            "Changes since last night: {} new, {} gone, {} same",
            diff.new_items.len(),
            diff.gone_items.len(),
            diff.same_count
        );
        if !diff.new_items.is_empty() {
            let _ = writeln!(out, "\nNEW:");
            for (k, line) in &diff.new_items {
                let _ = writeln!(out, "  + {line} [{k}]");
            }
        }
        if !diff.gone_items.is_empty() {
            let _ = writeln!(out, "\nGONE:");
            for (k, line) in &diff.gone_items {
                let _ = writeln!(out, "  - {line} [{k}]");
            }
        }
    }

    let _ = writeln!(out, "\nMissing calls / messages (sorted by lines stopped):");
    if tonight.gaps.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for entry in &tonight.gaps {
            let names: Vec<String> = entry.stopped.iter().map(ToString::to_string).collect();
            if entry.unknown_calls > 0 {
                let _ = writeln!(
                    out,
                    "  {} line(s) ({} unknown calls)  {}  [{}]",
                    entry.stopped.len(),
                    entry.unknown_calls,
                    entry.key,
                    names.join(", ")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {} line(s)  {}  [{}]",
                    entry.stopped.len(),
                    entry.key,
                    names.join(", ")
                );
            }
        }
    }

    if !tonight.works_with_unknown.is_empty() {
        let _ = writeln!(out, "\nWorks, but asked for something that is missing:");
        for item in &tonight.works_with_unknown {
            let _ = writeln!(
                out,
                "  {} ({} unknown calls)",
                item.line, item.unknown_calls
            );
        }
    }

    if !stopped_lines.is_empty() {
        let _ = writeln!(out, "\n{} lines aren't shown here", stopped_lines.len());
        if wrong!(ShellStopShownInPublicLog) {
            for line in stopped_lines {
                let _ = writeln!(out, "  stopped: {line}");
            }
        } else {
            let key_path = key.ok_or_else(|| {
                io::Error::other(
                    "a line stopped the kernel, and no --key public key was given to encrypt it",
                )
            })?;
            for line in stopped_lines {
                let encrypted = encrypt_stopped_line(line, key_path)?;
                let _ = writeln!(out, "{encrypted}");
            }
        }
    }

    Ok(out)
}
