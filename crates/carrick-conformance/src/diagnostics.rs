//! Per-row failure diagnostics: bounded transcript tails, exit/signal & fatal
//! records, per-row syscall refusal summaries, and merged `failures.md`
//! rendering (#3691).

use crate::parsers::SuiteOutcome;
use crate::verdict::{SuiteReport, Verdict};
use carrick_spec::syscall_census::{CallerClass, CensusIsa, MARKER, RefusalEvidence};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Maximum byte length retained for each captured stream tail (stdout and
/// stderr) in a shard transcript artifact.
pub const MAX_TRANSCRIPT_TAIL_BYTES: usize = 64 * 1024;

/// Maximum byte length retained for any single diagnostics string field
/// (`first_error_line`, `fatal.domain`, `fatal.message`, and `fatal.line`) in
/// both `SuiteReport.diagnostics` (`merged.jsonl`) and `TranscriptArtifact`
/// (`transcripts/<row>.json`). Oversized strings are truncated on a UTF-8
/// character boundary with a `... (+<N> bytes truncated)` marker included
/// inside this byte budget.
pub const MAX_DIAGNOSTIC_STRING_BYTES: usize = 1024;

/// Maximum displayed character width of a `first_error_line` cell in
/// `failures.md` so large suites stay well within `$GITHUB_STEP_SUMMARY`'s
/// size limit.
const MAX_FIRST_ERROR_CHARS: usize = 160;

/// Maximum number of refusal ordinals rendered inline per row in `failures.md`.
const MAX_INLINE_REFUSALS: usize = 5;

/// Maximum number of grouped syscall refusal rows in the `failures.md` rollup
/// table.
const MAX_ROLLUP_REFUSALS: usize = 25;

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Bounded UTF-8 tail of one captured output stream.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TranscriptTail {
    /// Total byte count observed in the stream before tail bounding (for
    /// stderr, after excluding harness-appended `CARRICK_SYSCALL_CENSUS ` wire
    /// lines).
    pub total_bytes: u64,
    /// Whether the stream exceeded `max_bytes` and was tail-truncated.
    pub truncated: bool,
    /// Valid UTF-8 tail, guaranteed to be at most `max_bytes` bytes long.
    pub tail: String,
}

/// Fatal invariant abort recorded by `carrick_fatal!` (`CARRICK_LAST_FATAL`).
///
/// Every string field (`domain`, `message`, `line`) is bounded to at most
/// [`MAX_DIAGNOSTIC_STRING_BYTES`] UTF-8 bytes on a character boundary.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FatalRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub message: String,
    /// Raw fatal line observed in stderr (bounded to [`MAX_DIAGNOSTIC_STRING_BYTES`]).
    pub line: String,
}

/// Aggregated counted ENOSYS / venue refusal entry for one `(isa, nr, caller)`
/// tuple within a single suite row.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RefusalSummaryEntry {
    pub isa: CensusIsa,
    /// Native syscall ordinal for `isa` (`512` is the overflow bucket).
    pub nr: u64,
    pub caller: CallerClass,
    /// Counted ENOSYS refusals in ring.
    pub refused: u64,
    /// Carrier venue refusals.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub venue_refused: u64,
    /// Combined refusal count (`refused + venue_refused`).
    pub total: u64,
    /// Whether this ordinal is allowlisted in the crossing table.
    pub allowlisted: bool,
}

/// Compact diagnostic metadata attached to non-`Match` [`SuiteReport`] rows.
///
/// All diagnostic string fields (`first_error_line` and `fatal.{domain,message,line}`)
/// are bounded to [`MAX_DIAGNOSTIC_STRING_BYTES`] UTF-8 bytes, while the bounded
/// 64 KiB stdout/stderr tails live in the sibling shard artifact file named by
/// `transcript_path` so JSONL reports stay compact.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RowDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal: Option<FatalRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_error_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    pub stdout_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_bytes: u64,
    pub stderr_truncated: bool,
}

/// Per-row shard transcript artifact written to `<transcript-dir>/<row>.json`
/// for every non-`Match` row.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TranscriptArtifact {
    pub schema: String,
    pub row: String,
    pub verdict: Verdict,
    pub carrick_result: SuiteOutcome,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub carrick_run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal: Option<FatalRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_error_line: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refusals: Vec<RefusalSummaryEntry>,
    pub stdout: TranscriptTail,
    pub stderr: TranscriptTail,
}

/// Return the last `max_bytes` of `bytes` as valid UTF-8 without splitting a
/// multi-byte UTF-8 sequence at the cut boundary. The resulting `tail.len()`
/// is strictly `<= max_bytes` even when lossy decoding replaces invalid bytes
/// with U+FFFD.
pub fn bounded_tail(bytes: &[u8], max_bytes: usize) -> TranscriptTail {
    let total_bytes = bytes.len() as u64;
    if max_bytes == 0 {
        return TranscriptTail {
            total_bytes,
            truncated: !bytes.is_empty(),
            tail: String::new(),
        };
    }
    let mut truncated = bytes.len() > max_bytes;
    let mut slice = if truncated {
        &bytes[bytes.len() - max_bytes..]
    } else {
        bytes
    };
    if truncated {
        // Skip at most 3 leading UTF-8 continuation bytes (`10xxxxxx`) so a
        // cut through a valid multi-byte code point lands cleanly on the next
        // character boundary instead of emitting leading replacement glyphs.
        let mut skipped = 0usize;
        while skipped < 3 && slice.first().is_some_and(|b| (b & 0xC0) == 0x80) {
            slice = &slice[1..];
            skipped += 1;
        }
    }
    let mut tail = String::from_utf8_lossy(slice).into_owned();
    if tail.len() > max_bytes {
        truncated = true;
        let mut drop_prefix = tail.len() - max_bytes;
        while drop_prefix < tail.len() && !tail.is_char_boundary(drop_prefix) {
            drop_prefix += 1;
        }
        tail.drain(..drop_prefix);
    }
    TranscriptTail {
        total_bytes,
        truncated,
        tail,
    }
}

/// Remove harness-appended `CARRICK_SYSCALL_CENSUS ` wire lines from captured
/// stderr bytes so multi-kilobyte census JSON records do not crowd out guest
/// stderr or `carrick fatal [...]` lines inside the 64 KiB tail.
pub fn strip_census_lines(bytes: &[u8]) -> Vec<u8> {
    let marker = MARKER.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut start = 0usize;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |offset| start + offset + 1);
        let line = &bytes[start..end];
        if !line.starts_with(marker) {
            out.extend_from_slice(line);
        }
        start = end;
    }
    out
}

/// Human-readable Unix signal name for diagnostics and `failures.md`.
pub fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGHUP => "SIGHUP".to_string(),
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGQUIT => "SIGQUIT".to_string(),
        libc::SIGILL => "SIGILL".to_string(),
        libc::SIGTRAP => "SIGTRAP".to_string(),
        libc::SIGABRT => "SIGABRT".to_string(),
        libc::SIGBUS => "SIGBUS".to_string(),
        libc::SIGFPE => "SIGFPE".to_string(),
        libc::SIGKILL => "SIGKILL".to_string(),
        libc::SIGSEGV => "SIGSEGV".to_string(),
        libc::SIGPIPE => "SIGPIPE".to_string(),
        libc::SIGALRM => "SIGALRM".to_string(),
        libc::SIGTERM => "SIGTERM".to_string(),
        libc::SIGSYS => "SIGSYS".to_string(),
        libc::SIGXCPU => "SIGXCPU".to_string(),
        libc::SIGXFSZ => "SIGXFSZ".to_string(),
        other => format!("SIG{other}"),
    }
}

/// Truncate `raw` to at most `max_bytes` UTF-8 bytes on a character boundary.
///
/// When `raw.len() > max_bytes`, appends `... (+<N> bytes truncated)` where
/// `<N>` is the exact number of bytes omitted from `raw`, keeping the returned
/// string's total byte length `<= max_bytes`.
pub fn truncate_diagnostic_string(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }
    // `<cut>` is bounded above by `raw.len()`, so formatting with `raw.len()`
    // gives an exact upper bound on the marker's byte length.
    let max_marker = format!("... (+{} bytes truncated)", raw.len());
    if max_bytes <= max_marker.len() {
        let mut end = max_bytes;
        while end > 0 && !max_marker.is_char_boundary(end) {
            end -= 1;
        }
        return max_marker[..end].to_string();
    }
    let mut cut_at = max_bytes - max_marker.len();
    while cut_at > 0 && !raw.is_char_boundary(cut_at) {
        cut_at -= 1;
    }
    let cut = raw.len() - cut_at;
    let marker = format!("... (+{cut} bytes truncated)");
    let mut out = String::with_capacity(cut_at + marker.len());
    out.push_str(&raw[..cut_at]);
    out.push_str(&marker);
    debug_assert!(out.len() <= max_bytes);
    out
}

fn bounded_fatal_record(domain: Option<&str>, message: &str, line: &str) -> FatalRecord {
    FatalRecord {
        domain: domain
            .filter(|d| !d.is_empty())
            .map(|d| truncate_diagnostic_string(d, MAX_DIAGNOSTIC_STRING_BYTES)),
        message: truncate_diagnostic_string(message, MAX_DIAGNOSTIC_STRING_BYTES),
        line: truncate_diagnostic_string(line, MAX_DIAGNOSTIC_STRING_BYTES),
    }
}

/// Extract the last Carrick fatal record (`CARRICK_LAST_FATAL` /
/// `carrick_fatal!`) emitted to stderr.
///
/// `carrick_fatal!(domain, ...)` synchronously writes
/// `carrick fatal [<domain>]: <msg>\n` to fd 2 as it populates
/// `CARRICK_LAST_FATAL` before aborting. Because `libc::write` does not prepend
/// a newline if guest stderr was unterminated, this searches within each line
/// rather than requiring column 0. Every field of the returned [`FatalRecord`]
/// is truncated to [`MAX_DIAGNOSTIC_STRING_BYTES`].
pub fn extract_fatal_record(stderr: &str) -> Option<FatalRecord> {
    let mut primary: Option<FatalRecord> = None;
    let mut fallback: Option<FatalRecord> = None;

    for raw_line in stderr.lines() {
        if raw_line.starts_with(MARKER) {
            continue;
        }
        let line = raw_line.trim_end_matches('\r');
        if let Some(idx) = line.find("carrick fatal [") {
            let slice = &line[idx..];
            if let Some(rest) = slice.strip_prefix("carrick fatal [")
                && let Some((domain, message)) = rest.split_once("]: ")
            {
                primary = Some(bounded_fatal_record(
                    Some(domain),
                    message.trim_end(),
                    slice.trim_end(),
                ));
                continue;
            }
        }
        if let Some(idx) = line.find("carrick: FATAL: ") {
            let slice = &line[idx..];
            if let Some(message) = slice.strip_prefix("carrick: FATAL: ") {
                primary = Some(bounded_fatal_record(
                    None,
                    message.trim_end(),
                    slice.trim_end(),
                ));
                continue;
            }
        }
        if line.contains("CARRICK_LAST_FATAL") {
            let trimmed = line.trim();
            fallback = Some(bounded_fatal_record(None, trimmed, trimmed));
        }
    }

    primary.or(fallback)
}

fn isa_rank(isa: CensusIsa) -> u8 {
    match isa {
        CensusIsa::Aarch64 => 0,
        CensusIsa::X86_64 => 1,
    }
}

fn isa_label(isa: CensusIsa) -> &'static str {
    match isa {
        CensusIsa::Aarch64 => "aarch64",
        CensusIsa::X86_64 => "x86_64",
    }
}

fn caller_rank(caller: CallerClass) -> u8 {
    match caller {
        CallerClass::Root => 0,
        CallerClass::NativeChild => 1,
    }
}

fn caller_short_label(caller: CallerClass) -> &'static str {
    match caller {
        CallerClass::Root => "root",
        CallerClass::NativeChild => "child",
    }
}

fn caller_long_label(caller: CallerClass) -> &'static str {
    match caller {
        CallerClass::Root => "root",
        CallerClass::NativeChild => "native_child",
    }
}

/// Parse and aggregate counted ENOSYS / venue refusals from all
/// `CARRICK_SYSCALL_CENSUS ` lines in `stderr`, sorted descending by total
/// refusal count and deterministically by `(isa, nr, caller)` on ties.
pub fn extract_refusals(stderr: &str) -> Vec<RefusalSummaryEntry> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        refusal_evidence: RefusalEvidence,
    }

    let mut aggregated: BTreeMap<(u8, u64, u8), RefusalSummaryEntry> = BTreeMap::new();
    for line in stderr.lines() {
        let Some(body) = line.strip_prefix(MARKER) else {
            continue;
        };
        let Ok(envelope) = serde_json::from_str::<Envelope>(body) else {
            continue;
        };
        let isa = envelope.refusal_evidence.isa;
        for row in envelope.refusal_evidence.rows {
            if row.refused == 0 && row.venue_refused == 0 {
                continue;
            }
            let key = (isa_rank(isa), row.nr, caller_rank(row.caller));
            aggregated
                .entry(key)
                .and_modify(|entry| {
                    entry.refused = entry.refused.saturating_add(row.refused);
                    entry.venue_refused = entry.venue_refused.saturating_add(row.venue_refused);
                    entry.total = entry.refused.saturating_add(entry.venue_refused);
                    entry.allowlisted |= row.allowlisted;
                })
                .or_insert(RefusalSummaryEntry {
                    isa,
                    nr: row.nr,
                    caller: row.caller,
                    refused: row.refused,
                    venue_refused: row.venue_refused,
                    total: row.refused.saturating_add(row.venue_refused),
                    allowlisted: row.allowlisted,
                });
        }
    }

    let mut entries: Vec<RefusalSummaryEntry> = aggregated.into_values().collect();
    entries.sort_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then_with(|| isa_rank(a.isa).cmp(&isa_rank(b.isa)))
            .then_with(|| a.nr.cmp(&b.nr))
            .then_with(|| caller_rank(a.caller).cmp(&caller_rank(b.caller)))
    });
    entries
}

/// Strip ECMA-48 ANSI CSI escape sequences (`ESC [ <params> <final>`) so
/// `tracing_subscriber` color codes do not leak into `first_error_line` or
/// `failures.md` cells and waste the single-line character budget.
fn strip_ansi_csi(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len() && (0x20..=0x3F).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_single_line(raw: &str) -> String {
    strip_ansi_csi(raw)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn looks_like_error_line(raw: &str) -> bool {
    let clean = strip_ansi_csi(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(MARKER)
        || trimmed == "Traceback (most recent call last):"
        || trimmed.starts_with("ok ")
        || trimmed.starts_with("PASS")
    {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "--- FAIL:",
        "FAIL:",
        "FAIL\t",
        "ERROR:",
        "Error:",
        "not ok ",
        "panic:",
        "fatal error:",
        "Fatal Python error:",
        "Assertion ",
        "assertion failed",
        "carrick: configuration refused:",
        "carrick: error:",
    ];
    if PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix)) {
        return true;
    }
    const SUBSTRINGS: &[&str] = &[
        "carrick fatal [",
        "carrick: FATAL:",
        " ERROR ",
        "panicked at ",
        "Fatal Python error:",
        "Segmentation fault",
        "Illegal instruction",
        "Bus error",
        "SIGSEGV",
        "SIGABRT",
        "SIGILL",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGSYS",
        "ENOSYS",
        "Function not implemented",
        "Operation not permitted",
        "Permission denied",
        "Cannot allocate memory",
        "Address already in use",
        "Connection refused",
        "# carrick-suite-hung",
        "Error: ",
        "Exception: ",
    ];
    if SUBSTRINGS.iter().any(|needle| trimmed.contains(needle)) {
        return true;
    }
    // Python / JS exception lines such as `OSError:`, `RuntimeError: ...`,
    // `AssertionError`, `ModuleNotFoundError: ...`.
    if let Some(head) = trimmed.split_whitespace().next() {
        let token = head.trim_end_matches(':');
        if token.len() > 5
            && (token.ends_with("Error") || token.ends_with("Exception"))
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return true;
        }
    }
    false
}

fn extract_raw_first_error_line(
    fatal: Option<&FatalRecord>,
    stderr_without_census: &str,
    stdout: &str,
    new_diffs: &[String],
) -> Option<String> {
    if let Some(record) = fatal {
        let line = normalize_single_line(&record.line);
        if !line.is_empty() {
            return Some(line);
        }
    }
    if let Some(line) = stderr_without_census
        .lines()
        .find(|line| looks_like_error_line(line))
    {
        let normalized = normalize_single_line(line);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    if let Some(line) = stdout.lines().find(|line| looks_like_error_line(line)) {
        let normalized = normalize_single_line(line);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    if let Some(line) = stderr_without_census
        .lines()
        .find(|line| !line.trim().is_empty())
    {
        let normalized = normalize_single_line(line);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    if let Some(diff) = new_diffs.iter().find(|diff| !diff.trim().is_empty()) {
        let normalized = normalize_single_line(diff);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    if let Some(line) = stdout.lines().rev().find(|line| !line.trim().is_empty()) {
        let normalized = normalize_single_line(line);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    None
}

/// Choose the most diagnostic single error line for a non-`Match` row,
/// truncated to [`MAX_DIAGNOSTIC_STRING_BYTES`].
///
/// Priority order:
/// 1. `CARRICK_LAST_FATAL` / `carrick fatal [...]` record
/// 2. First error-like line in guest stderr (census lines excluded)
/// 3. First error-like line in guest stdout
/// 4. First non-empty line in guest stderr (census lines excluded)
/// 5. First entry in `new_diffs` (covers `syscall census: ...`, `not run`,
///    `shard crash`, and failing test IDs)
/// 6. Last non-empty line in guest stdout
pub fn extract_first_error_line(
    fatal: Option<&FatalRecord>,
    stderr_without_census: &str,
    stdout: &str,
    new_diffs: &[String],
) -> Option<String> {
    extract_raw_first_error_line(fatal, stderr_without_census, stdout, new_diffs)
        .map(|line| truncate_diagnostic_string(&line, MAX_DIAGNOSTIC_STRING_BYTES))
}

/// Sanitize a suite row name into a safe single-component filename stem.
pub fn sanitize_row_filename(name: &str) -> String {
    let mut sanitized: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", "_");
    }
    let trimmed = sanitized.trim_matches('.');
    if trimmed.is_empty() {
        "row".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Build [`RowDiagnostics`] and the bounded [`TranscriptTail`] pair from raw
/// captured stream bytes.
pub fn build_row_diagnostics(
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    new_diffs: &[String],
) -> (RowDiagnostics, TranscriptTail, TranscriptTail) {
    let filtered_stderr = strip_census_lines(stderr_bytes);
    let stdout_tail = bounded_tail(stdout_bytes, MAX_TRANSCRIPT_TAIL_BYTES);
    let stderr_tail = bounded_tail(&filtered_stderr, MAX_TRANSCRIPT_TAIL_BYTES);
    let full_stderr = String::from_utf8_lossy(&filtered_stderr);
    let full_stdout = String::from_utf8_lossy(stdout_bytes);
    let fatal = extract_fatal_record(&full_stderr);
    let first_error_line =
        extract_first_error_line(fatal.as_ref(), &full_stderr, &full_stdout, new_diffs);
    let sig_name = signal.map(signal_name);

    let diag = RowDiagnostics {
        exit_code,
        signal,
        signal_name: sig_name,
        timed_out,
        fatal,
        first_error_line,
        transcript_path: None,
        stdout_bytes: stdout_tail.total_bytes,
        stdout_truncated: stdout_tail.truncated,
        stderr_bytes: stderr_tail.total_bytes,
        stderr_truncated: stderr_tail.truncated,
    };
    (diag, stdout_tail, stderr_tail)
}

/// Deterministic filename for a row's transcript artifact inside a transcript
/// directory.
pub fn transcript_filename(row: &str, sample_suffix: Option<&str>) -> String {
    let stem = sanitize_row_filename(row);
    match sample_suffix {
        Some(suffix) if !suffix.is_empty() => {
            format!("{stem}-{}.json", sanitize_row_filename(suffix))
        }
        _ => format!("{stem}.json"),
    }
}

/// Write a bounded shard transcript artifact for a non-`Match` row and return
/// the filename written inside `dir`. Returns `Ok(None)` for `Verdict::Match`.
pub fn write_transcript_artifact(
    dir: &Path,
    report: &SuiteReport,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    sample_suffix: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if report.verdict == Verdict::Match {
        return Ok(None);
    }
    let (exit_code, signal, timed_out) = match &report.diagnostics {
        Some(diag) => (diag.exit_code, diag.signal, diag.timed_out),
        None => (None, None, false),
    };
    let (diag, stdout, stderr) = build_row_diagnostics(
        exit_code,
        signal,
        timed_out,
        stdout_bytes,
        stderr_bytes,
        &report.new_diffs,
    );
    let artifact = TranscriptArtifact {
        schema: "carrick.transcript.v1".to_string(),
        row: report.name.clone(),
        verdict: report.verdict,
        carrick_result: report.carrick.result,
        carrick_run_id: report.carrick_run_id.clone(),
        exit_code: diag.exit_code,
        signal: diag.signal,
        signal_name: diag.signal_name,
        timed_out: diag.timed_out,
        fatal: diag.fatal,
        first_error_line: diag.first_error_line,
        refusals: report.refusals.clone(),
        stdout,
        stderr,
    };
    let file_name = transcript_filename(&report.name, sample_suffix);
    let dest = dir.join(&file_name);
    let encoded = serde_json::to_vec_pretty(&artifact)?;
    crate::shard::write_bytes_atomic(&dest, &encoded)?;
    Ok(Some(file_name))
}

fn format_refusal_entry(entry: &RefusalSummaryEntry) -> String {
    let nr_str = if entry.nr >= 512 {
        format!("overflow({})", entry.nr)
    } else {
        entry.nr.to_string()
    };
    let base = format!(
        "{}:{nr_str}({})x{}",
        isa_label(entry.isa),
        caller_short_label(entry.caller),
        entry.total
    );
    if entry.venue_refused > 0 {
        format!("{base}(v={})", entry.venue_refused)
    } else {
        base
    }
}

fn format_top_refusals(refusals: &[RefusalSummaryEntry]) -> String {
    if refusals.is_empty() {
        return "—".to_string();
    }
    let shown: Vec<String> = refusals
        .iter()
        .take(MAX_INLINE_REFUSALS)
        .map(format_refusal_entry)
        .collect();
    let mut rendered = shown.join(", ");
    if refusals.len() > MAX_INLINE_REFUSALS {
        let extra = refusals.len() - MAX_INLINE_REFUSALS;
        let _ = write!(rendered, " (+{extra} more)");
    }
    rendered
}

fn verdict_snake(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Match => "match",
        Verdict::Incomplete => "incomplete",
        Verdict::Diff => "diff",
        Verdict::Regression => "regression",
        Verdict::New => "new",
        Verdict::CarrickCrash => "carrick_crash",
        Verdict::Timeout => "timeout",
        Verdict::Hung => "hung",
        Verdict::BudgetKill => "budget_kill",
        Verdict::Capped => "capped",
        Verdict::NotRun => "not_run",
        Verdict::ShardCrash => "shard_crash",
        Verdict::OracleFail => "oracle_fail",
    }
}

fn outcome_snake(outcome: SuiteOutcome) -> &'static str {
    match outcome {
        SuiteOutcome::Success => "success",
        SuiteOutcome::Failure => "failure",
        SuiteOutcome::None => "none",
        SuiteOutcome::Empty => "empty",
        SuiteOutcome::Truncated => "truncated",
    }
}

fn format_row_status(report: &SuiteReport) -> String {
    let verdict = verdict_snake(report.verdict);
    if matches!(report.verdict, Verdict::NotRun | Verdict::ShardCrash) {
        return format!("`{verdict}`");
    }
    let mut details = vec![outcome_snake(report.carrick.result).to_string()];
    if let Some(diag) = &report.diagnostics {
        if diag.fatal.is_some() {
            details.push("fatal".to_string());
        }
        if diag.timed_out {
            details.push("timeout".to_string());
        } else if let Some(sig) = diag.signal {
            details.push(diag.signal_name.clone().unwrap_or_else(|| signal_name(sig)));
        } else if let Some(code) = diag.exit_code {
            details.push(format!("exit {code}"));
        }
    }
    format!("`{verdict}` ({})", details.join(", "))
}

fn sanitize_markdown_cell(text: &str, max_chars: usize) -> String {
    let collapsed = normalize_single_line(text);
    let truncated = if collapsed.chars().count() > max_chars {
        let prefix: String = collapsed.chars().take(max_chars).collect();
        format!("{prefix}…")
    } else {
        collapsed
    };
    truncated.replace('|', "\\|").replace('`', "'")
}

/// Render the merged `failures.md` summary for `$GITHUB_STEP_SUMMARY` and the
/// merged CI artifact.
///
/// Includes:
/// - Overall non-match / fatal / refusal counts
/// - Grouped refusal rollup by `(isa, ordinal, caller)` across non-match rows
/// - Per-row table of `row | status | first error line | top refusals`
pub fn render_failures_markdown(reports: &[SuiteReport]) -> String {
    let mut non_match: Vec<&SuiteReport> = reports
        .iter()
        .filter(|report| report.verdict != Verdict::Match)
        .collect();
    non_match.sort_by(|a, b| a.name.cmp(&b.name));

    let mut md = String::new();
    let _ = writeln!(md, "## Failure Diagnostics\n");
    if non_match.is_empty() {
        let _ = writeln!(
            md,
            "- Non-match rows: **0 / {}** (all rows matched)",
            reports.len()
        );
        return md;
    }

    let mut fatal_rows = 0usize;
    let mut refusal_rows = 0usize;
    let mut hung_or_timeout = 0usize;
    let mut incomplete = 0usize;
    let mut not_run_or_crash = 0usize;
    let mut other_fail = 0usize;

    struct Rollup {
        isa: CensusIsa,
        nr: u64,
        caller: CallerClass,
        rows: usize,
        total_count: u64,
        allowlisted: bool,
    }
    let mut rollup: BTreeMap<(u8, u64, u8), Rollup> = BTreeMap::new();

    for report in &non_match {
        if report
            .diagnostics
            .as_ref()
            .is_some_and(|diag| diag.fatal.is_some())
        {
            fatal_rows += 1;
        }
        if !report.refusals.is_empty() {
            refusal_rows += 1;
            for entry in &report.refusals {
                let key = (isa_rank(entry.isa), entry.nr, caller_rank(entry.caller));
                rollup
                    .entry(key)
                    .and_modify(|r| {
                        r.rows += 1;
                        r.total_count = r.total_count.saturating_add(entry.total);
                        r.allowlisted |= entry.allowlisted;
                    })
                    .or_insert(Rollup {
                        isa: entry.isa,
                        nr: entry.nr,
                        caller: entry.caller,
                        rows: 1,
                        total_count: entry.total,
                        allowlisted: entry.allowlisted,
                    });
            }
        }
        match report.verdict {
            Verdict::Hung | Verdict::Timeout => hung_or_timeout += 1,
            Verdict::Incomplete => incomplete += 1,
            Verdict::NotRun | Verdict::ShardCrash => not_run_or_crash += 1,
            _ => other_fail += 1,
        }
    }

    let _ = writeln!(
        md,
        "- Non-match rows: **{} / {}** ({other_fail} fail/diff/crash, {hung_or_timeout} hung/timeout, {incomplete} incomplete, {not_run_or_crash} not run/shard crash)",
        non_match.len(),
        reports.len()
    );
    let _ = writeln!(md, "- Rows with `CARRICK_LAST_FATAL`: **{fatal_rows}**");
    let _ = writeln!(md, "- Rows with syscall refusals: **{refusal_rows}**");

    if !rollup.is_empty() {
        let mut sorted_rollup: Vec<Rollup> = rollup.into_values().collect();
        sorted_rollup.sort_by(|a, b| {
            b.rows
                .cmp(&a.rows)
                .then_with(|| b.total_count.cmp(&a.total_count))
                .then_with(|| isa_rank(a.isa).cmp(&isa_rank(b.isa)))
                .then_with(|| a.nr.cmp(&b.nr))
                .then_with(|| caller_rank(a.caller).cmp(&caller_rank(b.caller)))
        });
        let _ = writeln!(md, "\n### Refusals by syscall\n");
        let _ = writeln!(
            md,
            "| isa | ordinal | caller | rows | total count | allowlisted |"
        );
        let _ = writeln!(md, "| --- | ---: | --- | ---: | ---: | --- |");
        for item in sorted_rollup.iter().take(MAX_ROLLUP_REFUSALS) {
            let ordinal = if item.nr >= 512 {
                format!("overflow ({})", item.nr)
            } else {
                item.nr.to_string()
            };
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {} |",
                isa_label(item.isa),
                ordinal,
                caller_long_label(item.caller),
                item.rows,
                item.total_count,
                if item.allowlisted { "yes" } else { "no" },
            );
        }
        if sorted_rollup.len() > MAX_ROLLUP_REFUSALS {
            let extra = sorted_rollup.len() - MAX_ROLLUP_REFUSALS;
            let _ = writeln!(md, "\n… and {extra} more refusal ordinal(s).");
        }
    }

    let _ = writeln!(md, "\n### Non-match rows\n");
    let _ = writeln!(md, "| row | status | first error line | top refusals |");
    let _ = writeln!(md, "| --- | --- | --- | --- |");
    for report in non_match {
        let row_cell = sanitize_markdown_cell(&report.name, 128);
        let status_cell = format_row_status(report);
        let raw_first_error = report
            .diagnostics
            .as_ref()
            .and_then(|diag| diag.first_error_line.as_deref())
            .or_else(|| report.new_diffs.first().map(String::as_str));
        let error_cell = match raw_first_error {
            Some(line) if !line.trim().is_empty() => {
                format!("`{}`", sanitize_markdown_cell(line, MAX_FIRST_ERROR_CHARS))
            }
            _ => "—".to_string(),
        };
        let refusals_cell = format_top_refusals(&report.refusals);
        let _ = writeln!(
            md,
            "| `{row_cell}` | {status_cell} | {error_cell} | {refusals_cell} |"
        );
    }

    md
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::parsers::Totals;
    use crate::verdict::SideSummary;

    fn sample_report(name: &str, verdict: Verdict, carrick_result: SuiteOutcome) -> SuiteReport {
        SuiteReport {
            name: name.to_string(),
            ecosystem: "cpython".to_string(),
            tier: "full".to_string(),
            verdict,
            gating: verdict != Verdict::Match,
            carrick: SideSummary {
                result: carrick_result,
                totals: Totals::default(),
            },
            docker: SideSummary {
                result: SuiteOutcome::Success,
                totals: Totals::default(),
            },
            perf: None,
            timeout_kind: None,
            deadline: None,
            confirmation: None,
            new_diffs: Vec::new(),
            known_diffs: Vec::new(),
            carrick_run_id: "run-1".to_string(),
            docker_run_id: "<cached>".to_string(),
            carrick_argv: Vec::new(),
            docker_argv: Vec::new(),
            pairs: BTreeMap::new(),
            refusals: Vec::new(),
            diagnostics: None,
        }
    }

    #[test]
    fn bounded_tail_keeps_exact_64kib_suffix_and_flags_truncation() {
        let small = b"hello world\n";
        let small_tail = bounded_tail(small, MAX_TRANSCRIPT_TAIL_BYTES);
        assert_eq!(small_tail.total_bytes, small.len() as u64);
        assert!(!small_tail.truncated);
        assert_eq!(small_tail.tail, "hello world\n");

        let exact = vec![b'a'; MAX_TRANSCRIPT_TAIL_BYTES];
        let exact_tail = bounded_tail(&exact, MAX_TRANSCRIPT_TAIL_BYTES);
        assert_eq!(exact_tail.total_bytes, MAX_TRANSCRIPT_TAIL_BYTES as u64);
        assert!(!exact_tail.truncated);
        assert_eq!(exact_tail.tail.len(), MAX_TRANSCRIPT_TAIL_BYTES);

        let mut oversized = vec![b'x'; MAX_TRANSCRIPT_TAIL_BYTES + 4096];
        let marker = b"FINAL-DIAGNOSTIC-LINE\n";
        let tail_start = oversized.len() - marker.len();
        oversized[tail_start..].copy_from_slice(marker);
        let bounded = bounded_tail(&oversized, MAX_TRANSCRIPT_TAIL_BYTES);
        assert_eq!(bounded.total_bytes, oversized.len() as u64);
        assert!(bounded.truncated);
        assert_eq!(bounded.tail.len(), MAX_TRANSCRIPT_TAIL_BYTES);
        assert!(bounded.tail.ends_with("FINAL-DIAGNOSTIC-LINE\n"));
        assert!(!bounded.tail.contains("FINAL-DIAGNOSTIC-LINE\nFINAL"));
    }

    #[test]
    fn bounded_tail_preserves_utf8_boundaries_and_bounds_invalid_bytes() {
        // Construct a UTF-8 buffer where slicing the last 10 bytes lands mid-character
        // inside a 4-byte emoji ("🦀" = F0 9F A6 80).
        let text = "prefix🦀suffix"; // 6 + 4 + 6 = 16 bytes
        let tail = bounded_tail(text.as_bytes(), 9);
        assert!(tail.truncated);
        assert_eq!(tail.total_bytes, 16);
        assert!(tail.tail.len() <= 9);
        assert_eq!(tail.tail, "suffix");

        // All invalid UTF-8 bytes expand 1 -> 3 bytes under lossy decoding;
        // output MUST still respect `max_bytes`.
        let invalid = vec![0xFFu8; 64];
        let bounded = bounded_tail(&invalid, 10);
        assert!(bounded.truncated);
        assert_eq!(bounded.total_bytes, 64);
        assert!(
            bounded.tail.len() <= 10,
            "lossy tail exceeded bound: {} > 10",
            bounded.tail.len()
        );
    }

    #[test]
    fn strip_census_lines_preserves_guest_stderr_and_fatal_lines() {
        let census_blob = format!(
            "{MARKER}{{\"refusal_evidence\":{{\"schema\":1,\"isa\":\"x86_64\",\"complete\":true,\"rows\":[]}},\"pad\":\"{}\"}}\n",
            "z".repeat(80 * 1024)
        );
        let raw = format!(
            "OSError: [Errno 38] Function not implemented\ncarrick fatal [el1]: panic sentinel\n\n{census_blob}"
        );
        let stripped = strip_census_lines(raw.as_bytes());
        let tail = bounded_tail(&stripped, MAX_TRANSCRIPT_TAIL_BYTES);
        assert!(!tail.truncated);
        assert!(tail.tail.contains("OSError: [Errno 38]"));
        assert!(tail.tail.contains("carrick fatal [el1]: panic sentinel"));
        assert!(!tail.tail.contains(MARKER));
    }

    #[test]
    fn extract_fatal_record_parses_domain_and_handles_unterminated_prefix() {
        let stderr = concat!(
            "partial guest stderr without newlinecarrick fatal [hvpatch::mm]: bad slot 0xdead\n",
            "carrick fatal: holding 60 s for a debugger (pid 1234)\n"
        );
        let fatal = extract_fatal_record(stderr).expect("fatal record");
        assert_eq!(fatal.domain.as_deref(), Some("hvpatch::mm"));
        assert_eq!(fatal.message, "bad slot 0xdead");
        assert_eq!(fatal.line, "carrick fatal [hvpatch::mm]: bad slot 0xdead");

        // Hold notice alone is not a fatal domain record.
        assert!(
            extract_fatal_record("carrick fatal: holding 10 s for a debugger (pid 99)\n").is_none()
        );

        // Multiple fatal lines keep the last one (CARRICK_LAST_FATAL semantics).
        let multi = "carrick fatal [a]: first\ncarrick fatal [b]: second\n";
        let last = extract_fatal_record(multi).expect("last fatal");
        assert_eq!(last.domain.as_deref(), Some("b"));
        assert_eq!(last.message, "second");
    }

    #[test]
    fn extract_refusals_aggregates_and_sorts_across_multiple_census_lines() {
        let line1 = format!(
            "{MARKER}{}",
            serde_json::json!({
                "refusal_evidence": {
                    "schema": 1,
                    "isa": "x86_64",
                    "complete": true,
                    "rows": [
                        {"nr": 257, "caller": "native_child", "refused": 3, "venue_refused": 0, "allowlisted": true},
                        {"nr": 275, "caller": "root", "refused": 10, "venue_refused": 2, "allowlisted": false},
                        {"nr": 100, "caller": "root", "refused": 0, "venue_refused": 0, "allowlisted": false}
                    ]
                }
            })
        );
        let line2 = format!(
            "{MARKER}{}",
            serde_json::json!({
                "refusal_evidence": {
                    "schema": 1,
                    "isa": "x86_64",
                    "complete": true,
                    "rows": [
                        {"nr": 257, "caller": "native_child", "refused": 15, "venue_refused": 0, "allowlisted": true}
                    ]
                }
            })
        );
        let stderr = format!("guest stderr\n{line1}\n{line2}\n");
        let refusals = extract_refusals(&stderr);
        assert_eq!(refusals.len(), 2);
        assert_eq!(refusals[0].nr, 257);
        assert_eq!(refusals[0].caller, CallerClass::NativeChild);
        assert_eq!(refusals[0].refused, 18);
        assert_eq!(refusals[0].total, 18);
        assert!(refusals[0].allowlisted);
        assert_eq!(refusals[1].nr, 275);
        assert_eq!(refusals[1].caller, CallerClass::Root);
        assert_eq!(refusals[1].refused, 10);
        assert_eq!(refusals[1].venue_refused, 2);
        assert_eq!(refusals[1].total, 12);
        assert!(!refusals[1].allowlisted);
    }

    #[test]
    fn first_error_line_prioritizes_fatal_then_error_lines_then_diffs() {
        let fatal = FatalRecord {
            domain: Some("el1".into()),
            message: "panic sentinel".into(),
            line: "carrick fatal [el1]: panic sentinel".into(),
        };
        assert_eq!(
            extract_first_error_line(
                Some(&fatal),
                "OSError: boom\n",
                "FAIL: test_x\n",
                &["diff1".into()]
            )
            .as_deref(),
            Some("carrick fatal [el1]: panic sentinel")
        );
        // Python traceback skips `Traceback (most recent call last):` header.
        let py_err = "Traceback (most recent call last):\n  File \"test_socket.py\", line 12\nOSError: [Errno 38] Function not implemented\n";
        assert_eq!(
            extract_first_error_line(None, py_err, "", &[]).as_deref(),
            Some("OSError: [Errno 38] Function not implemented")
        );
        // Passing output with census refusal falls back to `new_diffs`, not stdout `ok 1`.
        assert_eq!(
            extract_first_error_line(
                None,
                "",
                "TAP version 13\nok 1 - done\n",
                &["syscall census: X86_64 NativeChild ordinal 257: refused=1".into()],
            )
            .as_deref(),
            Some("syscall census: X86_64 NativeChild ordinal 257: refused=1")
        );
    }

    #[test]
    fn write_transcript_artifact_skips_match_and_bounds_non_match() {
        let dir = tempfile::tempdir().unwrap();
        let matched = sample_report("cpython-json", Verdict::Match, SuiteOutcome::Success);
        assert_eq!(
            write_transcript_artifact(dir.path(), &matched, b"ok\n", b"", None).unwrap(),
            None
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let mut failed =
            sample_report("cpython-socket", Verdict::Incomplete, SuiteOutcome::Failure);
        failed.refusals.push(RefusalSummaryEntry {
            isa: CensusIsa::X86_64,
            nr: 257,
            caller: CallerClass::NativeChild,
            refused: 4,
            venue_refused: 0,
            total: 4,
            allowlisted: true,
        });
        let big_stdout = vec![b'S'; MAX_TRANSCRIPT_TAIL_BYTES + 1024];
        let stderr = b"OSError: [Errno 38] Function not implemented\ncarrick fatal [test]: boom\n";
        let (diag, _, _) = build_row_diagnostics(Some(1), None, false, &big_stdout, stderr, &[]);
        failed.diagnostics = Some(diag);

        let file = write_transcript_artifact(dir.path(), &failed, &big_stdout, stderr, None)
            .unwrap()
            .expect("transcript written");
        assert_eq!(file, "cpython-socket.json");
        let parsed: TranscriptArtifact =
            serde_json::from_slice(&std::fs::read(dir.path().join(&file)).unwrap()).unwrap();
        assert_eq!(parsed.schema, "carrick.transcript.v1");
        assert_eq!(parsed.row, "cpython-socket");
        assert_eq!(parsed.exit_code, Some(1));
        assert!(parsed.stdout.truncated);
        assert_eq!(parsed.stdout.tail.len(), MAX_TRANSCRIPT_TAIL_BYTES);
        assert_eq!(parsed.stdout.total_bytes, big_stdout.len() as u64);
        assert!(!parsed.stderr.truncated);
        assert_eq!(
            parsed.fatal.as_ref().and_then(|f| f.domain.as_deref()),
            Some("test")
        );
        assert_eq!(parsed.refusals.len(), 1);
    }

    #[test]
    fn render_failures_markdown_renders_rollup_table_and_escapes_cells() {
        let matched = sample_report("cpython-json", Verdict::Match, SuiteOutcome::Success);

        let mut socket =
            sample_report("cpython-socket", Verdict::Incomplete, SuiteOutcome::Failure);
        socket.refusals = vec![
            RefusalSummaryEntry {
                isa: CensusIsa::X86_64,
                nr: 257,
                caller: CallerClass::NativeChild,
                refused: 12,
                venue_refused: 0,
                total: 12,
                allowlisted: true,
            },
            RefusalSummaryEntry {
                isa: CensusIsa::X86_64,
                nr: 275,
                caller: CallerClass::Root,
                refused: 4,
                venue_refused: 1,
                total: 5,
                allowlisted: false,
            },
        ];
        socket.diagnostics = Some(RowDiagnostics {
            exit_code: Some(1),
            signal: None,
            signal_name: None,
            timed_out: false,
            fatal: None,
            first_error_line: Some("OSError: pipe | `backtick` failed".into()),
            transcript_path: Some("transcripts/cpython-socket.json".into()),
            stdout_bytes: 120,
            stdout_truncated: false,
            stderr_bytes: 340,
            stderr_truncated: false,
        });

        let mut crashed = sample_report("cpython-mmap", Verdict::CarrickCrash, SuiteOutcome::None);
        crashed.refusals = vec![RefusalSummaryEntry {
            isa: CensusIsa::X86_64,
            nr: 257,
            caller: CallerClass::NativeChild,
            refused: 2,
            venue_refused: 0,
            total: 2,
            allowlisted: true,
        }];
        crashed.diagnostics = Some(RowDiagnostics {
            exit_code: None,
            signal: Some(libc::SIGABRT),
            signal_name: Some("SIGABRT".into()),
            timed_out: false,
            fatal: Some(FatalRecord {
                domain: Some("hvpatch::mm".into()),
                message: "shared anon mmap".into(),
                line: "carrick fatal [hvpatch::mm]: shared anon mmap".into(),
            }),
            first_error_line: Some("carrick fatal [hvpatch::mm]: shared anon mmap".into()),
            transcript_path: Some("transcripts/cpython-mmap.json".into()),
            stdout_bytes: 0,
            stdout_truncated: false,
            stderr_bytes: 50,
            stderr_truncated: false,
        });

        let mut not_run = sample_report("cpython-zlib", Verdict::NotRun, SuiteOutcome::None);
        not_run.new_diffs = vec!["not run (job limit)".into()];

        let md = render_failures_markdown(&[matched, socket, crashed, not_run]);
        assert!(md.contains("Non-match rows: **3 / 4**"), "{md}");
        assert!(md.contains("Rows with `CARRICK_LAST_FATAL`: **1**"), "{md}");
        assert!(md.contains("Rows with syscall refusals: **2**"), "{md}");
        assert!(md.contains("### Refusals by syscall"), "{md}");
        assert!(
            md.contains("| x86_64 | 257 | native_child | 2 | 14 | yes |"),
            "{md}"
        );
        assert!(md.contains("| x86_64 | 275 | root | 1 | 5 | no |"), "{md}");
        assert!(
            md.contains("| `cpython-mmap` | `carrick_crash` (none, fatal, SIGABRT) | `carrick fatal [hvpatch::mm]: shared anon mmap` | x86_64:257(child)x2 |"),
            "{md}"
        );
        assert!(
            md.contains("| `cpython-socket` | `incomplete` (failure, exit 1) | `OSError: pipe \\| 'backtick' failed` | x86_64:257(child)x12, x86_64:275(root)x5(v=1) |"),
            "{md}"
        );
        assert!(
            md.contains("| `cpython-zlib` | `not_run` | `not run (job limit)` | — |"),
            "{md}"
        );
        assert!(
            !md.contains("cpython-json"),
            "Match rows must not appear in failures.md: {md}"
        );

        let all_green = render_failures_markdown(&[sample_report(
            "cpython-json",
            Verdict::Match,
            SuiteOutcome::Success,
        )]);
        assert!(all_green.contains("Non-match rows: **0 / 1** (all rows matched)"));
        assert!(!all_green.contains("### Non-match rows"));
    }

    #[test]
    fn first_error_line_and_markdown_strip_ansi_csi_sequences() {
        let stderr = concat!(
            "\x1b[2m2026-12-09T01:57:58.000000Z\x1b[0m \x1b[32mINFO\x1b[0m boot: starting\n",
            "\x1b[2m2026-12-09T01:57:58.943407Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mcarrick_runtime::vcpu_loop::executor::settlement\x1b[0m\x1b[2m:\x1b[0m executor failed a claimed task \x1b[3mreason\x1b[0m\x1b[2m=\x1b[0mSnapshotRestoreFailed\n",
        );
        let first = extract_first_error_line(None, stderr, "", &[]).expect("error line extracted");
        assert!(
            !first.contains('\x1b'),
            "ANSI escape leaked into first_error_line: {first:?}"
        );
        assert!(
            first.contains("ERROR carrick_runtime::vcpu_loop::executor::settlement:"),
            "expected tracing ERROR line to win over preceding INFO line: {first}"
        );
        assert!(first.contains("reason=SnapshotRestoreFailed"), "{first}");

        let mut row = sample_report(
            "cpython-fnmatch",
            Verdict::CarrickCrash,
            SuiteOutcome::Empty,
        );
        let (diag, _, _) =
            build_row_diagnostics(Some(125), None, false, b"", stderr.as_bytes(), &[]);
        row.diagnostics = Some(diag);
        let md = render_failures_markdown(&[row]);
        assert!(
            !md.contains('\x1b'),
            "ANSI escape leaked into failures.md: {md:?}"
        );
        assert!(md.contains("reason=SnapshotRestoreFailed"), "{md}");
    }

    fn split_cut_marker(s: &str) -> Option<(&str, usize)> {
        let without_suffix = s.strip_suffix(" bytes truncated)")?;
        let (prefix, count_str) = without_suffix.rsplit_once("... (+")?;
        let cut = count_str.parse::<usize>().ok()?;
        Some((prefix, cut))
    }

    #[test]
    fn truncate_diagnostic_string_respects_char_boundaries_and_exact_cut_counts() {
        // Short and exact-length strings pass through unchanged.
        assert_eq!(truncate_diagnostic_string("short", 64), "short");
        let exact = "a".repeat(MAX_DIAGNOSTIC_STRING_BYTES);
        assert_eq!(
            truncate_diagnostic_string(&exact, MAX_DIAGNOSTIC_STRING_BYTES),
            exact
        );

        // One byte over the limit triggers truncation with exact byte accounting.
        let one_over = "a".repeat(MAX_DIAGNOSTIC_STRING_BYTES + 1);
        let truncated = truncate_diagnostic_string(&one_over, MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(truncated.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        let (prefix, cut) = split_cut_marker(&truncated).expect("cut marker");
        assert_eq!(prefix.len() + cut, one_over.len());
        assert!(cut >= 1);

        // Multi-byte UTF-8 (2-, 3-, and 4-byte) straddling every offset near the cut
        // must never split a code point and must keep exact byte counts.
        for glyph in ["é", "€", "🦀"] {
            for pad in 0..8 {
                let raw = format!("{}{}", "x".repeat(pad), glyph.repeat(400));
                let out = truncate_diagnostic_string(&raw, 128);
                assert!(
                    out.len() <= 128,
                    "glyph {glyph:?} pad={pad} exceeded bound: {}",
                    out.len()
                );
                let (p, c) = split_cut_marker(&out)
                    .unwrap_or_else(|| panic!("missing marker for {glyph:?} pad={pad}: {out:?}"));
                assert!(raw.starts_with(p));
                assert_eq!(p.len() + c, raw.len());
            }
        }

        // Tiny max_bytes (including 0 and smaller than marker) never panic or exceed bound.
        let sample = "RuntimeError: ".to_string() + &"z".repeat(200);
        for tiny in [0usize, 1, 5, 10, 20, 25] {
            let out = truncate_diagnostic_string(&sample, tiny);
            assert!(
                out.len() <= tiny,
                "tiny max_bytes={tiny} exceeded: {}",
                out.len()
            );
        }
    }

    #[test]
    fn extract_fatal_record_bounds_domain_message_line_and_fallbacks() {
        let two_mib = 2 * 1024 * 1024;

        // 1. Oversized fatal message + line.
        let msg_payload = "y".repeat(two_mib);
        let stderr_msg = format!("carrick fatal [mm]: {msg_payload}\n");
        let fatal_msg = extract_fatal_record(&stderr_msg).expect("fatal msg");
        assert_eq!(fatal_msg.domain.as_deref(), Some("mm"));
        assert!(fatal_msg.message.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(fatal_msg.line.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        let (mp, mc) = split_cut_marker(&fatal_msg.message).expect("msg marker");
        assert_eq!(mp.len() + mc, two_mib);
        let (lp, lc) = split_cut_marker(&fatal_msg.line).expect("line marker");
        assert_eq!(lp.len() + lc, "carrick fatal [mm]: ".len() + two_mib);

        // 2. Oversized fatal domain + line.
        let domain_payload = "d".repeat(two_mib);
        let stderr_dom = format!("carrick fatal [{domain_payload}]: short\n");
        let fatal_dom = extract_fatal_record(&stderr_dom).expect("fatal domain");
        let dom = fatal_dom.domain.as_deref().expect("domain present");
        assert!(dom.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        let (dp, dc) = split_cut_marker(dom).expect("domain marker");
        assert_eq!(dp.len() + dc, two_mib);
        assert_eq!(fatal_dom.message, "short");
        assert!(fatal_dom.line.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&fatal_dom.line).is_some());

        // 3. `carrick: FATAL: ` format.
        let stderr_colon = format!("carrick: FATAL: {}\n", "f".repeat(two_mib));
        let fatal_colon = extract_fatal_record(&stderr_colon).expect("colon fatal");
        assert!(fatal_colon.domain.is_none());
        assert!(fatal_colon.message.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(fatal_colon.line.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&fatal_colon.message).is_some());
        assert!(split_cut_marker(&fatal_colon.line).is_some());

        // 4. `CARRICK_LAST_FATAL` fallback format.
        let stderr_fb = format!("CARRICK_LAST_FATAL {}\n", "q".repeat(two_mib));
        let fatal_fb = extract_fatal_record(&stderr_fb).expect("fallback fatal");
        assert!(fatal_fb.message.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(fatal_fb.line.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&fatal_fb.message).is_some());
        assert!(split_cut_marker(&fatal_fb.line).is_some());
    }

    #[test]
    fn extract_first_error_line_bounds_every_priority_branch() {
        let big = "x".repeat(4096);

        // Branch 1: manually constructed oversized FatalRecord.
        let manual_fatal = FatalRecord {
            domain: Some("el1".into()),
            message: big.clone(),
            line: format!("carrick fatal [el1]: {big}"),
        };
        let b1 = extract_first_error_line(Some(&manual_fatal), "", "", &[]).unwrap();
        assert!(b1.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b1).is_some());

        // Branch 2: stderr error-like line.
        let b2 = extract_first_error_line(None, &format!("OSError: {big}\n"), "", &[]).unwrap();
        assert!(b2.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b2).is_some());

        // Branch 3: stdout error-like line.
        let b3 =
            extract_first_error_line(None, "", &format!("RuntimeError: {big}\n"), &[]).unwrap();
        assert!(b3.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b3).is_some());

        // Branch 4: stderr non-error fallback.
        let b4 = extract_first_error_line(None, &format!("plain-stderr-{big}\n"), "", &[]).unwrap();
        assert!(b4.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b4).is_some());

        // Branch 5: new_diffs fallback.
        let b5 = extract_first_error_line(None, "", "", &[format!("diff-{big}")]).unwrap();
        assert!(b5.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b5).is_some());

        // Branch 6: stdout non-error last-line fallback.
        let b6 = extract_first_error_line(None, "", &format!("plain-stdout-{big}\n"), &[]).unwrap();
        assert!(b6.len() <= MAX_DIAGNOSTIC_STRING_BYTES);
        assert!(split_cut_marker(&b6).is_some());
    }

    #[test]
    fn build_row_diagnostics_bounds_2mib_serialized_json() {
        let max_diag_json_bytes = 4 * MAX_DIAGNOSTIC_STRING_BYTES + 1024;
        let two_mib = 2 * 1024 * 1024;

        let stdout_err = format!("RuntimeError: {}\n", "x".repeat(two_mib));
        let (diag_err, _, _) =
            build_row_diagnostics(Some(1), None, false, stdout_err.as_bytes(), b"", &[]);
        let err_json = serde_json::to_vec(&diag_err).unwrap();
        assert!(
            err_json.len() <= max_diag_json_bytes,
            "2 MiB RuntimeError diagnostics JSON exceeded bound: {} > {max_diag_json_bytes}",
            err_json.len()
        );

        let stderr_fatal = format!("carrick fatal [mm]: {}\n", "y".repeat(two_mib));
        let (diag_fatal, _, _) = build_row_diagnostics(
            None,
            Some(libc::SIGABRT),
            false,
            b"",
            stderr_fatal.as_bytes(),
            &[],
        );
        let fatal_json = serde_json::to_vec(&diag_fatal).unwrap();
        assert!(
            fatal_json.len() <= max_diag_json_bytes,
            "2 MiB carrick fatal diagnostics JSON exceeded bound: {} > {max_diag_json_bytes}",
            fatal_json.len()
        );
    }
}
