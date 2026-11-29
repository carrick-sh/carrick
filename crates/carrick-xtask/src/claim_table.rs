//! The PR-body claim table check (#3288 item 2).
//!
//! A PR body's claim table maps each claim to the witness that proves it, the
//! named mutant of the fix that the witness kills, the lane it runs on, and
//! the evidence. Its format is in `docs/ci/claim-table.md`. A non-draft
//! `ci-ok` runs `claim-table check` on the PR's current body, so the table
//! has to describe the pushed head. It fails when a witness name doesn't grep
//! at the checked tree, when a mutant id is missing from the committed mutant
//! script, when a cited run was not on the PR head, or when a row admits a
//! gap ("owed", "no witness yet").
//!
//! A body with no claim table passes with a notice. Until
//! [`ENFORCE_FROM_UNIX`] findings are warnings and the check passes, and an
//! advisory finding ([`Finding::advisory`]) never fails it. A table with a `Claim`
//! and a `Witness` column is a claim table, and it must carry all five
//! columns.

use clap::{Args, Subcommand};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::command::{self, CommandError};

#[derive(Args, Debug, Clone)]
pub struct ClaimTableArgs {
    #[command(subcommand)]
    pub action: ClaimTableAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ClaimTableAction {
    #[command(about = "Check a PR body's claim table against the checked-out tree and its runs")]
    Check {
        /// The PR body, as `gh api repos/<repo>/pulls/<n> --jq .body` prints it.
        #[arg(long)]
        body: PathBuf,
        /// The PR head every cited run must have run on.
        #[arg(long)]
        head_sha: String,
        /// The revision witness names and the mutant script are read at.
        #[arg(long, default_value = "HEAD")]
        rev: String,
        /// The repository runs are looked up in.
        #[arg(long, default_value = "carrick-sh/carrick")]
        repo: String,
        /// A JSON object of run id to head SHA, used instead of the GitHub
        /// API (offline known answers). A run missing from it is unknown.
        #[arg(long)]
        run_heads: Option<PathBuf>,
    },
}

#[derive(Debug, Error)]
pub enum ClaimTableError {
    #[error("claim table check failed with {0} finding(s)")]
    Findings(usize),
    #[error("failed to read '{path}': {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("run heads file '{path}': {source}")]
    RunHeads {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error("pattern: {0}")]
    Regex(#[from] regex::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Findings fail the check from this unix time on. `None` until the director
/// announces the cutoff on #231, after the open PRs' bodies are rewritten:
/// until then every finding prints as a warning and the check passes.
pub const ENFORCE_FROM_UNIX: Option<u64> = None;

/// Whether findings fail the check at `now_unix`.
pub fn enforced_at(now_unix: u64) -> bool {
    ENFORCE_FROM_UNIX.is_some_and(|from| now_unix >= from)
}

/// At most this many distinct runs are looked up per body.
pub const MAX_RUNS: usize = 40;

/// The five columns, matched by the start of each header cell's letters
/// (`Mutant it catches` is the mutant column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Column {
    Claim,
    Witness,
    Mutant,
    Lane,
    Evidence,
}

impl Column {
    pub const ALL: [Column; 5] = [
        Column::Claim,
        Column::Witness,
        Column::Mutant,
        Column::Lane,
        Column::Evidence,
    ];

    fn name(self) -> &'static str {
        match self {
            Column::Claim => "Claim",
            Column::Witness => "Witness",
            Column::Mutant => "Mutant",
            Column::Lane => "Lane",
            Column::Evidence => "Evidence",
        }
    }

    /// The column a header cell names, by its words: `Mutant it catches`,
    /// `Mutation the witness catches` and `ISA / Lane` all match, and
    /// `Claimant` doesn't.
    fn of_header(cell: &str) -> Option<Column> {
        let words: Vec<String> = cell
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|word| !word.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        let first = words.first().map(String::as_str);
        let any = |names: &[&str]| words.iter().any(|word| names.contains(&word.as_str()));
        match first {
            Some("claim" | "claims") => Some(Column::Claim),
            Some("witness" | "witnesses") => Some(Column::Witness),
            Some("mutant" | "mutants" | "mutation" | "mutations") => Some(Column::Mutant),
            Some("evidence") => Some(Column::Evidence),
            _ if any(&["lane", "lanes"]) => Some(Column::Lane),
            _ => None,
        }
    }
}

/// One row of a claim table, by column, with its 1-based body line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRow {
    pub line: usize,
    pub cells: BTreeMap<Column, String>,
}

impl ClaimRow {
    fn cell(&self, column: Column) -> &str {
        self.cells.get(&column).map_or("", String::as_str)
    }
}

/// A claim table found in a body: its header line, the columns it lacks,
/// and its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimTable {
    pub line: usize,
    pub missing: Vec<Column>,
    pub duplicate: Vec<Column>,
    pub rows: Vec<ClaimRow>,
}

/// Why a claim table does not describe the head. Each names its body line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    MissingColumn {
        line: usize,
        column: Column,
    },
    /// Two header cells name one column, so one of them would go unchecked.
    DuplicateColumn {
        line: usize,
        column: Column,
    },
    /// The Evidence cell cites no run, link or commit.
    EvidenceCitesNothing {
        line: usize,
    },
    MutantScriptOutsideScripts {
        path: String,
    },
    /// A mutant script path carries a character outside `[A-Za-z0-9_./-]`.
    MutantScriptBadPath {
        path: String,
    },
    RunNotFinished {
        line: usize,
        run: u64,
    },
    TooManyRuns {
        runs: usize,
    },
    EmptyCell {
        line: usize,
        column: Column,
    },
    /// The witness cell names no test and cites no run.
    NoWitness {
        line: usize,
    },
    WitnessNotAtHead {
        line: usize,
        name: String,
    },
    /// The mutant cell names no backticked mutant id.
    NoMutantId {
        line: usize,
    },
    /// No `Mutant script:` line names a committed file.
    NoMutantScript,
    MutantScriptMissing {
        path: String,
    },
    MutantNotInScript {
        line: usize,
        id: String,
    },
    RunNotOnHead {
        line: usize,
        run: u64,
        head_sha: String,
    },
    RunUnknown {
        line: usize,
        run: u64,
    },
    Owed {
        line: usize,
        column: Column,
        phrase: String,
    },
}

impl Finding {
    /// Whether the finding only warns. A run on an earlier head is advisory
    /// until a fix-round push with an identical patch can carry its runs
    /// (#3288): today every push would need a body edit and a ci-ok re-run.
    pub fn advisory(&self) -> bool {
        matches!(self, Finding::RunNotOnHead { .. })
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::MissingColumn { line, column } => {
                write!(
                    f,
                    "line {line}: the claim table has no {} column",
                    column.name()
                )
            }
            Finding::DuplicateColumn { line, column } => {
                write!(
                    f,
                    "line {line}: the claim table has two {} columns",
                    column.name()
                )
            }
            Finding::EvidenceCitesNothing { line } => write!(
                f,
                "line {line}: the Evidence cell cites no run, link or backticked commit"
            ),
            Finding::MutantScriptOutsideScripts { path } => {
                write!(f, "mutant script `{path}` is not under scripts/")
            }
            Finding::MutantScriptBadPath { path } => {
                write!(
                    f,
                    "mutant script {path:?} is not a plain path ([A-Za-z0-9_./-])"
                )
            }
            Finding::RunNotFinished { line, run } => {
                write!(f, "line {line}: run {run} has not finished")
            }
            Finding::TooManyRuns { runs } => write!(
                f,
                "the body cites {runs} distinct runs; at most {MAX_RUNS} are looked up"
            ),
            Finding::EmptyCell { line, column } => {
                write!(f, "line {line}: the {} cell is empty", column.name())
            }
            Finding::NoWitness { line } => write!(
                f,
                "line {line}: the Witness cell names no backticked test and cites no run"
            ),
            Finding::WitnessNotAtHead { line, name } => {
                write!(f, "line {line}: witness `{name}` does not grep at the head")
            }
            Finding::NoMutantId { line } => {
                write!(
                    f,
                    "line {line}: the Mutant cell names no backticked mutant id"
                )
            }
            Finding::NoMutantScript => write!(
                f,
                "the body names no mutant script (a `Mutant script: `path`` line)"
            ),
            Finding::MutantScriptMissing { path } => {
                write!(f, "mutant script `{path}` is not committed at the head")
            }
            Finding::MutantNotInScript { line, id } => {
                write!(f, "line {line}: mutant `{id}` is not in the mutant script")
            }
            Finding::RunNotOnHead {
                line,
                run,
                head_sha,
            } => write!(
                f,
                "line {line}: run {run} ran on {head_sha}, not the PR head (cite another commit's run as `base run {run}`)"
            ),
            Finding::RunUnknown { line, run } => {
                write!(f, "line {line}: run {run} was not found")
            }
            Finding::Owed {
                line,
                column,
                phrase,
            } => write!(
                f,
                "line {line}: the {} cell says \"{phrase}\": the row is owed",
                column.name()
            ),
        }
    }
}

/// The tree witness names and the mutant script are read from.
pub trait HeadTree {
    /// Whether a tracked `*.rs` file defines `fn <name>`. `name` is an
    /// identifier.
    fn has_test_fn(&self, name: &str) -> Result<bool, ClaimTableError>;
    /// Whether `name` is a module or a test binary at the head: a tracked
    /// `<name>.rs` or `<name>/mod.rs`, or a `mod <name>` in a `*.rs` file.
    fn has_module(&self, name: &str) -> Result<bool, ClaimTableError>;
    /// The committed file's text, or `None` when it isn't committed.
    fn file(&self, path: &str) -> Result<Option<String>, ClaimTableError>;
}

/// A run's head and conclusion (`None` while it runs).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RunInfo {
    pub head_sha: String,
    #[serde(default)]
    pub conclusion: Option<String>,
}

/// Where a cited run's head and conclusion come from.
pub trait RunHeads {
    /// The run, or `None` when there is no such run.
    fn run(&self, run: u64) -> Result<Option<RunInfo>, ClaimTableError>;
}

/// A git revision of a checkout.
pub struct GitTree<'a> {
    pub root: &'a Path,
    pub rev: &'a str,
}

impl HeadTree for GitTree<'_> {
    fn has_test_fn(&self, name: &str) -> Result<bool, ClaimTableError> {
        let pattern = format!("fn[[:space:]]+{name}([^A-Za-z0-9_]|$)");
        match command::run_checked(
            "git",
            ["grep", "-q", "-E", "-e", &pattern, self.rev, "--", "*.rs"],
            Some(self.root),
        ) {
            Ok(_) => Ok(true),
            // `git grep` exits 1 for no match and above 1 for an error.
            Err(error) if error.status().and_then(|s| s.code()) == Some(1) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn has_module(&self, name: &str) -> Result<bool, ClaimTableError> {
        let files = command::run_checked(
            "git",
            ["ls-tree", "-r", "--name-only", self.rev],
            Some(self.root),
        )?;
        let stem = format!("{name}.rs");
        let dir = format!("{name}/mod.rs");
        if files.stdout.lines().any(|path| {
            let leaf = path.rsplit('/').next().unwrap_or(path);
            leaf == stem || path == dir || path.ends_with(&format!("/{dir}"))
        }) {
            return Ok(true);
        }
        let pattern = format!("mod[[:space:]]+{name}([^A-Za-z0-9_]|$)");
        match command::run_checked(
            "git",
            ["grep", "-qE", "-e", &pattern, self.rev, "--", "*.rs"],
            Some(self.root),
        ) {
            Ok(_) => Ok(true),
            Err(error) if error.status().and_then(|s| s.code()) == Some(1) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn file(&self, path: &str) -> Result<Option<String>, ClaimTableError> {
        let object = format!("{}:{path}", self.rev);
        // Only a blob is a committed file: `git show` of a tree prints its
        // listing, whose names would read as mutant ids.
        match command::run_checked("git", ["cat-file", "-t", &object], Some(self.root)) {
            Ok(kind) if kind.stdout.trim() == "blob" => {}
            Ok(_) => return Ok(None),
            // `cat-file -t` exits 128 for a path missing at the revision.
            Err(error) if error.status().and_then(|s| s.code()) == Some(128) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        Ok(Some(
            command::run_checked("git", ["cat-file", "blob", &object], Some(self.root))?.stdout,
        ))
    }
}

/// Run heads from the GitHub API, through `gh`.
pub struct GhRunHeads<'a> {
    pub repo: &'a str,
}

impl RunHeads for GhRunHeads<'_> {
    fn run(&self, run: u64) -> Result<Option<RunInfo>, ClaimTableError> {
        let path = format!("repos/{}/actions/runs/{run}", self.repo);
        let jq = "[.head_sha, (.conclusion // \"\")] | @tsv";
        match command::run_checked("gh", ["api", &path, "--jq", jq], None) {
            Ok(output) => {
                let line = output.stdout.trim();
                let (head_sha, conclusion) = line.split_once('\t').unwrap_or((line, ""));
                Ok(Some(RunInfo {
                    head_sha: head_sha.to_owned(),
                    conclusion: (!conclusion.is_empty()).then(|| conclusion.to_owned()),
                }))
            }
            // Only a 404 means no such run; anything else (a 5xx, a rate
            // limit) is infrastructure and fails the step, not the table.
            Err(error) if error.stderr().is_some_and(|err| err.contains("(HTTP 404)")) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

/// Runs read from a JSON object of run id to `{head_sha, conclusion}`.
pub struct FileRunHeads(pub BTreeMap<u64, RunInfo>);

impl FileRunHeads {
    pub fn read(path: &Path) -> Result<Self, ClaimTableError> {
        let text = std::fs::read_to_string(path).map_err(|source| ClaimTableError::Read {
            path: path.to_owned(),
            source,
        })?;
        let raw: BTreeMap<String, RunInfo> =
            serde_json::from_str(&text).map_err(|source| ClaimTableError::RunHeads {
                path: path.to_owned(),
                source,
            })?;
        Ok(Self(
            raw.into_iter()
                .filter_map(|(id, info)| id.parse().ok().map(|id| (id, info)))
                .collect(),
        ))
    }
}

impl RunHeads for FileRunHeads {
    fn run(&self, run: u64) -> Result<Option<RunInfo>, ClaimTableError> {
        Ok(self.0.get(&run).cloned())
    }
}

/// Split one markdown table line into its cells, or `None` when the line
/// has no cell delimiter (GFM tables may omit the outer pipes). A `|`
/// inside a backticked span or escaped as `\|` stays in its cell.
fn split_cells(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut code = false;
    let mut delimited = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                cell.push('|');
                chars.next();
            }
            '`' => {
                code = !code;
                cell.push(c);
            }
            '|' if !code => {
                delimited = true;
                cells.push(std::mem::take(&mut cell).trim().to_owned());
            }
            _ => cell.push(c),
        }
    }
    if !delimited {
        return None;
    }
    cells.push(cell.trim().to_owned());
    // The outer pipes, when present, delimit nothing.
    if line.starts_with('|') {
        cells.remove(0);
    }
    if line.ends_with('|') && !line.ends_with("\\|") && cells.last().is_some_and(String::is_empty) {
        cells.pop();
    }
    Some(cells)
}

/// `body` with each HTML comment, which GitHub doesn't render (the PR
/// template's example table), blanked but for its line breaks.
fn without_comments(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("<!--") {
        out.push_str(&rest[..open]);
        let after = &rest[open..];
        let close = after.find("-->").map_or(after.len(), |close| close + 3);
        out.extend(after[..close].chars().filter(|&c| c == '\n'));
        rest = &after[close..];
    }
    out.push_str(rest);
    out
}

/// The body's lines as GitHub renders them for tables: HTML comments and
/// fenced code blocks (an example table) are blanked, and blockquote
/// markers are stripped.
fn table_lines(body: &str) -> Vec<String> {
    let mut fence: Option<&str> = None;
    without_comments(body)
        .lines()
        .map(|raw| {
            let mut line = raw.trim_start();
            while let Some(rest) = line.strip_prefix('>') {
                line = rest.trim_start();
            }
            let marker = ["```", "~~~"].into_iter().find(|m| line.starts_with(m));
            match (fence, marker) {
                (None, Some(marker)) => {
                    fence = Some(marker);
                    String::new()
                }
                (Some(open), Some(marker)) if open == marker => {
                    fence = None;
                    String::new()
                }
                (Some(_), _) => String::new(),
                (None, None) => line.to_owned(),
            }
        })
        .collect()
}

fn is_separator(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells.iter().all(|cell| {
            let cell = cell.trim();
            !cell.is_empty() && cell.contains('-') && cell.chars().all(|c| "-: ".contains(c))
        })
}

/// Every claim table in `body`.
pub fn parse_tables(body: &str) -> Vec<ClaimTable> {
    let lines = table_lines(body);
    let mut tables = Vec::new();
    let mut index = 0;
    while index + 1 < lines.len() {
        let (Some(header), Some(separator)) =
            (split_cells(&lines[index]), split_cells(&lines[index + 1]))
        else {
            index += 1;
            continue;
        };
        if !is_separator(&separator) {
            index += 1;
            continue;
        }
        let columns: Vec<Option<Column>> =
            header.iter().map(|cell| Column::of_header(cell)).collect();
        let has = |column| columns.contains(&Some(column));
        if !(has(Column::Claim) && has(Column::Witness)) {
            index += 2;
            continue;
        }
        let missing = Column::ALL
            .into_iter()
            .filter(|&column| !has(column))
            .collect();
        let duplicate = Column::ALL
            .into_iter()
            .filter(|&column| columns.iter().filter(|c| **c == Some(column)).count() > 1)
            .collect();
        let line = index + 1;
        let mut rows = Vec::new();
        index += 2;
        while let Some(cells) = lines.get(index).and_then(|line| split_cells(line)) {
            let mut row = BTreeMap::new();
            for (column, cell) in columns.iter().zip(cells) {
                if let Some(column) = column {
                    row.entry(*column).or_insert(cell);
                }
            }
            rows.push(ClaimRow {
                line: index + 1,
                cells: row,
            });
            index += 1;
        }
        tables.push(ClaimTable {
            line,
            missing,
            duplicate,
            rows,
        });
    }
    tables
}

/// The check's patterns, compiled once per check.
pub struct Patterns {
    backticked: Regex,
    /// A markdown link, `[label](url)`.
    link: Regex,
    /// The test-name leaf of a witness span: an identifier with an `_`.
    leaf_name: Regex,
    /// A commit SHA in a witness cell (`red on `f465a701f`'s parent`) is
    /// not a test name.
    commit_sha: Regex,
    mutant_id: Regex,
    /// A whole word that may be a digitless mutant id (`serving-forward`).
    mutant_word: Regex,
    mutant_script: Regex,
    /// `run 123…`, `runs 1, 2 and 3`, `run id 123`, or an `actions/runs/123`
    /// link, optionally preceded by `base` or `main`. Run ids are at least
    /// seven digits, so `run 3` in prose isn't one.
    run: Regex,
    run_id: Regex,
    owed: Regex,
}

impl Patterns {
    pub fn new() -> Result<Self, ClaimTableError> {
        Ok(Self {
            backticked: Regex::new(r"`([^`]+)`")?,
            link: Regex::new(r"\[([^\]]*)\]\(([^)\s]*)\)")?,
            leaf_name: Regex::new(r"^[A-Za-z_][A-Za-z0-9]*_[A-Za-z0-9_]*$")?,
            commit_sha: Regex::new(r"^[0-9a-f]{7,40}$")?,
            // An id carries a digit (`A1`, `CT3`, `X2-live`), so backticked
            // code such as `Forward` isn't one.
            mutant_id: Regex::new(r"^[A-Za-z][A-Za-z_.-]*[0-9][A-Za-z0-9_.-]*$")?,
            mutant_word: Regex::new(r"^[A-Za-z][A-Za-z0-9_.-]*$")?,
            mutant_script: Regex::new(r"(?im)^[\s>*_-]*mutant scripts?[*_]*\s*:[*_]*\s*(.*)$")?,
            run: Regex::new(
                r"(?i)(?:\b(base|main)\s+)?(?:\bruns?(?:\s+ids?)?:?\s+#?|actions/runs/)(\d{7,}(?:(?:\s*,\s*|\s+and\s+|\s*,\s*and\s+)#?\d{7,})*)",
            )?,
            run_id: Regex::new(r"\d{7,}")?,
            // "owed" as a status (`owed`, `still owed`, `owed:`), not the
            // domain word (an owed return).
            owed: Regex::new(
                r"(?i)(?:^\W*owed\b|\b(?:still|is|are|left|row)\s+owed\b|\bowed\s*:|\bno\s+witness\s+yet\b|\bnone\s+yet\b|\bstill\s+to\s+add\b|\bnot\s+yet\s+run\b|\bto\s+be\s+added\b|\btbd\b|\btodo\b)",
            )?,
        })
    }

    /// The backticked spans of a cell.
    fn backticked<'a>(&self, cell: &'a str) -> impl Iterator<Item = &'a str> {
        self.backticked
            .captures_iter(cell)
            .filter_map(|captures| captures.get(1).map(|m| m.as_str().trim()))
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// A cell with each link read as its label when the label carries a
    /// run id (`base run [4622…](…/runs/4622…)`), else as its label and URL.
    fn unlinked(&self, cell: &str) -> String {
        self.link
            .replace_all(cell, |captures: &regex::Captures<'_>| {
                let label = captures.get(1).map_or("", |m| m.as_str());
                let url = captures.get(2).map_or("", |m| m.as_str());
                if self.run_id.is_match(label) {
                    label.to_owned()
                } else {
                    format!("{label} {url}")
                }
            })
            .into_owned()
    }

    /// The test names a witness span names: `path::name`, or
    /// `path::{a, b}` for several. Each comes with whether the span is a
    /// path (it has a `::`), which only a test name is.
    fn witness_names(&self, span: &str) -> Vec<(String, bool)> {
        let path = span.contains("::");
        let candidates: Vec<String> = match (span.find('{'), span.strip_suffix('}')) {
            (Some(open), Some(inner)) => inner[open + 1..]
                .split(',')
                .map(|item| format!("{}{}", &span[..open], item.trim()))
                .collect(),
            _ => vec![span.to_owned()],
        };
        candidates
            .into_iter()
            .filter_map(|name| {
                let leaf = name.rsplit("::").next().unwrap_or(&name).to_owned();
                // The `_` it needs also keeps commit SHAs and code such as
                // `Forward` out.
                self.leaf_name.is_match(&leaf).then_some((leaf, path))
            })
            .collect()
    }

    /// Every run a cell cites.
    pub fn cited_runs(&self, cell: &str) -> Vec<CitedRun> {
        let cell = self.unlinked(cell);
        let mut runs = Vec::new();
        for captures in self.run.captures_iter(&cell) {
            let base = captures.get(1).is_some();
            let Some(list) = captures.get(2) else {
                continue;
            };
            for id in self.run_id.find_iter(list.as_str()) {
                if let Ok(id) = id.as_str().parse() {
                    runs.push(CitedRun { id, base });
                }
            }
        }
        runs
    }
}

/// A cited run: its id, and whether it is cited as another commit's
/// (`base run` or `main run`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CitedRun {
    pub id: u64,
    pub base: bool,
}

fn blank(cell: &str) -> bool {
    matches!(
        cell.trim().to_ascii_lowercase().as_str(),
        "" | "-" | "—" | "–" | "n/a" | "na" | "none"
    )
}

/// Check every claim table in `body` against `tree` and `runs`.
pub fn check(
    body: &str,
    head_sha: &str,
    tree: &dyn HeadTree,
    runs: &dyn RunHeads,
) -> Result<(Vec<ClaimTable>, Vec<Finding>), ClaimTableError> {
    let patterns = Patterns::new()?;
    let tables = parse_tables(body);
    let mut findings = Vec::new();
    if tables.is_empty() {
        return Ok((tables, findings));
    }
    let mut script = String::new();
    let mut named_script = false;
    // The PR template's comment carries an example `Mutant script:` line,
    // which GitHub doesn't render.
    let rendered = without_comments(body);
    for captures in patterns.mutant_script.captures_iter(&rendered) {
        let Some(rest) = captures.get(1) else {
            continue;
        };
        for path in patterns.backticked(rest.as_str()) {
            named_script = true;
            // A plain repository path, before it is read or echoed: the
            // body is untrusted, and a `\r` or `::` could start a workflow
            // command in the report ci.yml prints (#3328).
            if !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
            {
                findings.push(Finding::MutantScriptBadPath {
                    path: path.to_owned(),
                });
                continue;
            }
            if !path.starts_with("scripts/") || path.contains("..") {
                findings.push(Finding::MutantScriptOutsideScripts {
                    path: path.to_owned(),
                });
                continue;
            }
            match tree.file(path)? {
                Some(text) => {
                    script.push_str(&text);
                    script.push('\n');
                }
                None => findings.push(Finding::MutantScriptMissing {
                    path: path.to_owned(),
                }),
            }
        }
    }
    if !named_script {
        findings.push(Finding::NoMutantScript);
    }
    let script_words: BTreeSet<&str> = script
        .split(|c: char| !(c.is_ascii_alphanumeric() || "_.-".contains(c)))
        .filter(|word| !word.is_empty())
        .collect();
    let mut heads: BTreeMap<u64, Option<RunInfo>> = BTreeMap::new();
    let distinct: BTreeSet<u64> = tables
        .iter()
        .flat_map(|table| &table.rows)
        .flat_map(|row| row.cells.values())
        .flat_map(|cell| patterns.cited_runs(cell))
        .map(|run| run.id)
        .collect();
    if distinct.len() > MAX_RUNS {
        findings.push(Finding::TooManyRuns {
            runs: distinct.len(),
        });
        return Ok((tables, findings));
    }
    for table in &tables {
        for &column in &table.missing {
            findings.push(Finding::MissingColumn {
                line: table.line,
                column,
            });
        }
        for &column in &table.duplicate {
            findings.push(Finding::DuplicateColumn {
                line: table.line,
                column,
            });
        }
        for row in &table.rows {
            let line = row.line;
            for column in [Column::Claim, Column::Lane, Column::Evidence] {
                if table.missing.contains(&column) {
                    continue;
                }
                if blank(row.cell(column)) {
                    findings.push(Finding::EmptyCell { line, column });
                }
            }
            for column in [
                Column::Witness,
                Column::Mutant,
                Column::Lane,
                Column::Evidence,
            ] {
                let prose = patterns.backticked.replace_all(row.cell(column), "");
                if let Some(phrase) = patterns.owed.find(&prose) {
                    findings.push(Finding::Owed {
                        line,
                        column,
                        phrase: phrase.as_str().to_owned(),
                    });
                }
            }
            if !table.missing.contains(&Column::Evidence) {
                let evidence = row.cell(Column::Evidence);
                let cites = !patterns.cited_runs(evidence).is_empty()
                    || evidence.contains("https://")
                    || patterns
                        .backticked(evidence)
                        .any(|span| patterns.commit_sha.is_match(span));
                if !blank(evidence) && !cites {
                    findings.push(Finding::EvidenceCitesNothing { line });
                }
            }
            let witness = row.cell(Column::Witness);
            let names: Vec<(String, bool)> = patterns
                .backticked(witness)
                .flat_map(|span| patterns.witness_names(span))
                .collect();
            // A module or test binary (`x86_kvm_run`) says where a test
            // lives and is never reported. Once the cell names a test `fn`,
            // a bare span that is no `fn` (a helper, a field such as
            // `refused_ops`) is context; a path span is always a test name.
            let mut resolved_fn = false;
            let mut unresolved = Vec::new();
            for (name, path) in names {
                if tree.has_test_fn(&name)? {
                    resolved_fn = true;
                } else if path || !tree.has_module(&name)? {
                    unresolved.push((name, path));
                }
            }
            let reported: Vec<String> = unresolved
                .into_iter()
                .filter(|(_, path)| *path || !resolved_fn)
                .map(|(name, _)| name)
                .collect();
            // A `base run` shows another commit, so it never witnesses the head.
            if !resolved_fn
                && reported.is_empty()
                && !patterns.cited_runs(witness).iter().any(|run| !run.base)
            {
                findings.push(Finding::NoWitness { line });
            }
            for name in reported {
                findings.push(Finding::WitnessNotAtHead { line, name });
            }
            if !table.missing.contains(&Column::Mutant) {
                let spans: Vec<&str> = patterns.backticked(row.cell(Column::Mutant)).collect();
                // A digitless id (`serving-forward`) counts when the script
                // has it as a whole word; other digitless code is prose.
                let named_word = spans.iter().any(|span| {
                    !patterns.mutant_id.is_match(span)
                        && patterns.mutant_word.is_match(span)
                        && script_words.contains(span)
                });
                let ids: Vec<&str> = spans
                    .into_iter()
                    .filter(|span| patterns.mutant_id.is_match(span))
                    .collect();
                if ids.is_empty() && !named_word {
                    findings.push(Finding::NoMutantId { line });
                }
                for id in ids {
                    if named_script && !script_words.contains(id) {
                        findings.push(Finding::MutantNotInScript {
                            line,
                            id: id.to_owned(),
                        });
                    }
                }
            }
            let mut row_runs = BTreeSet::new();
            for cell in row.cells.values() {
                for run in patterns.cited_runs(cell) {
                    if row_runs.insert((run.id, run.base)) {
                        let info = match heads.get(&run.id) {
                            Some(info) => info.clone(),
                            None => {
                                let info = runs.run(run.id)?;
                                heads.insert(run.id, info.clone());
                                info
                            }
                        };
                        match info {
                            None => findings.push(Finding::RunUnknown { line, run: run.id }),
                            Some(info) if info.conclusion.is_none() => {
                                findings.push(Finding::RunNotFinished { line, run: run.id })
                            }
                            Some(_) if run.base => {}
                            Some(info) if info.head_sha != head_sha => {
                                findings.push(Finding::RunNotOnHead {
                                    line,
                                    run: run.id,
                                    head_sha: info.head_sha,
                                })
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        }
    }
    Ok((tables, findings))
}

pub fn run<W: Write>(
    root: &Path,
    args: ClaimTableArgs,
    writer: &mut W,
) -> Result<(), ClaimTableError> {
    match args.action {
        ClaimTableAction::Check {
            body,
            head_sha,
            rev,
            repo,
            run_heads,
        } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            let enforced = enforced_at(now);
            let checked = (|| {
                let text =
                    std::fs::read_to_string(&body).map_err(|source| ClaimTableError::Read {
                        path: body.clone(),
                        source,
                    })?;
                let tree = GitTree { root, rev: &rev };
                let file_runs;
                let gh_runs;
                let runs: &dyn RunHeads = match &run_heads {
                    Some(path) => {
                        file_runs = FileRunHeads::read(path)?;
                        &file_runs
                    }
                    None => {
                        gh_runs = GhRunHeads { repo: &repo };
                        &gh_runs
                    }
                };
                check(&text, &head_sha, &tree, runs)
            })();
            report(checked, &head_sha, enforced, writer)
        }
    }
}

/// One line of report text, safe for the runner to read: the body is
/// untrusted, so a finding (or an error naming body text) must not end the
/// line it is printed on, and a workflow command's data must not decode into
/// one. `%`, `\r` and `\n` are escaped as the runner's command data encoding
/// (`%25`, `%0D`, `%0A`) on every line, so no report line can start with
/// anything but the check's own prefix (#3328).
fn report_text(text: impl std::fmt::Display) -> String {
    let text = text.to_string();
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ch => out.push(ch),
        }
    }
    out
}

/// Print a check's outcome. Findings fail only when `enforced`, and so does
/// an infrastructure error (a `gh` 5xx or rate limit, a `git` failure): in
/// warn-only mode one API blip must not turn `ci-ok` red.
pub fn report<W: Write>(
    checked: Result<(Vec<ClaimTable>, Vec<Finding>), ClaimTableError>,
    head_sha: &str,
    enforced: bool,
    writer: &mut W,
) -> Result<(), ClaimTableError> {
    let (tables, findings) = match checked {
        Ok(checked) => checked,
        Err(error) if !enforced => {
            writeln!(
                writer,
                "::warning title=Claim table::the check could not run: {}",
                report_text(&error)
            )?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if tables.is_empty() {
        writeln!(
            writer,
            "claim-table: the body has no claim table (docs/ci/claim-table.md); nothing to check."
        )?;
        return Ok(());
    }
    let rows: usize = tables.iter().map(|table| table.rows.len()).sum();
    let failing = findings
        .iter()
        .filter(|finding| enforced && !finding.advisory())
        .count();
    for finding in &findings {
        let finding_text = report_text(finding);
        if enforced && !finding.advisory() {
            writeln!(writer, "claim-table: {finding_text}")?;
        } else {
            writeln!(writer, "::warning title=Claim table::{finding_text}")?;
        }
    }
    if failing == 0 && !findings.is_empty() {
        writeln!(
            writer,
            "claim-table: {} finding(s), all warnings (enforced from unix {ENFORCE_FROM_UNIX:?}).",
            findings.len()
        )?;
        return Ok(());
    }
    if findings.is_empty() {
        writeln!(
            writer,
            "claim-table: {} table(s), {rows} row(s) describe head {head_sha}.",
            tables.len()
        )?;
        Ok(())
    } else {
        Err(ClaimTableError::Findings(failing))
    }
}

#[cfg(test)]
mod tests;
