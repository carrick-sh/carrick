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
//! A body with no claim table passes with a notice. A table with a `Claim`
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

    fn of_header(cell: &str) -> Option<Column> {
        let letters: String = cell
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        Column::ALL
            .into_iter()
            .find(|column| letters.starts_with(&column.name().to_ascii_lowercase()))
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
    pub rows: Vec<ClaimRow>,
}

/// Why a claim table does not describe the head. Each names its body line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    MissingColumn {
        line: usize,
        column: Column,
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
    /// Whether `word` occurs as a whole word in any tracked file.
    fn has_word(&self, word: &str) -> Result<bool, ClaimTableError>;
    /// The committed file's text, or `None` when it isn't committed.
    fn file(&self, path: &str) -> Result<Option<String>, ClaimTableError>;
}

/// Where a cited run's head SHA comes from.
pub trait RunHeads {
    /// The run's head SHA, or `None` when there is no such run.
    fn head_sha(&self, run: u64) -> Result<Option<String>, ClaimTableError>;
}

/// A git revision of a checkout.
pub struct GitTree<'a> {
    pub root: &'a Path,
    pub rev: &'a str,
}

impl HeadTree for GitTree<'_> {
    fn has_word(&self, word: &str) -> Result<bool, ClaimTableError> {
        match command::run_checked(
            "git",
            ["grep", "-q", "-w", "-F", "-e", word, self.rev, "--"],
            Some(self.root),
        ) {
            Ok(_) => Ok(true),
            // `git grep` exits 1 for no match and above 1 for an error.
            Err(error) if error.status().and_then(|s| s.code()) == Some(1) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn file(&self, path: &str) -> Result<Option<String>, ClaimTableError> {
        let object = format!("{}:{path}", self.rev);
        if command::run_checked("git", ["cat-file", "-e", &object], Some(self.root)).is_err() {
            return Ok(None);
        }
        Ok(Some(
            command::run_checked("git", ["show", &object], Some(self.root))?.stdout,
        ))
    }
}

/// Run heads from the GitHub API, through `gh`.
pub struct GhRunHeads<'a> {
    pub repo: &'a str,
}

impl RunHeads for GhRunHeads<'_> {
    fn head_sha(&self, run: u64) -> Result<Option<String>, ClaimTableError> {
        let path = format!("repos/{}/actions/runs/{run}", self.repo);
        match command::run_checked("gh", ["api", &path, "--jq", ".head_sha"], None) {
            Ok(output) => Ok(Some(output.stdout.trim().to_owned())),
            Err(error)
                if error.stdout().is_some_and(|out| out.contains("Not Found"))
                    || error.stderr().is_some_and(|err| err.contains("404")) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Run heads read from a JSON object of run id to head SHA.
pub struct FileRunHeads(pub BTreeMap<u64, String>);

impl FileRunHeads {
    pub fn read(path: &Path) -> Result<Self, ClaimTableError> {
        let text = std::fs::read_to_string(path).map_err(|source| ClaimTableError::Read {
            path: path.to_owned(),
            source,
        })?;
        let raw: BTreeMap<String, String> =
            serde_json::from_str(&text).map_err(|source| ClaimTableError::RunHeads {
                path: path.to_owned(),
                source,
            })?;
        Ok(Self(
            raw.into_iter()
                .filter_map(|(id, sha)| id.parse().ok().map(|id| (id, sha)))
                .collect(),
        ))
    }
}

impl RunHeads for FileRunHeads {
    fn head_sha(&self, run: u64) -> Result<Option<String>, ClaimTableError> {
        Ok(self.0.get(&run).cloned())
    }
}

/// Split one markdown table line into its cells. A `|` inside a backticked
/// span or escaped as `\|` stays in its cell.
fn split_cells(line: &str) -> Option<Vec<String>> {
    let inner = line.trim().strip_prefix('|')?;
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut code = false;
    let mut chars = inner.chars().peekable();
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
            '|' if !code => cells.push(std::mem::take(&mut cell).trim().to_owned()),
            _ => cell.push(c),
        }
    }
    if !cell.trim().is_empty() {
        cells.push(cell.trim().to_owned());
    }
    Some(cells)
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
    let lines: Vec<&str> = body.lines().collect();
    let mut tables = Vec::new();
    let mut index = 0;
    while index + 1 < lines.len() {
        let (Some(header), Some(separator)) =
            (split_cells(lines[index]), split_cells(lines[index + 1]))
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
            rows,
        });
    }
    tables
}

/// The check's patterns, compiled once per check.
pub struct Patterns {
    backticked: Regex,
    test_name: Regex,
    /// A commit SHA in a witness cell (`red on `f465a701f`'s parent`) is
    /// not a test name.
    commit_sha: Regex,
    mutant_id: Regex,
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
            test_name: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")?,
            commit_sha: Regex::new(r"^[0-9a-f]{7,40}$")?,
            mutant_id: Regex::new(r"^[A-Za-z][A-Za-z0-9_.-]*$")?,
            mutant_script: Regex::new(r"(?im)^[\s>*_-]*mutant scripts?[*_]*\s*:[*_]*\s*(.*)$")?,
            run: Regex::new(
                r"(?i)(?:\b(base|main)\s+)?(?:\bruns?(?:\s+ids?)?:?\s+#?|actions/runs/)(\d{7,}(?:(?:\s*,\s*|\s+and\s+|\s*,\s*and\s+)#?\d{7,})*)",
            )?,
            run_id: Regex::new(r"\d{7,}")?,
            owed: Regex::new(
                r"(?i)\b(owed|no witness yet|none yet|still to add|not yet run|to be added|tbd|todo)\b",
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

    /// Every run a cell cites.
    pub fn cited_runs(&self, cell: &str) -> Vec<CitedRun> {
        let mut runs = Vec::new();
        for captures in self.run.captures_iter(cell) {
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
    for captures in patterns.mutant_script.captures_iter(body) {
        let Some(rest) = captures.get(1) else {
            continue;
        };
        for path in patterns.backticked(rest.as_str()) {
            named_script = true;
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
    let mut heads: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for table in &tables {
        for &column in &table.missing {
            findings.push(Finding::MissingColumn {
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
            let witness = row.cell(Column::Witness);
            let names: Vec<&str> = patterns
                .backticked(witness)
                .filter(|span| {
                    patterns.test_name.is_match(span) && !patterns.commit_sha.is_match(span)
                })
                .collect();
            if names.is_empty() && patterns.cited_runs(witness).is_empty() {
                findings.push(Finding::NoWitness { line });
            }
            for name in names {
                let leaf = name.rsplit("::").next().unwrap_or(name);
                if !tree.has_word(leaf)? {
                    findings.push(Finding::WitnessNotAtHead {
                        line,
                        name: name.to_owned(),
                    });
                }
            }
            if !table.missing.contains(&Column::Mutant) {
                let ids: Vec<&str> = patterns
                    .backticked(row.cell(Column::Mutant))
                    .filter(|span| patterns.mutant_id.is_match(span))
                    .collect();
                if ids.is_empty() {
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
                    if !run.base && row_runs.insert(run.id) {
                        let head = match heads.get(&run.id) {
                            Some(head) => head.clone(),
                            None => {
                                let head = runs.head_sha(run.id)?;
                                heads.insert(run.id, head.clone());
                                head
                            }
                        };
                        match head {
                            None => findings.push(Finding::RunUnknown { line, run: run.id }),
                            Some(sha) if sha != head_sha => findings.push(Finding::RunNotOnHead {
                                line,
                                run: run.id,
                                head_sha: sha,
                            }),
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
            let text = std::fs::read_to_string(&body).map_err(|source| ClaimTableError::Read {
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
            let (tables, findings) = check(&text, &head_sha, &tree, runs)?;
            if tables.is_empty() {
                writeln!(
                    writer,
                    "claim-table: the body has no claim table (docs/ci/claim-table.md); nothing to check."
                )?;
                return Ok(());
            }
            let rows: usize = tables.iter().map(|table| table.rows.len()).sum();
            for finding in &findings {
                writeln!(writer, "claim-table: {finding}")?;
            }
            if findings.is_empty() {
                writeln!(
                    writer,
                    "claim-table: {} table(s), {rows} row(s) describe head {head_sha}.",
                    tables.len()
                )?;
                Ok(())
            } else {
                Err(ClaimTableError::Findings(findings.len()))
            }
        }
    }
}

#[cfg(test)]
mod tests;
