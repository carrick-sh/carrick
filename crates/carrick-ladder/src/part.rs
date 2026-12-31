//! Which cases this run of the tests asks real Linux about.
//!
//! New records take minutes, and GitHub ends a job that takes too long. So there the job `records` runs in parts, on a
//! machine each. `CARRICK_PART=1/2` is the first of two. The other jobs have `CARRICK_PART=elsewhere`. Without the
//! variable it's all of them.
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
};

/// The two tests that ask Linux about every case. The job `records` runs only these, by their names. If there is no test of a name,
/// it runs none, and says that all is well. So `tests/native.rs` looks whether they are there.
pub const ASK_LINUX: [&str; 2] = [
    "native_linux_agrees_with_the_record",
    "early::the_records_are_what_linux_says",
];

/// Those of these tests that a test program doesn't have, by what it says to `--list`.
pub fn gone(list: &str, tests: &[&'static str]) -> Vec<&'static str> {
    let has_gone = |name: &&str| {
        let mut tests = list.lines().filter_map(|line| line.strip_suffix(": test"));
        !tests.any(|test| test == *name) && !wrong!(ATestThatAsksHasGone)
    };
    tests.iter().copied().filter(has_gone).collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Part {
    #[default]
    All,
    /// Counted from 1.
    OneOf { this: usize, of: usize },
    /// Another job asks.
    Elsewhere,
}
impl Part {
    /// Panics if the variable says anything else: a part that nobody understands would ask nobody.
    pub fn of_this_run() -> Part {
        let Some(text) = env::var_os("CARRICK_PART") else {
            return Part::All;
        };
        text.to_str()
            .and_then(Part::named)
            .unwrap_or_else(|| panic!("CARRICK_PART is {text:?}, and not `1/2` or `elsewhere`"))
    }
    pub fn named(text: &str) -> Option<Part> {
        if text == "elsewhere" {
            return Some(Part::Elsewhere);
        }
        let (this, of) = text.split_once('/')?;
        let (this, of) = (this.parse().ok()?, of.parse().ok()?);
        (1 <= this && this <= of).then_some(Part::OneOf { this, of })
    }
    /// Its cases out of all of them: each one goes to the next part in turn, so that neighbours, which are often of one
    /// kind and equally slow, don't meet in one.
    pub fn of<T>(self, all: impl IntoIterator<Item = T>) -> Vec<T> {
        let all = all.into_iter().enumerate();
        all.filter(|&(at, _)| self.has(at))
            .map(|(_, one)| one)
            .collect()
    }
    /// Whether what has this number is in it.
    ///
    /// Bare: a place in a row, or anything else that spreads well.
    pub fn has(self, at: usize) -> bool {
        match self {
            Part::All => true,
            Part::OneOf { this, of } if wrong!(ThePartsLeaveOneOut) => at % (of + 1) == this - 1,
            Part::OneOf { this, of } => at % of == this - 1,
            Part::Elsewhere => false,
        }
    }
}

/// Into how many parts a job of a workflow goes, by the line of its matrix that says so. `None` if one of them is missing.
pub fn parts_of(job: &[&str]) -> Option<usize> {
    let line = |line: &&str| Some(line.strip_prefix("part: [")?.strip_suffix(']')?.to_owned());
    let line = job.iter().find_map(line)?;
    let names: Vec<_> = line.split(", ").collect();
    let of = names.len();
    let whole = (1..=of).map(|this| Some(Part::OneOf { this, of }));
    let has = names.iter().copied().map(Part::named);
    (has.eq(whole) || wrong!(APartNeedntStart)).then_some(of)
}

/// Which of these aren't in exactly one of the parts, by what `scripts/checks.sh` asks cargo for in each: files of tests, crates, or
/// kinds of tests such as `--lib`.
pub fn not_in_one(all: &[String], parts: &[Vec<String>]) -> Vec<String> {
    let mut asked: Vec<_> = parts.iter().flatten().collect();
    if wrong!(AFileIsInNoPart) {
        asked.retain(|name| *name != "stumble");
    }
    let times = |one: &String| asked.iter().filter(|name| **name == one).count();
    all.iter()
        .filter(|one| times(one) != 1)
        .map(|one| format!("{one}: in {} parts", times(one)))
        .collect()
}

/// Flags that `scripts/checks.sh` may pass to `cargo test` before `--`.
const ALLOWED_FLAGS: &[&str] = &[
    "--locked",
    "--no-fail-fast",
    "--all-targets",
    "--workspace",
    "--lib",
    "--bins",
    "--examples",
    "--benches",
    "--doc",
];

/// Refuses any word before `--` that is neither an allowed flag, the value of `-p`/`--test`/`--exclude`,
/// nor the `test` subcommand immediately following `RUSTC_BOOTSTRAP=...`.
fn check_before_dash(asked: &[String]) -> Result<(), String> {
    if wrong!(ABareWordIsFine) {
        return Ok(());
    }
    let mut expects_value = false;
    let mut expects_subcommand = false;
    for word in asked {
        if expects_value {
            expects_value = false;
            continue;
        }
        if expects_subcommand {
            expects_subcommand = false;
            if word == "test" {
                continue;
            }
        }
        if word.starts_with("RUSTC_BOOTSTRAP=") {
            expects_subcommand = true;
            continue;
        }
        if matches!(word.as_str(), "-p" | "--test" | "--exclude") {
            expects_value = true;
            continue;
        }
        if ALLOWED_FLAGS.contains(&word.as_str()) {
            continue;
        }
        return Err(format!("{asked:?} chooses by {word:?}"));
    }
    if expects_value {
        return Err(format!("{asked:?} ends without a value"));
    }
    Ok(())
}

/// The tests that one part asks for of what cargo would run, by words in their names.
struct Chosen {
    asked: Vec<String>,
    /// Each with whether these tests have it.
    ///
    /// Bare: cargo knows only words.
    words: BTreeMap<String, bool>,
}
impl Chosen {
    /// `-- --skip WORD` as often as it likes, and one `WORD` at most: cargo runs whatever has any of several.
    fn of(mut asked: Vec<String>) -> Result<Chosen, String> {
        let mut words = BTreeMap::new();
        let Some(at) = asked.iter().position(|word| word == "--") else {
            check_before_dash(&asked)?;
            return Ok(Chosen { asked, words });
        };
        let chosen = asked.split_off(at);
        check_before_dash(&asked)?;
        let refused = || format!("{asked:?} chooses by {chosen:?}");
        let mut rest = chosen[1..].iter();
        while let Some(word) = rest.next() {
            let has = word != "--skip";
            let word = if has { Some(word) } else { rest.next() };
            let word = word
                .filter(|word| !word.starts_with('-'))
                .ok_or_else(refused)?;
            let second = has && words.values().any(|has| *has);
            if second || words.insert(word.clone(), has).is_some() {
                return Err(refused());
            }
        }
        if words.is_empty() {
            return Err(refused());
        }
        Ok(Chosen { asked, words })
    }
    /// The word that these are the two halves by: one has all tests with it, and the other all without it.
    fn other_half(&self, other: &Chosen) -> Option<String> {
        if self.asked != other.asked || !self.words.keys().eq(other.words.keys()) {
            return None;
        }
        let mut differ = self
            .words
            .iter()
            .filter(|(word, has)| other.words[*word] != **has);
        let (word, _) = differ.next()?;
        differ.next().is_none().then(|| word.clone())
    }
}
/// The parts, with the halves of one made whole again: two that ask cargo for the same, one leaves out all tests with a word in their
/// names (`-- --skip WORD`), and the other has only these (`-- WORD`). A half may be in halves itself, by another word. Whoever else
/// chooses among tests loses some, and that's the error.
pub fn halves_joined(parts: Vec<Vec<String>>) -> Result<Vec<Vec<String>>, String> {
    let (mut whole, mut open) = (Vec::new(), Vec::new());
    for asked in parts {
        let mut one = Chosen::of(asked)?;
        // Each time it finds its other half it has a word less, and may be the half of something larger.
        let halves = |one: &Chosen, open: &[Chosen]| {
            let mut all = open.iter().enumerate();
            all.find_map(|(at, other)| Some((at, one.other_half(other)?)))
        };
        while let Some((at, word)) = halves(&one, &open) {
            open.remove(at);
            one.words.remove(&word);
        }
        if one.words.is_empty() {
            whole.push(one.asked)
        } else {
            open.push(one)
        }
    }
    match open.first() {
        Some(half) if !wrong!(AHalfIsAWhole) => {
            let has = |(word, has): (&String, &bool)| {
                format!("{} {word:?}", if *has { "with" } else { "without" })
            };
            let words: Vec<_> = half.words.iter().map(has).collect();
            Err(format!(
                "only the tests {} are there, and nobody has the others",
                words.join(" and ")
            ))
        }
        _ => Ok(whole),
    }
}

/// The lines that a workflow needs to start each part of `checks`, however many there are. The script says which.
pub const STARTS_CHECKS: [&str; 5] = [
    "parts=$(scripts/checks.sh parts)",
    "echo \"checks=$parts\" | tee -a \"$GITHUB_OUTPUT\"",
    "checks: ${{ steps.checks.outputs.checks }}",
    EACH_PART,
    "- run: scripts/checks.sh ${{ matrix.part }}",
];
const EACH_PART: &str = "part: ${{ fromJSON(needs.what.outputs.checks) }}";
/// What keeps a workflow from starting them all, and from being red if one of them is.
pub fn checks_not_started(workflow: &str) -> Vec<String> {
    let lacks = |line: &&str| !workflow.lines().any(|its| its.trim() == *line);
    let lines = STARTS_CHECKS.into_iter().filter(lacks);
    let lines = lines.filter(|_| !wrong!(APartOfTheChecksIsForgotten));
    let mut wrong: Vec<_> = lines.map(|line| format!("it lacks `{line}`")).collect();
    let jobs = jobs(workflow);
    let Some((_, its)) = jobs.iter().find(|(name, _)| *name == "checks") else {
        wrong.push("there is no job `checks`".to_owned());
        return wrong;
    };
    let its = its.iter().filter(|line| !line.starts_with('#'));
    let its: Vec<&str> = its.copied().collect();
    let matrix = its.iter().skip_while(|line| **line != "matrix:").skip(1);
    let more = matrix
        .take_while(|line| **line != "steps:")
        .filter(|line| **line != EACH_PART);
    // It has to run whenever there is code, and a step of its own may look at the machine after a failure.
    let known = ["if: needs.what.outputs.code == 'true'", "- if: failure()"];
    let excuses = its.iter().filter(|line| {
        let key = line.trim_start_matches("- ");
        (key.starts_with("if:") && !known.contains(line)) || key.starts_with("continue-on-error:")
    });
    let more = more
        .chain(excuses)
        .filter(|_| !wrong!(APartOfTheChecksIsLeftOut));
    wrong.extend(more.map(|line| format!("the job `checks` has `{line}`")));
    wrong
}

/// The jobs of a workflow, each with its lines.
fn jobs(workflow: &str) -> Vec<(&str, Vec<&str>)> {
    let mut jobs: Vec<(&str, Vec<&str>)> = Vec::new();
    let lines = workflow.lines().skip_while(|line| *line != "jobs:").skip(1);
    for line in lines {
        let name = line
            .strip_prefix("  ")
            .and_then(|name| name.strip_suffix(':'));
        match name.filter(|name| !name.starts_with([' ', '#', '-'])) {
            Some(name) => jobs.push((name, Vec::new())),
            None => jobs
                .iter_mut()
                .last()
                .into_iter()
                .for_each(|(_, its)| its.push(line.trim())),
        }
    }
    jobs
}

/// What the night's job for the long cases has to say, beside these cases and their parts.
const LONG_CASES: [&str; 6] = [
    "fail-fast: false",
    "RUSTFLAGS: --cfg carrick_planted -C force-unwind-tables=yes",
    "CARGO_TARGET_DIR: target/planted",
    "CARRICK_CASE: ${{ matrix.case }}",
    "CARRICK_ALONE: ${{ matrix.part }}",
    "- run: cargo test --locked -p carrick-ladder --test stumble -- --exact memory_may_run_out_anywhere every_wait_may_take_a_while --test-threads=1",
];
/// What keeps the night from asking for each part of these cases' places: [`Stumbles::InParts`](crate::facts::Stumbles::InParts). Each
/// run has only one of the parts, and is green without the others.
pub fn long_cases_not_tried(night: &str, cases: &[&str]) -> Vec<String> {
    let jobs = jobs(night);
    let Some((_, its)) = jobs.iter().find(|(name, _)| *name == "long-cases") else {
        return vec!["there is no job `long-cases`".to_owned()];
    };
    let lacks = LONG_CASES.iter().filter(|line| !its.contains(line));
    let mut wrong: Vec<_> = lacks.map(|line| format!("it lacks `{line}`")).collect();
    if parts_of(its).is_none() {
        wrong.push("it doesn't have all parts".to_owned())
    }
    let line = |line: &&str| Some(line.strip_prefix("case: [")?.strip_suffix(']')?.to_owned());
    let line = its.iter().find_map(line).unwrap_or_default();
    let has: BTreeSet<_> = line.split(", ").filter(|case| !case.is_empty()).collect();
    let wants: BTreeSet<_> = cases.iter().copied().collect();
    if has != wants {
        wrong.push(format!("it has the cases {has:?}, and not {wants:?}"))
    }
    // After a red job that it needs, it wouldn't start at all. And a step with its own variables takes another part than its job.
    let excuses = [
        "if:",
        "'if':",
        "\"if\":",
        "exclude:",
        "continue-on-error:",
        "needs:",
    ];
    let its_own = ["CARRICK_CASE:", "CARRICK_ALONE:"];
    let all = its.iter().filter(|line| !LONG_CASES.contains(line));
    let all = all.map(|line| line.trim_start_matches("- "));
    let bad = all.filter(|line| {
        let mut all = excuses.iter().chain(&its_own);
        all.any(|excuse| line.starts_with(excuse))
    });
    wrong.extend(bad.map(|line| format!("it has `{line}`")));
    wrong.retain(|_| !wrong!(TheNightForgetsAPart));
    wrong
}

/// The files below a folder `tests` that nobody compiles, though they look like tests. Cargo and rustc say nothing about those: a folder
/// without a `main.rs`, or a file that no `mod` names. `files` has all our Rust files with what is in them, and cargo's `programs`
/// begin with these ones.
pub fn nobody_compiles(files: &BTreeMap<String, String>, programs: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    // A program's modules are beside it, whatever it's called.
    let mut next: Vec<_> = (programs.iter())
        .map(|file| (file.clone(), folder_of(file).to_owned()))
        .collect();
    while let Some((file, beside)) = next.pop() {
        if let Some(code) = files.get(&file)
            && seen.insert((file.clone(), beside.clone()))
        {
            next.extend(modules(&file, &beside, code))
        }
    }
    // Two crates may have the same file, by its path, and its modules are at another place in each.
    let seen: BTreeSet<_> = seen.into_iter().map(|(file, _)| file).collect();
    let is_a_test = |file: &&String| file.split('/').rev().skip(1).any(|it| it == "tests");
    let lost = files.keys().filter(is_a_test);
    let lost = lost.filter(|file| !seen.contains(*file) && !wrong!(AFileOfTestsIsLost));
    lost.cloned().collect()
}
fn folder_of(file: &str) -> &str {
    file.rsplit_once('/').map_or("", |(folder, _)| folder)
}
/// Where the modules may be that this file names, and in which folder each of them has its own. `beside` is that folder for this file.
/// Each `mod` has a line of its own, as `rustfmt` writes it.
fn modules(file: &str, beside: &str, code: &str) -> Vec<(String, String)> {
    let mut all = Vec::new();
    // The modules around this line that are in this file themselves, and how far each stands to the right.
    let mut around: Vec<(usize, &str)> = Vec::new();
    let mut path = None;
    for line in code.lines() {
        let words = line.trim_start();
        let right = line.len() - words.len();
        // Linux's crate has a macro for this line, because a model compiles the same file without its tests.
        let words = if words == "tests_beside!();" {
            "mod tests;"
        } else {
            words
        };
        if words == "}" {
            around.retain(|(its, _)| *its < right)
        }
        if let Some(its) = words.strip_prefix("#[path = \"") {
            path = its.strip_suffix("\"]");
            continue;
        }
        if words.starts_with("#[") || words.starts_with("//") {
            continue;
        }
        let path = path.take();
        let item = match words.split_once("mod ") {
            Some((before, item)) if before.is_empty() || before.starts_with("pub") => item,
            _ => continue,
        };
        if let Some(name) = item.strip_suffix(" {") {
            around.push((right, name));
            continue;
        }
        let Some(name) = item.strip_suffix(';') else {
            continue;
        };
        let inside: String = around.iter().map(|(_, name)| format!("/{name}")).collect();
        if let Some(path) = path {
            let from = if inside.is_empty() {
                folder_of(file).to_owned()
            } else {
                format!("{beside}{inside}")
            };
            let there = without_dots(&format!("{from}/{path}"));
            let its_folder = folder_of(&there).to_owned();
            all.push((there, its_folder));
            continue;
        }
        let folder = format!("{beside}{inside}/{name}");
        all.push((format!("{folder}.rs"), folder.clone()));
        all.push((format!("{folder}/mod.rs"), folder));
    }
    all
}
/// `a/b/../c` is `a/c`.
pub(crate) fn without_dots(path: &str) -> String {
    let mut all = Vec::new();
    for part in path.split('/') {
        match part {
            ".." => _ = all.pop(),
            "." => {}
            part => all.push(part),
        }
    }
    all.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crash,
        facts::{self, Stumbles},
        named::who_tries_some_of,
        programs::TargetArch,
    };
    use std::fs;

    #[test]
    fn the_parts_are_all_cases() {
        for of in 1..5 {
            let mut all: Vec<_> = (1..=of)
                .flat_map(|this| Part::OneOf { this, of }.of(0..100))
                .collect();
            all.sort();
            assert!(all.iter().copied().eq(0..100), "in {of} parts: {all:?}");
        }
        assert_eq!(Part::All.of(0..100).len(), 100);
        assert_eq!(Part::Elsewhere.of(0..100).len(), 0);
    }

    #[test]
    fn a_part_has_a_name() {
        assert_eq!(Part::named("2/2"), Some(Part::OneOf { this: 2, of: 2 }));
        assert_eq!(Part::named("elsewhere"), Some(Part::Elsewhere));
        for wrong in ["", "0/2", "3/2", "0/0", "1", "a/2", "Elsewhere"] {
            assert_eq!(Part::named(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn a_test_that_has_gone_is_missed() {
        let list = |names: &[&str]| -> String {
            names.iter().map(|name| format!("{name}: test\n")).collect()
        };
        let [first, second] = ASK_LINUX;
        let gone = |names: &[&str]| gone(&list(names), &ASK_LINUX);
        assert_eq!(gone(&["other", first, second]), [""; 0]);
        assert_eq!(gone(&[first, "early::renamed"]), [second], "renamed");
        let longer = format!("{first}_too");
        assert_eq!(gone(&[&longer, second]), [first], "a longer name");
    }

    #[test]
    fn a_job_has_all_its_parts() {
        let parts = |line: &str| parts_of(&["matrix:", line, "steps:"]);
        assert_eq!(parts("part: [1/1]"), Some(1));
        assert_eq!(parts("part: [1/3, 2/3, 3/3]"), Some(3));
        let ten: Vec<_> = (1..=10).map(|this| format!("{this}/10")).collect();
        assert_eq!(parts(&format!("part: [{}]", ten.join(", "))), Some(10));
        assert_eq!(parts("part: [1/3, 3/3]"), None, "one part is missing");
        for wrong in [
            "part: [1/2]",
            "part: [1/3, 2/3]",
            "part: [1/2, 1/2]",
            "part: [1/2, 2/3]",
            "part: [2/2, 1/2]",
            "part: [1/1, elsewhere]",
            "part: [elsewhere]",
            "part: []",
            "part: 1/1",
            "parts: [1/1]",
        ] {
            assert_eq!(parts(wrong), None, "{wrong}");
        }
        assert_eq!(parts_of(&[]), None);
    }

    /// The least that starts every part.
    fn starts_them() -> String {
        let [parts, echo, output, part, run] = STARTS_CHECKS;
        format!(
            "\
jobs:
  what:
    outputs:
      {output}
    steps:
      - run: |
          {parts}
          {echo}
  checks:
    if: needs.what.outputs.code == 'true'
    strategy:
      fail-fast: false
      matrix:
        {part}
    steps:
      {run}
      # What machine this was.
      - if: failure()
        run: lscpu
  others:
    if: false
"
        )
    }
    #[test]
    fn a_workflow_that_forgets_the_checks_is_noticed() {
        let whole = starts_them();
        assert_eq!(checks_not_started(&whole), [""; 0]);
        for line in STARTS_CHECKS {
            let lacks = whole.replacen(line, &format!("# {line}"), 1);
            let said = checks_not_started(&lacks);
            assert_eq!(said, [format!("it lacks `{line}`")], "forgotten");
        }
        let gone = whole.replacen("  checks:\n    if", "  other:\n    if", 1);
        assert_eq!(checks_not_started(&gone), ["there is no job `checks`"]);
    }
    /// All its lines are there, and one more takes a part away, or its verdict.
    #[test]
    fn a_workflow_that_leaves_a_part_out_is_noticed() {
        let whole = starts_them();
        for (before, more) in [
            (
                "    steps:\n      - run: scripts",
                "        exclude: [{part: guests}]\n",
            ),
            ("    steps:\n      - run: scripts", "        exclude:\n"),
            ("    strategy:\n", "    continue-on-error: true\n"),
            ("      # What machine", "        continue-on-error: true\n"),
            (
                "      # What machine",
                "        if: matrix.part != 'guests'\n",
            ),
            ("      # What machine", "        if: failure()\n"),
        ] {
            let bad = whole.replacen(before, &format!("{more}{before}"), 1);
            assert_ne!(bad, whole, "{before:?} isn't there");
            let error = format!("the job `checks` has `{}`", more.trim());
            assert_eq!(checks_not_started(&bad), [error], "left out");
        }
    }

    /// What is wrong with a workflow in which some job leaves the questions to another one.
    fn nobody_asks(workflow: &str) -> Vec<String> {
        const PART: &str = "CARRICK_PART: ${{ matrix.part }}";
        const CONDITION: &str = "if: needs.what.outputs.code == 'true'";
        let jobs = jobs(workflow);
        let sends_away = |its: &Vec<&str>| its.contains(&"CARRICK_PART: elsewhere");
        // Whoever writes it in another way isn't understood below, so nobody may.
        let code = workflow.lines().map(str::trim);
        let odd: Vec<String> = code
            .filter(|line| !line.starts_with('#'))
            // The last two are for somebody who came for new records, and there such a one is no mistake: `src/ask.rs`.
            .filter(|line| {
                let mut ours = ["CARRICK_PART", "CARRICK_ASK", "ask-linux"].into_iter();
                ours.any(|its| line.contains(its))
            })
            .filter(|line| ![PART, "CARRICK_PART: elsewhere"].contains(line))
            .map(|line| format!("what is `{line}`?"))
            .collect();
        if !odd.is_empty() {
            return odd;
        }
        if !jobs.iter().any(|(_, its)| sends_away(its)) {
            return Vec::new();
        }
        let Some((_, its)) = jobs.iter().find(|(name, _)| *name == "records") else {
            return vec!["there is no job `records`".to_owned()];
        };
        let asks = format!(
            "- run: cargo test --locked -p carrick-ladder --test native -- --nocapture --exact {}",
            ASK_LINUX.join(" ")
        );
        let mut lacks: Vec<String> = [
            "runs-on: ${{ matrix.machine }}",
            "machine: [ubuntu-24.04, ubuntu-24.04-arm]",
            PART,
            CONDITION,
            "fail-fast: false",
            &asks,
        ]
        .into_iter()
        .filter(|line| !its.contains(line))
        .map(|line| format!("`records` lacks `{line}`"))
        .collect();
        // With these it needn't run, or needn't be right.
        let excuses = ["if:", "continue-on-error:", "exclude:"];
        for line in its.iter().filter(|line| **line != CONDITION) {
            let key = line.trim_start_matches("- ");
            if excuses.iter().any(|excuse| key.starts_with(excuse)) {
                lacks.push(format!("`records` has `{line}`"))
            }
        }
        if parts_of(its).is_none() {
            lacks.push("`records` doesn't have all parts".to_owned())
        }
        lacks
    }

    /// A job may leave the questions to `records` only if that asks all of them, on both CPUs.
    #[test]
    fn somebody_asks_linux() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let ours = fs::read_to_string(format!("{root}/.github/workflows/checks.yml"));
        let ours = ours.expect("our workflow");
        assert_eq!(nobody_asks(&ours), [""; 0]);
        let jobs = jobs(&ours);
        assert_eq!(crash::jobs_lacking(&jobs), [""; 0]);

        let good = format!(
            "\
jobs:
  checks:
    env:
      CARRICK_PART: elsewhere
  records:
    needs: what
    if: needs.what.outputs.code == 'true'
    runs-on: ${{{{ matrix.machine }}}}
    strategy:
      fail-fast: false
      matrix:
        machine: [ubuntu-24.04, ubuntu-24.04-arm]
        part: [1/2, 2/2]
    env:
      CARRICK_PART: ${{{{ matrix.part }}}}
    steps:
      - run: cargo test --locked -p carrick-ladder --test native -- --nocapture --exact {}
",
            ASK_LINUX.join(" ")
        );
        assert_eq!(nobody_asks(&good), [""; 0]);
        for (part, instead) in [
            ("[1/2, 2/2]", "[1/2]"),
            ("[1/2, 2/2]", "[1/3, 2/3]"),
            ("[1/2, 2/2]", "[elsewhere]"),
            (", ubuntu-24.04-arm]", "]"),
            (ASK_LINUX[1], ""),
            ("  records:", "  others:"),
            ("fail-fast: false", "fail-fast: true"),
            ("code == 'true'", "code == 'false'"),
            ("    if: needs.what.outputs.code == 'true'\n", ""),
            ("    needs: what\n", "    if: false\n"),
            ("    needs: what\n", "    continue-on-error: true\n"),
            ("      - run:", "      - if: false\n        run:"),
            (
                "      - run:",
                "      - continue-on-error: true\n        run:",
            ),
            (
                "        part:",
                "        exclude: [{part: 1/2}]\n        part:",
            ),
            (
                "      - run:",
                "      - env: {CARRICK_ASK: hello}\n        run:",
            ),
            (
                "      - run:",
                "      - run: scripts/ask-linux.sh --here hello\n      - run:",
            ),
            ("PART: elsewhere", "PART: \"elsewhere\""),
            ("PART: elsewhere", "PART: 1/2"),
            ("jobs:", "env: {CARRICK_PART: elsewhere}\njobs:"),
        ] {
            let bad = good.replace(part, instead);
            assert_ne!(bad, good, "{part:?} isn't there");
            assert_ne!(
                nobody_asks(&bad),
                [""; 0],
                "{instead:?} instead of {part:?}"
            );
        }
    }

    /// Every night tries every part of each long case, or a mistake there stays for good.
    #[test]
    fn the_night_tries_each_part_of_the_long_cases() {
        let good = format!(
            "\
jobs:
  long-cases:
    strategy:
      matrix:
        case: [one, other]
        part: [1/2, 2/2]
{}
",
            LONG_CASES.map(|line| format!("      {line}")).join("\n")
        );
        let not_tried = |night: &str| long_cases_not_tried(night, &["other", "one"]);
        assert_eq!(not_tried(&good), [""; 0]);
        for (part, instead) in [
            ("[1/2, 2/2]", "[1/2]"),
            ("[1/2, 2/2]", "[1/3, 2/3]"),
            ("[one, other]", "[one]"),
            ("[one, other]", "[one, other, third]"),
            ("  long-cases:", "  others:"),
            ("    strategy:", "    if: false\n    strategy:"),
            ("    strategy:", "    'if': false\n    strategy:"),
            ("    strategy:", "    needs: mistakes\n    strategy:"),
            (
                "      - run:",
                "      - env:\n          CARRICK_ALONE: 1/2\n      - run:",
            ),
            (
                "    strategy:",
                "    continue-on-error: true\n    strategy:",
            ),
            (
                "        part:",
                "        exclude: [{part: 1/2}]\n        part:",
            ),
        ]
        .into_iter()
        .chain(LONG_CASES.map(|line| (line, "# gone")))
        {
            let bad = good.replacen(part, instead, 1);
            assert_ne!(bad, good, "{part:?} isn't there");
            let wrong = not_tried(&bad);
            assert_eq!(
                wrong.len(),
                1,
                "a part is never tried: {instead:?}, {wrong:?}"
            )
        }
        let night = include_str!("../../../.github/workflows/night.yml");
        let long = facts::names(|its| matches!(its.stumbles, Stumbles::InParts(_)));
        assert_eq!(long_cases_not_tried(night, &long), [""; 0], "night.yml");
        // Cargo passes if it has a test for only one of these names. The lists of mistakes have them too, and there each has to exist.
        let who =
            [TargetArch::X86_64, TargetArch::Aarch64].map(|arch| who_tries_some_of(&long, arch));
        assert!(who.iter().all(|who| who.len() == 2), "{who:?}");
        for test in who.concat() {
            let (_, test) = test.split_once(' ').expect("a package and a test");
            let asks = LONG_CASES.iter().any(|line| line.contains(test));
            assert!(asks, "nobody asks for {test}")
        }
    }

    /// Two ways to lose a file of tests, beside all the ways to have one.
    #[test]
    fn a_file_of_tests_that_nobody_compiles_is_noticed() {
        let files = [
            (
                "one/tests/a.rs",
                "mod b;\n#[path = \"c/d.rs\"]\nmod e;\n// mod lost;\nmod in_here {\n    pub(super) mod f;\n}\nmod g;",
            ),
            ("one/tests/b/mod.rs", "mod h;"),
            ("one/tests/b/h.rs", ""),
            (
                "one/tests/c/d.rs",
                "mod i;\n#[path = \"../../../two/tests/j.rs\"]\nmod j;",
            ),
            ("one/tests/c/i.rs", ""),
            ("one/tests/in_here/f.rs", ""),
            ("one/tests/g.rs", "mod k;"),
            ("one/tests/g/k.rs", ""),
            ("one/tests/whole/main.rs", "mod l;"),
            ("one/tests/whole/l.rs", ""),
            ("two/tests/j.rs", ""),
            // A macro names this one's tests, and they have a file of their own. A model has the same file, without them.
            ("two/src/lib.rs", "mod m;"),
            ("two/tests/model.rs", "#[path = \"../src/m.rs\"]\nmod m;"),
            ("two/src/m.rs", "tests_beside!();"),
            ("two/src/m/tests.rs", "mod n;"),
            ("two/src/m/tests/n.rs", ""),
            // These two are lost, and the last one is no test.
            ("one/tests/lost.rs", ""),
            ("one/tests/without_main/things.rs", ""),
            ("one/src/tests.rs", ""),
        ];
        let files = files.map(|(name, code)| (name.to_owned(), code.to_owned()));
        let programs = [
            "one/tests/a.rs",
            "one/tests/whole/main.rs",
            "two/src/lib.rs",
            "two/tests/model.rs",
        ]
        .map(str::to_owned);
        let lost = nobody_compiles(&files.into(), &programs);
        let these = ["one/tests/lost.rs", "one/tests/without_main/things.rs"];
        assert_eq!(lost, these, "nobody compiles these");
    }

    /// Test steps that must run unconditionally across `native-arm64` and `guest-arm64` on `ubuntu-24.04-arm`.
    const ARM64_STEPS: [&str; 7] = [
        "- run: cargo test --locked -p carrick-ladder --test native -- --nocapture",
        "- run: cargo test --locked -p carrick-linux-abi -- --nocapture",
        "- run: cargo test --locked -p carrick-wire -p carrick-pack -p carrick-linux -- --nocapture",
        "- run: cargo test --locked -p carrick-ladder --test linux -- --nocapture",
        "- run: cargo test --locked -p carrick-soft-arm64 -- --nocapture --test-threads=1",
        "- run: cargo test --locked -p carrick-soft",
        "- run: cargo test --locked -p carrick-guest-linux --tests -- --nocapture",
    ];

    /// The arm64 planted-mistakes step that must run unconditionally and exactly once in `mistakes-arm64`.
    const ARM64_MISTAKES_STEP: &str = "- run: scripts/mistakes.sh aarch64-linux";
    /// The full-set job condition that `mistakes-arm64` must keep.
    const ARM64_MISTAKES_IF: &str = "if: needs.what.outputs.full == 'true'";

    /// What is wrong with the arm64 test jobs in `checks.yml`: `native-arm64`, `guest-arm64`, and
    /// `mistakes-arm64` must run on `ubuntu-24.04-arm`; the first two together run every step in
    /// [`ARM64_STEPS`] unconditionally; and `mistakes-arm64` runs [`ARM64_MISTAKES_STEP`] exactly
    /// once, unconditionally, and only in the full set.
    fn arm64_lacks(workflow: &str) -> Vec<String> {
        if carrick_wire::wrong!(AnArm64StepIsMissed) {
            return Vec::new();
        }
        let jobs = jobs(workflow);
        let mut lacks = Vec::new();
        let mut arm64_lines: Vec<Vec<&str>> = Vec::new();
        for name in ["native-arm64", "guest-arm64"] {
            let Some((_, its)) = jobs.iter().find(|(job, _)| *job == name) else {
                lacks.push(format!("there is no job `{name}`"));
                continue;
            };
            if !its.contains(&"runs-on: ubuntu-24.04-arm") {
                lacks.push(format!("`{name}` doesn't run on `ubuntu-24.04-arm`"));
            }
            arm64_lines.push(
                its.iter()
                    .copied()
                    .filter(|line| !line.starts_with('#'))
                    .collect(),
            );
        }
        // A step runs unconditionally when it starts with `- run: ...` and none of its following lines
        // before the next `- ` step is `if:` or `continue-on-error:`.
        let unconditional_count = |lines: &[&str], step: &str| {
            lines
                .iter()
                .enumerate()
                .filter(|&(at, line)| {
                    if *line != step {
                        return false;
                    }
                    let rest = &lines[at + 1..];
                    let end = rest
                        .iter()
                        .position(|line| line.starts_with('-'))
                        .unwrap_or(rest.len());
                    !rest[..end].iter().any(|line| {
                        line.starts_with("if:") || line.starts_with("continue-on-error:")
                    })
                })
                .count()
        };
        for step in ARM64_STEPS {
            if !arm64_lines
                .iter()
                .any(|lines| unconditional_count(lines, step) >= 1)
            {
                lacks.push(format!("arm64 jobs lack unconditional `{step}`"));
            }
        }
        match jobs.iter().find(|(job, _)| *job == "mistakes-arm64") {
            None => lacks.push("there is no job `mistakes-arm64`".to_owned()),
            Some((_, its)) => {
                let lines: Vec<&str> = its
                    .iter()
                    .copied()
                    .filter(|line| !line.starts_with('#'))
                    .collect();
                if !lines.contains(&"runs-on: ubuntu-24.04-arm") {
                    lacks.push("`mistakes-arm64` doesn't run on `ubuntu-24.04-arm`".to_owned());
                }
                if !lines.contains(&ARM64_MISTAKES_IF) {
                    lacks.push(format!(
                        "`mistakes-arm64` doesn't have `{ARM64_MISTAKES_IF}`"
                    ));
                }
                if lines
                    .iter()
                    .any(|line| line.starts_with("continue-on-error:"))
                {
                    lacks.push("`mistakes-arm64` has `continue-on-error:`".to_owned());
                }
                let count = unconditional_count(&lines, ARM64_MISTAKES_STEP);
                if count != 1 {
                    lacks.push(format!(
                        "`mistakes-arm64` has {count} unconditional `{ARM64_MISTAKES_STEP}` steps, expected 1"
                    ));
                }
            }
        }
        lacks
    }

    /// Splitting or editing `native-arm64` / `guest-arm64` / `mistakes-arm64` must not drop a test
    /// step, guard it, run mistakes in the quick set, or move a job off arm64 (#5475 P2, #5540 P0).
    #[test]
    fn arm64_jobs_run_all_their_steps() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let ours = fs::read_to_string(format!("{root}/.github/workflows/checks.yml"))
            .expect("our workflow");
        assert_eq!(arm64_lacks(&ours), [""; 0]);
        for step in ARM64_STEPS {
            let line = format!("{step}\n");
            let without = ours.replacen(&line, &format!("# {line}"), 1);
            assert_ne!(without, ours, "{step} isn't in checks.yml");
            assert_eq!(
                arm64_lacks(&without),
                [format!("arm64 jobs lack unconditional `{step}`")],
                "dropped step must be noticed"
            );
            let guarded = ours.replacen(&line, &format!("{step}\n        if: false\n"), 1);
            assert_eq!(
                arm64_lacks(&guarded),
                [format!("arm64 jobs lack unconditional `{step}`")],
                "guarded step must be noticed"
            );
        }
        let wrong_arch = ours.replacen(
            "  guest-arm64:\n    needs: what\n    if: needs.what.outputs.code == 'true'\n    runs-on: ubuntu-24.04-arm",
            "  guest-arm64:\n    needs: what\n    if: needs.what.outputs.code == 'true'\n    runs-on: ubuntu-24.04",
            1,
        );
        assert_ne!(wrong_arch, ours, "guest-arm64 header");
        assert_eq!(
            arm64_lacks(&wrong_arch),
            ["`guest-arm64` doesn't run on `ubuntu-24.04-arm`"]
        );
        // `mistakes-arm64` checks (#5540 P0): dropped step, guarded step, wrong arch, quick-set condition.
        let no_mistakes = ours.replacen(ARM64_MISTAKES_STEP, "- run: true", 1);
        assert_ne!(no_mistakes, ours, "mistakes-arm64 step");
        assert_eq!(
            arm64_lacks(&no_mistakes),
            [format!(
                "`mistakes-arm64` has 0 unconditional `{ARM64_MISTAKES_STEP}` steps, expected 1"
            )]
        );
        let guarded_mistakes = ours.replacen(
            &format!("{ARM64_MISTAKES_STEP}\n"),
            &format!("{ARM64_MISTAKES_STEP}\n        if: false\n"),
            1,
        );
        assert_eq!(
            arm64_lacks(&guarded_mistakes),
            [format!(
                "`mistakes-arm64` has 0 unconditional `{ARM64_MISTAKES_STEP}` steps, expected 1"
            )]
        );
        let mistakes_x86 = ours.replacen(
            "  mistakes-arm64:\n    needs: what\n    if: needs.what.outputs.full == 'true'\n    runs-on: ubuntu-24.04-arm",
            "  mistakes-arm64:\n    needs: what\n    if: needs.what.outputs.full == 'true'\n    runs-on: ubuntu-24.04",
            1,
        );
        assert_ne!(mistakes_x86, ours, "mistakes-arm64 header");
        assert_eq!(
            arm64_lacks(&mistakes_x86),
            ["`mistakes-arm64` doesn't run on `ubuntu-24.04-arm`"]
        );
        let mistakes_quick = ours.replacen(
            "  mistakes-arm64:\n    needs: what\n    if: needs.what.outputs.full == 'true'",
            "  mistakes-arm64:\n    needs: what\n    if: needs.what.outputs.code == 'true'",
            1,
        );
        assert_ne!(mistakes_quick, ours, "mistakes-arm64 condition");
        assert_eq!(
            arm64_lacks(&mistakes_quick),
            [format!(
                "`mistakes-arm64` doesn't have `{ARM64_MISTAKES_IF}`"
            )]
        );
    }
}
