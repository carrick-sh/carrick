//! Which cases this run of the tests asks real Linux about.
//!
//! New records take minutes, and GitHub ends a job that takes too long. So there the job `records` runs in parts, on a
//! machine each. `CARRICK_PART=1/2` is the first of two. The other jobs have `CARRICK_PART=elsewhere`. Without the
//! variable it's all of them.
use carrick_wire::wrong;
use std::env;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    All,
    /// Counted from 1.
    OneOf {
        this: usize,
        of: usize,
    },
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
        let is_ours = |at: usize| match self {
            Part::All => true,
            Part::OneOf { this, of } if wrong!(ThePartsLeaveOneOut) => at % (of + 1) == this - 1,
            Part::OneOf { this, of } => at % of == this - 1,
            Part::Elsewhere => false,
        };
        let all = all.into_iter().enumerate();
        all.filter(|&(at, _)| is_ours(at))
            .map(|(_, one)| one)
            .collect()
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

/// The lines that a workflow needs to start each part of `checks`, however many there are. The script says which.
pub const STARTS_CHECKS: [&str; 5] = [
    "parts=$(scripts/checks.sh parts)",
    "echo \"checks=$parts\" | tee -a \"$GITHUB_OUTPUT\"",
    "checks: ${{ steps.checks.outputs.checks }}",
    "part: ${{ fromJSON(needs.what.outputs.checks) }}",
    "- run: scripts/checks.sh ${{ matrix.part }}",
];
/// Which of these a workflow lacks.
pub fn checks_not_started(workflow: &str) -> Vec<&'static str> {
    let lacks = |line: &&str| !workflow.lines().any(|its| its.trim() == *line);
    let lines = STARTS_CHECKS.into_iter().filter(lacks);
    lines
        .filter(|_| !wrong!(APartOfTheChecksIsForgotten))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash;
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

    #[test]
    fn a_workflow_that_forgets_the_checks_is_noticed() {
        let whole = STARTS_CHECKS.map(|line| format!("    {line}\n"));
        assert_eq!(checks_not_started(&whole.concat()), [""; 0]);
        for (at, line) in STARTS_CHECKS.iter().enumerate() {
            let mut lacks = whole.clone();
            lacks[at] = format!("    # {line}\n");
            assert_eq!(checks_not_started(&lacks.concat()), [*line], "forgotten");
        }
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
        for name in crash::JOBS {
            let its = jobs.iter().find(|(job, _)| *job == name);
            let (_, its) = its.unwrap_or_else(|| panic!("there is no job `{name}`"));
            assert_eq!(crash::job_lacks(name, its), None);
        }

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
}
