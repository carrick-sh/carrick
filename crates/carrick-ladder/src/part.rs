//! Which cases this run of the tests asks real Linux about.
//!
//! New records take minutes, and GitHub ends a job that takes too long. So there the job `records` runs in parts, on a
//! machine each. `CARRICK_PART=1/2` is the first of two. The other jobs have `CARRICK_PART=elsewhere`. Without the
//! variable it's all of them.
use carrick_wire::wrong;
use std::env;

/// The two tests that ask Linux about every case. The job `records` runs only these.
pub const ASK_LINUX: [&str; 2] = [
    "native_linux_agrees_with_the_record",
    "early::the_records_are_what_linux_says",
];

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, fs};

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
        let jobs = jobs(workflow);
        let sends_away = |its: &Vec<&str>| its.contains(&"CARRICK_PART: elsewhere");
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
            "CARRICK_PART: ${{ matrix.part }}",
            "fail-fast: false",
            &asks,
        ]
        .into_iter()
        .filter(|line| !its.contains(line))
        .map(|line| format!("`records` lacks `{line}`"))
        .collect();
        let parts = its
            .iter()
            .find_map(|line| line.strip_prefix("part: [")?.strip_suffix(']'));
        let parts: BTreeSet<_> = parts
            .unwrap_or("")
            .split(", ")
            .map(Part::named)
            .collect::<Vec<_>>()
            .into_iter()
            .map(|part| match part {
                Some(Part::OneOf { this, of }) => (this, of),
                _ => (0, 0),
            })
            .collect();
        let of = parts.len();
        if !parts.iter().copied().eq((1..=of).map(|this| (this, of))) {
            lacks.push("`records` doesn't have all parts".to_owned())
        }
        lacks
    }

    /// A job may leave the questions to `records` only if that asks all of them, on both CPUs.
    #[test]
    fn somebody_asks_linux() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let ours = fs::read_to_string(format!("{root}/.github/workflows/checks.yml"));
        assert_eq!(nobody_asks(&ours.expect("our workflow")), [""; 0]);

        let good = format!(
            "\
jobs:
  checks:
    env:
      CARRICK_PART: elsewhere
  records:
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
        ] {
            let bad = good.replace(part, instead);
            assert_ne!(
                nobody_asks(&bad),
                [""; 0],
                "{instead:?} instead of {part:?}"
            );
        }
    }
}
