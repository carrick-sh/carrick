//! The tests on real CPUs boot a kernel that checks itself, and it stops at a broken rule. The one that ships goes on, and may get to
//! a wrong result that the other one never reaches. So the program `ships` runs the same tests with that kernel, and
//! [`KERNEL`](carrick_bare::KERNEL) is all that differs (#5110). [`NEEDS_CHECKS`] has those that can't pass there.
use crate::sources::{Program, entries, files_of_tests, text_below};
use carrick_wire::wrong;
use std::{io, path::Path};

/// One shard of a split `ships` run, written `nth/of` (1-based, e.g. `1/2`, `2/2`).
///
/// Bare: 1-based shard index and total shard count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub nth: usize,
    pub of: usize,
}
impl Part {
    /// Parses `nth/of` (1-based, `1 <= nth <= of`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let Some((left, right)) = text.split_once('/') else {
            return Err(format!("expected `nth/of`, got `{text}`"));
        };
        let nth: usize = left
            .parse()
            .map_err(|_| format!("bad part number in `{text}`"))?;
        let of: usize = right
            .parse()
            .map_err(|_| format!("bad part count in `{text}`"))?;
        if of == 0 || nth == 0 || nth > of {
            return Err(format!("part `{text}` out of range (1..={of})"));
        }
        Ok(Part { nth, of })
    }
    /// Whether this shard runs the 0-based `index`-th item.
    ///
    /// Bare: 0-based item index.
    pub fn takes(self, index: usize) -> bool {
        index % self.of == self.nth - 1
    }
}

/// What one `ships` invocation runs: its filtered test programs and `NEEDS_CHECKS` entries.
#[derive(Debug)]
pub struct Plan {
    pub programs: Vec<(String, Program)>,
    pub needs_checks: Vec<&'static NeedsChecks>,
}

/// Builds the exact list of programs and `NEEDS_CHECKS` entries that `ships` runs for `part`
/// (`None` runs everything). `bin/ships.rs` executes this list without filtering of its own.
///
/// # Errors
/// If a file below `root` can't be read.
pub fn plan(root: &Path, part: Option<Part>) -> io::Result<Plan> {
    let programs = programs(root)?
        .into_iter()
        .enumerate()
        .filter(|&(idx, _)| part.is_none_or(|p| p.takes(idx)))
        .map(|(_, item)| item)
        .collect();
    let needs_checks = NEEDS_CHECKS
        .iter()
        .enumerate()
        .filter(|&(idx, _)| part.is_none_or(|p| p.takes(idx)))
        .map(|(_, item)| item)
        .collect();
    Ok(Plan {
        programs,
        needs_checks,
    })
}

/// Checks that a workflow's `ships` job runs every program and every `NEEDS_CHECKS` entry,
/// either whole (`--bin ships`) or split across a complete `1/N..=N/N` matrix, without
/// `exclude:` or `continue-on-error:`.
pub fn check_ships_job(job: &str) -> Result<(), String> {
    for line in job.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        let clean = line.trim_start_matches("- ");
        if clean.starts_with("continue-on-error:") {
            return Err(format!("`ships` job has `{line}`"));
        }
        if clean.starts_with("exclude:") {
            return Err(format!("`ships` matrix has `{line}`"));
        }
    }
    if job.contains("\n      - run: cargo run --locked -p carrick-ladder --bin ships\n") {
        return Ok(());
    }
    if !job.contains(
        "\n      - run: cargo run --locked -p carrick-ladder --bin ships -- ${{ matrix.part }}\n",
    ) {
        return Err("missing `cargo run --locked -p carrick-ladder --bin ships` step".to_owned());
    }
    let parts_line = job
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("part:"))
        .ok_or_else(|| "split `ships` job has no `matrix.part` list".to_owned())?
        .trim();
    let inner = parts_line
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("expected inline list for `part:`, got `{parts_line}`"))?;
    let mut parts = Vec::new();
    for raw in inner.split(',') {
        let token = raw.trim().trim_matches(['\'', '"']);
        parts.push(Part::parse(token)?);
    }
    let of = parts
        .first()
        .map(|p| p.of)
        .ok_or_else(|| "empty `matrix.part` list".to_owned())?;
    if parts.len() != of {
        return Err(format!(
            "matrix has {} parts, expected {of} (`1/{of}`..=`{of}/{of}`)",
            parts.len()
        ));
    }
    for nth in 1..=of {
        let want = Part { nth, of };
        if !parts.contains(&want) {
            return Err(format!("matrix is missing part `{nth}/{of}`"));
        }
    }
    for line in job.lines().map(str::trim) {
        if let Some(rest) = line
            .strip_prefix("- if: matrix.part == '")
            .or_else(|| line.strip_prefix("if: matrix.part == '"))
        {
            let cond_part = rest
                .strip_suffix('\'')
                .ok_or_else(|| format!("malformed `matrix.part` condition: `{line}`"))?;
            let parsed = Part::parse(cond_part)?;
            if !parts.contains(&parsed) {
                return Err(format!(
                    "step condition `{line}` names part `{cond_part}` not in matrix"
                ));
            }
        }
    }
    Ok(())
}

/// A test that fails with the kernel that ships, although nothing is wrong.
#[derive(Clone, Copy, Debug)]
pub struct NeedsChecks {
    /// `package test::path`, as a list of mistakes has it.
    pub test: &'static str,
    /// What only a kernel that checks itself does for it.
    pub why: &'static str,
    /// It says this with the kernel that ships, and that is why it fails. If it passes there, or fails otherwise, its reason is an old one.
    pub says: &'static str,
}
impl NeedsChecks {
    /// Is that still so? `said` is what the test has written with the kernel that ships.
    ///
    /// # Errors
    /// If it isn't.
    pub fn still_does(&self, passed: bool, said: &str) -> Result<(), String> {
        let NeedsChecks { test, says, .. } = self;
        if !said.contains("running 1 test\n") {
            return Err(format!("{test} isn't there"));
        }
        if passed && !wrong!(AnOldReasonStays) {
            return Err(format!(
                "{test} passes with the kernel that ships, so take it off the list"
            ));
        }
        // Not on its way there. Then it would say so before a crash too, and nobody would hear of that. The first panic is the test's. If a
        // kernel stopped, that one repeats what the kernel said.
        let why = match said.split_once("panicked at") {
            _ if wrong!(AWordOnTheWayWillDo) => said,
            Some((_, why)) => why,
            None => "",
        };
        if !why.contains(says) && !wrong!(AnyFailureWillDo) {
            return Err(format!("{test} fails, but not because of {says:?}"));
        }
        Ok(())
    }
}

const IDLE: &str = "only a checked kernel looks at itself whenever nobody has anything to do";
const NOTHING_STOPS_IT: &str = "every thread sleeps, and the row isn't over";
const POISON: &str = "only a checked kernel looks whether somebody has written to free memory";
const COUNTS: &str = "only a checked kernel can say what it has in use";
const NOBODY_COUNTS: &str = "only a checked build counts";
/// All others that boot such a kernel also pass with the one that ships. This list may get shorter. If a new test needs a line here,
/// think first whether a part of it doesn't, and make that a test of its own.
pub const NEEDS_CHECKS: &[NeedsChecks] = &[
    NeedsChecks {
        test: "carrick-ladder a_late_nudge_waits_for_the_check",
        why: IDLE,
        says: "stuck: the pot after 2 rounds",
    },
    NeedsChecks {
        test: "carrick-ladder nobody_leaves_idle_during_the_check",
        why: IDLE,
        says: "one is too late each time",
    },
    // That one waits for the other in such a kernel too: `sleepers_hear_that_one_wants_to_be_alone` runs there.
    NeedsChecks {
        test: "carrick-ladder one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone",
        why: IDLE,
        says: "stuck: the pot after 2 rounds",
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_asks_each_process",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_counts_every_object",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_counts_no_object_twice",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_looks_at_the_memory",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_measures_each_cpus_own_stack",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder the_idle_check_names_a_lost_wake",
        why: IDLE,
        says: NOTHING_STOPS_IT,
    },
    NeedsChecks {
        test: "carrick-ladder a_process_has_to_be_reopened",
        why: "only a checked kernel looks whether whoever becomes another program has reopened its process",
        says: "halt 0 (done=[1, 1]",
    },
    NeedsChecks {
        test: "carrick-ladder an_old_space_has_to_be_released",
        why: "only a checked kernel looks whether somebody has released the old space",
        says: "LEAVE: a space goes, and a program still has it",
    },
    NeedsChecks {
        test: "carrick-ladder control_piece_written_after_it_was_freed",
        why: POISON,
        says: "halt 0 (done=[0]",
    },
    NeedsChecks {
        test: "carrick-ladder control_written_after_it_was_freed",
        why: POISON,
        says: "halt 0 (done=[0]",
    },
    NeedsChecks {
        test: "carrick-ladder kernel_memory_comes_back",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder another_container_ends_and_leaves_nothing",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder nothing_is_left_after_two_thousand_children",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder nothing_is_left_after_two_thousand_clones",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_are_killed",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_clone3",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_execve",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_execve_other",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_exit",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_exit_group",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_return",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_robust",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder threads_leave_nothing::two_thousand_rseq",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder nothing_is_left_of_a_crowd_beside_an_exec",
        why: COUNTS,
        says: NOBODY_COUNTS,
    },
    NeedsChecks {
        test: "carrick-ladder storm",
        why: "only a checked kernel notes that a CPU waits for another one, and `storm` counts who has met whom. \
            `a_storm_on_one_cpu_and_on_many` has the same programs, and doesn't count",
        says: "nobody has met in 3 rounds, so this kernel notes nothing",
    },
];

/// The programs of tests that ask for the kernel which the switch is about, below the root of the repository, with their packages.
/// The others don't boot any, or say themselves which one they want.
///
/// # Errors
/// If a file can't be read.
pub fn programs(root: &Path) -> io::Result<Vec<(String, Program)>> {
    // In pieces, or this file would do so too.
    let asks = |text: &str| text.contains(concat!("build_", "kernel("));
    let mut all = Vec::new();
    for package in entries(&root.join("crates"))? {
        let name = package.file_name().and_then(|name| name.to_str());
        let name = name.ok_or(io::ErrorKind::InvalidFilename)?;
        if asks(&text_below(&package.join("src"))?) {
            all.push((name.to_owned(), Program::Library))
        }
        for (file, text) in files_of_tests(&package)? {
            if asks(&text) {
                all.push((name.to_owned(), Program::Tests(file)))
            }
        }
    }
    Ok(all)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::{Build, tests_in};
    use std::path::PathBuf;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// Or `ships` would leave out nothing, or the wrong one, and say so only on a machine with a hypervisor.
    /// No mistake: it looks at the list itself, and only somebody who writes a wrong line there can make one
    #[test]
    fn whoever_is_left_out_is_there() {
        let (tests, programs) = (
            tests_in(&root()).expect("ours"),
            programs(&root()).expect("ours"),
        );
        for (at, NeedsChecks { test, why, says }) in NEEDS_CHECKS.iter().enumerate() {
            let twice = NEEDS_CHECKS.iter().skip(at + 1).any(|it| it.test == *test);
            assert!(!twice, "{test} is there twice");
            assert!(!why.is_empty() && !says.is_empty(), "{test} has no reason");
            let its: Vec<_> = tests.iter().filter(|it| it.name == *test).collect();
            let [it] = its[..] else {
                panic!("{} tests are {test}", its.len())
            };
            for on in [Build::KVM, Build::MAC] {
                assert!(it.runs(on), "{test} doesn't run on {on:?}")
            }
            let (package, _) = test.split_once(' ').expect("`package test::path`");
            assert!(
                programs.contains(&(package.to_owned(), it.of.clone())),
                "{test} says itself which kernel it wants"
            )
        }
    }

    #[test]
    fn whoever_asks_for_a_kernel_is_found() {
        let programs = programs(&root()).expect("ours");
        let has = |package: &str, of| programs.contains(&(package.to_owned(), of));
        let tests = |name: &str| Program::Tests(name.to_owned());
        assert!(has("carrick-ladder", tests("children")), "by itself");
        assert!(
            has("carrick-ladder", tests("kernel")),
            "it has the kernel from the module `machine`"
        );
        assert!(has("carrick", Program::Library), "in one of its files");
        assert!(
            !has("carrick-ladder", tests("stacks")),
            "it says itself which kernel it wants"
        );
        assert!(!has("carrick-ladder", Program::Library), "it only looks");
    }

    /// Or it runs only when somebody thinks of it, and that is how #5110 began.
    /// No mistake: it looks at GitHub's two files, and nothing of ours runs in them
    #[test]
    fn each_change_and_each_night_run_it() {
        let workflows = [
            include_str!("../../../.github/workflows/checks.yml"),
            include_str!("../../../.github/workflows/night.yml"),
        ];
        for (workflow, name) in workflows.into_iter().zip(["checks", "night"]) {
            let Some((_, job)) = workflow.split_once("\n  ships:\n") else {
                panic!("{name}.yml has no job `ships`")
            };
            let job = job.split("\n\n").next().expect("its lines");
            check_ships_job(job)
                .unwrap_or_else(|why| panic!("the job `ships` in {name}.yml is wrong: {why}"));
        }
    }

    /// No mistake: checks `Part::parse` and `ships::plan` directly on valid and invalid inputs,
    /// ensuring the two halves partition both `programs` and `NEEDS_CHECKS` with no drops or
    /// duplicates (#5540 P1).
    #[test]
    fn part_parse_and_partition_cover_everything() {
        let p1 = Part::parse("1/2").expect("1/2");
        let p2 = Part::parse("2/2").expect("2/2");
        for bad in ["", "1", "0/2", "3/2", "1/0", "a/2", "1/b"] {
            assert!(Part::parse(bad).is_err(), "`{bad}` must be refused");
        }
        let root = root();
        let whole = plan(&root, None).expect("whole plan");
        let first = plan(&root, Some(p1)).expect("part 1/2 plan");
        let second = plan(&root, Some(p2)).expect("part 2/2 plan");

        assert_eq!(
            first.programs.len() + second.programs.len(),
            whole.programs.len(),
            "programs split loses or duplicates items"
        );
        for item in &whole.programs {
            let in1 = first.programs.contains(item);
            let in2 = second.programs.contains(item);
            assert!(
                in1 ^ in2,
                "program {item:?} must be in exactly one half (in1={in1}, in2={in2})"
            );
        }

        assert_eq!(
            first.needs_checks.len() + second.needs_checks.len(),
            whole.needs_checks.len(),
            "NEEDS_CHECKS split loses or duplicates items"
        );
        assert!(
            !first.needs_checks.is_empty() && !second.needs_checks.is_empty(),
            "both halves must carry NEEDS_CHECKS entries"
        );
        for item in &whole.needs_checks {
            let in1 = first.needs_checks.iter().any(|it| it.test == item.test);
            let in2 = second.needs_checks.iter().any(|it| it.test == item.test);
            assert!(
                in1 ^ in2,
                "NEEDS_CHECKS {} must be in exactly one half (in1={in1}, in2={in2})",
                item.test
            );
        }
    }

    /// No mistake: tests `check_ships_job` directly on valid and broken workflow snippets,
    /// including missing part, bad condition, matrix `exclude:`, and `continue-on-error:` (#5540 P1).
    #[test]
    fn check_ships_job_catches_missing_part_or_bad_condition() {
        let good = "\n    strategy:\n      matrix:\n        part: ['1/2', '2/2']\n    steps:\n      - run: cargo run --locked -p carrick-ladder --bin ships -- ${{ matrix.part }}\n      - if: matrix.part == '2/2'\n        run: echo ok\n";
        assert!(check_ships_job(good).is_ok());
        let missing = good.replace("['1/2', '2/2']", "['1/2']");
        assert!(check_ships_job(&missing).is_err());
        let bad_cond = good.replace("matrix.part == '2/2'", "matrix.part == '3/2'");
        assert!(check_ships_job(&bad_cond).is_err());
        let excluded = good.replace(
            "part: ['1/2', '2/2']",
            "part: ['1/2', '2/2']\n        exclude:\n          - part: '2/2'",
        );
        assert!(
            check_ships_job(&excluded).is_err(),
            "matrix exclude must be refused"
        );
        let job_coe = format!("\n    continue-on-error: true{good}");
        assert!(
            check_ships_job(&job_coe).is_err(),
            "job-level continue-on-error must be refused"
        );
        let step_coe = good.replace(
            "run: echo ok",
            "continue-on-error: true\n        run: echo ok",
        );
        assert!(
            check_ships_job(&step_coe).is_err(),
            "step-level continue-on-error must be refused"
        );
    }

    #[test]
    fn an_old_reason_is_an_error() {
        let needs = NeedsChecks {
            test: "p a_test",
            why: "only a checked kernel counts",
            says: "nobody counts",
        };
        let begins = "\nrunning 1 test\ntest a_test ...\n";
        let said =
            |words: &str| format!("{begins}thread 'a_test' panicked at a.rs:1:1:\n{words}\n");
        for its_reason in [
            said("nobody counts"),
            said("it runs: a kernel panicked at b.rs:2:2:\nnobody counts"),
        ] {
            assert_eq!(needs.still_does(false, &its_reason), Ok(()))
        }
        let on_the_way =
            said("a kernel crashed").replace("thread", "round 2: nobody counts\nthread");
        for (passed, said, why) in [
            (true, said("nobody counts"), "it passes, whatever it says"),
            (false, said("it hangs"), "it fails for another reason"),
            (
                false,
                on_the_way,
                "it said so on its way, and then it failed",
            ),
            (true, "\nrunning 0 tests\n".to_owned(), "it has gone"),
            (false, "error: no test target".to_owned(), "it has gone too"),
        ] {
            assert!(
                needs.still_does(passed, &said).is_err(),
                "nobody says: {why}"
            )
        }
    }
}
