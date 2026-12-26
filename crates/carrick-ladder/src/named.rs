//! Which case has to notice a planted mistake. A test that goes through many cases stops at the first one that differs. So each new case
//! could notice a mistake before the one that its list names, and the words were wrong. Now the runner says which case that is, and the
//! test runs this one alone. Without a mistake it runs them all.
use crate::{
    early::{Image, RUN_ALREADY, SLICES, TRIED},
    programs::{Case, Form, MANUALS, TargetArch, slice_2, unfinished},
};
use carrick_wire::{Planted, Witness, wrong};
use std::{env, ffi::OsStr};

/// So the runner tells it to the test.
pub const CASE: &str = "CARRICK_CASE";
/// What stands behind the name of a case that differs.
const DIFFERS: &str = ": not as on Linux";

/// A test that goes through cases, as our lists name it, and which cases it has on a CPU.
struct ByCase {
    test: &'static str,
    cases: fn(TargetArch) -> Vec<&'static Case>,
}
const BY_CASE: [ByCase; 3] = [
    ByCase {
        test: "carrick-ladder programs_from_the_manuals",
        cases: from_the_manuals,
    },
    ByCase {
        test: "carrick-ladder programs_that_only_need_children",
        cases: only_need_children,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already",
        cases: run_already,
    },
];
/// Each case of a program from the manual pages that has to pass.
pub fn from_the_manuals(arch: TargetArch) -> Vec<&'static Case> {
    let unfinished: Vec<_> = unfinished(arch, Form::First).collect();
    let ours = |case: &&Case| {
        MANUALS.iter().any(|spec| spec.name == case.program) && !unfinished.contains(&case.name)
    };
    slice_2(arch).filter(ours).collect()
}
/// They need nothing that isn't there as soon as a program can have children.
pub fn only_need_children(arch: TargetArch) -> Vec<&'static Case> {
    const NAMES: [&str; 13] = [
        "forks",
        "forks-written",
        "forks-written-beside",
        "forks-read",
        "kills-fault",
        "subshell",
        "inherits",
        "mappings-child",
        "moves",
        "remaps",
        "remaps-limits",
        "remaps-shared",
        "forks_like_glibc-shared",
    ];
    let case = |name| slice_2(arch).find(|case| case.name == name);
    let its = NAMES.map(|name| case(name).expect("it is on the list"));
    its.to_vec()
}
/// In images of our own.
pub fn run_already(arch: TargetArch) -> Vec<&'static Case> {
    tried(arch, |image| !matches!(image, Image::Official(_)))
}
/// The cases that carrick runs although their slice isn't done, in these images. Of a slice in [`TRIED`] that is all of them, but for those
/// that wait longer, and of the others whatever is in [`RUN_ALREADY`].
pub fn tried(arch: TargetArch, which: impl Fn(Image) -> bool) -> Vec<&'static Case> {
    let mut all = Vec::new();
    for early in SLICES.iter().filter(|early| which(early.image)) {
        let waits = |name| early.later.iter().any(|later| later.case == name);
        let is_tried = |name| TRIED.contains(&early.slice) && !waits(name);
        let its = early.cases(arch);
        all.extend(its.filter(|case| RUN_ALREADY.contains(&case.name) || is_tried(case.name)))
    }
    all
}

/// The case that has to notice this. `None` if the whole test does, or if the kernel itself says these words.
pub fn case_of(witness: &Witness) -> Option<&'static str> {
    let is_ours = BY_CASE.iter().any(|by| by.test == witness.test);
    let (case, _) = witness.says.split_once(DIFFERS)?;
    (is_ours && !wrong!(AnyCaseMayNotice)).then_some(case)
}
/// What this run of a test goes through: all of its cases, or the one that the runner wants.
///
/// # Panics
/// If it has no such case, or if this run plants nothing. Either way a test would pass that has gone through less than it says.
pub fn asked(all: Vec<&'static Case>) -> Vec<&'static Case> {
    let case = env::var_os(CASE);
    let case = case.as_deref().map(OsStr::to_string_lossy);
    let mistake = env::var_os("CARRICK_PLANTED").filter(|name| !name.is_empty());
    let plants_one = cfg!(carrick_planted) && mistake.is_some();
    chosen(all, case.as_deref(), plants_one).unwrap_or_else(|why| panic!("{why}"))
}
fn chosen(
    all: Vec<&'static Case>,
    case: Option<&str>,
    plants_one: bool,
) -> Result<Vec<&'static Case>, String> {
    match case {
        None => Ok(all),
        // Somebody has tried a mistake by hand, and the name is still there.
        Some(name) if !plants_one && !wrong!(ALeftoverCaseCounts) => Err(format!(
            "{CASE} is {name:?}, and this run plants no mistake. So this test would pass with one of its cases. Take {CASE} out of the \
             environment"
        )),
        Some(name) => only(all, name),
    }
}
fn only(all: Vec<&'static Case>, name: &str) -> Result<Vec<&'static Case>, String> {
    let its: Vec<_> = all.into_iter().filter(|case| case.name == name).collect();
    if its.is_empty() && !wrong!(NobodyHasThisCase) {
        return Err(format!(
            "{CASE} is {name:?}, and this test has no such case"
        ));
    }
    Ok(its)
}
/// The entries whose case doesn't run where the mistake is planted. They could never be noticed there.
pub fn never_run(all: &[Planted]) -> Vec<String> {
    const X86_64: (TargetArch, &str) = (TargetArch::X86_64, "x86-64");
    const ARM64: (TargetArch, &str) = (TargetArch::Aarch64, "arm64");
    let mut wrong = Vec::new();
    for mistake in all {
        let cpus = match mistake.only_on {
            Some("x86_64") => &[X86_64][..],
            Some("aarch64" | "aarch64-linux") => &[ARM64],
            Some(_) | None => &[X86_64, ARM64],
        };
        for witness in mistake.tests {
            let by = BY_CASE.iter().find(|by| by.test == witness.test);
            let Some((by, name)) = by.zip(case_of(witness)) else {
                continue;
            };
            for (arch, cpu) in cpus {
                if only((by.cases)(*arch), name).is_err() {
                    let (mistake, test) = (mistake.name, by.test);
                    wrong.push(format!(
                        "{mistake}: `{test}` has no case `{name}` on {cpu}, so nobody would notice it there"
                    ))
                }
            }
        }
    }
    wrong
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn by(test: &'static str, says: &'static str) -> Witness {
        Witness { test, says }
    }
    const MANUAL: &str = "carrick-ladder programs_from_the_manuals";

    #[test]
    fn a_list_names_the_case() {
        let named = |test, says| case_of(&by(test, says));
        let heirs = "heirs: not as on Linux";
        assert_eq!(
            named(MANUAL, heirs),
            Some("heirs"),
            "any case may notice it"
        );
        // The kernel says so, in whichever case.
        assert_eq!(named(MANUAL, "two children have one turn"), None);
        let already = "carrick-ladder cases_that_run_already";
        let stack = "other_stack: not as on Linux";
        assert_eq!(named(already, stack), Some("other_stack"));
        // This one doesn't go through cases by itself.
        assert_eq!(named("carrick-ladder thousand", heirs), None);
    }

    #[test]
    fn a_case_that_nobody_has_is_no_pass() {
        let all = || from_the_manuals(TargetArch::X86_64);
        let names = |cases: Vec<&Case>| cases.iter().map(|case| case.name).collect::<Vec<_>>();
        assert_eq!(only(all(), "heirs").map(names), Ok(vec!["heirs"]));
        let why = only(all(), "nobody").expect_err("it would run nothing and pass");
        assert_eq!(
            why,
            "CARRICK_CASE is \"nobody\", and this test has no such case"
        );
        assert!(all().len() > 1)
    }

    /// Whatever stands in the environment, an ordinary run has all cases or fails.
    #[test]
    fn only_a_run_with_a_mistake_has_one_case() {
        let all = || only_need_children(TargetArch::X86_64);
        let run = |case, plants_one| chosen(all(), case, plants_one).map(|its| its.len());
        assert_eq!(run(None, false), Ok(all().len()));
        assert_eq!(run(None, true), Ok(all().len()));
        assert_eq!(run(Some("forks"), true), Ok(1));
        for name in ["forks", "nobody", ""] {
            let why = run(Some(name), false).expect_err("an ordinary run leaves cases out");
            assert!(why.contains("this run plants no mistake"), "{why}")
        }
        assert!(
            run(Some(""), true).is_err(),
            "it would run nothing and pass"
        )
    }

    #[test]
    fn a_case_that_doesnt_run_there_is_an_error() {
        const fn planted(tests: &'static [Witness], only_on: Option<&'static str>) -> Planted {
            Planted {
                name: "a::Mistake",
                tests,
                only_on,
                only_waits: None,
                list: "",
            }
        }
        const GONE: &[Witness] = &[by(MANUAL, "nobody: not as on Linux")];
        const HERE: &[Witness] = &[by(MANUAL, "heirs: not as on Linux")];
        let said = never_run(&[planted(HERE, None), planted(GONE, Some("x86_64"))]);
        let error = "a::Mistake: `carrick-ladder programs_from_the_manuals` has no case `nobody` on x86-64, so nobody would notice it \
                     there";
        assert_eq!(said, [error]);
        assert_eq!(never_run(&[planted(GONE, None)]).len(), 2, "on both CPUs");
    }
}
