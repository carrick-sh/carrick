//! Which case has to notice a planted mistake. A test that goes through many cases stops at the first one that differs. So each new case
//! could notice a mistake before the one that its list names, and the words were wrong. Now the runner says which case that is, and the
//! test runs this one alone. Without a mistake it runs them all.
//!
//! **A test that has no time for all of a case** tries some of it, by chance, and all of a case that is alone. A pull request that brings
//! a program, or changes its facts, runs each of its cases alone too: [`alone_too`]. Else chance would say whether that one is red, or
//! somebody else's a week later.
use crate::{
    early::SLICES,
    facts::{self, Stumbles},
    plant::{How, Ran},
    programs::{Case, Form, MANUALS, TargetArch, slice_2, unfinished},
    refused::{MILLIONS, is_unheard},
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
    tries: Tries,
}
/// What a test does with each of its cases when it has them all.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tries {
    All,
    /// Another part each time. Of a case that is alone it tries all.
    Some,
}
const BY_CASE: [ByCase; 5] = [
    ByCase {
        test: "carrick-ladder programs_from_the_manuals",
        cases: from_the_manuals,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder programs_that_only_need_children",
        cases: only_need_children,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder memory_may_run_out_anywhere",
        cases: stumble,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder every_wait_may_take_a_while",
        cases: stumble,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder early::a_case_ends_as_its_facts_say",
        cases: only_on_linux,
        tries: Tries::Some,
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
/// They stumble in a pull request: `tests/stumble.rs`.
pub fn stumble(arch: TargetArch) -> Vec<&'static Case> {
    let not_here = facts::names(|its| match its.stumbles {
        Stumbles::Nowhere(_) | Stumbles::AtNight(_) => true,
        Stumbles::AsTimeAllows | Stumbles::Everywhere(_) => false,
    });
    let not_here: Vec<_> = unfinished(arch, Form::First).chain(not_here).collect();
    let its = |case: &&Case| !not_here.contains(&case.name);
    slice_2(arch).filter(its).collect()
}

/// Carrick can't run them yet, so real Linux takes their memory and their children away: `src/loses.rs`. For that somebody has to hear
/// each of their calls.
pub fn only_on_linux(arch: TargetArch) -> Vec<&'static Case> {
    let early = SLICES.iter().flat_map(|early| early.cases(arch));
    let is_heard = |case: &&Case| !is_unheard(case.name) && !MILLIONS.contains(&case.name);
    early.filter(is_heard).collect()
}

/// The cases of these programs that lose nothing in a pull request, neither on carrick nor on real Linux.
pub fn waits(programs: &[&str], arch: TargetArch) -> Vec<&'static str> {
    let stumble = stumble(arch).into_iter().chain(only_on_linux(arch));
    let stumble: Vec<_> = stumble.map(|case| case.name).collect();
    let its = facts::cases().filter(|its| programs.contains(&its.case.program));
    let its = its.map(|its| its.case.name);
    its.filter(|name| !stumble.contains(name) && !wrong!(NobodySaysWhoWaits))
        .collect()
}
/// The cases of these programs that have to pass on carrick, each with the test that can run it alone, if one can.
pub fn have_to_pass(
    programs: &[&str],
    arch: TargetArch,
) -> Vec<(&'static str, Option<&'static str>)> {
    let not_yet: Vec<_> = unfinished(arch, Form::First).collect();
    let cases = slice_2(arch).filter(|case| programs.contains(&case.program));
    let cases = cases.filter(|case| !not_yet.contains(&case.name));
    let runs_it = |by: &&ByCase, case: &Case| {
        by.tries == Tries::All && (by.cases)(arch).iter().any(|its| its.name == case.name)
    };
    let all = cases.map(|case| {
        let by = BY_CASE.iter().find(|by| runs_it(by, case));
        (case.name, by.map(|by| by.test))
    });
    all.collect()
}

/// A change of so many cases is more than somebody's new programs, and their runs alone would take too long. Then chance decides, as it
/// does for a batch. Each of these runs takes 5 to 30 seconds.
///
/// Bare: a count of cases.
const TOO_MANY: usize = 30;
/// The cases of these new programs that this test tries alone too, because it tries only some of each otherwise.
pub fn alone_too(test: &str, new: &[&str], arch: TargetArch) -> Vec<&'static Case> {
    let by = BY_CASE.iter().find(|by| by.test == test);
    let by = by.filter(|by| by.tries == Tries::Some && !wrong!(ChanceDecidesAboutNewOnes));
    let mut cases = by.map_or(Vec::new(), |by| (by.cases)(arch));
    cases.retain(|case| new.contains(&case.program));
    if cases.len() > TOO_MANY {
        println!(
            "{} new cases are too many to try each of them alone, so chance says where they stumble",
            cases.len()
        );
        cases.clear()
    }
    cases
}
/// Has a test that tries only some of each case the time for all of them? It has if this is the only one that runs.
pub fn has_time_for_all(only: Option<&str>) -> bool {
    only.is_some() && !wrong!(ChanceDecidesAboutOneAlone)
}
/// Runs a test with nothing planted: all of its cases, and then each of these alone. The first run that doesn't pass is the last one.
pub fn healthy(alone: &[&Case], run: impl Fn(Option<&str>) -> Ran) -> Ran {
    let mut all = run(None);
    for case in alone {
        if all.how != How::Passed {
            break;
        }
        let ran = run(Some(case.name));
        println!(
            "          {} alone  ({:.2}s)",
            case.name,
            ran.took.as_secs_f64()
        );
        all = Ran {
            how: if wrong!(NobodyHearsOfARunAlone) {
                all.how
            } else {
                ran.how
            },
            said: format!("{} alone:\n{}", case.name, ran.said),
            took: all.took + ran.took,
        }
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
    use std::{cell::RefCell, time::Duration};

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
        // This one doesn't go through cases by itself.
        assert_eq!(named("carrick-ladder thousand", heirs), None);
    }

    #[test]
    fn a_new_program_runs_alone_too() {
        let names = |test, new: &[&str]| -> Vec<_> {
            let cases = alone_too(test, new, TargetArch::X86_64);
            cases.iter().map(|case| case.name).collect()
        };
        const STUMBLES: &str = "carrick-ladder memory_may_run_out_anywhere";
        // Carrick can't run `stop_threads` yet, so it stumbles nowhere.
        let new = ["forks_like_glibc", "stop_threads", "no_program"];
        let both = ["forks_like_glibc", "forks_like_glibc-shared"];
        assert_eq!(
            names(STUMBLES, &new),
            both,
            "chance decides about a new one"
        );
        // This one does all of it at once, and another test has no cases.
        assert_eq!(names(MANUAL, &new), [""; 0]);
        assert_eq!(names("carrick-ladder thousand", &new), [""; 0]);
        let every: Vec<_> = facts::programs().map(|program| program.spec.name).collect();
        assert_eq!(names(STUMBLES, &every), [""; 0], "that would take an hour");
    }

    #[test]
    fn a_case_that_nobody_can_hear_waits() {
        let arch = TargetArch::X86_64;
        // Slice 4 brings `stop_threads`, and real Linux can say how it ends. Nobody hears `fork_signals often`.
        let new = ["forks_like_glibc", "stop_threads", "fork_signals", "nobody"];
        assert_eq!(
            waits(&new, arch),
            ["fork_signals-often"],
            "nobody hears of it"
        );
        let on_linux = alone_too(
            "carrick-ladder early::a_case_ends_as_its_facts_say",
            &new,
            arch,
        );
        let on_linux: Vec<_> = on_linux.iter().map(|case| case.name).collect();
        let early = [
            "fork_signals",
            "fork_signals-queued",
            "stop_threads",
            "stop_threads-waits",
        ];
        assert_eq!(on_linux, early);
        let pass = ["forks_like_glibc", "forks_like_glibc-shared"];
        let pass = pass.map(|case| (case, Some(MANUAL)));
        assert_eq!(have_to_pass(&["forks_like_glibc"], arch), pass)
    }

    #[test]
    fn the_last_run_alone_can_be_the_bad_one() {
        let alone = |name| slice_2(TargetArch::X86_64).find(|case| case.name == name);
        let alone = ["forks", "heirs"].map(|name| alone(name).expect("a case"));
        let runs = |bad: Option<&str>| {
            let cases = RefCell::new(Vec::new());
            let ran = healthy(&alone, |case| {
                cases.borrow_mut().push(case.map(str::to_owned));
                Ran {
                    how: match case == bad {
                        true => How::Failed,
                        false => How::Passed,
                    },
                    said: "its words".into(),
                    took: Duration::from_secs(1),
                }
            });
            (ran, cases.into_inner().len())
        };
        let (ran, count) = runs(Some("nobody"));
        assert_eq!((ran.how, count), (How::Passed, 3));
        assert_eq!(ran.took.as_secs(), 3);
        let (ran, count) = runs(Some("heirs"));
        assert_eq!((ran.how, count), (How::Failed, 3), "nobody hears of it");
        assert_eq!(ran.said, "heirs alone:\nits words");
        // Nobody can make it good again.
        let (ran, count) = runs(None);
        assert_eq!((ran.how, count), (How::Failed, 1));
        let (ran, count) = runs(Some("forks"));
        assert_eq!((ran.how, count), (How::Failed, 2))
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
