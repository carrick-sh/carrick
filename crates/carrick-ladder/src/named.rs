//! Which case has to notice a planted mistake. A test that goes through many cases stops at the first one that differs. So each new case
//! could notice a mistake before the one that its list names, and the words were wrong. Now the runner says which case that is, and the
//! test runs this one alone. Without a mistake it runs them all.
//!
//! **A test that has no time for all of a case** tries some of its places, and chance says which. There a mistake can go wrong in several
//! ways, and the first one ends the test. So its list names the place too, and with the mistake the test goes there and nowhere else:
//! [`Spot`].
use crate::{
    early::{Image, SLICES},
    facts::{self, Stumbles},
    programs::{Case, Form, MANUALS, TargetArch, slice_2, unfinished},
};
use carrick_linux_abi::{aarch64, x86_64};
use carrick_wire::{Planted, Witness, wrong};
use std::{env, fmt};

/// So the runner tells it to the test.
pub const CASE: &str = "CARRICK_CASE";
/// What stands behind the name of a case that differs.
const DIFFERS: &str = ": not as on Linux";
/// A test that tries some places of each case says this of all of them together. No single place shows it.
pub const OF_ALL: &str = "runs of all programs never got to their place";

/// A test that goes through cases, as our lists name it, and which cases it has on a CPU.
struct ByCase {
    test: &'static str,
    cases: fn(TargetArch) -> Vec<&'static Case>,
    names: Names,
}
/// What a list names that wants words of this test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    /// The case that differs, unless the kernel says these words itself.
    ACase,
    /// Always a [`Spot`], because chance says where this test stumbles first, and so what it says.
    APlace,
}
const BY_CASE: [ByCase; 4] = [
    ByCase {
        test: "carrick-ladder programs_from_the_manuals",
        cases: from_the_manuals,
        names: Names::ACase,
    },
    ByCase {
        test: "carrick-ladder programs_that_only_need_children",
        cases: only_need_children,
        names: Names::ACase,
    },
    ByCase {
        test: "carrick-ladder memory_may_run_out_anywhere",
        cases: stumble,
        names: Names::APlace,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already",
        cases: run_already,
        names: Names::ACase,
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
/// They are of a slice that isn't done, and carrick runs them all the same. All are in images of our own.
pub fn run_already(arch: TargetArch) -> Vec<&'static Case> {
    run_in(arch, |image| !matches!(image, Image::Official(_)))
}
/// Those in these images: [`Early::run`](crate::early::Early::run).
pub fn run_in(arch: TargetArch, which: impl Fn(Image) -> bool) -> Vec<&'static Case> {
    let slices = SLICES.iter().filter(|early| which(early.image));
    slices.flat_map(|early| early.run(arch)).collect()
}
/// They stumble in a pull request: `tests/stumble.rs`.
pub fn stumble(arch: TargetArch) -> Vec<&'static Case> {
    let not_here = facts::names(|its| match its.stumbles {
        Stumbles::Nowhere(_) | Stumbles::AtNight(_) => true,
        Stumbles::AsTimeAllows | Stumbles::Everywhere(_) => false,
    });
    let not_here: Vec<_> = unfinished(arch, Form::First).chain(not_here).collect();
    let its = |case: &&Case| !not_here.contains(&case.name);
    // Those of the small image come along, though their slice isn't done.
    let later = run_in(arch, |image| image == Image::Small);
    slice_2(arch).chain(later).filter(its).collect()
}

/// Where a mistake shows, as a list and the test's own words have it: `again at Clone`, or `again from Clone on` if it happens there and
/// at every place after that. Any thread of the program will do, and any step of the call. The test tries them one after another, always
/// in the same order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    pub case: String,
    /// What a thread is about there: a call, or [`Doing`](carrick_wire::Doing) has another word for it.
    pub doing: String,
    pub goes_on: bool,
}
impl Spot {
    pub fn of(words: &str) -> Option<Spot> {
        let (case, there) = words.split_once(' ')?;
        let once = there.strip_prefix("at ");
        let goes_on = || there.strip_prefix("from ")?.strip_suffix(" on");
        let doing = once.or_else(goes_on)?;
        let is_one_word = !doing.is_empty() && !doing.contains(' ');
        is_one_word.then(|| Spot {
            case: case.into(),
            doing: doing.into(),
            goes_on: once.is_none(),
        })
    }
}
impl fmt::Display for Spot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Spot { case, doing, .. } = self;
        match self.goes_on {
            false => write!(f, "{case} at {doing}"),
            true => write!(f, "{case} from {doing} on"),
        }
    }
}
/// Can a thread be about this, on that CPU? Whether the program ever is, only its run says.
fn is_done(arch: TargetArch, doing: &str) -> bool {
    /// Bare: more calls than either CPU has.
    const NUMBERS: u64 = 1_000;
    let call = match arch {
        TargetArch::X86_64 => x86_64::call,
        TargetArch::Aarch64 => aarch64::call,
    };
    let is_it = |number| format!("{:?}", call(number, [(); 6]).0) == doing;
    ["Begins", "Fault"].contains(&doing) || (0..NUMBERS).any(is_it) || wrong!(EveryCallIsThere)
}

/// The case that has to notice this, or its [`Spot`]. `None` if the whole test does, or if the kernel itself says these words.
pub fn case_of(witness: &Witness) -> Option<&'static str> {
    let by = BY_CASE.iter().find(|by| by.test == witness.test)?;
    let case = match by.names {
        Names::ACase => witness.says.split_once(DIFFERS)?.0,
        Names::APlace => {
            let (words, _) = witness.says.split_once(": ")?;
            Spot::of(words).map(|_| words)?
        }
    };
    (!wrong!(AnyCaseMayNotice)).then_some(case)
}
/// What this run of a test goes through: all of its cases, or the one that the runner wants.
///
/// # Panics
/// If it has no such case, or if this run plants nothing. Either way a test would pass that has gone through less than it says.
pub fn asked(all: Vec<&'static Case>) -> Vec<&'static Case> {
    chosen(all, case().as_deref(), plants_one()).unwrap_or_else(|why| panic!("{why}"))
}
/// The only place where this run of a test may stumble. `None` if chance says where.
///
/// # Panics
/// If that is no [`Spot`], or if this run plants nothing.
pub fn asked_spot() -> Option<Spot> {
    spot(case().as_deref(), plants_one()).unwrap_or_else(|why| panic!("{why}"))
}
/// What the runner has put into the environment, or somebody by hand.
fn case() -> Option<String> {
    env::var_os(CASE).map(|case| case.to_string_lossy().into_owned())
}
fn plants_one() -> bool {
    let mistake = env::var_os("CARRICK_PLANTED").filter(|name| !name.is_empty());
    cfg!(carrick_planted) && mistake.is_some()
}
fn chosen(
    all: Vec<&'static Case>,
    case: Option<&str>,
    plants_one: bool,
) -> Result<Vec<&'static Case>, String> {
    match meant(case, plants_one)? {
        None => Ok(all),
        Some(name) => only(all, name),
    }
}
fn spot(case: Option<&str>, plants_one: bool) -> Result<Option<Spot>, String> {
    let Some(words) = meant(case, plants_one)? else {
        return Ok(None);
    };
    let spot = Spot::of(words);
    let no_spot = || {
        format!("{CASE} is {words:?}, and this test wants a place as well, as in `again at Clone`")
    };
    spot.ok_or_else(no_spot).map(Some)
}
fn meant(case: Option<&str>, plants_one: bool) -> Result<Option<&str>, String> {
    match case {
        // Somebody has tried a mistake by hand, and the name is still there.
        Some(name) if !plants_one && !wrong!(ALeftoverCaseCounts) => Err(format!(
            "{CASE} is {name:?}, and this run plants no mistake. So this test would pass with one of its cases. Take {CASE} out of the \
             environment"
        )),
        case => Ok(case),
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
/// The entries whose case doesn't run where the mistake is planted, so they could never be noticed there. And those that name no place
/// where chance would choose one, so they would be noticed with other words now and then (#5101).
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
            let Some(by) = BY_CASE.iter().find(|by| by.test == witness.test) else {
                continue;
            };
            let (mistake, test) = (mistake.name, by.test);
            let Some(words) = case_of(witness) else {
                let says = witness.says;
                if by.names == Names::APlace && says != OF_ALL && !wrong!(ChanceMayFindThePlace) {
                    wrong.push(format!(
                        "{mistake}: chance says where `{test}` stumbles, and so what it says. Begin {says:?} with a place, as in `again at \
                         Clone: `"
                    ))
                }
                continue;
            };
            let spot = Spot::of(words).filter(|_| by.names == Names::APlace);
            let name = spot.as_ref().map_or(words, |spot| &spot.case);
            for (arch, cpu) in cpus {
                if only((by.cases)(*arch), name).is_err() {
                    wrong.push(format!(
                        "{mistake}: `{test}` has no case `{name}` on {cpu}, so nobody would notice it there"
                    ))
                }
                if let Some(spot) = &spot
                    && !is_done(*arch, &spot.doing)
                {
                    let doing = &spot.doing;
                    wrong.push(format!(
                        "{mistake}: nobody does `{doing}` on {cpu}, so `{test}` would find no such place there"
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
    const STUMBLES: &str = "carrick-ladder memory_may_run_out_anywhere";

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
        // Here the case alone isn't enough.
        let differs = "again at Clone: not as on Linux";
        let clone = Some("again at Clone");
        assert_eq!(named(STUMBLES, differs), clone, "any case may notice it");
        assert_eq!(named(STUMBLES, "again: not as on Linux"), None);
        assert_eq!(named(STUMBLES, OF_ALL), None)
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
        );
        // One that wants a place is no better off.
        assert_eq!(spot(None, false), Ok(None));
        assert_eq!(
            spot(Some("again at Clone"), true),
            Ok(Spot::of("again at Clone"))
        );
        let why =
            spot(Some("again at Clone"), false).expect_err("an ordinary run leaves places out");
        assert!(why.contains("this run plants no mistake"), "{why}");
        let why = spot(Some("again"), true).expect_err("nobody knows where");
        assert!(why.contains("wants a place"), "{why}")
    }

    #[test]
    fn a_case_that_doesnt_run_there_is_an_error() {
        const fn planted(tests: &'static [Witness], only_on: Option<&'static str>) -> Planted {
            Planted {
                name: "a::Mistake",
                tests,
                only_on,
                only_waits: None,
                soft_misses: None,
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

    #[test]
    fn a_place_is_written_as_it_is_read() {
        let clone = |goes_on| Spot {
            case: "forks-read".into(),
            doing: "Clone".into(),
            goes_on,
        };
        for (words, spot) in [
            ("forks-read at Clone", clone(false)),
            ("forks-read from Clone on", clone(true)),
        ] {
            assert_eq!(Spot::of(words), Some(spot.clone()));
            assert_eq!(spot.to_string(), words)
        }
        for words in [
            "",
            "again",
            "again at",
            "again at ",
            "again Clone",
            "again from Clone",
            "again from  on",
            "again at one place of 512",
        ] {
            assert_eq!(Spot::of(words), None, "{words:?}")
        }
    }

    /// Else it would be luck again which words come first: #5101.
    #[test]
    fn a_list_names_the_place_that_chance_may_miss() {
        const fn planted(tests: &'static [Witness], only_on: Option<&'static str>) -> Planted {
            Planted {
                name: "a::Mistake",
                tests,
                only_on,
                only_waits: None,
                soft_misses: None,
                list: "",
            }
        }
        const LUCK: &[Witness] = &[by(STUMBLES, "nobody has said that this may come of it")];
        const HERE: &[Witness] = &[
            by(STUMBLES, "again at Clone: nobody has said"),
            by(STUMBLES, "again from Fault on: nobody has said"),
            by(STUMBLES, OF_ALL),
            by(
                "carrick-ladder thousand",
                "nobody has said that this may come of it",
            ),
        ];
        const GONE: &[Witness] = &[
            by(STUMBLES, "nobody at Clone: x"),
            by(STUMBLES, "again at Nothing: x"),
        ];
        let said = |tests| never_run(&[planted(tests, None)]);
        let error = "a::Mistake: chance says where `carrick-ladder memory_may_run_out_anywhere` stumbles, and so what it says. Begin \
                     \"nobody has said that this may come of it\" with a place, as in `again at Clone: `";
        assert_eq!(said(LUCK), [error], "chance finds the place");
        assert_eq!(said(HERE), [""; 0]);
        // An arm64 CPU has no `fork`.
        const FORK: &[Witness] = &[by(STUMBLES, "again at Fork: x")];
        assert_eq!(never_run(&[planted(FORK, Some("x86_64"))]), [""; 0]);
        let error = "a::Mistake: nobody does `Fork` on arm64, so `carrick-ladder memory_may_run_out_anywhere` would find no such place there";
        assert_eq!(said(FORK), [error], "a call that this CPU hasn't got");
        assert_eq!(said(GONE).len(), 4, "{:?}", said(GONE))
    }
}
