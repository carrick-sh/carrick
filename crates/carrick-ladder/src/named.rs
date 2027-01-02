//! Which case has to notice a planted mistake. A test that goes through many cases stops at the first one that differs. So each new case
//! could notice a mistake before the one that its list names, and the words were wrong. Now the runner says which case that is, and the
//! test runs this one alone. Without a mistake it runs them all.
//!
//! **A test that has no time for all of a case** tries some of its places, and chance says which. There a mistake can go wrong in several
//! ways, and the first one ends the test. So its list names the place too, and with the mistake the test goes there and nowhere else:
//! [`Spot`].
//!
//! Without a mistake, such a test tries all of a case that is alone. A pull request that brings a program, or changes its facts, runs each
//! of its cases alone too: [`new_cases`]. Else chance would say whether that one is red, or somebody else's a week later.
use crate::{
    early::{Image, RUN_ALREADY, SLICES},
    facts::{self, Slice, Stumbles},
    part::Part,
    plant::{How, Ran},
    programs::{Case, Form, MANUALS, TargetArch, slice_2, unfinished},
};
use carrick_linux_abi::{aarch64, x86_64};
use carrick_wire::{Planted, Witness, wrong};
use std::{collections::BTreeMap, env, fmt, time::Instant};

/// So the runner tells it to the test.
pub const CASE: &str = "CARRICK_CASE";
/// Our runner sets this beside it if it wants one case with nothing planted. It knows that the others don't run. If it's `1/4`, the run
/// takes only the first of four parts of the case's places: [`asked_part`].
pub const ALONE: &str = "CARRICK_ALONE";
/// A line that begins like this says what a run hasn't tried. It goes to whoever asked for the run, also if all is well.
pub const LEFT_OUT: &str = "left out: ";
/// What the night alone would notice too late: [`Stumbles::InParts`].
const BY_HAND: &str = "Whoever changes a case with parts runs all of them by hand once, and puts the output into the pull request";
/// What stands behind the name of a case that differs.
const DIFFERS: &str = ": not as on Linux";
/// And behind that of one in which the kernel itself gives up: [`gives_up`](crate::run::gives_up).
const GIVES_UP: &str = ": the kernel gives up: ";
/// A test that tries some places of each case says this of all of them together. No single place shows it.
pub const OF_ALL: &str = "runs of all programs never got to their place";

/// A test that goes through cases, as our lists name it, and which cases it has on a CPU.
struct ByCase {
    test: &'static str,
    cases: fn(TargetArch) -> Vec<&'static Case>,
    names: Names,
    tries: Tries,
}
/// What a test does with each of its cases when it has them all.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tries {
    All,
    /// Another part each time. Of a case that is alone it tries all.
    Some,
}
/// What a list names that wants words of this test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    /// The case that differs, or in which the kernel gives up. Without a name the kernel may say these words in any case.
    ACase,
    /// Always a [`Spot`], because chance says where this test stumbles first, and so what it says.
    APlace,
}
const BY_CASE: [ByCase; 13] = [
    ByCase {
        test: "carrick-ladder programs_from_the_manuals",
        cases: from_the_manuals,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder programs_that_only_need_children",
        cases: only_need_children,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder memory_may_run_out_anywhere",
        cases: |arch| Share::First.of(stumble(arch)),
        names: Names::APlace,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder memory_may_run_out_anywhere_in_slice_4",
        cases: |arch| Share::Slice4.of(stumble(arch)),
        names: Names::APlace,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder memory_may_run_out_anywhere_since_slice_5",
        cases: |arch| Share::Since5.of(stumble(arch)),
        names: Names::APlace,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder every_wait_may_take_a_while",
        cases: |arch| Share::First.of(stumble(arch)),
        // In its first run every wait takes a while, and there each of its mistakes shows.
        names: Names::ACase,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder every_wait_may_take_a_while_in_slice_4",
        cases: |arch| Share::Slice4.of(stumble(arch)),
        names: Names::ACase,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder every_wait_may_take_a_while_since_slice_5",
        cases: |arch| Share::Since5.of(stumble(arch)),
        names: Names::ACase,
        tries: Tries::Some,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already_a_e",
        cases: run_already_a_e,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already_f_m",
        cases: run_already_f_m,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already_n_r",
        cases: run_already_n_r,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already_s",
        cases: run_already_s,
        names: Names::ACase,
        tries: Tries::All,
    },
    ByCase {
        test: "carrick-ladder cases_that_run_already_t_z",
        cases: run_already_t_z,
        names: Names::ACase,
        tries: Tries::All,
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
/// The first part of [`run_already`], by case name (`name < "f"`).
pub fn run_already_a_e(arch: TargetArch) -> Vec<&'static Case> {
    run_already(arch)
        .into_iter()
        .filter(|case| case.name < "f")
        .collect()
}
/// The second part of [`run_already`], by case name (`"f" <= name < "n"`).
pub fn run_already_f_m(arch: TargetArch) -> Vec<&'static Case> {
    run_already(arch)
        .into_iter()
        .filter(|case| case.name >= "f" && case.name < "n")
        .collect()
}
/// The third part of [`run_already`], by case name (`"n" <= name < "s"`).
pub fn run_already_n_r(arch: TargetArch) -> Vec<&'static Case> {
    run_already(arch)
        .into_iter()
        .filter(|case| case.name >= "n" && case.name < "s")
        .collect()
}
/// The fourth part of [`run_already`], by case name (`"s" <= name < "t"`).
pub fn run_already_s(arch: TargetArch) -> Vec<&'static Case> {
    run_already(arch)
        .into_iter()
        .filter(|case| case.name >= "s" && case.name < "t")
        .collect()
}
/// The fifth part of [`run_already`], by case name (`name >= "t"`).
pub fn run_already_t_z(arch: TargetArch) -> Vec<&'static Case> {
    run_already(arch)
        .into_iter()
        .filter(|case| case.name >= "t")
        .collect()
}
/// Those in these images: [`Early::run`](crate::early::Early::run).
pub fn run_in(arch: TargetArch, which: impl Fn(Image) -> bool) -> Vec<&'static Case> {
    let slices = SLICES.iter().filter(|early| which(early.image));
    slices.flat_map(|early| early.run(arch)).collect()
}
/// Those in these images that do what Linux does already. A case that still misses a call runs too, but nobody knows what is right for it at a
/// place where it stumbles.
pub fn already_in(arch: TargetArch, which: impl Fn(Image) -> bool) -> Vec<&'static Case> {
    without_those_that_wait(run_in(arch, which), &RUN_ALREADY)
}
fn without_those_that_wait(mut cases: Vec<&'static Case>, already: &[&str]) -> Vec<&'static Case> {
    cases.retain(|case| already.contains(&case.name) || wrong!(WhoeverWaitsStumblesToo));
    cases
}
/// They stumble in a pull request: `tests/stumble.rs`.
pub fn stumble(arch: TargetArch) -> Vec<&'static Case> {
    let not_here = facts::names(|its| match its.stumbles {
        Stumbles::Nowhere(_) | Stumbles::AtNight(_) => true,
        Stumbles::AsTimeAllows
        | Stumbles::Everywhere(_)
        | Stumbles::EachPlaceToo(_)
        | Stumbles::InParts(_)
        | Stumbles::EachKind(_) => false,
    });
    let not_here: Vec<_> = unfinished(arch, Form::First).chain(not_here).collect();
    let its = |case: &&Case| !not_here.contains(&case.name);
    // Those of the small image come along, though their slice isn't done.
    let later = already_in(arch, |image| image == Image::Small);
    slice_2(arch).chain(later).filter(its).collect()
}
/// Which of the programs a test has that goes through a sample of the places of all of them. One such test for all programs ran into its
/// limit on a Mac, where they run one after another (#5805). So three tests share them, by the slice that a program came with.
///
/// If the last one grows too long, its slices are parted again. A program moves only if its facts change, and then
/// [`never_run`] names each mistake whose list has the old test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    /// Whatever came before slice 4, and the first programs. Also each case that the night tries in parts, whatever its slice: the night
    /// asks the tests of this share for it.
    First,
    Slice4,
    /// Whatever came with slice 5 or comes later.
    Since5,
}
impl Share {
    /// The share of the case of that name.
    pub fn with(name: &str) -> Share {
        let its = facts::cases().find(|its| its.case.name == name);
        // The first programs have no facts.
        let Some(its) = its else {
            return Share::First;
        };
        let is_long = matches!(its.stumbles, Stumbles::InParts(_));
        match its.due.slice() {
            Some(slice) if slice >= Slice(5) && !is_long => Share::Since5,
            Some(Slice(4)) if !is_long => Share::Slice4,
            _ => Share::First,
        }
    }
    fn of(self, mut cases: Vec<&'static Case>) -> Vec<&'static Case> {
        let is_lost = |case: &Case| case.name == "poll" && wrong!(AProgramIsInNoShare);
        cases.retain(|case| Share::with(case.name) == self && !is_lost(case));
        cases
    }
}

/// The cases of these programs that stumble nowhere in a pull request. Most of them wait for a later slice.
pub fn waits(programs: &[&str], arch: TargetArch) -> Vec<&'static str> {
    let stumble: Vec<_> = stumble(arch).iter().map(|case| case.name).collect();
    let its = facts::cases().filter(|its| programs.contains(&its.case.program));
    let its = its.map(|its| its.case.name);
    its.filter(|name| !stumble.contains(name) && !wrong!(NobodySaysWhoWaits))
        .collect()
}
/// The cases of these programs that have to pass on carrick, each with the test that can run it alone, if one can. Those of a slice that
/// isn't done are among them if they run already.
pub fn have_to_pass(
    programs: &[&str],
    arch: TargetArch,
) -> Vec<(&'static str, Option<&'static str>)> {
    let not_yet: Vec<_> = unfinished(arch, Form::First).collect();
    // The others of their slice run too, but nobody holds them to Linux yet.
    let already = already_in(arch, |_| !wrong!(WhatRunsAlreadyMayFail));
    let cases = slice_2(arch).chain(already);
    let cases = cases.filter(|case| programs.contains(&case.program));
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
/// does for a batch. Most of these runs take 5 to 30 seconds, and the longest 5 minutes.
///
/// Bare: a count of cases.
const TOO_MANY: usize = 30;
/// The cases of these new programs that this test tries alone too, because it tries only some of each otherwise.
fn alone_too(test: &str, new: &[&str], arch: TargetArch) -> Vec<&'static Case> {
    let by = BY_CASE.iter().find(|by| by.test == test);
    let by = by.filter(|by| by.tries == Tries::Some && !wrong!(ChanceDecidesAboutNewOnes));
    let mut cases = by.map_or(Vec::new(), |by| (by.cases)(arch));
    cases.retain(|case| new.contains(&case.program));
    let long = facts::names(|its| matches!(its.stumbles, Stumbles::InParts(_)));
    cases.retain(|case| {
        let is_long = long.contains(&case.name) && !wrong!(ALongOneRunsAlone);
        if is_long {
            println!(
                "{LEFT_OUT}most places of {}, because all of them take longer than a test may. The night tries those of its lists in parts. {BY_HAND}",
                case.name
            )
        }
        !is_long
    });
    // Several tests share all cases, and this is about what they have together.
    let mut together = match by {
        Some(_) if !wrong!(EachPartCountsForItself) => stumble(arch),
        _ => cases.clone(),
    };
    together.retain(|case| new.contains(&case.program) && !long.contains(&case.name));
    if together.len() > TOO_MANY && !cases.is_empty() {
        println!(
            "{LEFT_OUT}most places of {} new cases, because each of them alone would take too long. Chance says where they stumble",
            cases.len()
        );
        cases.clear()
    }
    cases
}
/// The tests that try only some of each case, and all of one that is alone.
pub fn who_tries_some() -> impl Iterator<Item = &'static str> {
    let some = BY_CASE.iter().filter(|by| by.tries == Tries::Some);
    some.map(|by| by.test)
}
/// Those of them that have one of these cases.
pub fn who_tries_some_of(cases: &[&str], arch: TargetArch) -> Vec<&'static str> {
    let has = |by: &&ByCase| (by.cases)(arch).iter().any(|its| cases.contains(&its.name));
    let some = BY_CASE.iter().filter(|by| by.tries == Tries::Some);
    some.filter(has).map(|by| by.test).collect()
}
/// A case of a new program, and a test that tries it alone at each of its places.
#[derive(Clone, Copy)]
pub struct NewCase {
    pub test: &'static str,
    pub case: &'static str,
}
/// What a part of a run tries of them.
pub struct NewCases {
    pub ours: Vec<NewCase>,
    /// How many all parts have together.
    pub of_all: usize,
}
/// Those of these new programs that this part of a run tries with nothing planted. Together all parts try each of them once.
///
/// They have nothing to do with the mistakes that name these tests. Once each part that had such a mistake tried them all, and two parts of six ran
/// into their limit: 7 minutes for one case, and that twice.
pub fn new_cases(new: &[&str], arch: TargetArch, part: Part) -> NewCases {
    let each = who_tries_some().flat_map(|test| {
        let cases = alone_too(test, new, arch).into_iter();
        cases.map(move |case| NewCase {
            test,
            case: case.name,
        })
    });
    let all: Vec<_> = each.collect();
    let of_all = all.len();
    let ours = if wrong!(EachPartTriesAllNewCases) {
        all
    } else {
        part.of(all)
    };
    NewCases { ours, of_all }
}
/// Has a test that tries only some of each case the time for all of them? It has if this is the only one that runs.
pub fn has_time_for_all(only: Option<&str>) -> bool {
    only.is_some() && !wrong!(ChanceDecidesAboutOneAlone)
}
/// Runs each of these, and returns what is wrong. If one isn't right, the others still run. They may take many minutes, and GitHub may end the job
/// before the last one. So `say` hears at once what is wrong with this one.
pub fn check_new_cases(
    cases: &[NewCase],
    say: impl Fn(&str),
    run: impl Fn(&NewCase) -> Ran,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for new in cases {
        let ran = run(new);
        let NewCase { test, case } = new;
        say(&format!(
            "new case  {test}, {case} alone  ({:.2}s)",
            ran.took.as_secs_f64()
        ));
        let left_out = ran.said.lines().filter(|line| line.starts_with(LEFT_OUT));
        left_out.for_each(&say);
        if ran.how != How::Passed && !wrong!(NobodyHearsOfARunAlone) {
            let said: String = ran
                .said
                .lines()
                .map(|line| format!("    {line}\n"))
                .collect();
            let its = format!(
                "with nothing planted, `{test}` with `{case}` alone {}\n{said}",
                ran.how
            );
            if !wrong!(ItsWordsComeAtTheEnd) {
                say(&its)
            }
            wrong.push(its)
        }
    }
    wrong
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
    ["Begins", "Fault", "Leaves"].contains(&doing)
        || (0..NUMBERS).any(is_it)
        || wrong!(EveryCallIsThere)
}

/// The case that has to notice this, or its [`Spot`]. `None` if the whole test does, or if the list names none because the kernel says these
/// words in any of them.
pub fn case_of(witness: &Witness) -> Option<&'static str> {
    let by = BY_CASE.iter().find(|by| by.test == witness.test)?;
    let case = match by.names {
        Names::ACase => {
            let crashes = || {
                let its = witness.says.split_once(GIVES_UP);
                its.filter(|_| !wrong!(ACrashIsNobodysCase))
            };
            witness.says.split_once(DIFFERS).or_else(crashes)?.0
        }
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
/// If it has no such case. Or if this run plants nothing, and our runner hasn't asked for one [`ALONE`]. Either way a test would pass
/// that has gone through less than it says.
pub fn asked(all: Vec<&'static Case>) -> Vec<&'static Case> {
    let is_meant = plants_one() || is_alone();
    chosen(all, case().as_deref(), is_meant).unwrap_or_else(|why| panic!("{why}"))
}
/// The only case that stumbles in this run of a test, if there is one, and its only place. Without a place it tries all of them.
///
/// # Panics
/// Where [`asked`] does. And [`ALONE`] is no reason for a [`Spot`]: one place says nothing about a healthy kernel.
pub fn asked_spot() -> (Option<String>, Option<Spot>) {
    spot(case().as_deref(), plants_one(), is_alone()).unwrap_or_else(|why| panic!("{why}"))
}
/// Which of its places a case that is [`ALONE`] tries in this run.
///
/// # Panics
/// If nobody understands what the variable says, or if a part is asked for and no case. Either way a test would pass that has tried less
/// than somebody thinks.
pub fn asked_part() -> Part {
    let alone = env::var_os(ALONE).map(|alone| alone.to_string_lossy().into_owned());
    part(alone.as_deref(), case().as_deref()).unwrap_or_else(|why| panic!("{why}"))
}
fn part(alone: Option<&str>, case: Option<&str>) -> Result<Part, String> {
    let Some(text) = alone.filter(|alone| !["yes", "1"].contains(alone)) else {
        return Ok(Part::All);
    };
    match Part::named(text) {
        Some(part @ Part::OneOf { .. }) if case.is_some() => Ok(part),
        Some(Part::OneOf { .. }) => Err(format!(
            "{ALONE} is {text:?}, and {CASE} doesn't say of which case"
        )),
        _ => Err(format!("{ALONE} is {text:?}, and not `yes` or `1/4`")),
    }
}
/// The last words of a run that has taken only a part of a case's places. `None` if it has taken all.
pub fn only_a_part(part: Part, case: &str) -> Option<String> {
    match part {
        Part::OneOf { this, of } if !wrong!(APartLooksWhole) => Some(format!(
            "NOT A WHOLE RUN, only the part {this}/{of} of the places that this run could list of {case}. Those that come up only in other runs are in no \
             count. {BY_HAND}"
        )),
        Part::All | Part::OneOf { .. } | Part::Elsewhere => None,
    }
}
/// What the runner has put into the environment, or somebody by hand.
fn case() -> Option<String> {
    env::var_os(CASE).map(|case| case.to_string_lossy().into_owned())
}
fn is_alone() -> bool {
    env::var_os(ALONE).is_some()
}
/// How many failing cases are named with their first words before the rest are counted.
pub const MOST_WRONG: usize = 10;

/// Whether this run has a planted mistake in its environment.
pub fn plants_one() -> bool {
    let mistake = env::var_os("CARRICK_PLANTED").filter(|name| !name.is_empty());
    cfg!(carrick_planted) && mistake.is_some()
}

/// Summarizes failing cases, keeping the first failure for each case name (in sorted order),
/// showing up to [`MOST_WRONG`] cases with their first words and counting the rest. If `untried`
/// is non-zero, notes how many cases were skipped because no time was left.
pub fn wrong_cases<N: AsRef<str>, W: AsRef<str>>(
    wrong: &[(N, W)],
    untried: usize,
) -> Option<String> {
    let mut by_case: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, why) in wrong {
        let name = name.as_ref();
        by_case
            .entry(name)
            .or_insert_with(|| why.as_ref().lines().next().unwrap_or("").trim());
    }
    if by_case.is_empty() || (by_case.len() == 1 && wrong!(ASingleFailureIsLost)) {
        return None;
    }
    let total = by_case.len();
    let names: Vec<&str> = by_case.keys().copied().take(MOST_WRONG).collect();
    let mut lines: Vec<String> = by_case
        .into_iter()
        .take(MOST_WRONG)
        .map(|(name, first)| {
            if first.starts_with(name) {
                first.to_owned()
            } else {
                format!("{name}: {first}")
            }
        })
        .collect();
    if total > MOST_WRONG {
        lines.push(format!("... and {} more", total - MOST_WRONG));
    }
    if untried > 0 && !wrong!(UntriedCasesGoUnmentioned) {
        lines.push(format!(
            "and {untried} cases were not tried: no time was left"
        ));
    }
    let noun = if total == 1 { "case" } else { "cases" };
    let rest = if total > MOST_WRONG {
        format!(", +{} more", total - MOST_WRONG)
    } else {
        String::new()
    };
    Some(format!(
        "{total} {noun} failed ({}{rest}):\n{}",
        names.join(", "),
        lines.join("\n")
    ))
}

/// Appends `(on {cpus} CPUs)` to the end of the first line of `why`, keeping the rest below it
/// so witnesses matching `NAME: not as on Linux` on one line are never split.
pub fn with_cpus(cpus: u32, why: String) -> String {
    if wrong!(CpusBeforeReason) {
        return format!("on {cpus} CPUs: {why}");
    }
    match why.split_once('\n') {
        Some((first, rest)) => format!("{first} (on {cpus} CPUs)\n{rest}"),
        None => format!("{why} (on {cpus} CPUs)"),
    }
}

/// Runs `each` for every case in `cases`. When no mistake is planted (`!plants_one()`), continues
/// past failing cases until `until` is reached (after at least one failure), then panics with a
/// summary of all failing cases and any untried count. When a mistake is planted, stops at the
/// first failure and panics with its full output.
pub fn run_cases<T>(
    cases: impl IntoIterator<Item = (&'static str, T)>,
    until: Instant,
    each: impl FnMut(&'static str, T) -> Result<(), String>,
) {
    if let Err(why) = try_run_cases(cases, plants_one(), until, each) {
        panic!("{why}");
    }
}

fn try_run_cases<T>(
    cases: impl IntoIterator<Item = (&'static str, T)>,
    stops_at_first: bool,
    until: Instant,
    mut each: impl FnMut(&'static str, T) -> Result<(), String>,
) -> Result<(), String> {
    let cases: Vec<_> = cases.into_iter().collect();
    let total = cases.len();
    let mut wrong: Vec<(&'static str, String)> = Vec::new();
    let mut untried = 0;
    for (i, (name, item)) in cases.into_iter().enumerate() {
        if !wrong.is_empty() {
            if wrong!(RunCasesStopsAtFirst) {
                break;
            }
            if Instant::now() >= until {
                untried = total - i;
                break;
            }
        }
        if let Err(why) = each(name, item) {
            if stops_at_first {
                return Err(if why.starts_with(name) {
                    why
                } else {
                    format!("{name}: {why}")
                });
            }
            if why.starts_with(name) {
                println!("{why}");
            } else {
                println!("{name}: {why}");
            }
            wrong.push((name, why));
        }
    }
    match wrong_cases(&wrong, untried) {
        Some(summary) => Err(summary),
        None => Ok(()),
    }
}
fn chosen(
    all: Vec<&'static Case>,
    case: Option<&str>,
    is_meant: bool,
) -> Result<Vec<&'static Case>, String> {
    match meant(case, is_meant)? {
        None => Ok(all),
        Some(name) => only(all, name),
    }
}
fn spot(
    case: Option<&str>,
    plants_one: bool,
    is_alone: bool,
) -> Result<(Option<String>, Option<Spot>), String> {
    let spot = case.and_then(Spot::of);
    let alone_will_do = spot.is_none() || wrong!(APlaceAloneWillDo);
    let name = meant(case, plants_one || is_alone && alone_will_do)?;
    let name = spot.as_ref().map(|spot| &spot.case[..]).or(name);
    Ok((name.map(str::to_owned), spot))
}
fn meant(case: Option<&str>, is_meant: bool) -> Result<Option<&str>, String> {
    match case {
        // Somebody has tried a mistake by hand, and the name is still there.
        Some(name) if !is_meant && !wrong!(ALeftoverCaseCounts) => Err(format!(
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
    use std::{
        cell::{Cell, RefCell},
        time::Duration,
    };

    const fn by(test: &'static str, says: &'static str) -> Witness {
        Witness {
            test,
            says,
            only_on: None,
        }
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
        let already_n_r = "carrick-ladder cases_that_run_already_n_r";
        let already_t_z = "carrick-ladder cases_that_run_already_t_z";
        let stack = "other_stack: not as on Linux";
        assert_eq!(named(already_n_r, stack), Some("other_stack"));
        let crash = "way_back: the kernel gives up: each program has one";
        assert_eq!(
            named(already_t_z, crash),
            Some("way_back"),
            "all others run before the one that crashes"
        );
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
    fn a_new_program_runs_alone_too() {
        let names = |test, new: &[&str]| -> Vec<_> {
            let cases = alone_too(test, new, TargetArch::X86_64);
            cases.iter().map(|case| case.name).collect()
        };
        const STUMBLES: &str = "carrick-ladder memory_may_run_out_anywhere";
        const IN_SLICE_4: &str = "carrick-ladder memory_may_run_out_anywhere_in_slice_4";
        // Carrick can't run `cpu_limit` yet, so it stumbles nowhere.
        let new = ["forks_like_glibc", "cpu_limit", "no_program"];
        let both = ["forks_like_glibc", "forks_like_glibc-shared"];
        assert_eq!(
            names(STUMBLES, &new),
            both,
            "chance decides about a new one"
        );
        // The long one is in the first share, though it is of slice 4.
        let long = ["descriptors_beside"];
        assert_eq!(
            [names(STUMBLES, &long), names(IN_SLICE_4, &long)],
            [vec![], vec!["descriptors_beside-exec"]],
            "a long one would run into the limit"
        );
        // This one does all of it at once, and another test has no cases.
        assert_eq!(names(MANUAL, &new), [""; 0]);
        assert_eq!(names("carrick-ladder thousand", &new), [""; 0]);
        let every: Vec<_> = facts::programs().map(|program| program.spec.name).collect();
        for test in who_tries_some() {
            assert_eq!(names(test, &every), [""; 0], "that would take an hour")
        }
        // No share has too many of these, and all of them together have.
        let shares = [Share::First, Share::Slice4, Share::Since5];
        let of = |share: Share| {
            let mut its = share.of(stumble(TargetArch::X86_64));
            its.truncate(TOO_MANY / 2);
            its
        };
        let some: Vec<_> = shares.map(of).concat();
        let some: Vec<_> = some.iter().map(|case| case.program).collect();
        for share in shares {
            let mut its = share.of(stumble(TargetArch::X86_64));
            its.retain(|case| some.contains(&case.program));
            assert!(its.len() <= TOO_MANY, "{share:?} alone has {}", its.len())
        }
        for test in who_tries_some() {
            assert_eq!(names(test, &some), [""; 0], "each part counts for itself")
        }
    }

    #[test]
    fn all_parts_together_try_each_new_case_once() {
        let new = ["forks", "forks_like_glibc", "heirs"];
        let of = |part| -> Vec<_> {
            let its = new_cases(&new, TargetArch::X86_64, part);
            if let Part::OneOf { .. } = part {
                assert_eq!(
                    its.of_all,
                    new_cases(&new, TargetArch::X86_64, Part::All).ours.len()
                );
            }
            its.ours.iter().map(|new| (new.test, new.case)).collect()
        };
        let mut whole = of(Part::All);
        let tests: Vec<_> = who_tries_some().collect();
        for test in tests {
            let its = whole.iter().filter(|(by, _)| *by == test);
            let its: Vec<_> = its.map(|(_, case)| *case).collect();
            let alone = alone_too(test, &new, TargetArch::X86_64);
            let alone: Vec<_> = alone.iter().map(|case| case.name).collect();
            assert_eq!(its, alone, "all of {test}'s")
        }
        whole.sort();
        for many in [1, 4, 6, 100] {
            let parts = (1..=many).map(|this| of(Part::OneOf { this, of: many }));
            let mut all: Vec<_> = parts.flatten().collect();
            all.sort();
            assert_eq!(all, whole, "each new case runs once in {many} parts")
        }
    }

    #[test]
    fn a_part_says_that_it_is_one() {
        let first = Part::OneOf { this: 1, of: 4 };
        for whole in [None, Some("yes"), Some("1")] {
            assert_eq!(part(whole, Some("forks")), Ok(Part::All));
            assert_eq!(part(whole, None), Ok(Part::All))
        }
        assert_eq!(part(Some("1/4"), Some("forks")), Ok(first));
        part(Some("1/4"), None).expect_err("each case would lack three parts");
        for wrong in ["", "5/4", "0/4", "elsewhere", "no"] {
            part(Some(wrong), Some("forks")).expect_err(wrong);
        }
        assert_eq!(only_a_part(Part::All, "forks"), None);
        assert_eq!(
            only_a_part(first, "forks").as_deref(),
            Some(
                "NOT A WHOLE RUN, only the part 1/4 of the places that this run could list of forks. Those that come up only in other runs are \
                 in no count. Whoever changes a case with parts runs all of them by hand \
                 once, and puts the output into the pull request"
            ),
            "it looks like a whole run"
        )
    }

    #[test]
    fn a_later_case_waits() {
        let arch = TargetArch::X86_64;
        let new = ["forks_like_glibc", "cpu_limit", "nobody"];
        let later = ["cpu_limit", "cpu_limit-keeps", "cpu_limit-threads"];
        assert_eq!(waits(&new, arch), later, "nobody hears of the later ones");
        let pass = ["forks_like_glibc", "forks_like_glibc-shared"];
        let pass = pass.map(|case| (case, Some(MANUAL)));
        assert_eq!(have_to_pass(&new, arch), pass);
        // Its slice isn't done, and it has to pass all the same.
        let alone = "carrick-ladder cases_that_run_already_n_r";
        assert_eq!(
            have_to_pass(&["other_stack"], arch),
            [("other_stack", Some(alone))],
            "nobody runs it beside busy processes"
        )
    }

    #[test]
    fn run_already_parts_cover_everything_once_and_stay_balanced() {
        use std::collections::BTreeSet;
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let all: BTreeSet<&str> = run_already(arch).into_iter().map(|c| c.name).collect();
            let parts = [
                ("a_e", run_already_a_e(arch)),
                ("f_m", run_already_f_m(arch)),
                ("n_r", run_already_n_r(arch)),
                ("s", run_already_s(arch)),
                ("t_z", run_already_t_z(arch)),
            ];
            let sets: Vec<(&str, BTreeSet<&str>)> = parts
                .into_iter()
                .map(|(label, list)| (label, list.into_iter().map(|c| c.name).collect()))
                .collect();
            let mut union = BTreeSet::new();
            for (i, (label, set)) in sets.iter().enumerate() {
                for (other_label, other) in &sets[i + 1..] {
                    let both: Vec<&str> = set.intersection(other).copied().collect();
                    assert!(
                        both.is_empty(),
                        "{arch:?}: cases in both {label} and {other_label}: {both:?}"
                    );
                }
                union.extend(set.iter().copied());
            }
            assert_eq!(
                union, all,
                "{arch:?}: parts must cover every run_already case exactly once"
            );
            let min = sets.iter().map(|(_, s)| s.len()).min().unwrap_or(0);
            let max = sets.iter().map(|(_, s)| s.len()).max().unwrap_or(0);
            assert!(
                min > 0 && max <= 4 * min,
                "{arch:?}: run_already parts drifted too far apart: {:?}",
                sets.iter().map(|(l, s)| (*l, s.len())).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn whoever_waits_doesnt_stumble() {
        let two =
            slice_2(TargetArch::X86_64).filter(|case| ["forks", "heirs"].contains(&case.name));
        let all = without_those_that_wait(two.collect(), &["heirs"]);
        let names: Vec<_> = all.iter().map(|case| case.name).collect();
        assert_eq!(names, ["heirs"], "a case that still misses a call stumbles")
    }

    #[test]
    fn each_program_is_in_one_share() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let names = |cases: Vec<&'static Case>| {
                let mut names: Vec<_> = cases.iter().map(|case| case.name).collect();
                names.sort_unstable();
                names
            };
            let all = names(stumble(arch));
            for test in ["memory_may_run_out_anywhere", "every_wait_may_take_a_while"] {
                let its = BY_CASE.iter().filter(|by| by.test.contains(test));
                let each: Vec<_> = its.map(|by| (by.cases)(arch)).collect();
                assert_eq!(each.len(), 3, "{test} has three parts");
                assert!(each.iter().all(|its| !its.is_empty()), "a part has nothing");
                assert_eq!(
                    names(each.concat()),
                    all,
                    "a program is in no share, or in two"
                )
            }
        }
    }

    #[test]
    fn the_last_run_alone_can_be_the_bad_one() {
        let cases = ["forks", "heirs"].map(|case| NewCase {
            test: STUMBLES,
            case,
        });
        let runs = |bad: &str| {
            let count = Cell::new(0);
            let heard = RefCell::new(String::new());
            let says = |line: &str| *heard.borrow_mut() += line;
            let wrong = check_new_cases(&cases, says, |new| {
                count.set(count.get() + 1);
                if new.case == "heirs" && bad == "forks" {
                    let heard = heard.borrow();
                    assert!(
                        heard.contains("its words"),
                        "only the end says why it failed: {heard}"
                    )
                }
                Ran {
                    how: match new.case == bad {
                        true => How::Failed,
                        false => How::Passed,
                    },
                    said: "its words".into(),
                    took: Duration::from_secs(1),
                }
            });
            (wrong, count.get())
        };
        assert_eq!(runs("nobody"), (vec![], 2));
        // Whatever is wrong with one, the others run.
        for bad in ["heirs", "forks"] {
            let (wrong, count) = runs(bad);
            assert_eq!((wrong.len(), count), (1, 2), "nobody hears of it");
            let begins = format!("with nothing planted, `{STUMBLES}` with `{bad}` alone ");
            assert!(wrong[0].starts_with(&begins), "{wrong:?}");
            assert!(wrong[0].ends_with("\n    its words\n"), "{wrong:?}")
        }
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
        assert!(
            run(Some("forks at Clone"), true).is_err(),
            "it has no places"
        )
    }

    /// The same where a test stumbles. Our runner may ask for a case with nothing planted, but never for a place.
    #[test]
    fn only_a_mistake_has_one_place() {
        let clone = "again at Clone";
        let again = || Some("again".to_owned());
        for (plants_one, is_alone) in [(true, false), (false, true), (true, true)] {
            assert_eq!(spot(None, plants_one, is_alone), Ok((None, None)));
            let all_of_it = spot(Some("again"), plants_one, is_alone);
            assert_eq!(all_of_it, Ok((again(), None)));
            let there = spot(Some(clone), plants_one, is_alone);
            match plants_one {
                true => assert_eq!(there, Ok((again(), Spot::of(clone)))),
                false => {
                    let why = there.expect_err("a healthy kernel passes at one place");
                    assert!(why.contains("this run plants no mistake"), "{why}")
                }
            }
        }
        assert_eq!(spot(None, false, false), Ok((None, None)));
        for left_over in ["again", clone] {
            let why = spot(Some(left_over), false, false).expect_err("it leaves places out");
            assert!(why.contains("this run plants no mistake"), "{why}")
        }
    }

    #[test]
    fn a_case_that_doesnt_run_there_is_an_error() {
        const fn planted(tests: &'static [Witness], only_on: Option<&'static str>) -> Planted {
            Planted {
                name: "a::Mistake",
                tests,
                only_on,
                beside: None,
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
                beside: None,
                list: "",
            }
        }
        const LUCK: &[Witness] = &[by(STUMBLES, "nobody has said that this may come of it")];
        const HERE: &[Witness] = &[
            by(STUMBLES, "again at Clone: nobody has said"),
            by(STUMBLES, "again from Fault on: nobody has said"),
            by(
                "carrick-ladder memory_may_run_out_anywhere_in_slice_4",
                "last_word at Leaves: it still ran for",
            ),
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

    #[test]
    fn run_cases_reports_all_failures_and_untried() {
        use std::time::Duration;

        let future = Instant::now() + Duration::from_secs(60);
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        // All green.
        assert_eq!(
            try_run_cases([("a", ()), ("b", ())], false, future, |_, _| Ok(())),
            Ok(())
        );

        // The CPU count goes after the reason on the first line, never between the name and reason.
        let witness = try_run_cases([("file_attributes", ())], true, future, |_, _| {
            Err(with_cpus(2, "not as on Linux: status\ndetails".into()))
        })
        .expect_err("witness line fails");
        let first_line = witness.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("file_attributes: not as on Linux"),
            "nothing stands between the case name and its reason: {first_line}"
        );
        assert!(
            first_line.ends_with(" (on 2 CPUs)"),
            "CPU count goes at end of first line: {first_line}"
        );
        assert_eq!(witness.lines().nth(1), Some("details"));

        // Single failing case (the last one) still fails the test.
        let single = try_run_cases(
            [("first", true), ("last", false)],
            false,
            future,
            |_, ok| {
                if ok {
                    Ok(())
                } else {
                    Err(with_cpus(1, "last hasn't ended after 60s\nstack".into()))
                }
            },
        )
        .expect_err("a single failing case still fails the test");
        assert_eq!(
            single,
            "1 case failed (last):\nlast hasn't ended after 60s (on 1 CPUs)"
        );

        // Without a planted mistake, continues past the first failing case and names both.
        let both = try_run_cases(
            [("second", false), ("first", false), ("ok", true)],
            false,
            future,
            |name, ok| {
                if ok {
                    Ok(())
                } else {
                    Err(format!("on 2 CPUs: {name} failed\ndetails"))
                }
            },
        )
        .expect_err("both failures are reported");
        assert!(
            both.contains("first") && both.contains("second"),
            "run_cases runs past the first failure: {both}"
        );

        // With a planted mistake (`stops_at_first = true`), stops immediately with full output.
        let mut ran = 0;
        let planted = try_run_cases([("first", ()), ("second", ())], true, future, |_, _| {
            ran += 1;
            Err("line 1\nline 2".into())
        })
        .expect_err("planted run fails");
        assert_eq!(ran, 1, "planted run stops at first failure");
        assert_eq!(planted, "first: line 1\nline 2");

        // When `until` has passed after a failure, stops and counts untried cases.
        let mut ran = 0;
        let timed_out = try_run_cases(
            [("first", ()), ("second", ()), ("third", ())],
            false,
            past,
            |_, _| {
                ran += 1;
                Err("hung".into())
            },
        )
        .expect_err("timed out run still fails");
        assert_eq!(ran, 1, "expired budget stops after first failure");
        assert!(
            timed_out.contains("and 2 cases were not tried: no time was left"),
            "untried cases are counted in the summary: {timed_out}"
        );

        // Cap at 10 cases with remainder count.
        let twelve: Vec<(String, String)> = (0..12)
            .map(|i| (format!("case_{i:02}"), format!("reason {i}\nmore")))
            .collect();
        let summary = wrong_cases(&twelve, 0).expect("twelve failures");
        assert!(
            summary.starts_with("12 cases failed (case_00, "),
            "{summary}"
        );
        assert!(summary.contains("+2 more):"), "{summary}");
        assert!(summary.contains("case_00: reason 0"), "{summary}");
        assert!(summary.contains("case_09: reason 9"), "{summary}");
        assert!(!summary.contains("case_10"), "{summary}");
        assert!(summary.ends_with("... and 2 more"), "{summary}");
    }
}
