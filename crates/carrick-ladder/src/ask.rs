//! What a run of the tests asks real Linux about, and how it says what came of it.
//!
//! `CARRICK_ASK="openat rename"` asks about these programs and no other: `scripts/ask-linux.sh`. Somebody came for their records
//! then, so a new one is no mistake. In every other run it is one, because nobody has committed it, and the test says how to get
//! it. If Linux says something else than a record, that is a mistake in every run.

use crate::{
    early::SLICES,
    native::RecordError,
    part::Part,
    programs::{Case, TargetArch, asked_of_linux, slice_2},
};
use carrick_wire::wrong;
use std::{
    collections::BTreeSet,
    env, fmt,
    sync::{LazyLock, Mutex},
};

/// The command that gets the records of these programs.
pub const COMMAND: &str = "scripts/ask-linux.sh";
/// The tests that ask about the programs of `CARRICK_ASK`. The command runs them by their names.
pub const TESTS: [&str; 3] = [
    "a_child_does_what_process_1_does",
    "early::the_records_are_what_linux_says",
    "native_linux_agrees_with_the_record",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Questions {
    /// About the cases of a part. Each needs its record.
    Part(Part),
    /// About these programs, or single cases of one.
    About(Vec<String>),
}
impl Questions {
    /// Panics if a variable says what nobody understands: such a run would ask nobody, and be green.
    pub fn of_this_run() -> Questions {
        let part = Part::of_this_run();
        let Some(names) = env::var_os("CARRICK_ASK") else {
            return Questions::Part(part);
        };
        assert_eq!(part, Part::All, "CARRICK_ASK asks about its own programs");
        let names = names.to_str().expect("names of programs");
        Questions::about(names).unwrap_or_else(|why| panic!("CARRICK_ASK: {why}"))
    }
    /// The names have spaces between them. It is an error if nobody asks anything about one of them.
    pub fn about(names: &str) -> Result<Questions, String> {
        let names: Vec<_> = names.split_whitespace().map(str::to_owned).collect();
        if names.is_empty() {
            return Err("it names no program".to_owned());
        }
        let unknown = names.iter().filter(|name| {
            !TargetArch::ALL
                .into_iter()
                .flat_map(all_of_cached)
                .any(|case| is_of(case, name))
        });
        let unknown: Vec<_> = unknown.map(String::as_str).collect();
        if !unknown.is_empty() && !wrong!(AnUnknownNameIsFine) {
            return Err(format!(
                "no list of ours has a program or a case called {}",
                unknown.join(" or ")
            ));
        }
        Ok(Questions::About(names))
    }
    /// Those that this run asks about, out of all that a test has.
    pub fn of(&self, all: impl IntoIterator<Item = Case>) -> Vec<Case> {
        match self {
            Questions::Part(part) => part.of(all),
            Questions::About(names) => {
                let is_ours = |case: &Case| names.iter().any(|name| is_of(case, name));
                all.into_iter().filter(is_ours).collect()
            }
        }
    }
    /// Whether somebody came for these.
    pub fn are_by_name(&self) -> bool {
        matches!(self, Questions::About(_))
    }
    /// Whether another job asks.
    pub fn are_asked_elsewhere(&self) -> bool {
        *self == Questions::Part(Part::Elsewhere)
    }
}
/// A case has another name for its record in a child of process 1. And it's asked again when a program changes that it only brings
/// along: that is in its record too.
fn is_of(case: &Case, name: &str) -> bool {
    let its_record = case.recorded_as().name == name && !wrong!(NobodyAsksAboutAChild);
    case.name == name || case.program == name || case.brings.contains(&name) || its_record
}
/// Each case of slice 2 in a child of process 1.
pub fn in_a_child(arch: TargetArch) -> impl Iterator<Item = Case> {
    slice_2(arch).map(|case| case.in_a_child())
}
/// All that [`TESTS`] ask on this CPU. Only a name that is in here is any good.
#[cfg(test)]
fn all_of(arch: TargetArch) -> impl Iterator<Item = Case> {
    all_of_cached(arch).iter().copied()
}
fn all_of_cached(arch: TargetArch) -> &'static [Case] {
    static X86: LazyLock<Vec<Case>> = LazyLock::new(|| compute_all_of(TargetArch::X86_64));
    static ARM: LazyLock<Vec<Case>> = LazyLock::new(|| compute_all_of(TargetArch::Aarch64));
    match arch {
        TargetArch::X86_64 => &X86,
        TargetArch::Aarch64 => &ARM,
    }
}
fn compute_all_of(arch: TargetArch) -> Vec<Case> {
    let early = SLICES.iter().flat_map(move |early| early.cases(arch));
    let must_pass = asked_of_linux(arch).into_iter().chain(in_a_child(arch));
    must_pass.chain(early.copied()).collect()
}

/// What came of one question.
#[derive(Debug)]
pub enum Answer {
    /// What the record says.
    Same,
    /// There is no record of this, and the log has a new one. Or it couldn't be made any more in this run.
    New { is_here: bool, why: RecordError },
    /// This is compared with the record of another form of its case, and that isn't there yet.
    Waits,
    /// Something else than the record, or no answer at all.
    Wrong(RecordError),
}

/// All the answers of a test, from as many threads as it likes.
#[derive(Default)]
pub struct Answers(Mutex<Vec<(Case, Answer)>>);

/// How a line of the log begins that somebody wants to see who asked. `take_records` shows them.
pub const WORDS: &str = "REAL LINUX: ";

/// The first line of a test's words. `take_records` counts what is in a log, and compares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sum {
    pub same: usize,
    pub asked: usize,
    /// New records in the log.
    pub new: usize,
}
impl fmt::Display for Sum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Sum { same, asked, new } = self;
        write!(
            f,
            "{same} of {asked} cases say what their records say, and {new} new records are in this log"
        )
    }
}
impl Sum {
    /// From the end of a line. `None` if it says something else.
    pub fn read(line: &str) -> Option<Sum> {
        let (of, new) = line.split_once(" cases say what their records say, and ")?;
        let (same, asked) = of.rsplit_once(" of ")?;
        Some(Sum {
            same: same.rsplit(' ').next()?.parse().ok()?,
            asked: asked.parse().ok()?,
            new: new
                .strip_suffix(" new records are in this log")?
                .parse()
                .ok()?,
        })
    }
}

/// What a test says in the end.
#[derive(Debug)]
pub struct Verdict {
    pub is_fine: bool,
    pub words: Vec<String>,
}

impl Answers {
    pub fn add(&self, case: &Case, answer: Answer) {
        let mut all = self.0.lock().expect("nobody panics with it");
        all.push((*case, answer))
    }
    /// `asked` is how many cases there were. `run` is GitHub's number of this run, if it has one.
    pub fn verdict(self, questions: &Questions, asked: usize, run: Option<&str>) -> Verdict {
        let mut all = self.0.into_inner().expect("nobody panics with it");
        all.sort_by_key(|(case, _)| case.name);
        let line = |case: &Case, what: &str| format!("  {} as {:?}: {what}", case.name, case.form);
        let programs = |is_ours: &dyn Fn(&Answer) -> bool| {
            let ours = all.iter().filter(|(_, answer)| is_ours(answer));
            let ours: BTreeSet<_> = ours.map(|(case, _)| case.program).collect();
            ours.into_iter().collect::<Vec<_>>().join(" ")
        };
        let (mut same, mut new, mut later, mut wrong) = (0, Vec::new(), Vec::new(), Vec::new());
        let (mut waits, mut has_changed) = (Vec::new(), false);
        for (case, answer) in &all {
            match answer {
                Answer::Same => same += 1,
                Answer::New { is_here: true, why } => {
                    has_changed |= !matches!(why, RecordError::NoRecordYet { .. });
                    new.push(line(case, &why.in_words()))
                }
                Answer::New { .. } => later.push(line(case, "there was no time for it")),
                Answer::Waits => waits.push(line(case, "its case as process 1 has no record")),
                Answer::Wrong(why) => wrong.push(line(case, &why.in_words())),
            }
        }
        let sum = Sum {
            same,
            asked,
            new: new.len(),
        };
        let mut words = vec![sum.to_string()];
        let came_for_them = questions.are_by_name();
        let is_fine =
            (new.is_empty() && waits.is_empty() || came_for_them || wrong!(NobodyMissesARecord))
                && later.is_empty()
                && (wrong.is_empty() || wrong!(AnotherAnswerIsFine))
                && all.len() == asked
                && (asked > 0 || came_for_them);
        let lacks_some = !new.is_empty() || !waits.is_empty();
        if !new.is_empty() {
            words.push(if came_for_them {
                "The new records of these are in this log:".to_owned()
            } else {
                "These have no record in the tree yet:".to_owned()
            });
            words.append(&mut new)
        }
        if !waits.is_empty() {
            words.push("Nobody can compare these before that is committed:".to_owned());
            words.append(&mut waits)
        }
        if lacks_some && !came_for_them {
            let names = programs(&|answer| !matches!(answer, Answer::Same | Answer::Wrong(_)));
            words.push(format!("`{COMMAND} {names}` gets them, for both CPUs"));
            if let Some(run) = run {
                words.push(format!(
                    "`scripts/take-records.sh {run}` takes them from here"
                ));
            }
            if has_changed {
                let first = "If a program has changed and says something else now, delete its old record first";
                words.push(first.to_owned())
            }
        }
        if !later.is_empty() {
            let names = programs(&|answer| matches!(answer, Answer::New { is_here: false, .. }));
            words.push("These have none, and it isn't in this log either:".to_owned());
            words.append(&mut later);
            words.push(format!(
                "Commit the others first, and then: `{COMMAND} {names}`"
            ));
        }
        if !wrong.is_empty() {
            words.push("Here Linux says something else than the record, so one of them is wrong, or the program is:".to_owned());
            words.append(&mut wrong);
        }
        if all.len() != asked {
            words.push(format!("only {} of {asked} have an answer", all.len()));
        }
        Verdict { is_fine, words }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programs::recorded;

    const PART: Questions = Questions::Part(Part::OneOf { this: 1, of: 2 });

    fn about(names: &str) -> Questions {
        Questions::about(names).expect("they are ours")
    }
    fn gap() -> RecordError {
        RecordError::NoRecordYet {
            ask: "scripts/ask-linux.sh kills".to_owned(),
        }
    }
    /// The verdict on one case that is well, and one with this answer.
    fn after(answer: Answer, questions: &Questions) -> (bool, String) {
        let answers = Answers::default();
        answers.add(&Case::plain("waits"), Answer::Same);
        answers.add(&Case::plain("kills"), answer);
        let verdict = answers.verdict(questions, 2, Some("123"));
        (verdict.is_fine, verdict.words.join("\n"))
    }

    #[test]
    fn a_name_is_a_program_or_a_case_or_what_a_case_brings() {
        let names = |asked: &str| -> Vec<_> {
            let ours = about(asked).of(all_of(TargetArch::X86_64));
            ours.iter().map(|case| case.name).collect()
        };
        // As process 1, after an `execve`, and in a child.
        assert_eq!(names("kills-abort"), ["kills-abort"; 3]);
        let kills = names("kills");
        assert!(
            kills.contains(&"kills") && kills.contains(&"kills-sigpipe"),
            "{kills:?}"
        );
        let bring_it = names("second_program");
        assert!(bring_it.contains(&"first_program"), "{bring_it:?}");
    }

    /// Every name that somebody could read off a list or a record's file. Without a question the answer would be that all is well.
    #[test]
    fn somebody_asks_about_each_name() {
        let mut checked = 0usize;
        for arch in TargetArch::ALL {
            let early = SLICES.iter().flat_map(|early| early.cases(arch));
            for case in recorded(arch).chain(early.copied()) {
                for name in [case.name, case.program] {
                    checked += 1;
                    let asked = Questions::about(name).map(|about| about.of(all_of(arch)).len());
                    let on = arch.name();
                    assert!(
                        matches!(asked, Ok(1..)),
                        "nobody asks Linux about {name} on {on}: {asked:?}"
                    );
                }
            }
        }
        println!("somebody_asks_about_each_name: checked {checked} (CPU, name) pairs");
    }

    #[test]
    fn a_name_that_nobody_has_is_an_error() {
        let wrong = Questions::about("kills kils");
        assert_eq!(
            wrong,
            Err("no list of ours has a program or a case called kils".to_owned())
        );
        assert!(Questions::about(" ").is_err(), "nobody would be asked");
    }

    /// Whoever asks about a program came for its new record. In every other run it's missing.
    #[test]
    fn a_new_record_is_fine_only_for_whoever_came_for_it() {
        let new = |is_here| Answer::New {
            is_here,
            why: gap(),
        };
        let (is_fine, words) = after(new(true), &PART);
        assert!(!is_fine, "{words}");
        for help in [
            "`scripts/ask-linux.sh kills`",
            "`scripts/take-records.sh 123`",
        ] {
            assert!(words.contains(help), "{help} isn't in: {words}");
        }
        assert!(
            !words.contains("something else"),
            "nothing is wrong: {words}"
        );
        assert!(after(new(true), &about("kills waits")).0);
        for questions in [PART, about("kills waits")] {
            let (is_fine, words) = after(new(false), &questions);
            assert!(
                !is_fine && words.contains("ask-linux.sh kills`"),
                "it isn't in the log: {words}"
            );
        }
        let (is_fine, words) = after(Answer::Waits, &PART);
        assert!(
            !is_fine && words.contains("0 new records"),
            "nobody has compared it: {words}"
        );
        // The old record is in the way then.
        let first = "delete its old record first";
        assert!(!after(new(true), &PART).1.contains(first));
        let why = RecordError::NothingRefused;
        assert!(
            after(Answer::New { is_here: true, why }, &PART)
                .1
                .contains(first)
        );
    }

    #[test]
    fn another_answer_is_a_mistake_in_every_run() {
        for questions in [PART, about("kills waits")] {
            let detail = "it ended with 3".to_owned();
            let (is_fine, words) = after(
                Answer::Wrong(RecordError::OutputMismatch { detail }),
                &questions,
            );
            assert!(!is_fine, "{questions:?}: {words}");
            assert!(words.contains("it ended with 3"), "{words}");
            assert!(
                !words.contains(COMMAND),
                "asking again helps nobody: {words}"
            );
        }
    }

    #[test]
    fn a_sum_can_be_read_again() {
        let sum = Sum {
            same: 2,
            asked: 30,
            new: 4,
        };
        assert_eq!(Sum::read(&format!("aarch64: {sum}")), Some(sum));
        for other in [
            "",
            "2 of 30 cases",
            "x of 30 cases say what their records say, and 4 new records are in this log",
        ] {
            assert_eq!(Sum::read(other), None, "{other:?}");
        }
    }

    #[test]
    fn a_case_without_an_answer_is_missed() {
        let answers = Answers::default();
        answers.add(&Case::plain("waits"), Answer::Same);
        assert!(!answers.verdict(&PART, 2, None).is_fine);
        assert!(
            !Answers::default().verdict(&PART, 0, None).is_fine,
            "nobody was asked"
        );
    }
}
