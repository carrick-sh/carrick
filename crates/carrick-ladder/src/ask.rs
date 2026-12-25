//! What a run of the tests asks real Linux about, and how it says what came of it.
//!
//! `CARRICK_ASK="openat rename"` asks about these programs and no other: `scripts/ask-linux.sh`. Somebody came for their records
//! then, so a new one is no mistake. In every other run it is one, because nobody has committed it, and the test says how to get
//! it. If Linux says something else than a record, that is a mistake in every run.

use crate::{
    early::SLICES,
    native::RecordError,
    part::Part,
    programs::{Case, TargetArch, recorded},
};
use carrick_wire::wrong;
use std::{collections::BTreeSet, env, sync::Mutex};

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
    /// The names have spaces between them. It is an error if one of them is on no list.
    pub fn about(names: &str) -> Result<Questions, String> {
        let names: Vec<_> = names.split_whitespace().map(str::to_owned).collect();
        if names.is_empty() {
            return Err("it names no program".to_owned());
        }
        let all: Vec<_> = TargetArch::ALL.into_iter().flat_map(on_a_list).collect();
        let unknown = names
            .iter()
            .filter(|name| !all.iter().any(|case| is_of(case, name)));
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
    /// Whether another job asks.
    pub fn are_asked_elsewhere(&self) -> bool {
        *self == Questions::Part(Part::Elsewhere)
    }
}
/// A case is also asked again when a program changes that it only brings along: that is in its record too.
fn is_of(case: &Case, name: &str) -> bool {
    case.name == name || case.program == name || case.brings.contains(&name)
}
fn on_a_list(arch: TargetArch) -> impl Iterator<Item = Case> {
    let early = SLICES.iter().flat_map(move |early| early.cases(arch));
    recorded(arch).chain(early.copied())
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
        for (case, answer) in &all {
            match answer {
                Answer::Same => same += 1,
                Answer::New { is_here: true, why } => new.push(line(case, &why.in_words())),
                Answer::New { .. } => later.push(line(case, "there was no time for it")),
                Answer::Waits => new.push(line(case, "it waits for the record of its case")),
                Answer::Wrong(why) => wrong.push(line(case, &why.in_words())),
            }
        }
        let mut words = vec![format!(
            "{same} of {asked} cases say what their records say"
        )];
        let came_for_them = matches!(questions, Questions::About(_));
        let is_fine = (new.is_empty() || came_for_them || wrong!(NobodyMissesARecord))
            && later.is_empty()
            && (wrong.is_empty() || wrong!(AnotherAnswerIsFine))
            && all.len() == asked
            && (asked > 0 || came_for_them);
        if !new.is_empty() {
            words.push(if came_for_them {
                "The new records of these are in this log:".to_owned()
            } else {
                "These have no record in the tree yet:".to_owned()
            });
            words.append(&mut new);
            if !came_for_them {
                let names = programs(&|answer| !matches!(answer, Answer::Same | Answer::Wrong(_)));
                words.push(format!("`{COMMAND} {names}` gets them, for both CPUs"));
                if let Some(run) = run {
                    words.push(format!(
                        "`scripts/take-records.sh {run}` takes them from here"
                    ));
                }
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
            let all = on_a_list(TargetArch::X86_64);
            let ours = about(asked).of(all);
            ours.iter().map(|case| case.name).collect()
        };
        assert_eq!(
            names("kills-sigpipe kills-abort"),
            ["kills-sigpipe", "kills-abort"]
        );
        let kills = names("kills");
        assert!(
            kills.contains(&"kills") && kills.contains(&"kills-sigpipe-in-a-child"),
            "{kills:?}"
        );
        let bring_it = names("second_program");
        assert!(bring_it.contains(&"first_program"), "{bring_it:?}");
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
        assert!(!after(Answer::Waits, &PART).0, "nobody has compared it");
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
