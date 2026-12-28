//! Docker gave up on a container before anything in it ran (#5143).
//!
//! On a busy machine containerd may take so long to open the pipes of a new container that its own time is over. Then a test that asks real
//! Linux is red, and no program has even begun. **So such a container is started anew, once, and the log says so with its number.** That
//! hides nothing that a program does, because there was none.
//!
//! **Whatever may have run is never tried again.** Docker says three things, and all of them have to be there:
//! - The container has no time at which it started. One that has run, or runs, has one.
//! - Its task couldn't be created. A task that is created has run nothing yet. If only its start fails, the program may have begun, and
//!   Docker didn't hear of it in time.
//! - It was the time that ran out. Any other reason, such as a program that isn't there, is the same the next time.
use carrick_wire::wrong;
use std::io;

/// What to ask Docker about a container that is over: `docker inspect --format`.
pub const ASKS: &str = "{{.State.StartedAt}} {{.State.OOMKilled}} {{.State.Error}}";

/// The answer.
#[derive(Debug, PartialEq, Eq)]
pub struct After {
    pub memory_ran_out: bool,
    /// Docker's own complaint. Empty if it has none.
    pub complaint: String,
    /// Time ran out before anything in the container could run.
    pub never_started: bool,
}
impl After {
    pub fn of(said: &str) -> io::Result<After> {
        let no_answer = || io::Error::other(format!("Docker says {said:?} about a container"));
        let mut words = said.splitn(3, ' ');
        let started = words.next().ok_or_else(no_answer)?;
        let memory_ran_out = match words.next() {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(no_answer()),
        };
        let complaint = words.next().unwrap_or_default().trim().to_owned();
        let has_no_start = started == "0001-01-01T00:00:00Z" || wrong!(WhoeverRanGoesAnew);
        let no_task = complaint.starts_with("failed to create task for container:")
            || wrong!(AFailedStartRanNothing);
        let too_late = complaint.contains("DeadlineExceeded") || wrong!(AnyReasonGoesAnew);
        Ok(After {
            memory_ran_out,
            never_started: has_no_start && no_task && too_late && !complaint.is_empty(),
            complaint,
        })
    }
}

/// Why there is no answer from a program.
#[derive(Debug)]
pub enum NoAnswer {
    /// [`After::never_started`], and this is Docker's complaint.
    NeverStarted(String),
    /// Something may have run.
    Another(io::Error),
}
impl From<io::Error> for NoAnswer {
    fn from(why: io::Error) -> Self {
        NoAnswer::Another(why)
    }
}

/// `starts` a container, and a second one if the first never started. `tells` hears of the first one's complaint then.
pub fn anew_once<R>(
    mut starts: impl FnMut() -> Result<R, NoAnswer>,
    tells: impl FnOnce(&str),
) -> io::Result<R> {
    let first = match starts() {
        Ok(run) => return Ok(run),
        Err(NoAnswer::Another(why)) => return Err(why),
        Err(NoAnswer::NeverStarted(first)) if wrong!(NeverStartedIsAnAnswer) => {
            return Err(io::Error::other(first));
        }
        Err(NoAnswer::NeverStarted(first)) => first,
    };
    tells(&first);
    starts().map_err(|why| match why {
        NoAnswer::NeverStarted(second) => io::Error::other(format!(
            "two containers never started: {first}, and {second}"
        )),
        NoAnswer::Another(why) => why,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As it was in #5143.
    const TOO_LATE: &str = "failed to create task for container: DeadlineExceeded: failed to create shim task: failed to start io pipe copy: \
        unable to copy pipes: containerd-shim: opening w/o fifo \"/var/run/docker/containerd/1/1-stdout\" failed: context deadline exceeded";
    const NEVER: &str = "0001-01-01T00:00:00Z";
    const ONCE: &str = "2026-12-28T00:26:48.09201Z";

    #[test]
    fn whatever_may_have_run_isnt_started_anew() {
        let never_started = |said: &str| After::of(said).expect("an answer").never_started;
        assert!(never_started(&format!("{NEVER} false {TOO_LATE}")));
        let ran = [
            format!("{ONCE} false {TOO_LATE}"),
            format!("{ONCE} false "),
            format!(
                "{NEVER} false failed to start task: DeadlineExceeded: context deadline exceeded"
            ),
            format!(
                "{NEVER} false failed to create task for container: exec: \"/x\": no such file or directory"
            ),
            format!("{NEVER} false "),
        ];
        for said in ran {
            assert!(!never_started(&said), "it would be started anew: {said}")
        }
        let of = |said: &str| After::of(said).expect("an answer");
        assert!(of(&format!("{ONCE} true ")).memory_ran_out);
        assert_eq!(of(&format!("{ONCE} false no room")).complaint, "no room");
        assert!(After::of("true ").is_err(), "that isn't what we have asked");
    }
    #[test]
    fn a_second_container_is_the_last_one() {
        let run = |answers: [Result<u8, NoAnswer>; 2]| {
            let (mut starts, mut told) = (0, Vec::new());
            let mut answers = answers.into_iter();
            let end = anew_once(
                || {
                    starts += 1;
                    answers.next().expect("a third container")
                },
                |why| told.push(why.to_owned()),
            );
            (end.map_err(|why| why.to_string()), starts, told)
        };
        let never = |why: &str| Err(NoAnswer::NeverStarted(why.into()));
        let another = || Err(NoAnswer::Another(io::Error::other("it hangs")));
        assert_eq!(run([Ok(1), Ok(2)]), (Ok(1), 1, vec![]));
        assert_eq!(run([another(), Ok(2)]), (Err("it hangs".into()), 1, vec![]));
        let then = run([never("a"), Ok(2)]);
        assert_eq!(
            then,
            (Ok(2), 2, vec!["a".into()]),
            "a second container answers"
        );
        let both = Err("two containers never started: a, and b".into());
        assert_eq!(run([never("a"), never("b")]), (both, 2, vec!["a".into()]));
        let why = Err("it hangs".into());
        assert_eq!(run([never("a"), another()]), (why, 2, vec!["a".into()]));
    }
}
