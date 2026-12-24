//! What `against-docker` makes of its times: D7's rule for closing a slice.
use crate::{
    native::RecordStatus,
    programs::{NOT_TIMED_YET, Rounds, TIMED, Timed},
};
use carrick_wire::wrong;
use std::{fmt, os::unix::process::ExitStatusExt, process::ExitStatus, time::Duration};

/// What somebody wants to have timed.
pub enum Asked {
    /// Nobody has named any, so it's all that a slice needs to close.
    All,
    These(Vec<Timed>),
}
impl Asked {
    pub fn new(named: Vec<Timed>) -> Asked {
        if named.is_empty() {
            Asked::All
        } else {
            Asked::These(named)
        }
    }
    pub fn programs(&self) -> Vec<Timed> {
        match self {
            Asked::All => TIMED.to_vec(),
            Asked::These(these) => these.clone(),
        }
    }
    /// What is asked for, and can't be timed yet: its name, and why not. With any of these a slice stays open.
    pub fn missing(&self) -> Vec<(&'static str, &'static str)> {
        match self {
            Asked::All if !wrong!(NobodyMissesAProgram) => not_timed_yet().collect(),
            Asked::All | Asked::These(_) => Vec::new(),
        }
    }
}
/// The programs of [`NOT_TIMED_YET`].
pub fn not_timed_yet() -> impl Iterator<Item = (&'static str, &'static str)> {
    let finished = wrong!(AFinishedOneIsntTimed).then_some(("hello", "it says nothing"));
    NOT_TIMED_YET.iter().copied().chain(finished)
}

/// How often each program runs on each side.
pub const TURNS: usize = 10;
/// A program that ends sooner in Docker says more about how it starts than about what it does.
const LEAST: Duration = Duration::from_secs(1);
/// So many times Docker's time may carrick take.
const MOST: f64 = 2.0;
/// If the slowest turn took so many times as long as the fastest, something else ran beside it. Two CPUs gave 1.2 at most on a busy
/// host, and all eight of its CPUs 1.5 (the review of #4761).
const UNEVEN: f64 = 1.5;

/// One run of a program, from its start until all of its output was read and it had ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub took: Duration,
    /// How long CPUs were busy for it meanwhile. With more than one of them this may be longer.
    pub cpu: Duration,
    pub status: RecordStatus,
    /// To its standard output.
    pub bytes: u64,
}
impl Run {
    /// From what `programs/times.rs` says.
    pub fn read(words: &str) -> Option<Run> {
        let mut words = words.strip_suffix('\n')?.split(' ');
        let took = Duration::from_nanos(words.next()?.parse().ok()?);
        let cpu = Duration::from_nanos(words.next()?.parse().ok()?);
        let status = ExitStatus::from_raw(words.next()?.parse().ok()?);
        let bytes = words.next()?.parse().ok()?;
        let status = match (status.code(), status.signal()) {
            (Some(code), None) => RecordStatus::Exited(code.try_into().ok()?),
            (None, Some(signal)) => RecordStatus::Signalled(signal),
            _ => return None,
        };
        let run = Run {
            took,
            cpu,
            status,
            bytes,
        };
        words.next().is_none().then_some(run)
    }
}

/// What a program writes in Docker, in a run of its own before the turns. Docker's Linux says what is right.
pub struct Right(Vec<u8>);
impl Right {
    pub fn new(output: Vec<u8>) -> Right {
        Right(output)
    }
    /// Has it done the same here? A program that has done less may have written just as many bytes, and may have ended with 0.
    pub fn is(&self, status: RecordStatus, output: &[u8]) -> Result<(), String> {
        ends_well(status)?;
        let same = if wrong!(TheLengthIsEnough) {
            output.len() == self.0.len()
        } else {
            output == self.0
        };
        if same {
            return Ok(());
        }
        let lines = |all: &[u8]| -> Vec<String> {
            let lines = all.split_inclusive(|&byte| byte == b'\n');
            lines
                .map(|line| String::from_utf8_lossy(line).into_owned())
                .collect()
        };
        let (here, right) = (lines(output), lines(&self.0));
        let at = here.iter().zip(&right).take_while(|(a, b)| a == b).count();
        let line = |all: &[String]| all.get(at).cloned().unwrap_or("nothing more".into());
        Err(format!(
            "line {} is {:?}, and in Docker it is {:?}",
            at + 1,
            line(&here),
            line(&right)
        ))
    }
    /// The same in Docker, whose Linux isn't in doubt. `times` has only counted the bytes there.
    pub fn is_as_long(&self, run: &Run) -> Result<(), String> {
        ends_well(run.status)?;
        let right = self.0.len() as u64;
        let why = || format!("it writes {} bytes, and wrote {right} before", run.bytes);
        (run.bytes == right).then_some(()).ok_or_else(why)
    }
}
fn ends_well(status: RecordStatus) -> Result<(), String> {
    let why = || format!("it ends with {status:?}");
    (status == RecordStatus::Exited(0))
        .then_some(())
        .ok_or_else(why)
}

/// All the runs of one program on one side, the fastest first.
pub struct Times([Duration; TURNS]);
impl Times {
    pub fn new(mut all: [Duration; TURNS]) -> Times {
        all.sort();
        Times(all)
    }
    pub fn median(&self) -> Duration {
        let half = TURNS / 2;
        (self.0[half - 1] + self.0[half]) / 2
    }
    /// How many times as long as the fastest the slowest took.
    fn spread(&self) -> f64 {
        let [fastest, .., slowest] = self.0;
        slowest.as_secs_f64() / fastest.as_secs_f64()
    }
}
/// With the spread, because a median alone doesn't say how much it is worth.
impl fmt::Display for Times {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [fastest, .., slowest] = self.0;
        let median = self.median();
        write!(f, "{median:.3?}, from {fastest:.3?} to {slowest:.3?}")
    }
}

/// With so many it takes a little longer than [`LEAST`] in Docker, if the time goes with the rounds. It has a fifth to spare,
/// and is rounded up to a number that is easy to read.
fn enough(rounds: Rounds, docker: &Times) -> Rounds {
    let more = 1.2 * LEAST.as_secs_f64() / docker.median().as_secs_f64();
    let want = (f64::from(rounds.0) * more).ceil() as u32;
    let step = 10u32.pow(want.max(1).ilog10().saturating_sub(1));
    Rounds(want.div_ceil(step).saturating_mul(step))
}
/// How many times Docker's time carrick took, and why that can't close a slice.
pub fn judge(carrick: &Times, docker: &Times, rounds: Option<Rounds>) -> (f64, Result<(), String>) {
    let ratio = carrick.median().as_secs_f64() / docker.median().as_secs_f64();
    let sides = [("in Docker", docker), ("on carrick", carrick)];
    let uneven = sides.into_iter().find(|(_, its)| its.spread() > UNEVEN);
    let verdict = if docker.median() < LEAST {
        let short = format!("it takes less than {LEAST:?} in Docker");
        Err(match rounds {
            None => short,
            Some(asked) => {
                let Rounds(enough) = enough(asked, docker);
                format!("{short} with {} rounds. {enough} would do", asked.0)
            }
        })
    } else if let Some((side, its)) = uneven.filter(|_| !wrong!(AnUnevenRunCounts)) {
        Err(format!(
            "its slowest turn {side} took {:.2} times as long as its fastest, so something else ran here. {UNEVEN} is the most",
            its.spread()
        ))
    } else if ratio > MOST {
        Err(format!("it takes more than {MOST} times as long"))
    } else {
        Ok(())
    };
    (ratio, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(millis: [u64; TURNS]) -> Times {
        Times::new(millis.map(Duration::from_millis))
    }
    #[test]
    fn the_median_is_what_counts() {
        let docker = times([1300, 1360, 1490, 1200, 1000, 1400, 1450, 1460, 1470, 1010]);
        assert_eq!(docker.median(), Duration::from_millis(1380));
        assert_eq!(docker.to_string(), "1.380s, from 1.000s to 1.490s");
        let verdict = |median| judge(&times([median; TURNS]), &docker, None);
        assert_eq!(verdict(2760), (2.0, Ok(())));
        assert_eq!(verdict(1380), (1.0, Ok(())));
        let (ratio, verdict) = verdict(2761);
        assert!(ratio > 2.0);
        assert_eq!(verdict, Err("it takes more than 2 times as long".into()));
    }
    /// The median hardly moves if some turns take long. But then nobody knows what the others would have taken alone.
    #[test]
    fn an_uneven_run_is_no_measure() {
        let steady = times([1000; TURNS]);
        let one_takes = |millis| {
            let mut all = [1000; TURNS];
            all[3] = millis;
            times(all)
        };
        assert_eq!(judge(&one_takes(1500), &one_takes(1500), None).1, Ok(()));
        let says = |side: &str| {
            Err(format!(
                "its slowest turn {side} took 1.60 times as long as its fastest, so something else ran here. 1.5 is the most"
            ))
        };
        assert_eq!(judge(&steady, &one_takes(1600), None).1, says("in Docker"));
        assert_eq!(judge(&one_takes(1600), &steady, None).1, says("on carrick"));
    }
    /// The two texts of the review of #4761: the second run did 57,755 rounds less, and wrote as many bytes.
    #[test]
    fn fewer_rounds_with_as_many_bytes_arent_the_same() {
        const WHOLE: &str = "times that the byte came back: 300000\nthe child ended with 7\n";
        const LESS: &str = "times that the byte came back: 242245\nthe child ended with 0\n";
        assert_eq!(LESS.len(), WHOLE.len());
        let right = Right::new(WHOLE.into());
        let well = RecordStatus::Exited(0);
        assert_eq!(right.is(well, WHOLE.as_bytes()), Ok(()));
        let why = right.is(well, LESS.as_bytes());
        let first = r#"line 1 is "times that the byte came back: 242245\n", and in Docker it is "times that the byte came back: 300000\n""#;
        assert_eq!(why, Err(first.into()));
        let why = right.is(well, &WHOLE.as_bytes()[..38]);
        let second = r#"line 2 is "nothing more", and in Docker it is "the child ended with 7\n""#;
        assert_eq!(why, Err(second.into()));
        let why = right.is(RecordStatus::Exited(1), WHOLE.as_bytes());
        assert_eq!(why, Err("it ends with Exited(1)".into()));
    }
    #[test]
    fn docker_does_the_same_each_time() {
        let right = Right::new(b"seven\n\n".into());
        let run = |status, bytes| Run {
            took: Duration::ZERO,
            cpu: Duration::ZERO,
            status,
            bytes,
        };
        let is = |status, bytes| right.is_as_long(&run(status, bytes));
        assert_eq!(is(RecordStatus::Exited(0), 7), Ok(()));
        let less = "it writes 6 bytes, and wrote 7 before";
        assert_eq!(is(RecordStatus::Exited(0), 6), Err(less.into()));
        let killed = "it ends with Signalled(9)";
        assert_eq!(is(RecordStatus::Signalled(9), 7), Err(killed.into()));
    }
    #[test]
    fn a_program_that_ends_at_once_is_no_measure() {
        let (carrick, docker) = (times([500; TURNS]), times([999; TURNS]));
        let short = Err("it takes less than 1s in Docker".into());
        assert_eq!(judge(&carrick, &docker, None).1, short);
        assert_eq!(judge(&carrick, &times([1000; TURNS]), None).1, Ok(()));
    }
    #[test]
    fn a_short_one_says_how_many_rounds_would_do() {
        let says = |millis, asked| {
            let docker = times([millis; TURNS]);
            judge(&docker, &docker, Some(Rounds(asked))).1
        };
        let short = |what: &str| {
            Err(format!(
                "it takes less than 1s in Docker with {what} would do"
            ))
        };
        assert_eq!(says(400, 15_000), short("15000 rounds. 45000"));
        // 54,054.05 of them would take 1.2 seconds.
        assert_eq!(says(999, 45_000), short("45000 rounds. 55000"));
        assert_eq!(says(600, 3), short("3 rounds. 6"));
        assert_eq!(
            says(1, 4_000_000_000),
            short("4000000000 rounds. 4294967295")
        );
        assert_eq!(says(1000, 45_000), Ok(()));
    }
    /// Whoever names one wants to know about that one, and hears no more.
    #[test]
    fn only_all_of_them_close_a_slice() {
        let all = Asked::new(Vec::new());
        assert_eq!(all.programs(), TIMED);
        assert_eq!(all.missing(), NOT_TIMED_YET);
        let one = Asked::new(TIMED[..1].to_vec());
        assert_eq!(one.programs(), TIMED[..1]);
        assert!(one.missing().is_empty());
        let is_timed = |name: &str| TIMED.iter().any(|timed| timed.program == name);
        assert!(!NOT_TIMED_YET.iter().any(|(name, _)| is_timed(name)));
    }
    #[test]
    fn a_run_says_four_things() {
        let run = |status, bytes| {
            Some(Run {
                took: Duration::from_nanos(5_118_344_875),
                cpu: Duration::from_nanos(6_000_000_001),
                status,
                bytes,
            })
        };
        let read = Run::read("5118344875 6000000001 0 92000000\n");
        assert_eq!(read, run(RecordStatus::Exited(0), 92_000_000));
        let read = Run::read("5118344875 6000000001 1792 19\n");
        assert_eq!(read, run(RecordStatus::Exited(7), 19));
        let read = Run::read("5118344875 6000000001 11 0\n");
        assert_eq!(read, run(RecordStatus::Signalled(11), 0));
        for wrong in [
            "",
            "\n",
            "1 1 0\n",
            "1 1 0 0",
            "1 1 0 0 0\n",
            "x 1 0 0\n",
            "1 x 0 0\n",
            "-1 1 0 0\n",
        ] {
            assert_eq!(Run::read(wrong), None, "{wrong:?}");
        }
    }
}
