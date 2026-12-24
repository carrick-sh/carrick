//! What `against-docker` makes of its times: D7's rule for closing a slice.
use crate::{native::RecordStatus, programs::Rounds};
use std::{fmt, os::unix::process::ExitStatusExt, process::ExitStatus, time::Duration};

/// How often each program runs on each side.
pub const TURNS: usize = 10;
/// A program that ends sooner in Docker says more about how it starts than about what it does.
const LEAST: Duration = Duration::from_secs(1);
/// So many times Docker's time may carrick take.
const MOST: f64 = 2.0;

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
    let verdict = if docker.median() < LEAST {
        let short = format!("it takes less than {LEAST:?} in Docker");
        Err(match rounds {
            None => short,
            Some(asked) => {
                let Rounds(enough) = enough(asked, docker);
                format!("{short} with {} rounds. {enough} would do", asked.0)
            }
        })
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
        // One that took very long says nothing about the program, and neither does one that was lucky.
        let docker = times([1300, 1100, 9000, 1200, 1000, 1400, 1500, 1600, 1700, 10]);
        assert_eq!(docker.median(), Duration::from_millis(1350));
        assert_eq!(docker.to_string(), "1.350s, from 10.000ms to 9.000s");
        let verdict = |median| judge(&times([median; TURNS]), &docker, None);
        assert_eq!(verdict(2700), (2.0, Ok(())));
        assert_eq!(verdict(1350), (1.0, Ok(())));
        let (ratio, verdict) = verdict(2701);
        assert!(ratio > 2.0);
        assert_eq!(verdict, Err("it takes more than 2 times as long".into()));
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
