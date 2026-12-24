//! What `against-docker` makes of its times: D7's rule for closing a slice.
use crate::{
    native::RecordStatus,
    programs::{NOT_TIMED_YET, Rounds, TIMED, Timed},
};
use carrick_wire::wrong;
use std::{
    array, fmt,
    fs::{File, TryLockError},
    io,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, ExitStatus},
    time::Duration,
};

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
const MOST: u32 = 2;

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

/// A run in Docker, as `times` says it. Its own type, so that nobody takes one side for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InDocker(pub Run);
/// A run on carrick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnCarrick(pub Run);
/// One run on each side, one right after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    pub docker: InDocker,
    pub carrick: OnCarrick,
}
impl fmt::Display for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (docker, carrick) = (self.docker.0.took, self.carrick.0.took);
        write!(f, "Docker {docker:.3?}, carrick {carrick:.3?}")
    }
}
/// All turns. Whoever goes second has a warmer CPU, so each side does that as often as the other.
pub fn by_turns(
    mut in_docker: impl FnMut() -> InDocker,
    mut on_carrick: impl FnMut() -> OnCarrick,
    mut say: impl FnMut(&Turn),
) -> [Turn; TURNS] {
    array::from_fn(|turn| {
        // The fields are filled in the order in which they stand here.
        let turn = if turn.is_multiple_of(2) {
            Turn {
                docker: in_docker(),
                carrick: on_carrick(),
            }
        } else {
            Turn {
                carrick: on_carrick(),
                docker: in_docker(),
            }
        };
        say(&turn);
        turn
    })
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
    pub fn is_as_long(&self, InDocker(run): &InDocker) -> Result<(), String> {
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
    fn fastest(&self) -> Duration {
        let [fastest, ..] = self.0;
        fastest
    }
    fn slowest(&self) -> Duration {
        let [.., slowest] = self.0;
        slowest
    }
}
/// With the spread, because a median alone doesn't say how much it is worth.
impl fmt::Display for Times {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (median, fastest, slowest) = (self.median(), self.fastest(), self.slowest());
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
/// What the tool ends with. If there are several programs, the last of these that one of them got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Answer {
    Good,
    /// Nobody knows. That is no word against carrick, and none for it.
    NoMeasure,
    TooSlow,
}
impl Answer {
    /// For all of them together.
    pub fn of_all(answers: &[Answer]) -> Answer {
        let all = answers.iter().copied();
        let all = if wrong!(OneGoodOneIsEnough) {
            all.min()
        } else {
            all.max()
        };
        // Whoever has timed nothing has no measure.
        all.unwrap_or(Answer::NoMeasure)
    }
    /// A panic ends with 101, and is none of these.
    pub fn code(self) -> u8 {
        match self {
            Answer::Good => 0,
            Answer::TooSlow => 1,
            Answer::NoMeasure => 2,
        }
    }
}
impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Answer::Good => "GOOD",
            Answer::NoMeasure => "NO MEASURE",
            Answer::TooSlow => "TOO SLOW",
        })
    }
}

/// How long one side took, and how long its CPUs were busy.
struct Side {
    took: Times,
    cpu: Times,
}
impl Side {
    fn new(runs: [Run; TURNS]) -> Side {
        Side {
            took: Times::new(runs.map(|run| run.took)),
            cpu: Times::new(runs.map(|run| run.cpu)),
        }
    }
}
/// What became of one program.
pub struct Judged {
    docker: Side,
    carrick: Side,
    pub answer: Answer,
    /// For people.
    why: String,
}
/// D7 wants the median ratio to be 2 at most. But if the turns differ much, a median may say something else the next time. So the
/// turns themselves have to settle it:
///
/// - **Good:** even carrick's slowest turn took at most twice as long as Docker's fastest. Then so do the medians.
/// - **Too slow:** even carrick's fastest took more than twice as long as Docker's slowest. Then so do the medians.
/// - **No measure:** anything else. The next run may say one or the other.
///
/// So the noise may be as large as it likes if carrick is far from the limit, and has to be small if it is near. A limit for the
/// noise alone refuses the first, and believes a wrong median in the second.
pub fn judge(turns: &[Turn; TURNS], rounds: Option<Rounds>) -> Judged {
    let docker = Side::new(turns.map(|turn| turn.docker.0));
    let carrick = Side::new(turns.map(|turn| turn.carrick.0));
    let (docker, carrick) = if wrong!(TheSidesAreSwapped) {
        (carrick, docker)
    } else {
        (docker, carrick)
    };
    let (answer, why) = compare(&docker.took, &carrick.took, rounds);
    Judged {
        docker,
        carrick,
        answer,
        why,
    }
}
fn compare(docker: &Times, carrick: &Times, rounds: Option<Rounds>) -> (Answer, String) {
    if docker.median() < LEAST {
        let short = format!("it takes less than {LEAST:?} in Docker");
        let why = match rounds {
            None => short,
            Some(asked) => {
                let Rounds(enough) = enough(asked, docker);
                format!("{short} with {} rounds. {enough} would do", asked.0)
            }
        };
        return (Answer::NoMeasure, why);
    }
    if carrick.fastest().is_zero() {
        return (Answer::NoMeasure, "no time went by on carrick".into());
    }
    let times = |carrick: Duration, docker: Duration| carrick.as_secs_f64() / docker.as_secs_f64();
    let least = times(carrick.fastest(), docker.slowest());
    let most = times(carrick.slowest(), docker.fastest());
    if wrong!(AnUnevenRunCounts) {
        let good = carrick.median() <= docker.median() * MOST;
        let answer = if good { Answer::Good } else { Answer::TooSlow };
        return (answer, "the medians say so".into());
    }
    if carrick.slowest() <= docker.fastest() * MOST {
        let why = format!("no turn took more than {most:.2} times as long as one in Docker");
        (Answer::Good, why)
    } else if carrick.fastest() > docker.slowest() * MOST {
        let why = format!("each turn took at least {least:.2} times as long as one in Docker");
        (Answer::TooSlow, why)
    } else {
        let why = format!(
            "a turn took between {least:.2} and {most:.2} times as long as one in Docker, and {MOST} is the limit"
        );
        (Answer::NoMeasure, why)
    }
}
impl fmt::Display for Judged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (docker, carrick) = (&self.docker, &self.carrick);
        let ratio = carrick.took.median().as_secs_f64() / docker.took.median().as_secs_f64();
        writeln!(f, "  Docker:  {}", docker.took)?;
        writeln!(f, "  carrick: {}", carrick.took)?;
        writeln!(f, "  {ratio:.2} times Docker's median")?;
        writeln!(f, "  CPU time in Docker:  {}", docker.cpu)?;
        writeln!(f, "  CPU time on carrick: {}", carrick.cpu)?;
        write!(f, "  {}: {}", self.answer, self.why)
    }
}

/// Nobody else times anything on this machine as long as somebody has this. The system takes it back when the process ends,
/// however that happens. The file is empty and stays.
pub struct Alone(#[expect(dead_code, reason = "it is held, and nobody looks at it")] File);
impl Alone {
    /// The same for every user of the machine, and for every copy of this tree.
    pub const PLACE: &str = "/tmp/carrick-against-docker.lock";

    /// It doesn't wait. If somebody else has it, that is an error.
    pub fn new(place: &Path) -> io::Result<Alone> {
        // Another user may lock the file too, and needs no right to write to it.
        let file = match File::open(place) {
            Err(why) if why.kind() == io::ErrorKind::NotFound => {
                File::options().create(true).append(true).open(place)?
            }
            other => other?,
        };
        match file.try_lock() {
            Ok(()) => Ok(Alone(file)),
            Err(TryLockError::WouldBlock) if wrong!(TwoMayTimeAtOnce) => Ok(Alone(file)),
            Err(TryLockError::WouldBlock) => Err(io::Error::other(format!(
                "somebody else is timing on this machine, and has {}",
                place.display()
            ))),
            Err(TryLockError::Error(why)) => Err(why),
        }
    }
}

/// Which carrick this is: the commit of the tree at `root`, and whether anything there isn't as in that commit.
pub fn commit_of(root: &Path) -> io::Result<String> {
    let git = |args: &[&str]| -> io::Result<Option<String>> {
        let ran = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()?;
        let said = String::from_utf8_lossy(&ran.stdout).trim_end().to_owned();
        Ok(ran.status.success().then_some(said))
    };
    // A tree without a history of its own may lie in somebody else's.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let ours = match top {
        Some(top) => Path::new(&top).canonicalize()? == root.canonicalize()?,
        None => false,
    };
    let commit = git(&["rev-parse", "--verify", "HEAD"])?.filter(|_| ours);
    let Some(commit) = commit else {
        return Ok("of an unknown commit, because this tree has no history".into());
    };
    let changes = git(&["status", "--porcelain"])?;
    let changes = changes.ok_or_else(|| io::Error::other("git doesn't say what has changed"))?;
    Ok(if changes.is_empty() || wrong!(NobodySaysWhatChanged) {
        format!("at {commit}, unchanged")
    } else {
        format!("at {commit}, WITH CHANGES:\n{changes}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::Folder;

    fn times(millis: [u64; TURNS]) -> Times {
        Times::new(millis.map(Duration::from_millis))
    }
    fn run(millis: u64) -> Run {
        Run {
            took: Duration::from_millis(millis),
            cpu: Duration::from_millis(2 * millis),
            status: RecordStatus::Exited(0),
            bytes: 7,
        }
    }
    #[test]
    fn a_median_with_its_spread() {
        let docker = times([1300, 1360, 1490, 1200, 1000, 1400, 1450, 1460, 1470, 1010]);
        assert_eq!(docker.median(), Duration::from_millis(1380));
        assert_eq!(docker.to_string(), "1.380s, from 1.000s to 1.490s");
    }
    fn answer(docker: [u64; TURNS], carrick: [u64; TURNS]) -> Answer {
        compare(&times(docker), &times(carrick), None).0
    }
    /// With turns that are all alike it is D7's rule.
    #[test]
    fn at_most_twice_as_long_is_good() {
        let than_a_second = |carrick| answer([1000; TURNS], [carrick; TURNS]);
        assert_eq!(than_a_second(500), Answer::Good);
        assert_eq!(than_a_second(2000), Answer::Good);
        assert_eq!(than_a_second(2001), Answer::TooSlow);
        assert_eq!(than_a_second(0), Answer::NoMeasure);
    }
    /// The first two are the second review's of #4761: the medians say 2.00 and 1.95, and carrick took 3.00 and 2.90 times as long as
    /// Docker once did.
    #[test]
    fn an_uneven_run_is_no_measure() {
        let mut one_fast = [1500; TURNS];
        one_fast[4] = 1000;
        assert_eq!(answer(one_fast, [3000; TURNS]), Answer::NoMeasure);
        let four_fast = [1000, 1490, 1490, 1000, 1490, 1490, 1000, 1490, 1000, 1490];
        assert_eq!(answer(four_fast, [2900; TURNS]), Answer::NoMeasure);
        // The same on the other side.
        let mut one_slow = [1500; TURNS];
        one_slow[4] = 2001;
        assert_eq!(answer([1000; TURNS], one_slow), Answer::NoMeasure);
        // The medians say too slow, and one turn doesn't.
        let mut one_fast = [2500; TURNS];
        one_fast[4] = 2000;
        assert_eq!(answer([1000; TURNS], one_fast), Answer::NoMeasure);
        let (_, why) = compare(&times([1000; TURNS]), &times(one_fast), None);
        let range =
            "a turn took between 2.00 and 2.50 times as long as one in Docker, and 2 is the limit";
        assert_eq!(why, range);
    }
    /// The review's third: something ran beside it, and carrick is so fast that it doesn't matter.
    #[test]
    fn noise_that_decides_nothing_is_no_harm() {
        let mut one_slow = [1000; TURNS];
        one_slow[4] = 9000;
        assert_eq!(answer(one_slow, [500; TURNS]), Answer::Good);
        assert_eq!(answer(one_slow, [18_001; TURNS]), Answer::TooSlow);
    }
    /// As the tool does it, from the runs to the code that it ends with.
    #[test]
    fn each_side_is_who_it_is() {
        let ends = |docker, carrick| {
            let mut order = Vec::new();
            let (docker, carrick) = (|| InDocker(run(docker)), || OnCarrick(run(carrick)));
            let turns = by_turns(docker, carrick, |turn| order.push(turn.to_string()));
            assert_eq!(order.len(), TURNS);
            let judged = judge(&turns, None);
            let code = Answer::of_all(&[judged.answer]).code();
            (code, judged.to_string())
        };
        let (code, says) = ends(1000, 3000);
        assert_eq!(code, 1, "carrick is slower:\n{says}");
        assert_eq!(
            says,
            "  Docker:  1.000s, from 1.000s to 1.000s
  carrick: 3.000s, from 3.000s to 3.000s
  3.00 times Docker's median
  CPU time in Docker:  2.000s, from 2.000s to 2.000s
  CPU time on carrick: 6.000s, from 6.000s to 6.000s
  TOO SLOW: each turn took at least 3.00 times as long as one in Docker"
        );
        let (code, says) = ends(3000, 1000);
        assert_eq!(code, 0, "carrick is faster:\n{says}");
        assert!(says.contains("\n  carrick: 1.000s,"), "{says}");
        assert!(
            says.ends_with("\n  GOOD: no turn took more than 0.33 times as long as one in Docker")
        );
    }
    #[test]
    fn each_goes_first_as_often() {
        let order = std::cell::RefCell::new(String::new());
        let (docker, carrick) = (InDocker(run(1000)), OnCarrick(run(1000)));
        let side = |name| order.borrow_mut().push(name);
        by_turns(
            || {
                side('D');
                docker
            },
            || {
                side('c');
                carrick
            },
            |_| side(' '),
        );
        assert_eq!(order.into_inner(), "Dc cD ".repeat(TURNS / 2));
    }
    #[test]
    fn the_worst_answer_is_the_tools() {
        use Answer::*;
        let code = |answers: &[Answer]| Answer::of_all(answers).code();
        assert_eq!(code(&[Good, Good]), 0);
        assert_eq!(code(&[TooSlow, Good]), 1, "one is too slow");
        assert_eq!(code(&[Good, NoMeasure]), 2, "nobody knows about one");
        assert_eq!(code(&[NoMeasure, TooSlow, Good]), 1);
        assert_eq!(code(&[]), 2);
    }
    #[test]
    fn only_one_times_at_once() {
        let folder = Folder::new("one-times").expect("a folder");
        let place = folder.join("lock");
        let first = Alone::new(&place).expect("nobody has it");
        let second = Alone::new(&place)
            .map(|_| ())
            .map_err(|why| why.to_string());
        let why = second.expect_err("two of them time at once");
        assert!(why.starts_with("somebody else is timing"), "{why}");
        drop(first);
        Alone::new(&place).expect("it's free again");
    }
    #[test]
    fn a_result_names_its_commit() {
        let folder = Folder::new("commit").expect("a folder");
        let git = |args: &[&str]| {
            let who = [
                "-c",
                "user.name=a",
                "-c",
                "user.email=a",
                "-c",
                "commit.gpgsign=false",
            ];
            let mut git = Command::new("git");
            let ran = git.arg("-C").arg(&*folder).args(who).args(args).output();
            let ran = ran.expect("git");
            assert!(ran.status.success(), "{args:?}: {ran:?}");
            String::from_utf8(ran.stdout)
                .expect("text")
                .trim()
                .to_owned()
        };
        let says = || commit_of(&folder).expect("git");
        let unknown = "of an unknown commit, because this tree has no history";
        assert_eq!(says(), unknown);
        git(&["init", "--quiet"]);
        assert_eq!(says(), unknown);
        git(&["commit", "--quiet", "--allow-empty", "--message=one"]);
        let commit = git(&["rev-parse", "HEAD"]);
        assert_eq!(says(), format!("at {commit}, unchanged"));
        std::fs::write(folder.join("new"), "").expect("a file");
        assert_eq!(says(), format!("at {commit}, WITH CHANGES:\n?? new"));
        // It has no history of its own.
        let inside = folder.join("inside");
        std::fs::create_dir(&inside).expect("a folder");
        assert_eq!(commit_of(&inside).expect("git"), unknown);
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
        let is = |status, bytes| {
            right.is_as_long(&InDocker(Run {
                status,
                bytes,
                ..run(0)
            }))
        };
        assert_eq!(is(RecordStatus::Exited(0), 7), Ok(()));
        let less = "it writes 6 bytes, and wrote 7 before";
        assert_eq!(is(RecordStatus::Exited(0), 6), Err(less.into()));
        let killed = "it ends with Signalled(9)";
        assert_eq!(is(RecordStatus::Signalled(9), 7), Err(killed.into()));
    }
    #[test]
    fn a_program_that_ends_at_once_is_no_measure() {
        let says = |docker| compare(&times([docker; TURNS]), &times([500; TURNS]), None);
        let short = "it takes less than 1s in Docker".into();
        assert_eq!(says(999), (Answer::NoMeasure, short));
        assert_eq!(says(1000).0, Answer::Good);
    }
    #[test]
    fn a_short_one_says_how_many_rounds_would_do() {
        let says = |millis, asked| {
            let docker = times([millis; TURNS]);
            compare(&docker, &docker, Some(Rounds(asked)))
        };
        let short = |what: &str| {
            let why = format!("it takes less than 1s in Docker with {what} would do");
            (Answer::NoMeasure, why)
        };
        assert_eq!(says(400, 15_000), short("15000 rounds. 45000"));
        // 54,054.05 of them would take 1.2 seconds.
        assert_eq!(says(999, 45_000), short("45000 rounds. 55000"));
        assert_eq!(says(600, 3), short("3 rounds. 6"));
        assert_eq!(
            says(1, 4_000_000_000),
            short("4000000000 rounds. 4294967295")
        );
        assert_eq!(says(1000, 45_000).0, Answer::Good);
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
