//! What `against-docker` makes of its times: D7's rule for closing a slice.
use crate::{
    cpus::{Taken, TwoCpus, counted},
    native::RecordStatus,
    programs::{NOT_TIMED_YET, Rounds, Starts, TIMED, TargetArch, Timed},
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
        self.missing_of(not_timed_yet())
    }
    fn missing_of(
        &self,
        not_yet: impl Iterator<Item = (&'static str, &'static str)>,
    ) -> Vec<(&'static str, &'static str)> {
        match self {
            Asked::All if !wrong!(NobodyMissesAProgram) => not_yet.collect(),
            Asked::All | Asked::These(_) => Vec::new(),
        }
    }
}
/// The programs of [`NOT_TIMED_YET`].
pub fn not_timed_yet() -> impl Iterator<Item = (&'static str, &'static str)> {
    let finished = wrong!(AFinishedOneIsntTimed).then_some(("hello", "it says nothing"));
    NOT_TIMED_YET.iter().copied().chain(finished)
}

/// Of carrick's machine. The largest of [`TIMED`] has 512 MiB in use.
pub const MEMORY: u64 = 1 << 30;
/// How often each program runs on each side.
pub const TURNS: usize = 10;
/// A program that ends sooner in Docker says more about how it starts than about what it does.
const LEAST: Duration = Duration::from_secs(1);
/// Fixed idle rest before `first-touch-later`: once per fresh carrick machine and once per Docker container.
pub const LATER_REST: Duration = Duration::from_millis(50);
/// So many times Docker's time may carrick take under D7's 2x limit.
const MOST: u32 = 2;
/// A limit on carrick's time as a multiple of Docker's, in tenths (e.g. `Ratio::tenths(28)` is 2.8x).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratio(u32);
impl Ratio {
    pub const fn whole(times: u32) -> Ratio {
        Ratio(times * 10)
    }
    pub const fn tenths(tenths: u32) -> Ratio {
        Ratio(tenths)
    }
    fn exceeds(self, carrick: Duration, docker: Duration) -> bool {
        carrick.as_nanos() * 10 > docker.as_nanos() * u128::from(self.0)
    }
    fn within(self, carrick: Duration, docker: Duration) -> bool {
        !self.exceeds(carrick, docker)
    }
}
impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_multiple_of(10) {
            write!(f, "{}", self.0 / 10)
        } else {
            write!(f, "{}.{}", self.0 / 10, self.0 % 10)
        }
    }
}
/// What a row is checked against: D7's 2x Docker limit, a per-CPU regression watch for a brand-new
/// machine's `first-touch`, or unwatched (printed without a verdict until a steady baseline exists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// D7's 2x Docker limit (for running machines and full programs).
    Limit(Ratio),
    /// Watch for a brand-new machine's `first-touch`: no 2x limit, but still fails if a run gets
    /// worse than the recorded baseline (`was`), with different wording ("WORSE THAN IT WAS").
    Watch {
        most: Ratio,
        /// Baseline measurement that `most` comes from, so whoever makes brand-new first-touch
        /// faster tightens `most` too.
        was: Ratio,
        /// Host CPU and date where `was` was measured.
        source: &'static str,
    },
    /// Printed without a verdict (no steady baseline exists yet on this CPU; #5138).
    Unwatched { why: &'static str },
}
impl Rule {
    /// D7's 2x Docker limit.
    pub const DOCKER_2X: Rule = Rule::Limit(Ratio::whole(MOST));
    /// Per-CPU brand-new machine `first-touch` rule (#4821, #5138; owner decision, 26 December 2026):
    /// - arm64: 2.8x for 64 MiB (from 2.4x) and 3.8x for 512 MiB (from 3.3x), measured on an M4,
    ///   26 December 2026.
    /// - x86-64: no limit yet (printed without a verdict; VM runs varied 1.7x..4.0x across passes,
    ///   see #5138; a limit follows once a steady measurement exists).
    pub fn for_first_touch(mib: u32, arch: TargetArch) -> Rule {
        match arch {
            TargetArch::Aarch64 if mib <= 64 => Rule::Watch {
                most: Ratio::tenths(28),
                was: Ratio::tenths(24),
                source: "an M4, 26 December 2026",
            },
            TargetArch::Aarch64 => Rule::Watch {
                most: Ratio::tenths(38),
                was: Ratio::tenths(33),
                source: "an M4, 26 December 2026",
            },
            TargetArch::X86_64 => Rule::Unwatched {
                why: "no watch limit on x86-64 yet: brand-new runs varied across passes on a VM (#5138); a limit follows once a steady measurement exists",
            },
        }
    }
}

/// One run of a program, from its start until all of its output was read and it had ended. Or as many as are in a turn, one after the
/// other: what they took and wrote together, how the last one ended, and what was taken from the first start to the last end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub took: Duration,
    /// How long CPUs were busy for it meanwhile. With more than one of them this may be longer.
    pub cpu: Duration,
    pub status: RecordStatus,
    /// To its standard output.
    pub bytes: u64,
    /// What it could have had of its two CPUs meanwhile, and didn't get. Nobody knows that for carrick on a Mac.
    pub taken: Option<Taken>,
}
/// What Docker's Linux does with huge pages. A program there that has touched much memory forks many times as fast with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HugePages {
    pub setting: Setting,
    /// How many it has handed out during a run. Others may have got some of them.
    pub given: u64,
}
/// Who gets them, by `/sys/kernel/mm/transparent_hugepage/enabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Always,
    /// Only a program that asks for them, and `forks` doesn't.
    WhoeverAsks,
    Never,
}
impl Setting {
    /// The word in brackets is the one that holds. A Linux without huge pages has no such file, and nobody gets any there either.
    fn read(line: &str) -> Option<Setting> {
        let word = line.split_ascii_whitespace();
        let mut word = word.filter_map(|word| {
            if wrong!(TheFirstWordIsTheSetting) {
                return Some(word);
            }
            word.strip_prefix('[')?.strip_suffix(']')
        });
        match (word.next(), line) {
            (Some("always"), _) => Some(Setting::Always),
            (Some("madvise"), _) => Some(Setting::WhoeverAsks),
            (Some("never"), _) | (None, "") => Some(Setting::Never),
            _ => None,
        }
    }
}
/// From so many MiB in use on, a program is judged only beside huge pages. They decide how long `forks` takes in Docker then.
/// `rewrite` hardly gains by them, because its writes split them in the first round. It has the same rule, so that one setting holds
/// for all.
pub const HUGE_FROM: u32 = 64;
/// Why Docker's side is slower than it could be with this setting. Nothing, if the program has little memory in use.
pub fn has_small_pages(timed: &Timed, setting: Setting) -> Option<String> {
    if timed.in_use() < HUGE_FROM {
        return None;
    }
    let who = match setting {
        Setting::Always => return None,
        _ if wrong!(SmallPagesAreFastEnough) => return None,
        Setting::WhoeverAsks => "only to a program that asks for them",
        Setting::Never => "to nobody",
    };
    Some(format!(
        "Docker's Linux gives huge pages {who}, and without them a fork with much memory in use takes many times as long. So carrick \
         may look good beside it. That Linux has to say [always] in /sys/kernel/mm/transparent_hugepage/enabled"
    ))
}
/// The same for all of its runs. With the right setting there may still be no huge page left. If its Linux gave it enough of them
/// in one run at least, all is well: good has to hold against the fastest.
fn had_small_pages(timed: &Timed, runs: &[HugePages; TURNS]) -> Option<String> {
    if let Some(why) = runs
        .iter()
        .find_map(|run| has_small_pages(timed, run.setting))
    {
        return Some(why);
    }
    // Each has 2 MiB. If the memory doesn't begin where one does, both ends of it have small pages, and one huge page fewer fits. More
    // may not be missing: with half of them, a fork with 64 MiB took ten times as long as with all.
    let all = Some(timed.in_use()).filter(|&mib| mib >= HUGE_FROM)? / 2;
    let most = runs.iter().map(|run| run.given).max()? / u64::from(timed.starts.0);
    (most + 1 < u64::from(all) && !wrong!(NobodyCountsTheHugePages)).then(|| {
        format!(
            "Docker's Linux handed out {most} huge pages at most for a start, and this memory fills {all}. No more than one may be missing"
        )
    })
}
/// A run in Docker, as `times` says it. Its own type, so that nobody takes one side for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InDocker {
    pub run: Run,
    pub huge: HugePages,
}
impl InDocker {
    /// From what `programs/times.rs` says, on these two CPUs.
    pub fn read(words: &str, two: &TwoCpus) -> Option<InDocker> {
        let (words, rest) = words.split_once('\n')?;
        let (setting, looks) = rest.split_once('\n')?;
        // Both looks begin with the line for all CPUs together.
        let (before, after) = looks.split_at(looks.rfind("cpu  ")?);
        let mut words = words.split(' ');
        let took = Duration::from_nanos(words.next()?.parse().ok()?);
        let cpu = Duration::from_nanos(words.next()?.parse().ok()?);
        let status = ExitStatus::from_raw(words.next()?.parse().ok()?);
        let bytes = words.next()?.parse().ok()?;
        let huge = HugePages {
            given: words.next()?.parse().ok()?,
            setting: Setting::read(setting)?,
        };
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
            taken: Some(two.taken(&counted(before)?, &counted(after)?, cpu)?),
        };
        words.next().is_none().then_some(InDocker { run, huge })
    }
}
/// Pre-touched zero-frame stock present on carrick when touching began, in 4 KiB pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockAtStart {
    pub median_pages: u64,
    pub least_pages: u64,
    pub most_pages: u64,
}
impl StockAtStart {
    /// Summarizes one sample per start in a turn.
    pub fn of(pages: &[u64]) -> Option<StockAtStart> {
        if pages.is_empty() {
            return None;
        }
        let mut sorted = pages.to_vec();
        sorted.sort_unstable();
        let half = sorted.len() / 2;
        let median_pages = if sorted.len().is_multiple_of(2) {
            sorted[half - 1].midpoint(sorted[half])
        } else {
            sorted[half]
        };
        Some(StockAtStart {
            median_pages,
            least_pages: sorted[0],
            most_pages: *sorted.last()?,
        })
    }
    /// Summarizes all turns together: median of turn medians, and overall spread.
    pub fn of_turns(turns: &[StockAtStart; TURNS]) -> StockAtStart {
        let mut medians = turns.map(|turn| turn.median_pages);
        medians.sort_unstable();
        let half = TURNS / 2;
        let median_pages = medians[half - 1].midpoint(medians[half]);
        let least_pages = turns.iter().map(|turn| turn.least_pages).min().unwrap_or(0);
        let most_pages = turns.iter().map(|turn| turn.most_pages).max().unwrap_or(0);
        StockAtStart {
            median_pages,
            least_pages,
            most_pages,
        }
    }
}
impl fmt::Display for StockAtStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const PAGES_PER_MIB: f64 = 256.0;
        let full = carrick_mem::STOCK_FLOOR.0 as f64 / PAGES_PER_MIB;
        let median = self.median_pages as f64 / PAGES_PER_MIB;
        let least = self.least_pages as f64 / PAGES_PER_MIB;
        let most = self.most_pages as f64 / PAGES_PER_MIB;
        if self.least_pages == self.most_pages {
            write!(f, "{median:.1} of {full:.1} MiB")
        } else {
            write!(
                f,
                "{median:.1} of {full:.1} MiB, from {least:.1} to {most:.1} MiB"
            )
        }
    }
}
/// A run on carrick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnCarrick {
    pub run: Run,
    /// How often the host didn't let a CPU of the machine run, and it was tried again: `carrick::Machine::entry_refusals`.
    pub refused: u64,
    /// 2 MiB transparent huge pages standing behind carrick's guest RAM on Linux (from `/proc/self/smaps`, outside the timer).
    pub huge_pages: Option<u64>,
    /// Stock present right before touching began, for `first-touch-later`.
    pub stock: Option<StockAtStart>,
}
/// One run on each side, one right after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    pub docker: InDocker,
    pub carrick: OnCarrick,
}
impl fmt::Display for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let OnCarrick {
            run,
            refused,
            huge_pages,
            stock,
        } = self.carrick;
        let InDocker { run: docker, huge } = self.docker;
        write!(f, "Docker {}, {} huge pages, ", Took(docker), huge.given)?;
        write!(f, "carrick {}", Took(run))?;
        if let Some(huge) = huge_pages {
            write!(f, ", {huge} huge pages")?;
        }
        if let Some(stock) = stock
            && !wrong!(LaterTouchHidesStock)
        {
            write!(f, ", stock {stock}")?;
        }
        if refused > 0 {
            write!(f, ". The host refused to run a CPU {refused} times")?
        }
        Ok(())
    }
}
struct Took(Run);
impl fmt::Display for Took {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.3?}", self.0.took)?;
        let Some(Taken { others, stolen }) = self.0.taken else {
            return Ok(());
        };
        write!(f, " (others had {others:.2?}, stolen {stolen:.2?})")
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
    pub fn is_as_long(&self, run: &Run, starts: Starts) -> Result<(), String> {
        ends_well(run.status)?;
        let right = self.0.len() as u64 * u64::from(starts.0);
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
    taken: Option<Times>,
    /// No turn would have been faster than this if nobody had taken time from it.
    least: Duration,
}
impl Side {
    fn new(runs: [Run; TURNS]) -> Side {
        let taken = runs.map(|run| run.taken.map(|taken| taken.all()));
        let known = taken.iter().all(Option::is_some);
        let alone = |run: Run| {
            let taken = run.taken.filter(|_| !wrong!(NobodyMissesWhatWasTaken));
            run.took.saturating_sub(taken.unwrap_or_default().all())
        };
        Side {
            took: Times::new(runs.map(|run| run.took)),
            cpu: Times::new(runs.map(|run| run.cpu)),
            taken: known.then(|| Times::new(taken.map(Option::unwrap_or_default))),
            least: Times::new(runs.map(alone)).fastest(),
        }
    }
}
/// What became of one program.
pub struct Judged {
    docker: Side,
    carrick: Side,
    stock: Option<StockAtStart>,
    rule: Rule,
    pub answer: Answer,
    /// For people.
    why: String,
}
/// What the first touch of a program's memory took on both sides, and what is left for its rounds.
///
/// It is in the program's time, which has an answer of its own, because whoever runs the program waits for all of it. But the more
/// rounds, the less of it shows there. So it's judged by itself too (#4821).
pub struct FirstTouch {
    judged: Judged,
    /// What the medians of the whole program have more: Docker's, and carrick's.
    rounds: [Duration; 2],
}
impl Judged {
    /// Nobody calls carrick good if Docker's side was slower than it could be. Too slow is too slow all the same.
    #[must_use]
    pub fn beside_huge_pages(self, timed: &Timed, turns: &[Turn; TURNS]) -> Judged {
        match had_small_pages(timed, &turns.map(|turn| turn.docker.huge)) {
            Some(why) if self.answer == Answer::Good => Judged {
                answer: Answer::NoMeasure,
                why,
                ..self
            },
            _ => self,
        }
    }
    /// These are the turns of its [`Timed::first_touch`], and in each of them it has started many times.
    /// Brand-new `first-touch` uses [`Rule::for_first_touch`] for `arch` instead of the 2x limit;
    /// the 2x limit holds for an already-running machine (`first-touch-later-each`).
    pub fn first_touch(
        &self,
        timed: &Timed,
        turns: &[Turn; TURNS],
        arch: TargetArch,
    ) -> FirstTouch {
        let rule = Rule::for_first_touch(timed.in_use(), arch);
        let judged = judge_with(turns, None, rule).beside_huge_pages(timed, turns);
        let sides = [
            (&self.docker, &judged.docker),
            (&self.carrick, &judged.carrick),
        ];
        let rounds = sides.map(|(whole, all)| {
            let touch = if wrong!(TheFirstTouchStaysIn) {
                Duration::ZERO
            } else {
                all.took.median() / timed.starts.0
            };
            whole.took.median().saturating_sub(touch)
        });
        FirstTouch { judged, rounds }
    }
}
impl FirstTouch {
    /// Verdict to include in [`Answer::of_all`], or `None` on CPUs where brand-new `first-touch` is
    /// printed without a watch limit yet ([`Rule::Unwatched`]).
    pub fn verdict(&self) -> Option<Answer> {
        match self.judged.rule {
            Rule::Unwatched { .. } => None,
            Rule::Limit(_) | Rule::Watch { .. } => Some(self.judged.answer),
        }
    }
}
impl fmt::Display for FirstTouch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [docker, carrick] = self.rounds;
        let times = if docker.is_zero() {
            "nobody knows how many".to_owned()
        } else {
            format!("{:.2}", carrick.as_secs_f64() / docker.as_secs_f64())
        };
        writeln!(f, "{}", self.judged)?;
        write!(
            f,
            "  The rounds alone, by the medians: {docker:.3?} in Docker and {carrick:.3?} on carrick, {times} times"
        )
    }
}

/// D7 wants the median ratio to be 2 at most. But if the turns differ much, a median may say something else the next time. So the
/// turns themselves have to settle it:
///
/// - **Good:** even carrick's slowest turn took at most twice as long as Docker's fastest would have alone. Then so do the medians.
/// - **Too slow:** even carrick's fastest would have taken more than twice as long alone as Docker's slowest took. Then so do the
///   medians.
/// - **No measure:** anything else. The next run may say one or the other.
///
/// *Alone* is the time that a turn took without all that others took from it. If something runs beside all turns, it may slow
/// one side more than the other, and all turns agree on a wrong answer: Linux shares the CPUs out among groups, and Docker's
/// containers are in one of their own. A turn can't have waited longer for a CPU than others had one. So whoever gains by that has to do
/// without all of it.
///
/// So the noise may be as large as it likes if carrick is far from the limit, and has to be small if it is near. A limit for the
/// noise alone refuses the first, and believes a wrong median in the second.
pub fn judge(turns: &[Turn; TURNS], rounds: Option<Rounds>) -> Judged {
    judge_with(turns, rounds, Rule::DOCKER_2X)
}
/// Same as [`judge`], with an explicit [`Rule`] (D7's 2x limit or a brand-new `first-touch` watch).
pub fn judge_with(turns: &[Turn; TURNS], rounds: Option<Rounds>, rule: Rule) -> Judged {
    let docker = Side::new(turns.map(|turn| turn.docker.run));
    let carrick = Side::new(turns.map(|turn| turn.carrick.run));
    let (docker, carrick) = if wrong!(TheSidesAreSwapped) {
        (carrick, docker)
    } else {
        (docker, carrick)
    };
    let stock = (!wrong!(LaterTouchHidesStock))
        .then(|| {
            let mut each = [StockAtStart {
                median_pages: 0,
                least_pages: 0,
                most_pages: 0,
            }; TURNS];
            for (slot, turn) in each.iter_mut().zip(turns) {
                *slot = turn.carrick.stock?;
            }
            Some(StockAtStart::of_turns(&each))
        })
        .flatten();
    let (answer, why) = compare(&docker, &carrick, rounds, rule);
    Judged {
        docker,
        carrick,
        stock,
        rule,
        answer,
        why,
    }
}
fn compare(
    Side {
        took: docker,
        least: docker_alone,
        ..
    }: &Side,
    Side {
        took: carrick,
        least: carrick_alone,
        ..
    }: &Side,
    rounds: Option<Rounds>,
    rule: Rule,
) -> (Answer, String) {
    if let Rule::Unwatched { why } = rule {
        return (Answer::Good, why.into());
    }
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
    if docker_alone.is_zero() {
        let why = "others had the CPUs for as long as a whole turn in Docker";
        return (Answer::NoMeasure, why.into());
    }
    if matches!(rule, Rule::Watch { .. }) && wrong!(FirstTouchWatchIgnored) {
        return (Answer::Good, "watch ignored".into());
    }
    let limit = match rule {
        Rule::Limit(most) | Rule::Watch { most, .. } => most,
        Rule::Unwatched { .. } => unreachable!("handled above"),
    };
    let times = |carrick: Duration, docker: Duration| carrick.as_secs_f64() / docker.as_secs_f64();
    let least = times(*carrick_alone, docker.slowest());
    let most = times(carrick.slowest(), *docker_alone);
    if wrong!(AnUnevenRunCounts) {
        let good = limit.within(carrick.median(), docker.median());
        let answer = if good { Answer::Good } else { Answer::TooSlow };
        return (answer, "the medians say so".into());
    }
    if limit.within(carrick.slowest(), *docker_alone) {
        let why = match rule {
            Rule::Limit(_) => {
                format!("no turn took more than {most:.2} times as long as one in Docker alone")
            }
            Rule::Watch {
                most: watch,
                was,
                source,
            } => format!(
                "no turn took more than {most:.2} times as long as one in Docker alone (watch {watch}x, from {was}x on {source})"
            ),
            Rule::Unwatched { .. } => unreachable!("handled above"),
        };
        (Answer::Good, why)
    } else if limit.exceeds(*carrick_alone, docker.slowest()) {
        let why = match rule {
            Rule::Limit(_) => {
                format!("each turn alone took at least {least:.2} times as long as one in Docker")
            }
            Rule::Watch {
                most: watch,
                was,
                source,
            } => format!(
                "each turn alone took at least {least:.2} times as long as one in Docker (watch {watch}x, from {was}x on {source})"
            ),
            Rule::Unwatched { .. } => unreachable!("handled above"),
        };
        (Answer::TooSlow, why)
    } else {
        let why = match rule {
            Rule::Limit(limit) => format!(
                "a turn alone took between {least:.2} and {most:.2} times as long as one in Docker alone, and {limit} is the limit"
            ),
            Rule::Watch {
                most: watch,
                was,
                source,
            } => format!(
                "a turn alone took between {least:.2} and {most:.2} times as long as one in Docker alone, and {watch} is the watch (from {was}x on {source})"
            ),
            Rule::Unwatched { .. } => unreachable!("handled above"),
        };
        (Answer::NoMeasure, why)
    }
}
impl fmt::Display for Judged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (docker, carrick) = (&self.docker, &self.carrick);
        let ratio = carrick.took.median().as_secs_f64() / docker.took.median().as_secs_f64();
        writeln!(f, "  Docker:  {}", docker.took)?;
        if let Some(stock) = self.stock {
            writeln!(f, "  carrick: {} (stock at start: {stock})", carrick.took)?;
        } else {
            writeln!(f, "  carrick: {}", carrick.took)?;
        }
        writeln!(f, "  {ratio:.2} times Docker's median")?;
        writeln!(f, "  CPU time in Docker:  {}", docker.cpu)?;
        writeln!(f, "  CPU time on carrick: {}", carrick.cpu)?;
        match (&docker.taken, &carrick.taken) {
            (Some(docker), Some(carrick)) => {
                writeln!(f, "  CPU time that Docker didn't get: {docker}")?;
                writeln!(f, "  CPU time that carrick didn't get: {carrick}")?
            }
            // On a Mac. Docker's Linux knows only what happens in its own virtual machine.
            _ => writeln!(
                f,
                "  Nobody has measured what this host took from Docker or from carrick"
            )?,
        }
        match (self.rule, self.answer) {
            (Rule::Unwatched { why }, _) => write!(f, "  (no verdict: {why})"),
            (Rule::Watch { .. }, Answer::TooSlow) => write!(f, "  WORSE THAN IT WAS: {}", self.why),
            _ => write!(f, "  {}: {}", self.answer, self.why),
        }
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
    use crate::programs::Runs;
    use crate::{alone::alone, folder::Folder};
    use std::collections::BTreeSet;

    fn times(millis: [u64; TURNS]) -> Times {
        Times::new(millis.map(Duration::from_millis))
    }
    fn side(millis: [u64; TURNS]) -> Side {
        Side::new(millis.map(run))
    }
    fn on_carrick(run: Run) -> OnCarrick {
        OnCarrick {
            run,
            refused: 0,
            huge_pages: None,
            stock: None,
        }
    }
    fn run(millis: u64) -> Run {
        Run {
            took: Duration::from_millis(millis),
            cpu: Duration::from_millis(2 * millis),
            status: RecordStatus::Exited(0),
            bytes: 7,
            taken: Some(Taken::default()),
        }
    }
    fn in_docker(run: Run) -> InDocker {
        InDocker {
            run,
            huge: HugePages {
                setting: Setting::Always,
                given: 32,
            },
        }
    }
    /// Others had so much of that.
    fn disturbed(took: u64, others: u64) -> Run {
        let others = Duration::from_millis(others);
        let stolen = Duration::ZERO;
        Run {
            taken: Some(Taken { others, stolen }),
            ..run(took)
        }
    }
    #[test]
    fn a_median_with_its_spread() {
        let docker = times([1300, 1360, 1490, 1200, 1000, 1400, 1450, 1460, 1470, 1010]);
        assert_eq!(docker.median(), Duration::from_millis(1380));
        assert_eq!(docker.to_string(), "1.380s, from 1.000s to 1.490s");
    }
    fn answer(docker: [u64; TURNS], carrick: [u64; TURNS]) -> Answer {
        compare(&side(docker), &side(carrick), None, Rule::DOCKER_2X).0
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
        let (_, why) = compare(&side([1000; TURNS]), &side(one_fast), None, Rule::DOCKER_2X);
        let range = "a turn alone took between 2.00 and 2.50 times as long as one in Docker alone, and 2 is the limit";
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
    /// Something runs beside all turns, and slows only one side down. The turns agree with each other, and the answer would be wrong.
    #[test]
    fn a_steady_load_makes_nobody_good() {
        let answer = |docker: Run, carrick: Run| {
            let sides = (Side::new([docker; TURNS]), Side::new([carrick; TURNS]));
            compare(&sides.0, &sides.1, None, Rule::DOCKER_2X).0
        };
        let slowed = disturbed(1500, 500);
        assert_eq!(
            answer(slowed, run(2900)),
            Answer::NoMeasure,
            "Docker lost time"
        );
        assert_eq!(answer(slowed, run(2000)), Answer::Good);
        assert_eq!(answer(slowed, run(3001)), Answer::TooSlow);
        // carrick lost it.
        let slowed = disturbed(3000, 1000);
        assert_eq!(answer(run(1000), slowed), Answer::NoMeasure);
        assert_eq!(answer(run(1000), disturbed(3000, 999)), Answer::TooSlow);
        assert_eq!(answer(run(1500), slowed), Answer::Good);
        // The host of a virtual machine had it, and nobody in there.
        let stolen = Run {
            taken: Some(Taken {
                others: Duration::ZERO,
                stolen: Duration::from_millis(500),
            }),
            ..run(1500)
        };
        assert_eq!(
            answer(stolen, run(2900)),
            Answer::NoMeasure,
            "it was stolen"
        );
        assert_eq!(answer(stolen, run(2000)), Answer::Good);
        // More than there was, because there are two CPUs.
        let all = Side::new([disturbed(1000, 1900); TURNS]);
        let why = "others had the CPUs for as long as a whole turn in Docker";
        let (answer, says) = compare(&all, &side([10; TURNS]), None, Rule::DOCKER_2X);
        assert_eq!((answer, says.as_str()), (Answer::NoMeasure, why));
    }
    #[test]
    fn a_turn_says_what_was_taken() {
        let turn = Turn {
            docker: in_docker(disturbed(1500, 250)),
            carrick: on_carrick(Run {
                taken: None,
                ..run(2000)
            }),
        };
        let says =
            "Docker 1.500s (others had 250.00ms, stolen 0.00ns), 32 huge pages, carrick 2.000s";
        assert_eq!(turn.to_string(), says);
        let refused = OnCarrick {
            refused: 3,
            ..turn.carrick
        };
        let turn = Turn {
            carrick: refused,
            ..turn
        };
        let more = format!("{says}. The host refused to run a CPU 3 times");
        assert_eq!(turn.to_string(), more);
        let with_huge = Turn {
            carrick: OnCarrick {
                huge_pages: Some(32),
                ..turn.carrick
            },
            ..turn
        };
        assert_eq!(
            with_huge.to_string(),
            "Docker 1.500s (others had 250.00ms, stolen 0.00ns), 32 huge pages, carrick 2.000s, 32 huge pages. The host refused to run a CPU 3 times"
        );
        let says = judge(&[turn; TURNS], None).to_string();
        assert!(
            says.contains("Nobody has measured what this host took from Docker or from carrick"),
            "{says}"
        );
    }
    /// As the tool does it, from the runs to the code that it ends with.
    #[test]
    fn each_side_is_who_it_is() {
        let ends = |docker, carrick| {
            let mut order = Vec::new();
            let (docker, carrick) = (|| in_docker(run(docker)), || on_carrick(run(carrick)));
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
  CPU time that Docker didn't get: 0.000ns, from 0.000ns to 0.000ns
  CPU time that carrick didn't get: 0.000ns, from 0.000ns to 0.000ns
  TOO SLOW: each turn alone took at least 3.00 times as long as one in Docker"
        );
        let (code, says) = ends(3000, 1000);
        assert_eq!(code, 0, "carrick is faster:\n{says}");
        assert!(says.contains("\n  carrick: 1.000s,"), "{says}");
        assert!(says.ends_with(
            "\n  GOOD: no turn took more than 0.33 times as long as one in Docker alone"
        ));
    }
    #[test]
    fn a_setting_is_the_word_in_brackets() {
        let is = |line, setting| assert_eq!(Setting::read(line), setting, "{line:?}");
        is("[always] madvise never", Some(Setting::Always));
        is("always [madvise] never", Some(Setting::WhoeverAsks));
        is("always madvise [never]", Some(Setting::Never));
        // A Linux that was built without them.
        is("", Some(Setting::Never));
        is("always madvise never", None);
    }
    /// `rewrite` has 64 MiB by itself, and nobody tells it so.
    #[test]
    fn whoever_has_much_in_use_needs_huge_pages() {
        let need = TIMED
            .iter()
            .filter(|timed| has_small_pages(timed, Setting::Never).is_some());
        let need: Vec<_> = need.map(|timed| timed.name).collect();
        let want = [
            "forks-64-mib",
            "forks-64-mib-written",
            "forks-64-mib-written-beside",
            "forks-512-mib",
            "rewrite",
            "forks-64-mib-read",
        ];
        assert_eq!(need, want, "who needs huge pages");
    }
    /// The review of #4925: Linux without huge pages needs 20 times as long for a fork with 64 MiB, and then even the fork that #4800
    /// is about would be good.
    #[test]
    fn without_huge_pages_nobody_is_good() {
        let says = |mib, setting, given: [u64; 2], carrick| {
            let mut turns = [Turn {
                docker: in_docker(run(1000)),
                carrick: on_carrick(run(carrick)),
            }; TURNS];
            for (turn, given) in turns.iter_mut().zip(given.into_iter().cycle()) {
                turn.docker.huge = HugePages { setting, given };
            }
            let timed = Timed {
                name: "any",
                runs: Runs::Ours {
                    program: "any",
                    brings: &[],
                },
                rounds: None,
                memory: None,
                takes: mib,
                starts: Starts(1),
            };
            let judged = judge(&turns, None).beside_huge_pages(&timed, &turns);
            (judged.answer, judged.why)
        };
        let answer = |mib, setting, given, carrick| says(mib, setting, given, carrick).0;
        use Setting::*;
        assert_eq!(answer(64, Always, [32, 32], 500), Answer::Good);
        // Nobody aligns the memory, so one of them may be missing.
        assert_eq!(answer(64, Always, [31, 0], 500), Answer::Good);
        for given in [30, 16] {
            let some = answer(64, Always, [given, 0], 500);
            assert_eq!(some, Answer::NoMeasure, "{given} of 32");
        }
        assert_eq!(answer(512, Always, [255, 0], 500), Answer::Good);
        assert_eq!(answer(512, Always, [254, 0], 500), Answer::NoMeasure);
        let (few, why) = says(64, Always, [3, 0], 500);
        assert_eq!(few, Answer::NoMeasure, "hardly any were left");
        assert!(why.contains(" 3 huge pages at most"), "{why}");
        for setting in [WhoeverAsks, Never] {
            // Somebody else has got these.
            let small = answer(64, setting, [32, 32], 500);
            assert_eq!(small, Answer::NoMeasure, "{setting:?}");
            assert_eq!(answer(512, setting, [0, 0], 2001), Answer::TooSlow);
            assert_eq!(answer(1, setting, [0, 0], 500), Answer::Good);
        }
    }
    /// 10,000 forks with 64 MiB. All starts of a turn together take this many milliseconds in Docker and on carrick.
    #[test]
    fn the_first_touch_is_said_by_itself() {
        let turns = |docker, carrick| {
            let mut docker = in_docker(run(docker));
            docker.huge.given = 320 * 32;
            [Turn {
                docker,
                carrick: on_carrick(run(carrick)),
            }; TURNS]
        };
        let timed = TIMED.iter().find(|timed| timed.name == "forks-64-mib");
        let timed = timed.and_then(Timed::first_touch).expect("it has memory");
        assert_eq!(timed.starts, Starts(320));
        let whole = judge(&turns(4650, 2470), Some(Rounds(10_000)));
        assert_eq!(whole.answer, Answer::Good);
        let touch = |docker, carrick| {
            whole.first_touch(&timed, &turns(docker, carrick), TargetArch::Aarch64)
        };
        let slow = touch(3200, 23_680);
        assert_eq!(
            slow.to_string(),
            "  Docker:  3.200s, from 3.200s to 3.200s
  carrick: 23.680s, from 23.680s to 23.680s
  7.40 times Docker's median
  CPU time in Docker:  6.400s, from 6.400s to 6.400s
  CPU time on carrick: 47.360s, from 47.360s to 47.360s
  CPU time that Docker didn't get: 0.000ns, from 0.000ns to 0.000ns
  CPU time that carrick didn't get: 0.000ns, from 0.000ns to 0.000ns
  WORSE THAN IT WAS: each turn alone took at least 7.40 times as long as one in Docker (watch 2.8x, from 2.4x on an M4, 26 December 2026)
  The rounds alone, by the medians: 4.640s in Docker and 2.396s on carrick, 0.52 times"
        );
        assert_eq!(slow.verdict(), Some(Answer::TooSlow));
        assert_eq!(touch(3200, 6400).verdict(), Some(Answer::Good));
        assert_eq!(
            touch(900, 900).verdict(),
            Some(Answer::NoMeasure),
            "too short"
        );
        // With so few rounds the noise is larger than they are.
        let says = touch(1_504_000, 800_000).to_string();
        assert!(
            says.ends_with("0.000ns in Docker and 0.000ns on carrick, nobody knows how many times")
        );
    }
    /// Brand-new machine `first-touch` loses the 2x limit: arm64 watches against getting worse
    /// than the M4 baseline (2.8x from 2.4x for 64 MiB, 3.8x from 3.3x for 512 MiB, failing with
    /// `Answer::TooSlow` and "WORSE THAN IT WAS"), while x86-64 prints without a verdict until a
    /// steady baseline exists (#4821, #5138).
    #[test]
    fn first_touch_watch_keeps_brand_new_machines_from_getting_worse() {
        let turns = |docker, carrick, huge_given| {
            let mut docker = in_docker(run(docker));
            docker.huge.given = huge_given;
            [Turn {
                docker,
                carrick: on_carrick(run(carrick)),
            }; TURNS]
        };
        let t64 = TIMED
            .iter()
            .find(|timed| timed.name == "forks-64-mib")
            .and_then(Timed::first_touch)
            .expect("64 MiB has first-touch");
        let t512 = TIMED
            .iter()
            .find(|timed| timed.name == "forks-512-mib")
            .and_then(Timed::first_touch)
            .expect("512 MiB has first-touch");
        let whole64 = judge(&turns(4650, 2470, 320 * 32), Some(Rounds(10_000)));
        let whole512 = judge(&turns(4650, 2470, 40 * 256), Some(Rounds(6_000)));

        // Current M4 brand-new medians (2.4x for 64 MiB, 3.3x for 512 MiB) pass the arm64 watch.
        assert_eq!(
            whole64
                .first_touch(&t64, &turns(3_200, 7_680, 320 * 32), TargetArch::Aarch64)
                .verdict(),
            Some(Answer::Good),
            "64 MiB brand-new first-touch at 2.4x must pass the watch"
        );
        assert_eq!(
            whole64
                .first_touch(&t64, &turns(3_200, 8_960, 320 * 32), TargetArch::Aarch64)
                .verdict(),
            Some(Answer::Good),
            "64 MiB brand-new first-touch at 2.8x watch must pass"
        );
        let worse64 =
            whole64.first_touch(&t64, &turns(3_200, 8_961, 320 * 32), TargetArch::Aarch64);
        assert_eq!(
            worse64.verdict(),
            Some(Answer::TooSlow),
            "brand-new first-touch watch must refuse regressions above 2.8x for 64 MiB"
        );
        let worse64_msg = worse64.to_string();
        assert!(
            worse64_msg.contains("WORSE THAN IT WAS:")
                && worse64_msg.contains("watch 2.8x, from 2.4x on an M4, 26 December 2026"),
            "watch failure wording must say WORSE THAN IT WAS and cite baseline:\n{worse64_msg}"
        );
        assert_eq!(
            whole512
                .first_touch(&t512, &turns(3_200, 10_560, 40 * 256), TargetArch::Aarch64)
                .verdict(),
            Some(Answer::Good),
            "512 MiB brand-new first-touch at 3.3x must pass the watch"
        );
        assert_eq!(
            whole512
                .first_touch(&t512, &turns(3_200, 12_160, 40 * 256), TargetArch::Aarch64)
                .verdict(),
            Some(Answer::Good),
            "512 MiB brand-new first-touch at 3.8x watch must pass"
        );
        let worse512 =
            whole512.first_touch(&t512, &turns(3_200, 12_161, 40 * 256), TargetArch::Aarch64);
        assert_eq!(
            worse512.verdict(),
            Some(Answer::TooSlow),
            "brand-new first-touch watch must refuse regressions above 3.8x for 512 MiB"
        );
        let worse512_msg = worse512.to_string();
        assert!(
            worse512_msg.contains("WORSE THAN IT WAS:")
                && worse512_msg.contains("watch 3.8x, from 3.3x on an M4, 26 December 2026"),
            "512 MiB watch failure wording must say WORSE THAN IT WAS and cite baseline:\n{worse512_msg}"
        );
        // Uneven run straddling the 64 MiB watch prints the watch, not "2 is the limit".
        let mut uneven = turns(1_000, 2_700, 320 * 32);
        uneven[4].carrick.run = run(2_900);
        let msg = whole64
            .first_touch(&t64, &uneven, TargetArch::Aarch64)
            .to_string();
        assert!(
            msg.contains("and 2.8 is the watch (from 2.4x on an M4, 26 December 2026)"),
            "watch NoMeasure message should print the watch threshold and baseline:\n{msg}"
        );
        // x86-64 has no watch limit yet: print the row without a verdict and say why in one line.
        let x86 = whole512.first_touch(&t512, &turns(3_200, 12_800, 40 * 256), TargetArch::X86_64);
        assert_eq!(
            x86.verdict(),
            None,
            "x86-64 brand-new first-touch must not fail without a steady baseline"
        );
        let x86_msg = x86.to_string();
        assert!(
            x86_msg.contains("(no verdict: no watch limit on x86-64 yet:"),
            "x86-64 brand-new first-touch should say why there is no verdict:\n{x86_msg}"
        );
    }
    #[test]
    fn first_touch_later_reports_stock_beside_time() {
        assert_eq!(LATER_REST, Duration::from_millis(50));
        let full = format!("{:.1}", carrick_mem::STOCK_FLOOR.0 as f64 / 256.0);
        let stock = StockAtStart::of(&[7_680, 8_192, 8_192, 8_192]).expect("non-empty");
        assert_eq!(
            stock.to_string(),
            format!("32.0 of {full} MiB, from 30.0 to 32.0 MiB")
        );
        let steady = StockAtStart::of(&[8_192; 40]).expect("non-empty");
        assert_eq!(steady.to_string(), format!("32.0 of {full} MiB"));
        let make = |docker_ms, carrick_ms, huge_given| {
            let mut docker = in_docker(run(docker_ms));
            docker.huge.given = huge_given;
            [Turn {
                docker,
                carrick: OnCarrick {
                    run: run(carrick_ms),
                    refused: 0,
                    huge_pages: None,
                    stock: Some(stock),
                },
            }; TURNS]
        };
        let later64 = TIMED
            .iter()
            .find(|timed| timed.name == "forks-64-mib")
            .and_then(Timed::first_touch_later)
            .expect("64 MiB has first-touch-later");
        assert_eq!(later64.starts, Starts(320));
        let turns = make(1_400, 1_800, 320 * 32);
        assert!(
            turns[0].to_string().contains(&format!(
                ", stock 32.0 of {full} MiB, from 30.0 to 32.0 MiB"
            )),
            "turn omits stock: {}",
            turns[0]
        );
        let good = judge(&turns, None).beside_huge_pages(&later64, &turns);
        assert_eq!(good.answer, Answer::Good);
        let text = good.to_string();
        assert!(
            text.contains(&format!(
                "(stock at start: 32.0 of {full} MiB, from 30.0 to 32.0 MiB)"
            )),
            "summary omits stock beside carrick's time:\n{text}"
        );
        let slow_turns = make(1_400, 2_801, 320 * 32);
        let slow = judge(&slow_turns, None).beside_huge_pages(&later64, &slow_turns);
        assert_eq!(slow.answer, Answer::TooSlow);
        // The 1 s Docker floor still holds.
        let short_turns = make(900, 900, 320 * 32);
        assert_eq!(
            judge(&short_turns, None)
                .beside_huge_pages(&later64, &short_turns)
                .answer,
            Answer::NoMeasure
        );
        // Huge pages are still enforced for 64 MiB.
        let small_pages = make(1_400, 1_800, 320 * 16);
        assert_eq!(
            judge(&small_pages, None)
                .beside_huge_pages(&later64, &small_pages)
                .answer,
            Answer::NoMeasure
        );
        // Both first-touch (watch) and first-touch-later-each (2x limit) feed Answer::of_all.
        assert_eq!(
            Answer::of_all(&[Answer::Good, slow.answer]),
            Answer::TooSlow
        );
    }
    #[test]
    fn each_goes_first_as_often() {
        let order = std::cell::RefCell::new(String::new());
        let (docker, carrick) = (in_docker(run(1000)), on_carrick(run(1000)));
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
    /// In a process of its own. If another test starts a program just when the lock is given back, that has the open file too,
    /// until it becomes the program.
    #[test]
    fn only_one_times_at_once() {
        alone("times::tests::only_one_times_at_once", one_after_the_other)
    }
    fn one_after_the_other() {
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
        let together = |status, bytes, starts| {
            let all = Run {
                status,
                bytes,
                ..run(0)
            };
            right.is_as_long(&all, Starts(starts))
        };
        let is = |status, bytes| together(status, bytes, 1);
        assert_eq!(is(RecordStatus::Exited(0), 7), Ok(()));
        let less = "it writes 6 bytes, and wrote 7 before";
        assert_eq!(is(RecordStatus::Exited(0), 6), Err(less.into()));
        assert_eq!(together(RecordStatus::Exited(0), 21, 3), Ok(()));
        let one_less = "it writes 20 bytes, and wrote 21 before";
        let is_one_less = together(RecordStatus::Exited(0), 20, 3);
        assert_eq!(is_one_less, Err(one_less.into()));
        let killed = "it ends with Signalled(9)";
        assert_eq!(is(RecordStatus::Signalled(9), 7), Err(killed.into()));
    }
    #[test]
    fn a_program_that_ends_at_once_is_no_measure() {
        let says = |docker| {
            compare(
                &side([docker; TURNS]),
                &side([500; TURNS]),
                None,
                Rule::DOCKER_2X,
            )
        };
        let short = "it takes less than 1s in Docker".into();
        assert_eq!(says(999), (Answer::NoMeasure, short));
        assert_eq!(says(1000).0, Answer::Good);
    }
    #[test]
    fn a_short_one_says_how_many_rounds_would_do() {
        let says = |millis, asked| {
            let docker = side([millis; TURNS]);
            compare(&docker, &docker, Some(Rounds(asked)), Rule::DOCKER_2X)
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
        // The list may be empty, and then it shows nothing.
        let later = [("later", "it needs a call that carrick lacks")];
        assert_eq!(all.missing_of(later.into_iter()), later);
        let one = Asked::new(TIMED[..1].to_vec());
        assert_eq!(one.programs(), TIMED[..1]);
        assert!(one.missing_of(later.into_iter()).is_empty());
        let is_timed = |name: &str| {
            TIMED
                .iter()
                .any(|timed| timed.ours().is_some_and(|spec| spec.name == name))
        };
        assert!(!NOT_TIMED_YET.iter().any(|(name, _)| is_timed(name)));
    }
    /// Or nobody could ask for the second one.
    #[test]
    fn each_timed_one_has_its_own_name() {
        let names: BTreeSet<_> = TIMED.iter().map(|timed| timed.name).collect();
        assert_eq!(names.len(), TIMED.len());
    }
    #[test]
    fn a_run_says_seven_things() {
        let two = TwoCpus::of_a_virtual_machine();
        // 6.5 seconds of the two CPUs are gone.
        let looks = "cpu  0 0 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 0 0 0 0
cpu  650 0 0 0 0 0 0 7 0 0\ncpu0 500 0 0 0 0 0 0 7 0 0\ncpu1 150 0 0 0 0 0 0 0 0 0\n";
        let read = |words: &str| InDocker::read(&format!("{words}{looks}"), &two);
        let run = |status, bytes| {
            Some(in_docker(Run {
                took: Duration::from_nanos(5_118_344_875),
                cpu: Duration::from_nanos(6_000_000_001),
                status,
                bytes,
                taken: Some(Taken {
                    others: Duration::from_nanos(569_999_999),
                    stolen: Duration::from_millis(70),
                }),
            }))
        };
        assert_eq!(
            InDocker::read("1 1 0 0 32\n[always] never\n", &two),
            None,
            "Linux has counted nothing"
        );
        assert_eq!(
            read("5118344875 6000000001 0 92000000 32\n[always] madvise never\n"),
            run(RecordStatus::Exited(0), 92_000_000)
        );
        assert_eq!(
            read("5118344875 6000000001 1792 19 32\n[always] madvise never\n"),
            run(RecordStatus::Exited(7), 19)
        );
        assert_eq!(
            read("5118344875 6000000001 11 0 32\n[always] madvise never\n"),
            run(RecordStatus::Signalled(11), 0)
        );
        for wrong in [
            "",
            "\n",
            "\n\n",
            "1 1 0 0\n[always]\n",
            "1 1 0 0 0",
            "1 1 0 0 0\n",
            "1 1 0 0 0\nalways\n",
            "1 1 0 0 0\n[inherit]\n",
            "1 1 0 0 0 0\n[always]\n",
            "x 1 0 0 0\n[always]\n",
            "1 x 0 0 0\n[always]\n",
            "-1 1 0 0 0\n[always]\n",
        ] {
            assert_eq!(read(wrong), None, "{wrong:?}");
        }
    }
}
