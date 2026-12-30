//! What `look-cost` makes of its times: how much more a program takes while somebody asks its machine's CPUs where they are.
use carrick_wire::wrong;
use std::{
    collections::VecDeque,
    fmt,
    io::{self, ErrorKind, Read},
    time::{Duration, Instant},
};

/// How often a second every CPU is asked. With 0 nobody looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rate(pub u32);
impl Rate {
    /// A look at an idle CPU takes about 28 µs of an M4. With many more than this a CPU is asked again before it can have answered.
    pub const MOST: Rate = Rate(10_000);
    /// `99,499`, and 0 before them, because every rate is compared with no looks.
    pub fn all(text: &str) -> Result<Vec<Rate>, String> {
        let mut all = vec![Rate(0)];
        for one in text.split(',') {
            let rate = Rate(one.parse().map_err(|why| format!("{one:?}: {why}"))?);
            if rate > Rate::MOST {
                let Rate(most) = Rate::MOST;
                return Err(format!("{one}: at most {most} looks a second"));
            }
            // A 0 too: that one is there already.
            if all.contains(&rate) {
                return Err(format!("{one}: each rate once, and 0 is always there"));
            }
            all.push(rate)
        }
        Ok(all)
    }
}
/// How often each rate has its turn. With fewer than 5 the range is so narrow that it often leaves out 0, and that would look like a difference.
///
/// Bare: a count of turns.
pub fn turns(text: &str) -> Result<usize, String> {
    let turns: usize = text.parse().map_err(|why| format!("{text:?}: {why}"))?;
    if turns < 5 {
        return Err(format!(
            "{text}: at least 5 turns, or chance looks like a difference"
        ));
    }
    Ok(turns)
}
/// When the next round is due.
pub struct Beat {
    every: Duration,
    next: Instant,
}
impl Beat {
    /// The first one is due after one period. `None` for [`Rate`] 0, and for one that's above [`Rate::MOST`].
    pub fn new(rate: Rate, now: Instant) -> Option<Beat> {
        let some = (Rate(1)..=Rate::MOST).contains(&rate);
        let every = some.then(|| Duration::from_secs(1) / rate.0)?;
        Some(Beat {
            every,
            next: now + every,
        })
    }
    /// How long to wait from now on, and how many rounds were due before now and have been missed. Nobody makes up for those.
    ///
    /// Bare: a count of rounds.
    pub fn wait(&mut self, now: Instant) -> (Duration, u64) {
        let mut missed = 0;
        while self.next < now {
            self.next += self.every;
            missed += 1
        }
        let wait = self.next - now;
        self.next += self.every;
        (wait, missed)
    }
}

/// What whoever asks hears while a program runs. Each may come at any time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// The program has been loaded, and runs from now on.
    ItBegins,
    /// The next round is due.
    TimeIsUp,
    /// The program is over. Or it never began, and never will.
    ItIsOver,
}
/// And what it does then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Waits,
    AsksOnce,
    /// Nobody has asked while the program ran. So there is this one round, and it says nothing about the program.
    AsksAfterItsEnd,
    Stops,
}
/// When all CPUs are asked in one run of a program: from its beginning on, whenever [`Beat`] says so, until its end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Turns {
    #[default]
    NotBegun,
    /// It runs, and nobody has asked yet.
    Runs,
    HasAsked,
    Over,
}
impl Turns {
    pub fn hears(&mut self, what: Heard) -> Next {
        let (then, next) = match (*self, what) {
            (Turns::Over, _) | (Turns::NotBegun | Turns::HasAsked, Heard::ItIsOver) => {
                (Turns::Over, Next::Stops)
            }
            (Turns::NotBegun, Heard::ItBegins) => (Turns::Runs, Next::Waits),
            // What a CPU does while the program is still being loaded isn't the program's.
            (Turns::NotBegun, Heard::TimeIsUp) => (Turns::NotBegun, Next::Waits),
            (Turns::Runs | Turns::HasAsked, Heard::ItBegins) => (*self, Next::Waits),
            (Turns::Runs | Turns::HasAsked, Heard::TimeIsUp) => (Turns::HasAsked, Next::AsksOnce),
            (Turns::Runs, Heard::ItIsOver) if wrong!(ARoundAfterItsEndIsLikeAnyOther) => {
                (Turns::Over, Next::AsksOnce)
            }
            (Turns::Runs, Heard::ItIsOver) => (Turns::Over, Next::AsksAfterItsEnd),
        };
        *self = then;
        next
    }
}
/// What somebody wrote, but only the end of it was kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wrote {
    /// Bare: a count of bytes, of all that came.
    pub bytes: u64,
    /// Bare: nobody has looked whether it is text.
    pub last: Vec<u8>,
}
impl Wrote {
    /// Bare: a count of bytes.
    pub fn left_out(&self) -> u64 {
        self.bytes.saturating_sub(self.last.len() as u64)
    }
}
/// Reads all of it until its end, however much that is, so whoever writes never finds the pipe closed. Only the last bytes are kept.
///
/// Bare: `most` is a count of bytes.
pub fn reads_all(mut from: impl Read, most: usize) -> io::Result<Wrote> {
    let mut last = VecDeque::new();
    let mut bytes = 0u64;
    let mut some = [0; 1 << 14];
    loop {
        let came = match from.read(&mut some) {
            Ok(0) => break,
            Ok(len) => some.get(..len).unwrap_or(&some),
            Err(why) if why.kind() == ErrorKind::Interrupted => continue,
            Err(why) => return Err(why),
        };
        bytes = bytes.saturating_add(came.len() as u64);
        last.extend(came);
        last.drain(..last.len().saturating_sub(most));
        if wrong!(WhoeverReadsHasEnough) && last.len() == most {
            break;
        }
    }
    let last = last.into();
    Ok(Wrote { bytes, last })
}

/// What became of the questions in one run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looks {
    /// How many questions there were, one for each CPU each time.
    pub asked: u64,
    pub in_a_program: u64,
    pub in_the_kernel: u64,
    /// The backend itself said that the CPU slept. On a Mac it can't: such a CPU is in the kernel.
    pub idle: u64,
    pub late: u64,
    /// The CPU wasn't there, or the host refused.
    pub failed: u64,
    /// So many rounds were due while the asker itself was held up. Nobody was asked in those.
    pub left_out: u64,
}
impl Looks {
    pub fn answered(&self) -> u64 {
        self.in_a_program + self.in_the_kernel + self.idle
    }
    /// Each question has one end, or the tracer loses some without a word.
    pub fn all_ended(&self) -> bool {
        self.asked == self.answered() + self.late + self.failed
    }
    fn and(self, other: Looks) -> Looks {
        Looks {
            asked: self.asked + other.asked,
            in_a_program: self.in_a_program + other.in_a_program,
            in_the_kernel: self.in_the_kernel + other.in_the_kernel,
            idle: self.idle + other.idle,
            late: self.late + other.late,
            failed: self.failed + other.failed,
            left_out: self.left_out + other.left_out,
        }
    }
}
/// One run of the program, on a machine of its own.
#[derive(Clone, Copy, Debug)]
pub struct Ran {
    pub took: Duration,
    /// Of all threads of this process, the machine's CPUs too.
    pub cpu: Duration,
    /// How often a CPU came back from the guest. A look is one of them.
    pub exits: u64,
    pub looks: Looks,
}

/// Some numbers in their order. Bare: shares, or microseconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Spread {
    pub least: f64,
    pub median: f64,
    pub most: f64,
}
impl Spread {
    /// `None` without a number.
    pub fn of(numbers: impl IntoIterator<Item = f64>) -> Option<Spread> {
        let mut all: Vec<f64> = numbers.into_iter().collect();
        all.sort_by(f64::total_cmp);
        let half = all.len() / 2;
        let median = match all.len() % 2 {
            0 => (all.get(half.checked_sub(1)?)? + all[half]) / 2.0,
            _ => all[half],
        };
        Some(Spread {
            least: *all.first()?,
            median,
            most: *all.last()?,
        })
    }
}
/// As shares of 100.
impl fmt::Display for Spread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [least, median, most] = [self.least, self.median, self.most].map(|n| 100.0 * n);
        write!(f, "{median:+.1} % ({least:+.1} to {most:+.1})")
    }
}

/// The order of one turn: each turn begins with the next rate. So whatever a host does slower and slower hits all of them.
pub fn order(rates: &[Rate], turn: usize) -> impl Iterator<Item = Rate> {
    let from = turn.checked_rem(rates.len()).unwrap_or(0);
    let (last, first) = rates.split_at(from);
    first.iter().chain(last).copied()
}

/// What this rate cost, against the same turns without looks.
pub struct Cost {
    rate: Rate,
    took: Spread,
    cpu: Spread,
    /// Longer, as a share, each turn against itself. A host that is slow for one turn is slow for both.
    longer: Spread,
    /// So much of one CPU of the host, all the time. Not a share of what the program had: an idle machine has next to nothing.
    more_cpu: Spread,
    /// In microseconds of this process's CPU time, for each look at one CPU.
    each: Option<Spread>,
    exits: Spread,
    looks: Looks,
}
impl Cost {
    /// Both have a run for each turn, in the order of the turns. `None` without a turn.
    pub fn new(rate: Rate, without: &[Ran], with: &[Ran]) -> Option<Cost> {
        let turns = || without.iter().zip(with);
        let longer = turns()
            .map(|(without, with)| with.took.as_secs_f64() / without.took.as_secs_f64() - 1.0);
        let more = |without: &Ran, with: &Ran| with.cpu.as_secs_f64() - without.cpu.as_secs_f64();
        let more_cpu = turns().map(|(without, with)| more(without, with) / with.took.as_secs_f64());
        let each = turns().filter(|(_, with)| with.looks.answered() > 0);
        let each =
            each.map(|(without, with)| 1e6 * more(without, with) / with.looks.answered() as f64);
        Some(Cost {
            rate,
            took: Spread::of(with.iter().map(|ran| ran.took.as_secs_f64()))?,
            cpu: Spread::of(with.iter().map(|ran| ran.cpu.as_secs_f64()))?,
            longer: Spread::of(longer)?,
            more_cpu: Spread::of(more_cpu)?,
            each: Spread::of(each),
            exits: Spread::of(with.iter().map(|ran| ran.exits as f64))?,
            looks: (with.iter()).fold(Looks::default(), |all, ran| all.and(ran.looks)),
        })
    }
    /// What the columns are. A table for people, and `|` between its fields for a program.
    pub const COLUMNS: &str = "| program | looks a second | s | longer | CPU s | more CPU, of one | µs of CPU for each look at a CPU | exits | asked | in a program | in the kernel | idle | late | failed | left out |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|";
    pub fn line(&self, program: &str) -> String {
        let Looks {
            asked,
            in_a_program,
            in_the_kernel,
            idle,
            late,
            failed,
            left_out,
        } = self.looks;
        let each = self.each.map_or("-".into(), |each| {
            let Spread {
                least,
                median,
                most,
            } = each;
            format!("{median:.1} ({least:.1} to {most:.1})")
        });
        let (longer, more_cpu) = match self.rate {
            Rate(0) => ("-".into(), "-".into()),
            _ => (self.longer.to_string(), self.more_cpu.to_string()),
        };
        format!(
            "| {program} | {} | {:.3} | {longer} | {:.3} | {more_cpu} | {each} | {:.0} | {asked} | {in_a_program} | {in_the_kernel} | {idle} | {late} | {failed} | {left_out} |",
            self.rate.0, self.took.median, self.cpu.median, self.exits.median
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every number is another one, and none is 0. So no two can change places, and nobody can forget one. `answered` is a multiple of 10.
    fn ran(took: u64, cpu: u64, answered: u64) -> Ran {
        Ran {
            took: Duration::from_millis(took),
            cpu: Duration::from_millis(cpu),
            exits: 7,
            looks: Looks {
                asked: answered + 11,
                in_a_program: answered / 10,
                in_the_kernel: answered / 10 * 6,
                idle: answered / 10 * 3,
                late: 4,
                failed: 7,
                left_out: 2,
            },
        }
    }

    /// In the second turn the host is twice as slow for both. That costs no look anything.
    #[test]
    fn each_turn_is_compared_with_itself() {
        let without = [ran(1000, 2000, 0), ran(2000, 4000, 0), ran(1000, 2000, 0)];
        let with = [
            ran(1100, 2010, 100),
            ran(2200, 4010, 100),
            ran(1300, 2010, 100),
        ];
        let cost = Cost::new(Rate(99), &without, &with).unwrap();
        let line = cost.line("forks");
        assert!(line.contains("| +10.0 % (+10.0 to +30.0) |"), "{line}");
        // 10 ms more, in 1.1, 2.2 and 1.3 seconds.
        assert!(line.contains("| +0.8 % (+0.5 to +0.9) |"), "{line}");
        assert!(line.contains("| 100.0 (100.0 to 100.0) |"), "{line}");
        assert!(
            line.ends_with("| 7 | 333 | 30 | 180 | 90 | 12 | 21 | 6 |"),
            "{line}"
        );
        let columns = |line: &str| line.matches('|').count();
        let heads = Cost::COLUMNS.lines().map(columns);
        assert_eq!(heads.collect::<Vec<_>>(), [columns(&line); 2]);
        assert!(Cost::new(Rate(99), &[], &[]).is_none());
    }
    /// Next to nothing without looks, and 28 ms in a second with them: that's 2.8 % of a CPU, and not 28 times as much as before.
    #[test]
    fn an_idle_machine_has_a_sensible_share() {
        let cost = Cost::new(Rate(99), &[ran(1000, 1, 0)], &[ran(1000, 29, 1000)]).unwrap();
        let line = cost.line("idle=1");
        assert!(line.contains("| +2.8 % (+2.8 to +2.8) |"), "{line}");
    }
    #[test]
    fn the_median_of_two_is_between_them() {
        assert_eq!(Spread::of([]), None);
        let two = Spread::of([3.0, 1.0]).unwrap();
        assert_eq!([two.least, two.median, two.most], [1.0, 2.0, 3.0]);
    }
    #[test]
    fn each_rate_comes_first_once() {
        let rates = [0, 99, 499].map(Rate);
        let turn = |turn| order(&rates, turn).map(|Rate(n)| n).collect::<Vec<_>>();
        let all = [0, 1, 2, 3].map(turn);
        assert_eq!(
            all,
            [[0, 99, 499], [99, 499, 0], [499, 0, 99], [0, 99, 499]]
        );
    }
    #[test]
    fn a_question_without_an_end_shows() {
        let mut looks = ran(1, 1, 50).looks;
        assert_eq!(looks.answered(), 50, "each kind of answer counts");
        assert!(looks.all_ended());
        looks.asked += 1;
        assert!(!looks.all_ended());
    }
    #[test]
    fn what_says_nothing_is_refused() {
        let all = |text| Rate::all(text).ok();
        assert_eq!(all("499,99"), Some([0, 499, 99].map(Rate).to_vec()));
        assert_eq!(all("10000"), Some([0, 10_000].map(Rate).to_vec()));
        for wrong in ["99,99", "0", "10001", "4294967295", "", "99,", "-1"] {
            assert_eq!(all(wrong), None, "{wrong:?}");
        }
        assert_eq!(turns("5"), Ok(5));
        for wrong in ["4", "1", "0", "", "-5"] {
            assert!(turns(wrong).is_err(), "{wrong:?} turns");
        }
    }
    /// What whoever asks does for these, one after the other.
    fn does(heard: &[Heard]) -> Vec<Next> {
        let mut turns = Turns::default();
        heard.iter().map(|what| turns.hears(*what)).collect()
    }
    /// The program ends before a round is due, just when it is, after it, and it never begins. No clock is in it.
    #[test]
    fn a_round_after_the_end_is_no_round_of_the_program() {
        use {Heard::*, Next::*};
        assert_eq!(does(&[ItBegins, ItIsOver]), [Waits, AsksAfterItsEnd]);
        // Both at once: one of them is heard first.
        assert_eq!(
            does(&[ItBegins, ItIsOver, TimeIsUp]),
            [Waits, AsksAfterItsEnd, Stops]
        );
        assert_eq!(
            does(&[ItBegins, TimeIsUp, ItIsOver]),
            [Waits, AsksOnce, Stops]
        );
        assert_eq!(
            does(&[ItBegins, TimeIsUp, TimeIsUp, ItIsOver, TimeIsUp]),
            [Waits, AsksOnce, AsksOnce, Stops, Stops]
        );
        // Nobody asks while it is being loaded, or if that fails.
        assert_eq!(
            does(&[TimeIsUp, ItBegins, ItIsOver]),
            [Waits, Waits, AsksAfterItsEnd]
        );
        assert_eq!(does(&[ItIsOver, TimeIsUp]), [Stops, Stops]);
        assert_eq!(does(&[TimeIsUp, ItIsOver]), [Waits, Stops]);
    }
    /// It writes far more than anybody keeps, in pieces of every size.
    #[test]
    fn all_is_read_and_the_end_is_kept() {
        struct Pieces<'a>(&'a [u8], usize);
        impl Read for Pieces<'_> {
            fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
                self.1 += 1;
                if self.1.is_multiple_of(5) {
                    return Err(ErrorKind::Interrupted.into());
                }
                let len = to.len().min(self.1);
                self.0.read(&mut to[..len])
            }
        }
        let all: Vec<u8> = (0..100_000u32).map(|n| (n % 251) as u8).collect();
        for (len, most) in [(0, 10), (9, 10), (10, 10), (11, 10), (100_000, 4096)] {
            let wrote = &all[..len];
            let read = reads_all(Pieces(wrote, 0), most).expect("it can be read");
            assert_eq!(read.bytes, len as u64, "all of it is read");
            let kept = len.min(most);
            assert_eq!(read.last, wrote[len - kept..], "its end is kept");
            assert_eq!(read.left_out(), (len - kept) as u64);
        }
    }
    /// The asker is held up for ten periods. It leaves out ten rounds, and keeps its time.
    #[test]
    fn each_round_that_was_missed_counts() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let ms = Duration::from_millis;
        assert!(Beat::new(Rate(0), start).is_none());
        let mut beat = Beat::new(Rate(100), start).expect("it's a rate");
        assert_eq!(beat.wait(at(0)), (ms(10), 0));
        assert_eq!(beat.wait(at(12)), (ms(8), 0));
        // Those of 30 to 120 ms.
        assert_eq!(beat.wait(at(125)), (ms(5), 10));
        assert_eq!(beat.wait(at(140)), (ms(0), 0), "just in time");
    }
}
