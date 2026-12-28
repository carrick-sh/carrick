//! What `look-cost` makes of its times: how much more a program takes while somebody asks its machine's CPUs where they are.
use std::{fmt, time::Duration};

/// How often a second every CPU is asked. With 0 nobody looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rate(pub u32);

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
    /// So often the asker came too late for its own time, and left a look out.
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

    fn ran(took: u64, cpu: u64, answered: u64) -> Ran {
        Ran {
            took: Duration::from_millis(took),
            cpu: Duration::from_millis(cpu),
            exits: 7,
            looks: Looks {
                asked: answered + 1,
                in_the_kernel: answered,
                late: 1,
                ..Looks::default()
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
            line.ends_with("| 303 | 0 | 300 | 0 | 3 | 0 | 0 |"),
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
        let mut looks = ran(1, 1, 5).looks;
        assert!(looks.all_ended());
        looks.asked += 1;
        assert!(!looks.all_ended());
    }
}
