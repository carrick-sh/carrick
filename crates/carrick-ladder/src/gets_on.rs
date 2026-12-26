//! Is a machine stuck, or only slow? The time alone doesn't say that. A busy host may take a machine's CPUs away for long, and there are
//! programs that do the more, the longer that lasts (#5013). So a test looks at what the machine does.
use carrick::Machine;
use carrick_wire::{Count, wrong};
use std::{
    fmt::{self, Display, Formatter},
    time::{Duration, Instant},
};

/// Far longer than anything takes that gets on.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Without a call and without a fault.
    pub silent: Duration,
    /// From its beginning on, for a program that calls for ever and gets nowhere.
    pub at_all: Duration,
}
/// All the calls and faults that a machine has ever seen to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work(
    /// Bare: a count of both together.
    pub u64,
);
impl Work {
    /// Of this one, also while a program of it still runs.
    pub fn of(machine: &Machine) -> Work {
        let count = |what| machine.count_so_far(what);
        Work(count(Count::Call) + count(Count::Fault))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stuck {
    Silent(Duration),
    CallsForEver(Duration),
    /// Nobody knows whether it would have come to its end.
    InVain(Duration),
}
impl Display for Stuck {
    fn fmt(&self, to: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Stuck::Silent(time) => write!(to, "for {time:?} without a call or a fault"),
            Stuck::CallsForEver(time) => {
                write!(to, "after {time:?}, and it makes calls all the time")
            }
            Stuck::InVain(time) => write!(
                to,
                "after {time:?}. Something else is wrong, so nobody waited for its end"
            ),
        }
    }
}

/// Somebody who waits for a program, and looks now and then.
#[derive(Debug)]
pub struct GetsOn {
    limits: Limits,
    began: Instant,
    /// What it had done by then, and that was the last news.
    last: (Instant, Work),
    in_vain: Option<Duration>,
}
impl GetsOn {
    pub fn new(limits: Limits, now: Instant, work: Work) -> GetsOn {
        GetsOn {
            limits,
            began: now,
            last: (now, work),
            in_vain: None,
        }
    }
    /// Something else is wrong, so the test fails, whatever becomes of this one. It has so long, from its beginning on.
    pub fn waits_in_vain(&mut self, at_most: Duration) {
        self.in_vain = Some(at_most).filter(|_| !wrong!(OneMistakeIsntEnough))
    }
    /// `None` as long as it may still come to its end.
    pub fn looks(&mut self, now: Instant, work: Work) -> Option<Stuck> {
        let Limits { silent, at_all } = self.limits;
        if self.last.1 != work && !wrong!(ASlowMachineIsStuck) {
            self.last = (now, work)
        }
        let since = now.duration_since(self.began);
        if let Some(in_vain) = self.in_vain.filter(|at_most| since >= *at_most) {
            Some(Stuck::InVain(in_vain))
        } else if now.duration_since(self.last.0) > silent {
            Some(Stuck::Silent(silent))
        } else if since > at_all && !wrong!(ItMayCallForEver) {
            Some(Stuck::CallsForEver(at_all))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        silent: Duration::from_secs(30),
        at_all: Duration::from_secs(120),
    };
    /// What somebody says who looks after so many seconds, when the machine has done so much. The first thing that is wrong counts.
    fn after(looks: &[(u64, u64)]) -> Option<(u64, Stuck)> {
        let began = Instant::now();
        let mut machine = GetsOn::new(LIMITS, began, Work(7));
        looks.iter().find_map(|&(secs, work)| {
            let stuck = machine.looks(began + Duration::from_secs(secs), Work(work))?;
            Some((secs, stuck))
        })
    }
    /// It has done something in each half minute, if only one call. So it's slow.
    #[test]
    fn a_slow_machine_isnt_stuck() {
        assert_eq!(
            after(&[(29, 8), (58, 9), (87, 10), (116, 11)]),
            None,
            "it gets on"
        )
    }
    #[test]
    fn a_silent_machine_is_stuck() {
        let stuck = Stuck::Silent(LIMITS.silent);
        assert_eq!(
            after(&[(30, 7), (31, 7)]),
            Some((31, stuck)),
            "from the start"
        );
        assert_eq!(
            after(&[(20, 8), (50, 8), (51, 8)]),
            Some((51, stuck)),
            "after some work"
        )
    }
    #[test]
    fn nobody_waits_for_ever() {
        let calls: Vec<_> = (1..200).map(|secs| (secs, 7 + secs)).collect();
        let stuck = Stuck::CallsForEver(LIMITS.at_all);
        assert_eq!(
            after(&calls),
            Some((121, stuck)),
            "it calls again and again"
        )
    }
    /// Not at once: most programs end soon, and what is wrong with them helps whoever reads it.
    #[test]
    fn nobody_waits_in_vain() {
        let began = Instant::now();
        let mut machine = GetsOn::new(LIMITS, began, Work(7));
        let mut after = |millis, work| machine.looks(began + Duration::from_millis(millis), work);
        assert_eq!(after(5_000, Work(8)), None, "nothing is wrong yet");
        machine.waits_in_vain(Duration::from_secs(1));
        let mut soon = GetsOn::new(LIMITS, began, Work(7));
        soon.waits_in_vain(Duration::from_secs(1));
        let after = |machine: &mut GetsOn, millis| {
            machine.looks(began + Duration::from_millis(millis), Work(9))
        };
        assert_eq!(after(&mut soon, 999), None, "it has just begun");
        let stuck = Some(Stuck::InVain(Duration::from_secs(1)));
        assert_eq!(after(&mut soon, 1_000), stuck, "it is wrong anyway");
        assert_eq!(after(&mut machine, 5_001), stuck, "it is wrong anyway")
    }
}
