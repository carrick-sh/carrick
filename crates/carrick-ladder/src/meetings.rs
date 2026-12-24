//! What did two CPUs do at the same moment? A test that wants to show something about that has to know that it happened.
//!
//! Each CPU notes when a program leaves for the kernel and from where, and when it goes on: [`carrick::Machine::trace`]. If each
//! kind of call has one place in the program, that says which calls the kernel carried out, and when. So nothing in the
//! kernel has to change for the test, and a slow moment is counted as what it was.
use carrick::{Event, Machine, Noted};
use carrick_wire::wrong;
use std::{collections::BTreeMap, iter::Peekable};

/// A kind of call, by the name that the program has for it, and where the program goes on after it.
pub struct Place {
    pub name: String,
    pub address: u64,
}
/// How often two CPUs were at two calls at the same moment, for each two kinds of call.
#[derive(Debug, Default)]
pub struct Met(BTreeMap<[String; 2], u64>);
impl Met {
    /// How often these two have met. They are in alphabetical order.
    pub fn times(&self, pair: [&str; 2]) -> u64 {
        assert!(pair.is_sorted(), "nobody asks for {pair:?} like that");
        self.0
            .get(&pair.map(str::to_owned))
            .copied()
            .unwrap_or_default()
    }
    pub fn add(&mut self, more: Met) {
        for (pair, times) in more.0 {
            *self.0.entry(pair).or_default() += times
        }
    }
}

/// All that a machine's CPUs have noted while somebody looked.
#[derive(Default)]
pub struct Meetings(Vec<Vec<Noted>>);
impl Meetings {
    /// Whoever looks too seldom misses some. Then there are fewer meetings than there were, and never more.
    pub fn look(&mut self, machine: &Machine) {
        self.add(machine.trace())
    }
    fn add(&mut self, latest: Vec<Vec<Noted>>) {
        self.0.resize_with(latest.len().max(self.0.len()), Vec::new);
        for (all, latest) in self.0.iter_mut().zip(latest) {
            let next = all.last().map_or(0, |noted| noted.number + 1);
            all.extend(latest.into_iter().filter(|noted| noted.number >= next))
        }
    }
    pub fn met(&self, places: &[Place]) -> Met {
        let mut all: Vec<_> = (self.0.iter().enumerate())
            .flat_map(|(cpu, noted)| {
                calls(noted.iter().copied(), places).map(move |call| (cpu, call))
            })
            .collect();
        all.sort_by_key(|(_, call)| call.start);
        let mut met = Met::default();
        for (n, (cpu, one)) in all.iter().enumerate() {
            let beside = all[n + 1..]
                .iter()
                .take_while(|(_, other)| other.start < one.end)
                .filter(|(other, _)| other != cpu);
            for (_, other) in beside {
                let mut both = [one.name, other.name].map(str::to_owned);
                both.sort();
                *met.0.entry(both).or_default() += 1
            }
        }
        met
    }
}

/// From when until when a CPU was at it. If the caller falls asleep, that's the end.
#[derive(Debug, PartialEq, Eq)]
struct Call<'p> {
    name: &'p str,
    start: u64,
    end: u64,
}
fn calls<'p>(
    noted: impl Iterator<Item = Noted>,
    places: &'p [Place],
) -> impl Iterator<Item = Call<'p>> {
    let mut noted: Peekable<_> = noted.peekable();
    let mut went_on_at = None;
    std::iter::from_fn(move || {
        loop {
            let now = noted.next()?;
            // If it's where it went on, it hasn't done anything. Its code wasn't there: a new child is like that.
            let moved = went_on_at != Some(now.about) || wrong!(ANewChildForks);
            went_on_at = (now.event == Event::EnterUser).then_some(now.about);
            let place = places.iter().find(|place| place.address == now.about);
            let Some(place) = place.filter(|_| moved && now.event == Event::LeaveUser) else {
                continue;
            };
            let mut number = now.number;
            // Until this CPU does something else. What it has noted in between belongs to the call.
            while let Some(next) = noted.peek().filter(|next| next.number == number + 1) {
                let sleeps = [Event::Switch, Event::Idle].contains(&next.event);
                let programs = [Event::EnterUser, Event::LeaveUser].contains(&next.event);
                if programs || sleeps && !wrong!(SleepersAreStillAtIt) {
                    return Some(Call {
                        name: &place.name,
                        start: now.time,
                        end: next.time,
                    });
                }
                number = next.number;
                noted.next();
            }
            // Nobody has seen its end.
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::*;

    const FORK: u64 = 100;
    const EXIT: u64 = 200;
    fn places() -> [Place; 2] {
        [("fork", FORK), ("exit", EXIT)].map(|(name, address)| Place {
            name: name.to_owned(),
            address,
        })
    }
    /// A note at each of these times.
    fn noted(all: &[(u64, Event, u64)]) -> Vec<Noted> {
        let noted = |(number, &(time, event, about)): (usize, &(u64, Event, u64))| Noted {
            number: number as u64,
            time,
            event,
            thread: 1,
            about,
        };
        all.iter().enumerate().map(noted).collect()
    }
    fn met(cpus: [&[(u64, Event, u64)]; 2]) -> Vec<(String, u64)> {
        let mut meetings = Meetings::default();
        meetings.add(cpus.map(noted).into());
        let met = meetings.met(&places());
        let met = met.0.into_iter();
        met.map(|(both, n)| (both.join(" "), n)).collect()
    }
    #[test]
    fn two_calls_meet_if_neither_ends_before_the_other_begins() {
        let forks: &[_] = &[(10, LeaveUser, FORK), (20, EnterUser, FORK)];
        let ends = |from, to| [(from, LeaveUser, EXIT), (to, Switch, 7)];
        for (from, to, meet) in [
            (1, 9, 0),
            (1, 10, 0),
            (1, 11, 1),
            (12, 15, 1),
            (19, 30, 1),
            (20, 30, 0),
        ] {
            let want: Vec<_> = (0..meet).map(|_| ("exit fork".to_owned(), 1)).collect();
            assert_eq!(met([forks, &ends(from, to)]), want, "from {from} to {to}")
        }
        // One CPU is never at two calls.
        assert_eq!(met([forks, &[]]), []);
    }
    #[test]
    fn a_call_ends_where_its_caller_falls_asleep() {
        let sleeps = noted(&[
            (10, EnterUser, 1),
            (20, LeaveUser, FORK),
            (22, Wake, 3),
            (30, Idle, 0),
            (90, Switch, 7),
            (91, EnterUser, FORK),
        ]);
        let calls: Vec<_> = calls(sleeps.into_iter(), &places())
            .map(|call| (call.name.to_owned(), call.start, call.end))
            .collect();
        let first = ("fork".to_owned(), 20, 30);
        assert_eq!(calls, [first], "from when until when it was at it");
    }
    #[test]
    fn a_new_childs_first_fault_is_no_fork() {
        let child = &[
            (10, Switch, 7),
            (11, EnterUser, FORK),
            (12, LeaveUser, FORK),
            (15, EnterUser, FORK),
        ];
        let ends = &[(9, LeaveUser, EXIT), (20, Idle, 0)];
        assert_eq!(met([child, ends]), [], "it has only begun");
    }
    #[test]
    fn what_nobody_has_seen_is_no_part_of_a_call() {
        let all = noted(&[
            (10, LeaveUser, FORK),
            (20, Wake, 0),
            (30, EnterUser, FORK),
            (40, LeaveUser, EXIT),
            (50, Switch, 7),
        ]);
        let mut meetings = Meetings::default();
        // The same twice is there once, and the third note is lost.
        for part in [&all[..2], &all[1..2], &all[3..]] {
            meetings.add(vec![part.to_vec()])
        }
        let places = places();
        let seen: Vec<_> = calls(meetings.0[0].iter().copied(), &places)
            .map(|call| call.name)
            .collect();
        assert_eq!(seen, ["exit"]);
    }
}
