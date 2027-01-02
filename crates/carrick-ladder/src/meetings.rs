//! Which calls did two CPUs carry out at the same moment? A test that wants to show something about that has to know that it
//! happened.
//!
//! The kernel has one lock under all its spinlocks but those of objects and nodes, and each of our calls needs it several times. A checked
//! build notes when a CPU finds that another one has it: [`Event::WaitsForLock`]. So then one call holds what the other one wants, and both have begun
//! and neither is over. It takes two CPUs that run. That is all that counts here: two calls that only overlap in time, on a host
//! that has taken one of the CPUs away, don't meet.
//!
//! Which calls those were follows from what else each CPU notes: when a program leaves for the kernel and from where, and when
//! it goes on. If each kind of call has one place in the program, the place says what it is.
use carrick::{Event, Machine, Noted};
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

/// A kind of call, by the name that the program has for it, and where the program goes on after it.
pub struct Place {
    pub name: String,
    pub address: u64,
}
/// How many calls have met one of another kind, for each two kinds. Two calls that have met several times count once.
#[derive(Debug, Default)]
pub struct Met(BTreeMap<[String; 2], u64>);
impl Met {
    /// How many of these two kinds have met. They are in alphabetical order.
    pub fn times(&self, pair: [&str; 2]) -> u64 {
        assert!(pair.is_sorted(), "nobody asks for {pair:?} like that");
        self.0
            .get(&pair.map(str::to_owned))
            .copied()
            .unwrap_or_default()
    }
    /// Nobody has met at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn add(&mut self, more: Met) {
        for (pair, times) in more.0 {
            *self.0.entry(pair).or_default() += times
        }
    }
}

/// What one CPU has noted, in its order.
#[derive(Default)]
struct Notes {
    /// The first number that counts.
    from: u64,
    all: Vec<Noted>,
    /// So many it wrote over before anybody had looked.
    lost: u64,
}
impl Notes {
    fn next(&self) -> u64 {
        self.all.last().map_or(self.from, |noted| noted.number + 1)
    }
}
/// All that a machine's CPUs have noted while somebody looked.
#[derive(Default)]
pub struct Meetings(Vec<Notes>);
impl Meetings {
    /// Nothing that has happened before counts.
    pub fn from_now_on(machine: &Machine) -> Meetings {
        Meetings::after(machine.trace())
    }
    fn after(old: Vec<Vec<Noted>>) -> Meetings {
        let none_of = |old: Vec<Noted>| {
            let from = old.last().map_or(0, |noted| noted.number + 1);
            Notes {
                from: if wrong!(AStormBeginsWithTheLastOne) {
                    0
                } else {
                    from
                },
                ..Notes::default()
            }
        };
        Meetings(old.into_iter().map(none_of).collect())
    }
    /// Whoever looks too seldom misses some. Then there are fewer meetings than there were, and never more.
    pub fn look(&mut self, machine: &Machine) {
        self.add(machine.trace())
    }
    fn add(&mut self, latest: Vec<Vec<Noted>>) {
        self.0
            .resize_with(latest.len().max(self.0.len()), Notes::default);
        for (its, latest) in self.0.iter_mut().zip(latest) {
            let next = its.next();
            let mut new = latest.into_iter().filter(|noted| noted.number >= next);
            if let Some(first) = new.next() {
                its.lost += first.number - next;
                its.all.push(first)
            }
            its.all.extend(new)
        }
    }
    /// So many notes nobody has seen.
    pub fn lost(&self) -> u64 {
        self.0.iter().map(|its| its.lost).sum()
    }
    pub fn met(&self, places: &[Place]) -> Met {
        let all: Vec<_> = self.0.iter().map(|its| calls(&its.all, places)).collect();
        let mut both = BTreeSet::new();
        for (cpu, call) in all
            .iter()
            .enumerate()
            .flat_map(|(cpu, its)| its.iter().map(move |call| (cpu, call)))
        {
            for &(other, notes) in &call.waits_for {
                let its = all.get(other).map_or(&[][..], Vec::as_slice);
                // The one that it was in when it had made so many notes.
                let after = its.partition_point(|one| one.first < notes);
                let Some(one) = after.checked_sub(1).and_then(|last| its.get(last)) else {
                    continue;
                };
                if notes <= one.last || wrong!(WhoeverHasTheLockIsInACall) {
                    let mut pair = [(cpu, call.first, call.name), (other, one.first, one.name)];
                    pair.sort();
                    both.insert(pair);
                }
            }
        }
        let mut met = Met::default();
        for pair in both {
            let mut names = pair.map(|(_, _, name)| name.to_owned());
            names.sort();
            *met.0.entry(names).or_default() += 1
        }
        met
    }
    /// For somebody who asks why a machine doesn't go on: the last thing that each CPU has noted, and where each thread has left
    /// its program for the last time.
    pub fn last_words(&self, places: &[Place]) -> String {
        let mut said = String::new();
        let mut threads = BTreeMap::new();
        for (cpu, its) in self.0.iter().enumerate() {
            if let Some(last) = its.all.last() {
                let _ = writeln!(said, "CPU {cpu}: {:?}, at {}", last.event, last.time);
            }
            for one in its.all.iter().filter(|one| one.event == Event::LeaveUser) {
                let last = threads.entry(one.thread).or_insert(one);
                if last.time < one.time {
                    *last = one
                }
            }
        }
        let mut at = BTreeMap::<u64, Vec<&Noted>>::new();
        for last in threads.into_values() {
            at.entry(last.about).or_default().push(last)
        }
        for (address, mut threads) in at {
            threads.sort_by_key(|last| std::cmp::Reverse(last.time));
            let its = places.iter().find(|place| place.address == address);
            let name = its.map_or(format!("{address:#x}"), |place| place.name.clone());
            let _ = write!(
                said,
                "left the program at {name}: {} threads, the last",
                threads.len()
            );
            for last in threads.iter().take(16) {
                let _ = write!(said, " {} at {},", last.thread, last.time);
            }
            said.pop();
            said.push('\n')
        }
        said
    }
}

/// A call, from when until when the CPU was at it. If the caller falls asleep, that's the end.
#[derive(Debug, PartialEq, Eq)]
struct Call<'p> {
    name: &'p str,
    /// The numbers of the notes that say so.
    first: u64,
    last: u64,
    /// The CPUs that had the lock when this one wanted it, and how many notes each of them had made when it took it.
    waits_for: Vec<(usize, u64)>,
}
fn calls<'p>(noted: &[Noted], places: &'p [Place]) -> Vec<Call<'p>> {
    let mut all = Vec::new();
    let mut open: Option<Call> = None;
    let mut before: Option<&Noted> = None;
    for now in noted {
        // Whatever is lost may have been the end of a call.
        let last = before
            .replace(now)
            .filter(|last| last.number + 1 == now.number);
        if last.is_none() {
            open = None
        }
        match now.event {
            Event::WaitsForLock => {
                if let Some(call) = &mut open {
                    call.waits_for.push((now.about as usize, now.and))
                }
            }
            Event::Switch | Event::Idle if wrong!(SleepersAreStillAtIt) => {}
            Event::EnterUser | Event::LeaveUser | Event::Switch | Event::Idle => {
                if let Some(call) = open.take() {
                    all.push(Call {
                        last: now.number,
                        ..call
                    })
                }
                // Where it went on it hasn't done anything. Its code wasn't there: a new child is like that.
                let moved = last.is_some_and(|last| {
                    last.event != Event::EnterUser
                        || last.about != now.about
                        || wrong!(ANewChildForks)
                });
                let place = places.iter().find(|place| place.address == now.about);
                let place = place.filter(|_| moved && now.event == Event::LeaveUser);
                open = place.map(|place| Call {
                    name: &place.name,
                    first: now.number,
                    last: now.number,
                    waits_for: Vec::new(),
                });
            }
            Event::Wake
            | Event::FlushSent
            | Event::FlushDone
            | Event::RequestSent
            | Event::ReplySeen
            | Event::Fatal
            | Event::UnknownCall => {}
        }
    }
    all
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
    fn noted(all: &[(Event, u64, u64)]) -> Vec<Noted> {
        let noted = |(number, &(event, about, and)): (usize, &(Event, u64, u64))| Noted {
            number: number as u64,
            time: 0,
            event,
            thread: 1,
            about,
            and,
        };
        all.iter().enumerate().map(noted).collect()
    }
    fn in_words(met: Met) -> Vec<(String, u64)> {
        let met = met.0.into_iter();
        met.map(|(both, n)| (both.join(" "), n)).collect()
    }
    fn met(cpus: [&[(Event, u64, u64)]; 2]) -> Vec<(String, u64)> {
        let mut meetings = Meetings::default();
        meetings.add(cpus.map(noted).into());
        in_words(meetings.met(&places()))
    }
    fn once(pair: &str) -> [(String, u64); 1] {
        [(pair.to_owned(), 1)]
    }
    const A_FORK: [(Event, u64, u64); 3] = [
        (EnterUser, 1, 0),
        (LeaveUser, FORK, 0),
        (EnterUser, FORK, 0),
    ];
    /// It ends, and finds the lock with CPU 0, which has made so many notes.
    fn an_exit(notes: u64) -> [(Event, u64, u64); 4] {
        [
            (EnterUser, 2, 0),
            (LeaveUser, EXIT, 0),
            (WaitsForLock, 0, notes),
            (Switch, 7, 0),
        ]
    }
    #[test]
    fn two_calls_meet_if_one_has_what_the_other_wants() {
        // With one note it was still in its program, and with three it is there again.
        for (notes, meet) in [(0, false), (1, false), (2, true), (3, false)] {
            let met = met([&A_FORK, &an_exit(notes)]);
            assert_eq!(
                met == once("exit fork"),
                meet,
                "after {notes} notes: {met:?}"
            );
            assert_eq!(met.is_empty(), !meet);
        }
        // They were both in the kernel, and that's all.
        let only_beside = [(EnterUser, 2, 0), (LeaveUser, EXIT, 0), (Switch, 7, 0)];
        assert_eq!(met([&A_FORK, &only_beside]), []);
    }
    #[test]
    fn the_same_two_calls_meet_once() {
        let fork = [
            (EnterUser, 1, 0),
            (LeaveUser, FORK, 0),
            (WaitsForLock, 1, 2),
            (WaitsForLock, 1, 3),
            (EnterUser, FORK, 0),
        ];
        assert_eq!(met([&fork, &an_exit(2)]), once("exit fork"));
    }
    #[test]
    fn a_call_ends_where_its_caller_falls_asleep() {
        let sleeps = [
            (EnterUser, 1, 0),
            (LeaveUser, FORK, 0),
            (Wake, 3, 0),
            (Switch, 7, 0),
            // That is somebody else, who had fallen asleep here before.
            (WaitsForLock, 1, 2),
            (EnterUser, 9, 0),
        ];
        assert_eq!(met([&sleeps, &A_FORK]), [], "it slept");
    }
    #[test]
    fn a_new_childs_first_fault_is_no_fork() {
        let child = [
            (Switch, 7, 0),
            (EnterUser, FORK, 0),
            (LeaveUser, FORK, 0),
            (EnterUser, FORK, 0),
        ];
        assert_eq!(met([&child, &an_exit(3)]), [], "it has only begun");
        // And nobody can know what this is, because the note before it is lost.
        let mut meetings = Meetings::default();
        meetings.add(vec![noted(&child)[2..].to_vec(), noted(&an_exit(3))]);
        assert_eq!(in_words(meetings.met(&places())), []);
    }
    #[test]
    fn what_nobody_has_seen_is_no_part_of_a_call() {
        let all = noted(&[
            (EnterUser, 1, 0),
            (LeaveUser, FORK, 0),
            (EnterUser, FORK, 0),
            (LeaveUser, EXIT, 0),
            (Switch, 7, 0),
        ]);
        let mut meetings = Meetings::default();
        // The same twice is there once, and the third note is lost.
        for part in [&all[..2], &all[1..2], &all[3..]] {
            meetings.add(vec![part.to_vec()])
        }
        assert_eq!(calls(&meetings.0[0].all, &places()), []);
        assert_eq!(meetings.lost(), 1);
    }
    #[test]
    fn a_machine_that_hangs_says_who_did_what_last() {
        let mut notes = [noted(&A_FORK), noted(&an_exit(2))];
        notes[1].iter_mut().for_each(|note| note.thread = 2);
        notes[1][1].time = 5;
        let mut meetings = Meetings::default();
        meetings.add(notes.into());
        assert_eq!(
            meetings.last_words(&places()[..1]),
            "CPU 0: EnterUser, at 0\nCPU 1: Switch, at 0\n\
             left the program at fork: 1 threads, the last 1 at 0\n\
             left the program at 0xc8: 1 threads, the last 2 at 5\n"
        );
    }
    #[test]
    fn what_was_before_doesnt_count() {
        let cpus = || vec![noted(&A_FORK), noted(&an_exit(2))];
        let mut meetings = Meetings::after(cpus());
        meetings.add(cpus());
        assert_eq!(in_words(meetings.met(&places())), [], "that was before");
    }
}
