//! What one round of some work costs, if every round costs the same, and how far the clock may change that.
//!
//! A thread keeps its CPU for one time slice if others wait for it. Then it's cut: another one goes on, wherever the first one just was.
//! The clock decides where, and on a busy host those 3 ms go on while the host runs somebody else. So a cut may cost a switch more, or save
//! a call. Without any the numbers are exact. With some, each may change a number by as much as its test says and gives a reason for, and
//! nothing else may.
use crate::old_entries;
use carrick_wire::{Count, wrong};
use std::panic::Location;

/// What one machine has done, over its whole life.
///
/// Bare: both are counts.
#[derive(Clone, Copy, Debug, Default)]
pub struct Did {
    pub times: i64,
    /// So often has a thread lost its CPU without wanting to.
    pub cuts: i64,
}
impl Did {
    /// From all that it has counted.
    pub fn of(counts: &[u64; Count::ALL], what: Count) -> Did {
        let [times, slices, others] =
            [what, Count::SliceEnd, Count::Preempted].map(|what| counts[what as usize] as i64);
        let cuts = slices + others;
        let alone =
            wrong!(ACutCostsAFaultAlone) && what as usize == Count::Fault as usize && cuts > 0;
        Did {
            times: times + i64::from(alone),
            cuts,
        }
    }
}
/// Whether every CPU flushes here if a page only gets its right to write back, as on arm64: `Arch::may_write_now`. The fake CPU does as
/// x86-64 does, wherever it runs.
pub const TELLS_OF_A_RIGHT: bool = cfg!(target_arch = "aarch64");
/// After a fork both write to their stack, and the parent has an entry for it. If the parent is first, that one goes from every CPU, which is
/// a flush. If the child is first, it gets the copy, and the parent's right comes back. Where nobody is told of that, it stands for the
/// flush.
///
/// This counts all as if the parent had been first, and says how often it wasn't. `rights_back` of them come back whoever is first, because
/// the other one has gone. **So a flush is only excused by a right that did come back,** and every rule here is about both together.
pub fn as_if_the_parent_was_first(
    counts: &[u64; Count::ALL],
    rights_back: u64,
    tells: bool,
) -> ([u64; Count::ALL], u64) {
    let mut first = *counts;
    let mut child = first[Count::RightBack as usize].saturating_sub(rights_back);
    first[Count::RightBack as usize] -= child;
    if wrong!(ACutIsARight) {
        child = first[Count::SliceEnd as usize]
    }
    if !tells {
        first[Count::Flush as usize] += child
    }
    (first, child)
}
/// What has to come of the pages that a parent writes to only after its child has ended.
///
/// Bare: all are counts.
#[derive(Clone, Copy, Debug)]
pub struct Rights {
    /// So many rights to write have to come back.
    pub come_back: u64,
    /// So many of them at most after one end.
    pub after_an_end: u64,
    /// So many pages were copied beside those that have to be.
    pub copied_instead: u64,
}
/// The counts as they are if every space goes with its last program.
///
/// It may stay a little longer, because a CPU still has it: [`Count::SpaceStays`]. A page that the parent writes to then is copied, and
/// that needs a flush, where only a right would have come back (#5457). **Only as many are excused as the kernel's own count allows, and
/// only if as many were copied.** Any other right that is missing stays missing here.
///
/// It has no limit of its own on how many spaces may stay. Whoever calls it has one: at most one page too many is copied in each round, as
/// if the child had been first. And a CPU that keeps a space by its own fault never comes here: the kernel stops where its last program
/// lets go.
pub fn as_if_no_space_stayed(
    counts: &[u64; Count::ALL],
    rights: Rights,
    tells: bool,
) -> [u64; Count::ALL] {
    let mut fair = *counts;
    let missing = (rights.come_back).saturating_sub(counts[Count::RightBack as usize]);
    let stayed = counts[Count::SpaceStays as usize];
    let allows = if wrong!(ASpaceStaysUncounted) {
        missing
    } else {
        stayed * rights.after_an_end
    };
    if missing <= allows.min(rights.copied_instead) {
        fair[Count::RightBack as usize] += missing;
        // Where everybody is told of a right too, both cost one.
        if !tells {
            fair[Count::Flush as usize] = fair[Count::Flush as usize].saturating_sub(missing)
        }
    }
    fair
}
/// Whether a CPU may refuse one write twice after a page has got its right back: [`old_entries::so_many`]. Only a real x86-64 one does, and
/// this is about programs that run there.
pub const REFUSES_TWICE: bool = cfg!(target_arch = "x86_64");
/// The counts as they are if no CPU has met an old entry twice. For programs whose memory no other thread has.
#[track_caller]
pub fn without_old_entries(counts: &[u64; Count::ALL]) -> [u64; Count::ALL] {
    let count = |what: Count| counts[what as usize];
    let old = old_entries::so_many(count, REFUSES_TWICE);
    if old > 0 {
        let whose = Location::caller().to_string();
        old_entries::tells(&whose, old, count(Count::RightBack))
    }
    let mut without = *counts;
    without[Count::Fault as usize] -= old;
    without[Count::StaleRefusal as usize] = 0;
    without
}
/// So much at most does a single cut change a number.
///
/// Bare: both are counts.
#[derive(Clone, Copy, Debug)]
pub struct Cut {
    pub less: i64,
    pub more: i64,
}
impl Cut {
    /// It's the same number, wherever a cut comes.
    pub const CHANGES_NOTHING: Cut = Cut { less: 0, more: 0 };

    /// Whether so many rounds have done something exactly `want` times each, but for the cuts. One machine has done some rounds, and
    /// another one so many more. What both do once isn't asked for. If not, this is how often one round did it.
    pub fn each_did(self, rounds: i64, [some, more]: [Did; 2], want: i64) -> Result<(), f64> {
        let did = more.times - some.times;
        let cuts = if wrong!(ACutIsNoExcuse) {
            [0; 2]
        } else {
            [some.cuts, more.cuts]
        };
        // A cut in the shorter run changes the difference the other way round.
        let least = want * rounds - self.less * cuts[1] - self.more * cuts[0];
        let most = want * rounds + self.more * cuts[1] + self.less * cuts[0];
        let mut is_right = (least..=most).contains(&did);
        if wrong!(ACountIsRounded) {
            is_right = did / rounds == want
        }
        if wrong!(ACutExcusesEverything) {
            is_right |= cuts != [0; 2]
        }
        if is_right {
            return Ok(());
        }
        Err(did as f64 / rounds as f64)
    }
    /// So much more than its most may a machine with so many cuts have done.
    pub fn allows(self, cuts: i64) -> i64 {
        self.more * cuts
    }
}
/// On one CPU, a page that a child reads before **the program itself** writes there costs one fault more, and one entry that goes. So however
/// many cuts there were, they have made both of these more by the same amount, and if only one of them is more, no cut explains it. Then
/// this says how many more of each there were. `wants` is how many a round makes without a cut.
///
/// It isn't so if the kernel writes there. A child that is first reads such a page, and then makes a call that puts its answer there, such as
/// `clock_gettime`. That is no fault of the program's, so a cut costs an entry alone. Debian's shell does nothing of the kind between its fork
/// and its child's end. If it did, a run with such a cut would fail here with `[0, 1]` for each, and one without a cut would pass.
///
/// Bare: all are counts.
pub fn both_are_more_by_the_same(
    rounds: i64,
    runs: [[Did; 2]; 2],
    wants: [i64; 2],
) -> Result<(), [i64; 2]> {
    let [faults, entries] = runs.map(|[some, more]| more.times - some.times);
    let more = [faults - wants[0] * rounds, entries - wants[1] * rounds];
    if more[0] == more[1] || wrong!(AFaultAloneIsFine) {
        return Ok(());
    }
    Err(more)
}
/// The faults and the entries of each round in which a shell forks. They are what is `listed`, if `cut` allows that and
/// [both are more by the same](both_are_more_by_the_same). If not, this is how many more of each there were in all.
///
/// Whoever wants these numbers gets them only here, so nobody can leave out that question.
///
/// Bare: all are counts.
pub fn faults_and_entries(
    rounds: i64,
    runs: [[Did; 2]; 2],
    listed: [i64; 2],
    cut: Cut,
) -> Result<[i64; 2], [i64; 2]> {
    both_are_more_by_the_same(rounds, runs, listed)?;
    let is_right =
        (runs.iter().zip(listed)).all(|(runs, n)| cut.each_did(rounds, *runs, n).is_ok());
    let more = [0, 1].map(|n| runs[n][1].times - runs[n][0].times - listed[n] * rounds);
    if is_right { Ok(listed) } else { Err(more) }
}
/// Which numbers a cut may change, and how far. Each other one stays exact.
///
/// On one CPU each switch follows a thread that has left it: it was cut, went to sleep, or ended. So a cut costs one switch itself. It costs
/// another one if somebody sleeps for that thread who wouldn't have, and it saves one if the thread finds something done that it would have
/// slept for. `clocks` in `tests/fake_linux` cuts each of these programs at every moment, and at every two and three. No bound here is larger
/// than it has to be.
///
/// With more CPUs a test asks for the most that any order can cost. A cut makes no new order, so there it only costs its own switch, and maybe a
/// wake for that.
pub type Cuts = &'static [(Count, Cut)];
const fn switches(more: i64) -> (Count, Cut) {
    (Count::Switch, Cut { less: 0, more })
}

/// How far it changes this one.
pub fn cut_of(cuts: Cuts, what: Count) -> Cut {
    let known = cuts
        .iter()
        .find(|(count, _)| *count as usize == what as usize);
    known.map_or(Cut::CHANGES_NOTHING, |(_, cut)| *cut)
}

/// There is only one thread, so nobody ever waits for its CPU, and nothing cuts it.
pub const NOBODY_ELSE: Cuts = &[];
/// If the parent is cut before it has sent the byte, its child has to sleep for that. All calls are made, whoever comes first.
pub const OF_A_FORK: Cuts = &[switches(2)];
/// On x86-64 the first thing after `clone` in `first_child` is a `ret`, which only reads the stack. The parent has an entry for that still, and
/// its child has none. If the parent is cut before it has written there, the child finds a page that both have. It gets an entry to read, and
/// then the write is a second fault, and that entry has to go. The parent's right comes back beside that, and stands for the flush that it
/// would have needed: [`as_if_the_parent_was_first`]. If the parent was first, the page is the child's alone, and one fault is
/// enough. `costs` writes there first, so none of its forks can cost this.
pub const OF_A_FIRST_CHILD: Cuts = &[switches(1), READS_FIRST[0], READS_FIRST[1]];
const READS_FIRST: [(Count, Cut); 2] = [
    (Count::Fault, Cut { less: 0, more: 1 }),
    (Count::Flush, Cut { less: 0, more: 1 }),
];
/// The same for each page that a shell has written to, as its child reads some of those before it writes there. Each of them is one that is
/// copied without a cut too, so there are no more than those. One cut has cost up to 4 of the 10 on x86-64.
///
/// Bare: a count of pages.
pub const fn of_a_shells_fork(copied: i64) -> Cut {
    Cut {
        less: 0,
        more: copied,
    }
}
/// If the child is cut after its byte, the parent takes that and sleeps once more, for the end of the pipe. All calls are made here too.
pub const OF_A_START: Cuts = &[switches(2)];
/// The parent sleeps for as long as its child has the memory, and once it goes on the child has ended. So nobody ever waits for the CPU of
/// the other one, and nothing cuts either.
pub const OF_A_VFORK: Cuts = &[];
/// If the parent is cut before its first byte, its child has to sleep for that, as after any fork. Later each of the two sleeps once at most
/// in a round, with a cut or without. All calls are made here too.
pub const OF_A_PIPE: Cuts = &[switches(2)];
/// Whoever is cut may leave the other one alone at its end, and that one's last yield finds nobody to give way to.
pub const OF_A_YIELD: Cuts = &[(Count::GaveWay, Cut { less: 1, more: 0 })];
/// If somebody is cut between the new number and the wake, that wake comes when the other one sleeps for the next number already. So it
/// wakes for nothing, and the other one asks and sleeps once more.
pub const OF_THERE_AND_BACK: Cuts = &[switches(2), (Count::Call, Cut { less: 0, more: 1 })];
/// If the maker is cut before it has looked, the new thread has gone by then, and the maker saves the call and the sleep. If the thread is
/// cut too, before its end, the maker has to sleep after all.
pub const OF_A_THREADS_LIFE: Cuts = &[switches(1), (Count::Call, Cut { less: 1, more: 0 })];
/// The threads that sleep beside whoever touches new pages. If one is cut before it sleeps, the first thread, which waits for that, gives
/// way and asks once more. If it is cut itself before it gives way, nobody is left for whom it could. All
/// of that comes before the first round.
pub const OF_SLEEPERS: Cuts = &[
    switches(2),
    (Count::Call, Cut { less: 0, more: 2 }),
    (Count::GaveWay, Cut { less: 1, more: 1 }),
];

/// How many rights come back in such a fork, if `rights_back` do without a cut. Whoever is first at one of the pages may change with it.
///
/// Bare: counts of pages.
pub const fn of_a_shells_rights(copied: i64, rights_back: i64) -> Cut {
    Cut {
        less: rights_back,
        more: copied - rights_back,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUNDS: i64 = 100;
    const WANT: i64 = 4;
    /// It has done so much once, beside its rounds.
    const ONCE: i64 = 7;
    /// The longer run has done so many more than it should, and both had so many cuts.
    fn run(cut: Cut, more: i64, [some, twice]: [i64; 2]) -> Result<(), f64> {
        let one = |rounds, more, cuts| Did {
            times: ONCE + rounds * WANT + more,
            cuts,
        };
        cut.each_did(
            ROUNDS,
            [one(ROUNDS, 0, some), one(2 * ROUNDS, more, twice)],
            WANT,
        )
    }
    const CUT: Cut = Cut { less: 1, more: 2 };

    /// A single one in all rounds is one that nobody has explained. It doesn't matter what a cut could do, because there was none.
    #[test]
    fn one_more_in_a_hundred_rounds_shows() {
        for cut in [Cut::CHANGES_NOTHING, CUT] {
            assert_eq!(run(cut, 0, [0, 0]), Ok(()));
            for (more, each) in [(1, 4.01), (-1, 3.99)] {
                let said = run(cut, more, [0, 0]);
                assert_eq!(said, Err(each), "{each} is as good as {WANT} each");
            }
        }
    }
    /// Each cut explains as much as it can do, whichever run had it, and not one more.
    #[test]
    fn a_cut_explains_so_much_and_no_more() {
        for (cuts, least, most) in [
            ([0, 1], -1, 2),
            ([0, 3], -3, 6),
            ([1, 0], -2, 1),
            ([1, 1], -3, 3),
        ] {
            for more in [least, most] {
                let said = run(CUT, more, cuts);
                assert_eq!(said, Ok(()), "{cuts:?} cuts may do {more:+}");
            }
            for more in [least - 1, most + 1] {
                let said = run(CUT, more, cuts);
                assert!(said.is_err(), "{cuts:?} cuts can't do {more:+}");
            }
        }
    }
    /// Where a cut changes nothing, a number is exact with any number of them.
    #[test]
    fn a_cut_that_changes_nothing_explains_nothing() {
        assert_eq!(run(Cut::CHANGES_NOTHING, 0, [5, 9]), Ok(()));
        for more in [1, -1] {
            let said = run(Cut::CHANGES_NOTHING, more, [5, 9]);
            assert!(said.is_err(), "14 cuts can't do {more:+}");
        }
        assert_eq!(Cut::CHANGES_NOTHING.allows(9), 0);
        assert_eq!(CUT.allows(9), 18);
    }
    /// Ten cuts allow a hundred faults and a hundred entries more, in a shell's fork. One fault more in each round would be as many.
    #[test]
    fn a_fault_alone_is_no_cut() {
        let run = |each: i64, more| {
            [ROUNDS, 2 * ROUNDS].map(|rounds| Did {
                times: ONCE + rounds * each + rounds / ROUNDS * more,
                cuts: 10 * (rounds / ROUNDS - 1),
            })
        };
        let (faults, entries) = (120, 14);
        for (more, is) in [
            ([0, 0], Ok(())),
            ([7, 7], Ok(())),
            ([ROUNDS, 0], Err([ROUNDS, 0])),
            ([0, ROUNDS], Err([0, ROUNDS])),
        ] {
            let runs = [run(faults, more[0]), run(entries, more[1])];
            for (runs, want) in runs.into_iter().zip([faults, entries]) {
                let allowed = of_a_shells_fork(10).each_did(ROUNDS, runs, want);
                assert_eq!(allowed, Ok(()), "10 cuts allow each number by itself")
            }
            let said = both_are_more_by_the_same(ROUNDS, runs, [faults, entries]);
            assert_eq!(said, is, "faults and entries, more by {more:?}");
            let costs = faults_and_entries(ROUNDS, runs, [faults, entries], of_a_shells_fork(10));
            let costs = costs.map(|costs| assert_eq!(costs, [faults, entries]));
            assert_eq!(costs, is, "what a round costs, with {more:?} more")
        }
    }
    /// One round of a fork, with one cut in it. Either side may be first. But a cut by itself is no reason for a flush less.
    #[test]
    fn only_a_right_stands_for_a_flush() {
        let run = |flushes, rights| {
            let mut counts = [0; Count::ALL];
            counts[Count::Flush as usize] = flushes;
            counts[Count::RightBack as usize] = rights;
            counts[Count::SliceEnd as usize] = 1;
            let (counts, child) = as_if_the_parent_was_first(&counts, 0, false);
            let count = |what: Count| counts[what as usize];
            (count(Count::Flush), count(Count::RightBack), child)
        };
        assert_eq!(run(1, 0), (1, 0, 0), "a flush is lost");
        assert_eq!(run(2, 0), (2, 0, 0), "the parent was first");
        assert_eq!(run(1, 1), (2, 0, 1), "the child was first");
    }
    /// 100 rounds of a fork, and six pages are the parent's alone after each. In one round the child's space has stayed.
    #[test]
    fn only_a_counted_space_excuses_a_copy() {
        let run = |stayed, copied_instead, missing: u64, tells| {
            let mut counts = [0; Count::ALL];
            counts[Count::Flush as usize] = 1000 + missing;
            counts[Count::RightBack as usize] = 600 - missing;
            counts[Count::SpaceStays as usize] = stayed;
            let rights = Rights {
                come_back: 600,
                after_an_end: 6,
                copied_instead,
            };
            let fair = as_if_no_space_stayed(&counts, rights, tells);
            [Count::Flush, Count::RightBack].map(|what| fair[what as usize])
        };
        assert_eq!(run(0, 0, 0, false), [1000, 600], "nothing is missing");
        assert_eq!(run(1, 6, 6, false), [1000, 600], "one space has stayed");
        assert_eq!(run(1, 6, 2, false), [1000, 600], "it went after four pages");
        assert_eq!(run(1, 6, 6, true), [1006, 600], "a flush for either");
        assert_eq!(run(0, 6, 6, false), [1006, 594], "no space has stayed");
        assert_eq!(run(1, 7, 7, false), [1007, 593], "more than one can excuse");
        assert_eq!(run(1, 5, 6, false), [1006, 594], "one wasn't copied");
    }
}
