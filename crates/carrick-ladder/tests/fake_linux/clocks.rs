//! What the clock can change in the counts of `tests/children.rs`. There a real CPU runs, and nobody knows when a time slice ends. Here the
//! clock stands still until the test moves it. So the numbers are exact, and then a slice ends at each moment of a program, and at each two.
use super::{
    threads::{FUTEX, NUMBER, WAIT, WAKE, WORD, futex, so_many},
    *,
};
use carrick_ladder::rounds::{self, Cut, Cuts, Did};
use std::array;

const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
/// No answer and no word in memory is this.
const NEVER: u64 = 0xdead << 32;
/// The other one of two words that threads sleep at.
const OTHER: u32 = WORD + 0x40;

/// A program whose moments have places, in which the test may hold it.
struct Moments {
    all: Family,
    places: Vec<u64>,
}
impl Moments {
    fn new() -> Moments {
        Moments {
            all: Family::new(),
            places: vec![],
        }
    }
    /// Its clock may run out here.
    fn moment(&mut self) {
        let next = FIRST + 8 * self.places.len() as u64;
        assert!(next < OWN + PAGE as u64, "the page has no place left");
        self.places.push(next);
        self.all.comes_to(next)
    }
    /// From here to a later step, so many after the next one, unless the last answer is `n`. A step so many back can be one after it.
    fn skips(&mut self, steps: u64, n: u64) {
        let back = (steps + 1).wrapping_neg();
        self.all.0.push(Step::Until { back, n })
    }
    /// As `hears` in `programs/thread_costs.rs`: it always asks the kernel first, and may be woken for nothing.
    fn hears(&mut self, at: u32, round: u32) {
        self.moment();
        self.all.0.push(Step::Call(futex(at, WAIT, round - 1)));
        self.all.0.push(Step::Load(at.into()));
        self.all.0.push(Step::Until {
            back: 2,
            n: round.into(),
        })
    }
    /// As `tells` there.
    fn tells(&mut self, at: u32, round: u32) {
        self.moment();
        self.all.0.push(Step::Store(at.into(), round.into()));
        self.moment();
        self.all.0.push(Step::Call(futex(at, WAKE, 1)))
    }
    /// It waits until this thread has gone, and only asks the kernel if it hasn't.
    fn joins(&mut self, id: u32, number: u32) {
        self.moment();
        self.all.0.push(Step::Load(number.into()));
        self.skips(1, 0);
        self.skips(3, NEVER);
        self.moment();
        self.all.0.push(Step::Call(futex(number, WAIT, id)));
        self.all.0.push(Step::Until { back: 5, n: NEVER })
    }
    /// The very next thing that both do after a fork, as in `programs/costs.rs`: they write to their stack. All that they write is on
    /// that page. So are the places where the test holds them, and a child that came to one first would read there before it writes.
    fn writes_its_stack(&mut self) {
        self.all.0.push(Step::Store(OWN + 0x10, 1))
    }
    fn sends(&mut self, pipe: u32) {
        self.moment();
        let byte = [WRITE, with_a_third(pipe, 1), OWN];
        self.all.asks(byte, so_many(1))
    }
    /// So many bytes come, 0 or 1.
    fn takes(&mut self, pipe: u32, bytes: u32) {
        self.moment();
        let byte = [READ, with_a_third(pipe, 1), OWN + 8];
        self.all.asks(byte, so_many(bytes))
    }
    fn closes(&mut self, pipe: u32) {
        self.all.does([CLOSE, pipe.into(), 0])
    }
    /// It begins here, and has its pages from now on. So no moment is a page fault.
    fn begins(&mut self) -> Begin {
        let begins = self.all.here();
        self.all.0.push(Step::Store(OWN, 0));
        begins
    }
    fn collects(&mut self, child: u32) {
        self.moment();
        self.all.waits_for_a_good_one(child)
    }
}
/// So many rounds of a program, and where it begins.
type Program = fn(u32) -> (Moments, Begin);

/// What the machine does for it, if a slice ends whenever the program comes to one of these places and somebody waits for the CPU.
fn runs(host: &mut Host, job: u32, (all, begins): &(Moments, Begin), cuts: &[u64]) -> Counted {
    let before = host.counts();
    let mut slow = Slow::new(PAGE);
    cuts.iter().for_each(|&at| host.hold(at));
    launch_linux(host, job, [0; 3], &program(&all.all.0, begins.0));
    slow.serve(host, |_, _| ());
    while let [(_, at)] = host.held()[..] {
        host.time_passes(SLICE);
        host.ring_due();
        host.let_go(at);
        slow.serve(host, |_, _| ())
    }
    // Some places nobody comes to, because the program went another way.
    cuts.iter().for_each(|&at| host.let_go(at));
    assert_eq!(slow.news.last(), Some(&(job, EXITED)), "cuts at {cuts:x?}");
    let after = host.counts();
    Counted(array::from_fn(|n| after[n] - before[n]))
}
#[derive(Clone, Copy, Debug)]
struct Counted([u64; Count::ALL]);
impl Counted {
    fn did(&self, what: Count) -> Did {
        Did::of(&self.0, what)
    }
}
/// Each set of one, two or three of these.
fn up_to_three(places: &[u64]) -> Vec<Vec<u64>> {
    let (mut all, mut last) = (vec![], vec![vec![]]);
    for _ in 0..3 {
        last = last
            .iter()
            .flat_map(|set: &Vec<u64>| {
                let after = places.iter().filter(|&place| set.last() < Some(place));
                after.map(|&place| [&set[..], &[place]].concat())
            })
            .collect();
        all.extend(last.iter().cloned())
    }
    all
}
/// Without a cut each round costs exactly this: calls, switches, and whatever else a cut is to be asked about. With up to three, wherever they come, each count is at most as far from that as `cuts` says, and
/// no smaller whole number would do.
fn the_clock_changes(test: &'static str, of: Program, want: &'static [(Count, i64)], cuts: Cuts) {
    const ROUNDS: u32 = 2;
    alone(test, move || {
        let mut host = linux_then(1);
        let mut jobs = 1..;
        let find = |what: Count| (want.iter()).find(|(known, _)| *known as usize == what as usize);
        // A fork whose child is first at each page that both write to gets as many rights back. Where nobody says how many, it's the stack.
        let pages = find(Count::PageCopied).map_or(1, |(_, pages)| *pages);
        // So often was the child first, at most.
        let mut child_first = 0;
        let mut run = |all: &(Moments, Begin), at: &[u64]| {
            let did = runs(&mut host, jobs.next().expect("a number"), all, at);
            // The fake CPU tells nobody of a right. None comes back in these programs but by a cut.
            let (fair, first) = rounds::as_if_the_parent_was_first(&did.0, 0, false);
            let cuts = did.did(Count::Flush).cuts;
            assert!(
                first as i64 <= cuts * pages,
                "{first} rights came back, with {cuts} cuts at {at:x?}"
            );
            child_first = first.max(child_first);
            Counted(fair)
        };
        let (some, twice) = (of(ROUNDS), of(2 * ROUNDS));
        // The kernel's own thread begins in the first one.
        let [_, quiet, more] = [&some, &some, &twice].map(|all| run(all, &[]));
        for &(what, want) in want {
            let runs = [quiet, more].map(|run| run.did(what));
            assert_eq!(runs.map(|did| did.cuts), [0; 2], "nobody was cut");
            let each = Cut::CHANGES_NOTHING.each_did(ROUNDS.into(), runs, want);
            assert_eq!(each, Ok(()), "{want} times {what:?} in each round")
        }
        let has_both = find(Count::Fault).is_some() && find(Count::Flush).is_some();
        let mut needs = cuts
            .iter()
            .map(|(what, _)| (*what, [0; 2]))
            .collect::<Vec<_>>();
        for at in up_to_three(&some.0.places) {
            let cut = run(&some, &at);
            if has_both {
                let both = [Count::Fault, Count::Flush]
                    .map(|what| [&quiet, &cut].map(|run| run.did(what)));
                let same = rounds::both_are_more_by_the_same(1, both, [0; 2]);
                assert_eq!(
                    same,
                    Ok(()),
                    "faults and entries, more by this, cut at {at:x?}"
                )
            }
            let always = [Count::Switch, Count::Call, Count::Wake, Count::GaveWay];
            for what in always
                .into_iter()
                .chain(want.iter().skip(2).map(|(what, _)| *what))
            {
                let (did, usual) = (cut.did(what), quiet.did(what));
                let further = did.times - usual.times;
                let by = rounds::cut_of(cuts, what);
                let is_right = by.each_did(1, [usual, did], 0);
                assert_eq!(
                    is_right,
                    Ok(()),
                    "{what:?}: {further:+} with {} cuts at {at:x?}",
                    did.cuts
                );
                let known = needs
                    .iter_mut()
                    .find(|(known, _)| *known as usize == what as usize);
                if let Some((_, [less, more])) = known.filter(|_| did.cuts > 0) {
                    let each = |further: i64| (further + did.cuts - 1).div_euclid(did.cuts);
                    *less = each(-further).max(*less);
                    *more = each(further).max(*more)
                }
            }
        }
        let forks = want
            .iter()
            .any(|(what, _)| matches!(what, Count::RightBack));
        assert_eq!(
            child_first > 0,
            forks,
            "whether a cut lets a child be first"
        );
        let allowed: Vec<_> = cuts.iter().map(|(_, cut)| [cut.less, cut.more]).collect();
        let needed: Vec<_> = needs.iter().map(|(_, each)| *each).collect();
        assert_eq!(
            needed, allowed,
            "so much less and more does a cut need for each of {cuts:?}"
        );
        stop(host)
    })
}
#[test]
fn a_cut_in_a_threads_life() {
    fn lives(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let ids = 2..2 + rounds;
        let threads: Vec<_> = ids
            .clone()
            .map(|_| {
                let here = all.all.here();
                all.moment();
                all.all.leaves();
                here
            })
            .collect();
        let begins = all.begins();
        for (id, thread) in ids.zip(threads) {
            all.all.adds(thread, id, NUMBER);
            all.joins(id, NUMBER)
        }
        all.moment();
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_in_a_threads_life",
        lives,
        &[(Count::Call, 3), (Count::Switch, 2)],
        rounds::OF_A_THREADS_LIFE,
    )
}
#[test]
fn a_cut_there_and_back() {
    fn passes(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let answers = all.all.here();
        for round in 1..=rounds {
            all.hears(WORD, round);
            all.tells(OTHER, round)
        }
        all.moment();
        all.all.leaves();
        let begins = all.begins();
        all.all.adds(answers, 2, NUMBER);
        for round in 1..=rounds {
            all.tells(WORD, round);
            all.hears(OTHER, round)
        }
        all.joins(2, NUMBER);
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_there_and_back",
        passes,
        &[(Count::Call, 4), (Count::Switch, 2)],
        rounds::OF_THERE_AND_BACK,
    )
}
/// Three of them. A round is a page here too, and it costs neither a call nor a switch.
#[test]
fn a_cut_beside_sleepers() {
    const OTHERS: u32 = 3;
    fn sleepers(rounds: u32) -> (Moments, Begin) {
        const REQUEUE: u32 = 3;
        let mut all = Moments::new();
        let ids = 2..2 + OTHERS;
        let threads: Vec<_> = ids
            .clone()
            .map(|_| {
                let here = all.all.here();
                all.moment();
                all.all.0.push(Step::Call(futex(WORD, WAIT, 0)));
                all.all.0.push(Step::Until { back: 2, n: NEVER });
                here
            })
            .collect();
        let begins = all.begins();
        for ((id, thread), number) in ids.zip(threads).zip((NUMBER..).step_by(8)) {
            all.moment();
            all.all.adds(thread, id, number)
        }
        // `until` in `programs/shared_signals.rs`: it gives way first, and then asks how many sleep there.
        all.moment();
        all.all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
        all.moment();
        all.all.0.push(Step::Call([
            with_a_fifth(FUTEX, WORD),
            with_a_third(WORD, 0),
            with_a_fourth(REQUEUE, i32::MAX as u32),
        ]));
        all.all.0.push(Step::Until {
            back: 4,
            n: OTHERS.into(),
        });
        for page in 0..u64::from(rounds) {
            all.moment();
            all.all.0.push(Step::Store(FAR + page * PAGE as u64, 1))
        }
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_beside_sleepers",
        sleepers,
        &[(Count::Call, 0), (Count::Switch, 0)],
        rounds::OF_SLEEPERS,
    )
}
#[test]
fn a_cut_in_a_fork() {
    fn forks(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let ids = 2..2 + rounds;
        let children: Vec<_> = ids
            .clone()
            .map(|_| {
                let here = all.all.here();
                all.writes_its_stack();
                all.takes(3, 1);
                all.moment();
                all.all.ends();
                here
            })
            .collect();
        let begins = all.begins();
        all.all.pipes(OWN, 0, [3, 4]);
        for (id, child) in ids.zip(children) {
            all.all.forks(child, id);
            all.moment();
            all.writes_its_stack();
            all.sends(4);
            all.collects(id)
        }
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_in_a_fork",
        forks,
        &[
            (Count::Call, 5),
            (Count::Switch, 2),
            (Count::Flush, 1 + 1),
            (Count::RightBack, 0),
        ],
        rounds::OF_A_FORK,
    )
}
#[test]
fn a_cut_in_a_vfork() {
    fn lends(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let ids = 2..2 + rounds;
        let children: Vec<_> = ids
            .clone()
            .map(|_| {
                let here = all.all.here();
                all.moment();
                all.all.ends();
                here
            })
            .collect();
        let begins = all.begins();
        for (id, child) in ids.zip(children) {
            all.moment();
            all.all.lends(VFORK, child, id);
            all.collects(id)
        }
        all.moment();
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_in_a_vfork",
        lends,
        &[(Count::Call, 3), (Count::Switch, 2)],
        rounds::OF_A_VFORK,
    )
}
/// The calls of `costs exec`, but for the `execve` itself: nobody waits for that one.
#[test]
fn a_cut_in_a_start() {
    fn starts(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let ids = 2..2 + rounds;
        let children: Vec<_> = ids
            .clone()
            .map(|_| {
                let here = all.all.here();
                all.writes_its_stack();
                all.sends(4);
                all.moment();
                all.all.ends();
                here
            })
            .collect();
        let begins = all.begins();
        for (id, child) in ids.zip(children) {
            all.all.pipes(OWN, 0, [3, 4]);
            all.all.forks(child, id);
            all.moment();
            all.writes_its_stack();
            all.moment();
            all.closes(4);
            all.takes(3, 1);
            all.takes(3, 0);
            all.collects(id);
            all.closes(3)
        }
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_in_a_start",
        starts,
        // `dup3` and `execve` aren't here.
        &[
            (Count::Call, 11 - 2),
            (Count::Switch, 2),
            (Count::Flush, 1 + 1),
            (Count::RightBack, 0),
        ],
        rounds::OF_A_START,
    )
}
#[test]
fn a_cut_in_a_pipe() {
    fn passes(rounds: u32) -> (Moments, Begin) {
        let mut all = Moments::new();
        let child = all.all.here();
        all.writes_its_stack();
        all.closes(4);
        for _ in 0..rounds {
            all.takes(3, 1);
            all.sends(6)
        }
        all.takes(3, 0);
        all.all.ends();
        let begins = all.begins();
        all.all.pipes(OWN, 0, [3, 4]);
        all.all.pipes(OWN, 0, [5, 6]);
        all.all.forks(child, 2);
        all.moment();
        all.writes_its_stack();
        all.moment();
        all.closes(6);
        for _ in 0..rounds {
            all.sends(4);
            all.takes(5, 1)
        }
        all.moment();
        all.closes(4);
        all.collects(2);
        all.all.ends();
        (all, begins)
    }
    the_clock_changes(
        "clocks::a_cut_in_a_pipe",
        passes,
        &[
            (Count::Call, 4),
            (Count::Switch, 2),
            (Count::Flush, 0),
            (Count::RightBack, 0),
        ],
        rounds::OF_A_PIPE,
    )
}
/// `programs/first_child.rs` on x86-64. Both read their stack and then write to it, and here that is a page at [`FAR`].
fn forks_and_uses<const PAGES: u64>(rounds: u32) -> (Moments, Begin) {
    fn uses_its_stack<const PAGES: u64>(all: &mut Moments) {
        for page in 0..PAGES {
            all.all.0.push(Step::Load(FAR + page * PAGE as u64));
            all.all.0.push(Step::Store(FAR + page * PAGE as u64, 1))
        }
    }
    let mut all = Moments::new();
    let ids = 2..2 + rounds;
    let children: Vec<_> = ids
        .clone()
        .map(|_| {
            let here = all.all.here();
            all.moment();
            uses_its_stack::<PAGES>(&mut all);
            all.moment();
            all.all.ends();
            here
        })
        .collect();
    let begins = all.begins();
    for page in 0..PAGES {
        all.all.0.push(Step::Store(FAR + page * PAGE as u64, 1))
    }
    for (id, child) in ids.zip(children) {
        all.all.forks(child, id);
        all.moment();
        uses_its_stack::<PAGES>(&mut all);
        // How the child ended goes onto the stack too.
        all.moment();
        all.all.0.push(Step::Call([WAIT4, id.into(), FAR + 8]));
        all.all.back(WRONG, id)
    }
    all.all.ends();
    (all, begins)
}
#[test]
fn a_cut_after_a_first_child() {
    the_clock_changes(
        "clocks::a_cut_after_a_first_child",
        forks_and_uses::<1>,
        &[
            // `clone`, `wait4`, and the child's end.
            (Count::Call, 3),
            (Count::Switch, 2),
            // The parent writes to its stack. The child has no entry for its code, for the page where the test holds it, and for its stack.
            (Count::Fault, 1 + 3),
            // All the parent's entries at once, and then the one that lets it write again.
            (Count::Flush, 1 + 1),
            (Count::RightBack, 0),
            (Count::PageCopied, 1),
        ],
        rounds::OF_A_FIRST_CHILD,
    )
}
/// The same with three such pages, as a shell's fork has them. The program itself writes to each. So one cut can cost a fault and an entry
/// for each of them, and never one without the other. `what_a_start_costs` in `images/closing.rs` relies on that, and
/// [`rounds::both_are_more_by_the_same`] says when it isn't so.
#[test]
fn a_cut_in_a_fork_with_three_pages() {
    const PAGES: i64 = 3;
    const READS_FIRST: Cut = rounds::of_a_shells_fork(PAGES);
    the_clock_changes(
        "clocks::a_cut_in_a_fork_with_three_pages",
        forks_and_uses::<{ PAGES as u64 }>,
        &[
            (Count::Call, 3),
            (Count::Switch, 2),
            // The parent writes to each. The child has no entry for its code, for the page where the test holds it, and for the first two of
            // these. Its second read brings the third one along.
            (Count::Fault, PAGES + 2 + 2),
            // All the parent's entries at once, and then each that lets it write again.
            (Count::Flush, 1 + PAGES),
            (Count::RightBack, 0),
            (Count::PageCopied, PAGES),
        ],
        &[
            (Count::Switch, Cut { less: 0, more: 1 }),
            (Count::Fault, READS_FIRST),
            (Count::Flush, READS_FIRST),
        ],
    )
}
