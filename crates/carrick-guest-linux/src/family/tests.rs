//! On the fake CPU, without a kernel. Nobody forks here: each child gives its number back, or keeps it as if it were still to
//! come.
extern crate std;

use super::*;
use crate::regs::StoppedInACall;
use carrick_arch::{PAGE, Pages, Ticks};
use carrick_kernel::{
    model::lone,
    AllIdle, Ask, Finding, HowOften, LastOut, ProcessRole, StallReport, Switches, Usage, Used,
};
use carrick_ladder::{
    alone::{alone, stops},
    barrier::Barrier,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{Place, own_errands},
};
use carrick_linux_abi::{
    ExitCode, FromArg, Group, SigAction, SigActionFlag, SigCode, SigInfo, SignalSet, Uid, WaitidOptions,
};
use carrick_mem::{Bytes, MostThreads, STEPS_IN_ONE_HOLD, Tally, as_dyn};
use carrick_wire::End;
use carrick_sync::{Node, Observer};
use std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    iter,
    num::NonZeroU32,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread::yield_now,
    vec::Vec,
};

/// Nobody goes round here for those who are left when something is shown.
fn new_families() -> Families<Fake> {
    Families::new(Box::leak(Box::new(Rests::default())))
}
mod ties;

/// The first process of a new family gets this machine for itself. In the end nobody is left.
fn first_process(test: impl Fn(&mut At<'_, Top>, &Ref<Member<Fake>>) + Sync) {
    first_process_of_each(1, |_, at, first| test(at, first))
}
/// So many families, one after the other.
fn first_process_of_each(
    families: usize,
    test: impl Fn(usize, &mut At<'_, Top>, &Ref<Member<Fake>>) + Sync,
) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, _| {
        for n in 0..families {
            let first = ALL.first(at).expect("memory");
            Member::begins(&first, at);
            test(n, at, &first);
            Member::never_ran(&first, &mut at.lend());
            drop(first);
            own_errands(&mut at.lend());
            assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
            assert_eq!((ALL.abouts.live(), ALL.memories.live()), (0, 0));
        }
    });
}
impl Member<Fake> {
    /// As in every exit: before a thread goes, it takes no more signals, and no halt counts it.
    fn takes_no_more_and_goes(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<Fake>,
        who: Goes,
    ) -> Result<(), RowOf> {
        self.takes_no_more(at, its.nth);
        self.thread_goes(at, its, who)
    }
}
/// Every number that is taken, but for the first process's.
fn taken(at: &mut At<'_, Top>, member: &Member<Fake>) -> Vec<Pid> {
    let mut next = Pid::new(2);
    let known = &member.family.known;
    let each = |known: &mut Known<Fake>, _: &mut At<'_, _>| {
        let one = || {
            let (&pid, _) = known.people.starting_at(&next?)?;
            next = Pid::new(pid.get() + 1);
            Some(pid)
        };
        iter::from_fn(one).collect()
    };
    known.with(at, each)
}
fn pid(n: u32) -> Pid {
    Pid::new(n).expect("a number")
}

/// How a child ends that has this number, so that nobody takes another one's end for it.
fn end_of(pid: Pid) -> Status {
    Status::Exited(ExitCode::new(pid.get() & 0xff).expect("it's small"))
}
/// What a process with this number has used itself. It is another amount for each, so nobody has another one's.
fn used_by(pid: Pid) -> Spent {
    let n = u64::from(pid.get());
    Spent {
        usage: Usage {
            time: Used {
                program: Ticks(1000 * n),
                kernel: Ticks(n),
            },
            faults: HowOften(2 * n),
            switches: Switches {
                slept: HowOften(3 * n),
                gave_way: HowOften(4 * n),
            },
        },
        most: Pages(5 * pid.get() as usize),
    }
}
/// What its parent finds of it.
fn over(pid: Pid) -> Over {
    Over {
        how: end_of(pid),
        spent: used_by(pid),
    }
}
/// A wait has got that one.
fn gets(pid: Pid) -> Got {
    let Over { how, spent } = over(pid);
    Got::Child(pid, how.into(), spent)
}
/// It leaves its family, however many holds that takes.
fn goes(who: &Member<Fake>, at: &mut At<'_, Drain>, how: Status) {
    while !who.leaves(at, how) {}
}
/// Nobody asks for it here.
const A_BIRTH: Birth = Birth::new(NonZeroU64::MIN);
/// What `fork` asks for.
const CHLD: Option<Signal> = Some(Signal::SIGCHLD);
/// As `wait4` asks, for somebody in the first process's group.
fn wants(whom: Whom, flags: u64) -> Wants<Means> {
    let how = WaitOptions::from_arg(flags).expect("good flags");
    let whom = Means::new(whom, || Group::made_by(Pid::FIRST));
    let by = Nth::FIRST;
    Wants { whom, how, by }
}
/// Without any flags.
fn anybody() -> Wants<Means> {
    wants(Whom::Everybody, 0)
}
fn just(pid: Pid) -> Wants<Means> {
    wants(Whom::One(pid), 0)
}
/// What a wait hears that begins now. `None` if it sleeps.
fn asks(at: &mut At<'_, Top>, me: &Member<Fake>, wants: &Wants<Means>) -> Option<Got> {
    loop {
        let known = &me.family.known;
        match known.with(at, |known, at| me.hears_now(at, known, wants)) {
            Now::Says(got) => return Some(got),
            Now::Sleeps => return None,
            Now::LooksAgain => {}
        }
    }
}
/// `first` waits for any child, and gets them all, in this order. Each has ended.
fn gets_all(at: &mut At<'_, Top>, first: &Member<Fake>, row: &[Pid]) {
    for (n, one) in row.iter().enumerate() {
        let looks = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
            let pid = all.found(&just(*one))?;
            let news = all.news_of(pid).expect("it has ended");
            let how = end_of(pid);
            assert_eq!(news, Sender::AChild { child: pid, did: how.into() });
            Some((pid, end_of(pid)))
        };
        let looks = first.children.with(at, looks);
        assert_eq!(looks, Some((*one, end_of(*one))), "a wait for just one");
        match asks(at, first, &anybody()) {
            Some(Got::Child(got, how, spent)) => {
                assert_eq!(got, *one, "whom a wait takes, number {n} of {row:?}");
                assert_eq!(how, end_of(got).into());
                assert_eq!(spent, used_by(got), "what {got:?} has used itself")
            }
            _ => panic!("nobody is there, and it should be {one:?}"),
        }
        first.forgets(at, *one)
    }
    let nobody = asks(at, first, &anybody());
    assert!(
        matches!(nobody, Some(Got::Nobody)),
        "somebody else is there"
    )
}
/// The first process has some children, then another one leaves it more, half of them over, and then it gets some again. When all
/// have ended, it waits for any of them, again and again.
///
/// The first round is what real Linux did with these very numbers (6.12, x86-64): process 1 had 304 and 302, and got the
/// four of a parent that had made them just when the numbers began again. Then it made 303, and all ended. It got them as
/// they stand here.
#[test]
fn a_row_keeps_its_order() {
    const ROUNDS: usize = if cfg!(miri) { 5 } else { 500 };
    alone("family::tests::a_row_keeps_its_order", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut numbers = Mixed(round as u32);
            let mut mixed = |mut all: Vec<Pid>| {
                for n in 1..all.len() {
                    all.swap(n, numbers.below(n as u32 + 1) as usize)
                }
                all
            };
            // The first one's own, then the orphans, and then those that the first one gets later.
            let linuxs = [304, 302, 4_194_302, 4_194_303, 300, 301, 303];
            let (row, from, to) = if round == 0 {
                (linuxs.map(pid).to_vec(), 2, 6)
            } else {
                let row = mixed((1_000..1_040).map(pid).collect());
                (row, round % 9, 9 + round % 31)
            };
            let parent = has_a_child(at, first);
            let comes = |at: &mut At<'_, Top>, to: &Member<Fake>, who: &[Pid]| {
                let mut all = Vec::new();
                for one in who {
                    let before = pid(one.get() - 1);
                    first.family.known.with(at, |known, _| known.last = before);
                    let child = has_a_child(at, to);
                    assert_eq!(child.pid, *one);
                    all.push(child)
                }
                all
            };
            let mut children = comes(at, first, &row[..from]);
            children.extend(comes(at, &parent, &row[from..to]));
            let ends = |at: &mut At<'_, Top>, all: &[Ref<Member<Fake>>], who: &[Pid]| {
                for one in who {
                    let child = all.iter().find(|child| child.pid == *one);
                    let child = child.expect("one of them");
                    goes(child, &mut at.lend(), end_of(*one))
                }
            };
            let orphans = mixed(row[from..to].to_vec());
            let (early, _) = orphans.split_at(orphans.len() / 2);
            ends(at, &children, early);
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            children.extend(comes(at, first, &row[to..]));
            let mut late = mixed(row.clone());
            late.retain(|one| !early.contains(one));
            ends(at, &children, &late);
            gets_all(at, first, &[&[parent.pid], &row[..]].concat());
            assert_eq!(taken(at, first), [])
        })
    })
}
/// As after a fork.
pub(crate) fn has_a_child(at: &mut At<'_, Top>, parent: &Member<Fake>) -> Ref<Member<Fake>> {
    has_a_child_that_sends(at, parent, CHLD)
}
/// This one of its threads has made it.
fn has_a_child_of(
    at: &mut At<'_, Top>,
    parent: &Member<Fake>,
    by: Nth,
) -> Ref<Member<Fake>> {
    has_a_child_with(at, parent, by, CHLD)
}
/// It has a process in the kernel from now on, though without a thread. So somebody can end it, and whoever hears of what it did asks for that.
fn has_a_process(at: &mut At<'_, Top>, who: &Member<Fake>) -> Ref<Process<Fake>> {
    static ROLES: LazyLock<Pool<NoRole>> = LazyLock::new(Pool::new::<Fake>);
    let role = Ref::new(at, &ROLES, NoRole).expect("memory");
    let process = lone::a_process(at, as_dyn!(role, dyn ProcessRole<Fake>)).expect("memory");
    who.family.known.with(at, |known, _| {
        let number = known.people.get_mut(&who.pid).expect("it's in the family");
        let Person::Lives { process: slot, .. } = &mut number.person else {
            panic!("it lives")
        };
        *slot = Some(process.clone())
    });
    process
}
struct NoRole;
impl Pooled for NoRole {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Fake> for NoRole {
    fn ending(&self, _: &mut LastOut<'_, Fake>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        0
    }
    fn audit(&self, _: &mut AllIdle<'_, Fake>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}
/// As after a `clone` that asks for this signal when the child ends.
fn has_a_child_that_sends(
    at: &mut At<'_, Top>,
    parent: &Member<Fake>,
    at_its_end: Option<Signal>,
) -> Ref<Member<Fake>> {
    has_a_child_with(at, parent, Nth::FIRST, at_its_end)
}
fn has_a_child_with(
    at: &mut At<'_, Top>,
    parent: &Member<Fake>,
    by: Nth,
    at_its_end: Option<Signal>,
) -> Ref<Member<Fake>> {
    let child = parent
        .expects(at, by, at_its_end, Memory::Copied)
        .ok()
        .expect("memory");
    let Unborn {
        member,
        place,
        at_its_end,
        ..
    } = child;
    parent.family.known.with(at, |known, at| {
        let Belongs { group, .. } = known.begins(member.clone(), Some(parent.pid), None);
        let its = (member.pid, known.birth_of(member.pid));
        (parent.children).with(at, |all, _| all.gets(place, its, at_its_end, group, by))
    });
    member.has_used(&mut at.lend(), used_by(member.pid));
    member
}
/// `test` has families of its own, and each has to go with the last one who has it.
fn families(test: impl Fn(&mut At<'_, Top>, &'static Families<Fake>) + Sync) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, _| {
        test(at, &ALL);
        own_errands(&mut at.lend());
        assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
        assert_eq!((ALL.abouts.live(), ALL.memories.live()), (0, 0));
    });
}
/// A launch has made its family, and fails before the first process begins (#4758).
#[test]
fn a_family_that_never_begins_just_goes() {
    alone(
        "family::tests::a_family_that_never_begins_just_goes",
        || families(|at, all| drop(all.first(at).expect("memory"))),
    )
}
const STILL_TAKEN: &str = "a number is still taken";
/// The first process lives, and its family goes. The two have each other, so that takes a second family: here the first one's
/// number belongs to a process of the other.
#[test]
fn nobody_goes_before_the_first() {
    let name = "family::tests::nobody_goes_before_the_first";
    stops(name, STILL_TAKEN, || {
        families(|at, all| {
            let [one, other] = [(); 2].map(|()| all.first(at).expect("memory"));
            (one.family.known).with(at, |known, _| known.begins(other.clone(), None, None));
        })
    })
}
/// A family goes, and a number is taken for a child that never came. Whoever forks gives it back.
#[test]
fn nobody_goes_before_a_child() {
    stops(
        "family::tests::nobody_goes_before_a_child",
        STILL_TAKEN,
        || {
            families(|at, all| {
                let first = all.first(at).expect("memory");
                drop(first.expects(at, Nth::FIRST, CHLD, Memory::Copied))
            })
        },
    )
}

/// How many sizes a piece of the heap can have: 64 bytes, 128, and so on up to a page.
const SIZES: usize = 7;
/// More pieces of any size than a child needs of its family.
const ENOUGH: usize = 5;
/// No frame is free while `f` runs, and there are only so many pieces of one size. Of the others there are enough.
fn with_few<R>(
    at: &mut At<'_, Top>,
    (size, few): (usize, usize),
    f: impl FnOnce(&mut At<'_, Top>) -> R,
) -> R {
    static ZEROS: [u8; PAGE] = [0; PAGE];
    // What the last child had is still on its way back.
    own_errands(&mut at.lend());
    let piece = |at: &mut At<'_, Top>, size: usize| Bytes::<Fake>::new(at, &ZEROS[..64 << size]);
    let mut all: [Vec<_>; SIZES] = Default::default();
    for (size, pieces) in all.iter_mut().enumerate() {
        pieces.extend((0..ENOUGH).map(|_| piece(at, size).expect("memory")))
    }
    let (done, _) = Refuse::From(0).during(|| {
        for (one, pieces) in all.iter_mut().enumerate() {
            while let Ok(more) = piece(at, one) {
                pieces.push(more)
            }
            pieces.truncate(pieces.len() - if one == size { few } else { ENOUGH })
        }
        own_errands(&mut at.lend());
        f(at)
    });
    drop(all);
    own_errands(&mut at.lend());
    done
}
/// A fork finds no memory, at each place where its family needs some. Nobody has a number after that.
#[test]
fn no_memory_for_a_child() {
    alone("family::tests::no_memory_for_a_child", || {
        first_process(|at, first| {
            let places = |at: &mut At<'_, Top>, memory| {
                let mut failed = 0;
                for size in 0..SIZES {
                    for few in 0..=ENOUGH {
                        let child = with_few(at, (size, few), |at| {
                            first.expects(at, Nth::FIRST, CHLD, memory)
                        });
                        match child {
                            Ok(child) => {
                                first.never_comes(at, child);
                                break;
                            }
                            Err(NoChild::NoMemory) => failed += 1,
                            Err(NoChild::NoNumber) => panic!("there are numbers"),
                            Err(NoChild::Signal) => panic!("nobody has sent one"),
                            Err(NoChild::Killed(_)) => panic!("nobody kills it"),
                        }
                        let numbers = taken(at, first);
                        assert_eq!(numbers, [], "a child that never was has a number");
                    }
                }
                failed
            };
            // Its actions for signals, its first thread's signal state, two for who has sent what waits, what is said of its memory, what others may ask about it,
            // its alarm's place at a clock, two pieces for its place with its parent, one for its number, one for the number's place, and itself. A shared
            // memory has its first owner's.
            let failed = [Memory::Copied, Memory::Shared].map(|memory| places(at, memory));
            assert_eq!(failed, [12, 11], "places where a family needs memory");
        })
    })
}
/// After the highest number comes 300, and whoever comes gets the next one that is free.
///
/// Nothing here takes all of them, for which fork(2) has EAGAIN: four million processes don't fit into a test.
#[test]
fn after_the_highest_number() {
    alone("family::tests::after_the_highest_number", || {
        first_process(|at, first| {
            let last_was = |at: &mut At<'_, Top>, n: u32| {
                first.gave_out_last(at, pid(n))
            };
            let next = |at: &mut At<'_, Top>| {
                first
                    .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                    .ok()
                    .expect("a number")
            };
            let numbers = |all: &[Unborn<Fake>]| -> Vec<u32> {
                all.iter().map(|child| child.member().pid().get()).collect()
            };
            last_was(at, HIGHEST - 1);
            let mut all: Vec<_> = (0..3).map(|_| next(at)).collect();
            assert_eq!(
                numbers(&all),
                [4_194_303, 300, 301],
                "the highest, and then"
            );
            first.never_comes(at, all.remove(1));
            last_was(at, HIGHEST - 1);
            all.extend([next(at), next(at)]);
            let free = "the next ones that are free";
            assert_eq!(numbers(&all), [4_194_303, 301, 300, 302], "{free}");
            all.into_iter()
                .for_each(|child| first.never_comes(at, child));
            assert_eq!(taken(at, first), [])
        })
    })
}
/// Whoever takes the next number holds the lock of the family, and all of the kernel's spinlocks are one for now. So every CPU waits for
/// this search (#4962). It takes four steps for each level of the map: 8 levels with 200 numbers in a row, and 16 with 32,768. When it
/// went past each number, that was 458,818 steps.
#[test]
fn many_numbers_hold_nobody_up() {
    const FEW: (u32, u64) = (200, 32);
    const MANY: (u32, u64) = (32 << 10, 64);
    let all = if cfg!(miri) { &[FEW][..] } else { &[MANY, FEW] };
    alone("family::tests::many_numbers_hold_nobody_up", || {
        static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
        let setup = Setup {
            cpus: 1,
            ram: 256 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, _| {
            for &(many, exactly) in all {
                let first = ALL.first(at).expect("memory");
                Member::begins(&first, at);
                let last_was = |at: &mut At<'_, Top>, n: u32| {
                    first.gave_out_last(at, pid(n))
                };
                let next = |at: &mut At<'_, Top>| {
                first
                    .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                    .ok()
                    .expect("a number")
            };
                last_was(at, AND_THEN - 1);
                let mut taken: Vec<_> = (0..many).map(|_| next(at)).collect();
                // The search has to go past all of them, from the first on.
                last_was(at, HIGHEST);
                let (child, steps) = Fake::longest_hold(|| next(at));
                assert_eq!(child.member().pid(), pid(AND_THEN + many));
                let limit = u64::from(STEPS_IN_ONE_HOLD);
                assert!(steps <= limit, "too many steps in one hold: {steps} past {many} numbers");
                assert_eq!(steps, exactly, "steps past {many} numbers");
                taken.push(child);
                last_was(at, HIGHEST);
                let ((thread, _), thread_steps) = Fake::longest_hold(|| {
                    first.expects_a_thread(at, Begins::AtOnce).ok().expect("a thread number")
                });
                assert_eq!(thread.tid(), Tid::first_of(pid(AND_THEN + many + 1)));
                assert!(
                    thread_steps <= limit,
                    "too many steps in one hold: {thread_steps} past {many} numbers for a thread"
                );
                assert_eq!(thread_steps, exactly, "thread steps past {many} numbers");
                first.never_comes_a_thread(at, thread);
                taken.into_iter()
                    .for_each(|child| first.never_comes(at, child));
                Member::never_ran(&first, &mut at.lend());
                drop(first);
                own_errands(&mut at.lend());
            }
        });
    })
}
/// Numbers are taken and given back in any order. Each time it's the next one that is free after the last, as a plain list says it, and
/// after the highest the search begins again at 300. A child that never came was not the last.
#[test]
fn each_number_is_the_next_that_is_free() {
    const STEPS: u32 = if cfg!(miri) { 200 } else { 20_000 };
    /// So many are taken at the most.
    const ROOM: u32 = 24;
    alone("family::tests::each_number_is_the_next_that_is_free", || {
        first_process(|at, first| {
            let mut all: BTreeMap<u32, Unborn<Fake>> = BTreeMap::new();
            let mut last = AND_THEN;
            let mut seed = 1_u32;
            let mut any = |below: u32| {
                // From Knuth: a full period, and its high bits are good enough.
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 16) % below
            };
            for step in 0..STEPS {
                match any(8) {
                    // Near the end, or just behind the first ones.
                    0 => {
                        last = [HIGHEST - any(4), AND_THEN + any(ROOM)][any(2) as usize];
                        (first.family.known).with(at, |known, _| known.last = pid(last))
                    }
                    1..5 if all.len() < ROOM as usize => {
                        let mut numbers = (last + 1..=HIGHEST).chain(AND_THEN..=HIGHEST);
                        let free = numbers.find(|n| !all.contains_key(n)).expect("a number");
                        let child = first
                            .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                            .ok()
                            .expect("a number");
                        let got = child.member().pid().get();
                        assert_eq!(got, free, "the next one after {last}, step {step}");
                        all.insert(got, child);
                        last = got
                    }
                    _ => {
                        let at_least = any(ROOM) + AND_THEN;
                        let one = all.range(at_least..).next().map(|(&n, _)| n);
                        if let Some((n, child)) = one.and_then(|n| all.remove_entry(&n)) {
                            first.never_comes(at, child);
                            last -= u32::from(n == last)
                        }
                    }
                }
                // As a CPU does on its way back to a program. Until then nobody gets the memory of what is over.
                own_errands(&mut at.lend());
            }
            all.into_values()
                .for_each(|child| first.never_comes(at, child));
            assert_eq!(taken(at, first), [])
        })
    })
}
/// Process 1, two of its children, and a grandchild. One child is over, and another number is only just taken by a fork. Each of the
/// living asks for each kind of target.
///
/// Real Linux has found the same ones (6.12, x86-64), in a PID namespace with these processes.
#[test]
fn whom_a_call_means() {
    alone("family::tests::whom_a_call_means", || {
        first_process(|at, first| {
            let [parent, over] = [(); 2].map(|_| has_a_child(at, first));
            let child = has_a_child(at, &parent);
            goes(&over, &mut at.lend(), end_of(over.pid));
            let comes = first
                .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                .ok()
                .expect("a number");
            let found = |at: &mut At<'_, Top>, me: &Member<Fake>, whom: Whom| {
                let (mut lives, mut left) = (Vec::new(), Vec::new());
                let anybody = me.means(at, whom, |_, pid, found| match found {
                    Found::Lives { member, process } => {
                        assert!(process.is_none(), "nobody here has a thread");
                        assert_eq!(member.pid, pid);
                        lives.push(pid.get())
                    }
                    Found::Over => left.push(pid.get()),
                });
                assert_eq!(anybody, !(lives.is_empty() && left.is_empty()));
                (lives, left)
            };
            let numbers = [first, &parent, &over, &child, comes.member()].map(|one| one.pid.get());
            assert_eq!(numbers, [1, 2, 3, 4, 5]);
            let none = || (Vec::new(), Vec::new());
            for me in [first, &parent, &child] {
                let of = |one: u32| {
                    if one == 3 {
                        (Vec::new(), [3].to_vec())
                    } else {
                        ([one].to_vec(), Vec::new())
                    }
                };
                for one in 1..=4 {
                    let got = found(at, me, Whom::One(pid(one)));
                    assert_eq!(got, of(one), "one by its number")
                }
                for one in [5, 6, HIGHEST] {
                    let got = found(at, me, Whom::One(pid(one)));
                    assert_eq!(got, none(), "a number that nobody has yet")
                }
                let all = ([1, 2, 4].to_vec(), [3].to_vec());
                let ours = Whom::Group(Group::made_by(Pid::FIRST));
                assert_eq!(found(at, me, Whom::OwnGroup), all, "one's own group");
                assert_eq!(found(at, me, ours), all, "the group of process 1");
                let another = Whom::Group(Group::made_by(parent.pid));
                assert_eq!(found(at, me, another), none(), "a group that nobody is in");
                let mut others = all;
                others.0.retain(|one| ![1, me.pid.get()].contains(one));
                assert_eq!(
                    found(at, me, Whom::Everybody),
                    others,
                    "everybody but process 1 and oneself"
                )
            }
            first.never_comes(at, comes);
            first.forgets(at, over.pid);
            let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(over.pid)));
            for one in [child, parent] {
                goes(&one, &mut at.lend(), end_of(one.pid));
            }
            for one in [4, 2] {
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(pid(one))));
                first.forgets(at, pid(one))
            }
            assert_eq!(taken(at, first), []);
        })
    })
}

/// Numbers that look like chance, and are the same each time.
struct Mixed(u32);
impl Mixed {
    /// Less than `n`.
    fn below(&mut self, n: u32) -> u32 {
        // From Knuth: a full period, and its high bits are good enough.
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (self.0 >> 16) % n
    }
}
/// `WNOHANG`, `WSTOPPED`, `WEXITED`, `WNOWAIT`, `__WALL` and `__WCLONE`.
const FLAGS: [u64; 6] = [1, 2, 4, 1 << 24, 1 << 30, 1 << 31];
/// A child counts for its parent once that has waited for it, and brings with it all whom it has waited for itself: getrusage(2),
/// RUSAGE_CHILDREN. A look adds nothing, and nor does a child that nobody waits for.
#[test]
fn whom_a_parent_has_waited_for_counts() {
    alone("family::tests::whom_a_parent_has_waited_for_counts", || {
        first_process(|at, first| {
            let waits = |at: &mut At<'_, Top>, who: &Member<Fake>, flags| {
                let got = asks(at, who, &wants(Whom::Everybody, flags));
                let Some(Got::Child(pid, _, spent)) = got else {
                    panic!("a child has ended: {got:?}")
                };
                (pid, spent)
            };
            let ends = |at: &mut At<'_, Top>, who: &Member<Fake>| {
                goes(who, &mut at.lend(), end_of(who.pid))
            };
            let parent = has_a_child(at, first);
            let [child, orphan] = [(); 2].map(|_| has_a_child(at, &parent));
            ends(at, &child);
            assert_eq!(parent.waited_for(at), Spent::NOTHING, "nobody has waited yet");
            let look = Wants {
                whom: Means::All,
                how: WaitidOptions::from_arg(4 | 1 << 24).expect("good flags").0,
                by: Nth::FIRST,
            };
            let looks = asks(at, &parent, &look);
            let its = Got::Child(child.pid, end_of(child.pid).into(), used_by(child.pid));
            assert_eq!(looks, Some(its), "whoever only looks hears it too");
            assert_eq!(parent.waited_for(at), Spent::NOTHING, "a look adds nothing");
            assert_eq!(waits(at, &parent, 0), (child.pid, used_by(child.pid)));
            parent.forgets(at, child.pid);
            assert_eq!(parent.waited_for(at), used_by(child.pid), "one child");
            ends(at, &orphan);
            ends(at, &parent);
            let both = used_by(parent.pid).and(used_by(child.pid));
            let larger = used_by(parent.pid.max(child.pid)).most;
            assert_eq!(both.most, larger, "the peak of a child and its own");
            let its_clock = |at: &mut At<'_, Top>| {
                let whose = Worker::Process(Some(Tid::first_of(parent.pid)));
                first.who_works(at, Tid::FIRST, (whose, Asks::WhatItShows))
            };
            let its = used_by(parent.pid).usage.time;
            let shows = matches!(its_clock(at), Some(Works::Over(worked)) if worked == its);
            assert!(shows, "its clock is only its own");
            assert_eq!(waits(at, first, 0), (parent.pid, both), "a child and its own");
            assert_eq!(first.waited_for(at), both, "a child and its own");
            first.forgets(at, parent.pid);
            assert!(its_clock(at).is_none(), "it has gone, and its clock too");
            assert_eq!(waits(at, first, 0), (orphan.pid, used_by(orphan.pid)));
            first.forgets(at, orphan.pid);
            let all = both.and(used_by(orphan.pid));
            assert_eq!(first.waited_for(at), all, "an orphan counts here, and not before");
            wants_with_sigchld(at, first, ChildSignal::Ignored);
            let ignored = has_a_child(at, first);
            ends(at, &ignored);
            assert_eq!(first.waited_for(at), all, "nobody has waited for this one");
        })
    })
}
/// What `waitid` may ask. Every flag beside every other, but for those that ask for nothing.
fn each_way_to_wait() -> impl Iterator<Item = WaitOptions> {
    (0..1 << FLAGS.len()).filter_map(|some: u32| {
        let flags = (0..).zip(FLAGS).filter(|(n, _)| some >> n & 1 != 0);
        let flags = flags.map(|(_, flag)| flag).sum();
        WaitidOptions::from_arg(flags).map(|WaitidOptions(how)| how)
    })
}
/// Families of up to six children. Some have ended, some send no signal when they end, and some are in a group of their own or in
/// that of another one. Every wait there is hears what wait(2) says, worked out here by looking at each child in turn. A wait that
/// only looks takes nothing, and the others take one child.
#[test]
fn what_each_wait_hears() {
    const ROUNDS: usize = if cfg!(miri) { 3 } else { 300 };
    alone("family::tests::what_each_wait_hears", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            let mut all = World::new(at, first);
            for _ in 0..mixed.below(7) {
                let ordinary = mixed.below(3) > 0;
                let child = all.forks(at, 1, CHLD.filter(|_| ordinary));
                if mixed.below(2) > 0 {
                    all.ends(at, child)
                }
            }
            // Somebody moves, not in the order in which they came, and keeps the place in that.
            let mut move_one = |at: &mut At<'_, Top>, all: &mut World| {
                let children = &all.plain.0[1..];
                let mut one = || children[mixed.below(children.len() as u32) as usize].pid;
                let (who, group) = (one(), one());
                all.setpgid(at, 1, who, group)
            };
            for _ in 1..all.plain.0.len() {
                move_one(at, &mut all)
            }
            // Whoever is asked for by its number is gone before anybody asks for its group, so another one comes first each time.
            let mut whom: Vec<_> = each_target().collect();
            let turn = round % whom.len();
            whom.rotate_left(turn);
            for how in each_way_to_wait() {
                for &whom in &whom {
                    let got = all.waits(at, Wants { whom, how, by: Nth::FIRST });
                    if matches!(got, Some(Hears::Child(_))) && !how.only_looks() {
                        // Another one in its place, so that there is always something to find.
                        let child = all.forks(at, 1, CHLD);
                        all.ends(at, child);
                        move_one(at, &mut all)
                    }
                }
            }
            all.all_go(at)
        })
    })
}
/// Whom a process may wait for, with the first few numbers.
fn each_target() -> impl Iterator<Item = Whom> {
    let numbers = (2..9).map(|n| Whom::One(pid(n)));
    let groups = [1, 2, 3, 4, 5, 9].map(|n| Whom::Group(Group::made_by(pid(n))));
    numbers
        .chain(groups)
        .chain([Whom::OwnGroup, Whom::Everybody])
}
/// What a program can want done with SIGCHLD. With the last two its children leave nothing behind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildSignal {
    Default,
    Ignored,
    /// `SA_NOCLDWAIT`
    NoZombies,
}
/// `who` wants this done with SIGCHLD from now on.
fn wants_with_sigchld(at: &mut At<'_, Top>, who: &Member<Fake>, what: ChildSignal) {
    let mut new = SigAction::NONE;
    match what {
        ChildSignal::Default => {}
        ChildSignal::Ignored => new.handler = SigAction::IGNORE,
        ChildSignal::NoZombies => new.flags = SigActionFlag::NOCLDWAIT.into(),
    }
    who.signals.wants(at, Signal::SIGCHLD, new);
}
/// Whoever has a descriptor of a process sees that it has ended, and that nothing is left of it: somebody has waited for it, its parent doesn't
/// want to hear of its children, its parent ends and nobody waits for orphans, or it never ran.
#[test]
fn each_way_in_which_a_process_is_gone() {
    alone(
        "family::tests::each_way_in_which_a_process_is_gone",
        || {
            first_process(|at, first| {
                let ends = |at: &mut At<'_, Top>, who: &Member<Fake>| {
                    goes(who, &mut at.lend(), end_of(who.pid))
                };
                let stage = |at: &mut At<'_, Top>, of: &Member<Fake>, is: Stage, what: &str| {
                    let now = of.about.end.stage(at).is();
                    assert_eq!(now, is, "somebody has a descriptor of it: {what}")
                };
                let [waited, ignored, parent] = [(); 3].map(|()| has_a_child(at, first));
                let [orphan, lives] = [(); 2].map(|()| has_a_child(at, &parent));
                stage(at, &waited, Stage::LIVES, "it lives");
                ends(at, &waited);
                stage(at, &waited, Stage::ENDED, "it has ended");
                first.forgets(at, waited.pid);
                stage(at, &waited, Stage::GONE, "somebody has waited for it");
                ends(at, &orphan);
                stage(at, &orphan, Stage::ENDED, "its parent lives");
                wants_with_sigchld(at, first, ChildSignal::Ignored);
                ends(at, &ignored);
                stage(at, &ignored, Stage::GONE, "its parent ignores that");
                ends(at, &parent);
                stage(at, &parent, Stage::GONE, "its parent ignores that");
                stage(at, &orphan, Stage::GONE, "whoever got it ignores that");
                stage(at, &lives, Stage::LIVES, "it has another parent");
                ends(at, &lives);
                stage(at, &lives, Stage::GONE, "nobody will wait for it");
                let never = has_a_child(at, first);
                Member::never_ran(&never, &mut at.lend());
                stage(at, &never, Stage::GONE, "it never ran");
                first.children.with(at, |all, _| drop(all.loses(never.pid)));
            })
        },
    )
}
/// Somebody has a descriptor of a child, and another thread waits for that. Then the same parent has another child with the same number. A wait
/// for the descriptor finds nobody, and one for the number finds the new one.
#[test]
fn a_pidfd_is_no_number() {
    alone("family::tests::a_pidfd_is_no_number", || {
        first_process(|at, first| {
            let this = |at: &mut At<'_, Top>, child: &Member<Fake>| {
                let birth = (first.family.known).with(at, |known, _| known.birth_of(child.pid));
                let Wants { how, by, .. } = anybody();
                let whom = Means::ThisOne(child.pid, birth);
                Wants { whom, how, by }
            };
            let old = has_a_child(at, first);
            let the_old_one = this(at, &old);
            assert!(asks(at, first, &the_old_one).is_none(), "it lives");
            goes(&old, &mut at.lend(), end_of(old.pid));
            assert_eq!(asks(at, first, &the_old_one), Some(gets(old.pid)));
            first.forgets(at, old.pid);
            let before = pid(old.pid.get() - 1);
            (first.family.known).with(at, |known, _| known.last = before);
            let new = has_a_child(at, first);
            assert_eq!(new.pid, old.pid, "the number has come back");
            let the_new_one = this(at, &new);
            let finds_nobody = |at: &mut At<'_, Top>| {
                let got = asks(at, first, &the_old_one);
                assert_eq!(got, Some(Got::Nobody), "the old one has gone")
            };
            finds_nobody(at);
            assert!(asks(at, first, &the_new_one).is_none(), "the new one lives");
            goes(&new, &mut at.lend(), end_of(new.pid));
            finds_nobody(at);
            for (whom, is_there) in [(&the_old_one, false), (&the_new_one, true)] {
                let Means::ThisOne(one, birth) = whom.whom else {
                    unreachable!("made here")
                };
                let from = signal::OfProcess::a_value;
                let whom = OfWhom::ThisOne(one, birth);
                let sent = first.sends_as(at, whom, None, signal::To::Process, from());
                assert_eq!(sent, Ok(is_there), "a signal goes to the one it's for");
                let thread = (Tid::first_of(one), birth);
                let sent = first.sends_to_this_one(at, thread, None, from());
                assert_eq!(sent, Ok(is_there), "to its first thread too")
            }
            assert_eq!(asks(at, first, &the_new_one), Some(gets(new.pid)));
            first.forgets(at, new.pid)
        })
    })
}
/// A process 1, and a parent in its middle. What each sees when SIGCHLD is ignored, as #4694 has it from real Linux (facts 5 to 8).
#[test]
fn ignored_children_leave_nothing() {
    alone("family::tests::ignored_children_leave_nothing", || {
        first_process(|at, first| {
            let ends = |at: &mut At<'_, Top>, child: &Member<Fake>| {
                goes(child, &mut at.lend(), end_of(child.pid))
            };
            let hears = |at: &mut At<'_, Top>, who: &Member<Fake>, wants| asks(at, who, &wants);
            let is_there =
                |at: &mut At<'_, Top>, child: &Member<Fake>| taken(at, first).contains(&child.pid);
            // It counts when the child ends. What has ended before stays.
            let [early, late, last] = [(); 3].map(|_| has_a_child(at, first));
            ends(at, &early);
            wants_with_sigchld(at, first, ChildSignal::Ignored);
            assert!(hears(at, first, just(late.pid)).is_none(), "one that lives");
            ends(at, &late);
            assert!(!is_there(at, &late), "a number after an ignored end");
            let got = hears(at, first, just(late.pid));
            assert!(
                matches!(got, Some(Got::Nobody)),
                "a wait for one that has gone, while another lives"
            );
            let got = hears(at, first, anybody());
            assert!(
                matches!(got, Some(Got::Child(pid, ..)) if pid == early.pid),
                "one that ended before"
            );
            first.forgets(at, early.pid);
            assert!(hears(at, first, anybody()).is_none(), "one still lives");
            // Not when the child is made.
            wants_with_sigchld(at, first, ChildSignal::Default);
            ends(at, &last);
            let got = hears(at, first, anybody());
            assert!(
                matches!(got, Some(Got::Child(pid, ..)) if pid == last.pid),
                "no longer ignored"
            );
            first.forgets(at, last.pid);
            // Only for a child that sends SIGCHLD.
            wants_with_sigchld(at, first, ChildSignal::Ignored);
            let silent = has_a_child_that_sends(at, first, None);
            ends(at, &silent);
            let all = wants(Whom::Everybody, 1 << 30);
            let got = hears(at, first, all);
            assert!(
                matches!(got, Some(Got::Child(pid, ..)) if pid == silent.pid),
                "one that sends no SIGCHLD"
            );
            first.forgets(at, silent.pid);
            // A child has its parent's setting, and an orphan that has ended goes as soon as process 1 would get it.
            let parent = has_a_child(at, first);
            let (remains, ..) = parent.family.known.with(at, |_, at| {
                let budget = &mut signal::Budget::of_one_hold();
                (parent.signals)
                    .hears_of_a_child(at, None, FromAChild::default(), budget, |_, remains| remains)
            });
            assert_eq!(remains, Remains::Nothing, "what a child has of its parent");
            wants_with_sigchld(at, &parent, ChildSignal::Default);
            let [dead, lives] = [(); 2].map(|_| has_a_child(at, &parent));
            ends(at, &dead);
            assert!(is_there(at, &dead));
            ends(at, &parent);
            assert!(!is_there(at, &parent), "the parent");
            assert!(!is_there(at, &dead), "an orphan that had ended");
            assert!(
                hears(at, first, anybody()).is_none(),
                "an orphan that lives"
            );
            ends(at, &lives);
            assert!(matches!(hears(at, first, anybody()), Some(Got::Nobody)));
            assert_eq!(taken(at, first), []);
        })
    })
}
/// Its first parent asked for no signal, so that one's own plain wait wouldn't have seen it. Process 1's does, whether it ended
/// before its parent or after it (#4694, fact 3).
#[test]
fn an_orphan_is_an_ordinary_child() {
    alone("family::tests::an_orphan_is_an_ordinary_child", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let row = [(); 2].map(|_| has_a_child_that_sends(at, &parent, None));
            let [before, after] = &row;
            goes(before, &mut at.lend(), end_of(before.pid));
            let own = parent.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &anybody()));
            assert!(matches!(own, Handed::Its(Got::Nobody)), "its first parent's plain wait");
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            goes(after, &mut at.lend(), end_of(after.pid));
            gets_all(at, first, &[parent.pid, before.pid, after.pid]);
            assert_eq!(taken(at, first), []);
        })
    })
}
/// Its parent asked for no signal, so only a wait with `__WCLONE` sees it. Once it is another program it's the other way round:
/// execve(2).
#[test]
fn another_program_is_an_ordinary_child() {
    alone("family::tests::another_program_is_an_ordinary_child", || {
        first_process(|at, first| {
            let child = has_a_child_that_sends(at, first, None);
            let clones = || wants(Whom::Everybody, 1 << 31);
            let hear = |at: &mut At<'_, Top>| {
                [anybody(), clones()].map(|wants| asks(at, first, &wants).map(hears))
            };
            assert_eq!(hear(at), [Some(Hears::Nobody), None], "of a clone child");
            child.begins_again(at);
            assert_eq!(
                hear(at),
                [None, Some(Hears::Nobody)],
                "of another program"
            );
            goes(&child, &mut at.lend(), end_of(child.pid));
            let got = asks(at, first, &clones()).map(hears);
            assert_eq!(got, Some(Hears::Nobody), "of one that has ended");
            gets_all(at, first, &[child.pid]);
            assert_eq!(taken(at, first), []);
        })
    })
}
/// Its parent asked for no signal, and becomes another program itself. From then on that child sends SIGCHLD, and leaves nothing if that is
/// ignored. A plain wait doesn't see it any better. The next child is as this program wants it (Linux 6.12, x86-64: `another`).
#[test]
fn its_parent_is_another_program() {
    alone("family::tests::its_parent_is_another_program", || {
        first_process(|at, first| {
            let clones = || wants(Whom::Everybody, 1 << 31);
            let hear = |at: &mut At<'_, Top>| {
                [anybody(), clones()].map(|wants| asks(at, first, &wants).map(hears))
            };
            // From now on SIGCHLD is held back, so it waits here for whoever asks.
            assert!(!first.signals.has_come(at, Signal::SIGCHLD));
            // Whether SIGCHLD comes when it ends, and whether anything is left of it.
            let ends = |at: &mut At<'_, Top>, child: &Member<Fake>| {
                goes(child, &mut at.lend(), end_of(child.pid));
                let comes = first.signals.has_come(at, Signal::SIGCHLD);
                (comes, taken(at, first).contains(&child.pid))
            };
            let [early, old, ignored] =
                [(); 3].map(|_| has_a_child_that_sends(at, first, None));
            assert_eq!(ends(at, &early), (false, true), "one that ended before that");
            assert!(matches!(asks(at, first, &clones()), Some(Got::Child(..))));
            first.forgets(at, early.pid);
            first.begins_again(at);
            let new = has_a_child_that_sends(at, first, None);
            assert_eq!(hear(at), [Some(Hears::Nobody), None], "while all live");
            assert_eq!(ends(at, &old), (true, true), "an old one");
            let its = Hears::Child(old.pid.get());
            let want = [Some(Hears::Nobody), Some(its)];
            assert_eq!(hear(at), want, "of an old one that has ended");
            first.forgets(at, old.pid);
            assert_eq!(ends(at, &new), (false, true), "a new one");
            first.forgets(at, new.pid);
            wants_with_sigchld(at, first, ChildSignal::Ignored);
            let new = has_a_child_that_sends(at, first, None);
            assert_eq!(ends(at, &ignored), (false, false), "an old one, and ignored");
            assert_eq!(ends(at, &new), (false, true), "a new one, and ignored");
            first.forgets(at, new.pid);
            assert_eq!(taken(at, first), []);
        })
    })
}

/// Process 1 has a child that wants orphans, that one has another, and that one has two parents below it. The first of these has more children
/// than go in one hold. In the middle of its end the one right above it says that it wants orphans too, and that counts for the
/// second one.
///
/// Then those above end as well. Each time all children stand in the same order as before, behind those that are there already.
#[test]
fn orphans_go_to_the_nearest_that_wants_them() {
    alone(
        "family::tests::orphans_go_to_the_nearest_that_wants_them",
        || {
            first_process(|at, first| {
                let nearest = has_a_child(at, first);
                nearest.gets_orphans(at, Orphans::ComeHere);
                let above = has_a_child(at, &nearest);
                let [one, other] = [(); 2].map(|()| has_a_child(at, &above));
                let children = |at: &mut At<'_, Top>, of: &Member<Fake>, how_many| -> Vec<_> {
                    (0..how_many).map(|_| has_a_child(at, of)).collect()
                };
                let ends = |at: &mut At<'_, Top>, who: &Member<Fake>| {
                    goes(who, &mut at.lend(), end_of(who.pid))
                };
                let whose = |at: &mut At<'_, Top>, all: &[Ref<Member<Fake>>], who: Pid| {
                    for child in all {
                        assert_eq!(child.parent(at), Some(who), "whose child {:?} is", child.pid)
                    }
                };
                let many = children(at, &one, AT_ONCE + 1);
                let few = children(at, &other, 3);
                let known = &first.family.known;
                let hold = known.with(at, |known, at| known.leaves(at, &one, end_of(one.pid)));
                assert!(!hold.is_done, "all of them go in one hold");
                whose(at, &many, one.pid);
                above.gets_orphans(at, Orphans::ComeHere);
                whose(at, &many, nearest.pid);
                ends(at, &one);
                ends(at, &other);
                whose(at, &few, above.pid);
                ends(at, &above);
                whose(at, &few, nearest.pid);
                ends(at, &nearest);
                whose(at, &many, Pid::FIRST);
                whose(at, &few, Pid::FIRST);
                // Whoever came last ends first.
                let row = many.iter().chain([&one, &other]).chain(&few);
                let row = [&nearest, &above].into_iter().chain(row);
                let row: Vec<_> = row.map(|one| one.pid).collect();
                many.iter().chain(&few).rev().for_each(|one| ends(at, one));
                gets_all(at, first, &row)
            })
        },
    )
}

/// A process has more children than go in one hold, and all but the first want a signal when it ends. After one hold of its end some have
/// that. On real Linux an end is one step, so whoever has the signal can't see that its parent is still there. Three times somebody
/// does something at that moment, and has to find that the parent has left:
///
/// - One that has its signal asks who its parent is.
/// - The last one says that it wants none any more. It gets this one all the same, because others have it already.
/// - The first one says that it wants one too. That is for the next parent.
#[test]
fn whoever_has_its_signal_has_another_parent() {
    const IT: Signal = Signal::SIGTERM;
    const ONE: AtItsParentsEnd = AtItsParentsEnd(Some(IT));
    alone("family::tests::whoever_has_its_signal_has_another_parent", || {
        first_process_of_each(3, |question, at, first| {
            let nearest = has_a_child(at, first);
            nearest.gets_orphans(at, Orphans::ComeHere);
            let parent = has_a_child(at, &nearest);
            let mut children = Vec::new();
            for n in 0..=AT_ONCE {
                let child = has_a_child(at, &parent);
                child.signals.holds_back(at, IT);
                if n > 0 {
                    child.hears_of_its_parent(at, Nth::FIRST, ONE)
                }
                children.push(child)
            }
            let known = &first.family.known;
            let end = end_of(parent.pid);
            let hold = known.with(at, |known, at| known.leaves(at, &parent, end));
            assert!(!hold.is_done, "all of them go in one hold");
            let has = |at: &mut At<'_, Top>, one: &Member<Fake>| {
                one.signals.waiting(at, Nth::FIRST).has(IT)
            };
            let they_have = children.iter().filter(|one| has(at, one)).count();
            assert_eq!(they_have, AT_ONCE - 1, "how many have it after one hold");
            match question {
                0 => {
                    let its = children[1].parent(at);
                    assert_eq!(its, Some(nearest.pid), "whose child has its signal")
                }
                1 => children[AT_ONCE].hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(None)),
                _ => children[0].hears_of_its_parent(at, Nth::FIRST, ONE),
            }
            for (n, child) in children.iter().enumerate() {
                let has_come = child.signals.has_come(at, IT);
                assert_eq!(has_come, n > 0, "the signal of child {n} after question {question}")
            }
            for (n, child) in children.iter().enumerate() {
                let what = std::format!("child {n} after question {question}");
                assert_eq!(child.parent(at), Some(nearest.pid), "the parent of {what}")
            }
            goes(&parent, &mut at.lend(), end);
            goes(&nearest, &mut at.lend(), end_of(nearest.pid));
            for (n, child) in children.iter().enumerate() {
                let wants = match n {
                    0 => question == 2,
                    AT_ONCE => question != 1,
                    _ => true,
                };
                let has_come = child.signals.has_come(at, IT);
                assert_eq!(has_come, wants, "the next signal of child {n} after question {question}")
            }
            for child in &children {
                goes(child, &mut at.lend(), end_of(child.pid))
            }
            let all = [&nearest, &parent].into_iter().chain(&children);
            let all: Vec<_> = all.map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}

/// A parent that ignores SIGCHLD ends. After one hold of that the first child has the signal that it wanted then, and the parent is still
/// there. The child dies of it, or it kills another one first, who wants no signal and hasn't moved yet, or has. On real Linux the parent's
/// end is one step, and nobody can end because of it before it's over. So all of them are children of process 1 when they end, and that one
/// waits for each. It doesn't matter what they would have sent to their first parent, nor whether they became another program meanwhile.
#[test]
fn whoever_ends_while_its_parent_leaves_comes_after_it() {
    const ONES: [usize; 3] = [0, 1, AT_ONCE];
    let name = "family::tests::whoever_ends_while_its_parent_leaves_comes_after_it";
    alone(name, || {
        first_process_of_each(2 * 2 * 2 * ONES.len(), |round, at, first| {
            let parent = has_a_child(at, first);
            let ignores = [ChildSignal::Ignored, ChildSignal::NoZombies][round % 2];
            wants_with_sigchld(at, &parent, ignores);
            let sends = [CHLD, None][round / 2 % 2];
            let child = |_| has_a_child_that_sends(at, &parent, sends);
            let children: Vec<_> = (0..=AT_ONCE).map(child).collect();
            children[0].signals.holds_back(at, Signal::SIGTERM);
            children[0].hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(Signal::SIGTERM)));
            let known = &first.family.known;
            let hold = known.with(at, |known, at| known.leaves(at, &parent, end_of(parent.pid)));
            assert!(!hold.is_done, "all of them go in one hold");
            let has_it = children[0]
                .signals
                .waiting(at, Nth::FIRST)
                .has(Signal::SIGTERM);
            assert!(has_it, "the first one has its signal");
            let one = &children[ONES[round / 8]];
            if round / 4 % 2 == 1 {
                one.begins_again(at)
            }
            goes(one, &mut at.lend(), end_of(one.pid));
            let is_there = known.with(at, |known, _| known.knows(&parent));
            assert!(!is_there, "a child has ended after its parent, and that one is there");
            for other in children.iter().filter(|other| !same(other, one)) {
                goes(other, &mut at.lend(), end_of(other.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            assert_eq!(taken(at, first), all, "whom process 1 can wait for");
            gets_all(at, first, &all)
        })
    })
}

/// Somebody in a plain list, which has the rules of setpgid(2), setsid(2) and wait(2), and those for orphans, as real Linux has them
/// (6.12, x86-64: `heirs` and #4694). It is so short that anybody can compare the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct One {
    pid: u32,
    /// 0 if process 1 has gone.
    parent: u32,
    group: u32,
    session: u32,
    over: bool,
    /// A plain wait sees it.
    ordinary: bool,
    /// It sends SIGCHLD when it ends. An ordinary child always does.
    sends: bool,
    /// It has become another program.
    another: bool,
    /// It ignores SIGCHLD, and whoever it forks does so too.
    ignores: bool,
    /// Orphans from below come to it. Whoever it forks gets none.
    wants_orphans: bool,
    /// The signal that it gets when its parent ends. Whoever it forks has said nothing yet.
    wants: Option<Signal>,
    /// It has wanted one some time. So it helps whoever leaves before it hears who its parent is, although it may want none by now.
    has_asked: bool,
    /// What it has had of those. It holds all of them back.
    heard: SignalSet,
}
/// They stand in the order in which they came to their parents.
struct Plainly(Vec<One>);
/// What a wait hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hears {
    Child(u32),
    NotYet,
    Nobody,
}
impl Plainly {
    fn new() -> Self {
        let first = One {
            pid: 1,
            parent: 0,
            group: 1,
            session: 1,
            over: false,
            ordinary: true,
            sends: true,
            another: false,
            ignores: false,
            wants_orphans: false,
            wants: None,
            has_asked: false,
            heard: SignalSet::EMPTY,
        };
        Plainly([first].to_vec())
    }
    fn get(&self, pid: u32) -> Option<&One> {
        self.0.iter().find(|one| one.pid == pid)
    }
    fn setpgid(&mut self, me: u32, who: u32, group: u32) -> Result<(), Stays> {
        let session = self.get(me).expect("whoever asks").session;
        let its = self.get(who).filter(|its| who == me || its.parent == me);
        let its = *its.ok_or(Stays::NotMine)?;
        let there = |one: &One| (one.group, one.session) == (group, session);
        let good = group == who || self.0.iter().any(there);
        if its.session != session {
            return Err(Stays::NotAllowed);
        }
        if its.another && who != me {
            return Err(Stays::IsAnother);
        }
        if its.session == who || !good {
            return Err(Stays::NotAllowed);
        }
        let its = self.0.iter_mut().find(|one| one.pid == who);
        its.expect("it was there").group = group;
        Ok(())
    }
    fn setsid(&mut self, me: u32) -> Result<Session, Stays> {
        if self.0.iter().any(|one| one.group == me) {
            return Err(Stays::NotAllowed);
        }
        let mine = self.0.iter_mut().find(|one| one.pid == me);
        let mine = mine.expect("whoever asks");
        (mine.group, mine.session) = (me, me);
        Ok(Session::made_by(pid(me)))
    }
    /// Who gets the children of this one when it ends: the nearest one above it that wants them, or process 1. 0 if nobody is left.
    fn heir_of(&self, who: u32) -> u32 {
        let mut above = self.get(who).expect("whoever ends").parent;
        while above > 1 {
            let one = self.get(above).expect("a parent lives");
            if one.wants_orphans {
                break;
            }
            above = one.parent
        }
        above
    }
    /// All of an end is one step. Says whose ends process 1 is told of: its own child's, and those of orphans that have ended.
    fn leaves(&mut self, me: u32) -> Vec<One> {
        let my = *self.get(me).expect("whoever ends");
        let ignores = |all: &Self, who| all.get(who).is_none_or(|one| one.ignores);
        let heir = self.heir_of(me);
        let place = self.0.iter().filter(|one| one.parent != me);
        let place = place.take_while(|one| one.pid != me).count();
        let (its, mut others): (Vec<_>, Vec<_>) =
            (self.0.iter().copied()).partition(|one| one.parent == me);
        others.retain(|one| one.pid != me);
        let first_gets = |one: &&One| one.over && heir == 1;
        let mut told: Vec<_> = its.iter().filter(first_gets).copied().collect();
        if my.parent == 1 {
            told.push(my)
        }
        if my.parent != 0 && !(ignores(self, my.parent) && my.sends) {
            others.insert(place, One { over: true, ..my })
        }
        let come = its.into_iter().map(|one| One {
            parent: heir,
            ordinary: true,
            sends: true,
            heard: one.heard.with(one.wants.map_or(SignalSet::EMPTY, SignalSet::from)),
            ..one
        });
        others.extend(come.filter(|one| !(one.over && ignores(self, heir))));
        self.0 = others;
        told
    }
    /// A wait of this process that begins now. `None` if it sleeps.
    fn waits(&self, me: u32, Wants { whom, how, .. }: Wants) -> Option<Hears> {
        let own = self.get(me).expect("whoever waits").group;
        let meant = |one: &&One| {
            let sees = match how.sees() {
                Sees::Ordinary => one.ordinary,
                Sees::Clones => !one.ordinary,
                Sees::All => true,
            };
            one.parent == me && sees && one.is(whom, own) && (how.for_ends() || !one.over)
        };
        let meant: Vec<_> = self.0.iter().filter(meant).collect();
        match meant.iter().find(|one| one.over) {
            Some(one) => Some(Hears::Child(one.pid)),
            None if meant.is_empty() => Some(Hears::Nobody),
            None => how.at_once().then_some(Hears::NotYet),
        }
    }
    /// Those of processes, of groups and of sessions. Not process 1's, because nobody ever gets that again.
    fn numbers(&self) -> Vec<Pid> {
        let each = |one: &One| [one.pid, one.group, one.session];
        let mut all: Vec<_> = self.0.iter().flat_map(each).collect();
        all.sort();
        all.dedup();
        all.retain(|number| *number != 1);
        all.into_iter().map(pid).collect()
    }
}
impl One {
    /// Whether somebody means it who is in the group `own`.
    fn is(&self, whom: Whom, own: u32) -> bool {
        match whom {
            Whom::One(pid) => pid.get() == self.pid,
            Whom::Group(group) => group.maker().get() == self.group,
            Whom::OwnGroup => own == self.group,
            Whom::Everybody => true,
        }
    }
}
/// It sleeps in a wait of process 1, and has no thread.
struct Sleeper {
    node: Node<Children<Fake>, ObjectL, Fake>,
    got: Mutex<Option<Handed>>,
}
impl Sleeper {
    fn was_woken(&self) -> Option<Handed> {
        self.got.lock().expect("one CPU").take()
    }
    /// Nobody stops or goes on here, so it has all of its answer as it wakes.
    fn heard(&self) -> Option<Got> {
        self.was_woken().map(|handed| match handed {
            Handed::Its(got) => got,
            Handed::LooksItself => panic!("it's woken to look, and nobody has stopped"),
        })
    }
}
impl Pooled for Sleeper {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Observer<Children<Fake>> for Sleeper {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, got: Handed) {
        let before = this.got.lock().expect("one CPU").replace(got);
        assert!(before.is_none())
    }
}
fn same(a: &Member<Fake>, b: &Member<Fake>) -> bool {
    ptr::eq(a, b)
}
/// A family, and the plain list beside it. Whatever happens happens to both.
struct World<'a> {
    first: &'a Member<Fake>,
    /// Process 1 comes first.
    living: Vec<Ref<Member<Fake>>>,
    plain: Plainly,
    /// Process 1 sleeps in this wait.
    sleeps: Option<(Ref<Sleeper>, Wants)>,
    /// What process 1 wants done with SIGCHLD. It gets one all the same with `SA_NOCLDWAIT`.
    first_wants: ChildSignal,
    /// Process 1 is on its way out, so nobody asks any more what it hears.
    first_leaves: bool,
    /// They have ended, and haven't all left yet. Nobody else may go.
    ended: Vec<Ref<Member<Fake>>>,
}
/// Whoever wants a signal at its parent's end wants one of these.
fn of_a_parent() -> SignalSet {
    SignalSet::from(Signal::SIGTERM).with(Signal::SIGUSR1.into())
}
impl<'a> World<'a> {
    fn new(at: &mut At<'_, Top>, first: &'a Ref<Member<Fake>>) -> Self {
        assert!(!first.signals.has_come(at, Signal::SIGCHLD));
        World {
            first,
            living: [first.clone()].to_vec(),
            plain: Plainly::new(),
            sleeps: None,
            first_wants: ChildSignal::Default,
            first_leaves: false,
            ended: Vec::new(),
        }
    }
    fn get(&self, pid: u32) -> Ref<Member<Fake>> {
        let one = self.living.iter().find(|one| one.pid.get() == pid);
        one.expect("it lives").clone()
    }
    fn forks(&mut self, at: &mut At<'_, Top>, parent: u32, at_its_end: Option<Signal>) -> u32 {
        let child = has_a_child_that_sends(at, &self.get(parent), at_its_end);
        let pid = child.pid.get();
        self.living.push(child);
        let its = *self.plain.get(parent).expect("it lives");
        self.plain.0.push(One {
            pid,
            parent,
            ordinary: at_its_end == CHLD,
            sends: at_its_end == CHLD,
            another: false,
            wants_orphans: false,
            wants: None,
            has_asked: false,
            heard: SignalSet::EMPTY,
            ..its
        });
        pid
    }
    /// It says which signal it wants at its parent's end, and holds that back from now on. If its parent is just leaving, that one has left
    /// by then, so this counts for the next one.
    fn wants_a_signal(&mut self, at: &mut At<'_, Top>, me: u32, signal: Option<Signal>) {
        let member = self.get(me);
        if let Some(signal) = signal {
            member.signals.holds_back(at, signal)
        }
        member.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(signal));
        self.has_helped(at);
        let its = self.plain.0.iter_mut().find(|one| one.pid == me);
        let its = its.expect("it lives");
        its.wants = signal;
        its.has_asked |= signal.is_some()
    }
    /// getppid(2). Whoever may have its signal already hears of its new parent, and then the old one has left for everybody.
    fn asks_for_its_parent(&mut self, at: &mut At<'_, Top>, me: u32) {
        let got = self.get(me).parent(at);
        self.has_helped(at);
        let its = self.plain.get(me).expect("it lives");
        assert_eq!(got, Pid::new(its.parent), "whose child {me} is, and it wants {:?}", its.wants)
    }
    /// A call may have helped somebody to leave. Then all is done that comes after it.
    fn has_helped(&mut self, at: &mut At<'_, Top>) {
        let Some(told) = self.who_has_gone(at) else {
            return;
        };
        let known = &self.first.family.known;
        while let Some(its) = known.with(at, |known, _| known.has_the_rest_to_do()) {
            drop(known.with(at, |known, at| known.leaves(at, &its, end_of(its.pid))));
            self.hears(at, &[], false)
        }
        self.wakes(at, &told)
    }
    fn ignores(&mut self, at: &mut At<'_, Top>, who: u32, ignores: bool) {
        let what = match (ignores, self.first_wants) {
            (false, _) => ChildSignal::Default,
            (true, ChildSignal::NoZombies) => ChildSignal::Ignored,
            (true, _) => ChildSignal::NoZombies,
        };
        wants_with_sigchld(at, &self.get(who), what);
        if who == 1 {
            self.first_wants = what
        }
        let its = self.plain.0.iter_mut().find(|one| one.pid == who);
        its.expect("it lives").ignores = ignores
    }
    /// Whoever is just leaving its children has ended before this, so it's done with that by then.
    fn wants_orphans(&mut self, at: &mut At<'_, Top>, me: u32, wants: bool) {
        let orphans = match wants {
            true => Orphans::ComeHere,
            false => Orphans::GoOn,
        };
        self.get(me).gets_orphans(at, orphans);
        self.has_helped(at);
        let its = self.plain.0.iter_mut().find(|one| one.pid == me);
        its.expect("it lives").wants_orphans = wants
    }
    fn setpgid(&mut self, at: &mut At<'_, Top>, me: u32, who: u32, group: u32) {
        let to = ToGroup {
            who: Tid::new(who).filter(|_| who != me),
            group: Some(Group::made_by(pid(group))).filter(|_| group != who),
        };
        let says = self.get(me).moves(at, to);
        self.has_helped(at);
        let before = self.plain.0.clone();
        let want = self.plain.setpgid(me, who, group);
        assert_eq!(
            says, want,
            "what setpgid says to {me}: {who} to {group}, with {before:?}"
        )
    }
    fn setsid(&mut self, at: &mut At<'_, Top>, me: u32) {
        let says = self.get(me).begins_a_session(at);
        self.has_helped(at);
        let before = self.plain.0.clone();
        let want = self.plain.setsid(me);
        assert_eq!(says, want, "what setsid says to {me}, with {before:?}")
    }
    fn execve(&mut self, at: &mut At<'_, Top>, me: u32) {
        self.get(me).begins_again(at);
        let mine = self.plain.0.iter_mut().find(|one| one.pid == me);
        let mine = mine.expect("whoever asks");
        (mine.ordinary, mine.sends, mine.another) = (true, true, true);
        let its = self.plain.0.iter_mut().filter(|one| one.parent == me);
        its.for_each(|one| one.sends = true);
        self.wakes(at, &[])
    }
    /// All of an end, without anything in between.
    fn ends(&mut self, at: &mut At<'_, Top>, who: u32) {
        let its = self.get(who);
        while !self.takes_a_hold(at, &its) {}
    }
    /// One hold of the family's lock for `who`, which has ended. It may help somebody else in that. If anybody has left in this hold, all
    /// is done that comes after it. Says whether `who` is done.
    fn takes_a_hold(&mut self, at: &mut At<'_, Top>, who: &Ref<Member<Fake>>) -> bool {
        if !self.ended.iter().any(|one| same(one, who)) {
            self.ended.push(who.clone())
        }
        let known = &self.first.family.known;
        let hold = |at: &mut At<'_, Top>, by: &Ref<Member<Fake>>| {
            let hold = known.with(at, |known, at| known.leaves(at, by, end_of(by.pid)));
            hold.is_done
        };
        let mut is_done = hold(at, who);
        let Some(told) = self.who_has_gone(at) else {
            return is_done;
        };
        while let Some(its) = known.with(at, |known, _| known.has_the_rest_to_do()) {
            // `who` helps, unless it's done itself.
            let by = if is_done { &its } else { who };
            let done = hold(at, by);
            if same(by, who) {
                is_done = done
            }
            // A wait may have said by now that nobody is left, and then SIGCHLD never comes again: see the program `after_echild`.
            self.hears(at, &[], false)
        }
        self.wakes(at, &told);
        is_done
    }
    /// Whoever isn't among the living any more has left just now. For the plain list all of its end is done with that, and process 1 has
    /// heard what it has to. Says of whose ends. `None` if nobody has left, and then it has heard nothing.
    ///
    /// If it or a sibling of its has heard of their parent's end, it may have ended because of that. So the parent has left before it.
    fn who_has_gone(&mut self, at: &mut At<'_, Top>) -> Option<Vec<One>> {
        let known = &self.first.family.known;
        let has_gone = |one: &Ref<Member<Fake>>| !known.with(at, |known, _| known.knows(one));
        let Some(gone) = self.living.iter().position(has_gone) else {
            self.hears(at, &[], false);
            return None;
        };
        let its = *self.plain.get(self.living[gone].pid.get()).expect("it lives");
        for one in &self.living {
            let plain = self.plain.get(one.pid.get()).expect("it lives");
            let heard = one
                .signals
                .waiting(at, Nth::FIRST)
                .and(of_a_parent());
            let of_nobody = plain.parent != its.parent || heard.without(plain.heard) == SignalSet::EMPTY;
            assert!(of_nobody, "{plain:?} knows that its parent has ended, and {} goes before that one", its.pid)
        }
        let gone = self.living.remove(gone);
        let had_ended = self.ended.iter().any(|one| same(one, &gone));
        assert!(had_ended, "{:?} goes, and it hasn't ended", gone.pid);
        let told = self.plain.leaves(gone.pid.get());
        let sends = |one: &One| one.sends || one.parent != 1;
        self.hears(at, &told, told.iter().any(sends));
        Some(told)
    }
    /// SIGCHLD comes to process 1 just as whoever has sent it can be waited for, and never before.
    fn hears(&self, at: &mut At<'_, Top>, told: &[One], sends: bool) {
        let comes = sends && self.first_wants != ChildSignal::Ignored;
        let has_come = self.first.signals.has_come(at, Signal::SIGCHLD);
        if !self.first_leaves {
            assert_eq!(has_come, comes, "whether SIGCHLD has come after {told:?}")
        }
    }
    /// Process 1 begins to wait, unless it hears something at once.
    fn sleeps(&mut self, at: &mut At<'_, Top>, wants: Wants) {
        if self.waits(at, wants).is_none() {
            let sleeper = falls_asleep(at, self.first, self.means(1, wants));
            self.sleeps = Some((sleeper, wants));
            self.wakes(at, &[])
        }
    }
    fn means(&self, me: u32, Wants { whom, how, by }: Wants) -> Wants<Means> {
        let own = self.plain.get(me).expect("it waits").group;
        let whom = Means::new(whom, || Group::made_by(pid(own)));
        Wants { whom, how, by }
    }
    /// Process 1 has been told of these ends. If it sleeps in a wait for one of them, whatever sort of child that is, it looks again: it
    /// gets a child, or hears that nobody is left, or sleeps on. In all other cases it sleeps on.
    fn wakes(&mut self, at: &mut At<'_, Top>, told: &[One]) {
        own_errands(&mut at.lend());
        let Some((sleeper, wants)) = self.sleeps.take() else {
            return;
        };
        let got = sleeper.heard();
        let own = self.plain.get(1).expect("it waits").group;
        let looks = told.iter().any(|one| one.is(wants.whom, own));
        let want = looks.then(|| self.plain.waits(1, wants)).flatten();
        let what = std::format!("{wants:?} after {told:?}, with {:?}", self.plain.0);
        match (got.map(hears), want) {
            (None, None) => self.sleeps = Some((sleeper, wants)),
            (None, Some(want)) => panic!("it sleeps on, and should hear {want:?}: {what}"),
            (Some(got), None) => panic!("it hears of {got:?}, and should sleep on: {what}"),
            (Some(got), Some(want)) => {
                assert_eq!(got, want, "what a sleeper hears: {what}");
                self.has(at, wants.how, got)
            }
        }
    }
    /// Its wait ends, as with a signal.
    fn wakes_up(&mut self, at: &mut At<'_, Top>) {
        if let Some((sleeper, _)) = self.sleeps.take() {
            let got = self.first.children.withdraw(at, &sleeper.node);
            assert!(got.is_none())
        }
    }
    /// A wait of process 1 that begins now, and takes whoever it gets.
    fn waits(&mut self, at: &mut At<'_, Top>, wants: Wants) -> Option<Hears> {
        let means = self.means(1, wants);
        let got = asks(at, self.first, &means).map(hears);
        let want = self.plain.waits(1, wants);
        let all = &self.plain.0;
        assert_eq!(got, want, "what a wait hears: {wants:?} with {all:?}");
        if let Some(got) = got {
            self.has(at, wants.how, got)
        }
        got
    }
    fn has(&mut self, at: &mut At<'_, Top>, how: WaitOptions, got: Hears) {
        if let Hears::Child(child) = got
            && !how.only_looks()
        {
            self.first.forgets(at, pid(child));
            self.plain.0.retain(|one| one.pid != child)
        }
    }
    /// Everybody ends, and process 1 waits for all of them.
    fn all_go(&mut self, at: &mut At<'_, Top>) {
        self.wakes_up(at);
        self.ignores(at, 1, false);
        while self.living.len() > 1 {
            let last = self.living.last().expect("one of them").pid.get();
            self.ends(at, last)
        }
        let how = WaitOptions::from_arg(1 << 30).expect("__WALL");
        let whom = Whom::Everybody;
        while let Some(Hears::Child(_)) = self.waits(at, Wants { whom, how, by: Nth::FIRST }) {
            let numbers = self.plain.numbers();
            assert_eq!(taken(at, self.first), numbers, "whose number is taken")
        }
        let left = taken(at, self.first);
        assert_eq!(left, [], "whose number is taken in the end")
    }
}
impl Known<Fake> {
    /// Whoever has left, and has children that nobody will wait for.
    fn has_the_rest_to_do(&self) -> Option<Ref<Member<Fake>>> {
        let leaving = self.leaving.as_ref().filter(|leaving| leaving.has_left);
        leaving.map(|leaving| leaving.who.clone())
    }
}
fn hears(got: Got) -> Hears {
    match got {
        Got::Child(pid, how, _) => {
            assert_eq!(how, end_of(pid).into(), "whose end it is");
            Hears::Child(pid.get())
        }
        Got::NotYet => Hears::NotYet,
        Got::Nobody => Hears::Nobody,
    }
}
/// Processes fork, become other programs, end, wait for each other, and move themselves and others to any group and to sessions of
/// their own. After each step
/// everybody is where a plain list has them, and so is every number that nobody else may have.
#[test]
fn groups_and_sessions() {
    const ROUNDS: usize = if cfg!(miri) { 2 } else { 400 };
    const STEPS: usize = 60;
    alone("family::tests::groups_and_sessions", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            let mut all = World::new(at, first);
            for _ in 0..STEPS {
                a_step(at, &mut all, &mut mixed);
                is_as_plain(at, &all.living, &all.plain);
            }
            all.all_go(at)
        })
    })
}
/// Somebody does something. While process 1 sleeps, somebody else does.
fn a_step(at: &mut At<'_, Top>, all: &mut World, mixed: &mut Mixed) {
    let sleeps = usize::from(all.sleeps.is_some());
    let those = all.living.len() - sleeps;
    if those == 0 {
        return;
    }
    let me = &all.living[sleeps + mixed.below(those as u32) as usize];
    let me = me.pid.get();
    // Somebody or nobody. Low numbers are given out again and again.
    let mut any = || 1 + mixed.below(9);
    let (who, group) = (any(), any());
    match mixed.below(9) {
        0 | 1 if all.plain.0.len() < 7 => {
            let known = &all.first.family.known;
            known.with(at, |known, _| known.last = Pid::FIRST);
            let taken = all.plain.numbers();
            let free = (2..).find(|n| !taken.contains(&pid(*n)));
            let child = all.forks(at, me, CHLD.filter(|_| who > 2));
            assert_eq!(Some(child), free, "the lowest number that is free")
        }
        2 if me != 1 => all.ends(at, me),
        3 if me == 1 => {
            let how = WaitOptions::from_arg(1 << 30 | 1).expect("__WALL and WNOHANG");
            let whom = Whom::Everybody;
            all.waits(at, Wants { whom, how, by: Nth::FIRST });
        }
        4 => all.setsid(at, me),
        5 => all.execve(at, me),
        6 => all.wants_orphans(at, me, who > 3),
        _ => all.setpgid(at, me, who, group),
    }
}
/// Process 1 sleeps in waits of every sort, and the others fork, end and move. It hears of whatever real Linux has told it (6.12,
/// x86-64): a sleeper looks again if a child that it means ends, or if an orphan comes that it means and that has ended. So it hears
/// that nobody is left only then, and not if the last one goes to another group.
#[test]
fn what_a_sleeper_hears() {
    const ROUNDS: usize = if cfg!(miri) { 4 } else { 2_000 };
    const STEPS: usize = 40;
    alone("family::tests::what_a_sleeper_hears", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            let whom: Vec<_> = each_target().collect();
            let sleepy = each_way_to_wait().filter(|how| !how.at_once());
            let how: Vec<_> = sleepy.collect();
            let mut all = World::new(at, first);
            for _ in 0..STEPS {
                if all.sleeps.is_none() && mixed.below(2) > 0 {
                    all.ignores(at, 1, mixed.below(3) == 0);
                    let whom = whom[mixed.below(whom.len() as u32) as usize];
                    let how = how[mixed.below(how.len() as u32) as usize];
                    all.sleeps(at, Wants { whom, how, by: Nth::FIRST })
                }
                a_step(at, &mut all, &mut mixed)
            }
            all.all_go(at)
        })
    })
}
/// Up to three parents end at one moment, and then perhaps process 1 as well. Some have more children than go in one hold of the lock, and
/// some want those of others. Whatever happens between two holds happens before all of that end or after it: another child ends, goes to
/// another group, which comes after it, or becomes another program, a parent that stays begins to want orphans, and process 1 forks, waits, sleeps in a wait, or
/// begins to ignore SIGCHLD. Above all it gets its own children as if nobody were just leaving it others (#4722).
///
/// Some children want a signal when their parent ends, and some change their mind meanwhile, or ask who their parent is. Once a parent has
/// left, just those have it who wanted it then. Before that they may have it only if their parent has ended.
///
/// In some rounds the parents are so far down that whoever gets their children isn't found in one hold.
#[test]
fn leaving_is_one_step() {
    const ROUNDS: usize = if cfg!(miri) { 2 } else { 800 };
    alone("family::tests::leaving_is_one_step", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            // For the signals. So all else is mixed as it would be without them.
            let mut others_mixed = Mixed((round + ROUNDS) as u32);
            let a_signal = |mixed: &mut Mixed| {
                let which = mixed.below(4) as usize;
                [Some(Signal::SIGTERM), Some(Signal::SIGUSR1), None, None][which]
            };
            let mut all = World::new(at, first);
            let mut parents = [1].to_vec();
            // In a few rounds they are far down, and some of those above them want orphans as well.
            if round % 32 == 7 {
                let how_many = others_mixed.below(3 * AT_ONCE as u32) as usize;
                let row = all.one_below_the_other(at, how_many);
                for one in &row {
                    all.wants_orphans(at, *one, others_mixed.below(12) == 0)
                }
                parents.extend(row.last())
            }
            for _ in 0..3 {
                let of = parents[mixed.below(parents.len() as u32) as usize];
                let parent = all.forks(at, of, CHLD);
                all.ignores(at, parent, mixed.below(2) == 0);
                all.wants_orphans(at, parent, mixed.below(2) == 0);
                parents.push(parent);
                let sizes = [0, 1, 3, AT_ONCE, AT_ONCE + 1, 2 * AT_ONCE + 1];
                for _ in 0..sizes[mixed.below(sizes.len() as u32) as usize] {
                    let child = all.forks(at, parent, CHLD.filter(|_| mixed.below(3) > 0));
                    if mixed.below(4) == 0 {
                        all.execve(at, child)
                    }
                    if let signal @ Some(_) = a_signal(&mut others_mixed) {
                        all.wants_a_signal(at, child, signal)
                    }
                    if mixed.below(2) > 0 {
                        all.ends(at, child)
                    }
                }
                if mixed.below(3) == 0 {
                    all.execve(at, parent)
                }
            }
            let first_leaves_too = mixed.below(4) == 0;
            // The others are parents, and stay. They still do what anybody does.
            let stays = |_: &mut u32| mixed.below(4) == 0;
            let staying: Vec<_> = parents.extract_if(1.., stays).collect();
            let mut leaving: Vec<_> = parents[1..].iter().map(|one| all.get(*one)).collect();
            all.first_leaves = first_leaves_too;
            if first_leaves_too {
                leaving.push(all.get(1))
            }
            while !leaving.is_empty() {
                let which = mixed.below(leaving.len() as u32) as usize;
                let others = all.living.iter().map(|one| one.pid.get());
                let others: Vec<_> = others.filter(|one| !parents.contains(one)).collect();
                let mut other = || {
                    let which = mixed.below(others.len().max(1) as u32);
                    others.get(which as usize).copied()
                };
                let (one, another) = (other(), other());
                match (others_mixed.below(8), one) {
                    (0, Some(one)) => {
                        all.wants_a_signal(at, one, a_signal(&mut others_mixed));
                    }
                    (1, Some(one)) if !first_leaves_too => all.asks_for_its_parent(at, one),
                    (2, Some(one)) => all.wants_orphans(at, one, others_mixed.below(2) == 0),
                    _ => {}
                }
                let first_can = !first_leaves_too && all.sleeps.is_none();
                match (mixed.below(14), one, another) {
                    (0 | 9 | 10, Some(one), _) => all.ends(at, one),
                    (1, Some(one), Some(another)) => all.setpgid(at, one, one, another),
                    (2, Some(one), _) => all.setpgid(at, one, one, one),
                    (3, Some(one), Some(another)) if first_can => all.setpgid(at, 1, one, another),
                    (4, ..) if first_can => {
                        if mixed.below(4) > 0 {
                            // So it can get the number of a parent that somebody else has helped to leave.
                            let known = &first.family.known;
                            known.with(at, |known, _| known.last = Pid::FIRST)
                        }
                        all.forks(at, 1, CHLD);
                    }
                    (5, ..) if first_can => all.ignores(at, 1, mixed.below(2) > 0),
                    (6, ..) if first_can => {
                        let how = WaitOptions::from_arg(1).expect("WNOHANG");
                        let whom = Whom::Everybody;
                        all.waits(at, Wants { whom, how, by: Nth::FIRST });
                    }
                    (7, _, Some(another)) if first_can => {
                        let how = WaitOptions::from_arg(0).expect("no flags");
                        let whom = Whom::Group(Group::made_by(pid(another)));
                        all.sleeps(at, Wants { whom, how, by: Nth::FIRST })
                    }
                    (8, Some(one), _) => all.execve(at, one),
                    (11, ..) if !staying.is_empty() => {
                        let which = mixed.below(staying.len() as u32) as usize;
                        let parent = staying[which];
                        if all.living.iter().any(|one| one.pid.get() == parent) {
                            all.wants_orphans(at, parent, mixed.below(2) == 0)
                        }
                    }
                    _ => {
                        if all.takes_a_hold(at, &leaving[which]) {
                            leaving.swap_remove(which);
                        }
                    }
                }
                if !first_leaves_too {
                    is_in_the_middle_as_plain(at, &all)
                }
            }
            if !first_leaves_too {
                // Whoever has gone back to its first parent, and then has come here, is still the program that it was.
                all.wakes_up(at);
                let its = all.plain.0.iter().filter(|one| one.parent == 1);
                for child in its.map(|one| one.pid).collect::<Vec<_>>() {
                    all.setpgid(at, 1, child, child)
                }
                return all.all_go(at);
            }
            all.all_go_after_the_first(at)
        })
    })
}
impl World<'_> {
    /// So many processes, one below the other. Process 1 is above them all.
    fn one_below_the_other(&mut self, at: &mut At<'_, Top>, how_many: usize) -> Vec<u32> {
        let mut above = 1;
        let below = |_| {
            above = self.forks(at, above, CHLD);
            above
        };
        (0..how_many).map(below).collect()
    }
    /// Process 1 has left. Now the others do, and nobody waits for them.
    fn all_go_after_the_first(&mut self, at: &mut At<'_, Top>) {
        // Whoever is over by now has nobody who could wait for it, so its number is free.
        let numbers = self.plain.numbers();
        assert_eq!(taken(at, self.first), numbers, "whose number is taken");
        while let Some(one) = self.living.first().cloned() {
            assert_eq!(one.parent(at), None, "a parent that has gone");
            self.ends(at, one.pid.get())
        }
        assert_eq!(taken(at, self.first), [], "whose number is taken in the end")
    }
}
/// A process has more children than go in three holds, and all of them want a signal when it ends. After the first hold somebody helps it to
/// its end. On real Linux nobody has to. So others have the CPU between two holds, as they do when the process ends by itself. After
/// the last hold there is nothing to wait for.
#[test]
fn whoever_helps_gives_its_cpu_away() {
    alone("family::tests::whoever_helps_gives_its_cpu_away", || {
        first_process_of_each(4, |what, at, first| {
            let parent = has_a_child(at, first);
            let children = (0..=3 * AT_ONCE).map(|_| has_a_child(at, &parent));
            let children: Vec<_> = children.collect();
            for child in &children {
                child.signals.holds_back(at, Signal::SIGTERM);
                child.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(Signal::SIGTERM)))
            }
            let is_done = parent.leaves(&mut at.lend(), end_of(parent.pid));
            assert!(!is_done, "one hold is enough");
            let (one, mut pauses) = (&children[0], 0);
            let counts = || {
                pauses += 1;
                false
            };
            Fake::during_if(Place::Pauses, counts, || match what {
                0 => assert_eq!(one.parent(at), Some(Pid::FIRST), "whose child it is"),
                1 => one.gets_orphans(at, Orphans::ComeHere),
                2 => one.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(None)),
                _ => first.helps_whoever_leaves(at),
            });
            assert_eq!(pauses, 2, "how often a helper gives its CPU away, number {what}");
            let has_left = first.family.known.with(at, |known, _| !known.knows(&parent));
            assert!(has_left, "it hasn't helped to the end");
            for child in &children {
                goes(child, &mut at.lend(), end_of(child.pid))
            }
            let all = iter::once(&parent).chain(&children);
            let all: Vec<_> = all.map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// Many processes are above one that ends. As long as none in the family wants orphans, nobody goes that way, and one hold is enough for
/// its end. That is so again once whoever has wanted them doesn't any more, or has left.
#[test]
fn nobody_looks_for_an_heir_that_there_isnt() {
    alone("family::tests::nobody_looks_for_an_heir_that_there_isnt", || {
        first_process_of_each(5, |what, at, first| {
            let mut all = World::new(at, first);
            let row = all.one_below_the_other(at, 2 * AT_ONCE);
            let (top, ends) = (row[0], all.get(row[2 * AT_ONCE - 1]));
            all.forks(at, ends.pid.get(), CHLD);
            let beside = all.forks(at, 1, CHLD);
            let who = [None, Some(1), Some(top), Some(beside), Some(top)][what];
            if let Some(who) = who {
                all.wants_orphans(at, who, true)
            }
            match what {
                2 => {
                    all.wants_orphans(at, top, true);
                    all.wants_orphans(at, top, false)
                }
                3 => all.ends(at, beside),
                _ => {}
            }
            let mut holds = 1;
            while !all.takes_a_hold(at, &ends) {
                holds += 1
            }
            let so_many = if what == 4 { 2 } else { 1 };
            assert_eq!(holds, so_many, "how many holds an end takes, number {what}");
            is_in_the_middle_as_plain(at, &all);
            all.all_go(at)
        })
    })
}
/// One that wants orphans ends itself, and has more children than change their parent in one hold. It counts until the hold in which it has
/// left, and in no hold after that. One of its children forks after each hold, and ends last. That one's children go to whoever still
/// wants orphans, or else to process 1, and one hold is enough for it.
#[test]
fn whoever_wants_orphans_leaves_beside_a_fork() {
    alone("family::tests::whoever_wants_orphans_leaves_beside_a_fork", || {
        first_process_of_each(3, |what, at, first| {
            let mut all = World::new(at, first);
            let row = all.one_below_the_other(at, 2 * AT_ONCE);
            let ends = row[2 * AT_ONCE - 1];
            all.wants_orphans(at, ends, true);
            // Nobody else, or the one right above it, or the one far above.
            let another = [None, Some(row[2 * AT_ONCE - 2]), Some(row[0])][what];
            if let Some(another) = another {
                all.wants_orphans(at, another, true)
            }
            for _ in 0..AT_ONCE {
                all.forks(at, ends, CHLD);
            }
            let forks = all.forks(at, ends, CHLD);
            let ends = all.get(ends);
            let mut holds = 0;
            let mut is_done = false;
            while !is_done {
                is_done = all.takes_a_hold(at, &ends);
                all.forks(at, forks, CHLD);
                is_in_the_middle_as_plain(at, &all);
                holds += 1
            }
            assert!(holds > 1, "all of it is one hold, and nobody can fork beside it");
            let forks = all.get(forks);
            let is_done = all.takes_a_hold(at, &forks);
            assert!(is_done, "one hold isn't enough for {holds} children, number {what}");
            is_in_the_middle_as_plain(at, &all);
            all.all_go(at)
        })
    })
}
/// One that wants orphans is far above one that ends. After one hold nobody has found it. Then somebody else ends or says something, and that
/// comes after the whole end. On real Linux an end is one step, so nobody can come in between.
#[test]
fn what_happens_while_somebody_looks_for_an_heir() {
    let name = "family::tests::what_happens_while_somebody_looks_for_an_heir";
    alone(name, || {
        first_process_of_each(7, |what, at, first| {
            let mut all = World::new(at, first);
            let row = all.one_below_the_other(at, 2 * AT_ONCE + 3);
            all.wants_orphans(at, row[0], true);
            let ends = all.get(row[2 * AT_ONCE + 2]);
            let orphan = all.forks(at, ends.pid.get(), CHLD);
            assert!(!all.takes_a_hold(at, &ends), "one hold finds the heir");
            // It has looked at these, and the look goes on above the second one.
            let (passed, place) = (row[2 * AT_ONCE + 1], row[AT_ONCE + 2]);
            let is_there = matches!(
                first.family.known.with(at, |known, _| {
                    known.leaving.as_ref().map(|leaving| leaving.heir)
                }),
                Some(Heir::IsAbove(it)) if it == pid(place)
            );
            assert!(is_there, "where the look goes on");
            is_in_the_middle_as_plain(at, &all);
            match what {
                0 => all.ends(at, passed),
                1 => all.ends(at, place),
                2 => all.ends(at, row[0]),
                3 => all.ends(at, orphan),
                4 => {
                    all.wants_orphans(at, passed, true);
                    all.wants_orphans(at, row[0], false)
                }
                5 => all.wants_orphans(at, row[0], false),
                _ => {
                    all.first_leaves = true;
                    all.ends(at, 1)
                }
            }
            while !all.takes_a_hold(at, &ends) {}
            if all.first_leaves {
                return all.all_go_after_the_first(at);
            }
            is_in_the_middle_as_plain(at, &all);
            all.all_go(at)
        })
    })
}
/// A child in its parent's list.
struct Listed {
    pid: Pid,
    group: Group,
    /// Or another parent is just leaving it, and nobody who waits may find it yet.
    is_here: bool,
}
/// All of them. Each stands in its two places in the row, and nobody else stands there. So a wait can't find anybody who isn't in this.
fn in_its_list(all: &Children<Fake>) -> Vec<Listed> {
    let (mut next, did) = (Some(Pid::FIRST), Cell::new([0; 3]));
    let each = iter::from_fn(|| {
        let (&pid, child) = all.all.starting_at(&next?)?;
        next = Pid::new(pid.get() + 1);
        let its = child.stands()[0].half;
        let ones = Half::OF_THOSE_WHO_DID.map(|half| usize::from(half == its));
        did.update(|so_far| [0, 1, 2].map(|n| so_far[n] + ones[n]));
        for stand in child.stands() {
            assert_eq!(all.row.get(&stand), Some(&pid), "who stands there");
        }
        Some(Listed {
            pid,
            group: child.group,
            is_here: all.is_here(child.turn),
        })
    });
    let has: Vec<_> = each.collect();
    let said = [all.did.over, all.did.stand, all.did.went_on];
    assert_eq!(said, did.get(), "how many have ended, stand or went on");
    let mut next = Stand {
        group: None,
        half: Half::Over,
        sort: Sort::Ordinary,
        of: Of::Oldest,
        turn: Turn::FIRST,
    };
    let row = iter::from_fn(|| {
        let (&stand, _) = all.row.starting_at(&next)?;
        let turn = Turn {
            within: stand.turn.within + 1,
            ..stand.turn
        };
        next = Stand { turn, ..stand };
        Some(())
    });
    assert_eq!(row.count(), 2 * has.len(), "how many stand in its row");
    has
}
/// While parents are leaving their children to others, whoever has some can ask for each number and each group, and each of the living for
/// its parent. Those who want a signal at their parent's end ask that elsewhere, because it can change what everybody sees.
fn is_in_the_middle_as_plain(at: &mut At<'_, Top>, all: &World) {
    let numbers = all.plain.numbers();
    assert_eq!(taken(at, all.first), numbers, "whose number is taken");
    let wants_some = |one: &&One| one.pid != 1 && !one.over && one.wants_orphans;
    let so_many = all.plain.0.iter().filter(wants_some).count();
    let counted = all.first.family.known.with(at, |known, _| known.want_orphans);
    assert_eq!(counted as usize, so_many, "how many want orphans");
    let how = WaitidOptions::from_arg(1 << 24 | 4 | 1);
    let WaitidOptions(how) = how.expect("WNOWAIT, WEXITED and WNOHANG");
    let list = &all.plain.0;
    // Whoever has ended asks nothing any more.
    let can_ask = |me: &&Ref<Member<Fake>>| {
        let ended = all.ended.iter().any(|one| same(one, me));
        !ended && list.iter().any(|one| one.parent == me.pid.get())
    };
    let first = iter::once(&all.living[0]);
    for me in first.chain(all.living[1..].iter().filter(can_ask)) {
        let number = me.pid.get();
        let has = me.children.with(at, |all, _| in_its_list(all));
        let here = has.iter().filter(|one| one.is_here).map(|one| (one.pid, one.group));
        let here: BTreeSet<_> = here.collect();
        let its = list.iter().filter(|one| one.parent == number);
        let its: BTreeSet<_> = its.map(|one| (pid(one.pid), Group::made_by(pid(one.group)))).collect();
        assert_eq!(
            here, its,
            "what process {number} sees of its children: {list:?}"
        );
        // Nobody else is in its list, so whoever asks for somebody else hears that there's nobody. To ask that for each of a hundred
        // others after every step took most of the test's time (#5369). So it asks for one number and one group that aren't there.
        let groups: BTreeSet<_> = has.iter().map(|one| one.group).collect();
        let is_strange = |one: &&One| has.iter().all(|its| its.pid.get() != one.pid);
        let stranger = list.iter().find(is_strange).map(|one| Whom::One(pid(one.pid)));
        let mut numbers = list.iter().map(|one| Group::made_by(pid(one.pid)));
        let nobodys = numbers.find(|one| !groups.contains(one));
        let strange = stranger.into_iter().chain(nobodys.map(Whom::Group));
        let each = has.iter().map(|one| Whom::One(one.pid));
        let each = each.chain(groups.iter().copied().map(Whom::Group));
        let each = each.chain(strange);
        for whom in each.chain([Whom::OwnGroup, Whom::Everybody]) {
            let wants = Wants { whom, how, by: Nth::FIRST };
            let got = asks(at, me, &all.means(number, wants)).map(hears);
            let want = all.plain.waits(number, wants);
            assert_eq!(
                got, want,
                "what process {number} sees of {whom:?}: {list:?}"
            )
        }
    }
    for one in &all.living {
        let its = all.plain.get(one.pid.get()).expect("it lives");
        if !its.has_asked {
            let got = one.parent(at);
            assert_eq!(got, Pid::new(its.parent), "whose child {:?} is", one.pid)
        }
        let has_ended = |who| all.ended.iter().any(|one| one.pid.get() == who);
        if has_ended(its.pid) {
            continue;
        }
        let heard = one
            .signals
            .waiting(at, Nth::FIRST)
            .and(of_a_parent());
        let early = its.wants.filter(|_| has_ended(its.parent));
        let early = its.heard.with(early.map_or(SignalSet::EMPTY, SignalSet::from));
        assert!(
            heard == its.heard || heard == early,
            "what {its:?} has heard of its parents: {heard:?}"
        )
    }
}
/// Whatever anybody can ask is answered as from the plain list.
fn is_as_plain(at: &mut At<'_, Top>, members: &[Ref<Member<Fake>>], plain: &Plainly) {
    let all = &plain.0;
    let group = |number| Group::made_by(pid(number));
    for number in 1..10 {
        let want = plain.get(number).map(|one| Belongs {
            group: group(one.group),
            session: Session::made_by(pid(one.session)),
        });
        let got = members[0].belongs(at, Tid::new(number));
        assert_eq!(got, want, "where {number} belongs: {all:?}");
    }
    let numbers = taken(at, &members[0]);
    assert_eq!(numbers, plain.numbers(), "whose number is taken: {all:?}");
    for me in members {
        let mine = plain.get(me.pid.get()).expect("it lives");
        for number in 0..10 {
            // 0 is its own.
            let (whom, number) = match number {
                0 => (Whom::OwnGroup, mine.group),
                _ => (Whom::Group(group(number)), number),
            };
            let mut found = Vec::new();
            let anybody = me.means(at, whom, |_, pid, _| found.push(pid.get()));
            let mut want: Vec<_> = all.iter().filter(|one| one.group == number).collect();
            want.sort_by_key(|one| one.pid);
            let numbers: Vec<_> = want.iter().map(|one| one.pid).collect();
            assert_eq!(found, numbers, "who is in group {number}: {all:?}");
            assert_eq!(anybody, !numbers.is_empty());
            let how = WaitOptions::from_arg(1 << 30).expect("__WALL");
            let whom = Means::Group(group(number));
            let has = |all: &mut Children<Fake>, _: &mut At<'_, _>| all.has(&Wants { whom, how, by: Nth::FIRST });
            let has = me.children.with(at, has);
            let want = want.iter().any(|one| one.parent == mine.pid);
            assert_eq!(
                has, want,
                "whether {mine:?} has a child in group {number}: {all:?}"
            )
        }
    }
}

/// A signal to a group finds everybody in it between any two holds of a parent's end, also those that are on their way to process 1.
/// One of them moves to another group meanwhile, and from then on it's found there. It helps the parent to its end first.
#[test]
fn a_signal_to_a_group_while_a_parent_leaves() {
    alone("family::tests::a_signal_to_a_group_while_a_parent_leaves", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            // More than go in two holds.
            let children: Vec<_> = (0..=2 * AT_ONCE).map(|_| has_a_child(at, &parent)).collect();
            let (moves, stay) = children.split_last().expect("there are some");
            let known = &first.family.known;
            let found = |at: &mut At<'_, Top>, group: Pid| {
                let mut all = Vec::new();
                let whom = Whom::Group(Group::made_by(group));
                first.means(at, whom, |_, pid, _| all.push(pid));
                all
            };
            let mut old: Vec<_> = stay.iter().map(|one| one.pid).collect();
            let mut new = Vec::new();
            for holds in 1.. {
                let leaves = |known: &mut Known<Fake>, at: &mut At<'_, _>| {
                    known.leaves(at, &parent, end_of(parent.pid))
                };
                let is_done = known.with(at, leaves).is_done;
                let mut all = found(at, Pid::FIRST);
                all.retain(|pid| ![Pid::FIRST, parent.pid].contains(pid));
                if holds == 1 {
                    old.push(moves.pid)
                }
                assert_eq!(all, old, "who is in the group after {holds} holds");
                assert_eq!(found(at, moves.pid), new, "who is in the new one after {holds}");
                assert_eq!(is_done, holds == 3, "whether {holds} holds are enough");
                if is_done {
                    break;
                }
                if holds == 2 {
                    assert!(known.with(at, |known, _| known.leaving.is_some()), "it's still leaving");
                    let to = ToGroup { who: None, group: None };
                    assert_eq!(moves.moves(at, to), Ok(()));
                    assert!(known.with(at, |known, _| known.leaving.is_none()), "it has left before that");
                    new.extend(old.pop())
                }
            }
            for one in &children {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let mut all = [parent.pid].to_vec();
            all.extend(children.iter().map(|one| one.pid));
            gets_all(at, first, &all);
            assert_eq!(taken(at, first), [])
        })
    })
}
/// Two processes hold back the signal that they want at their parent's end. The first one lives on and finds it waiting. The second
/// one ends before its signal has come: it waits until its parent has left, and hears of that meanwhile. Because it has ended already,
/// no signal is queued for it.
#[test]
fn whoever_leaves_hears_nothing() {
    alone("family::tests::whoever_leaves_hears_nothing", || {
        first_process(|at, first| {
            const IT: Signal = Signal::SIGCHLD;
            let parent = has_a_child(at, first);
            let children: Vec<_> = (0..=AT_ONCE).map(|_| has_a_child(at, &parent)).collect();
            let (lives, ends) = (&children[0], &children[AT_ONCE]);
            for one in [lives, ends] {
                one.signals.holds_back(at, IT);
                one.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(IT)))
            }
            let known = &first.family.known;
            let hold = known.with(at, |known, at| known.leaves(at, &parent, end_of(parent.pid)));
            assert!(!hold.is_done, "all of them go in one hold");
            assert_eq!(
                lives.signals.waiting(at, Nth::FIRST),
                IT.into(),
                "the one that lives has heard of its parent"
            );
            assert_eq!(
                ends.signals.waiting(at, Nth::FIRST),
                SignalSet::EMPTY,
                "the second one hasn't yet"
            );
            goes(ends, &mut at.lend(), end_of(ends.pid));
            assert_eq!(
                ends.signals.waiting(at, Nth::FIRST),
                SignalSet::EMPTY,
                "the one that ended heard nothing"
            );
            for one in children.iter().take(AT_ONCE) {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all);
            assert_eq!(taken(at, first), [])
        })
    })
}

/// `kill` to a group counts skipped processes in its hold budget so scanning past 2,000 others stays short.
#[test]
fn kill_past_others_stays_within_hold_budget() {
    const LIMIT: u64 = 2_000;
    alone(
        "family::tests::kill_past_others_stays_within_hold_budget",
        || {
            static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
            let setup = Setup {
                cpus: 1,
                ram: 256 << 20,
                drain: own_errands,
            };
            Fake::run(setup, |_, at, _| {
                let first = ALL.first(at).expect("memory");
                Member::begins(&first, at);
                let taken: Vec<_> = (0..2000)
                    .map(|_| {
                        first
                            .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                            .ok()
                            .expect("a number")
                    })
                    .collect();
                let (_, steps) = Fake::longest_hold(|| {
                    let _ = first.send_to(at, Whom::OwnGroup, None, signal::To::Many);
                });
                taken
                    .into_iter()
                    .for_each(|child| first.never_comes(at, child));
                Member::never_ran(&first, &mut at.lend());
                drop(first);
                own_errands(&mut at.lend());
                assert!(
                    steps < LIMIT,
                    "kill hold exceeded budget: {steps} steps (limit {LIMIT})"
                );
            });
        },
    )
}
/// As many threads more, that hold back what the first one does.
fn has_threads(at: &mut At<'_, Top>, who: &Member<Fake>, how_many: u32, held_back: SignalSet) {
    who.signals.holds_back_only(at, Nth::FIRST, held_back);
    for _ in 0..how_many {
        who.signals.adds_an_entry(at, held_back);
    }
}
/// All children of one hold share one budget, and that costs fewer than 900 steps. With a budget for each it would be more than 5,000, about as
/// long as any hold may be.
const ONE_BUDGET: u64 = STEPS_IN_ONE_HOLD as u64 / 4;
/// A parent ends. As many children as one hold takes want a signal then, and each has many threads. All of that has the looks of one
/// hold together, and all of them have their signal in the end.
#[test]
fn a_parents_end_is_short() {
    alone("family::tests::a_parents_end_is_short", || {
        const WHAT: [(Signal, u32); 10] = [
            // About as many as one hold can ask and tell for a single child.
            (Signal::SIGCONT, 19),
            (Signal::SIGUSR1, 31),
            (Signal::SIGUSR1, 0),
            (Signal::SIGUSR1, 8),
            (Signal::SIGUSR1, 60),
            (Signal::SIGUSR1, 130),
            (Signal::SIGCONT, 0),
            (Signal::SIGCONT, 8),
            (Signal::SIGCONT, 60),
            (Signal::SIGCONT, 130),
        ];
        first_process_of_each(WHAT.len(), |what, at, first| {
            let (signal, threads) = WHAT[what];
            let parent = has_a_child(at, first);
            let children: Vec<_> = (0..AT_ONCE).map(|_| has_a_child(at, &parent)).collect();
            for child in &children {
                child.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(signal)));
                has_threads(at, child, threads, signal.into())
            }
            let (_, steps) =
                Fake::longest_hold(|| goes(&parent, &mut at.lend(), end_of(parent.pid)));
            assert!(
                steps <= ONE_BUDGET,
                "steps in one hold: {steps}, with {signal:?} to {threads} threads more in each child"
            );
            for child in &children {
                let waits = child.signals.waiting(at, Nth::FIRST);
                assert_eq!(waits, signal.into(), "what waits for a child")
            }
            for child in &children {
                goes(child, &mut at.lend(), end_of(child.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// The last hold of an end may tell two: whoever gets its children, and its own parent, which hears of two signals if an orphan comes to it. Each of them has 150 threads that hold everything back but for the last one, and that one has a
/// handler for SIGCHLD and for SIGUSR1. So all of it is left over when the hold ends, and all of it is finished.
#[test]
fn all_who_hear_of_an_end_hear_all_of_it() {
    alone("family::tests::all_who_hear_of_an_end_hear_all_of_it", || {
        first_process_of_each(2, |what, at, first| {
            const USR1: Signal = Signal::SIGUSR1;
            const SIGCHLD: Signal = Signal::SIGCHLD;
            let both = SignalSet::from(USR1).with(SIGCHLD.into());
            // The parent gets the orphans itself, or the one above it does.
            let above = has_a_child(at, first);
            let parent = has_a_child(at, &above);
            let ends = has_a_child_that_sends(at, &parent, Some(USR1));
            let orphan = has_a_child(at, &ends);
            goes(&orphan, &mut at.lend(), end_of(orphan.pid));
            let heir = if what == 0 { &above } else { &parent };
            heir.gets_orphans(at, Orphans::ComeHere);
            for who in [&above, &parent] {
                has_threads(at, who, 149, both)
            }
            let mut left = [false; 2];
            loop {
                let mut hold = (first.family.known)
                    .with(at, |known, at| known.leaves(at, &ends, end_of(ends.pid)));
                left[0] |= hold.unfinished.heir.is_some();
                left[1] |= !hold.unfinished.child_or_parent.is_nothing();
                hold.finish(at, signal::others_go_first::<Fake>);
                let Unfinished { child_or_parent, heir } = &hold.unfinished;
                assert!(child_or_parent.is_nothing() && heir.is_none());
                if hold.is_done {
                    break;
                }
            }
            assert_eq!(left, [what == 0, true], "who isn't done when the lock is open");
            let waits = [&above, &parent].map(|who| {
                let waits = who.signals.waiting(at, Nth::FIRST);
                [waits.has(SIGCHLD), waits.has(USR1)]
            });
            let expected = if what == 0 {
                [[true, false], [false, true]]
            } else {
                [[false, false], [true, true]]
            };
            assert_eq!(waits, expected, "SIGCHLD and SIGUSR1, above and at the parent");
            for who in [&parent, &above] {
                goes(who, &mut at.lend(), end_of(who.pid))
            }
            while let Some(Got::Child(pid, ..)) = asks(at, first, &anybody()) {
                first.forgets(at, pid)
            }
            assert_eq!(taken(at, first), [])
        })
    })
}
/// `kill`, `sigaction` and the start of a handler go through hundreds of threads. Others have the CPU before each hold but the first.
#[test]
fn a_long_kill_gives_its_cpu_away() {
    alone("family::tests::a_long_kill_gives_its_cpu_away", || {
        first_process_of_each(3, |what, at, first| {
            const USR1: Signal = Signal::SIGUSR1;
            let child = has_a_child(at, first);
            has_threads(at, &child, 199, USR1.into());
            let (mut pauses, own) = (0, Nth::FIRST);
            let catches = SigAction {
                handler: 0x1000.into(),
                ..SigAction::NONE
            };
            if what == 2 {
                child.signals.wants(at, USR1, catches);
                child.signals.holds_back_only(at, own, SignalSet::EMPTY);
                let sent = first.send_to(at, Whom::One(child.pid), Some(USR1), signal::To::Process);
                assert_eq!(sent, Ok(true))
            }
            let counts = || {
                pauses += 1;
                false
            };
            Fake::during_if(Place::Pauses, counts, || match what {
                0 => {
                    let whom = Whom::One(child.pid);
                    let sent = first.send_to(at, whom, Some(USR1), signal::To::Process);
                    assert_eq!(sent, Ok(true), "somebody is there")
                }
                1 => {
                    let ignores = SigAction {
                        handler: SigAction::IGNORE,
                        ..SigAction::NONE
                    };
                    child.signals.wants(at, USR1, ignores);
                }
                // Its handler begins, and another SIGUSR1 has come by then.
                _ => child.signals.apply_handler_mask(at, own, USR1, &catches),
            });
            // 200 threads and the look behind the last: 64 in each hold.
            assert_eq!(pauses, 3, "how often it gives its CPU away, number {what}");
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid])
        })
    })
}
/// As after `clone` for another thread of `of`.
fn has_a_thread(at: &mut At<'_, Top>, of: &Member<Fake>) -> Tid {
    let (new, _) = of.expects_a_thread(at, Begins::AtOnce).ok().expect("memory");
    let tid = new.tid();
    of.family.known.with(at, |known, _| {
        let its = known.people.get_mut(&new.number).expect("its number");
        its.person = Person::Thread {
            of: of.pid,
            nth: new.nth,
            robust_list: Word::ZERO,
            end: None,
        };
    });
    tid
}
impl Member<Fake> {
    /// Which process and which thread this number names, dead or alive. `None` if nobody is called so.
    fn find(&self, at: &mut At<'_, Top>, who: Tid) -> Option<Who> {
        (self.family.known).with(at, |known, _| known.find(who))
    }
}
/// As that thread's end. A test doesn't keep which one it is, so its number says that.
fn a_thread_goes(at: &mut At<'_, Top>, of: &Member<Fake>, tid: Tid) {
    let nth = of.find(at, tid).expect("it's there").nth;
    let its = Called::new(pid(tid.get()), nth.expect("its process lives"));
    let at = &mut at.lend();
    of.thread_goes_alone(at, &its)
}

fn come(meeting: &Barrier) {
    let waits = || {
        yield_now();
        true
    };
    assert!(meeting.come(2, waits))
}

/// Looking up a thread's `About` and deciding whether it belongs to the caller (`get_robust_list`) must happen in one hold of the
/// family's lock. Otherwise a sibling that leaves right after the first hold turns its own process into another one, or a reused
/// number lets another non-dumpable process pass for this one.
#[test]
fn a_threads_about_is_found_in_one_hold() {
    alone("family::tests::a_threads_about_is_found_in_one_hold", || {
        static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        let first_slot: Mutex<Option<Ref<Member<Fake>>>> = Mutex::new(None);
        let other_slot: Mutex<Option<Ref<Member<Fake>>>> = Mutex::new(None);
        let tid_slot: Mutex<Option<Tid>> = Mutex::new(None);
        let meeting = Barrier::new();
        struct Seen {
            met1: bool,
            its1: bool,
            is_mine1: bool,
            met2: bool,
            its2: bool,
            is_mine2: bool,
        }
        let results: Mutex<Option<Seen>> = Mutex::new(None);
        Fake::run(setup, |cpu, at, _| {
            if cpu.0 == 0 {
                let first = ALL.first(at).expect("memory");
                Member::begins(&first, at);
                let other = has_a_child(at, &first);
                let own_tid = has_a_thread(at, &first);
                *first_slot.lock().unwrap() = Some(first.clone());
                *other_slot.lock().unwrap() = Some(other.clone());
                *tid_slot.lock().unwrap() = Some(own_tid);
                come(&meeting);
                // Case 1: own second thread leaves at the first lock release.
                let mut met1 = false;
                let meet1 = || {
                    come(&meeting);
                    come(&meeting);
                    met1 = true;
                    true
                };
                let (its1, is_mine1) = Fake::during_if(Place::Opens, meet1, || {
                    match first.finds(at, Some(own_tid)) {
                        Some(FoundAbout::Mine(_)) => (true, true),
                        Some(FoundAbout::Another(_)) => (true, false),
                        None => (false, false),
                    }
                });
                // Case 2: another process's thread leaves and this process reuses its number.
                let other_tid = has_a_thread(at, &other);
                *tid_slot.lock().unwrap() = Some(other_tid);
                come(&meeting);
                let mut met2 = false;
                let meet2 = || {
                    come(&meeting);
                    come(&meeting);
                    met2 = true;
                    true
                };
                let (its2, is_mine2) = Fake::during_if(Place::Opens, meet2, || {
                    match first.finds(at, Some(other_tid)) {
                        Some(FoundAbout::Mine(_)) => (true, true),
                        Some(FoundAbout::Another(_)) => (true, false),
                        None => (false, false),
                    }
                });
                come(&meeting);
                *results.lock().unwrap() = Some(Seen {
                    met1,
                    its1,
                    is_mine1,
                    met2,
                    its2,
                    is_mine2,
                });
                a_thread_goes(at, &first, other_tid);
                goes(&other, &mut at.lend(), end_of(other.pid));
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(other.pid)));
                first.forgets(at, other.pid);
                Member::never_ran(&first, &mut at.lend());
                *first_slot.lock().unwrap() = None;
                *other_slot.lock().unwrap() = None;
                drop(other);
                drop(first);
                own_errands(&mut at.lend());
                assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
                assert_eq!((ALL.abouts.live(), ALL.memories.live()), (0, 0));
            } else {
                come(&meeting);
                let first = first_slot.lock().unwrap().clone().unwrap();
                let other = other_slot.lock().unwrap().clone().unwrap();
                let own_tid = tid_slot.lock().unwrap().unwrap();
                come(&meeting);
                a_thread_goes(at, &first, own_tid);
                come(&meeting);
                come(&meeting);
                let other_tid = tid_slot.lock().unwrap().unwrap();
                come(&meeting);
                a_thread_goes(at, &other, other_tid);
                let before = pid(other_tid.get() - 1);
                first.family.known.with(at, |known, _| known.last = before);
                let reused = has_a_thread(at, &first);
                assert_eq!(reused, other_tid, "reused the same thread number");
                come(&meeting);
                drop(other);
                drop(first);
                own_errands(&mut at.lend());
                come(&meeting);
            }
        });
        let seen = results.lock().unwrap().take().unwrap();
        assert!(seen.met1 && seen.met2, "the two CPUs never met");
        assert!(seen.its1, "the own thread was there");
        assert!(seen.is_mine1, "own thread became another process after it left");
        assert!(seen.its2, "the other thread was there");
        assert!(
            !seen.is_mine2,
            "another process passed for this one after number reuse"
        );
    })
}

/// Resolving a thread for `tkill` or `tgkill` and acting on its process must happen in one hold of the family's lock. Otherwise the
/// thread can leave in between, and the signal still reaches the process after the thread is gone.
#[test]
fn a_signal_to_a_thread_finds_it_in_one_hold() {
    alone("family::tests::a_signal_to_a_thread_finds_it_in_one_hold", || {
        static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        let first_slot: Mutex<Option<Ref<Member<Fake>>>> = Mutex::new(None);
        let tid_slot: Mutex<Option<Tid>> = Mutex::new(None);
        let gone = AtomicBool::new(false);
        let meeting = Barrier::new();
        struct Reached {
            met: bool,
            found: bool,
            acted_after_gone: bool,
            seen: Option<Who>,
        }
        let results: Mutex<Option<Reached>> = Mutex::new(None);
        Fake::run(setup, |cpu, at, _| {
            if cpu.0 == 0 {
                let first = ALL.first(at).expect("memory");
                Member::begins(&first, at);
                let tid = has_a_thread(at, &first);
                *first_slot.lock().unwrap() = Some(first.clone());
                *tid_slot.lock().unwrap() = Some(tid);
                come(&meeting);
                let mut met = false;
                let meet = || {
                    come(&meeting);
                    come(&meeting);
                    met = true;
                    true
                };
                let mut acted_after_gone = false;
                let mut seen = None;
                let found = Fake::during_if(Place::Opens, meet, || {
                    let process = Some(Tid::first_of(first.pid));
                    first.reaches(at, process, tid, |_, _, who| {
                        acted_after_gone = gone.load(Ordering::Acquire);
                        seen = Some(who);
                    })
                });
                come(&meeting);
                *results.lock().unwrap() = Some(Reached {
                    met,
                    found,
                    acted_after_gone,
                    seen,
                });
                Member::never_ran(&first, &mut at.lend());
                *first_slot.lock().unwrap() = None;
                drop(first);
                own_errands(&mut at.lend());
                assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
                assert_eq!((ALL.abouts.live(), ALL.memories.live()), (0, 0));
            } else {
                come(&meeting);
                let first = first_slot.lock().unwrap().clone().unwrap();
                let tid = tid_slot.lock().unwrap().unwrap();
                come(&meeting);
                a_thread_goes(at, &first, tid);
                gone.store(true, Ordering::Release);
                come(&meeting);
                drop(first);
                own_errands(&mut at.lend());
                come(&meeting);
            }
        });
        let reached = results.lock().unwrap().take().unwrap();
        assert!(reached.met, "the two CPUs never met");
        assert!(reached.found, "the thread was there");
        assert_eq!(
            reached.seen,
            Some(Who {
                process: Pid::FIRST,
                thread: Tid::new(2).unwrap(),
                nth: Nth::FIRST.after(),
            }),
            "which process and thread were reached"
        );
        assert!(
            !reached.acted_after_gone,
            "a signal reached a thread after it had left"
        );
    })
}

/// `kill` finds a process by its number and tells it in one hold of the family's lock. Right after that hold the process ends, its parent waits
/// for it, and a new child gets the number. That one hears nothing. SIGCONT has more to do than fits into one hold, as the process has 200
/// threads, and what is left stays with the old process too.
#[test]
fn a_kill_never_reaches_whoever_has_the_number_next() {
    alone("family::tests::a_kill_never_reaches_whoever_has_the_number_next", || {
        const CASES: [(Signal, u32); 2] = [(Signal::SIGUSR1, 0), (Signal::SIGCONT, 199)];
        static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        type Two = (Ref<Member<Fake>>, Ref<Member<Fake>>);
        let both: Mutex<Option<Two>> = Mutex::new(None);
        let meeting = Barrier::new();
        Fake::run(setup, |cpu, at, _| {
            for (signal, more) in CASES {
                if cpu.0 == 0 {
                    let first = ALL.first(at).expect("memory");
                    Member::begins(&first, at);
                    let old = has_a_child(at, &first);
                    has_threads(at, &old, more, signal.into());
                    *both.lock().unwrap() = Some((first.clone(), old.clone()));
                    let mut has_met = false;
                    let number_changes_hands = || {
                        if Fake::holds_one_in(&raw const first.family.known) {
                            return false;
                        }
                        come(&meeting);
                        come(&meeting);
                        has_met = true;
                        true
                    };
                    let sent = Fake::during_if(Place::Opens, number_changes_hands, || {
                        first.send_to(at, Whom::One(old.pid), Some(signal), signal::To::Process)
                    });
                    assert!(has_met, "nobody came between two holds");
                    assert_eq!(sent, Ok(true), "{signal:?}: the old one was there");
                    let (_, new) = both.lock().unwrap().take().unwrap();
                    assert_eq!(new.pid, old.pid, "the number is used again");
                    let has_come = new.signals.waiting(at, Nth::FIRST);
                    assert_eq!(
                        has_come,
                        SignalSet::EMPTY,
                        "a kill has reached whoever had the number next"
                    );
                    goes(&new, &mut at.lend(), end_of(new.pid));
                    gets_all(at, &first, &[new.pid]);
                    Member::never_ran(&first, &mut at.lend());
                    drop((old, new, first));
                    own_errands(&mut at.lend());
                    assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
                    come(&meeting);
                } else {
                    come(&meeting);
                    let (first, old) = both.lock().unwrap().take().unwrap();
                    goes(&old, &mut at.lend(), end_of(old.pid));
                    gets_all(at, &first, &[old.pid]);
                    first.gave_out_last(at, pid(old.pid.get() - 1));
                    let new = has_a_child(at, &first);
                    has_threads(at, &new, more, signal.into());
                    *both.lock().unwrap() = Some((first, new));
                    drop(old);
                    own_errands(&mut at.lend());
                    come(&meeting);
                    come(&meeting)
                }
            }
        });
    })
}

/// `Known::find` distinguishes living processes, ended processes, second threads, unborn numbers and names kept only for a group.
/// `setpgid` (`Member::moves`) refuses a second thread's number with `Stays::IsAThread` (`EINVAL`), even on a child that could move.
#[test]
fn known_find_and_setpgid_for_a_thread() {
    alone("family::tests::known_find_and_setpgid_for_a_thread", || {
        first_process(|at, first| {
            let child = has_a_child(at, first);
            let child_tid = has_a_thread(at, &child);
            let unborn = first
                .expects(at, Nth::FIRST, CHLD, Memory::Copied)
                .ok()
                .expect("memory");
            let dead = has_a_child(at, first);
            let leader = has_a_child(at, first);
            let group_member = has_a_child(at, &leader);
            // `leader` makes a group that outlives it, so its number becomes `Person::OnlyAName`.
            assert_eq!(
                leader.moves(at, ToGroup { who: None, group: None }),
                Ok(())
            );
            assert_eq!(
                leader.moves(
                    at,
                    ToGroup {
                        who: Some(Tid::first_of(group_member.pid)),
                        group: Some(Group::made_by(leader.pid)),
                    }
                ),
                Ok(())
            );
            goes(&dead, &mut at.lend(), end_of(dead.pid));
            goes(&leader, &mut at.lend(), end_of(leader.pid));
            let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(leader.pid)));
            first.forgets(at, leader.pid);

            assert_eq!(
                first.find(at, Tid::first_of(child.pid)),
                Some(Who {
                    process: child.pid,
                    thread: Tid::first_of(child.pid),
                    nth: Some(Nth::FIRST),
                })
            );
            assert_eq!(
                first.find(at, child_tid),
                Some(Who {
                    process: child.pid,
                    thread: child_tid,
                    nth: Nth::FIRST.after(),
                })
            );
            assert_eq!(
                first.find(at, Tid::first_of(dead.pid)),
                Some(Who {
                    process: dead.pid,
                    thread: Tid::first_of(dead.pid),
                    nth: None,
                })
            );
            assert_eq!(first.find(at, Tid::first_of(unborn.member().pid())), None);
            assert_eq!(first.find(at, Tid::first_of(leader.pid)), None);
            assert_eq!(first.find(at, Tid::new(HIGHEST + 1).unwrap()), None);

            // `reaches` requires the right process when one is named, and finds a dead process too.
            let mut got = None;
            assert!(first.reaches(at, Some(Tid::first_of(child.pid)), child_tid, |_, _, who| {
                got = Some(who)
            }));
            assert_eq!(
                got,
                Some(Who {
                    process: child.pid,
                    thread: child_tid,
                    nth: Nth::FIRST.after(),
                })
            );
            assert!(!first.reaches(at, Some(child_tid), child_tid, |_, _, _| {}));
            assert!(!first.reaches(at, Some(Tid::first_of(first.pid)), child_tid, |_, _, _| {}));
            assert!(first.reaches(
                at,
                Some(Tid::first_of(dead.pid)),
                Tid::first_of(dead.pid),
                |_, _, who| assert_eq!(who.nth, None, "it's over")
            ));

            // `setpgid` refuses a second thread's number even when its process could move.
            assert_eq!(
                first.moves(
                    at,
                    ToGroup {
                        who: Some(child_tid),
                        group: None,
                    }
                ),
                Err(Stays::IsAThread),
                "setpgid on a second thread"
            );
            assert_eq!(
                child.moves(
                    at,
                    ToGroup {
                        who: Some(child_tid),
                        group: None,
                    }
                ),
                Err(Stays::IsAThread),
                "setpgid on a second thread"
            );
            // Moving the child by its process number still works.
            assert_eq!(
                first.moves(
                    at,
                    ToGroup {
                        who: Some(Tid::first_of(child.pid)),
                        group: None,
                    }
                ),
                Ok(())
            );
            assert_eq!(
                first.belongs(at, Some(child_tid)),
                Some(Belongs {
                    group: Group::made_by(child.pid),
                    session: Session::made_by(Pid::FIRST),
                })
            );

            // Clean up.
            a_thread_goes(at, &child, child_tid);
            assert_eq!(first.find(at, child_tid), None);
            first.never_comes(at, unborn);
            goes(&group_member, &mut at.lend(), end_of(group_member.pid));
            goes(&child, &mut at.lend(), end_of(child.pid));
            for one in [dead.pid, group_member.pid, child.pid] {
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(one)));
                first.forgets(at, one);
            }
            assert_eq!(taken(at, first), []);
        })
    })
}

/// `signal::tkill` and `signal::tgkill` themselves resolve and check a thread in a single hold of the family's lock, so reverting
/// either call to a lookup followed by `send` is noticed even if `Member::reaches` stays intact.
#[test]
fn tkill_finds_a_thread_in_one_hold() {
    use crate::{Arg, Arguments};
    alone("family::tests::tkill_finds_a_thread_in_one_hold", || {
        first_process(|at, first| {
            let tid = has_a_thread(at, first);
            let z = || Arg::new(0);
            let tkill_args =
                signal::TkillArgs::of([Arg::new(tid.get().into()), z(), z(), z(), z(), z()]);
            let mut opens = 0usize;
            let got = Fake::during_if(
                Place::Opens,
                || {
                    opens += 1;
                    false
                },
                || signal::tkill(at, first, tkill_args),
            );
            assert!(got.is_ok(), "tkill(tid, 0) finds the thread");
            assert_eq!(opens, 1, "tkill must look up in one hold of the family's lock");

            let tgkill_args = signal::TgkillArgs::of([
                Arg::new(first.pid.get().into()),
                Arg::new(tid.get().into()),
                z(),
                z(),
                z(),
                z(),
            ]);
            let mut opens = 0usize;
            let got = Fake::during_if(
                Place::Opens,
                || {
                    opens += 1;
                    false
                },
                || signal::tgkill(at, first, tgkill_args),
            );
            assert!(got.is_ok(), "tgkill(pid, tid, 0) finds the thread");
            assert_eq!(
                opens, 1,
                "tgkill must look up in one hold of the family's lock"
            );

            a_thread_goes(at, first, tid);
            assert_eq!(taken(at, first), []);
        })
    })
}
/// A program sees that its thread has gone, and there is room for a new one in its container: `task_limit`.
#[test]
fn a_threads_place_goes_with_its_number() {
    alone("family::tests::a_threads_place_goes_with_its_number", || {
        first_process(|at, first| {
            let tally = Tally::<Fake>::new(at).expect("there is memory");
            let most = NonZeroU32::new(1).map(MostThreads::of);
            let mut place = Tally::one_more_thread(&tally, most);
            assert!(place.is_some(), "there is room for one");
            assert!(Tally::one_more_thread(&tally, most).is_none(), "and for no more");
            let tid = has_a_thread(at, first);
            let nth = first.find(at, tid).expect("it's there").nth;
            let its = Called::new(pid(tid.get()), nth.expect("its process lives"));
            first.takes_no_more(&mut at.lend(), its.nth);
            let goes = first.thread_goes_with(&mut at.lend(), &its, Goes::ItAlone, &mut place);
            assert_eq!(goes, Ok(()), "it has no children");
            assert_eq!(first.find(at, tid), None, "its number has gone");
            let new = Tally::one_more_thread(&tally, most);
            assert!(new.is_some(), "a thread has gone, and its place is still taken");
        })
    })
}
/// The first thread already has its process's name, and a thread of another process can't have it. Both are refused, and nothing has changed.
/// Another thread of the process gets it, and knows its new number from then on. When that one ends, the process keeps the number.
#[test]
fn only_another_thread_gets_the_name() {
    alone("family::tests::only_another_thread_gets_the_name", || {
        first_process(|at, first| {
            let child = has_a_child(at, first);
            let as_the_first = Called::as_the_first(child.pid);
            let named = child.gives_its_name_unproven(at, &as_the_first);
            assert_eq!(named, Err(NotAnother), "the first thread has the name");
            let calls = |at: &mut At<'_, Top>, tid: Tid| {
                let who = first.find(at, tid).expect("it's there");
                Called::<Fake>::new(pid(tid.get()), who.nth.expect("its process lives"))
            };
            let strange = has_a_thread(at, first);
            let theirs = calls(at, strange);
            let named = child.gives_its_name_unproven(at, &theirs);
            assert_eq!(named, Err(NotAnother), "a thread of another process");
            assert_eq!(theirs.tid(), strange);
            a_thread_goes(at, first, strange);

            let old = has_a_thread(at, &child);
            let its = calls(at, old);
            child.sets_robust_list(at, Tid::first_of(child.pid), Word::from(0x1111));
            child.sets_robust_list(at, old, Word::from(0x2222));
            assert_eq!(child.gives_its_name_unproven(at, &its), Ok(()));
            let name = Tid::first_of(child.pid);
            assert_eq!(its.tid(), name, "the number that the thread itself knows");
            assert_eq!(first.find(at, old), None, "its old number is nobody's");
            assert_eq!(
                child.robust_list(at, None, name),
                Ok(Word::from(0x2222)),
                "its robust list moves with the process's number"
            );
            let found = first.find(at, name).expect("the process goes on");
            assert_eq!(found.nth, Some(its.nth()), "whoever has the name");
            child.thread_goes_alone(&mut at.lend(), &its);
            assert!(first.find(at, name).is_some(), "the number stays with the process");
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
        })
    })
}
/// SIGCONT is on its way through 100 threads, and a stop signal waits for the last one alone. Between two holds all others go, and that one
/// gets the process's name. SIGCONT still finds it, because its signals have stayed where they were.
#[test]
fn a_walk_finds_a_thread_with_a_new_name() {
    alone("family::tests::a_walk_finds_a_thread_with_a_new_name", || {
        first_process(|at, first| {
            const STOP: Signal = Signal::SIGTSTP;
            const CONT: Signal = Signal::SIGCONT;
            let child = has_a_child(at, first);
            let both = SignalSet::from(STOP).with(CONT.into());
            has_threads(at, &child, 98, both);
            let tid = has_a_thread(at, &child);
            let nth = child.find(at, tid).and_then(|who| who.nth);
            let nth = nth.expect("its process lives");
            child.signals.enters(at, nth, both, None);
            let send = |at: &mut At<'_, Top>, what| {
                let budget = &mut signal::Budget::of_one_hold();
                let (walk, news) = (child.family.known)
                    .with(at, |_, at| child.signals.is_told(at, None, what, budget));
                assert!(news.is_none(), "nobody has stood");
                walk
            };
            let stop = send(at, signal::Message::of_process_1(STOP, signal::To::Thread(nth)));
            let stopped = signal::Rest::of(None, stop).expect("100 threads take more than a hold");
            stopped.finishes(at, &child.signals, &mut signal::Budget::of_one_hold(), signal::others_go_first::<Fake>);
            assert_eq!(child.signals.waiting(at, nth), STOP.into());
            let walk = send(at, signal::Message::of_process_1(CONT, signal::To::Process));
            let rest = signal::Rest::of(None, walk).expect("100 threads take more than a hold");
            let mut leaves = Some(Nth::FIRST);
            while let Some(one) = leaves.filter(|one| *one < nth) {
                child.signals.thread_goes_alone(&mut at.lend(), one, Numbered::ByItself);
                leaves = one.after()
            }
            let its = Called::new(pid(tid.get()), nth);
            assert_eq!(child.gives_its_name_unproven(at, &its), Ok(()));
            rest.finishes(at, &child.signals, &mut signal::Budget::of_one_hold(), signal::others_go_first::<Fake>);
            assert_eq!(first.find(at, tid), None, "its old number is nobody's");
            let waits = child.signals.first_waits_for(at);
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert_eq!(waits, CONT.into(), "what waits behind SIGCONT and a new name")
        })
    })
}

/// Its only thread takes this signal, and stands. Nobody runs here, so the test does what that thread does.
fn stands_by(at: &mut At<'_, Top>, first: &Member<Fake>, child: &Member<Fake>, by: Signal) {
    assert_eq!(first.send_to(at, Whom::One(child.pid), Some(by), signal::To::Process), Ok(true));
    child.begins_to_stop(at, Nth::FIRST);
    one_stands(at, child, Nth::FIRST)
}
/// This one of its threads counts itself.
fn one_stands(at: &mut At<'_, Top>, child: &Member<Fake>, nth: Nth) {
    let stands = |signals: &signal::OfProcess<Fake>, at: &mut At<'_, _>| signals.stands(at, nth);
    child.counts(at, stands, signal::others_go_first::<Fake>)
}
/// So many threads, from the oldest one on.
fn the_first_threads(so_many: usize) -> Vec<Nth> {
    let each = iter::successors(Some(Nth::FIRST), |nth| nth.after());
    each.take(so_many).collect()
}
/// SIGCONT comes when none of three threads stands yet, or some do, or all. Each of them looks again. The parent hears nothing if none stood. If only
/// some did, SIGCHLD comes, and a wait says that the child goes on, and never that it stands: `stop_short`.
#[test]
fn sigcont_comes_before_all_stand() {
    alone("family::tests::sigcont_comes_before_all_stand", || {
        first_process_of_each(4, |stood, at, first| {
            const HANG: u64 = 1;
            const STOPS: u64 = 2;
            const CONTS: u64 = 8;
            const CHLD: Signal = Signal::SIGCHLD;
            first.signals.holds_back(at, CHLD);
            let child = has_a_child(at, first);
            has_a_process(at, &child);
            has_threads(at, &child, 2, SignalSet::EMPTY);
            let threads = the_first_threads(3);
            let whom = Whom::One(child.pid);
            assert_eq!(first.send_to(at, whom, Some(Signal::SIGSTOP), signal::To::Process), Ok(true));
            child.begins_to_stop(at, Nth::FIRST);
            for &one in &threads {
                assert!(child.signals.has_been_told(at, one), "it has to stand")
            }
            for &one in threads.iter().take(stood) {
                one_stands(at, &child, one)
            }
            let all_stood = stood == threads.len();
            assert_eq!(first.signals.has_come(at, CHLD), all_stood, "SIGCHLD before SIGCONT");
            assert_eq!(first.send_to(at, whom, Some(Signal::SIGCONT), signal::To::Process), Ok(true));
            let look = threads.iter().filter(|&&one| child.signals.has_been_told(at, one));
            assert_eq!(look.count(), threads.len(), "who looks after SIGCONT, and {stood} stood");
            let hears = stood > 0;
            let did = match all_stood {
                true => ChildDid::WentOn,
                // Real Linux says so in SIGCHLD, and in no wait.
                false => ChildDid::Stopped(Signal::SIGSTOP),
            };
            let news = hears.then_some(signal::Sender::AChild { child: child.pid, did });
            assert_eq!(first.signals.came_from(at, CHLD), news, "SIGCHLD if so many stood: {stood}");
            let says = |at: &mut At<'_, Top>, flags| {
                let got = asks(at, first, &wants(Whom::Everybody, flags | HANG));
                got.expect("it doesn't wait")
            };
            assert_eq!(says(at, STOPS), Got::NotYet, "a wait for a stop, and {stood} stood");
            let goes_on = match hears {
                true => Got::Child(child.pid, ChildDid::WentOn, Spent::NOTHING),
                false => Got::NotYet,
            };
            assert_eq!(says(at, CONTS), goes_on, "a wait for one that goes on, and {stood} stood");
            // Whoever comes too late to stand counts for nothing.
            for &one in &threads {
                one_stands(at, &child, one)
            }
            assert!(!first.signals.has_come(at, CHLD), "SIGCHLD behind SIGCONT");
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid])
        })
    })
}
/// One of 200 threads stops their process. A hold tells 64 of them, and in the end each has heard that it has to stand. The parent hears of it once
/// the last one stands, and SIGCONT reaches all of them too.
#[test]
fn all_of_many_threads_have_to_stand() {
    const MANY: usize = 200;
    alone("family::tests::all_of_many_threads_have_to_stand", || {
        first_process(|at, first| {
            const CHLD: Signal = Signal::SIGCHLD;
            first.signals.holds_back(at, CHLD);
            let child = has_a_child(at, first);
            has_a_process(at, &child);
            has_threads(at, &child, MANY as u32 - 1, SignalSet::EMPTY);
            let threads = the_first_threads(MANY);
            let whom = Whom::One(child.pid);
            assert_eq!(first.send_to(at, whom, Some(Signal::SIGSTOP), signal::To::Process), Ok(true));
            child.begins_to_stop(at, Nth::FIRST);
            let told = |at: &mut At<'_, Top>| {
                let told = threads.iter().filter(|&&one| child.signals.has_been_told(at, one));
                told.count()
            };
            assert_eq!(told(at), MANY, "who has to stand");
            for &one in &threads {
                assert!(!first.signals.has_come(at, CHLD), "not all stand yet");
                one_stands(at, &child, one)
            }
            assert!(first.signals.has_come(at, CHLD), "all stand");
            assert_eq!(first.send_to(at, whom, Some(Signal::SIGCONT), signal::To::Process), Ok(true));
            assert_eq!(told(at), MANY, "who goes on");
            let _it_goes_on = first.signals.has_come(at, CHLD);
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid])
        })
    })
}
/// A process stands, and each of its 64 threads has a full queue. SIGCONT comes. In one hold it takes the stops out of all queues, and a parent
/// with many sleepers hears that its child goes on. That is the longest hold that has a halt and queues.
///
/// No mistake: this one says that both fit in together. `ASleeperLooksAtAll` and `ALookGoesDownTwice` have tests of their own.
#[test]
fn a_halt_ends_beside_full_queues_in_a_short_hold() {
    const LIMIT: u64 = 6_000;
    const SLEEPERS: usize = 600;
    const CONTS: u64 = 8;
    alone("family::tests::a_halt_ends_beside_full_queues_in_a_short_hold", || {
        first_process(|at, first| {
            first.signals.holds_back(at, Signal::SIGCHLD);
            let child = has_a_child(at, first);
            has_a_process(at, &child);
            has_threads(at, &child, 63, SignalSet::EMPTY);
            let (threads, whom) = (the_first_threads(64), Whom::One(child.pid));
            assert_eq!(first.send_to(at, whom, Some(Signal::SIGSTOP), signal::To::Process), Ok(true));
            child.begins_to_stop(at, Nth::FIRST);
            for &one in &threads {
                one_stands(at, &child, one)
            }
            child.signals.fills_all_queues(at, &threads);
            let sleepers: Vec<_> = (0..SLEEPERS)
                .map(|_| falls_asleep(at, first, wants(Whom::One(pid(999)), CONTS)))
                .collect();
            let cont = Some(Signal::SIGCONT);
            let (sent, steps) = Fake::longest_hold(|| first.send_to(at, whom, cont, signal::To::Process));
            assert_eq!(sent, Ok(true));
            let hears = first.signals.has_come(at, Signal::SIGCHLD);
            for sleeper in &sleepers {
                first.children.withdraw(at, &sleeper.node);
            }
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert!(hears, "its parent hears that it goes on");
            std::println!("{steps} steps in the longest hold");
            assert!(steps < LIMIT, "steps in one hold: {steps}, and {LIMIT} is the limit")
        })
    })
}
/// It waits for the end of whoever a descriptor stands for, and has no thread.
struct Watcher {
    node: Node<Shown<Stage>, ObjectL, Fake>,
    has_heard: AtomicBool,
}
impl Pooled for Watcher {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Observer<Shown<Stage>> for Watcher {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, (): ()) {
        this.has_heard.store(true, Ordering::Relaxed)
    }
}
/// There are two descriptors of a thread that isn't the first, and each was asked for by itself. It goes, and both say so.
#[test]
fn all_descriptors_of_a_thread_see_its_end() {
    alone("family::tests::all_descriptors_of_a_thread_see_its_end", || {
        first_process(|at, first| {
            let tid = has_a_thread(at, first);
            let opened = [(); 2].map(|()| first.opens(at, tid, IsOf::Thread).expect("it's there"));
            a_thread_goes(at, first, tid);
            let seen = opened.map(|opened| opened.stage(at));
            assert_eq!(seen, [Stage::GONE; 2], "each descriptor says that it has gone")
        })
    })
}
/// A child ends. Its parent has 600 sleepers, and 64 have a descriptor of the child and wait for that. So many are looked at in one hold, and that is
/// the hold of the family's lock in which the child ends.
///
/// No mistake: this one says that both fit in together. `EachChangeInADrainLooks` has a test of its own.
#[test]
fn a_watched_end_is_a_short_hold() {
    const LIMIT: u64 = 6_000;
    const SLEEPERS: usize = 600;
    const CONTS: u64 = 8;
    alone("family::tests::a_watched_end_is_a_short_hold", || {
        static ALL: LazyLock<Pool<Watcher>> = LazyLock::new(Pool::new::<Fake>);
        first_process(|at, first| {
            let child = has_a_child(at, first);
            let opened = first.opens(at, Tid::first_of(child.pid), IsOf::Process);
            let opened = opened.expect("it lives");
            let watchers: Vec<_> = (0..carrick_sync::A_PORTION)
                .map(|_| {
                    let watcher = Watcher {
                        node: Node::new(),
                        has_heard: AtomicBool::new(false),
                    };
                    let watcher = Ref::new(at, &ALL, watcher).expect("memory");
                    opened.has_a_watcher(at, &watcher, |watcher: &Watcher| &watcher.node);
                    watcher
                })
                .collect();
            let sleepers: Vec<_> = (0..SLEEPERS)
                .map(|_| falls_asleep(at, first, wants(Whom::One(pid(999)), CONTS)))
                .collect();
            // Whoever looks at a drain point is marked for the next one.
            own_errands(&mut at.lend());
            let ends = || goes(&child, &mut at.lend(), end_of(child.pid));
            let ((), steps) = Fake::longest_hold(ends);
            for sleeper in &sleepers {
                first.children.withdraw(at, &sleeper.node);
            }
            gets_all(at, first, &[child.pid]);
            own_errands(&mut at.lend());
            let heard = watchers.iter().filter(|one| one.has_heard.load(Ordering::Relaxed)).count();
            assert_eq!(heard, watchers.len(), "who has heard of the end");
            std::println!("{steps} steps in the longest hold");
            assert!(steps < LIMIT, "steps in one hold: {steps}, and {LIMIT} is the limit")
        })
    })
}
/// SIGCONT comes with a value to a process with 200 threads. One hold asks 64 of them whether a stop waits there. Only when all have been asked does
/// it wait itself, and it still says what it said.
#[test]
fn sigcont_says_something_to_many_threads() {
    const MANY: usize = 200;
    alone("family::tests::sigcont_says_something_to_many_threads", || {
        first_process(|at, first| {
            const CONT: Signal = Signal::SIGCONT;
            let child = has_a_child(at, first);
            has_threads(at, &child, MANY as u32 - 1, CONT.into());
            child.signals.holds_back(at, CONT);
            let whom = Whom::One(child.pid);
            let sent = first.sends_as(at, whom, Some(CONT), signal::To::Process, signal::OfProcess::a_value());
            assert_eq!(sent, Ok(true));
            let says = child.signals.has_something_said(at, CONT);
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert!(says, "what SIGCONT said")
        })
    })
}
/// The same for one of the threads alone, as `rt_tgsigqueueinfo` sends it. It still takes the stops out of all 200 first.
#[test]
fn sigcont_says_something_to_one_of_many_threads() {
    const MANY: usize = 200;
    alone("family::tests::sigcont_says_something_to_one_of_many_threads", || {
        first_process(|at, first| {
            const CONT: Signal = Signal::SIGCONT;
            let child = has_a_child(at, first);
            has_threads(at, &child, MANY as u32 - 1, CONT.into());
            let tid = Tid::first_of(child.pid);
            let sent = first.sends_to_one(at, (Some(tid), tid), Some(CONT), signal::OfProcess::a_value());
            assert_eq!(sent, Ok(true));
            let says = child.signals.has_something_said_to(at, Nth::FIRST, CONT);
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert!(says, "SIGCONT waits for one thread, and says what it said")
        })
    })
}
/// A real-time signal goes to one thread, with a value, and there is no memory for it. Its sender hears that.
#[test]
fn a_signal_to_one_thread_without_memory() {
    alone("family::tests::a_signal_to_one_thread_without_memory", || {
        first_process(|at, first| {
            let child = has_a_child(at, first);
            const HIGHEST: Signal = Signal::new(64).expect("a signal");
            child.signals.holds_back(at, HIGHEST);
            let tid = Tid::first_of(child.pid);
            let sends = |at: &mut At<'_, Top>| {
                first.sends_to_one(at, (Some(tid), tid), Some(HIGHEST), signal::OfProcess::a_value())
            };
            let none = (0..SIZES).map(|size| with_few(at, (size, 0), sends)).collect::<Vec<_>>();
            let refused = none.iter().filter(|sent| **sent == Err(signal::NotSent::NoMemory)).count();
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert_eq!(refused, 1, "how many times a sender hears that there is no memory")
        })
    })
}
/// A process stands, and its parent ends. One of its threads wants SIGCONT then, so it goes on, and its new parent hears of that. The first process
/// has 130 threads, and all have to be asked before SIGCONT comes: that is a later hold. In the second one another thread wants SIGTSTP. That one
/// comes in the same hold behind SIGCONT, and has no news of its own.
#[test]
fn a_new_parent_hears_of_sigcont_at_the_old_ones_end() {
    const THREADS: [usize; 2] = [130, 2];
    alone("family::tests::a_new_parent_hears_of_sigcont_at_the_old_ones_end", || {
        first_process_of_each(THREADS.len(), |which, at, first| {
            const HANG: u64 = 1;
            const CONTS: u64 = 8;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let parent = has_a_child(at, first);
            let child = has_a_child(at, &parent);
            has_a_process(at, &child);
            let threads = the_first_threads(THREADS[which]);
            has_threads(at, &child, threads.len() as u32 - 1, SignalSet::EMPTY);
            child.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(Signal::SIGCONT)));
            if which == 1 {
                child.hears_of_its_parent(at, threads[1], AtItsParentsEnd(Some(Signal::SIGTSTP)))
            }
            let whom = Whom::One(child.pid);
            assert_eq!(parent.send_to(at, whom, Some(Signal::SIGSTOP), signal::To::Process), Ok(true));
            child.begins_to_stop(at, Nth::FIRST);
            for &one in &threads {
                one_stands(at, &child, one)
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            let says = asks(at, first, &wants(whom, CONTS | HANG));
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[parent.pid, child.pid]);
            let goes_on = Got::Child(child.pid, ChildDid::WentOn, Spent::NOTHING);
            assert_eq!(says, Some(goes_on), "what a new parent hears, with {} threads", threads.len())
        })
    })
}
/// A child stops and goes on. Its parent hears of each once, and only if it asks for that. The later news takes the place of the older one. SIGCHLD
/// comes too, unless the parent has said `SA_NOCLDSTOP`. SIGTERM waits as long as the child stands: `stop_news`, `stop_short`.
#[test]
fn a_parent_hears_of_a_stop_once() {
    alone("family::tests::a_parent_hears_of_a_stop_once", || {
        first_process_of_each(2, |what, at, first| {
            const HANG: u64 = 1;
            const STOPS: u64 = 2;
            const CONTS: u64 = 8;
            const CHLD: Signal = Signal::SIGCHLD;
            let is_told = what == 0;
            let flags = [SigActionFlag::NOCLDSTOP.into(), SigAction::NONE.flags];
            let catches = SigAction {
                handler: 0x1000.into(),
                flags: flags[usize::from(is_told)],
                ..SigAction::NONE
            };
            first.signals.wants(at, CHLD, catches);
            first.signals.holds_back(at, CHLD);
            let child = has_a_child(at, first);
            has_a_process(at, &child);
            // In a group of its own, or SIGTSTP would do nothing: nobody ties the first process's.
            let own = ToGroup { who: None, group: None };
            assert_eq!(child.moves(at, own), Ok(()));
            let says = |at: &mut At<'_, Top>, flags| {
                let got = asks(at, first, &wants(Whom::Everybody, flags | HANG));
                got.expect("it doesn't wait")
            };
            let has = |did| Got::Child(child.pid, did, Spent::NOTHING);
            let goes_on = |at: &mut At<'_, Top>| {
                let (whom, cont) = (Whom::One(child.pid), Some(Signal::SIGCONT));
                assert_eq!(first.send_to(at, whom, cont, signal::To::Process), Ok(true))
            };
            for by in [Signal::SIGSTOP, Signal::SIGTSTP] {
                stands_by(at, first, &child, by);
                assert_eq!(first.signals.has_come(at, CHLD), is_told, "SIGCHLD for a stop");
                assert_eq!(says(at, 0), Got::NotYet, "a plain wait, beside a stop");
                assert_eq!(says(at, CONTS), Got::NotYet, "a wait for one that goes on");
                assert_eq!(says(at, STOPS), has(ChildDid::Stopped(by)), "a wait for a stop");
                assert_eq!(says(at, STOPS), Got::NotYet, "a second wait for one stop");
                goes_on(at);
                assert_eq!(first.signals.has_come(at, CHLD), is_told, "SIGCHLD as it goes on");
                assert_eq!(says(at, STOPS), Got::NotYet, "a wait for a stop that is over");
                assert_eq!(says(at, CONTS), has(ChildDid::WentOn), "a wait for one that goes on");
                assert_eq!(says(at, CONTS), Got::NotYet, "a second wait for that");
            }
            stands_by(at, first, &child, Signal::SIGSTOP);
            goes_on(at);
            assert_eq!(says(at, STOPS | CONTS), has(ChildDid::WentOn), "only the last news");
            stands_by(at, first, &child, Signal::SIGSTOP);
            let (whom, term) = (Whom::One(child.pid), Signal::SIGTERM);
            assert_eq!(first.send_to(at, whom, Some(term), signal::To::Process), Ok(true));
            assert!(child.signals.has_come(at, term), "SIGTERM waits as it stands");
            goes_on(at);
            let _it_is_held_back = first.signals.has_come(at, CHLD);
            goes(&child, &mut at.lend(), end_of(child.pid));
            assert!(first.signals.has_come(at, CHLD), "SIGCHLD for an end");
            gets_all(at, first, &[child.pid])
        })
    })
}

/// Somebody sends it SIGKILL, and none of its threads has heard of that yet.
fn is_killed(at: &mut At<'_, Top>, first: &Member<Fake>, child: &Member<Fake>) {
    let kill = Some(Signal::SIGKILL);
    assert_eq!(first.send_to(at, Whom::One(child.pid), kill, signal::To::Process), Ok(true))
}
/// Its only thread stands, and then it may go on. Nobody asks for that.
fn has_news_of(at: &mut At<'_, Top>, first: &Member<Fake>, child: &Member<Fake>, goes_on: bool) {
    has_a_process(at, child);
    stands_by(at, first, child, Signal::SIGSTOP);
    if goes_on {
        let (whom, cont) = (Whom::One(child.pid), Some(Signal::SIGCONT));
        assert_eq!(first.send_to(at, whom, cont, signal::To::Process), Ok(true))
    }
}
/// A child has stopped, or gone on, and nobody has asked for that. Then it's killed, and hasn't ended yet. A wait that doesn't want to wait hears
/// that nothing has happened yet, and not that nobody is there. The next one gets the end: `stop_unread`.
#[test]
fn old_news_goes_with_a_kill() {
    alone("family::tests::old_news_goes_with_a_kill", || {
        first_process_of_each(2, |what, at, first| {
            const HANG: u64 = 1;
            const NEWS: u64 = 2 | 8;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let child = has_a_child(at, first);
            has_news_of(at, first, &child, what == 1);
            let look = Wants {
                how: WaitidOptions::from_arg(NEWS | HANG | 1 << 24).expect("good flags").0,
                ..anybody()
            };
            let look = asks(at, first, &look);
            assert!(matches!(look, Some(Got::Child(..))), "before the kill: {look:?}");
            is_killed(at, first, &child);
            for whom in [Whom::Everybody, Whom::One(child.pid)] {
                let got = asks(at, first, &wants(whom, NEWS | HANG));
                assert_eq!(got, Some(Got::NotYet), "old news behind a kill")
            }
            goes(&child, &mut at.lend(), end_of(child.pid));
            let got = asks(at, first, &wants(Whom::Everybody, NEWS));
            assert_eq!(got, Some(gets(child.pid)), "the wait after that");
            first.forgets(at, child.pid)
        })
    })
}
/// The same with two children. The older one has old news and is killed, and the younger one has ended. One wait passes the first and gets the second.
#[test]
fn a_wait_passes_old_news_and_gets_an_end() {
    alone("family::tests::a_wait_passes_old_news_and_gets_an_end", || {
        first_process_of_each(2, |what, at, first| {
            const NEWS: u64 = 2 | 8;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let [killed, ended] = [(); 2].map(|()| has_a_child(at, first));
            has_news_of(at, first, &killed, what == 1);
            is_killed(at, first, &killed);
            goes(&ended, &mut at.lend(), end_of(ended.pid));
            let got = asks(at, first, &wants(Whom::Everybody, NEWS));
            goes(&killed, &mut at.lend(), end_of(killed.pid));
            for one in [&killed, &ended] {
                first.forgets(at, one.pid)
            }
            assert_eq!(got, Some(gets(ended.pid)), "one wait, with old news of another child")
        })
    })
}
/// A thread sleeps in a wait for news as its process gets an orphan that has some, and that has been killed since. It's woken, looks, and sleeps on.
/// The end comes to it.
#[test]
fn a_sleeping_heir_hears_no_old_news() {
    alone("family::tests::a_sleeping_heir_hears_no_old_news", || {
        first_process_of_each(2, |what, at, first| {
            const NEWS: u64 = 2 | 8;
            first.signals.holds_back(at, Signal::SIGCHLD);
            // Its parent's end is no news for process 1.
            let between = has_a_child(at, first);
            let parent = has_a_child(at, &between);
            let orphan = has_a_child(at, &parent);
            has_news_of(at, &parent, &orphan, what == 1);
            is_killed(at, &parent, &orphan);
            let news = wants(Whom::Everybody, NEWS);
            let sleeper = falls_asleep(at, first, news);
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            own_errands(&mut at.lend());
            let woken = sleeper.was_woken();
            let looks = asks(at, first, &news);
            let sleeper = falls_asleep(at, first, news);
            goes(&orphan, &mut at.lend(), end_of(orphan.pid));
            own_errands(&mut at.lend());
            let heard = sleeper.heard();
            goes(&between, &mut at.lend(), end_of(between.pid));
            for one in [&between, &parent, &orphan] {
                first.forgets(at, one.pid)
            }
            assert_eq!(woken, Some(Handed::LooksItself), "an heir is woken by news");
            assert_eq!(looks, None, "old news of an orphan behind a kill");
            assert_eq!(heard, Some(gets(orphan.pid)), "what the heir hears in the end")
        })
    })
}
/// Two threads sleep, one in a wait for a stop or an end, and one for a stop alone. One child stops, and then another one ends before the first thread
/// has looked. That one gets the end, so the other one has to hear of the stop.
#[test]
fn everybody_looks_who_waits_for_a_stop() {
    alone("family::tests::everybody_looks_who_waits_for_a_stop", || {
        first_process(|at, first| {
            const STOPS: u64 = 2;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let [ends, stops] = [(); 2].map(|()| has_a_child(at, first));
            let any = wants(Whom::Everybody, STOPS);
            let only_stops = Wants {
                how: WaitidOptions::from_arg(STOPS).expect("a good flag").0,
                ..anybody()
            };
            let sleepers = [any, only_stops].map(|wants| falls_asleep(at, first, wants));
            has_a_process(at, &stops);
            stands_by(at, first, &stops, Signal::SIGSTOP);
            goes(&ends, &mut at.lend(), end_of(ends.pid));
            own_errands(&mut at.lend());
            let woken = sleepers.map(|one| {
                first.children.withdraw(at, &one.node);
                one.was_woken()
            });
            let got = asks(at, first, &any);
            let left = asks(at, first, &only_stops);
            goes(&stops, &mut at.lend(), end_of(stops.pid));
            for one in [&ends, &stops] {
                first.forgets(at, one.pid)
            }
            let looks = || Some(Handed::LooksItself);
            assert_eq!(woken, [looks(), looks()], "who looks as a child stops");
            assert_eq!(got, Some(gets(ends.pid)), "the first child in the row");
            let stopped = Got::Child(stops.pid, ChildDid::Stopped(Signal::SIGSTOP), Spent::NOTHING);
            assert_eq!(left, Some(stopped), "what is left for the other one")
        })
    })
}
/// Many threads sleep in waits for a stop, far more than one hold looks at. All of them are woken, and look for themselves.
#[test]
fn all_who_sleep_look_as_a_child_stops() {
    const MANY: usize = 200;
    alone("family::tests::all_who_sleep_look_as_a_child_stops", || {
        first_process(|at, first| {
            const STOPS: u64 = 2;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let child = has_a_child(at, first);
            has_a_process(at, &child);
            let wants = wants(Whom::Everybody, STOPS);
            let sleepers: Vec<_> = (0..MANY).map(|_| falls_asleep(at, first, wants)).collect();
            stands_by(at, first, &child, Signal::SIGSTOP);
            own_errands(&mut at.lend());
            let woken = sleepers.iter().map(|one| {
                first.children.withdraw(at, &one.node);
                one.was_woken()
            });
            let woken = woken.filter(|got| matches!(got, Some(Handed::LooksItself)));
            let woken = woken.count();
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            assert_eq!(woken, MANY, "who looks as a child stops")
        })
    })
}
/// Somebody looks for a sleeper and finds that a child has stopped. The sleeper's wait has just ended otherwise, so nobody takes that. The next wait
/// means another child, which has ended, and gets that one. `stops::a_wait_beside_one_that_lost_its_sleep` in the models has the whole way there.
#[test]
fn a_wait_gets_only_what_it_has_found() {
    alone("family::tests::a_wait_gets_only_what_it_has_found", || {
        first_process(|at, first| {
            let [ends, stops] = [(); 2].map(|()| has_a_child(at, first));
            goes(&ends, &mut at.lend(), end_of(ends.pid));
            let got = first.children.with(at, |all, _| {
                all.puts_life(stops.pid, Life::Stands(Signal::SIGSTOP));
                let sleeper = wants(Whom::One(stops.pid), 2);
                assert!(all.ready(&AlsoInRounds::default(), &sleeper), "the stop is there");
                let got = if let super::Answer::Says(Got::Child(who, did, _)) = all.answers(&just(ends.pid)) {
                    Some((who, did))
                } else {
                    None
                };
                all.puts_life(stops.pid, Life::Lives);
                got
            });
            assert_eq!(got, Some((ends.pid, end_of(ends.pid).into())), "whom a wait gets");
            first.forgets(at, ends.pid);
            goes(&stops, &mut at.lend(), end_of(stops.pid));
            gets_all(at, first, &[stops.pid])
        })
    })
}
/// The most that a sleeper can cost as a child stops, with all that a hold does for it: the look, and what it's told if that finds something. One
/// hold does this for [`A_PORTION`](InRounds::A_PORTION) of them. The test goes
/// through every place where a thread and the one child that it means can stand to each other, and every sort of wait. The other children have ended,
/// stand or have gone on, and are in a group that nobody waits for.
///
/// The dearest is a wait for another group, with every flag, by a young thread. An older one has left, and its children aren't sorted yet.
#[test]
fn a_portion_of_sleepers_is_asked_in_a_short_hold() {
    const CHILDREN: usize = if cfg!(miri) { 40 } else { 1_000 };
    /// So many steps a hold may take, and so many the gate itself needs for a place.
    const A_HOLD: u64 = 6_000;
    const ITS_PLACE: u64 = 6;
    alone("family::tests::a_portion_of_sleepers_is_asked_in_a_short_hold", || {
        first_process(|at, first| {
            let next = |nth: Nth| nth.after().expect("one more");
            let one = Nth::FIRST;
            let [two, three, four] = [next(one), next(next(one)), next(next(next(one)))];
            let strange = Group::made_by(Pid::FIRST.after().expect("a second"));
            let children: Vec<_> = (0..CHILDREN).map(|_| has_a_child(at, first)).collect();
            let meant = children[0].pid;
            let did = [Life::Stands(Signal::SIGSTOP), Life::WentOn];
            let mut most = (0, None);
            first.children.with(at, |all, _| {
                for (n, child) in children.iter().enumerate().skip(1) {
                    assert!(all.puts_life(child.pid, did[n % 2]).is_some())
                }
                let moves = |all: &mut Children<Fake>, group, of| {
                    let (place, child) = all.loses(meant).expect("it's here");
                    let (before, life) = ((child.group, child.of), did[0]);
                    all.puts(place, meant, Child { group, of, life, ..child });
                    before
                };
                // Something that has ended is what a wait looks for first.
                let over = Life::Over(over(children[1].pid));
                assert!(all.puts_life(children[1].pid, over).is_some());
                let rows = [one, two, three, four].map(Of::Thread);
                let left = [None, Some(one), Some(three), Some(four)];
                let flags = [0, 1 << 30, 1 << 31].into_iter();
                let flags = flags.flat_map(|sees| [sees, sees | 1 << 29]);
                let flags: Vec<_> = flags.flat_map(|how| [how, how | 2 | 8]).collect();
                for (row, left, by) in rows.into_iter().chain([Of::Oldest]).flat_map(|row| {
                    let both = left.into_iter().flat_map(|left| [two, three, four].map(|by| (left, by)));
                    both.map(move |(left, by)| (row, left, by))
                }) {
                    let (group, of) = moves(all, strange, row);
                    all.oldest = two;
                    let comes_to = all.next_turn();
                    all.left = left.map(|row| Left {
                        row: RowOf(row),
                        comes_to,
                        who: Goes::ItAlone,
                        had: None,
                        still_there: None,
                    });
                    let nobodys = Group::made_by(meant);
                    for whom in [Whom::Everybody, Whom::Group(strange), Whom::Group(nobodys), Whom::One(meant)] {
                        for &flags in &flags {
                            let wants = Wants { by, ..wants(whom, flags) };
                            let shared = AlsoInRounds::default();
                            let (_, steps) = Fake::steps_of(|| {
                                let is_ready = all.ready(&shared, &wants);
                                // It would have an end already, and not sleep.
                                let is_an_end = matches!(all.news.has_said.get(), Some(super::Hears::This(_)));
                                if is_ready && !is_an_end {
                                    _ = all.take(&shared, &wants)
                                }
                            });
                            if steps > most.0 {
                                most = (steps, Some(std::format!("{wants:?}, {row:?}, {:?} has left", left.map(|_| ()))))
                            }
                        }
                    }
                    (all.oldest, all.left) = (one, None);
                    _ = moves(all, group, of);
                }
                for child in &children {
                    all.puts_life(child.pid, Life::Lives);
                }
            });
            for child in &children {
                goes(child, &mut at.lend(), end_of(child.pid));
                drop(first.children.with(at, |all, _| all.loses(child.pid)));
                first.forgets(at, child.pid)
            }
            let hold = (most.0 + ITS_PLACE) * <Children<Fake> as InRounds>::A_PORTION as u64;
            assert!(hold <= A_HOLD, "steps in one hold: {hold}, and one look: {most:?}")
        })
    })
}
/// A child goes on, and nobody has asked for that. Then it runs another program, or its parent does. That is no end, so the parent still hears of it.
#[test]
fn another_program_keeps_the_news() {
    alone("family::tests::another_program_keeps_the_news", || {
        first_process_of_each(2, |what, at, first| {
            const HANG: u64 = 1;
            const CONTS: u64 = 8;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let child = has_a_child(at, first);
            has_news_of(at, first, &child, true);
            [&child, first][what].begins_again(at);
            let got = asks(at, first, &wants(Whom::Everybody, CONTS | HANG));
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid]);
            let goes_on = Got::Child(child.pid, ChildDid::WentOn, Spent::NOTHING);
            assert_eq!(got, Some(goes_on), "what is left unread behind an execve")
        })
    })
}
/// A child has ended, and only then somebody tells its parent that it stands, or goes on. Its entry has an end, and keeps it.
#[test]
fn late_news_changes_no_end() {
    alone("family::tests::late_news_changes_no_end", || {
        first_process_of_each(2, |what, at, first| {
            const NEWS: u64 = 2 | 8;
            let child = has_a_child(at, first);
            goes(&child, &mut at.lend(), end_of(child.pid));
            let late = [Life::Stands(Signal::SIGSTOP), Life::WentOn][what];
            first.children.pulse(at, |all| all.does(child.pid, late), Children::all_is_told);
            let life = first.children.with(at, |all, _| all.all.get(&child.pid).map(|one| one.life));
            assert!(matches!(life, Some(Life::Over(_))), "an end, and then late news: {life:?}");
            let got = asks(at, first, &wants(Whom::Everybody, NEWS));
            assert_eq!(got, Some(gets(child.pid)), "an end, and then late news");
            first.forgets(at, child.pid)
        })
    })
}

/// A child has stopped, or gone on, and nobody has asked for that yet. By now it has no process any more, and its parent hasn't got its end. So a wait has
/// nothing to say.
#[test]
fn a_child_without_a_process_has_no_news() {
    alone("family::tests::a_child_without_a_process_has_no_news", || {
        first_process_of_each(2, |what, at, first| {
            const HANG: u64 = 1;
            const NEWS: u64 = 2 | 8;
            let child = has_a_child(at, first);
            let news = [Life::Stands(Signal::SIGSTOP), Life::WentOn][what];
            first.children.pulse(at, |all| all.does(child.pid, news), Children::all_is_told);
            let got = asks(at, first, &wants(Whom::Everybody, NEWS | HANG));
            assert_eq!(got, Some(Got::NotYet), "news of a process that has gone");
            goes(&child, &mut at.lend(), end_of(child.pid));
            gets_all(at, first, &[child.pid])
        })
    })
}
/// Two threads sleep in waits for an end or a stop: one for all children, and one for the group of a child that ends. An orphan of another group comes with that
/// end, and has stopped. The first one is woken to look, and the second one gets the end.
#[test]
fn an_orphans_stop_concerns_its_group() {
    alone("family::tests::an_orphans_stop_concerns_its_group", || {
        first_process(|at, first| {
            const STOPS: u64 = 2;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let parent = has_a_child(at, first);
            let group = Group::made_by(parent.pid);
            (first.children).pulse(at, |all| all.moves(parent.pid, group), Children::all_is_told);
            let orphan = has_a_child(at, &parent);
            has_a_process(at, &orphan);
            stands_by(at, &parent, &orphan, Signal::SIGSTOP);
            let all = wants(Whom::Everybody, STOPS);
            let its_group = Wants { whom: Means::Group(group), ..wants(Whom::Everybody, STOPS) };
            let sleepers = [all, its_group].map(|wants| falls_asleep(at, first, wants));
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            own_errands(&mut at.lend());
            let got = sleepers.map(|one| {
                first.children.withdraw(at, &one.node);
                one.was_woken()
            });
            goes(&orphan, &mut at.lend(), end_of(orphan.pid));
            for one in [&parent, &orphan] {
                first.forgets(at, one.pid)
            }
            let end = Handed::Its(gets(parent.pid));
            assert_eq!(got, [Some(Handed::LooksItself), Some(end)], "what each of the two hears")
        })
    })
}
/// Threads of process 1 sleep in waits, and it gets an orphan that stands or has gone on. Nobody has asked for that yet. Whoever
/// waits for just this wakes and has it, as with an orphan that has ended, and a new wait has it once too. No SIGCHLD comes. On Linux those who
/// sleep already sleep on: `stop_heir`, docs/linux.md.
#[test]
fn an_heir_finds_that_an_orphan_has_stopped() {
    alone("family::tests::an_heir_finds_that_an_orphan_has_stopped", || {
        first_process_of_each(4, |what, at, first| {
            const HANG: u64 = 1;
            const EACH: [u64; 3] = [0, 2, 8];
            const WAITS: Option<Got> = Some(Got::NotYet);
            let stop = Signal::SIGSTOP;
            first.signals.holds_back(at, Signal::SIGCHLD);
            // Its parent's end is no news for process 1.
            let between = has_a_child(at, first);
            let parent = has_a_child(at, &between);
            let orphan = has_a_child(at, &parent);
            has_a_process(at, &orphan);
            stands_by(at, &parent, &orphan, stop);
            let (goes_on, sleeps) = (what % 2 == 1, what >= 2);
            if goes_on {
                let (whom, cont) = (Whom::One(orphan.pid), Some(Signal::SIGCONT));
                assert_eq!(parent.send_to(at, whom, cont, signal::To::Process), Ok(true))
            }
            let has = |did| Some(Got::Child(orphan.pid, did, Spent::NOTHING));
            let one_has_it = match goes_on {
                false => [WAITS, has(ChildDid::Stopped(stop)), WAITS],
                true => [WAITS, WAITS, has(ChildDid::WentOn)],
            };
            let leaves = |at: &mut At<'_, Top>| {
                goes(&parent, &mut at.lend(), end_of(parent.pid));
                assert!(!first.signals.has_come(at, Signal::SIGCHLD), "SIGCHLD with an orphan");
            };
            let looks = |at: &mut At<'_, Top>| {
                EACH.map(|flags| asks(at, first, &wants(Whom::Everybody, flags | HANG)))
            };
            if sleeps {
                let sleepers =
                    EACH.map(|flags| falls_asleep(at, first, wants(Whom::Everybody, flags)));
                leaves(at);
                own_errands(&mut at.lend());
                let slept = sleepers.map(|one| {
                    first.children.withdraw(at, &one.node);
                    one.was_woken()
                });
                let looks = || Some(Handed::LooksItself);
                let one_wakes = match goes_on {
                    false => [None, looks(), None],
                    true => [None, None, looks()],
                };
                assert_eq!(slept, one_wakes, "who wakes with an orphan that stands")
            } else {
                leaves(at)
            }
            assert_eq!(looks(at), one_has_it, "what a wait finds");
            assert_eq!(looks(at), [WAITS; 3], "a second wait for that");
            for one in [&between, &orphan] {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            for one in [&between, &parent, &orphan] {
                first.forgets(at, one.pid)
            }
        })
    })
}

/// A process leaves in several holds, and its child stops between two of them, each time behind another one. From the hold on in which it's
/// process 1's child, that one gets SIGCHLD, but sees it only once all orphans have come. Whoever sleeps there in a wait for a stop has it then.
#[test]
fn a_sleeping_heir_hears_of_a_stop_between_two_holds() {
    // More than one hold has time for.
    const SIBLINGS: usize = 40;
    static CHILD_CAME: AtomicU32 = AtomicU32::new(0);
    alone("family::tests::a_sleeping_heir_hears_of_a_stop_between_two_holds", || {
        first_process_of_each(2, |more, at, first| {
            const STOPS: u64 = 2;
            let before = 1 + more;
            first.signals.holds_back(at, Signal::SIGCHLD);
            let between = has_a_child(at, first);
            let parent = has_a_child(at, &between);
            let orphans = [(); SIBLINGS].map(|()| has_a_child(at, &parent));
            let sleeper = falls_asleep(at, first, wants(Whom::Everybody, STOPS));
            let end = end_of(parent.pid);
            for _ in 0..before {
                if parent.leaves(&mut at.lend(), end) {
                    panic!("its end takes too few holds for {before} before the stop")
                }
            }
            let stops = &orphans[0];
            has_a_process(at, stops);
            stands_by(at, first, stops, Signal::SIGSTOP);
            let is_told = first.signals.has_come(at, Signal::SIGCHLD);
            CHILD_CAME.fetch_add(is_told.into(), Ordering::Relaxed);
            goes(&parent, &mut at.lend(), end);
            own_errands(&mut at.lend());
            let slept = first.children.withdraw(at, &sleeper.node);
            assert_eq!(slept, None, "it has been told already");
            assert_eq!(sleeper.was_woken(), Some(Handed::LooksItself), "after {before} holds");
            let got = asks(at, first, &wants(Whom::Everybody, STOPS));
            let did = ChildDid::Stopped(Signal::SIGSTOP);
            let should = Some(Got::Child(stops.pid, did, Spent::NOTHING));
            assert_eq!(got, should, "what the heir hears, after {before} holds");
            for one in &orphans {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            goes(&between, &mut at.lend(), end_of(between.pid));
            for one in orphans.iter().chain([&between, &parent]) {
                first.forgets(at, one.pid)
            }
        });
        assert_ne!(CHILD_CAME.load(Ordering::Relaxed), 0, "SIGCHLD for the heir")
    })
}

/// A process with up to five threads, as the man pages and real Linux have it: each thread has a list of children, and whoever goes leaves
/// its list to the oldest one, behind that one's own.
struct PlainThreads(Vec<(Nth, Vec<OneOfAThread>)>);
#[derive(Clone, Copy)]
struct OneOfAThread {
    pid: Pid,
    group: Group,
    over: bool,
    ordinary: bool,
    /// Its parent has become another program since.
    is_older: bool,
}
impl PlainThreads {
    fn waits(&self, by: Nth, Wants { whom, how, .. }: &Wants<Means>) -> Option<Got> {
        let me = self.0.iter().position(|(nth, _)| *nth == by);
        let (older, rest) = self.0.split_at(me.expect("it's there"));
        // Itself, whoever came after it, and then from the oldest one on.
        let lists = rest.iter().chain(older);
        let lists = lists.take(if how.only_its_threads() { 1 } else { usize::MAX });
        let meant = |one: &&OneOfAThread| {
            let sees = match how.sees() {
                Sees::Ordinary => one.ordinary,
                Sees::Clones => !one.ordinary,
                Sees::All => true,
            };
            let OneOfAThread { pid, group, .. } = **one;
            sees && whom.has(pid, group, A_BIRTH)
        };
        let meant: Vec<_> = lists.flat_map(|(_, list)| list).filter(meant).collect();
        match meant.iter().find(|one| one.over) {
            Some(one) => Some(gets(one.pid)),
            None if meant.is_empty() => Some(Got::Nobody),
            None => how.at_once().then_some(Got::NotYet),
        }
    }
    fn has_ended_for(&self, wants: &Wants<Means>) -> bool {
        matches!(self.waits(wants.by, wants), Some(Got::Child(..)))
    }
    fn loses(&mut self, taken: Pid) {
        let lists = self.0.iter_mut();
        lists.for_each(|(_, list)| list.retain(|one| one.pid != taken))
    }
}
/// Whose child one is, in which order a wait finds the children of several threads, and what each of them sends when it ends. Any thread goes,
/// and so does whichever is the oldest then. Now and then the process becomes another program.
#[test]
fn each_thread_has_its_own_children() {
    const ROUNDS: usize = if cfg!(miri) { 3 } else { 400 };
    const NOTHREAD: u64 = 1 << 29;
    alone("family::tests::each_thread_has_its_own_children", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            let mut next = Nth::FIRST;
            let mut comes = || {
                let nth = next;
                next = nth.after().expect("few threads");
                (nth, Vec::new())
            };
            let mut plain = PlainThreads((0..3).map(|_| comes()).collect());
            let mut number = 1;
            let mut sleeps: Option<(Ref<Sleeper>, Wants<Means>)> = None;
            for _ in 0..40 {
                let which = mixed.below(plain.0.len() as u32) as usize;
                let by = plain.0[which].0;
                // What whoever sleeps hears of this, if it hears anything.
                let mut hears = None;
                match mixed.below(9) {
                    0 if plain.0.len() < 5 => plain.0.push(comes()),
                    1 if plain.0.len() > 1 => {
                        let (nth, list) = plain.0.remove(which);
                        if let Some((sleeper, _)) = sleeps.take_if(|(_, wants)| wants.by == nth) {
                            let got = first.children.withdraw(at, &sleeper.node);
                            assert!(got.is_none(), "who sleeps has something")
                        }
                        let (oldest, its) = &mut plain.0[0];
                        its.extend(list);
                        let goes = |all: &mut Children<Fake>| {
                            assert_eq!(all.thread_goes((nth, pid(50)), Some(*oldest), Goes::ItAlone), Ok(ItsPlace::Goes), "alone")
                        };
                        first.children.pulse(at, goes, Children::all_is_told);
                        while !first.sorts(&mut at.lend(), RowOf(nth)) {}
                        let its = sleeps.as_ref().map(|(_, wants)| *wants);
                        let its = its.filter(|its| its.how.only_its_threads());
                        let got = its.and_then(|its| plain.waits(its.by, &its));
                        hears = got.filter(|got| matches!(got, Got::Child(..)))
                    }
                    2..5 => {
                        number += 1;
                        let ordinary = mixed.below(3) > 0;
                        let group = Group::made_by(pid(1 + mixed.below(2)));
                        let place = super::Place::new(at).expect("memory");
                        let sends = CHLD.filter(|_| ordinary);
                        (first.children).with(at, |all, _| {
                            all.gets(place, (pid(number), A_BIRTH), sends, group, by)
                        });
                        plain.0[which].1.push(OneOfAThread {
                            pid: pid(number),
                            group,
                            over: false,
                            ordinary,
                            is_older: false,
                        })
                    }
                    // Other threads may be there. A real execve ends them first, but that's nothing to a child.
                    8 => {
                        (first.children).with(at, |all, _| all.their_parent_is_another());
                        let all = plain.0.iter_mut().flat_map(|(_, list)| list);
                        all.for_each(|one| one.is_older = true)
                    }
                    5 => {
                        let list = &mut plain.0[which].1;
                        if let Some(one) = list.iter_mut().find(|one| !one.over) {
                            one.over = true;
                            let one = *one;
                            let mut stays = false;
                            let ends = |all: &mut Children<Fake>| {
                                stays = all.ends(one.pid, &over(one.pid), Remains::Status)
                            };
                            first.children.pulse(at, ends, Children::all_is_told);
                            assert!(stays, "its status stays");
                            let its = sleeps.as_ref().map(|(_, wants)| *wants);
                            let its = its.filter(|its| {
                                its.whom.has(one.pid, one.group, A_BIRTH)
                                    && (its.by == by || !its.how.only_its_threads())
                            });
                            hears = its.and_then(|its| plain.waits(its.by, &its))
                        }
                    }
                    _ => {
                        let whom = match mixed.below(4) {
                            0 => Whom::One(pid(1 + mixed.below(number))),
                            1 => Whom::Group(Group::made_by(pid(1 + mixed.below(2)))),
                            _ => Whom::Everybody,
                        };
                        let kinds = [0, 1 << 30, 1 << 31][mixed.below(3) as usize];
                        let own = u64::from(mixed.below(2)) * NOTHREAD;
                        let at_once = u64::from(sleeps.is_some() || mixed.below(2) > 0);
                        let wants = Wants {
                            by,
                            ..wants(whom, at_once | kinds | own)
                        };
                        let got = asks(at, first, &wants);
                        assert_eq!(
                            got,
                            plain.waits(by, &wants),
                            "whom {by:?} gets with {wants:?} in round {round}"
                        );
                        if let Some(Got::Child(taken, ..)) = got {
                            plain.0.iter_mut().for_each(|(_, list)| {
                                list.retain(|one| one.pid != taken)
                            })
                        }
                        if got.is_none() {
                            sleeps = Some((falls_asleep(at, first, wants), wants))
                        }
                    }
                }
                if let Some((sleeper, wants)) = sleeps.take() {
                    own_errands(&mut at.lend());
                    let got = sleeper.heard();
                    assert_eq!(got, hears, "a sleeper hears: {wants:?} in round {round}");
                    match got {
                        None => sleeps = Some((sleeper, wants)),
                        Some(Got::Child(taken, ..)) => {
                            let lists = plain.0.iter_mut();
                            lists.for_each(|(_, list)| list.retain(|one| one.pid != taken))
                        }
                        Some(_) => {}
                    }
                }
                for one in plain.0.iter().flat_map(|(_, list)| list) {
                    let sends = CHLD.filter(|_| one.ordinary || one.is_older);
                    let its = |all: &mut Children<Fake>, _: &mut At<'_, _>| all.at_its_end(one.pid);
                    let now = first.children.with(at, its);
                    assert_eq!(now, sends, "what {:?} sends in round {round}", one.pid)
                }
            }
            if let Some((sleeper, _)) = sleeps {
                first.children.withdraw(at, &sleeper.node);
            }
            // Its family knows nothing of these children, so they go before it looks.
            let all = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
                [Half::Over, Half::Living].iter().find_map(|half| all.loses_first(*half))
            };
            while first.children.with(at, all).is_some() {}
        })
    })
}
fn falls_asleep(at: &mut At<'_, Top>, who: &Member<Fake>, wants: Wants<Means>) -> Ref<Sleeper> {
    static ALL: LazyLock<Pool<Sleeper>> = LazyLock::new(Pool::new::<Fake>);
    let sleeper = Sleeper {
        node: Node::new(),
        got: Mutex::new(None),
    };
    let sleeper = Ref::new(at, &ALL, sleeper).expect("memory");
    (who.children).enrol(at, &sleeper, |sleeper: &Sleeper| &sleeper.node, wants);
    sleeper
}
/// Many threads sleep in waits of each sort, and their process has many children. One of these ends, and all who sleep are asked in one hold.
/// None of them looks through the children for that: so together they take fewer steps than there are sleepers. First somebody gets the child.
/// Then nothing is left of one, because SIGCHLD is ignored. At last that is the last child of all, and everybody hears that nobody is left.
///
/// No mistake: `strangers_hear_in_a_short_hold` notices if a sleeper looks at all. This one has living children, and says that they cost nothing.
#[test]
fn many_sleepers_hear_in_a_short_hold() {
    const MANY: usize = if cfg!(miri) { 60 } else { 600 };
    const CHILDREN: u32 = if cfg!(miri) { 40 } else { 1_000 };
    alone("family::tests::many_sleepers_hear_in_a_short_hold", || {
        first_process(|at, first| {
            let group = Group::made_by(Pid::FIRST);
            let strange = Nth::FIRST.after().expect("a second");
            for which in 0..CHILDREN {
                let place = super::Place::new(at).expect("memory");
                let sends = CHLD.filter(|_| which % 2 > 0);
                (first.children).with(at, |all, _| {
                    all.gets(place, (pid(2 + which), A_BIRTH), sends, group, Nth::FIRST)
                })
            }
            let mut each = Vec::new();
            for sees in [0, 1 << 30, 1 << 31] {
                for whom in [Means::All, Means::Group(group)] {
                    // With `__WNOTHREAD`, by a thread that has no child here.
                    for (own, by) in [(0, Nth::FIRST), (1 << 29, strange)] {
                        let Wants { how, .. } = wants(Whom::Everybody, sees | own);
                        each.push(Wants { whom, how, by })
                    }
                }
            }
            let sleepers: Vec<_> = (0..MANY)
                .map(|which| falls_asleep(at, first, each[which % each.len()]))
                .collect();
            let ends = |at: &mut At<'_, Top>, what: &str, number, remains| {
                let one = pid(number);
                // Only while they are asked. At the end of a hold a build with debug assertions asks each of them everything.
                let mut before = 0;
                let ends = |all: &mut Children<Fake>| {
                    let _ = all.ends(one, &over(one), remains);
                    before = Fake::steps()
                };
                let asked = |all: &mut Children<Fake>| {
                    all.all_is_told();
                    Fake::steps()
                };
                let steps = first.children.pulse(at, ends, asked) - before;
                assert!(
                    steps < MANY as u64,
                    "steps in one hold: {steps}, {what}, with {MANY} sleepers"
                );
                own_errands(&mut at.lend());
                let got = sleepers.iter().filter_map(|one| one.heard());
                let (nobody, gets): (Vec<_>, Vec<_>) = got.partition(|got| *got == Got::Nobody);
                (nobody.len(), gets)
            };
            let gets = |number| Vec::from([gets(pid(number))]);
            let got = ends(at, "a \"clone\" child ends", 2, Remains::Status);
            assert_eq!(got, (0, gets(2)), "who hears of a \"clone\" child");
            let got = ends(at, "an ordinary one ends", 3, Remains::Status);
            assert_eq!(got, (0, gets(3)), "who hears of an ordinary one");
            let got = ends(at, "one is ignored", 5, Remains::Nothing);
            assert_eq!(got, (0, Vec::new()), "who hears of one that is ignored");
            // All but one go, and nobody hears of that: it isn't their end.
            for number in (4..2 + CHILDREN).filter(|number| ![5, 7].contains(number)) {
                drop((first.children).with(at, |all, _| all.loses(pid(number))))
            }
            let (nobody, gets) = ends(at, "the last one is ignored", 7, Remains::Nothing);
            // Two have heard already, and half of all wait only for their thread's own.
            assert_eq!((nobody, gets), (MANY / 2 - 2, Vec::new()), "who hears of the last one");
            for sleeper in &sleepers {
                first.children.withdraw(at, &sleeper.node);
            }
        })
    })
}
/// Many threads sleep, and each means only children of its own, of which it has none. One child has ended already, and nobody asks for it. Then
/// another one ends. None of the sleepers looks through all that have ended to hear that it means nothing to them.
#[test]
fn strangers_hear_in_a_short_hold() {
    const MANY: usize = if cfg!(miri) { 60 } else { 600 };
    alone("family::tests::strangers_hear_in_a_short_hold", || {
        first_process(|at, first| {
            let group = Group::made_by(Pid::FIRST);
            for number in [2, 3] {
                let place = super::Place::new(at).expect("memory");
                (first.children).with(at, |all, _| {
                    all.gets(place, (pid(number), A_BIRTH), CHLD, group, Nth::FIRST)
                })
            }
            // `__WNOTHREAD`.
            let Wants { how, .. } = wants(Whom::Everybody, 1 << 29);
            let (whom, by) = (Means::All, Nth::FIRST.after().expect("a second"));
            let sleepers: Vec<_> = (0..MANY)
                .map(|_| falls_asleep(at, first, Wants { whom, how, by }))
                .collect();
            for number in [2, 3] {
                let one = pid(number);
                let mut before = 0;
                let ends = |all: &mut Children<Fake>| {
                    let _ = all.ends(one, &over(one), Remains::Status);
                    before = Fake::steps()
                };
                let asked = |all: &mut Children<Fake>| {
                    all.all_is_told();
                    Fake::steps()
                };
                let steps = first.children.pulse(at, ends, asked) - before;
                assert!(
                    steps < MANY as u64,
                    "steps in one hold: {steps}, child {number} ends, with {MANY} sleepers"
                );
            }
            own_errands(&mut at.lend());
            for sleeper in &sleepers {
                let got = sleeper.heard();
                assert_eq!(got, None, "it hears of a child that isn't its own");
                first.children.withdraw(at, &sleeper.node);
            }
        })
    })
}
/// A thread with many children leaves, and nobody sleeps. That takes as few steps as if it had one. They are the oldest one's at once, and no
/// hold in which they are sorted is long.
#[test]
fn a_threads_end_is_short() {
    alone("family::tests::a_threads_end_is_short", || {
        first_process(|at, first| {
            const MANY: u32 = if cfg!(miri) { 40 } else { 3_000 };
            let goes = first.signals.adds_an_entry(at, SignalSet::EMPTY);
            for number in 100..100 + MANY {
                has_one(at, first, number, goes)
            }
            let its = Called::new(pid(50), goes);
            first.takes_no_more(&mut at.lend(), goes);
            let (goes, steps) = Fake::longest_hold(|| first.thread_goes(&mut at.lend(), &its, Goes::ItAlone));
            assert_eq!(goes, Ok(()));
            assert!(steps <= 100, "steps in the hold in which it leaves: {steps}, with {MANY} children");
            let own = wants(Whom::Everybody, 1 | 1 << 29);
            assert_eq!(asks(at, first, &own), Some(Got::NotYet), "whose they are then");
            let mut holds = 1;
            let (_, steps) = Fake::longest_hold(|| {
                while !first.sorts(&mut at.lend(), its.row()) {
                    holds += 1
                }
            });
            assert!(
                steps <= STEPS_IN_ONE_HOLD.into(),
                "steps in one hold: {steps}, with {MANY} children"
            );
            assert_eq!(holds, MANY as usize / AT_ONCE + 1, "holds");
            // The oldest one has them, and in the same order.
            for number in 100..100 + MANY {
                let gone = (first.children).with(at, |all, _| all.loses_first(Half::Living));
                let (its, _, child) = gone.expect("one more");
                assert_eq!((its, child.of), (pid(number), Of::Oldest))
            }
        })
    })
}
/// This thread has made a child with this number, which sends SIGCHLD. The family knows nothing of it.
fn has_one(at: &mut At<'_, Top>, who: &Member<Fake>, number: u32, by: Nth) {
    let place = super::Place::new(at).expect("memory");
    let group = Group::made_by(Pid::FIRST);
    (who.children).with(at, |all, _| all.gets(place, (pid(number), A_BIRTH), CHLD, group, by))
}
fn one_ends(at: &mut At<'_, Top>, who: &Member<Fake>, number: u32) {
    let ends = |all: &mut Children<Fake>| {
        let stays = all.ends(pid(number), &over(pid(number)), Remains::Status);
        assert!(stays, "its status stays")
    };
    who.children.pulse(at, ends, Children::all_is_told)
}
/// The family knows nothing of these children, so they go before it looks.
fn all_go(at: &mut At<'_, Top>, who: &Member<Fake>) {
    let one = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
        [Half::Over, Half::Living].iter().find_map(|half| all.loses_first(*half))
    };
    while who.children.with(at, one).is_some() {}
}
/// Two children end, one after the other, and a wait asks for just one of them. If it sleeps already, it hears only of the one that has
/// just ended, so it can't get the wrong one. If it begins once both have ended, it could.
#[test]
fn a_wait_for_one_of_two_that_have_ended() {
    alone("family::tests::a_wait_for_one_of_two_that_have_ended", || {
        first_process(|at, first| {
            for which in 0..2 {
                for begins_first in [true, false] {
                    let two = [(); 2].map(|()| has_a_child(at, first));
                    let [asked, other] = [two[which].pid, two[1 - which].pid];
                    let sleeper = begins_first.then(|| falls_asleep(at, first, just(asked)));
                    for one in &two {
                        goes(one, &mut at.lend(), end_of(one.pid));
                        own_errands(&mut at.lend())
                    }
                    let got = match &sleeper {
                        Some(sleeper) => sleeper.heard(),
                        None => asks(at, first, &just(asked)),
                    };
                    let rest = asks(at, first, &anybody());
                    for one in &two {
                        first.forgets(at, one.pid)
                    }
                    let what = ["a new wait", "a sleeper"][usize::from(begins_first)];
                    let its = |one| Some(Got::Child(one, end_of(one).into(), used_by(one)));
                    assert_eq!(got, its(asked), "{what} gets the one that it asks for");
                    assert_eq!(rest, its(other), "and the other one stays")
                }
            }
        })
    })
}
/// Two threads sleep in a wait for anybody. The only child ends, and leaves an orphan that has ended before. Both get one, and only then is
/// nobody left. A third sleeper hears that.
#[test]
fn each_sleeper_gets_one_of_those_that_come_together() {
    alone("family::tests::each_sleeper_gets_one_of_those_that_come_together", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let orphan = has_a_child(at, &parent);
            goes(&orphan, &mut at.lend(), end_of(orphan.pid));
            let sleepers = [(); 3].map(|()| falls_asleep(at, first, anybody()));
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            own_errands(&mut at.lend());
            let got = sleepers.each_ref().map(|one| one.heard());
            // Whoever still sleeps has to go first, or the test would end with that and not with what is wrong.
            for one in &sleepers {
                first.children.withdraw(at, &one.node);
            }
            let left = asks(at, first, &wants(Whom::Everybody, 1));
            for one in [&parent, &orphan] {
                first.forgets(at, one.pid)
            }
            let ended = [&parent, &orphan].map(|one| Some(gets(one.pid)));
            let [one, other] = ended;
            assert_eq!(got, [one, other, Some(Got::Nobody)], "what three sleepers hear");
            assert_eq!(left, Some(Got::Nobody), "what is left")
        })
    })
}
/// The second thread has left, and its child isn't sorted yet when the first one leaves too, with a row of its own or without. The third one
/// always finds the child, whether that lives or has ended.
#[test]
fn a_look_beside_two_threads_that_leave() {
    alone("family::tests::a_look_beside_two_threads_that_leave", || {
        first_process(|at, first| {
            let [second, third] =
                [(); 2].map(|()| first.signals.adds_an_entry(at, SignalSet::EMPTY));
            let (child, number) = (pid(100), 100);
            has_one(at, first, number, second);
            let its = Called::new(pid(50), second);
            let the_first = Called::as_the_first(first.pid);
            let looks = |at: &mut At<'_, Top>, how| {
                let wants = Wants {
                    by: third,
                    ..wants(Whom::Everybody, how)
                };
                asks(at, first, &wants)
            };
            let mut heard = Vec::from([looks(at, 1)]);
            assert_eq!(first.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            heard.push(looks(at, 1));
            // It has no row of its own, so it needn't wait for the other one's.
            assert_eq!(first.takes_no_more_and_goes(&mut at.lend(), &the_first, Goes::ItAlone), Ok(()));
            heard.extend([looks(at, 1), looks(at, 1 | 1 << 29)]);
            one_ends(at, first, number);
            let sees = |at: &mut At<'_, Top>| {
                let sees = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
                    let own = Wants {
                        by: third,
                        ..wants(Whom::Everybody, 1 | 1 << 29)
                    };
                    all.found(&own)
                };
                first.children.with(at, sees)
            };
            let before = sees(at);
            while !first.sorts(&mut at.lend(), its.row()) {}
            let after = sees(at);
            all_go(at, first);
            let not_yet = [(); 4].map(|()| Some(Got::NotYet));
            assert_eq!(heard, not_yet, "it lives, and two threads leave");
            assert_eq!([before, after], [Some(child); 2], "it has ended, and is the third one's")
        })
    })
}
/// The first thread wants to leave and has a row. Twice somebody else is faster, and it finishes that one's row first. Each stops when the row is
/// done that it began with, although the next one's is there already.
#[test]
fn whoever_leaves_finishes_the_row_before() {
    alone("family::tests::whoever_leaves_finishes_the_row_before", || {
        first_process(|at, first| {
            let others = [(); 4].map(|()| first.signals.adds_an_entry(at, SignalSet::EMPTY));
            let its = others.map(|nth| Called::<Fake>::new(pid(50), nth));
            const EACH: u32 = AT_ONCE as u32 + 4;
            for (which, nth) in others.into_iter().enumerate().skip(1) {
                for one in 0..EACH {
                    has_one(at, first, 100 * (1 + which as u32) + one, nth)
                }
            }
            let [_, one, other, overtaken] = &its;
            let top = at;
            let at = &mut top.lend();
            assert_eq!(first.takes_no_more_and_goes(at, one, Goes::ItAlone), Ok(()));
            assert_eq!(first.takes_no_more_and_goes(at, overtaken, Goes::ItAlone), Err(one.row()), "another row is there");
            assert_eq!(first.takes_no_more_and_goes(at, other, Goes::ItAlone), Err(one.row()), "for this one too");
            assert!(!first.sorts(at, one.row()), "that was one portion of two");
            assert!(first.sorts(at, one.row()), "and this the other one");
            assert_eq!(first.takes_no_more_and_goes(at, other, Goes::ItAlone), Ok(()), "it's faster");
            assert!(first.sorts(at, one.row()), "whoever sorts the first row stops here");
            assert_eq!(first.takes_no_more_and_goes(at, overtaken, Goes::ItAlone), Err(other.row()), "the second time");
            assert!(!first.sorts(at, other.row()), "nobody has sorted any of these before");
            assert!(first.sorts(at, other.row()), "the second row is done");
            assert_eq!(first.takes_no_more_and_goes(at, overtaken, Goes::ItAlone), Ok(()), "nobody else is before it");
            // One that has made none never has to finish anybody's.
            assert_eq!(first.takes_no_more_and_goes(at, &its[0], Goes::ItAlone), Ok(()), "it has no children");
            while !first.sorts(at, overtaken.row()) {}
            all_go(top, first)
        })
    })
}
/// The last thread leaves while another one's row is still being sorted. Then the process ends, and its heir gets all of them, first the last
/// thread's own.
#[test]
fn the_last_thread_leaves_beside_a_row() {
    alone("family::tests::the_last_thread_leaves_beside_a_row", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let other = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let its = Called::new(pid(50), other);
            let children = [(); 2].map(|()| has_a_child_of(at, &parent, other));
            let own = has_a_child_of(at, &parent, Nth::FIRST);
            let the_first = Called::as_the_first(parent.pid);
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &the_first, Goes::ItAlone), Ok(()));
            assert!(parent.sorts(&mut at.lend(), its.row()), "two are one portion");
            for one in [&own, &children[0], &children[1]] {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            gets_all(at, first, &[parent.pid, own.pid, children[0].pid, children[1].pid]);
        })
    })
}
/// Two threads sleep in waits for two groups. An orphan of one of these has ended and comes in. Only who waits for its group hears of it, and a
/// second one that waits for that group hears that nobody is left, because its last child has gone to another group.
#[test]
fn an_orphan_concerns_its_group() {
    alone("family::tests::an_orphan_concerns_its_group", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let [leads, other] = [(); 2].map(|()| has_a_child(at, first));
            let groups = [&leads, &other].map(|one| Group::made_by(one.pid));
            let orphan = has_a_child(at, &parent);
            for (one, group) in [(&leads, groups[0]), (&other, groups[1]), (&orphan, groups[0])] {
                let of = if one.pid == orphan.pid { &parent } else { first };
                of.children.with(at, |all, _| all.moves(one.pid, group));
                (of.children).with(at, |all, _| all.all_is_told())
            }
            let asks_for = [groups[0], groups[0], groups[1]];
            let sleepers = asks_for
                .map(|group| falls_asleep(at, first, Wants { whom: Means::Group(group), ..anybody() }));
            // The last one of this group goes, and that wakes nobody.
            (first.children).pulse(at, |all| all.moves(leads.pid, groups[1]), Children::all_is_told);
            goes(&orphan, &mut at.lend(), end_of(orphan.pid));
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            own_errands(&mut at.lend());
            let got = sleepers.each_ref().map(|one| one.heard());
            for one in &sleepers {
                first.children.withdraw(at, &one.node);
            }
            first.forgets(at, orphan.pid);
            for one in [&leads, &other] {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            gets_all(at, first, &[parent.pid, leads.pid, other.pid]);
            let its = gets(orphan.pid);
            assert_eq!(got, [Some(its), Some(Got::Nobody), None], "what each of the three hears")
        })
    })
}
/// The longest look that a new wait can have: every row is there, and in each only the last one asked for has something.
#[test]
fn a_new_wait_looks_at_a_few_rows() {
    alone("family::tests::a_new_wait_looks_at_a_few_rows", || {
        first_process(|at, first| {
            const MANY: u32 = if cfg!(miri) { 20 } else { 400 };
            let all: Vec<_> =
                (0..MANY).map(|_| first.signals.adds_an_entry(at, SignalSet::EMPTY)).collect();
            for (which, nth) in all.iter().enumerate() {
                for one in 0..3 {
                    has_one(at, first, 100 + 3 * which as u32 + one, *nth)
                }
            }
            // The one that has left stands just before the one that asks, and later just behind it.
            for left in [MANY / 2, MANY / 2 + 2] {
                let its = Called::new(pid(50), all[left as usize]);
                assert_eq!(first.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
                let by = all[MANY as usize / 2 + 1];
                for own in [0, 1 << 29] {
                    for whom in [Whom::Everybody, Whom::Group(Group::made_by(pid(77)))] {
                        let wants = Wants { by, ..wants(whom, 1 | 1 << 30 | own) };
                        let before = Fake::steps();
                        let _ = asks(at, first, &wants);
                        let steps = Fake::steps() - before;
                        assert!(steps <= 350, "steps of a new wait: {steps}, with {MANY} threads")
                    }
                }
                while !first.sorts(&mut at.lend(), its.row()) {}
            }
            // All of them leave, and each hold is as short as any.
            let (_, steps) = Fake::longest_hold(|| {
                for nth in &all {
                    first.thread_goes_alone(&mut at.lend(), &Called::new(pid(50), *nth))
                }
            });
            assert!(steps <= STEPS_IN_ONE_HOLD.into(), "steps in one hold: {steps}");
            all_go(at, first)
        })
    })
}
/// What those hear who sleep, one after the other, when something has happened. Whoever gets a child takes it from the next.
fn sleepers_hear(
    plain: &mut PlainThreads,
    sleeps: &[(Ref<Sleeper>, Wants<Means>)],
    is_meant: impl Fn(&Wants<Means>, Nth) -> bool,
) -> Vec<Option<Got>> {
    let each = sleeps.iter().map(|(_, wants)| {
        let oldest = plain.0[0].0;
        let got = is_meant(wants, oldest).then(|| plain.waits(wants.by, wants)).flatten();
        if let Some(Got::Child(taken, ..)) = got {
            plain.loses(taken)
        }
        got
    });
    each.collect()
}
/// Threads leave side by side, one hold at a time. Between these holds others fork and wait, children end, and another parent leaves them its
/// own, one after the other. From the hold on in which a thread leaves, its children are the oldest one's, for everybody who looks and for
/// everybody who sleeps.
#[test]
fn threads_leave_side_by_side() {
    const ROUNDS: usize = if cfg!(miri) { 3 } else { 600 };
    // How often each of these has happened. The rounds are the same each time, so that is no luck: a thread helps another one, the oldest one
    // leaves beside a row, a thread leaves while orphans are on their way, orphans set out beside a row, and a child of such a row ends while
    // the oldest thread sleeps with `__WNOTHREAD`.
    static MET: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
    let meets = |which: usize| {
        MET[which].fetch_add(1, Ordering::Relaxed);
    };
    alone("family::tests::threads_leave_side_by_side", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            // Somebody else's children come from there. It is no child here until the end.
            let other = has_a_child(at, first);
            let its_place = (first.children).with(at, |all, _| all.loses(other.pid));
            let (its_place, its_child) = its_place.expect("it's there");
            let mut plain = PlainThreads(Vec::from([(Nth::FIRST, Vec::new())]));
            for _ in 0..3 {
                let nth = first.signals.adds_an_entry(at, SignalSet::EMPTY);
                plain.0.push((nth, Vec::new()))
            }
            let mut rows: Vec<RowOf> = Vec::new();
            let mut coming: Option<Vec<OneOfAThread>> = None;
            let mut sleeps: Vec<(Ref<Sleeper>, Wants<Means>)> = Vec::new();
            let mut number = 100;
            for _ in 0..120 {
                let which = mixed.below(plain.0.len() as u32) as usize;
                let by = plain.0[which].0;
                let one_more = |mixed: &mut Mixed, number: &mut u32| {
                    *number += 1;
                    OneOfAThread {
                        pid: pid(*number),
                        group: Group::made_by(pid(1 + mixed.below(2))),
                        over: false,
                        ordinary: mixed.below(3) > 0,
                        is_older: false,
                    }
                };
                let gets = |at: &mut At<'_, Top>, who: &Member<Fake>, one: OneOfAThread, by| {
                    let place = super::Place::new(at).expect("memory");
                    let sends = CHLD.filter(|_| one.ordinary);
                    (who.children).with(at, |all, _| all.gets(place, (one.pid, A_BIRTH), sends, one.group, by))
                };
                let mut hears: Vec<_> = sleeps.iter().map(|_| None).collect();
                match mixed.below(14) {
                    0 if plain.0.len() < 5 => {
                        let nth = first.signals.adds_an_entry(at, SignalSet::EMPTY);
                        plain.0.push((nth, Vec::new()))
                    }
                    1 | 2 if plain.0.len() > 1 => {
                        for (sleeper, _) in sleeps.extract_if(.., |(_, wants)| wants.by == by) {
                            let got = first.children.withdraw(at, &sleeper.node);
                            assert!(got.is_none(), "who sleeps has something")
                        }
                        let its = Called::new(pid(50), by);
                        let beside = (first.children).with(at, |all, _| all.left.is_some());
                        if let Err(row) = first.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone) {
                            assert!(beside && row != its.row(), "whom it has to help");
                            // It comes back for the rest, or somebody else does it.
                            let _ = first.sorts(&mut at.lend(), row);
                            meets(0);
                            continue;
                        }
                        if beside && which == 0 {
 meets(1)
}
                        if coming.is_some() {
 meets(2)
}
                        rows.push(its.row());
                        let (_, list) = plain.0.remove(which);
                        plain.0[0].1.extend(list);
                        // Only the one that has got them now, and only if it wants its own, hasn't seen them before.
                        let gets = |wants: &Wants<Means>, oldest| {
                            wants.by == oldest
                                && wants.how.only_its_threads()
                                && plain.has_ended_for(wants)
                        };
                        let meant: Vec<_> =
                            sleeps.iter().map(|(_, wants)| gets(wants, plain.0[0].0)).collect();
                        let mut meant = meant.into_iter();
                        let is_meant = std::cell::RefCell::new(&mut meant);
                        hears = sleepers_hear(&mut plain, &sleeps, |_, _| {
                            is_meant.borrow_mut().next().expect("as many")
                        })
                    }
                    // Whoever's row that is, and whoever does it.
                    3..=5 if !rows.is_empty() => {
                        let which = mixed.below(rows.len() as u32) as usize;
                        if first.sorts(&mut at.lend(), rows[which]) {
                            rows.remove(which);
                        }
                    }
                    6..8 => {
                        // Enough of them that no thread leaves in one hold.
                        for _ in 0..mixed.below(40) {
                            let one = one_more(&mut mixed, &mut number);
                            gets(at, first, one, by);
                            plain.0[which].1.push(one)
                        }
                    }
                    8 => match &coming {
                        None => {
                            let beside = (first.children).with(at, |all, _| all.left.is_some());
                            if beside {
 meets(3)
}
                            let mut orphans = Vec::new();
                            for _ in 0..1 + mixed.below(3) {
                                let mut one = one_more(&mut mixed, &mut number);
                                gets(at, &other, one, Nth::FIRST);
                                one.over = mixed.below(2) > 0;
                                if one.over {
                                    let ends = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
                                        all.ends(one.pid, &over(one.pid), Remains::Status)
                                    };
                                    assert!(other.children.with(at, ends), "its status stays");
                                    (other.children).with(at, |all, _| all.all_is_told())
                                }
                                one.ordinary = true;
                                orphans.push(one)
                            }
                            coming = Some(orphans)
                        }
                        Some(_) => {
                            let one = (other.children).with(at, |all, _| {
                                let one = [Half::Living, Half::Over]
                                    .iter()
                                    .find_map(|half| all.loses_first(*half));
                                one.map(|one| (one, all.next.batch))
                            });
                            if let Some(((one, place, child), last)) = one {
                                let from = (other.pid, last);
                                (first.children)
                                    .with(at, |all, _| all.gets_an_orphan(place, one, child, from))
                            }
                        }
                    },
                    9..11 => {
                        // A child ends. If all orphans are there by now, they come in the same hold.
                        let is_over = (other.children).with(at, |all, _| all.is_empty());
                        let orphans = coming.take_if(|_| is_over).unwrap_or_default();
                        // Any of them, so that the oldest one's also come from rows that are being sorted.
                        let skip = mixed.below(30) as usize;
                        let mut one = plain.0[which].1.iter_mut().filter(|one| !one.over);
                        let one = one.nth(skip).map(|one| {
                            one.over = true;
                            *one
                        });
                        let oldest = plain.0[0].0;
                        let sleeps_for_its_own = sleeps
                            .iter()
                            .any(|(_, wants)| wants.by == oldest && wants.how.only_its_threads());
                        let ends = |all: &mut Children<Fake>| {
                            let child = one.and_then(|one| all.all.get(&one.pid));
                            let stands = child.map(|child| child.of);
                            let is_left = |left: Left| stands == Some(Of::Thread(left.row.0));
                            if sleeps_for_its_own && all.left.is_some_and(is_left) {
                                meets(4)
                            }
                            if !orphans.is_empty() {
                                all.orphans_are_here()
                            }
                            if let Some(one) = one {
                                let stays = all.ends(one.pid, &over(one.pid), Remains::Status);
                                assert!(stays, "its status stays")
                            }
                        };
                        first.children.pulse(at, ends, Children::all_is_told);
                        plain.0[0].1.extend(&orphans);
                        let is_meant = |wants: &Wants<Means>, oldest| {
                            let is_its = |owner| wants.by == owner || !wants.how.only_its_threads();
                            let has = |one: &OneOfAThread| wants.whom.has(one.pid, one.group, A_BIRTH);
                            one.is_some_and(|one| has(&one) && is_its(by))
                                || is_its(oldest) && orphans.iter().any(|one| one.over && has(one))
                        };
                        hears = sleepers_hear(&mut plain, &sleeps, is_meant)
                    }
                    _ => {
                        let whom = match mixed.below(4) {
                            0 => Whom::One(pid(100 + mixed.below(number - 99))),
                            1 => Whom::Group(Group::made_by(pid(1 + mixed.below(2)))),
                            _ => Whom::Everybody,
                        };
                        let kinds = [0, 1 << 30, 1 << 31][mixed.below(3) as usize];
                        let own = u64::from(mixed.below(2)) << 29;
                        let sleeps_already = sleeps.iter().any(|(_, wants)| wants.by == by);
                        let at_once = u64::from(sleeps_already || mixed.below(3) == 0);
                        let wants = Wants {
                            by,
                            ..wants(whom, at_once | kinds | own)
                        };
                        let got = asks(at, first, &wants);
                        let right = plain.waits(by, &wants);
                        assert_eq!(got, right, "whom {by:?} gets with {wants:?} in round {round}");
                        match got {
                            Some(Got::Child(taken, ..)) => plain.loses(taken),
                            Some(_) => {}
                            None => {
                                sleeps.push((falls_asleep(at, first, wants), wants));
                                hears.push(None)
                            }
                        }
                    }
                }
                own_errands(&mut at.lend());
                let mut hears = hears.into_iter();
                sleeps.retain(|(sleeper, wants)| {
                    let got = sleeper.heard();
                    let right = hears.next().unwrap_or(None);
                    assert_eq!(got, right, "a sleeper hears: {wants:?} in round {round}");
                    got.is_none()
                })
            }
            for (sleeper, _) in sleeps {
                first.children.withdraw(at, &sleeper.node);
            }
            for row in rows {
                while !first.sorts(&mut at.lend(), row) {}
            }
            for who in [first, &other] {
                all_go(at, who)
            }
            (first.children).with(at, |all, _| {
                all.orphans_are_here();
                all.all_is_told();
                all.puts(its_place, other.pid, its_child)
            });
            goes(&other, &mut at.lend(), end_of(other.pid));
            (first.children).with(at, |all, _| drop(all.loses(other.pid)));
            first.forgets(at, other.pid)
        });
        if !cfg!(miri) {
            let met = MET.each_ref().map(|met| met.load(Ordering::Relaxed));
            assert!(met.iter().all(|&met| met > 9), "what has met: {met:?}")
        }
    })
}
/// Another parent leaves its orphans, and many sleep in waits of each sort. All of them are asked in one hold, and most get nothing. The orphans
/// have ended, or they stand and the waits ask for that too, or some have gone on. None of that may take longer than their ends alone.
#[test]
fn many_sleepers_hear_of_orphans_in_a_short_hold() {
    const MANY: usize = if cfg!(miri) { 60 } else { 600 };
    const ORPHANS: usize = 20;
    alone("family::tests::many_sleepers_hear_of_orphans_in_a_short_hold", || {
        first_process_of_each(3, |what, at, first| {
            const EACH: [Half; 3] = Half::OF_THOSE_WHO_DID;
            // What this orphan has done, and what the waits ask for.
            let did = |n: usize| [Half::Over, Half::Stands, EACH[n % 3]][what];
            let asks_for = [0, 2, 2 | 8][what];
            let strange = Nth::FIRST.after().expect("a second");
            let stays = has_a_child(at, first);
            let parent = has_a_child(at, first);
            let orphans: Vec<_> = (0..ORPHANS).map(|_| has_a_child(at, &parent)).collect();
            for (n, one) in orphans.iter().enumerate() {
                if did(n) == Half::Over {
                    goes(one, &mut at.lend(), end_of(one.pid));
                    continue;
                }
                stands_by(at, &parent, one, Signal::SIGSTOP);
                if did(n) == Half::WentOn {
                    let (whom, cont) = (Whom::One(one.pid), Some(Signal::SIGCONT));
                    assert_eq!(parent.send_to(at, whom, cont, signal::To::Process), Ok(true))
                }
            }
            let sleepers: Vec<_> = (0..MANY)
                .map(|n| {
                    let sees = [0, 1 << 30, 1 << 31][n % 3];
                    let whom = [Whom::Everybody, Whom::OwnGroup][n / 3 % 2];
                    // With `__WNOTHREAD`, by a thread that has no child here.
                    let (own, by) = [(0, Nth::FIRST), (1 << 29, strange)][n / 6 % 2];
                    let wants = Wants {
                        by,
                        ..wants(whom, sees | own | asks_for)
                    };
                    falls_asleep(at, first, wants)
                })
                .collect();
            // What the holds of an end do before the last one, so that only the asking is counted.
            loop {
                let next = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
                    let next = EACH.iter().find_map(|half| all.loses_first(*half));
                    next.map(|one| (one, all.next.batch))
                };
                let Some(((one, place, child), last)) = parent.children.with(at, next) else {
                    break;
                };
                let from = (parent.pid, last);
                (first.children).with(at, |all, _| all.gets_an_orphan(place, one, child, from))
            }
            let mut before = 0;
            let set = |all: &mut Children<Fake>| {
                all.orphans_are_here();
                assert!(all.ends(parent.pid, &over(parent.pid), Remains::Status));
                before = Fake::steps()
            };
            let asked = |all: &mut Children<Fake>| {
                let steps = Fake::steps();
                all.all_is_told();
                steps
            };
            let steps = first.children.pulse(at, set, asked) - before;
            own_errands(&mut at.lend());
            let hear: Vec<_> = sleepers.iter().filter_map(|one| one.was_woken()).collect();
            let look = hear.iter().filter(|got| **got == Handed::LooksItself).count();
            // Others hear that nobody is left whom they mean.
            let ends = |got: &&_| matches!(got, Handed::Its(Got::Child(..)));
            let gets = hear.iter().filter(ends).count();
            for one in &sleepers {
                first.children.withdraw(at, &one.node);
            }
            let known = &first.family.known;
            for (n, one) in orphans.iter().enumerate() {
                if did(n) != Half::Over {
                    // Its family still knows it as the other parent's, so it ends there.
                    let back = (first.children).with(at, |all, _| all.loses(one.pid));
                    let (place, child) = back.expect("it lives, so it's still here");
                    (parent.children).with(at, |all, _| all.puts(place, one.pid, child));
                    goes(one, &mut at.lend(), end_of(one.pid));
                    drop((parent.children).with(at, |all, _| all.loses(one.pid)))
                }
            }
            for one in orphans.iter().chain([&parent]) {
                drop((first.children).with(at, |all, _| all.loses(one.pid)));
                drop(known.with(at, |known, at| known.forgets(at, one.pid)))
            }
            goes(&stays, &mut at.lend(), end_of(stays.pid));
            (first.children).with(at, |all, _| drop(all.loses(stays.pid)));
            first.forgets(at, stays.pid);
            // A child that has ended goes to one sleeper. If one has stopped or goes on, all look who wait for that: a third of them sees only
            // "clone" children, and half of all only their thread's own.
            let each = [(ORPHANS + 1, 0), (0, MANY / 3), (0, MANY / 3)][what];
            assert_eq!((gets, look), each, "who gets one, and who looks");
            // Whoever only looks later looks at nothing in this hold, however many they are. Those that get one find it once,
            // and it goes: about 80 steps for each, and 104 if somebody looks twice.
            let most = 92 * gets.max(1);
            assert!(
                steps <= most as u64,
                "steps in one hold: {steps}, with {MANY} sleepers and {ORPHANS} orphans of sort {what}"
            )
        })
    })
}
/// Each child wants this at its parent's end, and holds it back. So one that has come waits until [`who_has_heard`] takes it.
const AT_THE_END: AtItsParentsEnd = AtItsParentsEnd(Some(Signal::SIGUSR1));
/// A child of this thread's, which wants that.
fn has_one_that_wants(
    at: &mut At<'_, Top>,
    parent: &Member<Fake>,
    by: Nth,
    at_its_end: Option<Signal>,
) -> Ref<Member<Fake>> {
    let child = has_a_child_with(at, parent, by, at_its_end);
    child.signals.holds_back(at, Signal::SIGUSR1);
    child.hears_of_its_parent(at, Nth::FIRST, AT_THE_END);
    child
}
/// Which of these have heard of an end since the last time.
fn who_has_heard<'a>(
    at: &mut At<'_, Top>,
    all: impl IntoIterator<Item = &'a Ref<Member<Fake>>>,
) -> Vec<bool> {
    let has = |one: &Ref<Member<Fake>>| one.signals.has_come(at, Signal::SIGUSR1);
    all.into_iter().map(has).collect()
}
/// It leaves, and nobody else does meanwhile.
fn leaves_alone(at: &mut At<'_, Top>, of: &Member<Fake>, its: &Called<Fake>) {
    assert_eq!(of.takes_no_more_and_goes(&mut at.lend(), its, Goes::ItAlone), Ok(()));
    while !of.sorts(&mut at.lend(), its.row()) {}
}
/// Three threads have two children each, and leave one after the other. Those hear of it that the thread has by then: its own, and if it's the
/// oldest one, all that others have left it. That is what `parent_leaves` shows of real Linux. If the last one goes, the process does, and
/// they hear of that.
#[test]
fn whoever_leaves_tells_the_children_that_it_has() {
    alone("family::tests::whoever_leaves_tells_the_children_that_it_has", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let [second, third] =
                [(); 2].map(|()| parent.signals.adds_an_entry(at, SignalSet::EMPTY));
            let by = [Nth::FIRST, second, third, Nth::FIRST, second, third];
            let children = by.map(|by| has_one_that_wants(at, &parent, by, CHLD));
            let whose = |these: [bool; 3]| [these, these].concat();
            leaves_alone(at, &parent, &Called::new(pid(50), second));
            let heard = who_has_heard(at, &children);
            assert_eq!(heard, whose([false, true, false]), "the second thread leaves");
            leaves_alone(at, &parent, &Called::as_the_first(parent.pid));
            let heard = who_has_heard(at, &children);
            assert_eq!(heard, whose([true, true, false]), "the oldest one leaves");
            leaves_alone(at, &parent, &Called::new(pid(51), third));
            let heard = who_has_heard(at, &children);
            assert_eq!(heard, whose([false; 3]), "the last one leaves, and the process hasn't yet");
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            let heard = who_has_heard(at, &children);
            assert_eq!(heard, whose([true; 3]), "the process leaves");
            for one in &children {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            first.children.with(at, |all, _| assert_eq!(all.may_want, 6, "who may want a signal"));
            let [one, two, three, four, five, six] = children.each_ref().map(|one| one.pid);
            // First what the last thread has made, then what the one before it had made, and last what the second one had.
            gets_all(at, first, &[parent.pid, three, six, one, four, two, five]);
            first.children.with(at, |all, _| assert_eq!(all.may_want, 0, "and who does afterwards"));
        })
    })
}
/// The oldest thread leaves, and has more children from another one than one hold goes through. Between two holds one of those that haven't
/// heard of it yet calls execve, one ends, and the next oldest thread makes a new one, which asks for a signal too. All that live and were
/// there before hear of it, and the new one doesn't.
///
/// They send no SIGCHLD when they end. The one that calls execve does from then on, so it stands among other children.
#[test]
fn a_child_changes_while_its_parents_thread_leaves() {
    alone("family::tests::a_child_changes_while_its_parents_thread_leaves", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let next = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let other = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let has = |at: &mut At<'_, Top>, sends| has_one_that_wants(at, &parent, other, sends);
            // First one that sends SIGCHLD, and behind it those that don't.
            let ordinary = has(at, CHLD);
            let clones = [(); 2 * AT_ONCE].map(|()| has(at, None));
            leaves_alone(at, &parent, &Called::new(pid(50), other));
            let all = || iter::once(&ordinary).chain(&clones);
            who_has_heard(at, all());
            let its = Called::as_the_first(parent.pid);
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            assert!(!parent.sorts(&mut at.lend(), its.row()), "one hold isn't enough");
            let heard = who_has_heard(at, all());
            let so_many = heard.iter().filter(|heard| **heard).count();
            assert_eq!(so_many, AT_ONCE, "how many the first hold tells: {heard:?}");
            assert!(!heard[AT_ONCE] && !heard[AT_ONCE + 1], "in their order: {heard:?}");
            let [execs, ends] = [&clones[AT_ONCE], &clones[AT_ONCE + 1]];
            (parent.children).with(at, |all, _| all.is_another(execs.pid));
            goes(ends, &mut at.lend(), end_of(ends.pid));
            let new = has_one_that_wants(at, &parent, next, None);
            while !parent.sorts(&mut at.lend(), its.row()) {}
            let heard = who_has_heard(at, all());
            for (n, (one, heard)) in all().zip(heard).enumerate() {
                let should = n >= AT_ONCE && one.pid != ends.pid;
                assert_eq!(heard, should, "whether number {n} hears of it after that")
            }
            assert_eq!(who_has_heard(at, [&new]), [false], "one that came later has another parent");
            for one in all().chain([&new]).filter(|one| one.pid != ends.pid) {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            first.children.with(at, |all, _| while all.loses_first(Half::Over).is_some() {});
            for one in all().chain([&new, &parent]) {
                first.family.known.with(at, |known, at| drop(known.forgets(at, one.pid)))
            }
        })
    })
}
/// The second thread leaves with more children than one hold sorts, and then the oldest one, before the rest of them are done. It finishes that
/// row first, and tells them of the second one's end. Then it tells them again, of its own.
#[test]
fn whoever_finishes_a_row_tells_its_children() {
    alone("family::tests::whoever_finishes_a_row_tells_its_children", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let [second, _] = [(); 2].map(|()| parent.signals.adds_an_entry(at, SignalSet::EMPTY));
            let children =
                [(); AT_ONCE + 4].map(|()| has_one_that_wants(at, &parent, second, CHLD));
            let [its, oldest] = [Called::new(pid(50), second), Called::as_the_first(parent.pid)];
            let leaves = |at: &mut At<'_, Top>, who: &Called<Fake>| {
                parent.takes_no_more_and_goes(&mut at.lend(), who, Goes::ItAlone)
            };
            let sorts = |at: &mut At<'_, Top>, row| parent.sorts(&mut at.lend(), row);
            assert_eq!(leaves(at, &its), Ok(()));
            assert!(!sorts(at, its.row()), "that was one portion of two");
            // It has made none itself, and has to tell those of the other one all the same.
            assert_eq!(leaves(at, &oldest), Err(its.row()), "a row is there");
            assert!(sorts(at, its.row()), "and this the other one");
            assert_eq!(who_has_heard(at, &children), [true; AT_ONCE + 4], "the second one's end");
            assert_eq!(leaves(at, &oldest), Ok(()));
            while !sorts(at, oldest.row()) {}
            assert_eq!(who_has_heard(at, &children), [true; AT_ONCE + 4], "the oldest one's end");
            for one in &children {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// The process ends, and its threads leave one after the other. No child hears of any of them, and no hold is spent on it. Each hears once,
/// when the process leaves its family.
#[test]
fn an_ending_process_tells_its_children_once() {
    alone("family::tests::an_ending_process_tells_its_children_once", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let last = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let other = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let children = [(); 2 * AT_ONCE].map(|()| has_one_that_wants(at, &parent, other, CHLD));
            leaves_alone(at, &parent, &Called::new(pid(50), other));
            who_has_heard(at, &children);
            for its in [Called::as_the_first(parent.pid), Called::new(pid(51), last)] {
                assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItsProcess), Ok(()));
                assert!(parent.sorts(&mut at.lend(), its.row()), "it has nothing to do");
                let heard = who_has_heard(at, &children);
                assert_eq!(heard, [false; 2 * AT_ONCE], "a thread leaves as its process ends")
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            assert_eq!(who_has_heard(at, &children), [true; 2 * AT_ONCE], "the process's own end");
            for one in &children {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// The oldest thread leaves, and has many children from others. None of them has ever asked for a signal, so nobody goes through them.
#[test]
fn nobody_looks_for_children_that_want_nothing() {
    alone("family::tests::nobody_looks_for_children_that_want_nothing", || {
        first_process(|at, first| {
            let [other, _] = [(); 2].map(|()| first.signals.adds_an_entry(at, SignalSet::EMPTY));
            for number in 100..100 + 3 * AT_ONCE as u32 {
                has_one(at, first, number, other)
            }
            leaves_alone(at, first, &Called::new(pid(50), other));
            let its = Called::as_the_first(first.pid);
            assert_eq!(first.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            assert!(first.sorts(&mut at.lend(), its.row()), "it looks through children for nothing");
            all_go(at, first)
        })
    })
}
/// Several threads of a child have asked for a signal each, and one of these has left since. A thread of its parent's leaves. As many children as
/// one hold takes hear of that, and none of the holds is long. Each gets what its threads want that are there, also if there are more of them
/// than one hold asks.
#[test]
fn each_thread_of_a_child_may_ask_for_a_signal() {
    alone("family::tests::each_thread_of_a_child_may_ask_for_a_signal", || {
        const THREADS: [u32; 4] = [0, 8, 60, 130];
        first_process_of_each(THREADS.len(), |round, at, first| {
            let threads = THREADS[round];
            let parent = has_a_child(at, first);
            let other = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let want = [Signal::SIGUSR1, Signal::SIGCONT, Signal::SIGUSR2];
            let all = want.into_iter().fold(SignalSet::EMPTY, |all, one| all.with(one.into()));
            let gone = Signal::SIGTERM;
            let children = [(); AT_ONCE].map(|()| {
                let child = has_a_child_of(at, &parent, other);
                child.signals.holds_back_only(at, Nth::FIRST, all.with(gone.into()));
                let enters = |signal: Option<Signal>, at: &mut At<'_, Top>| {
                    let nth = child.signals.adds_an_entry(at, all.with(gone.into()));
                    if signal.is_some() {
                        child.hears_of_its_parent(at, nth, AtItsParentsEnd(signal))
                    }
                    nth
                };
                let left = enters(Some(gone), at);
                enters(Some(want[1]), at);
                for _ in 0..threads {
                    enters(None, at);
                }
                enters(Some(want[2]), at);
                child.hears_of_its_parent(at, Nth::FIRST, AtItsParentsEnd(Some(want[0])));
                child.signals.thread_goes_alone(&mut at.lend(), left, Numbered::ByItself);
                child
            });
            let its = Called::new(pid(50), other);
            let (_, steps) = Fake::longest_hold(|| leaves_alone(at, &parent, &its));
            for child in &children {
                let waits = child.signals.waiting(at, Nth::FIRST);
                assert_eq!(waits, all, "what a child gets with {threads} threads more")
            }
            assert!(
                steps <= STEPS_IN_ONE_HOLD.into(),
                "steps in one hold: {steps}, with {threads} threads more in each child"
            );
            for one in children.iter().chain([&parent]) {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// A thread leaves, and then the oldest one, before anybody has sorted a single child of the first. By then they are the oldest one's, so they hear
/// of both ends. For that the oldest one does the other row first.
#[test]
fn an_unsorted_row_hears_of_the_next_end_too() {
    alone("family::tests::an_unsorted_row_hears_of_the_next_end_too", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let [second, _] = [(); 2].map(|()| parent.signals.adds_an_entry(at, SignalSet::EMPTY));
            let children = [(); 3].map(|()| has_one_that_wants(at, &parent, second, CHLD));
            let its = Called::new(pid(50), second);
            let oldest = Called::as_the_first(parent.pid);
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            let mut ends = 0;
            while let Err(row) = parent.takes_no_more_and_goes(&mut at.lend(), &oldest, Goes::ItAlone) {
                while !parent.sorts(&mut at.lend(), row) {}
                ends += usize::from(who_has_heard(at, &children) == [true; 3])
            }
            while !parent.sorts(&mut at.lend(), its.row()) {}
            while !parent.sorts(&mut at.lend(), oldest.row()) {}
            ends += usize::from(who_has_heard(at, &children) == [true; 3]);
            for one in children.iter().chain([&parent]) {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all);
            assert_eq!(ends, 2, "of how many ends they have all heard")
        })
    })
}
/// The same when only one of the parent's threads leaves. Each child has just as many threads as one hold can ask and tell for a single one.
#[test]
fn a_threads_end_is_told_in_short_holds() {
    alone("family::tests::a_threads_end_is_told_in_short_holds", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let other = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let children = [(); 2 * AT_ONCE].map(|()| has_a_child_of(at, &parent, other));
            for child in &children {
                let wants = AtItsParentsEnd(Some(Signal::SIGCONT));
                child.hears_of_its_parent(at, Nth::FIRST, wants);
                has_threads(at, child, 19, Signal::SIGCONT.into())
            }
            let its = Called::new(pid(50), other);
            let (_, steps) = Fake::longest_hold(|| leaves_alone(at, &parent, &its));
            assert!(
                steps <= ONE_BUDGET,
                "steps in one hold: {steps}, as a thread leaves"
            );
            for child in &children {
                let waits = child.signals.waiting(at, Nth::FIRST);
                assert_eq!(waits, Signal::SIGCONT.into(), "what waits for a child")
            }
            for one in children.iter().chain([&parent]) {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = iter::once(&parent).chain(&children).map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}

/// A thread with 40 children can't leave while another one's are still sorted. Then its number stays too. Once it may, its number goes at the same
/// moment, before any of its children is sorted, and not a step too many is taken in that hold. The first thread leaves the process its number.
#[test]
fn a_thread_takes_its_number_along() {
    const MOST: u64 = 6000;
    alone("family::tests::a_thread_takes_its_number_along", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let mut others = [(); 2].map(|()| {
                let tid = has_a_thread(at, &parent);
                let nth = parent.find(at, tid).expect("it's there").nth.expect("its process lives");
                parent.signals.enters(at, nth, SignalSet::EMPTY, None);
                (tid, Called::new(pid(tid.get()), nth))
            });
            for number in 100..140 {
                for (more, (_, its)) in (0..).zip(&others) {
                    has_one(at, &parent, number + 100 * more, its.nth())
                }
            }
            let both = |at: &mut At<'_, Top>, tid| parent.finds_it_both_ways(at, tid);
            let [(one, its), (other, others_own)] = &mut others;
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), its, Goes::ItAlone), Ok(()));
            assert_eq!(both(at, *one), [false; 2], "its children aren't sorted yet, and it has gone");
            let not_yet = parent.takes_no_more_and_goes(&mut at.lend(), others_own, Goes::ItAlone);
            assert_eq!(not_yet, Err(its.row()), "another row is there");
            assert_eq!(both(at, *other), [true; 2], "it hasn't left, and has its number");
            while !parent.sorts(&mut at.lend(), its.row()) {}
            let (left, steps) =
                Fake::longest_hold(|| parent.takes_no_more_and_goes(&mut at.lend(), others_own, Goes::ItAlone));
            assert_eq!(left, Ok(()));
            assert!(steps <= MOST, "{steps} steps in one hold");
            assert_eq!(both(at, *other), [false; 2], "it has gone too");
            while !parent.sorts(&mut at.lend(), others_own.row()) {}
            let its_first = Called::new(parent.pid, Nth::FIRST);
            let left = parent.takes_no_more_and_goes(&mut at.lend(), &its_first, Goes::ItsProcess);
            assert_eq!(left, Ok(()));
            let own = parent.find(at, Tid::first_of(parent.pid));
            assert!(own.is_some(), "the process keeps its number");
            for number in (100..140).chain(200..240) {
                drop((parent.children).with(at, |all, _| all.loses(pid(number))))
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            gets_all(at, first, &[parent.pid])
        })
    })
}

/// The first thread leaves, and has 40 children that want a signal then. It can be found, by its number and among the threads, until the last of them
/// has it. Then both go in one hold, also if another thread is the one that finishes this. Meanwhile it's nobody's heir.
#[test]
fn a_thread_goes_after_its_childrens_signals() {
    const MANY: usize = 40;
    const MOST: u64 = 6000;
    alone("family::tests::a_thread_goes_after_its_childrens_signals", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let heir = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let another = parent.signals.adds_an_entry(at, SignalSet::EMPTY);
            let tid = has_a_thread(at, &parent);
            let nth = parent.find(at, tid).expect("it's there").nth.expect("its process lives");
            parent.signals.enters(at, nth, SignalSet::EMPTY, None);
            let its = Called::new(pid(tid.get()), nth);
            let children = [(); MANY].map(|()| has_one_that_wants(at, &parent, nth, CHLD));
            let mut have_heard = [false; MANY];
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &its, Goes::ItAlone), Ok(()));
            let mut holds = 0;
            loop {
                for (has, now) in have_heard.iter_mut().zip(who_has_heard(at, &children)) {
                    *has |= now
                }
                let [number, thread] = parent.finds_it_both_ways(at, tid);
                assert_eq!(number, thread, "there is a number, and nobody has it");
                if !number {
                    break;
                }
                let (_, steps) =
                    Fake::longest_hold(|| parent.sorts(&mut at.lend(), its.row()));
                assert!(steps <= MOST, "{steps} steps in one hold");
                holds += 1;
                assert!(holds <= MANY, "it never goes")
            }
            assert_eq!(have_heard, [true; MANY], "the number has gone, and a child has no signal yet");
            assert!(parent.sorts(&mut at.lend(), its.row()), "nothing is left of it");
            // The same with the oldest one, whose number stays with the process.
            let the_first = Called::as_the_first(parent.pid);
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &the_first, Goes::ItAlone), Ok(()));
            let is_there = |at: &mut At<'_, Top>| {
                (parent.family.known).with(at, |_, at| parent.signals.has_an_entry(at, Nth::FIRST))
            };
            assert!(is_there(at), "its children haven't heard of it");
            let other = Called::new(pid(50), another);
            assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &other, Goes::ItAlone), Ok(()));
            let oldest = (parent.children).with(at, |all, _| all.oldest);
            assert_eq!(oldest, heir, "whose they are now");
            let last = Called::new(pid(51), heir);
            let not_yet = parent.takes_no_more_and_goes(&mut at.lend(), &last, Goes::ItsProcess);
            assert_eq!(not_yet, Ok(()), "the process ends, and they hear of that later");
            while !parent.sorts(&mut at.lend(), the_first.row()) {}
            assert!(!is_there(at), "another thread can finish this too");
            assert_eq!(who_has_heard(at, &children), [true; MANY], "each hears of the oldest one");
            let own = parent.find(at, Tid::first_of(parent.pid));
            assert!(own.is_some(), "the process keeps its number");
            for one in &children {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            first.children.with(at, |all, _| while all.loses_first(Half::Over).is_some() {});
            for one in children.iter().chain([&parent]) {
                first.family.known.with(at, |known, at| drop(known.forgets(at, one.pid)))
            }
        })
    })
}

/// `/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat` report `T` per thread only once that
/// thread has counted itself in the halt, never while merely alerted, and clear `T` on `SIGCONT`.
#[test]
fn proc_stat_shows_stopped_only_after_thread_stands() {
    alone(
        "family::tests::proc_stat_shows_stopped_only_after_thread_stands",
        || {
            first_process(|at, first| {
                let child = has_a_child(at, first);
                let sib_tid = has_a_thread(at, &child);
                let sib_nth = child
                    .find(at, sib_tid)
                    .expect("sibling exists")
                    .nth
                    .expect("sibling living");
                child.signals.enters(at, sib_nth, SignalSet::EMPTY, None);
                let leader_nth = Nth::FIRST;

                let proc_target = first
                    .family
                    .proc_find_root(&mut at.lend(), child.pid)
                    .expect("process target");
                let leader_target = first
                    .family
                    .proc_find_task(&mut at.lend(), proc_target, Some(child.pid))
                    .expect("leader lookup")
                    .expect("leader task target");
                let sib_target = first
                    .family
                    .proc_find_task(&mut at.lend(), proc_target, Some(pid(sib_tid.get())))
                    .expect("sibling lookup")
                    .expect("sibling task target");

                let state = |at: &mut At<'_, Top>, target| {
                    let stat_state = first
                        .family
                        .proc_stat(&mut at.lend(), target)
                        .expect("stat snapshot")
                        .state;
                    let status_state = first
                        .family
                        .proc_status(&mut at.lend(), target)
                        .expect("status snapshot")
                        .state;
                    assert_eq!(stat_state, status_state, "stat and status state agree");
                    stat_state
                };

                assert_eq!(state(at, proc_target), ThreadState::Running);
                assert_eq!(state(at, leader_target), ThreadState::Running);
                assert_eq!(state(at, sib_target), ThreadState::Running);

                // Begin a job-control stop: halt is on, both threads alerted, neither stood yet.
                let whom = Whom::One(child.pid);
                assert_eq!(
                    first.send_to(at, whom, Some(Signal::SIGSTOP), signal::To::Process),
                    Ok(true)
                );
                child.begins_to_stop(at, leader_nth);
                assert_eq!(
                    state(at, proc_target),
                    ThreadState::Running,
                    "alerted thread not yet stopped (process stat)"
                );
                assert_eq!(
                    state(at, leader_target),
                    ThreadState::Running,
                    "alerted thread not yet stopped (leader task stat)"
                );
                assert_eq!(
                    state(at, sib_target),
                    ThreadState::Running,
                    "alerted thread not yet stopped (sibling task stat)"
                );

                // Only the leader stands: process stat and leader task stat show T; sibling still R.
                one_stands(at, &child, leader_nth);
                assert_eq!(
                    state(at, proc_target),
                    ThreadState::Stopped,
                    "stopped thread shows T (process stat)"
                );
                assert_eq!(
                    state(at, leader_target),
                    ThreadState::Stopped,
                    "stopped thread shows T (leader task stat)"
                );
                assert_eq!(state(at, leader_target).letter(), b'T');
                assert_eq!(
                    state(at, sib_target),
                    ThreadState::Running,
                    "alerted thread not yet stopped (sibling still running)"
                );

                // Sibling stands too: now both show T.
                one_stands(at, &child, sib_nth);
                assert_eq!(
                    state(at, sib_target),
                    ThreadState::Stopped,
                    "stopped thread shows T (sibling task stat)"
                );

                // SIGCONT ends the halt: T clears immediately for all.
                assert_eq!(
                    first.send_to(at, whom, Some(Signal::SIGCONT), signal::To::Process),
                    Ok(true)
                );
                assert_eq!(state(at, proc_target), ThreadState::Running);
                assert_eq!(state(at, leader_target), ThreadState::Running);
                assert_eq!(state(at, sib_target), ThreadState::Running);

                // Clean up.
                a_thread_goes(at, &child, sib_tid);
                goes(&child, &mut at.lend(), end_of(child.pid));
                gets_all(at, first, &[child.pid]);
            })
        },
    )
}

/// Step budget (<= 6,000) for zombie `ppid` lookup beside 1,000 living processes.
#[test]
fn proc_stat_zombie_ppid_is_bounded() {
    const MOST: u64 = 6000;
    const MANY: usize = 1000;
    alone("family::tests::proc_stat_zombie_ppid_is_bounded", || {
        first_process(|at, first| {
            let mut living = Vec::with_capacity(MANY);
            for _ in 0..MANY {
                living.push(has_a_child(at, first));
            }
            let parent = living.last().expect("parent");
            let zombie = has_a_child(at, parent);
            let target = first
                .family
                .proc_find_root(&mut at.lend(), zombie.pid)
                .expect("target");
            goes(&zombie, &mut at.lend(), end_of(zombie.pid));

            let (snap, steps) =
                Fake::longest_hold(|| first.family.proc_stat(&mut at.lend(), target));
            let snap = snap.expect("zombie stat");
            assert_eq!(snap.state, ThreadState::Zombie);
            assert_eq!(snap.ppid, Some(parent.pid));
            assert!(
                steps <= MOST,
                "zombie proc_stat took {steps} steps (limit {MOST})"
            );

            // Also check reparented zombie: when `parent` exits, `zombie`'s ppid becomes `first`.
            goes(parent, &mut at.lend(), end_of(parent.pid));
            let (reparented, reparent_steps) =
                Fake::longest_hold(|| first.family.proc_stat(&mut at.lend(), target));
            let reparented = reparented.expect("reparented zombie stat");
            assert_eq!(reparented.state, ThreadState::Zombie);
            assert_eq!(reparented.ppid, Some(first.pid));
            assert!(
                reparent_steps <= MOST,
                "reparented zombie proc_stat took {reparent_steps} steps (limit {MOST})"
            );

            // Clean up.
            let _ = first
                .children
                .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(zombie.pid)));
            first.forgets(at, zombie.pid);
            let _ = first
                .children
                .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(parent.pid)));
            first.forgets(at, parent.pid);
            for child in &living[..MANY - 1] {
                goes(child, &mut at.lend(), end_of(child.pid));
            }
            let pids: Vec<_> = living[..MANY - 1].iter().map(|c| c.pid).collect();
            gets_all(at, first, &pids);
        })
    })
}

/// `/proc/.../stat` reads `FamilyL` and `SignalsL` in one hold, so an unreaped child that exits
/// concurrently is never seen as gone (either still running or already a zombie).
#[test]
fn proc_stat_never_sees_unreaped_child_as_gone() {
    alone("family::tests::proc_stat_never_sees_unreaped_child_as_gone", || {
        static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        let first_slot: Mutex<Option<Ref<Member<Fake>>>> = Mutex::new(None);
        let child_slot: Mutex<Option<Ref<Member<Fake>>>> = Mutex::new(None);
        let meeting = Barrier::new();
        Fake::run(setup, |cpu, at, _| {
            if cpu.0 == 0 {
                let first = ALL.first(at).expect("memory");
                Member::begins(&first, at);
                let child = has_a_child(at, &first);
                let target = first
                    .family
                    .proc_find_root(&mut at.lend(), child.pid)
                    .expect("target");
                *first_slot.lock().unwrap() = Some(first.clone());
                *child_slot.lock().unwrap() = Some(child.clone());
                come(&meeting);
                let family_ptr = &*first.family as *const Family<Fake>;
                let meet = || {
                    if Fake::holds_one_in(family_ptr) {
                        return false;
                    }
                    come(&meeting);
                    come(&meeting);
                    true
                };
                let snap = Fake::during_if(Place::Opens, meet, || {
                    first.family.proc_stat(&mut at.lend(), target)
                });
                come(&meeting);
                assert!(
                    snap.is_some(),
                    "unreaped child must never vanish from proc_stat"
                );
                let zombie = first
                    .family
                    .proc_stat(&mut at.lend(), target)
                    .expect("zombie stat must remain visible");
                assert_eq!(zombie.state, ThreadState::Zombie);
                let _ = first
                    .children
                    .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(child.pid)));
                first.forgets(at, child.pid);
                *first_slot.lock().unwrap() = None;
                *child_slot.lock().unwrap() = None;
                Member::never_ran(&first, &mut at.lend());
                drop(child);
                drop(first);
                own_errands(&mut at.lend());
            } else {
                come(&meeting);
                let child = child_slot.lock().unwrap().clone().unwrap();
                come(&meeting);
                let main = Called::new(child.pid, Nth::FIRST);
                assert_eq!(
                    child.takes_no_more_and_goes(&mut at.lend(), &main, Goes::ItAlone),
                    Ok(())
                );
                while !child.sorts(&mut at.lend(), main.row()) {}
                goes(&child, &mut at.lend(), end_of(child.pid));
                come(&meeting);
                drop(child);
                come(&meeting);
            }
        });
    })
}

/// Listing `/proc/<pid>/task` across multiple portions emits every thread without skipping.
#[test]
fn proc_task_list_portions() {
    const EXTRA: usize = 20;
    alone("family::tests::proc_task_list_portions", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let target = first
                .family
                .proc_find_root(&mut at.lend(), parent.pid)
                .expect("target");
            let mut expected = Vec::with_capacity(EXTRA + 1);
            expected.push(parent.pid.get());
            let mut threads = Vec::with_capacity(EXTRA);
            for _ in 0..EXTRA {
                let tid = has_a_thread(at, &parent);
                let nth = parent
                    .find(at, tid)
                    .expect("thread exists")
                    .nth
                    .expect("living");
                parent.signals.enters(at, nth, SignalSet::EMPTY, None);
                expected.push(tid.get());
                threads.push(Called::new(pid(tid.get()), nth));
            }
            expected.sort_unstable();

            let mut listed = Vec::new();
            let mut after = 0u64;
            loop {
                let batch = first
                    .family
                    .proc_list_tasks(&mut at.lend(), target, after)
                    .expect("task list");
                listed.extend(batch.items[..batch.len].iter().map(|n| n.nr()));
                match batch.next_mark {
                    Some(mark) => after = mark,
                    None => break,
                }
            }
            assert_eq!(listed, expected, "all threads listed across portions");

            for one in threads {
                assert_eq!(parent.takes_no_more_and_goes(&mut at.lend(), &one, Goes::ItAlone), Ok(()));
                while !parent.sorts(&mut at.lend(), one.row()) {}
            }
            goes(&parent, &mut at.lend(), end_of(parent.pid));
            gets_all(at, first, &[parent.pid]);
        })
    })
}

/// A `/proc/<pid>` key carrying an old `birth` rejects a newer process that reused the PID.
#[test]
fn proc_birth_rejects_reused_pid() {
    alone("family::tests::proc_birth_rejects_reused_pid", || {
        first_process(|at, first| {
            first.gave_out_last(at, pid(HIGHEST - 1));
            let high = has_a_child(at, first);
            let old = has_a_child(at, first);
            let reused_pid = old.pid;
            let old_named = first
                .family
                .proc_find_root(&mut at.lend(), reused_pid)
                .expect("old target");
            goes(&old, &mut at.lend(), end_of(reused_pid));
            let _ = first
                .children
                .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(reused_pid)));
            first.forgets(at, reused_pid);

            first.gave_out_last(at, pid(HIGHEST - 1));
            let fresh = has_a_child(at, first);
            assert_eq!(fresh.pid, reused_pid, "PID was reused");
            let new_named = first
                .family
                .proc_find_root(&mut at.lend(), reused_pid)
                .expect("new target");
            assert_ne!(old_named.birth(), new_named.birth(), "fresh process has a new birth");

            assert!(
                !first.family.proc_check_named(&mut at.lend(), old_named),
                "reused pid must not match old birth"
            );
            assert!(
                first.family.proc_stat(&mut at.lend(), old_named).is_none(),
                "reused pid stat must not match old birth"
            );
            assert!(
                first.family.proc_check_named(&mut at.lend(), new_named),
                "fresh birth must match"
            );

            goes(&fresh, &mut at.lend(), end_of(fresh.pid));
            goes(&high, &mut at.lend(), end_of(high.pid));
            gets_all(at, first, &[high.pid, fresh.pid]);
        })
    })
}

/// Listing `/proc/<pid>/task` when hundreds of other processes sit between a process's threads
/// yields empty portions (`len == 0`, `next_mark == Some(_)`) while staying under the 6,000-step
/// hold budget and still returning every thread of the target process.
#[test]
fn proc_task_list_with_full_table_of_other_processes() {
    const MOST: u64 = 6000;
    const OTHERS: usize = 200;
    const EXTRA_THREADS: usize = 3;
    alone(
        "family::tests::proc_task_list_with_full_table_of_other_processes",
        || {
            first_process(|at, first| {
                let target_proc = has_a_child(at, first);
                let target = first
                    .family
                    .proc_find_root(&mut at.lend(), target_proc.pid)
                    .expect("target");
                let mut others = Vec::with_capacity(OTHERS);
                for _ in 0..OTHERS {
                    others.push(has_a_child(at, first));
                }
                let mut expected = Vec::with_capacity(EXTRA_THREADS + 1);
                expected.push(target_proc.pid.get());
                let mut threads = Vec::with_capacity(EXTRA_THREADS);
                for _ in 0..EXTRA_THREADS {
                    let tid = has_a_thread(at, &target_proc);
                    let nth = target_proc
                        .find(at, tid)
                        .expect("thread exists")
                        .nth
                        .expect("living");
                    target_proc.signals.enters(at, nth, SignalSet::EMPTY, None);
                    expected.push(tid.get());
                    threads.push(Called::new(pid(tid.get()), nth));
                }
                expected.sort_unstable();

                let mut listed = Vec::new();
                let mut empty_portions = 0usize;
                let mut after = 0u64;
                loop {
                    let (batch, steps) = Fake::longest_hold(|| {
                        first.family.proc_list_tasks(&mut at.lend(), target, after)
                    });
                    assert!(
                        steps <= MOST,
                        "proc_list_tasks hold took {steps} steps (limit {MOST})"
                    );
                    let batch = batch.expect("task list");
                    if batch.len == 0 && batch.next_mark.is_some() {
                        empty_portions += 1;
                    }
                    listed.extend(batch.items[..batch.len].iter().map(|n| n.nr()));
                    match batch.next_mark {
                        Some(mark) => after = mark,
                        None => break,
                    }
                }
                assert!(
                    empty_portions >= 2,
                    "expected >= 2 empty portions across {OTHERS} intervening processes, got {empty_portions}"
                );
                assert_eq!(listed, expected, "all threads listed across sparse table");

                for one in threads {
                    assert_eq!(
                        target_proc.takes_no_more_and_goes(&mut at.lend(), &one, Goes::ItAlone),
                        Ok(())
                    );
                    while !target_proc.sorts(&mut at.lend(), one.row()) {}
                }
                goes(&target_proc, &mut at.lend(), end_of(target_proc.pid));
                for child in &others {
                    goes(child, &mut at.lend(), end_of(child.pid));
                }
                let mut pids = Vec::with_capacity(OTHERS + 1);
                pids.push(target_proc.pid);
                pids.extend(others.iter().map(|c| c.pid));
                gets_all(at, first, &pids);
            })
        },
    )
}

pub(crate) fn with_proc_machine(
    test: impl Fn(&mut At<'_, Top>, &carrick_sync::Current<'_, Fake>, &Ref<Member<Fake>>) + Sync,
) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(new_families);
    let setup = Setup {
        cpus: 1,
        ram: 64 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, me| {
        let first = ALL.first(at).expect("memory");
        Member::begins(&first, at);
        test(at, me, &first);
        Member::never_ran(&first, &mut at.lend());
        drop(first);
    });
}

fn enter_named_thread(
    at: &mut At<'_, Top>,
    p: &Member<Fake>,
    tid: Tid,
    name: &[u8],
) -> Called<Fake> {
    let nth = p.find(at, tid).expect("there").nth.expect("living");
    p.signals.enters(at, nth, SignalSet::EMPTY, None);
    p.signals.is_called(at, nth, ThreadName::new(name));
    Called::new(pid(tid.get()), nth)
}

/// Thread keys carry the thread's own birth: once a sibling thread exits, `/proc/<tid>` and
/// `/proc/<pid>/task/<tid>` report `Gone` for `find`, `list`, `above`, `alive`, and `text`,
/// even after the same TID is reused by a new thread in the same process.
/// Also checks `/proc/<tid>/task` preserves `<tid>` in `above` and matches `d_ino` == `st_ino`.
#[test]
fn proc_thread_birth_rejects_reused_tid() {
    use crate::proc::Proc;
    use carrick_files::{Asker, FileEnd, Key, MadeUp, Mark, Name, NameBuf, Portion, RowNr};
    use carrick_mem::Array;
    use std::string::ToString;

    alone("family::tests::proc_thread_birth_rejects_reused_tid", || {
        with_proc_machine(|at, me, first| {
            let by = Asker::nobody(me);
            let p = has_a_child(at, first);
            let tid = has_a_thread(at, &p);
            let one = enter_named_thread(at, &p, tid, b"old-one");
            let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
            let find = |at: &mut At<'_, Top>, k: Key, n: &str| {
                MadeUp::find(&proc, &mut at.lend(), &by, k, Name::new(n.as_bytes()).unwrap())
            };
            let root = Key::row(RowNr::new(0));
            let dir = find(at, root, &p.pid.get().to_string()).unwrap().unwrap();
            let task = find(at, dir, "task").unwrap().unwrap();
            let in_task = find(at, task, &tid.get().to_string()).unwrap().unwrap();
            let stat = find(at, in_task, "stat").unwrap().unwrap();
            let by_tid = find(at, root, &tid.get().to_string()).unwrap().unwrap();
            let by_tid_task = find(at, by_tid, "task").unwrap().unwrap();

            // P1.4: /proc/<tid>/task keeps <tid> in `above` and matches `d_ino == st_ino`.
            let mut nb = NameBuf::new();
            let above_tid_task =
                MadeUp::above(&proc, &mut at.lend(), &by, by_tid_task, &mut nb).unwrap();
            assert_eq!(nb.as_bytes(), b"task");
            assert_eq!(above_tid_task, Some(by_tid));
            let mut po = Portion::new();
            let _ = MadeUp::list(&proc, &mut at.lend(), &by, by_tid, Mark::at(0), &mut po).unwrap();
            let task_d_ino = po
                .iter()
                .find(|e| e.name.bytes() == b"task")
                .expect("task entry")
                .nr;
            assert_eq!(
                task_d_ino,
                MadeUp::id(&proc, by_tid_task).nr,
                "d_ino of /proc/<tid>/task must equal st_ino"
            );

            let mut buf = Array::new();
            MadeUp::text(&proc, &mut at.lend(), &by, stat, Mark::at(0), &mut buf).unwrap();
            assert!(
                core::str::from_utf8(&buf).unwrap().contains("(old-one)"),
                "before exit must see old-one"
            );

            assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &one, Goes::ItAlone), Ok(()));
            while !p.sorts(&mut at.lend(), one.row()) {}

            assert!(
                matches!(
                    MadeUp::text(&proc, &mut at.lend(), &by, stat, Mark::at(0), &mut Array::new()),
                    Err(FileEnd::Gone)
                ),
                "gone thread stat must be Gone"
            );
            assert_eq!(find(at, in_task, "stat").ok(), Some(None));
            assert!(matches!(find(at, by_tid, "stat"), Err(FileEnd::Gone)));
            // `above` takes the last part off the key without looking up any entity (#5480 rule 2).
            assert_eq!(
                MadeUp::above(&proc, &mut at.lend(), &by, by_tid, &mut nb).ok(),
                Some(Some(root))
            );
            po.clear();
            assert!(matches!(
                MadeUp::list(&proc, &mut at.lend(), &by, by_tid, Mark::at(0), &mut po),
                Err(FileEnd::Gone)
            ));
            assert!(matches!(
                MadeUp::alive(&proc, &mut at.lend(), &by, by_tid, carrick_files::Asks::Stands),
                Err(FileEnd::Gone)
            ));
            // On Linux, `task/<tid>` still stands for `stat .`/`chdir .` (`Asks::Stands`),
            // while `Asks::Named` (`getcwd`) and `Asks::Used` (`getdents64`) return Gone.
            assert!(
                MadeUp::alive(&proc, &mut at.lend(), &by, in_task, carrick_files::Asks::Stands)
                    .is_ok()
            );
            assert!(matches!(
                MadeUp::alive(&proc, &mut at.lend(), &by, in_task, carrick_files::Asks::Named),
                Err(FileEnd::Gone)
            ));
            assert!(matches!(
                MadeUp::alive(&proc, &mut at.lend(), &by, in_task, carrick_files::Asks::Used),
                Err(FileEnd::Gone)
            ));
            po.clear();
            assert!(matches!(
                MadeUp::list(&proc, &mut at.lend(), &by, by_tid_task, Mark::at(0), &mut po),
                Err(FileEnd::Gone)
            ));

            // Reuse the same TID in the same process.
            first.gave_out_last(at, pid(tid.get() - 1));
            let again = has_a_thread(at, &p);
            assert_eq!(again.get(), tid.get(), "TID was reused");
            let two = enter_named_thread(at, &p, again, b"stranger");

            assert!(
                matches!(
                    MadeUp::text(&proc, &mut at.lend(), &by, stat, Mark::at(0), &mut Array::new()),
                    Err(FileEnd::Gone)
                ),
                "reused tid must not match old thread birth"
            );
            assert!(
                matches!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, by_tid, carrick_files::Asks::Stands),
                    Err(FileEnd::Gone)
                ),
                "reused tid folder must not match old thread birth"
            );

            assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &two, Goes::ItAlone), Ok(()));
            while !p.sorts(&mut at.lend(), two.row()) {}
            drop(proc);
            goes(&p, &mut at.lend(), end_of(p.pid));
            gets_all(at, first, &[p.pid]);
        })
    })
}

/// Listing `/proc` itself emits `"self"` and process PIDs only, never sibling thread TIDs.
#[test]
fn proc_root_lists_only_processes() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Mark, More, Portion, RowNr};
    use std::string::{String, ToString};

    alone("family::tests::proc_root_lists_only_processes", || {
        with_proc_machine(|at, me, first| {
            let by = Asker::nobody(me);
            let p = has_a_child(at, first);
            let t1 = has_a_thread(at, &p);
            let t2 = has_a_thread(at, &p);
            let c1 = enter_named_thread(at, &p, t1, b"sib1");
            let c2 = enter_named_thread(at, &p, t2, b"sib2");
            let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
            let root = Key::row(RowNr::new(0));
            let mut names: Vec<String> = Vec::new();
            let mut mark = Mark::at(0);
            let mut po = Portion::new();
            loop {
                po.clear();
                let more = MadeUp::list(&proc, &mut at.lend(), &by, root, mark, &mut po).unwrap();
                for e in po.iter() {
                    names.push(core::str::from_utf8(e.name.bytes()).unwrap().to_string());
                }
                match more {
                    More::Yes(next) => mark = next,
                    More::No => break,
                }
            }
            assert!(names.contains(&"self".to_string()));
            assert!(names.contains(&"1".to_string()));
            assert!(names.contains(&p.pid.get().to_string()));
            assert!(
                !names.contains(&t1.get().to_string()),
                "sibling thread {} must not appear in /proc root listing: {names:?}",
                t1.get()
            );
            assert!(
                !names.contains(&t2.get().to_string()),
                "sibling thread {} must not appear in /proc root listing: {names:?}",
                t2.get()
            );

            for c in [c1, c2] {
                assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &c, Goes::ItAlone), Ok(()));
                while !p.sorts(&mut at.lend(), c.row()) {}
            }
            drop(proc);
            goes(&p, &mut at.lend(), end_of(p.pid));
            gets_all(at, first, &[p.pid]);
        })
    })
}

/// Listing `/proc/<pid>/task` checks the process's birth and rejects a reused PID.
#[test]
fn proc_task_list_checks_birth() {
    use crate::proc::Proc;
    use carrick_files::{Asker, FileEnd, Key, MadeUp, Mark, Name, Portion, RowNr};
    use std::string::ToString;

    alone("family::tests::proc_task_list_checks_birth", || {
        with_proc_machine(|at, me, first| {
            let by = Asker::nobody(me);
            first.gave_out_last(at, pid(HIGHEST - 1));
            let high = has_a_child(at, first);
            let old = has_a_child(at, first);
            let reused_pid = old.pid;
            let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
            let root = Key::row(RowNr::new(0));
            let old_dir = MadeUp::find(
                &proc,
                &mut at.lend(),
                &by,
                root,
                Name::new(reused_pid.get().to_string().as_bytes()).unwrap(),
            )
            .unwrap()
            .unwrap();
            let old_task = MadeUp::find(
                &proc,
                &mut at.lend(),
                &by,
                old_dir,
                Name::new(b"task").unwrap(),
            )
            .unwrap()
            .unwrap();

            goes(&old, &mut at.lend(), end_of(reused_pid));
            let _ = first
                .children
                .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(reused_pid)));
            first.forgets(at, reused_pid);

            first.gave_out_last(at, pid(HIGHEST - 1));
            let fresh = has_a_child(at, first);
            assert_eq!(fresh.pid, reused_pid, "PID was reused");

            let mut po = Portion::new();
            assert!(
                matches!(
                    MadeUp::list(&proc, &mut at.lend(), &by, old_task, Mark::at(0), &mut po),
                    Err(FileEnd::Gone)
                ),
                "reused pid task list must reject old birth"
            );

            drop(proc);
            goes(&fresh, &mut at.lend(), end_of(fresh.pid));
            goes(&high, &mut at.lend(), end_of(high.pid));
            gets_all(at, first, &[high.pid, fresh.pid]);
        })
    })
}

/// Listing `/proc/<pid>/task` through `Portion` (capacity 12) when a process has > 16 threads
/// keeps every thread across multiple portions without dropping the tail of a batch.
#[test]
fn proc_task_list_across_portions_keeps_all() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Mark, More, Name, Portion, RowNr};
    use std::string::ToString;

    const EXTRA: usize = 20;
    alone(
        "family::tests::proc_task_list_across_portions_keeps_all",
        || {
            with_proc_machine(|at, me, first| {
                let by = Asker::nobody(me);
                let p = has_a_child(at, first);
                let mut expected = Vec::with_capacity(EXTRA + 1);
                expected.push(p.pid.get());
                let mut threads = Vec::with_capacity(EXTRA);
                for _ in 0..EXTRA {
                    let tid = has_a_thread(at, &p);
                    threads.push(enter_named_thread(at, &p, tid, b"w"));
                    expected.push(tid.get());
                }
                expected.sort_unstable();

                let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
                let root = Key::row(RowNr::new(0));
                let dir = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    root,
                    Name::new(p.pid.get().to_string().as_bytes()).unwrap(),
                )
                .unwrap()
                .unwrap();
                let task = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    dir,
                    Name::new(b"task").unwrap(),
                )
                .unwrap()
                .unwrap();

                let mut listed = Vec::new();
                let mut mark = Mark::at(0);
                let mut po = Portion::new();
                loop {
                    po.clear();
                    let more =
                        MadeUp::list(&proc, &mut at.lend(), &by, task, mark, &mut po).unwrap();
                    for e in po.iter() {
                        let s = core::str::from_utf8(e.name.bytes()).unwrap();
                        listed.push(s.parse::<u32>().unwrap());
                    }
                    match more {
                        More::Yes(next) => mark = next,
                        More::No => break,
                    }
                }
                assert_eq!(listed, expected, "all threads listed through Portion");

                for one in threads {
                    assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &one, Goes::ItAlone), Ok(()));
                    while !p.sorts(&mut at.lend(), one.row()) {}
                }
                drop(proc);
                goes(&p, &mut at.lend(), end_of(p.pid));
                gets_all(at, first, &[p.pid]);
            })
        },
    )
}

/// Listing `/proc` with more processes than fit into one `Portion` emits each fixed name and every PID
/// without losing any at a full portion boundary (#5480 P1.2).
#[test]
fn proc_root_list_portions() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Mark, More, Portion, RowNr};

    alone("family::tests::proc_root_list_portions", || {
        with_proc_machine(|at, me, first| {
            let by = Asker::nobody(me);
            let mut kids = Vec::new();
            let mut expected = std::vec![1u32];
            // A Portion holds 16 entries; 25 children force multiple full portions.
            for _ in 0..25 {
                let c = has_a_child(at, first);
                expected.push(c.pid.get());
                kids.push(c);
            }
            expected.sort();
            let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
            let root = Key::row(RowNr::new(0));
            let mut fixed = Vec::new();
            let mut listed = Vec::new();
            let mut mark = Mark::at(0);
            let mut po = Portion::new();
            loop {
                po.clear();
                let more = MadeUp::list(&proc, &mut at.lend(), &by, root, mark, &mut po).unwrap();
                for e in po.iter() {
                    let s = core::str::from_utf8(e.name.bytes()).unwrap();
                    match s {
                        "self" | "mounts" | "filesystems" => {
                            fixed.push(std::string::String::from(s))
                        }
                        number => listed.push(number.parse::<u32>().unwrap()),
                    }
                }
                match more {
                    More::Yes(next) => mark = next,
                    More::No => break,
                }
            }
            fixed.sort();
            assert_eq!(
                fixed,
                ["filesystems", "mounts", "self"],
                "each fixed name once"
            );
            assert_eq!(listed, expected, "all processes listed through Portion");

            drop(proc);
            let mut pids = Vec::new();
            for c in &kids {
                goes(c, &mut at.lend(), end_of(c.pid));
                pids.push(c.pid);
            }
            gets_all(at, first, &pids);
        })
    })
}

/// A thread folder below `/proc/P/task/T` stays alive for `stat(".")`/`chdir(".")`/`open(".")`
/// and `above` works even after T exits, after P exits, and after a new process reuses P's PID,
/// while looking up children such as `"stat"` returns `None` (ENOENT) (#5480 P1.1).
#[test]
fn proc_task_tid_stays_alive_after_exit_and_reuse() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Name, NameBuf, RowNr};
    use std::string::ToString;

    alone(
        "family::tests::proc_task_tid_stays_alive_after_exit_and_reuse",
        || {
            with_proc_machine(|at, me, first| {
                let by = Asker::nobody(me);
                first.gave_out_last(at, pid(HIGHEST - 1));
                let high = has_a_child(at, first);
                let p = has_a_child(at, first);
                let p_pid = p.pid;
                let t = has_a_thread(at, &p);
                let ct = enter_named_thread(at, &p, t, b"sib");
                let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
                let root = Key::row(RowNr::new(0));
                let p_dir = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    root,
                    Name::new(p_pid.get().to_string().as_bytes()).unwrap(),
                )
                .unwrap()
                .unwrap();
                let task_dir = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    p_dir,
                    Name::new(b"task").unwrap(),
                )
                .unwrap()
                .unwrap();
                let tid_dir = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    task_dir,
                    Name::new(t.get().to_string().as_bytes()).unwrap(),
                )
                .unwrap()
                .unwrap();

                // 1. T exits while P lives: alive is Ok(()), above reaches P's living task dir, find("stat") is None.
                assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &ct, Goes::ItAlone), Ok(()));
                while !p.sorts(&mut at.lend(), ct.row()) {}
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, tid_dir, carrick_files::Asks::Stands)
                        .is_ok(),
                    "task/<tid> stays alive after T exits"
                );
                let mut nb = NameBuf::default();
                let parent = MadeUp::above(&proc, &mut at.lend(), &by, tid_dir, &mut nb)
                    .unwrap()
                    .expect("above returns task dir");
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, parent, carrick_files::Asks::Stands)
                        .is_ok(),
                    "parent task dir is alive while P lives"
                );
                assert!(
                    matches!(
                        MadeUp::find(&proc, &mut at.lend(), &by, tid_dir, Name::new(b"stat").unwrap()),
                        Ok(None)
                    ),
                    "stat in gone task/<tid> returns None (ENOENT)"
                );

                // 2. P exits and is reaped: task/<tid> stays alive, find("nothing") returns None (ENOENT).
                goes(&p, &mut at.lend(), end_of(p_pid));
                let _ = first
                    .children
                    .with(at, |all, _| all.take(&AlsoInRounds::default(), &just(p_pid)));
                first.forgets(at, p_pid);
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, tid_dir, carrick_files::Asks::Stands)
                        .is_ok(),
                    "task/<tid> stays alive after P exits"
                );
                assert!(
                    matches!(
                        MadeUp::find(
                            &proc,
                            &mut at.lend(),
                            &by,
                            tid_dir,
                            Name::new(b"nothing").unwrap()
                        ),
                        Ok(None)
                    ),
                    "missing name in gone task/<tid> returns None (ENOENT)"
                );

                // 3. A new process reuses P's PID: task/<tid> still stays alive, and find("stat") still returns None.
                first.gave_out_last(at, pid(HIGHEST - 1));
                let reused = has_a_child(at, first);
                assert_eq!(reused.pid, p_pid, "PID reused");
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, tid_dir, carrick_files::Asks::Stands)
                        .is_ok(),
                    "task/<tid> stays alive after P's PID is reused"
                );
                assert!(
                    matches!(
                        MadeUp::find(&proc, &mut at.lend(), &by, tid_dir, Name::new(b"stat").unwrap()),
                        Ok(None)
                    ),
                    "stat in old task/<tid> stays None after P's PID is reused"
                );

                drop(proc);
                goes(&reused, &mut at.lend(), end_of(reused.pid));
                goes(&high, &mut at.lend(), end_of(high.pid));
                gets_all(at, first, &[high.pid, reused.pid]);
            })
        },
    )
}

/// `/proc/01` is refused (leading zero), and `/proc/<p1>/task/<t2>` rejects a thread of another
/// process `p2` (#5480 P2).
#[test]
fn proc_rejects_leading_zero_and_other_process_tid() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Name, RowNr};
    use std::string::ToString;

    alone(
        "family::tests::proc_rejects_leading_zero_and_other_process_tid",
        || {
            with_proc_machine(|at, me, first| {
                let by = Asker::nobody(me);
                let p1 = has_a_child(at, first);
                let p2 = has_a_child(at, first);
                let t2 = has_a_thread(at, &p2);
                let ct2 = enter_named_thread(at, &p2, t2, b"other");
                let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
                let root = Key::row(RowNr::new(0));
                assert!(
                    matches!(
                        MadeUp::find(&proc, &mut at.lend(), &by, root, Name::new(b"01").unwrap()),
                        Ok(None)
                    ),
                    "/proc/01 must be refused"
                );
                let p1_dir = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    root,
                    Name::new(p1.pid.get().to_string().as_bytes()).unwrap(),
                )
                .unwrap()
                .unwrap();
                let p1_task = MadeUp::find(
                    &proc,
                    &mut at.lend(),
                    &by,
                    p1_dir,
                    Name::new(b"task").unwrap(),
                )
                .unwrap()
                .unwrap();
                assert!(
                    matches!(
                        MadeUp::find(
                            &proc,
                            &mut at.lend(),
                            &by,
                            p1_task,
                            Name::new(t2.get().to_string().as_bytes()).unwrap(),
                        ),
                        Ok(None)
                    ),
                    "thread of another process must not appear under /proc/<p1>/task"
                );

                assert_eq!(p2.takes_no_more_and_goes(&mut at.lend(), &ct2, Goes::ItAlone), Ok(()));
                while !p2.sorts(&mut at.lend(), ct2.row()) {}
                drop(proc);
                goes(&p1, &mut at.lend(), end_of(p1.pid));
                goes(&p2, &mut at.lend(), end_of(p2.pid));
                gets_all(at, first, &[p1.pid, p2.pid]);
            })
        },
    )
}

/// Walks every row of `/proc`, reuses process and thread numbers (within the same process, as a
/// new process, and as a thread of another process), checks `of` gone while `inside` lives, checks
/// distinct `FileId`s across reuse, and checks a two-portion listing across PID reuse (#5480).
#[test]
fn proc_all_rows_reject_reused_process_and_thread() {
    use crate::proc::Proc;
    use carrick_files::{
        Asker, Asks, FileEnd, Key, MadeUp, Mark, More, Name, NameBuf, Named, Portion, RowNr,
    };
    use carrick_mem::Array;
    use std::string::ToString;

    alone(
        "family::tests::proc_all_rows_reject_reused_process_and_thread",
        || {
            with_proc_machine(|at, me, first| {
                let by = Asker::nobody(me);
                let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
                let root = Key::row(RowNr::new(0));
                let find = |at: &mut At<'_, Top>, k: Key, n: &str| {
                    MadeUp::find(&proc, &mut at.lend(), &by, k, Name::new(n.as_bytes()).unwrap())
                };
                let read_text = |at: &mut At<'_, Top>, k: Key| {
                    let mut out = Array::<u8, Fake>::new();
                    MadeUp::text(&proc, &mut at.lend(), &by, k, Mark::at(0), &mut out)
                };

                // --- Part 1: Every row of /proc/P and /proc/P/task/T rejects a reused process PID ---
                first.gave_out_last(at, pid(HIGHEST - 1));
                let high = has_a_child(at, first);
                let p = has_a_child(at, first);
                let p_pid = p.pid;
                let t = has_a_thread(at, &p);
                let ct = enter_named_thread(at, &p, t, b"sib");

                let p_dir = find(at, root, &p_pid.get().to_string()).unwrap().unwrap();
                let p_stat = find(at, p_dir, "stat").unwrap().unwrap();
                let p_syscall = find(at, p_dir, "syscall").unwrap().unwrap();
                let p_exe = find(at, p_dir, "exe").unwrap().unwrap();
                assert!(
                    matches!(read_text(at, p_syscall), Err(FileEnd::Perm)),
                    "unknown asker must be refused with FileEnd::Perm on live /proc/<pid>/syscall"
                );
                assert!(
                    matches!(read_text(at, p_exe), Err(FileEnd::Denied)),
                    "unknown asker must be refused with FileEnd::Denied on live /proc/<pid>/exe"
                );
                let p_task = find(at, p_dir, "task").unwrap().unwrap();
                let pt_dir = find(at, p_task, &t.get().to_string()).unwrap().unwrap();
                let pt_stat = find(at, pt_dir, "stat").unwrap().unwrap();
                let pt_syscall = find(at, pt_dir, "syscall").unwrap().unwrap();
                let t_dir = find(at, root, &t.get().to_string()).unwrap().unwrap();
                let t_task = find(at, t_dir, "task").unwrap().unwrap();
                let tt_dir = find(at, t_task, &t.get().to_string()).unwrap().unwrap();
                assert_ne!(
                    MadeUp::id(&proc, pt_dir),
                    MadeUp::id(&proc, tt_dir),
                    "/proc/P/task/T and /proc/T/task/T must have distinct FileIds"
                );
                let old_p_id = MadeUp::id(&proc, p_dir);
                let old_p_stat_id = MadeUp::id(&proc, p_stat);
                let old_p_syscall_id = MadeUp::id(&proc, p_syscall);
                let old_p_exe_id = MadeUp::id(&proc, p_exe);
                let old_p_task_id = MadeUp::id(&proc, p_task);
                let old_pt_dir_id = MadeUp::id(&proc, pt_dir);
                let old_pt_stat_id = MadeUp::id(&proc, pt_stat);
                let old_pt_syscall_id = MadeUp::id(&proc, pt_syscall);

                // Upper 32 bits of birth must also affect `FileId` (no silent truncation).
                let lo = Key::new(
                    RowNr::new(2),
                    Some(Named::new(7, core::num::NonZeroU64::new(1).unwrap())),
                    None,
                );
                let hi = Key::new(
                    RowNr::new(2),
                    Some(Named::new(
                        7,
                        core::num::NonZeroU64::new((1u64 << 32) | 1).unwrap(),
                    )),
                    None,
                );
                assert_ne!(
                    MadeUp::id(&proc, lo),
                    MadeUp::id(&proc, hi),
                    "upper 32 bits of birth must distinguish FileId"
                );

                assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &ct, Goes::ItAlone), Ok(()));
                while !p.sorts(&mut at.lend(), ct.row()) {}
                goes(&p, &mut at.lend(), end_of(p_pid));
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(p_pid)));
                first.forgets(at, p_pid);

                first.gave_out_last(at, pid(HIGHEST - 1));
                let reused = has_a_child(at, first);
                assert_eq!(reused.pid, p_pid, "PID reused");
                let new_p_dir = find(at, root, &p_pid.get().to_string()).unwrap().unwrap();
                let new_p_stat = find(at, new_p_dir, "stat").unwrap().unwrap();
                let new_p_syscall = find(at, new_p_dir, "syscall").unwrap().unwrap();
                let new_p_task = find(at, new_p_dir, "task").unwrap().unwrap();
                assert_ne!(
                    old_p_id,
                    MadeUp::id(&proc, new_p_dir),
                    "reused process must get a distinct inode number"
                );
                assert_ne!(
                    old_p_stat_id,
                    MadeUp::id(&proc, new_p_stat),
                    "reused process stat must get a distinct inode number"
                );
                assert_ne!(
                    old_p_syscall_id,
                    MadeUp::id(&proc, new_p_syscall),
                    "reused process syscall must get a distinct inode number"
                );
                assert_ne!(
                    old_p_task_id,
                    MadeUp::id(&proc, new_p_task),
                    "reused process task has distinct FileId"
                );

                let mut po = Portion::new();
                assert!(matches!(MadeUp::alive(&proc, &mut at.lend(), &by, p_dir, Asks::Stands), Err(FileEnd::Gone)));
                assert!(matches!(find(at, p_dir, "stat"), Err(FileEnd::Gone)));
                assert!(matches!(find(at, p_dir, "syscall"), Err(FileEnd::Gone)));
                assert!(matches!(find(at, p_dir, "exe"), Err(FileEnd::Gone)));
                assert!(matches!(MadeUp::list(&proc, &mut at.lend(), &by, p_dir, Mark::at(0), &mut po), Err(FileEnd::Gone)));
                assert!(matches!(MadeUp::alive(&proc, &mut at.lend(), &by, p_stat, Asks::Stands), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, p_stat), Err(FileEnd::Gone)));
                assert!(matches!(MadeUp::alive(&proc, &mut at.lend(), &by, p_syscall, Asks::Stands), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, p_syscall), Err(FileEnd::Gone)));
                assert!(matches!(MadeUp::alive(&proc, &mut at.lend(), &by, p_exe, Asks::Stands), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, p_exe), Err(FileEnd::Gone)));
                let new_p_exe = find(at, new_p_dir, "exe").unwrap().unwrap();
                assert_ne!(
                    old_p_exe_id,
                    MadeUp::id(&proc, new_p_exe),
                    "reused process exe has distinct FileId"
                );
                assert!(matches!(MadeUp::alive(&proc, &mut at.lend(), &by, p_task, Asks::Stands), Err(FileEnd::Gone)));
                assert!(matches!(find(at, p_task, &p_pid.get().to_string()), Err(FileEnd::Gone)));
                assert!(matches!(MadeUp::list(&proc, &mut at.lend(), &by, p_task, Mark::at(0), &mut po), Err(FileEnd::Gone)));
                assert!(matches!(find(at, pt_dir, "stat"), Ok(None)));
                assert!(matches!(find(at, pt_dir, "syscall"), Ok(None)));
                assert!(matches!(read_text(at, pt_stat), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, pt_syscall), Err(FileEnd::Gone)));

                // Reuse `t`'s TID inside `reused` and verify `task/<tid>`, `task/<tid>/stat`, and `task/<tid>/syscall` get distinct FileIds.
                first.gave_out_last(at, pid(t.get() - 1));
                let t_again = has_a_thread(at, &reused);
                assert_eq!(t_again, t, "TID reused inside reused process");
                let ct_again = enter_named_thread(at, &reused, t_again, b"again");
                let new_pt_dir = find(at, new_p_task, &t.get().to_string()).unwrap().unwrap();
                let new_pt_stat = find(at, new_pt_dir, "stat").unwrap().unwrap();
                let new_pt_syscall = find(at, new_pt_dir, "syscall").unwrap().unwrap();
                assert_ne!(
                    old_pt_dir_id,
                    MadeUp::id(&proc, new_pt_dir),
                    "reused thread task/<tid> has distinct FileId"
                );
                assert_ne!(
                    old_pt_stat_id,
                    MadeUp::id(&proc, new_pt_stat),
                    "reused thread task/<tid>/stat has distinct FileId"
                );
                assert_ne!(
                    old_pt_syscall_id,
                    MadeUp::id(&proc, new_pt_syscall),
                    "reused thread task/<tid>/syscall has distinct FileId"
                );
                assert_eq!(reused.takes_no_more_and_goes(&mut at.lend(), &ct_again, Goes::ItAlone), Ok(()));
                while !reused.sorts(&mut at.lend(), ct_again.row()) {}

                // Walking up from old /proc/P/task/T must keep old P's birth and refuse the reused process.
                let mut nb = NameBuf::default();
                let up_task = MadeUp::above(&proc, &mut at.lend(), &by, pt_dir, &mut nb)
                    .unwrap()
                    .expect("above of task/<tid>");
                assert!(
                    matches!(MadeUp::alive(&proc, &mut at.lend(), &by, up_task, Asks::Stands), Err(FileEnd::Gone)),
                    "reused process via above must be refused at task"
                );
                let up_pid = MadeUp::above(&proc, &mut at.lend(), &by, up_task, &mut nb)
                    .unwrap()
                    .expect("above of task");
                assert!(
                    matches!(find(at, up_pid, "stat"), Err(FileEnd::Gone)),
                    "reused process via above must be refused at ../../stat"
                );

                // --- Part 2: of (T) gone while inside (U) lives ---
                let t1 = has_a_thread(at, &reused);
                let ct1 = enter_named_thread(at, &reused, t1, b"t1");
                let t2 = has_a_thread(at, &reused);
                let ct2 = enter_named_thread(at, &reused, t2, b"t2");

                let t1_dir = find(at, root, &t1.get().to_string()).unwrap().unwrap();
                let t1_task = find(at, t1_dir, "task").unwrap().unwrap();
                let t1_u_dir = find(at, t1_task, &t2.get().to_string()).unwrap().unwrap();
                let t1_u_stat = find(at, t1_u_dir, "stat").unwrap().unwrap();

                // While both live, /proc/T/task/U/.. keeps T in the path.
                let u_parent = MadeUp::above(&proc, &mut at.lend(), &by, t1_u_dir, &mut nb)
                    .unwrap()
                    .unwrap();
                assert_eq!(nb.as_bytes(), t2.get().to_string().as_bytes());
                let u_grand = MadeUp::above(&proc, &mut at.lend(), &by, u_parent, &mut nb)
                    .unwrap()
                    .unwrap();
                assert_eq!(nb.as_bytes(), b"task");
                let _ = MadeUp::above(&proc, &mut at.lend(), &by, u_grand, &mut nb)
                    .unwrap()
                    .unwrap();
                assert_eq!(nb.as_bytes(), t1.get().to_string().as_bytes());

                // T exits while U and P live: U keeps answering, .. is ESRCH.
                assert_eq!(reused.takes_no_more_and_goes(&mut at.lend(), &ct1, Goes::ItAlone), Ok(()));
                while !reused.sorts(&mut at.lend(), ct1.row()) {}
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, t1_u_dir, Asks::Stands).is_ok(),
                    "U keeps answering when T exits (alive)"
                );
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, t1_u_dir, Asks::Named).is_ok(),
                    "U keeps answering when T exits (Named)"
                );
                assert!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, t1_u_dir, Asks::Used).is_ok(),
                    "U keeps answering when T exits (Used)"
                );
                assert!(
                    find(at, t1_u_dir, "stat").unwrap().is_some(),
                    "U keeps answering when T exits (find stat)"
                );
                assert!(
                    read_text(at, t1_u_stat).is_ok(),
                    "U keeps answering when T exits (read stat)"
                );
                let u_parent_after = MadeUp::above(&proc, &mut at.lend(), &by, t1_u_dir, &mut nb)
                    .unwrap()
                    .unwrap();
                assert!(matches!(
                    MadeUp::alive(&proc, &mut at.lend(), &by, u_parent_after, Asks::Stands),
                    Err(FileEnd::Gone)
                ));

                // --- Part 3: T's number reused as (a) thread of same process, (b) new process, (c) thread of another process ---
                let old_t1_stat = find(at, root, &t2.get().to_string()).unwrap().unwrap();
                let old_t2_stat = find(at, old_t1_stat, "stat").unwrap().unwrap();
                assert_eq!(reused.takes_no_more_and_goes(&mut at.lend(), &ct2, Goes::ItAlone), Ok(()));
                while !reused.sorts(&mut at.lend(), ct2.row()) {}
                // (a) reused as thread inside same process `reused`
                first.gave_out_last(at, pid(t2.get() - 1));
                let t2_same = has_a_thread(at, &reused);
                assert_eq!(t2_same, t2, "TID reused inside same process");
                let ct2_same = enter_named_thread(at, &reused, t2_same, b"same");
                assert!(matches!(read_text(at, t1_u_stat), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, old_t2_stat), Err(FileEnd::Gone)));
                assert_eq!(reused.takes_no_more_and_goes(&mut at.lend(), &ct2_same, Goes::ItAlone), Ok(()));
                while !reused.sorts(&mut at.lend(), ct2_same.row()) {}
                // (b) reused as a new process
                first.gave_out_last(at, pid(t2.get() - 1));
                let as_proc = has_a_child(at, first);
                assert_eq!(as_proc.pid.get(), t2.get(), "TID reused as a new process");
                assert!(matches!(read_text(at, t1_u_stat), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, old_t2_stat), Err(FileEnd::Gone)));
                goes(&as_proc, &mut at.lend(), end_of(as_proc.pid));
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(as_proc.pid)));
                first.forgets(at, as_proc.pid);
                // (c) reused as a thread of another process
                let other = has_a_child(at, first);
                first.gave_out_last(at, pid(t2.get() - 1));
                let t2_other = has_a_thread(at, &other);
                assert_eq!(t2_other, t2, "TID reused in another process");
                let ct2_other = enter_named_thread(at, &other, t2_other, b"oth");
                assert!(matches!(read_text(at, t1_u_stat), Err(FileEnd::Gone)));
                assert!(matches!(read_text(at, old_t2_stat), Err(FileEnd::Gone)));
                assert_eq!(other.takes_no_more_and_goes(&mut at.lend(), &ct2_other, Goes::ItAlone), Ok(()));
                while !other.sorts(&mut at.lend(), ct2_other.row()) {}

                // --- Part 4: Two-portion task listing with PID reuse between portions ---
                let mut more_threads = Vec::new();
                for _ in 0..18 {
                    let nt = has_a_thread(at, &reused);
                    more_threads.push(enter_named_thread(at, &reused, nt, b"w"));
                }
                let r_dir = find(at, root, &p_pid.get().to_string()).unwrap().unwrap();
                let r_task = find(at, r_dir, "task").unwrap().unwrap();
                po.clear();
                let More::Yes(next_mark) =
                    MadeUp::list(&proc, &mut at.lend(), &by, r_task, Mark::at(0), &mut po).unwrap()
                else {
                    panic!("expected multi-portion task listing");
                };
                for c in more_threads {
                    assert_eq!(reused.takes_no_more_and_goes(&mut at.lend(), &c, Goes::ItAlone), Ok(()));
                    while !reused.sorts(&mut at.lend(), c.row()) {}
                }
                goes(&reused, &mut at.lend(), end_of(p_pid));
                let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(p_pid)));
                first.forgets(at, p_pid);
                first.gave_out_last(at, pid(HIGHEST - 1));
                let reused2 = has_a_child(at, first);
                assert_eq!(reused2.pid, p_pid, "PID reused between portions");
                po.clear();
                assert!(
                    matches!(
                        MadeUp::list(&proc, &mut at.lend(), &by, r_task, next_mark, &mut po),
                        Err(FileEnd::Gone)
                    ),
                    "second portion of task listing must reject reused PID"
                );

                drop(proc);
                goes(&reused2, &mut at.lend(), end_of(reused2.pid));
                goes(&other, &mut at.lend(), end_of(other.pid));
                goes(&high, &mut at.lend(), end_of(high.pid));
                gets_all(at, first, &[high.pid, other.pid, reused2.pid]);
            })
        },
    )
}

/// Checks every `/proc` row against every `Asks` question (`Stands`, `Named`, `Used`) across:
/// alive, T gone (while P lives), P gone, and both P and T numbers reused by a new process (#5480).
#[test]
fn proc_all_rows_and_questions_matrix() {
    use crate::proc::Proc;
    use carrick_files::{Asker, Asks, FileEnd, Key, MadeUp, Name, RowNr};
    use std::string::ToString;

    alone("family::tests::proc_all_rows_and_questions_matrix", || {
        with_proc_machine(|at, me, first| {
            let by = Asker::nobody(me);
            let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
            let root = Key::row(RowNr::new(0));
            let self_link = Key::row(RowNr::new(1));
            let find = |at: &mut At<'_, Top>, k: Key, n: &str| {
                MadeUp::find(&proc, &mut at.lend(), &by, k, Name::new(n.as_bytes()).unwrap())
            };

            first.gave_out_last(at, pid(HIGHEST - 1));
            let high = has_a_child(at, first);
            let p = has_a_child(at, first);
            let p_pid = p.pid;
            let t = has_a_thread(at, &p);
            let ct = enter_named_thread(at, &p, t, b"t");

            let p_dir = find(at, root, &p_pid.get().to_string()).unwrap().unwrap();
            let p_stat = find(at, p_dir, "stat").unwrap().unwrap();
            let p_syscall = find(at, p_dir, "syscall").unwrap().unwrap();
            let p_exe = find(at, p_dir, "exe").unwrap().unwrap();
            let p_status = find(at, p_dir, "status").unwrap().unwrap();
            let p_comm = find(at, p_dir, "comm").unwrap().unwrap();
            let p_task = find(at, p_dir, "task").unwrap().unwrap();
            let pt_dir = find(at, p_task, &t.get().to_string()).unwrap().unwrap();
            let pt_stat = find(at, pt_dir, "stat").unwrap().unwrap();
            let pt_syscall = find(at, pt_dir, "syscall").unwrap().unwrap();
            let pt_status = find(at, pt_dir, "status").unwrap().unwrap();
            let pt_comm = find(at, pt_dir, "comm").unwrap().unwrap();

            let check_matrix = |at: &mut At<'_, Top>,
                                stage: &str,
                                p_alive: bool,
                                t_alive: bool| {
                let cases: [(&str, Key, [bool; 3]); 14] = [
                    ("root", root, [true, true, true]),
                    ("self", self_link, [true, true, true]),
                    ("pid", p_dir, [p_alive, p_alive, p_alive]),
                    ("pid/stat", p_stat, [p_alive, p_alive, p_alive]),
                    ("pid/syscall", p_syscall, [p_alive, p_alive, p_alive]),
                    ("pid/exe", p_exe, [p_alive, p_alive, p_alive]),
                    ("pid/status", p_status, [p_alive, p_alive, p_alive]),
                    ("pid/comm", p_comm, [p_alive, p_alive, p_alive]),
                    ("pid/task", p_task, [p_alive, p_alive, p_alive]),
                    ("pid/task/tid", pt_dir, [true, t_alive, t_alive]),
                    ("pid/task/tid/stat", pt_stat, [t_alive, t_alive, t_alive]),
                    (
                        "pid/task/tid/syscall",
                        pt_syscall,
                        [t_alive, t_alive, t_alive],
                    ),
                    ("pid/task/tid/status", pt_status, [t_alive, t_alive, t_alive]),
                    ("pid/task/tid/comm", pt_comm, [t_alive, t_alive, t_alive]),
                ];
                let questions = [
                    ("Stands", Asks::Stands),
                    ("Named", Asks::Named),
                    ("Used", Asks::Used),
                ];
                for (row_name, key, expected) in cases {
                    for ((q_name, q), want_ok) in questions.iter().zip(expected) {
                        let got = MadeUp::alive(&proc, &mut at.lend(), &by, key, *q);
                        if want_ok {
                            assert!(
                                got.is_ok(),
                                "{stage}: {q_name} on {row_name} must be Ok, got {got:?}"
                            );
                        } else {
                            assert!(
                                matches!(got, Err(FileEnd::Gone)),
                                "{stage}: {q_name} on gone {row_name} must be Gone, got {got:?}"
                            );
                        }
                    }
                }
            };

            // 1. Both P and T alive.
            check_matrix(at, "alive", true, true);

            // 2. T exits while P lives.
            assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &ct, Goes::ItAlone), Ok(()));
            while !p.sorts(&mut at.lend(), ct.row()) {}
            check_matrix(at, "T gone, P lives", true, false);

            // 3. P exits and is reaped.
            goes(&p, &mut at.lend(), end_of(p_pid));
            let _ = first.children.with(at, |all, _| all.take(&AlsoInRounds::default(), &just(p_pid)));
            first.forgets(at, p_pid);
            check_matrix(at, "P gone", false, false);

            // 4. Both P and T numbers are reused by a brand-new process and its thread.
            first.gave_out_last(at, pid(HIGHEST - 1));
            let p2 = has_a_child(at, first);
            assert_eq!(p2.pid, p_pid, "P reused");
            first.gave_out_last(at, pid(t.get() - 1));
            let t2 = has_a_thread(at, &p2);
            assert_eq!(t2, t, "T reused");
            let ct2 = enter_named_thread(at, &p2, t2, b"stranger");
            check_matrix(at, "both P and T reused", false, false);

            assert_eq!(p2.takes_no_more_and_goes(&mut at.lend(), &ct2, Goes::ItAlone), Ok(()));
            while !p2.sorts(&mut at.lend(), ct2.row()) {}
            drop(proc);
            goes(&p2, &mut at.lend(), end_of(p2.pid));
            goes(&high, &mut at.lend(), end_of(high.pid));
            gets_all(at, first, &[high.pid, p2.pid]);
        })
    })
}
/// What waits of every signal that can wait, for the process and for its first thread, each with a value.
fn fills_its_queues(at: &mut At<'_, Top>, by: &Member<Fake>, whose: &Member<Fake>) {
    let never = SignalSet::unstoppable().with(Signal::SIGCONT.into());
    let info = SigInfo::sent(Signal::SIGUSR1, SigCode::USER, Some(Pid::FIRST), Uid(0));
    let value = signal::Brings::Said(info.said_with(None).expect("the rest is 0"));
    whose.signals.holds_back_only(at, Nth::FIRST, SignalSet::EVERY);
    for signal in Signal::all().filter(|signal| !never.has(*signal)) {
        for to in [signal::To::Process, signal::To::Thread(Nth::FIRST)] {
            let sent = by.sends_as(at, Whom::One(whose.pid), Some(signal), to, value);
            assert!(sent.is_ok_and(|anybody| anybody), "it's there, and has a place")
        }
    }
}
/// More processes than one hold goes through get one signal more, and everything that can wait waits for each of them already. Each takes
/// its way along all of that. SIGCONT also takes back what would stop them.
///
/// No mistake: `a_parents_end_is_short` notices if each process has looks of its own. This one says that full queues still fit in.
#[test]
fn a_kill_of_many_with_full_queues_is_short() {
    alone("family::tests::a_kill_of_many_with_full_queues_is_short", || {
        first_process(|at, first| {
            let all: Vec<_> = (0..70).map(|_| has_a_child(at, first)).collect();
            for one in &all {
                fills_its_queues(at, first, one)
            }
            for signal in [Signal::new(64).expect("a signal"), Signal::SIGCONT] {
                let sends = || first.send_to(at, Whom::Everybody, Some(signal), signal::To::Many);
                let (sent, steps) = Fake::longest_hold(sends);
                assert!(sent.is_ok_and(|anybody| anybody), "they are there");
                assert!(steps <= STEPS_IN_ONE_HOLD.into(), "steps in one hold: {steps}, with {signal:?}")
            }
            for one in &all {
                goes(one, &mut at.lend(), end_of(one.pid))
            }
            let all: Vec<_> = all.iter().map(|one| one.pid).collect();
            gets_all(at, first, &all)
        })
    })
}
/// A process ends, and 7,000 of one signal still wait for it. They go once no lock is held, and nobody goes through them before.
///
/// No mistake: `rows_count_their_steps` notices if a whole row costs a step for each. This one asks for a whole process.
#[test]
fn an_end_with_a_long_queue_is_short() {
    alone("family::tests::an_end_with_a_long_queue_is_short", || {
        first_process(|at, first| {
            const MANY: u32 = if cfg!(miri) { 70 } else { 7_000 };
            let child = has_a_child(at, first);
            child.signals.holds_back_only(at, Nth::FIRST, SignalSet::EVERY);
            for _ in 0..MANY {
                let sent = first.send_to(at, Whom::One(child.pid), Signal::new(64), signal::To::Process);
                assert!(sent.is_ok_and(|anybody| anybody), "it's there")
            }
            let pid = child.pid;
            let (_, steps) = Fake::longest_hold(|| {
                goes(&child, &mut at.lend(), end_of(pid));
                gets_all(at, first, &[pid]);
                drop(child);
                own_errands(&mut at.lend())
            });
            assert!(steps <= 100, "steps in one hold: {steps}, with {MANY} in a row")
        })
    })
}

#[test]
fn proc_exe_returns_gone_when_leader_exits_while_sibling_lives() {
    use crate::about::{ExePath, ItsProgram};
    use crate::proc::Proc;
    use carrick_files::{Asker, Key, MadeUp, Name, RowNr};
    use carrick_linux_abi::Dumpable;
    use carrick_mem::Bytes;
    use std::string::ToString;

    alone(
        "family::tests::proc_exe_returns_gone_when_leader_exits_while_sibling_lives",
        || {
            with_proc_machine(|at, me, first| {
                let by_first = Asker::nobody(me);
                let proc = Proc::new(first.family(), StoppedInACall::ShowsTheCall);
                let root = Key::row(RowNr::new(0));
                let find = |at: &mut At<'_, Top>, k: Key, n: &str| {
                    MadeUp::find(&proc, &mut at.lend(), &by_first, k, Name::new(n.as_bytes()).unwrap())
                };

                let p = has_a_child(at, first);
                let p_pid = p.pid;
                let exe_bytes = Bytes::new(at, b"/bin/demo").unwrap().share(at).unwrap();
                let exe = Some(ExePath::Path(exe_bytes));
                p.about.runs(at, ItsProgram { exe, runs: None });
                let t = has_a_thread(at, &p);
                let ct = enter_named_thread(at, &p, t, b"sib");

                let p_dir = find(at, root, &p_pid.get().to_string()).unwrap().unwrap();
                let p_exe = find(at, p_dir, "exe").unwrap().unwrap();
                let target = ProcNamed::new(p_pid.get(), Birth::new(p_exe.of().unwrap().birth()));

                // While leader lives, proc_exe returns Path("/bin/demo").
                assert!(matches!(
                    first.family().proc_exe(&mut at.lend(), target, Some(p_pid)),
                    Ok(ExePath::Path(_))
                ));

                // Leader exits while sibling `ct` still lives:
                let leader_row = Called::as_the_first(p_pid);
                assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &leader_row, Goes::ItAlone), Ok(()));
                while !p.sorts(&mut at.lend(), leader_row.row()) {}

                // Dumpable exited leader -> Gone (ENOENT) for both self/sibling and another process.
                assert!(
                    matches!(
                        first.family().proc_exe(&mut at.lend(), target, Some(p_pid)),
                        Err(ProcReadRefused::Gone)
                    ),
                    "exited leader must return Gone for sibling"
                );
                assert!(
                    matches!(
                        first.family().proc_exe(&mut at.lend(), target, Some(first.pid)),
                        Err(ProcReadRefused::Gone)
                    ),
                    "exited leader must return Gone for parent"
                );

                // Undumpable exited leader -> Denied (EACCES) for another process, Gone (ENOENT) for sibling.
                p.about.its_memory(at, |its| its.dumpable = Dumpable::No);
                assert!(
                    matches!(
                        first.family().proc_exe(&mut at.lend(), target, Some(first.pid)),
                        Err(ProcReadRefused::Denied)
                    ),
                    "undumpable exited leader must return Denied for parent"
                );
                assert!(
                    matches!(
                        first.family().proc_exe(&mut at.lend(), target, Some(p_pid)),
                        Err(ProcReadRefused::Gone)
                    ),
                    "undumpable exited leader must still return Gone for sibling"
                );

                assert_eq!(p.takes_no_more_and_goes(&mut at.lend(), &ct, Goes::ItAlone), Ok(()));
                while !p.sorts(&mut at.lend(), ct.row()) {}
                drop(proc);
                goes(&p, &mut at.lend(), end_of(p_pid));
                gets_all(at, first, &[p_pid]);
            })
        },
    )
}
