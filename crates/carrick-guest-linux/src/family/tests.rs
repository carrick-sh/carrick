//! On the fake CPU, without a kernel. Nobody forks here: each child gives its number back, or keeps it as if it were still to
//! come.
extern crate std;

use super::*;
use carrick_arch::PAGE;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Fake, Refuse, Setup},
    one_each::own_errands,
};
use carrick_linux_abi::{ExitCode, FromArg, Group, SigAction, WaitidOptions};
use carrick_mem::Bytes;
use std::{iter, sync::LazyLock, vec::Vec};

/// The first process of a new family gets this machine for itself. In the end nobody is left.
fn first_process(test: impl Fn(&mut At<'_, Top>, &Ref<Member<Fake>>) + Sync) {
    first_process_of_each(1, |_, at, first| test(at, first))
}
/// So many families, one after the other.
fn first_process_of_each(
    families: usize,
    test: impl Fn(usize, &mut At<'_, Top>, &Ref<Member<Fake>>) + Sync,
) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(Families::new);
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
        }
    });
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
/// What `fork` asks for.
const CHLD: Option<Signal> = Some(Signal::SIGCHLD);
/// As `wait4` asks, for somebody in the first process's group.
fn wants(whom: Whom, flags: u64) -> Wants<Means> {
    let how = WaitOptions::from_arg(flags).expect("good flags");
    let whom = Means::new(whom, || Group::made_by(Pid::FIRST));
    Wants { whom, how }
}
/// Without any flags.
fn anybody() -> Wants<Means> {
    wants(Whom::Everybody, 0)
}
fn just(pid: Pid) -> Wants<Means> {
    wants(Whom::One(pid), 0)
}
/// `first` waits for any child, and gets them all, in this order. Each has ended.
fn gets_all(at: &mut At<'_, Top>, first: &Member<Fake>, row: &[Pid]) {
    for (n, one) in row.iter().enumerate() {
        let look = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
            assert!(all.ready(&anybody()) && all.ready(&just(*one)));
            all.take(&anybody())
        };
        match first.children.with(at, look) {
            Got::Child(got, how) => {
                assert_eq!(got, *one, "whom a wait takes, number {n} of {row:?}");
                assert_eq!(how, end_of(got))
            }
            Got::NotYet | Got::Nobody => panic!("nobody is there, and it should be {one:?}"),
        }
        first.forgets(at, *one)
    }
    let nobody = first.children.with(at, |all, _| all.take(&anybody()));
    assert!(matches!(nobody, Got::Nobody), "somebody else is there")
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
                    child.leaves(&mut at.lend(), end_of(*one))
                }
            };
            let orphans = mixed(row[from..to].to_vec());
            let (early, _) = orphans.split_at(orphans.len() / 2);
            ends(at, &children, early);
            parent.leaves(&mut at.lend(), end_of(parent.pid));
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
fn has_a_child(at: &mut At<'_, Top>, parent: &Member<Fake>) -> Ref<Member<Fake>> {
    has_a_child_that_sends(at, parent, CHLD)
}
/// As after a `clone` that asks for this signal when the child ends.
fn has_a_child_that_sends(
    at: &mut At<'_, Top>,
    parent: &Member<Fake>,
    at_its_end: Option<Signal>,
) -> Ref<Member<Fake>> {
    let child = parent.expects(at, at_its_end).ok().expect("memory");
    let Unborn {
        member,
        place,
        at_its_end,
        ..
    } = child;
    parent.family.known.with(at, |known, at| {
        let Belongs { group, .. } = known.begins(member.clone(), Some(parent.pid), None);
        (parent.children).with(at, |all, _| all.gets(place, member.pid, at_its_end, group))
    });
    member
}
/// The first process leaves beside another one, which has more children for it than go in one hold. Each of the two takes one
/// hold of the lock after the other, in every order. Whoever is over by then has nobody who could wait for it, so its number is
/// free, and nobody who lives has a parent.
#[test]
fn two_that_leave_at_once() {
    /// More holds than the two need, with a planted mistake too.
    const HOLDS: usize = 6;
    alone("family::tests::two_that_leave_at_once", || {
        first_process_of_each(1 << HOLDS, |order, at, first| {
            let parent = has_a_child(at, first);
            let mut all = Vec::new();
            for (whose, n) in [(first, 3), (&parent, AT_ONCE + 1)] {
                all.extend((0..n).map(|_| has_a_child(at, whose)))
            }
            // Every other one is over.
            let mut lives = Vec::new();
            for (n, child) in all.into_iter().enumerate() {
                if n % 2 == 0 {
                    child.leaves(&mut at.lend(), end_of(child.pid))
                } else {
                    lives.push(child)
                }
            }
            let mut both = [first, &parent].map(|who| Some(Leaving::new(who, end_of(who.pid))));
            let mut one_hold = |at: &mut At<'_, Top>, which: usize| {
                if let Some(leaving) = &mut both[which] {
                    let known = &first.family.known;
                    let gone = known.with(at, |known, at| leaving.goes_on(known, at));
                    if gone.is_some() {
                        both[which] = None
                    }
                }
            };
            (0..HOLDS).for_each(|n| one_hold(at, order >> n & 1));
            (0..2 * HOLDS).for_each(|n| one_hold(at, n % 2));
            assert!(both.iter().all(Option::is_none), "both have left");
            let left: Vec<_> = lives.iter().map(|child| child.pid).collect();
            assert_eq!(
                taken(at, first),
                left,
                "whose number is taken, in order {order:b}"
            );
            for child in lives {
                assert_eq!(child.parent(at), None, "a parent that has gone");
                child.leaves(&mut at.lend(), end_of(child.pid))
            }
            assert_eq!(taken(at, first), []);
        });
    })
}

/// A process has more orphans than go in one hold. Between two holds the first one gets a child of its own. That one came before
/// all of the orphans or after them, but never in the middle. Until their parent has gone, no wait of the first process ends.
#[test]
fn a_fork_beside_many_orphans() {
    alone("family::tests::a_fork_beside_many_orphans", || {
        first_process(|at, first| {
            let parent = has_a_child(at, first);
            let mut row: Vec<_> = (0..2 * AT_ONCE).map(|_| has_a_child(at, &parent)).collect();
            row.insert(0, parent.clone());
            for orphan in &row[1..] {
                orphan.leaves(&mut at.lend(), end_of(orphan.pid))
            }
            let mut leaving = Leaving::new(&parent, end_of(parent.pid));
            let known = &first.family.known;
            let mut one_hold = |at: &mut At<'_, Top>| {
                let gone = known.with(at, |known, at| leaving.goes_on(known, at));
                gone.is_some()
            };
            let ready =
                |at: &mut At<'_, Top>, who| first.children.with(at, |all, _| all.ready(&who));
            assert!(!one_hold(at) && !ready(at, anybody()));
            row.push(has_a_child(at, first));
            assert!(!ready(at, just(row[1].pid)), "an orphan that has moved");
            assert!(!ready(at, just(pid(4_000))), "nobody");
            let at_once = wants(Whom::Everybody, 1);
            assert!(!ready(at, at_once), "whoever doesn't want to wait");
            while !one_hold(at) {}
            let last = row.last().expect("the one just now");
            last.leaves(&mut at.lend(), end_of(last.pid));
            let row: Vec<_> = row.iter().map(|one| one.pid).collect();
            gets_all(at, first, &row);
            assert_eq!(taken(at, first), [])
        })
    })
}

/// `test` has families of its own, and each has to go with the last one who has it.
fn families(test: impl Fn(&mut At<'_, Top>, &'static Families<Fake>) + Sync) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(Families::new);
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, _| {
        test(at, &ALL);
        own_errands(&mut at.lend());
        assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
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
                drop(first.expects(at, CHLD))
            })
        },
    )
}

/// How many sizes a piece of the heap can have: 64 bytes, 128, and so on up to a page.
const SIZES: usize = 7;
/// More pieces of any size than a child needs of its family.
const ENOUGH: usize = 4;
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
            let mut failed = 0;
            for size in 0..SIZES {
                for few in 0..=ENOUGH {
                    let child = with_few(at, (size, few), |at| first.expects(at, CHLD));
                    match child {
                        Ok(child) => {
                            first.never_comes(at, child);
                            break;
                        }
                        Err(NoChild::NoMemory) => failed += 1,
                        Err(NoChild::NoNumber) => panic!("there are numbers"),
                        Err(NoChild::Signal) => panic!("nobody has sent one"),
                    }
                    assert_eq!(taken(at, first), [], "a child that never was has a number");
                }
            }
            // Its actions for signals, two pieces for its place with its parent, one for its number, one for the number's place, and itself.
            assert_eq!(failed, 6, "places where a family needs memory");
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
                (first.family.known).with(at, |known, _| known.last = pid(n))
            };
            let next = |at: &mut At<'_, Top>| first.expects(at, CHLD).ok().expect("a number");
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
            over.leaves(&mut at.lend(), end_of(over.pid));
            let comes = first.expects(at, CHLD).ok().expect("a number");
            let found = |at: &mut At<'_, Top>, me: &Member<Fake>, whom: Whom| {
                let (mut lives, mut left) = (Vec::new(), Vec::new());
                let anybody = me.means(at, whom, |_, pid, found| match found {
                    Found::Lives { member, .. } => {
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
            let _ = first.children.with(at, |all, _| all.take(&just(over.pid)));
            for one in [child, parent] {
                one.leaves(&mut at.lend(), end_of(one.pid));
            }
            for one in [4, 2] {
                let _ = first.children.with(at, |all, _| all.take(&just(pid(one))));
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
/// What `waitid` may ask. Every flag beside every other, but for those that ask for nothing.
fn each_way_to_wait() -> impl Iterator<Item = WaitOptions> {
    (0..1 << FLAGS.len()).filter_map(|some: u32| {
        let flags = (0..).zip(FLAGS).filter(|(n, _)| some >> n & 1 != 0);
        let flags = flags.map(|(_, flag)| flag).sum();
        WaitidOptions::from_arg(flags).map(|WaitidOptions(how)| how)
    })
}
/// A child, as a plain list has it.
#[derive(Clone, Copy, Debug)]
struct Plain {
    pid: Pid,
    group: Group,
    ordinary: bool,
    over: bool,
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
            let mut all = Vec::new();
            for _ in 0..mixed.below(7) {
                let ordinary = mixed.below(3) > 0;
                let child = has_a_child_that_sends(at, first, CHLD.filter(|_| ordinary));
                let (pid, over) = (child.pid, mixed.below(2) > 0);
                if over {
                    child.leaves(&mut at.lend(), end_of(pid))
                }
                all.push((
                    child,
                    Plain {
                        pid,
                        group: Group::made_by(Pid::FIRST),
                        ordinary,
                        over,
                    },
                ))
            }
            // Somebody moves, not in the order in which they came, and keeps the place in that.
            let mut move_one = |at: &mut At<'_, Top>, all: &mut [(_, Plain)]| {
                let [who, group] = [(); 2].map(|_| mixed.below(all.len() as u32) as usize);
                let to = Group::made_by(all[group].1.pid);
                // It's there, or it's the child's own. The other cases are in `groups_and_sessions`.
                if who == group || all.iter().any(|(_, one)| one.group == to) {
                    let who = &mut all[who].1;
                    let to = ToGroup {
                        who: Tid::new(who.pid.get()),
                        group: Some(to),
                    };
                    assert_eq!(first.moves(at, to), Ok(()));
                    who.group = to.group.expect("just now")
                }
            };
            for _ in 0..all.len() {
                move_one(at, &mut all)
            }
            let numbers = (2..9).map(|n| Whom::One(pid(n)));
            let groups = [1, 2, 3, 4, 5, 9].map(|n| Whom::Group(Group::made_by(pid(n))));
            let mut whom: Vec<_> = numbers
                .chain(groups)
                .chain([Whom::OwnGroup, Whom::Everybody])
                .collect();
            // Whoever is asked for by its number is gone before anybody asks for its group, so another one comes first each time.
            let turn = round % whom.len();
            whom.rotate_left(turn);
            for how in each_way_to_wait() {
                for &whom in &whom {
                    let plain: Vec<_> = all.iter().map(|(_, plain)| *plain).collect();
                    let taken = hears(at, first, Wants { whom, how }, &plain);
                    if let Some(taken) = taken {
                        all.retain(|(child, _)| child.pid != taken);
                        first.forgets(at, taken);
                        // Another one in its place, so that there is always something to find.
                        let child = has_a_child(at, first);
                        let pid = child.pid;
                        child.leaves(&mut at.lend(), end_of(pid));
                        let plain = Plain {
                            pid,
                            group: Group::made_by(Pid::FIRST),
                            ordinary: true,
                            over: true,
                        };
                        all.push((child, plain));
                        move_one(at, &mut all)
                    }
                }
            }
            for (child, plain) in all {
                if !plain.over {
                    child.leaves(&mut at.lend(), end_of(child.pid))
                }
                let all = wants(Whom::One(child.pid), 1 << 30);
                assert!(matches!(
                    first.children.with(at, |row, _| row.take(&all)),
                    Got::Child(..)
                ));
                first.forgets(at, child.pid)
            }
            assert_eq!(taken(at, first), []);
        })
    })
}
/// Checks one wait against the list, which has the children in the order in which they came. Says which child has gone.
fn hears(at: &mut At<'_, Top>, first: &Member<Fake>, wants: Wants, all: &[Plain]) -> Option<Pid> {
    let Wants { whom, how } = wants;
    let meant = |one: &&Plain| {
        let sees = match how.sees() {
            Sees::Ordinary => one.ordinary,
            Sees::Clones => !one.ordinary,
            Sees::All => true,
        };
        let is_it = match whom {
            Whom::One(pid) => pid == one.pid,
            Whom::Group(group) => group == one.group,
            Whom::OwnGroup => one.group.maker() == Pid::FIRST,
            Whom::Everybody => true,
        };
        sees && is_it && (how.for_ends() || !one.over)
    };
    let meant: Vec<_> = all.iter().filter(meant).collect();
    let ended = meant.iter().find(|one| one.over).map(|one| one.pid);
    let got = first.children.with(at, |row, _| {
        let whom = Means::new(whom, || Group::made_by(Pid::FIRST));
        let wants = Wants { whom, how };
        row.ready(&wants).then(|| row.take(&wants))
    });
    let what = std::format!("{wants:?} with {all:?}");
    match (ended, got) {
        (Some(one), Some(Got::Child(got, status))) => {
            assert_eq!((got, status), (one, end_of(one)), "whom it gets: {what}");
            (!how.only_looks()).then_some(one)
        }
        (None, Some(Got::Nobody)) => {
            assert!(meant.is_empty(), "it hears that nobody is there: {what}");
            None
        }
        (None, Some(Got::NotYet)) => {
            assert!(
                how.at_once() && !meant.is_empty(),
                "it hears \"not yet\": {what}"
            );
            None
        }
        (None, None) => {
            assert!(
                !how.at_once() && !meant.is_empty(),
                "it goes on waiting: {what}"
            );
            None
        }
        (Some(_), _) => panic!("a child has ended, and it doesn't hear of that: {what}"),
        (None, Some(Got::Child(got, _))) => panic!("it gets {got:?}: {what}"),
    }
}
/// `who` wants this done with SIGCHLD from now on.
fn leaves_behind(at: &mut At<'_, Top>, who: &Member<Fake>, remains: Remains) {
    let handler = match remains {
        Remains::Status => SigAction::DEFAULT,
        Remains::Nothing => SigAction::IGNORE,
    };
    let new = SigAction {
        handler,
        ..SigAction::NONE
    };
    who.signals.wants(at, Signal::SIGCHLD, new);
}
/// A process 1, and a parent in its middle. What each sees when SIGCHLD is ignored, as #4694 has it from real Linux (facts 5 to 8).
#[test]
fn ignored_children_leave_nothing() {
    alone("family::tests::ignored_children_leave_nothing", || {
        first_process(|at, first| {
            let ends = |at: &mut At<'_, Top>, child: &Member<Fake>| {
                child.leaves(&mut at.lend(), end_of(child.pid))
            };
            let hears = |at: &mut At<'_, Top>, who: &Member<Fake>, wants: Wants<Means>| {
                who.children
                    .with(at, |all, _| all.ready(&wants).then(|| all.take(&wants)))
            };
            let is_there =
                |at: &mut At<'_, Top>, child: &Member<Fake>| taken(at, first).contains(&child.pid);
            // It counts when the child ends. What has ended before stays.
            let [early, late, last] = [(); 3].map(|_| has_a_child(at, first));
            ends(at, &early);
            leaves_behind(at, first, Remains::Nothing);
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
                matches!(got, Some(Got::Child(pid, _)) if pid == early.pid),
                "one that ended before"
            );
            first.forgets(at, early.pid);
            assert!(hears(at, first, anybody()).is_none(), "one still lives");
            // Not when the child is made.
            leaves_behind(at, first, Remains::Status);
            ends(at, &last);
            let got = hears(at, first, anybody());
            assert!(
                matches!(got, Some(Got::Child(pid, _)) if pid == last.pid),
                "no longer ignored"
            );
            first.forgets(at, last.pid);
            // Only for a child that sends SIGCHLD.
            leaves_behind(at, first, Remains::Nothing);
            let silent = has_a_child_that_sends(at, first, None);
            ends(at, &silent);
            let all = wants(Whom::Everybody, 1 << 30);
            let got = hears(at, first, all);
            assert!(
                matches!(got, Some(Got::Child(pid, _)) if pid == silent.pid),
                "one that sends no SIGCHLD"
            );
            first.forgets(at, silent.pid);
            // A child has its parent's setting, and an orphan that has ended goes as soon as process 1 would get it.
            let parent = has_a_child(at, first);
            let remains = parent.family.known.with(at, |_, at| {
                (parent.signals).hears_of_a_child(at, None, |_, remains| remains)
            });
            assert_eq!(remains, Remains::Nothing, "what a child has of its parent");
            leaves_behind(at, &parent, Remains::Status);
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
            before.leaves(&mut at.lend(), end_of(before.pid));
            let own = parent.children.with(at, |all, _| all.take(&anybody()));
            assert!(matches!(own, Got::Nobody), "its first parent's plain wait");
            parent.leaves(&mut at.lend(), end_of(parent.pid));
            after.leaves(&mut at.lend(), end_of(after.pid));
            gets_all(at, first, &[parent.pid, before.pid, after.pid]);
            assert_eq!(taken(at, first), []);
        })
    })
}

/// Somebody in a plain list, which has the rules of setpgid(2) and setsid(2) as real Linux has them (6.12, x86-64). It is so short
/// that anybody can compare the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct One {
    pid: u32,
    parent: u32,
    group: u32,
    session: u32,
    over: bool,
}
#[derive(Default)]
struct Plainly(Vec<One>);
impl Plainly {
    fn get(&self, pid: u32) -> Option<&One> {
        self.0.iter().find(|one| one.pid == pid)
    }
    fn setpgid(&mut self, me: u32, who: u32, group: u32) -> Result<(), Stays> {
        let session = self.get(me).expect("whoever asks").session;
        let its = self.get(who).filter(|its| who == me || its.parent == me);
        let its = *its.ok_or(Stays::NotMine)?;
        let there = |one: &One| (one.group, one.session) == (group, session);
        let good = group == who || self.0.iter().any(there);
        if its.session != session || its.session == who || !good {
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
/// Processes fork, end, wait for each other, and move themselves and others to any group and to sessions of their own. After each step
/// everybody is where a plain list has them, and so is every number that nobody else may have.
#[test]
fn groups_and_sessions() {
    const ROUNDS: usize = if cfg!(miri) { 2 } else { 400 };
    const STEPS: usize = 60;
    alone("family::tests::groups_and_sessions", || {
        first_process_of_each(ROUNDS, |round, at, first| {
            let mut mixed = Mixed(round as u32);
            let mut plain = Plainly(
                [(1, 0)]
                    .map(|(pid, parent)| One {
                        pid,
                        parent,
                        group: 1,
                        session: 1,
                        over: false,
                    })
                    .to_vec(),
            );
            let mut members = [first.clone()].to_vec();
            for _ in 0..STEPS {
                let me = members[mixed.below(members.len() as u32) as usize].clone();
                let my = *plain.get(me.pid.get()).expect("it lives");
                // Somebody or nobody. Low numbers are given out again and again.
                let mut any = || 1 + mixed.below(9);
                let (who, group) = (any(), any());
                match mixed.below(8) {
                    0 | 1 if plain.0.len() < 7 => {
                        first
                            .family
                            .known
                            .with(at, |known, _| known.last = Pid::FIRST);
                        let child = has_a_child(at, &me);
                        let taken = plain.numbers();
                        let free = (2..).find(|n| !taken.contains(&pid(*n)));
                        assert_eq!(
                            Some(child.pid.get()),
                            free,
                            "the lowest number that is free"
                        );
                        let (pid, parent) = (child.pid.get(), my.pid);
                        plain.0.push(One { pid, parent, ..my });
                        members.push(child)
                    }
                    2 if my.pid != 1 => {
                        me.leaves(&mut at.lend(), end_of(me.pid));
                        members.retain(|one| one.pid != me.pid);
                        for one in &mut plain.0 {
                            one.over |= one.pid == my.pid;
                            if one.parent == my.pid {
                                one.parent = 1
                            }
                        }
                    }
                    3 => {
                        let its = |one: &&One| one.parent == my.pid && one.over;
                        if let Some(gone) = plain.0.iter().find(its).copied() {
                            let gone = pid(gone.pid);
                            let got = me.children.with(at, |all, _| all.take(&just(gone)));
                            assert!(matches!(got, Got::Child(pid, _) if pid == gone));
                            me.forgets(at, gone);
                            plain.0.retain(|one| one.pid != gone.get())
                        }
                    }
                    4 => {
                        let says = me.begins_a_session(at);
                        assert_eq!(says, plain.setsid(my.pid), "what setsid says to {my:?}")
                    }
                    _ => {
                        let to = ToGroup {
                            who: Tid::new(who).filter(|_| who != my.pid),
                            group: Some(Group::made_by(pid(group))).filter(|_| group != who),
                        };
                        let before = plain.0.clone();
                        let says = me.moves(at, to);
                        let want = plain.setpgid(my.pid, who, group);
                        assert_eq!(
                            says, want,
                            "what setpgid says to {my:?}: {who} to {group}, with {before:?}"
                        )
                    }
                }
                is_as_plain(at, &members, &plain);
            }
            for one in members.iter().skip(1) {
                one.leaves(&mut at.lend(), end_of(one.pid))
            }
            // They have all been left to process 1 meanwhile.
            while let Some(gone) = plain.0.get(1).map(|one| pid(one.pid)) {
                let _ = first.children.with(at, |all, _| all.take(&just(gone)));
                first.forgets(at, gone);
                plain.0.remove(1);
                assert_eq!(taken(at, first), plain.numbers(), "whose number is taken")
            }
            assert_eq!(taken(at, first), [], "whose number is taken in the end");
        })
    })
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
            let how = WaitOptions::from_arg(0).expect("no flags");
            let whom = Means::Group(group(number));
            let has = |all: &mut Children<Fake>, _: &mut At<'_, _>| all.has(&Wants { whom, how });
            let has = me.children.with(at, has);
            let want = want.iter().any(|one| one.parent == mine.pid);
            assert_eq!(
                has, want,
                "whether {mine:?} has a child in group {number}: {all:?}"
            )
        }
    }
}
