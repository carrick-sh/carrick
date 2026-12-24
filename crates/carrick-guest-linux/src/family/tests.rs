//! On the fake CPU, without a kernel. Nobody forks here: each child gives its number back, or keeps it as if it were still to
//! come.
extern crate std;

use super::*;
use carrick_arch::PAGE;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::own_errands,
};
use carrick_linux_abi::{ExitCode, Group, Status};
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
fn end_of(pid: Pid) -> WaitStatus {
    let code = ExitCode::new(pid.get() & 0xff).expect("it's small");
    Status::Exited(code).into()
}
/// `first` waits for any child, and gets them all, in this order. Each has ended.
fn gets_all(at: &mut At<'_, Top>, first: &Member<Fake>, row: &[Pid]) {
    for (n, one) in row.iter().enumerate() {
        let look = |all: &mut Children<Fake>, _: &mut At<'_, _>| {
            assert!(all.ready(&Who::Any) && all.ready(&Who::One(*one)));
            all.take(&Who::Any)
        };
        match first.children.with(at, look) {
            Got::Child(got, how) => {
                assert_eq!(got, *one, "whom a wait takes, number {n} of {row:?}");
                assert_eq!(how, end_of(got))
            }
            Got::Nobody => panic!("nobody is there, and it should be {one:?}"),
        }
        first.forgets(at, *one)
    }
    let nobody = first.children.with(at, |all, _| all.take(&Who::Any));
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
            let mut seed = round as u32;
            let mut mixed = |mut all: Vec<Pid>| {
                for n in 1..all.len() {
                    // From Knuth: a full period, and its high bits are good enough.
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    all.swap(n, (seed >> 16) as usize % (n + 1))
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
    let child = parent.expects(at).ok().expect("memory");
    let Unborn { member, place } = child;
    parent.family.known.with(at, |known, at| {
        (parent.children).with(at, |all, _| all.gets(place, member.pid, Life::Lives));
        known.begins(member.clone(), Some(parent.pid))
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
            assert!(!one_hold(at) && !ready(at, Who::Any));
            row.push(has_a_child(at, first));
            assert!(!ready(at, Who::One(row[1].pid)), "an orphan that has moved");
            assert!(!ready(at, Who::One(pid(4_000))), "nobody");
            while !one_hold(at) {}
            let last = row.last().expect("the one just now");
            last.leaves(&mut at.lend(), end_of(last.pid));
            let row: Vec<_> = row.iter().map(|one| one.pid).collect();
            gets_all(at, first, &row);
            assert_eq!(taken(at, first), [])
        })
    })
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
                    let child = with_few(at, (size, few), |at| first.expects(at));
                    match child {
                        Ok(child) => {
                            first.never_comes(at, child);
                            break;
                        }
                        Err(NoChild::NoMemory) => failed += 1,
                        Err(NoChild::NoNumber) => panic!("there are numbers"),
                    }
                    assert_eq!(taken(at, first), [], "a child that never was has a number");
                }
            }
            assert_eq!(failed, 4, "places where a family needs memory");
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
            let next = |at: &mut At<'_, Top>| first.expects(at).ok().expect("a number");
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
            let comes = first.expects(at).ok().expect("a number");
            let found = |at: &mut At<'_, Top>, me: &Member<Fake>, whom: Whom| {
                let (mut lives, mut left) = (Vec::new(), Vec::new());
                let anybody = me.means(at, whom, |_, pid, found| match found {
                    Found::Lives(member) => {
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
            let _ = first
                .children
                .with(at, |all, _| all.take(&Who::One(over.pid)));
            for one in [child, parent] {
                one.leaves(&mut at.lend(), end_of(one.pid));
            }
            for one in [4, 2] {
                let _ = first
                    .children
                    .with(at, |all, _| all.take(&Who::One(pid(one))));
                first.forgets(at, pid(one))
            }
            assert_eq!(taken(at, first), []);
        })
    })
}
