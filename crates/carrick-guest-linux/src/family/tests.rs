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
use carrick_linux_abi::{ExitCode, Status};
use carrick_mem::Bytes;
use std::{iter, sync::LazyLock, vec::Vec};

/// The first process of a new family gets this machine for itself. In the end nobody is left.
fn first_process(test: impl Fn(&mut At<'_, Top>, &Ref<Member<Fake>>) + Sync) {
    static ALL: LazyLock<Families<Fake>> = LazyLock::new(Families::new);
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, _| {
        let first = ALL.first(at).expect("memory");
        Member::begins(&first, at);
        test(at, &first);
        Member::never_ran(&first, &mut at.lend());
        drop(first);
        own_errands(&mut at.lend());
        assert_eq!((ALL.members.live(), ALL.families.live()), (0, 0));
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
/// Two parents' rows beside two plain lists. All that the first one has goes to the second one, some of it over and some not,
/// and then the second one waits for all.
///
/// The first round is what real Linux did with these very numbers (6.12, x86-64): process 1 had 304 and 302, and got the
/// four of a parent that had made them just when the numbers began again. Then it made 303, and all ended. It got them as
/// they stand here.
#[test]
fn a_row_keeps_its_order() {
    const ROUNDS: u32 = if cfg!(miri) { 5 } else { 500 };
    alone("family::tests::a_row_keeps_its_order", || {
        first_process(|at, _| {
            let mut seed = 1u32;
            let mut any = |below: usize| {
                // From Knuth: a full period, and its high bits are good enough.
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 16) as usize % below
            };
            for round in 0..ROUNDS {
                let mut mixed = |mut all: Vec<Pid>| {
                    (1..all.len()).for_each(|n| all.swap(n, any(n + 1)));
                    all
                };
                // The heir's own, then the orphans, and then those that the heir gets later.
                let linuxs = [304, 302, 4_194_302, 4_194_303, 300, 301, 303];
                let (all, from, to) = if round == 0 {
                    (linuxs.map(pid).to_vec(), 2, 6)
                } else {
                    let all = mixed((2..42).map(pid).collect());
                    (all, round as usize % 9, 9 + round as usize % 31)
                };
                let (mut parent, mut heir) = (Children::<Fake>::new(), Children::<Fake>::new());
                let mut comes = |to: &mut Children<Fake>, who: &[Pid]| {
                    for &pid in who {
                        to.gets(Place::new(at).expect("memory"), pid, Life::Lives)
                    }
                };
                comes(&mut heir, &all[..from]);
                comes(&mut parent, &all[from..to]);
                // Half of the orphans are over before they move.
                let ends = mixed(all[from..to].to_vec());
                let (early, _) = ends.split_at(ends.len() / 2);
                early.iter().for_each(|&one| parent.ends(one, end_of(one)));
                while let Some((pid, place, life)) = parent.loses_one() {
                    heir.gets(place, pid, life)
                }
                assert!(!parent.has(Who::Any), "somebody stays behind");
                comes(&mut heir, &all[to..]);
                for one in mixed(all.clone()) {
                    if !early.contains(&one) {
                        assert!(heir.has(Who::One(one)) && heir.over(Who::One(one)).is_none());
                        heir.ends(one, end_of(one))
                    }
                }
                for one in &all {
                    let (got, how) = heir.over(Who::Any).expect("all have ended");
                    assert_eq!(got, *one, "whom a wait takes, round {round}: {all:?}");
                    assert_eq!(how, end_of(got));
                    assert_eq!(heir.over(Who::One(got)).map(|(pid, _)| pid), Some(got));
                    assert!(heir.loses(got).is_some());
                    assert!(!heir.has(Who::One(got)))
                }
                assert!(!heir.has(Who::Any));
                own_errands(&mut at.lend())
            }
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
