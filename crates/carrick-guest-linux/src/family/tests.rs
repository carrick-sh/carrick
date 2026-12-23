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
use carrick_mem::Bytes;
use std::{sync::LazyLock, vec::Vec};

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
            assert_eq!(failed, 3, "places where a family needs memory");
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
