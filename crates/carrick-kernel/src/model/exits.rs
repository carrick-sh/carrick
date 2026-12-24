//! An exit beside a fork, an exec, an exit or a wait of a relative (`SLICE2.md` 5, meetings 14 and 25).
//!
//! A whole exit takes locks dozens of times, mostly to give memory back, and two of them have far too many orders. So the scenarios
//! first let their processes run to the end, one after the other, and put only one part of it off: `Member::leaves`, in which the
//! family hears of it. Then each does that part on a CPU of its own, beside process 1, and nothing else is in the way.
//!
//! Even so there are too many. Most scenarios try all orders with up to one or two forced switches. With three, and a lock for each
//! gate, all but [`two_parents`] were tried once, by hand. Only an exec beside its parent's end has few enough for all orders.
use super::{
    family::{Its, Leaves, Program, add, launch, leaves_with, member, put_off},
    linux_family::{Got, Stays},
    machine::{
        beside, join_all, join_the_last, kernel, nothing_is_left, reach, run_all, run_the_first,
        run_the_last, start, wait_for,
    },
    platform::{Loom, top, whole},
};
use crate::Cx;
use carrick_linux_abi::{
    ExitCode, FromArg, Pid, Status, Tid, ToGroup, WaitOptions, WaitidOptions, Whom,
};
use std::any::Any;

scenarios! {
    a_wait_beside_a_parent_and_its_child = a_parent_and_its_child::<Anybody, ONE>, Some(2), Some(2);
    a_wait_for_a_parent_and_then_its_child = a_parent_and_its_child::<ByNumber, ONE>, Some(2), Some(2);
    a_wait_beside_two_parents = two_parents::<ONE>, Some(2), Some(1);
    a_fork_beside_orphans = a_fork_beside_orphans::<ONE>, Some(2), Some(2);
    what_one_has_seen_is_so_for_all = what_one_has_seen::<ONE>, Some(2), Some(2);
    an_exec_beside_the_parents_end = an_exec_beside_the_parents_end::<ONE>, None, None;
    process_1_ends_beside_a_parent = process_1_ends_beside_a_parent::<ONE>, Some(2), Some(2);
}

type Cpu<'a, 'b, const ONE: bool> = &'a mut Cx<'b, Loom<ONE>>;
fn pid(number: u32) -> Pid {
    Pid::new(number).expect("a number")
}
/// Each ends with its own number.
fn has_ended(number: u32) -> Got {
    let code = ExitCode::new(number).expect("a code");
    Got::Child(pid(number), Status::Exited(code))
}
/// As `wait4` waits without any options.
fn usual() -> WaitOptions {
    WaitOptions::from_arg(0).expect("no option")
}
/// `WNOHANG`
fn at_once() -> WaitOptions {
    WaitOptions::from_arg(1).expect("a good one")
}
/// `WNOWAIT` and `WEXITED`
fn only_looks() -> WaitOptions {
    let WaitidOptions(how) = WaitidOptions::from_arg(1 << 24 | 4).expect("good ones");
    how
}
/// Process 1 waits for anybody, and hears of one that has ended with its own number.
fn hears<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) -> u32 {
    let got = its.waits(cx, Whom::Everybody, usual());
    let Got::Child(who, _) = got else {
        panic!("a child is there, and its parent hears of nobody")
    };
    assert_eq!(got, has_ended(who.get()), "how it has ended");
    who.get()
}
fn everybody_was_heard_of<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    let nobody = its.waits(cx, Whom::Everybody, usual());
    assert_eq!(nobody, Got::Nobody, "everybody has been waited for");
}

/// Runs `first` as process 1, to its end and to everybody else's.
fn runs<const ONE: bool>(first: Program<Loom<ONE>>) {
    start::<ONE>(add);
    let first = launch(kernel::<ONE>(), first);
    run_the_first::<ONE>();
    join_all::<ONE>();
    run_all::<ONE>();
    drop(first);
    nothing_is_left::<ONE>()
}
/// Whoever has started runs to the end on another CPU, and everybody whom it starts. Each has only its family still to leave.
fn all_but_leave<const ONE: bool>() -> Vec<Leaves> {
    put_off(|| {
        beside::<ONE>(run_all::<ONE>);
        join_the_last::<ONE>()
    })
}
/// Here and now.
fn leaves(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    now(&mut top().lend());
    rest
}
/// On a CPU of its own. What comes back has to stay until that one has stopped, or it would have all of that to give back too.
#[must_use]
fn leaves_beside<const ONE: bool>(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    beside::<ONE>(move || now(&mut top().lend()));
    rest
}

/// How process 1 waits for its child 2, and for 3, which that one leaves it.
trait Asks {
    /// In the end, everybody else has gone.
    fn hears_of_both<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>);
}
/// For anybody. Once beside them, and then again.
struct Anybody;
impl Asks for Anybody {
    fn hears_of_both<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
        assert_eq!(hears(cx, its), 2, "whom it hears of first");
        join_all::<ONE>();
        assert_eq!(hears(cx, its), 3, "whom it hears of then")
    }
}
/// For its own child, and then at once for the other one.
struct ByNumber;
impl Asks for ByNumber {
    fn hears_of_both<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
        for number in [2, 3] {
            let got = its.waits(cx, Whom::One(pid(number)), usual());
            assert_eq!(got, has_ended(number), "a wait for just one")
        }
        join_all::<ONE>()
    }
}
/// Process 1 waits while its child 2 ends, and that one's child 3 too. By the time that it hears of 2, 3 is its child. So it hears of
/// both, in this order, and then that nobody is left.
fn a_parent_and_its_child<W: Asks, const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let rest: Vec<_> = (all_but_leave::<ONE>().into_iter())
            .map(leaves_beside::<ONE>)
            .collect();
        W::hears_of_both(cx, its);
        everybody_was_heard_of(cx, its);
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// Two children of process 1 end, 2 and 3, each with a child that has ended already, 4 and 5. Process 1 hears of each once, and of
/// each parent before its child.
fn two_parents<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 4));
            leaves_with(cx, 2)
        });
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 5));
            leaves_with(cx, 3)
        });
        let mut parents = all_but_leave::<ONE>();
        parents.split_off(2).into_iter().map(leaves).for_each(drop);
        let rest: Vec<_> = (parents.into_iter()).map(leaves_beside::<ONE>).collect();
        let mut heard = vec![hears(cx, its)];
        join_all::<ONE>();
        heard.extend((0..3).map(|_| hears(cx, its)));
        everybody_was_heard_of(cx, its);
        let place = |who| heard.iter().position(|one| *one == who);
        for (parent, child) in [(2, 4), (3, 5)] {
            assert!(
                place(parent) < place(child),
                "an orphan comes before its parent"
            )
        }
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// Process 1 forks 4 while its child 2 ends and leaves it 3, which has ended already. If 2 is still there after the fork, 4 was
/// process 1's child before 3 was. So a wait gets it before that one.
fn a_fork_beside_orphans<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<ONE>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        let child = its.fork(cx, |cx, _| leaves_with(cx, 4));
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<ONE>).collect();
        its.commit(&mut cx.at, child)
            .expect("nobody ends process 1");
        let still_there = its.sees(cx, pid(2)) == Got::NotYet;
        join_all::<ONE>();
        drop(rest);
        beside::<ONE>(run_all::<ONE>);
        join_all::<ONE>();
        let heard = [(); 3].map(|()| hears(cx, its));
        everybody_was_heard_of(cx, its);
        let (fork_first, fork_last) = ([2, 4, 3], [2, 3, 4]);
        assert!(
            heard == fork_first || heard == fork_last && !still_there,
            "a fork before the parent's end, and a wait gets {heard:?}"
        );
        leaves_with(cx, 0)
    })
}
/// 3 ends, and leaves process 1 its child 4, which has ended already. Process 1 sees that one, and says so to 2, which is 3's parent.
/// So 2 can't hear that 3 is still there.
///
/// Only with a lock for each gate can that go wrong: process 1's gate opens before 2's hears of anything.
fn what_one_has_seen<const ONE: bool>() {
    const HAS_FORKED: u32 = 1;
    const HAS_SEEN: u32 = 2;
    const ALL_DONE: u32 = 3;
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, _| leaves_with(cx, 4));
                leaves_with(cx, 3)
            });
            reach::<ONE>(HAS_FORKED);
            wait_for::<ONE>(HAS_SEEN);
            let got = its.waits(cx, Whom::One(pid(3)), at_once());
            assert_eq!(
                got,
                has_ended(3),
                "what its parent hears, and process 1 has seen its child"
            );
            wait_for::<ONE>(ALL_DONE);
            leaves_with(cx, 2)
        });
        beside::<ONE>(run_the_last::<ONE>);
        wait_for::<ONE>(HAS_FORKED);
        let mut parent = all_but_leave::<ONE>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<ONE>).collect();
        let got = its.waits(cx, Whom::Everybody, only_looks());
        assert_eq!(got, has_ended(4), "whom process 1 sees");
        reach::<ONE>(HAS_SEEN);
        join_the_last::<ONE>();
        drop(rest);
        reach::<ONE>(ALL_DONE);
        join_all::<ONE>();
        assert_eq!(
            [(); 2].map(|()| hears(cx, its)),
            [2, 4],
            "whom process 1 hears of"
        );
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}
/// 2 ends while its child 3 becomes another program. Whoever of the two is 3's parent then knows that, and process 1 is in the end. So
/// it can't move 3 to another group.
///
/// To its family, whoever hasn't left yet is still there. So 3 has ended here, and does that all the same.
fn an_exec_beside_the_parents_end<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<ONE>();
        let child = parent.split_off(1);
        let its_child = member(its.member(), pid(3));
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<ONE>).collect();
        its_child.begins_again(&mut cx.at);
        join_all::<ONE>();
        let to = ToGroup {
            who: Some(Tid::first_of(pid(3))),
            group: None,
        };
        let said = its.member().moves(&mut cx.at, to);
        assert_eq!(said, Err(Stays::IsAnother), "what process 1 hears of 3");
        drop((rest, its_child));
        child.into_iter().map(leaves).for_each(drop);
        assert_eq!([(); 2].map(|()| hears(cx, its)), [2, 3], "whom it hears of");
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}

/// Process 1 ends while its child 2 leaves it 3, which has ended already. Process 1 gives that one away with its own children, or it
/// has left before and never gets it. Either way nobody has a number after that.
fn process_1_ends_beside_a_parent<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<ONE>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        (parent.into_iter())
            .map(leaves_beside::<ONE>)
            .for_each(drop);
        leaves_with(cx, 0)
    })
}
