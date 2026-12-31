//! An exit beside a fork, an exec, an exit or a wait of a relative (`SLICE2.md` 5, meetings 14 and 25).
//!
//! A whole exit takes locks dozens of times, mostly to give memory back, and two of them have far too many orders. So the scenarios
//! first let their processes run to the end, one after the other, and put only one part of it off: `Member::leaves`, in which the
//! family hears of it. Then each does that part on a CPU of its own, beside process 1, and nothing else is in the way.
//!
//! Even so there are too many. Most scenarios try all orders with up to one or two forced switches. With three, and a lock for each
//! gate, all but [`two_parents`] were tried once, by hand. Only an exec beside its parent's end has few enough for all orders.
use super::{
    about::Stage,
    family::{
        Its, Leaves, Program, all_but_leave, holds_back, leaves_now as leaves, leaves_with, runs,
        used_by, usual, waits_as, waits_by, who_is,
    },
    linux_family::{Called, Got, Member, Opened, Stays},
    machine::{beside, join_all, join_the_last, reach, run_all, run_the_last, wait_for},
    platform::{Loom, top, whole},
    signal::Nth,
};
use crate::{
    Cx, Spent,
    shown::{Says, Watching},
};
use carrick_linux_abi::{
    AtItsParentsEnd, ExitCode, FromArg, MaskChange, Orphans, Pid, SigAction, Signal, SignalSet,
    Status, Tid, ToGroup, WaitOptions, WaitidOptions, Whom,
};
use carrick_mem::Ref;
use carrick_sync::{Until, Watched, wait_any};
use std::{
    any::Any,
    cell::RefCell,
    pin::{Pin, pin},
};

scenarios! {
    a_wait_beside_a_parent_and_its_child = a_parent_and_its_child::<Anybody, SHIPS>, Some(2), Some(2);
    a_wait_for_a_parent_and_then_its_child = a_parent_and_its_child::<ByNumber, SHIPS>, Some(2), Some(2);
    a_wait_beside_two_parents = two_parents::<SHIPS>, Some(2), Some(1);
    a_move_beside_a_wait = a_move_beside_a_wait::<SHIPS>, Some(3), Some(3);
    two_wait_for_one = two_wait_for_one::<SHIPS>, Some(2), Some(2);
    a_fork_beside_orphans = a_fork_beside_orphans::<SHIPS>, Some(2), Some(2);
    what_one_has_seen_is_so_for_all = what_one_has_seen::<SHIPS>, Some(2), Some(2);
    an_exec_beside_the_parents_end = an_exec_beside_the_parents_end::<SHIPS>, None, None;
    process_1_ends_beside_a_parent = process_1_ends_beside_a_parent::<SHIPS>, Some(2), Some(2);
    whoever_has_its_signal_asks_for_its_parent = a_signal_beside_its_parent::<ItsParent, SHIPS>, Some(2), Some(2);
    whoever_knows_of_a_signal_waits_for_the_parent = a_signal_beside_its_parent::<TheParent, SHIPS>, Some(2), Some(2);
    whoever_knows_of_a_signal_waits_for_the_orphan = a_signal_beside_its_parent::<TheOrphan, SHIPS>, Some(2), Some(2);
    a_child_dies_of_its_parents_end = a_child_ends_because_its_parent_has::<false, SHIPS>, Some(2), Some(2);
    a_child_kills_another_at_their_parents_end = a_child_ends_because_its_parent_has::<true, SHIPS>, Some(2), Some(2);
    a_child_that_asks_for_a_signal = a_child_that_asks::<SHIPS>, Some(2), Some(2);
    a_child_that_wants_no_signal_any_more = a_child_that_wants_none::<SHIPS>, Some(2), Some(2);
    one_begins_to_want_orphans = one_begins_to_want_orphans::<SHIPS>, Some(2), Some(2);
    one_wishes_and_another_one_no_more = one_wishes_and_another_one_no_more::<SHIPS>, Some(2), Some(2);
    a_group_signal_beside_an_end = a_group_signal_beside_an_end::<SHIPS>, Some(2), Some(2);
    the_parent_and_the_heir_are_two_and_the_parent_waits = the_parent_and_the_heir_are_two::<true, SHIPS>, Some(2), Some(2);
    two_threads_wait_beside_two_ends = two_threads_wait::<2, SHIPS>, Some(1), Some(1);
    two_threads_wait_beside_one_end = two_threads_wait::<1, SHIPS>, Some(2), Some(2);
    a_thread_waits_beside_anothers_end = a_thread_waits_beside_anothers_end::<true, SHIPS>, Some(2), Some(2);
    the_oldest_waits_beside_anothers_end = a_thread_waits_beside_anothers_end::<false, SHIPS>, Some(2), Some(2);
    a_thread_waits_beside_two_that_leave = a_thread_waits_beside_two_that_leave::<SHIPS>, Some(2), Some(2);
    a_wish_beside_a_thread_that_leaves = a_wish_beside_a_thread_that_leaves::<SHIPS>, Some(2), Some(2);
    the_oldest_waits_beside_two_that_leave = the_oldest_waits_beside_two_that_leave::<SHIPS>, Some(1), Some(1);
    the_parent_and_the_heir_are_two_and_the_heir_waits = the_parent_and_the_heir_are_two::<false, SHIPS>, Some(2), Some(2);
    whoever_sees_an_end_can_wait = whoever_sees_an_end_can_wait::<SHIPS>, Some(2), Some(2);
    whoever_opens_it_as_it_ends = whoever_opens_it_as_it_ends::<SHIPS>, Some(2), Some(2);
    two_open_it_at_once = two_open_it_at_once::<SHIPS>, Some(2), Some(2);
    whoever_sees_that_it_has_gone = whoever_sees_that_it_has_gone::<SHIPS>, Some(2), Some(2);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
fn pid(number: u32) -> Pid {
    Pid::new(number).expect("a number")
}
/// Each ends with its own number.
pub fn has_ended(number: u32) -> Got {
    let code = ExitCode::new(number).expect("a code");
    Got::Child(
        pid(number),
        Status::Exited(code).into(),
        used_by(pid(number)),
    )
}
/// `WNOHANG`
pub fn at_once() -> WaitOptions {
    WaitOptions::from_arg(1).expect("a good one")
}
/// `WNOWAIT` and `WEXITED`
fn only_looks() -> WaitOptions {
    let WaitidOptions(how) = WaitidOptions::from_arg(1 << 24 | 4).expect("good ones");
    how
}
/// Process 1 waits for anybody, and hears of one that has ended with its own number.
fn hears<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) -> u32 {
    let got = its.waits(cx, Whom::Everybody, usual());
    let Got::Child(who, how, spent) = got else {
        panic!("a child is there, and its parent hears of nobody")
    };
    let code = ExitCode::new(who.get()).expect("a code");
    assert_eq!(how, Status::Exited(code).into(), "how it has ended");
    // It may have waited for children of its own, and those are in there too.
    let has = |spent: Spent| spent.usage.faults.0;
    let its_own = has(used_by(who));
    assert_eq!(has(spent) & its_own, its_own, "what it has used");
    who.get()
}
fn everybody_was_heard_of<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    let nobody = its.waits(cx, Whom::Everybody, usual());
    assert_eq!(nobody, Got::Nobody, "everybody has been waited for");
}

/// On a CPU of its own. What comes back has to stay until that one has stopped, or it would have all of that to give back too.
#[must_use]
pub fn leaves_beside<const SHIPS: bool>(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    beside::<SHIPS>(move || now(&mut top().lend()));
    rest
}

/// How process 1 waits for its child 2, and for 3, which that one leaves it.
trait Asks {
    /// In the end, everybody else has gone.
    fn hears_of_both<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>);
}
/// For anybody. Once beside them, and then again.
struct Anybody;
impl Asks for Anybody {
    fn hears_of_both<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        assert_eq!(hears(cx, its), 2, "whom it hears of first");
        join_all::<SHIPS>();
        assert_eq!(hears(cx, its), 3, "whom it hears of then")
    }
}
/// For its own child, and then at once for the other one.
struct ByNumber;
impl Asks for ByNumber {
    fn hears_of_both<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        for number in [2, 3] {
            let got = its.waits(cx, Whom::One(pid(number)), usual());
            assert_eq!(got, has_ended(number), "a wait for just one")
        }
        join_all::<SHIPS>()
    }
}
/// Process 1 waits while its child 2 ends, and that one's child 3 too. By the time that it hears of 2, 3 is its child. So it hears of
/// both, in this order, and then that nobody is left.
fn a_parent_and_its_child<W: Asks, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let rest: Vec<_> = (all_but_leave::<SHIPS>().into_iter())
            .map(leaves_beside::<SHIPS>)
            .collect();
        W::hears_of_both(cx, its);
        everybody_was_heard_of(cx, its);
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// Two threads of process 1 wait for its child 2 at the same moment. One of them gets it, and what it has used counts once. A process has
/// only one thread in this model, so the second one is child 3's, and waits for its parent. How it ends says what it got.
fn two_wait_for_one<const SHIPS: bool>() {
    const HAS_IT: u32 = 1;
    const HAS_NOBODY: u32 = 0;
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        beside::<SHIPS>(run_all::<SHIPS>);
        join_all::<SHIPS>();
        its.forks(cx, |cx, its| {
            let parent = who_is(its.member(), pid(1));
            let got = waits_as(&parent, cx, Whom::One(pid(2)), at_once());
            leaves_with(
                cx,
                if got == has_ended(2) {
                    HAS_IT
                } else {
                    HAS_NOBODY
                },
            )
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        let got = its.waits(cx, Whom::One(pid(2)), at_once());
        join_all::<SHIPS>();
        let counts = its.member().waited_for(&mut cx.at);
        assert_eq!(
            counts,
            used_by(pid(2)),
            "what one child has used counts once"
        );
        let theirs = if got == has_ended(2) {
            HAS_NOBODY
        } else {
            HAS_IT
        };
        let code = ExitCode::new(theirs).expect("a code");
        assert_eq!(
            its.waits(cx, Whom::Everybody, usual()),
            Got::Child(pid(3), Status::Exited(code).into(), used_by(pid(3))),
            "one of the two gets it"
        );
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}
/// Process 1 moves its child 2, which has ended, to a group of its own, while another thread of process 1 waits for 2. As above, that thread is
/// child 3's.
fn a_move_beside_a_wait<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        beside::<SHIPS>(run_all::<SHIPS>);
        join_all::<SHIPS>();
        its.forks(cx, |cx, its| {
            let parent = who_is(its.member(), pid(1));
            let got = waits_as(&parent, cx, Whom::One(pid(2)), at_once());
            assert_eq!(got, has_ended(2), "nobody else waits for it");
            leaves_with(cx, 0)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        let to = ToGroup {
            who: Some(Tid::first_of(pid(2))),
            group: None,
        };
        let said = its.member().moves(&mut cx.at, to);
        assert!(matches!(said, Ok(()) | Err(Stays::NotMine)), "{said:?}");
        join_all::<SHIPS>();
        let Got::Child(who, ..) = its.waits(cx, Whom::Everybody, usual()) else {
            panic!("3 is there")
        };
        assert_eq!(who, pid(3));
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}
/// Two children of process 1 end, 2 and 3, each with a child that has ended already, 4 and 5. Process 1 hears of each once, and of
/// each parent before its child.
fn two_parents<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 4));
            leaves_with(cx, 2)
        });
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 5));
            leaves_with(cx, 3)
        });
        let mut parents = all_but_leave::<SHIPS>();
        parents.split_off(2).into_iter().map(leaves).for_each(drop);
        let rest: Vec<_> = (parents.into_iter()).map(leaves_beside::<SHIPS>).collect();
        let mut heard = vec![hears(cx, its)];
        join_all::<SHIPS>();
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
///
/// Process 1 doesn't ask for 2 to know that. Whoever asks helps it to its end. But if 2 had ended, there would be a signal.
fn a_fork_beside_orphans<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<SHIPS>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        let child = its.fork(cx, |cx, _| leaves_with(cx, 4));
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<SHIPS>).collect();
        its.commit(&mut cx.at, child)
            .expect("nobody ends process 1");
        let still_there = !its
            .member()
            .signals
            .waiting(&mut cx.at, Nth::FIRST)
            .has(Signal::SIGCHLD);
        join_all::<SHIPS>();
        drop(rest);
        beside::<SHIPS>(run_all::<SHIPS>);
        join_all::<SHIPS>();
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
fn what_one_has_seen<const SHIPS: bool>() {
    const HAS_FORKED: u32 = 1;
    const HAS_SEEN: u32 = 2;
    const ALL_DONE: u32 = 3;
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, _| leaves_with(cx, 4));
                leaves_with(cx, 3)
            });
            reach::<SHIPS>(HAS_FORKED);
            wait_for::<SHIPS>(HAS_SEEN);
            let got = its.waits(cx, Whom::One(pid(3)), at_once());
            assert_eq!(
                got,
                has_ended(3),
                "what its parent hears, and process 1 has seen its child"
            );
            wait_for::<SHIPS>(ALL_DONE);
            leaves_with(cx, 2)
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        wait_for::<SHIPS>(HAS_FORKED);
        let mut parent = all_but_leave::<SHIPS>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<SHIPS>).collect();
        let got = its.waits(cx, Whom::Everybody, only_looks());
        assert_eq!(got, has_ended(4), "whom process 1 sees");
        reach::<SHIPS>(HAS_SEEN);
        join_the_last::<SHIPS>();
        drop(rest);
        reach::<SHIPS>(ALL_DONE);
        join_all::<SHIPS>();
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
fn an_exec_beside_the_parents_end<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<SHIPS>();
        let child = parent.split_off(1);
        let its_child = who_is(its.member(), pid(3));
        let rest: Vec<_> = (parent.into_iter()).map(leaves_beside::<SHIPS>).collect();
        its_child.begins_again(&mut cx.at);
        join_all::<SHIPS>();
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
fn process_1_ends_beside_a_parent<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, _| leaves_with(cx, 3));
            leaves_with(cx, 2)
        });
        let mut parent = all_but_leave::<SHIPS>();
        parent.split_off(1).into_iter().map(leaves).for_each(drop);
        (parent.into_iter())
            .map(leaves_beside::<SHIPS>)
            .for_each(drop);
        leaves_with(cx, 0)
    })
}

/// The signal that a child wants when its parent ends.
const IT: Signal = Signal::SIGTERM;
/// Process 1 forks 2, and that one forks 3, which holds the signal back. All but the last part of both is over after this: 2 can still leave
/// its family, and 3 lives for it, and does whatever its [`Member`] does.
fn a_parent_and_its_living_child<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    wants: AtItsParentsEnd,
) -> [Leaves; 2] {
    its.forks(cx, |cx, its| {
        its.forks(cx, |cx, its| {
            holds_back(cx, its, IT);
            leaves_with(cx, 3)
        });
        leaves_with(cx, 2)
    });
    let both = all_but_leave::<SHIPS>().try_into();
    let both = both.unwrap_or_else(|_| panic!("both have ended"));
    child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, wants);
    both
}
fn child_3<const SHIPS: bool>(its: &Its<Loom<SHIPS>>) -> Ref<Member<Loom<SHIPS>>> {
    who_is(its.member(), pid(3))
}
/// Both have left after this, and process 1 hears of them, and ends.
fn both_go<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    child: Leaves,
    heard: &[u32],
) {
    drop(leaves(child));
    for number in heard {
        assert_eq!(hears(cx, its), *number, "whom it hears of")
    }
    everybody_was_heard_of(cx, its);
    leaves_with(cx, 0)
}

/// Who asks after 3 has its signal.
trait Knows {
    /// Whom process 1 still hears of after that.
    const THEN: &'static [u32] = &[2, 3];
    fn asks<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>);
}
/// It asks itself who its parent is.
struct ItsParent;
impl Knows for ItsParent {
    fn asks<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        let parent = child_3(its).parent(&mut cx.at);
        assert_eq!(
            parent,
            Some(Pid::FIRST),
            "its parent, and it has its signal"
        )
    }
}
/// Process 1 waits for 2, and not for long.
struct TheParent;
impl Knows for TheParent {
    const THEN: &'static [u32] = &[3];
    fn asks<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        let got = its.waits(cx, Whom::One(pid(2)), at_once());
        assert_eq!(
            got,
            has_ended(2),
            "whoever has ended for its child has ended for its parent"
        )
    }
}
/// Process 1 waits for 3 in the same way.
struct TheOrphan;
impl Knows for TheOrphan {
    fn asks<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
        let got = its.waits(cx, Whom::One(pid(3)), at_once());
        assert_eq!(
            got,
            Got::NotYet,
            "whoever has its signal is its new parent's"
        )
    }
}
/// 2 ends, and its child 3 wants a signal then. If that has come, 2 has ended for everybody, and 3 is process 1's child: on real Linux all of
/// that is one step.
fn a_signal_beside_its_parent<K: Knows, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<SHIPS>(parent);
        let has_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        if has_it {
            K::asks(cx, its)
        }
        join_all::<SHIPS>();
        let has_it_then = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(has_it_then, "its parent has ended, and it has no signal");
        drop(rest);
        both_go(cx, its, child, if has_it { K::THEN } else { &[2, 3] })
    })
}
/// 2 ignores SIGCHLD and ends, and its child 3 wants a signal then. Once that has come, 3 dies of it, or it kills 4, which is 2's child too and
/// wants none. So 2 has ended before either of them, and process 1 hears of all. That one ignores nothing.
fn a_child_ends_because_its_parent_has<const KILLS: bool, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                holds_back(cx, its, IT);
                leaves_with(cx, 3)
            });
            if KILLS {
                its.forks(cx, |cx, _| leaves_with(cx, 4));
            }
            leaves_with(cx, 2)
        });
        let mut children = all_but_leave::<SHIPS>();
        let parent = children.remove(0);
        let [two, three] = [2, 3].map(|number| who_is(its.member(), pid(number)));
        let ignores = SigAction {
            handler: SigAction::IGNORE,
            ..SigAction::NONE
        };
        two.signals.wants(&mut cx.at, Signal::SIGCHLD, ignores);
        three.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<SHIPS>(parent);
        if !three.signals.waiting(&mut cx.at, Nth::FIRST).has(IT) {
            join_all::<SHIPS>()
        }
        drop((two, three));
        // The last one is whoever ends now.
        children.into_iter().rev().map(leaves).for_each(drop);
        join_all::<SHIPS>();
        drop(rest);
        let mut all = vec![];
        while let Got::Child(who, ..) = its.waits(cx, Whom::Everybody, at_once()) {
            all.push(who.get())
        }
        let last = if KILLS { 4 } else { 3 };
        assert!(
            all.iter().copied().eq(2..=last),
            "whom it hears of, once a child knows: {all:?}"
        );
        leaves_with(cx, 0)
    })
}
/// 3 says that it wants a signal, and then looks whether its parent is still there: this is how a program does it that wants to be sure. If
/// it is, the signal is still to come.
fn a_child_that_asks<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(None));
        let rest = leaves_beside::<SHIPS>(parent);
        child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let is_there = child_3(its).parent(&mut cx.at) == Some(pid(2));
        join_all::<SHIPS>();
        let has_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(
            has_it || !is_there,
            "its parent was there, it wants a signal, and it never comes"
        );
        drop(rest);
        both_go(cx, its, child, &[2, 3])
    })
}
/// 3 says that it wants no signal any more. None comes after that.
fn a_child_that_wants_none<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<SHIPS>(parent);
        child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(None));
        let had_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        let is_there = child_3(its).parent(&mut cx.at) == Some(pid(2));
        assert!(
            !(had_it && is_there),
            "it has its signal, and its parent is there"
        );
        join_all::<SHIPS>();
        let has_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert_eq!(has_it, had_it, "a signal comes that nobody wants");
        drop(rest);
        both_go(cx, its, child, &[2, 3])
    })
}
/// 3 ends, and has a child 4. Meanwhile 2, which is 3's parent, says that it wants orphans. If 4 is still 3's child after that, 2 gets it.
fn one_begins_to_want_orphans<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, _| leaves_with(cx, 4));
                leaves_with(cx, 3)
            });
            leaves_with(cx, 2)
        });
        let all = all_but_leave::<SHIPS>().try_into();
        let [nearest, parent, child]: [Leaves; 3] = all.unwrap_or_else(|_| panic!("three"));
        let [second, third, fourth] = [2, 3, 4].map(|number| who_is(its.member(), pid(number)));
        let rest = leaves_beside::<SHIPS>(parent);
        second.gets_orphans(&mut cx.at, Orphans::ComeHere);
        let is_still_3s = fourth.parent(&mut cx.at) == Some(pid(3));
        join_all::<SHIPS>();
        let is_2s = fourth.parent(&mut cx.at) == Some(pid(2));
        assert!(is_2s || !is_still_3s, "2 wants orphans, and gets no 4");
        drop((rest, second, third, fourth));
        drop([nearest, child].map(leaves));
        // If 4 has come to process 1 before 2 has ended, 3 comes behind it.
        let all = if is_2s { [2, 3, 4] } else { [2, 4, 3] };
        assert_eq!([(); 3].map(|()| hears(cx, its)), all, "whom it hears of");
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}
/// 4 ends, and has a child 5. Above it are 3 and 2, and 2 wants orphans. Meanwhile 3 says that it wants some too, and then 2 that it wants none
/// any more. So one of the two wants 5 at every moment.
fn one_wishes_and_another_one_no_more<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, its| {
                    its.forks(cx, |cx, _| leaves_with(cx, 5));
                    leaves_with(cx, 4)
                });
                leaves_with(cx, 3)
            });
            leaves_with(cx, 2)
        });
        let all = all_but_leave::<SHIPS>().try_into();
        let [second, third, fourth, fifth]: [Leaves; 4] = all.unwrap_or_else(|_| panic!("four"));
        let [two, three, five] = [2, 3, 5].map(|number| who_is(its.member(), pid(number)));
        two.gets_orphans(&mut cx.at, Orphans::ComeHere);
        let rest = leaves_beside::<SHIPS>(fourth);
        three.gets_orphans(&mut cx.at, Orphans::ComeHere);
        two.gets_orphans(&mut cx.at, Orphans::GoOn);
        join_all::<SHIPS>();
        let whose = five.parent(&mut cx.at);
        assert!(
            whose == Some(pid(2)) || whose == Some(pid(3)),
            "5 is the child of {whose:?}, and somebody wanted it all the time"
        );
        drop((rest, two, three, five));
        drop([second, third, fifth].map(leaves));
        let mut heard = [(); 4].map(|()| hears(cx, its));
        heard.sort();
        assert_eq!(heard, [2, 3, 4, 5], "whom it hears of");
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}
/// 3 ends. Its parent is 2, and its children 4 and 5 go to process 1, one in each hold. 4 wants a signal then. Once that has come, 3 has ended
/// for 2 as well, and 4 is process 1's child.
fn the_parent_and_the_heir_are_two<const THE_PARENT_WAITS: bool, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, its| {
                    let (hold_back, thread) = ((MaskChange::Block, IT.into()), cx.thread().clone());
                    (its.member().signals).changes_mask(
                        &mut cx.at,
                        Nth::FIRST,
                        Some(hold_back),
                        &thread,
                    );
                    leaves_with(cx, 4)
                });
                its.forks(cx, |cx, _| leaves_with(cx, 5));
                leaves_with(cx, 3)
            });
            leaves_with(cx, 2)
        });
        let all = all_but_leave::<SHIPS>().try_into();
        let [second, third, fourth, fifth]: [Leaves; 4] = all.unwrap_or_else(|_| panic!("four"));
        let [two, four] = [2, 4].map(|number| who_is(its.member(), pid(number)));
        four.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<SHIPS>(third);
        let has_it = four.signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        if has_it && THE_PARENT_WAITS {
            let got = waits_as(&two, cx, Whom::One(pid(3)), at_once());
            assert_eq!(
                got,
                has_ended(3),
                "whoever has ended for its child has ended for its parent"
            )
        } else if has_it {
            let got = its.waits(cx, Whom::One(pid(4)), at_once());
            assert_eq!(
                got,
                Got::NotYet,
                "whoever has its signal is its new parent's"
            )
        }
        join_all::<SHIPS>();
        let has_it_then = four.signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(has_it_then, "its parent has ended, and it has no signal");
        drop((rest, two, four));
        drop([second, fourth, fifth].map(leaves));
        while its.waits(cx, Whom::Everybody, at_once()) != Got::Nobody {}
        leaves_with(cx, 0)
    })
}

/// 2 has two threads that hold the signal back, one more than a portion. It leaves the group while `kill` goes through it.
fn a_group_signal_beside_an_end<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        for code in [2, 3] {
            let program: Program<Loom<SHIPS>> = if code == 2 {
                |cx, its| {
                    holds_back(cx, its, IT);
                    leaves_with(cx, 2)
                }
            } else {
                |cx, its| {
                    holds_back(cx, its, IT);
                    leaves_with(cx, 3)
                }
            };
            its.forks(cx, program);
        }
        let mut children = all_but_leave::<SHIPS>();
        let [two, three] = [2, 3].map(|number| who_is(its.member(), pid(number)));
        two.signals.adds_an_entry(&mut cx.at, IT.into());
        let ignores = SigAction {
            handler: SigAction::IGNORE,
            ..SigAction::NONE
        };
        its.member()
            .signals
            .wants(&mut cx.at, Signal::SIGCHLD, ignores);
        let goes = children.remove(0);
        let rest = leaves_beside::<SHIPS>(goes);
        let sent = its.member().send_to(
            &mut cx.at,
            Whom::OwnGroup,
            Some(IT),
            super::signal::To::Many,
        );
        assert_eq!(sent, Ok(true), "somebody is there");
        let has_it = three.signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(
            has_it,
            "3 was in the group all the time, and the signal passed it by"
        );
        join_all::<SHIPS>();
        drop((two, three, rest));
        drop(children.pop().map(leaves));
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}

/// Two threads of process 1 wait for anybody while its children end, two or one. Each child is heard of once. If there is only one, the
/// other thread hears that nobody is left, whether it sleeps already or comes later. Each sleeper is asked only about who has just ended.
fn two_threads_wait<const CHILDREN: u32, const SHIPS: bool>() {
    std::thread_local! {
        /// Whom each has heard of. A CPU's own is no use here: loom runs them all on one.
        static HEARD: RefCell<Vec<Got>> = const { RefCell::new(Vec::new()) };
    }
    HEARD.take();
    runs::<SHIPS>(|cx, its| {
        let children: [Program<Loom<SHIPS>>; 2] =
            [|cx, _| leaves_with(cx, 2), |cx, _| leaves_with(cx, 3)];
        for child in &children[..CHILDREN as usize] {
            its.forks(cx, *child);
        }
        let ends = all_but_leave::<SHIPS>();
        its.gets_a_sibling(cx, |cx, its| {
            let got = its.waits(cx, Whom::Everybody, usual());
            HEARD.with_borrow_mut(|heard| heard.push(got));
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a code")).into())
        });
        beside::<SHIPS>(run_the_last::<SHIPS>);
        let rest: Vec<_> = ends.into_iter().map(leaves_beside::<SHIPS>).collect();
        let got = its.waits(cx, Whom::Everybody, usual());
        join_all::<SHIPS>();
        let mut heard = HEARD.take();
        heard.push(got);
        let mut wanted: Vec<_> = (2..2 + CHILDREN).map(has_ended).collect();
        wanted.resize_with(2, || Got::Nobody);
        assert!(
            heard == wanted || heard.iter().rev().eq(&wanted),
            "what two threads hear: {heard:?}"
        );
        everybody_was_heard_of(cx, its);
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// One of two threads waits with `__WNOTHREAD`, and has a child that lives. The other one leaves, and its child ends at the same moment. The first
/// one hears of that child, whichever of the two comes first, and whether it sleeps already or not. If the oldest one leaves, the next one gets
/// all that it had. If the other one does, its child has to be sorted into the oldest one's row.
fn a_thread_waits_beside_anothers_end<const THE_OLDEST_LEAVES: bool, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let own = || WaitOptions::from_arg(1 << 29).expect("a good one");
        let second = (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY);
        let (goes, waits) = if THE_OLDEST_LEAVES {
            (Nth::FIRST, second)
        } else {
            (second, Nth::FIRST)
        };
        its.forks_as(cx, goes, |cx, _| leaves_with(cx, 2));
        its.forks_as(cx, waits, |cx, _| leaves_with(cx, 3));
        let mut ends = all_but_leave::<SHIPS>();
        let lives = ends.pop().expect("two children");
        let rest: Vec<_> = ends.into_iter().map(leaves_beside::<SHIPS>).collect();
        thread_goes_beside(its, goes);
        let got = waits_by(its.member(), cx, waits, Whom::Everybody, own());
        assert_eq!(got, has_ended(2), "whom the thread hears of that is left");
        join_all::<SHIPS>();
        let rest = (rest, leaves(lives));
        let got = waits_by(its.member(), cx, waits, Whom::Everybody, own());
        assert_eq!(got, has_ended(3), "whom it hears of then");
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// This thread of process 1 leaves on a CPU of its own.
fn thread_goes_beside<const SHIPS: bool>(its: &Its<Loom<SHIPS>>, nth: Nth) {
    let member = its.member().clone();
    // The number isn't given back here, so any will do.
    let called = Called::new(pid(50), nth);
    beside::<SHIPS>(move || member.thread_goes_alone(&mut top().lend(), &called))
}
/// The second thread has made a child, and that has ended. It leaves, and the first one leaves at the same moment. The third thread finds the
/// child, however far the two are.
fn a_thread_waits_beside_two_that_leave<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let [second, third] =
            [(); 2].map(|()| (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY));
        its.forks_as(cx, second, |cx, _| leaves_with(cx, 2));
        let rest: Vec<_> = all_but_leave::<SHIPS>().into_iter().map(leaves).collect();
        for nth in [second, Nth::FIRST] {
            thread_goes_beside(its, nth)
        }
        let got = waits_by(its.member(), cx, third, Whom::Everybody, usual());
        assert_eq!(got, has_ended(2), "whom the thread hears of that is left");
        join_all::<SHIPS>();
        let got = waits_by(its.member(), cx, third, Whom::Everybody, usual());
        assert_eq!(got, Got::Nobody, "nobody else is there");
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// A child says that it wants a signal at its parent's end, and the thread that has made it leaves at the same moment. While nobody wants one, the
/// row of that thread is sorted with only the children's own lock. So that can come between the two steps of the wish: the child's signals know of
/// it already, and its parent's children don't yet. Then the wish came too late for this thread, but the next one that leaves has to tell the child.
fn a_wish_beside_a_thread_that_leaves<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let [second, _third] =
            [(); 2].map(|()| (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY));
        its.forks_as(cx, second, |cx, its| {
            holds_back(cx, its, IT);
            leaves_with(cx, 2)
        });
        let lives = all_but_leave::<SHIPS>().pop().expect("one child");
        let child = who_is(its.member(), pid(2));
        thread_goes_beside(its, second);
        child.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        join_all::<SHIPS>();
        let hears = |cx: Cpu<'_, '_, SHIPS>| {
            let waiting = child.signals.waiting(&mut cx.at, Nth::FIRST);
            waiting.has(IT)
        };
        if !hears(cx) {
            // It's the oldest one's child now.
            let first = Called::new(pid(51), Nth::FIRST);
            (its.member()).thread_goes_alone(&mut cx.at.lend(), &first)
        }
        assert!(hears(cx), "a child wants a signal, and nobody knows of it");
        drop(child);
        drop(leaves(lives));
        leaves_with(cx, 0)
    })
}
/// Two threads have made a child each, and leave at the same moment. The second one to leave has to sort the first one's row to its end. The oldest one
/// waits with `__WNOTHREAD`, and has a child of its own that lives. It hears of both, and of each once.
///
/// It tries all orders with one forced switch. With two it passed once, by hand.
fn the_oldest_waits_beside_two_that_leave<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let own = || WaitOptions::from_arg(1 << 29).expect("a good one");
        let others =
            [(); 2].map(|()| (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY));
        let [one, other] = others;
        its.forks_as(cx, one, |cx, _| leaves_with(cx, 2));
        its.forks_as(cx, other, |cx, _| leaves_with(cx, 3));
        its.forks(cx, |cx, _| leaves_with(cx, 4));
        let mut ends = all_but_leave::<SHIPS>();
        let lives = ends.pop().expect("three children");
        let rest: Vec<_> = ends.into_iter().map(leaves).collect();
        for nth in others {
            thread_goes_beside(its, nth)
        }
        let got = [(); 2].map(|()| waits_by(its.member(), cx, Nth::FIRST, Whom::Everybody, own()));
        let both = [has_ended(2), has_ended(3)];
        assert!(
            got == both || got.iter().rev().eq(&both),
            "whom the oldest one hears of: {got:?}"
        );
        join_all::<SHIPS>();
        let rest = (rest, leaves(lives));
        let got = waits_by(its.member(), cx, Nth::FIRST, Whom::Everybody, own());
        assert_eq!(got, has_ended(4), "whom it hears of then");
        drop(rest);
        leaves_with(cx, 0)
    })
}

/// A descriptor of its child 2, as `CLONE_PIDFD` gives one.
fn opens<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) -> OfAChild<SHIPS> {
    let child = who_is(its.member(), pid(2));
    let opened = its.member().opens_a_child(&mut cx.at, &child);
    opened.expect("there is memory")
}
type OfAChild<const SHIPS: bool> = Opened<Loom<SHIPS>>;
/// What somebody asks for who doesn't mind the end itself.
const ONLY_GONE: Stage = Stage {
    has_ended: false,
    has_gone: true,
};
/// Sleeps until its process has come so far, as `poll` does: it looks, and sleeps if it has found nothing.
fn sees<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    whose: &OfAChild<SHIPS>,
    counts: Stage,
) -> Stage {
    loop {
        let now = whose.stage(&mut cx.at);
        if now.and(counts) != Stage::LIVES {
            return now;
        }
        let watch = pin!(whose.watch(&cx.me, counts));
        let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
        let slept = wait_any(&mut cx.at, &cx.me, &set, Until::default());
        assert!(slept.is_ok(), "nobody ends whoever waits here")
    }
}
/// Process 1 has a descriptor of its child 2, and 2 ends. As soon as that says so, a wait that doesn't sleep finds 2. And as soon as that is
/// over, the descriptor says that nothing is left of it.
fn whoever_sees_an_end_can_wait<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        let child = opens(cx, its);
        let rest: Vec<_> = (all_but_leave::<SHIPS>().into_iter())
            .map(leaves_beside::<SHIPS>)
            .collect();
        let seen = sees(cx, &child, Stage::ENDED);
        assert_eq!(seen, Stage::ENDED, "nobody has waited for it");
        let got = its.waits(cx, Whom::One(pid(2)), at_once());
        assert_eq!(got, has_ended(2), "it has seen the end");
        assert_eq!(sees(cx, &child, Stage::ENDED), Stage::GONE, "after a wait");
        join_all::<SHIPS>();
        everybody_was_heard_of(cx, its);
        drop((rest, child));
        leaves_with(cx, 0)
    })
}
/// Process 1 gets the first descriptor of its child 2 as that ends. Whatever comes first, the place where whoever has it waits says how far the end
/// is.
fn whoever_opens_it_as_it_ends<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        let child = who_is(its.member(), pid(2));
        let rest: Vec<_> = (all_but_leave::<SHIPS>().into_iter())
            .map(leaves_beside::<SHIPS>)
            .collect();
        let watched = child.watched(&mut cx.at).expect("there is memory");
        join_all::<SHIPS>();
        let now = child.about.end.stage(&mut cx.at);
        assert_eq!(now.is(), Stage::ENDED, "it has ended");
        let shown = watched.reads(&mut cx.at);
        assert_eq!(shown, now, "what whoever waits goes by");
        assert_eq!(hears(cx, its), 2, "whom it hears of");
        everybody_was_heard_of(cx, its);
        drop((rest, child, watched));
        leaves_with(cx, 0)
    })
}
/// Two threads get a descriptor of child 2 at once, and nobody had one before. Then 2 ends, and each of them goes by a place that says so.
fn two_open_it_at_once<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        let ends = all_but_leave::<SHIPS>();
        let child = who_is(its.member(), pid(2));
        let another = child.clone();
        beside::<SHIPS>(move || {
            let watched = another.watched(&mut top()).expect("there is memory");
            CHILD.set(Some(Box::new(watched)))
        });
        let watched = child.watched(&mut cx.at).expect("there is memory");
        join_all::<SHIPS>();
        let other = CHILD.take().and_then(|other| other.downcast().ok());
        let other: Box<Ref<Watching<Stage, Loom<SHIPS>>>> = other.expect("it has one");
        let rest: Vec<_> = ends.into_iter().map(leaves).collect();
        for watched in [&watched, &*other] {
            let shown = watched.reads(&mut cx.at);
            assert_eq!(shown.is(), Stage::ENDED, "each of the two hears of the end")
        }
        assert_eq!(hears(cx, its), 2, "whom it hears of");
        everybody_was_heard_of(cx, its);
        drop((rest, child, watched, other));
        leaves_with(cx, 0)
    })
}
/// Its child 2 has ended, and process 1 waits for it. Another thread has the descriptor too, and sleeps until nothing is left. By then 2 is
/// nobody's number.
fn whoever_sees_that_it_has_gone<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        let ends = all_but_leave::<SHIPS>();
        // Its program has no other way to know which one it is about. The process keeps it as long as it lives, and that is until here.
        its.gets_a_sibling(cx, |cx, its| {
            CHILD.with_borrow(|child| {
                let child = child.as_ref().and_then(|child| child.downcast_ref());
                let child: &OfAChild<SHIPS> = child.expect("the first thread has put it there");
                assert_eq!(sees(cx, child, ONLY_GONE), Stage::GONE);
            });
            let names = its.member().finds(&mut cx.at, Some(Tid::first_of(pid(2))));
            assert!(names.is_none(), "its number still names it");
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a code")).into())
        });
        CHILD.set(Some(Box::new(opens(cx, its))));
        let rest: Vec<_> = ends.into_iter().map(leaves).collect();
        beside::<SHIPS>(run_the_last::<SHIPS>);
        assert_eq!(hears(cx, its), 2, "whom it hears of");
        join_all::<SHIPS>();
        everybody_was_heard_of(cx, its);
        drop((rest, CHILD.take()));
        leaves_with(cx, 0)
    })
}
std::thread_local! {
    /// The child whose descriptor two threads have. A CPU's own is no use here: loom runs them all on one.
    static CHILD: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
}
