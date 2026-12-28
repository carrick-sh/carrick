//! An exit beside a fork, an exec, an exit or a wait of a relative (`SLICE2.md` 5, meetings 14 and 25).
//!
//! A whole exit takes locks dozens of times, mostly to give memory back, and two of them have far too many orders. So the scenarios
//! first let their processes run to the end, one after the other, and put only one part of it off: `Member::leaves`, in which the
//! family hears of it. Then each does that part on a CPU of its own, beside process 1, and nothing else is in the way.
//!
//! Even so there are too many. Most scenarios try all orders with up to one or two forced switches. With three, and a lock for each
//! gate, all but [`two_parents`] were tried once, by hand. Only an exec beside its parent's end has few enough for all orders.
use super::{
    family::{
        Its, Leaves, Program, add, launch, leaves_with, put_off, used_by, waits_as, waits_by,
        who_is,
    },
    linux_family::{Called, Got, Member, Stays},
    machine::{
        beside, join_all, join_the_last, kernel, nothing_is_left, reach, run_all, run_the_first,
        run_the_last, start, wait_for,
    },
    platform::{Loom, top, whole},
    signal::Nth,
};
use crate::{Cx, Spent};
use carrick_linux_abi::{
    AtItsParentsEnd, ExitCode, FromArg, MaskChange, Orphans, Pid, SigAction, Signal, SignalSet,
    Status, Tid, ToGroup, WaitOptions, WaitidOptions, Whom,
};
use carrick_mem::Ref;
use std::{any::Any, cell::RefCell};

scenarios! {
    a_wait_beside_a_parent_and_its_child = a_parent_and_its_child::<Anybody, ONE>, Some(2), Some(2);
    a_wait_for_a_parent_and_then_its_child = a_parent_and_its_child::<ByNumber, ONE>, Some(2), Some(2);
    a_wait_beside_two_parents = two_parents::<ONE>, Some(2), Some(1);
    two_wait_for_one = two_wait_for_one::<ONE>, Some(2), Some(2);
    a_fork_beside_orphans = a_fork_beside_orphans::<ONE>, Some(2), Some(2);
    what_one_has_seen_is_so_for_all = what_one_has_seen::<ONE>, Some(2), Some(2);
    an_exec_beside_the_parents_end = an_exec_beside_the_parents_end::<ONE>, None, None;
    process_1_ends_beside_a_parent = process_1_ends_beside_a_parent::<ONE>, Some(2), Some(2);
    whoever_has_its_signal_asks_for_its_parent = a_signal_beside_its_parent::<ItsParent, ONE>, Some(2), Some(2);
    whoever_knows_of_a_signal_waits_for_the_parent = a_signal_beside_its_parent::<TheParent, ONE>, Some(2), Some(2);
    whoever_knows_of_a_signal_waits_for_the_orphan = a_signal_beside_its_parent::<TheOrphan, ONE>, Some(2), Some(2);
    a_child_dies_of_its_parents_end = a_child_ends_because_its_parent_has::<false, ONE>, Some(2), Some(2);
    a_child_kills_another_at_their_parents_end = a_child_ends_because_its_parent_has::<true, ONE>, Some(2), Some(2);
    a_child_that_asks_for_a_signal = a_child_that_asks::<ONE>, Some(2), Some(2);
    a_child_that_wants_no_signal_any_more = a_child_that_wants_none::<ONE>, Some(2), Some(2);
    one_begins_to_want_orphans = one_begins_to_want_orphans::<ONE>, Some(2), Some(2);
    one_wishes_and_another_one_no_more = one_wishes_and_another_one_no_more::<ONE>, Some(2), Some(2);
    a_group_signal_beside_an_end = a_group_signal_beside_an_end::<ONE>, Some(2), Some(2);
    the_parent_and_the_heir_are_two_and_the_parent_waits = the_parent_and_the_heir_are_two::<true, ONE>, Some(2), Some(2);
    two_threads_wait_beside_two_ends = two_threads_wait::<2, ONE>, Some(1), Some(1);
    two_threads_wait_beside_one_end = two_threads_wait::<1, ONE>, Some(2), Some(2);
    a_thread_waits_beside_anothers_end = a_thread_waits_beside_anothers_end::<true, ONE>, Some(2), Some(2);
    the_oldest_waits_beside_anothers_end = a_thread_waits_beside_anothers_end::<false, ONE>, Some(2), Some(2);
    a_thread_waits_beside_two_that_leave = a_thread_waits_beside_two_that_leave::<ONE>, Some(2), Some(2);
    the_oldest_waits_beside_two_that_leave = the_oldest_waits_beside_two_that_leave::<ONE>, Some(1), Some(1);
    the_parent_and_the_heir_are_two_and_the_heir_waits = the_parent_and_the_heir_are_two::<false, ONE>, Some(2), Some(2);
}

type Cpu<'a, 'b, const ONE: bool> = &'a mut Cx<'b, Loom<ONE>>;
fn pid(number: u32) -> Pid {
    Pid::new(number).expect("a number")
}
/// Each ends with its own number.
pub fn has_ended(number: u32) -> Got {
    let code = ExitCode::new(number).expect("a code");
    Got::Child(pid(number), Status::Exited(code), used_by(pid(number)))
}
/// As `wait4` waits without any options.
pub fn usual() -> WaitOptions {
    WaitOptions::from_arg(0).expect("no option")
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
/// So this signal waits from now on, and its children's do too.
pub fn holds_back<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>, signal: Signal) {
    let (change, thread) = ((MaskChange::Block, signal.into()), cx.thread().clone());
    (its.member().signals).changes_mask(&mut cx.at, Nth::FIRST, Some(change), &thread);
}
/// Process 1 waits for anybody, and hears of one that has ended with its own number.
fn hears<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) -> u32 {
    let got = its.waits(cx, Whom::Everybody, usual());
    let Got::Child(who, how, spent) = got else {
        panic!("a child is there, and its parent hears of nobody")
    };
    let code = ExitCode::new(who.get()).expect("a code");
    assert_eq!(how, Status::Exited(code), "how it has ended");
    // It may have waited for children of its own, and those are in there too.
    let has = |spent: Spent| spent.usage.faults.0;
    let its_own = has(used_by(who));
    assert_eq!(has(spent) & its_own, its_own, "what it has used");
    who.get()
}
fn everybody_was_heard_of<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    let nobody = its.waits(cx, Whom::Everybody, usual());
    assert_eq!(nobody, Got::Nobody, "everybody has been waited for");
}

/// Runs `first` as process 1, to its end and to everybody else's.
pub fn runs<const ONE: bool>(first: Program<Loom<ONE>>) {
    start::<ONE>(add);
    let first = launch(kernel::<ONE>(), first);
    run_the_first::<ONE>();
    join_all::<ONE>();
    run_all::<ONE>();
    drop(first);
    nothing_is_left::<ONE>()
}
/// Whoever has started runs to the end on another CPU, and everybody whom it starts. Each has only its family still to leave.
pub fn all_but_leave<const ONE: bool>() -> Vec<Leaves> {
    put_off(|| {
        beside::<ONE>(run_all::<ONE>);
        join_the_last::<ONE>()
    })
}
/// Here and now.
pub fn leaves(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    now(&mut top().lend());
    rest
}
/// On a CPU of its own. What comes back has to stay until that one has stopped, or it would have all of that to give back too.
#[must_use]
pub fn leaves_beside<const ONE: bool>(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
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
/// Two threads of process 1 wait for its child 2 at the same moment. One of them gets it, and what it has used counts once. A process has
/// only one thread in this model, so the second one is child 3's, and waits for its parent. How it ends says what it got.
fn two_wait_for_one<const ONE: bool>() {
    const HAS_IT: u32 = 1;
    const HAS_NOBODY: u32 = 0;
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, _| leaves_with(cx, 2));
        beside::<ONE>(run_all::<ONE>);
        join_all::<ONE>();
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
        beside::<ONE>(run_the_last::<ONE>);
        let got = its.waits(cx, Whom::One(pid(2)), at_once());
        join_all::<ONE>();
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
            Got::Child(pid(3), Status::Exited(code), used_by(pid(3))),
            "one of the two gets it"
        );
        everybody_was_heard_of(cx, its);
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
///
/// Process 1 doesn't ask for 2 to know that. Whoever asks helps it to its end. But if 2 had ended, there would be a signal.
fn a_fork_beside_orphans<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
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
        let still_there = !its
            .member()
            .signals
            .waiting(&mut cx.at, Nth::FIRST)
            .has(Signal::SIGCHLD);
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
        let its_child = who_is(its.member(), pid(3));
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

/// The signal that a child wants when its parent ends.
const IT: Signal = Signal::SIGTERM;
/// Process 1 forks 2, and that one forks 3, which holds the signal back. All but the last part of both is over after this: 2 can still leave
/// its family, and 3 lives for it, and does whatever its [`Member`] does.
fn a_parent_and_its_living_child<const ONE: bool>(
    cx: Cpu<'_, '_, ONE>,
    its: &Its<Loom<ONE>>,
    wants: AtItsParentsEnd,
) -> [Leaves; 2] {
    its.forks(cx, |cx, its| {
        its.forks(cx, |cx, its| {
            holds_back(cx, its, IT);
            leaves_with(cx, 3)
        });
        leaves_with(cx, 2)
    });
    let both = all_but_leave::<ONE>().try_into();
    let both = both.unwrap_or_else(|_| panic!("both have ended"));
    child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, wants);
    both
}
fn child_3<const ONE: bool>(its: &Its<Loom<ONE>>) -> Ref<Member<Loom<ONE>>> {
    who_is(its.member(), pid(3))
}
/// Both have left after this, and process 1 hears of them, and ends.
fn both_go<const ONE: bool>(
    cx: Cpu<'_, '_, ONE>,
    its: &Its<Loom<ONE>>,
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
    fn asks<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>);
}
/// It asks itself who its parent is.
struct ItsParent;
impl Knows for ItsParent {
    fn asks<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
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
    fn asks<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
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
    fn asks<const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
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
fn a_signal_beside_its_parent<K: Knows, const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<ONE>(parent);
        let has_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        if has_it {
            K::asks(cx, its)
        }
        join_all::<ONE>();
        let has_it_then = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(has_it_then, "its parent has ended, and it has no signal");
        drop(rest);
        both_go(cx, its, child, if has_it { K::THEN } else { &[2, 3] })
    })
}
/// 2 ignores SIGCHLD and ends, and its child 3 wants a signal then. Once that has come, 3 dies of it, or it kills 4, which is 2's child too and
/// wants none. So 2 has ended before either of them, and process 1 hears of all. That one ignores nothing.
fn a_child_ends_because_its_parent_has<const KILLS: bool, const ONE: bool>() {
    runs::<ONE>(|cx, its| {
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
        let mut children = all_but_leave::<ONE>();
        let parent = children.remove(0);
        let [two, three] = [2, 3].map(|number| who_is(its.member(), pid(number)));
        let ignores = SigAction {
            handler: SigAction::IGNORE,
            ..SigAction::NONE
        };
        two.signals.wants(&mut cx.at, Signal::SIGCHLD, ignores);
        three.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<ONE>(parent);
        if !three.signals.waiting(&mut cx.at, Nth::FIRST).has(IT) {
            join_all::<ONE>()
        }
        drop((two, three));
        // The last one is whoever ends now.
        children.into_iter().rev().map(leaves).for_each(drop);
        join_all::<ONE>();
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
fn a_child_that_asks<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(None));
        let rest = leaves_beside::<ONE>(parent);
        child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let is_there = child_3(its).parent(&mut cx.at) == Some(pid(2));
        join_all::<ONE>();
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
fn a_child_that_wants_none<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let [parent, child] = a_parent_and_its_living_child(cx, its, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<ONE>(parent);
        child_3(its).hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(None));
        let had_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        let is_there = child_3(its).parent(&mut cx.at) == Some(pid(2));
        assert!(
            !(had_it && is_there),
            "it has its signal, and its parent is there"
        );
        join_all::<ONE>();
        let has_it = child_3(its).signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert_eq!(has_it, had_it, "a signal comes that nobody wants");
        drop(rest);
        both_go(cx, its, child, &[2, 3])
    })
}
/// 3 ends, and has a child 4. Meanwhile 2, which is 3's parent, says that it wants orphans. If 4 is still 3's child after that, 2 gets it.
fn one_begins_to_want_orphans<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| {
                its.forks(cx, |cx, _| leaves_with(cx, 4));
                leaves_with(cx, 3)
            });
            leaves_with(cx, 2)
        });
        let all = all_but_leave::<ONE>().try_into();
        let [nearest, parent, child]: [Leaves; 3] = all.unwrap_or_else(|_| panic!("three"));
        let [second, third, fourth] = [2, 3, 4].map(|number| who_is(its.member(), pid(number)));
        let rest = leaves_beside::<ONE>(parent);
        second.gets_orphans(&mut cx.at, Orphans::ComeHere);
        let is_still_3s = fourth.parent(&mut cx.at) == Some(pid(3));
        join_all::<ONE>();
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
fn one_wishes_and_another_one_no_more<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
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
        let all = all_but_leave::<ONE>().try_into();
        let [second, third, fourth, fifth]: [Leaves; 4] = all.unwrap_or_else(|_| panic!("four"));
        let [two, three, five] = [2, 3, 5].map(|number| who_is(its.member(), pid(number)));
        two.gets_orphans(&mut cx.at, Orphans::ComeHere);
        let rest = leaves_beside::<ONE>(fourth);
        three.gets_orphans(&mut cx.at, Orphans::ComeHere);
        two.gets_orphans(&mut cx.at, Orphans::GoOn);
        join_all::<ONE>();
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
fn the_parent_and_the_heir_are_two<const THE_PARENT_WAITS: bool, const ONE: bool>() {
    runs::<ONE>(|cx, its| {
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
        let all = all_but_leave::<ONE>().try_into();
        let [second, third, fourth, fifth]: [Leaves; 4] = all.unwrap_or_else(|_| panic!("four"));
        let [two, four] = [2, 4].map(|number| who_is(its.member(), pid(number)));
        four.hears_of_its_parent(&mut cx.at, Nth::FIRST, AtItsParentsEnd(Some(IT)));
        let rest = leaves_beside::<ONE>(third);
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
        join_all::<ONE>();
        let has_it_then = four.signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(has_it_then, "its parent has ended, and it has no signal");
        drop((rest, two, four));
        drop([second, fourth, fifth].map(leaves));
        while its.waits(cx, Whom::Everybody, at_once()) != Got::Nobody {}
        leaves_with(cx, 0)
    })
}

/// 2 has two threads that hold the signal back, one more than a portion. It leaves the group while `kill` goes through it.
fn a_group_signal_beside_an_end<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        for code in [2, 3] {
            let program: Program<Loom<ONE>> = if code == 2 {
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
        let mut children = all_but_leave::<ONE>();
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
        let rest = leaves_beside::<ONE>(goes);
        let sent = its.member().send_to(
            &mut cx.at,
            Whom::OwnGroup,
            Some(IT),
            super::signal::To::Many,
        );
        assert!(matches!(sent, Ok(true)), "somebody is there");
        let has_it = three.signals.waiting(&mut cx.at, Nth::FIRST).has(IT);
        assert!(
            has_it,
            "3 was in the group all the time, and the signal passed it by"
        );
        join_all::<ONE>();
        drop((two, three, rest));
        drop(children.pop().map(leaves));
        everybody_was_heard_of(cx, its);
        leaves_with(cx, 0)
    })
}

/// Two threads of process 1 wait for anybody while its children end, two or one. Each child is heard of once. If there is only one, the
/// other thread hears that nobody is left, whether it sleeps already or comes later. Each sleeper is asked only about who has just ended.
fn two_threads_wait<const CHILDREN: u32, const ONE: bool>() {
    std::thread_local! {
        /// Whom each has heard of. A CPU's own is no use here: loom runs them all on one.
        static HEARD: RefCell<Vec<Got>> = const { RefCell::new(Vec::new()) };
    }
    HEARD.take();
    runs::<ONE>(|cx, its| {
        let children: [Program<Loom<ONE>>; 2] =
            [|cx, _| leaves_with(cx, 2), |cx, _| leaves_with(cx, 3)];
        for child in &children[..CHILDREN as usize] {
            its.forks(cx, *child);
        }
        let ends = all_but_leave::<ONE>();
        its.gets_a_sibling(cx, |cx, its| {
            let got = its.waits(cx, Whom::Everybody, usual());
            HEARD.with_borrow_mut(|heard| heard.push(got));
            cx.end_thread(Status::Exited(ExitCode::new(0).expect("a code")).into())
        });
        beside::<ONE>(run_the_last::<ONE>);
        let rest: Vec<_> = ends.into_iter().map(leaves_beside::<ONE>).collect();
        let got = its.waits(cx, Whom::Everybody, usual());
        join_all::<ONE>();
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
fn a_thread_waits_beside_anothers_end<const THE_OLDEST_LEAVES: bool, const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let own = || WaitOptions::from_arg(1 << 29).expect("a good one");
        let second = (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY);
        let (goes, waits) = if THE_OLDEST_LEAVES {
            (Nth::FIRST, second)
        } else {
            (second, Nth::FIRST)
        };
        its.forks_as(cx, goes, |cx, _| leaves_with(cx, 2));
        its.forks_as(cx, waits, |cx, _| leaves_with(cx, 3));
        let mut ends = all_but_leave::<ONE>();
        let lives = ends.pop().expect("two children");
        let rest: Vec<_> = ends.into_iter().map(leaves_beside::<ONE>).collect();
        thread_goes_beside(its, goes);
        let got = waits_by(its.member(), cx, waits, Whom::Everybody, own());
        assert_eq!(got, has_ended(2), "whom the thread hears of that is left");
        join_all::<ONE>();
        let rest = (rest, leaves(lives));
        let got = waits_by(its.member(), cx, waits, Whom::Everybody, own());
        assert_eq!(got, has_ended(3), "whom it hears of then");
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// This thread of process 1 leaves on a CPU of its own.
fn thread_goes_beside<const ONE: bool>(its: &Its<Loom<ONE>>, nth: Nth) {
    let member = its.member().clone();
    // The number isn't given back here, so any will do.
    let called = Called::new(pid(50), nth);
    beside::<ONE>(move || member.thread_goes_alone(&mut top().lend(), &called))
}
/// The second thread has made a child, and that has ended. It leaves, and the first one leaves at the same moment. The third thread finds the
/// child, however far the two are.
fn a_thread_waits_beside_two_that_leave<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let [second, third] =
            [(); 2].map(|()| (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY));
        its.forks_as(cx, second, |cx, _| leaves_with(cx, 2));
        let rest: Vec<_> = all_but_leave::<ONE>().into_iter().map(leaves).collect();
        for nth in [second, Nth::FIRST] {
            thread_goes_beside(its, nth)
        }
        let got = waits_by(its.member(), cx, third, Whom::Everybody, usual());
        assert_eq!(got, has_ended(2), "whom the thread hears of that is left");
        join_all::<ONE>();
        let got = waits_by(its.member(), cx, third, Whom::Everybody, usual());
        assert_eq!(got, Got::Nobody, "nobody else is there");
        drop(rest);
        leaves_with(cx, 0)
    })
}
/// Two threads have made a child each, and leave at the same moment. The second one to leave has to sort the first one's row to its end. The oldest one
/// waits with `__WNOTHREAD`, and has a child of its own that lives. It hears of both, and of each once.
///
/// It tries all orders with one forced switch. With two it passed once, by hand.
fn the_oldest_waits_beside_two_that_leave<const ONE: bool>() {
    runs::<ONE>(|cx, its| {
        let own = || WaitOptions::from_arg(1 << 29).expect("a good one");
        let others =
            [(); 2].map(|()| (its.member().signals).adds_an_entry(&mut cx.at, SignalSet::EMPTY));
        let [one, other] = others;
        its.forks_as(cx, one, |cx, _| leaves_with(cx, 2));
        its.forks_as(cx, other, |cx, _| leaves_with(cx, 3));
        its.forks(cx, |cx, _| leaves_with(cx, 4));
        let mut ends = all_but_leave::<ONE>();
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
        join_all::<ONE>();
        let rest = (rest, leaves(lives));
        let got = waits_by(its.member(), cx, Nth::FIRST, Whom::Everybody, own());
        assert_eq!(got, has_ended(4), "whom it hears of then");
        drop(rest);
        leaves_with(cx, 0)
    })
}
