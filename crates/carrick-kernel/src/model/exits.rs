//! An exit beside a fork, an exit or a wait of a relative (`SLICE2.md` 5, meetings 14 and 25).
use super::{
    family::{Its, add, launch, leaves_with},
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, run_all, run_the_first, run_the_last,
        start, wait_for,
    },
    platform::{Loom, whole},
};
use crate::Cx;
use carrick_linux_abi::{ExitCode, Pid, Status, Whom};
use std::cell::RefCell;

/// Runs each with a lock for each gate, and with the one lock that the kernel has.
macro_rules! scenarios { ($($name:ident = $order:expr, $limit:expr;)*) => {
    /// One order of each.
    struct Holds<const ONE: bool>;
    impl<const ONE: bool> Holds<ONE> {
        $(fn $name() { whole($order) })*
    }
    mod many { carrick_model::scenarios! { $($name = super::Holds::<false>::$name, $limit;)* } }
    mod one { carrick_model::scenarios! { $($name = super::Holds::<true>::$name, $limit;)* } }
} }
// A whole exit takes the one lock dozens of times, mostly to give memory back. So these have far too many orders to try each, and
// only so many of loom's switches are forced ones.
scenarios! {
    a_wait_beside_two_that_leave = three::<Anybody, false, ONE>, Some(2);
    a_wait_for_each_of_two_that_leave = three::<ByNumber, false, ONE>, Some(2);
    a_fork_beside_its_parents_end = three::<Anybody, true, ONE>, Some(2);
    process_1_leaves_too = process_1_leaves_too::<ONE>, Some(2);
}

std::thread_local! {
    /// What process 1's waits have heard in this order.
    static HEARD: RefCell<Vec<(Pid, Status)>> = const { RefCell::new(Vec::new()) };
}
type Cpu<'a, 'b, const ONE: bool> = &'a mut Cx<'b, Loom<ONE>>;
/// Each ends with its own number. Process 1 is the launch, and the others are each the last one's child.
const PARENT: u32 = 2;
const CHILD: u32 = 3;
const GRANDCHILD: u32 = 4;
fn has_ended(number: u32) -> (Pid, Status) {
    let pid = Pid::new(number).expect("a number");
    let code = ExitCode::new(number).expect("a code");
    (pid, Status::Exited(code))
}

/// Whom process 1 waits for.
trait Asks {
    fn whom(number: u32) -> Whom;
}
struct Anybody;
impl Asks for Anybody {
    fn whom(_: u32) -> Whom {
        Whom::Everybody
    }
}
/// First for its own child, and then at once for the one that this has left it.
struct ByNumber;
impl Asks for ByNumber {
    fn whom(number: u32) -> Whom {
        let (pid, _) = has_ended(number);
        Whom::One(pid)
    }
}

/// Process 1 waits while its child ends, and its child's child too. If `FORKS`, that one forks first.
///
/// By the time that process 1 has heard of its own child, the others are its children. So it hears of each, once, with its own
/// code, in this order, and then that nobody is left.
fn three<W: Asks, const FORKS: bool, const ONE: bool>() {
    HEARD.take();
    start::<ONE>(add);
    let first = launch(kernel::<ONE>(), |cx, its| {
        let child = its.fork(cx, parent::<FORKS, ONE>);
        its.commit(&mut cx.at, child)
            .expect("nobody ends process 1");
        beside::<ONE>(run_the_last::<ONE>);
        wait_for::<ONE>(1);
        beside::<ONE>(|| {
            run_the_last::<ONE>();
            if FORKS {
                run_the_last::<ONE>()
            }
        });
        for number in PARENT..=if FORKS { GRANDCHILD } else { CHILD } {
            let heard = its.waits(cx, W::whom(number));
            let heard = heard.expect("a child is there, and its parent hears ECHILD");
            assert_eq!(heard, has_ended(number), "whom process 1 hears of")
        }
        let nobody = its.waits(cx, Whom::Everybody);
        assert_eq!(nobody, None, "everybody has been waited for");
        leaves_with(cx, 0)
    });
    run_the_first::<ONE>();
    join_all::<ONE>();
    run_all::<ONE>();
    drop(first);
    nothing_is_left::<ONE>()
}
fn parent<const FORKS: bool, const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    let child = its.fork(cx, child::<FORKS, ONE>);
    its.commit(&mut cx.at, child).expect("nobody ends it");
    reach::<ONE>(1);
    leaves_with(cx, PARENT)
}
fn child<const FORKS: bool, const ONE: bool>(cx: Cpu<'_, '_, ONE>, its: &Its<Loom<ONE>>) {
    if FORKS {
        let child = its.fork(cx, |cx, _| leaves_with(cx, GRANDCHILD));
        its.commit(&mut cx.at, child).expect("nobody ends it");
    }
    leaves_with(cx, CHILD)
}

/// Process 1 leaves beside a parent and that one's child. Whoever comes last, nobody has a number after that.
fn process_1_leaves_too<const ONE: bool>() {
    HEARD.take();
    start::<ONE>(add);
    let first = launch(kernel::<ONE>(), |cx, its| {
        let child = its.fork(cx, parent::<false, ONE>);
        its.commit(&mut cx.at, child)
            .expect("nobody ends process 1");
        beside::<ONE>(run_the_last::<ONE>);
        wait_for::<ONE>(1);
        beside::<ONE>(run_the_last::<ONE>);
        leaves_with(cx, 0)
    });
    run_the_first::<ONE>();
    join_all::<ONE>();
    run_all::<ONE>();
    drop(first);
    nothing_is_left::<ONE>()
}
