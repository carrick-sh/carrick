//! A program starts a process that begins empty, and waits until that has loaded (#5219). Beside it, somebody kills the caller or the
//! child, or ends their container.
//!
//! The commit is a fork's, and `forks.rs` has that beside every end. So the kills begin after it here. Whatever happens, the caller
//! hears one answer or its own kill, everybody leaves, and nothing is left.
use super::{
    machine::{
        beside, has_closed, is_empty, join_all, kernel, nothing_is_left, reach, run_the_first,
        runs_beside, start, wait_for,
    },
    plain::{Its, add, knows_of_its_end, launch, leaves, take_loads},
    platform::{Loom, top, whole},
};
use crate::{Cx, Kill, Process};
use carrick_arch::{KernelStack, Pages};
use carrick_mem::Ref;
use carrick_sync::{Ended, Until};
use carrick_wire::{How, StartError};
use std::cell::Cell;

/// Who is ended while the child loads, or else what goes wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Ends {
    caller: bool,
    child: bool,
    container: bool,
    fails: bool,
}
const NOBODY: u8 = 0;
const CALLER: u8 = 1;
const CHILD: u8 = 2;
const CONTAINER: u8 = 4;
/// Not a kill: the load finds a bad program.
const FAILS: u8 = 8;
impl Ends {
    const fn of(who: u8) -> Ends {
        Ends {
            caller: who & CALLER != 0,
            child: who & CHILD != 0,
            container: who & CONTAINER != 0,
            fails: who & FAILS != 0,
        }
    }
}

scenarios! {
    nobody_is_killed = beside_a_load::<NOBODY, true, SHIPS>, Some(2), Some(2);
    the_load_fails = beside_a_load::<FAILS, true, SHIPS>, Some(2), Some(2);
    the_load_fails_and_the_caller_is_killed = beside_a_load::<{ FAILS | CALLER }, true, SHIPS>, Some(1), Some(1);
    the_caller_is_killed = beside_a_load::<CALLER, true, SHIPS>, Some(1), Some(2);
    a_killed_caller_leaves_at_once = beside_a_load::<CALLER, false, SHIPS>, Some(1), Some(1);
    the_child_is_killed = beside_a_load::<CHILD, true, SHIPS>, Some(2), Some(2);
    the_container_ends = beside_a_load::<CONTAINER, false, SHIPS>, Some(1), Some(1);
    the_caller_and_the_child_are_killed = beside_a_load::<{ CALLER | CHILD }, true, SHIPS>, Some(1), Some(1);
}

std::thread_local! {
    /// How many steps the child's program has made in this order.
    static STEPS: Cell<u32> = const { Cell::new(0) };
}
/// The caller has heard how the load went, or that it has to go.
const HEARD: u32 = 1;
/// The caller has left.
const LEFT: u32 = 2;
/// The child's program. A whole exit takes dozens of locks, and `exits.rs` has those beside others. So this one leaves once nobody else does
/// anything.
fn makes_a_step<const SHIPS: bool>(cx: &mut Cx<'_, Loom<SHIPS>>, its: &Its<Loom<SHIPS>>) {
    STEPS.set(STEPS.get() + 1);
    leaves(cx, its)
}

/// Each kill comes from a CPU of its own. `STAYS`: the caller, which is the first process of the container, leaves only after everybody
/// else. So nothing but `WHO` ends the child.
fn beside_a_load<const WHO: u8, const STAYS: bool, const SHIPS: bool>() {
    STEPS.set(0);
    start::<SHIPS>(add);
    let first = launch(kernel::<SHIPS>(), |cx, its| {
        let ends = Ends::of(WHO);
        let load = if ends.fails {
            Err(StartError::BadProgram)
        } else {
            Ok(())
        };
        let before = is_held(cx);
        let ready = its.launches(cx, load, |cx, its| {
            wait_for::<SHIPS>(if STAYS { HEARD } else { LEFT });
            makes_a_step(cx, its)
        });
        take_loads();
        let child = its.commit(&mut cx.at, ready).expect("nobody has ended it");
        let child = its.lives().who_is(&mut cx.at, child);
        let container = cx.process().container().clone();
        runs_beside::<SHIPS>();
        for (kills, whom) in [(ends.caller, cx.process()), (ends.child, &child)] {
            if kills {
                let whom = whom.clone();
                beside::<SHIPS>(move || whom.end(&mut top(), Kill::Asked))
            }
        }
        if ends.container {
            beside::<SHIPS>(move || container.end(&mut top(), Kill::Asked))
        }
        hears(cx, &child, ends, before);
        drop(child);
        reach::<SHIPS>(HEARD);
        if STAYS {
            join_all::<SHIPS>();
            if !ends.child && !ends.container && !ends.fails {
                assert_eq!(
                    STEPS.get(),
                    1,
                    "nobody has ended the child, and so many steps of it"
                )
            }
        }
        leaves(cx, its)
    });
    run_the_first::<SHIPS>();
    reach::<SHIPS>(LEFT);
    join_all::<SHIPS>();
    assert!(is_empty(&first), "somebody is still in the container");
    drop(first);
    nothing_is_left::<SHIPS>()
}
/// What the caller's container holds beside its memories: stacks, and what is still to be loaded.
fn is_held<const SHIPS: bool>(cx: &Cx<'_, Loom<SHIPS>>) -> Pages {
    cx.process().container().tally().held()
}
/// What a personality's call does after the commit.
fn hears<const SHIPS: bool>(
    cx: &mut Cx<'_, Loom<SHIPS>>,
    child: &Ref<Process<Loom<SHIPS>>>,
    ends: Ends,
    before: Pages,
) {
    let ended_itself = ends.caller || ends.container;
    match child.loaded_or_gone(&mut cx.at, &cx.me, Until::default()) {
        Ok(Ok(())) => {
            assert!(!ends.fails, "the load has failed");
            assert_eq!(
                take_loads(),
                1,
                "it counts as loaded, and so many have loaded"
            );
            // The child's stack may be gone already, if somebody has ended it.
            let more = is_held(cx).0 - before.0;
            assert!(
                [0, KernelStack::PAGES].contains(&more),
                "it has loaded, and the container holds {more} pages more: the description still counts"
            )
        }
        Ok(Err(why)) => {
            match why {
                StartError::BadProgram => assert!(ends.fails, "the program is a good one"),
                StartError::Killed => {
                    assert!(ends.child || ended_itself, "nobody has ended the child")
                }
                other @ (StartError::NoMemory
                | StartError::NoPersonality
                | StartError::SharedPage
                | StartError::BadMount
                | StartError::NotFound) => panic!("why it never ran: {other:?}"),
            }
            assert_eq!(STEPS.get(), 0, "it never ran, and has made a step");
            // As if somebody had killed it. Only the first answer says what was wrong with the program.
            let end = has_closed(child).expect("its load has failed, and it hasn't closed yet");
            assert_eq!(end.how, How::Killed, "how it ended")
        }
        Err(why) => {
            assert!(matches!(why, Ended::Killed(_)), "it waits without a time");
            assert!(ended_itself, "nobody has ended the caller");
            knows_of_its_end(cx)
        }
    }
}
