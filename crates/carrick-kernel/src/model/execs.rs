//! An exec beside whatever ends its process (`SLICE2.md` 5, meeting 16). Before the commit the old program dies, and after it
//! the new one. Nobody forgets the kill.
//!
//! The new space is there before the second CPU starts, as in a real exec: all that can fail comes first.
use super::{
    machine::{beside, join_all, kernel, nothing_is_left, run_all, start},
    plain::{add, knows_of_its_end, launch, leaves},
    platform::{Loom, top, whole},
};
use crate::{
    Kill, Process,
    process::{Got, Want},
};
use carrick_mem::Space;
use carrick_sync::{At, Top};
use carrick_wire::How;
use loom::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::{cell::Cell, ptr, sync::Arc};

scenarios! {
    a_kill = an_exec_beside::<Killed, true, SHIPS>, None;
    a_kill_at_any_time = an_exec_beside::<Killed, false, SHIPS>, None;
    the_end_of_the_container = an_exec_beside::<Container, true, SHIPS>, None;
}

std::thread_local! {
    /// The process has become the new program in this order, and that one has made its first step.
    static NEW: Cell<[bool; 2]> = const { Cell::new([false; 2]) };
}
/// Who ends the process.
trait Ends {
    fn end<const SHIPS: bool>(process: &Process<Loom<SHIPS>>, at: &mut At<'_, Top>);
}
/// Somebody who has a `Ref` to it.
struct Killed;
impl Ends for Killed {
    fn end<const SHIPS: bool>(process: &Process<Loom<SHIPS>>, at: &mut At<'_, Top>) {
        process.end(at, Kill::Asked)
    }
}
/// The embedder, or the machine's stop.
struct Container;
impl Ends for Container {
    fn end<const SHIPS: bool>(process: &Process<Loom<SHIPS>>, at: &mut At<'_, Top>) {
        process.container().end(at, Kill::Asked)
    }
}

/// With `STAYS` the call returns only after the other CPU is done. So the new program never makes a step.
fn an_exec_beside<W: Ends, const STAYS: bool, const SHIPS: bool>() {
    NEW.take();
    start::<SHIPS>(add);
    let process = launch(kernel::<SHIPS>(), |cx, its| {
        if let [true, _] = NEW.get() {
            NEW.set([true, true]);
            return leaves(cx, its);
        }
        let new = Space::new(&mut cx.at).expect("there is memory");
        let [old_one, new_one] = [&*cx.space, &*new].map(ptr::from_ref);
        let (begins, ended) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let process = cx.process().clone();
        let says = [begins.clone(), ended.clone()];
        beside::<SHIPS>(move || {
            says[0].store(true, Release);
            W::end(&process, &mut top());
            says[1].store(true, Release)
        });
        let was_ended = ended.load(Acquire);
        let has = if let Ok(sole) = cx.narrow() {
            assert!(
                !was_ended,
                "a process becomes another program after its end"
            );
            let ends = cx.process().is_ending(&mut cx.at);
            assert!(
                !ends || begins.load(Acquire),
                "a process ends, and nobody has ended it"
            );
            let old = cx.commit_space(&sole, new);
            NEW.set([true, false]);
            cx.reopen(sole);
            old.release(&mut cx.at, &cx.me);
            new_one
        } else {
            knows_of_its_end(cx);
            old_one
        };
        assert!(ptr::eq(&*cx.space, has), "whose space it dies with");
        if STAYS {
            join_all::<SHIPS>();
            knows_of_its_end(cx)
        }
    });
    run_all::<SHIPS>();
    join_all::<SHIPS>();
    let Some(Got::Closed(end)) = process.members.try_now(&mut top(), &Want::Closed) else {
        panic!("the process hasn't ended")
    };
    let [_, stepped] = NEW.get();
    assert!(!(STAYS && stepped), "a program runs after its end");
    assert!(
        stepped || end.how == How::Killed,
        "nobody ended it: {end:?}"
    );
    drop(process);
    nothing_is_left::<SHIPS>()
}
