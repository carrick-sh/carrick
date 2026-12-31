//! What the possibility of a [hidden thread](crate::HiddenRole) costs a program that never has one. Its life itself is in `operations.rs`, because there
//! it has something to do.
use super::{
    machine::{has_closed, kernel, nothing_is_left, run_the_first, start, steps, taken},
    plain::{add, at_the_farewell, exited, launch},
    platform::whole,
};
use std::cell::Cell;

scenarios! {
    a_program_without_one_pays_nothing = a_program_without_one_pays_nothing::<SHIPS>, Some(0);
}

std::thread_local! {
    /// The steps of all until the program's last call is over, and until its thread has said that it goes.
    static STEPS: [Cell<u64>; 2] = const { [const { Cell::new(0) }; 2] };
}
/// One CPU, and so one order. The program's only thread says that it goes, and that takes no step through any list. The whole life of the
/// process takes as many steps, pieces, frames and stacks as before there were hidden threads (at 535902059a).
fn a_program_without_one_pays_nothing<const SHIPS: bool>() {
    start::<SHIPS>(add);
    let (steps_before, before) = (steps(), taken());
    let process = launch(kernel::<SHIPS>(), |cx, _| {
        cx.end_thread(exited(3));
        STEPS.with(|all| all[0].set(steps()));
        at_the_farewell(|| STEPS.with(|all| all[1].set(steps())))
    });
    run_the_first::<SHIPS>();
    assert_eq!(has_closed(&process), Some(exited(3)), "how it ended");
    let [call, farewell] = STEPS.with(|all| [all[0].get(), all[1].get()]);
    assert_eq!(farewell - call, 0, "steps as the last thread goes");
    drop(process);
    nothing_is_left::<SHIPS>();
    let taken = taken();
    let taken = [0, 1, 2].map(|n| taken[n] - before[n]);
    println!("{} steps, and {taken:?}", steps() - steps_before);
    assert_eq!(steps() - steps_before, 86, "steps in its whole life");
    assert_eq!(taken, [10, 1, 1], "pieces, frames and stacks")
}
