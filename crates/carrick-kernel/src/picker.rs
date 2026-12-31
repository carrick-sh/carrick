//! Who ends when memory runs out (#4980).
//!
//! **Whoever asks for memory only waits.** One thread of the kernel's own picks, and nobody else. It waits beside the line for memory until
//! that is dry: the first in line can't go on without a frame, there is none, and none is on its way. Then the container that uses the most
//! loses its largest memory, with every program that has it. What a program asks for says nothing about whether it ends.
//!
//! It has its stack from the start, and never asks for memory itself.
use crate::{Kernel, Thread};
use carrick_mem::{Picked, Ref, Sys};
use carrick_sync::{At, Current, Top};
use carrick_wire::wrong;

/// It goes on as long as the machine. `first` is the machine's first thread, and nobody has started it yet.
pub(crate) fn picks<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
    first: Ref<Thread<S>>,
) {
    let frames = &S::memory().frames;
    frames.somebody_picks(at);
    if !wrong!(TheFirstBeginsBesideThePicker) {
        Thread::start(&first, at)
    }
    drop(first);
    loop {
        let turn = frames.waits_until_dry(at, me);
        // What ended while the choice still had it is on this CPU's list, and may be enough. The mark notes that, and this thread's next sleep
        // empties the list.
        let chosen = S::memory().who_ends(&mut at.lend());
        match frames.marks(at, me, turn, chosen) {
            Picked::Ends(memory) => kernel.tells_its_programs(at, &memory),
            Picked::NobodyIsLeft => (),
            Picked::IsOld(chosen) => drop(chosen),
        }
    }
}
