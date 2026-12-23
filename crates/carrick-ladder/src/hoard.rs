//! Memory that a test has taken, so that nobody else gets it. So whoever allocates fails exactly where the test
//! wants that. And [memory in pieces](in_pieces), where nobody gets two pages side by side.
use crate::{
    fake_cpu::{FakeCpu, Host},
    hosted::boot_with,
    toy::Toy,
};
use carrick_arch::{KernelStack, PAGE};
use carrick_kernel::{Kinds, Real, drain_here, run};
use carrick_mem::{Array, Bytes, Counted, NoMemory, Sys};
use carrick_sync::{At, Top};
use carrick_wire::Count;
use std::mem;

pub struct Hoard<S: Sys> {
    frames: Array<Counted<S>, S>,
    /// Those beside one that is free.
    between: Array<Counted<S>, S>,
    stacks: Array<KernelStack, S>,
    /// Pieces of the heap, 64 bytes long, 128, and so on up to a page.
    pieces: [Array<Bytes<S>, S>; SIZES],
}
/// How many sizes a piece of the heap can have.
pub const SIZES: usize = 7;
/// More pieces than a launch needs of any size.
pub const ENOUGH: usize = 16;
impl<S: Sys> Hoard<S> {
    /// Of a machine that has so many bytes.
    pub fn new(at: &mut At<'_, Top>, ram: u64) -> Hoard<S> {
        let mut all = Hoard {
            frames: Array::new(),
            between: Array::new(),
            stacks: Array::new(),
            pieces: [const { Array::new() }; SIZES],
        };
        let frames = (ram / PAGE as u64) as usize;
        for all in [&mut all.frames, &mut all.between] {
            all.reserve(at, frames).expect("room for the frames")
        }
        all.stacks.reserve(at, 64).expect("room for the stacks");
        for pieces in &mut all.pieces {
            pieces.reserve(at, 8_192).expect("room for the pieces")
        }
        all
    }
    /// Takes all that there is, and then leaves just so much: these frames, of which no two are side by side, these
    /// spare stacks, and enough pieces of all sizes but one. Without a number, the spare stacks stay where they are. Only a test in which some CPU is
    /// busy until [`give_back`](Hoard::give_back) may take them: the idle check wants a thread for each stack that
    /// is out (STACK).
    pub fn leave(
        &mut self,
        at: &mut At<'_, Top>,
        frames: usize,
        stacks: Option<usize>,
        short: Option<(usize, usize)>,
    ) {
        static ZEROS: [u8; PAGE] = [0; PAGE];
        let memory = S::memory();
        drain_here::<S>(&mut at.lend());
        while let Ok(frame) = memory.frames.take(at) {
            self.frames
                .push(frame)
                .ok()
                .expect("no more than there are")
        }
        // Without a frame, nobody can make a new stack or a new piece.
        while stacks.is_some()
            && let Ok(stack) = memory.stacks.take(at)
        {
            self.stacks.push(stack).expect("room")
        }
        for (size, pieces) in self.pieces.iter_mut().enumerate() {
            while let Ok(piece) = Bytes::new(at, &ZEROS[..64 << size]) {
                pieces.push(piece).ok().expect("room")
            }
            let few = short.filter(|short| short.0 == size);
            (0..few.map_or(ENOUGH, |short| short.1)).for_each(|_| drop(pieces.pop()))
        }
        let mut left = 0;
        while left < frames {
            let frame = self.frames.pop().expect("a frame");
            if frame.frame().0.is_multiple_of(2) {
                drop(frame);
                left += 1
            } else {
                self.between.push(frame).ok().expect("room")
            }
        }
        for _ in 0..stacks.unwrap_or(0) {
            memory
                .stacks
                .give(&mut at.lend(), self.stacks.pop().expect("a stack"))
        }
        drain_here::<S>(&mut at.lend())
    }
    /// A stack doesn't go back by itself.
    pub fn give_back(mut self, at: &mut At<'_, Top>) {
        while let Some(stack) = self.stacks.pop() {
            S::memory().stacks.give(&mut at.lend(), stack)
        }
    }
}

/// A machine that has run for long may have no two free frames side by side. In this one nobody ever gets every second
/// frame, so a stream has one page. The only neighbours are where the list of all frames was: 64 KiB, and as much for
/// each 32 MiB of RAM beyond the first. The control thread needs 64 KiB in one piece, before it asks for a command.
pub fn in_pieces<const RAM: usize>(cpus: u32) -> Host {
    type S = Real<FakeCpu>;
    fn all_in_pieces<const RAM: usize>(
        kinds: &mut Kinds<S>,
        at: &mut At<'_, Top>,
    ) -> Result<(), NoMemory> {
        let frames = &S::memory().frames;
        let mut all = Array::<_, S>::new();
        all.reserve(at, (RAM / PAGE).max(8192))?;
        while let Ok(frame) = frames.take(at) {
            all.push(frame).ok().expect("no more than there are")
        }
        while let Some(frame) = all.pop() {
            if frame.frame().0.is_multiple_of(2) {
                mem::forget(frame);
                // In the end the host wants all that are out to have come back, and these never do.
                S::count(Count::FrameBack)
            }
        }
        // The list too, or it goes back when this CPU drains next, and another one may have begun by then.
        drop(all);
        drain_here::<S>(&mut at.lend());
        kinds.add(at, Toy::new(|| ()))
    }
    boot_with(cpus, RAM as u64, |record, cpu| {
        run::<FakeCpu>(record, cpu, all_in_pieces::<RAM>)
    })
}
