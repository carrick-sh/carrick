//! Memory that a test has taken, so that nobody else gets it. So whoever allocates fails exactly where the test
//! wants that.
use carrick_arch::{KernelStack, PAGE};
use carrick_kernel::drain_here;
use carrick_mem::{Array, Bytes, Counted, Sys};
use carrick_sync::{At, Top};

pub struct Hoard<S: Sys> {
    frames: Array<Counted<S>, S>,
    /// Those beside one that is free.
    between: Array<Counted<S>, S>,
    stacks: Array<KernelStack, S>,
    /// Pieces of the heap, 64 bytes long, 128, and so on up to a page.
    pieces: [Array<Bytes<S>, S>; SIZES],
    /// The first one of a page whose others are spare. Without it, the heap would give the page back, and that's a free
    /// frame.
    firsts: Array<Bytes<S>, S>,
}
/// So many frames that a hoard leaves.
#[derive(Clone, Copy, Debug)]
pub enum Free {
    /// No two are neighbours, so whatever wants several takes just one.
    Apart(usize),
    /// All are neighbours. So whatever would like several gets them, and those that come after it don't.
    SideBySide(usize),
}
/// How many sizes a piece of the heap can have.
pub const SIZES: usize = 7;
/// More pieces than a launch or a fork needs of any size. If there were too few, a test could never take away the last ones that
/// somebody asks for.
pub const ENOUGH: usize = 32;
static ZEROS: [u8; PAGE] = [0; PAGE];
/// Whether its page begins with it, and has others too. As long as a hoard has that one, the page isn't whole, and stays with the heap.
fn is_first<S: Sys>(piece: &Bytes<S>, size: usize) -> bool {
    64 << size < PAGE && piece.as_ptr().addr().is_multiple_of(PAGE)
}
impl<S: Sys> Hoard<S> {
    /// Of a machine that has so many bytes.
    pub fn new(at: &mut At<'_, Top>, ram: u64) -> Hoard<S> {
        let mut all = Hoard {
            frames: Array::new(),
            between: Array::new(),
            stacks: Array::new(),
            pieces: [const { Array::new() }; SIZES],
            firsts: Array::new(),
        };
        let frames = (ram / PAGE as u64) as usize;
        for all in [&mut all.frames, &mut all.between] {
            all.reserve(at, frames).expect("room for the frames")
        }
        all.stacks.reserve(at, 64).expect("room for the stacks");
        all.firsts.reserve(at, frames).expect("room for the firsts");
        // Each time that somebody runs short of one size, the heap may cut one more page for it, and the hoard keeps what it
        // finds of that. So a test that goes on for long needs a larger machine.
        for pieces in &mut all.pieces {
            let room = pieces.reserve(at, frames.max(8_192));
            room.expect("room for the pieces")
        }
        all
    }
    /// It gets enough pieces of each size. Otherwise it has only those that somebody before left spare, and gets the others while tries
    /// fail. A program that doesn't make all tries itself has to begin with this: how many are spare then isn't always the same.
    pub fn stocks_up(&mut self, at: &mut At<'_, Top>) {
        for (size, pieces) in self.pieces.iter_mut().enumerate() {
            while pieces.len() < ENOUGH {
                let piece = Bytes::new(at, &ZEROS[..64 << size]).expect("room for a piece");
                let to = if is_first(&piece, size) {
                    &mut self.firsts
                } else {
                    &mut *pieces
                };
                to.push(piece).ok().expect("room")
            }
        }
    }
    /// Takes all that there is, and then leaves just so much: these frames, these spare stacks, and enough pieces of
    /// all sizes but one. Without a number, the spare stacks stay where they
    /// are. Only a test in which some CPU is busy until [`give_back`](Hoard::give_back) may take them: the idle
    /// check wants a thread for each stack that is out (STACK).
    pub fn leave(
        &mut self,
        at: &mut At<'_, Top>,
        frames: Free,
        stacks: Option<usize>,
        short: Option<(usize, usize)>,
    ) {
        let memory = S::memory();
        self.take_frames(at);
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
            let mut left = few.map_or(ENOUGH, |short| short.1);
            while left > 0
                && let Some(piece) = pieces.pop()
            {
                if is_first(&piece, size) {
                    self.firsts.push(piece).ok().expect("room")
                } else {
                    drop(piece);
                    left -= 1
                }
            }
        }
        // Of those that are a page long, the heap keeps a few.
        self.take_frames(at);
        let (frames, each) = match frames {
            Free::Apart(frames) => (frames, 2),
            Free::SideBySide(frames) => (frames, 1),
        };
        let mut left = 0;
        while left < frames {
            let frame = self.frames.pop().expect("a frame");
            if frame.frame().0.is_multiple_of(each) {
                drop(frame);
                left += 1
            } else {
                self.between.push(frame).ok().expect("room")
            }
        }
        for _ in 0..stacks.unwrap_or(0) {
            memory.stacks.give(
                &mut at.lend(),
                self.stacks.pop().expect("a spare stack is still there"),
            )
        }
        drain_here::<S>(&mut at.lend())
    }
    /// All that are free, also those that are on their way back.
    fn take_frames(&mut self, at: &mut At<'_, Top>) {
        drain_here::<S>(&mut at.lend());
        while let Ok(frame) = S::memory().frames.take(at) {
            let full = self.frames.push(frame);
            full.ok().expect("no more than there are")
        }
    }
    /// A stack doesn't go back by itself.
    pub fn give_back(mut self, at: &mut At<'_, Top>) {
        while let Some(stack) = self.stacks.pop() {
            S::memory().stacks.give(&mut at.lend(), stack)
        }
    }
}
