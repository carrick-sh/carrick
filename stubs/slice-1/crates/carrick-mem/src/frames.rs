//! Frames of RAM, and who counts them.
#![expect(clippy::disallowed_types, reason = "whoever drops a count releases, and the last one acquires")]
use crate::{MemObject, Pool, Space, Stacks, Sys, heap::Heap};
use carrick_arch::{Arch, Frame, PAGE};
use carrick_sync::{At, Drain, Errand, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::{Atomics, Count, Gpa, StartError, check, index, low_byte, must};
use core::{
    marker::PhantomData,
    ops::Range,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering::*, fence},
};

/// Memory ran out. Always possible, and never fatal by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;
impl From<NoMemory> for StartError {
    fn from(_: NoMemory) -> Self {
        StartError::NoMemory
    }
}

/// The machine's memory. There is one, at [`Sys::memory`].
pub struct Memory<S: Sys> {
    pub frames: Frames<S>,
    pub stacks: Stacks<S>,
    pub(crate) heap: Heap<S>,
    pub(crate) spaces: Pool<Space<S>>,
    pub(crate) objects: Pool<MemObject<S>>,
}
impl<S: Sys> Memory<S> {
    /// Takes the start of `free` for its own table: 4 bytes for each frame.
    ///
    /// # Safety
    /// Called once in the life of the machine. `free` is whole frames of RAM that nobody has used, so
    /// they are zero. The result goes where [`Sys::memory`] finds it before it is used, and never
    /// moves again.
    pub unsafe fn new(free: Range<Gpa>) -> Memory<S> {
        Memory {
            // SAFETY: the caller's.
            frames: unsafe { Frames::new(free) },
            stacks: Stacks::new(),
            heap: Heap::new(),
            spaces: Pool::new::<S>(),
            objects: Pool::new::<S>(),
        }
    }
    /// For what lives as long as the machine, such as a personality. It is never freed, and no test
    /// counts it as a leak.
    pub fn keep<T: Send + Sync + 'static, H: MaySleep>(
        &'static self,
        at: &mut At<'_, H>,
        v: T,
    ) -> Result<&'static T, NoMemory> {
        todo!()
    }
    /// The same for what is too big for a stack, up to 2 MiB. It starts as zeros.
    pub fn keep_zeroed<T: Atomics + 'static, H: MaySleep>(
        &'static self,
        at: &mut At<'_, H>,
        n: usize,
    ) -> Result<&'static [T], NoMemory> {
        todo!()
    }
    /// For the idle check, when every CPU is idle. The heap adds up, every frame is free or out, and no
    /// stack was ever used past [`Stacks::MOST`].
    pub fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        self.heap.check(at)?;
        self.frames.check(at)?;
        self.stacks.check(at)
    }
}

pub struct Frames<S: Sys> {
    free: Locked<FreeFrames, HeapL, S>,
    /// One word for each frame, from `first` on. Only this table says whether a frame is free: what is
    /// written in a frame may be a program's.
    table: &'static [AtomicU32],
    first: Frame,
}
/// Runs of 2ⁿ neighbours, n up to 9, which is 2 MiB. A free run is linked through its own first frame.
struct FreeFrames {
    runs: [Option<NonNull<FreeRun>>; RUN_SIZES],
    /// Nobody has had this one yet, nor any after it.
    untouched: Frame,
    end: Frame,
    out: usize,
}
struct FreeRun {
    next: Option<NonNull<FreeRun>>,
    before: Option<NonNull<FreeRun>>,
    size: u8,
}
// SAFETY: a free run belongs to nobody else, and the lock has the lists.
unsafe impl Send for FreeFrames {}
impl Law for FreeFrames {
    /// Nothing waits for this lock's state.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Frames<S> {
    /// # Safety
    /// As for [`Memory::new`].
    unsafe fn new(free: Range<Gpa>) -> Frames<S> {
        todo!()
    }
    /// Already zeroed. Handed out densely, so that the host can back them with large pages.
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, NoMemory> {
        let run = self.take_run(at, 0)?;
        S::count(Count::FrameOut);
        self.count_of(run.first).store(1, Relaxed);
        Ok(Counted { frame: run.into_first(), from: PhantomData })
    }
    /// 2ⁿ neighbours, already zeroed, aligned to their own size. `NoMemory` if there aren't that many
    /// side by side.
    pub(crate) fn take_run<H: MaySleep>(&self, at: &mut At<'_, H>, n: u8) -> Result<Run<S>, NoMemory> {
        todo!()
    }
    fn count_of(&self, frame: Frame) -> &'static AtomicU32 {
        let n = frame.0.checked_sub(self.first.0).map(index);
        must(n.and_then(|n| self.table.get(n)), "this frame isn't ours to count")
    }
    fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        todo!()
    }
}

/// What the table says about a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Now {
    /// Inside a free run, but not its first frame. Also what nobody has had yet. The word is 0.
    Free,
    /// A free run of 2ⁿ frames starts here. Two neighbours of one size join only if both say so.
    Run(u8),
    /// Out, and so many share it. A run that is out counts as one.
    Out(u32),
}
impl Now {
    const RUN: u32 = 1 << 31;
    const fn read(word: u32) -> Now {
        match word {
            0 => Now::Free,
            n if n & Now::RUN != 0 => Now::Run(low_byte(n as u64)),
            n => Now::Out(n),
        }
    }
    const fn word(self) -> u32 {
        match self {
            Now::Free => 0,
            Now::Run(n) => Now::RUN | n as u32,
            Now::Out(n) => n,
        }
    }
}
const RUN_SIZES: usize = 10;
/// 2ⁿ neighbouring frames with one owner. Dropped, it goes back at the next drain point.
pub(crate) struct Run<S: Sys> {
    first: Frame,
    n: u8,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Run<S> {
    /// Its owner keeps the frames from now on.
    pub(crate) fn into_first(self) -> Frame {
        core::mem::ManuallyDrop::new(self).first
    }
}
impl<S: Sys> Drop for Run<S> {
    fn drop(&mut self) {
        // SAFETY: it had one owner, who has just let go.
        unsafe { bury::<S>(self.first, self.n) }
    }
}

/// What a run says about itself when it's dead, in its own first bytes. Nobody else can use them: the
/// last count has gone, and with it every page-table entry (PAGE).
#[repr(C)]
struct Dead {
    errand: Errand,
    first: Frame,
    n: u8,
}
/// Takes no token, because `Drop` has none. The run goes back at this CPU's next drain point.
///
/// # Safety
/// Nobody uses the run any more.
unsafe fn bury<S: Sys>(first: Frame, n: u8) {
    unsafe fn give_back<S: Sys>(dead: NonNull<Errand>, at: &mut At<'_, Drain>) {
        // SAFETY: `bury` wrote it there, and an errand runs once.
        let Dead { first, n, .. } = unsafe { dead.cast::<Dead>().read() };
        S::memory().frames.free.with(at, |free, _| todo!())
    }
    let dead = S::A::window(first).cast::<Dead>();
    // SAFETY: the caller's. A frame is aligned, and large enough.
    unsafe {
        dead.write(Dead {
            errand: Errand { next: core::cell::Cell::new(None), run: give_back::<S> },
            first,
            n,
        });
        S::drain_list(|list| list.push(dead.cast()))
    }
}

/// One count on a frame of RAM. The last one gives the frame back at the next drain point.
pub struct Counted<S: Sys> {
    frame: Frame,
    from: PhantomData<&'static Memory<S>>,
}
impl<S: Sys> Counted<S> {
    pub fn frame(&self) -> Frame {
        self.frame
    }
}
impl<S: Sys> Clone for Counted<S> {
    fn clone(&self) -> Self {
        let old = S::memory().frames.count_of(self.frame).fetch_add(1, Relaxed);
        check(matches!(Now::read(old), Now::Out(n) if n < Now::RUN - 1), "a frame's count is wrong");
        Counted { frame: self.frame, from: PhantomData }
    }
}
impl<S: Sys> Drop for Counted<S> {
    fn drop(&mut self) {
        if S::memory().frames.count_of(self.frame).fetch_sub(1, Release) == 1 {
            fence(Acquire);
            S::count(Count::FrameBack);
            // SAFETY: that was the last count.
            unsafe { bury::<S>(self.frame, 0) }
        }
    }
}

/// What a page map holds for one page. An image's page is never written, counted or freed.
pub enum PageRef<S: Sys> {
    Ram(Counted<S>),
    Image(Frame),
}
/// The same in 8 bytes, or nothing. Page maps are made of these, because every fork copies them.
pub(crate) struct PageSlot<S: Sys> {
    /// 0, or the frame's number twice, plus 1 for an image's.
    word: u64,
    from: PhantomData<PageRef<S>>,
}
impl<S: Sys> PageSlot<S> {
    pub(crate) const EMPTY: Self = {
        assert!(size_of::<Self>() == 8);
        PageSlot { word: 0, from: PhantomData }
    };
    /// Returns what was there.
    pub(crate) fn put(&mut self, page: Option<PageRef<S>>) -> Option<PageRef<S>> {
        let new = match &page {
            None => 0,
            Some(PageRef::Ram(ram)) => ram.frame.0 << 1,
            Some(PageRef::Image(frame)) => frame.0 << 1 | 1,
        };
        let _its_count = core::mem::ManuallyDrop::new(page); // the word has it now
        Self::unpack(core::mem::replace(&mut self.word, new))
    }
    /// The frame, and whether it is an image's. For filling an entry while the map is locked.
    pub(crate) fn frame(&self) -> Option<(Frame, bool)> {
        (self.word != 0).then_some((Frame(self.word >> 1), self.word & 1 == 1))
    }
    /// One more count on the same page.
    pub(crate) fn share(&self) -> Option<PageRef<S>> {
        let mine = core::mem::ManuallyDrop::new(Self::unpack(self.word)?);
        Some(match &*mine {
            PageRef::Ram(ram) => PageRef::Ram(ram.clone()),
            PageRef::Image(frame) => PageRef::Image(*frame),
        })
    }
    fn unpack(word: u64) -> Option<PageRef<S>> {
        let frame = Frame(word >> 1);
        match (word, word & 1) {
            (0, _) => None,
            (_, 0) => Some(PageRef::Ram(Counted { frame, from: PhantomData })),
            _ => Some(PageRef::Image(frame)),
        }
    }
}
impl<S: Sys> Drop for PageSlot<S> {
    fn drop(&mut self) {
        drop(self.put(None))
    }
}
