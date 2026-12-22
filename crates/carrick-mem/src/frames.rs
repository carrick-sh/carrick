//! Frames of RAM, and who counts them.
use crate::{MemObject, Pool, Space, Sys};
use carrick_arch::Frame;
use carrick_sync::{At, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::BootRecord;
use core::marker::PhantomData;

/// Memory ran out. Always possible, and never fatal by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

/// The machine's memory. The kernel has the only one, and it lives as long as the machine.
pub struct Memory<S: Sys> {
    pub frames: Frames<S>,
    pub(crate) spaces: Pool<Space<S>>,
    pub(crate) objects: Pool<MemObject<S>>,
}
impl<S: Sys> Memory<S> {
    /// # Safety
    /// Everything from the record's `free_base` to the end of RAM is unused.
    pub unsafe fn new(record: &'static BootRecord) -> Memory<S> {
        todo!()
    }
}

pub struct Frames<S: Sys> {
    free: Locked<FreeFrames, HeapL, S>,
}
impl<S: Sys> Frames<S> {
    /// Already zeroed. Handed out densely, so that the host can back them with large pages.
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, NoMemory> {
        todo!()
    }
}
struct FreeFrames {
    untouched: Frame,
}
impl Law for FreeFrames {
    /// Nothing waits for this lock's state.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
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
        todo!()
    }
}
impl<S: Sys> Drop for Counted<S> {
    fn drop(&mut self) {
        todo!()
    }
}

/// What a page map holds for one page. An image's page is never written, counted or freed.
pub enum PageRef<S: Sys> {
    Ram(Counted<S>),
    Image(Frame),
}
