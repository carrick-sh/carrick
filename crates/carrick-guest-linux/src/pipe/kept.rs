//! The one page that a pipe keeps for its next write.
use super::wrong;
use carrick_mem::{Counted, NoMemory, Sys};
use carrick_sync::{At, MayAllocate};
use core::mem::ManuallyDrop;

/// A page that was read empty, and stays for the next write. A pipe has one at most, and none before somebody has written to it.
///
/// **It belongs to whoever has the pipe's turn,** like all of the pipe's pages, and goes with the pipe. Nobody else can have it, also when
/// memory is short. So whoever waits for memory hears the same as if a byte were in the pipe: it isn't on its way.
pub(crate) struct Kept<S: Sys>(Option<Counted<S>>);
impl<S: Sys> Kept<S> {
    pub(crate) const fn none() -> Self {
        Kept(None)
    }
    /// A page for a write. Its old bytes are still there, so nobody may read more than is written to it.
    pub(crate) fn page<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
    ) -> Result<Counted<S>, NoMemory> {
        if wrong!(AWriteForgetsTheKeptPage) {
            return S::memory().frames.take(at);
        }
        match self.0.take() {
            Some(page) => Ok(page),
            None => S::memory().frames.take(at),
        }
    }
    /// Nobody needs this one just now. If the pipe has one already, this one goes.
    pub(crate) fn keeps(&mut self, page: Counted<S>) {
        #[cfg(carrick_planted)]
        if wrong!(AKeptPageIsPromised) {
            S::memory().frames.promises()
        }
        if self.0.is_none() {
            self.0 = Some(page)
        } else if wrong!(TheSecondPageIsLost) {
            let _lost = ManuallyDrop::new(page);
        }
    }
}
#[cfg(carrick_planted)]
impl<S: Sys> Drop for Kept<S> {
    fn drop(&mut self) {
        if wrong!(AKeptPageStaysBehind) {
            let _lost = ManuallyDrop::new(self.0.take());
        }
    }
}
