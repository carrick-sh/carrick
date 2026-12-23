//! Copies to and from a program.
use crate::{AccessError, Counted, Space, Sys};
use carrick_arch::UserVa;
use carrick_sync::{At, Current, MayWaitForever};
use carrick_wire::Racy;

/// Bytes in the user half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserRange {
    start: UserVa,
    len: usize,
}
impl UserRange {
    /// `None` if any of it is outside the user half.
    pub fn new(start: u64, len: usize) -> Option<UserRange> {
        todo!("T3b: copies")
    }
}

/// One copy in progress, and the only way kernel code touches user memory. It remembers how far it
/// got, so a copy can carry on after a wait. The space may be another program's: only the active one
/// gets the CPU's own copy.
pub struct Transfer<'s, S: Sys> {
    space: &'s Space<S>,
    left: UserRange,
    done: usize,
    /// Taken before any lock, so that nothing inside one can run out of memory.
    spare: Option<Counted<S>>,
}
impl<'s, S: Sys> Transfer<'s, S> {
    pub fn new(space: &'s Space<S>, range: UserRange) -> Transfer<'s, S> {
        Transfer {
            space,
            left: range,
            done: 0,
            spare: None,
        }
    }
    pub fn left(&self) -> usize {
        self.left.len
    }
    /// Writes all of `from` to the program.
    pub fn put<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &Racy<'_>,
    ) -> Result<(), AccessError> {
        todo!("T3b: copies")
    }
    /// Fills `to` from the program.
    pub fn get<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        todo!("T3b: copies")
    }
}
