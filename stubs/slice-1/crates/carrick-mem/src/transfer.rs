//! Copies to and from a program.
use crate::{AccessError, Counted, Space, Sys};
use carrick_arch::UserVa;
use carrick_sync::{At, Current, MayWaitForever};
use carrick_arch::Arch;
use carrick_wire::{Racy, check, must};

/// Bytes in the user half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserRange {
    start: UserVa,
    len: usize,
}
impl UserRange {
    /// `None` if any of it is outside the user half.
    pub fn new(start: u64, len: usize) -> Option<UserRange> {
        todo!()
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
        // SAFETY: `from` is `len` bytes of kernel memory, and `step` has checked the rest.
        self.step(from.len(), |user, len| unsafe { S::A::copy_user(user, from.as_ptr().as_ptr(), len) })
    }
    /// Fills `to` from the program.
    pub fn get<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        // SAFETY: as in `put`.
        self.step(to.len(), |user, len| unsafe { S::A::copy_user(to.as_ptr().as_ptr(), user, len) })
    }
    /// Slice 1: the CPU's own copy, into the space that is active here. What it refuses is a fault.
    fn step(&mut self, len: usize, copy: impl FnOnce(*mut u8, usize) -> usize) -> Result<(), AccessError> {
        check(len <= self.left.len, "a copy larger than what is left");
        if !self.space.is_active() {
            todo!("slice 2: a space that isn't active here")
        }
        let copied = len - copy(self.left.start.get() as *mut u8, len);
        self.done += copied;
        self.left = must(UserRange::new(self.left.start.get() + copied as u64, self.left.len - copied), "inside");
        if copied == len { Ok(()) } else { Err(AccessError::Fault { done: self.done }) }
    }
}
