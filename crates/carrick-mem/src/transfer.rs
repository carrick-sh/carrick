//! Copies to and from a program.
use crate::{AccessError, Counted, Space, Sys};
use carrick_arch::{Arch, UserVa};
use carrick_sync::{At, Current, MayWaitForever};
use carrick_wire::{Count, Racy, check, must, wrong};

/// Bytes in the user half, or none at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserRange {
    /// Not a [`UserVa`], because a range that is used up may end at the very top.
    ///
    /// Bare: an address that may be just behind the user half.
    start: u64,
    /// Bare: a count of bytes.
    len: usize,
}
impl UserRange {
    /// `None` if any of it is outside the user half.
    ///
    /// Bare: an address and a count of bytes, and this makes the type of them.
    pub fn new(start: u64, len: usize) -> Option<UserRange> {
        let end = start.checked_add(len as u64)?;
        (end <= UserVa::END).then_some(UserRange { start, len })
    }
    /// Bare: a count of bytes.
    pub fn len(self) -> usize {
        self.len
    }
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
    /// The first `n` bytes, and the rest. `None` if there aren't that many.
    ///
    /// Bare: a count of bytes.
    pub fn split_at(self, n: usize) -> Option<(UserRange, UserRange)> {
        let rest = UserRange {
            start: self.start.checked_add(n as u64)?,
            len: self.len.checked_sub(n)?,
        };
        Some((UserRange { len: n, ..self }, rest))
    }
}

/// One copy in progress, and the only way kernel code touches user memory. It remembers how far it
/// got, so a copy can carry on after a wait. The space may be another program's: only the active one
/// gets the CPU's own copy.
pub struct Transfer<'s, S: Sys> {
    space: &'s Space<S>,
    left: UserRange,
    /// Bare: a count of bytes.
    done: usize,
    /// Taken before any lock, so that nothing inside one can run out of memory.
    #[expect(dead_code, reason = "slice 2: a page that has to be made")]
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
    /// Bare: a count of bytes.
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
        self.copy(at, me, from, |program, ours, len| {
            // SAFETY: `copy` says so. The CPU's own copy needs no reference to either side.
            unsafe { S::A::write_user(program, ours, len) }
        })
    }
    /// Fills `to` from the program.
    pub fn get<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.copy(at, me, to, |program, ours, len| {
            // SAFETY: as above.
            unsafe { S::A::read_user(ours, program, len) }
        })
    }
    /// `cpu` gets the program's address, ours and the length, and says how much it hasn't copied.
    ///
    /// Somebody may be changing the mappings at that moment, and a new page isn't there yet. So the CPU tries
    /// the rest once more while nobody can. Every page is there then, and what it still refuses is the
    /// program's mistake.
    ///
    /// The program's address is in the active space, and all of the range is in the user half. Ours is
    /// valid for the length, and nobody has a reference to it.
    ///
    /// Bare: counts of bytes, as the CPU's own copy has them.
    fn copy<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        ours: &Racy<'_>,
        cpu: impl Fn(UserVa, *mut u8, usize) -> usize,
    ) -> Result<(), AccessError> {
        let len = ours.len();
        check(len <= self.left.len, "a copy longer than what is left");
        #[expect(clippy::todo, reason = "slice 2: another program's memory")]
        if !self.space.is_active() && !wrong!(CopiesIntoAnySpace) {
            todo!("slice 2: another program's memory")
        }
        // An empty range may end where the user half does, and that is no program's address.
        let Some(program) = UserVa::new(self.left.start) else {
            return Ok(());
        };
        if len > 0 {
            S::count(Count::Copy)
        }
        let ours = ours.as_ptr().as_ptr();
        let mut copied = len - cpu(program, ours, len);
        if copied < len && !wrong!(ACopyTriesOnce) {
            let rest = UserVa::new(program.get() + copied as u64);
            let rest = must(rest, "all of the range is in the user half");
            let again = || cpu(rest, ours.wrapping_add(copied), len - copied);
            copied = len - self.space.unchanged(at, me, again);
        }
        if copied == len || !wrong!(CopyStartsAgain) {
            self.left.start += copied as u64;
        }
        self.left.len -= copied;
        self.done += copied;
        if copied < len {
            return Err(AccessError::Fault { done: self.done });
        }
        Ok(())
    }
}
