//! Copies to and from a program.
use crate::{AccessError, Space, Sys};
use carrick_arch::{Access, Arch, PAGE, UserVa};
use carrick_sync::{At, Current, MayWaitForever};
use carrick_wire::{Count, Racy, check, index, must, wrong};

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
/// gets the CPU's own copy, and in any other each page is held while its bytes move.
pub struct Transfer<'s, S: Sys> {
    space: &'s Space<S>,
    left: UserRange,
    /// Bare: a count of bytes.
    done: usize,
}
impl<'s, S: Sys> Transfer<'s, S> {
    pub fn new(space: &'s Space<S>, range: UserRange) -> Transfer<'s, S> {
        Transfer {
            space,
            left: range,
            done: 0,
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
        self.copy(at, me, Access::Write, from, |program, ours, len| {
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
        self.copy(at, me, Access::Read, to, |program, ours, len| {
            // SAFETY: as above.
            unsafe { S::A::read_user(ours, program, len) }
        })
    }
    /// `cpu` gets the program's address, ours and the length, and says how much it hasn't copied.
    ///
    /// It refuses where a page isn't there, or is still shared, or somebody is changing the mappings at that moment.
    /// So that page is repaired, and the kernel copies up to its end by itself, while nobody can change it again. What
    /// can't be repaired is the program's mistake. If the space isn't the active one, the CPU isn't asked.
    ///
    /// `cpu` is only called while the program's address is in the active space, and all of the range is in the user
    /// half. Ours is valid for the length, and nobody has a reference to it.
    ///
    /// Bare: counts of bytes, as the CPU's own copy has them.
    fn copy<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        access: Access,
        ours: &Racy<'_>,
        cpu: impl Fn(UserVa, *mut u8, usize) -> usize,
    ) -> Result<(), AccessError> {
        let len = ours.len();
        check(len <= self.left.len, "a copy longer than what is left");
        if len > 0 {
            S::count(Count::Copy)
        }
        let may_ask = self.space.is_active() || wrong!(CopiesIntoAnySpace);
        let all = ours.as_ptr().as_ptr();
        // Only for a byte that it still has to copy. An empty range may end where the user half does.
        let place = |done: usize| {
            let at = UserVa::new(self.left.start + done as u64);
            must(at, "all of the range is in the user half")
        };
        let copy = |done: usize, len: usize| len - cpu(place(done), all.wrapping_add(done), len);
        let mut copied = 0;
        let end = loop {
            if copied == len {
                break Ok(());
            }
            if may_ask {
                copied += copy(copied, len - copied);
                if copied == len {
                    break Ok(());
                }
            }
            if wrong!(ACopyTriesOnce) {
                break Err(AccessError::Fault { done: 0 });
            }
            let first = index(place(copied).get() % PAGE as u64);
            let piece = (PAGE - first).min(len - copied);
            let held = |page: &Racy<'_>| {
                if wrong!(RepairLetsGoBeforeTheBytes) {
                    return 0;
                }
                let theirs = must(page.part(first, piece), "a piece is in one page");
                let ours = must(ours.part(copied, piece), "a piece is a part of the copy");
                match access {
                    Access::Write => ours.move_to(&theirs),
                    Access::Read | Access::Execute => theirs.move_to(&ours),
                }
                piece
            };
            match self.space.with_page(at, me, place(copied), access, held) {
                Ok(_) if wrong!(RepairForgetsTheRest) => copied = len,
                Ok(done) => copied += done,
                Err(why) => break Err(why),
            }
        };
        if copied == len || !wrong!(CopyStartsAgain) {
            self.left.start += copied as u64;
        }
        self.left.len -= copied;
        self.done += copied;
        end.map_err(|why| match why {
            AccessError::Fault { .. } => AccessError::Fault { done: self.done },
            AccessError::Killed(_) | AccessError::NoMemory => why,
        })
    }
}
