//! Copies to and from a program.
use crate::{AccessError, Space, Sys};
use carrick_arch::{Access, Arch, PAGE, UserVa};
use carrick_sync::{At, Current, MayWaitForever};
use carrick_wire::{Count, Racy, check, index, must, wrong};
use core::iter::{Empty, empty};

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
///
/// The program's side may be in several pieces, as writev(2) has them. `Later` has those behind the first.
pub struct Transfer<'s, S: Sys, Later = Empty<UserRange>> {
    space: &'s Space<S>,
    /// What is left of the piece at hand.
    piece: UserRange,
    later: Later,
    /// In all pieces together.
    ///
    /// Bare: a count of bytes.
    left: usize,
    /// Bare: a count of bytes.
    done: usize,
}
impl<'s, S: Sys> Transfer<'s, S> {
    pub fn new(space: &'s Space<S>, range: UserRange) -> Transfer<'s, S> {
        Transfer {
            space,
            piece: range,
            later: empty(),
            left: range.len,
            done: 0,
        }
    }
}
impl<'s, S: Sys, Later: Iterator<Item = UserRange>> Transfer<'s, S, Later> {
    /// One piece behind the other, and `len` bytes of them. There must be as many.
    ///
    /// Bare: a count of bytes.
    pub fn of_pieces(space: &'s Space<S>, pieces: Later, len: usize) -> Self {
        Transfer {
            space,
            piece: UserRange { start: 0, len: 0 },
            later: pieces,
            left: len,
            done: 0,
        }
    }
    /// Bare: a count of bytes.
    pub fn left(&self) -> usize {
        self.left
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
    /// Piece by piece.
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
        check(len <= self.left, "a copy longer than what is left");
        let mut copied = 0;
        while copied < len {
            if self.piece.is_empty() {
                self.piece = must(self.later.next(), "the pieces are shorter than they say");
                continue;
            }
            let some = self.piece.len.min(len - copied);
            let part = must(ours.part(copied, some), "a part of what is left");
            self.copy_in_one(at, me, access, &part, &cpu)?;
            copied += some
        }
        Ok(())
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
    fn copy_in_one<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        access: Access,
        ours: &Racy<'_>,
        cpu: impl Fn(UserVa, *mut u8, usize) -> usize,
    ) -> Result<(), AccessError> {
        let len = ours.len();
        if len > 0 {
            S::count(Count::Copy)
        }
        let may_ask = self.space.is_active() || wrong!(CopiesIntoAnySpace);
        let all = ours.as_ptr().as_ptr();
        // Only for a byte that it still has to copy. An empty range may end where the user half does.
        let place = |done: usize| {
            let at = UserVa::new(self.piece.start + done as u64);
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
            self.piece.start += copied as u64;
        }
        self.piece.len -= copied;
        if !(wrong!(NoMemoryForgetsTheBytes) && matches!(end, Err(AccessError::NoMemory))) {
            self.left -= copied
        }
        self.done += copied;
        end.map_err(|why| match why {
            AccessError::Fault { .. } if wrong!(OnlyTheLastPieceCounts) => {
                AccessError::Fault { done: copied }
            }
            AccessError::Fault { .. } => AccessError::Fault { done: self.done },
            AccessError::Killed(_) | AccessError::NoMemory => why,
        })
    }
}
