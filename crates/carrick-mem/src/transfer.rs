//! Copies to and from a program.
use crate::{AccessError, NoAccess, Space, Sys, TouchError};
use carrick_arch::{Access, Arch, PAGE, UserVa};
use carrick_sync::{At, Current, MayWaitForever};
use carrick_wire::{Count, Racy, check, index, must, wrong};
use core::{
    iter::{Empty, empty},
    num::NonZeroU64,
};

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
    /// The first address in the range, or `None` if it is empty.
    pub fn first(self) -> Option<UserVa> {
        (!self.is_empty()).then(|| {
            must(
                UserVa::new(self.start),
                "all of the range is in the user half",
            )
        })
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
    /// How many bytes from its first one to the next address behind it that can be divided by `n`: 1 to `n`.
    ///
    /// Bare: what an address is divided by, and a count of bytes.
    pub fn to_a_multiple_of(self, n: NonZeroU64) -> u64 {
        n.get().saturating_sub(self.start % n)
    }
}

/// The kernel's side of a copy, and which way the bytes go.
#[derive(Clone, Copy)]
enum Ours<'a> {
    /// To the program.
    Put(Racy<'a>),
    /// To the program, from bytes that nobody changes.
    PutBytes(
        /// Bare: what they mean, only the program knows.
        &'a [u8],
    ),
    /// From the program.
    Get(Racy<'a>),
}
impl Ours<'_> {
    fn access(self) -> Access {
        match self {
            Ours::Put(_) | Ours::PutBytes(_) => Access::Write,
            Ours::Get(_) => Access::Read,
        }
    }
    /// Bare: a count of bytes.
    fn len(self) -> usize {
        match self {
            Ours::Put(ours) | Ours::Get(ours) => ours.len(),
            Ours::PutBytes(ours) => ours.len(),
        }
    }
    /// `None` if it isn't all inside.
    ///
    /// Bare: a place in it, and a count of bytes.
    fn part(self, at: usize, len: usize) -> Option<Self> {
        Some(match self {
            Ours::Put(ours) => Ours::Put(ours.part(at, len)?),
            Ours::PutBytes(ours) => {
                let at = if wrong!(BytesStartOver) { 0 } else { at };
                Ours::PutBytes(ours.get(at..)?.get(..len)?)
            }
            Ours::Get(ours) => Ours::Get(ours.part(at, len)?),
        })
    }
    /// The CPU's own copy. Returns how many bytes it hasn't copied.
    ///
    /// # Safety
    /// As many bytes from `program` on as this has are in the user half.
    ///
    /// Bare: a count of bytes, as the CPU's own copy has it.
    unsafe fn by_cpu<A: Arch>(self, program: UserVa) -> usize {
        match self {
            // SAFETY: the caller's promise, and a `Racy` is what this wants of our side. It takes no reference to either.
            Ours::Put(ours) => unsafe {
                A::write_user(program, ours.as_ptr().as_ptr(), ours.len())
            },
            // SAFETY: the caller's promise.
            Ours::PutBytes(ours) => unsafe { A::write_user_bytes(program, ours) },
            // SAFETY: as for the first.
            Ours::Get(ours) => unsafe { A::read_user(ours.as_ptr().as_ptr(), program, ours.len()) },
        }
    }
    /// The kernel's own, with a part of the program's page that is held.
    fn by_hand(self, theirs: &Racy<'_>) {
        match self {
            Ours::Put(ours) => ours.move_to(theirs),
            Ours::PutBytes(ours) => theirs.copy_from(ours),
            Ours::Get(ours) => theirs.move_to(&ours),
        }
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
    /// The program gets nothing for the next `n` bytes, and its memory stays as it is. Nobody looks whether it's there.
    ///
    /// Bare: a count of bytes.
    pub fn skips(&mut self, n: usize) {
        let mut skipped = 0;
        while skipped < n {
            if self.piece.is_empty() {
                self.piece = must(self.later.next(), "the pieces are shorter than they say");
                continue;
            }
            let some = self.piece.len.min(n - skipped);
            self.piece.start += some as u64;
            self.piece.len -= some;
            self.left -= some;
            self.done += some;
            skipped += some
        }
    }
    /// Writes all of `from` to the program.
    pub fn put<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.copy(at, me, Ours::Put(*from), crate::space::OnKill::End)
    }
    /// All of `from`, or nothing: a number, which Linux writes in one go. It may begin in one page and end in the next. Both pages
    /// are made ready before the first byte goes there, the first page first: if that one is missing or read-only, the second stays
    /// untouched.
    ///
    /// Another thread may take the second page away in between. Then the program has the first bytes, and that is its own doing.
    pub fn put_whole<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &Racy<'_>,
    ) -> Result<(), AccessError> {
        check(from.len() <= size_of::<u64>(), "it's one number");
        check(from.len() <= self.piece.len, "it lies in one piece");
        let page = |of: u64| of / PAGE as u64;
        let last = self.piece.start + (from.len() as u64).saturating_sub(1);
        if page(last) != page(self.piece.start) && !wrong!(HalfANumberIsThere) {
            let first = must(
                UserVa::new(self.piece.start),
                "all of the range is in the user half",
            );
            let last = must(UserVa::new(last), "all of the range is in the user half");
            let order = if wrong!(TheSecondPageComesFirst) {
                [last, first]
            } else {
                [first, last]
            };
            for page in order {
                let ready = self.space.with_page(at, me, page, Access::Write, |_| {});
                ready.map_err(|why| not_copied(why, self.done))?;
            }
        }
        self.put(at, me, from)
    }
    /// The same from bytes that nobody changes meanwhile. Nobody has to be allowed to write to them, so they may be an
    /// image's.
    ///
    /// Bare: what they mean, only the program knows.
    pub fn put_bytes<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &[u8],
    ) -> Result<(), AccessError> {
        self.copy(at, me, Ours::PutBytes(from), crate::space::OnKill::End)
    }
    /// Fills `to` from the program.
    pub fn get<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.copy(at, me, Ours::Get(*to), crate::space::OnKill::End)
    }
    /// Fills `to` from the program, staying in any wait on `Space::change` even if this thread is
    /// killed. Requires a [`Staying`](crate::Staying) proof from the kernel's leaving/`Sole` helpers.
    pub fn get_staying<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        _staying: crate::Staying<'_>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.copy(at, me, Ours::Get(*to), crate::space::OnKill::Stay)
    }
    /// Piece by piece.
    fn copy<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        ours: Ours<'_>,
        on_kill: crate::space::OnKill,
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
            self.copy_in_one(at, me, part, on_kill)?;
            copied += some
        }
        Ok(())
    }
    /// The CPU's own copy refuses where a page isn't there, or is still shared, or somebody is changing the mappings at
    /// that moment. So that page is repaired, and the kernel copies up to its end by itself, while nobody can change it
    /// again. What can't be repaired is the program's mistake. If the space isn't the active one, the CPU isn't asked.
    fn copy_in_one<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        ours: Ours<'_>,
        on_kill: crate::space::OnKill,
    ) -> Result<(), AccessError> {
        let (len, access) = (ours.len(), ours.access());
        if len > 0 {
            S::count(Count::Copy)
        }
        let may_ask = self.space.is_active() || wrong!(CopiesIntoAnySpace);
        // Only for a byte that it still has to copy. An empty range may end where the user half does.
        let place = |done: usize| {
            let at = UserVa::new(self.piece.start + done as u64);
            must(at, "all of the range is in the user half")
        };
        let part = |done, len| must(ours.part(done, len), "a piece is a part of the copy");
        let copy = |done: usize, len: usize| {
            // SAFETY: all of the range is in the user half.
            len - unsafe { part(done, len).by_cpu::<S::A>(place(done)) }
        };
        let mut copied = 0;
        #[cfg(carrick_planted)]
        let mut was_repaired = false;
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
                break Err(TouchError::Fault(NoAccess::NothingThere));
            }
            #[cfg(carrick_planted)]
            if wrong!(ASecondRefusalIsAFault) {
                if was_repaired {
                    break Err(TouchError::Fault(NoAccess::NothingThere));
                }
                was_repaired = true;
                match self.space.with_page(at, me, place(copied), access, |_| {}) {
                    Ok(()) => continue,
                    Err(why) => break Err(why),
                }
            }
            let first = index(place(copied).get() % PAGE as u64);
            let piece = (PAGE - first).min(len - copied);
            let held = |page: &Racy<'_>| {
                if wrong!(RepairLetsGoBeforeTheBytes) {
                    return 0;
                }
                let theirs = if wrong!(ACopyTakesLessOfThePage) {
                    piece - 1
                } else {
                    piece
                };
                let theirs = must(page.part(first, theirs), "a piece is in one page");
                part(copied, piece).by_hand(&theirs);
                piece
            };
            match self
                .space
                .with_page_on_kill(at, me, place(copied), access, on_kill, held)
            {
                Ok(_) if wrong!(RepairForgetsTheRest) => copied = len,
                Ok(done) => copied += done,
                Err(why) => break Err(why),
            }
        };
        if copied == len || !wrong!(CopyStartsAgain) {
            self.piece.start += copied as u64;
        }
        self.piece.len -= copied;
        if !(wrong!(NoMemoryForgetsTheBytes) && matches!(end, Err(TouchError::NoMemory))) {
            self.left -= copied
        }
        self.done += copied;
        let done = if wrong!(OnlyTheLastPieceCounts) {
            copied
        } else {
            self.done
        };
        end.map_err(|why| not_copied(why, done))
    }
}
/// Bare: a count of bytes, those that came before.
fn not_copied(why: TouchError, done: usize) -> AccessError {
    match why {
        TouchError::Fault(_) | TouchError::PastTheEnd | TouchError::NoRoom => {
            AccessError::Fault { done }
        }
        TouchError::Killed(why) => AccessError::Killed(why),
        TouchError::NoMemory => AccessError::NoMemory,
    }
}
