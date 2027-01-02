//! Bytes between a file and a pipe.
//!
//! **From a file into a pipe:** whoever does it fills pages from the file without any turn, and the pipe takes them in its own. So nobody reads a file with a
//! pipe's turn, whatever brings the file's bytes. If somebody else is faster, it sleeps with its pages in hand, and they go in once there is room.
//!
//! **From a pipe into a file:** it looks at the pipe without any turn, and sleeps there if it's empty. Then it takes the file's turn, in it the pipe's, and looks
//! again. Bytes leave the pipe only once they are in the file. It sleeps with neither turn, and whoever watches the pipe hears of it after both.
//!
//! What a call answers, and where a file's position is afterwards, is its personality's. The position goes on by as much as the pipe has taken or given.
use crate::{
    Asker, CopyEnd, Gives, Node, Part, ReadEnd, Source, WriteEnd, WriteTo, Writes, node::APage,
};
use carrick_arch::PAGE;
use carrick_kernel::half::Stops;
use carrick_kernel::pipe::{End, Hand, Lent, Others, Reader, There, Untold, Writer};
use carrick_mem::{AccessError, Sys, TakeError};
use carrick_sync::{At, Current, Ended, SizeL, StreamL, Top, Until};
use carrick_wire::{Racy, wrong};

/// Why no more went through a pipe.
#[derive(Debug)]
pub enum PipedEnd {
    /// As much as could be, and at least something. Or the file, or the pipe, is at its end.
    Done,
    /// The pipe's side. [`End::WouldWait`] only if nothing went.
    Pipe(End),
    File(CopyEnd),
}
/// How far it came, and why no further. Its caller needs both: some bytes may have gone, and nobody reads the pipe any more.
#[derive(Debug)]
#[must_use]
pub struct Piped {
    /// Bare: a count of bytes.
    pub bytes: usize,
    pub end: PipedEnd,
}
/// How long somebody waits who moves bytes through a pipe.
///
/// The two are apart because "don't wait" is said of pipes only. A file whose bytes are still on their way is waited for all the same, and whoever waits
/// there has to hear that its program ends.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    /// For room or for bytes in the pipe. With `None` it mustn't.
    pub pipe: Option<Until>,
    pub file: Until,
}
/// So many bytes go in by one call. The largest pipe holds as many. Somebody may read as fast as they come, and then a call for a whole file would never pause.
const IN_ONE_CALL: usize = 256 * PAGE;

impl<S: Sys> Node<S> {
    /// Bytes of a file go into a pipe, until it's full or the file ends. It waits for room only as long as nothing has gone in. [`Waits`] says how long.
    ///
    /// It looks for room first, as Linux does: at a full pipe it also waits if the file is at its end.
    pub fn goes_into(
        from: Part<'_, S>,
        at: &mut At<'_, Top>,
        by: &Asker<'_, S>,
        to: &Writer<S>,
        waits: Waits,
    ) -> Piped {
        let mut bytes = 0;
        let end = fills(from, at, by, (to, waits), &mut bytes);
        let (Ok(end) | Err(end)) = end.map(|()| PipedEnd::Done);
        // Some has gone, and nobody had to wait for more.
        let end = match end {
            PipedEnd::Pipe(End::WouldWait) if bytes > 0 && !wrong!(PartOfAFileIsNothing) => {
                PipedEnd::Done
            }
            PipedEnd::Done | PipedEnd::Pipe(_) | PipedEnd::File(_) => end,
        };
        Piped { bytes, end }
    }
    /// The bytes of a pipe go into this file, at most `most`. It waits for some only as long as there are none. [`Waits`] says how long.
    ///
    /// Nobody in the line waits for the file. So with a busy reader at the same pipe it may come too late each time, and then it sleeps again.
    ///
    /// Bare: a count of bytes.
    pub fn takes_from(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, S>,
        to: WriteTo<'_>,
        (pipe, most): (&Reader<S>, usize),
        waits: Waits,
    ) -> Piped {
        let nothing = |end| Piped { bytes: 0, end };
        if most == 0 {
            return nothing(PipedEnd::Done);
        }
        loop {
            let seen = pipe.look(at);
            if seen.there == There::Nothing && !wrong!(ASpliceAsksTheFileFirst) {
                // A `read` is over too where nobody writes *yet*.
                if seen.others != Others::There {
                    return nothing(PipedEnd::Done);
                }
                let Some(until) = waits.pipe else {
                    return nothing(PipedEnd::Pipe(End::WouldWait));
                };
                let until = if wrong!(ASleepAtAPipeHearsNoSignal) {
                    Until::default()
                } else {
                    until
                };
                if let Err(why) = pipe.waits(at, by.me, until) {
                    return nothing(PipedEnd::Pipe(why.into()));
                }
                continue;
            }
            let mut from = FromAPipe {
                pipe,
                most,
                was_empty: false,
                rest: Untold::default(),
            };
            let written = self.write_from(at, by, to, &mut from, waits.file);
            let FromAPipe {
                was_empty, rest, ..
            } = from;
            // Without the file's turn too, because there may be many who watch.
            if !wrong!(ASpliceTellsOnlyTheFirst) {
                pipe.tells(at, rest)
            }
            match written {
                Ok(written) if written.count == 0 && was_empty => {
                    if wrong!(ASpliceAsksTheFileFirst) && waits.pipe.is_none() {
                        return nothing(PipedEnd::Pipe(End::WouldWait));
                    }
                }
                Ok(written) => {
                    let (bytes, end) = (written.count, PipedEnd::Done);
                    return Piped { bytes, end };
                }
                Err(why) => return nothing(PipedEnd::File(CopyEnd::Target(why))),
            }
        }
    }
}

/// Why no page comes into somebody's hand.
enum NoPage {
    File(ReadEnd),
    Take(TakeError),
}
impl From<TakeError> for NoPage {
    fn from(why: TakeError) -> Self {
        NoPage::Take(why)
    }
}
impl From<NoPage> for PipedEnd {
    fn from(why: NoPage) -> Self {
        match why {
            NoPage::File(ReadEnd::File(why)) => PipedEnd::File(CopyEnd::Source(why)),
            NoPage::File(ReadEnd::Memory(why)) => {
                PipedEnd::File(CopyEnd::Target(WriteEnd::Memory(why)))
            }
            NoPage::Take(why) => PipedEnd::Pipe(Stops::from(why).into()),
        }
    }
}
/// Bare: `done` counts bytes that the pipe has taken.
fn fills<S: Sys>(
    from: Part<'_, S>,
    at: &mut At<'_, Top>,
    by: &Asker<'_, S>,
    (to, waits): (&Writer<S>, Waits),
    done: &mut usize,
) -> Result<(), PipedEnd> {
    let size = from.file.size_to_copy(at, by, waits.file);
    let size = size.map_err(|why| PipedEnd::File(CopyEnd::Source(why)))?;
    let mut left = Part {
        len: if wrong!(ALongFileNeverPauses) {
            from.len
        } else {
            from.len.min(IN_ONE_CALL)
        },
        ..from
    };
    if left.at < size {
        left.file.wanted_soon(at, left.at, left.len)
    }
    let mut hand = to.hand();
    loop {
        // Once something has gone in, it waits for nobody.
        let until = waits
            .pipe
            .filter(|_| *done == 0 || wrong!(ItWaitsWithItsSecondPage));
        let taken = to.takes(at, by.me, &mut hand, until);
        let taken = taken.map_err(PipedEnd::Pipe)?;
        if !wrong!(WhatWasReadCounts) {
            *done = done.saturating_add(taken.bytes)
        }
        if !hand.is_empty() {
            continue;
        }
        for _ in 0..taken.room.0.min(hand.room().0) {
            match fills_a_page(&mut left, at, by, &mut hand, waits.file) {
                Ok(0) => break,
                Ok(filled) => {
                    if wrong!(WhatWasReadCounts) {
                        *done = done.saturating_add(filled)
                    }
                }
                // What is in hand goes first. Then it finds the same again.
                Err(_) if !hand.is_empty() && !wrong!(ABadPageTakesTheOthersAlong) => break,
                Err(why) if *done == 0 => return Err(why.into()),
                Err(_) => return Ok(()),
            }
        }
        if hand.is_empty() {
            return Ok(());
        }
    }
}
/// One more page in hand, with the next bytes of `left`. None, if there are no more.
///
/// Bare: a count of bytes.
#[inline(never)]
fn fills_a_page<S: Sys>(
    left: &mut Part<'_, S>,
    at: &mut At<'_, Top>,
    by: &Asker<'_, S>,
    hand: &mut Hand<S>,
    until: Until,
) -> Result<usize, NoPage> {
    // A page here is a part of one page there, so that what follows begins with one.
    let within = left.at.checked_rem(PAGE as u64).unwrap_or_default();
    let within = usize::try_from(within).unwrap_or_default();
    let len = left.len.min(PAGE.saturating_sub(within));
    if len == 0 {
        return Ok(0);
    }
    let filled = hand.fills(at, len, |at, to| {
        let mut page = APage { to, done: 0 };
        let read = (left.file).read_in_a_turn(at, by.me, left.at, &mut page, until);
        read.map(|_| page.done).map_err(NoPage::File)
    })?;
    left.at = left.at.saturating_add(filled as u64);
    left.len = left.len.saturating_sub(filled);
    Ok(filled)
}

/// A pipe's bytes, for a write to a file.
struct FromAPipe<'a, S: Sys> {
    pipe: &'a Reader<S>,
    /// Bare: a count of bytes.
    most: usize,
    /// Somebody else was faster.
    was_empty: bool,
    rest: Untold,
}
impl<S: Sys> Source<S> for FromAPipe<'_, S> {
    fn in_its_turn(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        writes: &mut Writes<'_, S>,
    ) -> Result<(), Ended> {
        let (most, was_empty) = (self.most, &mut self.was_empty);
        self.pipe.lends(at, me, &mut self.rest, |lent, at| {
            let left = most.min(lent.bytes());
            *was_empty = left == 0 && !wrong!(WhoeverComesTooLateHearsOfAnEnd);
            let mut from = FromItsTurn { lent, left };
            writes(at, &mut from);
            if from.left > 0 && wrong!(WhatTheFileDoesntTakeIsLost) {
                while from.lent.gives(&Racy::of(&mut [0; 64])) > 0 {}
            }
        })
    }
}
/// The same with the pipe's turn.
struct FromItsTurn<'a, 'b, S: Sys> {
    lent: &'a mut Lent<'b, S>,
    /// Bare: a count of bytes.
    left: usize,
}
impl<S: Sys> Gives<S> for FromItsTurn<'_, '_, S> {
    fn left(&self) -> usize {
        self.left
    }
    fn gives(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        let given = self.lent.gives(to);
        self.left = self.left.saturating_sub(given);
        Ok(())
    }
}
