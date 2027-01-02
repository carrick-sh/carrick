//! How a file of the tree below gets bytes of its own: when somebody opens it for writing for the first time, or cuts it by its path. `SLICE6.md` 6.6 has the steps
//! and what may meet there, and `tests/model/a_first_write.rs` runs them.
//!
//! 1. Whoever asks keeps the file already. So it can't end, whatever becomes of its names.
//! 2. A short look: if the file has bytes of its own, that was all.
//! 3. **One of them copies at a time.** The turn is a lock that sleeps, in the record of who keeps the file. In it they look once more.
//! 4. Memory for the record comes first, and then the copy. No short lock is held for that.
//! 5. **One hold puts the bytes in.** It reads and writes only what is there by then. The turn leaves the record in the same hold, and whoever still waits for it
//!    finds the bytes.
//!
//! If the copy fails, or the look at a cut refuses, 5 never comes, and the next one tries for itself.
use super::{Attr, Below, Called, FileNr, NewTimes, Over, Own, Room, wrong};
use carrick_mem::{Pooled, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, Level, MayAllocate, MayWaitForever, Mutex, NameL, Until,
};
use carrick_wire::must;

/// Whoever has it copies the file.
pub struct Turn<S: Sys> {
    lock: Mutex<(), NameL, S>,
    _share: Share<S>,
}
impl<S: Sys> Pooled for Turn<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Which times come with the bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sets {
    /// For a cut, which changes the file.
    Always,
    /// For an open. Linux has to change something about a file to copy it. If that has happened before, an open brings no time *(asked: Linux 6.12)*.
    IfNothingHasChanged,
}
/// A file has bytes of its own.
pub enum Came<T> {
    /// Somebody has copied it before.
    Before(T),
    /// This one has, with all that it was to do to the copy.
    Now,
}
/// Makes the bytes, in the turn.
type Copies<'a, T, E> = dyn FnMut(&mut At<'_, NameL>) -> Result<T, E> + 'a;
/// Says the times, once.
type Says<'a> = dyn Fn() -> NewTimes + 'a;

impl<N: Called, B: Below, S: Sys> Over<N, B, S> {
    /// Its own bytes. `None` if the tree below has them all. Whoever reads or maps a file looks once.
    pub fn bytes<H: Level>(&self, at: &mut At<'_, H>, file: FileNr) -> Option<B::Bytes> {
        self.all.with(at, |all, _| {
            all.own.get(&file).and_then(|own| own.bytes.clone())
        })
    }
    /// For whoever has the turn of a file's own bytes.
    pub fn stamps<H: Level>(&self, at: &mut At<'_, H>, file: FileNr, times: NewTimes) {
        self.all.with(at, |all, _| {
            must(all.own.get_mut(&file), "whoever writes has its own bytes").stamp(times)
        })
    }
    /// Steps 2 to 5, for somebody who keeps the file. `copies` makes the bytes that nobody else knows yet, and does to them whatever else there is to do. `below`
    /// is what the tree below says of the file, if it has it.
    pub fn gets_its_own<H: MayWaitForever, E: From<Ended> + From<TakeError>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (file, below): (FileNr, Option<&Attr>),
        times: (Sets, &Says<'_>),
        until: Until,
        copies: &mut Copies<'_, B::Bytes, E>,
    ) -> Result<Came<B::Bytes>, E> {
        if let Some(bytes) = self.bytes(at, file) {
            return Ok(Came::Before(bytes));
        }
        let turn = self.turn(at, file)?;
        self.copies_in_turn(at, me, &turn, (file, below), times, until, copies)
    }
    /// The one that all have who copy this file now.
    pub fn turn<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        file: FileNr,
    ) -> Result<Ref<Turn<S>>, TakeError> {
        let bytes = if wrong!(ATurnCountsForNobody) {
            0
        } else {
            size_of::<Turn<S>>()
        };
        let turn = Turn {
            lock: Mutex::new(()),
            _share: self.share(bytes),
        };
        let mut new = Some(Ref::new(at, &self.parts.turns, turn)?);
        // What isn't used goes back after the hold.
        Ok(self.all.with(at, |all, _| {
            let turn = &mut all.known(file).turn;
            if turn.is_none() {
                *turn = new.take()
            }
            must(turn.clone(), "it has one now")
        }))
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "the model stands still before this one"
    )]
    pub fn copies_in_turn<H: MayWaitForever, E: From<Ended> + From<TakeError>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        turn: &Turn<S>,
        (file, below): (FileNr, Option<&Attr>),
        times: (Sets, &Says<'_>),
        until: Until,
        copies: &mut Copies<'_, B::Bytes, E>,
    ) -> Result<Came<B::Bytes>, E> {
        turn.lock.with(at, me, until, |(), at| {
            if let Some(bytes) = self.bytes(at, file)
                && !wrong!(WhoeverHasWaitedCopiesAgain)
            {
                return Ok(Came::Before(bytes));
            }
            let room = Some(Vacant::new(at)?);
            #[cfg(carrick_planted)]
            let before = self.was_before(at, file, below);
            let bytes = copies(at)?;
            self.puts_in(
                at,
                (file, below),
                (bytes, room),
                times,
                #[cfg(carrick_planted)]
                before,
            );
            Ok(Came::Now)
        })?
    }
    /// Step 5.
    fn puts_in(
        &self,
        at: &mut At<'_, NameL>,
        (file, below): (FileNr, Option<&Attr>),
        (bytes, mut room): (B::Bytes, Room<FileNr, Own<B, S>, S>),
        (sets, times): (Sets, &Says<'_>),
        #[cfg(carrick_planted)] before: Before,
    ) {
        if wrong!(TheTurnGoesBeforeTheBytes) {
            let _turn = self.all.with(at, |all, _| all.known(file).turn.take());
        }
        let _out = self.all.with(at, |all, _| {
            let turn = all.known(file).turn.take();
            let is_first = all.own.get(&file).is_none();
            #[cfg(carrick_planted)]
            let is_first = if wrong!(AChangeDuringTheCopyIsMissed) {
                before.is_first
            } else {
                is_first
            };
            let own = all.own(file, &mut room, below);
            let old = own.bytes.replace(bytes);
            #[cfg(carrick_planted)]
            if wrong!(TheCopyBringsBackWhatWas) {
                (own.links, own.runnable) = (before.links, before.runnable)
            }
            let always = sets == Sets::Always && !wrong!(ACutOfAChangedFileHasNoTime);
            if always || is_first {
                own.stamp(times())
            }
            (turn, old)
        });
    }
    #[cfg(carrick_planted)]
    fn was_before(&self, at: &mut At<'_, NameL>, file: FileNr, below: Option<&Attr>) -> Before {
        self.all.with(at, |all, _| {
            let own = all.own.get(&file);
            let its = own.map(|own| (own.links, own.runnable));
            let its = its.or(below.map(|it| (it.links, it.runnable)));
            let (links, runnable) = must(its, super::BELOW);
            Before {
                is_first: own.is_none(),
                links,
                runnable,
            }
        })
    }
}
/// Only for mistakes: what was so before the copy.
#[cfg(carrick_planted)]
#[derive(Clone, Copy)]
struct Before {
    is_first: bool,
    /// Bare: as in [`Attr`].
    links: u32,
    runnable: bool,
}
