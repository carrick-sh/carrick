//! Where a file that is a pipe with a name keeps its pipe: fifo(7).
//!
//! **The pipe is there while somebody has the file open, or is opening it.** The first one makes it, and it goes with the last one, with all bytes
//! that are still in it. So a file that nobody has open keeps no pages. Whoever still waits in `open` counts too: if all others have gone, the next
//! reader finds their bytes *(record: `pipe_by_path`)*.
//!
//! **A [`Fifo`] belongs to the file, and not to one of its names.** It has one short lock, and under it the pipe and how many use it. Whoever opens the
//! file counts from before they have an end until after they have closed it. So nobody gets a pipe that somebody else is just giving up.
//!
//! **Who waits for whom is the pipe's,** and none of it is here: `carrick_kernel::pipe`.
//!
//! A loom model compiles this file too, by its path (`tests/model/fifos.rs`).
use super::wrong;
use carrick_arch::Pages;
use carrick_kernel::pipe::{Pipe, Pipes, Reader, Writer};
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError, Tally};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, MayAllocate, ObjectL, Top, Until,
};
use carrick_wire::{must, stop};
use core::num::NonZeroU32;

/// Where all of them come from.
pub(crate) struct Fifos<S: Sys>(Pool<Fifo<S>>);
impl<S: Sys> Default for Fifos<S> {
    fn default() -> Self {
        Fifos(Pool::new::<S>())
    }
}
/// So many have the file open, or are opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Users(NonZeroU32);
enum Now<S: Sys> {
    Unused,
    Used(Ref<Pipe<S>>, Users),
}
/// It has no rule of its own.
impl<S: Sys> Law for Now<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Now<S> {
    /// One more, if there is a pipe.
    fn one_more(&mut self) -> Option<Ref<Pipe<S>>> {
        let Now::Used(pipe, users) = self else {
            return None;
        };
        if !wrong!(AnOpenDoesntCount) {
            let more = users.0.checked_add(1);
            users.0 = must(more, "there are fewer open files than that");
        }
        Some(pipe.clone())
    }
}
/// One file's pipe. The file's record keeps it.
pub(crate) struct Fifo<S: Sys> {
    now: Locked<Now<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Fifo<S> {
    /// Nobody uses it any more: each of them has a count.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// What a new pipe is made of.
pub(crate) struct NewPipe<'a, S: Sys> {
    pub(crate) from: &'static Pipes<S>,
    pub(crate) room: Pages,
    /// Whose memory its bytes are.
    pub(crate) by: &'a Ref<Tally<S>>,
}
/// What somebody opens it for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpensTo {
    Read,
    Write,
    /// `O_RDWR`. It has both ends, so it never waits.
    ReadAndWrite,
}
#[derive(Debug)]
pub(crate) enum OpenEnd {
    /// Nobody reads, and it mustn't wait for that: ENXIO.
    NobodyReads,
    Ended(Ended),
    Take(TakeError),
}
impl From<TakeError> for OpenEnd {
    fn from(why: TakeError) -> Self {
        OpenEnd::Take(why)
    }
}
impl<S: Sys> Fifo<S> {
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static Fifos<S>,
    ) -> Result<Ref<Self>, TakeError> {
        let now = Locked::new(Now::Unused);
        Ref::new(at, &from.0, Fifo { now })
    }
    /// From here to [`leaves`](Self::leaves) the pipe stays. It's made before the hold, because that takes memory. If somebody else was faster, theirs
    /// counts.
    fn comes(&self, at: &mut At<'_, Top>, new: &NewPipe<'_, S>) -> Result<Ref<Pipe<S>>, TakeError> {
        if let Some(pipe) = self.now.with(at, |now, _| now.one_more()) {
            return Ok(pipe);
        }
        let own = new.from.with_a_name(at, new.room, new.by)?;
        // Its own one goes back behind the hold, if it isn't needed.
        let (pipe, _unused) = self.now.with(at, |now, _| {
            let there = if wrong!(EachMakesItsOwnPipe) {
                None
            } else {
                now.one_more()
            };
            match there {
                Some(pipe) => (pipe, Some(own)),
                None => {
                    *now = Now::Used(own.clone(), Users(NonZeroU32::MIN));
                    (own, None)
                }
            }
        });
        Ok(pipe)
    }
    /// One less. With the last one the pipe goes, behind the hold.
    fn leaves<H: Level>(&self, at: &mut At<'_, H>) {
        let _pipe = self.now.with(at, |now, _| {
            let Now::Used(_, users) = now else {
                stop("FIFO: somebody leaves who never came")
            };
            if let Some(rest) = NonZeroU32::new(users.0.get() - 1) {
                users.0 = rest;
                return None;
            }
            if wrong!(APipeStaysAfterItsLastEnd) {
                users.0 = NonZeroU32::MIN;
                return None;
            }
            Some(core::mem::replace(now, Now::Unused))
        });
    }
    /// Whether nobody has it open. Only for a check.
    #[cfg(test)]
    pub(crate) fn is_unused<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.now.with(at, |now, _| matches!(now, Now::Unused))
    }
    /// open(2). Whoever opens one end waits until somebody has the other one. With `None` for `until` they mustn't: that is `O_NONBLOCK`.
    ///
    /// If it ends in another way, nobody ever had it open.
    pub(crate) fn opens(
        this: &Ref<Self>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        to: OpensTo,
        new: &NewPipe<'_, S>,
        until: Option<Until>,
    ) -> Result<Opened<S>, OpenEnd> {
        let pipe = this.comes(at, new)?;
        let ends = match to {
            OpensTo::Read => {
                let end = Pipe::reads(&pipe, at);
                match until {
                    Some(until) => end.waits_for_others(at, me, until),
                    None => Ok(end),
                }
                .map(Ends::Reads)
                .map_err(OpenEnd::Ended)
            }
            OpensTo::Write => match until {
                Some(until) => Pipe::writes(&pipe, at)
                    .waits_for_others(at, me, until)
                    .map(Ends::Writes)
                    .map_err(OpenEnd::Ended),
                None => Pipe::writes_if_read(&pipe, at)
                    .map(Ends::Writes)
                    .ok_or(OpenEnd::NobodyReads),
            },
            OpensTo::ReadAndWrite => {
                Ok(Ends::Both(Pipe::reads(&pipe, at), Pipe::writes(&pipe, at)))
            }
        };
        match ends {
            Ok(ends) => Ok(Opened {
                of: this.clone(),
                ends,
            }),
            Err(why) => {
                if !wrong!(ARefusedOpenStillCounts) {
                    this.leaves(at)
                }
                Err(why)
            }
        }
    }
}
/// The ends that one open file has.
pub(crate) enum Ends<S: Sys> {
    Reads(Reader<S>),
    Writes(Writer<S>),
    Both(Reader<S>, Writer<S>),
}
/// What one open file has of a pipe with a name. Whoever has it [closes](Self::close) it, once.
#[must_use = "its open file closes it"]
pub(crate) struct Opened<S: Sys> {
    of: Ref<Fifo<S>>,
    ends: Ends<S>,
}
impl<S: Sys> Opened<S> {
    pub(crate) fn ends(&self) -> &Ends<S> {
        &self.ends
    }
    /// The other side hears of it first. Only then does this one count no more, and the pipe may go.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        match &self.ends {
            Ends::Reads(end) => end.close(at),
            Ends::Writes(end) => end.close(at),
            Ends::Both(reads, writes) => {
                if !wrong!(BothEndsCloseOnlyOne) {
                    reads.close(at)
                }
                writes.close(at)
            }
        }
        self.of.leaves(at)
    }
}
