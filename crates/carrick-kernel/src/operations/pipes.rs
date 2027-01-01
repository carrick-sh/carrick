//! An end of a pipe as one that programs have operations at. The pipe has learnt nothing new for it.
use super::{APart, AllOperations, Failed, Here, One, OpEnd, Side, SoFar, Tried, What};
#[cfg(carrick_planted)]
use crate::operations::By;
use crate::{
    AllIdle, Finding, StreamEnd,
    lookout::{Awaits, Sight, There},
    pipe::{self, Begins, Counts, End, Moved, Reader, Seen, Sees, Writer},
};
use carrick_mem::{Ref, Sys, TakeError};
#[cfg(carrick_planted)]
use carrick_sync::Until;
use carrick_sync::{At, Drain, Level, MayAllocate, Node, ObjectL, Top};
use carrick_wire::wrong;

pub enum PipeEnd<S: Sys> {
    Reads(Reader<S>),
    Writes(Writer<S>),
}
impl<S: Sys> Side<S> {
    pub fn reads<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static AllOperations<S>,
        end: &Reader<S>,
    ) -> Result<Ref<Side<S>>, TakeError> {
        Side::new(at, from, PipeEnd::Reads(end.for_its_side()))
    }
    pub fn writes<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static AllOperations<S>,
        end: &Writer<S>,
    ) -> Result<Ref<Side<S>>, TakeError> {
        Side::new(at, from, PipeEnd::Writes(end.for_its_side()))
    }
}
impl<S: Sys> PipeEnd<S> {
    fn sees(&self) -> Sees<S> {
        match self {
            PipeEnd::Reads(end) => end.sees(),
            PipeEnd::Writes(end) => end.sees(),
        }
    }
}
impl<S: Sys> OpEnd<S> for PipeEnd<S> {
    type Places = Node<Seen, ObjectL, S>;
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight {
        self.sees().look(at).sight(Counts::All)
    }
    fn enrols<H: Level>(&self, at: &mut At<'_, H>, entry: &Ref<One<S, Self>>, awaits: Awaits) {
        let awaits = pipe::Awaits::new(Counts::All, awaits);
        (self.sees()).enrol(at, entry, |one: &One<S, Self>| &one.places.end, awaits)
    }
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &Self::Places) {
        self.sees().withdraw(at, places)
    }
    fn audits(&self, idle: &mut AllIdle<'_, S>, places: &Self::Places) -> Result<(), Finding> {
        self.sees().audit(idle, places)
    }
    fn a_part(&self) -> APart {
        match self {
            PipeEnd::Writes(_) if !wrong!(AHalfWriteSaysDone) => APart::IsNothing,
            PipeEnd::Reads(_) | PipeEnd::Writes(_) => APart::IsEnough,
        }
    }
    fn tries(&self, here: &mut Here<'_, '_, S>, what: What<'_, S>) -> Tried {
        #[cfg_attr(not(carrick_planted), expect(unused_mut, reason = "for a mistake"))]
        let mut begins = Begins::New;
        #[cfg(carrick_planted)]
        if wrong!(TheThreadGetsInLine) && what.by == By::TheThread && what.done > 0 {
            begins = Begins::GoesOn(Until::default())
        }
        if let PipeEnd::Reads(end) = self
            && what.wants_nothing()
            && !wrong!(AReadOfNothingIsOverAtOnce)
        {
            return looks_for_bytes(end, here.at).into();
        }
        let memory = &mut what.rest(here.space);
        let moved = match self {
            PipeEnd::Reads(end) => end.read(here.at, here.me, memory, begins, |_| None),
            PipeEnd::Writes(end) => end.write(here.at, here.me, memory, begins, |_| None),
        };
        moved.into()
    }
    fn closes(&self, at: &mut At<'_, Drain>) {
        match self {
            PipeEnd::Reads(end) => end.close(at),
            PipeEnd::Writes(end) => end.close(at),
        }
    }
}
impl From<Moved> for Tried {
    fn from(Moved { bytes, end }: Moved) -> Tried {
        let so_far = match end {
            End::Done => SoFar::Done,
            // `Pause` is only for whoever may wait, and here nobody may.
            End::WouldWait | End::Pause => SoFar::NotYet,
            End::NobodyReads | End::NobodyWrites => SoFar::NobodyIsThere,
            End::Ended(StreamEnd::Ended(_)) => SoFar::IsKilled,
            End::NoPage | End::Ended(StreamEnd::NoMemory) => SoFar::Failed(Failed::NoMemory),
            End::Ended(StreamEnd::Fault | StreamEnd::Host(_)) => SoFar::Failed(Failed::Fault),
        };
        Tried { bytes, so_far }
    }
}
/// The try of a read of 0 bytes. It takes none, and is over once some are there. Somebody else may have them by the time that the program hears
/// of it.
fn looks_for_bytes<S: Sys>(from: &Reader<S>, at: &mut At<'_, Top>) -> Moved {
    let Seen {
        there, others_gone, ..
    } = from.look(at);
    let end = match there {
        // Before the end: the last bytes may still be there when nobody writes any more.
        There::Something => End::Done,
        There::Nothing if others_gone => End::NobodyWrites,
        There::Nothing => End::WouldWait,
    };
    Moved { bytes: 0, end }
}
