//! One pipe, whoever's programs have its ends. It knows bytes, pages and waits. What a call answers, and which flags and signals there are, is
//! its personality's.
//!
//! **A pipe has room for so many pages, and not for so many bytes.** Each page has bytes of one write, or of several short ones:
//!
//! - **A short write goes into the last page if it fits there,** whoever sleeps. It goes past them, but only into what
//!   is left of one page. Everything else needs a page that is free.
//! - **A page's piece goes in whole or not at all,** and comes out so too. If the program's memory ends in the middle,
//!   what went before counts.
//!
//! **One program at a time has the pipe's turn,** reader or writer. In its turn it looks, copies, and looks again until
//! it is done or finds nothing more. It never sleeps for the other side meanwhile. So a turn is over soon, and
//! everybody waits for it, also whoever mustn't wait for the other side. Nobody else ever sees a page that is half done.
//!
//! **Whoever has found nothing sleeps without the turn,** and in a line: one line for readers, and one for writers.
//! Only the first in line is woken, and it owns nothing by that. It takes a turn and looks, like anybody else, and
//! somebody may have been faster. Whoever comes to the front looks before it sleeps. So nobody has to pass a wake on,
//! however it leaves the line, and each lock hold wakes one reader or writer.
//!
//! The turn, the lines and the pages are in `half.rs`. Here are the two gates, and the ends.
//!
//! **Whoever only watches is in no line,** because it takes nothing away from those behind it. It sleeps where the first in line does.
//! A turn that changes what a side sees tells all who watch there what is there at that moment: 64 in one lock hold, and the next ones after
//! the turn. If somebody else has a turn meanwhile and changes it again, that one tells the rest.
//!
//! `pipe/model.rs` tries it in every order, as a sketch. `model/pipes.rs` runs this file itself in a few.
pub use crate::half::{Begins, End, Hand, Moved, NoRoom, Untold};
use crate::{
    AllIdle, Finding,
    half::{Half, Left, Of, Pieces, Ring, Shows, Turn, UNTIL_A_PAUSE},
    lookout::{self, Sight, Times},
};
use carrick_arch::Pages;
use carrick_mem::{Held, Pool, Pooled, Ref, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Errand, Gate, InRounds, Keep, Level, Locked, MayAllocate,
    MayWaitForever, NextPart, Node, ObjectL, Observer, OnlyLooks, PositionL, Round, Rounds, State,
    StreamL, Top, Until, Watch, WatchL,
};
use carrick_wire::{Racy, must, wrong};
use core::{
    mem::{offset_of, take},
    ptr::NonNull,
};

/// Where all pipes come from.
pub struct Pipes<S: Sys>(Pool<Pipe<S>>);
impl<S: Sys> Default for Pipes<S> {
    fn default() -> Self {
        Pipes(Pool::new::<S>())
    }
}
impl<S: Sys> Pipes<S> {
    /// A new one. Each end belongs into one open file, which closes it. What is in it counts for `by`.
    pub fn open(
        &'static self,
        at: &mut At<'_, Top>,
        room: Pages,
        by: &Ref<Tally<S>>,
    ) -> Result<(Reader<S>, Writer<S>), TakeError> {
        let pipe = Pipe {
            half: Half::new(at, room, Pieces::Whole, by.clone())?,
            readers: Side::new(There::Nothing, Pipe::<S>::readers_go_on),
            writers: Side::new(There::Something, Pipe::<S>::writers_go_on),
            by: by.clone(),
        };
        let pipe = Ref::new(at, &self.0, pipe)?;
        Ok((Reader(pipe.clone()), Writer(pipe)))
    }
}

pub struct Pipe<S: Sys> {
    half: Half<S>,
    readers: Side<S>,
    writers: Side<S>,
    /// Its container's. All programs that ever have one of its ends are in there.
    by: Ref<Tally<S>>,
}
impl<S: Sys> Pooled for Pipe<S> {
    /// Its pages go with it.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Those who read, or those who write.
struct Side<S: Sys> {
    seen: Gate<Seen, ObjectL, S>,
    /// The other side has gone, and somebody still has to look at some who wait here. For the thread that has let it go.
    rest: NextPart,
    left: Locked<Round, WatchL, S>,
}
/// Is there something for this side: bytes, or a free page?
pub use lookout::There;
/// What this side can see without a turn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// As the last turn left it.
    pub there: There,
    /// The other side's last end is closed.
    pub others_gone: bool,
    /// How often there was news. For those who read, each write that has put bytes in is some, also if there were bytes before. For those who
    /// write, it's some if a full pipe has a free page again. The end of the other side is some for both.
    pub news: Times,
    /// Planted mistake `AWatcherIsBlindAfterAFailedWrite`: a write to this pipe failed.
    #[cfg(carrick_planted)]
    failed_write: bool,
}
/// What counts for somebody who waits here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counts {
    /// Something is there, or nothing can come any more. It may be gone again by the time of the turn.
    All,
    /// Nothing can come any more. Whoever only looks hears that, whatever it has asked for.
    TheEnd,
}
/// Until when somebody waits here, for what counts.
#[derive(Clone, Copy, Debug)]
pub struct Awaits {
    counts: Counts,
    until: lookout::Awaits,
    /// Planted mistake `AWatcherIsBlindAfterAFailedWrite`: it goes by what is shown.
    #[cfg(carrick_planted)]
    shown: bool,
}
impl Awaits {
    pub const fn new(counts: Counts, until: lookout::Awaits) -> Awaits {
        Awaits {
            counts,
            until,
            #[cfg(carrick_planted)]
            shown: false,
        }
    }
}
impl InRounds for Seen {
    const A_PORTION: usize = if cfg!(test) {
        1
    } else {
        carrick_sync::A_PORTION
    };
}
impl OnlyLooks for Seen {}
impl State for Seen {
    type Shared = Rounds;
    type Want = Awaits;
    /// As it was when the sleep was over.
    type Got = Seen;
    const NAME: &'static str = "a pipe's other side";
    fn ready(&self, _: &Rounds, awaits: &Awaits) -> bool {
        #[cfg(carrick_planted)]
        let this = &if awaits.shown { self.shown() } else { *self };
        #[cfg(not(carrick_planted))]
        let this = self;
        awaits.until.is_met(this.sight(awaits.counts))
    }
    fn take(&mut self, _: &Rounds, _: &Awaits) -> Seen {
        let seen = *self;
        if wrong!(WhoeverHearsTakesTheNews) {
            self.there = There::Nothing
        }
        seen
    }
}
impl Seen {
    /// What it says of what counts.
    pub fn sight(&self, counts: Counts) -> Sight {
        let something = match counts {
            Counts::All => self.there == There::Something || self.others_gone,
            Counts::TheEnd => self.others_gone,
        };
        Sight {
            there: something.into(),
            news: self.news,
        }
    }
    /// What somebody hears who takes nothing.
    #[cfg(carrick_planted)]
    fn shown(self) -> Seen {
        let blind = wrong!(AWatcherIsBlindAfterAFailedWrite) && self.failed_write;
        Seen {
            there: if blind { There::Nothing } else { self.there },
            ..self
        }
    }
    #[cfg(not(carrick_planted))]
    fn shown(self) -> Seen {
        self
    }
}
impl<S: Sys> Side<S> {
    fn new(there: There, rest: unsafe fn(NonNull<Errand>, &mut At<'_, Drain>)) -> Side<S> {
        let others_gone = false;
        Side {
            seen: Gate::new(Seen {
                there,
                others_gone,
                news: Times::default(),
                #[cfg(carrick_planted)]
                failed_write: false,
            }),
            rest: NextPart::new(rest),
            left: Locked::new(Round::default()),
        }
    }
    fn others_gone<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.seen.reads(at).others_gone
    }
    fn others_go(&self, at: &mut At<'_, Drain>) -> Round {
        self.seen.changes(at, |seen| {
            seen.others_gone = true;
            if !wrong!(ThePipesEndIsNoNews) {
                seen.news.once_more()
            }
        })
    }
    /// Sleeps until [`Something`](Awaits::Something), which may be for ever. Only the first in line has a token of this level. Whoever
    /// has the pipe's turn hasn't, so a wait through this with that turn doesn't build.
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        let awaits = Awaits::new(Counts::All, lookout::Awaits::Something);
        self.seen.wait(at, me, awaits, until).map(|_| ())
    }
    fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.seen.reads(at).shown()
    }
    /// For somebody who takes nothing. It has no place in the line.
    fn watch<'a>(&'a self, me: &Current<'a, S>, awaits: Awaits) -> Watch<'a, Seen, ObjectL, S> {
        #[cfg(carrick_planted)]
        let awaits = Awaits {
            shown: awaits.counts == Counts::All && wrong!(AWatcherIsBlindAfterAFailedWrite),
            ..awaits
        };
        Watch::new(&self.seen, me, awaits)
    }
}

impl<S: Sys> Shows<S> for Pipe<S> {
    fn shows(&self, at: &mut At<'_, StreamL>, left: Left) -> [Round; 2] {
        let has_come = if wrong!(MoreBytesAreNoNews) {
            self.readers.look(at).there == There::Nothing && left.bytes == There::Something
        } else {
            left.has_come
        };
        // In one hold: whoever waits for news looks at both.
        let to_readers = self.readers.seen.changes(at, |seen| {
            seen.there = left.bytes;
            if has_come {
                seen.news.once_more()
            }
        });
        let to_writers = self.writers.seen.changes(at, |seen| {
            seen.there = left.room;
            if left.has_room_again {
                seen.news.once_more()
            }
        });
        [to_readers, to_writers]
    }
    fn tells_the_rest<H: MayAllocate>(&self, at: &mut At<'_, H>, rounds: [Round; 2]) {
        for (side, round) in [&self.readers, &self.writers].into_iter().zip(rounds) {
            #[cfg(carrick_planted)]
            if wrong!(TheRestComesAfterTheCall) {
                side.left.with(at, |left, _| *left = round);
                continue;
            }
            side.seen.goes_on(at, round)
        }
    }
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        of: Of,
        until: Until,
    ) -> Result<(), Ended> {
        self.side(of).sleeps(at, me, until)
    }
}
impl<S: Sys> Pipe<S> {
    /// Planted mistake `TheRestComesAfterTheCall`.
    #[cfg(carrick_planted)]
    fn after_the_call<H: MayWaitForever>(&self, at: &mut At<'_, H>) {
        if !wrong!(TheRestComesAfterTheCall) {
            return;
        }
        for side in [&self.readers, &self.writers] {
            let round = side.left.with(at, |left, _| take(left));
            side.seen.goes_on(at, round)
        }
    }
    fn side(&self, of: Of) -> &Side<S> {
        match of {
            Of::Readers => &self.readers,
            Of::Writers => &self.writers,
        }
    }
    /// Where the rest of that side is.
    ///
    /// Bare: as `offset_of` says it.
    const fn rest(of: Of) -> usize {
        let side = match of {
            Of::Readers => offset_of!(Self, readers),
            Of::Writers => offset_of!(Self, writers),
        };
        side.wrapping_add(offset_of!(Side<S>, rest))
    }
    /// The other side of `of` has gone, and nobody may pause here. So the running thread [finishes](crate::finishes) the rest of `round`. It
    /// keeps the pipe until then.
    fn ends(this: &Ref<Self>, of: Of, at: &mut At<'_, Drain>, round: Round) {
        if round.is_over() || wrong!(APipesEndForgetsTheRest) {
            return;
        }
        if matches!(of, Of::Writers) && wrong!(TheLastReaderForgetsTheRest) {
            return;
        }
        this.side(of).left.with(at, |left, _| *left = round);
        // SAFETY: `into_raw` has kept a count, so the pipe is there until `goes_on` takes that. The whole pipe's pointer, moved to the field.
        let errand = unsafe { Keep::into_raw(this.clone()).byte_add(Self::rest(of)).cast() };
        // SAFETY: a side goes once, and this is on no list between two portions. It's valid until it runs, as above.
        unsafe { S::drain_list(|list| list.push_rest(errand)) }
    }
    /// The next portion.
    ///
    /// # Safety
    /// `errand` is from `ends`, for the same side, and this is called once for each push.
    unsafe fn goes_on(errand: NonNull<Errand>, of: Of, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's. The pointer goes back by as much as `ends` has moved it.
        let this: Ref<Self> = unsafe { Keep::from_raw(errand.byte_sub(Self::rest(of)).cast()) };
        let side = this.side(of);
        let round = side.left.with(at, |left, _| take(left));
        let round = side.seen.a_portion(at, round);
        if wrong!(AnEndHasTwoPortions) {
            return;
        }
        Self::ends(&this, of, at, round)
    }
    unsafe fn readers_go_on(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        // SAFETY: only the readers' side has this one.
        unsafe { Self::goes_on(errand, Of::Readers, at) }
    }
    unsafe fn writers_go_on(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        // SAFETY: only the writers' side has this one.
        unsafe { Self::goes_on(errand, Of::Writers, at) }
    }
    /// How many pages it has room for.
    pub fn room(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<Pages, Ended> {
        let room = |ring: &mut Ring<S>, _: &mut At<'_, StreamL>| Pages(ring.slots.len());
        self.half.ring.with(at, me, Until::default(), room)
    }
    /// How many bytes are in it.
    ///
    /// Bare: a count of bytes.
    pub fn bytes(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<usize, Ended> {
        let bytes = |ring: &mut Ring<S>, _: &mut At<'_, StreamL>| ring.bytes();
        self.half.ring.with(at, me, Until::default(), bytes)
    }
    /// For a test: as many as it says that it has, and as many as there are. The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn pages(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<(Pages, Pages), Ended> {
        self.half.ring.with(at, me, Until::default(), |ring, _| {
            let there = ring.slots.iter().flatten().count();
            (ring.held.here(), Pages(there))
        })
    }
    /// It has room for so many pages from now on, if what is in it fits. If it grows, a writer that sleeps goes on.
    /// Whoever watches for room hears of each size, as long as there is room.
    pub fn set_room(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        room: Pages,
    ) -> Result<(), NoRoom> {
        let by = self.by.clone();
        #[cfg(carrick_planted)]
        let by = if wrong!(ANewSizeCountsForNobody) {
            Tally::new(at)?
        } else {
            by
        };
        let ring = Ring::new(at, room, Held::nothing(by))?;
        self.half.turn(at, me, self, |now, _| now.moves_into(ring))
    }
}

/// What one end sees, for an object that waits there. **It keeps no end open.** So whoever has it hears of the end, and never delays it.
pub struct Sees<S: Sys> {
    pipe: Ref<Pipe<S>>,
    of: Of,
}
impl<S: Sys> Sees<S> {
    fn gate(&self) -> &Gate<Seen, ObjectL, S> {
        &self.pipe.side(self.of).seen
    }
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.pipe.side(self.of).look(at)
    }
    pub fn enrol<H: Level, O: Observer<Seen>>(
        &self,
        at: &mut At<'_, H>,
        of: &O::Ref,
        node: fn(&O) -> &Node<Seen, ObjectL, S>,
        awaits: Awaits,
    ) {
        self.gate().enrol(at, of, node, awaits)
    }
    pub fn withdraw<H: Level>(&self, at: &mut At<'_, H>, node: &Node<Seen, ObjectL, S>) {
        self.gate().withdraw(at, node);
    }
    /// For the idle check.
    pub fn audit(
        &self,
        idle: &mut AllIdle<'_, S>,
        node: &Node<Seen, ObjectL, S>,
    ) -> Result<(), Finding> {
        idle.look(self.gate(), node)
    }
}

/// The reading end.
pub struct Reader<S: Sys>(Ref<Pipe<S>>);
impl<S: Sys> Reader<S> {
    /// For the [side](crate::operations::Side) of its operations. That closes the end from now on, and its open file never does.
    pub(crate) fn for_its_side(&self) -> Self {
        Reader(self.0.clone())
    }
    pub fn sees(&self) -> Sees<S> {
        let (pipe, of) = (self.0.clone(), Of::Readers);
        Sees { pipe, of }
    }
    pub fn pipe(&self) -> &Pipe<S> {
        &self.0
    }
    /// Waits for bytes, and takes all that there are, if there's room for them. Once it finds nothing it asks how long it may wait. With `None` it mustn't wait for a writer.
    ///
    /// It asks only once. So whoever changes that answer while it sleeps changes nothing for it, also when somebody else has been faster.
    pub fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        begins: Begins,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        let (pipe, mut bytes, mut asked) = (&*self.0, 0, None);
        if to.left() == 0 {
            let end = End::Done;
            return Moved { bytes, end };
        }
        let all = pipe
            .half
            .call(at, me, (pipe, Of::Readers), begins, |ring, at| {
                // Before the look at the bytes: whoever wrote the last ones did so before it went.
                let is_over = pipe.readers.others_gone(at);
                if wrong!(EndBeforeTheBytes) && is_over {
                    return Ok(Turn::Over(End::NobodyWrites));
                }
                ring.read(at, me, to, &mut bytes)?;
                if bytes > 0 {
                    return Ok(Turn::Over(End::Done));
                }
                if is_over {
                    return Ok(Turn::Over(End::NobodyWrites));
                }
                if wrong!(BlockingReadNeverWaits) {
                    return Ok(Turn::FoundNothing(None));
                }
                if wrong!(AReaderAsksAgain) {
                    asked = None
                }
                Ok(Turn::FoundNothing(*asked.get_or_insert_with(|| until(at))))
            });
        #[cfg(carrick_planted)]
        pipe.after_the_call(at);
        let (Ok(end) | Err(end)) = all;
        Moved { bytes, end }
    }
    /// Sleeps until there are bytes, or nobody writes any more. It takes nothing, so somebody else may be faster. For whoever needs the turn of
    /// something else before it takes them: nobody in the line waits for that.
    pub fn waits<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        let pipe = &*self.0;
        pipe.half.waits(at, me, (pipe, Of::Readers), until)
    }
    /// One turn, in which `takes` gets at the bytes. For whoever has a file's turn, into which they go. Once it has left that, it [tells](Self::tells) the
    /// rest of those who watch.
    pub fn lends<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        rest: &mut Untold,
        takes: impl FnOnce(&mut Lent<'_, S>, &mut At<'_, StreamL>) -> R,
    ) -> Result<R, Ended> {
        let pipe = &*self.0;
        pipe.half.turn_in_another(at, me, pipe, rest, |ring, at| {
            Ok(takes(&mut Lent(ring), at))
        })
    }
    /// Whoever calls this has no turn, or everybody at the file would wait for all who watch the pipe.
    pub fn tells(&self, at: &mut At<'_, Top>, Untold(rounds): Untold) {
        self.0.tells_the_rest(at, rounds)
    }
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.0.readers.look(at)
    }
    /// For one of several things that a thread waits for. It takes nothing, and is over once there is what it awaits. That may be gone again by
    /// the time of a [look](Reader::look).
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, awaits: Awaits) -> Watch<'a, Seen, ObjectL, S> {
        self.0.readers.watch(me, awaits)
    }
    /// Nobody reads any more. What is there stays until the writing end closes too, and so does what this side sees.
    pub fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoWriter) {
            let round = self.0.writers.others_go(at);
            Pipe::ends(&self.0, Of::Writers, at, round)
        }
    }
}

/// The bytes of a pipe, for whoever has its [turn](Reader::lends).
pub struct Lent<'a, S: Sys>(&'a mut Ring<S>);
impl<S: Sys> Lent<'_, S> {
    /// Bare: a count of bytes.
    pub fn bytes(&self) -> usize {
        self.0.bytes()
    }
    /// Copies so many out as `to` is long, or as there are. Each leaves the pipe once it's copied.
    ///
    /// Bare: a count of bytes.
    pub fn gives(&mut self, to: &Racy<'_>) -> usize {
        self.0.gives_to(to)
    }
}

/// What came of pages that somebody [hands over](Writer::takes).
#[derive(Clone, Copy, Debug)]
pub struct Taken {
    /// Bare: a count of bytes.
    pub bytes: usize,
    /// So many more have room now. Nobody keeps it free.
    pub room: Pages,
}
/// The writing end.
pub struct Writer<S: Sys>(Ref<Pipe<S>>);
impl<S: Sys> Writer<S> {
    /// For the [side](crate::operations::Side) of its operations. That closes the end from now on, and its open file never does.
    pub(crate) fn for_its_side(&self) -> Self {
        Writer(self.0.clone())
    }
    pub fn sees(&self) -> Sees<S> {
        let (pipe, of) = (self.0.clone(), Of::Writers);
        Sees { pipe, of }
    }
    pub fn pipe(&self) -> &Pipe<S> {
        &self.0
    }
    /// Waits until all of it is in the pipe. Up to [`PAGE`](carrick_arch::PAGE) bytes go in as one or not at all, and nobody else's come in
    /// between. Once it finds no room it asks how long it may wait. With `None` it mustn't wait for a reader.
    ///
    /// Whenever some of it has gone in, it asks again. So whoever changes that answer ends a write that sleeps, but only once somebody has
    /// read a page.
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        begins: Begins,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        let (pipe, mut bytes, mut asked) = (&*self.0, 0, None);
        if from.left() == 0 {
            let end = End::Done;
            return Moved { bytes, end };
        }
        let all = pipe
            .half
            .call(at, me, (pipe, Of::Writers), begins, |ring, at| {
                if pipe.writers.others_gone(at) {
                    return Err(End::NobodyReads);
                }
                let before = bytes;
                let wrote = ring.write(at, me, from, (begins, usize::MAX), &mut bytes);
                #[cfg(carrick_planted)]
                if wrong!(AWatcherIsBlindAfterAFailedWrite) && wrote.is_err() {
                    let seen = &pipe.readers.seen;
                    let round = seen.changes(at, |seen| seen.failed_write = true);
                    seen.goes_on(at, round)
                }
                wrote?;
                if from.left() == 0 {
                    return Ok(Turn::Over(End::Done));
                }
                if bytes > before && !wrong!(AWriterAsksOnce) {
                    asked = None
                }
                let until = *asked.get_or_insert_with(|| until(at));
                let long = bytes >= UNTIL_A_PAUSE;
                Ok(if long && until.is_some() {
                    Turn::Over(End::Pause)
                } else {
                    Turn::FoundNothing(until)
                })
            });
        #[cfg(carrick_planted)]
        pipe.after_the_call(at);
        let (Ok(end) | Err(end)) = all;
        Moved { bytes, end }
    }
    /// For pages that come from elsewhere than a program. What is in it counts as the pipe's own.
    pub fn hand(&self) -> Hand<S> {
        Hand::new(self.0.by.clone())
    }
    /// Takes the pages that somebody has in hand, as many as there is room for. With an empty hand it only waits for room. With `None` it mustn't wait for a
    /// reader.
    ///
    /// Whoever sleeps here has its pages with it, and they go in by the very turn in which it finds room. So a file's pages come before the turn, and
    /// nobody reads a file with it.
    pub fn takes<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        hand: &mut Hand<S>,
        until: Option<Until>,
    ) -> Result<Taken, End> {
        let (pipe, mut taken) = (&*self.0, None);
        let begins = Begins::New;
        pipe.half
            .call(at, me, (pipe, Of::Writers), begins, |ring, at| {
                if pipe.writers.others_gone(at) {
                    return Err(End::NobodyReads);
                }
                let bytes = ring.takes(hand);
                let room = ring.room();
                if bytes == 0 && room == Pages(0) {
                    return Ok(Turn::FoundNothing(until));
                }
                taken = Some(Taken { bytes, room });
                Ok(Turn::Over(End::Done))
            })?;
        #[cfg(carrick_planted)]
        pipe.after_the_call(at);
        Ok(must(taken, "the call is over"))
    }
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> Seen {
        self.0.writers.look(at)
    }
    /// As for a [reading end](Reader::watch).
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, awaits: Awaits) -> Watch<'a, Seen, ObjectL, S> {
        self.0.writers.watch(me, awaits)
    }
    /// Nobody writes any more. What is there can still be read.
    pub fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoReader) {
            let round = self.0.readers.others_go(at);
            Pipe::ends(&self.0, Of::Readers, at, round)
        }
    }
}

#[cfg(test)]
mod model;
