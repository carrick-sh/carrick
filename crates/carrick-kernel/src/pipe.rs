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
//! **Whoever only watches is in no line,** because it takes nothing away from those behind it. It sleeps where the first in line does.
//! A turn that changes what a side sees tells all who watch there what is there at that moment: 64 in one lock hold, and the next ones after
//! the turn. If somebody else has a turn meanwhile and changes it again, that one tells the rest.
//!
//! `pipe/model.rs` tries it in every order, as a sketch. `model/pipes.rs` runs this file itself in a few.
use crate::{
    AllIdle, Finding, StreamEnd,
    lookout::{self, Sight, Times},
};
use carrick_arch::{PAGE, Pages};
use carrick_mem::{
    AccessError, Array, Counted, Held, Pool, Pooled, Ref, Sys, TakeError, Tally, Transfer,
    UserRange,
};
use carrick_sync::{
    At, Current, Drain, Ended, Errand, Gate, InRounds, Keep, Level, Locked, MayWaitForever, Mutex,
    NextPart, Node, ObjectL, Observer, OnlyLooks, PositionL, Round, Rounds, SizeL, State, Top,
    Until, Watch, WatchL,
};
use carrick_wire::{Racy, check, must, wrong};
use core::{
    mem::{offset_of, take},
    ops::Range,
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
            turn: Mutex::new(Ring::new(at, room, Held::nothing(by.clone()))?),
            readers: Side::new(There::Nothing, Pipe::<S>::readers_go_on),
            writers: Side::new(There::Something, Pipe::<S>::writers_go_on),
            by: by.clone(),
        };
        let pipe = Ref::new(at, &self.0, pipe)?;
        Ok((Reader(pipe.clone()), Writer(pipe)))
    }
}

/// Why a call is over.
#[derive(Debug)]
pub enum End {
    /// It has done all that it can. A reader that asked for bytes has some.
    Done,
    /// Others should have this CPU for once. Then the call [goes on](Begins::GoesOn). It has no turn and no place in the line.
    Pause,
    /// There was nothing for it, and it mustn't wait.
    WouldWait,
    /// Nobody has a reading end any more.
    NobodyReads,
    /// Nobody has a writing end any more, and all bytes are gone.
    NobodyWrites,
    /// There is no memory for a page of the pipe.
    NoPage,
    /// The same can happen with a stream.
    Ended(StreamEnd),
}
impl From<Ended> for End {
    fn from(why: Ended) -> Self {
        End::Ended(why.into())
    }
}
impl From<AccessError> for End {
    fn from(why: AccessError) -> Self {
        End::Ended(why.into())
    }
}
impl From<TakeError> for End {
    /// For a page of the pipe, and not for one of the program.
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => End::NoPage,
            TakeError::Killed(why) => Ended::Killed(why).into(),
        }
    }
}
/// How far a call came, and why no further. Its caller needs both: some bytes may be there, and nobody reads them.
#[derive(Debug)]
#[must_use]
pub struct Moved {
    /// Bare: a count of bytes.
    pub bytes: usize,
    pub end: End,
}
/// Why a pipe hasn't got other room.
#[derive(Debug)]
pub enum NoRoom {
    /// What is in it doesn't fit.
    Busy,
    NoMemory,
    Ended(Ended),
}
impl From<Ended> for NoRoom {
    fn from(why: Ended) -> Self {
        NoRoom::Ended(why)
    }
}
impl From<TakeError> for NoRoom {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoRoom::NoMemory,
            TakeError::Killed(why) => Ended::Killed(why).into(),
        }
    }
}

pub struct Pipe<S: Sys> {
    /// Whoever has it only looks and copies. It never waits for a reader or a writer: see [`Side::sleeps`].
    turn: Mutex<Ring<S>, SizeL, S>,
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
    /// Whoever has it is the first in line, and the only one of its side who sleeps at `seen` to read or write.
    line: Mutex<(), PositionL, S>,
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
            line: Mutex::new(()),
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

/// Whether a call is a new one.
#[derive(Clone, Copy)]
pub enum Begins {
    /// It looks first, and lines up only if it finds nothing. So it may go past those who sleep.
    New,
    /// It has been here before: it went on [for long](End::Pause). So it lines up behind the others before it looks, and may wait so long for
    /// that. A reader may say it too if something else than the pipe ended its wait.
    ///
    /// A writer may not, as long as none of its bytes is in the pipe: what it writes counts as the rest of a long write, and that never goes into
    /// the last page. It would sleep although a short write fits there. Whoever writes a personality with writers that come back like that needs
    /// two values here.
    GoesOn(Until),
}
/// How a turn ended.
enum Turn {
    Over(End),
    /// The call isn't done, and there is nothing more for it. So long may it wait. `None` is not at all.
    FoundNothing(Option<Until>),
}
/// So many bytes go in before a writer pauses. It may never sleep, if somebody reads as fast as it writes. The largest pipe
/// holds as many. In the model it pauses after each turn, so that others come in between.
const UNTIL_A_PAUSE: usize = if cfg!(test) { 1 } else { 256 * PAGE };
impl<S: Sys> Pipe<S> {
    /// Takes turns until the call is done, and sleeps in between, first come, first served. If a turn finds nothing and
    /// mustn't wait, it [hears that](End::WouldWait).
    ///
    /// Whoever comes new looks before it lines up, and may go past those who sleep. With [`GoesOn`](Begins::GoesOn) it doesn't.
    fn call<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        side: &Side<S>,
        begins: Begins,
        mut turn: impl FnMut(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<Turn, End>,
    ) -> Result<End, End> {
        let until = match begins {
            Begins::GoesOn(until) if !wrong!(WhoGoesOnLooksFirst) => until,
            Begins::GoesOn(_) | Begins::New => match self.turn(at, me, &mut turn)? {
                Turn::Over(end) => return Ok(end),
                Turn::FoundNothing(until) => until.ok_or(End::WouldWait)?,
            },
        };
        side.line.with(at, me, until, |(), at| {
            if wrong!(TheNextOneDoesntLook) {
                side.sleeps(at, me, until)?
            }
            loop {
                match self.turn(at, me, &mut turn)? {
                    Turn::Over(end) => return Ok(end),
                    Turn::FoundNothing(until) => {
                        let until = until.ok_or(End::WouldWait)?;
                        side.sleeps(at, me, until)?
                    }
                }
            }
        })?
    }
    /// One turn. Whatever comes of it, both sides see what it leaves behind.
    ///
    /// Only a kill ends the wait for it, because whoever has it isn't waiting for anybody.
    fn turn<H: MayWaitForever, R, E: From<Ended>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        turn: impl FnOnce(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut rounds = [Round::default(), Round::default()];
        let end = self.turn.with(at, me, Until::default(), |ring, at| {
            #[cfg(carrick_planted)]
            let tracks_turn = carrick_mem::later::Later::<S>::pipe_turn_mistake();
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.enter_pipe_turn(at);
            }
            let (heard, was_full, sizes) = (ring.came, !ring.has_room(), ring.sizes);
            let end = turn(ring, at);
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.leave_pipe_turn(at);
            }
            if wrong!(AFaultTellsNobody) && end.is_err() {
                return end;
            }
            let (bytes, room) = (There::from(ring.len() > 0), There::from(ring.has_room()));
            let has_come = if wrong!(MoreBytesAreNoNews) {
                self.readers.look(at).there == There::Nothing && bytes == There::Something
            } else {
                ring.came > heard
            };
            // Real Linux says so for each size that somebody sets, also for a smaller one and for the same: `epoll_edges`.
            let has_a_size = ring.sizes > sizes && !wrong!(ANewSizeIsNoNews);
            let has_room_again =
                room == There::Something && (was_full || has_a_size || wrong!(AnyTurnIsRoom));
            // In one hold: whoever waits for news looks at both.
            let to_readers = self.readers.seen.changes(at, |seen| {
                seen.there = bytes;
                if has_come {
                    seen.news.once_more()
                }
            });
            let to_writers = self.writers.seen.changes(at, |seen| {
                seen.there = room;
                if has_room_again {
                    seen.news.once_more()
                }
            });
            rounds = [to_readers, to_writers];
            end
        });
        if wrong!(AnErrorForgetsTheRest) && end.as_ref().map_or(true, Result::is_err) {
            return end?;
        }
        // Without the turn, and before anything else, because the caller may sleep next. Then it waits for one of these.
        for (side, round) in [&self.readers, &self.writers].into_iter().zip(rounds) {
            #[cfg(carrick_planted)]
            if wrong!(TheRestComesAfterTheCall) {
                side.left.with(at, |left, _| *left = round);
                continue;
            }
            side.seen.goes_on(at, round)
        }
        end?
    }
}

/// Those of one side.
#[derive(Clone, Copy)]
enum Of {
    Readers,
    Writers,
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
        let room = |ring: &mut Ring<S>, _: &mut At<'_, SizeL>| Pages(ring.slots.len());
        self.turn.with(at, me, Until::default(), room)
    }
    /// How many bytes are in it.
    ///
    /// Bare: a count of bytes.
    pub fn bytes(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<usize, Ended> {
        let bytes = |ring: &mut Ring<S>, _: &mut At<'_, SizeL>| ring.bytes();
        self.turn.with(at, me, Until::default(), bytes)
    }
    /// For a test: as many as it says that it has, and as many as there are. The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn pages(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<(Pages, Pages), Ended> {
        self.turn.with(at, me, Until::default(), |ring, _| {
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
        self.turn(at, me, |now, _| now.moves_into(ring))
    }
}

/// One page of a pipe. It has bytes, or it isn't there.
struct Page<S: Sys> {
    frame: Counted<S>,
    bytes: InPage,
}
/// Which bytes of a page.
struct InPage(Range<usize>);
impl InPage {
    /// Bare: a count of bytes.
    fn first(&self, most: usize) -> InPage {
        let end = self.0.start.saturating_add(most).min(self.0.end);
        InPage(self.0.start..end)
    }
    /// Where `n` more bytes would go. What has been read is no room.
    ///
    /// Bare: a count of bytes.
    fn behind(&self, n: usize) -> Option<InPage> {
        let start = self.0.end;
        let mut end = start.saturating_add(n);
        if wrong!(SmallWritesSplit) && start < PAGE {
            end = end.min(PAGE)
        }
        (end <= PAGE).then_some(InPage(start..end))
    }
    /// Bare: a count of bytes.
    fn len(&self) -> usize {
        self.0.len()
    }
    fn of<'a, S: Sys>(&self, frame: &'a Counted<S>) -> Racy<'a> {
        let part = frame.bytes().part(self.0.start, self.len());
        must(part, "inside a page")
    }
}

/// The pages in the order in which they are read.
struct Ring<S: Sys> {
    /// As many as there is room for.
    slots: Array<Option<Page<S>>, S>,
    /// Bare: which of the slots has the first one.
    first: usize,
    /// How many pages are in it. They count for the container whose program has made the pipe.
    held: Held<S>,
    /// How often bytes have come.
    came: Times,
    /// How often somebody has set how much room there is.
    sizes: Times,
    /// Planted mistake `ANewSizeTellsNobody`: what it had room for at first.
    #[cfg(carrick_planted)]
    first_room: Pages,
}
impl<S: Sys> Ring<S> {
    fn new(at: &mut At<'_, Top>, room: Pages, held: Held<S>) -> Result<Ring<S>, TakeError> {
        let mut slots = Array::new();
        slots.reserve(at, room.0)?;
        for _ in 0..room.0 {
            must(slots.push(None).ok(), "there is room for each")
        }
        Ok(Ring {
            slots,
            first: 0,
            held,
            came: Times::default(),
            sizes: Times::default(),
            #[cfg(carrick_planted)]
            first_room: room,
        })
    }
    /// Bare: a count of pages.
    fn len(&self) -> usize {
        self.held.here().0
    }
    fn has_room(&self) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(ANewSizeTellsNobody) {
            return self.len() < self.first_room.0;
        }
        self.len() < self.slots.len()
    }
    /// All pages go into an empty ring with other room, which takes the place of this one, if they fit.
    fn moves_into(&mut self, mut other: Ring<S>) -> Result<(), NoRoom> {
        if self.len() > other.slots.len() && !wrong!(ASmallPipeLosesPages) {
            return Err(NoRoom::Busy);
        }
        while other.has_room()
            && let Some(page) = self.pop()
        {
            other.push(page)
        }
        #[cfg(carrick_planted)]
        {
            other.first_room = self.first_room;
        }
        (other.came, other.sizes) = (self.came, self.sizes);
        other.sizes.once_more();
        *self = other;
        Ok(())
    }
    /// Bare: which slot has the `n`th page in the line.
    fn place(&self, n: usize) -> usize {
        let n = self.first.wrapping_add(n).checked_rem(self.slots.len());
        must(n, "a pipe has at least a page")
    }
    /// Bare: a place in the line, counted from the first page.
    fn slot(&mut self, n: usize) -> &mut Option<Page<S>> {
        let n = self.place(n);
        must(self.slots.get_mut(n), "below the number of slots")
    }
    fn last(&mut self) -> Option<&mut Page<S>> {
        let last = self.len().checked_sub(1)?;
        self.slot(last).as_mut()
    }
    fn push(&mut self, page: Page<S>) {
        let end = self.len();
        let before = self.slot(end).replace(page);
        check(before.is_none(), "PIPE: more pages than a pipe has");
        self.held.more(Pages(1))
    }
    /// How many are in it, in all pages.
    ///
    /// Bare: a count of bytes.
    fn bytes(&self) -> usize {
        let counted = if wrong!(OnlyTheFirstPageIsReady) {
            1
        } else {
            self.slots.len()
        };
        let all = self.slots.iter().flatten().take(counted);
        all.map(|page| page.bytes.len()).sum()
    }
    fn pop(&mut self) -> Option<Page<S>> {
        let page = self.slot(0).take()?;
        self.first = self.place(1);
        self.held.fewer(Pages(1));
        Some(page)
    }

    /// Copies out as much as there is room for. Bytes leave the pipe only once the program has them.
    ///
    /// Bare: `done` counts bytes.
    fn read(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        done: &mut usize,
    ) -> Result<(), End> {
        while to.left() > 0
            && let Some(page) = self.slot(0)
        {
            let some = page.bytes.first(to.left());
            let copied = to.put(at, me, &some.of(&page.frame));
            if copied.is_ok() || wrong!(BytesGoBeforeTheCopy) {
                page.bytes.0.start = some.0.end
            }
            if page.bytes.len() == 0 {
                drop(self.pop())
            }
            copied?;
            *done = done.saturating_add(some.len())
        }
        Ok(())
    }
    /// Copies in as much as there is room for. A piece is in the pipe once all of it has come.
    ///
    /// The odd bytes of a long write go in at its beginning, or at its end.
    ///
    /// Bare: `done` counts bytes.
    fn write(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        begins: Begins,
        done: &mut usize,
    ) -> Result<(), End> {
        if wrong!(AWriteTakesASpare) {
            drop(S::memory().frames.take(at)?)
        }
        // What is no whole page goes first, if it can go into the last one.
        let odd = from.left() % PAGE;
        let room = self.has_room();
        let is_new = matches!(begins, Begins::New) || wrong!(WhoGoesOnFillsAPage);
        if is_new
            && *done == 0
            && odd > 0
            && let Some(page) = self.last()
            && let Some(to) = page.bytes.behind(odd)
            && (room || !wrong!(NobodyGoesPast))
        {
            let copied = from.get(at, me, &to.of(&page.frame));
            if copied.is_ok() || wrong!(HalfAWriteShows) {
                page.bytes.0.end = to.0.end
            }
            copied?;
            self.came.once_more();
            *done = to.len()
        }
        while from.left() > 0 && self.has_room() {
            let frame = S::memory().frames.take(at)?;
            let bytes = InPage(0..from.left().min(PAGE));
            let len = bytes.len();
            let copied = from.get(at, me, &bytes.of(&frame));
            if copied.is_ok() || wrong!(AFailedWriteLeavesAPage) {
                self.push(Page { frame, bytes })
            }
            copied?;
            self.came.once_more();
            *done = done.saturating_add(len)
        }
        Ok(())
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
        until: impl Fn(&mut At<'_, SizeL>) -> Option<Until>,
    ) -> Moved {
        let (pipe, mut bytes, mut asked) = (&*self.0, 0, None);
        if to.left() == 0 {
            let end = End::Done;
            return Moved { bytes, end };
        }
        let all = pipe.call(at, me, &pipe.readers, begins, |ring, at| {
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
    /// Waits until all of it is in the pipe. Up to [`PAGE`] bytes go in as one or not at all, and nobody else's come in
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
        until: impl Fn(&mut At<'_, SizeL>) -> Option<Until>,
    ) -> Moved {
        let (pipe, mut bytes, mut asked) = (&*self.0, 0, None);
        if from.left() == 0 {
            let end = End::Done;
            return Moved { bytes, end };
        }
        let all = pipe.call(at, me, &pipe.writers, begins, |ring, at| {
            if pipe.writers.others_gone(at) {
                return Err(End::NobodyReads);
            }
            let before = bytes;
            let wrote = ring.write(at, me, from, begins, &mut bytes);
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
