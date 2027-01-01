//! One direction of bytes between programs: its pages, whose turn it is, and who stands in line. A [pipe](crate::pipe) is one of these.
//!
//! **It knows nobody's gates.** What a turn leaves behind it gives to a [`Shows`], and whoever finds nothing sleeps there. So whoever has two directions
//! can show both at one gate, and the rules of the turn and of the lines stand here only once.
use crate::{
    StreamEnd,
    lookout::{There, Times},
};
use carrick_arch::{PAGE, Pages};
use carrick_mem::{
    AccessError, Array, Counted, Held, Ref, Sys, TakeError, Tally, Transfer, UserRange,
};
use carrick_sync::{
    At, Current, Ended, MayAllocate, MayWaitForever, Mutex, PositionL, Round, SizeL, Top, Until,
};
use carrick_wire::{Racy, check, must, wrong};
use core::ops::Range;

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

/// Where both sides see what there is for them, and sleep if that is nothing.
pub(crate) trait Shows<S: Sys> {
    /// In the turn. Whoever waits for something in this hears of it, but for the rest of those who watch.
    fn shows(&self, at: &mut At<'_, SizeL>, left: Left) -> [Round; 2];
    /// That rest, without the turn.
    fn tells_the_rest<H: MayAllocate>(&self, at: &mut At<'_, H>, rounds: [Round; 2]);
    /// Until there is something for this side, which may be for ever. Only the first in line has a token of this level. Whoever has the turn hasn't, so a
    /// wait through this with that turn doesn't build.
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        of: Of,
        until: Until,
    ) -> Result<(), Ended>;
}
/// What a turn leaves behind.
#[derive(Clone, Copy)]
pub(crate) struct Left {
    pub bytes: There,
    /// A page is free.
    pub room: There,
    /// It has put bytes in.
    pub has_come: bool,
    /// There is a free page, and there was none, or somebody has set the size.
    pub has_room_again: bool,
}
/// Those of one side.
#[derive(Clone, Copy)]
pub(crate) enum Of {
    Readers,
    Writers,
}
/// The pages, and who may look at them. Whoever has one of its two lines is the first there, and the only one of its side who sleeps to read or write.
pub(crate) struct Half<S: Sys> {
    /// Whoever has it only looks and copies. It never waits for a reader or a writer: see [`Shows::sleeps`].
    pub(crate) ring: Mutex<Ring<S>, SizeL, S>,
    readers: Mutex<(), PositionL, S>,
    writers: Mutex<(), PositionL, S>,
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
pub(crate) enum Turn {
    Over(End),
    /// The call isn't done, and there is nothing more for it. So long may it wait. `None` is not at all.
    FoundNothing(Option<Until>),
}
/// So many bytes go in before a writer pauses. It may never sleep, if somebody reads as fast as it writes. The largest pipe
/// holds as many. In the model it pauses after each turn, so that others come in between.
pub(crate) const UNTIL_A_PAUSE: usize = if cfg!(test) { 1 } else { 256 * PAGE };
impl<S: Sys> Half<S> {
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        room: Pages,
        by: Ref<Tally<S>>,
    ) -> Result<Self, TakeError> {
        Ok(Half {
            ring: Mutex::new(Ring::new(at, room, Held::nothing(by))?),
            readers: Mutex::new(()),
            writers: Mutex::new(()),
        })
    }
    /// Takes turns until the call is done, and sleeps in between, first come, first served. If a turn finds nothing and
    /// mustn't wait, it [hears that](End::WouldWait).
    ///
    /// Whoever comes new looks before it lines up, and may go past those who sleep. With [`GoesOn`](Begins::GoesOn) it doesn't.
    pub(crate) fn call<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (shows, of): (&impl Shows<S>, Of),
        begins: Begins,
        mut turn: impl FnMut(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<Turn, End>,
    ) -> Result<End, End> {
        let until = match begins {
            Begins::GoesOn(until) if !wrong!(WhoGoesOnLooksFirst) => until,
            Begins::GoesOn(_) | Begins::New => match self.turn(at, me, shows, &mut turn)? {
                Turn::Over(end) => return Ok(end),
                Turn::FoundNothing(until) => until.ok_or(End::WouldWait)?,
            },
        };
        let line = match of {
            Of::Readers => &self.readers,
            Of::Writers => &self.writers,
        };
        line.with(at, me, until, |(), at| {
            if wrong!(TheNextOneDoesntLook) {
                shows.sleeps(at, me, of, until)?
            }
            loop {
                match self.turn(at, me, shows, &mut turn)? {
                    Turn::Over(end) => return Ok(end),
                    Turn::FoundNothing(until) => {
                        let until = until.ok_or(End::WouldWait)?;
                        shows.sleeps(at, me, of, until)?
                    }
                }
            }
        })?
    }
    /// One turn. Whatever comes of it, both sides [see](Shows) what it leaves behind.
    ///
    /// Only a kill ends the wait for it, because whoever has it isn't waiting for anybody.
    pub(crate) fn turn<H: MayWaitForever, R, E: From<Ended>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        shows: &impl Shows<S>,
        turn: impl FnOnce(&mut Ring<S>, &mut At<'_, SizeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut rounds = [Round::default(), Round::default()];
        let end = self.ring.with(at, me, Until::default(), |ring, at| {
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
            let room = There::from(ring.has_room());
            // Real Linux says so for each size that somebody sets, also for a smaller one and for the same: `epoll_edges`.
            let has_a_size = ring.sizes > sizes && !wrong!(ANewSizeIsNoNews);
            let has_room_again =
                room == There::Something && (was_full || has_a_size || wrong!(AnyTurnIsRoom));
            let left = Left {
                bytes: There::from(ring.len() > 0),
                room,
                has_come: ring.came > heard,
                has_room_again,
            };
            rounds = shows.shows(at, left);
            end
        });
        if wrong!(AnErrorForgetsTheRest) && end.as_ref().map_or(true, Result::is_err) {
            return end?;
        }
        // Without the turn, and before anything else, because the caller may sleep next. Then it waits for one of these.
        shows.tells_the_rest(at, rounds);
        end?
    }
}

/// One page of a pipe. It has bytes, or it isn't there.
pub(crate) struct Page<S: Sys> {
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
pub(crate) struct Ring<S: Sys> {
    /// As many as there is room for.
    pub(crate) slots: Array<Option<Page<S>>, S>,
    /// Bare: which of the slots has the first one.
    first: usize,
    /// How many pages are in it. They count for the container whose program has made the pipe.
    pub(crate) held: Held<S>,
    /// How often bytes have come.
    came: Times,
    /// How often somebody has set how much room there is.
    sizes: Times,
    /// Planted mistake `ANewSizeTellsNobody`: what it had room for at first.
    #[cfg(carrick_planted)]
    first_room: Pages,
}
impl<S: Sys> Ring<S> {
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        room: Pages,
        held: Held<S>,
    ) -> Result<Ring<S>, TakeError> {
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
    pub(crate) fn has_room(&self) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(ANewSizeTellsNobody) {
            return self.len() < self.first_room.0;
        }
        self.len() < self.slots.len()
    }
    /// All pages go into an empty ring with other room, which takes the place of this one, if they fit.
    pub(crate) fn moves_into(&mut self, mut other: Ring<S>) -> Result<(), NoRoom> {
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
    pub(crate) fn bytes(&self) -> usize {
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
    pub(crate) fn read(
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
    pub(crate) fn write(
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
