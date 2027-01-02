//! One direction of bytes between programs: its pages, whose turn it is, and who stands in line. A [pipe](crate::pipe) is one of these, and a
//! connection of the network (`carrick-net`) has two.
//!
//! **It knows nobody's gates.** What a turn leaves behind it gives to a [`Shows`], and whoever finds nothing sleeps there. So whoever has two directions
//! can show both at one gate, and the rules of the turn and of the lines stand here only once.
use crate::{
    StreamEnd,
    lookout::{There, Times},
};
use carrick_arch::{PAGE, Pages};
use carrick_mem::{
    AccessError, Array, Counted, Held, NoMemory, Ref, Sys, TakeError, Tally, Transfer, UserRange,
};
use carrick_sync::{
    At, Current, Ended, MayAllocate, MayWaitForever, Mutex, PositionL, Round, StreamL, Until,
};
use carrick_wire::{Racy, check, must, wrong};
use core::{convert::Infallible, mem::take, ops::Range};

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
impl From<WouldWait> for End {
    fn from(WouldWait: WouldWait) -> Self {
        End::WouldWait
    }
}
impl From<Stops> for End {
    fn from(why: Stops) -> Self {
        match why {
            Stops::NoPage => End::NoPage,
            Stops::Ended(why) => End::Ended(why),
        }
    }
}
/// There was nothing for a call, and it mustn't wait. What that is called is for whoever has the bytes.
#[derive(Debug)]
pub struct WouldWait;
/// Why a copy went no further.
#[derive(Debug)]
pub enum Stops {
    /// There is no memory for one more page.
    NoPage,
    Ended(StreamEnd),
}
impl From<AccessError> for Stops {
    fn from(why: AccessError) -> Self {
        Stops::Ended(why.into())
    }
}
impl From<TakeError> for Stops {
    /// For a page of ours, and not for one of the program.
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => Stops::NoPage,
            TakeError::Killed(why) => Stops::Ended(Ended::Killed(why).into()),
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
pub trait Shows<S: Sys> {
    /// In the turn. Whoever waits for something in this hears of it, but for the rest of those who watch.
    fn shows(&self, at: &mut At<'_, StreamL>, left: Left) -> [Round; 2];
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
pub struct Left {
    pub bytes: There,
    /// As much is free as [shows](Pieces).
    pub room: There,
    /// It has put bytes in.
    pub has_come: bool,
    /// There is room, and there was none, or somebody has set the size.
    pub has_room_again: bool,
}
/// Who of both sides hasn't heard yet what a turn has left.
#[derive(Default)]
#[must_use]
pub struct Untold(pub(crate) [Round; 2]);
/// Those of one side.
#[derive(Clone, Copy, Debug)]
pub enum Of {
    Readers,
    Writers,
}
impl Of {
    /// The other side.
    pub(crate) fn others(self) -> Of {
        match self {
            Of::Readers => Of::Writers,
            Of::Writers => Of::Readers,
        }
    }
}
/// The pages, and who may look at them. Whoever has one of its two lines is the first there, and the only one of its side who sleeps to read or write.
pub struct Half<S: Sys> {
    /// Whoever has it only looks and copies. It never waits for a reader or a writer: see [`Shows::sleeps`].
    pub(crate) ring: Mutex<Ring<S>, StreamL, S>,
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
pub enum Turn<E> {
    Over(E),
    /// The call isn't done, and there is nothing more for it. So long may it wait. `None` is not at all.
    FoundNothing(Option<Until>),
}
/// All of a new half that memory may be missing for. A half is large, so whoever has a place for it takes this first, and then makes the half
/// where it stays (STACK).
pub struct ItsList<S: Sys>(Ring<S>);
impl<S: Sys> ItsList<S> {
    /// What is in the half counts for `by`.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        room: Pages,
        pieces: Pieces,
        by: Ref<Tally<S>>,
    ) -> Result<Self, TakeError> {
        let ring = match pieces {
            Pieces::Whole => Ring::new(at, room, Held::nothing(by))?,
            Pieces::Any => Ring::that_grows(at, room, by)?,
        };
        Ok(ItsList(ring))
    }
    #[inline(always)]
    pub fn half(self) -> Half<S> {
        Half {
            ring: Mutex::new(self.0),
            readers: Mutex::new(()),
            writers: Mutex::new(()),
        }
    }
}
/// So many bytes go in before a writer pauses. It may never sleep, if somebody reads as fast as it writes. The largest pipe
/// holds as many. In the model it pauses after each turn, so that others come in between.
pub const UNTIL_A_PAUSE: usize = if cfg!(test) { 1 } else { 256 * PAGE };
impl<S: Sys> Half<S> {
    /// What is in it counts for `by`.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        room: Pages,
        pieces: Pieces,
        by: Ref<Tally<S>>,
    ) -> Result<Self, TakeError> {
        Ok(ItsList::new(at, room, pieces, by)?.half())
    }
    /// Takes turns until the call is done, and sleeps in between, first come, first served. If a turn finds nothing and
    /// mustn't wait, it [hears that](WouldWait).
    ///
    /// Whoever comes new looks before it lines up, and may go past those who sleep. With [`GoesOn`](Begins::GoesOn) it doesn't.
    pub fn call<H: MayWaitForever, E: From<Ended> + From<WouldWait>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (shows, of): (&impl Shows<S>, Of),
        begins: Begins,
        mut turn: impl FnMut(&mut Ring<S>, &mut At<'_, StreamL>) -> Result<Turn<E>, E>,
    ) -> Result<E, E> {
        let until = match begins {
            Begins::GoesOn(until) if !wrong!(WhoGoesOnLooksFirst) => until,
            Begins::GoesOn(_) | Begins::New => match self.turn(at, me, shows, &mut turn)? {
                Turn::Over(end) => return Ok(end),
                Turn::FoundNothing(until) => until.ok_or(WouldWait)?,
            },
        };
        let in_line = if wrong!(OnlyTheFirstHearsOfItsTime) {
            Until::default()
        } else {
            until
        };
        self.line(of).with(at, me, in_line, |(), at| {
            if wrong!(TheNextOneDoesntLook) {
                shows.sleeps(at, me, of, until)?
            }
            loop {
                match self.turn(at, me, shows, &mut turn)? {
                    Turn::Over(end) => return Ok(end),
                    Turn::FoundNothing(until) => {
                        let until = until.ok_or(WouldWait)?;
                        shows.sleeps(at, me, of, until)?
                    }
                }
            }
        })?
    }
    /// One turn. Whatever comes of it, both sides [see](Shows) what it leaves behind.
    ///
    /// Only a kill ends the wait for it, because whoever has it isn't waiting for anybody.
    pub fn turn<H: MayWaitForever, R, E: From<Ended>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        shows: &impl Shows<S>,
        turn: impl FnOnce(&mut Ring<S>, &mut At<'_, StreamL>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut rest = Untold::default();
        let end = self.turn_in_another(at, me, shows, &mut rest, turn);
        if wrong!(AnErrorForgetsTheRest) && end.is_err() {
            return end;
        }
        // Without the turn, and before anything else, because the caller may sleep next. Then it waits for one of these.
        shows.tells_the_rest(at, rest.0);
        end
    }
    /// The same for whoever has a turn of something else. It leaves that one too, and then it tells the `rest`.
    pub fn turn_in_another<H: MayWaitForever, R, E: From<Ended>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        shows: &impl Shows<S>,
        Untold(rounds): &mut Untold,
        turn: impl FnOnce(&mut Ring<S>, &mut At<'_, StreamL>) -> Result<R, E>,
    ) -> Result<R, E> {
        self.ring.with(at, me, Until::default(), |ring, at| {
            #[cfg(carrick_planted)]
            let tracks_turn = carrick_mem::later::Later::<S>::pipe_turn_mistake();
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.enter_pipe_turn(at);
            }
            let before = Before::of(ring);
            let end = turn(ring, at);
            #[cfg(carrick_planted)]
            if tracks_turn {
                S::memory().later.leave_pipe_turn(at);
            }
            if wrong!(AFaultTellsNobody) && end.is_err() {
                return end;
            }
            let left = before.left(ring);
            *rounds = shows.shows(at, left);
            if wrong!(TheRestIsToldInTheTurn) {
                shows.tells_the_rest(at, take(rounds))
            }
            end
        })?
    }
    /// One turn here and one at `to`, both at once. Neither is the other. Both sides of each [see](Shows) what it leaves behind, and the caller tells the
    /// `rests`, those from here first.
    ///
    /// Only a kill ends the wait for them, and then `turn` hasn't run.
    pub(crate) fn turns_of_both<H: MayWaitForever, R>(
        &self,
        to: &Self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (shows, its): (&impl Shows<S>, &impl Shows<S>),
        rests: &mut [Untold; 2],
        turn: impl FnOnce(&mut Ring<S>, &mut Ring<S>, &mut At<'_, StreamL>) -> R,
    ) -> Result<R, Ended> {
        (self.ring).with_both(&to.ring, at, me, Until::default(), |from, to, at| {
            let (of_from, of_to) = (Before::of(from), Before::of(to));
            let end = turn(from, to, at);
            let [first, second] = rests;
            first.0 = shows.shows(at, of_from.left(from));
            if !wrong!(TheSecondPipeShowsNothing) {
                second.0 = its.shows(at, of_to.left(to))
            }
            end
        })
    }
    /// Stands in line until there is something for this side, and takes nothing. So somebody else may be faster.
    pub(crate) fn waits<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (shows, of): (&impl Shows<S>, Of),
        until: Until,
    ) -> Result<(), Ended> {
        (self.line(of)).with(at, me, until, |(), at| shows.sleeps(at, me, of, until))?
    }
    fn line(&self, of: Of) -> &Mutex<(), PositionL, S> {
        match of {
            Of::Readers => &self.readers,
            Of::Writers => &self.writers,
        }
    }
}

/// What a turn has found.
struct Before {
    came: Times,
    was_full: bool,
    sizes: Times,
}
impl Before {
    fn of<S: Sys>(ring: &Ring<S>) -> Self {
        Before {
            came: ring.came,
            was_full: !ring.shows_room(),
            sizes: ring.sizes,
        }
    }
    /// And what it leaves.
    fn left<S: Sys>(self, ring: &Ring<S>) -> Left {
        let room = There::from(ring.shows_room());
        // Real Linux says so for each size that somebody sets, also for a smaller one and for the same: `epoll_edges`.
        let has_a_size = ring.sizes > self.sizes && !wrong!(ANewSizeIsNoNews);
        let has_room_again =
            room == There::Something && (self.was_full || has_a_size || wrong!(AnyTurnIsRoom));
        Left {
            bytes: There::from(ring.len() > 0),
            room,
            has_come: ring.came > self.came,
            has_room_again,
        }
    }
}

/// What a reader does with the bytes that it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    Them,
    /// It only looks at them, and they stay for the next one.
    ALook,
    /// They go unseen, and nothing is written to the program.
    ThemAway,
    /// Only how many there are. They stay, and nothing is written.
    ACount,
}
impl Takes {
    fn copies(self) -> bool {
        match self {
            Takes::Them | Takes::ALook => true,
            Takes::ThemAway | Takes::ACount => false,
        }
    }
    fn leaves_them(self) -> bool {
        match self {
            Takes::ALook | Takes::ACount => !wrong!(ALookTakesThem),
            Takes::Them | Takes::ThemAway => false,
        }
    }
}
/// One page of a pipe. It has bytes, or it isn't there.
pub(crate) struct Page<S: Sys> {
    frame: Counted<S>,
    bytes: InPage,
    grows: Grows,
}
impl<S: Sys> Page<S> {
    /// The first so many bytes of it, for another pipe. Both have the frame. Here somebody may still write behind all of them, and there nobody may.
    /// A part of a [packet](Goes::AsPackets) is one too, as on Linux.
    ///
    /// Bare: a count of bytes.
    fn part(&self, most: usize) -> Result<Page<S>, NoMemory> {
        Ok(Page {
            frame: self.frame.for_one_more()?,
            bytes: self.bytes.first(most),
            grows: match self.grows {
                Grows::IsAPacket if !wrong!(APartOfAPacketIsBytes) => Grows::IsAPacket,
                Grows::IsAPacket | Grows::Yes | Grows::No if wrong!(ASharedPageGrows) => Grows::Yes,
                Grows::IsAPacket | Grows::Yes | Grows::No => Grows::No,
            },
        })
    }
}
/// What has gone counts, and only if nothing has, why.
///
/// Bare: a count of bytes.
fn so_far(done: usize, why: NoMemory) -> Result<usize, NoMemory> {
    if done > 0 || wrong!(APageWithAllItsOwnersIsNoReason) {
        return Ok(done);
    }
    Err(why)
}
/// Whether a short write may go in behind a page's bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grows {
    Yes,
    /// It was filled from a file. On Linux it is that file's own page, so nothing else goes there.
    No,
    /// Nor here: it's a [packet](Goes::AsPackets).
    IsAPacket,
}
/// What a write puts into a pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goes {
    AsBytes,
    /// Each page that it takes is one packet. A read ends behind a packet, and what it has no room for is lost. What goes in behind somebody's bytes,
    /// into their page, is part of those: Linux does the same.
    AsPackets,
}
/// So many pages has somebody in hand at once. An ordinary pipe has room for as many.
const IN_HAND: usize = if cfg!(test) { 2 } else { 16 };
/// Pages that somebody has filled and not yet handed over. They count as those of the pipe do. If nobody takes them, they go back.
pub struct Hand<S: Sys> {
    /// Without a gap, and the next one is the first.
    pages: [Option<Page<S>>; IN_HAND],
    held: Held<S>,
}
impl<S: Sys> Hand<S> {
    /// An empty one. What comes into it counts for `by`.
    pub(crate) fn new(by: Ref<Tally<S>>) -> Self {
        Hand {
            pages: [const { None }; IN_HAND],
            held: Held::nothing(by),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.held.here() == Pages(0)
    }
    /// Room for so many more.
    pub fn room(&self) -> Pages {
        Pages(IN_HAND.saturating_sub(self.held.here().0))
    }
    /// One more page, if there's [room](Self::room). `fill` gets a part of it that is so long, and says how many bytes it has put at the front. Of none
    /// nothing stays.
    ///
    /// Bare: counts of bytes.
    pub fn fills<H: MayAllocate, E: From<TakeError>>(
        &mut self,
        at: &mut At<'_, H>,
        len: usize,
        fill: impl FnOnce(&mut At<'_, H>, &Racy<'_>) -> Result<usize, E>,
    ) -> Result<usize, E> {
        let Some(place) = self.pages.iter_mut().find(|page| page.is_none()) else {
            return Ok(0);
        };
        let frame = S::memory().frames.take(at)?;
        let bytes = InPage(0..len.min(PAGE));
        let filled = fill(at, &bytes.of(&frame))?.min(bytes.len());
        if filled > 0 {
            let (bytes, grows) = (bytes.first(filled), Grows::No);
            *place = Some(Page {
                frame,
                bytes,
                grows,
            });
            if !wrong!(PagesInHandCountForNobody) {
                self.held.more(Pages(1))
            }
        }
        Ok(filled)
    }
    fn next(&mut self) -> Option<Page<S>> {
        let page = self.pages.first_mut()?.take()?;
        self.pages.rotate_left(1);
        if !wrong!(PagesInHandCountForNobody) {
            self.held.fewer(Pages(1))
        }
        Some(page)
    }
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
    fn room_behind(&self) -> usize {
        PAGE.saturating_sub(self.0.end)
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

/// How the bytes of a write go into pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pieces {
    /// A short write goes in whole or not at all, as into a pipe. One free page is room.
    Whole,
    /// Each page is filled to its end, whoever wrote what is in it. The list of pages gets longer as a writer finds it full. It's room once a third is
    /// free, so that a writer doesn't wake for each page.
    Any,
}
/// So many places has a list that grows at first. A pipe has as many.
const AT_FIRST: Pages = Pages(16);
/// The pages in the order in which they are read.
pub struct Ring<S: Sys> {
    /// As many as there is room for.
    pub(crate) slots: Array<Option<Page<S>>, S>,
    /// Bare: which of the slots has the first one.
    first: usize,
    pieces: Pieces,
    /// It gets no more places than this. Without [`Pieces::Any`] it has them all from the start.
    most: Pages,
    /// The frames of a list that has grown longer than a frame. Those of a pipe count for nobody.
    list: Option<Held<S>>,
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
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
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
            pieces: Pieces::Whole,
            most: room,
            list: None,
            held,
            came: Times::default(),
            sizes: Times::default(),
            #[cfg(carrick_planted)]
            first_room: room,
        })
    }
    /// For [`Pieces::Any`]. It begins with a few places.
    fn that_grows<H: MayAllocate>(
        at: &mut At<'_, H>,
        most: Pages,
        by: Ref<Tally<S>>,
    ) -> Result<Ring<S>, TakeError> {
        let mut ring = Ring::new(at, AT_FIRST.min(most), Held::nothing(by.clone()))?;
        (ring.pieces, ring.most) = (Pieces::Any, most);
        ring.list = Some(Held::nothing(by));
        Ok(ring)
    }
    /// It gets twice as many places, if it may and there is memory. If there is none, it stays as long as it is, and for good, also if memory comes
    /// back. So whoever waits for room waits only for a reader.
    fn grows<H: MayAllocate>(&mut self, at: &mut At<'_, H>) -> Result<(), TakeError> {
        let places = Pages(self.slots.len().saturating_mul(2)).min(self.most);
        if places.0 == self.slots.len() {
            return Ok(());
        }
        let held = Held::nothing(self.held.by().clone());
        let mut other = match Ring::new(at, places, held) {
            Ok(other) => other,
            Err(TakeError::NoMemory) => {
                if !wrong!(AListThatCantGrowPromisesRoom) {
                    self.most = Pages(self.slots.len())
                }
                return Ok(());
            }
            Err(why @ TakeError::Killed(_)) => return Err(why),
        };
        let bytes = places.0.saturating_mul(size_of::<Option<Page<S>>>());
        if let Some(list) = self
            .list
            .as_mut()
            .filter(|_| !wrong!(ALongListCountsForNobody))
        {
            // Nothing for a list that shares its frame with others.
            let frames = Pages(bytes.checked_div(PAGE).unwrap_or_default());
            list.more(Pages(frames.0.saturating_sub(list.here().0)))
        }
        (other.pieces, other.most, other.sizes) = (self.pieces, self.most, self.sizes);
        other.list = self.list.take();
        self.goes_into(other);
        Ok(())
    }
    /// Bare: a count of pages.
    fn len(&self) -> usize {
        self.held.here().0
    }
    /// What the writers see.
    fn shows_room(&self) -> bool {
        let free = self.most.0.saturating_sub(self.len());
        match self.pieces {
            Pieces::Whole => self.has_room(),
            Pieces::Any if wrong!(AFreePageIsRoom) => free > 0,
            Pieces::Any if wrong!(OnlyAnEmptyOneHasRoom) => free == self.most.0,
            Pieces::Any => free > 0 && free.saturating_mul(3) >= self.most.0,
        }
    }
    /// There is a place for one more page.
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
        other.sizes = self.sizes;
        other.sizes.once_more();
        self.goes_into(other);
        Ok(())
    }
    /// All its pages go into `other`, which has a place for each and is here from then on.
    fn goes_into(&mut self, mut other: Ring<S>) {
        while other.has_room()
            && let Some(page) = self.pop()
        {
            other.push(page)
        }
        #[cfg(carrick_planted)]
        {
            other.first_room = self.first_room;
        }
        other.came = self.came;
        *self = other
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
    /// How many pages are in it.
    pub fn pages(&self) -> Pages {
        self.held.here()
    }
    /// How many are in it, in all pages.
    ///
    /// Bare: a count of bytes.
    pub fn bytes(&self) -> usize {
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

    /// How many more pages it takes.
    pub(crate) fn room(&self) -> Pages {
        Pages(self.slots.len().saturating_sub(self.len()))
    }
    /// Takes as many pages of somebody's hand as there is room for, and says how many bytes that was.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn takes(&mut self, hand: &mut Hand<S>) -> usize {
        let mut bytes = 0usize;
        while self.has_room()
            && let Some(mut page) = hand.next()
        {
            if wrong!(AFilesPageGrows) {
                page.grows = Grows::Yes
            }
            bytes = bytes.saturating_add(page.bytes.len());
            if self.len() == 0 || !wrong!(AFilesPageIsNoNews) {
                self.came.once_more()
            }
            self.push(page)
        }
        bytes
    }
    /// At most so many bytes go from here to the end of another ring, as far as there is room, and it says how many went. Whole pages go as they are. Of one
    /// that `most` cuts in two, both have the frame then.
    ///
    /// An error only if nothing at all went because a page has as many owners as may be counted. Whoever waits would hear nothing of it when that changes, so
    /// nobody may wait for it. With 0 there are no bytes, or there is no room.
    ///
    /// Bare: counts of bytes.
    pub(crate) fn moves_to(&mut self, to: &mut Ring<S>, most: usize) -> Result<usize, NoMemory> {
        let mut done = 0usize;
        while done < most
            && to.has_room()
            && let Some(first) = self.slot(0).as_mut()
        {
            let left = most.saturating_sub(done);
            let page = if first.bytes.len() <= left {
                must(self.pop(), "it's there")
            } else {
                match first.part(left) {
                    Ok(part) => {
                        first.bytes.0.start = part.bytes.0.end;
                        part
                    }
                    Err(why) => return so_far(done, why),
                }
            };
            done = done.saturating_add(page.bytes.len());
            to.came.once_more();
            to.push(page)
        }
        Ok(done)
    }
    /// The same, and all of it stays here too.
    ///
    /// Bare: counts of bytes.
    pub(crate) fn shows_to(&mut self, to: &mut Ring<S>, most: usize) -> Result<usize, NoMemory> {
        let (mut done, mut n) = (0usize, 0usize);
        while done < most
            && n < self.len()
            && to.has_room()
            && let Some(page) = self.slot(n).as_ref()
        {
            let part = match page.part(most.saturating_sub(done)) {
                Ok(part) => part,
                Err(why) => return so_far(done, why),
            };
            done = done.saturating_add(part.bytes.len());
            to.came.once_more();
            to.push(part);
            n = n.saturating_add(1)
        }
        Ok(done)
    }
    /// Copies out bytes of a page, at most so many, and says how many. They leave the pipe only once they are copied, and only if somebody [takes](Takes) them:
    /// those of the first page. `None` if there is no such page.
    ///
    /// Bare: counts of bytes.
    fn gives<E>(
        &mut self,
        (nth, takes): (usize, Takes),
        most: usize,
        copy: impl FnOnce(&Racy<'_>) -> Result<(), E>,
    ) -> Option<Result<usize, E>> {
        if nth >= self.len() {
            return None;
        }
        let page = self.slot(nth).as_mut()?;
        let some = page.bytes.first(most);
        let copied = copy(&some.of(&page.frame));
        let has_them = copied.is_ok() || wrong!(BytesGoBeforeTheCopy);
        if has_them && !takes.leaves_them() {
            page.bytes.0.start = some.0.end
        }
        if page.bytes.len() == 0 {
            drop(self.pop())
        }
        Some(copied.map(|()| some.len()))
    }
    /// How long this page's packet is, if it is one.
    ///
    /// Bare: a place in the ring, and a count of bytes.
    fn packet(&mut self, nth: usize) -> Option<usize> {
        if nth >= self.len() {
            return None;
        }
        let page = self.slot(nth).as_ref()?;
        (page.grows == Grows::IsAPacket).then_some(page.bytes.len())
    }
    /// The same for a part of another page. It fills all of it, or as much as there is, and says how much.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn gives_to(&mut self, to: &Racy<'_>) -> usize {
        let mut done = 0usize;
        while done < to.len()
            && let Some(copied) =
                self.gives((0, Takes::Them), to.len().saturating_sub(done), |bytes| {
                    let to = must(to.part(done, bytes.len()), "no more than was asked for");
                    bytes.move_to(&to);
                    Ok::<_, Infallible>(())
                })
        {
            let Ok(some) = copied;
            done = done.saturating_add(some)
        }
        done
    }
    /// At most so many leave the pipe, and nobody gets them. A packet is only bytes here, as for a file: what isn't asked for stays. It says how many.
    ///
    /// Bare: counts of bytes.
    pub(crate) fn loses(&mut self, most: usize) -> usize {
        let mut done = 0usize;
        while done < most
            && let Some(gone) = self.gives((0, Takes::ThemAway), most.saturating_sub(done), |_| {
                Ok::<_, Infallible>(())
            })
        {
            let Ok(some) = gone;
            done = done.saturating_add(some)
        }
        done
    }
    /// Copies out as much as there is room for, up to the end of a [packet](Goes::AsPackets). Bytes leave the pipe only once the program has them.
    ///
    /// Bare: `done` counts bytes.
    pub fn read(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        takes: Takes,
        done: &mut usize,
    ) -> Result<(), Stops> {
        // How many it has only looked at.
        let mut nth = 0;
        while to.left() > 0 {
            let packet = self.packet(nth);
            let copied = self.gives((nth, takes), to.left(), |bytes| {
                if takes.copies() {
                    return to.put(at, me, bytes);
                }
                to.skips(bytes.len());
                Ok(())
            });
            let Some(copied) = copied else {
                break;
            };
            let some = copied?;
            *done = done.saturating_add(some);
            if let Some(len) = packet {
                let has_a_rest = some < len && !takes.leaves_them();
                if has_a_rest && !wrong!(TheRestOfAPacketStays) {
                    drop(self.pop())
                }
                if !wrong!(AReadTakesTwoPackets) {
                    break;
                }
            }
            if takes.leaves_them() {
                nth = nth.saturating_add(1)
            }
        }
        Ok(())
    }
    /// Copies in as much as there is room for. A piece is in the pipe once all of it has come.
    ///
    /// With [`Pieces::Whole`] the odd bytes of a long write go in at its beginning, or at its end.
    ///
    /// It takes no new page once `done` has come to `until`.
    ///
    /// Bare: `done` and `until` count bytes.
    pub fn write(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        (begins, goes, until): (Begins, Goes, usize),
        done: &mut usize,
    ) -> Result<(), Stops> {
        if wrong!(AWriteTakesASpare) {
            drop(S::memory().frames.take(at)?)
        }
        // What is no whole page goes first, if it can go into the last one. Or as much as there is room for.
        let odd = match self.pieces {
            Pieces::Whole => from.left() % PAGE,
            Pieces::Any => {
                let last = self.last().filter(|page| page.grows == Grows::Yes);
                let free = last.map_or(0, |page| page.bytes.room_behind());
                free.min(from.left())
            }
        };
        let room = self.has_room();
        let is_new = matches!(begins, Begins::New) || wrong!(WhoGoesOnFillsAPage);
        let fills_each = self.pieces == Pieces::Any && !wrong!(EachPieceHasItsPage);
        let may_join = is_new && *done == 0 || fills_each;
        if may_join
            && odd > 0
            && let Some(page) = self.last()
            && page.grows == Grows::Yes
            && let Some(to) = page.bytes.behind(odd)
            && (room || !wrong!(NobodyGoesPast))
        {
            let copied = from.get(at, me, &to.of(&page.frame));
            if copied.is_ok() || wrong!(HalfAWriteShows) {
                page.bytes.0.end = to.0.end
            }
            copied?;
            self.came.once_more();
            *done = done.saturating_add(to.len())
        }
        while from.left() > 0 && *done < until {
            if !self.has_room() {
                self.grows(at)?
            }
            if !self.has_room() {
                break;
            }
            let frame = S::memory().frames.take(at)?;
            let bytes = InPage(0..from.left().min(PAGE));
            let len = bytes.len();
            let copied = from.get(at, me, &bytes.of(&frame));
            if copied.is_ok() || wrong!(AFailedWriteLeavesAPage) {
                let grows = match goes {
                    Goes::AsPackets if !wrong!(PacketsAreBytes) => Grows::IsAPacket,
                    Goes::AsPackets | Goes::AsBytes => Grows::Yes,
                };
                self.push(Page {
                    frame,
                    bytes,
                    grows,
                })
            }
            copied?;
            self.came.once_more();
            *done = done.saturating_add(len)
        }
        Ok(())
    }
}
