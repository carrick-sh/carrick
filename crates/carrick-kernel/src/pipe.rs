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
//! **A side can come back.** An unnamed pipe has one open file at each end. One with a name has as many as somebody opens, and its last writer may
//! go and another one come. So each side counts how many the other one has, and how often one came. An end notes at its opening what it found. From
//! that it knows whether nobody has come *yet* or everybody has *gone*: a `read` is over in both cases, and only the second one is a hang-up.
//!
//! **Whoever opens one end and waits for the other** notes that first, and then says that it's there. So of two that come at once, each hears of
//! the other one, also if that one goes again at once.
//!
//! `pipe/model.rs` tries it in every order, as a sketch. `model/pipes.rs` runs this file itself in a few, and `model/named_pipes.rs` the ends that
//! come and go.
mod between;
pub use crate::half::{Begins, End, Goes, Hand, Moved, NoRoom, Untold};
use crate::{
    AllIdle, Finding,
    half::{Half, Left, Of, Pieces, Ring, Shows, Stops, Takes, Turn, UNTIL_A_PAUSE},
    lookout::{self, Sight, Times},
    rest::{HasARest, Rest},
};
pub use between::Stay;
use carrick_arch::Pages;
use carrick_mem::{Held, Pool, Pooled, Ref, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, InRounds, Left as Looked, Level, MayAllocate, MayWaitForever,
    Node, ObjectL, Observer, OnlyLooks, PositionL, Round, Rounds, State, StreamL, Top, Until,
    Watch,
};
#[cfg(carrick_planted)]
use carrick_sync::{Locked, WatchL};
use carrick_wire::{Racy, must, wrong};
use core::mem::offset_of;
#[cfg(carrick_planted)]
use core::mem::take;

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
        let pipe = self.with_ends(at, room, by, Ends(1))?;
        Ok((
            Reader(pipe.clone(), Found::Somebody),
            Writer(pipe, Found::Somebody),
        ))
    }
    /// A new one with a name. Nobody has an end of it yet: see [`Pipe::reads`] and [`Pipe::writes`].
    pub fn with_a_name(
        &'static self,
        at: &mut At<'_, Top>,
        room: Pages,
        by: &Ref<Tally<S>>,
    ) -> Result<Ref<Pipe<S>>, TakeError> {
        self.with_ends(at, room, by, Ends(0))
    }
    fn with_ends(
        &'static self,
        at: &mut At<'_, Top>,
        room: Pages,
        by: &Ref<Tally<S>>,
        each: Ends,
    ) -> Result<Ref<Pipe<S>>, TakeError> {
        let pipe = Pipe {
            half: Half::new(at, room, Pieces::Whole, by.clone())?,
            readers: Side::new(There::Nothing, each, Rest::of::<Readers, Pipe<S>>()),
            writers: Side::new(There::Something, each, Rest::of::<Writers, Pipe<S>>()),
            by: by.clone(),
        };
        Ref::new(at, &self.0, pipe)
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
    /// The other side has gone, and somebody still has to look at some who wait here.
    rest: Rest<S>,
    /// Planted mistake `TheRestComesAfterTheCall`.
    #[cfg(carrick_planted)]
    left: Locked<Round, WatchL, S>,
}
/// Whose [`Rest`] it is.
struct Readers;
struct Writers;
/// Is there something for this side: bytes, or a free page?
pub use lookout::There;
/// So many open files have one end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ends(u32);
/// What an end found at the other side as it was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Somebody,
    /// Nobody was there. So often somebody had come by then.
    Nobody(Times),
}
/// Who is at the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Others {
    There,
    /// Nobody is, and nobody has been since this end was opened. Only a pipe with a name says so.
    NotYet,
    /// The last one of them has closed its end.
    Gone,
}
/// What this side can see without a turn, as its gate has it. Each end [makes its own view](View) of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// As the last turn left it.
    there: There,
    /// The other side has so many.
    others: Ends,
    /// So often one of those came.
    came: Times,
    news: Times,
    /// Planted mistake `AWatcherIsBlindAfterAFailedWrite`: a write to this pipe failed.
    #[cfg(carrick_planted)]
    failed_write: bool,
}
/// What one end sees at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    /// As the last turn left it.
    pub there: There,
    pub others: Others,
    /// How often there was news. For those who read, each write that has put bytes in is some, also if there were bytes before. For those who
    /// write, it's some if a full pipe has a free page again. The end of the other side is some for both. That somebody comes there is none.
    pub news: Times,
}
/// What counts for somebody who waits here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counts {
    /// Something is there, or nothing can come any more. It may be gone again by the time of the turn.
    All,
    /// Nothing can come any more. Whoever only looks hears that, whatever it has asked for.
    TheEnd,
    /// Somebody is at the other side, or has been since this end was opened.
    Others,
}
/// Until when somebody waits here, for what counts.
#[derive(Clone, Copy, Debug)]
pub struct Awaits {
    counts: Counts,
    until: lookout::Awaits,
    /// What the end that waits here has found.
    found: Found,
    /// Planted mistake `AWatcherIsBlindAfterAFailedWrite`: it goes by what is shown.
    #[cfg(carrick_planted)]
    shown: bool,
}
impl Awaits {
    pub const fn new(counts: Counts, until: lookout::Awaits) -> Awaits {
        Awaits {
            counts,
            until,
            found: Found::Somebody,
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
    type Got = View;
    const NAME: &'static str = "a pipe's other side";
    fn ready(&self, _: &Rounds, awaits: &Awaits) -> bool {
        #[cfg(carrick_planted)]
        let this = &if awaits.shown { self.shown() } else { *self };
        #[cfg(not(carrick_planted))]
        let this = self;
        awaits
            .until
            .is_met(this.by(awaits.found).sight(awaits.counts))
    }
    fn take(&mut self, _: &Rounds, awaits: &Awaits) -> View {
        let seen = self.by(awaits.found);
        if wrong!(WhoeverHearsTakesTheNews) {
            self.there = There::Nothing
        }
        seen
    }
}
impl View {
    /// What it says of what counts.
    pub fn sight(&self, counts: Counts) -> Sight {
        let is_over = self.others == Others::Gone;
        let something = match counts {
            Counts::All => self.there == There::Something || is_over,
            Counts::TheEnd => is_over,
            Counts::Others => self.others != Others::NotYet,
        };
        Sight {
            there: something.into(),
            news: self.news,
        }
    }
}
impl Seen {
    /// What an end sees that has found this.
    fn by(&self, found: Found) -> View {
        let others = match (self.others, found) {
            (Ends(0), Found::Nobody(came))
                if came == self.came || wrong!(AnOpenSeesOnlyWhoStays) =>
            {
                if wrong!(NotYetIsGone) {
                    Others::Gone
                } else {
                    Others::NotYet
                }
            }
            (Ends(0), _) => Others::Gone,
            (Ends(_), _) => Others::There,
        };
        View {
            there: self.there,
            others,
            news: self.news,
        }
    }
    fn finds(&self) -> Found {
        match self.others {
            Ends(0) => Found::Nobody(self.came),
            Ends(_) => Found::Somebody,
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
    fn new(there: There, others: Ends, rest: Rest<S>) -> Side<S> {
        Side {
            seen: Gate::new(Seen {
                there,
                others,
                came: Times::NEVER,
                news: Times::default(),
                #[cfg(carrick_planted)]
                failed_write: false,
            }),
            rest,
            #[cfg(carrick_planted)]
            left: Locked::new(Round::default()),
        }
    }
    /// Nobody has the other side now, whoever had it before.
    fn is_alone<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.seen.reads(at).others == Ends(0)
    }
    /// For an end that is being opened.
    fn finds<H: Level>(&self, at: &mut At<'_, H>) -> Found {
        self.seen.reads(at).finds()
    }
    /// The other side has one more. That's no news: no byte has come by it, and no room.
    fn another_comes(&self, at: &mut At<'_, Top>) {
        let round = self.seen.changes(at, |seen| {
            let more = seen.others.0.checked_add(1);
            seen.others = Ends(must(more, "a pipe has fewer open files than a u32 can say"));
            seen.came.once_more();
            if wrong!(AnOpenIsNews) {
                seen.news.once_more()
            }
        });
        if !wrong!(AnOpenForgetsTheRest) {
            self.seen.goes_on(at, round)
        }
    }
    /// The other side has one less. With the last one, whoever waits for the end hears of it, a portion in each hold. If somebody comes back meanwhile,
    /// those who haven't heard yet sleep on. That's right: whoever looks now finds somebody there.
    fn another_goes(&self, at: &mut At<'_, Drain>) -> Looked {
        self.seen.changes_at_a_drain(at, |seen| {
            let fewer = seen.others.0.checked_sub(1);
            seen.others = Ends(must(fewer, "a pipe's end closes that nobody has"));
            if wrong!(TheFirstEndIsTheLast) {
                seen.others = Ends(0)
            }
            if seen.others == Ends(0) && !wrong!(ThePipesEndIsNoNews) {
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
    fn look<H: Level>(&self, at: &mut At<'_, H>, found: Found) -> View {
        self.seen.reads(at).shown().by(found)
    }
    /// True if there may be more.
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool {
        self.seen.looks_on(at) != Looked::Nobody && !wrong!(AnEndHasTwoPortions)
    }
    /// For somebody who takes nothing. It has no place in the line.
    fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        awaits: Awaits,
        found: Found,
    ) -> Watch<'a, Seen, ObjectL, S> {
        let awaits = Awaits { found, ..awaits };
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
            self.readers.seen.reads(at).there == There::Nothing && left.bytes == There::Something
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
    /// A new open file to read from it. It doesn't wait for anybody who writes.
    pub fn reads(this: &Ref<Self>, at: &mut At<'_, Top>) -> Reader<S> {
        Reader(this.clone(), this.opens(at, Of::Readers))
    }
    /// A new open file to write to it. It doesn't wait for anybody who reads.
    pub fn writes(this: &Ref<Self>, at: &mut At<'_, Top>) -> Writer<S> {
        Writer(this.clone(), this.opens(at, Of::Writers))
    }
    /// The same, but only if somebody reads. Otherwise it was never there, and nobody hears of it.
    ///
    /// One look decides, and its end keeps what that found. With a second look it could find that the last reader has gone meanwhile, and take that
    /// for somebody who hasn't come yet.
    pub fn writes_if_read(this: &Ref<Self>, at: &mut At<'_, Top>) -> Option<Writer<S>> {
        let found = match this.writers.finds(at) {
            Found::Nobody(_) if wrong!(ARefusedOpenWasThere) => {
                Self::writes(this, at).close(&mut at.lend());
                return None;
            }
            Found::Nobody(_) => return None,
            Found::Somebody if wrong!(AnOpenLooksTwice) => return Some(Self::writes(this, at)),
            Found::Somebody => Found::Somebody,
        };
        this.readers.another_comes(at);
        Some(Writer(this.clone(), found))
    }
    /// It notes what it finds, and only then says that it's there. The other way round, somebody could hear of it, come and go in between, and it
    /// would wait for the next one.
    fn opens(&self, at: &mut At<'_, Top>, of: Of) -> Found {
        let its = self.side(of);
        let found = its.finds(at);
        self.side(of.others()).another_comes(at);
        if wrong!(AnOpenLooksTooLate) {
            return its.finds(at);
        }
        found
    }
    /// An open waits for the other side. If its wait ends in another way, its end is closed.
    fn waits_for_others(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        of: Of,
        found: Found,
        until: Until,
    ) -> Result<(), Ended> {
        let awaits = Awaits {
            found,
            ..Awaits::new(Counts::Others, lookout::Awaits::Something)
        };
        self.side(of).seen.wait(at, me, awaits, until).map(|_| ())
    }
    /// One open file of `of` has gone, and nobody may pause here.
    fn closes<Others>(this: &Ref<Self>, of: Of, at: &mut At<'_, Drain>)
    where
        Self: HasARest<Others, S>,
    {
        let left = this.side(of.others()).another_goes(at);
        if left == Looked::Nobody || wrong!(APipesEndForgetsTheRest) {
            return;
        }
        if matches!(of, Of::Readers) && wrong!(TheLastReaderForgetsTheRest) {
            return;
        }
        Rest::is_left::<Others, _>(this, at)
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

impl<S: Sys> HasARest<Readers, S> for Pipe<S> {
    const PLACE: usize = offset_of!(Self, readers).wrapping_add(offset_of!(Side<S>, rest));
    fn rest(&self) -> &Rest<S> {
        &self.readers.rest
    }
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool {
        self.readers.looks_on(at)
    }
}
impl<S: Sys> HasARest<Writers, S> for Pipe<S> {
    const PLACE: usize = offset_of!(Self, writers).wrapping_add(offset_of!(Side<S>, rest));
    fn rest(&self) -> &Rest<S> {
        &self.writers.rest
    }
    fn looks_on(&self, at: &mut At<'_, Drain>) -> bool {
        self.writers.looks_on(at)
    }
}

/// What one end sees, for an object that waits there. **It keeps no end open.** So whoever has it hears of the end, and never delays it.
pub struct Sees<S: Sys> {
    pipe: Ref<Pipe<S>>,
    of: Of,
    found: Found,
}
impl<S: Sys> Sees<S> {
    fn gate(&self) -> &Gate<Seen, ObjectL, S> {
        &self.pipe.side(self.of).seen
    }
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> View {
        self.pipe.side(self.of).look(at, self.found)
    }
    pub fn enrol<H: Level, O: Observer<Seen>>(
        &self,
        at: &mut At<'_, H>,
        of: &O::Ref,
        node: fn(&O) -> &Node<Seen, ObjectL, S>,
        awaits: Awaits,
    ) {
        let found = self.found;
        self.gate().enrol(at, of, node, Awaits { found, ..awaits })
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
pub struct Reader<S: Sys>(Ref<Pipe<S>>, Found);
impl<S: Sys> Reader<S> {
    /// For the [side](crate::operations::Side) of its operations. That closes the end from now on, and its open file never does.
    pub(crate) fn for_its_side(&self) -> Self {
        Reader(self.0.clone(), self.1)
    }
    pub fn sees(&self) -> Sees<S> {
        let (pipe, of, found) = (self.0.clone(), Of::Readers, self.1);
        Sees { pipe, of, found }
    }
    /// For an `open` that waits: until somebody has the other end, or has had it since this one was opened. If the wait ends in another way, this
    /// end is closed, as if nobody had ever opened it.
    pub fn waits_for_others(
        self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Self, Ended> {
        let waited = self.0.waits_for_others(at, me, Of::Readers, self.1, until);
        if waited.is_err() && !wrong!(WhoeverIsCutShortStaysThere) {
            self.close(&mut at.lend())
        }
        waited.map(|()| self)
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
        if to.left() == 0 {
            let (bytes, end) = (0, End::Done);
            return Moved { bytes, end };
        }
        self.moves(at, me, begins, until, |ring, at, bytes| {
            ring.read(at, me, to, Takes::Them, bytes)
        })
    }
    /// The same for somebody who has no use for them: at most `most` leave the pipe, and nobody gets them. With 0 there is nothing to wait for.
    ///
    /// Bare: a count of bytes.
    pub fn throws_away<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        most: usize,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        if most == 0 {
            let (bytes, end) = (0, End::Done);
            return Moved { bytes, end };
        }
        self.moves(at, me, Begins::New, until, |ring, _, bytes| {
            *bytes = ring.loses(most);
            Ok(())
        })
    }
    /// `takes` says how many bytes it has taken. Of none it has to be asked again.
    ///
    /// Bare: a count of bytes.
    fn moves<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        begins: Begins,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
        mut takes: impl FnMut(&mut Ring<S>, &mut At<'_, StreamL>, &mut usize) -> Result<(), Stops>,
    ) -> Moved {
        let (pipe, mut bytes, mut asked) = (&*self.0, 0, None);
        let all = pipe
            .half
            .call(at, me, (pipe, Of::Readers), begins, |ring, at| {
                // Before the look at the bytes: whoever wrote the last ones did so before it went.
                let is_over = pipe.readers.is_alone(at);
                if wrong!(EndBeforeTheBytes) && is_over {
                    return Ok(Turn::Over(End::NobodyWrites));
                }
                takes(ring, at, &mut bytes)?;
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
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> View {
        self.0.readers.look(at, self.1)
    }
    /// For one of several things that a thread waits for. It takes nothing, and is over once there is what it awaits. That may be gone again by
    /// the time of a [look](Reader::look).
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, awaits: Awaits) -> Watch<'a, Seen, ObjectL, S> {
        self.0.readers.watch(me, awaits, self.1)
    }
    /// One reads no more, and if it was the last one, nobody does. What is there stays as long as somebody has the pipe, and so does what this side
    /// sees.
    pub fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoWriter) {
            Pipe::closes::<Writers>(&self.0, Of::Readers, at)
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
pub struct Writer<S: Sys>(Ref<Pipe<S>>, Found);
impl<S: Sys> Writer<S> {
    /// For the [side](crate::operations::Side) of its operations. That closes the end from now on, and its open file never does.
    pub(crate) fn for_its_side(&self) -> Self {
        Writer(self.0.clone(), self.1)
    }
    pub fn sees(&self) -> Sees<S> {
        let (pipe, of, found) = (self.0.clone(), Of::Writers, self.1);
        Sees { pipe, of, found }
    }
    /// For an `open` that waits: until somebody has the other end, or has had it since this one was opened. If the wait ends in another way, this
    /// end is closed, as if nobody had ever opened it.
    pub fn waits_for_others(
        self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Self, Ended> {
        let waited = self.0.waits_for_others(at, me, Of::Writers, self.1, until);
        if waited.is_err() && !wrong!(WhoeverIsCutShortStaysThere) {
            self.close(&mut at.lend())
        }
        waited.map(|()| self)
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
        self.write_as(at, me, from, (begins, Goes::AsBytes), until)
    }
    /// The same, and its bytes may be [packets](Goes::AsPackets).
    pub fn write_as<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        (begins, goes): (Begins, Goes),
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
                if pipe.writers.is_alone(at) {
                    return Err(End::NobodyReads);
                }
                let before = bytes;
                let wrote = ring.write(at, me, from, (begins, goes, usize::MAX), &mut bytes);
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
                let in_hand = !hand.is_empty() && wrong!(PagesInHandAskNobody);
                if pipe.writers.is_alone(at) && !in_hand {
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
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> View {
        self.0.writers.look(at, self.1)
    }
    /// As for a [reading end](Reader::watch).
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, awaits: Awaits) -> Watch<'a, Seen, ObjectL, S> {
        self.0.writers.watch(me, awaits, self.1)
    }
    /// One writes no more, and if it was the last one, nobody does. What is there can still be read.
    pub fn close(&self, at: &mut At<'_, Drain>) {
        if !wrong!(HangUpTellsNoReader) {
            Pipe::closes::<Readers>(&self.0, Of::Writers, at)
        }
    }
}

#[cfg(test)]
mod model;
