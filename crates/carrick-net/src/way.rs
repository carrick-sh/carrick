//! A connection between two ends in one machine (`docs/design/NETWORK.md`, sections 2 to 6): two directions of bytes, and for each end a face with all
//! that can be seen there.
//!
//! **Bytes that nobody can read any more break the connection,** whether they came before the close or after it. Nothing else does, but for an end that
//! says so itself ([`Connected::breaks_off_when_it_goes`]).
//!
//! **An end is there as long as anybody has its [`Connected`]:** a number, or a call that is in there, asleep or not. The last of them ends the connection
//! ([`Connected::last`](Pooled::last)), and nobody has to know that it is the last.
//!
//! **A face is changed in one hold, and nobody has two faces at once.** So what touches both goes in two holds, and this is why that is enough:
//!
//! - The one that goes says "nobody is here any more" at its own face, and sees there whether bytes are unread. Then it tells the other face.
//! - A writer shows its bytes at the reader's face. If nobody is there any more, nobody will read them, and the writer says "broken" at its own face.
//!
//! Both first go to the same face, so whoever comes second sees what the first one left.
//!
//! The model in `tests/model` runs this file, and `way_sketch.rs` there tries far more orders and programs.
use super::wrong;
use carrick_arch::Pages;
use carrick_kernel::{
    Board, StreamEnd,
    half::{self, Begins, Half, Left, Of, Pieces, Ring, Stops, Turn, WouldWait},
    lookout::There,
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, InRounds, Level, MayAllocate, MayWaitForever, ObjectL, OnlyLooks,
    PositionL, Round, Rounds, State, StreamL, Top, Until, Watch,
};

/// What one end has heard of a direction. The first thing stays: a break that comes after an end changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Open,
    /// Everything that was sent can be read, and no more comes.
    Ended,
    /// Something is lost, or an end has broken the connection off. What had come before can still be read.
    Broken,
}
impl Direction {
    fn hears(&mut self, what: Direction) {
        if *self == Direction::Open || wrong!(ABreakTakesThePlaceOfAnEnd) {
            *self = what
        }
    }
}
/// All that can be seen at one end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shows {
    pub bytes: There,
    /// A third of the most is free.
    pub room: There,
    /// What the other end sends.
    pub comes: Direction,
    /// What this end sends.
    pub goes: Direction,
    /// This end has ended its own reading. What is there or still comes can be read, but nobody waits for it.
    pub reads_no_more: bool,
    /// Whoever waits here goes.
    ends_waits: bool,
    /// Nobody is at this end any more.
    has_gone: bool,
    /// Its end is a break, whether anything is unread or not.
    breaks_off: bool,
}
impl Shows {
    /// Of a connection that has just been made.
    const AT_FIRST: Shows = Shows {
        bytes: There::Nothing,
        room: There::Something,
        comes: Direction::Open,
        goes: Direction::Open,
        reads_no_more: false,
        ends_waits: false,
        has_gone: false,
        breaks_off: false,
    };
    /// Whoever wants this needn't wait.
    fn has(&self, what: Waits) -> bool {
        let something = match what {
            Waits::ToRead => {
                self.bytes == There::Something
                    || self.comes != Direction::Open
                    || self.reads_no_more && !wrong!(AnEndedReadingLeavesItsSleepers)
            }
            Waits::ToWrite => {
                let is_closed = self.ends_waits && wrong!(AClosedNumberLeavesItsWriters);
                if is_closed {
                    return false;
                }
                self.room == There::Something || self.goes != Direction::Open
            }
        };
        something || self.ends_waits && !wrong!(AClosedNumberLeavesItsSleepers)
    }
    /// Everything that isn't over is broken.
    fn breaks(&mut self) {
        self.comes.hears(Direction::Broken);
        if !wrong!(ABreakReachesOneDirection) {
            self.goes.hears(Direction::Broken)
        }
    }
}
/// What somebody waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits {
    /// Bytes, or that none can come any more.
    ToRead,
    /// Room, or that nobody wants any more.
    ToWrite,
}
impl State for Shows {
    type Shared = Rounds;
    type Want = Waits;
    /// It may be gone again by the time of the turn.
    type Got = ();
    const NAME: &'static str = "the other end of a connection";
    fn ready(&self, _: &Rounds, waits: &Waits) -> bool {
        self.has(*waits)
    }
    fn take(&mut self, _: &Rounds, _: &Waits) {}
}
impl InRounds for Shows {
    const A_PORTION: usize = if cfg!(test) {
        1
    } else {
        carrick_sync::A_PORTION
    };
}
impl OnlyLooks for Shows {}
type Face<S> = Ref<Board<Shows, S>>;

/// Which of the two ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nth {
    First,
    Second,
}
impl Nth {
    fn other(self) -> Nth {
        match self {
            Nth::First => Nth::Second,
            Nth::Second => Nth::First,
        }
    }
}
/// One for each end.
struct Each<T>(T, T);
impl<T> Each<T> {
    fn of(&self, nth: Nth) -> &T {
        match nth {
            Nth::First => &self.0,
            Nth::Second => &self.1,
        }
    }
}

/// So much can be on its way in one direction at first.
pub const ROOM: Pages = Pages(640);
/// Whom one end counts for.
pub struct By<'a, S: Sys> {
    /// What it sends, until somebody has read it.
    pub bytes: &'a Ref<Tally<S>>,
    /// Half of the connection itself.
    pub itself: &'a Ref<Purse<S>>,
}
/// Where all connections come from.
pub struct Ways<S: Sys> {
    faces: Pool<Board<Shows, S>>,
    ways: Pool<Way<S>>,
    ends: Pool<Connected<S>>,
}
impl<S: Sys> Default for Ways<S> {
    fn default() -> Self {
        Ways {
            faces: Pool::new::<S>(),
            ways: Pool::new::<S>(),
            ends: Pool::new::<S>(),
        }
    }
}
impl<S: Sys> Ways<S> {
    /// Two ends that are connected from the start. Each can have so much on its way.
    pub fn connects(
        &'static self,
        at: &mut At<'_, Top>,
        room: Pages,
        by: [By<'_, S>; 2],
    ) -> Result<[Ref<Connected<S>>; 2], TakeError> {
        let [first, second] = by;
        let face = |at: &mut At<'_, Top>| Ref::new(at, &self.faces, Board::new(Shows::AT_FIRST));
        let half = |at: &mut At<'_, Top>, by: &By<'_, S>| {
            Half::new(at, room, Pieces::Any, by.bytes.clone())
        };
        let way = Way {
            halves: Each(half(at, &first)?, half(at, &second)?),
            faces: Each(face(at)?, face(at)?),
            _shares: [&first, &second].map(|by| Purse::also(by.itself, Way::<S>::HALF)),
        };
        let way = Ref::new(at, &self.ways, way)?;
        let end = |at: &mut At<'_, Top>, nth| {
            let way = way.clone();
            Ref::new(at, &self.ends, Connected { way, nth })
        };
        Ok([end(at, Nth::First)?, end(at, Nth::Second)?])
    }
}

/// It's there as long as one of its ends is.
struct Way<S: Sys> {
    /// What each end sends.
    halves: Each<Half<S>>,
    faces: Each<Face<S>>,
    _shares: [Share<S>; 2],
}
impl<S: Sys> Pooled for Way<S> {
    /// What nobody has read goes with it.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Way<S> {
    /// What each end counts for, without its bytes. It shares its frames with others, and so does a short list of pages.
    const HALF: usize = size_of::<Self>()
        .div_ceil(2)
        .wrapping_add(size_of::<Board<Shows, S>>())
        .wrapping_add(size_of::<Connected<S>>());
}

/// What a turn shows, in the direction that `writer` sends.
struct Sends<'a, S: Sys> {
    way: &'a Way<S>,
    writer: Nth,
    also: Also,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Also {
    Nothing,
    /// No more comes in this direction.
    TheEnd,
}
impl<S: Sys> Sends<'_, S> {
    fn face(&self, of: Of) -> &Board<Shows, S> {
        self.way.faces.of(match of {
            Of::Readers => self.writer.other(),
            Of::Writers => self.writer,
        })
    }
}
impl<S: Sys> half::Shows<S> for Sends<'_, S> {
    fn shows(&self, at: &mut At<'_, StreamL>, left: Left) -> [Round; 2] {
        let readers = |at: &mut At<'_, StreamL>, is_lost: &mut bool| {
            self.face(Of::Readers).changes_now(at, |face| {
                face.bytes = left.bytes;
                if self.also == Also::TheEnd {
                    face.comes.hears(Direction::Ended)
                }
                *is_lost = face.has_gone && left.bytes == There::Something
            })
        };
        let writers = |at: &mut At<'_, StreamL>, is_lost: bool| {
            self.face(Of::Writers).changes_now(at, |face| {
                face.room = left.room;
                if self.also == Also::TheEnd {
                    face.goes.hears(Direction::Ended)
                }
                if is_lost && !wrong!(AWriterDoesntSeeThatTheReaderHasGone) {
                    // Both directions, and now: a read mustn't hear "nothing yet" after a write has heard of this.
                    face.breaks()
                }
            })
        };
        let mut is_lost = false;
        // Nobody can read or write here before this turn is over, but anybody can look, or wait for a change.
        if self.also == Also::TheEnd && !wrong!(TheOtherEndHearsFirst) {
            // Whoever hears of the end may close, and break whatever is open. By then this direction isn't. Nothing has gone in, so nothing is lost.
            let to_writers = writers(at, false);
            return [readers(at, &mut is_lost), to_writers];
        }
        let to_readers = readers(at, &mut is_lost);
        let to_writers = writers(at, is_lost);
        [to_readers, to_writers]
    }
    fn tells_the_rest<H: MayAllocate>(&self, at: &mut At<'_, H>, rounds: [Round; 2]) {
        let [to_readers, to_writers] = rounds;
        if !wrong!(OnlyTheFirstReadersHear) {
            self.face(Of::Readers).goes_on(at, to_readers)
        }
        if !wrong!(OnlyTheFirstWritersHear) {
            self.face(Of::Writers).goes_on(at, to_writers)
        }
    }
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        of: Of,
        until: Until,
    ) -> Result<(), Ended> {
        let waits = match of {
            Of::Readers => Waits::ToRead,
            Of::Writers => Waits::ToWrite,
        };
        self.face(of).sleeps(at, me, waits, until)
    }
}

/// Why a call is over.
#[derive(Debug)]
pub enum Why {
    /// It has done all that it can. A reader that asked for bytes has some.
    Done,
    /// Others should have this CPU for once. Then the call [goes on](Begins::GoesOn).
    Pause,
    /// There was nothing for it, and it mustn't wait.
    WouldWait,
    /// For a reader: all bytes are read, and no more come. For a writer: its own end has ended that.
    Ended,
    Broken,
    /// Its number has closed, and that [ends the waits](Connected::ends_waits). The connection breaks off for that.
    Closed,
    /// There is no memory for one more page of it.
    NoPage,
    /// The same can happen with a stream of the host.
    Stopped(StreamEnd),
}
impl From<Ended> for Why {
    fn from(why: Ended) -> Self {
        Why::Stopped(why.into())
    }
}
impl From<WouldWait> for Why {
    fn from(WouldWait: WouldWait) -> Self {
        Why::WouldWait
    }
}
impl From<Stops> for Why {
    fn from(why: Stops) -> Self {
        match why {
            Stops::NoPage => Why::NoPage,
            Stops::Ended(why) => Why::Stopped(why),
        }
    }
}
/// How far a call came, and why no further. Its caller needs both: some bytes may be on their way already.
#[derive(Debug)]
#[must_use]
pub struct Moved {
    /// Bare: a count of bytes.
    pub bytes: usize,
    pub why: Why,
}
/// What becomes of bytes that had come before a break, and that nobody has read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeforeABreak {
    /// They are read first.
    CanBeRead,
    AreLost,
}
/// So many bytes go in before a writer pauses. It may never sleep, if somebody reads as fast as it writes. A model has one.
const UNTIL_A_PAUSE: usize = if cfg!(test) { 1 } else { half::UNTIL_A_PAUSE };

/// One end of a connection. Each who has it keeps the end there.
pub struct Connected<S: Sys> {
    way: Ref<Way<S>>,
    nth: Nth,
}
impl<S: Sys> Pooled for Connected<S> {
    /// Nobody has this end any more. What the other end hears depends on whether anything is unread here.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let mut breaks = false;
        Board::changes_at_a_drain(self.face(), at, |face| {
            face.has_gone = true;
            let is_unread = face.bytes == There::Something && !wrong!(ACloseDoesntLook);
            breaks = is_unread || face.breaks_off
        });
        Board::changes_at_a_drain(self.way.faces.of(self.nth.other()), at, |face| {
            if breaks {
                face.breaks()
            } else {
                face.comes.hears(Direction::Ended)
            }
        })
    }
}
impl<S: Sys> Connected<S> {
    fn face(&self) -> &Face<S> {
        self.way.faces.of(self.nth)
    }
    fn sends(&self, also: Also) -> Sends<'_, S> {
        Sends {
            way: &self.way,
            writer: self.nth,
            also,
        }
    }
    pub fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Shows {
        self.face().reads(at)
    }
    /// For one of several things that a thread waits for. It takes nothing.
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, waits: Waits) -> Watch<'a, Shows, ObjectL, S> {
        self.face().watch(me, waits)
    }
    /// Waits for bytes, and takes all that there are, if there's room for them. Once it finds nothing it asks how long it may wait. With `None` it
    /// mustn't.
    pub fn reads<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        (begins, before): (Begins, BeforeABreak),
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        let (mut bytes, mut asked) = (0, None);
        if to.left() == 0 {
            let why = Why::Done;
            return Moved { bytes, why };
        }
        let sends = Sends {
            way: &*self.way,
            writer: self.nth.other(),
            also: Also::Nothing,
        };
        let half = self.way.halves.of(sends.writer);
        let all = half.call(at, me, (&sends, Of::Readers), begins, |ring, at| {
            // Whoever sent the last bytes did that before it went, and nobody sends any during this turn. So if this says the end, all of them are here.
            let face = self.looks(at);
            let is_lost = face.comes == Direction::Broken && before == BeforeABreak::AreLost;
            let is_hidden = face.comes != Direction::Open && wrong!(TheEndHidesTheBytes);
            if !is_lost && !is_hidden {
                ring.read(at, me, to, &mut bytes)?
            }
            if bytes > 0 {
                return Ok(Turn::Over(Why::Done));
            }
            Ok(match face.comes {
                _ if face.reads_no_more => Turn::Over(Why::Ended),
                Direction::Ended => Turn::Over(Why::Ended),
                Direction::Broken => Turn::Over(Why::Broken),
                Direction::Open => match *asked.get_or_insert_with(|| until(at)) {
                    Some(_) if face.ends_waits => Turn::Over(Why::Closed),
                    until => Turn::FoundNothing(until),
                },
            })
        });
        let (Ok(why) | Err(why)) = all;
        self.leaves(at, bytes, why)
    }
    /// Waits until all of it is on its way. Once it finds no room it asks how long it may wait, and asks again whenever some of it has gone in. So for a
    /// limit of the whole call, `until` gives the same end each time. With `None` it mustn't wait.
    pub fn writes<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        begins: Begins,
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        let (mut bytes, mut asked) = (0, None);
        let sends = self.sends(Also::Nothing);
        let half = self.way.halves.of(self.nth);
        let all = half.call(at, me, (&sends, Of::Writers), begins, |ring, at| {
            let face = self.looks(at);
            match face.goes {
                Direction::Open => {}
                Direction::Ended => return Ok(Turn::Over(Why::Ended)),
                Direction::Broken => return Ok(Turn::Over(Why::Broken)),
            }
            let before = bytes;
            let most = if wrong!(AWriterNeverPauses) {
                usize::MAX
            } else {
                UNTIL_A_PAUSE
            };
            ring.write(at, me, from, (begins, most), &mut bytes)?;
            if from.left() == 0 {
                return Ok(Turn::Over(Why::Done));
            }
            if bytes > before {
                asked = None
            }
            let until = *asked.get_or_insert_with(|| until(at));
            if until.is_none() && !wrong!(WhoeverMustntWaitPausesToo) {
                // It goes on in this turn. If it stopped although there is room, its program would wait for room that is there already.
                ring.write(at, me, from, (begins, usize::MAX), &mut bytes)?;
                if from.left() == 0 {
                    return Ok(Turn::Over(Why::Done));
                }
            }
            Ok(match until {
                Some(_) if bytes >= UNTIL_A_PAUSE => Turn::Over(Why::Pause),
                Some(_) if face.ends_waits => Turn::Over(Why::Closed),
                until => Turn::FoundNothing(until),
            })
        });
        let (Ok(why) | Err(why)) = all;
        self.leaves(at, bytes, why)
    }
    /// Whoever is sent away breaks the connection off. It says so before it lets go of this end, so the last one knows.
    ///
    /// Bare: a count of bytes.
    fn leaves<H: MayAllocate>(&self, at: &mut At<'_, H>, bytes: usize, why: Why) -> Moved {
        if matches!(why, Why::Closed) && !wrong!(WhoeverIsSentAwayLeavesInSilence) {
            self.breaks_off_when_it_goes(at)
        }
        Moved { bytes, why }
    }
    /// This end sends no more. All that it has sent before can still be read, and nothing comes after it: this takes the turn of a writer, and so waits
    /// until none is in the middle of one.
    pub fn ends_sending<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> Result<(), Ended> {
        #[cfg(carrick_planted)]
        if wrong!(AnEndTakesNoTurn) {
            let goes = |face: &mut Shows| face.goes.hears(Direction::Ended);
            self.face().changes(at, goes);
            let comes = |face: &mut Shows| face.comes.hears(Direction::Ended);
            self.way.faces.of(self.nth.other()).changes(at, comes);
            return Ok(());
        }
        let nothing = |_: &mut Ring<S>, _: &mut At<'_, StreamL>| Ok(());
        let half = self.way.halves.of(self.nth);
        half.turn(at, me, &self.sends(Also::TheEnd), nothing)
    }
    /// This end waits for no more bytes. The other one doesn't hear of it.
    pub fn ends_reading<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.face().changes(at, |face| face.reads_no_more = true)
    }
    /// Each call that waits here comes back, as [`Closed`](Why::Closed), and so does each that would have to wait from now on. If there is
    /// one, the connection breaks off. For a system where that
    /// comes with a close, and only with the one of the last number: nobody takes it back.
    pub fn ends_waits<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.face().changes(at, |face| face.ends_waits = true)
    }
    /// Once nobody has this end any more, the connection is broken, also if everything was read, and whoever is the last one.
    pub fn breaks_off_when_it_goes<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.face().changes(at, |face| face.breaks_off = true)
    }
    /// For a test: as many pages as are on their way from here. The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn pages(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<Pages, Ended> {
        let count = |ring: &mut Ring<S>, _: &mut At<'_, StreamL>| Ok(ring.pages());
        let half = self.way.halves.of(self.nth);
        half.turn(at, me, &self.sends(Also::Nothing), count)
    }
}
