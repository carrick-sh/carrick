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
//! **The server's face belongs to this connection alone,** and nobody has seen it before an accept. So it also says whether there has ever been a
//! connection. If not, the server's end goes in silence ([`Connected::never_was`]): a client that was refused, or that is still looking for a listener,
//! mustn't hear of a clean end. The client's socket has its face longer than this, and may be in its next connect by then. No end says anything there,
//! because each has the face for one connect only ([`OneLife`]).
//!
//! The model in `tests/model` runs this file, and `way_sketch.rs` there tries far more orders and programs.
use super::{Direction, Face, Faces, OneLife, Phase, Shows, Unheard, wrong};
use carrick_arch::Pages;
use carrick_kernel::{
    Board, StreamEnd,
    half::{
        self, Begins, Goes, Half, ItsList, Left, Of, Pieces, Ring, Stops, Takes, Turn, Unread,
        WouldWait,
    },
    lookout::There,
    parts::Portions,
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Level, MayAllocate, MayWaitForever, PositionL, Round, StreamL, Until,
};

/// Which of the two ends. The first one is the client's.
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
    faces: Faces<S>,
    ways: Pool<Way<S>>,
    ends: Pool<Connected<S>>,
    unread: Pool<Portions<Unread<S>, S>>,
}
impl<S: Sys> Default for Ways<S> {
    fn default() -> Self {
        Ways {
            faces: Faces::default(),
            ways: Pool::new::<S>(),
            ends: Pool::new::<S>(),
            unread: Pool::new::<S>(),
        }
    }
}
/// What the other end hears of a close, beside that nothing comes any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AClose {
    /// It can still send. If it does, nobody reads that, and the connection breaks.
    EndsWhatItSends,
    /// It can't send any more, and that is no break. The same if this end only says that it [reads no more](Connected::ends_reading).
    EndsBoth,
}
impl<S: Sys> Ways<S> {
    /// Two ends that are connected from the start. Each can have so much on its way.
    pub fn pair<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        room: Pages,
        by: [By<'_, S>; 2],
        closes: AClose,
    ) -> Result<[Ref<Connected<S>>; 2], TakeError> {
        let first = self.faces.connected(at)?;
        self.two_ends(at, (&first, closes), room, by)
    }
    /// The same for a socket that isn't connected yet, and for this connect of it alone. This one says nothing to it. The first end is the client's.
    pub fn connects<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        client: &OneLife<S>,
        room: Pages,
        by: [By<'_, S>; 2],
    ) -> Result<[Ref<Connected<S>>; 2], TakeError> {
        self.two_ends(at, (client, AClose::EndsWhatItSends), room, by)
    }
    fn two_ends<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        first: (&OneLife<S>, AClose),
        room: Pages,
        by: [By<'_, S>; 2],
    ) -> Result<[Ref<Connected<S>>; 2], TakeError> {
        let way = self.a_way(at, first, room, by)?;
        let end = |at: &mut At<'_, H>, nth| {
            let way = way.clone();
            Ref::new(at, &self.ends, Connected { way, nth })
        };
        Ok([end(at, Nth::First)?, end(at, Nth::Second)?])
    }
    /// It's large, so it's made where it stays. And a function of its own, so that whoever connects has the room on the stack back (STACK).
    #[inline(never)]
    fn a_way<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        first: (&OneLife<S>, AClose),
        room: Pages,
        by: [By<'_, S>; 2],
    ) -> Result<Ref<Way<S>>, TakeError> {
        let parts = self.parts(at, first, room, by)?;
        Ref::made(at, &self.ways, move || parts.way(), |_| {})
    }
    #[inline(never)]
    fn parts<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        (client, closes): (&OneLife<S>, AClose),
        room: Pages,
        by: [By<'_, S>; 2],
    ) -> Result<Parts<S>, TakeError> {
        let faces = Each(client.clone(), self.faces.connected(at)?);
        let shares = by
            .each_ref()
            .map(|by| Purse::also(by.itself, Way::<S>::HALF));
        let unread = Ref::new(at, &self.unread, Portions::new(Unread::default()))?;
        lists(at, room, &by).map(|lists| Parts {
            lists,
            faces,
            closes,
            unread,
            shares,
        })
    }
}
fn lists<S: Sys, H: MayAllocate>(
    at: &mut At<'_, H>,
    room: Pages,
    [first, second]: &[By<'_, S>; 2],
) -> Result<[ItsList<S>; 2], TakeError> {
    let first = ItsList::new(at, room, Pieces::Any, first.bytes.clone())?;
    let second = ItsList::new(at, room, Pieces::Any, second.bytes.clone())?;
    Ok([first, second])
}

/// All of a new [`Way`] that memory may be missing for. It's small.
struct Parts<S: Sys> {
    lists: [ItsList<S>; 2],
    faces: Each<OneLife<S>>,
    closes: AClose,
    unread: Ref<Portions<Unread<S>, S>>,
    shares: [Share<S>; 2],
}
impl<S: Sys> Parts<S> {
    fn way(self) -> Way<S> {
        let [first, second] = self.lists;
        Way {
            halves: Each(first.half(), second.half()),
            faces: self.faces,
            closes: self.closes,
            unread: self.unread,
            _shares: self.shares,
        }
    }
}
/// It's there as long as one of its ends is.
struct Way<S: Sys> {
    /// What each end sends.
    halves: Each<Half<S>>,
    faces: Each<OneLife<S>>,
    closes: AClose,
    /// For its end.
    unread: Ref<Portions<Unread<S>, S>>,
    _shares: [Share<S>; 2],
}
impl<S: Sys> Pooled for Way<S> {
    /// What nobody has read goes with it. However much that is, it goes in parts.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if wrong!(AConnectionEndsInOnePart) {
            return;
        }
        let Each(first, second) = &mut self.halves;
        Unread::goes(self.unread.clone(), at, [first, second])
    }
}
impl<S: Sys> Way<S> {
    /// What each end counts for, without its bytes. It shares its frames with others, and so does a short list of pages.
    const HALF: usize = size_of::<Self>()
        .div_ceil(2)
        .wrapping_add(size_of::<Portions<Unread<S>, S>>().div_ceil(2))
        .wrapping_add(size_of::<Board<Shows, S>>())
        .wrapping_add(size_of::<Connected<S>>());
    fn ends_both(&self) -> bool {
        self.closes == AClose::EndsBoth && !wrong!(APairSendsToNobody)
    }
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
    fn face(&self, of: Of) -> &OneLife<S> {
        self.way.faces.of(match of {
            Of::Readers => self.writer.other(),
            Of::Writers => self.writer,
        })
    }
}
impl<S: Sys> half::Shows<S> for Sends<'_, S> {
    fn shows(&self, at: &mut At<'_, StreamL>, left: Left) -> [Round; 2] {
        let readers = |at: &mut At<'_, StreamL>, is_lost: &mut bool| {
            self.face(Of::Readers).says_now(at, |face| {
                face.has_bytes(left);
                if self.also == Also::TheEnd {
                    face.hears_of_what_comes(Direction::Ended)
                }
                *is_lost = face.has_gone && left.bytes == There::Something
            })
        };
        let writers = |at: &mut At<'_, StreamL>, is_lost: bool| {
            self.face(Of::Writers).says_now(at, |face| {
                face.has_room(left);
                if self.also == Also::TheEnd {
                    face.hears_of_what_goes(Direction::Ended)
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
            self.face(Of::Readers).face().goes_on(at, to_readers)
        }
        if !wrong!(OnlyTheFirstWritersHear) {
            self.face(Of::Writers).face().goes_on(at, to_writers)
        }
    }
    fn sleeps(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        of: Of,
        until: Until,
    ) -> Result<(), Ended> {
        let its = self.face(of);
        let waits = if wrong!(ASleepAsksForWhateverLifeIsThere) {
            its.face().now(at).waits(of)
        } else {
            its.waits(of)
        };
        let slept = its.face().sleeps(at, me, waits, until);
        slept.map(|_| ())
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
    /// What stands [beside](Beside) its bytes mustn't go this way.
    Refused,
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
        let mut was_never = false;
        self.own().says_at_a_drain(at, |face| {
            face.has_gone = true;
            // Only the server's end can say this, and whoever has said it there had this end.
            was_never = face.phase == Phase::Refused && self.nth == Nth::Second;
            let is_unread = face.bytes == There::Something && !wrong!(ACloseDoesntLook);
            breaks = is_unread || face.breaks_off
        });
        if was_never && !wrong!(TheServersEndSpeaksAtTheDoor) {
            return;
        }
        self.way
            .faces
            .of(self.nth.other())
            .says_at_a_drain(at, |face| {
                // Perhaps nobody has told the client yet that it was in.
                if !wrong!(ABreakDoesntSayItWasIn) {
                    face.is_in()
                }
                if breaks {
                    face.breaks()
                } else {
                    face.hears_of_what_comes(Direction::Ended);
                    if self.way.ends_both() {
                        face.hears_of_what_goes(Direction::Ended)
                    }
                }
                // It may have heard of both ends before. That the other one has gone is news all the same.
                if self.way.ends_both() && !wrong!(ACloseAfterAnEndIsNoNews) {
                    face.is_news()
                }
            })
    }
}
/// What stands beside the bytes of one direction, such as the files that a program sends with them. Nobody here knows what that is. All of it is asked in
/// the turn, so whoever reads finds the bytes and what came with them, or neither.
///
/// Whoever uses it does so for each read and each write of that direction. It may count them.
pub trait Beside<S: Sys> {
    /// A read takes no more than so many, and then goes back to its program. Whatever it needs for what it finds beside them it brings here, before any byte
    /// is taken. Without that, all of it stays.
    ///
    /// Bare: a count of bytes.
    fn most(&mut self, _: &mut At<'_, StreamL>) -> Result<usize, TakeError> {
        Ok(usize::MAX)
    }
    /// So many have been read, or only looked at. Never none.
    ///
    /// Bare: a count of bytes.
    fn are_read(&mut self, _: &mut At<'_, StreamL>, _bytes: usize) {}
    /// A writer is about to put bytes in. `Err` if it mustn't, and then nothing goes in.
    fn goes_in(&mut self, _: &mut At<'_, StreamL>) -> Result<(), Refused> {
        Ok(())
    }
    /// So many have gone in since, which may be none.
    ///
    /// Bare: a count of bytes.
    fn has_gone_in(&mut self, _: &mut At<'_, StreamL>, _bytes: usize) {}
}
/// What stands [beside](Beside) the bytes mustn't go this way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;
/// Nothing stands beside them.
pub struct Nothing;
impl<S: Sys> Beside<S> for Nothing {}
impl<S: Sys> Connected<S> {
    /// For whoever watches the socket.
    pub fn face(&self) -> &Face<S> {
        self.own().face()
    }
    pub(crate) fn own(&self) -> &OneLife<S> {
        self.way.faces.of(self.nth)
    }
    fn sends(&self, also: Also) -> Sends<'_, S> {
        Sends {
            way: &self.way,
            writer: self.nth,
            also,
        }
    }
    /// What can be seen of this connection at this end. If its socket is something else by now, it's broken.
    pub fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Shows {
        self.own().looks(at)
    }
    /// Its socket is something else by now, such as connected anew.
    pub fn has_a_successor<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.own().is_over(at)
    }
    /// What has gone wrong with this connection, if nobody has heard it yet: [`Face::hears_what_went_wrong`].
    pub fn hears_what_went_wrong<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Unheard {
        self.own().hears_what_went_wrong(at)
    }
    /// That of the client, which may not know yet that it's connected.
    pub(crate) fn client(&self) -> &OneLife<S> {
        self.way.faces.of(Nth::First)
    }
    /// Nobody has let it in, and nobody will. Whoever finds that says it here before it lets go of the server's end. Otherwise that one would tell the client
    /// that it was in. This is for a client that hasn't tried again: in its next connect it hears nothing of this one anyway.
    pub(crate) fn never_was(&self, at: &mut At<'_, Drain>) {
        let server = self.way.faces.of(Nth::Second);
        server.says_at_a_drain(at, |face| face.phase = Phase::Refused)
    }
    /// Waits for bytes, and takes all that there are, if there's room for them. Once it finds nothing it asks how long it may wait. With `None` it
    /// mustn't.
    pub fn reads<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        how: (Begins, BeforeABreak, Takes),
        until: impl Fn(&mut At<'_, StreamL>) -> Option<Until>,
    ) -> Moved {
        self.reads_both(at, me, (to, &mut Nothing), how, until)
    }
    /// The same, and what stands beside the bytes.
    pub fn reads_both<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (to, beside): (
            &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
            &mut impl Beside<S>,
        ),
        (begins, before, takes): (Begins, BeforeABreak, Takes),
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
                let most = beside.most(at).map_err(Stops::from)?;
                let read = ring.read(at, me, to, (takes, most), &mut bytes);
                if bytes > 0 {
                    beside.are_read(at, bytes)
                }
                read?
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
        self.writes_both(at, me, (from, &mut Nothing), begins, until)
    }
    /// The same, and what stands beside the bytes. That goes in with the first of them.
    pub fn writes_both<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (from, beside): (
            &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
            &mut impl Beside<S>,
        ),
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
            if beside.goes_in(at).is_err() {
                return Ok(Turn::Over(Why::Refused));
            }
            let before = bytes;
            let most = if wrong!(AWriterNeverPauses) {
                usize::MAX
            } else {
                UNTIL_A_PAUSE
            };
            let mut wrote = ring.write(at, me, from, (begins, Goes::AsBytes, most), &mut bytes);
            if bytes > before {
                asked = None
            }
            let may_wait = match &wrote {
                Ok(()) if from.left() > 0 => Some(*asked.get_or_insert_with(|| until(at))),
                Ok(()) | Err(_) => None,
            };
            if matches!(may_wait, Some(None)) && !wrong!(WhoeverMustntWaitPausesToo) {
                // It goes on in this turn. If it stopped although there is room, its program would wait for room that is there already.
                wrote = ring.write(
                    at,
                    me,
                    from,
                    (begins, Goes::AsBytes, usize::MAX),
                    &mut bytes,
                )
            }
            beside.has_gone_in(at, bytes.saturating_sub(before));
            wrote?;
            let until = match may_wait {
                Some(until) if from.left() > 0 => until,
                Some(_) | None => return Ok(Turn::Over(Why::Done)),
            };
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
            self.breaks_off_when_it_goes(&mut at.lend())
        }
        Moved { bytes, why }
    }
    /// Sleeps until a read has something to say, or doesn't at all. It takes nothing.
    pub fn waits_to_read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        let waits = self.own().waits(Of::Readers);
        self.face().sleeps(at, me, waits, until).map(|_| ())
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
            let goes = |face: &mut Shows| face.hears_of_what_goes(Direction::Ended);
            self.own().says(at, goes);
            let comes = |face: &mut Shows| face.hears_of_what_comes(Direction::Ended);
            self.way.faces.of(self.nth.other()).says(at, comes);
            return Ok(());
        }
        let nothing = |_: &mut Ring<S>, _: &mut At<'_, StreamL>| Ok(());
        let half = self.way.halves.of(self.nth);
        half.turn(at, me, &self.sends(Also::TheEnd), nothing)
    }
    /// This end waits for no more bytes. The other one hears of it only if [a close](AClose) tells it too.
    pub fn ends_reading<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.own().says(at, |face| face.reads_no_more = true);
        if self.way.ends_both() {
            let other = self.way.faces.of(self.nth.other());
            other.says(at, |face| face.hears_of_what_goes(Direction::Ended))
        }
    }
    /// Each call that waits here comes back, as [`Closed`](Why::Closed), and so does each that would have to wait from now on. If there is
    /// one, the connection breaks off. For a system where that
    /// comes with a close, and only with the one of the last number: nobody takes it back.
    pub fn ends_waits(&self, at: &mut At<'_, Drain>) {
        self.own()
            .says_at_a_drain(at, |face| face.ends_waits = true)
    }
    /// Once nobody has this end any more, the connection is broken, also if everything was read, and whoever is the last one.
    pub fn breaks_off_when_it_goes(&self, at: &mut At<'_, Drain>) {
        self.own()
            .says_at_a_drain(at, |face| face.breaks_off = true)
    }
    /// How many bytes can be read here. It takes a turn, because only whoever has one may look.
    ///
    /// Bare: a count of bytes.
    pub fn ready<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> Result<usize, Ended> {
        let writer = self.nth.other();
        let sends = Sends {
            way: &self.way,
            writer,
            also: Also::Nothing,
        };
        let count = |ring: &mut Ring<S>, _: &mut At<'_, StreamL>| Ok(ring.bytes());
        let half = self.way.halves.of(writer);
        half.turn(at, me, &sends, count)
    }
    /// For a test: as many pages as are on their way from here. The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn pages(
        &self,
        at: &mut At<'_, carrick_sync::Top>,
        me: &Current<'_, S>,
    ) -> Result<Pages, Ended> {
        let count = |ring: &mut Ring<S>, _: &mut At<'_, StreamL>| Ok(ring.pages());
        let half = self.way.halves.of(self.nth);
        half.turn(at, me, &self.sends(Also::Nothing), count)
    }
}
