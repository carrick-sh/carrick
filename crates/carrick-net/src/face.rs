//! What can be seen of a socket, from its birth to its end (`docs/design/NETWORK.md`, section 4). Whoever watches it has the face and nothing else, so
//! the same one goes through a connect, a connection and a listener.
//!
//! **The phase says what a socket is, and one hold of its face decides what it becomes.** So two threads can't connect one socket twice, or connect it
//! and listen with it. Once it's connected it never becomes anything else.
//!
//! **Whoever speaks at a face does that for one of its lives:** what the socket has become since one change. An end has a [`OneLife`] and no face, and each
//! word of it is compared with that in the very hold that says it. So an end whose connect is over says nothing to the next one, however late it speaks.
//!
//! **A queue has a lock of its own, and its words may come here in the wrong order.** So it counts its changes, and a face drops what is older than what
//! it has. The next queue goes on counting from there.
use super::wrong;
use carrick_kernel::{
    Board,
    half::Left,
    lookout::{There, Times},
};
use carrick_mem::{Pool, Ref, Sys, TakeError};
use carrick_sync::{
    At, Current, Drain, Ended, InRounds, Level, MayAllocate, MayWaitForever, ObjectL, OnlyLooks,
    Round, Rounds, State, Until, Watch,
};
use carrick_wire::check;
use core::ops::Deref;

/// What one end has heard of a direction. The first thing stays: a break that comes after an end changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Open,
    /// Everything that was sent can be read, and no more comes.
    Ended,
    /// Something is lost, or an end has broken the connection off. What had come before can still be read.
    Broken,
}
/// What a socket is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    New,
    Listens,
    /// It has listened, and is as good as new.
    Stopped,
    /// It stands at a listener's door, or nobody has said yet that it is in.
    Connecting,
    Connected,
    /// Nobody listened there. It may try again.
    Refused,
}
impl Phase {
    fn is_over(self) -> bool {
        match self {
            Phase::Stopped | Phase::Refused => true,
            Phase::New | Phase::Listens | Phase::Connecting | Phase::Connected => false,
        }
    }
    /// It may begin to connect or to listen.
    fn is_free(self) -> bool {
        match self {
            Phase::New | Phase::Stopped | Phase::Refused => true,
            Phase::Listens | Phase::Connecting | Phase::Connected => false,
        }
    }
}
/// How often a queue has changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change(u64);
impl Change {
    pub(crate) fn next(self) -> Change {
        Change(self.0.wrapping_add(1))
    }
}
/// All that can be seen of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shows {
    pub phase: Phase,
    /// Something to read, or somebody to accept.
    pub bytes: There,
    /// It's connected, and a third of the most is free.
    pub room: There,
    /// What the other end sends.
    pub comes: Direction,
    /// What this end sends.
    pub goes: Direction,
    /// This end has ended its own reading. What is there or still comes can be read, but nobody waits for it.
    pub reads_no_more: bool,
    /// How often there was news for whoever wants to read or to accept. An end is some, too.
    pub came: Times,
    /// The same for whoever wants to send.
    pub room_came: Times,
    /// Of a listener: this is from that change of its queue.
    pub(crate) as_of: Change,
    /// What it is now it has been since that change.
    began: Change,
    /// Whoever waits here goes.
    pub(crate) ends_waits: bool,
    /// Nobody is at this end any more.
    pub(crate) has_gone: bool,
    /// Its end is a break, whether anything is unread or not.
    pub(crate) breaks_off: bool,
}
impl Shows {
    const AT_FIRST: Shows = Shows {
        phase: Phase::New,
        bytes: There::Nothing,
        room: There::Nothing,
        comes: Direction::Open,
        goes: Direction::Open,
        reads_no_more: false,
        came: Times::NEVER,
        room_came: Times::NEVER,
        as_of: Change(0),
        began: Change(0),
        ends_waits: false,
        has_gone: false,
        breaks_off: false,
    };
    /// Whoever wants this needn't wait.
    fn has(&self, what: Waits) -> bool {
        let is_sent_away = self.ends_waits && !wrong!(AClosedNumberLeavesItsSleepers);
        match what {
            Waits::ToRead => {
                self.bytes == There::Something
                    || self.comes != Direction::Open
                    || self.reads_no_more && !wrong!(AnEndedReadingLeavesItsSleepers)
                    || self.phase.is_over()
                    || is_sent_away
            }
            Waits::ToWrite => {
                self.room == There::Something
                    || self.goes != Direction::Open
                    || self.phase.is_over()
                    || is_sent_away && !wrong!(AClosedNumberLeavesItsWriters)
            }
            Waits::AnAnswer => self.phase != Phase::Connecting,
            Waits::SomebodySince(change) => {
                let has_an_answer = self.bytes == There::Something || self.phase != Phase::Listens;
                // It may be another listener by now. Nobody would tell a call of the first one otherwise.
                let is_another = self.began > change && !wrong!(AnAcceptWaitsAtTheNextListener);
                is_another || has_an_answer && self.as_of > change
            }
            Waits::News { came, room_came } => self.came > came || self.room_came > room_came,
            Waits::AnyOf(asked) => self.has_any_of(asked),
        }
    }
    /// No more bytes come, or this end wants none.
    pub fn reads_to_an_end(&self) -> bool {
        self.comes != Direction::Open || self.reads_no_more
    }
    /// Nothing more can be sent.
    pub fn sends_no_more(&self) -> bool {
        self.goes != Direction::Open
    }
    /// What there is without anybody asking for it: one direction is broken, both are over, or nobody has listened.
    pub fn is_over(&self) -> bool {
        let is_broken = self.comes == Direction::Broken || self.goes == Direction::Broken;
        is_broken || self.reads_to_an_end() && self.sends_no_more() || self.phase.is_over()
    }
    fn has_any_of(&self, asked: Signs) -> bool {
        asked.bytes && self.has(Waits::ToRead)
            || asked.no_more_bytes && self.reads_to_an_end() && !wrong!(NobodyHearsOfAnEndAlone)
            || asked.room && self.has(Waits::ToWrite)
            || asked.is_new && self.phase == Phase::New && !wrong!(ANewOneKeepsItsWatcher)
            || self.is_over() && !wrong!(WhoeverAsksForNothingSleepsOn)
    }
    pub(crate) fn hears_of_what_comes(&mut self, what: Direction) {
        if self.comes == Direction::Open || wrong!(ABreakTakesThePlaceOfAnEnd) {
            check(
                self.phase != Phase::Connecting,
                "a connection is over, and its socket still connects",
            );
            self.comes = what;
            if what != Direction::Broken || !wrong!(ABreakIsNoNews) {
                self.is_news()
            }
        }
    }
    pub(crate) fn hears_of_what_goes(&mut self, what: Direction) {
        if self.goes == Direction::Open || wrong!(ABreakTakesThePlaceOfAnEnd) {
            self.goes = what;
            self.is_news_of_room()
        }
    }
    /// Everything that isn't over is broken.
    pub(crate) fn breaks(&mut self) {
        self.hears_of_what_comes(Direction::Broken);
        if !wrong!(ABreakReachesOneDirection) {
            self.hears_of_what_goes(Direction::Broken)
        }
    }
    /// A turn of the half that this end reads from.
    pub(crate) fn has_bytes(&mut self, left: Left) {
        self.bytes = left.bytes;
        if left.has_come {
            self.came.once_more()
        }
    }
    /// A turn of the half that this end writes to.
    pub(crate) fn has_room(&mut self, left: Left) {
        self.room = left.room;
        if left.has_room_again {
            self.is_news_of_room()
        }
    }
    fn is_news(&mut self) {
        self.came.once_more()
    }
    fn is_news_of_room(&mut self) {
        self.room_came.once_more()
    }
    /// Saying it twice changes nothing, and neither does saying it late.
    pub(crate) fn is_in(&mut self) {
        if wrong!(ALateWordMakesItWhole) {
            self.comes = Direction::Open
        }
        if self.phase == Phase::Connecting {
            self.phase = Phase::Connected;
            self.room = There::Something;
            if !wrong!(ToBeConnectedIsNoNews) {
                self.is_news_of_room()
            }
        }
    }
    fn hears_of_a_queue(&mut self, QueueSays { somebody, counts }: QueueSays) {
        if self.as_of > counts.change && !wrong!(AnOlderQueueIsShown) {
            return;
        }
        self.came = self.came.max(counts.came);
        self.as_of = counts.change;
        self.bytes = somebody
    }
    /// It doesn't connect any more, and may try again.
    pub(crate) fn isnt_in(&mut self, phase: Phase) {
        self.phase = phase;
        if !wrong!(ARefusalIsNoNews) {
            self.is_news()
        }
        if !wrong!(WhoeverWantsToSendHearsOfNoRefusal) {
            self.is_news_of_room()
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
    /// The socket isn't connecting any more.
    AnAnswer,
    /// There is somebody to accept, or never will be, and that is newer than this.
    SomebodySince(Change),
    /// One of the two kinds of news came more often than so.
    News { came: Times, room_came: Times },
    /// One of these signs is there, or it's over.
    AnyOf(Signs),
}
/// What somebody asks for who waits for several things at once. That it's over counts without asking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signs {
    /// Something to read, or somebody to accept, or that none can come any more.
    pub bytes: bool,
    /// Only that none can come any more.
    pub no_more_bytes: bool,
    /// Room, or that nobody wants any more.
    pub room: bool,
    /// It doesn't even connect. A socket is new again once its refused connect has been heard of, which another thread may do just before this one sleeps.
    /// Nobody may come for a new one, so whoever finds something to say of it has to ask for this.
    pub is_new: bool,
}
impl State for Shows {
    type Shared = Rounds;
    type Want = Waits;
    /// As it was when the wait was over. It may have changed since.
    type Got = Shows;
    const NAME: &'static str = "what a socket shows";
    fn ready(&self, _: &Rounds, waits: &Waits) -> bool {
        self.has(*waits)
    }
    fn take(&mut self, _: &Rounds, _: &Waits) -> Shows {
        *self
    }
}
impl InRounds for Shows {
    const A_PORTION: usize = if cfg!(test) {
        1
    } else {
        carrick_sync::A_PORTION
    };
}
impl OnlyLooks for Shows {}

/// How often somebody has come to a queue, and how often it has changed. A new one goes on counting from the face that it has.
#[derive(Clone, Copy, Default)]
pub(crate) struct CountsFrom {
    pub(crate) came: Times,
    pub(crate) change: Change,
}
/// What a queue says after one of its holds.
#[derive(Clone, Copy)]
pub(crate) struct QueueSays {
    pub(crate) somebody: There,
    pub(crate) counts: CountsFrom,
}

/// Where all faces come from.
pub struct Faces<S: Sys>(Pool<Board<Shows, S>>);
impl<S: Sys> Default for Faces<S> {
    fn default() -> Self {
        Faces(Pool::new::<S>())
    }
}
impl<S: Sys> Faces<S> {
    /// Of a new socket.
    pub fn new_one<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
    ) -> Result<Face<S>, TakeError> {
        self.with(at, Shows::AT_FIRST)
    }
    /// Of an end that is connected from its start.
    pub(crate) fn connected<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
    ) -> Result<OneLife<S>, TakeError> {
        let shows = Shows {
            phase: Phase::Connected,
            room: There::Something,
            ..Shows::AT_FIRST
        };
        let face = self.with(at, shows)?;
        let since = shows.began;
        Ok(OneLife { face, since })
    }
    fn with<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        shows: Shows,
    ) -> Result<Face<S>, TakeError> {
        Ref::new(at, &self.0, Board::new(shows)).map(Face)
    }
}
/// A reference to one. It knows nobody, so it keeps nothing else there.
pub struct Face<S: Sys>(pub(crate) Ref<Board<Shows, S>>);
impl<S: Sys> Clone for Face<S> {
    fn clone(&self) -> Self {
        Face(self.0.clone())
    }
}
impl<S: Sys> Deref for Face<S> {
    type Target = Board<Shows, S>;
    fn deref(&self) -> &Board<Shows, S> {
        &self.0
    }
}
/// The socket is something else already, and nothing has changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Already(pub Phase);
impl<S: Sys> Face<S> {
    pub fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Shows {
        self.0.reads(at)
    }
    /// For one of several things that a thread waits for. It takes nothing.
    pub fn watched<'a>(
        &'a self,
        me: &Current<'a, S>,
        waits: Waits,
    ) -> Watch<'a, Shows, ObjectL, S> {
        self.0.watch(me, waits)
    }
    /// Sleeps until the socket isn't connecting any more. Whatever else ends the wait, the connect goes on.
    pub fn waits_for_an_answer<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Shows, Ended> {
        self.0.sleeps(at, me, Waits::AnAnswer, until)
    }
    /// What it is since that change.
    pub(crate) fn since(&self, since: Change) -> OneLife<S> {
        let face = self.clone();
        OneLife { face, since }
    }
    /// For a test that takes all memory before its CPUs begin: the life that the next connect will give it, if nobody else begins one before. The kernel
    /// that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn next_life<H: Level>(&self, at: &mut At<'_, H>) -> OneLife<S> {
        self.since(self.looks(at).as_of.next())
    }
    /// It becomes this, or hears what it is already.
    pub(crate) fn begins<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        phase: Phase,
    ) -> Result<CountsFrom, Already> {
        let mut began = Ok(CountsFrom::default());
        self.0.changes(at, |face| {
            if !face.phase.is_free() && !wrong!(ASocketBeginsTwice) {
                began = Err(Already(face.phase));
                return;
            }
            // All else is as in a new one. Nothing of an older connect or listener stays but the counts.
            let now = face.as_of.next();
            *face = Shows {
                phase,
                came: face.came,
                room_came: face.room_came,
                as_of: now,
                began: now,
                ..Shows::AT_FIRST
            };
            let mut counts = CountsFrom {
                came: face.came,
                change: now,
            };
            if wrong!(ANewQueueForgetsOlderNews) {
                counts.came = Times::NEVER
            }
            began = Ok(counts)
        });
        began
    }
    /// Somebody has heard that nobody listened. So it's as good as new. Whoever has the socket says this, before it connects anew.
    pub fn is_new_again<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.0.changes(at, |face| {
            if face.phase == Phase::Refused {
                face.phase = Phase::New
            }
        })
    }
    /// Its `listen` has come to nothing, and it may try again.
    pub(crate) fn listens_nowhere<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.0.changes(at, |face| face.isnt_in(Phase::New))
    }
    pub(crate) fn hears_of_a_queue<H: MayAllocate>(&self, at: &mut At<'_, H>, says: QueueSays) {
        self.0.changes(at, |face| face.hears_of_a_queue(says))
    }
    /// The queue's last word.
    pub(crate) fn hears_of_a_stop(&self, at: &mut At<'_, Drain>, says: QueueSays) {
        Board::changes_at_a_drain(&self.0, at, |face| {
            face.hears_of_a_queue(says);
            if !wrong!(AStoppedOneStillHasClients) {
                face.bytes = There::Nothing
            }
            face.phase = Phase::Stopped
        })
    }
}

/// A socket's face in one of its lives, such as one connect. Whoever has this can say something there only as long as that life lasts.
pub struct OneLife<S: Sys> {
    face: Face<S>,
    since: Change,
}
impl<S: Sys> Clone for OneLife<S> {
    fn clone(&self) -> Self {
        self.face.since(self.since)
    }
}
impl<S: Sys> OneLife<S> {
    /// For whoever watches or waits. What it shows may be from a later life.
    pub(crate) fn face(&self) -> &Face<S> {
        &self.face
    }
    /// Both in one hold: is it this life still, and the word.
    fn word(&self, says: impl FnOnce(&mut Shows)) -> impl FnOnce(&mut Shows) {
        let since = self.since;
        move |face| {
            if face.began == since || wrong!(AnOldEndSpeaksInTheNextLife) {
                says(face)
            }
        }
    }
    pub(crate) fn says<H: MayAllocate>(&self, at: &mut At<'_, H>, says: impl FnOnce(&mut Shows)) {
        self.face.0.changes(at, self.word(says))
    }
    /// The first hold of that alone, as [`Board::changes_now`].
    pub(crate) fn says_now<H: Level>(
        &self,
        at: &mut At<'_, H>,
        says: impl FnOnce(&mut Shows),
    ) -> Round {
        self.face.0.changes_now(at, self.word(says))
    }
    pub(crate) fn says_at_a_drain(&self, at: &mut At<'_, Drain>, says: impl FnOnce(&mut Shows)) {
        Board::changes_at_a_drain(&self.face.0, at, self.word(says))
    }
}
