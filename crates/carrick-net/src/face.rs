//! What can be seen of a socket, from its birth to its end (`docs/design/NETWORK.md`, section 4). Whoever watches it has the face and nothing else, so
//! the same one goes through a connect, a connection and a listener.
//!
//! **The phase says what a socket is, and one hold of its face decides what it becomes.** So two threads can't connect one socket twice, or connect it
//! and listen with it. Once it's connected it never becomes anything else.
//!
//! **Whoever speaks at a face does that for one of its lives:** what the socket has become since one change. An end has a [`OneLife`] and no face, and each
//! word of it is compared with that in the very hold that says it. So an end whose connect is over says nothing to the next one, however late it speaks.
//! The same goes for a call that looks or sleeps there. The socket begins another life only once this one has broken, so that is what the call finds.
//!
//! **A queue has a lock of its own, and its words may come here in the wrong order.** So it counts its changes, and a face drops what is older than what
//! it has. The next queue goes on counting from there.
use super::wrong;
use carrick_kernel::{
    Board,
    half::{Left, Of},
    lookout::{Awaits, Sight, There, Times},
};
use carrick_mem::{Pool, Ref, Sys, TakeError};
use carrick_sync::{
    At, Current, Drain, Ended, InRounds, Level, MayAllocate, MayWaitForever, ObjectL, OnlyLooks,
    Round, Rounds, State, Until, Watch,
};
use carrick_wire::check;
use core::{mem::replace, ops::Deref};

/// What one end has heard of a direction. The first thing stays: a break that comes after an end changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Open,
    /// Everything that was sent can be read, and no more comes.
    Ended,
    /// Something is lost, or an end has broken the connection off. What had come before can still be read.
    Broken,
}
/// What has gone wrong, as long as nobody has been told. For a system that tells each error to one call. That it's broken stays in [`Direction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unheard {
    Nothing,
    /// The connection broke while the other end could still have sent something.
    Broke,
    /// The other end had sent all, and then nobody wanted what comes from here.
    BrokeAfterItsEnd,
    NobodyListened,
    /// This end wanted no connection any more, and somebody may wait for it.
    CalledOff,
}
/// What has broken a connection. The first of them stays, and only what was still open can break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenBy {
    /// It isn't broken. Or its socket is something else by now, and nobody remembers.
    Nothing,
    /// The other end has gone with bytes that it hadn't read, or it wanted to break off.
    TheOtherEnd,
    /// The other end had gone, and then this end sent something.
    ASendToNobody,
}
/// Whether nobody is at an end any more, and how it has gone. The hold in which it goes decides that, and both ends go by it: the one that goes says it to the other, and a write of
/// the other may find it here first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gone {
    NotYet,
    /// It had read all that had come.
    Cleanly,
    /// It has left bytes unread, or wanted to break off.
    WithABreak,
}
impl Gone {
    /// Bytes are there. Whether that has broken the connection, and who has.
    pub(crate) fn breaks_with_bytes(self, left: Left) -> Option<BrokenBy> {
        match self {
            Gone::NotYet => None,
            Gone::Cleanly if wrong!(ALostSendIsLikeAnyBreak) => Some(BrokenBy::TheOtherEnd),
            // All that had come before was read, so these have come since.
            Gone::Cleanly => Some(BrokenBy::ASendToNobody),
            Gone::WithABreak if wrong!(UnreadBytesAreALostSend) => Some(BrokenBy::ASendToNobody),
            Gone::WithABreak if left.has_come && wrong!(AByteMoreIsALostSend) => {
                Some(BrokenBy::ASendToNobody)
            }
            Gone::WithABreak => Some(BrokenBy::TheOtherEnd),
        }
    }
}
/// What a socket is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    New,
    Listens,
    /// It has listened, or wanted to connect, and is as good as new.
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
    /// Whoever wants it [takes it](Face::hears_what_went_wrong).
    pub unheard: Unheard,
    /// It's said in the same hold as the break.
    pub broken_by: BrokenBy,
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
    pub(crate) has_gone: Gone,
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
        unheard: Unheard::Nothing,
        broken_by: BrokenBy::Nothing,
        came: Times::NEVER,
        room_came: Times::NEVER,
        as_of: Change(0),
        began: Change(0),
        ends_waits: false,
        has_gone: Gone::NotYet,
        breaks_off: false,
    };
    const IN_BOTH_DIRECTIONS: Shows = Shows {
        phase: Phase::Connected,
        room: There::Something,
        ..Shows::AT_FIRST
    };
    /// What a connection shows whose socket is something else by now. It was broken before that, and whoever heard of it has taken the error.
    const OF_AN_EARLIER_LIFE: Shows = Shows {
        phase: Phase::Connected,
        comes: Direction::Broken,
        goes: Direction::Broken,
        ..Shows::AT_FIRST
    };
    /// Whoever wants this needn't wait.
    fn has(&self, what: Waits) -> bool {
        let is_sent_away = self.ends_waits && !wrong!(AClosedNumberLeavesItsSleepers);
        // Nobody would tell a call of an earlier life otherwise.
        let isnt = |since| self.began != since && !wrong!(AnOldCallSleepsInTheNextLife);
        match what {
            Waits::ToRead(since) => {
                isnt(since)
                    || self.bytes == There::Something
                    || self.comes != Direction::Open
                    || self.reads_no_more && !wrong!(AnEndedReadingLeavesItsSleepers)
                    || self.phase.is_over()
                    || is_sent_away
            }
            Waits::ToWrite(since) => {
                isnt(since)
                    || self.room == There::Something
                    || self.goes != Direction::Open
                    || self.phase.is_over()
                    || is_sent_away && !wrong!(AClosedNumberLeavesItsWriters)
            }
            Waits::AnAnswer(since) => {
                let is_another = self.began != since && !wrong!(AConnectWaitsForTheNextOne);
                is_another || self.phase != Phase::Connecting
            }
            Waits::SomebodySince(change) => {
                let has_an_answer = self.bytes == There::Something || self.phase != Phase::Listens;
                // It may be another listener by now. Nobody would tell a call of the first one otherwise.
                let is_another = self.began > change && !wrong!(AnAcceptWaitsAtTheNextListener);
                is_another || has_an_answer && self.as_of > change
            }
            Waits::MailSince(change) => {
                let has_an_error = self.unheard != Unheard::Nothing;
                let reads_no_more = self.reads_no_more && !wrong!(AShutInboxLeavesItsReaders);
                let has_an_answer = self.bytes == There::Something
                    || has_an_error && !wrong!(AnErrorWakesNoReader)
                    || reads_no_more
                    || is_sent_away;
                has_an_answer && self.as_of > change
            }
            Waits::News { came, room_came } => self.came > came || self.room_came > room_came,
            Waits::For(question) => {
                let has_an_opinion = self.phase == Phase::New && wrong!(ANewOneKeepsItsWatcher);
                question.is_answered(self) && !has_an_opinion && !wrong!(AWatcherNeverFindsAnything)
            }
            Waits::Until(wish, awaits) => awaits.is_met(self.sight(wish)),
        }
    }
    /// What an operation finds that goes on after its call. Whoever looks and whoever waits for it go by this one.
    pub(crate) fn sight(&self, wish: Wish) -> Sight {
        let (is_there, news) = match wish {
            Wish::ToRead(since) => (self.has(Waits::ToRead(since)), self.came),
            Wish::ToWrite(since) => (self.has(Waits::ToWrite(since)), self.room_came),
            Wish::SomebodySince(change) => (self.has(Waits::SomebodySince(change)), self.came),
            Wish::AnAnswer(since) => (self.has(Waits::AnAnswer(since)), self.room_came),
        };
        let there = is_there.into();
        Sight { there, news }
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
        self.is_broken() || self.reads_to_an_end() && self.sends_no_more() || self.phase.is_over()
    }
    /// What was still open is lost.
    pub fn is_broken(&self) -> bool {
        self.comes == Direction::Broken || self.goes == Direction::Broken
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
    pub(crate) fn breaks(&mut self, by: BrokenBy) {
        // What is over already can't break, so nobody hears of that.
        let is_open = self.comes == Direction::Open || self.goes == Direction::Open;
        if is_open {
            self.broken_by = by
        }
        match (self.comes, self.goes) {
            (Direction::Open, _) => self.unheard = Unheard::Broke,
            (Direction::Ended, Direction::Open) => self.unheard = Unheard::BrokeAfterItsEnd,
            (Direction::Ended | Direction::Broken, _) => {}
        }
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
    pub(crate) fn hears_of_mail(&mut self, says: MailSays) {
        let MailSays {
            message,
            unheard,
            reads,
            counts,
        } = says;
        if self.as_of > counts.change && !wrong!(AnOlderInboxIsShown) {
            return;
        }
        self.came = counts.came;
        self.as_of = counts.change;
        self.bytes = message;
        self.unheard = unheard;
        self.reads_no_more = reads != Reading::GoesOn;
        self.ends_waits = reads == Reading::IsOver
    }
    /// It doesn't connect any more, and may try again.
    pub(crate) fn isnt_in(&mut self, phase: Phase, unheard: Unheard) {
        self.phase = phase;
        self.unheard = unheard;
        if !wrong!(ARefusalIsNoNews) {
            self.is_news()
        }
        if !wrong!(WhoeverWantsToSendHearsOfNoRefusal) {
            self.is_news_of_room()
        }
    }
}
/// What somebody waits for.
#[derive(Clone, Copy, Debug)]
pub enum Waits {
    /// Bytes, or that none can come any more, in the [life](OneLife) that began with this change.
    ToRead(Change),
    /// Room, or that nobody wants any more, in that life.
    ToWrite(Change),
    /// The socket doesn't connect any more, or this connect isn't its newest.
    AnAnswer(Change),
    /// There is somebody to accept, or never will be, and that is newer than this.
    SomebodySince(Change),
    /// A message, an error that nobody has heard, or an end of the reading, and that is newer than this.
    MailSince(Change),
    /// One of the two kinds of news came more often than so.
    News { came: Times, room_came: Times },
    /// A look finds something of what was asked.
    For(Question),
    /// The same for an operation of this kind that goes on after its call.
    Until(Wish, Awaits),
}
/// What an operation waits for that goes on after its call.
#[derive(Clone, Copy, Debug)]
pub enum Wish {
    /// As [`Waits::ToRead`].
    ToRead(Change),
    /// As [`Waits::ToWrite`].
    ToWrite(Change),
    /// As [`Waits::SomebodySince`].
    SomebodySince(Change),
    /// The connect that began with this change has its answer, or is long over.
    AnAnswer(Change),
}
/// What somebody looks for who waits for several things at once. **Whoever looks and whoever waits ask the very same,** so nobody sleeps beside something
/// that a look finds, or wakes for something that it doesn't.
#[derive(Clone, Copy, Debug)]
pub struct Question {
    /// Bare: it means something only to whoever asks.
    asked: u32,
    finds: fn(&Shows, u32) -> bool,
}
impl Question {
    /// Bare: what was asked goes to `finds` as it is, and it's nobody else's business.
    pub const fn new(asked: u32, finds: fn(&Shows, u32) -> bool) -> Question {
        Question { asked, finds }
    }
    fn is_answered(self, shows: &Shows) -> bool {
        (self.finds)(shows, self.asked)
    }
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

/// Whether a socket for datagrams still reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    GoesOn,
    /// What is there or still comes can be read, but nobody waits for it.
    Ended,
    /// Nobody has the socket any more.
    IsOver,
}
/// What an inbox says after one of its holds.
#[derive(Clone, Copy)]
pub(crate) struct MailSays {
    pub(crate) message: There,
    pub(crate) unheard: Unheard,
    pub(crate) reads: Reading,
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
        let face = self.of_mail(at)?;
        let shows = Shows::IN_BOTH_DIRECTIONS;
        let since = shows.began;
        Ok(OneLife { face, since })
    }
    /// Of a socket for datagrams. It may send whenever it wants, so to whoever watches it's like one that is connected from its start.
    pub(crate) fn of_mail<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
    ) -> Result<Face<S>, TakeError> {
        self.with(at, Shows::IN_BOTH_DIRECTIONS)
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
    /// What the socket is now. Whoever asks about a connect takes this in the turn in which it finds that.
    pub fn now<H: Level>(&self, at: &mut At<'_, H>) -> OneLife<S> {
        let now = self.looks(at).began;
        self.since(now)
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
            let unheard = match phase {
                // What came of an older connect can still be heard.
                Phase::Listens => face.unheard,
                Phase::New
                | Phase::Stopped
                | Phase::Connecting
                | Phase::Connected
                | Phase::Refused => Unheard::Nothing,
            };
            *face = Shows {
                phase,
                unheard,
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
    /// What has gone wrong, if nobody has heard it yet. From then on somebody has: two who ask at once don't both get it.
    pub fn hears_what_went_wrong<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Unheard {
        self.now(at).hears_what_went_wrong(at)
    }
    /// Somebody has heard that nobody listened, or that the connection had broken before anybody heard of it. So it's as good as new. Whoever has the
    /// socket says this, before it connects anew.
    pub fn is_new_again<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.0.changes(at, |face| {
            if face.phase == Phase::Refused || face.phase == Phase::Connected && face.is_broken() {
                face.phase = Phase::New;
                face.unheard = Unheard::Nothing
            }
        })
    }
    pub(crate) fn hears_of_mail<H: MayAllocate>(&self, at: &mut At<'_, H>, says: MailSays) {
        self.0.changes(at, |face| face.hears_of_mail(says))
    }
    /// An inbox's last word.
    pub(crate) fn hears_of_the_end(&self, at: &mut At<'_, Drain>, says: MailSays) {
        Board::changes_at_a_drain(&self.0, at, |face| face.hears_of_mail(says))
    }
    /// Its `listen` has come to nothing, and it may try again.
    pub(crate) fn listens_nowhere<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.0
            .changes(at, |face| face.isnt_in(Phase::New, Unheard::Nothing))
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
    /// For whoever watches the socket. What it shows may be from a later life.
    pub(crate) fn face(&self) -> &Face<S> {
        &self.face
    }
    /// What can be seen of this life. Once it's over, that is a broken connection.
    pub(crate) fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Shows {
        let shows = self.face.looks(at);
        if shows.began == self.since || wrong!(AnOldCallLooksAtTheNextLife) {
            shows
        } else {
            Shows::OF_AN_EARLIER_LIFE
        }
    }
    /// The socket is something else by now, and whatever came of this has been told.
    pub fn is_over<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.face.looks(at).began != self.since
    }
    /// Sleeps until the socket isn't connecting any more. Whatever else ends the wait, the connect goes on. `None` if it connects anew already.
    pub fn waits_for_an_answer<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Option<Shows>, Ended> {
        let waits = Waits::AnAnswer(self.since);
        let shows = self.face.sleeps(at, me, waits, until)?;
        Ok(Some(shows).filter(|shows| shows.began == self.since))
    }
    /// Until there is something for this side, or this life is over.
    pub(crate) fn waits(&self, of: Of) -> Waits {
        match of {
            Of::Readers => Waits::ToRead(self.since),
            Of::Writers => Waits::ToWrite(self.since),
        }
    }
    /// As [`Face::hears_what_went_wrong`], and nothing of a later life.
    pub(crate) fn hears_what_went_wrong<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Unheard {
        let mut heard = self.looks(at).unheard;
        if heard != Unheard::Nothing {
            let mut now = Unheard::Nothing;
            self.says(at, |face| {
                now = replace(&mut face.unheard, Unheard::Nothing)
            });
            if !wrong!(TwoHearOfOneError) {
                heard = now
            }
        }
        heard
    }
    /// As [`waits`](Self::waits), for an operation that goes on after its call.
    pub(crate) fn wish(&self, of: Of) -> Wish {
        match of {
            Of::Readers => Wish::ToRead(self.since),
            Of::Writers => Wish::ToWrite(self.since),
        }
    }
    /// The same for one that wants the answer of this connect.
    pub(crate) fn an_answer(&self) -> Wish {
        Wish::AnAnswer(self.since)
    }
    /// What the socket shows, if this life still lasts. For a connect it isn't enough that an earlier one was broken: it may never have been connected.
    pub(crate) fn shows_if_it_lasts<H: Level>(&self, at: &mut At<'_, H>) -> Option<Shows> {
        Some(self.face.looks(at))
            .filter(|face| face.began == self.since || wrong!(AnOldConnectGetsTheNextAnswer))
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
