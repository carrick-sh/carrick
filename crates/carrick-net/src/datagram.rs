//! Messages that go from one socket to another (`docs/design/DATAGRAMS.md`).
//!
//! **A message is one thing.** It goes into an inbox and out of it whole, in one hold each, and never changes. So nobody sees half of one, and whoever only
//! peeks has the same one as whoever takes it.
//!
//! **Nobody waits for a reader.** Without room the message is lost, and its sender hears nothing of that but [`Sent::Lost`].
//!
//! **Whoever sends finds out by itself that nobody is there,** and only from the table of ports. An inbox that is over, or that takes only somebody else's,
//! means that the table has changed since. So the send looks there once more, and after a second such inbox its message is lost. So each send ends.
//!
//! **One short lock has all that a reader can hear of:** the messages, an error, and the end. So one hold decides between them. What the face shows comes
//! after that hold, as with a listener's queue, and a word that comes late changes nothing.
//!
//! **A [`Mailbox`] leaves the table first, and its inbox is over after that.** It's there as long as anybody has it. Somebody may end it before, also in the
//! middle of a bind or a connect. Then that call has the claim, and does it before it returns.
//!
//! The scenarios in `tests/model` run this file.
use super::{
    Change, CountsFrom, Face, Faces, Lets, Mail, MailClaim, MailRoom, MailSays, NoPort, Reading,
    Shows, Spot, Talks, Unheard, Waits, Wants, wrong,
};
use carrick_arch::PAGE;
use carrick_kernel::{
    Board,
    lookout::There,
    parts::{Ends, Portions},
};
use carrick_mem::{
    AccessError, Array, Bytes, Map, Most, NotTaken, Parts, Pool, Pooled, Purse, Ref, Share, Space,
    Sys, TakeError, Transfer, Unfilled, UserRange, Vacant,
};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, MayAllocate, MayWaitForever, Mutex, ObjectL,
    PositionL, Until,
};
use carrick_wire::{check, must, stop};
use core::mem::replace;

// ---- what is in a message ----

/// The bytes of a message. They lie in single pages, so a long one needs no run of frames.
pub struct Words<S: Sys> {
    /// Each but the last one is a page long.
    pages: Array<Bytes<S>, S>,
    /// Bare: a count of bytes, in all of them.
    len: usize,
}
impl<S: Sys> Words<S> {
    /// None at all. That is a message like any other.
    pub const NONE: Words<S> = Words {
        pages: Array::new(),
        len: 0,
    };
    /// No message is longer, whatever carries it. What fits over one family is for whoever knows its headers.
    ///
    /// Bare: a count of bytes.
    pub const MOST: usize = 65_535;
    /// Copied from a program once: one piece behind the other, and `len` bytes of them. There must be as many.
    ///
    /// Bare: a count of bytes.
    pub fn copied<H: MayWaitForever>(
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &Space<S>,
        mut pieces: impl Iterator<Item = UserRange>,
        len: usize,
    ) -> Result<Words<S>, NotTaken> {
        if len > Self::MOST {
            return Err(NotTaken::TooLong);
        }
        let mut pages = Array::new();
        let room = pages.reserve(at, len.div_ceil(PAGE));
        room.map_err(no_room)?;
        let (mut left, mut piece) = (len, None);
        while left > 0 {
            let want = left.min(PAGE);
            let mut page = Unfilled::new(at, want)?;
            let mut missing = want;
            while missing > 0 {
                let now: UserRange = match piece.take() {
                    Some(piece) => piece,
                    None => must(pieces.next(), "the pieces are shorter than they say"),
                };
                let some = missing.min(now.len());
                let (first, rest) = must(now.split_at(some), "no more than there is");
                page.take(at, me, from, first)?;
                piece = (!rest.is_empty()).then_some(rest);
                missing = missing.saturating_sub(some)
            }
            let page = must(page.filled(), "all of it has come");
            check(pages.push(page).is_ok(), "there is room for each");
            left = left.saturating_sub(want)
        }
        Ok(Words { pages, len })
    }
    /// So much memory do as many bytes take, in pages and in pieces of the heap.
    ///
    /// Bare: counts of bytes.
    fn takes(len: usize) -> usize {
        let last = len.checked_rem(PAGE).unwrap_or_default();
        let list = len.div_ceil(PAGE).saturating_mul(size_of::<Bytes<S>>());
        (len.saturating_sub(last))
            .saturating_add(if last == 0 {
                0
            } else {
                last.next_power_of_two()
            })
            .saturating_add(list)
    }
}
fn no_room(why: TakeError) -> NotTaken {
    match why {
        TakeError::NoMemory => NotTaken::NoRoom,
        TakeError::Killed(why) => why.into(),
    }
}
/// A message, for as long as anybody has it: a send, an inbox, or whoever reads it or peeks. Until then it counts for its sender's container.
pub struct Message<S: Sys> {
    from: Spot,
    words: Words<S>,
    _share: Share<S>,
}
impl<S: Sys> Pooled for Message<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Message<S> {
    pub fn from(&self) -> Spot {
        self.from
    }
    /// Bare: a count of bytes. A reader with less room hears of it.
    pub fn len(&self) -> usize {
        self.words.len
    }
    pub fn is_empty(&self) -> bool {
        self.words.len == 0
    }
    /// As many bytes as there is room for, from the first one on. The rest stays here, and nobody gets it who doesn't peek.
    ///
    /// Bare: a count of bytes.
    pub fn copies<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
    ) -> Result<usize, AccessError> {
        let mut copied = 0usize;
        for page in self.words.pages.iter() {
            let some = page.len().min(to.left());
            let Some(part) = page.get(..some).filter(|part| !part.is_empty()) else {
                break;
            };
            to.put_bytes(at, me, part)?;
            copied = copied.saturating_add(some)
        }
        Ok(copied)
    }
}
/// Each message counts so much more than it has. So empty ones have a limit too.
const ITSELF: usize = 896;
/// What a message counts in an inbox, and in the limit of its sender's container.
///
/// Bare: a count of bytes.
fn weight(len: usize) -> usize {
    len.saturating_add(ITSELF)
}
/// All that the programs of a container have sent and nobody has read.
const OF_A_CONTAINER: Most = Most {
    things: usize::MAX,
    parts: Parts(16 << 20),
};
/// Somebody may send a message of so many bytes, and it counts already. So a container that has sent too much is refused before anybody takes memory for one
/// more.
pub struct Stamp<S: Sys> {
    /// Bare: a count of bytes.
    len: usize,
    share: Share<S>,
}
/// The container has sent as much as it may, and nobody reads it. The message is lost, and its sender hears what it hears of any lost one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuch;
impl<S: Sys> Stamp<S> {
    /// `sent` has all messages that the sender's container has on their way, and nothing else.
    ///
    /// Bare: a count of bytes, at most [`Words::MOST`].
    pub fn new(sent: &Ref<Purse<S>>, len: usize) -> Result<Stamp<S>, TooMuch> {
        let bytes = Words::<S>::takes(len)
            .saturating_add(if wrong!(ARecordOfAMessageCountsForNobody) {
                0
            } else {
                size_of::<Message<S>>()
            })
            .saturating_add(Vacant::<Nr, Ref<Message<S>>, S>::LEN);
        let share = if wrong!(AMessageCountsForNobody) {
            Purse::also(sent, 0)
        } else {
            let parts = must(u32::try_from(weight(len)).ok(), "no message is so long");
            let share = Purse::one_more_of(sent, bytes, Parts(parts), OF_A_CONTAINER);
            share.map_err(|_| TooMuch)?
        };
        Ok(Stamp { len, share })
    }
}
/// A message on its way, and its place in an inbox. It comes before the send has looked at anything.
pub struct Letter<S: Sys> {
    message: Ref<Message<S>>,
    place: Vacant<Nr, Ref<Message<S>>, S>,
}
/// In the order in which messages have come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Nr(u64);

// ---- the inbox ----

/// So much may be in an inbox. One more goes in as long as what is there **before** it isn't over this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Holds(
    /// Bare: a count of bytes, with what each counts beside its own.
    pub usize,
);
/// Whether a socket wants to hear that nobody was there for its message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hears {
    OfNobody,
    Nothing,
}
struct Letters<S: Sys> {
    all: Map<Nr, Ref<Message<S>>, S>,
    next: Nr,
    /// Bare: a count of bytes, what all of them [weigh](weight).
    weight: usize,
    holds: Holds,
    /// Whose it takes. `None`: everybody's.
    only: Option<Spot>,
    hears: Hears,
    unheard: Unheard,
    reads: Reading,
    counts: CountsFrom,
}
impl<S: Sys> Law for Letters<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {
        let is_empty = self.all.first().is_none();
        check(
            is_empty == (self.weight == 0),
            "what an inbox has isn't what it counts",
        )
    }
}
/// A message that has left. Whoever took it out drops its place after the hold.
type Out<S> = (Vacant<Nr, Ref<Message<S>>, S>, Ref<Message<S>>);
impl<S: Sys> Letters<S> {
    /// What this hold leaves for the face.
    fn says(&mut self) -> MailSays {
        self.counts.change = self.counts.change.next();
        MailSays {
            message: There::from(self.all.first().is_some()),
            unheard: self.unheard,
            reads: self.reads,
            counts: self.counts,
        }
    }
    fn comes(&mut self, letter: Letter<S>) -> MailSays {
        let Letter { message, place } = letter;
        self.weight = self.weight.saturating_add(weight(message.len()));
        let nr = self.next;
        self.next = Nr(nr.0.wrapping_add(1));
        self.all.insert(place, nr, message);
        self.counts.came.once_more();
        self.says()
    }
    fn first(&mut self) -> Option<Out<S>> {
        let nr = *self.all.first()?.0;
        let out = self.all.take(&nr)?;
        let less = self.weight.checked_sub(weight(out.1.len()));
        self.weight = must(less, "each of them was counted");
        Some(out)
    }
}
/// Why an inbox doesn't take a message.
enum NotHere<S: Sys> {
    /// It's over, or takes only somebody else's. The table has another answer by now.
    LookAgain(Letter<S>),
    Full,
}
/// Whether a read takes what it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    Takes,
    /// It stays there for the next one.
    Peeks,
}
/// Why a read has no message.
#[derive(Debug)]
pub enum NoMail {
    /// For an earlier message nobody was there. From now on somebody has heard it, and the messages are still there.
    NobodyWasThere,
    /// Nothing is there, and this socket waits for no more.
    Ended,
    /// Its number has closed, and that [ends the waits](Mailbox::ends_waits).
    Closed,
    Stopped(Ended),
}
impl From<Ended> for NoMail {
    fn from(why: Ended) -> Self {
        NoMail::Stopped(why)
    }
}
enum Found<S: Sys> {
    Mail(Ref<Message<S>>),
    /// And it had changed so often.
    Nothing(Change),
}
/// What has come for a socket. The table of ports has it, and each send that is about to put something in.
pub struct Inbox<S: Sys> {
    letters: Locked<Letters<S>, ObjectL, S>,
    face: Face<S>,
    /// Only the first of those who read sleeps at the face.
    line: Mutex<(), PositionL, S>,
    _share: Share<S>,
}
/// So many messages of an inbox that is over go at once. Each may have many pages.
const A_FEW: usize = if cfg!(test) { 1 } else { 4 };
impl<S: Sys> Ends<S> for Inbox<S> {
    /// No sender hears of it. Nothing comes in any more, so this ends.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let few = if wrong!(AnInboxEndsInOneGo) {
            usize::MAX
        } else {
            A_FEW
        };
        for _ in 0..few {
            if self.letters.with(at, |it, _| it.first()).is_none() {
                return false;
            }
        }
        true
    }
}
pub type ItsInbox<S> = Ref<Portions<Inbox<S>, S>>;
/// The ports of a network's datagrams, and who gets what comes there.
pub type Post<S> = Mail<ItsInbox<S>, S>;
type ItsClaim<S> = MailClaim<ItsInbox<S>, S>;
impl<S: Sys> Inbox<S> {
    fn gets<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        letter: Letter<S>,
    ) -> Result<(), NotHere<S>> {
        let says = self.letters.with(at, |it, _| {
            let is_over = it.reads == Reading::IsOver && !wrong!(AnInboxTakesOneMoreAfterItsEnd);
            let is_for_others = it.only.is_some_and(|only| only != letter.message.from);
            if is_over || is_for_others && !wrong!(AStrangersMessageGetsIn) {
                return Err(NotHere::LookAgain(letter));
            }
            let has_room = if wrong!(OneTooManyFitsIn) {
                it.weight <= it.holds.0.saturating_add(ITSELF)
            } else {
                it.weight <= it.holds.0
            };
            if !has_room {
                // It goes after the hold.
                return Ok(Err(letter));
            }
            Ok(Ok(it.comes(letter)))
        })?;
        match says {
            Ok(says) => {
                if !wrong!(AMessageIsNoNews) {
                    self.face.hears_of_mail(at, says)
                }
                Ok(())
            }
            Err(_lost) => Err(NotHere::Full),
        }
    }
    /// The error, or the first message, or the end: one hold.
    fn finds<H: MayAllocate>(&self, at: &mut At<'_, H>, reads: Reads) -> Result<Found<S>, NoMail> {
        enum Is<S: Sys> {
            Gone(Out<S>, MailSays),
            Stays(Ref<Message<S>>),
            Error(MailSays),
            Nothing(Change, Reading),
        }
        let is = self.letters.with(at, |it, _| {
            if it.reads == Reading::IsOver {
                return Is::Nothing(it.counts.change, it.reads);
            }
            if take_error(&mut it.unheard) {
                return Is::Error(it.says());
            }
            match reads {
                Reads::Peeks => {
                    if let Some((_, message)) = it.all.first() {
                        return Is::Stays(message.clone());
                    }
                }
                Reads::Takes => {
                    if let Some(out) = it.first() {
                        return Is::Gone(out, it.says());
                    }
                }
            }
            Is::Nothing(it.counts.change, it.reads)
        });
        match is {
            Is::Gone((_place, message), says) => {
                self.face.hears_of_mail(at, says);
                Ok(Found::Mail(message))
            }
            Is::Stays(message) => Ok(Found::Mail(message)),
            Is::Error(says) => {
                self.face.hears_of_mail(at, says);
                Err(NoMail::NobodyWasThere)
            }
            Is::Nothing(since, Reading::GoesOn) => Ok(Found::Nothing(since)),
            Is::Nothing(_, Reading::Ended) => Err(NoMail::Ended),
            Is::Nothing(_, Reading::IsOver) => Err(NoMail::Closed),
        }
    }
    /// For its own socket: the message that it sent has found nobody. Returns whether it wants to hear that.
    fn hears_of_nobody<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        let says = self.letters.with(at, |it, _| {
            (it.hears == Hears::OfNobody && it.reads != Reading::IsOver).then(|| {
                it.unheard = Unheard::NobodyListened;
                it.counts.came.once_more();
                it.says()
            })
        });
        if let Some(says) = says {
            self.face.hears_of_mail(at, says)
        }
    }
    fn is_over(this: &ItsInbox<S>, at: &mut At<'_, Drain>) {
        let says = this.letters.with(at, |it, _| {
            it.reads = Reading::IsOver;
            it.counts.came.once_more();
            it.says()
        });
        this.face.hears_of_the_end(at, says);
        Portions::ends(this.clone(), at)
    }
}
/// Whoever takes it is the only one who hears it.
fn take_error(unheard: &mut Unheard) -> bool {
    if wrong!(AnErrorOfMailIsToldTwice) {
        return *unheard != Unheard::Nothing;
    }
    replace(unheard, Unheard::Nothing) != Unheard::Nothing
}

// ---- the socket ----

/// A socket's claim on its port.
enum Has<S: Sys> {
    Nothing,
    Claim(ItsClaim<S>),
    /// A bind or a connect is just changing it.
    IsOut,
    /// The same, and somebody has ended the socket meanwhile. So that call closes the claim.
    EndsFirst,
    Gone,
}
impl<S: Sys> Law for Has<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Somebody has ended the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsClosed;
/// Why a socket has no port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CantBind {
    /// It has one.
    Already,
    NoPort(NoPort),
    Closed,
}
impl From<IsClosed> for CantBind {
    fn from(IsClosed: IsClosed) -> Self {
        CantBind::Closed
    }
}
/// What has become of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// It's in an inbox.
    Went,
    /// Nobody will read it, and hardly any program is told.
    Lost,
    /// If the socket [wants to hear](Hears) that, so will its next call.
    NobodyIsThere,
}
/// A socket for datagrams. Each who has it keeps it there.
///
/// Whatever changes its claim comes one after the other, and their caller sees to that: [`binds`](Mailbox::binds), [`connects`](Mailbox::connects),
/// [`has_no_port`](Mailbox::has_no_port), and an option that changes [its rules](Mailbox::has_rules). Two at once stop the kernel.
pub struct Mailbox<S: Sys> {
    its: ItsInbox<S>,
    claim: Locked<Has<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Mailbox<S> {
    /// Nobody has it any more.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.ends(at)
    }
}
/// Where all of that comes from.
pub struct Mailboxes<S: Sys> {
    faces: Faces<S>,
    inboxes: Pool<Portions<Inbox<S>, S>>,
    all: Pool<Mailbox<S>>,
    messages: Pool<Message<S>>,
}
impl<S: Sys> Default for Mailboxes<S> {
    fn default() -> Self {
        Mailboxes {
            faces: Faces::default(),
            inboxes: Pool::new::<S>(),
            all: Pool::new::<S>(),
            messages: Pool::new::<S>(),
        }
    }
}
impl<S: Sys> Mailboxes<S> {
    /// It counts for the container with this purse.
    pub fn new_one<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        holds: Holds,
        by: &Ref<Purse<S>>,
    ) -> Result<Ref<Mailbox<S>>, TakeError> {
        let face = if wrong!(AFaceCountsForNobody) {
            0
        } else {
            size_of::<Board<Shows, S>>()
        };
        let len = if wrong!(ASocketForMailCountsForNobody) {
            0
        } else {
            size_of::<Portions<Inbox<S>, S>>()
                .saturating_add(size_of::<Mailbox<S>>())
                .saturating_add(face)
        };
        let letters = Letters {
            all: Map::new(),
            next: Nr::default(),
            weight: 0,
            holds,
            only: None,
            hears: Hears::Nothing,
            unheard: Unheard::Nothing,
            reads: Reading::GoesOn,
            counts: CountsFrom::default(),
        };
        let inbox = Inbox {
            letters: Locked::new(letters),
            face: self.faces.of_mail(at)?,
            line: Mutex::new(()),
            _share: Purse::also(by, len),
        };
        let its = Ref::new(at, &self.inboxes, Portions::new(inbox))?;
        let claim = Locked::new(Has::Nothing);
        Ref::new(at, &self.all, Mailbox { its, claim })
    }
    /// It may go to somebody now. The stamp is for as many bytes.
    pub fn letter<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        from: Spot,
        words: Words<S>,
        stamp: Stamp<S>,
    ) -> Result<Letter<S>, TakeError> {
        check(words.len == stamp.len, "a stamp is for another message");
        let message = Message {
            from,
            words,
            _share: stamp.share,
        };
        let place = Vacant::new(at)?;
        let message = Ref::new(at, &self.messages, message)?;
        Ok(Letter { message, place })
    }
}
impl<S: Sys> Mailbox<S> {
    /// For whoever watches the socket.
    pub fn face(&self) -> &Face<S> {
        &self.its.face
    }

    // ---- its port ----

    /// Somebody begins to change the claim.
    fn takes_out<H: Level>(&self, at: &mut At<'_, H>) -> Result<Option<ItsClaim<S>>, IsClosed> {
        self.claim
            .with(at, |has, _| match replace(has, Has::IsOut) {
                Has::Nothing => Ok(None),
                Has::Claim(claim) => Ok(Some(claim)),
                Has::IsOut | Has::EndsFirst => stop("two change a socket's port at once"),
                Has::Gone => {
                    *has = Has::Gone;
                    Err(IsClosed)
                }
            })
    }
    /// And is done with that. If the socket has ended meanwhile, the claim closes here.
    fn puts_back<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        claim: Option<ItsClaim<S>>,
    ) -> Result<(), IsClosed> {
        let claim = self.claim.with(at, |has, _| {
            if matches!(has, Has::EndsFirst) && !wrong!(ABindForgetsAnEarlyEnd) {
                *has = Has::Gone;
                return Err(claim);
            }
            *has = claim.map_or(Has::Nothing, Has::Claim);
            Ok(())
        });
        claim.map_err(|claim| {
            self.ends_with(&mut at.lend(), claim);
            IsClosed
        })
    }
    /// From now on it gets what comes to this port.
    pub fn binds<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        post: &Ref<Post<S>>,
        wants: Wants,
        room: MailRoom<ItsInbox<S>, S>,
    ) -> Result<super::End, CantBind> {
        if let Some(claim) = self.takes_out(at)? {
            self.puts_back(at, Some(claim))?;
            return Err(CantBind::Already);
        }
        match Mail::binds(post, at, wants, room, self.its.clone()) {
            Ok(claim) => {
                let end = claim.end();
                self.puts_back(at, Some(claim))?;
                Ok(end)
            }
            Err(why) => {
                self.puts_back(at, None)?;
                Err(CantBind::NoPort(why))
            }
        }
    }
    /// It gives its port back and can have another one. What has come stays, and so does what is just coming. With the port goes whom it was connected to.
    pub fn has_no_port<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<(), IsClosed> {
        if let Some(claim) = self.takes_out(at)? {
            drop(claim.closes(at));
            // After the table, as a connect does it: nobody new finds this inbox by then.
            if !wrong!(APortGivenBackLeavesItsPeer) {
                self.its.letters.with(at, |it, _| it.only = None)
            }
        }
        self.puts_back(at, None)
    }
    /// Only messages of this one come from now on, or with `None` everybody's again. What was there stays, whoever has sent it. It needs a port for that.
    pub fn connects<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        to: Option<Talks>,
    ) -> Result<(), IsClosed> {
        let only = to.map(|talks| talks.with);
        let sets = |at: &mut At<'_, H>| self.its.letters.with(at, |it, _| it.only = only);
        let mut claim = must(self.takes_out(at)?, "whoever connects has a port");
        if wrong!(AConnectTellsItsInboxFirst) {
            sets(at)
        }
        claim.connects(at, to);
        if !wrong!(AConnectTellsItsInboxFirst) {
            sets(at)
        }
        self.puts_back(at, Some(claim))
    }
    /// What its claim lets pass from now on.
    pub fn has_rules<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        lets: Lets,
    ) -> Result<(), IsClosed> {
        let mut claim = self.takes_out(at)?;
        if let Some(claim) = &mut claim {
            claim.has_rules(at, lets)
        }
        self.puts_back(at, claim)
    }

    // ---- who sends ----

    /// The letter goes to whoever gets what comes there. It never sleeps.
    pub fn sends<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        post: &Post<S>,
        letter: Letter<S>,
        to: Spot,
    ) -> Sent {
        let (from, mut letter) = (letter.message.from, letter);
        let looks = if wrong!(ASendLooksOnce) { 1 } else { 2 };
        for _ in 0..looks {
            let Some(inbox) = post.who_gets(at, from, to) else {
                self.its.hears_of_nobody(at);
                return Sent::NobodyIsThere;
            };
            match inbox.gets(at, letter) {
                Ok(()) => return Sent::Went,
                Err(NotHere::Full) => return Sent::Lost,
                // It has changed its place since, or left it.
                Err(NotHere::LookAgain(same)) => letter = same,
            }
        }
        if wrong!(AnInboxSaysThatNobodyIsThere) {
            self.its.hears_of_nobody(at);
            return Sent::NobodyIsThere;
        }
        Sent::Lost
    }
    /// Whether the next call is to hear of a message for which nobody was there.
    pub fn wants_to_hear<H: Level>(&self, at: &mut At<'_, H>, hears: Hears) {
        self.its.letters.with(at, |it, _| it.hears = hears)
    }
    /// For a call that isn't a read: was nobody there for an earlier message? Only one call hears of it.
    pub fn hears_what_went_wrong<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Unheard {
        let says = self.its.letters.with(at, |it, _| {
            let unheard = it.unheard;
            take_error(&mut it.unheard).then(|| (unheard, it.says()))
        });
        let Some((unheard, says)) = says else {
            return Unheard::Nothing;
        };
        self.its.face.hears_of_mail(at, says);
        unheard
    }

    // ---- who reads ----

    /// Sleeps until there is something to hear. First come, first served, but whoever comes new looks before it lines up.
    pub fn reads<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        reads: Reads,
        until: Until,
    ) -> Result<Ref<Message<S>>, NoMail> {
        if let Found::Mail(message) = self.its.finds(at, reads)? {
            return Ok(message);
        }
        self.its.line.with(at, me, until, |(), at| {
            loop {
                let since = match self.its.finds(at, reads)? {
                    Found::Mail(message) => return Ok(message),
                    Found::Nothing(since) => since,
                };
                self.its
                    .face
                    .sleeps(at, me, Waits::MailSince(since), until)?;
            }
        })?
    }
    /// If nothing is there, it says since when: an observer waits for [something newer](Waits::MailSince).
    pub fn reads_at_once<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        reads: Reads,
    ) -> Result<Result<Ref<Message<S>>, Change>, NoMail> {
        Ok(match self.its.finds(at, reads)? {
            Found::Mail(message) => Ok(message),
            Found::Nothing(since) => Err(since),
        })
    }
    /// How long the first message is, if there is one.
    ///
    /// Bare: a count of bytes.
    pub fn next_len<H: Level>(&self, at: &mut At<'_, H>) -> Option<usize> {
        let letters = &self.its.letters;
        letters.with(at, |it, _| it.all.first().map(|(_, message)| message.len()))
    }
    /// It has so much room from now on. What is there stays.
    pub fn has_room_for<H: Level>(&self, at: &mut At<'_, H>, holds: Holds) {
        self.its.letters.with(at, |it, _| it.holds = holds)
    }
    /// It waits for no more messages. What is there or still comes can be read.
    pub fn ends_reading<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        let says = self.its.letters.with(at, |it, _| {
            (it.reads == Reading::GoesOn).then(|| {
                it.reads = Reading::Ended;
                it.counts.came.once_more();
                it.says()
            })
        });
        if let Some(says) = says {
            self.its.face.hears_of_mail(at, says)
        }
    }

    // ---- how it ends ----

    /// For a system where a close ends the waits, and only with the close of the last number. The port is free when this returns, and each read in here hears
    /// "closed". If a bind or a connect is just under way, that one does both before it returns.
    pub fn ends_waits(&self, at: &mut At<'_, Drain>) {
        self.ends(at)
    }
    fn ends(&self, at: &mut At<'_, Drain>) {
        let has = self.claim.with(at, |has, _| {
            let now = match has {
                Has::IsOut | Has::EndsFirst => Has::EndsFirst,
                Has::Nothing | Has::Claim(_) | Has::Gone => Has::Gone,
            };
            replace(has, now)
        });
        match has {
            Has::Nothing => self.ends_with(at, None),
            Has::Claim(claim) => self.ends_with(at, Some(claim)),
            // Somebody else does it, or has done it.
            Has::IsOut | Has::EndsFirst | Has::Gone => {}
        }
    }
    fn ends_with(&self, at: &mut At<'_, Drain>, claim: Option<ItsClaim<S>>) {
        let leaves = |at: &mut At<'_, Drain>| {
            if let Some(claim) = claim {
                drop(claim.closes(at))
            }
        };
        if wrong!(AnInboxIsOverBeforeItLeaves) {
            Inbox::is_over(&self.its, at);
            return leaves(at);
        }
        leaves(at);
        Inbox::is_over(&self.its, at)
    }
    /// For a test: does its face say what the inbox has? The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn says_what_is_there<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        let (there, unheard, came) = self.its.letters.with(at, |it, _| {
            let there = There::from(it.all.first().is_some());
            (there, it.unheard, it.counts.came)
        });
        let shows = self.its.face.looks(at);
        (shows.bytes, shows.unheard, shows.came) == (there, unheard, came)
    }
}
