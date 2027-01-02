//! Receiving, sending, accepting and connecting as [operations](carrick_kernel::operations) that go on after their call (`docs/design/NETWORK.md`,
//! section 11, N7). The kernel's rows say which one is next and what has ended it. This says what each of the four tries, and what it waits for.
//!
//! **A side has the socket's face and nothing else,** so neither a side nor an entry keeps a connection open, however long a hidden thread of some
//! program stands still with one of them in its hand. **Each operation has a count of its own** on its connection or its listener, from before it
//! begins until it leaves its row. One that is over and waits to be told keeps nothing open.
//!
//! **If the last handle cuts off a receive or a send, the connection breaks.** The operation says so itself, before it lets go. What it says is a
//! mark at the end, and the last one who has the end acts by it. So the other end hears one thing.
//!
//! **What an accept or a connect has got goes along with the operation** to whoever hears of its end. Until somebody takes it out there, it belongs
//! to the operation: if that is dropped, the connection goes with it, and so does its port, or the place at the door.
//!
//! **Nobody new wakes anybody.** All news comes at the face.
//!
//! The scenarios in `tests/model/operations.rs` run this file.
use super::{
    Accepted, BeforeABreak, Change, Connected, Direction, Face, Its, ItsClaim, Lets, Listening,
    Moved, Net, No, OneLife, Ours, Phase, Room, Shows, Stands, Waits, Who, Why, Wish, wrong,
};
use carrick_kernel::{
    AllIdle, Finding, StreamEnd,
    half::{Begins, Of, Takes},
    lookout::{Awaits, Entry, Kind, Sight, There},
    operations::{APart, Failed, Here, OpEnd, Side, SoFar, Tried, Way, What, Why as Over},
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Share, Sys, TakeError};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, Node, ObjectL};
use carrick_wire::{must, stop};
use core::mem::replace;

/// One end of a socket that programs have operations at, for its [`Side`]. A connection has two, one to receive and one to send.
pub struct NetEnd<S: Sys> {
    face: Face<S>,
    does: Does<S>,
}
enum Does<S: Sys> {
    /// It knows which connection that is. The socket's next one has other sides.
    Receives(OneLife<S>),
    Sends(OneLife<S>),
    /// All accepts here share the change up to which somebody has looked and found nobody. **It only grows.** Without it, an accept would be told of
    /// somebody whom another one has just taken, and go round for nothing.
    Accepts(Locked<Seen, ObjectL, S>),
    Connects(OneLife<S>),
}
struct Seen(Change);
impl Law for Seen {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> NetEnd<S> {
    pub fn receives(end: &Connected<S>) -> Self {
        Self::of(end.face(), Does::Receives(end.own().clone()))
    }
    pub fn sends(end: &Connected<S>) -> Self {
        Self::of(end.face(), Does::Sends(end.own().clone()))
    }
    /// For a socket that listens.
    pub fn accepts(face: &Face<S>) -> Self {
        let seen = Locked::new(Seen(Change::default()));
        Self::of(face, Does::Accepts(seen))
    }
    /// For one connect. The socket's next one has another side.
    pub fn connects(face: &Face<S>, stands: &Stands<S>) -> Self {
        Self::of(face, Does::Connects(stands.connect()))
    }
    fn of(face: &Face<S>, does: Does<S>) -> Self {
        let face = face.clone();
        NetEnd { face, does }
    }
    /// What counts here. This is read before the look at the face, because nobody has both locks at once.
    fn wish<H: Level>(&self, at: &mut At<'_, H>) -> Wish {
        match &self.does {
            Does::Receives(connection) => connection.wish(Of::Readers),
            Does::Sends(connection) => connection.wish(Of::Writers),
            Does::Accepts(seen) => Wish::SomebodySince(seen.with(at, |Seen(change), _| *change)),
            Does::Connects(connect) => connect.an_answer(),
        }
    }
}
/// What an operation here brings along, and what it gets.
pub enum NetAsks<S: Sys> {
    /// It has let go of all that it had.
    Nothing,
    /// It says when it begins whether it wants what had come before a break, because that may come long after.
    Receives(Ref<Connected<S>>, BeforeABreak),
    Sends(Ref<Connected<S>>),
    Accepts(Ref<Listening<S>>, Ref<Comes<S>>),
    /// That accept is done, and [this](Comes::takes) has whoever has come.
    HasCome(Ref<Comes<S>>),
    /// While it goes on and once it's done: [this](Connects::takes) has the connection then.
    Connects(Ref<Connects<S>>),
}

impl<S: Sys> OpEnd<S> for NetEnd<S> {
    type Places = Node<Shows, ObjectL, S>;
    type Asks = NetAsks<S>;
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight {
        let wish = self.wish(at);
        self.face.looks(at).sight(wish)
    }
    fn enrols<H: Level, K: Kind<S>, W: Way<K, S, Self::Places>>(
        &self,
        at: &mut At<'_, H>,
        entry: &Ref<Entry<K, S>>,
        awaits: Awaits,
    ) {
        let wish = self.wish(at);
        self.face
            .enrol(at, entry, W::place, Waits::Until(wish, awaits))
    }
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &Self::Places) {
        self.face.withdraw(at, places)
    }
    fn audits(&self, idle: &mut AllIdle<'_, S>, places: &Self::Places) -> Result<(), Finding> {
        self.face.audit(idle, places)
    }
    fn a_part(&self) -> APart {
        match self.does {
            Does::Receives(_) => APart::IsEnough,
            Does::Sends(_) | Does::Accepts(_) | Does::Connects(_) => APart::IsNothing,
        }
    }
    fn tries(&self, here: &mut Here<'_, '_, S>, what: What<'_, S, NetAsks<S>>) -> Tried {
        match (&self.does, &*what.asks) {
            (Does::Receives(_), NetAsks::Receives(from, before)) => {
                if what.wants_nothing() {
                    let so_far = looks_for_bytes(&from.looks(here.at), *before);
                    return Tried { bytes: 0, so_far };
                }
                let to = &mut what.rest(here.space);
                let how = (Begins::New, *before, Takes::Them);
                let Moved { bytes, why } = from.reads(here.at, here.me, to, how, |_| None);
                let so_far = so_far(why, SoFar::NobodyIsThere);
                Tried { bytes, so_far }
            }
            (Does::Sends(_), NetAsks::Sends(to)) => {
                let from = &mut what.rest(here.space);
                let Moved { bytes, why } = to.writes(here.at, here.me, from, Begins::New, |_| None);
                let so_far = so_far(why, SoFar::ItsOwnSideIsOver);
                Tried { bytes, so_far }
            }
            (Does::Accepts(seen), NetAsks::Accepts(from, comes)) => {
                let so_far = match from.accepts_at_once(here.at) {
                    Ok(Ok(it)) => {
                        comes.gets(here.at, it);
                        SoFar::Done
                    }
                    Ok(Err(change)) => {
                        let change = if wrong!(AnAcceptOperationWaitsFromNowOn) {
                            self.face.looks(here.at).as_of
                        } else {
                            change
                        };
                        if !wrong!(AnAcceptForgetsThatNobodyCame) {
                            seen.with(here.at, |Seen(seen), _| *seen = change.max(*seen))
                        }
                        SoFar::NotYet
                    }
                    // It listens no more, or not yet. The others are never said to an accept that doesn't wait.
                    Err(
                        No::Stopped
                        | No::Already(_)
                        | No::NobodyListens
                        | No::Full
                        | No::Ended(_)
                        | No::OutOfMemory(_),
                    ) => SoFar::ItsOwnSideIsOver,
                };
                Tried { bytes: 0, so_far }
            }
            (Does::Connects(connect), NetAsks::Connects(_)) => {
                let so_far = match connect.shows_if_it_lasts(here.at).map(|face| face.phase) {
                    Some(Phase::Connecting) => SoFar::NotYet,
                    Some(Phase::Connected) => SoFar::Done,
                    // If the socket is in another connect by now, this one was refused.
                    Some(Phase::Refused) | None => SoFar::NobodyIsThere,
                    Some(Phase::New | Phase::Listens | Phase::Stopped) => SoFar::ItsOwnSideIsOver,
                };
                Tried { bytes: 0, so_far }
            }
            _ => stop("an operation is at a side of another kind"),
        }
    }
    fn is_left_by(&self, at: &mut At<'_, Drain>, asks: &mut NetAsks<S>, why: Over) {
        if wrong!(AnOverOneKeepsItsConnection) {
            return;
        }
        let asked = replace(asks, NetAsks::Nothing);
        match why {
            Over::Done => {
                *asks = match asked {
                    NetAsks::Accepts(_, comes) => NetAsks::HasCome(comes),
                    NetAsks::Connects(connects) => NetAsks::Connects(connects),
                    NetAsks::Receives(..)
                    | NetAsks::Sends(_)
                    | NetAsks::HasCome(_)
                    | NetAsks::Nothing => NetAsks::Nothing,
                }
            }
            Over::TheLastHandleHasGone => match asked {
                NetAsks::Sends(_) if wrong!(ASendIsCutOffInSilence) => {}
                NetAsks::Receives(end, _) | NetAsks::Sends(end) => {
                    if !wrong!(NobodySaysThatOneWasCutOff) {
                        end.breaks_off_when_it_goes(at)
                    }
                }
                NetAsks::Connects(connects) => connects.calls_off(at),
                NetAsks::Accepts(..) | NetAsks::HasCome(_) | NetAsks::Nothing => {}
            },
            Over::Cancelled
            | Over::NobodyIsThere
            | Over::Broken
            | Over::ItsOwnSideIsOver
            | Over::Failed(_) => match asked {
                // Now, and not once somebody is told: whoever listens there mustn't let it in any more.
                NetAsks::Connects(connects) => connects.calls_off(at),
                NetAsks::Receives(..)
                | NetAsks::Sends(_)
                | NetAsks::Accepts(..)
                | NetAsks::HasCome(_)
                | NetAsks::Nothing => {}
            },
        }
    }
    /// The side keeps nothing open, so there is nothing to close. Whoever has the socket's own count lets that go in
    /// [`a_connection_closes`].
    fn closes(&self, _: &mut At<'_, Drain>) {}
}
/// What the end of a try means. `over` is what "no more in this direction" says to this one.
fn so_far(why: Why, over: SoFar) -> SoFar {
    match why {
        Why::Done => SoFar::Done,
        Why::WouldWait => SoFar::NotYet,
        Why::Ended => over,
        Why::Broken => SoFar::Broken,
        Why::NoPage | Why::Stopped(StreamEnd::NoMemory) => SoFar::Failed(Failed::NoMemory),
        Why::Stopped(StreamEnd::Ended(_)) => SoFar::IsKilled,
        Why::Stopped(StreamEnd::Fault | StreamEnd::Host(_)) => SoFar::Failed(Failed::Fault),
        // Only whoever may wait pauses, or is sent away.
        Why::Pause | Why::Closed => stop("a try that mustn't wait has waited"),
    }
}
/// The try of a receive of 0 bytes. It takes none, and is over once some are there. So several may end on the same byte.
fn looks_for_bytes(shows: &Shows, before: BeforeABreak) -> SoFar {
    let is_broken = shows.comes == Direction::Broken;
    if is_broken && before == BeforeABreak::AreLost && !wrong!(ALookFindsLostBytes) {
        SoFar::Broken
    } else if shows.bytes == There::Something {
        SoFar::Done
    } else if is_broken && !shows.reads_no_more && !wrong!(ALookTakesABreakForTheEnd) {
        SoFar::Broken
    } else if shows.reads_to_an_end() {
        SoFar::NobodyIsThere
    } else {
        SoFar::NotYet
    }
}

// ---- what an accept gets ------------------------------------------------------------------------

/// Where these come from.
pub struct Brought<S: Sys> {
    comes: Pool<Comes<S>>,
    connects: Pool<Connects<S>>,
}
impl<S: Sys> Default for Brought<S> {
    fn default() -> Self {
        Brought {
            comes: Pool::new::<S>(),
            connects: Pool::new::<S>(),
        }
    }
}
/// Somebody whom an accept has let in, and the port of this connection. Whoever has it [closes](super::Claim::closes) that, after the connection.
pub struct HasCome<S: Sys> {
    pub it: Accepted<S>,
    pub claim: ItsClaim<S>,
}
/// The place for whoever an accept lets in, with the room for the port. It's there before the operation begins, and counts for the program that wants
/// to accept.
pub struct Comes<S: Sys> {
    place: Locked<Place<S>, ObjectL, S>,
    net: Ref<Net<S>>,
    /// What the port lets pass.
    lets: Lets,
    _share: Share<S>,
}
enum Place<S: Sys> {
    Free(Room<Its<S>, S>),
    HasCome(HasCome<S>),
    /// Somebody has taken it, or is about to.
    Gone,
}
impl<S: Sys> Law for Place<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Bare: a length in bytes.
fn counts(bytes: usize) -> usize {
    if wrong!(AnOperationsPlaceCountsForNobody) {
        0
    } else {
        bytes
    }
}
impl<S: Sys> Brought<S> {
    pub fn comes<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        net: &Ref<Net<S>>,
        lets: Lets,
        by: &Ref<Purse<S>>,
    ) -> Result<Ref<Comes<S>>, TakeError> {
        let comes = Comes {
            place: Locked::new(Place::Free(Room::new(at, by)?)),
            net: net.clone(),
            lets,
            _share: Purse::also(by, counts(size_of::<Comes<S>>())),
        };
        Ref::new(at, &self.comes, comes)
    }
    /// For a connect that hasn't begun.
    pub fn connects<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        by: &Ref<Purse<S>>,
    ) -> Result<Ref<Connects<S>>, TakeError> {
        let connects = Connects {
            stands: Locked::new(Standing(None)),
            _share: Purse::also(by, counts(size_of::<Connects<S>>())),
        };
        Ref::new(at, &self.connects, connects)
    }
}
impl<S: Sys> Comes<S> {
    /// Its port is taken from here on. The accept still has the listener, so the port was never free.
    fn gets<H: Level>(&self, at: &mut At<'_, H>, it: Accepted<S>) {
        let place = self.place.with(at, |place, _| replace(place, Place::Gone));
        let Place::Free(room) = place else {
            stop("an accept lets one in, once")
        };
        let Who { to, .. } = it.who;
        let ours = must(Ours::new(to.ip).ok(), "somebody listened there");
        let claim = Net::accepted(&self.net, at, (ours, to.port), self.lets, room);
        let has_come = Place::HasCome(HasCome { it, claim });
        drop(self.place.with(at, |place, _| replace(place, has_come)))
    }
    /// For whoever hears that the accept is done. Somebody is there, once.
    pub fn takes<H: Level>(&self, at: &mut At<'_, H>) -> Option<HasCome<S>> {
        match self.place.with(at, |place, _| replace(place, Place::Gone)) {
            Place::HasCome(it) => Some(it),
            Place::Free(_) | Place::Gone => None,
        }
    }
}
impl<S: Sys> Pooled for Comes<S> {
    /// Nobody has taken whoever has come, and nobody will. That one hears a break, as in the queue of a listener that ends.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if wrong!(AConnectionIsLostWithItsAccept) {
            return;
        }
        if let Some(HasCome { it, claim }) = self.takes(at) {
            it.end.breaks_off_when_it_goes(at);
            drop(claim.closes(at))
        }
    }
}

// ---- what a connect has -------------------------------------------------------------------------

/// A connect that goes on after its call: where it stands, and then its connection. Until somebody takes that out, it belongs to the operation.
pub struct Connects<S: Sys> {
    stands: Locked<Standing<S>, ObjectL, S>,
    _share: Share<S>,
}
struct Standing<S: Sys>(Option<Stands<S>>);
impl<S: Sys> Law for Standing<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Connects<S> {
    /// What the call's own try has come to. From now on this gives it up, if nobody takes the connection.
    pub fn stands<H: Level>(&self, at: &mut At<'_, H>, stands: Stands<S>) {
        drop(self.now_has(at, Some(stands)))
    }
    /// For whoever hears that the connect is done. The connection is there, once.
    pub fn takes<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Connected<S>>> {
        self.now_has(at, None).map(Stands::end)
    }
    fn now_has<H: Level>(
        &self,
        at: &mut At<'_, H>,
        stands: Option<Stands<S>>,
    ) -> Option<Stands<S>> {
        self.stands.with(at, |its, _| replace(&mut its.0, stands))
    }
    fn calls_off(&self, at: &mut At<'_, Drain>) {
        if let Some(stands) = self.now_has(at, None) {
            stands.calls_off(at)
        }
    }
}
impl<S: Sys> Pooled for Connects<S> {
    /// Its program has gone, perhaps, and another one still has the socket.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if !wrong!(AConnectIsLostAtTheDoor) {
            self.calls_off(at)
        }
    }
}

// ---- the last handle ----------------------------------------------------------------------------

/// The last handle of a connected socket goes, with its sides and its own count on the connection. Each operation there ends, and if that cuts off
/// one, the connection breaks. Each call that still waits comes back.
///
/// The sides hear of it first. So whoever is woken by the face finds that the handle has gone.
pub fn a_connection_closes<S: Sys, E: OpEnd<S>>(
    at: &mut At<'_, Drain>,
    sides: impl IntoIterator<Item = Ref<Side<S, E>>>,
    end: Ref<Connected<S>>,
) {
    for side in sides {
        Side::the_last_handle_goes(side, at)
    }
    end.ends_waits(at)
}
/// The same for a socket that listens. Its port is free when this returns.
pub fn a_listener_closes<S: Sys, E: OpEnd<S>>(
    at: &mut At<'_, Drain>,
    side: Option<Ref<Side<S, E>>>,
    listening: Ref<Listening<S>>,
) {
    if let Some(side) = side {
        Side::the_last_handle_goes(side, at)
    }
    listening.ends_waits(at)
}
