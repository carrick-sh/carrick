//! Who waits for a connection, and who waits for somebody to accept it: a sketch, before the code (`NETWORK.md`, piece N4).
//!
//! **One short lock has the queue and the door,** and each change is one hold of it. Whoever takes a client out of one of the two has it alone from then
//! on, and tells it what has become of it. So each client hears of one end.
//!
//! **Nobody stands at the door while there is room.** That is so whenever the lock opens, and its [`Law`] looks. So whoever makes room lets somebody in, in
//! the same hold, and a queue that gets longer does so bit by bit.
//!
//! **What a face shows comes after that hold,** because whoever has one short lock takes no other. So the queue counts its changes, and a face drops what is
//! older than what it has. An accept that finds nothing waits for something newer than what it has looked at. The queue also counts who came: an
//! older word that a face drops may be the only one that says so.
//!
//! **A listener leaves the table of ports first, and is over after that.** So whoever finds that it's over looks in the table once more, and doesn't find
//! the same one again.
//!
//! **The claim on the port is what ends a listener.** Whoever takes it out ends it, and there is only one.
//!
//! What this leaves out: the bytes, and what a close does with those that nobody has read. Who waits with an operation and without a thread. A listener that
//! stops and begins again. A connect that searches for a port of its own. What counts for whom, and memory that runs out. A close from a place that can't
//! pause: here whoever ends a listener goes on with the rest itself.
use super::{
    ports::{self, Network},
    wrong,
};
use carrick_kernel::lookout::{There, Times};
use carrick_mem::{Map, Pool, Pooled, Ref, Sys, TakeError, Vacant};
use carrick_net::{Ours, Port};
use carrick_sync::{
    At, ChangeL, Current, Drain, Ended, Gate, InRounds, Law, Level, Locked, MayAllocate,
    MayWaitForever, Mutex, ObjectL, OnlyLooks, PositionL, Rounds, State, Until, Watch,
};
use std::num::NonZeroU32;

/// A client's number. Whoever came later has a higher one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nr(u64);
/// How often a queue has changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change(u64);

// ---- What a socket shows ------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    New,
    Listens,
    /// It has listened, and is over.
    Stopped,
    /// It stands at the door, or nobody has said yet that it's in.
    Connecting,
    Connected,
    /// Nobody listens there.
    Refused,
}
/// What the other side did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Open,
    Ended,
    Broken,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shows {
    pub phase: Phase,
    /// Of both directions, because nothing here tells them apart.
    pub comes: Direction,
    /// Something to read, or somebody to accept.
    pub there: There,
    /// How often something has come. An end is something too.
    pub came: Times,
    /// How often there was news for whoever wants to send: it's connected, or that will never be.
    pub room: Times,
    /// Of a listener: which change of its queue this is from.
    pub as_of: Change,
}
/// Until when somebody waits at a face.
#[derive(Clone, Copy, Debug)]
pub enum Awaits {
    /// A connect is through, or refused.
    AnAnswer,
    /// There is somebody to accept, or never will be, and that is newer than this change.
    SomethingSince(Change),
    /// Something came more often than so, or there was other news more often.
    News { came: Times, room: Times },
}
impl State for Shows {
    type Shared = Rounds;
    type Want = Awaits;
    type Got = Shows;
    const NAME: &'static str = "what a socket shows";
    fn ready(&self, _: &Rounds, awaits: &Awaits) -> bool {
        match *awaits {
            Awaits::AnAnswer => self.phase != Phase::Connecting,
            Awaits::SomethingSince(change) => {
                let something = self.there == There::Something || self.phase == Phase::Stopped;
                something && self.as_of > change
            }
            Awaits::News { came, room } => self.came > came || self.room > room,
        }
    }
    fn take(&mut self, _: &Rounds, _: &Awaits) -> Shows {
        *self
    }
}
impl InRounds for Shows {
    const A_PORTION: usize = 1;
}
impl OnlyLooks for Shows {}

/// It has a reference to nobody.
pub struct Face<S: Sys>(Gate<Shows, ObjectL, S>);
impl<S: Sys> Pooled for Face<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Default for Face<S> {
    /// Of a new socket.
    fn default() -> Self {
        Face(Gate::new(Shows {
            phase: Phase::New,
            comes: Direction::Open,
            there: There::Nothing,
            came: Times::NEVER,
            room: Times::NEVER,
            as_of: Change::default(),
        }))
    }
}
impl<S: Sys> Face<S> {
    pub fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Shows {
        self.0.reads(at)
    }
    /// For somebody who takes nothing, such as `epoll`.
    pub fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        awaits: Awaits,
    ) -> Watch<'a, Shows, ObjectL, S> {
        Watch::new(&self.0, me, awaits)
    }
    fn changes<H: MayAllocate>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut Shows)) {
        let round = self.0.changes(at, f);
        self.0.goes_on(at, round)
    }
    fn begins_to_connect<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.changes(at, |it| it.phase = Phase::Connecting)
    }
    /// Saying it twice changes nothing, and neither does saying it late.
    fn is_connected<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.changes(at, |it| {
            if wrong!(ALateWordMakesItWhole) {
                it.comes = Direction::Open
            }
            if it.phase == Phase::Connecting {
                it.phase = Phase::Connected;
                if !wrong!(ToBeConnectedIsNoNews) {
                    it.room.once_more()
                }
            }
        })
    }
    /// It isn't connected, and the socket may try once more.
    fn is_not_in<H: MayAllocate>(&self, at: &mut At<'_, H>, phase: Phase) {
        self.changes(at, |it| {
            it.phase = phase;
            it.came.once_more();
            it.room.once_more()
        })
    }
    /// The other side has gone. What has happened first stays. Nobody may have told it yet that it was in, so this says it too.
    fn is_over<H: MayAllocate>(&self, at: &mut At<'_, H>, how: Direction) {
        self.changes(at, |it| {
            if it.phase == Phase::Connecting {
                it.phase = Phase::Connected
            }
            if it.comes == Direction::Open {
                it.comes = how;
                it.came.once_more();
                it.room.once_more()
            }
        })
    }
    /// Something to read.
    pub fn gets<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.changes(at, |it| {
            assert!(
                it.phase == Phase::Connected,
                "a client gets bytes before it is connected"
            );
            it.there = There::Something;
            it.came.once_more()
        })
    }
}

// ---- A connection -------------------------------------------------------------------------------

/// Both ends of one. Whoever connects makes it, whole.
pub struct Way<S: Sys> {
    pub client: Ref<Face<S>>,
    pub server: Ref<Face<S>>,
}
impl<S: Sys> Pooled for Way<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// What an accept gives.
pub struct Accepted<S: Sys>(pub Ref<Way<S>>);
impl<S: Sys> Accepted<S> {
    pub fn sends<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        self.0.client.gets(at)
    }
    /// Cleanly.
    pub fn closes<H: MayAllocate>(self, at: &mut At<'_, H>) {
        self.0.client.is_over(at, Direction::Ended)
    }
}

// ---- The queue and the door ---------------------------------------------------------------------

/// How many may wait in a queue. At least one, or nobody would ever come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Most(NonZeroU32);
impl Most {
    /// Bare: a count of connections.
    pub const fn new(most: u32) -> Option<Most> {
        match NonZeroU32::new(most) {
            Some(most) => Some(Most(most)),
            None => None,
        }
    }
    /// A portion more, and no more than `all`.
    fn grows_to(self, all: Most) -> Most {
        Most(self.0.saturating_add(A_PORTION)).min(all)
    }
}
/// What a client wants if the queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfFull {
    /// To hear that.
    SaysSo,
    /// To wait at the door.
    ToTheDoor,
}
/// So many clients one hold lets in, or ends. One, so that something can come between any two.
const A_PORTION: u32 = 1;
/// A client's place. It comes before the hold, and goes with the client from the door into the queue.
pub type Room<S> = Vacant<Nr, Ref<Way<S>>, S>;
/// Somebody who has left the queue or the door. Whoever took it out drops it after the hold.
type Out<S> = (Room<S>, Ref<Way<S>>);

struct Queue<S: Sys> {
    queue: Map<Nr, Ref<Way<S>>, S>,
    /// Bare: how many are in the queue.
    len: u32,
    door: Map<Nr, Ref<Way<S>>, S>,
    most: Most,
    next: Nr,
    is_over: bool,
    change: Change,
    came: Times,
}
impl<S: Sys> Law for Queue<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {
        let waits = !self.is_over && self.door.first().is_some();
        assert!(
            !waits || !self.has_room(),
            "somebody stands at the door, and there is room"
        )
    }
}
/// What a hold of the queue leaves for the listener's face.
#[derive(Clone, Copy)]
struct Leaves {
    there: There,
    came: Times,
    is_over: bool,
    change: Change,
}
/// Where a client came to.
enum CameTo {
    TheQueue(Leaves),
    TheDoor,
}
/// Why it came nowhere.
enum NoWay {
    Full,
    Over,
}
impl<S: Sys> Queue<S> {
    fn has_room(&self) -> bool {
        self.len < self.most.0.get()
    }
    fn leaves(&mut self) -> Leaves {
        self.change.0 += 1;
        Leaves {
            there: There::from(self.queue.first().is_some()),
            came: self.came,
            is_over: self.is_over,
            change: self.change,
        }
    }
    fn lines_up(&mut self, nr: Nr, (room, way): Out<S>) {
        self.queue.insert(room, nr, way);
        self.len += 1;
        self.came.once_more()
    }
    /// The first one from the door, if there is room. After the end nobody is let in: whoever still stands at the door hears that nobody listens.
    fn lets_one_in(&mut self) -> Option<Ref<Way<S>>> {
        let is_over = self.is_over && !wrong!(ALongerQueueOutlivesItsListener);
        if is_over || !self.has_room() {
            return None;
        }
        let nr = *self.door.first()?.0;
        let out = self.door.take(&nr)?;
        let way = out.1.clone();
        self.lines_up(nr, out);
        Some(way)
    }
    fn first_of_the_queue(&mut self) -> Option<Out<S>> {
        let nr = *self.queue.first()?.0;
        self.len -= 1;
        self.queue.take(&nr)
    }
    fn first_of_the_door(&mut self) -> Option<Out<S>> {
        let nr = *self.door.first()?.0;
        self.door.take(&nr)
    }
}

// ---- A listener ---------------------------------------------------------------------------------

pub type Claim<S> = ports::Claim<Ref<Listener<S>>, S>;
pub type Net<S> = Network<Ref<Listener<S>>, S>;

/// What a close means for those who sleep in an accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    /// Nothing. The listener goes on until the last of them has gone, as on Linux.
    LetsThemWait,
    /// Their waits end, and so does the listener, as on Windows. Only the close of the last handle says this: as long as there is another one, an accept goes
    /// on *(Windows Server 2025, for a receive)*.
    EndsTheWaits,
}
/// Who still has the listener: each handle, and each call that is in it.
struct Users<S: Sys> {
    /// Bare: a count of users.
    users: u32,
    claim: Option<Claim<S>>,
}
impl<S: Sys> Law for Users<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Why somebody has no connection.
#[derive(Debug)]
pub enum No {
    NobodyListens,
    Full,
    /// Said to an accept: this socket doesn't listen any more.
    Stopped,
    Ended(Ended),
}
impl From<Ended> for No {
    fn from(why: Ended) -> Self {
        No::Ended(why)
    }
}
pub struct Listener<S: Sys> {
    queue: Locked<Queue<S>, ObjectL, S>,
    /// The socket's own, from before it has listened. So whoever watches it goes on with that.
    face: Ref<Face<S>>,
    /// Only the first of those who accept sleeps at the face.
    line: Mutex<(), PositionL, S>,
    users: Locked<Users<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Listener<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let is_empty = self.queue.with(at, |it, _| {
            it.queue.first().is_none() && it.door.first().is_none()
        });
        assert!(is_empty, "a client is neither accepted nor told of the end")
    }
}
/// Where a client has come to a listener.
pub struct Stands<S: Sys> {
    listener: Ref<Listener<S>>,
    nr: Nr,
    way: Ref<Way<S>>,
}
/// Where somebody stood who has given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stood {
    /// Nobody ever hears of it.
    AtTheDoor,
    /// It was let in before, or the listener has ended.
    NotThere,
}
/// Where somebody was as the listener ended.
enum Was {
    InTheQueue,
    AtTheDoor,
}
impl Was {
    /// **The one place that says who hears what,** because real Linux decides it.
    fn hears<S: Sys, H: MayAllocate>(self, at: &mut At<'_, H>, client: &Face<S>) {
        match self {
            Was::AtTheDoor if !wrong!(TheDoorHearsABreak) => client.is_not_in(at, Phase::Refused),
            Was::AtTheDoor | Was::InTheQueue => client.is_over(at, Direction::Broken),
        }
    }
}
enum Took<S: Sys> {
    One(Accepted<S>),
    /// There was nobody, after this change.
    Nobody(Change),
}
impl<S: Sys> Listener<S> {
    /// A socket with this face and this claim listens from now on. It has one user: whoever calls this.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        pool: &'static Pool<Listener<S>>,
        face: &Ref<Face<S>>,
        most: Most,
    ) -> Result<Ref<Self>, TakeError> {
        let queue = Queue {
            queue: Map::new(),
            len: 0,
            door: Map::new(),
            most,
            next: Nr::default(),
            is_over: false,
            change: Change::default(),
            came: Times::NEVER,
        };
        let listener = Listener {
            queue: Locked::new(queue),
            face: face.clone(),
            line: Mutex::new(()),
            users: Locked::new(Users {
                users: 1,
                claim: None,
            }),
        };
        Ref::new(at, pool, listener)
    }
    /// Its claim is in the table already.
    pub fn begins<H: MayAllocate>(&self, at: &mut At<'_, H>, claim: Claim<S>) {
        self.users.with(at, |it, _| it.claim = Some(claim));
        let leaves = self.queue.with(at, |it, _| it.leaves());
        self.shows(at, leaves)
    }
    fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, leaves: Leaves) {
        if wrong!(AListenerHasAFaceOfItsOwn) {
            return;
        }
        self.face.changes(at, |it| {
            if it.as_of > leaves.change && !wrong!(AnOlderQueueIsShown) {
                return;
            }
            it.came = it.came.max(leaves.came);
            it.as_of = leaves.change;
            it.there = leaves.there;
            it.phase = if leaves.is_over {
                Phase::Stopped
            } else {
                Phase::Listens
            }
        })
    }
    /// Does its face say what the queue has? For the end of a scenario.
    pub fn says_what_is_there<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        let there = (self.queue).with(at, |it, _| There::from(it.queue.first().is_some()));
        self.face.looks(at).there == there
    }

    // ---- who connects ----

    fn comes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        way: &Ref<Way<S>>,
        room: &mut Option<Room<S>>,
        if_full: IfFull,
    ) -> Result<(Nr, CameTo), NoWay> {
        self.queue.with(at, |it, _| {
            if it.is_over && !wrong!(AListenerTakesOneMore) {
                return Err(NoWay::Over);
            }
            let has_room = it.has_room();
            let goes_away = if_full == IfFull::SaysSo || wrong!(NobodyMayWaitAtTheDoor);
            if !has_room && goes_away {
                return Err(NoWay::Full);
            }
            let room = room.take().expect("a client comes to one place");
            let nr = it.next;
            it.next.0 += 1;
            let came_to = if has_room {
                it.lines_up(nr, (room, way.clone()));
                CameTo::TheQueue(it.leaves())
            } else {
                it.door.insert(room, nr, way.clone());
                CameTo::TheDoor
            };
            Ok((nr, came_to))
        })
    }
    /// It never sleeps. Whoever wants to know how it ends waits at its own face.
    pub fn connects<H: MayAllocate>(
        net: &Net<S>,
        at: &mut At<'_, H>,
        to: (Ours, Port),
        way: &Ref<Way<S>>,
        (room, if_full): (Room<S>, IfFull),
    ) -> Result<Stands<S>, No> {
        way.client.begins_to_connect(at);
        let mut room = Some(room);
        loop {
            let Some(listener) = net.who_listens(at, to) else {
                break;
            };
            match listener.comes(at, way, &mut room, if_full) {
                Ok((nr, came_to)) => {
                    if let CameTo::TheQueue(leaves) = came_to {
                        way.client.is_connected(at);
                        listener.shows(at, leaves)
                    }
                    let way = way.clone();
                    return Ok(Stands { listener, nr, way });
                }
                Err(NoWay::Full) => {
                    way.client.is_not_in(at, Phase::New);
                    return Err(No::Full);
                }
                Err(NoWay::Over) if wrong!(AConnectLooksOnlyOnce) => break,
                // It has left the table since. Each time round, another listener has ended.
                Err(NoWay::Over) => {}
            }
        }
        way.client.is_not_in(at, Phase::Refused);
        Err(No::NobodyListens)
    }

    // ---- who accepts ----

    /// The first one from the queue. It lets in the next one from the door, in the same hold.
    fn takes<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Took<S>, No> {
        let took = self.queue.with(at, |it, _| {
            if it.is_over {
                return Err(No::Stopped);
            }
            let Some(out) = it.first_of_the_queue() else {
                return Ok(Err(it.change));
            };
            let let_in = if wrong!(AnAcceptLetsNobodyIn) {
                None
            } else {
                it.lets_one_in()
            };
            let mut leaves = it.leaves();
            if wrong!(AnAcceptDoesntSayWhoCame) {
                leaves.came = Times::NEVER
            }
            Ok(Ok((out, let_in, leaves)))
        })?;
        let ((_room, way), let_in, leaves) = match took {
            Ok(all) => all,
            Err(change) => return Ok(Took::Nobody(change)),
        };
        // Nobody else may have told its client yet, and from here on that one can get bytes.
        if !wrong!(AnAcceptDoesntTellItsClient) {
            way.client.is_connected(at)
        }
        if let Some(let_in) = let_in {
            let_in.client.is_connected(at)
        }
        self.shows(at, leaves);
        Ok(Took::One(Accepted(way)))
    }
    /// Sleeps until there is somebody. First come, first served, but whoever comes new looks before it lines up.
    pub fn accepts<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Accepted<S>, No> {
        if let Took::One(it) = self.takes(at)? {
            return Ok(it);
        }
        self.line.with(at, me, until, |(), at| {
            loop {
                let change = match self.takes(at)? {
                    Took::One(it) => return Ok(it),
                    Took::Nobody(change) => change,
                };
                let change = if wrong!(AnAcceptWaitsFromNowOn) {
                    self.face.looks(at).as_of
                } else {
                    change
                };
                (self.face.0).wait(at, me, Awaits::SomethingSince(change), until)?;
            }
        })?
    }
    /// If nobody is there, it says so.
    pub fn accepts_at_once<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<Option<Accepted<S>>, No> {
        Ok(match self.takes(at)? {
            Took::One(it) => Some(it),
            Took::Nobody(_) => None,
        })
    }

    // ---- a listen that comes again ----

    /// The queue has another length from now on. Those who are in it stay, also if there are more now.
    ///
    /// A longer one grows a portion in each hold, and lets in as many. So there is never room while somebody stands at the door.
    pub fn has_room_for<H: MayAllocate>(&self, at: &mut At<'_, H>, most: Most) {
        loop {
            let (let_in, leaves, is_done) = self.queue.with(at, |it, _| {
                let nobody_waits = it.door.first().is_none();
                it.most = if nobody_waits || most < it.most || wrong!(AllTheRoomComesAtOnce) {
                    most
                } else {
                    it.most.grows_to(most)
                };
                let let_in = it.lets_one_in();
                (let_in, it.leaves(), it.most == most || it.is_over)
            });
            if let Some(let_in) = let_in {
                let_in.client.is_connected(at)
            }
            self.shows(at, leaves);
            if is_done {
                return;
            }
            S::pauses_in_a_wait(&mut at.lend::<ChangeL>())
        }
    }

    // ---- how it ends ----

    /// One more handle, or a call that is in it.
    pub fn has_one_more<H: Level>(&self, at: &mut At<'_, H>) {
        self.users.with(at, |it, _| it.users += 1)
    }
    /// One goes. When this returns and it has ended the listener, the port is free, and each client has heard of it.
    pub fn goes<H: MayAllocate>(&self, at: &mut At<'_, H>, close: Close) {
        let claim = self.users.with(at, |it, _| {
            it.users -= 1;
            let was_last = it.users == 0 && !wrong!(OnlyACloseEndsIt);
            let ends_it = close == Close::EndsTheWaits && !wrong!(ACloseLeavesThemAsleep);
            if was_last || ends_it {
                it.claim.take()
            } else {
                None
            }
        });
        if let Some(claim) = claim {
            self.ends(at, claim)
        }
    }
    fn ends<H: MayAllocate>(&self, at: &mut At<'_, H>, claim: Claim<S>) {
        drop(claim.closes(at));
        let leaves = self.queue.with(at, |it, _| {
            it.is_over = true;
            it.came.once_more();
            it.leaves()
        });
        self.shows(at, leaves);
        loop {
            let out = self.queue.with(at, |it, _| {
                let first = it.first_of_the_queue().map(|out| (Was::InTheQueue, out));
                first.or_else(|| it.first_of_the_door().map(|out| (Was::AtTheDoor, out)))
            });
            let Some((was, (_room, way))) = out else {
                return;
            };
            was.hears(at, &way.client);
            if wrong!(TheRestIsForgotten) {
                return;
            }
            S::pauses_in_a_wait(&mut at.lend::<ChangeL>())
        }
    }
}
impl<S: Sys> Stands<S> {
    /// Sleeps until somebody has let it in or said no. Whatever else ends the wait, it stands where it stood.
    pub fn waits<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Shows, Ended> {
        let client = &self.way.client;
        let ended = client.0.wait(at, me, Awaits::AnAnswer, until);
        if ended.is_err() && wrong!(ASignalTakesItAway) {
            (self.listener.queue).with(at, |it, _| it.door.take(&self.nr));
        }
        ended
    }
    /// The client closes its socket. At the door it takes itself out. If it isn't there any more, it is an ordinary close.
    pub fn gives_up<H: MayAllocate>(self, at: &mut At<'_, H>) -> Stood {
        let (out, stood) = self.listener.queue.with(at, |it, _| {
            if wrong!(WhoGaveUpStaysAtTheDoor) && it.door.get(&self.nr).is_some() {
                return (None, Stood::AtTheDoor);
            }
            match it.door.take(&self.nr) {
                Some(out) => (Some(out), Stood::AtTheDoor),
                None => (None, Stood::NotThere),
            }
        });
        drop(out);
        if stood == Stood::NotThere {
            self.way.server.is_over(at, Direction::Ended)
        }
        stood
    }
}
