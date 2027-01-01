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
//! **Whoever takes the listener out of its socket ends it,** and there is only one.
//!
//! **Its end can't pause, because a close can't.** So it does the first part, and its thread has the rest: [`NextPart`]. That is how a pipe's end goes, and
//! the kernel finishes it before the thread's next long sleep, and before its call goes back.
//!
//! **A socket that begins again gets a new listener.** Nobody from before is in there. Its queue counts on from what the face says, or the face would take
//! each word for an old one.
//!
//! **One hold of its face decides what a socket becomes.** Of two connects, or a connect and a `listen`, one hears that it's too late.
//!
//! **An end that was never let in goes in silence,** on both sides. The client's socket may be in its next connect by then.
//!
//! What this leaves out: the bytes, and what a close does with those that nobody has read. Who waits with an operation and without a thread. A connect that
//! searches for a port of its own. What counts for whom, and memory that runs out. The close of a connection from a place that can't pause.
use super::{
    ports::{self, Lets, Network},
    wrong,
};
use carrick_kernel::lookout::{There, Times};
use carrick_mem::{Map, Pool, Pooled, Ref, Sys, TakeError, Vacant};
use carrick_net::{Ours, Port};
use carrick_sync::{
    At, ChangeL, Current, Drain, Ended, Errand, Gate, InRounds, Keep, Law, Level, Locked,
    MayAllocate, MayWaitForever, Mutex, NameL, NextPart, ObjectL, OnlyLooks, PositionL, Round,
    Rounds, State, Until, Watch,
};
use loom::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::{mem::offset_of, num::NonZeroU32, ptr::NonNull};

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
    /// Nobody has this socket any more.
    pub has_gone: bool,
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
impl Shows {
    /// It isn't connected, and the socket may try once more.
    fn is_not_in(&mut self, phase: Phase) {
        self.phase = phase;
        if !wrong!(ARefusalIsNoNews) {
            self.came.once_more();
            self.room.once_more()
        }
    }
    /// The other side has gone. What has happened first stays. Nobody may have told it yet that it was in, so this says it too.
    fn is_over(&mut self, how: Direction) {
        if self.phase == Phase::Connecting && !wrong!(ABreakDoesntSayItWasIn) {
            self.phase = Phase::Connected
        }
        if self.comes == Direction::Open {
            self.comes = how;
            if !wrong!(ABreakIsNoNews) {
                self.came.once_more();
                self.room.once_more()
            }
        }
    }
    /// What the queue has left, if nothing newer stands here.
    fn hears(&mut self, leaves: Leaves) {
        if self.as_of > leaves.change && !wrong!(AnOlderQueueIsShown) {
            return;
        }
        self.came = self.came.max(leaves.came);
        self.as_of = leaves.change;
        self.there = leaves.there;
        self.phase = if leaves.is_over {
            Phase::Stopped
        } else {
            Phase::Listens
        }
    }
}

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
            has_gone: false,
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
    /// Some of those who wait may not have heard of it yet.
    fn says<H: Level>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut Shows)) -> Round {
        self.0.changes(at, |it| {
            f(it);
            let is_over = it.comes != Direction::Open;
            assert!(
                !is_over || it.phase != Phase::Connecting,
                "a connection is over, and its socket still connects"
            )
        })
    }
    fn changes<H: MayAllocate>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut Shows)) {
        let round = self.says(at, f);
        self.0.goes_on(at, round)
    }
    /// **The one hold that decides what a socket becomes.** Only one that is nothing yet, or not any more, begins to connect or to listen. It says what it has
    /// shown before.
    fn begins<H: MayAllocate>(&self, at: &mut At<'_, H>, phase: Phase) -> Result<Shows, No> {
        let mut before = Err(No::Already);
        self.changes(at, |it| {
            let may = match it.phase {
                Phase::New | Phase::Refused => true,
                // Whether Linux also lets it connect, nobody has asked yet.
                Phase::Stopped => phase == Phase::Listens,
                Phase::Listens | Phase::Connecting | Phase::Connected => false,
            };
            if may || wrong!(ASocketBeginsTwice) {
                before = Ok(*it);
                // The end of its last try may have come just before this one begins.
                let is_as_new = it.comes == Direction::Open && !it.has_gone;
                assert!(
                    is_as_new || phase != Phase::Connecting || !may,
                    "an old end speaks at the face of the next connect"
                );
                it.phase = phase
            }
        });
        before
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
    fn is_not_in<H: MayAllocate>(&self, at: &mut At<'_, H>, phase: Phase) {
        self.changes(at, |it| it.is_not_in(phase))
    }
    fn is_over<H: MayAllocate>(&self, at: &mut At<'_, H>, how: Direction) {
        self.changes(at, |it| it.is_over(how))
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
    /// It was let in, whatever came then. **The client's face can't say that later:** after a refusal it may be in its next connect.
    ///
    /// It changes in the hold of the queue, and whoever asks has that hold too.
    pub was_in: AtomicBool,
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
        way.was_in.store(true, Relaxed);
        self.queue.insert(room, nr, way);
        self.len += 1;
        self.came.once_more()
    }
    /// The first one from the door, if there is room.
    fn lets_one_in(&mut self) -> Option<Ref<Way<S>>> {
        if !self.has_room() {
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
/// What becomes of a socket's port when it stops listening. Linux 6.12 does both, asked once on x86-64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItsPort {
    /// As on Linux if the program has named the port.
    Stays,
    /// As on Linux if the system chose it. Somebody else may have it then, and the next `listen` brings another one.
    Goes,
}
/// Why somebody has no connection.
#[derive(Debug)]
pub enum No {
    NobodyListens,
    Full,
    /// This socket connects or listens already, or is connected.
    Already,
    /// Somebody else listens at its address.
    Taken,
    /// Said to an accept: this socket doesn't listen any more.
    Stopped,
    Ended(Ended),
}
impl From<Ended> for No {
    fn from(why: Ended) -> Self {
        No::Ended(why)
    }
}
/// A socket that listens, or has, or may soon.
pub struct Socket<S: Sys> {
    /// From its birth to its end. So whoever watches it from before it listens goes on with that.
    pub face: Ref<Face<S>>,
    /// Whoever changes what the socket is: one `listen` or stop at a time.
    becomes: Mutex<(), NameL, S>,
    has: Locked<Has<S>, ObjectL, S>,
}
struct Has<S: Sys> {
    /// Each handle, and each call that is in it. The last of them ends the socket.
    ///
    /// Bare: a count of users.
    users: u32,
    /// Whoever changes it has it out meanwhile, because the table has a short lock too. That one is a user, so the last one finds it here.
    claim: Option<Claim<S>>,
    /// Whoever takes it out ends it.
    listener: Option<Ref<Listener<S>>>,
}
impl<S: Sys> Law for Has<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Socket<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Socket<S> {
    /// It has one user: whoever calls this.
    pub fn new(face: Ref<Face<S>>) -> Self {
        Socket {
            face,
            becomes: Mutex::new(()),
            has: Locked::new(Has {
                users: 1,
                claim: None,
                listener: None,
            }),
        }
    }
    pub fn listener<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Listener<S>>> {
        self.has.with(at, |it, _| it.listener.clone())
    }
    /// It listens from now on, at the port that it has, or else at that of `new`. It doesn't yet, and `listener` has its face.
    pub fn listens<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        listener: &Ref<Listener<S>>,
        new: Option<Claim<S>>,
    ) -> Result<(), No> {
        self.becomes.with(at, me, Until::default(), |(), at| {
            let before = match self.face.begins(at, Phase::Listens) {
                Ok(before) => before,
                Err(why) => {
                    // A claim doesn't go by itself.
                    if let Some(new) = new
                        && !wrong!(ALateListenKeepsThePort)
                    {
                        drop(new.closes(at))
                    }
                    return Err(why);
                }
            };
            let old = self.has.with(at, |it, _| it.claim.take());
            let mut claim = old.or(new).expect("it has a port, or brings one");
            listener.queue.with(at, |it, _| {
                if !wrong!(ANewQueueCountsFromTheBeginning) {
                    it.change = before.as_of
                }
                if !wrong!(ANewQueueForgetsOlderNews) {
                    it.came = before.came
                }
            });
            let listens = claim.listens(at, listener.clone(), Lets::EVERYTHING);
            let is_there = listens.is_ok().then(|| listener.clone());
            self.has.with(at, |it, _| {
                (it.claim, it.listener) = (Some(claim), is_there)
            });
            if listens.is_err() {
                self.face.changes(at, |it| it.phase = before.phase);
                return Err(No::Taken);
            }
            let leaves = listener.queue.with(at, |it, _| it.leaves());
            listener.shows(at, leaves);
            Ok(())
        })?
    }
    /// It doesn't listen any more, and may begin again. Whoever calls this is a user.
    pub fn stops<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        port: ItsPort,
    ) -> Result<(), No> {
        self.becomes.with(at, me, Until::default(), |(), at| {
            let (claim, listener) =
                (self.has).with(at, |it, _| (it.claim.take(), it.listener.take()));
            let (Some(mut claim), Some(listener)) = (claim, listener) else {
                // Somebody has ended the socket meanwhile.
                return;
            };
            let in_table = match port {
                ItsPort::Goes => claim.closes(at),
                ItsPort::Stays => {
                    let in_table = claim.stops(at);
                    self.has.with(at, |it, _| it.claim = Some(claim));
                    in_table
                }
            };
            drop(in_table);
            if !wrong!(AStopForgetsItsQueue) {
                Listener::ends(listener, &mut at.lend())
            }
        })?;
        Ok(())
    }
    /// A call is in it from now on, until it [leaves](Self::leaves). It comes by a handle that is still there.
    pub fn enters<H: Level>(&self, at: &mut At<'_, H>) {
        if !wrong!(ACallIsNoUser) {
            self.has.with(at, |it, _| it.users += 1)
        }
    }
    pub fn leaves(&self, at: &mut At<'_, Drain>) {
        if !wrong!(ACallIsNoUser) {
            self.goes(at, Close::LetsThemWait)
        }
    }
    /// A user goes. Nothing can pause here. If this ends the listener, the port is free when it returns, and this thread has the rest: whoever waits there
    /// hears of it in parts.
    pub fn goes(&self, at: &mut At<'_, Drain>, close: Close) {
        let (claim, listener) = self.has.with(at, |it, _| {
            it.users -= 1;
            let was_last = it.users == 0 && !wrong!(OnlyACloseEndsIt);
            let ends_it = close == Close::EndsTheWaits && !wrong!(ACloseLeavesThemAsleep);
            if was_last || ends_it {
                (it.claim.take(), it.listener.take())
            } else {
                (None, None)
            }
        });
        if let Some(claim) = claim {
            drop(claim.closes(at))
        }
        if let Some(listener) = listener {
            Listener::ends(listener, at)
        }
    }
}

pub struct Listener<S: Sys> {
    queue: Locked<Queue<S>, ObjectL, S>,
    /// Its socket's.
    face: Ref<Face<S>>,
    /// Only the first of those who accept sleeps at the face.
    line: Mutex<(), PositionL, S>,
    rest: NextPart,
    /// For the rest of its end: the face that it has changed last, where some who wait haven't looked yet.
    told: Locked<Rest<S>, ObjectL, S>,
    /// The places that clients have left. **Only the sketch keeps them:** given back at once, each of them would meet all others in the heap, in every order.
    left: std::sync::Mutex<Vec<Room<S>>>,
}
struct Rest<S: Sys>(Option<Told<S>>);
struct Told<S: Sys> {
    face: Ref<Face<S>>,
    round: Round,
}
impl<S: Sys> Law for Rest<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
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
    fn hears(self, client: &mut Shows) {
        match self {
            Was::AtTheDoor if !wrong!(TheDoorHearsABreak) => client.is_not_in(Phase::Refused),
            Was::AtTheDoor | Was::InTheQueue => client.is_over(Direction::Broken),
        }
    }
}
enum Took<S: Sys> {
    One(Accepted<S>),
    /// There was nobody, after this change.
    Nobody(Change),
}
impl<S: Sys> Listener<S> {
    /// For a socket with this face.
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
            rest: NextPart::new(Self::goes_on),
            told: Locked::new(Rest(None)),
            left: Default::default(),
        };
        Ref::new(at, pool, listener)
    }
    fn is_left(&self, room: Room<S>) {
        self.left.lock().expect("nobody has panicked").push(room)
    }
    fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, leaves: Leaves) {
        self.face.changes(at, |it| it.hears(leaves))
    }
    /// Does its face say what the queue has? For the end of a scenario.
    pub fn says_what_is_there<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        let queue = (self.queue).with(at, |it, _| {
            (There::from(it.queue.first().is_some()), it.came)
        });
        let shows = self.face.looks(at);
        (shows.there, shows.came) == queue && shows.phase == Phase::Listens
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
        way.client.begins(at, Phase::Connecting)?;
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
        let ((room, way), let_in, leaves) = match took {
            Ok(all) => all,
            Err(change) => return Ok(Took::Nobody(change)),
        };
        self.is_left(room);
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
            let grown = self.queue.with(at, |it, _| {
                // Its last word was that it's over.
                if it.is_over && !wrong!(ALongerQueueOutlivesItsListener) {
                    return None;
                }
                let nobody_waits = it.door.first().is_none();
                it.most = if nobody_waits || most < it.most || wrong!(AllTheRoomComesAtOnce) {
                    most
                } else {
                    it.most.grows_to(most)
                };
                let let_in = it.lets_one_in();
                Some((let_in, it.leaves(), it.most == most))
            });
            let Some((let_in, leaves, is_done)) = grown else {
                return;
            };
            if let Some(let_in) = let_in {
                let_in.client.is_connected(at)
            }
            if !wrong!(ALongerQueueIsNoNews) {
                self.shows(at, leaves)
            }
            if is_done {
                return;
            }
            S::pauses_in_a_wait(&mut at.lend::<ChangeL>())
        }
    }

    // ---- how it ends ----

    /// Nobody comes in from now on. It has left the table of ports before this, and whoever calls this has taken it out of its socket.
    fn ends(this: Ref<Self>, at: &mut At<'_, Drain>) {
        let leaves = this.queue.with(at, |it, _| {
            it.is_over = true;
            if !wrong!(TheEndIsNoNews) {
                it.came.once_more()
            }
            it.leaves()
        });
        let face = this.face.clone();
        let round = face.says(at, |it| it.hears(leaves));
        Self::has_a_rest(this, at, Told { face, round })
    }
    /// The running thread goes on with this, and has the listener until then. Nobody else knows of it, so nobody has to be woken for it.
    fn has_a_rest(this: Ref<Self>, at: &mut At<'_, Drain>, told: Told<S>) {
        this.told.with(at, |it, _| it.0 = Some(told));
        // SAFETY: `into_raw` has kept a count, so the listener is there until `goes_on` takes that. The whole object's pointer, moved to the field.
        let errand = unsafe { Keep::into_raw(this).byte_add(offset_of!(Self, rest)).cast() };
        // SAFETY: a listener ends once, and this is on no list between two parts. It's valid until it runs, as above.
        unsafe { S::drain_list(|list| list.push_rest(errand)) }
    }
    /// One part: a few of those who wait at the face that it has changed last, or the next client.
    ///
    /// # Safety
    /// `errand` is from `has_a_rest`, and this is called once for each push.
    unsafe fn goes_on(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's. The pointer goes back by as much as `has_a_rest` has moved it.
        let this: Ref<Self> =
            unsafe { Keep::from_raw(errand.byte_sub(offset_of!(Self, rest)).cast()) };
        let told = this.told.with(at, |it, _| it.0.take());
        if let Some(Told { face, round }) = told
            && !round.is_over()
            && !wrong!(ARestForgetsWhoWatches)
        {
            let round = face.0.a_portion(at, round);
            return Self::has_a_rest(this, at, Told { face, round });
        }
        let out = this.queue.with(at, |it, _| {
            let first = it.first_of_the_queue().map(|out| (Was::InTheQueue, out));
            first.or_else(|| it.first_of_the_door().map(|out| (Was::AtTheDoor, out)))
        });
        let Some((was, (room, way))) = out else {
            return;
        };
        this.is_left(room);
        let face = way.client.clone();
        let speaks = matches!(was, Was::AtTheDoor) && wrong!(TheServersEndSpeaksAtTheDoor);
        let mut round = face.says(at, |it| was.hears(it));
        if speaks {
            round = face.says(at, |it| it.is_over(Direction::Ended))
        }
        if !wrong!(TheRestIsForgotten) {
            Self::has_a_rest(this, at, Told { face, round })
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
    /// The client's end goes. At the door it takes itself out. If it was let in, it is an ordinary close. If it was refused, it says nothing: its socket may be
    /// in the next connect already.
    pub fn gives_up<H: MayAllocate>(self, at: &mut At<'_, H>) -> Stood {
        let (out, stood, was_in) = self.listener.queue.with(at, |it, _| {
            if wrong!(WhoGaveUpStaysAtTheDoor) && it.door.get(&self.nr).is_some() {
                return (None, Stood::AtTheDoor, false);
            }
            let was_in = self.way.was_in.load(Relaxed);
            match it.door.take(&self.nr) {
                Some(out) => (Some(out), Stood::AtTheDoor, was_in),
                None => (None, Stood::NotThere, was_in),
            }
        });
        if let Some((room, _way)) = out {
            self.listener.is_left(room)
        }
        if was_in || stood == Stood::NotThere && wrong!(ARefusedEndSaysItHasGone) {
            self.way.client.changes(at, |it| it.has_gone = true);
            self.way.server.is_over(at, Direction::Ended)
        }
        stood
    }
}
