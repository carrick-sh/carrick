//! Who waits for a connection, and who waits for somebody to accept it (`docs/design/NETWORK.md`, sections 5 and 6).
//!
//! **One short lock has the queue and the door,** and each change is one hold of it. Whoever takes a client out of one of the two has it alone from then
//! on, and tells it what has become of it. So each client hears of one end.
//!
//! **Nobody stands at the door while there is room.** That is so whenever the lock opens, and its [`Law`] looks. So whoever makes room lets somebody in, in
//! the same hold, and a queue that gets longer does so bit by bit.
//!
//! **What a face shows comes after that hold,** because whoever has one short lock takes no other. `face.rs` says how the words stay in order. An accept
//! that finds nothing waits for something newer than what it has looked at.
//!
//! **A listener leaves the table of ports first, and is over after that.** So whoever finds that it's over looks in the table once more, and doesn't find
//! the same one again.
//!
//! **A listener is there as long as anybody has its [`Listening`]:** a number, or a call that is in there. The last of them ends it. Others may end it
//! before. Whoever takes the claim on the port out of it does that, and there is only one. **Clients can come before the `listen` has returned,** and so can
//! an end. It finds no claim then, and says that it was there. The `listen` looks as it puts the claim in, and ends the listener itself.
//!
//! **Those in the queue hear a break, and those at the door that nobody listens.** The first ones have a connection, and it breaks as any other does.
//! The others never had one, and the server's end of it goes in silence.
//!
//! The scenarios in `tests/model` run this file.
use super::{
    Already, By, Change, Claim, Connected, CountsFrom, End, Face, Lets, Network, OneLife, Ours,
    Phase, Port, QueueSays, Shows, Unheard, Waits, wrong,
};
use carrick_kernel::{
    lookout::{There, Times},
    parts::{Ends, Portions},
};
use carrick_mem::{Map, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Tally, Vacant};
use carrick_sync::{
    At, ChangeL, Current, Drain, Ended, Law, Level, Locked, MayAllocate, MayWaitForever, Mutex,
    ObjectL, PositionL, Until,
};
use carrick_wire::{check, must, stop};
use core::{mem::replace, num::NonZeroU32};

/// A client's number. Whoever came later has a higher one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nr(u64);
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
    /// One more, and no more than `all`.
    fn grows_to(self, all: Most) -> Most {
        Most(self.0.saturating_add(1)).min(all)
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
/// Who has come, and where to. A listener for all addresses learns here which one it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    pub from: End,
    pub to: End,
}

/// So many clients of a listener that has ended hear of it at once.
const A_FEW: usize = if cfg!(test) { 1 } else { 16 };

/// A place in the queue or at the door. It comes before the hold, and goes with its client from the one into the other.
type Place<S> = Vacant<Nr, Caller<S>, S>;
/// Somebody who has connected.
struct Caller<S: Sys> {
    /// The server's end, until an accept takes it.
    end: Ref<Connected<S>>,
    who: Who,
    _share: Share<S>,
}
impl<S: Sys> Caller<S> {
    /// It was in, and nobody will accept it.
    fn breaks_off(self, at: &mut At<'_, Drain>) {
        self.end.breaks_off_when_it_goes(at)
    }
    fn never_was(self, at: &mut At<'_, Drain>, (phase, unheard): (Phase, Unheard)) {
        self.end.never_was(at);
        let client = self.end.client();
        client.says_at_a_drain(at, |face| face.isnt_in(phase, unheard))
    }
}
/// Somebody who has left the queue or the door. Whoever took it out drops it after the hold.
type Out<S> = (Place<S>, Caller<S>);

/// All that a connect needs, taken before it has done anything.
pub struct Ready<S: Sys> {
    client: Ref<Connected<S>>,
    server: Ref<Connected<S>>,
    place: Place<S>,
    share: Share<S>,
}
impl<S: Sys> Ready<S> {
    /// `ends` are from [`Ways::connects`](super::Ways::connects), with the client's face. The place counts for `by`, as the client's half does.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        [client, server]: [Ref<Connected<S>>; 2],
        by: &Ref<Purse<S>>,
    ) -> Result<Self, TakeError> {
        let place = match Place::new(at) {
            Ok(place) => place,
            Err(why) => {
                server.never_was(&mut at.lend());
                return Err(why);
            }
        };
        let len = if wrong!(APlaceCountsForNobody) {
            0
        } else {
            Place::<S>::LEN
        };
        let share = Purse::also(by, len);
        Ok(Ready {
            client,
            server,
            place,
            share,
        })
    }
    /// It came nowhere.
    pub fn goes<H: MayAllocate>(self, at: &mut At<'_, H>) {
        self.server.never_was(&mut at.lend())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    /// Its `listen` may still come to nothing, and nobody has come. So an accept may say that it doesn't listen. The first client ends this: it has found
    /// the listener in the table, so this one listens, whether its `listen` has returned or not.
    NotYet,
    Open,
    Over,
}
struct Queue<S: Sys> {
    queue: Map<Nr, Caller<S>, S>,
    /// Bare: how many are in the queue.
    len: u32,
    door: Map<Nr, Caller<S>, S>,
    most: Most,
    next: Nr,
    is: Is,
    counts: CountsFrom,
}
impl<S: Sys> Law for Queue<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {
        let waits = self.is != Is::Over && self.door.first().is_some();
        check(
            !waits || !self.has_room(),
            "somebody stands at the door, and there is room",
        )
    }
}
/// A client has come, and has this end.
struct Came<S: Sys> {
    nr: Nr,
    end: Ref<Connected<S>>,
    to: CameTo,
}
/// Where a client came to.
enum CameTo {
    TheQueue(QueueSays),
    TheDoor,
}
/// Why it came nowhere.
enum NoWay {
    Full,
    Over,
}
/// Where somebody was as the listener ended.
enum Was {
    InTheQueue,
    AtTheDoor,
}
impl<S: Sys> Queue<S> {
    fn has_room(&self) -> bool {
        self.len < self.most.0.get()
    }
    /// What this hold leaves for the face.
    fn says(&mut self) -> QueueSays {
        self.counts.change = self.counts.change.next();
        QueueSays {
            somebody: There::from(self.queue.first().is_some()),
            counts: self.counts,
        }
    }
    fn lines_up(&mut self, nr: Nr, (place, caller): Out<S>) {
        self.queue.insert(place, nr, caller);
        self.len = self.len.saturating_add(1);
        self.counts.came.once_more()
    }
    /// The first one from the door, if there is room. After the end nobody is let in: whoever still stands at the door hears that nobody listens.
    fn lets_one_in(&mut self) -> Option<OneLife<S>> {
        let is_over = self.is == Is::Over && !wrong!(ALongerQueueOutlivesItsListener);
        if is_over || !self.has_room() {
            return None;
        }
        let nr = *self.door.first()?.0;
        let out = self.door.take(&nr)?;
        let client = out.1.end.client().clone();
        self.lines_up(nr, out);
        Some(client)
    }
    fn first_of_the_queue(&mut self) -> Option<Out<S>> {
        let nr = *self.queue.first()?.0;
        self.len = must(self.len.checked_sub(1), "each of them was counted");
        self.queue.take(&nr)
    }
    fn first_of_the_door(&mut self) -> Option<Out<S>> {
        let nr = *self.door.first()?.0;
        self.door.take(&nr)
    }
}

/// Why somebody has no connection.
#[derive(Debug)]
pub enum No {
    /// Said to a connect: its socket is something else already.
    Already(Phase),
    NobodyListens,
    Full,
    /// Said to an accept: this socket doesn't listen, or not any more.
    Stopped,
    Ended(Ended),
    OutOfMemory(TakeError),
}
impl From<Ended> for No {
    fn from(why: Ended) -> Self {
        No::Ended(why)
    }
}
impl From<Already> for No {
    fn from(Already(phase): Already) -> Self {
        No::Already(phase)
    }
}
/// What an accept gives. Its port is taken until its socket closes: whoever accepts [says that](Network::accepted) while it still has the [`Listening`].
/// So the port is never free in between.
pub struct Accepted<S: Sys> {
    pub end: Ref<Connected<S>>,
    pub who: Who,
}
enum Took<S: Sys> {
    One(Accepted<S>),
    /// There was nobody, and the queue had changed so often.
    Nobody(CountsFrom),
}

/// The queue and the door. The table of ports has it, and each client that looks at it or has come to it.
pub struct Listener<S: Sys> {
    queue: Locked<Queue<S>, ObjectL, S>,
    /// The socket's own, from before it has listened. So whoever watches it goes on with that.
    face: Face<S>,
    /// Only the first of those who accept sleeps at the face.
    line: Mutex<(), PositionL, S>,
    /// Whom the server's ends count for.
    bytes: Ref<Tally<S>>,
    itself: Ref<Purse<S>>,
    _share: Share<S>,
}
pub type Its<S> = Ref<Portions<Listener<S>, S>>;
pub type Net<S> = Network<Its<S>, S>;
pub type ItsClaim<S> = Claim<Its<S>, S>;
impl<S: Sys> Ends<S> for Listener<S> {
    /// It ends once: whoever takes its claim out of its handle does that.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let few = if wrong!(AListenerEndsInOneGo) {
            usize::MAX
        } else {
            A_FEW
        };
        for _ in 0..few {
            let out = self.queue.with(at, |it, _| {
                let first = it.first_of_the_queue().map(|out| (Was::InTheQueue, out));
                first.or_else(|| it.first_of_the_door().map(|out| (Was::AtTheDoor, out)))
            });
            let Some((was, (_place, caller))) = out else {
                return false;
            };
            match was {
                Was::AtTheDoor if !wrong!(TheDoorHearsABreak) => {
                    caller.never_was(at, (Phase::Refused, Unheard::NobodyListened))
                }
                Was::AtTheDoor | Was::InTheQueue => caller.breaks_off(at),
            }
        }
        !wrong!(TheRestIsForgotten)
    }
}
impl<S: Sys> Listener<S> {
    /// For a connect: whom the server's end counts for.
    pub fn by(&self) -> By<'_, S> {
        By {
            bytes: &self.bytes,
            itself: &self.itself,
        }
    }
    fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, says: QueueSays) {
        if !wrong!(AListenerHasAFaceOfItsOwn) {
            self.face.hears_of_a_queue(at, says)
        }
    }

    // ---- who connects ----

    /// What it has no place for stays in `ready`.
    fn comes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        ready: Ready<S>,
        who: Who,
        if_full: IfFull,
    ) -> Result<Came<S>, (NoWay, Ready<S>)> {
        self.queue.with(at, |it, _| {
            if it.is == Is::Over && !wrong!(AListenerTakesOneMore) {
                return Err((NoWay::Over, ready));
            }
            let has_room = it.has_room();
            let goes_away = if_full == IfFull::SaysSo || wrong!(NobodyMayWaitAtTheDoor);
            if !has_room && goes_away {
                return Err((NoWay::Full, ready));
            }
            let Ready {
                client,
                server,
                place,
                share,
            } = ready;
            let caller = Caller {
                end: server,
                who,
                _share: share,
            };
            // In this hold, because whoever hears of the client may accept at once.
            if !wrong!(OnlyTheListenOpensTheQueue) {
                it.is = Is::Open
            }
            let nr = it.next;
            it.next = Nr(nr.0.wrapping_add(1));
            let to = if has_room {
                it.lines_up(nr, (place, caller));
                CameTo::TheQueue(it.says())
            } else {
                it.door.insert(place, nr, caller);
                CameTo::TheDoor
            };
            let end = client;
            Ok(Came { nr, end, to })
        })
    }

    // ---- who accepts ----

    /// The first one from the queue. It lets in the next one from the door, in the same hold.
    fn takes<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Took<S>, No> {
        let took = self.queue.with(at, |it, _| {
            match it.is {
                Is::NotYet if wrong!(AnAcceptWaitsBeforeTheListen) => {}
                Is::NotYet | Is::Over => return Err(No::Stopped),
                Is::Open => {}
            }
            let Some(out) = it.first_of_the_queue() else {
                return Ok(Err(it.counts));
            };
            let let_in = if wrong!(AnAcceptLetsNobodyIn) {
                None
            } else {
                it.lets_one_in()
            };
            let mut says = it.says();
            if let_in.is_some() && wrong!(WhoeverIsLetInIsNoNews) {
                says.somebody = There::Nothing
            }
            if wrong!(AnAcceptDoesntSayWhoCame) {
                says.counts.came = Times::NEVER
            }
            Ok(Ok((out, let_in, says)))
        })?;
        let ((_place, caller), let_in, says) = match took {
            Ok(all) => all,
            Err(counts) => return Ok(Took::Nobody(counts)),
        };
        // Nobody else may have told its client yet, and from here on that one can get bytes.
        if !wrong!(AnAcceptDoesntTellItsClient) {
            caller.end.client().says(at, Shows::is_in)
        }
        if let Some(client) = let_in {
            client.says(at, Shows::is_in)
        }
        self.shows(at, says);
        let Caller { end, who, .. } = caller;
        Ok(Took::One(Accepted { end, who }))
    }
}

/// How somebody ends a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// The socket keeps its port.
    Stops,
    Closes,
}
/// Its claim on the port, until somebody takes that out.
enum Holds<S: Sys> {
    /// Its `listen` hasn't come so far.
    NotYet,
    /// Somebody has ended it, and the `listen` hadn't come so far. So that one does it.
    EndsFirst(How),
    Claim(ItsClaim<S>),
    Gone,
}
impl<S: Sys> Law for Holds<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Holds<S> {
    /// For whoever ends it. Without a claim somebody else does it, or has done it.
    fn goes(&mut self, how: How) -> Option<ItsClaim<S>> {
        let now = match &self {
            Holds::NotYet if wrong!(NobodyHearsOfAnEarlyEnd) => Holds::NotYet,
            Holds::NotYet => Holds::EndsFirst(how),
            // A close takes the port too.
            Holds::EndsFirst(How::Stops) if wrong!(AStopHidesALaterClose) => {
                Holds::EndsFirst(How::Stops)
            }
            Holds::EndsFirst(How::Stops) => Holds::EndsFirst(how),
            Holds::EndsFirst(How::Closes) if wrong!(AStopTakesACloseBack) => Holds::EndsFirst(how),
            Holds::EndsFirst(How::Closes) => Holds::EndsFirst(How::Closes),
            Holds::Claim(_) | Holds::Gone => Holds::Gone,
        };
        match replace(self, now) {
            Holds::Claim(claim) => Some(claim),
            Holds::NotYet | Holds::EndsFirst(_) | Holds::Gone => None,
        }
    }
    /// For its `listen`. If an end came first, that one has the claim again, and ends it.
    fn comes(&mut self, claim: ItsClaim<S>) -> Option<(How, ItsClaim<S>)> {
        match self {
            Holds::EndsFirst(how) => {
                let how = *how;
                *self = Holds::Gone;
                Some((how, claim))
            }
            Holds::NotYet => {
                *self = Holds::Claim(claim);
                None
            }
            Holds::Claim(_) | Holds::Gone => stop("a listener listens once"),
        }
    }
}
/// A socket that listens. Each who has it keeps it there.
pub struct Listening<S: Sys> {
    its: Its<S>,
    claim: Locked<Holds<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Listening<S> {
    /// Nobody has it any more.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if !wrong!(OnlyACloseEndsIt) {
            self.ends(at)
        }
    }
}
/// What has become of a socket that has begun to listen.
#[must_use]
pub enum Began<S: Sys> {
    Listens,
    /// Somebody has [stopped](Listening::stops) it meanwhile, and this is its claim.
    Stopped(ItsClaim<S>),
    /// Somebody has [ended](Listening::ends_waits) it meanwhile, and its port is free.
    Closed,
}
/// Why somebody can't listen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CantListen {
    Already(Phase),
    /// Another one listens there.
    Taken,
}
/// Where all listeners come from.
pub struct Listeners<S: Sys> {
    all: Pool<Portions<Listener<S>, S>>,
    handles: Pool<Listening<S>>,
}
impl<S: Sys> Default for Listeners<S> {
    fn default() -> Self {
        Listeners {
            all: Pool::new::<S>(),
            handles: Pool::new::<S>(),
        }
    }
}
impl<S: Sys> Listeners<S> {
    /// For the socket with this face. It doesn't [listen](Listening::listens) yet, and has all the memory for that.
    pub fn new_one<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        face: &Face<S>,
        most: Most,
        by: By<'_, S>,
    ) -> Result<Ref<Listening<S>>, TakeError> {
        let len = if wrong!(AListenerCountsForNobody) {
            0
        } else {
            size_of::<Portions<Listener<S>, S>>().wrapping_add(size_of::<Listening<S>>())
        };
        let queue = Queue {
            queue: Map::new(),
            len: 0,
            door: Map::new(),
            most,
            next: Nr::default(),
            is: Is::NotYet,
            counts: CountsFrom::default(),
        };
        let listener = Listener {
            queue: Locked::new(queue),
            face: face.clone(),
            line: Mutex::new(()),
            bytes: by.bytes.clone(),
            itself: by.itself.clone(),
            _share: Purse::also(by.itself, len),
        };
        let its = Ref::new(at, &self.all, Portions::new(listener))?;
        let claim = Locked::new(Holds::NotYet);
        Ref::new(at, &self.handles, Listening { its, claim })
    }
}
impl<S: Sys> Listening<S> {
    /// Its socket listens from now on, and its claim lets so much pass. If it can't, it gets its claim back. Each listens once: whoever wants to
    /// [listen again](Self::stops) takes a new one, and that has nobody from before.
    pub fn listens<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        (mut claim, lets): (ItsClaim<S>, Lets),
    ) -> Result<Began<S>, (CantListen, ItsClaim<S>)> {
        let face = &self.its.face;
        let mut counts = match face.begins(at, Phase::Listens) {
            Ok(counts) => counts,
            Err(Already(phase)) => return Err((CantListen::Already(phase), claim)),
        };
        if wrong!(ANewQueueCountsFromTheBeginning) {
            counts.change = Change::default()
        }
        // Nobody finds it yet.
        self.its.queue.with(at, |it, _| {
            check(
                it.is != Is::Over || wrong!(AListenerBeginsAfterItsEnd),
                "a listener that is over listens again",
            );
            if !wrong!(AListenerIsFoundTooEarly) {
                it.counts = counts
            }
        });
        if claim.listens(at, self.its.clone(), lets).is_err() {
            if !wrong!(ATakenPortLeavesItListening) {
                face.listens_nowhere(at)
            }
            return Err((CantListen::Taken, claim));
        }
        // Nobody may have come yet. A client does the same.
        self.its.queue.with(at, |it, _| {
            it.is = Is::Open;
            if wrong!(AListenerIsFoundTooEarly) {
                it.counts = counts
            }
        });
        let ended = self.claim.with(at, |its, _| its.comes(claim));
        Ok(match ended {
            None => Began::Listens,
            #[cfg(carrick_planted)]
            Some((How::Stops, mut claim))
                if wrong!(AnEarlyStopForgetsWhoComesNow)
                    && self.its.queue.with(at, |it, _| it.queue.first().is_none()) =>
            {
                drop(claim.stops(at));
                let says = self.its.queue.with(at, |it, _| it.says());
                face.hears_of_a_stop(&mut at.lend(), says);
                Began::Stopped(claim)
            }
            Some((How::Stops, claim)) => Began::Stopped(self.stops_with(at, claim)),
            Some((How::Closes, claim)) => {
                self.closes_with(&mut at.lend(), claim);
                Began::Closed
            }
        })
    }
    /// Sleeps until there is somebody. First come, first served, but whoever comes new looks before it lines up.
    pub fn accepts<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Accepted<S>, No> {
        if let Took::One(it) = self.its.takes(at)? {
            return Ok(it);
        }
        self.its.line.with(at, me, until, |(), at| {
            loop {
                let counts = match self.its.takes(at)? {
                    Took::One(it) => return Ok(it),
                    Took::Nobody(counts) => counts,
                };
                let change = if wrong!(AnAcceptWaitsFromNowOn) {
                    self.its.face.looks(at).as_of
                } else {
                    counts.change
                };
                let waits = Waits::SomebodySince(change);
                self.its.face.sleeps(at, me, waits, until)?;
            }
        })?
    }
    /// If nobody is there, it says since when: an observer waits for [something newer](Waits::SomebodySince).
    pub fn accepts_at_once<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<Result<Accepted<S>, Change>, No> {
        Ok(match self.its.takes(at)? {
            Took::One(it) => Ok(it),
            Took::Nobody(counts) => Err(counts.change),
        })
    }
    /// The queue has another length from now on. Those who are in it stay, also if there are more now.
    ///
    /// A longer one grows by one in each hold, and lets one in. So there is never room while somebody stands at the door.
    pub fn has_room_for<H: MayAllocate>(&self, at: &mut At<'_, H>, most: Most) {
        loop {
            let (let_in, says) = self.its.queue.with(at, |it, _| {
                if it.is == Is::Over && !wrong!(ALongerQueueOutlivesItsListener) {
                    // Nobody says anything about a queue after its end. The socket may listen anew by then.
                    return (None, None);
                }
                let nobody_waits = it.door.first().is_none();
                it.most = if nobody_waits || most < it.most || wrong!(AllTheRoomComesAtOnce) {
                    most
                } else {
                    it.most.grows_to(most)
                };
                let is_done = it.most == most;
                let let_in = it.lets_one_in();
                (let_in, Some((it.says(), is_done)))
            });
            if let Some(client) = let_in {
                client.says(at, Shows::is_in)
            }
            let Some((says, is_done)) = says else {
                return;
            };
            if !wrong!(ALongerQueueIsNoNews) {
                self.its.shows(at, says)
            }
            if is_done {
                return;
            }
            S::pauses_in_a_wait(&mut at.lend::<ChangeL>())
        }
    }

    // ---- how it ends ----

    /// For a system where a close ends the waits, and only with the close of the last number. The port is free when this returns, and each call in here
    /// hears "stopped". If its `listen` hasn't returned yet, that one does both before it does.
    pub fn ends_waits(&self, at: &mut At<'_, Drain>) {
        if !wrong!(ACloseLeavesThemAsleep) {
            self.ends(at)
        }
    }
    fn ends(&self, at: &mut At<'_, Drain>) {
        if let Some(claim) = self.claim.with(at, |its, _| its.goes(How::Closes)) {
            self.closes_with(at, claim)
        }
    }
    fn closes_with(&self, at: &mut At<'_, Drain>, claim: ItsClaim<S>) {
        drop(claim.closes(at));
        self.is_over(at)
    }
    /// It listens no more, and the socket keeps its port. It may listen again with that. `None` if somebody else has ended it, or if its `listen` hasn't
    /// returned yet: [that one](Began::Stopped) does this then.
    pub fn stops<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Option<ItsClaim<S>> {
        let claim = self.claim.with(at, |its, _| its.goes(How::Stops))?;
        Some(self.stops_with(at, claim))
    }
    fn stops_with<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        mut claim: ItsClaim<S>,
    ) -> ItsClaim<S> {
        drop(claim.stops(at));
        if !wrong!(AStopForgetsItsQueue) {
            self.is_over(&mut at.lend())
        }
        claim
    }
    /// Nobody finds it any more. Those who have come hear of it: a few now, and the others as the running thread
    /// [finishes](carrick_kernel::finishes) that.
    fn is_over(&self, at: &mut At<'_, Drain>) {
        let says = self.its.queue.with(at, |it, _| {
            it.is = Is::Over;
            if !wrong!(TheEndIsNoNews) {
                it.counts.came.once_more()
            }
            if wrong!(TheEndOfAQueueIsNoChange) {
                let (somebody, counts) = (There::Nothing, it.counts);
                return QueueSays { somebody, counts };
            }
            it.says()
        });
        if !wrong!(AListenerHasAFaceOfItsOwn) {
            self.its.face.hears_of_a_stop(at, says)
        }
        Portions::ends(self.its.clone(), at)
    }
    /// For a test: does its face say what the queue has? The kernel that ships hasn't got this.
    #[cfg(not(target_os = "none"))]
    pub fn says_what_is_there<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        let (there, came) = self.its.queue.with(at, |it, _| {
            (There::from(it.queue.first().is_some()), it.counts.came)
        });
        let shows = self.its.face.looks(at);
        (shows.phase, shows.bytes, shows.came) == (Phase::Listens, there, came)
    }
}

/// Where a client has come to a listener, and its end.
pub struct Stands<S: Sys> {
    its: Its<S>,
    nr: Nr,
    end: Ref<Connected<S>>,
}
/// Where somebody stood who has given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stood {
    /// Nobody ever hears of it, and its socket is as good as new.
    AtTheDoor,
    /// It was let in before, or the listener has ended.
    NotThere,
}
/// A socket connects. It never sleeps: whoever wants to know how it ends waits at its face.
///
/// `makes` takes the memory for both ends, once it's known whom the server's one counts for. They are for this connect alone, and it gets the face for
/// that. It is asked again if that listener has ended meanwhile.
pub fn connects<S: Sys, H: MayAllocate>(
    net: &Net<S>,
    at: &mut At<'_, H>,
    face: &Face<S>,
    (from, to): (End, (Ours, Port)),
    if_full: IfFull,
    mut makes: impl FnMut(&mut At<'_, H>, &OneLife<S>, By<'_, S>) -> Result<Ready<S>, TakeError>,
) -> Result<Stands<S>, No> {
    let began = face.begins(at, Phase::Connecting)?;
    let face = face.since(began.change);
    let (ip, port) = (to.0.ip(), to.1);
    let who = Who {
        from,
        to: End { ip, port },
    };
    loop {
        let Some(its) = net.who_listens(at, to) else {
            break;
        };
        let ready = match makes(at, &face, its.by()) {
            Ok(ready) => ready,
            Err(why) => {
                face.says(at, |face| face.isnt_in(Phase::New, Unheard::Nothing));
                return Err(No::OutOfMemory(why));
            }
        };
        match its.comes(at, ready, who, if_full) {
            Ok(Came { nr, end, to }) => {
                if let CameTo::TheQueue(says) = to {
                    face.says(at, Shows::is_in);
                    its.shows(at, says)
                }
                return Ok(Stands { its, nr, end });
            }
            Err((why, ready)) => {
                ready.goes(at);
                match why {
                    NoWay::Full => {
                        face.says(at, |face| face.isnt_in(Phase::New, Unheard::Nothing));
                        return Err(No::Full);
                    }
                    NoWay::Over if wrong!(AConnectLooksOnlyOnce) => break,
                    // It has left the table since. Each time round, another listener has ended.
                    NoWay::Over => {}
                }
            }
        }
    }
    face.says(at, |face| {
        face.isnt_in(Phase::Refused, Unheard::NobodyListened)
    });
    Err(No::NobodyListens)
}
impl<S: Sys> Stands<S> {
    /// Sleeps until somebody has let it in or said no. Whatever else ends the wait, it stands where it stood. `None` if its socket connects anew already.
    pub fn waits<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Option<Shows>, Ended> {
        let ended = self.end.client().waits_for_an_answer(at, me, until);
        if ended.is_err() && wrong!(ASignalTakesItAway) {
            drop(self.its.queue.with(at, |it, _| it.door.take(&self.nr)))
        }
        ended
    }
    /// The client's end. As long as nobody has let it in, nothing can go through.
    pub fn its_end(&self) -> &Ref<Connected<S>> {
        &self.end
    }
    /// For a socket that is connected. Nothing of the listener stays.
    pub fn end(self) -> Ref<Connected<S>> {
        self.end
    }
    /// This connect of its socket, and no later one.
    pub(crate) fn connect(&self) -> OneLife<S> {
        self.end.client().clone()
    }
    /// It [gives up](Self::gives_up), and nobody will ever have this end. So if it was let in, the socket says "not connected", and the other end hears
    /// an ordinary close.
    pub(crate) fn calls_off(self, at: &mut At<'_, Drain>) {
        let stood = self.gives_up(at);
        if stood == Stood::NotThere && !wrong!(ASocketShowsAConnectionThatNobodyHas) {
            self.end.client().says_at_a_drain(at, |face| {
                if matches!(face.phase, Phase::Connecting | Phase::Connected) {
                    face.isnt_in(Phase::Stopped, Unheard::CalledOff)
                }
            })
        }
    }
    /// The client closes its socket, or wants no connection any more. At the door it takes itself out. If it isn't there any more, it is an ordinary
    /// close. Whoever waits for it hears that it's [off](Unheard::CalledOff), and the socket is as good as new.
    pub fn gives_up(&self, at: &mut At<'_, Drain>) -> Stood {
        let (out, stood) = self.its.queue.with(at, |it, _| {
            if wrong!(WhoGaveUpStaysAtTheDoor) && it.door.get(&self.nr).is_some() {
                return (None, Stood::AtTheDoor);
            }
            match it.door.take(&self.nr) {
                Some(out) => (Some(out), Stood::AtTheDoor),
                None => (None, Stood::NotThere),
            }
        });
        if let Some((_place, caller)) = out {
            let unheard = if wrong!(WhoeverWatchesACalledOffConnectSleepsOn) {
                Unheard::Nothing
            } else {
                Unheard::CalledOff
            };
            caller.never_was(at, (Phase::Stopped, unheard))
        }
        stood
    }
}
