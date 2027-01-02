//! Operations that go on after their call has returned: so far those on a pipe. What it has to know of a pipe is an [`OpEnd`].
//!
//! A program asks for bytes, or gives some, and its call never waits. What can't be done at once stands in a [`Row`]. An entry in a
//! [`Lookout`] waits for the pipe, and the program's [hidden thread](crate::HiddenRole) goes on with it. The program's personality hears of the
//! end, once, by [`Ends`].
//!
//! **A row is what one program wants of one side of one pipe,** first come, first served. Only the first is ever tried, and it's tried like any
//! new call that mustn't wait. So the pipe has learnt nothing new. Two rules are enough:
//!
//! - Whoever puts an operation into an empty row tries it, or sees to it that somebody does.
//! - **Whoever has tried looks into the row afterwards,** and asks the lookout anew if somebody waits there. Once too often does no harm.
//!
//! **Everything that may fail comes first.** An operation has all that it will ever need before it stands in a row: its memory's list, its room
//! there and among those that are over, and what tells its end.
//!
//! **The locks.** A row, a side and [`Ended`] each have one of their own (`ObjectL`), and whoever has one of them takes no other. The lookout's
//! turn comes before all of them, and the hidden thread never has that when it tries.
//!
//! `model/operations.rs` runs this file in every order that it can.
use crate::{
    AllIdle, Cx, Finding, Hidden, HiddenRole, finishes,
    lookout::{
        A_FEW, After, Asked, Awaits, Entry, InParts, Kind, Lookout, Lookouts, NotAdded, NotThere,
        Nth, Onlookers, Saw, Sight, Thing, Times, Turn, ends_in_parts, goes_on,
    },
    shown::Rests,
};
mod pipes;
use carrick_mem::{
    Array, Map, Most, NoFork, NoMore, Nr, Parts, Pool, Pooled, Purse, Ref, Share, Space, Sys,
    TakeError, Tally, Transfer, UserRange, Vacant, as_dyn,
};
use carrick_sync::{
    At, Current, Drain, Gate, Killed, Law, Level, Locked, MayAllocate, NextPart, Node, ObjectL,
    SizeL, State, Top, Until, WatchL,
};
use carrick_wire::{index, must, stop, wrong};
use core::{
    any::Any,
    marker::PhantomData,
    mem::{offset_of, replace, take},
    ops::BitOr,
    ptr,
};
pub use pipes::PipeEnd;

// ---- the lookout of a program -------------------------------------------------------------------

/// The kind of lookout that a program's operations have.
pub struct Ops<E>(PhantomData<fn() -> E>);
/// What an entry stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// Those that are over, and nobody has told their ends yet. A cancel ends an operation, and the pipe has no news then.
    Ended,
    /// One side of one object.
    Side(Nr),
}
/// Whether anybody wants to hear of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signs {
    /// Its place is there, and nobody has asked yet.
    Nothing,
    Something,
}
impl BitOr for Signs {
    type Output = Signs;
    fn bitor(self, other: Signs) -> Signs {
        if self == Signs::Nothing { other } else { self }
    }
}
pub enum Watches<S: Sys, E: OpEnd<S>> {
    Ended(Ref<Ended<S, E>>),
    Side(Ref<Row<S, E>>),
}
impl<S: Sys, E: OpEnd<S>> Clone for Watches<S, E> {
    fn clone(&self) -> Self {
        match self {
            Watches::Ended(ended) => Watches::Ended(ended.clone()),
            Watches::Side(row) => Watches::Side(row.clone()),
        }
    }
}
/// An entry waits at one of these two.
pub struct Places<S: Sys, E: OpEnd<S>> {
    ended: Node<List<S, E>, ObjectL, S>,
    /// At the end of its side.
    pub end: E::Places,
    #[cfg(any(test, feature = "model"))]
    was_at: std::sync::OnceLock<Watches<S, E>>,
}
impl<S: Sys, E: OpEnd<S>> Default for Places<S, E> {
    fn default() -> Self {
        Places {
            ended: Node::new(),
            end: E::Places::default(),
            #[cfg(any(test, feature = "model"))]
            was_at: std::sync::OnceLock::new(),
        }
    }
}
/// Whoever drops the last count on an entry sees what the others did with its nodes, because a [`Ref`] goes with `Release` and `Acquire`. But that
/// count isn't loom's. So in the model it looks once more under the locks that the others had, and loom knows it too. This changes nothing.
#[cfg(any(test, feature = "model"))]
impl<S: Sys, E: OpEnd<S>> Drop for Places<S, E> {
    fn drop(&mut self) {
        let mut at = crate::model::platform::top();
        match self.was_at.get() {
            Some(Watches::Ended(ended)) => {
                ended.list.withdraw(&mut at, &self.ended);
            }
            Some(Watches::Side(row)) => row.side.end.withdraws(&mut at, &self.end),
            None => {}
        }
    }
}
/// An entry for what one program wants of one side.
pub type One<S, E> = Entry<Ops<E>, S>;
impl<S: Sys, E: OpEnd<S>> Kind<S> for Ops<E> {
    type Key = Key;
    type Data = Key;
    type Signs = Signs;
    type Thing = Watches<S, E>;
}
impl<S: Sys, E: OpEnd<S>> Thing<Ops<E>, S> for Watches<S, E> {
    type Places = Places<S, E>;
    type Counts = ();
    fn counts(&self, gate: Nth, signs: Signs) -> Option<()> {
        (gate == Nth::First && signs == Signs::Something).then_some(())
    }
    fn looks(&self, _: Nth, at: &mut At<'_, WatchL>, (): ()) -> Saw<Signs> {
        let sight = match self {
            Watches::Ended(ended) => ended.list.with(at, |list, _| list.sight()),
            Watches::Side(row) => row.sight(at),
        };
        let signs = Signs::Something;
        Saw { sight, signs }
    }
    fn enrols(entry: &Ref<One<S, E>>, _: Nth, at: &mut At<'_, WatchL>, (): (), awaits: Awaits) {
        #[cfg(any(test, feature = "model"))]
        entry.places.was_at.get_or_init(|| entry.thing.clone());
        match &entry.thing {
            Watches::Ended(ended) => {
                (ended.list).enrol(at, entry, |one: &One<S, E>| &one.places.ended, awaits)
            }
            Watches::Side(row) => {
                let awaits = row.awaits(at, awaits);
                (row.side.end).enrols::<_, _, ToTheEnd>(at, entry, awaits)
            }
        }
    }
    fn withdraws(entry: &One<S, E>, gate: Nth, at: &mut At<'_, WatchL>) {
        if gate == Nth::Second {
            return;
        }
        match &entry.thing {
            Watches::Ended(ended) => {
                ended.list.withdraw(at, &entry.places.ended);
            }
            Watches::Side(row) => row.side.end.withdraws(at, &entry.places.end),
        }
    }
    fn audits(entry: &One<S, E>, gate: Nth, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        if gate == Nth::Second {
            return Ok(());
        }
        match &entry.thing {
            Watches::Ended(ended) => idle.look(&ended.list, &entry.places.ended),
            Watches::Side(row) => row.side.end.audits(idle, &entry.places.end),
        }
    }
}

// ---- an operation -------------------------------------------------------------------------------

/// Whoever runs a call or the hidden thread, and the memory of the program.
pub struct Here<'a, 't, S: Sys> {
    pub at: &'a mut At<'t, Top>,
    pub me: &'a Current<'a, S>,
    pub space: &'a Space<S>,
}
impl<'c, S: Sys> Cx<'c, S> {
    /// This call, for its program's operations.
    pub fn here(&mut self) -> Here<'_, 'c, S> {
        Here {
            at: &mut self.at,
            me: &self.me,
            space: &self.space,
        }
    }
}

/// What a personality wants to do at the end of an operation.
pub trait Ends<S: Sys, A = ()>: Send + Sync + 'static {
    /// The operation is over. **It's told once, or never:** a program that goes hears of nothing any more. Then this is only dropped.
    ///
    /// Nobody holds a lock here. It may write into the program's memory, and wait for that, and wakes somebody afterwards. The call itself may
    /// be the one that tells, before it returns. As long as this takes, the program's other operations wait.
    fn ends(&self, here: &mut Here<'_, '_, S>, how: HowItEnds);
    /// This is what is called, with all that the operation [had along](OpEnd::Asks) and has got. Whoever wants something of that has this one too.
    fn ends_with(&self, here: &mut Here<'_, '_, S>, how: HowItEnds, asks: A) {
        drop(asks);
        self.ends(here, how)
    }
}
/// How an operation has ended: what has moved, and why there is no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HowItEnds {
    /// So much has moved in all its tries, whatever ended it.
    ///
    /// Bare: a count of bytes.
    pub bytes: usize,
    pub why: Why,
}
/// Why an operation is over. A read that has bytes is always done, whatever came beside it. A write is done only if all of it is in. Otherwise it
/// says what ended it, and a part of it may be in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It's done. **A read of 0 bytes waits until some are there,** and takes none.
    Done,
    /// The program wants it no more.
    Cancelled,
    /// The last handle on its own side has gone.
    TheLastHandleHasGone,
    /// The other side has gone. Or nobody listens where a connect wanted to go.
    NobodyIsThere,
    /// The connection has broken, and something may be lost.
    Broken,
    /// This side itself has ended that: it sends no more, or it doesn't listen.
    ItsOwnSideIsOver,
    Failed(Failed),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The program's memory isn't there, or not for this.
    Fault,
    /// There is no memory for a page of the program, or of the pipe.
    NoMemory,
}
/// Which operation. No other has it, as long as the machine lives. A program that has more than one at a side is served in the order of these, but
/// for the one that has begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpNr(Nr);

/// Where in the program's memory the bytes of one operation go, or where they are, one piece after the other. Its call has copied and checked this
/// list, and nobody looks at the program's own a second time.
pub struct Pieces<S: Sys> {
    all: Array<UserRange, S>,
    /// So many may be in it, and for so many it counts.
    room: Parts,
    /// Bare: a count of bytes, in all of them.
    len: usize,
}
/// One operation has more pieces than it may.
#[derive(Debug)]
pub struct TooManyPieces;
impl<S: Sys> Pooled for Pieces<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Pieces<S> {
    /// An operation has so many at most. A guess: as many as the longest list that a call of today's systems takes. The list of so many takes
    /// four pages.
    pub const MOST: usize = 1_024;
    /// Room for so many. If that is more than [`MOST`](Self::MOST), it takes no memory.
    ///
    /// Bare: a count of pieces.
    pub fn with_room_for<H: MayAllocate>(
        at: &mut At<'_, H>,
        many: usize,
    ) -> Result<Self, NotBegun> {
        if many > Self::MOST && !wrong!(PiecesWithoutEnd) {
            return Err(NotBegun::TooManyPieces);
        }
        let room = Parts(u32::try_from(many).map_err(|_| NotBegun::TooManyPieces)?);
        let mut all = Array::new();
        all.reserve(at, many)?;
        Ok(Pieces { all, room, len: 0 })
    }
    /// There is room for one, and so for a list of one.
    pub fn one<H: MayAllocate>(at: &mut At<'_, H>, piece: UserRange) -> Result<Self, NotBegun> {
        let mut pieces = Self::with_room_for(at, 1)?;
        pieces.adds(piece).map_err(|_| NotBegun::TooManyPieces)?;
        Ok(pieces)
    }
    pub fn adds(&mut self, piece: UserRange) -> Result<(), TooManyPieces> {
        if self.all.len() >= index(self.room.0.into()) {
            return Err(TooManyPieces);
        }
        self.all.push(piece).map_err(|_| TooManyPieces)?;
        self.len = self.len.saturating_add(piece.len());
        Ok(())
    }
    /// What is left behind so many bytes.
    ///
    /// Bare: a count of bytes.
    fn behind(&self, done: usize) -> impl Iterator<Item = UserRange> + '_ {
        let mut done = if wrong!(ATryBeginsWithTheFirstPiece) {
            0
        } else {
            done
        };
        self.all.iter().filter_map(move |piece| {
            let skipped = done.min(piece.len());
            done = done.saturating_sub(skipped);
            let (_, rest) = must(piece.split_at(skipped), "no more than it is");
            (!rest.is_empty()).then_some(rest)
        })
    }
}

/// Where an operation is on its way. It's *over* once it has left its row. Whoever has it then tells its end, or drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stands {
    Waits,
    IsBeingDone,
    IsBeingDoneAndUnwanted(Unwanted),
    /// It has left its row without another try.
    IsOver(Unwanted),
}
/// Why nobody goes on with an operation. If there are two reasons, it's the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unwanted {
    IsCancelled,
    TheLastHandleHasGone,
}
impl From<Unwanted> for Why {
    fn from(why: Unwanted) -> Why {
        match why {
            Unwanted::TheLastHandleHasGone if !wrong!(TheLastHandleSaysCancelled) => {
                Why::TheLastHandleHasGone
            }
            Unwanted::IsCancelled | Unwanted::TheLastHandleHasGone => Why::Cancelled,
        }
    }
}
/// One operation, before it [begins](Operations::begins) and until it's over.
pub struct Operation<S: Sys, E: OpEnd<S>> {
    nr: OpNr,
    memory: Ref<Pieces<S>>,
    /// Bare: a count of bytes.
    done: usize,
    stands: Stands,
    /// Always there: only a mistake lets go of it.
    ends: Option<Ref<dyn Ends<S, E::Asks>>>,
    /// Whoever tries it has this meanwhile.
    asks: Option<E::Asks>,
    /// It's one of so many that its program may have.
    _one: Share<S>,
    /// The model may let a try wait here.
    #[cfg(test)]
    page: Option<crate::model::operations::NeedsPage<S>>,
}
/// It takes the room for its place along, from its row to those that are over.
struct Placed<S: Sys, E: OpEnd<S>> {
    room: Room<S, E>,
    op: Operation<S, E>,
}
type Room<S, E> = Vacant<OpNr, Operation<S, E>, S>;
/// Memory for a side in one of the two maps that find it.
type RowRoom<S, E> = Vacant<Nr, Ref<Row<S, E>>, S>;
/// An operation that hasn't begun, with all that it will need.
pub struct NewOperation<S: Sys, E: OpEnd<S> = PipeEnd<S>>(Placed<S, E>);
impl<S: Sys, E: OpEnd<S>> NewOperation<S, E> {
    /// By this [`Operations::cancels`] finds it.
    pub fn nr(&self) -> OpNr {
        self.0.op.nr
    }
    /// The model's tries find bytes, so they get as far as the operation's memory. This one waits for a page there.
    #[cfg(test)]
    pub fn needs(mut self, page: crate::model::operations::NeedsPage<S>) -> Self {
        self.0.op.page = Some(page);
        self
    }
}
/// So many operations may a program have that nobody has told the end of, whatever they are at, and so many pieces may all of them have together. So
/// whoever has as many operations as it may has one piece for each. Both are guesses, which the first user may change. Each of them is the kernel's
/// memory, so there is an end to it.
pub const A_PROGRAM_MAY_HAVE: Most = Most {
    things: 65_536,
    parts: Parts(65_536),
};
/// Nothing has begun, and nobody hears of an end.
#[derive(Debug)]
pub enum NotBegun {
    NoMemory,
    /// The program has [as many](A_PROGRAM_MAY_HAVE) as it may.
    TooMany,
    /// See [`Pieces::MOST`].
    TooManyPieces,
    /// All of the program's operations together would have [more pieces](A_PROGRAM_MAY_HAVE) than they may.
    TooManyPiecesTogether,
    /// The container's programs have operations at as many sides as they may: [`AllOperations::new`].
    TooManySides,
    /// The last handle on that side has gone.
    NobodyHasAHandle,
    /// The program goes, and so does this thread.
    TheProgramGoes,
    /// The same, and it has heard so while it waited.
    Killed(Killed),
}
impl From<TakeError> for NotBegun {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NotBegun::NoMemory,
            TakeError::Killed(why) => NotBegun::Killed(why),
        }
    }
}
impl From<NoMore> for NotBegun {
    fn from(why: NoMore) -> Self {
        match why {
            NoMore::Things => NotBegun::TooMany,
            NoMore::Parts => NotBegun::TooManyPiecesTogether,
        }
    }
}
impl From<NoFork> for NotBegun {
    fn from(why: NoFork) -> Self {
        match why {
            NoFork::NoMemory => NotBegun::NoMemory,
            // No hidden thread counts there, so none is refused for this.
            NoFork::TooMany => NotBegun::TooMany,
            NoFork::Killed(why) => NotBegun::Killed(why),
        }
    }
}
/// One that is over, and nobody has told it yet.
struct Over<S: Sys, E: OpEnd<S>> {
    of: Operation<S, E>,
    how: HowItEnds,
}
impl<S: Sys, E: OpEnd<S>> Operation<S, E> {
    /// What has ended it, as it waited.
    fn ended_by(&self) -> Why {
        let Stands::IsOver(why) = self.stands else {
            stop("whoever left its row says why")
        };
        why.into()
    }
    /// It ends without another try. Bytes that have moved before are no less moved. Only a write that waits can have some.
    fn ends_here(self) -> Over<S, E> {
        let why = match self.done {
            1.. if wrong!(AHalfWriteSaysDone) => Why::Done,
            _ => self.ended_by(),
        };
        let bytes = if wrong!(ACancelForgetsTheBytes) {
            0
        } else {
            self.done
        };
        let how = HowItEnds { bytes, why };
        Over { how, of: self }
    }
    /// It leaves its row, and nobody tries it again.
    fn is_over(&mut self, why: Unwanted) {
        self.stands = Stands::IsOver(why)
    }
    /// Whoever tries it just now takes it out of its row.
    fn is_unwanted(&mut self, why: Unwanted) {
        if self.stands == Stands::IsBeingDone {
            self.stands = Stands::IsBeingDoneAndUnwanted(why)
        }
    }
    fn a_try(&mut self) -> Try<S, E> {
        Try {
            asks: must(self.asks.take(), IT_ASKS),
            nr: self.nr,
            memory: self.memory.clone(),
            done: self.done,
            #[cfg(test)]
            page: self.page.clone(),
        }
    }
}
impl<S: Sys, E: OpEnd<S>> Over<S, E> {
    /// Once for each, and with no lock held.
    fn tells(self, here: &mut Here<'_, '_, S>) {
        let asks = must(self.of.asks, IT_ASKS);
        if let Some(ends) = &self.of.ends {
            ends.ends_with(here, self.how, asks)
        }
    }
}

// ---- those that are over ------------------------------------------------------------------------

/// What all rows of a program share: the list of them, and the operations that didn't end in a call of their own. The hidden thread tells those.
pub struct Ended<S: Sys, E: OpEnd<S>> {
    list: Gate<List<S, E>, ObjectL, S>,
    /// A row is here for as long as its side has a handle. **Its last one takes it out,** and not only the program's end: whoever starts many
    /// programs opens and closes pipes for each.
    rows: Locked<Rows<S, E>, ObjectL, S>,
}
pub struct List<S: Sys, E: OpEnd<S>> {
    all: Map<OpNr, Operation<S, E>, S>,
    came: Times,
    /// The program's operations are over. Whatever still comes goes without a word.
    is_over: bool,
}
struct Rows<S: Sys, E: OpEnd<S>> {
    all: Map<Nr, Ref<Row<S, E>>, S>,
    is_over: bool,
}
impl<S: Sys, E: OpEnd<S>> Law for Rows<S, E> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys, E: OpEnd<S>> Pooled for Ended<S, E> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys, E: OpEnd<S>> List<S, E> {
    fn sight(&self) -> Sight {
        let is_there = self.all.first().is_some() && !wrong!(ACancelIsNoNewsForTheThread);
        Sight {
            there: is_there.into(),
            news: self.came,
        }
    }
}
impl<S: Sys, E: OpEnd<S>> State for List<S, E> {
    type Shared = ();
    type Want = Awaits;
    type Got = ();
    const NAME: &'static str = "operations that are over";
    fn ready(&self, _: &(), awaits: &Awaits) -> bool {
        awaits.is_met(self.sight())
    }
    fn take(&mut self, _: &(), _: &Awaits) {}
}
impl<S: Sys, E: OpEnd<S>> Ended<S, E> {
    fn gets<H: Level>(&self, at: &mut At<'_, H>, over: Placed<S, E>) {
        // It's dropped after the hold, if nobody wants it.
        let _late = self.list.with(at, |list, _| {
            if list.is_over && !wrong!(AnEndOutlivesItsProgram) {
                return Some(over);
            }
            let Placed { room, op } = over;
            list.all.insert(room, op.nr, op);
            list.came.once_more();
            None
        });
    }
    fn finds<H: Level>(&self, at: &mut At<'_, H>, side: Nr) -> Option<Ref<Row<S, E>>> {
        self.rows.with(at, |rows, _| rows.all.get(&side).cloned())
    }
    /// This row's side has gone. Whoever is still trying has a count of its own on it.
    fn forgets<H: Level>(&self, at: &mut At<'_, H>, row: &Row<S, E>) {
        // It's dropped after the hold.
        let _gone = self.rows.with(at, |rows, _| {
            let nr = row.side.nr();
            let is_this = (rows.all.get(&nr)).is_some_and(|one| ptr::eq(&raw const **one, row));
            is_this.then(|| rows.all.remove(&nr))
        });
    }
    /// The next one to be told.
    fn next(&self, at: &mut At<'_, Top>) -> Option<Over<S, E>> {
        let next = self.list.with(at, |list, _| {
            let first = *list.all.first()?.0;
            list.all.remove(&first)
        });
        next.map(Operation::ends_here)
    }
}

// ---- the row ------------------------------------------------------------------------------------

/// What one program wants of one side of one object. Its lock is `ObjectL`, and whoever has it takes no other.
pub struct Row<S: Sys, E: OpEnd<S>> {
    nr: Nr,
    line: Locked<Line<S, E>, ObjectL, S>,
    side: Ref<Side<S, E>>,
    ended: Ref<Ended<S, E>>,
    _counts: Share<S>,
}
struct Line<S: Sys, E: OpEnd<S>> {
    /// The only one that is ever tried. It stays here until it's over, also if only a part of it is done. So nobody's bytes come into the middle.
    first: Option<Placed<S, E>>,
    /// Without a first one there are none here either.
    others: Map<OpNr, Operation<S, E>, S>,
    /// The last handle has gone, or the program. Nobody comes here any more.
    is_closed: bool,
    /// The program goes, and its hidden thread has let go of this row. Nobody is told any more.
    is_over: bool,
    /// Only for `TheEntryDoesntLook`: all until here counts as heard.
    #[cfg(carrick_planted)]
    heard: Times,
}
impl<S: Sys, E: OpEnd<S>> Law for Line<S, E> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys, E: OpEnd<S>> Pooled for Row<S, E> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Where a new operation stands.
enum Comes<S: Sys, E: OpEnd<S>> {
    /// It's the first one, and stands there as *is being done*. Whoever has brought it tries.
    First(Try<S, E>),
    Behind,
    Refused(Placed<S, E>, Closes),
}
/// What a try needs of its operation. The operation itself stays in the row.
struct Try<S: Sys, E: OpEnd<S>> {
    nr: OpNr,
    memory: Ref<Pieces<S>>,
    asks: E::Asks,
    /// Bare: a count of bytes.
    done: usize,
    #[cfg(test)]
    page: Option<crate::model::operations::NeedsPage<S>>,
}
/// Who tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    ItsCall,
    TheThread,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closes {
    TheLastHandleGoes,
    TheProgramGoes,
}
impl From<Closes> for NotBegun {
    fn from(why: Closes) -> Self {
        match why {
            Closes::TheLastHandleGoes => NotBegun::NobodyHasAHandle,
            Closes::TheProgramGoes => NotBegun::TheProgramGoes,
        }
    }
}
/// What comes of a try, for whoever has made it.
struct Then<S: Sys, E: OpEnd<S>> {
    over: Option<Over<S, E>>,
    /// The program goes, so nobody hears of it.
    is_told: bool,
    /// Somebody waits in this row, so the entry has to be asked anew.
    asks: bool,
}
impl<S: Sys, E: OpEnd<S>> Line<S, E> {
    /// The first one leaves, and the next one takes its place.
    fn loses_the_first(&mut self) -> Option<Placed<S, E>> {
        let next = self.others.first().map(|(nr, _)| *nr);
        let next = next.and_then(|nr| self.others.take(&nr));
        replace(&mut self.first, next.map(|(room, op)| Placed { room, op }))
    }
    fn first_if_it_waits(&self) -> Option<&Placed<S, E>> {
        (self.first.as_ref()).filter(|first| first.op.stands == Stands::Waits)
    }
}
const IT_ASKS: &str = "whoever has tried gives back what the operation asks for";
const STAYS: &str = "whoever is being done stays in the row";
impl<S: Sys, E: OpEnd<S>> Row<S, E> {
    fn sight(&self, at: &mut At<'_, WatchL>) -> Sight {
        let sight = self.side.end.looks(at);
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) {
            let heard = self.line.with(at, |line, _| line.heard);
            let there = (sight.news > heard).into();
            return Sight { there, ..sight };
        }
        sight
    }
    #[cfg_attr(not(carrick_planted), expect(unused, reason = "for a mistake"))]
    fn awaits(&self, at: &mut At<'_, WatchL>, awaits: Awaits) -> Awaits {
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) && matches!(awaits, Awaits::Something) {
            let heard = self.line.with(at, |line, _| line.heard);
            return Awaits::SomethingNewerThan(heard);
        }
        awaits
    }
    fn comes(&self, at: &mut At<'_, Top>, new: Placed<S, E>) -> Comes<S, E> {
        self.line.with(at, |line, _| {
            let Placed { room, mut op } = new;
            if line.is_closed && !wrong!(ALateOneIsntRefused) {
                let why = if line.is_over {
                    Closes::TheProgramGoes
                } else {
                    Closes::TheLastHandleGoes
                };
                return Comes::Refused(Placed { room, op }, why);
            }
            if line.first.is_some() {
                op.stands = Stands::Waits;
                line.others.insert(room, op.nr, op);
                return Comes::Behind;
            }
            op.stands = Stands::IsBeingDone;
            let what = op.a_try();
            line.first = Some(Placed { room, op });
            Comes::First(what)
        })
    }
    /// The first one, if it waits. It's being done from now on.
    fn takes_the_first(&self, at: &mut At<'_, Top>) -> Option<Try<S, E>> {
        self.line.with(at, |line, _| {
            if wrong!(TheSecondIsTriedFirst)
                && let Some(second) = line.others.first().map(|(nr, _)| *nr)
                && let Some((room, op)) = line.others.take(&second)
                && let Some(first) = line.first.replace(Placed { room, op })
            {
                line.others.insert(first.room, first.op.nr, first.op);
            }
            let first = line.first.as_mut()?;
            // A call may be doing it. That one asks afterwards.
            if first.op.stands != Stands::Waits && !wrong!(TheThreadTriesWhatACallTries) {
                return None;
            }
            first.op.stands = Stands::IsBeingDone;
            Some(first.op.a_try())
        })
    }
    /// A try is over, and the operation has back what it asks for. `None` if nobody made it, because the last handle had gone by then.
    fn after(
        &self,
        at: &mut At<'_, Top>,
        (nr, asks): (OpNr, E::Asks),
        tried: Option<Tried>,
        by: By,
    ) -> Then<S, E> {
        self.line.with(at, |line, _| {
            let first = line.first.as_mut().filter(|first| first.op.nr == nr);
            let op = &mut must(first, STAYS).op;
            op.asks = Some(asks);
            let unwanted = match op.stands {
                Stands::IsBeingDoneAndUnwanted(why) => Some(why),
                Stands::Waits | Stands::IsBeingDone | Stands::IsOver(_) => {
                    tried.is_none().then_some(Unwanted::TheLastHandleHasGone)
                }
            };
            let tried = tried.unwrap_or(Tried {
                bytes: 0,
                so_far: SoFar::NotYet,
            });
            op.done = op.done.saturating_add(tried.bytes);
            let was_nothing = matches!((tried.so_far, tried.bytes), (SoFar::NotYet, 0));
            let bytes = op.done;
            let a_part = if bytes > 0 {
                self.side.end.a_part()
            } else {
                APart::IsNothing
            };
            let why = tried.so_far.why_it_ends(a_part, unwanted);
            let over = why.map(|why| {
                let how = if unwanted.is_some() && wrong!(ACancelForgetsTheBytes) {
                    let (bytes, why) = (0, Why::Cancelled);
                    HowItEnds { bytes, why }
                } else {
                    HowItEnds { bytes, why }
                };
                let Placed { op: of, .. } = must(line.loses_the_first(), STAYS);
                Over { of, how }
            });
            if over.is_none()
                && let Some(first) = &mut line.first
            {
                first.op.stands = Stands::Waits;
                if wrong!(ThePlaceIsLetGoTooSoon) {
                    first.op.ends = None
                }
            }
            let mut asks = line.first_if_it_waits().is_some();
            let forgets = match by {
                By::TheThread => wrong!(NobodyAsksForTheNext),
                By::ItsCall => wrong!(TheCallForgetsTheNext),
            };
            if forgets {
                asks &= over.is_none()
            }
            if wrong!(TheFasterOneIsForgotten) && by == By::TheThread && was_nothing {
                asks = false
            }
            Then {
                over,
                is_told: !line.is_over,
                asks,
            }
        })
    }
    /// Nobody wants this one any more. What waits is over at once. Whoever tries it just now decides after that. False if it isn't here.
    fn cancels(&self, at: &mut At<'_, Drain>, nr: OpNr) -> bool {
        let (is_here, over) = self.line.with(at, |line, _| {
            if let Some(first) = line.first.as_mut().filter(|first| first.op.nr == nr) {
                if first.op.stands == Stands::Waits {
                    first.op.is_over(Unwanted::IsCancelled);
                    return (true, line.loses_the_first());
                }
                first.op.is_unwanted(Unwanted::IsCancelled);
                return (true, None);
            }
            let over = line.others.take(&nr).map(|(room, mut op)| {
                op.is_over(Unwanted::IsCancelled);
                Placed { room, op }
            });
            (over.is_some(), over)
        });
        if let Some(over) = over {
            self.is_left_waiting(at, over)
        }
        is_here
    }
    /// The operation has left, and this row is still its program's. Nobody has told the end yet, and nobody has a lock.
    fn is_left_by<H: Level>(&self, at: &mut At<'_, H>, op: &mut Operation<S, E>, why: Why) {
        if let Some(asks) = &mut op.asks {
            self.side.end.is_left_by(&mut at.lend(), asks, why)
        }
    }
    /// The same for one that has waited, whoever has ended it. Then its end can be told.
    fn is_left_waiting<H: Level>(&self, at: &mut At<'_, H>, mut over: Placed<S, E>) {
        let why = over.op.ended_by();
        self.is_left_by(at, &mut over.op, why);
        self.ended.gets(at, over)
    }
    /// Nobody comes any more, and one that waits goes. `None` if none does.
    fn closes<H: Level>(&self, at: &mut At<'_, H>, why: Closes) -> Option<Placed<S, E>> {
        self.line.with(at, |line, _| {
            line.is_over |= why == Closes::TheProgramGoes;
            line.is_closed = true;
            // Nobody hears why, if the program goes.
            let unwanted = Unwanted::TheLastHandleHasGone;
            if let Some(first) = &mut line.first {
                first.op.is_unwanted(unwanted)
            }
            let mut over = if let Some(nr) = line.others.first().map(|(nr, _)| *nr) {
                let (room, op) = line.others.take(&nr)?;
                Placed { room, op }
            } else {
                let takes_all =
                    why == Closes::TheProgramGoes && wrong!(TheThreadTakesWhatACallTries);
                let waits = line.first_if_it_waits().is_some() || takes_all;
                line.first.take_if(|_| waits)?
            };
            over.op.is_over(unwanted);
            Some(over)
        })
    }
    fn leaves_its_side<H: Level>(&self, at: &mut At<'_, H>) {
        // It's dropped after the hold.
        let _gone = (self.side.tries).with(at, |tries, _| tries.rows.remove(&self.nr));
    }
    /// For the end of a scenario.
    #[cfg(test)]
    fn is_empty(&self, at: &mut At<'_, Top>) -> bool {
        self.line.with(at, |line, _| line.first.is_none())
    }
}
// ---- the side -----------------------------------------------------------------------------------

/// One end of something that programs have operations at: all that this file has to know of a pipe, and of whatever comes later.
///
/// **It wakes nobody and owns no operation.** It says what is there, in one way for whoever looks and whoever waits, and it makes one try. Which
/// operation is next, and what has ended it, is the row's to say.
///
/// It's a type and no `dyn`: an entry has its [`Places`](Self::Places) inside, and those know the gate that they are for. A program has one hidden
/// thread, so its personality has one such type, whatever its programs have operations at. If that is more than pipes, it's an enum of them, and
/// hands each call on.
/// **An operation has memory and a count,** for the bytes that it moves. What else it needs or gets, such as the connection of an accept, is in its
/// [`Asks`](Self::Asks).
pub trait OpEnd<S: Sys>: Sized + Send + Sync + 'static {
    /// Where an entry waits for this end.
    type Places: Default + Send + Sync;
    /// What an operation brings along beside its memory. A try may put in there what it has got, and it goes to [`Ends::ends_with`]. A pipe needs
    /// nothing.
    ///
    /// Nobody else has it. If the program goes, it's only dropped, as the operation is.
    type Asks: Send + Sync + 'static;
    /// Is there something to be had? The end of the other side counts too.
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight;
    /// The entry waits here from now on, in the place to which `W` leads. It looks in the same hold, and goes by what [`looks`](Self::looks) says.
    /// Whose entry it is says `K`, and that may be one for more ends than this.
    fn enrols<H: Level, K: Kind<S>, W: Way<K, S, Self::Places>>(
        &self,
        at: &mut At<'_, H>,
        entry: &Ref<Entry<K, S>>,
        awaits: Awaits,
    );
    /// It doesn't any more, if it did.
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &Self::Places);
    /// Shows [the idle check](AllIdle::look) the entry's place.
    fn audits(&self, idle: &mut AllIdle<'_, S>, places: &Self::Places) -> Result<(), Finding>;
    /// What a part of an operation is worth if no more comes. It's enough for a read, and nothing for a write.
    fn a_part(&self) -> APart;
    /// One try, like that of a new call that mustn't wait. It may wait for a page of the program, and never for whoever has the other side.
    fn tries(&self, here: &mut Here<'_, '_, S>, what: What<'_, S, Self::Asks>) -> Tried;
    /// An operation is over for this reason, and has left its row. **Here it lets go of whatever it has kept open,** because it may take long until
    /// somebody is told of the end. If its last handle has cut it off, and the other side is to hear of that, this is the place to say so.
    ///
    /// It comes once for each, before its end is told, and it may come after [`closes`](Self::closes). Not if the program goes: another one may have
    /// this end too.
    fn is_left_by(&self, _: &mut At<'_, Drain>, _: &mut Self::Asks, _: Why) {}
    /// The last handle has gone, nobody tries, and nobody will. It's said once.
    fn closes(&self, at: &mut At<'_, Drain>);
}
/// The way from an entry to the place that one end has in it. An enum of several ends has a place for each, and gives each the way to its own. It's a
/// type, because a gate keeps a plain `fn`, and that can't remember which way it was made of.
pub trait Way<K: Kind<S>, S: Sys, P> {
    fn place(entry: &Entry<K, S>) -> &P;
}
/// To [`Places::end`].
struct ToTheEnd;
impl<S: Sys, E: OpEnd<S>> Way<Ops<E>, S, E::Places> for ToTheEnd {
    fn place(entry: &One<S, E>) -> &E::Places {
        &entry.places.end
    }
}
/// What it's worth if only a part of an operation is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum APart {
    /// The operation is done.
    IsEnough,
    /// It isn't.
    IsNothing,
}
/// What an operation wants from its next try.
pub struct What<'a, S: Sys, A = ()> {
    /// What the operation [brings along](OpEnd::Asks).
    pub asks: &'a mut A,
    memory: &'a Pieces<S>,
    /// Bare: a count of bytes.
    done: usize,
    /// For a mistake.
    by: By,
}
impl<'a, S: Sys, A> What<'a, S, A> {
    /// The same for one of several kinds of ends: a part of what the operation brings along is for that one.
    pub fn with<B>(self, of: impl FnOnce(&'a mut A) -> &'a mut B) -> What<'a, S, B> {
        let What {
            asks,
            memory,
            done,
            by,
        } = self;
        What {
            asks: of(asks),
            memory,
            done,
            by,
        }
    }
    /// It waits for bytes, and wants none.
    pub fn wants_nothing(&self) -> bool {
        self.memory.len == 0
    }
    /// The memory behind what is done.
    pub fn rest<'s>(
        &self,
        space: &'s Space<S>,
    ) -> Transfer<'s, S, impl Iterator<Item = UserRange> + use<'a, S, A>> {
        let left = must(self.memory.len.checked_sub(self.done), "no more than it is");
        Transfer::of_pieces(space, self.memory.behind(self.done), left)
    }
}
/// What one try has done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tried {
    /// Bare: a count of bytes, in this try alone.
    pub bytes: usize,
    pub so_far: SoFar,
}
/// Where the operation stands after a try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoFar {
    Done,
    /// There is nothing more at the moment.
    NotYet,
    /// Nobody is at the other side: it has gone, or nobody has come there yet.
    NobodyIsThere,
    Broken,
    ItsOwnSideIsOver,
    Failed(Failed),
    /// The thread that has tried has to go.
    IsKilled,
}
impl SoFar {
    /// After a try, if that was the last. `None` if the operation waits on. Without a byte, `a_part` is nothing.
    fn why_it_ends(self, a_part: APart, unwanted: Option<Unwanted>) -> Option<Why> {
        match self {
            SoFar::NotYet if unwanted.is_none() => None,
            SoFar::Done => Some(Why::Done),
            _ if a_part == APart::IsEnough => Some(Why::Done),
            // Whoever is killed tells nobody.
            SoFar::NotYet | SoFar::IsKilled => {
                Some(unwanted.unwrap_or(Unwanted::IsCancelled).into())
            }
            SoFar::NobodyIsThere => Some(Why::NobodyIsThere),
            SoFar::Broken => Some(Why::Broken),
            SoFar::ItsOwnSideIsOver => Some(Why::ItsOwnSideIsOver),
            SoFar::Failed(why) => Some(Why::Failed(why)),
        }
    }
}
/// One side of one thing, such as a pipe, whoever has a handle on it. The personality's open file has it, and from then on **the side closes the end:**
/// not before the last handle has gone, and not while anybody's operation is being done there.
///
/// It counts the tries of all programs. No row can say that alone.
pub struct Side<S: Sys, E: OpEnd<S> = PipeEnd<S>> {
    end: E,
    tries: Locked<Tries<S, E>, ObjectL, S>,
    onlookers: Ref<Onlookers<Ops<E>, S>>,
    /// For whoever lets the last handle go, in parts.
    rest: NextPart,
}
struct Tries<S: Sys, E: OpEnd<S>> {
    /// Bare: so many go on.
    now: usize,
    the_last_handle_has_gone: bool,
    has_closed: bool,
    /// Nobody tried as the last handle went. So whoever let it go closes the side, once all that waited is over.
    closes_after_the_rows: bool,
    rows: Map<Nr, Ref<Row<S, E>>, S>,
}
impl<S: Sys, E: OpEnd<S>> Law for Tries<S, E> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys, E: OpEnd<S>> Pooled for Side<S, E> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys, E: OpEnd<S>> Tries<S, E> {
    /// Does whoever asks close the side now? Only one hears so.
    fn may_close(&mut self) -> bool {
        self.the_last_handle_has_gone && !replace(&mut self.has_closed, true)
    }
}
impl<S: Sys, E: OpEnd<S>> Side<S, E> {
    /// From now on the side has this end, and nobody else closes it.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static AllOperations<S, E>,
        end: E,
    ) -> Result<Ref<Side<S, E>>, TakeError> {
        let side = Side {
            end,
            tries: Locked::new(Tries {
                now: 0,
                the_last_handle_has_gone: false,
                has_closed: false,
                closes_after_the_rows: false,
                rows: Map::new(),
            }),
            onlookers: Onlookers::new(at, &from.lookouts)?,
            rest: NextPart::new(goes_on::<Self, S>),
        };
        Ref::new(at, &from.pools.sides, side)
    }
    fn nr(&self) -> Nr {
        self.onlookers.nr
    }
    /// For a test: how many try just now?
    ///
    /// Bare: a count of tries.
    #[doc(hidden)]
    pub fn tries_now<H: Level>(&self, at: &mut At<'_, H>) -> usize {
        self.tries.with(at, |tries, _| tries.now)
    }
    /// False if the last handle has gone. Then nobody tries any more.
    fn begins_a_try(&self, at: &mut At<'_, Top>) -> bool {
        self.tries.with(at, |tries, _| {
            let goes_on = !tries.the_last_handle_has_gone;
            tries.now = tries.now.saturating_add(usize::from(goes_on));
            goes_on
        })
    }
    /// If the last handle has gone meanwhile, whoever is the last to try closes the side.
    fn a_try_is_over(&self, at: &mut At<'_, Top>) {
        let closes = self.tries.with(at, |tries, _| {
            tries.now = must(tries.now.checked_sub(1), "whoever ends a try has begun one");
            (tries.now == 0 || wrong!(EachProgramClosesForItself)) && tries.may_close()
        });
        if closes {
            self.end.closes(&mut at.lend())
        }
    }
    /// The personality says so, because only that knows what a handle is, and nobody says it twice. It waits for nobody. All that waits at this
    /// side is over: a few operations now, and the others as the running thread [`finishes`] that.
    pub fn the_last_handle_goes(this: Ref<Self>, at: &mut At<'_, Drain>) {
        this.tries.with(at, |tries, _| {
            tries.the_last_handle_has_gone = true;
            let nobody_tries = tries.now == 0 || wrong!(TheEndComesBeforeTheLastBytes);
            tries.closes_after_the_rows = nobody_tries && tries.may_close()
        });
        ends_in_parts(this, at)
    }
    /// The whole call or try, once.
    fn tries_once(&self, here: &mut Here<'_, '_, S>, what: &mut Try<S, E>, by: By) -> Tried {
        #[cfg(test)]
        if let Some(why) = crate::model::operations::waits_for(what.page.as_ref(), here, by) {
            return why.into();
        }
        let what = What {
            asks: &mut what.asks,
            memory: &what.memory,
            done: what.done,
            by,
        };
        self.end.tries(here, what)
    }
}
impl<S: Sys, E: OpEnd<S>> InParts<S> for Side<S, E> {
    const REST: usize = offset_of!(Self, rest);
    /// The last handle has gone, so no row comes any more. One operation after the other leaves, and then its row does.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let few = if wrong!(TheLastHandleEndsAllAtOnce) {
            usize::MAX
        } else {
            A_FEW
        };
        for _ in 0..few {
            let first = |tries: &Tries<S, E>| tries.rows.first().map(|(_, row)| row.clone());
            let row = self.tries.with(at, |tries, _| first(tries));
            let Some(row) = row.filter(|_| !wrong!(AnOperationKeepsTheEndOpen)) else {
                self.has_no_rows(at);
                return false;
            };
            match row.closes(at, Closes::TheLastHandleGoes) {
                Some(over) => row.is_left_waiting(at, over),
                None => {
                    if !wrong!(ARowOutlivesItsSide) {
                        row.ended.forgets(at, &row)
                    }
                    row.leaves_its_side(at)
                }
            }
        }
        true
    }
}
impl<S: Sys, E: OpEnd<S>> Side<S, E> {
    fn has_no_rows(&self, at: &mut At<'_, Drain>) {
        let closes = self.tries.with(at, |tries, _| {
            let is_kept = wrong!(AnOperationKeepsTheEndOpen) && tries.rows.first().is_some();
            take(&mut tries.closes_after_the_rows) && !is_kept
        });
        if closes {
            self.end.closes(at)
        }
        // Everybody has been told by now. This only cleans up.
        Onlookers::ends(self.onlookers.clone(), at)
    }
}

// ---- the operations of a program ----------------------------------------------------------------

/// Where all of them come from. A personality whose programs can have operations has one, and shows it to the [idle check](Self::audit).
pub struct AllOperations<S: Sys, E: OpEnd<S> = PipeEnd<S>> {
    lookouts: Lookouts<Ops<E>, S>,
    pools: Pools<S, E>,
}
struct Pools<S: Sys, E: OpEnd<S>> {
    all: Pool<Operations<S, E>>,
    ended: Pool<Ended<S, E>>,
    rows: Pool<Row<S, E>>,
    sides: Pool<Side<S, E>>,
    pieces: Pool<Pieces<S>>,
    purses: Pool<Purse<S>>,
    serves: Pool<Serves<S, E>>,
}
impl<S: Sys, E: OpEnd<S>> Pools<S, E> {
    const fn new() -> Self {
        Pools {
            all: Pool::new::<S>(),
            ended: Pool::new::<S>(),
            rows: Pool::new::<S>(),
            sides: Pool::new::<S>(),
            pieces: Pool::new::<S>(),
            purses: Pool::new::<S>(),
            serves: Pool::new::<S>(),
        }
    }
}
impl<S: Sys, E: OpEnd<S>> AllOperations<S, E> {
    /// `rests` is the kernel's.
    ///
    /// Bare: at so many sides may all programs of a container have operations, together with all else that they watch.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        rests: &'static Rests<S>,
        most_sides: usize,
    ) -> Result<Self, TakeError> {
        let lookouts = Lookouts::new(at, rests, most_sides);
        lookouts.map(|lookouts| AllOperations {
            lookouts,
            pools: const { Pools::new() },
        })
    }
    /// While every CPU is idle: is there anything that a hidden thread should have heard of?
    pub fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.lookouts.audit(idle)
    }
}
/// One for each program that has ever had one. Its hidden thread has it, and so has each call.
pub struct Operations<S: Sys, E: OpEnd<S> = PipeEnd<S>> {
    from: &'static AllOperations<S, E>,
    lookout: Ref<Lookout<Ops<E>, S>>,
    ended: Ref<Ended<S, E>>,
    purse: Ref<Purse<S>>,
    _counts: Share<S>,
}
impl<S: Sys, E: OpEnd<S>> Pooled for Operations<S, E> {
    #[cfg_attr(not(carrick_planted), expect(unused, reason = "for a mistake"))]
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // The list is empty by now. Under this mistake it isn't, and each row has a count on what has the list.
        #[cfg(carrick_planted)]
        if wrong!(ALateOneIsntRefused) {
            drop(self.ended.rows.with(at, |rows, _| take(&mut rows.all)))
        }
    }
}
impl<S: Sys> Cx<'_, S> {
    /// This program's operations. The first call of all makes them, and the hidden thread that goes on with them. If that fails, nothing has
    /// begun.
    pub fn operations<E: OpEnd<S>>(
        &mut self,
        from: &'static AllOperations<S, E>,
    ) -> Result<Ref<Operations<S, E>>, NotBegun> {
        let by = self.process().container().tally().clone();
        let mut mine = None;
        let hidden = self.hidden_one(|at, me| {
            let new = Operations::new(at, me, from, by)?;
            mine = Some(new.clone());
            let role = Ref::new(at, &from.pools.serves, Serves(new))?;
            Ok(as_dyn!(role, dyn HiddenRole<S>))
        });
        let its = hidden.map(|hidden| {
            let role: Option<&dyn Any> = match hidden.hidden_role() {
                Some(role) => Some(role),
                None => None,
            };
            let serves = role.and_then(|role| role.downcast_ref::<Serves<S, E>>());
            must(serves, "a program with operations has a thread for them")
                .0
                .clone()
        });
        // Another thread was faster, or there is none. Nobody has seen this one.
        if let Some(mine) = mine
            && !(its.as_ref()).is_ok_and(|its| ptr::eq(&raw const **its, &raw const *mine))
            && !wrong!(TheOneThatNobodySeesStays)
        {
            Operations::lets_go(&mine, &mut self.at)
        }
        Ok(its?)
    }
}
impl<S: Sys, E: OpEnd<S>> Operations<S, E> {
    /// All that it needs, before anything has begun. It counts for `by`. Programs come here by [`Cx::operations`], and only a test without a
    /// process by itself.
    #[doc(hidden)]
    pub fn new(
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        from: &'static AllOperations<S, E>,
        by: Ref<Tally<S>>,
    ) -> Result<Ref<Self>, TakeError> {
        let list = Gate::new(List {
            all: Map::new(),
            came: Times::default(),
            is_over: false,
        });
        let rows = Locked::new(Rows {
            all: Map::new(),
            is_over: false,
        });
        let ended = Ref::new(at, &from.pools.ended, Ended { list, rows })?;
        let purse = Ref::new(at, &from.pools.purses, Purse::new(by.clone()))?;
        let onlookers = Onlookers::new(at, &from.lookouts)?;
        let operations = Operations {
            from,
            lookout: Lookout::new(at, &from.lookouts, by)?,
            ended,
            _counts: Purse::also(&purse, size_of::<Self>() + size_of::<Ended<S, E>>()),
            purse,
        };
        let this = Ref::new(at, &from.pools.all, operations)?;
        let watches = Watches::Ended(this.ended.clone());
        let asked = Asked {
            counts: Signs::Something,
            data: Key::Ended,
            // Two may be over at once, and the thread takes one after the other.
            after: if wrong!(TheSecondEndIsForgotten) {
                After::WaitsToBeAsked
            } else {
                After::Stays
            },
        };
        // The last step, because this entry has a count on the lookout, and only its end takes that away.
        let added = Lookout::in_turn(&this.lookout, at, me, |turn, at| {
            turn.adds(at, Key::Ended, (watches, &onlookers), asked)
        });
        match added {
            Ok(Ok(_)) => Ok(this),
            Ok(Err(NotAdded::Killed(why))) => Err(TakeError::Killed(why)),
            Ok(Err(NotAdded::NoMemory | NotAdded::TooMany | NotAdded::IsThere)) => {
                Err(TakeError::NoMemory)
            }
            Err(_) => Err(TakeError::Killed(must(
                me.word().alive().err(),
                "only a kill ends the wait for a lookout",
            ))),
        }
    }
    /// An operation with all that it will need. It hasn't begun, and may just be dropped. `ends` hears of its end.
    pub fn operation(
        &self,
        at: &mut At<'_, Top>,
        memory: Pieces<S>,
        ends: Ref<dyn Ends<S>>,
    ) -> Result<NewOperation<S, E>, NotBegun>
    where
        E: OpEnd<S, Asks = ()>,
    {
        self.operation_with(at, memory, (), ends)
    }
    /// The same for one that [brings something along](OpEnd::Asks). If it's refused, that is dropped.
    pub fn operation_with(
        &self,
        at: &mut At<'_, Top>,
        memory: Pieces<S>,
        asks: E::Asks,
        ends: Ref<dyn Ends<S, E::Asks>>,
    ) -> Result<NewOperation<S, E>, NotBegun> {
        // Its room is taken, whatever is in it.
        let parts = if wrong!(AnEmptyListCountsForNothing) {
            Parts(u32::try_from(memory.all.len()).unwrap_or(u32::MAX))
        } else {
            memory.room
        };
        let list = index(parts.0.into()).saturating_mul(size_of::<UserRange>());
        let bytes = Room::<S, E>::LEN
            .saturating_add(size_of::<Pieces<S>>())
            .saturating_add(list);
        let bytes = if wrong!(AnOperationCountsForNobody) {
            0
        } else {
            bytes
        };
        let one = Purse::one_more_of(&self.purse, bytes, parts, A_PROGRAM_MAY_HAVE)?;
        let memory = Ref::new(at, &self.from.pools.pieces, memory)?;
        let room = Vacant::new(at)?;
        let op = Operation {
            nr: OpNr(Nr::new::<S>()),
            memory,
            done: 0,
            stands: Stands::IsBeingDone,
            ends: Some(ends),
            asks: Some(asks),
            _one: one,
            #[cfg(test)]
            page: None,
        };
        Ok(NewOperation(Placed { room, op }))
    }
    /// This program's row at that side, with its entry. Whatever may fail does so here.
    ///
    /// The lookout's turn decides who makes it, and **nobody finds a row whose entry isn't there yet.** Whoever did would ask for nothing.
    fn row(
        &self,
        here: &mut Here<'_, '_, S>,
        side: &Ref<Side<S, E>>,
    ) -> Result<Ref<Row<S, E>>, NotBegun> {
        let Here { at, me, .. } = here;
        if let Some(row) = self.ended.finds(at, side.nr()) {
            return Ok(row);
        }
        let new = Row {
            nr: Nr::new::<S>(),
            line: Locked::new(Line {
                first: None,
                others: Map::new(),
                is_closed: false,
                is_over: false,
                #[cfg(carrick_planted)]
                heard: Times::default(),
            }),
            side: side.clone(),
            ended: self.ended.clone(),
            _counts: Purse::also(&self.purse, Self::A_ROW),
        };
        let new = Ref::new(at, &self.from.pools.rows, new)?;
        let (mut its, there) = (Some(Vacant::new(at)?), Vacant::new(at)?);
        if wrong!(TheRowIsThereBeforeItsEntry)
            && let Some(room) = its.take()
        {
            let insert = |rows: &mut Rows<S, E>| rows.all.insert(room, side.nr(), new.clone());
            drop(self.ended.rows.with(at, |rows, _| insert(rows)))
        }
        let key = Key::Side(side.nr());
        let made = Lookout::in_turn(&self.lookout, at, me, |turn, at| {
            if !wrong!(TheRowIsThereBeforeItsEntry)
                && let Some(row) = self.ended.finds(at, side.nr())
            {
                // Somebody else of this program was faster.
                return Ok(row);
            }
            let asked = Asked {
                counts: Signs::Nothing,
                ..asked(key)
            };
            let thing = (Watches::Side(new.clone()), &side.onlookers);
            match turn.adds(at, key, thing, asked) {
                // It may be there still from a row that has gone with the last handle. Then this one is too late as well.
                Ok(_) | Err(NotAdded::IsThere) => {}
                Err(NotAdded::NoMemory) => return Err(NotBegun::NoMemory),
                Err(NotAdded::TooMany) => return Err(NotBegun::TooManySides),
                Err(NotAdded::Killed(why)) => return Err(NotBegun::Killed(why)),
            }
            // The program's end takes away all that is there, and so does the last handle. Each looks once, so whoever comes behind that takes
            // its own away.
            if let Err(why) = self.shows(at, &new, its, there) {
                match turn.removes(at, key) {
                    Ok(()) | Err(NotThere) => {}
                }
                new.leaves_its_side(at);
                self.ended.forgets(at, &new);
                // Somebody of this program may have found it meanwhile.
                while let Some(over) = new.closes(at, why) {
                    match why {
                        Closes::TheLastHandleGoes => new.is_left_waiting(at, over),
                        // Nobody hears of it.
                        Closes::TheProgramGoes => drop(over),
                    }
                }
                return Err(why.into());
            }
            Ok(new.clone())
        });
        made.map_err(|_| NotBegun::TheProgramGoes)?
    }
    /// So many bytes for each row, wherever they lie.
    const A_ROW: usize = size_of::<Row<S, E>>() + 2 * RowRoom::<S, E>::LEN;
    /// The entry is there, so others may find the row. Says why, if that is too late.
    fn shows<H: Level>(
        &self,
        at: &mut At<'_, H>,
        row: &Ref<Row<S, E>>,
        its: Option<RowRoom<S, E>>,
        there: RowRoom<S, E>,
    ) -> Result<(), Closes> {
        if let Some(room) = its {
            let insert = |rows: &mut Rows<S, E>| rows.all.insert(room, row.side.nr(), row.clone());
            drop(self.ended.rows.with(at, |rows, _| insert(rows)))
        }
        let has_gone = row.side.tries.with(at, |tries, _| {
            tries.rows.insert(there, row.nr, row.clone());
            tries.the_last_handle_has_gone
        });
        if self.ended.rows.with(at, |rows, _| rows.is_over) && !wrong!(ALateOneIsntRefused) {
            return Err(Closes::TheProgramGoes);
        }
        if has_gone {
            return Err(Closes::TheLastHandleGoes);
        }
        Ok(())
    }
    /// A program's call. If the operation isn't over by the end of it, it goes on. Then this has told nobody.
    ///
    /// Whoever calls this has a handle on that side, or hears that nobody has.
    pub fn begins(
        &self,
        here: &mut Here<'_, '_, S>,
        side: &Ref<Side<S, E>>,
        new: NewOperation<S, E>,
    ) -> Result<(), NotBegun> {
        let NewOperation(new) = new;
        let row = self.row(here, side)?;
        #[cfg(carrick_planted)]
        if wrong!(TheFirstTryHasNoPlace) && row.line.with(here.at, |line, _| line.first.is_none()) {
            self.tries_before_it_comes(here, &row, new);
            return Ok(());
        }
        match row.comes(here.at, new) {
            Comes::First(what) => self.tries(here, &row, what, By::ItsCall),
            Comes::Behind => {}
            Comes::Refused(late, why) => {
                drop(late);
                return Err(why.into());
            }
        }
        Ok(())
    }
    /// Under a mistake.
    #[cfg(carrick_planted)]
    fn tries_before_it_comes(
        &self,
        here: &mut Here<'_, '_, S>,
        row: &Ref<Row<S, E>>,
        mut new: Placed<S, E>,
    ) {
        let mut what = new.op.a_try();
        let Tried { bytes, so_far } = row.side.tries_once(here, &mut what, By::ItsCall);
        new.op.asks = Some(what.asks);
        new.op.done += bytes;
        if so_far != SoFar::NotYet {
            let (bytes, why) = (new.op.done, Why::Done);
            let how = HowItEnds { bytes, why };
            return Over { of: new.op, how }.tells(here);
        }
        new.op.stands = Stands::Waits;
        row.line.with(here.at, |line, _| {
            if line.first.is_none() {
                line.first = Some(new)
            } else {
                line.others.insert(new.room, new.op.nr, new.op);
            }
        });
        self.asks(here, row)
    }
    /// One try, whoever makes it. No lock is held, and the operation stands in the row as *is being done*.
    fn tries(&self, here: &mut Here<'_, '_, S>, row: &Ref<Row<S, E>>, mut what: Try<S, E>, by: By) {
        let tried = row.side.begins_a_try(here.at).then(|| {
            let tried = row.side.tries_once(here, &mut what, by);
            row.side.a_try_is_over(here.at);
            tried
        });
        let Then {
            mut over,
            is_told,
            asks,
        } = row.after(here.at, (what.nr, what.asks), tried, by);
        if let Some(over) = &mut over
            && (is_told || wrong!(AGoingProgramCutsOff))
        {
            row.is_left_by(here.at, &mut over.of, over.how.why)
        }
        if asks {
            self.asks(here, row)
        }
        if let Some(over) = over {
            if wrong!(TheCallTellsAfterTheEnd) && by == By::ItsCall {
                over.tells(here)
            } else if is_told {
                tells(here, over)
            }
        }
    }
    /// It looks at what is there now, in the hold in which it enrols.
    fn asks(&self, here: &mut Here<'_, '_, S>, row: &Ref<Row<S, E>>) {
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) {
            let now = row.side.end.looks(here.at).news;
            row.line.with(here.at, |line, _| line.heard = now)
        }
        let key = Key::Side(row.side.nr());
        // If this thread has to go, so has the whole program, and nobody has to ask any more. And without the entry, the last handle has gone.
        match Lookout::in_turn(&self.lookout, here.at, here.me, |turn, at| {
            turn.asks_anew(at, key, asked(key))
        }) {
            Ok(Ok(()) | Err(NotThere)) | Err(_) => {}
        }
    }
    /// The program wants this one no more. It's told of the end all the same, and maybe that it was done: it doesn't wait for that here. False if
    /// it's over by now, or was never at this side.
    pub fn cancels(&self, here: &mut Here<'_, '_, S>, side: &Ref<Side<S, E>>, nr: OpNr) -> bool {
        let is_here = self.calls_off(&mut here.at.lend(), side, nr);
        #[cfg(carrick_planted)]
        if wrong!(ACancelIsNoNewsForTheThread)
            && let Some(row) = self.ended.finds(here.at, side.nr())
        {
            self.asks(here, &row)
        }
        is_here
    }
    /// The same for whoever is at a drain point, perhaps in another program: what the operation was for has gone with its last handle.
    ///
    /// **It has no lock between two of its holds, and in them it neither allocates nor sleeps.** They are the program's list of rows, the row, and the list of
    /// ends. Between the last two, [`OpEnd::is_left_by`] may have some of its own. If the program goes meanwhile, nobody is told, and the operation is dropped.
    pub fn calls_off(&self, at: &mut At<'_, Drain>, side: &Ref<Side<S, E>>, nr: OpNr) -> bool {
        let row = self.ended.finds(at, side.nr());
        row.is_some_and(|row| row.cancels(at, nr))
    }

    // ---- the thread --------------------------------------------------------------------------------

    /// What the hidden thread does, until it has to go. One entry in each round, and one end.
    pub(crate) fn goes_round(&self, here: &mut Here<'_, '_, S>) {
        while here.me.word().alive().is_ok() && self.a_round(here) {}
    }
    /// One of them. False if this thread has to go. It sleeps if there is nothing to do.
    #[doc(hidden)]
    pub fn a_round(&self, here: &mut Here<'_, '_, S>) -> bool {
        let Ok(taken) = Lookout::in_turn(&self.lookout, here.at, here.me, takes_one) else {
            return false;
        };
        match taken {
            None => {
                let slept = self.lookout.sleeps(here.at, here.me, Until::default());
                if slept.is_err() {
                    return false;
                }
            }
            Some(Watches::Ended(_)) => {}
            Some(Watches::Side(row)) => {
                if a_stopped_program_goes_on()
                    && let Some(what) = row.takes_the_first(here.at)
                {
                    self.tries(here, &row, what, By::TheThread)
                }
            }
        }
        if let Some(over) = self.ended.next(here.at) {
            tells(here, over)
        }
        S::pauses(&mut here.at.lend());
        true
    }
    /// On the hidden thread's way out, before it retires, or if nobody has ever seen this. It tells nobody. What is being tried just now stays: its
    /// call takes that away.
    #[doc(hidden)]
    pub fn lets_go(&self, at: &mut At<'_, Top>) {
        let mut rows = self.ended.rows.with(at, |rows, _| {
            rows.is_over = true;
            #[cfg(carrick_planted)]
            if wrong!(ALateOneIsntRefused) {
                return Map::new();
            }
            take(&mut rows.all)
        });
        #[cfg(carrick_planted)]
        if wrong!(ALateOneIsntRefused) {
            self.closes_all_and_forgets_none(at)
        }
        let mut few = Portion::default();
        while let Some((nr, row)) = rows.first().map(|(nr, row)| (*nr, row.clone())) {
            while let Some(over) = row.closes(at, Closes::TheProgramGoes) {
                drop(over);
                few.one_more::<S>(at)
            }
            row.leaves_its_side(at);
            drop(rows.remove(&nr));
            few.one_more::<S>(at)
        }
        let left = self.ended.list.with(at, |list, _| {
            list.is_over = true;
            take(&mut list.all)
        });
        for over in left.apart() {
            drop(over);
            few.one_more::<S>(at)
        }
        Lookout::ends(self.lookout.clone(), &mut at.lend());
        finishes::<S>(&mut at.lend())
    }
    /// Under a mistake: of the first row.
    #[cfg(carrick_planted)]
    fn tells_what_is_left(&self, here: &mut Here<'_, '_, S>) {
        let first = |rows: &Rows<S, E>| rows.all.first().map(|(_, row)| row.clone());
        if let Some(row) = self.ended.rows.with(here.at, |rows, _| first(rows)) {
            while let Some(over) = row.closes(here.at, Closes::TheProgramGoes) {
                over.op.ends_here().tells(here)
            }
        }
    }
    /// Under a mistake.
    #[cfg(carrick_planted)]
    fn closes_all_and_forgets_none(&self, at: &mut At<'_, Top>) {
        let first = self
            .ended
            .rows
            .with(at, |rows, _| rows.all.first().map(|(_, row)| row.clone()));
        if let Some(row) = first {
            while let Some(over) = row.closes(at, Closes::TheProgramGoes) {
                drop(over)
            }
            row.leaves_its_side(at)
        }
    }
    /// All have gone. For the end of a scenario.
    #[cfg(test)]
    pub(crate) fn is_empty(&self, at: &mut At<'_, Top>) -> bool {
        let first = |rows: &Rows<S, E>| rows.all.first().map(|(_, row)| row.clone());
        let first = self.ended.rows.with(at, |rows, _| first(rows));
        let is_told = |list: &List<S, E>| list.all.first().is_none();
        first.is_none_or(|row| row.is_empty(at))
            && self.ended.list.with(at, |list, _| is_told(list))
    }
    /// For a test: does the program know of any side?
    #[doc(hidden)]
    pub fn has_a_row(&self, at: &mut At<'_, Top>) -> bool {
        (self.ended.rows).with(at, |rows, _| rows.all.first().is_some())
    }
}
/// **The one place that decides what becomes of a stopped program's operations:** they go on, and may end while it's stopped. It hears of that
/// once it runs again. The bytes come in as from a device. The hidden thread asks here before each try.
///
/// If they are to stand still one day, whoever lets the program run again also has to wake the hidden thread.
fn a_stopped_program_goes_on() -> bool {
    true
}
/// Whoever is on its way out tells nobody.
fn tells<S: Sys, E: OpEnd<S>>(here: &mut Here<'_, '_, S>, over: Over<S, E>) {
    if here.me.word().alive().is_ok() || wrong!(ItTellsAfterTheEnd) {
        over.tells(here)
    }
}
/// So many have gone since the last pause.
#[derive(Default)]
struct Portion(usize);
impl Portion {
    fn one_more<S: Sys>(&mut self, at: &mut At<'_, Top>) {
        self.0 = self.0.saturating_add(1);
        if self.0 >= A_FEW && !wrong!(AllOperationsGoAtOnce) {
            self.0 = 0;
            S::pauses(&mut at.lend())
        }
    }
}
fn asked<S: Sys, E: OpEnd<S>>(key: Key) -> Asked<Ops<E>, S> {
    Asked {
        counts: Signs::Something,
        data: key,
        after: After::WaitsToBeAsked,
    }
}
/// The next one in line. It's settled at once, so whoever asks anew from here on is heard.
fn takes_one<S: Sys, E: OpEnd<S>>(
    turn: &Turn<'_, Ops<E>, S>,
    at: &mut At<'_, SizeL>,
) -> Option<Watches<S, E>> {
    let mut way = turn.begins(at);
    let taken = turn.next(at, &mut way)?;
    let entry = turn.entry(at, taken.data);
    turn.settles(at, taken);
    Some(entry?.thing.clone())
}

/// What the hidden thread of a program with operations does. The rest of its life is in `hidden.rs`.
struct Serves<S: Sys, E: OpEnd<S>>(Ref<Operations<S, E>>);
impl<S: Sys, E: OpEnd<S>> Pooled for Serves<S, E> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys, E: OpEnd<S>> HiddenRole<S> for Serves<S, E> {
    fn lives(&self, cx: &mut Hidden<'_, S>) {
        let Serves(operations) = self;
        let here = &mut Here {
            at: &mut cx.at,
            me: &cx.me,
            space: &cx.space,
        };
        operations.goes_round(here);
        #[cfg(carrick_planted)]
        if wrong!(ItTellsAfterTheEnd) {
            operations.tells_what_is_left(here)
        }
        operations.lets_go(&mut cx.at)
    }
}
