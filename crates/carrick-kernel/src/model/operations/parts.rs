//! What the kernel doesn't have yet: the row, the states, the hidden thread's loop, and its life beside the members of its process.
//!
//! **All of this is the model's own, in the shape that the kernel's code will have.** The lookout, the pipe, the gate, the words, the locks and
//! the memory are the kernel's. These are the differences:
//!
//! - The rows are `Vec`s here. The kernel's need room that the call has taken before.
//! - An operation has one piece of memory.
//! - [`Folk`] stands for `Members`, because the page changes that: a field for the hidden thread, a second way in, the hold of the last
//!   [`goes`](Folk::goes), and the hold in which the hidden one [retires](Folk::retires). All else there does what `process.rs` does, and has its
//!   names. It has no load, no container and no loan.
use super::super::platform::{Loom, top};
use crate::{
    AllIdle, Finding, Phase, ThreadId, drain_here, finishes,
    lookout::{
        self, After, Asked, Entry, Kind, Lookout, Lookouts, NotAdded, Nth, Onlookers, Saw, Sight,
        Thing, Times, Turn,
    },
    pipe::{Awaits, Begins, Counts, End, Moved, Reader, Seen, Sees, Writer},
    process::Goes,
};
use carrick_mem::{Nr, Pool, Pooled, Ref, Space, Sys, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Gate, Killed, Law, Level, Locked, MembersL, Node, ObjectL, State, Top,
    Until, WatchL, Word,
};
use carrick_wire::{End as ProcessEnd, How, wrong};
use core::{mem::take, ops::BitOr};
use std::{sync::Arc, vec::Vec};

/// The kind of lookout that a program's operations have.
pub struct Ops;
/// What an entry stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// Those that are over, and nobody has told their ends yet. **This isn't on the page.** A cancel ends an operation, and the pipe has no news
    /// then. The thread has one wait, so something has to come into its line for that.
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
pub enum Watches<S: Sys> {
    Ended(Ref<Ended<S>>),
    Side(Ref<Row<S>>),
}
impl<S: Sys> Clone for Watches<S> {
    fn clone(&self) -> Self {
        match self {
            Watches::Ended(ended) => Watches::Ended(ended.clone()),
            Watches::Side(row) => Watches::Side(row.clone()),
        }
    }
}
pub struct Places<S: Sys> {
    /// Only for the model, see its `Drop`.
    was_at: std::sync::OnceLock<Watches<S>>,
    ended: Node<List<S>, ObjectL, S>,
    pipe: Node<Seen, ObjectL, S>,
}
/// Whoever drops the last count on an entry sees what the others did with its nodes, because a [`Ref`] goes with `Release` and `Acquire`. But that
/// count isn't loom's. So here it looks once more under the locks that the others had, and loom knows it too. This changes nothing.
impl<S: Sys> Drop for Places<S> {
    fn drop(&mut self) {
        match self.was_at.get() {
            Some(Watches::Ended(ended)) => {
                ended.list.withdraw(&mut top(), &self.ended);
            }
            Some(Watches::Side(row)) => row.side.sees().withdraw(&mut top(), &self.pipe),
            None => {}
        }
    }
}
impl<S: Sys> Default for Places<S> {
    fn default() -> Self {
        Places {
            was_at: std::sync::OnceLock::new(),
            ended: Node::new(),
            pipe: Node::new(),
        }
    }
}
type One<S> = Entry<Ops, S>;
impl<S: Sys> Kind<S> for Ops {
    type Key = Key;
    type Data = Key;
    type Signs = Signs;
    type Thing = Watches<S>;
}
impl<S: Sys> Thing<Ops, S> for Watches<S> {
    type Places = Places<S>;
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
    fn enrols(
        entry: &Ref<One<S>>,
        _: Nth,
        at: &mut At<'_, WatchL>,
        (): (),
        awaits: lookout::Awaits,
    ) {
        entry.places.was_at.get_or_init(|| entry.thing.clone());
        match &entry.thing {
            Watches::Ended(ended) => {
                (ended.list).enrol(at, entry, |one: &One<S>| &one.places.ended, awaits)
            }
            Watches::Side(row) => {
                let awaits = row.awaits(at, awaits);
                (row.side.sees()).enrol(at, entry, |one: &One<S>| &one.places.pipe, awaits)
            }
        }
    }
    fn withdraws(entry: &One<S>, gate: Nth, at: &mut At<'_, WatchL>) {
        if gate == Nth::Second {
            return;
        }
        match &entry.thing {
            Watches::Ended(ended) => {
                ended.list.withdraw(at, &entry.places.ended);
            }
            Watches::Side(row) => row.side.sees().withdraw(at, &entry.places.pipe),
        }
    }
    /// No model asks the idle check.
    fn audits(_: &One<S>, _: Nth, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}

// ---- an operation -------------------------------------------------------------------------------

/// Which operation of its program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpNr(pub u8);
/// How an operation has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HowItEnds {
    /// Bare: a count of bytes.
    Done(usize),
    Cancelled,
    /// The other side has gone.
    NobodyIsThere,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stands {
    Waits,
    IsBeingDone,
    IsBeingDoneAndUnwanted,
}
/// It's *over* once it has left its row. Whoever has it then tells its end, or drops it.
pub struct Operation<S: Sys> {
    pub nr: OpNr,
    pub memory: UserRange,
    /// Bare: a count of bytes.
    done: usize,
    stands: Stands,
    /// Its count on the place that hears of the end. Always there: only a mistake lets go of it.
    place: Option<Ref<Place<S>>>,
    page: Option<NeedsPage<S>>,
}
impl<S: Sys> Operation<S> {
    pub fn new(nr: u8, memory: UserRange, place: &Ref<Place<S>>) -> Self {
        Operation {
            nr: OpNr(nr),
            memory,
            done: 0,
            stands: Stands::IsBeingDone,
            place: Some(place.clone()),
            page: None,
        }
    }
    /// This one's try finds bytes, so it gets as far as the operation's memory.
    pub fn needs(self, by: By, page: &Arc<Gate<Page, ObjectL, S>>) -> Self {
        let page = Some((by, page.clone()));
        Operation { page, ..self }
    }
    /// It ends without another try. Bytes that have moved before are no less moved.
    fn ends_here(self) -> Over<S> {
        let how = match self.done {
            _ if wrong!(ACancelForgetsTheBytes) => HowItEnds::Cancelled,
            0 => HowItEnds::Cancelled,
            bytes => HowItEnds::Done(bytes),
        };
        Over { how, of: self }
    }
}
/// One that is over, and nobody has told it yet.
pub struct Over<S: Sys> {
    of: Operation<S>,
    how: HowItEnds,
}
impl<S: Sys> Over<S> {
    /// What the personality wants to do at the end. Once for each, and with no lock held.
    fn tells(self, at: &mut At<'_, Top>) {
        let Over { of, how } = self;
        if let Some(place) = &of.place {
            place.told.with(at, |told, _| told.hears(of.nr, how))
        }
    }
}
/// Its memory waits for this page, if the scenario has one. In the kernel the copy itself would.
type NeedsPage<S> = (By, Arc<Gate<Page, ObjectL, S>>);
/// A page of a program that comes from far away, or never.
pub struct Page {
    pub is_there: bool,
}
impl State for Page {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a page of the model's";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.is_there
    }
    fn take(&mut self, _: &(), (): &()) {}
}
/// Where a program hears of its operations. The personality's: a port, or a queue.
pub struct Place<S: Sys> {
    pub told: Gate<Told, ObjectL, S>,
    /// So many ends it had heard of as it went. It outlives the place.
    pub last: Arc<std::sync::Mutex<Option<usize>>>,
}
impl<S: Sys> Pooled for Place<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let many = self.told.with(at, |told, _| told.0.len());
        *self.last.lock().expect("nobody has it") = Some(many)
    }
}
#[derive(Default)]
pub struct Told(Vec<(OpNr, HowItEnds)>);
impl Told {
    fn hears(&mut self, nr: OpNr, how: HowItEnds) {
        let twice = self.0.iter().any(|(one, _)| *one == nr);
        assert!(!twice, "an operation has two ends");
        self.0.push((nr, how))
    }
}
/// Waits until so many have ended, and hears of all.
impl State for Told {
    type Shared = ();
    type Want = usize;
    type Got = Vec<(OpNr, HowItEnds)>;
    const NAME: &'static str = "the ends of operations";
    fn ready(&self, _: &(), many: &usize) -> bool {
        self.0.len() >= *many
    }
    fn take(&mut self, _: &(), _: &usize) -> Self::Got {
        self.0.clone()
    }
}

/// What all rows of a program share: the list of them, and the operations that didn't end in a call of their own. The thread tells those.
pub struct Ended<S: Sys> {
    list: Gate<List<S>, ObjectL, S>,
    /// A row is here for as long as its side has a handle. **Its last one takes it out,** and not only the program's end: whoever starts many
    /// programs opens and closes pipes for each.
    rows: Locked<Rows<S>, ObjectL, S>,
}
pub struct List<S: Sys> {
    all: Vec<Over<S>>,
    came: Times,
    /// The program's operations are over. Whatever still comes goes without a word.
    is_over: bool,
}
impl<S: Sys> Pooled for Ended<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> List<S> {
    fn sight(&self) -> Sight {
        let is_there = !self.all.is_empty() && !wrong!(ACancelIsNoNewsForTheThread);
        Sight {
            there: is_there.into(),
            news: self.came,
        }
    }
}
impl<S: Sys> State for List<S> {
    type Shared = ();
    type Want = lookout::Awaits;
    type Got = ();
    const NAME: &'static str = "operations that are over";
    fn ready(&self, _: &(), awaits: &lookout::Awaits) -> bool {
        awaits.is_met(self.sight())
    }
    fn take(&mut self, _: &(), _: &lookout::Awaits) {}
}
impl<S: Sys> Ended<S> {
    fn gets<H: Level>(&self, at: &mut At<'_, H>, over: Over<S>) {
        // It's dropped after the hold, if nobody wants it.
        let _late = self.list.with(at, |list, _| {
            if list.is_over {
                return Some(over);
            }
            list.all.push(over);
            list.came.once_more();
            None
        });
    }
    /// This row's side has gone. Whoever is still trying has a count of its own on it.
    fn forgets<H: Level>(&self, at: &mut At<'_, H>, row: &Row<S>) {
        let gone = self.rows.with(at, |rows, _| {
            let is_this = |one: &mut Ref<Row<S>>| core::ptr::eq(&raw const **one, row);
            rows.all.extract_if(.., is_this).collect::<Vec<_>>()
        });
        drop(gone)
    }
    fn next(&self, at: &mut At<'_, Top>) -> Option<Over<S>> {
        (self.list).with(at, |list, _| {
            (!list.all.is_empty()).then(|| list.all.remove(0))
        })
    }
}

// ---- the row ------------------------------------------------------------------------------------

/// What one program wants of one side of one object, first come, first served. Its lock is `ObjectL`, and whoever has it takes no other.
pub struct Row<S: Sys> {
    line: Locked<Line<S>, ObjectL, S>,
    side: Ref<Side<S>>,
    ended: Ref<Ended<S>>,
}
struct Line<S: Sys> {
    all: Vec<Operation<S>>,
    /// The last handle has gone, or the program. Nobody comes here any more.
    is_closed: bool,
    /// The program goes, and its hidden thread has let go of this row. Nobody is told any more.
    is_over: bool,
    /// Only for `TheEntryDoesntLook`: all until here counts as heard.
    #[cfg(carrick_planted)]
    heard: Times,
}
impl<S: Sys> Law for Line<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Row<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Where a new operation stands.
enum Comes<S: Sys> {
    /// It's the first one, and stands there as *is being done*. Whoever has brought it tries.
    First,
    Behind,
    Refused(Operation<S>),
}
/// What a try needs of its operation. The operation itself stays in the row.
pub struct Try<S: Sys> {
    nr: OpNr,
    rest: UserRange,
    /// It goes on after some bytes. Only a mistake asks.
    #[cfg_attr(not(carrick_planted), expect(dead_code, reason = "see above"))]
    has_begun: bool,
    page: Option<NeedsPage<S>>,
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
/// What comes of a try, for whoever has made it.
struct Then<S: Sys> {
    over: Option<Over<S>>,
    /// The program goes, so nobody hears of it.
    is_told: bool,
    /// Somebody waits in this row, so the entry has to be asked anew.
    asks: bool,
}
impl<S: Sys> Operation<S> {
    fn a_try(&self) -> Try<S> {
        let (_, rest) = self.memory.split_at(self.done).expect("no more than it is");
        Try {
            nr: self.nr,
            rest,
            has_begun: self.done > 0,
            page: self.page.clone(),
        }
    }
}
impl<S: Sys> Row<S> {
    fn sight(&self, at: &mut At<'_, WatchL>) -> Sight {
        let sight = self.side.sees().look(at).sight(Counts::All);
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) {
            let heard = self.line.with(at, |line, _| line.heard);
            let there = (sight.news > heard).into();
            return Sight { there, ..sight };
        }
        sight
    }
    fn awaits(
        &self,
        #[cfg_attr(not(carrick_planted), expect(unused, reason = "for a mistake"))] at: &mut At<
            '_,
            WatchL,
        >,
        awaits: lookout::Awaits,
    ) -> Awaits {
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) && matches!(awaits, lookout::Awaits::Something) {
            let heard = self.line.with(at, |line, _| line.heard);
            return Awaits::new(Counts::All, lookout::Awaits::SomethingNewerThan(heard));
        }
        Awaits::new(Counts::All, awaits)
    }
    fn comes(&self, at: &mut At<'_, Top>, mut op: Operation<S>) -> Comes<S> {
        self.line.with(at, |line, _| {
            if line.is_closed && !wrong!(ALateOneIsntRefused) {
                return Comes::Refused(op);
            }
            let is_first = line.all.is_empty();
            op.stands = if is_first {
                Stands::IsBeingDone
            } else {
                Stands::Waits
            };
            line.all.push(op);
            if is_first {
                Comes::First
            } else {
                Comes::Behind
            }
        })
    }
    /// The first one, if it waits. It's being done from now on.
    fn takes_the_first(&self, at: &mut At<'_, Top>) -> Option<Try<S>> {
        self.line.with(at, |line, _| {
            let is_wrong = wrong!(TheSecondIsTriedFirst) && line.all.len() > 1;
            let first = line.all.get_mut(usize::from(is_wrong))?;
            // A call may be doing it. That one asks afterwards.
            if first.stands != Stands::Waits && !wrong!(TheThreadTriesWhatACallTries) {
                return None;
            }
            first.stands = Stands::IsBeingDone;
            Some(first.a_try())
        })
    }
    /// A try is over. `None` if nobody made it, because the last handle had gone by then.
    fn after(&self, at: &mut At<'_, Top>, nr: OpNr, moved: Option<Moved>, by: By) -> Then<S> {
        self.line.with(at, |line, _| {
            let place = line.all.iter().position(|op| op.nr == nr);
            let place = place.expect("whoever is being done stays in the row");
            let op = &mut line.all[place];
            let is_unwanted = op.stands == Stands::IsBeingDoneAndUnwanted || moved.is_none();
            let moved = moved.unwrap_or(Moved {
                bytes: 0,
                end: End::WouldWait,
            });
            op.done += moved.bytes;
            let was_nothing = matches!((&moved.end, moved.bytes), (End::WouldWait, 0));
            let how = match (moved.end, op.done) {
                (End::Done, bytes) => Some(HowItEnds::Done(bytes)),
                (End::WouldWait, _) if !is_unwanted => None,
                (End::WouldWait, 0) => Some(HowItEnds::Cancelled),
                (End::NobodyReads | End::NobodyWrites, 0) => Some(HowItEnds::NobodyIsThere),
                (End::NoPage | End::Ended(_), 0) => Some(HowItEnds::Failed),
                (End::Pause, _) => unreachable!("whoever mustn't wait never pauses"),
                (_, bytes) => Some(HowItEnds::Done(bytes)),
            };
            let forgets = is_unwanted && wrong!(ACancelForgetsTheBytes);
            let how = how.map(|how| if forgets { HowItEnds::Cancelled } else { how });
            let over = how.map(|how| Over {
                of: line.all.remove(place),
                how,
            });
            if over.is_none() {
                let op = &mut line.all[place];
                op.stands = Stands::Waits;
                if wrong!(ThePlaceIsLetGoTooSoon) {
                    op.place = None
                }
            }
            let mut asks = line
                .all
                .first()
                .is_some_and(|op| op.stands == Stands::Waits);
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
            let is_told = !line.is_over;
            Then {
                over,
                is_told,
                asks,
            }
        })
    }
    /// Nobody wants this one any more. What waits is over at once. Whoever tries it just now decides after that.
    fn cancels(&self, at: &mut At<'_, Top>, nr: OpNr) {
        let over = self.line.with(at, |line, _| {
            let place = line.all.iter().position(|op| op.nr == nr)?;
            if line.all[place].stands == Stands::Waits {
                return Some(line.all.remove(place).ends_here());
            }
            line.all[place].stands = Stands::IsBeingDoneAndUnwanted;
            None
        });
        if let Some(over) = over {
            self.ended.gets(at, over)
        }
    }
    /// Nobody comes any more, and one that waits goes. `None` if none does.
    fn closes<H: Level>(&self, at: &mut At<'_, H>, why: Closes) -> Option<Over<S>> {
        self.line.with(at, |line, _| {
            line.is_over |= why == Closes::TheProgramGoes;
            line.is_closed = true;
            for op in &mut line.all {
                if op.stands == Stands::IsBeingDone {
                    op.stands = Stands::IsBeingDoneAndUnwanted
                }
            }
            let takes_all = why == Closes::TheProgramGoes && wrong!(TheThreadTakesWhatACallTries);
            let waits = |op: &Operation<S>| op.stands == Stands::Waits || takes_all;
            let place = line.all.iter().position(waits)?;
            Some(line.all.remove(place).ends_here())
        })
    }
    fn leaves_its_side<H: Level>(&self, at: &mut At<'_, H>) {
        let gone = self.side.tries.with(at, |tries, _| {
            let is_this = |one: &mut Ref<Row<S>>| core::ptr::eq(&raw const **one, self);
            tries.rows.extract_if(.., is_this).collect::<Vec<_>>()
        });
        drop(gone)
    }
    fn is_empty(&self, at: &mut At<'_, Top>) -> bool {
        self.line.with(at, |line, _| line.all.is_empty())
    }
}

// ---- the side -----------------------------------------------------------------------------------

pub enum PipeEnd<S: Sys> {
    Reads(Arc<Reader<S>>),
    Writes(Arc<Writer<S>>),
}
/// One side of one pipe, whoever has a handle on it. The personality's open file has it.
///
/// **It counts the tries of all programs.** The page has a row for each program, and "nothing is being done at it" is about all of them. No row
/// can say that alone.
pub struct Side<S: Sys> {
    end: PipeEnd<S>,
    tries: Locked<Tries<S>, ObjectL, S>,
    onlookers: Ref<Onlookers<Ops, S>>,
}
struct Tries<S: Sys> {
    /// Bare: so many go on.
    now: usize,
    the_last_handle_has_gone: bool,
    has_closed: bool,
    rows: Vec<Ref<Row<S>>>,
}
impl<S: Sys> Law for Tries<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Side<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Tries<S> {
    /// Does whoever asks close the side now? Only one hears so.
    fn may_close(&mut self) -> bool {
        self.the_last_handle_has_gone && !core::mem::replace(&mut self.has_closed, true)
    }
}
impl<S: Sys> Side<S> {
    pub fn new(at: &mut At<'_, Top>, pools: &'static Pools<S>, end: PipeEnd<S>) -> Ref<Side<S>> {
        let side = Side {
            end,
            tries: Locked::new(Tries {
                now: 0,
                the_last_handle_has_gone: false,
                has_closed: false,
                rows: Vec::new(),
            }),
            onlookers: Onlookers::new(at, pools.lookouts).expect(MEMORY),
        };
        Ref::new(at, &pools.sides, side).expect(MEMORY)
    }
    fn sees(&self) -> Sees<S> {
        match &self.end {
            PipeEnd::Reads(end) => end.sees(),
            PipeEnd::Writes(end) => end.sees(),
        }
    }
    /// False if the last handle has gone. Then nobody tries any more.
    fn begins_a_try(&self, at: &mut At<'_, Top>) -> bool {
        self.tries.with(at, |tries, _| {
            let goes_on = !tries.the_last_handle_has_gone;
            tries.now += usize::from(goes_on);
            goes_on
        })
    }
    /// If the last handle has gone meanwhile, whoever is the last to try closes the side.
    fn a_try_is_over(&self, at: &mut At<'_, Top>) {
        let closes = self.tries.with(at, |tries, _| {
            tries.now -= 1;
            (tries.now == 0 || wrong!(EachProgramClosesForItself)) && tries.may_close()
        });
        if closes {
            self.closes(&mut at.lend())
        }
    }
    fn closes(&self, at: &mut At<'_, Drain>) {
        match &self.end {
            PipeEnd::Reads(end) => end.close(at),
            PipeEnd::Writes(end) => end.close(at),
        }
    }
    /// The personality says so, because only that knows what a handle is. It waits for nobody.
    pub fn the_last_handle_goes(&self, at: &mut At<'_, Drain>) {
        let (rows, closes) = self.tries.with(at, |tries, _| {
            tries.the_last_handle_has_gone = true;
            let nobody_tries = tries.now == 0 || wrong!(TheEndComesBeforeTheLastBytes);
            let is_kept = wrong!(AnOperationKeepsTheEndOpen) && !tries.rows.is_empty();
            if is_kept {
                return (Vec::new(), false);
            }
            (take(&mut tries.rows), nobody_tries && tries.may_close())
        });
        for row in rows {
            while let Some(over) = row.closes(at, Closes::TheLastHandleGoes) {
                row.ended.gets(at, over)
            }
            if !wrong!(ARowOutlivesItsSide) {
                row.ended.forgets(at, &row)
            }
        }
        if closes {
            self.closes(at)
        }
        // Everybody has been told by now. This only cleans up.
        Onlookers::ends(self.onlookers.clone(), at)
    }
    /// The whole call or try, once: as a new one, and without a wait.
    fn moves(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        space: &Space<S>,
        what: &Try<S>,
        by: By,
    ) -> Moved {
        if let Some((who, page)) = &what.page
            && by == *who
            && let Err(why) = page.wait(at, me, (), Until::default())
        {
            let end = why.into();
            return Moved { bytes: 0, end };
        }
        #[cfg_attr(not(carrick_planted), expect(unused_mut, reason = "for a mistake"))]
        let mut begins = Begins::New;
        #[cfg(carrick_planted)]
        if wrong!(TheThreadGetsInLine) && by == By::TheThread && what.has_begun {
            begins = Begins::GoesOn(Until::default())
        }
        let mut memory = Transfer::new(space, what.rest);
        match &self.end {
            PipeEnd::Reads(end) => end.read(at, me, &mut memory, begins, |_| None),
            PipeEnd::Writes(end) => end.write(at, me, &mut memory, begins, |_| None),
        }
    }
}

// ---- the operations of a program ----------------------------------------------------------------

const MEMORY: &str = "there is memory";
/// Where all of them come from.
pub struct Pools<S: Sys> {
    pub lookouts: &'static Lookouts<Ops, S>,
    operations: Pool<Operations<S>>,
    ended: Pool<Ended<S>>,
    rows: Pool<Row<S>>,
    sides: Pool<Side<S>>,
    pub places: Pool<Place<S>>,
}
impl<S: Sys> Pools<S> {
    pub fn new(lookouts: &'static Lookouts<Ops, S>) -> Self {
        Pools {
            lookouts,
            operations: Pool::new::<S>(),
            ended: Pool::new::<S>(),
            rows: Pool::new::<S>(),
            sides: Pool::new::<S>(),
            places: Pool::new::<S>(),
        }
    }
}
/// One for each program that has ever had one wait.
pub struct Operations<S: Sys> {
    pools: &'static Pools<S>,
    lookout: Ref<Lookout<Ops, S>>,
    ended: Ref<Ended<S>>,
}
struct Rows<S: Sys> {
    all: Vec<Ref<Row<S>>>,
    is_over: bool,
}
impl<S: Sys> Law for Rows<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Operations<S> {
    #[cfg_attr(not(carrick_planted), expect(unused, reason = "for a mistake"))]
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // The list is empty by now. Under this mistake it isn't, and each row has a count on what has the list.
        #[cfg(carrick_planted)]
        if wrong!(ALateOneIsntRefused) {
            drop(self.ended.rows.with(at, |rows, _| take(&mut rows.all)))
        }
    }
}
/// Nothing has begun: the last handle has gone, or the program goes.
#[derive(Debug)]
pub struct Refused;

/// What a CPU does at the end of each step here.
fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
impl<const SHIPS: bool> Operations<Loom<SHIPS>> {
    /// All that it needs, before anything has begun.
    pub fn new(
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        pools: &'static Pools<Loom<SHIPS>>,
        by: Ref<Tally<Loom<SHIPS>>>,
    ) -> Result<Ref<Self>, TakeError> {
        let list = Gate::new(List {
            all: Vec::new(),
            came: Times::default(),
            is_over: false,
        });
        let rows = Locked::new(Rows {
            all: Vec::new(),
            is_over: false,
        });
        let ended = Ref::new(at, &pools.ended, Ended { list, rows })?;
        let lookout = Lookout::new(at, pools.lookouts, by)?;
        let onlookers = Onlookers::new(at, pools.lookouts)?;
        let watches = Watches::Ended(ended.clone());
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
        let added = Lookout::in_turn(&lookout, at, me, |turn, at| {
            turn.adds(at, Key::Ended, (watches, &onlookers), asked)
        });
        added.expect("nobody else knows it").expect(MEMORY);
        let operations = Operations {
            pools,
            lookout,
            ended,
        };
        Ref::new(at, &pools.operations, operations)
    }
    /// This program's row at that side, with its entry. Whatever may fail does so here (step 1 of the page).
    ///
    /// The lookout's turn decides who makes it, and **nobody finds a row whose entry isn't there yet.** Whoever did would ask for nothing.
    fn row(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        side: &Ref<Side<Loom<SHIPS>>>,
    ) -> Result<Ref<Row<Loom<SHIPS>>>, Refused> {
        let is_its = |row: &&Ref<Row<Loom<SHIPS>>>| row.side.onlookers.nr == side.onlookers.nr;
        let find = |rows: &Rows<Loom<SHIPS>>| rows.all.iter().find(is_its).cloned();
        if let Some(row) = self.ended.rows.with(at, |rows, _| find(rows)) {
            return Ok(row);
        }
        let new = Row {
            line: Locked::new(Line {
                all: Vec::new(),
                is_closed: false,
                is_over: false,
                #[cfg(carrick_planted)]
                heard: Times::default(),
            }),
            side: side.clone(),
            ended: self.ended.clone(),
        };
        let new = Ref::new(at, &self.pools.rows, new).expect(MEMORY);
        if wrong!(TheRowIsThereBeforeItsEntry) {
            self.ended
                .rows
                .with(at, |rows, _| rows.all.push(new.clone()))
        }
        let key = Key::Side(side.onlookers.nr);
        let made = Lookout::in_turn(&self.lookout, at, me, |turn, at| {
            let is_first = !wrong!(TheRowIsThereBeforeItsEntry);
            if is_first && let Some(row) = self.ended.rows.with(at, |rows, _| find(rows)) {
                // Somebody else of this program was faster.
                return Ok(row);
            }
            let asked = Asked {
                counts: Signs::Nothing,
                ..ASKED(key)
            };
            let thing = (Watches::Side(new.clone()), &side.onlookers);
            match turn.adds(at, key, thing, asked) {
                Ok(_) | Err(NotAdded::IsThere) => {}
                Err(why) => panic!("{why:?}"),
            }
            // The program's end takes away all that is there, and so does the last handle. Each looks once, so whoever comes behind that takes its own
            // away.
            if let Some(why) = self.shows(at, &new, is_first) {
                let _ = turn.removes(at, key);
                new.leaves_its_side(at);
                self.ended.forgets(at, &new);
                // Somebody of this program may have found it meanwhile.
                while let Some(over) = new.closes(at, why) {
                    self.ended.gets(at, over)
                }
                return Err(Refused);
            }
            Ok(new.clone())
        });
        drains::<SHIPS>();
        made.map_err(|_| Refused)?
    }
    /// The entry is there, so others may find the row. Says why, if that is too late.
    fn shows<H: Level>(
        &self,
        at: &mut At<'_, H>,
        row: &Ref<Row<Loom<SHIPS>>>,
        is_first: bool,
    ) -> Option<Closes> {
        if is_first {
            self.ended
                .rows
                .with(at, |rows, _| rows.all.push(row.clone()))
        }
        let has_gone = row.side.tries.with(at, |tries, _| {
            tries.rows.push(row.clone());
            tries.the_last_handle_has_gone
        });
        if self.ended.rows.with(at, |rows, _| rows.is_over) && !wrong!(ALateOneIsntRefused) {
            return Some(Closes::TheProgramGoes);
        }
        has_gone.then_some(Closes::TheLastHandleGoes)
    }
    /// A program's call. If the operation isn't over by the end of it, it goes on.
    pub fn begins(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        space: &Space<Loom<SHIPS>>,
        side: &Ref<Side<Loom<SHIPS>>>,
        op: Operation<Loom<SHIPS>>,
    ) -> Result<(), Refused> {
        let row = self.row(at, me, side)?;
        if wrong!(TheFirstTryHasNoPlace) && row.is_empty(at) {
            return self.tries_before_it_comes(at, me, space, &row, op);
        }
        let what = op.a_try();
        match row.comes(at, op) {
            Comes::First => self.tries(at, me, space, &row, what, By::ItsCall),
            Comes::Behind => {}
            Comes::Refused(late) => {
                drop(late);
                return Err(Refused);
            }
        }
        drains::<SHIPS>();
        Ok(())
    }
    /// Under a mistake.
    fn tries_before_it_comes(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        space: &Space<Loom<SHIPS>>,
        row: &Ref<Row<Loom<SHIPS>>>,
        mut op: Operation<Loom<SHIPS>>,
    ) -> Result<(), Refused> {
        let Moved { bytes, end } = row.side.moves(at, me, space, &op.a_try(), By::ItsCall);
        op.done += bytes;
        if !matches!(end, End::WouldWait) {
            let how = HowItEnds::Done(op.done);
            Over { of: op, how }.tells(at);
            return Ok(());
        }
        op.stands = Stands::Waits;
        row.line.with(at, |line, _| line.all.push(op));
        self.asks(at, me, row);
        drains::<SHIPS>();
        Ok(())
    }
    /// One try, whoever makes it. No lock is held, and the operation stands in the row as *is being done*.
    fn tries(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        space: &Space<Loom<SHIPS>>,
        row: &Ref<Row<Loom<SHIPS>>>,
        what: Try<Loom<SHIPS>>,
        by: By,
    ) {
        let moved = row.side.begins_a_try(at).then(|| {
            let moved = row.side.moves(at, me, space, &what, by);
            row.side.a_try_is_over(at);
            moved
        });
        let Then {
            over,
            is_told,
            asks,
        } = row.after(at, what.nr, moved, by);
        if asks {
            self.asks(at, me, row)
        }
        if let Some(over) = over {
            let anyway = wrong!(TheCallTellsAfterTheEnd) && by == By::ItsCall;
            if is_told || anyway {
                self.tells(at, me, over, anyway)
            }
        }
    }
    fn tells(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        over: Over<Loom<SHIPS>>,
        anyway: bool,
    ) {
        // Whoever is on its way out tells nobody.
        let goes_on = me.word().alive().is_ok() || anyway;
        if goes_on || wrong!(ItTellsAfterTheEnd) {
            over.tells(at)
        }
    }
    /// It looks at what is there now, in the hold in which it enrols. If this thread has to go, so has the program's other one.
    fn asks(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        row: &Ref<Row<Loom<SHIPS>>>,
    ) {
        #[cfg(carrick_planted)]
        if wrong!(TheEntryDoesntLook) {
            let now = row.side.sees().look(at).news;
            row.line.with(at, |line, _| line.heard = now)
        }
        let key = Key::Side(row.side.onlookers.nr);
        let _ = Lookout::in_turn(&self.lookout, at, me, |turn, at| {
            // Not there: the last handle has gone.
            turn.asks_anew(at, key, ASKED(key))
        });
    }
    /// A program wants this one no more.
    pub fn cancels(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        side: &Ref<Side<Loom<SHIPS>>>,
        nr: OpNr,
    ) {
        let row = self.row(at, me, side).expect("it goes on");
        row.cancels(at, nr);
        if wrong!(ACancelIsNoNewsForTheThread) {
            self.asks(at, me, &row)
        }
        drains::<SHIPS>()
    }

    // ---- the thread --------------------------------------------------------------------------------

    /// What the hidden thread does, until it has to go.
    pub fn goes_round(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Loom<SHIPS>>,
        space: &Space<Loom<SHIPS>>,
    ) {
        while me.word().alive().is_ok() {
            let taken = Lookout::in_turn(&self.lookout, at, me, takes_one);
            drains::<SHIPS>();
            match taken {
                Err(_) => return,
                Ok(None) => {
                    if (self.lookout.sleeps(at, me, Until::default())).is_err() {
                        return;
                    }
                }
                Ok(Some(Watches::Ended(_))) => {}
                Ok(Some(Watches::Side(row))) => {
                    if let Some(what) = row.takes_the_first(at) {
                        self.tries(at, me, space, &row, what, By::TheThread)
                    }
                }
            }
            if let Some(over) = self.ended.next(at) {
                self.tells(at, me, over, false)
            }
            drains::<SHIPS>()
        }
    }
    /// On its way out, before it retires. It tells nobody.
    pub fn lets_go(this: Ref<Self>, at: &mut At<'_, Top>) {
        let is_wrong = wrong!(ALateOneIsntRefused);
        let rows = this.ended.rows.with(at, |rows, _| {
            rows.is_over = true;
            if is_wrong {
                rows.all.clone()
            } else {
                take(&mut rows.all)
            }
        });
        for row in &rows {
            while let Some(over) = row.closes(at, Closes::TheProgramGoes) {
                if wrong!(ItTellsAfterTheEnd) {
                    over.tells(at)
                }
                Loom::<SHIPS>::pauses(&mut at.lend())
            }
            row.leaves_its_side(at)
        }
        let left = this.ended.list.with(at, |list, _| {
            list.is_over = true;
            take(&mut list.all)
        });
        drop(left);
        Lookout::ends(this.lookout.clone(), &mut at.lend());
        finishes::<Loom<SHIPS>>(&mut at.lend())
    }
    /// All have gone. For the end of a scenario.
    pub fn is_empty(&self, at: &mut At<'_, Top>) -> bool {
        let rows = self.ended.rows.with(at, |rows, _| rows.all.clone());
        rows.iter().all(|row| row.is_empty(at))
    }
    /// So many sides does this program know. Bare: a count.
    pub fn rows(&self, at: &mut At<'_, Top>) -> usize {
        self.ended.rows.with(at, |rows, _| rows.all.len())
    }
}
#[expect(non_snake_case, reason = "it's one value for each key")]
fn ASKED<S: Sys>(key: Key) -> Asked<Ops, S> {
    Asked {
        counts: Signs::Something,
        data: key,
        after: After::WaitsToBeAsked,
    }
}
/// The next one in line. It's settled at once, so whoever asks anew from here on is heard.
fn takes_one<S: Sys>(
    turn: &Turn<'_, Ops, S>,
    at: &mut At<'_, carrick_sync::SizeL>,
) -> Option<Watches<S>> {
    let mut way = turn.begins(at);
    let taken = turn.next(at, &mut way)?;
    let entry = turn.entry(at, taken.data);
    turn.settles(at, taken);
    Some(entry?.thing.clone())
}

// ---- its life beside the members ----------------------------------------------------------------

/// Who is in a process, as `Members` will have it. See the head of this file.
pub struct Folk<const SHIPS: bool> {
    phase: Phase,
    all: Vec<(ThreadId, Its<SHIPS>)>,
    /// What the hidden thread serves. In the kernel its own record has it, and a call finds that by the number.
    operations: Records<SHIPS>,
    /// So many haven't said yet that they go. The hidden thread isn't among them.
    ///
    /// Bare: a count of threads.
    stay: u32,
    own: Option<ProcessEnd>,
    told: ThreadId,
    memory: Option<Ref<Space<Loom<SHIPS>>>>,
    /// The number of the hidden thread, and nothing beside it.
    hidden: Option<ThreadId>,
}
type Records<const SHIPS: bool> = Vec<(ThreadId, Ref<Operations<Loom<SHIPS>>>)>;
pub type Its<const SHIPS: bool> = &'static Word<Loom<SHIPS>>;
pub struct Hidden<const SHIPS: bool> {
    pub thread: ThreadId,
    pub operations: Ref<Operations<Loom<SHIPS>>>,
}
impl<const SHIPS: bool> Clone for Hidden<SHIPS> {
    fn clone(&self) -> Self {
        Hidden {
            thread: self.thread,
            operations: self.operations.clone(),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Want {
    Sole(ThreadId),
    Closed,
}
impl<const SHIPS: bool> State for Folk<SHIPS> {
    type Shared = ();
    type Want = Want;
    type Got = Phase;
    const NAME: &'static str = "the members of a process, with a hidden one";
    fn ready(&self, _: &(), want: &Want) -> bool {
        match want {
            Want::Sole(me) => self.phase == Phase::Narrowing(*me) && self.has_only(*me),
            Want::Closed => matches!(self.phase, Phase::Closed(_)),
        }
    }
    fn take(&mut self, _: &(), _: &Want) -> Phase {
        self.phase
    }
}
pub type Members<const SHIPS: bool> = Gate<Folk<SHIPS>, MembersL, Loom<SHIPS>>;
impl<const SHIPS: bool> Folk<SHIPS> {
    pub fn new(threads: &[(ThreadId, Its<SHIPS>)], memory: Ref<Space<Loom<SHIPS>>>) -> Self {
        Folk {
            phase: Phase::Open,
            all: threads.to_vec(),
            operations: Vec::new(),
            stay: threads.len() as u32,
            own: None,
            told: ThreadId::NONE,
            memory: Some(memory),
            hidden: None,
        }
    }
    fn has_only(&self, me: ThreadId) -> bool {
        matches!(&self.all[..], [(only, _)] if *only == me)
    }
    fn goes_on(&self) -> bool {
        matches!(self.phase, Phase::Open | Phase::Narrowing(_))
    }
    /// Whoever finds the hidden thread there uses it.
    pub fn hidden(&self) -> Option<Hidden<SHIPS>> {
        let thread = self.hidden?;
        let its = self.operations.iter().find(|(id, _)| *id == thread);
        let (_, operations) = its.expect("the place names a thread that has gone");
        let operations = operations.clone();
        Some(Hidden { thread, operations })
    }
    pub fn memory(&self) -> Option<Ref<Space<Loom<SHIPS>>>> {
        self.memory.clone()
    }
    /// The second way in. `maker` has to stay, as for any thread. Says who is the hidden thread now, and that needn't be the new one: two may
    /// have made one, and this is the hold that decides.
    pub fn gets_a_hidden_one(
        &mut self,
        at: &mut At<'_, MembersL>,
        maker: Its<SHIPS>,
        new: &Hidden<SHIPS>,
        word: Its<SHIPS>,
    ) -> Result<Hidden<SHIPS>, Killed> {
        if self.phase != Phase::Open {
            maker.kill(at)
        }
        maker.alive()?;
        if let Some(its) = self.hidden()
            && !wrong!(BothMakeAThread)
        {
            return Ok(its);
        }
        // Its stack counts here, in the kernel.
        if wrong!(TheThreadIsAmongThoseThatStay) {
            self.stay += 1
        }
        self.all.push((new.thread, word));
        self.all.sort_by_key(|(id, _)| *id);
        self.operations.push((new.thread, new.operations.clone()));
        self.hidden = Some(new.thread);
        Ok(new.clone())
    }
    /// The first one wins, and `own` before that. Tells one, and whoever leaves tells the next.
    pub fn end(&mut self, at: &mut At<'_, MembersL>, end: ProcessEnd) {
        let first = self.goes_on();
        let alone = match self.phase {
            Phase::Narrowing(one) => self.word_of(one),
            Phase::Open | Phase::Ending(_) | Phase::Closed(_) => None,
        };
        if first {
            self.phase = Phase::Ending(self.own.unwrap_or(end))
        }
        if let Some(alone) = alone {
            alone.kill(at)
        }
        if first {
            self.tells_more(at)
        }
    }
    fn word_of(&self, one: ThreadId) -> Option<Its<SHIPS>> {
        let its = self.all.iter().find(|(id, _)| *id == one)?;
        Some(its.1)
    }
    fn tells_more(&mut self, at: &mut At<'_, MembersL>) {
        let alone = match self.phase {
            Phase::Narrowing(one) => Some(one),
            Phase::Ending(_) => None,
            Phase::Open | Phase::Closed(_) => return,
        };
        let told = self.told;
        let mut next = (self.all.iter()).filter(|(id, _)| *id > told && alone != Some(*id));
        if let Some((id, word)) = next.next() {
            word.kill(at);
            self.told = *id
        }
    }
    /// A thread of the program says that it goes. The last one also tells the hidden one, **and nothing else**: the phase stays, and `own`.
    pub fn goes(&mut self, at: &mut At<'_, MembersL>, own: ProcessEnd) {
        let left = self.stay.checked_sub(1);
        self.stay = left.expect("LEAVE: more threads go than have come");
        if self.stay > 0 {
            return;
        }
        self.own = Some(own);
        if let Some(thread) = self.hidden
            && !wrong!(NobodyTellsTheHiddenOne)
        {
            self.word_of(thread).expect("it's there").kill(at)
        }
    }
    pub fn narrow(&mut self, at: &mut At<'_, MembersL>, me: ThreadId) {
        if self.phase == Phase::Open {
            self.phase = Phase::Narrowing(me);
            self.tells_more(at)
        } else if let Some(me) = self.word_of(me) {
            me.kill(at)
        }
    }
    pub fn reopen(&mut self, me: ThreadId, memory: Ref<Space<Loom<SHIPS>>>) {
        if self.phase == Phase::Narrowing(me) {
            self.phase = Phase::Open;
            self.told = ThreadId::NONE
        }
        self.memory = Some(memory)
    }
    /// The hidden one empties its place in this hold.
    fn retires(&mut self, at: &mut At<'_, MembersL>, me: ThreadId) -> (Goes, Records<SHIPS>) {
        let was_alone = self.has_only(me);
        self.all.retain(|(id, _)| *id != me);
        if self.hidden == Some(me) && !wrong!(TheOldPlaceStays) {
            self.hidden = None
        }
        let record = self
            .operations
            .extract_if(.., |(id, _)| *id == me)
            .collect();
        self.tells_more(at);
        if !was_alone {
            return (Goes::Others, record);
        }
        if let Some(own) = self.own
            && self.phase == Phase::Open
        {
            self.phase = Phase::Ending(own)
        }
        let Phase::Ending(end) = self.phase else {
            panic!("LEAVE: the last thread left a process that hadn't ended")
        };
        (Goes::Last(end), record)
    }
}
/// The last thing that a thread does in its process, whichever it is. The last one out lets go of the memory, and closes.
pub fn retires<const SHIPS: bool>(of: &Members<SHIPS>, at: &mut At<'_, Top>, me: ThreadId) {
    let (goes, record) = of.with(at, |folk, at| folk.retires(at, me));
    drop(record);
    let Goes::Last(end) = goes else {
        return;
    };
    let memory = of.with(at, |folk, _| folk.memory.take());
    let was_last = Ref::was_last(memory.expect("the last one out has it"));
    assert!(was_last, "the memory goes, and a thread still has it");
    drain_here::<Loom<SHIPS>>(&mut at.lend());
    // Here the personality hears that the process has ended, also if this is the hidden thread.
    of.with(at, |folk, _| folk.phase = Phase::Closed(end))
}
/// The whole life of the hidden thread. It says nothing of how the process ended.
pub fn hidden_life<const SHIPS: bool>(
    of: &Members<SHIPS>,
    at: &mut At<'_, Top>,
    me: &Current<'_, Loom<SHIPS>>,
    its: Hidden<SHIPS>,
) {
    let Hidden { thread, operations } = its;
    // The process keeps its memory until the last one has left.
    let memory = of.with(at, |folk, _| folk.memory()).expect("it's a member");
    operations.goes_round(at, me, &memory);
    Operations::lets_go(operations, at);
    drop(memory);
    drains::<SHIPS>();
    let killed = ProcessEnd {
        how: How::Killed,
        code: 0,
    };
    if wrong!(TheHiddenOneCallsEnd) {
        of.with(at, |folk, at| folk.end(at, killed))
    }
    if wrong!(TheHiddenOneGoesLikeAnyThread) {
        of.with(at, |folk, at| folk.goes(at, killed))
    }
    retires(of, at, thread)
}
