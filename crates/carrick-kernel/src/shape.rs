//! Things that can hold others of their own kind, as a [lookout](crate::lookout) can watch another one, and which of them holds which.
//!
//! **No thing ever holds itself, however long the way round is, and there are at most [`LONGEST`] in a row.** Each of them is in lists of its own,
//! and nobody has all of these at once. So two threads could each find that their change is right, and both together would be wrong. That's why
//! **the look at the shape and the change are one turn**, with one lock for a whole kernel.
//!
//! **Only whoever puts one thing into another takes that lock.** Whatever ends or is taken out just goes. It only makes rows shorter. So a look
//! beside it may refuse what would just be allowed, as if it had come first, and it never allows what mustn't be.
//!
//! **The way down says what is so.** Whoever takes one out cuts that first, and the way up after it. So for a moment the way up still shows what is
//! just going, and may even go round in a ring. A look there ends with the longest row all the same.
//!
//! **Whoever has the lock waits for nobody.** All memory is there before, and the change gets a token with which nothing sleeps or allocates. A
//! look has a limit too: [`STEPS`].
use carrick_mem::Sys;
use carrick_sync::{
    At, Current, Drain, Ended, Killed, MayWaitForever, Mutex, ShapeL, SizeL, Until,
};
use carrick_wire::{must, stop, wrong};

/// So many may be in a row, the first and the last one too.
pub const LONGEST: usize = 5;
/// So many looks at a list may a change take, both ways together. Whatever can be reached in two ways is looked at twice.
pub const STEPS: usize = if cfg!(test) { 24 } else { 4_096 };

/// In which direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// To those that it holds.
    Down,
    /// To those that hold it.
    Up,
}
/// Something that can hold others of its kind. A clone is the same thing.
pub trait Nests: Clone {
    /// Where one stands in such a list. Whoever comes later stands behind.
    type Place: Copy;
    /// The next one behind this place, or the first one. It's one short hold.
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        way: Way,
        behind: Option<Self::Place>,
    ) -> Option<(Self::Place, Self)>;
    fn is(&self, other: &Self) -> bool;
}
/// Why one thing doesn't go into another. Nothing has changed.
#[derive(Debug)]
pub enum Refused {
    /// It would hold itself.
    ARing,
    /// There would be more than [`LONGEST`] in a row.
    TooLong,
    /// It takes more than [`STEPS`] to find out.
    TooMany,
    Killed(Killed),
}

/// The lock. A kernel has one for each kind of such things.
pub struct Shape<S: Sys>(Mutex<(), ShapeL, S>);
impl<S: Sys> Default for Shape<S> {
    fn default() -> Self {
        Shape(Mutex::new(()))
    }
}
impl<S: Sys> Shape<S> {
    /// `puts` puts `inner` into `outer`, if that may be. The caller has a count on both, so neither ends meanwhile.
    pub fn puts<T: Nests, R>(
        &self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        (outer, inner): (&T, &T),
        puts: impl FnOnce(&mut At<'_, Drain>) -> R,
    ) -> Result<R, Refused> {
        if wrong!(NobodyHoldsTheShape) {
            let mut at = at.lend::<ShapeL>();
            fits(&mut at, me, outer, inner)?;
            return Ok(puts(&mut at.lend()));
        }
        if wrong!(TheShapeOpensTooSoon) {
            self.with(at, me, |at| fits(at, me, outer, inner))??;
            return Ok(puts(&mut at.lend()));
        }
        self.with(at, me, |at| {
            fits(at, me, outer, inner)?;
            Ok(puts(&mut at.lend()))
        })?
    }
    fn with<R, H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&mut At<'_, ShapeL>) -> R,
    ) -> Result<R, Refused> {
        let done = (self.0).with(at, me, Until::default(), |(), at| f(at));
        done.map_err(|why| match why {
            Ended::Killed(why) => Refused::Killed(why),
            Ended::Attention(_) | Ended::TimedOut => stop("nothing but a kill ends this wait"),
        })
    }
}

/// May `outer` hold `inner`? The longest row that begins with the inner one comes behind the longest one that ends with the outer one.
fn fits<T: Nests, S: Sys>(
    at: &mut At<'_, ShapeL>,
    me: &Current<'_, S>,
    outer: &T,
    inner: &T,
) -> Result<(), Refused> {
    let mut steps = Steps(0);
    if inner.is(outer) {
        return Err(Refused::ARing);
    }
    let all = if wrong!(SixInARow) {
        LONGEST + 1
    } else {
        LONGEST
    };
    let behind = longest(at, me, &mut steps, (inner, Way::Down), all - 1, Some(outer))?;
    if wrong!(OnlyTheWayDownCounts) {
        return Ok(());
    }
    if wrong!(EachWayHasStepsOfItsOwn) {
        steps = Steps(0)
    }
    let room = all.saturating_sub(behind);
    longest(at, me, &mut steps, (outer, Way::Up), room, None)?;
    Ok(())
}
/// How many looks there were.
struct Steps(usize);
impl Steps {
    /// Between two looks nothing is held but the shape. So whoever was killed goes, and others may have the CPU.
    fn one_more<S: Sys>(
        &mut self,
        at: &mut At<'_, ShapeL>,
        me: &Current<'_, S>,
    ) -> Result<(), Refused> {
        if self.0 >= STEPS && !wrong!(TheWayHasNoEnd) {
            return Err(Refused::TooMany);
        }
        self.0 = self.0.saturating_add(1);
        S::pauses(&mut at.lend());
        me.word().alive().map_err(Refused::Killed)
    }
}
/// One of a row, and how far a look has come in its list.
struct Stand<T: Nests> {
    who: T,
    behind: Option<T::Place>,
}
impl<T: Nests> Stand<T> {
    fn new(who: T) -> Self {
        Stand { who, behind: None }
    }
}
/// How many there are in the longest row that begins with this one, and `room` is the most that there may be. It goes through all rows, one after
/// the other, and has only the row in hand that it's in.
///
/// Bare: a count of things, and so is `room`.
fn longest<T: Nests, S: Sys>(
    at: &mut At<'_, ShapeL>,
    me: &Current<'_, S>,
    steps: &mut Steps,
    (from, way): (&T, Way),
    room: usize,
    not: Option<&T>,
) -> Result<usize, Refused> {
    let mut row: [Option<Stand<T>>; LONGEST + 1] = [const { None }; LONGEST + 1];
    if let Some(first) = row.first_mut() {
        *first = Some(Stand::new(from.clone()))
    }
    let (mut long, mut most) = (1, 1);
    while let Some(last) = usize::checked_sub(long, 1) {
        steps.one_more(at, me)?;
        let stand = row.get_mut(last).and_then(Option::as_mut);
        let stand = must(stand, "the last of a row is there");
        let Some((place, next)) = stand.who.next(&mut at.lend(), way, stand.behind) else {
            if let Some(gone) = row.get_mut(last) {
                *gone = None
            }
            long = last;
            continue;
        };
        stand.behind = Some(place);
        if not.is_some_and(|not| next.is(not)) {
            return Err(Refused::ARing);
        }
        if long >= room {
            return Err(Refused::TooLong);
        }
        let free = must(row.get_mut(long), "a row has room for the longest");
        *free = Some(Stand::new(next));
        long = long.saturating_add(1);
        most = most.max(long)
    }
    Ok(most)
}
