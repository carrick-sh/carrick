//! How far a thread has got since it has a CPU (#5745).
//!
//! **Whoever has got a CPU gets on in each turn, however slow the CPU is and whatever arrives.** The line is first come, first served, and whoever
//! gives way goes to its end. So a turn that is over before the program has begun is lost.
//!
//! An arrival is all that makes a thread ready, or may have: a time, an interrupt, an answer of the host. It ends a turn only once that
//! thread *has got on*: it has made a call or a fault, or its program has run for [a while](Turn::new). Only time in the program counts for
//! that, and not the time that interrupts and the way out take, because on a slow CPU those take longer than any number that we could choose.
//! Until then the arrival *waits*, and the CPU's alarm says when to look again: the *brake*. Whoever comes later moves it no further. Each one in a turn is twice as long as the last. So
//! however long the way out takes, one of them is longer. The end of the slice ends all that, and goes before the brake. So all this needs a way out
//! that is shorter than a slice of 3 ms. If it took longer each time, nobody would ever get on. A soft CPU needs less than 0.1 ms. If its host stops it
//! for longer, that costs the thread this one turn. A thread that sleeps gives its CPU up, also in a
//! fault, and has a new turn after that.
//!
//! **How the CPU knows whether the program ran,** if an interrupt stops it: the clock can't say it, because the way out is in that time too. The
//! registers can: if one has changed, the program ran. If none has, it hasn't run, or it turns in a circle, such as one that waits for a word in
//! its memory. Then the times of this turn tell. The way out takes about the same each time. So if one stretch took [much longer](MUCH) than
//! another, that wasn't the way out.
use crate::sched::{Arrival, Where};
use carrick_arch::Ticks;
use carrick_wire::wrong;
use core::cell::Cell;

/// The turn of the thread that a CPU has. The CPU owns it, and nobody else reads it.
pub(crate) struct Turn {
    how: Cell<How>,
    /// So long its program still has to run in this turn, until it has got on.
    needs: Cell<Ticks>,
    /// Then the CPU looks again.
    brake: Cell<Option<Ticks>>,
    /// How long the next one is.
    next: Cell<Ticks>,
    has_rung: Cell<bool>,
    /// The shortest and the longest stretch in which no register has changed.
    shortest: Cell<Ticks>,
    longest: Cell<Ticks>,
    /// The way out: the shortest stretch of the last turns, whoever had them. 0 if there was none yet.
    way: Cell<Ticks>,
    /// Measuring only: the shortest one of a call, and whether each stretch of this turn was unmoved.
    calls: Cell<Ticks>,
    moved: Cell<bool>,
}
/// So many times as long as another one is no way out any more.
const MUCH: u64 = 4;
/// How long the program had its CPU until an interrupt came, with the way out.
#[derive(Clone, Copy)]
pub(crate) enum Stretch {
    /// Its registers aren't as they were.
    Ran(Ticks),
    /// They are.
    Unmoved(Ticks),
}
/// The slice of the thread that runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slice {
    GoesOn,
    IsOver,
}
/// Has the thread got on in this turn?
#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    NotYet,
    /// It hasn't, and somebody has come meanwhile and waits for that.
    NotYetAndOneWaits,
    HasGotOn,
}
impl Turn {
    /// The first brake is so long. A program that has run for half of that has got on, because the way out is in it too.
    pub(crate) fn new(first: Ticks) -> Turn {
        Turn {
            how: Cell::new(How::NotYet),
            needs: Cell::new(if wrong!(AnyStepIsEnough) {
                Ticks(1)
            } else {
                Ticks(first.0 / 2)
            }),
            brake: Cell::new(None),
            next: Cell::new(first),
            has_rung: Cell::new(false),
            shortest: Cell::new(Ticks(u64::MAX)),
            longest: Cell::new(Ticks(0)),
            way: Cell::new(Ticks(0)),
            calls: Cell::new(Ticks(0)),
            moved: Cell::new(false),
        }
    }
    /// The CPU has taken another thread.
    pub(crate) fn begins(&self, first: Ticks) {
        let Turn {
            how,
            needs,
            brake,
            next,
            has_rung: _,
            shortest,
            longest,
            way: _,
            calls: _,
            moved: _,
        } = Turn::new(first);
        self.how.set(how.get());
        self.needs.set(needs.get());
        self.brake.set(brake.get());
        self.next.set(next.get());
        self.shortest.set(shortest.get());
        self.longest.set(longest.get());
        self.has_rung.set(false);
        self.moved.set(false);
        // It grows a little with each turn, so an old one that no longer fits is gone soon. Once the first brake would be no shorter, it's forgotten.
        for way in [&self.way, &self.calls] {
            let Ticks(old) = way.get();
            let grown = old + old / 8 + 1;
            way.set(Ticks(if old == 0 || grown > first.0 / 4 {
                0
            } else {
                grown
            }))
        }
    }
    fn remembers(way: &Cell<Ticks>, took: Ticks) {
        if way.get() == Ticks(0) || took < way.get() {
            way.set(Ticks(took.0.max(1)))
        }
    }
    /// The program has gone out and come back with a call or a fault.
    #[inline(always)]
    pub(crate) fn came_back(&self, took: impl FnOnce() -> Ticks) -> bool {
        self.has_to_know() && {
            Self::remembers(&self.calls, took());
            self.moved.set(true);
            self.gets_on()
        }
    }
    /// The shortest interrupt, and the shortest call.
    pub(crate) fn ways(&self) -> (Ticks, Ticks) {
        (self.way.get(), self.calls.get())
    }
    pub(crate) fn has_moved(&self) -> bool {
        self.moved.get()
    }
    /// The thread has got on. Says whether somebody waits for that.
    ///
    /// Each call of a program comes past this.
    #[inline(always)]
    pub(crate) fn gets_on(&self) -> bool {
        self.how.get() != How::HasGotOn && self.gets_on_at_last()
    }
    #[cold]
    #[inline(never)]
    fn gets_on_at_last(&self) -> bool {
        if !wrong!(ABrakeOutlivesItsUse) {
            self.brake.set(None)
        }
        self.how.replace(How::HasGotOn) == How::NotYetAndOneWaits
    }
    /// Does anybody have to know whether the program runs?
    pub(crate) fn has_to_know(&self) -> bool {
        self.how.get() != How::HasGotOn
    }
    /// An interrupt has stopped the program. The same as [`gets_on`](Turn::gets_on), if it has run for long enough.
    pub(crate) fn stopped(&self, after: Stretch) -> bool {
        let ran = match after {
            Stretch::Ran(took) => {
                Self::remembers(&self.way, took);
                self.moved.set(true);
                took
            }
            Stretch::Unmoved(took) => {
                Self::remembers(&self.way, took);
                let known = |way: &Cell<Ticks>| Some(way.get()).filter(|&way| way != Ticks(0));
                let calls = known(&self.calls).unwrap_or(took);
                let shortest = self.shortest.get().min(self.way.get()).min(calls);
                let longest = self.longest.get().max(took);
                self.shortest.set(shortest);
                self.longest.set(longest);
                if longest.0 < shortest.0.saturating_mul(MUCH) || wrong!(ACircleIsNoProgram) {
                    return false;
                }
                self.longest.set(Ticks(0));
                longest
            }
        };
        let needs = Ticks(self.needs.get().0.saturating_sub(ran.0));
        self.needs.set(needs);
        needs == Ticks(0) && self.gets_on()
    }
    /// Has the thread got on? Then an arrival may end its turn.
    pub(crate) fn has_got_on(&self) -> bool {
        self.how.get() == How::HasGotOn || wrong!(AnArrivalEndsAnyTurn)
    }
    /// Does somebody who has come end this turn? The slice is the limit: once that is over, nobody waits any longer.
    pub(crate) fn meets(&self, place: Where, slice: Slice) -> Arrival {
        let is_over = slice == Slice::IsOver && !wrong!(ASliceEndsNoNewTurn);
        if place == Where::InTheKernel || is_over || self.has_got_on() {
            Arrival::MayEndIt
        } else {
            Arrival::HasToWait
        }
    }
    /// Somebody has come and has to wait. Says when the CPU looks again. If it does so for an earlier one already, that stays as it is.
    pub(crate) fn puts_off(&self, now: Ticks) -> Ticks {
        if let Some(then) = self.brake.get()
            && then > now
            && !wrong!(WhoeverComesPutsItOff)
        {
            return then;
        }
        // The first one: what the program still needs, the way out, and a half of that for all that isn't exact.
        let long = match (
            self.has_rung.get(),
            Ticks(
                [self.way.get().0, self.calls.get().0]
                    .into_iter()
                    .filter(|&way| way != 0)
                    .min()
                    .unwrap_or(0),
            ),
        ) {
            (false, Ticks(way @ 1..)) => {
                let needs = self.needs.get().0;
                Ticks(self.next.get().0.min(needs + way + needs / 2))
            }
            _ => self.next.get(),
        };
        self.has_rung.set(true);
        let then = Ticks(now.0.saturating_add(long.0));
        if !wrong!(ABrakeNeverGrows) {
            self.next.set(Ticks(long.0.saturating_mul(2)))
        }
        self.how.set(How::NotYetAndOneWaits);
        self.brake.set(Some(then));
        then
    }
    /// The next brake that is still to come. Says too whether one has just ended.
    pub(crate) fn brake_at(&self, now: Ticks) -> (Option<Ticks>, bool) {
        match self.brake.get() {
            Some(then) if then <= now => {
                self.brake.set(None);
                (None, true)
            }
            then => (then, false),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{Arrival, Slice, Stretch, Ticks, Turn, Where};

    const FIRST: u64 = 100;
    /// What it is until the thread has got on, if each brake rings and the way out takes so long. Its program does this with the rest of the time.
    /// So long somebody has waited then.
    fn waits(way_out: u64, stretch: impl Fn(u64, u64) -> Stretch) -> Option<u64> {
        let turn = Turn::new(Ticks(FIRST));
        let mut now = 0;
        (0..10).find_map(|_| {
            let Ticks(rings) = turn.puts_off(Ticks(now));
            let took = (rings - now).max(way_out);
            now += took;
            assert_eq!(turn.brake_at(Ticks(now)), (None, true), "it rings once");
            (turn.stopped(stretch(took, took - way_out))).then_some(now)
        })
    }
    fn computes(took: u64, ran: u64) -> Stretch {
        match ran {
            0 => Stretch::Unmoved(Ticks(took)),
            _ => Stretch::Ran(Ticks(took)),
        }
    }
    /// However long the way out takes, the thread gets on. Whoever waits does so for a brake, or for a few of these ways.
    #[test]
    fn it_gets_on_however_long_the_way_out_is() {
        assert_eq!(waits(0, computes), Some(FIRST));
        assert_eq!(waits(41, computes), Some(FIRST));
        for way_out in [100, 101, 399, 400, 5_000] {
            let waits = waits(way_out, computes).expect("it never gets on");
            assert!(waits <= 8 * way_out, "{waits} for a way of {way_out}")
        }
    }
    /// Such a program looks at a word again and again, and all its registers stay as they are.
    #[test]
    fn a_program_in_a_circle_gets_on() {
        let circle = |took, _| Stretch::Unmoved(Ticks(took));
        assert_eq!(waits(0, circle), Some(7 * FIRST), "it seems never to run");
        let turn = Turn::new(Ticks(FIRST));
        assert!(
            !turn.stopped(circle(10 * FIRST, 0)),
            "that may have been the way out"
        );
        assert!(!turn.has_got_on());
        turn.puts_off(Ticks(0));
        assert!(turn.stopped(circle(FIRST, 0)), "it seems never to run");
        assert!(turn.has_got_on())
    }
    /// A thread waits, and then others come, one after another. The CPU still looks again when it would have for the first.
    #[test]
    fn who_comes_later_puts_nothing_off() {
        let turn = Turn::new(Ticks(FIRST));
        let rings = turn.puts_off(Ticks(0));
        for now in [FIRST / 4, FIRST / 2, FIRST - 1] {
            assert_eq!(
                turn.puts_off(Ticks(now)),
                rings,
                "whoever comes makes the first one wait longer"
            )
        }
        assert_eq!(turn.brake_at(rings), (None, true));
        assert_eq!(
            turn.puts_off(rings),
            Ticks(3 * FIRST),
            "it grows with each one that rings"
        )
    }
    /// A few steps of the program aren't enough. They add up, and with half of the first brake it has got on.
    #[test]
    fn it_gets_on_with_what_it_has_run_in_all() {
        let turn = Turn::new(Ticks(FIRST));
        let ran: Vec<_> = (0..5)
            .map(|_| turn.stopped(Stretch::Ran(Ticks(FIRST / 10))) || turn.has_got_on())
            .collect();
        assert_eq!(ran, [false, false, false, false, true], "how it gets on")
    }
    /// The program makes a call before the brake rings. Then nobody waits for that any more.
    #[test]
    fn a_brake_ends_as_the_thread_gets_on() {
        let turn = Turn::new(Ticks(FIRST));
        let rings = turn.puts_off(Ticks(0));
        assert!(turn.gets_on(), "somebody waits for that");
        assert_eq!(turn.brake_at(Ticks(0)), (None, false), "it's still to ring");
        assert_eq!(turn.brake_at(rings), (None, false), "it rings for nobody");
        assert!(!turn.gets_on(), "it says so once")
    }
    /// However little the program has done, whoever waits does so until the end of the slice at most.
    #[test]
    fn a_slice_ends_a_turn_that_has_just_begun() {
        let turn = Turn::new(Ticks(FIRST));
        let meets = |place, slice| turn.meets(place, slice) == Arrival::MayEndIt;
        assert!(!meets(Where::AtTheDoor, Slice::GoesOn));
        assert!(
            meets(Where::AtTheDoor, Slice::IsOver),
            "it goes on after its slice"
        );
        assert!(meets(Where::InTheKernel, Slice::GoesOn));
        turn.gets_on();
        assert!(meets(Where::AtTheDoor, Slice::GoesOn))
    }
    /// If the way out takes the same each time, nobody mistakes that for a program.
    #[test]
    fn a_way_out_alone_is_no_program() {
        let turn = Turn::new(Ticks(FIRST));
        for took in [400, 390, 700, 401, 1_500, 400] {
            assert!(
                !turn.stopped(Stretch::Unmoved(Ticks(took))),
                "nothing has run"
            )
        }
    }
}
