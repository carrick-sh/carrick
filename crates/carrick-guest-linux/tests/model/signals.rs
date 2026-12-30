//! Who hears of a signal if threads wait for it (`SLICE5.md` 5.4): `rt_sigtimedwait` beside those that send, beside its time and beside a
//! kill. These scenarios came before the code: they say whether its table can stand. The table is in [`told`](super::told).
//!
//! **The process here is a sketch,** with only what the table needs. Its first thread sends, and blocks everything. An older thread and
//! another one are beside it. The threads' words, their sleep and the lock are the kernel's own. These are its rules:
//!
//! 1. Whoever sends asks at the door first: a signal that does nothing, and that the first thread lets through, is gone. Otherwise the
//!    signal is put down, and one thread after the other is asked, the oldest first, one for each hold. That ends with the first one that
//!    hears of it, or for which it's gone, and also if somebody has taken it meanwhile.
//! 2. A thread in the call takes its alert, and looks in one hold: for the lowest signal that it waits for, then for what it lets through, then
//!    whether its time is over. Only if there is nothing does it say what it waits for, in that same hold, and sleep.
//! 3. Whoever gets a signal from the call waits for nothing from that hold on. In the same hold it asks the table about itself, and what is left
//!    has the answer of any other thread: it hears of it, and posts its own alert again, or it's gone, or it goes by.
//! 4. What goes by there goes to the others, as from a sender. So does what a thread was told of that is killed in the call.
//!
//! **The check never asks the table.** It has its own words for each row, and they are what real Linux has said. And whoever sleeps in the
//! end must not sleep beside a signal that it waits for or lets through. The signal that a scenario is about comes once, so two threads
//! never have it.
//!
//! **What this leaves out.** A mask that changes, `SIG_IGN` meanwhile, signals for one thread, a sleep where no handler can run, and queues.
//! Those come with the code. A time that is over is an alert here. That the oldest one is asked first is a rule here that nothing checks: the
//! programs of the ladder do, once the code is there.
use super::{
    platform::{Loom, Seat, World, cpu, join, top, whole},
    told::{Does, Ear},
    wrong,
};
use carrick_linux_abi::{Signal, SignalSet};
use carrick_sync::{
    Alert, Alerts, At, Current, Ended, Gate, Law, Level, Locked, ObjectL, SignalsL, State, Until,
    Word,
};
use std::sync::Arc;

carrick_kernel::scenarios! {
    nothing_and_it_blocks = passed_on::<SHIPS, NOTHING, BLOCKS>, Some(2);
    nothing_and_it_waits = passed_on::<SHIPS, NOTHING, WAITS>, Some(2);
    nothing_and_it_lets_through = passed_on::<SHIPS, NOTHING, LETS_THROUGH>, Some(2);
    nothing_and_it_does_both = passed_on::<SHIPS, NOTHING, DOES_BOTH>, Some(2);
    a_handler_and_it_blocks = passed_on::<SHIPS, HANDLER, BLOCKS>, Some(2);
    a_handler_and_it_waits = passed_on::<SHIPS, HANDLER, WAITS>, Some(2);
    a_handler_and_it_lets_through = passed_on::<SHIPS, HANDLER, LETS_THROUGH>, Some(2);
    a_handler_and_it_does_both = passed_on::<SHIPS, HANDLER, DOES_BOTH>, Some(2);
    an_end_and_it_blocks = passed_on::<SHIPS, END, BLOCKS>, Some(2);
    an_end_and_it_waits = passed_on::<SHIPS, END, WAITS>, Some(2);
    an_end_and_it_lets_through = passed_on::<SHIPS, END, LETS_THROUGH>, Some(2);
    an_end_and_it_does_both = passed_on::<SHIPS, END, DOES_BOTH>, Some(2);
    a_core_and_it_lets_through = passed_on::<SHIPS, CORE, LETS_THROUGH>, Some(2);
    a_core_and_it_does_both = passed_on::<SHIPS, CORE, DOES_BOTH>, Some(2);
    nobody_wants_it_at_the_door = at_the_door::<SHIPS>, Some(2);
    a_time_ends_beside_one_that_waits = a_time_ends::<SHIPS, WAITS>, Some(2);
    a_time_ends_beside_a_handler = a_time_ends::<SHIPS, LETS_THROUGH>, Some(2);
    a_kill_beside_one_that_waits = a_kill::<SHIPS, WAITS>, Some(2);
    a_kill_beside_a_handler = a_kill::<SHIPS, LETS_THROUGH>, Some(2);
    one_that_waits_behind_a_dead_one = a_kill_first::<SHIPS, WAITS>, Some(2);
    a_handler_behind_a_dead_one = a_kill_first::<SHIPS, LETS_THROUGH>, Some(2);
    an_answer_beside_a_handler = an_answer_beside_a_handler::<SHIPS>, Some(3);
    an_answer_beside_nothing = an_answer_beside_nothing::<SHIPS>, Some(3);
}

/// What the signal does.
type Kind = u8;
const NOTHING: Kind = 0;
const HANDLER: Kind = 1;
const END: Kind = 2;
/// It ends the process too, but the thread that takes it does that.
const CORE: Kind = 3;
/// What the other thread is like.
type Row = u8;
const BLOCKS: Row = 0;
const WAITS: Row = 1;
const LETS_THROUGH: Row = 2;
/// It waits for the signal, and lets it through.
const DOES_BOTH: Row = 3;

/// The lower one, which only the older thread wants.
const FIRST: Signal = Signal::SIGUSR1;
/// The one that this is about. What it does is up to the scenario.
const IT: Signal = Signal::SIGCHLD;
const SIGNAL: Alert = Alert::new(2);
const TIME: Alert = Alert::new(3);

/// This thread runs on a CPU of its own.
fn goes<const SHIPS: bool, R: 'static>(
    it: &Arc<Process<SHIPS>>,
    does: impl FnOnce(&Process<SHIPS>) -> R + 'static,
) -> loom::thread::JoinHandle<R> {
    let it = it.clone();
    loom::thread::spawn(move || cpu(|| does(&it)))
}
/// Which thread, the oldest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    Sender,
    Older,
    Other,
}
const ALL: [Who; 3] = [Who::Sender, Who::Older, Who::Other];

struct Signals {
    /// What waits for the process.
    waiting: SignalSet,
    does: Does,
    ears: [Ear; 3],
    /// Whose call has got the signal.
    got: Option<Who>,
    /// Whose handler has heard of it.
    ran: Option<Who>,
    is_over: bool,
}
impl Law for Signals {
    /// Each hold leaves it right.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// How a call or a sleep has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Came {
    Got(Signal),
    AHandler,
    TimeOver,
    Killed,
}
/// Nothing ever comes to this.
struct Nothing;
impl State for Nothing {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a signal";
    fn ready(&self, (): &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, (): &(), (): &()) {}
}
struct Process<const SHIPS: bool> {
    signals: Locked<Signals, SignalsL, Loom<SHIPS>>,
    sleeps: Gate<Nothing, ObjectL, Loom<SHIPS>>,
    words: [Word<Loom<SHIPS>>; 3],
    _clocks: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Process<SHIPS> {
    /// Only the other thread has a row. The first and the older one block everything.
    fn new(kind: Kind, row: Row) -> Arc<Self> {
        let its = |is_so| if is_so { IT.into() } else { SignalSet::EMPTY };
        let blocks_all = Ear {
            blocks: SignalSet::EVERY,
            waits_for: SignalSet::EMPTY,
            runs_no_handler: false,
        };
        let lets_through = its(row == LETS_THROUGH || row == DOES_BOTH);
        let other = Ear {
            blocks: SignalSet::EVERY.without(lets_through),
            // It sleeps in its call already. Before that it waits for nothing, and that is another row.
            waits_for: its(row == DOES_BOTH),
            ..blocks_all
        };
        Arc::new(Process {
            signals: Locked::new(Signals {
                waiting: SignalSet::EMPTY,
                does: Does {
                    runs_a_handler: its(kind == HANDLER),
                    nothing: its(kind == NOTHING),
                    ends: its(kind == END),
                },
                ears: [blocks_all, blocks_all, other],
                got: None,
                ran: None,
                is_over: false,
            }),
            sleeps: Gate::new(Nothing),
            words: [(); 3].map(|_| Word::new(Seat::new())),
            _clocks: World::new(),
        })
    }
    fn word(&self, who: Who) -> &Word<Loom<SHIPS>> {
        &self.words[who as usize]
    }
    /// One thread hears of these, or it's asked about them, and what is left goes on to the next one.
    fn asks_one(
        &self,
        all: &mut Signals,
        at: &mut At<'_, SignalsL>,
        who: Who,
        these: SignalSet,
        is_sent: bool,
    ) -> SignalSet {
        // Somebody may have taken one by now.
        let these = these.and(all.waiting);
        let ear = all.ears[who as usize];
        let answer = ear.asks(these, all.does);
        all.waiting = all.waiting.without(answer.gone);
        if !answer.hears.is_empty() {
            // Whoever passes one on ends nothing. Then this thread does it, or its call gets the signal.
            if is_sent && !ear.ends(answer.hears, all.does).is_empty() {
                self.ends(all, at)
            } else {
                self.word(who).post(at, SIGNAL)
            }
        }
        these.without(answer.hears).without(answer.gone)
    }
    fn ends(&self, all: &mut Signals, at: &mut At<'_, SignalsL>) {
        all.is_over = true;
        for word in &self.words {
            word.kill(at)
        }
    }
    /// The rest of the threads, one for each hold.
    fn asks_the_others(&self, but: Who, mut these: SignalSet, is_sent: bool) {
        for who in ALL.into_iter().filter(|who| *who != but) {
            if these.is_empty() {
                return;
            }
            these = self.signals.with(&mut top(), |all, at| {
                self.asks_one(all, at, who, these, is_sent)
            })
        }
    }
    /// The first thread is the one that sends. It's asked at the door, and then only the others are.
    fn sends(&self, signal: Signal) {
        let these = self.signals.with(&mut top(), |all, _| {
            if all.ears[Who::Sender as usize].has_no_use(signal, all.does) {
                return SignalSet::EMPTY;
            }
            all.waiting = all.waiting.with(signal.into());
            signal.into()
        });
        self.asks_the_others(Who::Sender, these, true)
    }
    /// It waits for these. `None` is any other sleep. That one hears only of what its thread lets through, and doesn't look before it sleeps.
    fn sleeps(&self, who: Who, set: Option<SignalSet>) -> Came {
        // SAFETY: each thread here has its own.
        let me = unsafe { Current::new(self.word(who)) };
        let mut looks = set.is_some() && !self.is_in_its_call(who);
        loop {
            if looks {
                let alerts = me.word().take_attention();
                if let Some(came) = self.looks(who, set, alerts) {
                    return came;
                }
            }
            looks = true;
            let until = Until {
                accept: Alerts::NONE.with(SIGNAL).with(TIME),
                ..Until::default()
            };
            match self.sleeps.wait(&mut top(), &me, (), until) {
                Err(Ended::Attention(_)) => {}
                Err(Ended::Killed(_)) => {
                    self.leaves(who);
                    return Came::Killed;
                }
                other => unreachable!("nothing else ends it: {other:?}"),
            }
        }
    }
    fn is_in_its_call(&self, who: Who) -> bool {
        (self.signals).with(&mut top(), |all, _| {
            all.ears[who as usize].waits_for == IT.into() && who == Who::Other
        })
    }
    fn looks(&self, who: Who, set: Option<SignalSet>, alerts: Alerts) -> Option<Came> {
        let its_time_is_over = alerts.has(TIME);
        let set = set.unwrap_or(SignalSet::EMPTY);
        if its_time_is_over && wrong!(ATimeEndsWithoutALook) {
            self.stops_waiting(who);
            return Some(Came::TimeOver);
        }
        let (came, left) = self.signals.with(&mut top(), |all, at| {
            if all.is_over {
                return (Some(Came::Killed), SignalSet::EMPTY);
            }
            let came = Self::takes(all, set).or_else(|| self.takes_let_through(all, at, who));
            let came = came.or(its_time_is_over.then_some(Came::TimeOver));
            let ear = &mut all.ears[who as usize];
            if came.is_none() {
                if !wrong!(ItSleepsBeforeItSaysSo) {
                    ear.waits_for = set
                }
                return (None, SignalSet::EMPTY);
            }
            let is_later = came == Some(Came::TimeOver) && wrong!(ItStopsWaitingInALaterHold);
            if !is_later {
                ear.waits_for = SignalSet::EMPTY
            }
            if matches!(came, Some(Came::Got(IT) | Came::AHandler)) {
                let is_first = all.got.is_none() && all.ran.is_none();
                assert!(is_first, "one signal is given to two threads");
                let has = if came == Some(Came::AHandler) {
                    &mut all.ran
                } else {
                    &mut all.got
                };
                *has = Some(who)
            }
            let its_own = all.ears[who as usize].asks(all.waiting, all.does);
            if !wrong!(ItForgetsWhatItLetsThrough) {
                all.waiting = all.waiting.without(its_own.gone)
            }
            if !its_own.hears.is_empty() && !is_later && !wrong!(TheAnswerUsesUpTheAlert) {
                self.word(who).post(at, SIGNAL)
            }
            let mut left = all.waiting.and(set).without(its_own.hears);
            if wrong!(WhoeverGetsOneTellsNobody) {
                left = SignalSet::EMPTY
            }
            (came, left)
        });
        if came.is_none() && wrong!(ItSleepsBeforeItSaysSo) {
            self.signals
                .with(&mut top(), |all, _| all.ears[who as usize].waits_for = set)
        }
        if came == Some(Came::TimeOver) {
            self.stops_waiting(who)
        }
        self.asks_the_others(who, left, false);
        came
    }
    /// In a hold of its own. Only mistakes need that.
    fn stops_waiting(&self, who: Who) {
        if wrong!(ItStopsWaitingInALaterHold) || wrong!(ATimeEndsWithoutALook) {
            self.signals.with(&mut top(), |all, _| {
                all.ears[who as usize].waits_for = SignalSet::EMPTY
            })
        }
    }
    fn takes(all: &mut Signals, set: SignalSet) -> Option<Came> {
        let signal = all.waiting.and(set).lowest()?;
        if !wrong!(ItIsTakenAndStillWaits) {
            all.waiting = all.waiting.without(signal.into())
        }
        Some(Came::Got(signal))
    }
    /// As every sleep does it.
    fn takes_let_through(
        &self,
        all: &mut Signals,
        at: &mut At<'_, SignalsL>,
        who: Who,
    ) -> Option<Came> {
        let blocks = all.ears[who as usize].blocks;
        let signal = all.waiting.without(blocks).lowest()?;
        all.waiting = all.waiting.without(signal.into());
        if all.does.runs_a_handler.has(signal) {
            return Some(Came::AHandler);
        }
        if all.does.nothing.has(signal) {
            return None;
        }
        self.ends(all, at);
        Some(Came::Killed)
    }
    /// Somebody has killed this thread. It takes nothing any more, and others may want what it was told of.
    fn leaves(&self, who: Who) {
        let left = self.signals.with(&mut top(), |all, _| {
            let ear = &mut all.ears[who as usize];
            if !wrong!(ADeadOneStillWaits) {
                ear.waits_for = SignalSet::EMPTY
            }
            ear.blocks = SignalSet::EVERY;
            all.waiting
        });
        // The other one is killed only as the scenario ends, and then nobody is behind it.
        if who == Who::Older && !wrong!(AKilledWaiterTellsNobody) {
            self.asks_the_others(who, left, false)
        }
    }
    /// The other thread: one call if its row has one, and then it sleeps in something else, for ever. What comes back is whether it had looked
    /// at all that it was told of.
    fn other(&self, set: Option<SignalSet>) -> bool {
        let mut set = set;
        while self.sleeps(Who::Other, set.take()) != Came::Killed {}
        self.word(Who::Other).take_attention() == Alerts::NONE
    }
    /// Everybody has done what they do, but the other thread, which may sleep. It's killed, and says how it was before. What comes back is
    /// whether it had looked at all that it was told of.
    fn is_quiet(&self, row: Row, other: loom::thread::JoinHandle<bool>) -> bool {
        let blocks = row == BLOCKS || row == WAITS;
        self.word(Who::Other).kill(&mut top());
        let has_looked = join(other);
        self.signals.with(&mut top(), |all, _| {
            if !has_looked || all.is_over {
                return;
            }
            let is_left = all.waiting.has(IT);
            let has_a_call = (row == WAITS || row == DOES_BOTH) && all.got.is_none();
            assert!(
                !(is_left && has_a_call),
                "it sleeps beside a signal that it waits for"
            );
            assert!(
                !is_left || blocks,
                "it sleeps beside a signal that it lets through"
            )
        });
        has_looked
    }
    /// What has become of the signal, by the row: that is what real Linux has said.
    fn is_as_on_linux(&self, kind: Kind, row: Row, has_looked: bool) {
        self.signals.with(&mut top(), |all, _| {
            // Whatever waits as a process ends goes with it.
            let is_left = all.waiting.has(IT) && !all.is_over;
            assert!(
                !all.is_over || kind == END || kind == CORE,
                "a signal has ended a process, and it never does that"
            );
            // It was killed before it could look, so nobody has the signal.
            if is_left && row != BLOCKS && !has_looked {
                assert_eq!(
                    (all.got, all.ran),
                    (None, None),
                    "it still waits, and somebody has it"
                );
                return;
            }
            let has = (all.got, all.ran, all.is_over, is_left);
            const ITS: Option<Who> = Some(Who::Other);
            let is_right = match (row, kind) {
                (BLOCKS, _) => has == (None, None, false, true),
                (DOES_BOTH, END) => {
                    has == (ITS, None, false, false) || has == (None, None, true, false)
                }
                (WAITS | DOES_BOTH, _) => has == (ITS, None, false, false),
                (LETS_THROUGH, NOTHING) => has == (None, None, false, false),
                (LETS_THROUGH, HANDLER) => has == (None, ITS, false, false),
                (LETS_THROUGH, _) => all.is_over && all.got.is_none(),
                _ => unreachable!("there is no such row"),
            };
            assert!(is_right, "a row isn't as on Linux")
        })
    }
    /// The older thread's call has the signal, and nobody else.
    fn only_the_older_one_has_it(&self) {
        self.signals.with(&mut top(), |all, _| {
            let has = (all.got, all.ran, all.is_over, all.waiting.has(IT));
            let its = (Some(Who::Older), None, false, false);
            assert_eq!(has, its, "the older one has it, and somebody else too")
        })
    }
}
fn waits(row: Row) -> Option<SignalSet> {
    (row == WAITS || row == DOES_BOTH).then_some(IT.into())
}

/// The older thread waits for both signals, and gets the first one. So the other thread has the second one, if it wants it: whoever of the
/// two was told of that.
fn passed_on<const SHIPS: bool, const KIND: Kind, const ROW: Row>() {
    let it = Process::<SHIPS>::new(KIND, ROW);
    let older = goes(&it, |it| {
        it.sleeps(Who::Older, Some(SignalSet::from(FIRST).with(IT.into())))
    });
    let other = goes(&it, |it| it.other(waits(ROW)));
    it.sends(FIRST);
    it.sends(IT);
    let came = join(older);
    let is_over = it.signals.with(&mut top(), |all, _| all.is_over);
    assert!(
        came == Came::Got(FIRST) || is_over && came == Came::Killed,
        "the lowest comes first: {came:?}"
    );
    let has_looked = it.is_quiet(ROW, other);
    it.is_as_on_linux(KIND, ROW, has_looked)
}
/// The older thread waits for the signal, and its time is over as that comes. One of the two has it.
fn a_time_ends<const SHIPS: bool, const ROW: Row>() {
    let it = Process::<SHIPS>::new(HANDLER, ROW);
    let older = goes(&it, |it| it.sleeps(Who::Older, Some(IT.into())));
    let other = goes(&it, |it| it.other(waits(ROW)));
    it.word(Who::Older).post(&mut top(), TIME);
    it.sends(IT);
    let came = join(older);
    let has_looked = it.is_quiet(ROW, other);
    if came == Came::TimeOver {
        it.is_as_on_linux(HANDLER, ROW, has_looked)
    } else {
        assert_eq!(came, Came::Got(IT), "nothing else ends the call");
        it.only_the_older_one_has_it()
    }
}
/// The older thread is killed as the signal comes. A signal that it hasn't taken goes to the other one.
fn a_kill<const SHIPS: bool, const ROW: Row>() {
    killed::<SHIPS, ROW>(false)
}
/// It's killed first, and may have gone or not as the signal comes. A dead one is told of nothing.
fn a_kill_first<const SHIPS: bool, const ROW: Row>() {
    killed::<SHIPS, ROW>(true)
}
fn killed<const SHIPS: bool, const ROW: Row>(is_first: bool) {
    let it = Process::<SHIPS>::new(HANDLER, ROW);
    let older = goes(&it, |it| it.sleeps(Who::Older, Some(IT.into())));
    let other = goes(&it, |it| it.other(waits(ROW)));
    if is_first {
        it.word(Who::Older).kill(&mut top());
        it.sends(IT)
    } else {
        it.sends(IT);
        it.word(Who::Older).kill(&mut top())
    }
    let came = join(older);
    let has_looked = it.is_quiet(ROW, other);
    if came == Came::Killed {
        it.is_as_on_linux(HANDLER, ROW, has_looked)
    } else {
        assert_eq!(came, Came::Got(IT), "nothing else ends the call");
        it.only_the_older_one_has_it()
    }
}
/// A thread waits for one signal, and lets another one through, which has a handler. Both come. The call gets its answer, and the handler
/// runs too, although the thread sleeps in something else by then.
fn an_answer_beside_a_handler<const SHIPS: bool>() {
    let it = Process::<SHIPS>::new(HANDLER, LETS_THROUGH);
    let other = goes(&it, |it| it.other(Some(FIRST.into())));
    it.sends(IT);
    it.sends(FIRST);
    let has_looked = it.is_quiet(LETS_THROUGH, other);
    it.is_as_on_linux(HANDLER, LETS_THROUGH, has_looked)
}
/// A thread waits for two signals, and lets the second one through, which does nothing. Both come. The call says the first one. After that
/// nobody waits for the second one, and it's gone.
fn an_answer_beside_nothing<const SHIPS: bool>() {
    let it = Process::<SHIPS>::new(NOTHING, LETS_THROUGH);
    let other = goes(&it, |it| {
        it.other(Some(SignalSet::from(FIRST).with(IT.into())))
    });
    it.sends(FIRST);
    it.sends(IT);
    let has_looked = it.is_quiet(LETS_THROUGH, other);
    it.is_as_on_linux(NOTHING, LETS_THROUGH, has_looked)
}
/// The first thread lets a signal through that does nothing. Then nobody else hears of it, also if somebody waits for it.
fn at_the_door<const SHIPS: bool>() {
    let it = Process::<SHIPS>::new(NOTHING, WAITS);
    it.signals.with(&mut top(), |all, _| {
        let first = &mut all.ears[Who::Sender as usize];
        first.blocks = first.blocks.without(IT.into())
    });
    let other = goes(&it, |it| it.other(waits(WAITS)));
    it.sends(IT);
    it.is_quiet(WAITS, other);
    it.signals.with(&mut top(), |all, _| {
        let has = (all.got, all.ran, all.is_over, all.waiting.has(IT));
        assert_eq!(has, (None, None, false, false), "it was gone at the door")
    })
}
