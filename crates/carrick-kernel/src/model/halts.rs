//! Threads that have to stand still, until somebody lets them go on (`SLICE5.md` 5.5): the core's part, without a signal or a parent.
//!
//! The threads run the kernel's own way back to their program, where they look. [`House`] is what a personality keeps: a [`Halt`] under a lock
//! of its own, and who is in it. The keeper, who ends the halts and begins some, has a CPU of its own.
//!
//! As in `alone.rs`, most of these have no forced switch: the CPUs take turns only where one sleeps, waits for a lock or is through. Whoever
//! changes the house does so in one hold, so what counts is who has the lock first. A scenario that wants one certain order makes it, by the
//! steps. `two_halts_and_an_end_between` has a forced switch, because its question is what comes between a look and a sleep.
//!
//! There are never more than two threads, beside the keeper: with three, one scenario took more than 100 seconds.
//!
//! **What it can't see:** a thread that sleeps in a call's own wait as a halt begins. That is a wait like any other here: it ends with the
//! alert.
use super::{
    machine::{
        beside, has_come_to, join_all, kernel, nothing_is_left, reach, run_the_first, runs_beside,
        start, wait_for,
    },
    plain::{Its, Program, add, exited, launch},
    platform::{Loom, top, whole},
};
use crate::{AllStand, Cx, Halt, Kill, SiblingReady, Stood, Thread, ThreadId, Was};
use carrick_mem::{Ref, Sys};
use carrick_sync::{
    Alert, Alerts, At, Ended, Killed, Law, Level, Locked, SignalsL, Top, Until, wait_any,
};
use carrick_wire::wrong;

scenarios! {
    two_halts_and_an_end_between = two_halts::<SHIPS>, Some(1);
    a_thread_begins_a_halt_beside_its_end = two_walks::<SHIPS>, Some(0);
    one_leaves_as_the_other_stands = one_leaves::<false, SHIPS>, Some(1);
    the_last_that_ran_leaves = one_leaves::<true, SHIPS>, Some(0);
    a_thread_comes_during_a_halt = one_comes::<SHIPS>, Some(0);
    a_kill_beside_a_halt = a_kill::<SHIPS>, Some(0);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
type Lock<const SHIPS: bool> = &'static Locked<House<Loom<SHIPS>>, SignalsL, Loom<SHIPS>>;

/// Tells a thread to look at the house.
const NEWS: Alert = Alert::new(1);

/// The steps of a scenario: the thread that is to leave runs its program, a halt has begun, one stands and others don't yet, and all stand.
const IS_THERE: u32 = 1;
const fn has_begun(halt: u32) -> u32 {
    3 * halt - 1
}
const fn one_stands(halt: u32) -> u32 {
    3 * halt
}
const fn all_stand(halt: u32) -> u32 {
    3 * halt + 1
}

/// The threads that have to stand together, and whether they do.
pub struct House<S: Sys> {
    halt: Halt,
    /// In the order in which they came, so by their numbers.
    threads: Vec<(Ref<Thread<S>>, Stood)>,
    /// How many halts there have been.
    halts: u32,
    /// Each thread leaves once it hears this. One that stands doesn't hear it.
    is_over: bool,
    /// The one that was told last, whoever has told it. Only a planted mistake asks.
    told: Option<ThreadId>,
}
impl<S: Sys> Law for House<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> House<S> {
    pub fn new() -> Self {
        House {
            halt: Halt::default(),
            threads: Vec::new(),
            halts: 0,
            is_over: false,
            told: None,
        }
    }
    fn comes(&mut self, thread: Ref<Thread<S>>) {
        self.halt.one_more();
        self.threads.push((thread, Stood::default()))
    }
    /// The place of the thread that this CPU runs, if it's in the house.
    fn who_asks(&self) -> Option<usize> {
        (self.threads.iter()).position(|(thread, _)| thread.runs_here() == Some(thread.id()))
    }
    /// The thread of this CPU goes for good.
    pub fn somebody_leaves(&mut self) {
        if let Some(place) = self.who_asks() {
            let (_, stood) = self.threads.remove(place);
            let all = self.halt.one_less(&stood);
            self.hears(all)
        }
    }
    /// Whoever waits for all to stand is told in the hold in which they do.
    fn hears(&mut self, all: Option<AllStand>) {
        if let Some(all) = all {
            self.nobody_runs();
            has_come_to::<S>(all_stand(self.halts));
            all.told()
        }
    }
    fn nobody_runs(&self) {
        let mut all = self.threads.iter();
        let do_stand = all.all(|(_, stood)| self.halt.has_counted(stood));
        assert!(
            do_stand,
            "a thread still runs, and it's said that all stand"
        );
        assert!(
            (self.threads.iter()).all(|(thread, _)| thread.stands_in().is_some()),
            "a thread stands, and nobody can say where"
        )
    }
    /// Whether this thread may go on. If not, it's counted.
    fn may_go_on(&mut self) -> Option<()> {
        let place = self.who_asks()?;
        if !self.halt.is_on() {
            return Some(());
        }
        let stood = &mut self.threads[place].1;
        if !self.halt.has_counted(stood) {
            match self.halt.stands(stood) {
                None => has_come_to::<S>(one_stands(self.halts)),
                all => self.hears(all),
            }
        }
        None
    }
    /// For each way back to a program. A kill ends it too.
    pub fn stands_if_it_has_to(house: &Locked<Self, SignalsL, S>, cx: &mut Cx<'_, S>) {
        let look = |cx: &mut Cx<'_, S>| house.with(&mut cx.at, |house, _| house.may_go_on());
        let _is_killed = cx.stands_still(NEWS, look).is_err();
    }
    fn begins(&mut self) {
        assert!(self.halt.begins(), "nobody else has begun one");
        self.halts += 1;
        has_come_to::<S>(has_begun(self.halts))
    }
}
/// Tells everybody to look, each in a hold of its own. Whoever comes meanwhile looks by itself.
fn tells_everybody<const SHIPS: bool>(house: Lock<SHIPS>, at: &mut At<'_, Top>) {
    tells_everybody_and(house, at, |_| ())
}
/// The same, and does `then` behind each of them. It says how many have been told.
fn tells_everybody_and<const SHIPS: bool>(
    house: Lock<SHIPS>,
    at: &mut At<'_, Top>,
    then: impl Fn(usize),
) {
    let mut last = if wrong!(ANewWalkBeginsWhereTheOldOneWas) {
        house.with(at, |house, _| house.told)
    } else {
        None
    };
    for told in 1.. {
        last = house.with(at, |house, at| {
            let is_next = |(one, _): &&(Ref<Thread<_>>, _)| last.is_none_or(|last| one.id() > last);
            let (next, _) = house.threads.iter().find(is_next)?;
            next.post(at, NEWS);
            house.told = Some(next.id());
            house.told
        });
        if last.is_none() {
            return;
        }
        then(told)
    }
}
fn begins<const SHIPS: bool>(house: Lock<SHIPS>, at: &mut At<'_, Top>) {
    house.with(at, |house, _| house.begins());
    tells_everybody(house, at)
}
fn ends<const SHIPS: bool>(house: Lock<SHIPS>, at: &mut At<'_, Top>) {
    house.with(at, |house, _| {
        assert_ne!(house.halt.ends(), Was::Off, "nobody else has ended it")
    });
    tells_everybody(house, at)
}
/// Waits until all stand, ends that, and lets the threads go for good.
fn is_the_last<const SHIPS: bool>(house: Lock<SHIPS>, at: &mut At<'_, Top>, halt: u32) {
    wait_for::<SHIPS>(all_stand(halt));
    house.with(at, |house, _| {
        house.nobody_runs();
        assert_eq!(house.halt.ends(), Was::AllStood, "all stand");
        house.is_over = true
    });
    tells_everybody(house, at)
}

/// A thread's program: it sleeps in its call until it has news, and goes once all is over.
fn works<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    // Its next sleep would keep that place, and show the call in which it once stood.
    assert!(
        cx.thread().stands_in().is_none(),
        "a program runs, and it still says where it stood"
    );
    let is_over = its.house().with(&mut cx.at, |house, _| {
        let place = house.who_asks().expect("it's in the house");
        let does_stand = house.halt.has_counted(&house.threads[place].1);
        assert!(!does_stand, "a thread stands still, and its program runs");
        house.is_over
    });
    if is_over {
        return cx.end_thread(exited(0));
    }
    let until = Until {
        deadline: None,
        accept: Alerts::NONE.with(NEWS),
    };
    let ended = wait_any(&mut cx.at, &cx.me, &[], until);
    assert!(
        matches!(ended, Err(Ended::Attention(_) | Ended::Killed(_))),
        "nothing else ends it"
    )
}
/// The first thread comes into the house. It's false if it's there already: its program begins again after each call.
fn is_new<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) -> bool {
    let thread = cx.thread().clone();
    its.house().with(&mut cx.at, |house, _| {
        let is_new = house.who_asks().is_none();
        if is_new {
            house.comes(thread)
        }
        is_new
    })
}
/// The new thread is in the house as soon as it's there. If the others have to stand, it looks before its first step.
fn comes<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    ready: SiblingReady<'_, Loom<SHIPS>>,
) {
    its.house().with(&mut cx.at, |house, at| {
        let new = ready.commit(at, |_| Ok::<_, Killed>(()));
        let new = new.expect("nobody ends it");
        if house.halt.is_on() {
            new.post(at, NEWS)
        }
        house.comes(new)
    });
    runs_beside::<SHIPS>()
}
/// Two threads: the first one, which calls this, and one with this program.
fn are_two<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    other: Program<Loom<SHIPS>>,
) {
    let ready = its.sibling(cx, other);
    comes(cx, its, ready)
}
/// Has a CPU of its own.
fn keeper<const SHIPS: bool>(
    its: &Its<Loom<SHIPS>>,
    does: impl FnOnce(Lock<SHIPS>, &mut At<'_, Top>) + 'static,
) {
    let house = its.house();
    beside::<SHIPS>(move || does(house, &mut top()))
}
fn runs<const SHIPS: bool>(first: Program<Loom<SHIPS>>) {
    start::<SHIPS>(add);
    drop(launch(kernel::<SHIPS>(), first));
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    nothing_is_left::<SHIPS>()
}

/// Two halts, one straight after the other. A thread may sleep from the first into the second, and has to count itself again.
fn two_halts<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        if !is_new(cx, its) {
            return works(cx, its);
        }
        keeper(its, |house, at| {
            begins(house, at);
            ends(house, at);
            begins(house, at);
            is_the_last(house, at, 2)
        })
    })
}
/// One of two threads begins the halt, as a program that stops itself. It has told both of them as the keeper ends it, and is still telling: its
/// walk ends only after the keeper's. So the other one may stand already, and hears of the end only from the keeper.
fn two_walks<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        if !is_new(cx, its) {
            return works(cx, its);
        }
        are_two(cx, its, works);
        const TWO_ARE_TOLD: u32 = has_begun(2);
        const IS_ENDED: u32 = TWO_ARE_TOLD + 1;
        keeper(its, |house, at| {
            wait_for::<SHIPS>(TWO_ARE_TOLD);
            house.with(at, |house, _| house.is_over = true);
            ends(house, at);
            reach::<SHIPS>(IS_ENDED)
        });
        let house = its.house();
        house.with(&mut cx.at, |house, _| house.begins());
        tells_everybody_and(house, &mut cx.at, |told| {
            if told == 2 {
                reach::<SHIPS>(TWO_ARE_TOLD);
                wait_for::<SHIPS>(IS_ENDED)
            }
        })
    })
}
/// One thread goes for good as the other one stops them both. If it's to be `LAST`, that one stands already, and so the news is the leaver's
/// to tell.
fn one_leaves<const LAST: bool, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        if !is_new(cx, its) {
            return works(cx, its);
        }
        are_two(cx, its, |cx, _| {
            reach::<SHIPS>(IS_THERE);
            if LAST {
                wait_for::<SHIPS>(one_stands(1))
            }
            cx.end_thread(exited(0))
        });
        wait_for::<SHIPS>(IS_THERE);
        keeper(its, |house, at| is_the_last(house, at, 1));
        begins(its.house(), &mut cx.at)
    })
}
/// A thread makes another one, and has to stand already. The new one is on another CPU at once.
fn one_comes<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        if !is_new(cx, its) {
            return works(cx, its);
        }
        let ready = its.sibling(cx, works);
        keeper(its, |house, at| is_the_last(house, at, 1));
        begins(its.house(), &mut cx.at);
        comes(cx, its, ready)
    })
}
/// Somebody ends the process, and nobody ends the halt. Both threads go, whether they stand or not.
fn a_kill<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        if !is_new(cx, its) {
            return works(cx, its);
        }
        are_two(cx, its, works);
        let process = cx.process().clone();
        keeper(its, move |_, at| {
            wait_for::<SHIPS>(has_begun(1));
            process.end(at, Kill::Asked)
        });
        begins(its.house(), &mut cx.at)
    })
}
